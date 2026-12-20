//! The edge role for a DMZ and the front end's link to it (SRV-SR-30).
//!
//! The edge takes SIP over secure WebSocket from outside and carries each client connection to a
//! front end over a tunnel (`commscraft_srv_edge` frames over TLS) that the **front end** opens:
//! nothing in the DMZ opens a connection into the internal network, and the DMZ holds no keytab,
//! store or directory (NIST SP 800-53 SC-7 and SC-32, IEC 62443-3-3 SR 5.1/5.2, ISO/IEC
//! 27001:2022 A.8.22, CIS Controls 12.2/13.4, ENS mp.com.1/mp.com.4).
//!
//! - Edge: checks the WebSocket handshake (RFC 7118 §4.1) and that every WebSocket message is
//!   exactly one bounded SIP message (§5) before anything goes inside; limits connections per
//!   source and in all; spreads new connections over the tunnels; a client whose messages back
//!   up is closed. Tunnels only with a client certificate from `tunnel_ca`.
//! - Front end: each tunnelled connection enters the core like any other connection – the same
//!   block list, connection limit, 32 s first-success timer and queue bound (SRV-SR-07); the
//!   client's address comes from the authenticated edge.
//! - Liveness: the front end pings every 15 s; either side drops a tunnel silent for 45 s, which
//!   closes its client connections (clients reconnect through another tunnel).

use crate::audit;
use crate::config::{Config, EdgeLink};
use crate::server::{ToConn, ToCore, CONNECTION_TIMER, HANDSHAKE_TIMEOUT, IDLE_TIMER, QUEUE};
use commscraft_sip_msg::Limits;
use commscraft_srv_auth::ConnId;
use commscraft_srv_edge::{encode, Decoder, Frame, VERSION};
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::Message as Ws;

/// The front end pings a tunnel this often.
const PING_EVERY: Duration = Duration::from_secs(15);
/// A tunnel silent this long is dropped.
const DEAD_AFTER: Duration = Duration::from_secs(45);
/// Frames waiting to be written to one tunnel.
const TUNNEL_QUEUE: usize = 8192;
/// Messages waiting for one client on the edge; more and the client is closed.
const CLIENT_QUEUE: usize = 256;
/// Longest wait between two tries to reach an edge.
const MAX_BACKOFF: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------------------------
// Edge

/// One tunnel from a front end, as the edge sees it.
struct Tunnel {
    out: mpsc::Sender<Frame>,
    clients: Mutex<HashMap<u64, mpsc::Sender<Vec<u8>>>>,
}

/// The tunnels that are up; new client connections go round-robin.
#[derive(Default)]
struct Tunnels {
    list: Mutex<Vec<Arc<Tunnel>>>,
    next: AtomicUsize,
}

impl Tunnels {
    fn pick(&self) -> Option<Arc<Tunnel>> {
        let list = self.list.lock().ok()?;
        if list.is_empty() {
            return None;
        }
        let i = self.next.fetch_add(1, Ordering::Relaxed) % list.len();
        list.get(i).cloned()
    }

    fn add(&self, t: Arc<Tunnel>) {
        if let Ok(mut l) = self.list.lock() {
            l.push(t);
        }
    }

    fn remove(&self, t: &Arc<Tunnel>) {
        if let Ok(mut l) = self.list.lock() {
            l.retain(|x| !Arc::ptr_eq(x, t));
        }
    }
}

/// Client connections per source address.
#[derive(Default)]
struct Sources(Mutex<HashMap<IpAddr, usize>>);

/// Holds one connection of a source; frees it when dropped.
struct SourceSlot(Arc<Sources>, IpAddr);

impl Sources {
    fn take(self: &Arc<Self>, ip: IpAddr, max: usize) -> Option<SourceSlot> {
        let mut m = self.0.lock().ok()?;
        let n = m.entry(ip).or_insert(0);
        if *n >= max {
            return None;
        }
        *n = n.saturating_add(1);
        Some(SourceSlot(self.clone(), ip))
    }
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        if let Ok(mut m) = self.0 .0.lock() {
            if let Some(n) = m.get_mut(&self.1) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    m.remove(&self.1);
                }
            }
        }
    }
}

/// Runs the edge: the external WebSocket listener and the tunnel listener.
pub async fn run(cfg: Arc<Config>) -> Result<(), String> {
    let e = cfg.edge.as_ref().ok_or("no [edge]")?;
    let cert = e.certificate.as_ref().unwrap_or(&cfg.server.certificate);
    let key = e.private_key.as_ref().unwrap_or(&cfg.server.private_key);
    let external = TlsAcceptor::from(crate::tls::https_config(cert, key, None)?);
    let tcert = e
        .tunnel_certificate
        .as_ref()
        .unwrap_or(&cfg.server.certificate);
    let tkey = e
        .tunnel_private_key
        .as_ref()
        .unwrap_or(&cfg.server.private_key);
    let inside = TlsAcceptor::from(crate::tls::https_config(tcert, tkey, Some(&e.tunnel_ca))?);
    let clients = TcpListener::bind(e.listen)
        .await
        .map_err(|x| format!("{}: {x}", e.listen))?;
    let tunnels_at = TcpListener::bind(e.tunnel_listen)
        .await
        .map_err(|x| format!("{}: {x}", e.tunnel_listen))?;
    audit::info(&format!(
        "edge: SIP over secure WebSocket on {} (path {}), tunnels from the front ends on {}",
        e.listen, e.path, e.tunnel_listen
    ));
    let tunnels = Arc::new(Tunnels::default());
    let sources = Arc::new(Sources::default());
    let slots = Arc::new(Semaphore::new(cfg.limits.max_connections));
    let path: Arc<str> = Arc::from(e.path.as_str());
    let max_per_source = e.max_per_source;
    let mut next: u64 = 1;
    loop {
        tokio::select! {
            r = tunnels_at.accept() => {
                let Ok((tcp, peer)) = r else { continue };
                let (inside, tunnels) = (inside.clone(), tunnels.clone());
                tokio::spawn(async move { tunnel(tcp, peer, inside, tunnels).await });
            }
            r = clients.accept() => {
                let Ok((tcp, peer)) = r else { continue };
                // Only with a front end to carry it: else refuse at once.
                let Some(t) = tunnels.pick() else {
                    audit::warn(&format!("edge: no front end connected; {peer} refused"));
                    continue;
                };
                let Some(slot) = sources.take(peer.ip(), max_per_source) else {
                    audit::warn(&format!("edge: {} has {max_per_source} connections; refused", peer.ip()));
                    continue;
                };
                let Ok(permit) = slots.clone().try_acquire_owned() else {
                    audit::warn("edge: connection limit reached; connection refused");
                    continue;
                };
                let id = next;
                next = next.saturating_add(1);
                let (external, path) = (external.clone(), path.clone());
                tokio::spawn(async move {
                    client(id, peer, tcp, external, path, t).await;
                    drop((slot, permit));
                });
            }
        }
    }
}

/// One tunnel from a front end: TLS with its client certificate, the Hello, then frames.
async fn tunnel(tcp: TcpStream, peer: SocketAddr, tls: TlsAcceptor, tunnels: Arc<Tunnels>) {
    let _ = tcp.set_nodelay(true);
    let stream = match tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.accept(tcp)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            audit::warn(&format!("edge: tunnel TLS with {peer} failed: {e}"));
            return;
        }
        Err(_) => {
            audit::warn(&format!("edge: tunnel TLS with {peer} timed out"));
            return;
        }
    };
    let limits = Limits::default();
    let (mut rd, wr) = tokio::io::split(stream);
    let mut dec = Decoder::new(limits.max_message_len);
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame(&mut rd, &mut dec)).await {
        Ok(Ok(Some(Frame::Hello { version: VERSION }))) => {}
        _ => {
            audit::warn(&format!(
                "edge: tunnel from {peer} sent no valid Hello; closed"
            ));
            return;
        }
    }
    let (out, rx) = mpsc::channel::<Frame>(TUNNEL_QUEUE);
    let t = Arc::new(Tunnel {
        out: out.clone(),
        clients: Mutex::new(HashMap::new()),
    });
    tokio::spawn(writer(wr, rx));
    tunnels.add(t.clone());
    audit::info(&format!("edge: tunnel from front end {peer} up"));
    loop {
        let f = match tokio::time::timeout(DEAD_AFTER, read_frame(&mut rd, &mut dec)).await {
            Ok(Ok(Some(f))) => f,
            Ok(Ok(None)) => break,
            Ok(Err(e)) => {
                audit::warn(&format!("edge: tunnel from {peer}: {e}; closed"));
                break;
            }
            Err(_) => {
                audit::warn(&format!("edge: tunnel from {peer} silent; closed"));
                break;
            }
        };
        match f {
            Frame::Data { conn, data } => {
                let full = t
                    .clients
                    .lock()
                    .ok()
                    .and_then(|m| m.get(&conn).map(|c| c.try_send(data).is_err()));
                if full == Some(true) {
                    // The client does not read: close it rather than buffer without bound.
                    if let Ok(mut m) = t.clients.lock() {
                        m.remove(&conn);
                    }
                    let _ = out.try_send(Frame::Close { conn });
                }
            }
            Frame::Close { conn } => {
                if let Ok(mut m) = t.clients.lock() {
                    m.remove(&conn);
                }
            }
            Frame::Ping => {
                let _ = out.try_send(Frame::Pong);
            }
            Frame::Pong => {}
            Frame::Hello { .. } | Frame::Open { .. } => {
                audit::warn(&format!(
                    "edge: tunnel from {peer} sent a frame only the edge sends; closed"
                ));
                break;
            }
        }
    }
    tunnels.remove(&t);
    // Dropping the senders closes the clients of this tunnel.
    if let Ok(mut m) = t.clients.lock() {
        m.clear();
    }
    audit::info(&format!("edge: tunnel from front end {peer} down"));
}

/// One client on the edge: the WebSocket handshake, then SIP messages both ways.
async fn client(
    id: u64,
    peer: SocketAddr,
    tcp: TcpStream,
    tls: TlsAcceptor,
    path: Arc<str>,
    t: Arc<Tunnel>,
) {
    let limits = Limits::default();
    let Some(ws) = crate::ws::accept(peer, tcp, tls, path, &limits).await else {
        return;
    };
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(CLIENT_QUEUE);
    if let Ok(mut m) = t.clients.lock() {
        m.insert(id, tx);
    }
    if t.out.send(Frame::Open { conn: id, peer }).await.is_err() {
        return;
    }
    let (mut sink, mut stream) = ws.split();
    let idle = tokio::time::sleep(IDLE_TIMER);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            m = stream.next() => {
                let m = match m { Some(Ok(m)) => m, _ => break };
                if matches!(m, Ws::Close(_)) { break; }
                let Some(data) = crate::ws::payload(&m) else { continue };
                idle.as_mut().reset(tokio::time::Instant::now() + IDLE_TIMER);
                // Only well-formed, bounded SIP goes inside (RFC 7118 §5).
                if let Err(e) = commscraft_sip_msg::parse(data, &limits) {
                    audit::warn(&format!("edge: malformed SIP over WebSocket from {peer}: {e:?}; closing"));
                    break;
                }
                if t.out.send(Frame::Data { conn: id, data: data.to_vec() }).await.is_err() {
                    break;
                }
            }
            m = rx.recv() => {
                let Some(data) = m else { break };
                idle.as_mut().reset(tokio::time::Instant::now() + IDLE_TIMER);
                if sink.send(crate::ws::frame(data)).await.is_err() { break; }
            }
            _ = &mut idle => break,
        }
    }
    let gone = t
        .clients
        .lock()
        .map(|mut m| m.remove(&id).is_some())
        .unwrap_or(false);
    if gone {
        let _ = t.out.try_send(Frame::Close { conn: id });
    }
    let _ = sink.close().await;
}

// ---------------------------------------------------------------------------------------------
// Both sides

/// Reads until a whole frame is there; `Ok(None)` when the tunnel closed.
async fn read_frame<R: AsyncRead + Unpin>(
    rd: &mut R,
    dec: &mut Decoder,
) -> Result<Option<Frame>, String> {
    let mut buf = [0u8; 16 * 1024];
    loop {
        if let Some(f) = dec.next_frame().map_err(|e| format!("bad frame: {e:?}"))? {
            return Ok(Some(f));
        }
        let n = rd.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(None);
        }
        dec.push(buf.get(..n).unwrap_or_default());
    }
}

/// Writes the frames of a tunnel until all senders are gone or the tunnel fails.
async fn writer<W: AsyncWrite + Unpin>(mut wr: W, mut rx: mpsc::Receiver<Frame>) {
    while let Some(f) = rx.recv().await {
        if wr.write_all(&encode(&f)).await.is_err() {
            return;
        }
        // Write what is queued before flushing, so a burst costs one flush.
        while let Ok(f) = rx.try_recv() {
            if wr.write_all(&encode(&f)).await.is_err() {
                return;
            }
        }
        if wr.flush().await.is_err() {
            return;
        }
    }
    let _ = wr.shutdown().await;
}

// ---------------------------------------------------------------------------------------------
// Front end

/// What the front end's link needs from the server.
#[derive(Clone)]
pub struct LinkContext {
    pub core: mpsc::Sender<ToCore>,
    pub slots: Arc<Semaphore>,
    pub ids: Arc<AtomicU64>,
    /// The core's block list: a blocked client is refused at the edge as well.
    pub blocked: Arc<dyn Fn(IpAddr) -> bool + Send + Sync>,
}

/// Starts one link per configured edge; each reconnects on its own.
pub fn start_links(link: &EdgeLink, ctx: LinkContext) -> Result<(), String> {
    let targets = link.targets()?;
    let tls = TlsConnector::from(client_config(link)?);
    for (host, port) in targets {
        let (tls, ctx) = (tls.clone(), ctx.clone());
        tokio::spawn(async move { link_loop(host, port, tls, ctx).await });
    }
    Ok(())
}

/// TLS for the tunnels: the server profile, the edges' CA, our client certificate.
fn client_config(link: &EdgeLink) -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(&link.ca)
        .map_err(|e| format!("{}: {e}", link.ca.display()))?
    {
        let c = c.map_err(|e| format!("{}: {e}", link.ca.display()))?;
        roots
            .add(c)
            .map_err(|e| format!("{}: {e}", link.ca.display()))?;
    }
    if roots.is_empty() {
        return Err(format!("{}: no certificate", link.ca.display()));
    }
    let (chain, key) = crate::tls::identity(&link.certificate, &link.private_key)?;
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(crate::tls::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .map_err(|e| format!("edge_link: {e}"))?;
    Ok(Arc::new(cfg))
}

/// Keeps one edge connected, waiting longer after each failure (1 s up to 30 s).
async fn link_loop(host: String, port: u16, tls: TlsConnector, ctx: LinkContext) {
    let mut backoff = Duration::from_secs(1);
    loop {
        match connect(&host, port, &tls).await {
            Ok(stream) => {
                audit::info(&format!("edge link: tunnel to {host}:{port} up"));
                backoff = Duration::from_secs(1);
                let why = link(stream, &ctx).await;
                audit::warn(&format!("edge link: tunnel to {host}:{port} down: {why}"));
            }
            Err(e) => audit::warn(&format!("edge link: {host}:{port}: {e}")),
        }
        tokio::time::sleep(backoff).await;
        backoff = backoff.saturating_mul(2).min(MAX_BACKOFF);
    }
}

async fn connect(
    host: &str,
    port: u16,
    tls: &TlsConnector,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let name =
        rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let go = async {
        let tcp = TcpStream::connect((host, port))
            .await
            .map_err(|e| e.to_string())?;
        let _ = tcp.set_nodelay(true);
        tls.connect(name, tcp).await.map_err(|e| e.to_string())
    };
    tokio::time::timeout(HANDSHAKE_TIMEOUT, go)
        .await
        .map_err(|_| "timed out".to_string())?
}

/// One tunnelled client connection on the front end.
struct Entry {
    conn: ConnId,
    _permit: OwnedSemaphorePermit,
}

/// Serves one tunnel until it ends; returns why.
async fn link<S: AsyncRead + AsyncWrite + Send + 'static>(stream: S, ctx: &LinkContext) -> String {
    let limits = Limits::default();
    let (mut rd, wr) = tokio::io::split(stream);
    let (out, rx) = mpsc::channel::<Frame>(TUNNEL_QUEUE);
    tokio::spawn(writer(wr, rx));
    if out.send(Frame::Hello { version: VERSION }).await.is_err() {
        return "closed".into();
    }
    let (ended_tx, mut ended) = mpsc::channel::<u64>(QUEUE);
    let mut clients: HashMap<u64, Entry> = HashMap::new();
    let mut dec = Decoder::new(limits.max_message_len);
    let mut ping = tokio::time::interval(PING_EVERY);
    let mut heard = tokio::time::Instant::now();
    let why = loop {
        tokio::select! {
            f = read_frame(&mut rd, &mut dec) => {
                let f = match f {
                    Ok(Some(f)) => f,
                    Ok(None) => break "closed by the edge".to_string(),
                    Err(e) => break e,
                };
                heard = tokio::time::Instant::now();
                match f {
                    Frame::Open { conn: e, peer } => {
                        if clients.contains_key(&e) {
                            break format!("connection {e} opened twice");
                        }
                        let permit = if (ctx.blocked)(peer.ip()) {
                            None
                        } else {
                            ctx.slots.clone().try_acquire_owned().ok()
                        };
                        let Some(permit) = permit else {
                            let _ = out.send(Frame::Close { conn: e }).await;
                            continue;
                        };
                        let conn = ctx.ids.fetch_add(1, Ordering::Relaxed);
                        let (tx, crx) = mpsc::channel::<ToConn>(QUEUE);
                        let queued = Arc::new(AtomicUsize::new(0));
                        if ctx.core.send(ToCore::Opened(conn, peer, tx, queued.clone())).await.is_err() {
                            break "core stopped".to_string();
                        }
                        clients.insert(e, Entry { conn, _permit: permit });
                        tokio::spawn(forward(e, conn, peer, crx, queued, out.clone(), ctx.core.clone(), ended_tx.clone()));
                    }
                    Frame::Data { conn: e, data } => {
                        // A connection that just ended may still have data under way.
                        let Some(entry) = clients.get(&e) else { continue };
                        match commscraft_sip_msg::parse(&data, &limits) {
                            Ok(msg) => {
                                if ctx.core.send(ToCore::Message(entry.conn, msg)).await.is_err() {
                                    break "core stopped".to_string();
                                }
                            }
                            Err(err) => {
                                audit::warn(&format!("edge link: malformed SIP on connection {e}: {err:?}; closing it"));
                                if let Some(entry) = clients.remove(&e) {
                                    let _ = ctx.core.send(ToCore::Closed(entry.conn)).await;
                                }
                                let _ = out.send(Frame::Close { conn: e }).await;
                            }
                        }
                    }
                    Frame::Close { conn: e } => {
                        if let Some(entry) = clients.remove(&e) {
                            let _ = ctx.core.send(ToCore::Closed(entry.conn)).await;
                        }
                    }
                    Frame::Ping => { let _ = out.send(Frame::Pong).await; }
                    Frame::Pong => {}
                    Frame::Hello { .. } => break "the edge sent a Hello".to_string(),
                }
            }
            Some(e) = ended.recv() => {
                clients.remove(&e);
            }
            _ = ping.tick() => {
                if heard.elapsed() > DEAD_AFTER {
                    break "the edge is silent".to_string();
                }
                if out.send(Frame::Ping).await.is_err() {
                    break "closed".to_string();
                }
            }
        }
    };
    for (_, entry) in clients.drain() {
        let _ = ctx.core.send(ToCore::Closed(entry.conn)).await;
    }
    why
}

/// The core's output for one tunnelled connection, into the tunnel; with the 32 s first-success
/// timer of every connection.
#[allow(clippy::too_many_arguments)]
async fn forward(
    e: u64,
    conn: ConnId,
    peer: SocketAddr,
    mut crx: mpsc::Receiver<ToConn>,
    queued: Arc<AtomicUsize>,
    out: mpsc::Sender<Frame>,
    core: mpsc::Sender<ToCore>,
    ended: mpsc::Sender<u64>,
) {
    let mut succeeded = false;
    let deadline = tokio::time::Instant::now() + CONNECTION_TIMER;
    let mut core_closed = true;
    loop {
        tokio::select! {
            m = crx.recv() => match m {
                Some(ToConn::Bytes { data, success }) => {
                    succeeded |= success;
                    let n = data.len();
                    let sent = out.send(Frame::Data { conn: e, data }).await;
                    queued.fetch_sub(n, Ordering::AcqRel);
                    if sent.is_err() { core_closed = false; break; }
                }
                // Cluster frames never go to a client.
                Some(ToConn::Frame(_)) => {}
                None => break,
            },
            _ = tokio::time::sleep_until(deadline), if !succeeded => {
                audit::warn(&format!("{peer} (edge): no successful transaction within 32 s; closing"));
                core_closed = false;
                break;
            }
        }
    }
    let _ = out.send(Frame::Close { conn: e }).await;
    if !core_closed {
        let _ = core.send(ToCore::Closed(conn)).await;
    }
    let _ = ended.send(e).await;
}

#[cfg(test)]
mod tests;
