//! The TURN relay of this node (SRV-SR-25): the UDP listener and the relay ports around the
//! sans-I/O state machine `commscraft_core_relay::turn`. One task owns the state; socket readers
//! feed it through a bounded queue (full: packets are dropped, media tolerates loss).
//! RFC 8656 also over TLS-over-TCP (§3.1, SRV-SR-33): one task per connection cuts the stream
//! into messages; bounded connections, handshake and idle time, and write queue. On an edge the
//! TLS connections may come from the edge's HTTPS port instead (one port 443 for both, as
//! clients behind firewalls that pass only TCP 443 reach it): the edge hands over each
//! connection whose first bytes are a STUN message ([`Handoff`]).

use crate::audit;
use commscraft_core_relay::turn::{Client, Event, Out, Ports, Random, Turn};
use commscraft_core_web::admin::Status;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Largest datagram read (MS-TURN messages are at most 1500 bytes; media fits).
const MAX_DATAGRAM: usize = 2048;
const QUEUE: usize = 8192;
/// Most TLS connections at once (each holds at most one allocation).
const MAX_TLS_CONNECTIONS: usize = 4096;
/// The TLS handshake and the first message must come within this time.
const TLS_FIRST: Duration = Duration::from_secs(10);
/// Messages waiting to be written to one TLS connection (full: dropped, as UDP would lose them).
const TLS_WRITE_QUEUE: usize = 256;
/// Unframed bytes kept from one connection (one maximal message and a bit).
const MAX_TLS_INBUF: usize = 2 * (65_535 + 20);

enum In {
    Client(SocketAddr, Vec<u8>),
    Peer(SocketAddr, SocketAddr, Vec<u8>),
    /// A TLS connection is up: where to write to it.
    TlsOpen(SocketAddr, mpsc::Sender<Vec<u8>>),
    /// One message of a TLS connection.
    Tls(SocketAddr, Vec<u8>),
    TlsClosed(SocketAddr),
}

struct OsRandom;

impl Random for OsRandom {
    fn fill(&mut self, out: &mut [u8]) {
        // getrandom fails only without an entropy source; the process checked one at start.
        if getrandom::fill(out).is_err() {
            out.fill(0);
        }
    }
}

/// Where the relay listens: sockets on `bind`, addresses announced on `announce` (the same
/// ports; NAT or a Kubernetes NodePort in between keeps the port).
pub struct At {
    pub bind: IpAddr,
    /// Where the TURN port listens (`Relay::turn_ip`: loopback on a media node).
    pub turn_bind: IpAddr,
    pub announce: IpAddr,
    /// The IPv6 relay address (bound as is).
    pub announce6: Option<IpAddr>,
    pub udp_port: u16,
    pub ports: (u16, u16),
    /// RFC 8656 over TLS (§3.1).
    pub tls: Option<Tls>,
}

/// TURN over TLS: the TCP port clients use, how long a connection may stay silent (longer than
/// the longest allocation lifetime), and where the connections come from.
pub struct Tls {
    pub port: u16,
    pub idle: Duration,
    pub from: TlsFrom,
}

pub enum TlsFrom {
    /// A listener of its own with the server's TLS configuration.
    Listen(Arc<rustls::ServerConfig>),
    /// The edge's HTTPS port: connections handed over after the TLS handshake.
    Edge(mpsc::Receiver<Handoff>),
}

/// A TLS connection the edge hands over: its first bytes are a STUN message (RFC 8489 §5:
/// the two most significant bits are zero; an HTTP request starts with a letter).
pub struct Handoff {
    /// The connection with the bytes the edge has read put back first.
    pub stream: Prefixed<tokio_rustls::server::TlsStream<TcpStream>>,
    pub remote: SocketAddr,
    /// The edge's limits for this connection (per source, in all), held while it lasts.
    pub held: Box<dyn std::any::Any + Send + Sync>,
}

/// Handovers waiting for the relay; full: the connection is closed.
pub const HANDOFF_QUEUE: usize = 64;

/// A stream whose first bytes were read already (to tell TURN from HTTP): they come first again.
pub struct Prefixed<S> {
    pub first: Vec<u8>,
    pub inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.first.is_empty() {
            return std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        let n = this.first.len().min(buf.remaining());
        buf.put_slice(this.first.get(..n).unwrap_or_default());
        this.first.drain(..n);
        std::task::Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// One TLS connection: messages in, the core's answers out. Ends on EOF, a TLS or framing
/// error, a full read buffer, or silence (fail closed).
async fn tls_connection(
    acceptor: tokio_rustls::TlsAcceptor,
    tcp: TcpStream,
    remote: SocketAddr,
    idle: Duration,
    tx: mpsc::Sender<In>,
) {
    let _ = tcp.set_nodelay(true);
    let Ok(Ok(stream)) = tokio::time::timeout(TLS_FIRST, acceptor.accept(tcp)).await else {
        return;
    };
    tls_stream(stream, remote, idle, tx).await;
}

/// One TLS connection after the handshake.
async fn tls_stream<S>(stream: S, remote: SocketAddr, idle: Duration, tx: mpsc::Sender<In>)
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (otx, mut orx) = mpsc::channel::<Vec<u8>>(TLS_WRITE_QUEUE);
    if tx.send(In::TlsOpen(remote, otx)).await.is_err() {
        return;
    }
    // SRV-SR-41: a client that does not take our data within the write deadline is gone; the
    // reader stops with the writer.
    let mut writer = tokio::spawn(async move {
        while let Some(b) = orx.recv().await {
            let w = tokio::time::timeout(crate::server::WRITE_DEADLINE, wr.write_all(&b)).await;
            if !matches!(w, Ok(Ok(()))) {
                if w.is_err() {
                    crate::server::WRITE_STALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                break;
            }
        }
        let _ = tokio::time::timeout(crate::server::CLOSE_DEADLINE, wr.shutdown()).await;
    });
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    let mut wait = TLS_FIRST;
    'read: loop {
        let n = tokio::select! {
            r = tokio::time::timeout(wait, rd.read(&mut chunk)) => match r {
                Ok(Ok(n)) if n > 0 => n,
                _ => break,
            },
            _ = &mut writer => break,
        };
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
        loop {
            match commscraft_core_relay::turn::frame_len(&buf) {
                commscraft_core_relay::turn::Frame::Incomplete => {
                    if buf.len() > MAX_TLS_INBUF {
                        break 'read;
                    }
                    break;
                }
                commscraft_core_relay::turn::Frame::Invalid => break 'read,
                commscraft_core_relay::turn::Frame::Len(k) => {
                    let msg: Vec<u8> = buf.drain(..k.min(buf.len())).collect();
                    if tx.send(In::Tls(remote, msg)).await.is_err() {
                        break 'read;
                    }
                    wait = idle;
                }
            }
        }
    }
    writer.abort();
    let _ = tx.send(In::TlsClosed(remote)).await;
}

struct UdpPorts {
    bind: IpAddr,
    ip: IpAddr,
    ip6: Option<IpAddr>,
    range: (u16, u16),
    sockets: HashMap<SocketAddr, (Arc<UdpSocket>, JoinHandle<()>)>,
    tx: mpsc::Sender<In>,
}

impl Ports for UdpPorts {
    fn open(&mut self, v6: bool) -> Option<SocketAddr> {
        // IPv6 binds its own address (no NAT); IPv4 the configured bind address.
        let (ip, bind) = if v6 {
            let a = self.ip6?;
            (a, a)
        } else {
            (self.ip, self.bind)
        };
        // A random port of the range (not predictable), a few tries.
        let span = u32::from(self.range.1.checked_sub(self.range.0)?) + 1;
        for _ in 0..64 {
            let mut r = [0u8; 4];
            getrandom::fill(&mut r).ok()?;
            let offset = u16::try_from(u32::from_be_bytes(r) % span).ok()?;
            let addr = SocketAddr::new(ip, self.range.0.checked_add(offset)?);
            if self.sockets.contains_key(&addr) {
                continue;
            }
            let Ok(s) = std::net::UdpSocket::bind(SocketAddr::new(bind, addr.port())) else {
                continue;
            };
            if s.set_nonblocking(true).is_err() {
                continue;
            }
            let Ok(s) = UdpSocket::from_std(s) else {
                continue;
            };
            let s = Arc::new(s);
            let (reader, tx) = (s.clone(), self.tx.clone());
            let h = tokio::spawn(async move {
                let mut buf = vec![0u8; MAX_DATAGRAM];
                while let Ok((n, peer)) = reader.recv_from(&mut buf).await {
                    let data = buf.get(..n).unwrap_or_default().to_vec();
                    if tx.try_send(In::Peer(addr, peer, data)).is_err() && tx.is_closed() {
                        break;
                    }
                }
            });
            self.sockets.insert(addr, (s, h));
            return Some(addr);
        }
        None
    }

    fn close(&mut self, relay: SocketAddr) {
        if let Some((_, h)) = self.sockets.remove(&relay) {
            h.abort();
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// SRV-SR-25: allocations, frees and refusals; the user only as the token's identity hash.
fn log(e: &Event) {
    match e {
        Event::Allocated {
            identity,
            client,
            relay,
            relay6,
            lifetime,
        } => audit::line(
            "audit",
            &[
                ("event", "relay-allocated".into()),
                ("identity", hex(identity)),
                ("peer", client.to_string()),
                ("relay", relay.to_string()),
                (
                    "relay6",
                    relay6.map_or_else(|| "-".to_string(), |r| r.to_string()),
                ),
                ("lifetime", lifetime.to_string()),
            ],
        ),
        Event::Freed {
            identity,
            relay,
            why,
            up,
            down,
        } => audit::line(
            "audit",
            &[
                ("event", "relay-freed".into()),
                ("identity", hex(identity)),
                ("relay", relay.to_string()),
                ("why", (*why).to_string()),
                ("bytes_up", up.to_string()),
                ("bytes_down", down.to_string()),
            ],
        ),
        Event::Refused { client, code } => audit::line(
            "audit",
            &[
                ("event", "relay-auth-refused".into()),
                ("peer", client.to_string()),
                ("code", code.to_string()),
            ],
        ),
        Event::PeerDenied { identity, peer } => audit::line(
            "audit",
            &[
                ("event", "relay-peer-denied".into()),
                ("identity", hex(identity)),
                ("target", peer.to_string()),
            ],
        ),
    }
}

/// Serves the relay at `listen` with relay ports of `range` on `listen`'s address.
pub async fn run(
    mut turn: Turn,
    at: At,
    status: Arc<Mutex<Status>>,
    mut revocations: mpsc::Receiver<crate::directory::Revocation>,
) -> Result<(), String> {
    let local = SocketAddr::new(at.turn_bind, at.udp_port);
    let listen = SocketAddr::new(at.announce, at.udp_port);
    let sock = Arc::new(
        UdpSocket::bind(local)
            .await
            .map_err(|e| format!("relay: UDP {local}: {e}"))?,
    );
    let (tx, mut rx) = mpsc::channel(QUEUE);
    let (reader, rtx) = (sock.clone(), tx.clone());
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        while let Ok((n, from)) = reader.recv_from(&mut buf).await {
            let data = buf.get(..n).unwrap_or_default().to_vec();
            if rtx.try_send(In::Client(from, data)).is_err() && rtx.is_closed() {
                break;
            }
        }
    });
    let mut ports = UdpPorts {
        bind: at.bind,
        ip: at.announce,
        ip6: at.announce6,
        range: at.ports,
        sockets: HashMap::new(),
        tx,
    };
    // RFC 8656 over TLS (§3.1).
    let tls_local = at
        .tls
        .as_ref()
        .map(|t| SocketAddr::new(at.announce, t.port));
    if let Some(Tls { port, idle, from }) = at.tls {
        // At most MAX_TLS_CONNECTIONS at once; each holds its permit while it lasts.
        let (ttx, open) = (
            ports.tx.clone(),
            Arc::new(tokio::sync::Semaphore::new(MAX_TLS_CONNECTIONS)),
        );
        match from {
            TlsFrom::Listen(config) => {
                let bind = SocketAddr::new(at.bind, port);
                let listener = TcpListener::bind(bind)
                    .await
                    .map_err(|e| format!("relay: TLS {bind}: {e}"))?;
                let acceptor = tokio_rustls::TlsAcceptor::from(config);
                tokio::spawn(async move {
                    loop {
                        let Ok((tcp, remote)) = listener.accept().await else {
                            continue;
                        };
                        let Ok(slot) = open.clone().try_acquire_owned() else {
                            continue;
                        };
                        let (acceptor, ttx) = (acceptor.clone(), ttx.clone());
                        tokio::spawn(async move {
                            tls_connection(acceptor, tcp, remote, idle, ttx).await;
                            drop(slot);
                        });
                    }
                });
            }
            TlsFrom::Edge(mut handoffs) => {
                tokio::spawn(async move {
                    while let Some(h) = handoffs.recv().await {
                        let Ok(slot) = open.clone().try_acquire_owned() else {
                            continue;
                        };
                        let ttx = ttx.clone();
                        tokio::spawn(async move {
                            tls_stream(h.stream, h.remote, idle, ttx).await;
                            drop((h.held, slot));
                        });
                    }
                });
            }
        }
    }
    let mut conns: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut rng = OsRandom;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        let outs = tokio::select! {
            i = rx.recv() => match i {
                Some(In::Client(from, data)) => turn.on_client(
                    Client::Udp { remote: from, local: listen },
                    &data,
                    now_ms(),
                    &mut ports,
                    &mut rng,
                ),
                Some(In::Peer(relay, peer, data)) => turn.on_peer(relay, peer, &data, now_ms()),
                Some(In::TlsOpen(remote, w)) => {
                    conns.insert(remote, w);
                    Vec::new()
                }
                Some(In::Tls(remote, data)) => match tls_local {
                    Some(local) => turn.on_client(
                        Client::Tls { remote, local },
                        &data,
                        now_ms(),
                        &mut ports,
                        &mut rng,
                    ),
                    None => Vec::new(),
                },
                Some(In::TlsClosed(remote)) => {
                    conns.remove(&remote);
                    match tls_local {
                        Some(local) => turn.on_closed(Client::Tls { remote, local }, &mut ports),
                        None => Vec::new(),
                    }
                }
                None => return Err("relay: queue closed".into()),
            },
            Some((revoked, restored)) = revocations.recv() => {
                turn.revoke(&revoked, &restored, now_ms(), &mut ports)
            }
            _ = tick.tick() => {
                let outs = turn.tick(now_ms(), &mut ports);
                if let Ok(mut s) = status.lock() {
                    let st = turn.stats();
                    s.relay_allocations = turn.allocations() as u64;
                    s.relay_refused = st.refused;
                    s.relay_peers_denied = st.peers_denied;
                    s.relay_dropped = st.dropped.saturating_add(st.over_bandwidth);
                }
                outs
            }
        };
        for o in outs {
            match o {
                // UDP sends do not wait: a full socket buffer drops the packet.
                Out::ToClient(Client::Udp { remote, .. }, b) => {
                    let _ = sock.try_send_to(&b, remote);
                }
                Out::ToClient(Client::Tls { remote, .. }, b) => {
                    if let Some(w) = conns.get(&remote) {
                        let _ = w.try_send(b);
                    }
                }
                Out::ToPeer { relay, peer, data } => {
                    if let Some((s, _)) = ports.sockets.get(&relay) {
                        let _ = s.try_send_to(&data, peer);
                    }
                }
                Out::Audit(e) => log(&e),
            }
        }
    }
}

/// One test client of the self-check: the CommSCraft client's TURN state machine on a socket.
struct Probe {
    sock: UdpSocket,
    turn: commscraft_turn::Client,
    server: SocketAddr,
    relay: Option<SocketAddr>,
    got: Vec<commscraft_turn::Event>,
}

impl Probe {
    async fn new(
        keys: &commscraft_core_relay::token::Keys,
        server: SocketAddr,
        who: &str,
    ) -> Result<Self, String> {
        let expires = now_ms() / 1000 + 600;
        let t = keys.issue(who, expires).ok_or("relay check: no token")?;
        let creds = commscraft_turn::Credentials {
            username: t.username.into_bytes(),
            password: zeroize::Zeroizing::new(t.password.as_bytes().to_vec()),
        };
        let turn = commscraft_turn::Client::new(
            creds,
            commscraft_turn::Transport::Udp,
            commscraft_turn::Stream::Audio,
            Box::new(|b: &mut [u8]| {
                if getrandom::fill(b).is_err() {
                    b.fill(0);
                }
            }),
        );
        // Any local address: the announced one may not be on this host (NodePort, NAT).
        let sock = UdpSocket::bind(SocketAddr::new(
            IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            0,
        ))
        .await
        .map_err(|e| format!("relay check: bind: {e}"))?;
        Ok(Self {
            sock,
            turn,
            server,
            relay: None,
            got: Vec::new(),
        })
    }

    async fn send(&self, wire: Option<Vec<u8>>) -> Result<(), String> {
        let w = wire.ok_or("relay check: the client made no message")?;
        self.sock
            .send_to(&w, self.server)
            .await
            .map(|_| ())
            .map_err(|e| format!("relay check: send: {e}"))
    }

    /// Reads for up to `ms`, feeding the client; stops early when `done` holds for an event.
    async fn pump(
        &mut self,
        ms: u64,
        done: impl Fn(&commscraft_turn::Event) -> bool,
    ) -> Result<bool, String> {
        let start = std::time::Instant::now();
        let mut buf = vec![0u8; MAX_DATAGRAM];
        loop {
            let left = Duration::from_millis(ms).saturating_sub(start.elapsed());
            if left.is_zero() {
                return Ok(false);
            }
            let tick = left.min(Duration::from_millis(100));
            let got = tokio::time::timeout(tick, self.sock.recv_from(&mut buf)).await;
            let t = start.elapsed().as_millis() as u64 + 1_000_000;
            let (wires, events) = match got {
                Ok(Ok((n, from))) if from == self.server => {
                    self.turn.on_packet(buf.get(..n).unwrap_or_default(), t)
                }
                Ok(Ok(_)) => continue,
                Ok(Err(e)) => return Err(format!("relay check: receive: {e}")),
                Err(_) => self.turn.on_tick(t),
            };
            for w in wires {
                self.send(Some(w)).await?;
            }
            let mut hit = false;
            for e in events {
                if let commscraft_turn::Event::Allocated { relayed, .. } = &e {
                    self.relay = Some(*relayed);
                }
                if let commscraft_turn::Event::Failed(code) = &e {
                    return Err(format!("relay check: allocation failed ({code})"));
                }
                hit |= done(&e);
                self.got.push(e);
            }
            if hit {
                return Ok(true);
            }
        }
    }
}

/// `--check-relay`: two allocations on this node's relay with tokens of its own secret, data
/// both ways as Send/Data Indication and as raw data after Set Active Destination, then
/// teardown (IEC 62443-3-3 SR 3.3: verification of the security functions; SRV-SR-25).
pub async fn check(r: &crate::config::Relay) -> Result<String, String> {
    use commscraft_turn::Event as E;
    r.check()?;
    let keys = r.keys()?;
    let server = SocketAddr::new(r.ip(), r.udp_port);
    let mut a = Probe::new(&keys, server, "sip:relay-check-a@invalid").await?;
    let mut b = Probe::new(&keys, server, "sip:relay-check-b@invalid").await?;
    for p in [&mut a, &mut b] {
        let w = p.turn.start(1_000_000);
        p.send(w).await?;
        if !p.pump(5000, |e| matches!(e, E::Allocated { .. })).await? {
            return Err(format!("relay check: no allocation from {server}"));
        }
    }
    let (ra, rb) = (
        a.relay.ok_or("relay check: no relay a")?,
        b.relay.ok_or("relay check: no relay b")?,
    );
    // Permissions: each sends to the other's relay first; then data must arrive as Data
    // Indication.
    let w = b.turn.send(ra, b"open");
    b.send(w).await?;
    let w = a.turn.send(rb, b"hello b");
    a.send(w).await?;
    let to_b = b
        .pump(
            2000,
            |e| matches!(e, E::Data { from: Some(f), data } if *f == ra && data == b"hello b"),
        )
        .await?;
    let w = b.turn.send(ra, b"hello a");
    b.send(w).await?;
    let to_a = a
        .pump(
            2000,
            |e| matches!(e, E::Data { from: Some(f), data } if *f == rb && data == b"hello a"),
        )
        .await?;
    if !(to_b && to_a) {
        return Err(format!(
            "relay check: Data Indication a→b {to_b}, b→a {to_a}"
        ));
    }
    // Active destinations, then raw packets a → b → a.
    let w = a.turn.set_active(rb, 1_000_000);
    a.send(w).await?;
    let w = b.turn.set_active(ra, 1_000_000);
    b.send(w).await?;
    let ok_a = a
        .pump(3000, |e| matches!(e, E::ActiveDestination(_)))
        .await?;
    let ok_b = b
        .pump(3000, |e| matches!(e, E::ActiveDestination(_)))
        .await?;
    if !(ok_a && ok_b) {
        return Err("relay check: Set Active Destination failed".into());
    }
    let (mut echoed, mut rtt) = (0u32, Duration::ZERO);
    const N: u32 = 50;
    for i in 0..N {
        let payload = format!("raw {i}").into_bytes();
        let sent = std::time::Instant::now();
        a.send(a.turn.send_raw(&payload)).await?;
        let p2 = payload.clone();
        if b.pump(500, |e| matches!(e, E::Data { data, .. } if *data == p2))
            .await?
        {
            b.send(b.turn.send_raw(&payload)).await?;
            let p3 = payload.clone();
            if a.pump(500, |e| matches!(e, E::Data { data, .. } if *data == p3))
                .await?
            {
                echoed += 1;
                rtt += sent.elapsed();
            }
        }
    }
    for p in [&mut a, &mut b] {
        let w = p.turn.close(2_000_000);
        p.send(w).await?;
        let _ = p.pump(1000, |_| false).await;
    }
    if echoed < N * 9 / 10 {
        return Err(format!(
            "relay check: only {echoed}/{N} raw packets came back"
        ));
    }
    let avg = rtt.as_micros() / u128::from(echoed.max(1));
    Ok(format!(
        "relay ok: allocations {ra} and {rb} at {server}, Data Indication both ways, active destinations, {echoed}/{N} raw packets echoed, round trip {}.{:03} ms",
        avg / 1000,
        avg % 1000
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, ServerName};

    const CA: &[u8] = include_bytes!("testdata/test-ca.pem");

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    async fn read_msg<R: AsyncReadExt + Unpin>(r: &mut R) -> Option<Vec<u8>> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 2048];
        loop {
            if let commscraft_core_relay::turn::Frame::Len(n) =
                commscraft_core_relay::turn::frame_len(&buf)
            {
                return Some(buf[..n].to_vec());
            }
            let n = tokio::time::timeout(Duration::from_secs(5), r.read(&mut chunk))
                .await
                .ok()?
                .ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    }

    /// SRV-SR-33: RFC 8656 over TLS on the relay (§3.1): the CommSCraft client's allocation
    /// completes over the stream with the relay's certificate verified; a stream that is no
    /// TURN ends the connection.
    #[tokio::test(flavor = "current_thread")]
    async fn rfc_8656_over_tls_end_to_end() {
        over_tls(false).await;
    }

    /// The same over the edge's port: the edge completes TLS, reads the first bytes and hands
    /// the connection over (as `edge::external_connection` does for a STUN start).
    #[tokio::test(flavor = "current_thread")]
    async fn rfc_8656_over_tls_handed_over_by_the_edge() {
        over_tls(true).await;
    }

    async fn over_tls(edge: bool) {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/testdata");
        let config =
            crate::tls::server_config(&dir.join("test-cert.pem"), &dir.join("test-key.pem"))
                .unwrap();
        let secret = [7u8; 32];
        let turn = Turn::new(
            commscraft_core_relay::turn::Config::default(),
            commscraft_core_relay::token::Keys::new(&[&secret]).unwrap(),
            [1u8; 32],
        );
        let (udp, tcp) = (free_port(), free_port());
        let base = free_port().clamp(20_000, 60_000);
        let at = At {
            bind: "127.0.0.1".parse().unwrap(),
            turn_bind: "127.0.0.1".parse().unwrap(),
            announce: "127.0.0.1".parse().unwrap(),
            announce6: None,
            udp_port: udp,
            ports: (base + 200, base + 299),
            tls: Some(Tls {
                port: tcp,
                idle: Duration::from_secs(60),
                from: if edge {
                    let (htx, hrx) = mpsc::channel(HANDOFF_QUEUE);
                    let listener = TcpListener::bind(("127.0.0.1", tcp)).await.unwrap();
                    let acceptor = tokio_rustls::TlsAcceptor::from(config);
                    tokio::spawn(async move {
                        loop {
                            let (tcp, remote) = listener.accept().await.unwrap();
                            let mut stream = acceptor.accept(tcp).await.unwrap();
                            let mut first = vec![0u8; 4096];
                            let n = stream.read(&mut first).await.unwrap();
                            first.truncate(n);
                            let stream = Prefixed {
                                first,
                                inner: stream,
                            };
                            let held = Box::new(());
                            let h = Handoff {
                                stream,
                                remote,
                                held,
                            };
                            htx.send(h).await.unwrap();
                        }
                    });
                    TlsFrom::Edge(hrx)
                } else {
                    TlsFrom::Listen(config)
                },
            }),
        };
        let status = Arc::new(Mutex::new(Status::default()));
        let (_revoke, revocations) = mpsc::channel(1);
        tokio::spawn(run(turn, at, status, revocations));
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(CA).unwrap())
            .unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(crate::tls::provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let connect = || async {
            let s = TcpStream::connect(("127.0.0.1", tcp)).await.unwrap();
            tokio_rustls::TlsConnector::from(client_cfg.clone())
                .connect(ServerName::try_from("localhost").unwrap(), s)
                .await
                .unwrap()
        };

        // The allocation over the stream: challenge, authenticated Allocate, relayed address.
        let mut stream = connect().await;
        let keys = commscraft_core_relay::token::Keys::new(&[&secret]).unwrap();
        let t = keys.issue("tls-test", now_ms() / 1000 + 600).unwrap();
        let mut c = commscraft_turn::rfc8656::Client::new(
            commscraft_turn::Credentials {
                username: t.username.into_bytes(),
                password: zeroize::Zeroizing::new(t.password.as_bytes().to_vec()),
            },
            Box::new(|b: &mut [u8]| getrandom::fill(b).unwrap()),
        );
        let mut wire = c.start(now_ms());
        let mut relayed = None;
        for _ in 0..4 {
            let Some(w) = wire.take() else { break };
            stream.write_all(&w).await.unwrap();
            let msg = read_msg(&mut stream).await.expect("an answer");
            let (ws, events) = c.on_packet(&msg, now_ms());
            wire = ws.into_iter().next();
            for e in events {
                if let commscraft_turn::Event::Allocated { relayed: r, .. } = e {
                    relayed = Some(r);
                }
            }
        }
        let relayed = relayed.expect("allocated over TLS");
        assert_eq!(relayed.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());

        // Not TURN: the relay closes the connection.
        let mut bad = connect().await;
        bad.write_all(&[0x80, 0, 0, 4, 1, 2, 3, 4]).await.unwrap();
        assert!(read_msg(&mut bad).await.is_none());
    }
}
