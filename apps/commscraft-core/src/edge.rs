//! The edge role for a DMZ and the front end's link to it (SRV-SR-30).
//!
//! The edge takes SIP over secure WebSocket from outside and carries each client connection to a
//! front end over a tunnel (`commscraft_core_edge` frames over TLS) that the **front end** opens:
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
//! - Sign-in with access tokens (SRV-SR-31): the edge hands the credentials of each WebSocket
//!   handshake to the front end, which checks them (for the edge's URL) and answers before the
//!   edge completes the handshake – the edge never vouches for a user and holds no key set. The
//!   front end names its identity provider to the edge for the edge's `/.well-known/commscraft`;
//!   the connection ends with the token, on both sides.
//! - Liveness: the front end pings every 15 s; either side drops a tunnel silent for 45 s, which
//!   closes its client connections (clients reconnect through another tunnel).

use crate::audit;
use crate::config::{Config, EdgeLink};
use crate::server::{ToConn, ToCore, CONNECTION_TIMER, HANDSHAKE_TIMEOUT, IDLE_TIMER, QUEUE};
use commscraft_core_auth::ConnId;
use commscraft_core_edge::{
    encode, AuthError, Decoder, Frame, Idp, WebReply, WebRequest, MAX_HEADERS, MAX_TEXT, MAX_VALUE,
    MAX_VALUES, VERSION,
};
use commscraft_core_frontend::lockout::Source;
use commscraft_core_web::admin::Status;
use commscraft_sip_msg::Limits;
use futures_util::{SinkExt, StreamExt};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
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
/// Revoke frames waiting for the relay (a whole list of 200 000 addresses takes about 200).
const REVOCATION_QUEUE: usize = 1024;
/// Data frames of a web answer in flight (SRV-SR-60): the front end sends more only for the
/// edge's Credit, so an answer never buffers more than this on the edge.
const WEB_WINDOW: u32 = 16;
/// The octets of one Data frame of a web answer.
const WEB_CHUNK: usize = 16 * 1024;
/// How long a web answer, or its next chunk, may take.
const WEB_TIMEOUT: Duration = Duration::from_secs(30);
/// Web requests a front end serves for one tunnel at once.
const MAX_WEB: usize = 64;
/// Request headers the edge carries in, and answer headers it passes out.
const WEB_IN: [&str; 4] = ["authorization", "dpop", "content-type", "soapaction"];
const WEB_OUT: [&str; 4] = ["content-type", "cache-control", "www-authenticate", "allow"];
/// Connections a front end holds between Open and Auth at most.
const MAX_OPENING: usize = 4096;

// ---------------------------------------------------------------------------------------------
// Edge

/// One tunnel from a front end, as the edge sees it.
struct Tunnel {
    out: mpsc::Sender<Frame>,
    clients: Mutex<HashMap<u64, mpsc::Sender<Vec<u8>>>>,
    /// Handshakes waiting for the front end's answer to their credentials.
    pending: Mutex<HashMap<u64, oneshot::Sender<Verdict>>>,
    /// Web requests waiting for the head of the front end's answer (SRV-SR-60).
    replies: Mutex<HashMap<u64, oneshot::Sender<WebReply>>>,
}

/// The front end's answer to the credentials of a handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Take it; the token's end (0: no token).
    Accept(u64),
    Refuse(Option<AuthError>),
    /// The front end does not take it (closed it, went away or did not answer in time).
    Gone,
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

/// A listener on `addr`; on the unspecified IPv6 address (`[::]`) for IPv4 and IPv6 alike,
/// with `IPV6_V6ONLY` off explicitly – not the system's default (`bindv6only`, other systems).
fn listen_both(addr: SocketAddr) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        s.set_only_v6(false)?;
    }
    // As tokio's own bind on Unix: a restart need not wait for TIME_WAIT.
    #[cfg(unix)]
    s.set_reuse_address(true)?;
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    s.listen(1024)?;
    TcpListener::from_std(s.into())
}

/// Client connections per source: an IPv4 address, or an IPv6 /64 – a client has the whole
/// prefix to choose addresses from, so counting addresses would not bound it (the same rule as
/// the front end's admission).
#[derive(Default)]
struct Sources(Mutex<HashMap<Source, usize>>);

/// Holds one connection of a source; frees it when dropped.
struct SourceSlot(Arc<Sources>, Source);

impl Sources {
    fn take(self: &Arc<Self>, ip: IpAddr, max: usize) -> Option<SourceSlot> {
        let ip = Source::from(ip);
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

/// The node's status (`/v1/status`, `/metrics`).
pub type StatusRef = Arc<Mutex<Status>>;

fn note(s: &StatusRef, f: impl FnOnce(&mut Status)) {
    if let Ok(mut s) = s.lock() {
        f(&mut s);
    }
}

fn refused(s: &StatusRef, why: &str) {
    audit::warn(why);
    note(s, |s| {
        s.counters.edge_refused = s.counters.edge_refused.saturating_add(1)
    });
}

/// What the edge's external listener serves besides SIP over WebSocket – all of it computed
/// from the request alone, so the DMZ needs nothing from inside for it.
struct Site {
    /// WebSocket request path.
    path: String,
    /// The URL `/.well-known/commscraft` names (SRV-SR-28).
    websocket_url: String,
    /// The Join Manager of meeting links (SRV-SR-23), with this edge as web host.
    meet: commscraft_core_web::meet::Config,
    /// The identity provider the front ends name (SRV-SR-31), for `/.well-known/commscraft`.
    idp: RwLock<Option<commscraft_core_web::wellknown::Oidc>>,
    /// The Core keys the front ends announced (SRV-SR-53).
    core_keys: RwLock<Vec<[u8; 48]>>,
    /// `[media] dtls_srtp`, for `/.well-known/commscraft` (SRV-SR-32).
    dtls_srtp: bool,
    /// `[media] srtp_gcm` (SRV-SR-50).
    srtp_gcm: bool,
    /// `[media] turn_rfc8656` (SRV-SR-33).
    turn_rfc8656: bool,
    /// `[media] sfu` (SRV-SR-49).
    sfu: bool,
}

/// Runs the edge: the external listener (SIP over secure WebSocket, `/.well-known/commscraft`,
/// meeting links) and the tunnel listener.
/// `turn`: where TURN over TLS on this port goes (the relay on this node), if anywhere.
pub async fn run(
    cfg: Arc<Config>,
    status: StatusRef,
    turn: Option<mpsc::Sender<crate::relay::Handoff>>,
    revocations: Option<mpsc::Sender<crate::directory::Revocation>>,
) -> Result<(), String> {
    // SRV-SR-59: a queue of its own in front of the relay's, so a tunnel never waits for it.
    let revocations = revocations.map(|relay| {
        let (tx, mut rx) = mpsc::channel::<crate::directory::Revocation>(REVOCATION_QUEUE);
        tokio::spawn(async move {
            while let Some(r) = rx.recv().await {
                if relay.send(r).await.is_err() {
                    audit::warn("edge: the relay is gone; revocations not delivered");
                    return;
                }
            }
        });
        tx
    });
    let e = cfg.edge.as_ref().ok_or("no [edge]")?;
    let cert = e.certificate.as_ref().unwrap_or(&cfg.server.certificate);
    let key = e.private_key.as_ref().unwrap_or(&cfg.server.private_key);
    let mut external = crate::tls::https_config(cert, key, None)?;
    if turn.is_some() {
        // RFC 7443 §2: TURN clients may name "stun.turn" in ALPN; HTTP stays the first choice.
        let mut c = (*external).clone();
        c.alpn_protocols.push(b"stun.turn".to_vec());
        external = Arc::new(c);
    }
    let external = TlsAcceptor::from(external);
    let tcert = e
        .tunnel_certificate
        .as_ref()
        .unwrap_or(&cfg.server.certificate);
    let tkey = e
        .tunnel_private_key
        .as_ref()
        .unwrap_or(&cfg.server.private_key);
    let inside = TlsAcceptor::from(crate::tls::https_config(tcert, tkey, Some(&e.tunnel_ca))?);
    let base = if e.listen.port() == 443 {
        format!("https://{}", cfg.server.fqdn)
    } else {
        format!("https://{}:{}", cfg.server.fqdn, e.listen.port())
    };
    let site = Arc::new(Site {
        path: e.path.clone(),
        websocket_url: cfg.edge_url()?,
        meet: commscraft_core_web::meet::Config {
            base,
            domains: cfg.domains(),
        },
        idp: RwLock::new(None),
        core_keys: RwLock::new(Vec::new()),
        dtls_srtp: cfg.media.dtls_srtp,
        srtp_gcm: cfg.media.srtp_gcm,
        turn_rfc8656: cfg.media.turn_rfc8656,
        sfu: cfg.media.sfu,
    });
    let clients = listen_both(e.listen).map_err(|x| format!("{}: {x}", e.listen))?;
    let tunnels_at = TcpListener::bind(e.tunnel_listen)
        .await
        .map_err(|x| format!("{}: {x}", e.tunnel_listen))?;
    audit::info(&format!(
        "edge: SIP over secure WebSocket on {} (path {}, announced as {}), tunnels from the front ends on {}",
        e.listen, e.path, site.websocket_url, e.tunnel_listen
    ));
    let tunnels = Arc::new(Tunnels::default());
    let sources = Arc::new(Sources::default());
    let slots = Arc::new(Semaphore::new(cfg.limits.max_connections));
    let max_per_source = e.max_per_source;
    let ids = Arc::new(AtomicU64::new(1));
    loop {
        tokio::select! {
            r = tunnels_at.accept() => {
                let Ok((tcp, peer)) = r else { continue };
                let (inside, tunnels, site, status, revocations) = (
                    inside.clone(),
                    tunnels.clone(),
                    site.clone(),
                    status.clone(),
                    revocations.clone(),
                );
                tokio::spawn(async move {
                    tunnel(tcp, peer, inside, tunnels, site, status, revocations).await
                });
            }
            r = clients.accept() => {
                let Ok((tcp, peer)) = r else { continue };
                // On `[::]` IPv4 clients come as `::ffff:a.b.c.d`: as what they are, for the
                // limits, the blocked list, the logs and the relay.
                let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
                let Some(slot) = sources.take(peer.ip(), max_per_source) else {
                    refused(&status, &format!("edge: {} has {max_per_source} connections; refused", peer.ip()));
                    continue;
                };
                let Ok(permit) = slots.clone().try_acquire_owned() else {
                    refused(&status, "edge: connection limit reached; connection refused");
                    continue;
                };
                let held = Arc::new((slot, permit));
                let (external, site, tunnels, ids, status, turn) = (
                    external.clone(),
                    site.clone(),
                    tunnels.clone(),
                    ids.clone(),
                    status.clone(),
                    turn.clone(),
                );
                tokio::spawn(async move {
                    external_connection(peer, tcp, external, site, tunnels, ids, status, held, turn)
                        .await;
                });
            }
        }
    }
}

/// How long one external HTTP connection may take before it is upgraded or closed.
const HTTP_CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
/// How long an external HTTP connection may take at most, a carried web answer included (its
/// chunks each within [`WEB_TIMEOUT`]); one request per connection.
const WEB_CONNECTION_MAX: Duration = Duration::from_secs(3600);

/// One external connection: TLS, then HTTP/1.1 – a WebSocket upgrade for SIP (RFC 6455 §4.2,
/// RFC 7118 §4.1) or a request for `/.well-known/commscraft` or a meeting link.
#[allow(clippy::too_many_arguments)]
async fn external_connection(
    peer: SocketAddr,
    tcp: TcpStream,
    tls: TlsAcceptor,
    site: Arc<Site>,
    tunnels: Arc<Tunnels>,
    ids: Arc<AtomicU64>,
    status: StatusRef,
    held: Arc<(SourceSlot, OwnedSemaphorePermit)>,
    turn: Option<mpsc::Sender<crate::relay::Handoff>>,
) {
    let _ = tcp.set_nodelay(true);
    let stream = match tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.accept(tcp)).await {
        Ok(Ok(s)) => s,
        failed => {
            let why = match failed {
                Ok(Err(e)) => e.to_string(),
                _ => "timed out".to_string(),
            };
            audit::warn(&format!("edge: TLS with {peer} failed: {why}"));
            note(&status, |s| {
                s.counters.edge_malformed = s.counters.edge_malformed.saturating_add(1)
            });
            return;
        }
    };
    // The first bytes tell TURN from HTTP: a STUN message starts with two zero bits (RFC 8489
    // §5), an HTTP request with a method name (RFC 9112 §3). Without a relay here, all is HTTP
    // and nothing is read ahead.
    let mut stream = crate::relay::Prefixed {
        first: Vec::new(),
        inner: stream,
    };
    if let Some(turn) = turn {
        let named_turn = stream.inner.get_ref().1.alpn_protocol() == Some(b"stun.turn");
        let mut first = vec![0u8; 512];
        let n = match tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.inner.read(&mut first)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => return,
        };
        first.truncate(n);
        stream.first = first;
        if named_turn || is_stun(&stream.first) {
            let h = crate::relay::Handoff {
                stream,
                remote: peer,
                held: Box::new(held),
            };
            if turn.try_send(h).is_err() {
                refused(
                    &status,
                    &format!("edge: relay busy; TURN over TLS from {peer} refused"),
                );
            }
            return;
        }
    }
    let svc = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
        let (site, tunnels, ids, status, held) = (
            site.clone(),
            tunnels.clone(),
            ids.clone(),
            status.clone(),
            held.clone(),
        );
        async move {
            let wants_upgrade = req
                .headers()
                .get("upgrade")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v.split(',')
                        .any(|t| t.trim().eq_ignore_ascii_case("websocket"))
                });
            if !wants_upgrade {
                let read =
                    tokio::time::timeout(HTTP_CONNECTION_TIMEOUT, crate::web::read(req)).await;
                let Ok(read) = read else {
                    return Ok(boxed(empty(408)));
                };
                let r = match read {
                    // SRV-SR-60: the address book services, carried to a front end.
                    Some(r)
                        if commscraft_core_web::abs::is_service(&r)
                            || commscraft_core_web::dlx::is_service(&r) =>
                    {
                        let a = web(r, peer, &site, &tunnels, &ids).await;
                        note(&status, |s| {
                            let c = if a.carried {
                                &mut s.counters.edge_web
                            } else {
                                &mut s.counters.edge_web_refused
                            };
                            *c = c.saturating_add(1);
                        });
                        return Ok(a.response);
                    }
                    Some(r) if commscraft_core_web::wellknown::is_service(&r) => {
                        let idp = site.idp.read().ok().and_then(|i| i.clone());
                        commscraft_core_web::wellknown::handle_external(
                            &r,
                            Some(&site.websocket_url),
                            idp.as_ref(),
                            commscraft_core_web::wellknown::Media {
                                dtls_srtp: site.dtls_srtp,
                                srtp_gcm: site.srtp_gcm,
                                turn_rfc8656: site.turn_rfc8656,
                                sfu: site.sfu,
                            },
                            &site.core_keys.read().map(|k| k.clone()).unwrap_or_default(),
                        )
                    }
                    Some(r) if commscraft_core_web::meet::is_service(&r) => {
                        commscraft_core_web::meet::handle(&r, &site.meet)
                    }
                    Some(_) => commscraft_core_web::Response::error(404, "not found"),
                    None => commscraft_core_web::Response::new(413, "text/plain", Vec::new()),
                };
                return Ok::<_, std::convert::Infallible>(boxed(crate::web::to_hyper(r)));
            }
            let head = Upgrade::from_request(&req);
            let accept = match check_upgrade(&head, &site.path) {
                Ok(a) => a,
                Err(code) => {
                    audit::warn(&format!(
                        "edge: WebSocket handshake from {peer} refused ({code})"
                    ));
                    note(&status, |s| {
                        s.counters.edge_malformed = s.counters.edge_malformed.saturating_add(1)
                    });
                    return Ok(boxed(empty(code)));
                }
            };
            // Only with a front end to carry it: else refuse at once.
            let Some(t) = tunnels.pick() else {
                refused(
                    &status,
                    &format!("edge: no front end connected; {peer} refused"),
                );
                return Ok(boxed(empty(503)));
            };
            // Credentials beyond what the tunnel carries: refused as the front end would refuse
            // them (SRV-SR-31), or not looked at where no identity provider is named.
            let credentials = match Credentials::from_request(&req) {
                Ok(c) => c,
                Err(e) if site.idp.read().is_ok_and(|i| i.is_some()) => {
                    refused(
                        &status,
                        &format!("edge: WebSocket handshake from {peer}: credential headers out of bounds ({})", e.as_str()),
                    );
                    return Ok(boxed(unauthorized(Some(e))));
                }
                Err(_) => Credentials::default(),
            };
            let id = ids.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = mpsc::channel::<Vec<u8>>(CLIENT_QUEUE);
            // The front end decides on the credentials before the handshake completes.
            let until = match open(&t, id, peer, credentials, tx).await {
                Verdict::Accept(until) => until,
                Verdict::Refuse(error) => {
                    refused(
                        &status,
                        &format!(
                            "edge: WebSocket handshake from {peer}: token refused by the front end"
                        ),
                    );
                    return Ok(boxed(unauthorized(error)));
                }
                Verdict::Gone => {
                    refused(
                        &status,
                        &format!("edge: the front end did not take {peer}; refused"),
                    );
                    return Ok(boxed(empty(503)));
                }
            };
            let upgraded = hyper::upgrade::on(&mut req);
            tokio::spawn(async move {
                let Ok(io) = upgraded.await else {
                    forget(&t, id);
                    return;
                };
                let limits = Limits::default();
                let ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
                    hyper_util::rt::TokioIo::new(io),
                    tokio_tungstenite::tungstenite::protocol::Role::Server,
                    Some(crate::ws::config(&limits)),
                )
                .await;
                carry(id, peer, ws, rx, t, (until != 0).then_some(until), &status).await;
                drop(held);
            });
            let mut r = hyper::Response::new(http_body_util::Full::new(hyper::body::Bytes::new()));
            *r.status_mut() = hyper::StatusCode::SWITCHING_PROTOCOLS;
            let h = r.headers_mut();
            h.insert(
                "upgrade",
                hyper::header::HeaderValue::from_static("websocket"),
            );
            h.insert(
                "connection",
                hyper::header::HeaderValue::from_static("Upgrade"),
            );
            h.insert(
                "sec-websocket-protocol",
                hyper::header::HeaderValue::from_static(crate::ws::SUBPROTOCOL),
            );
            if let Ok(v) = hyper::header::HeaderValue::from_str(&accept) {
                h.insert("sec-websocket-accept", v);
            }
            Ok(boxed(r))
        }
    });
    let serve = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(HANDSHAKE_TIMEOUT)
        .keep_alive(false)
        .max_buf_size(64 * 1024)
        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
        .with_upgrades();
    // Headers within the handshake timeout, a body within 30 s; an address book answer may
    // then take longer (SRV-SR-60), each of its chunks within 30 s.
    let _ = tokio::time::timeout(WEB_CONNECTION_MAX, serve).await;
}

/// A STUN message's first byte: the two most significant bits zero (RFC 8489 §5).
fn is_stun(first: &[u8]) -> bool {
    first.first().is_some_and(|b| b & 0xC0 == 0)
}

/// The body of an answer to a client outside: whole, or a web answer as it comes.
type Body =
    http_body_util::combinators::UnsyncBoxBody<hyper::body::Bytes, std::convert::Infallible>;

fn boxed(r: hyper::Response<http_body_util::Full<hyper::body::Bytes>>) -> hyper::Response<Body> {
    use http_body_util::BodyExt;
    r.map(|b| b.boxed_unsync())
}

/// SRV-SR-60: a request for the address book services, carried to a front end and answered
/// from there. Only with a DPoP-bound access token (no Kerberos or NTLM from outside), only
/// the headers [`WEB_IN`] go in and [`WEB_OUT`] come out; the front end checks the token. The
/// answer flows with the edge's credit, so neither side buffers it without bound.
async fn web(
    r: commscraft_core_web::Request,
    peer: SocketAddr,
    site: &Site,
    tunnels: &Tunnels,
    ids: &AtomicU64,
) -> WebAnswer {
    // Without an identity provider there is no way to sign in from outside.
    if site.idp.read().map_or(true, |i| i.is_none()) {
        return WebAnswer::refused(boxed(empty(404)));
    }
    // The two services take GET (files) and POST (group expansion); anything else would not
    // fit the tunnel's method rule either.
    if r.method != "GET" && r.method != "POST" {
        return WebAnswer::refused(boxed(empty(405)));
    }
    if !crate::web::names_dpop(&r) || r.header("dpop").is_none() {
        return WebAnswer::refused(boxed(unauthorized(None)));
    }
    let headers: Vec<(String, String)> = r
        .headers
        .iter()
        .filter(|(n, _)| WEB_IN.contains(&n.as_str()))
        .map(|(n, v)| (n.clone(), v.trim().to_string()))
        .collect();
    if headers.len() > MAX_HEADERS || !headers.iter().all(|(_, v)| token_value(v)) {
        return WebAnswer::refused(boxed(empty(400)));
    }
    let part_ok = |t: &str| t.len() <= MAX_TEXT && t.bytes().all(|b| b.is_ascii_graphic());
    if !part_ok(&r.path) || !part_ok(&r.query) {
        return WebAnswer::refused(boxed(empty(414)));
    }
    let request = WebRequest {
        peer,
        method: r.method,
        path: r.path,
        query: r.query,
        headers,
        body: r.body,
    };
    if !request.fits() {
        return WebAnswer::refused(boxed(empty(413)));
    }
    let id = ids.fetch_add(1, Ordering::Relaxed);
    let frame = Frame::Request { conn: id, request };
    let Some(t) = tunnels.pick() else {
        audit::warn(&format!(
            "edge: no front end connected; web request from {peer} refused"
        ));
        return WebAnswer::refused(boxed(empty(503)));
    };
    let (rtx, rrx) = oneshot::channel();
    let (dtx, drx) = mpsc::channel::<Vec<u8>>(WEB_WINDOW as usize);
    if let Ok(mut m) = t.replies.lock() {
        m.insert(id, rtx);
    }
    if let Ok(mut m) = t.clients.lock() {
        m.insert(id, dtx);
    }
    // From here on, dropping the answer forgets the request (and tells the front end).
    let mut answer = Answer {
        rx: drx,
        t,
        id,
        left: None,
    };
    if answer.t.out.send(frame).await.is_err() {
        return WebAnswer::refused(boxed(empty(503)));
    }
    let reply = match tokio::time::timeout(WEB_TIMEOUT, rrx).await {
        Ok(Ok(r)) => r,
        _ => {
            audit::warn(&format!(
                "edge: the front end did not answer the web request from {peer}"
            ));
            return WebAnswer::refused(boxed(empty(504)));
        }
    };
    let mut b = crate::web::head(reply.status).header("content-length", reply.length);
    for (n, v) in reply
        .headers
        .iter()
        .filter(|(n, _)| WEB_OUT.contains(&n.as_str()))
    {
        b = b.header(n.as_str(), v.as_str());
    }
    answer.left = Some(reply.length);
    let body = if reply.length == 0 {
        drop(answer);
        Body::new(http_body_util::Empty::new())
    } else {
        let s = futures_util::stream::unfold(answer, |mut a| async move {
            let chunk = a.next().await?;
            Some((
                Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(
                    hyper::body::Bytes::from(chunk),
                )),
                a,
            ))
        });
        Body::new(http_body_util::StreamBody::new(s))
    };
    WebAnswer {
        response: b.body(body).unwrap_or_else(|_| boxed(empty(502))),
        carried: true,
    }
}

/// An answer to a web request, and whether it went to a front end (for the counters).
struct WebAnswer {
    response: hyper::Response<Body>,
    carried: bool,
}

impl WebAnswer {
    fn refused(response: hyper::Response<Body>) -> Self {
        Self {
            response,
            carried: false,
        }
    }
}

/// The rest of a web answer on its way from the front end.
struct Answer {
    rx: mpsc::Receiver<Vec<u8>>,
    t: Arc<Tunnel>,
    id: u64,
    /// Octets still to come; `None` before the answer's head.
    left: Option<u64>,
}

impl Answer {
    /// The next chunk, with credit for one more; `None` at the end (or when the front end
    /// stops or sends more than it announced).
    async fn next(&mut self) -> Option<Vec<u8>> {
        let left = self.left.filter(|l| *l > 0)?;
        let chunk = tokio::time::timeout(WEB_TIMEOUT, self.rx.recv())
            .await
            .ok()??;
        let n = u64::try_from(chunk.len()).ok()?;
        let left = left.checked_sub(n)?;
        self.left = Some(left);
        if left > 0 {
            let _ = self
                .t
                .out
                .send(Frame::Credit {
                    conn: self.id,
                    chunks: 1,
                })
                .await;
        }
        Some(chunk)
    }
}

impl Drop for Answer {
    fn drop(&mut self) {
        if let Ok(mut m) = self.t.replies.lock() {
            m.remove(&self.id);
        }
        // Not all of it came (the client went, or the front end stopped): tell the front end.
        if self.left != Some(0) {
            forget(&self.t, self.id);
        } else if let Ok(mut m) = self.t.clients.lock() {
            m.remove(&self.id);
        }
    }
}

fn empty(code: u16) -> hyper::Response<http_body_util::Full<hyper::body::Bytes>> {
    let mut r = hyper::Response::new(http_body_util::Full::new(hyper::body::Bytes::new()));
    *r.status_mut() = hyper::StatusCode::from_u16(code).unwrap_or(hyper::StatusCode::BAD_REQUEST);
    r
}

/// 401 with the DPoP challenge (RFC 9449 §7.1), not to be cached.
fn unauthorized(
    error: Option<AuthError>,
) -> hyper::Response<http_body_util::Full<hyper::body::Bytes>> {
    let mut r = empty(401);
    let h = r.headers_mut();
    if let Ok(v) =
        hyper::header::HeaderValue::from_str(&crate::oidc::challenge(error.map(AuthError::as_str)))
    {
        h.insert("www-authenticate", v);
    }
    h.insert(
        "cache-control",
        hyper::header::HeaderValue::from_static("no-store"),
    );
    r
}

/// A header value the tunnel carries: 1 … [`MAX_VALUE`] visible ASCII characters and spaces.
fn token_value(t: &str) -> bool {
    !t.is_empty() && t.len() <= MAX_VALUE && t.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
}

/// The handshake's `Authorization` and `DPoP` values, bounded as the tunnel carries them.
#[derive(Debug, Default, PartialEq, Eq)]
struct Credentials {
    authorization: Vec<String>,
    dpop: Vec<String>,
}

impl Credentials {
    /// The error the front end would refuse with for more or longer values than the tunnel
    /// carries, or characters no token has: too many `Authorization` values `invalid_request`,
    /// a bad one `invalid_token` (as a token above 8 KiB at the front end); any bad `DPoP`
    /// header `invalid_dpop_proof` (RFC 9449 §4.3 check 1, §7.1).
    fn from_request<B>(req: &hyper::Request<B>) -> Result<Self, AuthError> {
        let all = |n: &str, many: AuthError, bad: AuthError| -> Result<Vec<String>, AuthError> {
            let values = req.headers().get_all(n);
            if values.iter().count() > MAX_VALUES {
                return Err(many);
            }
            values
                .iter()
                .map(|v| {
                    let t = v.to_str().map_err(|_| bad)?.trim();
                    token_value(t).then(|| t.to_string()).ok_or(bad)
                })
                .collect()
        };
        Ok(Self {
            authorization: all(
                "authorization",
                AuthError::InvalidRequest,
                AuthError::InvalidToken,
            )?,
            dpop: all(
                "dpop",
                AuthError::InvalidDpopProof,
                AuthError::InvalidDpopProof,
            )?,
        })
    }
}

/// Announces a client connection to the front end with its credentials and waits for the
/// answer.
async fn open(
    t: &Arc<Tunnel>,
    id: u64,
    peer: SocketAddr,
    c: Credentials,
    tx: mpsc::Sender<Vec<u8>>,
) -> Verdict {
    let (vtx, vrx) = oneshot::channel();
    if let Ok(mut m) = t.pending.lock() {
        m.insert(id, vtx);
    }
    if let Ok(mut m) = t.clients.lock() {
        m.insert(id, tx);
    }
    let sent = t.out.send(Frame::Open { conn: id, peer }).await.is_ok()
        && t.out
            .send(Frame::Auth {
                conn: id,
                authorization: c.authorization,
                dpop: c.dpop,
            })
            .await
            .is_ok();
    let v = if sent {
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, vrx).await {
            Ok(Ok(v)) => v,
            _ => Verdict::Gone,
        }
    } else {
        Verdict::Gone
    };
    if !matches!(v, Verdict::Accept(_)) {
        forget(t, id);
    }
    v
}

/// Drops a client the edge will not carry, and tells the front end.
fn forget(t: &Arc<Tunnel>, id: u64) {
    if let Ok(mut m) = t.pending.lock() {
        m.remove(&id);
    }
    let known = t
        .clients
        .lock()
        .map(|mut m| m.remove(&id).is_some())
        .unwrap_or(false);
    if known {
        let _ = t.out.try_send(Frame::Close { conn: id });
    }
}

/// The parts of a WebSocket opening handshake that are checked.
#[derive(Debug, Default)]
struct Upgrade {
    method: String,
    path: String,
    connection: Vec<String>,
    version: Option<String>,
    key: Option<String>,
    protocols: Vec<String>,
}

impl Upgrade {
    fn from_request<B>(req: &hyper::Request<B>) -> Self {
        let all = |n: &str| -> Vec<String> {
            req.headers()
                .get_all(n)
                .iter()
                .filter_map(|v| v.to_str().ok().map(str::to_string))
                .collect()
        };
        let one = |n: &str| all(n).into_iter().next();
        Self {
            method: req.method().as_str().to_string(),
            path: req.uri().path().to_string(),
            connection: all("connection"),
            version: one("sec-websocket-version"),
            key: one("sec-websocket-key"),
            protocols: all("sec-websocket-protocol"),
        }
    }
}

/// RFC 6455 §4.2.1 (GET, `Connection: Upgrade`, version 13, a key of 16 octets in base64) and
/// RFC 7118 §4.1 (path, `sip` subprotocol): the `Sec-WebSocket-Accept` value (§4.2.2) or the
/// HTTP status to refuse with.
fn check_upgrade(u: &Upgrade, path: &str) -> Result<String, u16> {
    if u.method != "GET" {
        return Err(405);
    }
    let upgrade = u
        .connection
        .iter()
        .flat_map(|h| h.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
    if !upgrade || u.version.as_deref().map(str::trim) != Some("13") {
        return Err(400);
    }
    // 16 octets in base64: 22 characters and "==".
    let key = u.key.as_deref().map(str::trim).unwrap_or_default();
    let key_ok = key.len() == 24
        && key.ends_with("==")
        && key
            .bytes()
            .take(22)
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
    if !key_ok {
        return Err(400);
    }
    let offered: Vec<&str> = u.protocols.iter().map(String::as_str).collect();
    crate::ws::check_handshake(&u.path, &offered, path)?;
    Ok(tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes()))
}

/// One tunnel from a front end: TLS with its client certificate, the Hello, then frames.
async fn tunnel(
    tcp: TcpStream,
    peer: SocketAddr,
    tls: TlsAcceptor,
    tunnels: Arc<Tunnels>,
    site: Arc<Site>,
    status: StatusRef,
    revocations: Option<mpsc::Sender<crate::directory::Revocation>>,
) {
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
        pending: Mutex::new(HashMap::new()),
        replies: Mutex::new(HashMap::new()),
    });
    tokio::spawn(writer(wr, rx));
    // The URL the proofs of our clients name (the front end checks them for it).
    let _ = out
        .send(Frame::Site {
            url: site.websocket_url.clone(),
        })
        .await;
    tunnels.add(t.clone());
    note(&status, |s| {
        s.edge_tunnels = s.edge_tunnels.saturating_add(1)
    });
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
                // A handshake still waiting: dropping its sender answers it (refused).
                if let Ok(mut m) = t.pending.lock() {
                    m.remove(&conn);
                }
                if let Ok(mut m) = t.replies.lock() {
                    m.remove(&conn);
                }
            }
            Frame::Reply { conn, reply } => deliver(&t.replies, conn, reply),
            Frame::Accept { conn, until } => answer(&t, conn, Verdict::Accept(until)),
            Frame::Refuse { conn, error } => answer(&t, conn, Verdict::Refuse(error)),
            Frame::Announce { idp } => {
                let idp = idp.map(|i| commscraft_core_web::wellknown::Oidc {
                    issuer: i.issuer,
                    client_id: i.client_id,
                    scope: i.scope,
                });
                if let Ok(mut s) = site.idp.write() {
                    *s = idp;
                }
            }
            Frame::CoreKeys { fingerprints } => {
                if let Ok(mut s) = site.core_keys.write() {
                    *s = fingerprints;
                }
            }
            // SRV-SR-59: to the relay on this node, which then refuses the users' tokens. The
            // tunnel never waits for the relay: with the queue full it is closed, and the front
            // end sends the whole list again when it reconnects.
            Frame::Revoke { revoked, restored } => {
                audit::info(&format!(
                    "edge: front end {peer} revoked {} user(s), restored {}",
                    revoked.len(),
                    restored.len()
                ));
                if let Some(r) = &revocations {
                    if r.try_send((revoked, restored)).is_err() {
                        audit::warn(&format!(
                            "edge: revocations from {peer} back up; tunnel closed"
                        ));
                        break;
                    }
                }
            }
            Frame::Ping => {
                let _ = out.try_send(Frame::Pong);
            }
            Frame::Pong => {}
            Frame::Hello { .. }
            | Frame::Open { .. }
            | Frame::Site { .. }
            | Frame::Auth { .. }
            | Frame::Request { .. }
            | Frame::Credit { .. } => {
                audit::warn(&format!(
                    "edge: tunnel from {peer} sent a frame only the edge sends; closed"
                ));
                break;
            }
        }
    }
    tunnels.remove(&t);
    note(&status, |s| {
        s.edge_tunnels = s.edge_tunnels.saturating_sub(1)
    });
    // Dropping the senders closes the clients of this tunnel and refuses waiting handshakes.
    if let Ok(mut m) = t.clients.lock() {
        m.clear();
    }
    if let Ok(mut m) = t.pending.lock() {
        m.clear();
    }
    if let Ok(mut m) = t.replies.lock() {
        m.clear();
    }
    audit::info(&format!("edge: tunnel from front end {peer} down"));
}

/// Hands the front end's answer to the waiting handshake.
fn answer(t: &Tunnel, conn: u64, v: Verdict) {
    deliver(&t.pending, conn, v);
}

/// Hands a front end's answer to whoever waits for it on `conn`.
fn deliver<T>(waiting: &Mutex<HashMap<u64, oneshot::Sender<T>>>, conn: u64, v: T) {
    let w = waiting.lock().ok().and_then(|mut m| m.remove(&conn));
    if let Some(w) = w {
        let _ = w.send(v);
    }
}

/// One client on the edge after the handshake: SIP messages both ways through the tunnel, until
/// `until` (the token's end, Unix seconds) if it came with a token.
async fn carry<S>(
    id: u64,
    peer: SocketAddr,
    ws: tokio_tungstenite::WebSocketStream<S>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    t: Arc<Tunnel>,
    until: Option<u64>,
    status: &StatusRef,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let limits = Limits::default();
    let token_end = until.map(|u| {
        tokio::time::Instant::now() + Duration::from_secs(u.saturating_sub(crate::server::now()))
    });
    note(status, |s| {
        s.edge_clients = s.edge_clients.saturating_add(1)
    });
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
                    note(status, |s| s.counters.edge_malformed = s.counters.edge_malformed.saturating_add(1));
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
            _ = async {
                match token_end {
                    Some(e) => tokio::time::sleep_until(e).await,
                    None => std::future::pending().await,
                }
            } => {
                audit::info(&format!("edge: {peer}: access token expired; closing"));
                break;
            }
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
    note(status, |s| {
        s.edge_clients = s.edge_clients.saturating_sub(1)
    });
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
    pub status: StatusRef,
    /// Access tokens (SRV-SR-31): the verifier, shared with our own WebSocket listener.
    pub oidc: Option<Arc<crate::oidc::Verifier>>,
    /// The identity provider named to the edges' clients.
    pub idp: Option<Idp>,
    /// The Core keys of end-to-end meetings named to the edges' clients (SRV-SR-53).
    pub core_keys: Vec<[u8; 48]>,
    /// Revocations for the edges' relays (SRV-SR-59).
    pub revocations: Option<Arc<crate::directory::Recent>>,
    /// The address book services for the edges' clients (SRV-SR-60).
    pub web: Option<WebHandler>,
    /// `[edge_link] web_url`: the origin the provisioning names to clients outside, so the
    /// `htu` of their proofs; without, the edge's own (from its WebSocket URL).
    pub web_origin: Option<String>,
}

/// Answers a web request an edge carried in: the request, the edge's origin, the client.
pub type WebHandler = Arc<
    dyn Fn(
            commscraft_core_web::Request,
            String,
            SocketAddr,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = commscraft_core_web::Response> + Send>,
        > + Send
        + Sync,
>;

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
                note(&ctx.status, |s| {
                    s.edge_links_up = s.edge_links_up.saturating_add(1)
                });
                let why = link(stream, &ctx).await;
                note(&ctx.status, |s| {
                    s.edge_links_up = s.edge_links_up.saturating_sub(1)
                });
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

/// SRV-SR-43: a connection's claim of its proof in the pool's replay record, answered.
type Claimed = (
    u64,
    SocketAddr,
    OwnedSemaphorePermit,
    crate::oidc::Identity,
    Result<(), crate::oidc::Refusal>,
);

/// Hands a tunnelled connection to the core and tells the edge; `Err` if the core stopped.
#[allow(clippy::too_many_arguments)]
async fn admit(
    ctx: &LinkContext,
    e: u64,
    peer: SocketAddr,
    permit: OwnedSemaphorePermit,
    identity: Option<crate::oidc::Identity>,
    clients: &mut HashMap<u64, Entry>,
    out: &mpsc::Sender<Frame>,
    ended_tx: &mpsc::Sender<u64>,
) -> Result<(), String> {
    let conn = ctx.ids.fetch_add(1, Ordering::Relaxed);
    let (tx, crx) = mpsc::channel::<ToConn>(QUEUE);
    let queued = Arc::new(AtomicUsize::new(0));
    if ctx
        .core
        .send(ToCore::Opened(conn, peer, tx, queued.clone()))
        .await
        .is_err()
    {
        return Err("core stopped".to_string());
    }
    let until = identity.as_ref().map(|i| i.until);
    if let Some(i) = identity {
        if ctx
            .core
            .send(ToCore::Bound(conn, i.aor, i.until))
            .await
            .is_err()
        {
            return Err("core stopped".to_string());
        }
    }
    clients.insert(
        e,
        Entry {
            conn,
            _permit: permit,
        },
    );
    let _ = out
        .send(Frame::Accept {
            conn: e,
            until: until.unwrap_or(0),
        })
        .await;
    tokio::spawn(forward(
        e,
        conn,
        peer,
        until,
        crx,
        queued,
        out.clone(),
        ctx.core.clone(),
        ended_tx.clone(),
    ));
    Ok(())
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
    let idp = ctx.idp.clone().filter(|i| {
        let fits = i.fits();
        if !fits {
            audit::warn("edge link: the identity provider settings do not fit the tunnel; the edge names none");
        }
        fits
    });
    if out.send(Frame::Announce { idp }).await.is_err() {
        return "closed".into();
    }
    let fingerprints = ctx.core_keys.clone();
    if out.send(Frame::CoreKeys { fingerprints }).await.is_err() {
        return "closed".into();
    }
    // SRV-SR-59: subscribed before the snapshot, so no change falls in between.
    let mut changes = ctx.revocations.as_ref().map(|r| r.subscribe());
    if send_all_revocations(&out, ctx).await.is_err() {
        return "closed".into();
    }
    let (ended_tx, mut ended) = mpsc::channel::<u64>(QUEUE);
    // SRV-SR-43: connections whose proof the store is asked about, and the answers.
    let mut claiming: HashSet<u64> = HashSet::new();
    let (claimed_tx, mut claimed) = mpsc::channel::<Claimed>(MAX_OPENING);
    let mut clients: HashMap<u64, Entry> = HashMap::new();
    // SRV-SR-60: web requests being answered, each with the way to its credit.
    // The map holds every running task, so MAX_WEB bounds them; a Close aborts one.
    let mut web: HashMap<u64, (mpsc::Sender<u32>, tokio::task::AbortHandle)> = HashMap::new();
    let (web_done_tx, mut web_done) = mpsc::channel::<u64>(MAX_WEB);
    // Connections announced by Open whose credentials (Auth) are still to come.
    let mut opening: HashMap<u64, SocketAddr> = HashMap::new();
    // The edge's WebSocket URL: the `htu` its clients' proofs name.
    let mut site: Option<String> = None;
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
                let in_use = |e: u64| {
                    clients.contains_key(&e) || opening.contains_key(&e) || claiming.contains(&e) || web.contains_key(&e)
                };
                match f {
                    Frame::Open { conn: e, peer } => {
                        if in_use(e) {
                            break format!("connection {e} opened twice");
                        }
                        if opening.len() + claiming.len() >= MAX_OPENING {
                            let _ = out.send(Frame::Close { conn: e }).await;
                            continue;
                        }
                        opening.insert(e, peer);
                    }
                    Frame::Site { url } => {
                        if site.is_some() {
                            break "the edge named its URL twice".to_string();
                        }
                        if let Err(x) = commscraft_core_web::wellknown::check_url(&url) {
                            break format!("the edge named a bad URL: {x}");
                        }
                        if let Some(w) = ctx.web_origin.as_deref().filter(|w| *w != origin(&url)) {
                            audit::warn(&format!("edge link: the edge serves {url}, but [edge_link] web_url names {w}: clients outside sign their address book requests for web_url"));
                        }
                        site = Some(url);
                    }
                    Frame::Auth { conn: e, authorization, dpop } => {
                        let Some(peer) = opening.remove(&e) else {
                            break format!("credentials for connection {e} without Open");
                        };
                        let permit = if (ctx.blocked)(peer.ip()) {
                            None
                        } else {
                            ctx.slots.clone().try_acquire_owned().ok()
                        };
                        let Some(permit) = permit else {
                            let _ = out.send(Frame::Close { conn: e }).await;
                            continue;
                        };
                        let identity = match sign_in(ctx, site.as_deref(), peer, &authorization, &dpop) {
                            Ok(i) => i,
                            Err(error) => {
                                let _ = out.send(Frame::Refuse { conn: e, error }).await;
                                continue;
                            }
                        };
                        // SRV-SR-43: the proof is taken once by the pool; the store is asked
                        // in a task of its own, so the tunnel goes on meanwhile.
                        if let (Some(i), Some(v)) = (identity.clone(), ctx.oidc.clone()) {
                            claiming.insert(e);
                            let done = claimed_tx.clone();
                            tokio::spawn(async move {
                                let r = v.claim(&i, crate::server::now()).await;
                                let _ = done.send((e, peer, permit, i, r)).await;
                            });
                            continue;
                        }
                        if let Err(why) = admit(ctx, e, peer, permit, identity, &mut clients, &out, &ended_tx).await {
                            break why;
                        }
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
                    Frame::Request { conn: e, request } => {
                        if in_use(e) {
                            break format!("connection {e} opened twice");
                        }
                        let refuse = |status| Frame::Reply { conn: e, reply: WebReply { status, headers: Vec::new(), length: 0 } };
                        let (Some(handler), Some(url)) = (ctx.web.clone(), site.as_deref()) else {
                            let _ = out.send(refuse(if ctx.web.is_none() { 404 } else { 503 })).await;
                            continue;
                        };
                        if (ctx.blocked)(request.peer.ip()) || web.len() >= MAX_WEB {
                            let _ = out.send(refuse(if web.len() >= MAX_WEB { 503 } else { 403 })).await;
                            continue;
                        }
                        let (credit_tx, credit) = mpsc::channel::<u32>(WEB_WINDOW as usize);
                        let base = ctx.web_origin.clone().unwrap_or_else(|| origin(url));
                        let (out, done) = (out.clone(), web_done_tx.clone());
                        let task = tokio::spawn(async move {
                            serve_web(e, request, &handler, base, out, credit).await;
                            let _ = done.send(e).await;
                        });
                        web.insert(e, (credit_tx, task.abort_handle()));
                    }
                    Frame::Credit { conn: e, chunks } => {
                        // More credit than the window: the edge is out of step. (An answer that
                        // just ended may still get credit: nothing to do.)
                        let full = web.get(&e).is_some_and(|(c, _)| {
                            matches!(c.try_send(chunks), Err(mpsc::error::TrySendError::Full(_)))
                        });
                        if chunks > WEB_WINDOW || full {
                            break format!("credit beyond the window for web request {e}");
                        }
                    }
                    Frame::Close { conn: e } => {
                        if let Some((_, task)) = web.remove(&e) {
                            task.abort();
                        }
                        opening.remove(&e);
                        claiming.remove(&e);
                        if let Some(entry) = clients.remove(&e) {
                            let _ = ctx.core.send(ToCore::Closed(entry.conn)).await;
                        }
                    }
                    Frame::Ping => { let _ = out.send(Frame::Pong).await; }
                    Frame::Pong => {}
                    Frame::Hello { .. }
                    | Frame::Announce { .. }
                    | Frame::CoreKeys { .. }
                    | Frame::Revoke { .. }
                    | Frame::Accept { .. }
                    | Frame::Refuse { .. }
                    | Frame::Reply { .. } => break "the edge sent a frame only a front end sends".to_string(),
                }
            }
            Some(e) = ended.recv() => {
                clients.remove(&e);
            }
            Some(e) = web_done.recv() => {
                web.remove(&e);
            }
            Some((e, peer, permit, identity, claim)) = claimed.recv() => {
                // Closed by the edge while the store was asked: nothing to do.
                if !claiming.remove(&e) {
                    continue;
                }
                if let Err(r) = claim {
                    audit::warn(&format!("{peer} (edge): WebSocket handshake: token refused ({})", r.reason));
                    let error = r.error.and_then(AuthError::from_name);
                    let _ = out.send(Frame::Refuse { conn: e, error }).await;
                    continue;
                }
                if let Err(why) = admit(ctx, e, peer, permit, Some(identity), &mut clients, &out, &ended_tx).await {
                    break why;
                }
            }
            r = async {
                match changes.as_mut() {
                    Some(c) => c.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let sent = match r {
                    Ok((revoked, restored)) => send_revocations(&out, &revoked, &restored).await,
                    // Missed changes: the whole list again.
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        send_all_revocations(&out, ctx).await
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        changes = None;
                        Ok(())
                    }
                };
                if sent.is_err() {
                    break "closed".to_string();
                }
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
    for (_, (_, task)) in web.drain() {
        task.abort();
    }
    why
}

/// The origin of the edge's WebSocket URL (`wss://host[:port]/path` → `https://host[:port]`):
/// where its clients send web requests, so the `htu` of their proofs.
fn origin(websocket_url: &str) -> String {
    let https = crate::oidc::https_form(websocket_url);
    match https.strip_prefix("https://") {
        Some(rest) => format!("https://{}", rest.split_once('/').map_or(rest, |(a, _)| a)),
        None => https,
    }
}

/// SRV-SR-60: answers one web request of the edge and sends the answer back in chunks, each
/// only with the edge's credit (it starts with [`WEB_WINDOW`]).
async fn serve_web(
    conn: u64,
    w: WebRequest,
    handler: &WebHandler,
    base: String,
    out: mpsc::Sender<Frame>,
    mut credit: mpsc::Receiver<u32>,
) {
    let r = commscraft_core_web::Request {
        method: w.method,
        path: w.path,
        query: w.query,
        headers: w.headers,
        body: w.body,
    };
    let answer = handler(r, base, w.peer).await;
    let mut headers = vec![("content-type".to_string(), answer.content_type.to_string())];
    headers.extend(
        answer
            .headers
            .iter()
            .filter(|(n, _)| WEB_OUT.contains(n))
            .map(|(n, v)| ((*n).to_string(), v.clone())),
    );
    let reply = WebReply {
        status: answer.status,
        headers,
        length: u64::try_from(answer.body.len()).unwrap_or(u64::MAX),
    };
    if out.send(Frame::Reply { conn, reply }).await.is_err() {
        return;
    }
    let mut window = WEB_WINDOW;
    for chunk in answer.body.chunks(WEB_CHUNK) {
        while window == 0 {
            match tokio::time::timeout(WEB_TIMEOUT, credit.recv()).await {
                // Never more than the window: an edge that gives more is out of step.
                Ok(Some(n)) if window.saturating_add(n) <= WEB_WINDOW => window += n,
                // Closed by the edge, or no credit in time: the edge drops the answer.
                _ => return,
            }
        }
        window = window.saturating_sub(1);
        let data = chunk.to_vec();
        if out.send(Frame::Data { conn, data }).await.is_err() {
            return;
        }
    }
}

/// All revocations that still matter (SRV-SR-59): when a tunnel comes up and when it lagged.
async fn send_all_revocations(out: &mpsc::Sender<Frame>, ctx: &LinkContext) -> Result<(), ()> {
    let Some(r) = &ctx.revocations else {
        return Ok(());
    };
    let (revoked, restored) = r.snapshot(crate::server::now());
    send_revocations(out, &revoked, &restored).await
}

/// Revocations into the tunnel (SRV-SR-59), split into frames of the control limit.
async fn send_revocations(
    out: &mpsc::Sender<Frame>,
    revoked: &[String],
    restored: &[String],
) -> Result<(), ()> {
    let (frames, skipped) = commscraft_core_edge::revoke_frames(revoked, restored);
    if skipped > 0 {
        audit::warn(&format!(
            "edge link: {skipped} address(es) cannot travel in the tunnel; not revoked at the edge"
        ));
    }
    for f in frames {
        out.send(f).await.map_err(|_| ())?;
    }
    Ok(())
}

/// Checks the credentials of a handshake at the edge (SRV-SR-31): `Ok(None)` without a token
/// where none is needed (or without `[oidc]`), else the identity or the error to refuse with.
fn sign_in(
    ctx: &LinkContext,
    site: Option<&str>,
    peer: SocketAddr,
    authorization: &[String],
    dpop: &[String],
) -> Result<Option<crate::oidc::Identity>, Option<AuthError>> {
    let Some(v) = &ctx.oidc else {
        return Ok(None);
    };
    let a: Vec<&str> = authorization.iter().map(String::as_str).collect();
    let d: Vec<&str> = dpop.iter().map(String::as_str).collect();
    // Without the edge's URL no proof can be checked: refuse tokens, fail closed.
    let r = match site {
        Some(url) => v.check_at(&a, &d, url, crate::server::now()),
        None if a.is_empty() && d.is_empty() => v.check(&a, &d, crate::server::now()),
        None => Err(crate::oidc::Refusal {
            error: Some("invalid_token"),
            reason: "the edge named no URL".into(),
        }),
    };
    r.map_err(|r| {
        audit::warn(&format!(
            "{peer} (edge): WebSocket handshake: token refused ({})",
            r.reason
        ));
        r.error.and_then(AuthError::from_name)
    })
}

/// The core's output for one tunnelled connection, into the tunnel; with the 32 s first-success
/// timer of every connection, and the end of its token.
#[allow(clippy::too_many_arguments)]
async fn forward(
    e: u64,
    conn: ConnId,
    peer: SocketAddr,
    until: Option<u64>,
    mut crx: mpsc::Receiver<ToConn>,
    queued: Arc<AtomicUsize>,
    out: mpsc::Sender<Frame>,
    core: mpsc::Sender<ToCore>,
    ended: mpsc::Sender<u64>,
) {
    let mut succeeded = false;
    let deadline = tokio::time::Instant::now() + CONNECTION_TIMER;
    let token_end = until.map(|u| {
        tokio::time::Instant::now() + Duration::from_secs(u.saturating_sub(crate::server::now()))
    });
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
                // Cluster frames never go to a client; edge clients have the edge's budgets.
                Some(ToConn::Frame(_) | ToConn::SignedIn) => {}
                None => break,
            },
            _ = tokio::time::sleep_until(deadline), if !succeeded => {
                audit::warn(&format!("{peer} (edge): no successful transaction within 32 s; closing"));
                core_closed = false;
                break;
            }
            _ = async {
                match token_end {
                    Some(t) => tokio::time::sleep_until(t).await,
                    None => std::future::pending().await,
                }
            } => {
                audit::info(&format!("{peer} (edge): access token expired; closing"));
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
