//! Network runtime: TLS listener, one task per connection, one task owning the sans-I/O core.
//!
//! Connection timers per [MS-CONMGMT] 20250520 §3.5.2 and §3.5.6 (pp. 19–20): a connection that
//! has not received a successful response within 32 s is closed (protects against unauthenticated
//! connections holding resources); an idle connection is closed after 15 min 32 s.

use crate::audit;
use crate::config::Config;
use crate::web::{Shared, SharedDirectory};
use commscraft_core_auth::{ConnId, Random};
use commscraft_core_frontend::AuditEvent;
use commscraft_core_frontend::{AuthConfig, Core, Env, Output, RegistrarConfig, Source};
use commscraft_core_gssapi::KerberosAcceptor;
use commscraft_core_web::admin::Status;
use commscraft_sip_msg::{Limits, Message, StreamDecoder};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{mpsc, Semaphore};
use tokio_rustls::TlsAcceptor;

pub(crate) const CONNECTION_TIMER: Duration = Duration::from_secs(32);
/// SRV-SR-41: a peer that does not take our bytes within this time is gone (a full TCP window
/// would otherwise hold the connection, its queue and its timers for good).
pub(crate) const WRITE_DEADLINE: Duration = Duration::from_secs(30);
/// SRV-SR-41: how long closing a connection may take (TLS close_notify to a peer that does not
/// read).
pub(crate) const CLOSE_DEADLINE: Duration = Duration::from_secs(5);

/// SRV-SR-45: how often the audit chain is anchored, and how long anchors are kept.
const ANCHOR_EVERY: Duration = Duration::from_secs(60);
const ANCHOR_DAYS: u64 = 400;

/// SRV-SR-45: writes this node's audit chain state to the store every minute (when it moved),
/// warns when it cannot, and removes anchors past their retention once a day.
async fn anchor_audit(
    store: commscraft_core_store::Store,
    node: String,
    status: Arc<Mutex<commscraft_core_web::admin::Status>>,
) {
    let mut t = tokio::time::interval(ANCHOR_EVERY);
    let mut last: Option<commscraft_core_audit::Anchor> = None;
    let mut ticks = 0u64;
    let mut failing = false;
    loop {
        t.tick().await;
        ticks = ticks.wrapping_add(1);
        if ticks % (24 * 60) == 1 {
            let before = now().saturating_sub(ANCHOR_DAYS * 86_400);
            if let Err(e) = store.purge_audit_anchors(before).await {
                crate::audit::warn(&format!("audit: old anchors not removed: {e}"));
            }
        }
        let Some(a) = crate::audit::anchor() else {
            continue;
        };
        if last.as_ref() == Some(&a) {
            continue;
        }
        let put = tokio::time::timeout(
            Duration::from_secs(10),
            store.put_audit_anchor(&node, &a.run, a.seq, &a.chain, now()),
        )
        .await;
        match put {
            Ok(Ok(())) => {
                if failing {
                    crate::audit::info("audit: anchors are stored again");
                }
                failing = false;
                if let Ok(mut s) = status.lock() {
                    s.audit_anchor_seq = a.seq;
                }
                last = Some(a);
            }
            Ok(Err(_)) | Err(_) => {
                if let Ok(mut s) = status.lock() {
                    s.counters.audit_anchor_failures =
                        s.counters.audit_anchor_failures.saturating_add(1);
                }
                if !failing {
                    crate::audit::warn(
                        "audit: the chain's anchor cannot be stored; tampering with the end of \
                         the log would go unnoticed until it can",
                    );
                }
                failing = true;
            }
        }
    }
}
/// Connections closed because the peer did not take our bytes (SRV-SR-41).
pub(crate) static WRITE_STALLS: AtomicU64 = AtomicU64::new(0);
pub(crate) const IDLE_TIMER: Duration = Duration::from_secs(15 * 60 + 32);
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Messages waiting for one connection, at most (design; the byte bound below decides first).
pub(crate) const QUEUE: usize = 4096;
/// Bytes read from a connection at once.
const READ_BUFFER: usize = 4096;
/// Bytes waiting for one connection, at most: a client that does not read in time is closed
/// rather than losing messages silently (SRV-SR-07). A presence burst to one watcher of a few
/// hundred contacts stays far below it; four of the largest content messages of an end-to-end
/// meeting (padded to a delivery message each, SRV-SR-61) with their SIP headers fit.
const MAX_QUEUED_BYTES: usize = 4 * 1024 * 1024;
/// The same for a link to another node: it carries many users and whole presence states.
const MAX_PEER_QUEUED_BYTES: usize = 64 * 1024 * 1024;

/// The core's handle of one connection: peer, queue and the bytes waiting in it.
struct ConnHandle {
    peer: SocketAddr,
    tx: mpsc::Sender<ToConn>,
    queued: Arc<AtomicUsize>,
    /// Bytes that may wait at most.
    limit: usize,
}

/// Why a message was not queued: the connection must be closed.
#[derive(Debug, PartialEq, Eq)]
enum Overflow {
    Bytes(usize),
    Messages,
    /// The connection is already gone (its task ended); not an overflow.
    Gone,
}

/// Queues bytes for a connection within both bounds.
fn enqueue(h: &ConnHandle, data: Vec<u8>, success: bool) -> Result<(), Overflow> {
    let len = data.len();
    let waiting = h.queued.load(Ordering::Acquire);
    if waiting.saturating_add(len) > h.limit {
        return Err(Overflow::Bytes(waiting));
    }
    h.queued.fetch_add(len, Ordering::AcqRel);
    if let Err(e) = h.tx.try_send(ToConn::Bytes { data, success }) {
        h.queued.fetch_sub(len, Ordering::AcqRel);
        return Err(match e {
            mpsc::error::TrySendError::Full(_) => Overflow::Messages,
            mpsc::error::TrySendError::Closed(_) => Overflow::Gone,
        });
    }
    Ok(())
}

/// Bytes for one connection; the connection closes when the core drops the sender.
pub(crate) enum ToConn {
    Bytes {
        data: Vec<u8>,
        success: bool,
    },
    /// A complete cluster frame (node connections only).
    Frame(Vec<u8>),
    /// The connection signed in: it no longer counts as unauthenticated (SRV-SR-41).
    SignedIn,
}

pub(crate) enum ToCore {
    Opened(ConnId, SocketAddr, mpsc::Sender<ToConn>, Arc<AtomicUsize>),
    /// The connection is authenticated by an access token (SRV-SR-31): SIP address, expiry.
    Bound(ConnId, String, u64),
    Message(ConnId, Message),
    /// Presence between nodes (from a node connection).
    Cluster(ConnId, commscraft_core_frontend::ClusterMsg),
    Closed(ConnId),
    Tick,
    /// The stored meetings (the core keeps those of its organizers).
    Meetings(Vec<commscraft_core_conf::MeetingRecord>),
    /// The persistent chat rooms (at start, after a change by an administrator and after the
    /// partition map moved); `true`: the change was made here, the other nodes are told.
    Rooms(Vec<commscraft_core_conf::RoomRecord>, bool),
    /// Stored chats for the history of the rooms.
    Chats(Vec<commscraft_core_conf::ChatRecord>),
    /// The media of an A/V leg failed.
    AvFailed(u64),
    /// A media node answered an A/V leg's offer (SDP, or the status to refuse with).
    AvAnswered(u64, Result<String, u16>),
    /// This node's MCU has the leg's answer ready (its relayed candidates are in).
    AvGathered(u64),
    /// A media node is lost: all the legs it carried for this front end.
    AvLost(Vec<u64>),
    /// The SSRC of a leg's audio (forwarding unit; the roster's `src-id`).
    AvSource(u64, u32),
    /// SRV-SR-38: the store's outcome for a change with a ticket (`true`: committed).
    Persisted(u64, bool),
    /// SRV-SR-34: the directory was loaded; end the sessions it no longer allows, and tell the
    /// other nodes its revision when the change was made here.
    Revoke(Option<u64>),
}

/// CSPRNG for opaque, srand and tags.
pub struct OsRandom;

impl Random for OsRandom {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        // getrandom only fails if the OS has no entropy source; then the process must not run.
        if getrandom::fill(&mut b).is_err() {
            audit::fatal("no operating system random source");
            std::process::abort();
        }
        u32::from_le_bytes(b)
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(crate) async fn open_store(
    cfg: &Config,
) -> Result<Option<commscraft_core_store::Store>, String> {
    let Some(s) = &cfg.store else {
        return Ok(None);
    };
    let store = match (&s.sqlite, &s.postgres) {
        (Some(path), None) => commscraft_core_store::Store::open_sqlite(path),
        (None, Some(conninfo)) => {
            let tls = commscraft_core_store::PgTls {
                ca: s.ca.as_deref(),
                client: s.certificate.as_deref().zip(s.private_key.as_deref()),
            };
            commscraft_core_store::Store::connect_postgres(conninfo, tls).await
        }
        _ => return Err("store: set exactly one of sqlite or postgres".into()),
    }
    .map_err(|e| format!("store: {e}"))?;
    audit::info(&format!(
        "store: {} (schema version {})",
        store.kind(),
        store.schema_version().await.unwrap_or(0)
    ));
    Ok(Some(store))
}

/// Mode of a password file: owner read/write; the group may read (a Kubernetes secret is
/// root:fsGroup 0440 – the pod's user reads it through the group); no group write, nothing for
/// others.
fn password_file_mode_ok(mode: u32) -> bool {
    mode & 0o037 == 0
}

/// The NTLM test mode with its password files (0600 or 0640; a looser file stops the start).
fn ntlm_test_mode(
    cfg: &Config,
    n: &crate::config::NtlmTestMode,
) -> Result<commscraft_core_ntlm::NtlmTestMode, String> {
    use std::os::unix::fs::MetadataExt;
    let mut users = Vec::new();
    for u in &n.users {
        let f = &u.password_file;
        let meta = std::fs::metadata(f).map_err(|e| format!("{}: {e}", f.display()))?;
        if !password_file_mode_ok(meta.mode()) {
            return Err(format!(
                "{}: must not be writable by the group nor open to others",
                f.display()
            ));
        }
        let text = zeroize::Zeroizing::new(
            std::fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()))?,
        );
        let password = text.lines().next().unwrap_or("").to_string();
        if password.is_empty() {
            return Err(format!("{}: empty", f.display()));
        }
        users.push(commscraft_core_ntlm::TestUser {
            user: u.user.clone(),
            password: zeroize::Zeroizing::new(password),
            principal: u.principal.clone(),
        });
    }
    let fqdn = cfg.server.fqdn.to_ascii_lowercase();
    let computer = fqdn.split('.').next().unwrap_or("").to_ascii_uppercase();
    Ok(commscraft_core_ntlm::NtlmTestMode::new(
        users,
        commscraft_core_ntlm::Names {
            netbios_domain: n.netbios_domain.to_ascii_uppercase(),
            dns_domain: cfg.domains().first().cloned().unwrap_or_default(),
            netbios_computer: computer.chars().take(15).collect(),
            dns_computer: fqdn,
        },
        Box::new(|b: &mut [u8]| getrandom::fill(b).is_ok()),
    ))
}

/// Starts the cluster adapter if configured, and keeps the cluster figures of the status
/// current (without a cluster: one node, home for every partition).
async fn start_cluster(
    cfg: &Arc<Config>,
    shared: &Shared,
    core: mpsc::Sender<ToCore>,
) -> Result<Option<crate::cluster::Shared>, String> {
    let endpoints = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let membership = match &cfg.cluster {
        Some(c) => {
            Some(crate::cluster::start(Arc::new(c.clone()), endpoints.clone(), Some(core)).await?)
        }
        None => None,
    };
    let status = shared.status.clone();
    let result = membership.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(1));
        loop {
            t.tick().await;
            let (up, partitions, epoch) = match &membership {
                Some(m) => match m.lock() {
                    Ok(m) => {
                        let map = m.map();
                        let up = m
                            .peers()
                            .filter(|p| {
                                m.member(p).is_some_and(|x| {
                                    x.state == commscraft_core_cluster::membership::State::Up
                                })
                            })
                            .count()
                            .saturating_add(1);
                        (up, map.owned_by(m.node()), m.epoch())
                    }
                    Err(_) => return,
                },
                None => (
                    1,
                    commscraft_core_cluster::partition::PARTITIONS as usize,
                    1,
                ),
            };
            if let Ok(mut s) = status.lock() {
                endpoints.store(s.registered_endpoints, Ordering::Relaxed);
                s.cluster_nodes_up = up as u64;
                s.cluster_partitions = partitions as u64;
                s.cluster_epoch = epoch;
            }
        }
    });
    Ok(result)
}

/// Starts the directory watch (SRV-SR-34) when there is a store.
fn start_directory_watch(cfg: &Config, shared: &Shared, core: Option<mpsc::Sender<ToCore>>) {
    let Some(st) = &cfg.store else {
        return;
    };
    tokio::spawn(crate::directory::watch(
        shared.clone(),
        core,
        Duration::from_secs(st.directory_poll_seconds),
        st.directory_stale_seconds,
    ));
}

/// Starts the media relay (TURN) of `[relay]` on this node. With the edge role on the same
/// node and the relay's TCP port the edge's port, TURN over TLS shares the edge's port 443: the
/// edge hands the connections over (returned sender).
fn start_turn(
    cfg: &Config,
    r: &crate::config::Relay,
    shared: &Shared,
) -> Result<Option<mpsc::Sender<crate::relay::Handoff>>, String> {
    let service = cfg.service_ports();
    let mut nonce_key = [0u8; 32];
    getrandom::fill(&mut nonce_key).map_err(|_| "relay: no entropy")?;
    let mut turn_cfg = r.turn_config(service);
    turn_cfg.rfc8656 = cfg.media.turn_rfc8656;
    // RFC 8656 over TLS on the relay's TCP port (§3.1, SRV-SR-33), with the server's certificate
    // (it must name the relay's host as well); silence ends a connection once the longest
    // allocation lifetime is over.
    let idle = Duration::from_secs(u64::from(turn_cfg.max_lifetime).saturating_add(60));
    // The edge's own socket: the same port on an overlapping address (either on all addresses,
    // or both on the same one); on another address the relay keeps a listener of its own.
    let edge_port = cfg
        .edge
        .as_ref()
        .filter(|_| cfg.roles().edge)
        .filter(|e| {
            let (a, b) = (e.listen.ip(), r.bind_ip());
            a.is_unspecified() || b.is_unspecified() || a == b
        })
        .map(|e| e.listen.port());
    let (tls, handoff) = match (cfg.media.turn_rfc8656, r.tcp_port) {
        (true, Some(port)) => {
            let (from, handoff) = if Some(port) == edge_port {
                let (tx, rx) = mpsc::channel(crate::relay::HANDOFF_QUEUE);
                (crate::relay::TlsFrom::Edge(rx), Some(tx))
            } else {
                let config =
                    crate::tls::server_config(&cfg.server.certificate, &cfg.server.private_key)?;
                (crate::relay::TlsFrom::Listen(config), None)
            };
            (Some(crate::relay::Tls { port, idle, from }), handoff)
        }
        _ => (None, None),
    };
    let turn = commscraft_core_relay::turn::Turn::new(turn_cfg, r.keys()?, nonce_key);
    let media_node = cfg
        .cluster
        .as_ref()
        .is_some_and(crate::config::Cluster::is_media_node);
    let at = crate::relay::At {
        bind: r.bind_ip(),
        turn_bind: r.turn_ip(media_node),
        announce: r.ip(),
        announce6: r.address6,
        udp_port: r.udp_port,
        ports: r.ports,
        tls,
    };
    audit::info(&format!(
        "relay: TURN on {}:{}/udp{} (bound to {}), relay ports {}-{}, IPv6 {}",
        at.announce,
        at.udp_port,
        at.tls.as_ref().map_or_else(String::new, |t| {
            let shared = matches!(t.from, crate::relay::TlsFrom::Edge(_));
            format!(
                " and {}/tls{}",
                t.port,
                if shared { " (the edge's port)" } else { "" }
            )
        }),
        at.turn_bind,
        at.ports.0,
        at.ports.1,
        at.announce6
            .map_or_else(|| "off".to_string(), |a| a.to_string())
    ));
    let status = shared.status.clone();
    // SRV-SR-34: revocations from the directory watch.
    let (rtx, rrx) = mpsc::channel(16);
    let _ = shared.relay_revocations.set(rtx);
    tokio::spawn(async move {
        if let Err(e) = crate::relay::run(turn, at, status, rrx).await {
            audit::fatal(&e);
            crate::syslog::exit(1).await;
        }
    });
    Ok(handoff)
}

/// How long an edge or relay keeps serving after SIGTERM, reported not ready (`/readyz` 503):
/// time for load balancers and Kubernetes (readiness every 5 s, endpoint removal) to stop
/// sending new clients here, so that who reconnects lands on another node, not on a closed
/// port (inference: a few seconds of propagation, well inside the grace period).
const STOP_LINGER: Duration = Duration::from_secs(5);

/// Runs a node without a front end (media, edge, relay) until its role ends or the process is
/// asked to stop (SIGTERM from systemd or Kubernetes, SIGINT), instead of running on until the
/// grace period ends in SIGKILL (as PID 1 in a container it ignores a signal it has no handler
/// for). A media node ends at once (`linger` zero): its links close, so the front ends move its
/// conferences now and the clients join again on another node; it keeps no registrations and
/// its legs cannot move without the clients. An edge or relay carries clients' connections
/// and allocations: it reports not ready first and serves on for `linger`, then ends.
async fn until_stopped(
    role: impl std::future::Future<Output = Result<(), String>>,
    linger: Duration,
    status: &Mutex<Status>,
) -> Result<(), String> {
    let mut term = signal(SignalKind::terminate()).map_err(|e| format!("SIGTERM: {e}"))?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| format!("SIGINT: {e}"))?;
    tokio::pin!(role);
    tokio::select! {
        r = &mut role => return r,
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
    if !linger.is_zero() {
        if let Ok(mut s) = status.lock() {
            s.draining = true;
        }
        audit::info(&format!(
            "stopping: not ready, serving {} s more",
            linger.as_secs()
        ));
        tokio::select! {
            r = &mut role => return r,
            _ = tokio::time::sleep(linger) => {}
            _ = int.recv() => {}
        }
    }
    audit::info("shutting down");
    Ok(())
}

pub async fn run(cfg: Config) -> Result<(), String> {
    let cfg = Arc::new(cfg);
    // SRV-SR-64: from here on every log line also goes to the SIEM.
    match &cfg.syslog {
        Some(l) => crate::syslog::start(l, &cfg.server.fqdn)?,
        None => crate::syslog::none(),
    }
    // SRV-SR-53: the Core keys of end-to-end meetings must open before anything is served.
    let mut e2ee = match &cfg.e2ee {
        Some(e) => e.issuer()?,
        None => None,
    };
    let core_keys: Vec<[u8; 48]> = e2ee.as_ref().map(|i| i.fingerprints()).unwrap_or_default();
    let shared = Shared {
        cfg: cfg.clone(),
        directory: Arc::new(RwLock::new(cfg.directory(&[]))),
        status: Arc::new(Mutex::new(Status {
            version: crate::VERSION.into(),
            ..Status::default()
        })),
        store: open_store(&cfg).await?,
        certprov: crate::web::CertService::from_config(&cfg)?.map(Arc::new),
        address_book: Arc::default(),
        dlx: Arc::default(),
        abs: Arc::default(),
        http_kerberos: match (&cfg.ldap, cfg.web_host()) {
            (Some(_), Some(host)) => Some(Arc::new(Mutex::new(crate::web::http_kerberos(
                &cfg, &host,
            )?))),
            _ => None,
        },
        oidc: Arc::default(),
        directory_events: Arc::default(),
        relay_revocations: Arc::default(),
        edge_revocations: match (&cfg.edge_link, &cfg.relay) {
            (Some(_), Some(r)) => Some(Arc::new(crate::directory::Recent::new(
                u64::from(r.lifetime_minutes).saturating_mul(60),
            ))),
            _ => None,
        },
        core_keys: Arc::new(core_keys.clone()),
        http_lockout: Arc::new(crate::web::HttpLockout::new(cfg.lockout.source_policy())),
    };
    let n = shared.reload().await.map_err(|e| format!("store: {e}"))?;
    audit::info(&format!(
        "directory: {} user(s) from the file, {n} from the store",
        cfg.users.len()
    ));
    let people = crate::ldap::load(&shared)
        .await
        .map_err(|e| format!("store: {e}"))?;
    if cfg.ldap.is_some() {
        audit::info(&format!(
            "ldap import on, {people} people in the stored address book"
        ));
        tokio::spawn(crate::ldap::import_task(shared.clone()));
    }
    for (what, fut) in [
        (
            "admin API",
            tokio::spawn(crate::web::listen_admin(shared.clone())),
        ),
        (
            "Autodiscover",
            tokio::spawn(crate::web::listen_autodiscover(shared.clone())),
        ),
        (
            "health probes",
            tokio::spawn(crate::web::listen_health(shared.clone())),
        ),
    ] {
        tokio::spawn(async move {
            match fut.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    // A listener the configuration asks for must run: stop the whole server.
                    audit::fatal(&format!("{what}: {e}"));
                    crate::syslog::exit(1).await;
                }
                Err(_) => {
                    audit::fatal(&format!("{what}: task failed"));
                    crate::syslog::exit(1).await;
                }
            }
        });
    }
    let roles = cfg.roles();
    audit::info(&format!("roles: {}", roles.names().join(", ")));
    if !roles.frontend {
        // No SIP listener, no Kerberos keytab, no core: only the relay and the web services
        // (started above) with the admin API and the health probes (SRV-SR-29).
        let handoff = match cfg.relay.as_ref().filter(|r| r.serve) {
            Some(r) => {
                r.mras_config()?;
                start_turn(&cfg, r, &shared)?
            }
            None => None,
        };
        // The relay's revocations (SRV-SR-34) need the users here too.
        start_directory_watch(&cfg, &shared, None);
        if let Ok(mut s) = shared.status.lock() {
            s.ready = true;
        }
        // Without the core loop the uptime is kept here (status and metrics of the admin API).
        let status = shared.status.clone();
        tokio::spawn(async move {
            let started = now();
            let mut t = tokio::time::interval(Duration::from_secs(1));
            loop {
                t.tick().await;
                if let Ok(mut s) = status.lock() {
                    s.uptime_seconds = now().saturating_sub(started);
                }
            }
        });
        if roles.edge {
            let revocations = shared.relay_revocations.get().cloned();
            return until_stopped(
                crate::edge::run(cfg.clone(), shared.status.clone(), handoff, revocations),
                STOP_LINGER,
                &shared.status,
            )
            .await;
        }
        if roles.media {
            return until_stopped(
                crate::medialink::serve(cfg.clone()),
                Duration::ZERO,
                &shared.status,
            )
            .await;
        }
        return until_stopped(
            std::future::pending::<Result<(), String>>(),
            STOP_LINGER,
            &shared.status,
        )
        .await;
    }
    let (core_tx, core_rx) = mpsc::channel::<ToCore>(4096);
    let membership = start_cluster(&cfg, &shared, core_tx.clone()).await?;
    let tls = TlsAcceptor::from(crate::tls::server_config(
        &cfg.server.certificate,
        &cfg.server.private_key,
    )?);
    let acceptor = KerberosAcceptor::new(&cfg.server.fqdn)?;
    let listener = TcpListener::bind(cfg.server.listen)
        .await
        .map_err(|e| format!("{}: {e}", cfg.server.listen))?;
    audit::info(&format!(
        "listening on {} (SIP over TLS) as {}",
        cfg.server.listen, cfg.server.fqdn
    ));
    // Access tokens of the provider (SRV-SR-31), at our WebSocket and the edges': one verifier,
    // so one replay cache; the key set is kept current.
    let oidc = match &cfg.oidc {
        Some(o) => {
            let url = cfg.websocket_url()?;
            let v = Arc::new(crate::oidc::Verifier::new(o, url.as_deref()));
            tokio::spawn(crate::oidc::refresh(v.clone(), o.clone()));
            // SRV-SR-43: the pool's replay record is the shared store.
            if let Some(store) = &shared.store {
                v.set_store(store.clone());
                tokio::spawn(crate::oidc::purge_proofs(v.clone()));
            }
            // The address book services take the same tokens (SRV-SR-20, SRV-SR-31).
            let _ = shared.oidc.set(v.clone());
            audit::info(&format!(
                "access tokens of {} accepted at the WebSocket and the address book services",
                o.issuer
            ));
            Some(v)
        }
        None => None,
    };
    // SIP over secure WebSocket (RFC 7118), if configured.
    let websocket = match &cfg.websocket {
        Some(w) => {
            let cert = w.certificate.as_ref().unwrap_or(&cfg.server.certificate);
            let key = w.private_key.as_ref().unwrap_or(&cfg.server.private_key);
            let tls = TlsAcceptor::from(crate::tls::https_config(cert, key, None)?);
            if !w.path.starts_with('/') {
                return Err(format!("websocket.path must start with '/': {}", w.path));
            }
            let l = TcpListener::bind(w.listen)
                .await
                .map_err(|e| format!("{}: {e}", w.listen))?;
            audit::info(&format!(
                "listening on {} (SIP over secure WebSocket, path {})",
                w.listen, w.path
            ));
            Some((l, tls, Arc::<str>::from(w.path.as_str()), oidc.clone()))
        }
        None => None,
    };
    if let Ok(mut s) = shared.status.lock() {
        s.ready = true;
    }
    // SRV-SR-60: the address book services as clients outside reach them.
    let (dlx_external_url, abs_external_url) = cfg.external_books();
    let core = Core::new(
        AuthConfig {
            realm: cfg.server.realm.clone(),
            fqdn: cfg.server.fqdn.clone(),
            max_sas: cfg.limits.max_connections.saturating_mul(2),
        },
        RegistrarConfig {
            domains: cfg
                .server
                .domains
                .iter()
                .map(|d| d.to_ascii_lowercase())
                .collect(),
            max_expires: cfg.limits.registration_expires,
            keepalive_timeout: cfg.limits.keepalive_timeout,
            max_endpoints_per_user: cfg.limits.max_endpoints_per_user,
            max_bindings: cfg.limits.max_connections.saturating_mul(2),
        },
    )
    .with_provisioning(
        commscraft_core_frontend::ProvisioningConfig {
            dlx_url: cfg.dlx_url(),
            abs_url: cfg.abs_url(),
            dlx_external_url,
            abs_external_url,
            ..cfg.provisioning.core_config()?
        },
        cfg.server.listen.port(),
    )
    .with_lockout(cfg.lockout.source_policy(), cfg.lockout.principal_policy());
    let core = if cfg.provisioning.quality_reports {
        core.with_quality_reports()
    } else {
        core
    };
    let drain = membership.clone();
    let core = match (membership, &cfg.cluster) {
        // The core ticks once per second.
        (Some(membership), Some(c)) => core.with_home(
            Box::new(crate::cluster::ClusterHome::new(
                membership,
                Arc::new(c.clone()),
            )),
            c.hand_over_per_second,
        ),
        _ => core,
    };
    // TLS-DSK: the handshake uses the SIP certificate and trusts only the user CA of our own
    // certificate service (SRV-SR-02, SRV-SR-18).
    let core = match (&cfg.tls_dsk, cfg.sts_uri()) {
        (Some(t), Some(sts)) => {
            let acceptor = commscraft_core_tlsdsk::RustlsTlsDsk::from_files(
                &cfg.server.certificate,
                &cfg.server.private_key,
                &t.user_ca_certificate,
            )
            .map_err(|e| format!("tls_dsk: {e}"))?;
            audit::info(&format!("TLS-DSK on, certificate service {sts}"));
            core.with_tls_dsk(Box::new(acceptor), sts)
        }
        _ => core,
    };
    let core = match &cfg.ntlm_test_mode {
        Some(n) => {
            audit::warn(
                "NTLM TEST MODE IS ON: insecure (MD4/MD5/RC4), not in the BSI profile; never use it in production",
            );
            core.with_ntlm_test_mode(Box::new(ntlm_test_mode(&cfg, n)?))
        }
        None => core,
    };
    // Meeting links: the Join Manager runs on the Autodiscover service.
    let core = match &cfg.autodiscover {
        Some(_) => {
            let base = crate::web::meet_config(&cfg.autodiscover_config()?).base;
            core.with_join_url(base)
        }
        None => core,
    };
    // Persistent chat: the key must open before anything is served (fail closed).
    let (core, chat_key) = match &cfg.persistent_chat {
        Some(p) => {
            let key = Arc::new(p.key()?);
            audit::info(&format!(
                "persistent chat on, chats sealed in the store, retention {}",
                p.retention_days
                    .map_or("unlimited".to_string(), |d| format!("{d} days"))
            ));
            (
                core.with_persistent_chat(p.retention(), p.display_name.clone()),
                Some(key),
            )
        }
        None => (core, None),
    };
    // Media relay tokens (SRV-SR-24): the secrets must open before anything is served.
    let core = match &cfg.relay {
        Some(r) => {
            let m = r.mras_config()?;
            audit::info(&format!(
                "relay authentication on: relay {}:{}/udp (tcp {:?}), tokens {} minutes",
                m.relay
                    .host
                    .clone()
                    .unwrap_or_else(|| m.relay.address.to_string()),
                m.relay.udp_port,
                m.relay.tcp_port,
                m.minutes
            ));
            if r.serve {
                // A front end serves no edge port: nothing is handed over.
                let _ = start_turn(&cfg, r, &shared)?;
            }
            core.with_relay(m)
        }
        None => core,
    };
    // End-to-end meetings (SRV-SR-53, SRV-SR-54): credentials and the delivery at the focus.
    let core = match e2ee.take() {
        Some(issuer) => {
            audit::info(&format!(
                "end-to-end meetings on: {} Core key(s), current {}",
                core_keys.len(),
                core_keys
                    .first()
                    .map(|k| k
                        .iter()
                        .take(8)
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>())
                    .unwrap_or_default()
            ));
            core.with_e2ee(issuer)
        }
        None => {
            audit::warn(
                "end-to-end meetings off: no [e2ee] key_file (commscraft-core-admin e2ee-key)",
            );
            core
        }
    };
    // The A/V MCU (SRV-SR-26): conference media on this node, or on the media nodes.
    let remote = cfg.cluster.as_ref().filter(|c| !c.media.is_empty());
    let core = match (&cfg.av, remote) {
        (Some(_), _) => {
            let tx = core_tx.clone();
            let ready_tx = core_tx.clone();
            let (av, max_legs) = start_av(
                &cfg,
                move |r| {
                    // The media thread never waits on the core; a full queue drops the report
                    // (the dialog then ends with the conference or the endpoint; a source is
                    // reported again with its next packet).
                    let _ = tx.try_send(match r {
                        crate::avmcu::Report::Failed(leg) => ToCore::AvFailed(leg),
                        crate::avmcu::Report::Source(leg, ssrc) => ToCore::AvSource(leg, ssrc),
                    });
                },
                move |leg| crate::avmcu::delivered(ready_tx.try_send(ToCore::AvGathered(leg))),
            )?;
            core.with_av(Box::new(av), max_legs)
        }
        (None, Some(c)) => {
            let media = crate::medialink::start_front_end(Arc::new(c.clone()), core_tx.clone())?;
            audit::info(&format!(
                "A/V MCU on the media nodes {}, at most {} legs",
                c.media
                    .iter()
                    .map(|m| m.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                c.media_legs
            ));
            core.with_av(Box::new(media), c.media_legs)
        }
        (None, None) => core,
    };
    // Sources the core has blocked: refused before the TLS handshake (GS++ BER.3.11).
    let blocked: Blocklist = Arc::new(Mutex::new(HashMap::new()));
    // Scheduled meetings: written to and loaded from the store; without one they live in
    // memory only and are lost with the process.
    let meeting_jobs = match &shared.store {
        Some(store) => {
            let (tx, rx) = mpsc::channel(crate::meetings::QUEUE);
            let retention = cfg.persistent_chat.as_ref().and_then(|p| p.retention());
            tokio::spawn(crate::meetings::run(
                store.clone(),
                rx,
                core_tx.clone(),
                shared.status.clone(),
                chat_key,
            ));
            tokio::spawn(crate::meetings::watch(
                tx.clone(),
                shared.status.clone(),
                retention,
            ));
            Some(tx)
        }
        None => {
            audit::warn("no [store]: scheduled meetings are kept in memory only");
            None
        }
    };
    tokio::spawn(core_task(
        core,
        acceptor,
        (
            SharedDirectory(shared.directory.clone()),
            shared.directory_events.clone(),
        ),
        shared.status.clone(),
        core_rx,
        blocked.clone(),
        meeting_jobs,
    ));
    start_directory_watch(&cfg, &shared, Some(core_tx.clone()));
    let ticker = core_tx.clone();
    // SRV-SR-41: budgets for connections that have not signed in yet.
    let admission = crate::admission::Admission::new(
        cfg.limits
            .max_unauthenticated
            .min(cfg.limits.max_connections),
        cfg.limits.max_unauthenticated_per_source,
    );
    // SRV-SR-45: the audit chain's state goes to the shared store, outside the log host.
    if let Some(store) = shared.store.clone() {
        tokio::spawn(anchor_audit(store, cfg.node_id(), shared.status.clone()));
    }
    let (adm, st, keys) = (admission.clone(), shared.status.clone(), oidc.clone());
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(1));
        loop {
            t.tick().await;
            if let Ok(mut s) = st.lock() {
                s.unauthenticated_connections = adm.waiting() as u64;
                s.counters.unauthenticated_refused = adm.refused.load(Ordering::Relaxed);
                s.counters.write_stalls = WRITE_STALLS.load(Ordering::Relaxed);
                // SRV-SR-45: the audit output.
                let h = crate::audit::health();
                s.counters.audit_write_failures = h.write_failures;
                s.counters.audit_state_failures = h.state_failures;
                s.audit_failing = h.failing;
                // SRV-SR-64: the SIEM.
                s.counters.syslog_sent = crate::syslog::SENT.load(Ordering::Relaxed);
                s.counters.syslog_dropped = crate::syslog::DROPPED.load(Ordering::Relaxed);
                s.syslog_connected = crate::syslog::CONNECTED.load(Ordering::Relaxed);
                // Responses that changed nothing (an answer lost here would be lost silently).
                s.sip_response_drops = ["INVITE", "other"]
                    .iter()
                    .zip(commscraft_core_frontend::RESPONSE_DROPS.iter())
                    .flat_map(|(m, row)| {
                        commscraft_core_frontend::DROP_REASONS
                            .iter()
                            .zip(row.iter())
                            .map(move |(r, n)| {
                                (
                                    (*m).to_string(),
                                    (*r).to_string(),
                                    n.load(Ordering::Relaxed),
                                )
                            })
                    })
                    .collect();
                // SRV-SR-42: the provider's key set.
                if let Some(v) = &keys {
                    let k = v.key_state(now());
                    s.oidc_keys = k.keys as u64;
                    s.oidc_keys_age_seconds = k.age.unwrap_or(0);
                    s.oidc_keys_expired = k.expired;
                    s.counters.oidc_fetch_failures = v.fetch_failures.load(Ordering::Relaxed);
                    s.counters.oidc_invalidations = v.invalidations.load(Ordering::Relaxed);
                    // SRV-SR-43.
                    s.dpop_proofs_stored = v.stored_proofs.load(Ordering::Relaxed);
                    s.counters.dpop_pool_replays = v.pool_replays.load(Ordering::Relaxed);
                    s.counters.dpop_claim_failures = v.claim_failures.load(Ordering::Relaxed);
                }
            }
            if ticker.send(ToCore::Tick).await.is_err() {
                return;
            }
        }
    });
    let slots = Arc::new(Semaphore::new(cfg.limits.max_connections));
    // Connection numbers for every transport, the edge tunnels included.
    let ids = Arc::new(AtomicU64::new(1));
    if let Some(link) = &cfg.edge_link {
        let blocked = blocked.clone();
        crate::edge::start_links(
            link,
            crate::edge::LinkContext {
                core: core_tx.clone(),
                slots: slots.clone(),
                ids: ids.clone(),
                blocked: Arc::new(move |ip| is_blocked(&blocked, Source::from(ip), now())),
                status: shared.status.clone(),
                oidc: oidc.clone(),
                idp: cfg.oidc.as_ref().map(|o| commscraft_core_edge::Idp {
                    issuer: o.issuer.clone(),
                    client_id: o.client_id.clone(),
                    scope: o.scope.clone(),
                }),
                core_keys: core_keys.clone(),
                revocations: shared.edge_revocations.clone(),
                web_origin: link.web_url.clone(),
                web: Some({
                    let shared = shared.clone();
                    Arc::new(move |r, base, peer| {
                        let shared = shared.clone();
                        Box::pin(
                            async move { crate::web::edge_request(r, &shared, &base, peer).await },
                        )
                    })
                }),
            },
        )?;
    }
    let mut term = signal(SignalKind::terminate()).map_err(|e| format!("SIGTERM: {e}"))?;
    let mut int = signal(SignalKind::interrupt()).map_err(|e| format!("SIGINT: {e}"))?;
    // Draining (rolling update, maintenance): the deadline once a signal came.
    let mut drain_until: Option<u64> = None;
    let mut check = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            r = listener.accept() => {
                let (tcp, peer) = match r {
                    Ok(v) => v,
                    Err(e) => { audit::warn(&format!("accept failed: {e}")); continue; }
                };
                if is_blocked(&blocked, Source::from(peer.ip()), now()) {
                    drop(tcp);
                    continue;
                }
                let Ok(permit) = slots.clone().try_acquire_owned() else {
                    audit::warn("connection limit reached; connection refused");
                    drop(tcp);
                    continue;
                };
                let Some(pending) = admit(&admission, peer) else {
                    drop(tcp);
                    continue;
                };
                let conn: ConnId = ids.fetch_add(1, Ordering::Relaxed);
                let tls = tls.clone();
                let core_tx = core_tx.clone();
                tokio::spawn(async move {
                    connection(conn, peer, tcp, tls, core_tx, pending).await;
                    drop(permit);
                });
            }
            r = async {
                match &websocket {
                    Some((l, _, _, _)) => l.accept().await,
                    None => std::future::pending().await,
                }
            } => {
                let (tcp, peer) = match r {
                    Ok(v) => v,
                    Err(e) => { audit::warn(&format!("accept failed (WebSocket): {e}")); continue; }
                };
                let Some((_, tls, path, oidc)) = &websocket else { continue };
                if is_blocked(&blocked, Source::from(peer.ip()), now()) {
                    drop(tcp);
                    continue;
                }
                // One limit for both transports.
                let Ok(permit) = slots.clone().try_acquire_owned() else {
                    audit::warn("connection limit reached; connection refused");
                    drop(tcp);
                    continue;
                };
                let Some(pending) = admit(&admission, peer) else {
                    drop(tcp);
                    continue;
                };
                let conn: ConnId = ids.fetch_add(1, Ordering::Relaxed);
                let (tls, path, core_tx, oidc) = (tls.clone(), path.clone(), core_tx.clone(), oidc.clone());
                tokio::spawn(async move {
                    crate::ws::connection(conn, peer, tcp, tls, core_tx, (path, oidc), pending).await;
                    drop(permit);
                });
            }
            _ = async { tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} } } => {
                let seconds = cfg.cluster.as_ref().map_or(0, |c| c.drain_seconds);
                match &drain {
                    // A second signal while draining stops at once.
                    Some(m) if seconds > 0 && drain_until.is_none() => {
                        if let Ok(mut m) = m.lock() {
                            crate::cluster::report(&m.set_draining(true));
                        }
                        audit::info(&format!(
                            "draining: handing users over to the other nodes (at most {seconds} s)"
                        ));
                        drain_until = Some(now().saturating_add(seconds));
                        if let Ok(mut s) = shared.status.lock() {
                            s.draining = true;
                        }
                    }
                    _ => {
                        audit::info("shutting down");
                        return Ok(());
                    }
                }
            }
            _ = check.tick(), if drain_until.is_some() => {
                let left = shared.status.lock().map_or(0, |s| s.registered_endpoints);
                let others = drain
                    .as_ref()
                    .and_then(|m| m.lock().ok().map(|m| !m.map().nodes().is_empty()))
                    .unwrap_or(false);
                if drained(left, others, now(), drain_until) {
                    audit::info(&format!("shutting down after draining ({left} endpoint(s) left)"));
                    return Ok(());
                }
            }
        }
    }
}

/// Draining is over: no endpoint left, nobody to hand over to (no other node up: waiting does
/// not help), or the time is up.
fn drained(left: u64, others_up: bool, now: u64, until: Option<u64>) -> bool {
    left == 0 || !others_up || until.is_some_and(|u| now >= u)
}

type Blocklist = Arc<Mutex<HashMap<Source, u64>>>;

/// Most blocked sources kept for the accept loop (the core keeps the authoritative state).
const MAX_BLOCKLIST: usize = 100_000;

fn is_blocked(list: &Blocklist, source: Source, now: u64) -> bool {
    list.lock()
        .map(|l| l.get(&source).is_some_and(|until| *until > now))
        .unwrap_or(false)
}

fn add_block(list: &Blocklist, source: Source, until: u64, now: u64) {
    if let Ok(mut l) = list.lock() {
        if l.len() >= MAX_BLOCKLIST {
            l.retain(|_, u| *u > now);
        }
        if l.len() < MAX_BLOCKLIST {
            l.insert(source, until);
        }
    }
}

async fn core_task(
    mut core: Core,
    mut acceptor: KerberosAcceptor,
    // The directory and the wake-ups of its watch (SRV-SR-34).
    (directory, directory_events): (SharedDirectory, Arc<crate::directory::Events>),
    status: Arc<Mutex<Status>>,
    mut rx: mpsc::Receiver<ToCore>,
    blocked: Blocklist,
    meeting_jobs: Option<mpsc::Sender<crate::meetings::Job>>,
) {
    let started = now();
    let mut conns: HashMap<ConnId, ConnHandle> = HashMap::new();
    let mut rng = OsRandom;
    while let Some(ev) = rx.recv().await {
        let outputs = match ev {
            ToCore::Opened(id, peer, tx, queued) => {
                let limit = if crate::cluster::is_peer_conn(id) {
                    MAX_PEER_QUEUED_BYTES
                } else {
                    MAX_QUEUED_BYTES
                };
                conns.insert(
                    id,
                    ConnHandle {
                        peer,
                        tx,
                        queued,
                        limit,
                    },
                );
                core.on_opened(id, peer.ip(), now())
            }
            ToCore::Closed(id) => {
                conns.remove(&id);
                core.on_closed(id, now(), &mut rng)
            }
            ToCore::Tick => {
                let t = now();
                if let Ok(mut l) = blocked.lock() {
                    l.retain(|_, u| *u > t);
                }
                let out = core.tick(t, &mut rng);
                // SRV-SR-40: presence's state and budgets, once a second.
                let u = core.presence_usage();
                if let Ok(mut s) = status.lock() {
                    s.presence_publishers = u.publishers as u64;
                    s.presence_instances = u.instances as u64;
                    s.presence_dialogs = u.dialogs as u64;
                    s.presence_subscriber_entries = u.subscriber_entries as u64;
                    s.presence_budget_refusals = u.refused.values().sum();
                }
                out
            }
            ToCore::Cluster(id, msg) => core.on_cluster(id, msg, now(), &mut rng),
            ToCore::Meetings(records) => {
                core.load_meetings(records);
                Vec::new()
            }
            ToCore::Rooms(rooms, announce) => {
                core.load_rooms(rooms);
                if announce {
                    core.announce_rooms()
                } else {
                    Vec::new()
                }
            }
            ToCore::Chats(chats) => {
                core.load_chats(chats);
                Vec::new()
            }
            ToCore::AvFailed(leg) => core.av_failed(leg, now(), &mut rng),
            ToCore::AvAnswered(leg, answer) => core.av_answered(leg, answer, now(), &mut rng),
            ToCore::AvGathered(leg) => core.av_complete(leg, now(), &mut rng),
            ToCore::AvLost(legs) => core.av_lost(&legs, now(), &mut rng),
            ToCore::AvSource(leg, ssrc) => core.av_source(leg, ssrc, now(), &mut rng),
            ToCore::Persisted(ticket, stored) => core.persisted(ticket, stored, now(), &mut rng),
            ToCore::Revoke(announce) => {
                let mut out = core.revoke(&directory, now(), &mut rng);
                if let Some(revision) = announce {
                    out.extend(core.announce_users(revision));
                }
                out
            }
            ToCore::Bound(id, aor, until) => {
                core.bind_connection(id, aor, until);
                Vec::new()
            }
            ToCore::Message(id, msg) => {
                let mut env = Env {
                    acceptor: &mut acceptor,
                    directory: &directory,
                    rng: &mut rng,
                };
                core.on_message(id, &msg, now(), &mut env)
            }
        };
        // Outputs of outputs (a change the store queue refused, SRV-SR-38) are handled too.
        let mut outputs = outputs;
        while !outputs.is_empty() {
            let mut next = Vec::new();
            for o in std::mem::take(&mut outputs) {
                match o {
                    Output::Send(id, m) => {
                        let success = m.status_code().is_some_and(|c| (200..300).contains(&c));
                        match m.to_bytes() {
                            Ok(data) => {
                                let overflow = conns.get(&id).and_then(|h| {
                                    enqueue(h, data, success).err().map(|o| (h.peer, o))
                                });
                                if let Some((peer, o)) = overflow {
                                    // A client that does not read in time: dropping the queue's
                                    // sender closes the connection after what is queued (the
                                    // close can no longer be lost in a full queue).
                                    if o != Overflow::Gone {
                                        audit::warn(&format!(
                                            "{peer}: send queue full ({o:?}); closing"
                                        ));
                                    }
                                    conns.remove(&id);
                                }
                            }
                            Err(_) => audit::warn("an outgoing message could not be serialised"),
                        }
                    }
                    Output::Close(id) => {
                        // Dropping the sender closes the connection once the queue is written.
                        conns.remove(&id);
                    }
                    Output::Cluster(id, msg) => {
                        let frame = commscraft_core_cluster::proto::encode(&msg);
                        if frame.len() > commscraft_core_cluster::proto::MAX_FRAME + 4 {
                            audit::warn("cluster: presence data too large for one frame; not sent");
                        } else if let Some(h) = conns.get(&id) {
                            let len = frame.len();
                            let room =
                                h.queued.load(Ordering::Acquire).saturating_add(len) <= h.limit;
                            h.queued.fetch_add(len, Ordering::AcqRel);
                            if !room || h.tx.try_send(ToConn::Frame(frame)).is_err() {
                                h.queued.fetch_sub(len, Ordering::AcqRel);
                                // A node that does not read in time: the link restarts and its
                                // watches are sent again.
                                audit::warn("cluster: node link queue full; closing");
                                conns.remove(&id);
                            }
                        }
                    }
                    Output::Persist(p, ticket) => {
                        let queued = match meeting_jobs.as_ref() {
                            Some(j) => j.try_send(crate::meetings::Job::Change(p, ticket)).is_ok(),
                            // Without a store nothing is written; a held answer goes out.
                            None => {
                                if let Some(t) = ticket {
                                    next.extend(core.persisted(t, true, now(), &mut rng));
                                }
                                true
                            }
                        };
                        if !queued {
                            audit::warn("meetings: store queue full; a change was not written");
                            if let Ok(mut s) = status.lock() {
                                s.counters.meeting_store_errors =
                                    s.counters.meeting_store_errors.saturating_add(1);
                            }
                            // SRV-SR-38: the user learns that the change did not take.
                            if let Some(t) = ticket {
                                next.extend(core.persisted(t, false, now(), &mut rng));
                            }
                        }
                    }
                    Output::Quality(r) => {
                        if let Ok(mut s) = status.lock() {
                            s.quality.add(&r);
                        }
                    }
                    Output::QualityOverBudget => {
                        if let Ok(mut s) = status.lock() {
                            s.counters.qoe_over_budget =
                                s.counters.qoe_over_budget.saturating_add(1);
                        }
                    }
                    Output::RoomsChanged => {
                        if let Ok(mut s) = status.lock() {
                            s.rooms_changed_elsewhere = s.rooms_changed_elsewhere.wrapping_add(1);
                        }
                    }
                    Output::UsersChanged(_) => directory_events.elsewhere.notify_one(),
                    Output::SourceBlocked { source, until } => {
                        add_block(&blocked, source, until, now());
                    }
                    Output::Audit(a) => {
                        // SRV-SR-41: a signed-in connection leaves the unauthenticated budget.
                        if let AuditEvent::SignedIn { conn, .. } = &a {
                            if let Some(h) = conns.get(conn) {
                                let _ = h.tx.try_send(ToConn::SignedIn);
                            }
                        }
                        count(&status, &a);
                        let peer = audit::conn_of(&a)
                            .and_then(|c| conns.get(&c))
                            .map(|h| h.peer);
                        audit::event(&a, peer);
                    }
                }
            }
            outputs = next;
        }
        if let Ok(mut s) = status.lock() {
            s.uptime_seconds = now().saturating_sub(started);
            s.connections = conns.len() as u64;
            s.registered_endpoints = core.registrar().len() as u64;
            s.security_associations = core.authenticator().len() as u64;
            let (confs, participants) = core.conferences();
            s.conferences = confs as u64;
            s.conference_participants = participants as u64;
            s.av_legs = core.av_legs() as u64;
            let (rooms, endpoints) = core.rooms();
            s.chat_rooms = rooms as u64;
            s.chat_endpoints = endpoints as u64;
        }
    }
}

fn count(status: &Mutex<Status>, a: &AuditEvent) {
    let Ok(mut s) = status.lock() else { return };
    let c = &mut s.counters;
    let n = match a {
        AuditEvent::SignedIn { .. } => &mut c.sign_ins,
        AuditEvent::Rejected { .. } => &mut c.rejected,
        AuditEvent::Blocked { .. } => &mut c.blocked,
        AuditEvent::Registered { .. } => &mut c.registrations,
        AuditEvent::Unregistered { .. } => &mut c.unregistrations,
        AuditEvent::Redirected { .. } => &mut c.redirects,
        AuditEvent::RelayIssued { .. } => &mut c.relay_tokens,
        AuditEvent::RelayRefused { .. } => &mut c.relay_refusals,
        AuditEvent::QualityRefused { .. } => &mut c.qoe_refused,
        AuditEvent::E2eeCredential { issued: true, .. } => &mut c.e2ee_credentials,
        AuditEvent::E2eeCredential { issued: false, .. } => &mut c.e2ee_refusals,
        AuditEvent::SessionRevoked { .. } => &mut c.sessions_revoked,
        AuditEvent::PeerRefused { .. } => &mut c.peer_refusals,
        AuditEvent::Conference(commscraft_core_conf::Audit::Created { .. }) => {
            &mut c.conferences_created
        }
        AuditEvent::Conference(commscraft_core_conf::Audit::Ended { .. }) => {
            &mut c.conferences_ended
        }
        AuditEvent::Conference(commscraft_core_conf::Audit::Refused { .. }) => {
            &mut c.conference_refusals
        }
        AuditEvent::Conference(commscraft_core_conf::Audit::Control { .. }) => {
            &mut c.conference_controls
        }
        AuditEvent::Conference(commscraft_core_conf::Audit::Meeting { .. }) => {
            &mut c.meeting_changes
        }
        AuditEvent::Conference(commscraft_core_conf::Audit::RoomChanged { .. }) => {
            &mut c.room_changes
        }
        AuditEvent::Conference(commscraft_core_conf::Audit::NotStored { .. }) => {
            &mut c.changes_not_stored
        }
        AuditEvent::Conference(commscraft_core_conf::Audit::ChatRefused { .. }) => {
            &mut c.chat_refusals
        }
        AuditEvent::Conference(commscraft_core_conf::Audit::Av { why: "joined", .. }) => {
            &mut c.av_joined
        }
        AuditEvent::Conference(commscraft_core_conf::Audit::Av {
            why: "media failed",
            ..
        }) => &mut c.av_media_failed,
        AuditEvent::Conference(commscraft_core_conf::Audit::Av { why: "hung up", .. }) => {
            &mut c.av_ended
        }
        AuditEvent::Conference(commscraft_core_conf::Audit::Av { .. }) => &mut c.av_mute_changes,
    };
    *n = n.saturating_add(1);
}

/// Writes bytes to a TLS connection and flushes them: tokio-rustls may keep encrypted bytes
/// buffered when the socket is full, and without the flush they wait for the next write (found
/// by the load generator: answers stalled for 30 s until the next message).
async fn send<W: tokio::io::AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> std::io::Result<()> {
    w.write_all(data).await?;
    w.flush().await
}

/// A place in the unauthenticated budget for a new client connection, or none (audited
/// once in a while, counted always).
fn admit(
    admission: &Arc<crate::admission::Admission>,
    peer: SocketAddr,
) -> Option<crate::admission::Pending> {
    match admission.admit(peer.ip()) {
        Ok(p) => Some(p),
        Err(why) => {
            // One line per 1000 refusals: a flood must not flood the log as well.
            if admission.refused.load(Ordering::Relaxed) % 1000 == 1 {
                audit::warn(&format!(
                    "connection from {peer} refused: too many connections that have not signed in ({})",
                    match why {
                        crate::admission::Refused::Source => "from this source",
                        crate::admission::Refused::Total => "in all",
                    }
                ));
            }
            None
        }
    }
}

/// Writes within [`WRITE_DEADLINE`]; false if the peer did not take the bytes in time or the
/// write failed (SRV-SR-41).
pub(crate) async fn send_within<F: std::future::Future<Output = std::io::Result<()>>>(
    peer: SocketAddr,
    write: F,
) -> bool {
    match tokio::time::timeout(WRITE_DEADLINE, write).await {
        Ok(r) => r.is_ok(),
        Err(_) => {
            WRITE_STALLS.fetch_add(1, Ordering::Relaxed);
            audit::warn(&format!(
                "{peer}: did not take our data within {} s; closing",
                WRITE_DEADLINE.as_secs()
            ));
            false
        }
    }
}

async fn connection(
    id: ConnId,
    peer: SocketAddr,
    tcp: TcpStream,
    tls: TlsAcceptor,
    core: mpsc::Sender<ToCore>,
    mut pending: crate::admission::Pending,
) {
    let _ = tcp.set_nodelay(true);
    let stream = match tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.accept(tcp)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            audit::warn(&format!("TLS handshake with {peer} failed: {e}"));
            return;
        }
        Err(_) => {
            audit::warn(&format!("TLS handshake with {peer} timed out"));
            return;
        }
    };
    let (tx, mut rx) = mpsc::channel::<ToConn>(QUEUE);
    let queued = Arc::new(AtomicUsize::new(0));
    if core
        .send(ToCore::Opened(id, peer, tx, queued.clone()))
        .await
        .is_err()
    {
        return;
    }
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut decoder = StreamDecoder::new(Limits::default());
    // Small on purpose: SIP requests from clients are small, and the decoder's buffer grows in
    // read-sized steps (memory per connection, docs/capacity.md).
    let mut buf = vec![0u8; READ_BUFFER];
    let mut succeeded = false;
    let connection_deadline = tokio::time::Instant::now() + CONNECTION_TIMER;
    let idle = tokio::time::sleep(IDLE_TIMER);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            r = reader.read(&mut buf) => {
                let n = match r { Ok(0) | Err(_) => break, Ok(n) => n };
                idle.as_mut().reset(tokio::time::Instant::now() + IDLE_TIMER);
                let Some(data) = buf.get(..n) else { break };
                if decoder.push(data).is_err() { break; }
                let mut broken = false;
                loop {
                    match decoder.next_message() {
                        Ok(Some(m)) => {
                            if core.send(ToCore::Message(id, m)).await.is_err() { broken = true; break; }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            audit::warn(&format!("malformed SIP from {peer}: {e:?}; closing"));
                            broken = true;
                            break;
                        }
                    }
                }
                if broken { break; }
            }
            m = rx.recv() => {
                match m {
                    // Cluster frames never go to a client.
                    Some(ToConn::Frame(_)) => {}
                    Some(ToConn::SignedIn) => pending.signed_in(),
                    Some(ToConn::Bytes { data, success }) => {
                        idle.as_mut().reset(tokio::time::Instant::now() + IDLE_TIMER);
                        succeeded |= success;
                        let written = send_within(peer, send(&mut writer, &data)).await;
                        queued.fetch_sub(data.len(), Ordering::AcqRel);
                        if !written { break; }
                    }
                    None => break,
                }
            }
            _ = tokio::time::sleep_until(connection_deadline), if !succeeded => {
                audit::warn(&format!("{peer}: no successful transaction within 32 s; closing"));
                break;
            }
            _ = &mut idle => {
                audit::info(&format!("{peer}: idle; closing"));
                break;
            }
        }
    }
    let _ = tokio::time::timeout(CLOSE_DEADLINE, writer.shutdown()).await;
    let _ = core.send(ToCore::Closed(id)).await;
}

#[cfg(test)]
mod deadline_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// SRV-SR-41: a write the peer does not take ends after the write deadline (counted); a
    /// write that completes or fails comes through as it is.
    #[tokio::test(start_paused = true)]
    async fn a_write_the_peer_does_not_take_ends_after_the_deadline() {
        let peer: SocketAddr = ([192, 0, 2, 1], 5061).into();
        let before = WRITE_STALLS.load(Ordering::Relaxed);
        let start = tokio::time::Instant::now();
        let stalled = std::future::pending::<std::io::Result<()>>();
        assert!(!send_within(peer, stalled).await);
        assert_eq!(start.elapsed(), WRITE_DEADLINE);
        assert_eq!(WRITE_STALLS.load(Ordering::Relaxed), before + 1);
        assert!(send_within(peer, async { Ok(()) }).await);
        assert!(!send_within(peer, async { Err(std::io::Error::other("reset")) }).await);
        assert_eq!(WRITE_STALLS.load(Ordering::Relaxed), before + 1);
    }
}

#[cfg(test)]
mod password_file_tests {
    use super::password_file_mode_ok;

    #[test]
    fn a_password_file_may_be_group_readable_but_nothing_more() {
        for ok in [0o100600, 0o100400, 0o100640, 0o100440] {
            assert!(password_file_mode_ok(ok), "{ok:o}");
        }
        for bad in [0o100660, 0o100604, 0o100644, 0o100650, 0o100601] {
            assert!(!password_file_mode_ok(bad), "{bad:o}");
        }
    }
}

#[cfg(test)]
mod queue_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn handle(capacity: usize) -> (ConnHandle, mpsc::Receiver<ToConn>) {
        let (tx, rx) = mpsc::channel(capacity);
        let peer: SocketAddr = ([192, 0, 2, 1], 5061).into();
        (
            ConnHandle {
                peer,
                tx,
                queued: Arc::new(AtomicUsize::new(0)),
                limit: MAX_QUEUED_BYTES,
            },
            rx,
        )
    }

    #[test]
    fn a_burst_is_queued_whole_and_a_slow_reader_is_closed_not_silently_dropped() {
        // A presence burst: 500 NOTIFYs of 1.5 KiB fit.
        let (h, mut rx) = handle(QUEUE);
        for _ in 0..500 {
            assert_eq!(enqueue(&h, vec![0; 1536], false), Ok(()));
        }
        assert_eq!(h.queued.load(Ordering::Acquire), 500 * 1536);
        // Beyond the byte bound: refused, nothing half-queued.
        let (h2, _rx2) = handle(QUEUE);
        assert_eq!(enqueue(&h2, vec![0; MAX_QUEUED_BYTES], false), Ok(()));
        assert_eq!(
            enqueue(&h2, vec![0; 1], false),
            Err(Overflow::Bytes(MAX_QUEUED_BYTES))
        );
        assert_eq!(h2.queued.load(Ordering::Acquire), MAX_QUEUED_BYTES);
        // A full message queue: refused and the byte count restored.
        let (h3, mut rx3) = handle(2);
        assert_eq!(enqueue(&h3, vec![0; 10], false), Ok(()));
        assert_eq!(enqueue(&h3, vec![0; 10], false), Ok(()));
        assert_eq!(enqueue(&h3, vec![0; 10], false), Err(Overflow::Messages));
        assert_eq!(h3.queued.load(Ordering::Acquire), 20);
        // Every queued message arrives in order.
        let mut n = 0;
        while let Ok(ToConn::Bytes { data, .. }) = rx.try_recv() {
            assert_eq!(data.len(), 1536);
            n += 1;
        }
        assert_eq!(n, 500);
        // A connection whose task has ended is gone, not full.
        let (h4, rx4) = handle(4);
        drop(rx4);
        assert_eq!(enqueue(&h4, vec![0; 10], false), Err(Overflow::Gone));
        assert_eq!(h4.queued.load(Ordering::Acquire), 0);
        // Dropping the sender (the close) ends the reader after what was queued.
        drop(h3);
        assert!(matches!(rx3.try_recv(), Ok(ToConn::Bytes { .. })));
        assert!(matches!(rx3.try_recv(), Ok(ToConn::Bytes { .. })));
        assert!(rx3.try_recv().is_err());
    }
}

#[cfg(test)]
mod send_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

    const CERT: &[u8] = include_bytes!("testdata/test-cert.pem");
    const KEY: &[u8] = include_bytes!("testdata/test-key.pem");
    const CA: &[u8] = include_bytes!("testdata/test-ca.pem");

    #[tokio::test]
    async fn sent_bytes_arrive_without_a_later_write() {
        let provider = Arc::new(crate::tls::provider());
        let cert = CertificateDer::from_pem_slice(CERT).unwrap();
        let key = PrivateKeyDer::from_pem_slice(KEY).unwrap();
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(CA).unwrap())
            .unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        // A small pipe: the writer meets a full "socket" again and again.
        let (a, b) = tokio::io::duplex(1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let name = ServerName::try_from("localhost").unwrap();
        let (s, c) = tokio::join!(acceptor.accept(a), connector.connect(name, b));
        let (mut s, mut c) = (s.unwrap(), c.unwrap());
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let reader = tokio::spawn(async move {
            let mut got = vec![0u8; 200_000];
            c.read_exact(&mut got).await.map(|_| got)
        });
        for chunk in data.chunks(45_000) {
            send(&mut s, chunk).await.unwrap();
        }
        // Nothing more is written: everything must still arrive.
        let got = tokio::time::timeout(Duration::from_secs(5), reader)
            .await
            .expect("bytes stuck in the TLS buffer")
            .unwrap()
            .unwrap();
        assert_eq!(got, data);
        drop(s);
    }
}

#[cfg(test)]
mod tests {

    /// A node without a front end ends with its role (an error stays an error); SIGTERM ends it
    /// at once (checked in the lab: Kubernetes deletes a media node's pod within a second, and
    /// the front ends move its conferences then).
    #[tokio::test]
    async fn a_node_without_a_front_end_ends_with_its_role() {
        let status = super::Mutex::new(super::Status::default());
        let zero = std::time::Duration::ZERO;
        assert_eq!(
            super::until_stopped(async { Ok(()) }, zero, &status).await,
            Ok(())
        );
        assert_eq!(
            super::until_stopped(async { Err("listen failed".to_string()) }, zero, &status).await,
            Err("listen failed".to_string())
        );
    }

    /// An edge or relay stopped by SIGTERM reports not ready at once and serves on for its
    /// linger, then ends (the signal is sent to this test process; the handler is in place
    /// before, so the process does not end).
    #[tokio::test]
    async fn an_edge_reports_not_ready_and_serves_on_before_it_stops() {
        let status = std::sync::Arc::new(super::Mutex::new(super::Status::default()));
        let s = status.clone();
        let linger = std::time::Duration::from_millis(1500);
        let stop =
            tokio::spawn(
                async move { super::until_stopped(std::future::pending(), linger, &s).await },
            );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let pid = std::process::id().to_string();
        let sent = std::process::Command::new("kill")
            .args(["-TERM", &pid])
            .status();
        assert!(sent.is_ok_and(|s| s.success()));
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(status.lock().unwrap().draining, "not ready at once");
        assert!(!stop.is_finished(), "serving during the linger");
        let r = tokio::time::timeout(std::time::Duration::from_secs(3), stop).await;
        assert!(matches!(r, Ok(Ok(Ok(())))), "ended after the linger");
    }
    #[test]
    fn draining_ends_when_empty_alone_or_late() {
        use super::drained;
        assert!(!drained(5, true, 100, Some(160)));
        assert!(drained(0, true, 100, Some(160)));
        assert!(drained(5, false, 100, Some(160)));
        assert!(drained(5, true, 160, Some(160)));
        assert!(!drained(5, true, 100, None));
    }
}

/// The A/V MCU of this node from `[av]` and `[media]` (SRV-SR-26), reporting with `report`
/// and `ready` (see [`crate::avmcu::Av::start`]): the MCU and its bound of legs.
pub(crate) fn start_av(
    cfg: &Config,
    report: impl Fn(crate::avmcu::Report) + Send + 'static,
    ready: impl Fn(u64) -> bool + Send + 'static,
) -> Result<(crate::avmcu::Av, usize), String> {
    let a = cfg.av.as_ref().ok_or("av: not configured")?;
    let address = a.address.ok_or("av: no address")?;
    // Relayed candidates on this node's relay (checked: [relay] serves here).
    let own = match (&cfg.relay, a.relay) {
        (Some(r), true) => {
            let media_node = cfg
                .cluster
                .as_ref()
                .is_some_and(crate::config::Cluster::is_media_node);
            let bind = r.turn_ip(media_node);
            let at = if bind.is_unspecified() {
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
            } else {
                bind
            };
            Some(crate::avmcu::OwnRelay {
                server: std::net::SocketAddr::new(at, r.udp_port),
                keys: Arc::new(r.keys()?),
                minutes: r.lifetime_minutes,
                rfc8656: cfg.media.turn_rfc8656,
            })
        }
        _ => None,
    };
    let av = crate::avmcu::Av::start(address, a.ports, own, cfg.media.sfu, report, ready)?
        .with_gcm(cfg.media.srtp_gcm)
        .with_dtls(cfg.media.dtls_srtp);
    audit::info(&format!(
        "A/V MCU on: audio, media from {address} (ports {}), relay {}, at most {} legs",
        a.ports
            .map_or("ephemeral".to_string(), |(l, h)| format!("{l}-{h}")),
        if a.relay { "on" } else { "off" },
        a.max_legs
    ));
    Ok((av, a.max_legs))
}
