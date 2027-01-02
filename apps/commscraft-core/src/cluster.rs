//! Cluster adapter (plan §5, SRV-SR-21): mutual TLS between the nodes with the cluster CA,
//! heartbeats, and the membership (core-cluster) fed with what the connections see.
//!
//! One connection per pair of nodes: a node dials the nodes with a greater id and accepts the
//! nodes with a smaller one. The node id comes from the certificate: when dialling, the TLS
//! server name is the peer's id; when accepting, the id the peer claims in `Hello` must be a
//! DNS name of its client certificate and belong to the configuration.

use crate::audit;
use crate::config::Cluster;
use crate::server::{ToConn, ToCore};
use commscraft_core_auth::ConnId;
use commscraft_core_cluster::membership::{Change, Membership};
use commscraft_core_cluster::proto::{self, Decoder, Msg};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// Time for the TLS handshake and the `Hello` exchange.
pub(crate) const HANDSHAKE: Duration = Duration::from_secs(10);
/// Longest pause between reconnection attempts.
pub(crate) const MAX_BACKOFF: u64 = 10;

pub type Shared = Arc<Mutex<Membership>>;

/// Most nodes in a cluster (their connection ids are reserved at the top).
pub const MAX_NODES: usize = 64;

/// Is `conn` the id of a node connection?
pub fn is_peer_conn(conn: ConnId) -> bool {
    conn > u64::MAX - MAX_NODES as u64
}

/// The connection id that stands for `node` in the core (counted down from the top, far from
/// the ids of client connections, which count up from 1).
pub fn peer_conn(cfg: &Cluster, node: &str) -> Option<ConnId> {
    let mut ids: Vec<&str> = cfg.nodes.iter().map(|n| n.id.as_str()).collect();
    ids.sort_unstable();
    let p = ids.iter().position(|i| *i == node)?;
    u64::MAX.checked_sub(u64::try_from(p).ok()?)
}

/// The core's view of the cluster: users at home on another node that is up go there.
pub struct ClusterHome {
    pub membership: Shared,
    pub cfg: Arc<Cluster>,
    /// Node id → SIP URI of its listener.
    pub sip: std::collections::BTreeMap<String, String>,
}

impl ClusterHome {
    pub fn new(membership: Shared, cfg: Arc<Cluster>) -> Self {
        let sip = cfg.sip_uris();
        Self {
            membership,
            cfg,
            sip,
        }
    }

    fn home_elsewhere(&self, aor: &str) -> Option<String> {
        let m = self.membership.lock().ok()?;
        let home = m.map().home(aor)?;
        (home != m.node()).then(|| home.to_string())
    }
}

impl commscraft_core_frontend::Home for ClusterHome {
    fn local(&self) -> Box<dyn Fn(&str) -> bool + Send> {
        // Same rule as `home_elsewhere`, evaluated on the membership of the moment: presence
        // keeps replicas of users at home elsewhere and tells their home node it watches them.
        let membership = self.membership.clone();
        Box::new(move |aor| {
            membership
                .lock()
                .map(|m| m.map().home(aor).is_none_or(|h| h == m.node()))
                .unwrap_or(true)
        })
    }

    fn home_conn(&self, aor: &str) -> Option<ConnId> {
        peer_conn(&self.cfg, &self.home_elsewhere(aor)?)
    }

    fn peers(&self) -> (Vec<String>, Vec<ConnId>) {
        let others = self.cfg.nodes.iter().filter(|n| n.id != self.cfg.node);
        let hosts = others
            .clone()
            .filter_map(|n| n.sip.rsplit_once(':').map(|(h, _)| h.to_ascii_lowercase()))
            .collect();
        let conns = others.filter_map(|n| peer_conn(&self.cfg, &n.id)).collect();
        (hosts, conns)
    }

    fn elsewhere(&self, aor: &str) -> Option<String> {
        let m = self.membership.lock().ok()?;
        // The map holds only nodes that are up and not draining; no home (nobody up but a
        // draining self): serve here rather than refuse.
        let home = m.map().home(aor)?;
        if home == m.node() {
            return None;
        }
        self.sip.get(home).cloned()
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn roots(ca: &Path) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(ca).map_err(|e| format!("{}: {e}", ca.display()))? {
        let c = c.map_err(|e| format!("{}: {e}", ca.display()))?;
        roots.add(c).map_err(|e| format!("{}: {e}", ca.display()))?;
    }
    if roots.is_empty() {
        return Err(format!("{}: no certificate", ca.display()));
    }
    Ok(roots)
}

type Identity = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

fn identity(cert: &Path, key: &Path) -> Result<Identity, String> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{}: {e}", cert.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    if chain.is_empty() {
        return Err(format!("{}: no certificate", cert.display()));
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    Ok((chain, key))
}

/// The node identity for both directions, replaced while the node runs when its files change
/// (SRV-SR-37: a per-workload certificate renewed in place, e.g. by a CSI driver). New
/// connections use the current identity; established ones keep theirs.
#[derive(Debug)]
pub struct NodeIdentity {
    current: std::sync::RwLock<Arc<rustls::sign::CertifiedKey>>,
    /// The bytes of the certificate and key files the current identity came from.
    files: Mutex<(Vec<u8>, Vec<u8>)>,
    /// The cluster CA a renewed certificate must chain to (fixed for the process).
    roots: Arc<RootCertStore>,
}

impl NodeIdentity {
    fn get(&self) -> Arc<rustls::sign::CertifiedKey> {
        match self.current.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }
}

impl rustls::server::ResolvesServerCert for NodeIdentity {
    fn resolve(
        &self,
        _: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.get())
    }
}

impl rustls::client::ResolvesClientCert for NodeIdentity {
    fn resolve(
        &self,
        _: &[&[u8]],
        _: &[rustls::SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.get())
    }
    fn has_certs(&self) -> bool {
        true
    }
}

/// How far the issuer's clock may be ahead of ours: a node certificate that becomes valid within
/// this time is not a fault. A certificate issued for a starting pod (cert-manager's CSI driver)
/// carries the issuer's time as `notBefore`, often a second ahead of the node's.
const ISSUER_SKEW: u64 = 300;

/// Why a node certificate is not taken.
#[derive(Debug)]
enum Refused {
    /// Valid only from this Unix time on, at most [`ISSUER_SKEW`] ahead.
    NotYet(u64),
    Invalid(String),
}

impl From<Refused> for String {
    fn from(r: Refused) -> Self {
        match r {
            Refused::NotYet(from) => format!("node certificate valid only from {from}"),
            Refused::Invalid(e) => e,
        }
    }
}

impl From<String> for Refused {
    fn from(e: String) -> Self {
        Self::Invalid(e)
    }
}

/// Loads the node certificate and key: the certificate must be valid at `at`, chain to the
/// cluster CA for client and server use, name `node` and match the key.
fn certified(
    cert: &Path,
    key: &Path,
    node: &str,
    provider: &rustls::crypto::CryptoProvider,
    roots: &RootCertStore,
    at: rustls::pki_types::UnixTime,
) -> Result<rustls::sign::CertifiedKey, Refused> {
    let (chain, key_der) = identity(cert, key)?;
    let Some(ee) = chain.first() else {
        return Err(format!("{}: no certificate", cert.display()).into());
    };
    if !certificate_names(ee, node) {
        return Err(format!("{}: does not name node {node}", cert.display()).into());
    }
    let ee_cert =
        webpki::EndEntityCert::try_from(ee).map_err(|e| format!("{}: {e}", cert.display()))?;
    let intermediates = chain.get(1..).unwrap_or_default();
    for usage in [
        webpki::KeyUsage::server_auth(),
        webpki::KeyUsage::client_auth(),
    ] {
        ee_cert
            .verify_for_usage(
                provider.signature_verification_algorithms.all,
                &roots.roots,
                intermediates,
                at,
                usage,
                None,
                None,
            )
            .map_err(|e| match e {
                webpki::Error::CertNotValidYet { time, not_before }
                    if not_before.as_secs().saturating_sub(time.as_secs()) <= ISSUER_SKEW =>
                {
                    Refused::NotYet(not_before.as_secs())
                }
                e => Refused::Invalid(format!("{}: {e}", cert.display())),
            })?;
    }
    let signer = provider
        .key_provider
        .load_private_key(key_der)
        .map_err(|e| format!("{}: {e}", key.display()))?;
    let ck = rustls::sign::CertifiedKey::new(chain, signer);
    ck.keys_match()
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    Ok(ck)
}

fn read_files(cert: &Path, key: &Path) -> Option<(Vec<u8>, Vec<u8>)> {
    Some((std::fs::read(cert).ok()?, std::fs::read(key).ok()?))
}

/// How often the node certificate files are checked for a renewal.
const IDENTITY_CHECK: Duration = Duration::from_secs(30);

/// Checks the files: a changed, valid identity replaces the current one (audited); an invalid
/// one is refused and the current one stays (a warning). One that becomes valid within
/// [`ISSUER_SKEW`] is checked again at the next look, the current one staying meanwhile.
/// `true`: replaced.
pub fn refresh_identity(cfg: &Cluster, id: &NodeIdentity) -> bool {
    refresh_identity_at(cfg, id, rustls::pki_types::UnixTime::now())
}

fn refresh_identity_at(cfg: &Cluster, id: &NodeIdentity, at: rustls::pki_types::UnixTime) -> bool {
    let Some(files) = read_files(&cfg.certificate, &cfg.private_key) else {
        return false;
    };
    let Ok(mut seen) = id.files.lock() else {
        return false;
    };
    if *seen == files {
        return false;
    }
    match certified(
        &cfg.certificate,
        &cfg.private_key,
        &cfg.node,
        &crate::tls::provider(),
        &id.roots,
        at,
    ) {
        Ok(ck) => {
            match id.current.write() {
                Ok(mut g) => *g = Arc::new(ck),
                Err(p) => *p.into_inner() = Arc::new(ck),
            }
            *seen = files;
            audit::info(&format!(
                "cluster: node certificate of {} renewed from {}",
                cfg.node,
                cfg.certificate.display()
            ));
            true
        }
        Err(Refused::NotYet(from)) => {
            // The files stay unseen: looked at again at the next check.
            audit::info(&format!(
                "cluster: renewed node certificate valid from {from}, taken once it is"
            ));
            false
        }
        Err(Refused::Invalid(e)) => {
            // Not taken again until the files change once more.
            *seen = files;
            audit::warn(&format!(
                "cluster: renewed node certificate refused, the current one stays: {e}"
            ));
            false
        }
    }
}

/// The identity a node starts with. One that becomes valid within [`ISSUER_SKEW`] is taken
/// (there is no other yet; peers accept it from its `notBefore` on and the links are dialled
/// again until then) instead of ending the start.
fn first_identity(
    cfg: &Cluster,
    provider: &rustls::crypto::CryptoProvider,
    roots: &RootCertStore,
    now: rustls::pki_types::UnixTime,
) -> Result<rustls::sign::CertifiedKey, String> {
    let load = |at| {
        certified(
            &cfg.certificate,
            &cfg.private_key,
            &cfg.node,
            provider,
            roots,
            at,
        )
    };
    match load(now) {
        Err(Refused::NotYet(from)) => {
            audit::warn(&format!(
                "cluster: node certificate valid only in {} s (the issuer's clock is ahead)",
                from.saturating_sub(now.as_secs())
            ));
            load(rustls::pki_types::UnixTime::since_unix_epoch(
                Duration::from_secs(from),
            ))
            .map_err(String::from)
        }
        r => r.map_err(String::from),
    }
}

/// TLS for both directions and the node identity that [`refresh_identity`] renews.
type NodeTls = (Arc<ServerConfig>, Arc<ClientConfig>, Arc<NodeIdentity>);

/// TLS for both directions: our node certificate, peers only from the cluster CA.
pub fn tls_with(cfg: &Cluster) -> Result<NodeTls, String> {
    let provider = Arc::new(crate::tls::provider());
    let roots = Arc::new(roots(&cfg.ca)?);
    let versions: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        roots.clone(),
        provider.clone(),
    )
    .build()
    .map_err(|e| format!("{}: {e}", cfg.ca.display()))?;
    let files = read_files(&cfg.certificate, &cfg.private_key).unwrap_or_default();
    let ck = first_identity(cfg, &provider, &roots, rustls::pki_types::UnixTime::now())?;
    let id = Arc::new(NodeIdentity {
        current: std::sync::RwLock::new(Arc::new(ck)),
        files: Mutex::new(files),
        roots: roots.clone(),
    });
    let server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(id.clone());
    let client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_client_cert_resolver(id.clone());
    Ok((Arc::new(server), Arc::new(client), id))
}

/// Does `cert` name `node` as a DNS name? (The chain was already checked by rustls.)
pub fn certificate_names(cert: &CertificateDer<'_>, node: &str) -> bool {
    let Ok(ee) = webpki::EndEntityCert::try_from(cert) else {
        return false;
    };
    let Ok(name) = ServerName::try_from(node) else {
        return false;
    };
    ee.verify_is_valid_for_subject_name(&name).is_ok()
}

/// What the node sessions share: configuration, membership, the core's channel (proxied SIP
/// crosses there) and which session currently stands for a node.
struct Ctx {
    cfg: Arc<Cluster>,
    shared: Shared,
    endpoints: Arc<AtomicU64>,
    core: Option<mpsc::Sender<ToCore>>,
    current: Mutex<HashMap<String, u64>>,
}

/// Messages queued for one node at most (the core drops the link beyond, like a slow client).
const PEER_QUEUE: usize = 16_384;

/// Starts the cluster: listener, dialers, timers. Returns the shared membership. `core`: where
/// proxied SIP from other nodes goes (`None` in tests of the membership alone).
pub async fn start(
    cfg: Arc<Cluster>,
    endpoints: Arc<AtomicU64>,
    core: Option<mpsc::Sender<ToCore>>,
) -> Result<Shared, String> {
    let membership = Membership::new(cfg.membership()).map_err(|e| format!("cluster: {e:?}"))?;
    let shared: Shared = Arc::new(Mutex::new(membership));
    let ctx = Arc::new(Ctx {
        cfg: cfg.clone(),
        shared: shared.clone(),
        endpoints: endpoints.clone(),
        core,
        current: Mutex::new(HashMap::new()),
    });
    let (server, client, id) = tls_with(&cfg)?;
    keep_identity(cfg.clone(), id);
    let listener = TcpListener::bind(cfg.listen)
        .await
        .map_err(|e| format!("cluster {}: {e}", cfg.listen))?;
    audit::info(&format!(
        "cluster: node {} listening on {} ({} node(s) configured)",
        cfg.node,
        cfg.listen,
        cfg.nodes.len()
    ));
    {
        let ctx = ctx.clone();
        let acceptor = tokio_rustls::TlsAcceptor::from(server);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, peer)) = listener.accept().await else {
                    continue;
                };
                let (ctx, acceptor) = (ctx.clone(), acceptor.clone());
                tokio::spawn(async move {
                    if let Some((tls, names)) = accept(&acceptor, tcp, peer, "cluster").await {
                        session(tls, peer, None, &names, &ctx).await;
                    }
                });
            }
        });
    }
    for peer in cfg.nodes.iter().filter(|n| n.id > cfg.node) {
        let (ctx, client) = (ctx.clone(), client.clone());
        let (id, address) = (peer.id.clone(), peer.address.clone());
        tokio::spawn(async move {
            let connector = tokio_rustls::TlsConnector::from(client);
            let Ok(name) = ServerName::try_from(id.clone()) else {
                audit::warn(&format!("cluster: node id {id} is no TLS server name"));
                return;
            };
            let mut backoff = 1u64;
            loop {
                if let Some((tls, addr)) = dial(&connector, &name, &address).await {
                    backoff = 1;
                    // The TLS server name already proved the id.
                    session(tls, addr, Some(&id), &|_| true, &ctx).await;
                }
                back_off(&mut backoff, MAX_BACKOFF).await;
            }
        });
    }
    {
        let shared = shared.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(1));
            loop {
                t.tick().await;
                let changes = match shared.lock() {
                    Ok(mut m) => m.tick(now()),
                    Err(_) => return,
                };
                report(&changes);
            }
        });
    }
    Ok(shared)
}

pub(crate) fn report(changes: &[Change]) {
    for c in changes {
        match c {
            Change::Up(n) => audit::info(&format!("cluster: node {n} up")),
            Change::Down(n) => audit::warn(&format!("cluster: node {n} down")),
            Change::Map { epoch, moved } => audit::info(&format!(
                "cluster: partition map {epoch}, {moved} partition(s) moved"
            )),
        }
    }
}

/// Renews the node identity from its files every [`IDENTITY_CHECK`] (a renewed certificate is
/// taken without a restart).
pub(crate) fn keep_identity(cfg: Arc<Cluster>, id: Arc<NodeIdentity>) {
    tokio::spawn(async move {
        let mut t = tokio::time::interval(IDENTITY_CHECK);
        t.tick().await;
        loop {
            t.tick().await;
            let (cfg, id) = (cfg.clone(), id.clone());
            let _ = tokio::task::spawn_blocking(move || refresh_identity(&cfg, &id)).await;
        }
    });
}

/// Waits `backoff` seconds before the next dial, then doubles it up to `max`. The jitter from
/// the clock's sub-second part keeps restarted nodes from dialling in step.
pub(crate) async fn back_off(backoff: &mut u64, max: u64) {
    let jitter = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::from(d.subsec_millis()))
        .unwrap_or(0);
    tokio::time::sleep(Duration::from_millis(
        backoff.saturating_mul(1000).saturating_add(jitter),
    ))
    .await;
    *backoff = backoff.saturating_mul(2).min(max);
}

/// One dial within [`HANDSHAKE`]: TCP to `address`, TLS with server name `name`.
pub(crate) async fn dial(
    connector: &tokio_rustls::TlsConnector,
    name: &ServerName<'static>,
    address: &str,
) -> Option<(tokio_rustls::client::TlsStream<TcpStream>, SocketAddr)> {
    let attempt = async {
        let tcp = TcpStream::connect(address).await.ok()?;
        let _ = tcp.set_nodelay(true);
        let addr = tcp.peer_addr().ok()?;
        Some((connector.connect(name.clone(), tcp).await.ok()?, addr))
    };
    tokio::time::timeout(HANDSHAKE, attempt)
        .await
        .ok()
        .flatten()
}

/// The TLS of an accepted connection within [`HANDSHAKE`] (`what`: the log's prefix), and
/// whether its client certificate names a claimed id.
pub(crate) async fn accept(
    acceptor: &tokio_rustls::TlsAcceptor,
    tcp: TcpStream,
    peer: SocketAddr,
    what: &str,
) -> Option<(
    tokio_rustls::server::TlsStream<TcpStream>,
    impl Fn(&str) -> bool + Send + Sync + 'static,
)> {
    let _ = tcp.set_nodelay(true);
    let Ok(Ok(tls)) = tokio::time::timeout(HANDSHAKE, acceptor.accept(tcp)).await else {
        audit::warn(&format!("{what}: TLS with {peer} failed"));
        return None;
    };
    let cert = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .cloned();
    let names = move |claimed: &str| cert.as_ref().is_some_and(|c| certificate_names(c, claimed));
    Some((tls, names))
}

/// Our `Hello`: versions `min` up to ours.
pub(crate) fn hello(cfg: &Cluster, min: u16) -> Msg {
    Msg::Hello {
        node: cfg.node.clone(),
        min,
        max: proto::VERSION_MAX,
    }
}

/// Writes one frame within `silence`, flush included: a peer that reads nothing any more ends
/// the link.
pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(
    wr: &mut W,
    frame: &[u8],
    silence: Duration,
) -> Result<(), String> {
    let sent = async {
        wr.write_all(frame).await?;
        wr.flush().await
    };
    match tokio::time::timeout(silence, sent).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("write timed out".to_string()),
    }
}

/// The next frame within `silence` (measured from the last one received), at most of the
/// negotiated `version`.
pub(crate) async fn next_frame<R: AsyncRead + Unpin>(
    rd: &mut R,
    dec: &mut Decoder,
    buf: &mut [u8],
    silence: Duration,
    version: u16,
) -> Result<Msg, String> {
    let m = match tokio::time::timeout(silence, read_msg(rd, dec, buf)).await {
        Ok(m) => m?,
        Err(_) => return Err("silent".to_string()),
    };
    if proto::version_of(&m) > version {
        return Err("frame above the negotiated version".to_string());
    }
    Ok(m)
}

pub(crate) async fn read_msg<R: AsyncRead + Unpin>(
    r: &mut R,
    d: &mut Decoder,
    buf: &mut [u8],
) -> Result<Msg, String> {
    loop {
        if let Some(m) = d.next_message().map_err(|e| format!("{e:?}"))? {
            return Ok(m);
        }
        let n = r.read(buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("closed".into());
        }
        d.push(buf.get(..n).unwrap_or_default())
            .map_err(|e| format!("{e:?}"))?;
    }
}

pub(crate) async fn send<W: AsyncWrite + Unpin>(w: &mut W, m: &Msg) -> Result<(), String> {
    w.write_all(&proto::encode(m))
        .await
        .map_err(|e| e.to_string())?;
    w.flush().await.map_err(|e| e.to_string())
}

/// One node-to-node connection after TLS: `Hello` both ways, then heartbeats until it ends.
/// `expected`: the dialled node; `None` when accepting (then `names` checks the claimed id).
async fn session<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    addr: SocketAddr,
    expected: Option<&str>,
    names: &(dyn Fn(&str) -> bool + Sync),
    ctx: &Ctx,
) {
    let (cfg, shared, endpoints) = (&*ctx.cfg, &ctx.shared, &*ctx.endpoints);
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut dec = Decoder::default();
    let mut buf = vec![0u8; 4096];
    let greeting = async {
        send(&mut wr, &hello(cfg, proto::VERSION_MIN)).await?;
        read_msg(&mut rd, &mut dec, &mut buf).await
    };
    let (peer, version) = match tokio::time::timeout(HANDSHAKE, greeting).await {
        Ok(Ok(Msg::Hello { node, min, max })) => {
            let known = cfg.nodes.iter().any(|n| n.id == node) && node != cfg.node;
            let side_ok = match expected {
                Some(e) => node == e,
                // Only nodes with a smaller id dial us; the certificate must name the id.
                None => node < cfg.node && names(&node),
            };
            match proto::negotiate(min, max) {
                Some(v) if known && side_ok => (node, v),
                _ => {
                    audit::warn(&format!(
                        "cluster: refused a peer claiming {:?} (unknown, wrong certificate or no common version)",
                        node.chars().take(32).collect::<String>()
                    ));
                    let _ = send(&mut wr, &Msg::Bye).await;
                    return;
                }
            }
        }
        _ => {
            audit::warn("cluster: no hello from a peer");
            return;
        }
    };
    audit::info(&format!(
        "cluster: connected to {peer} (protocol {version})"
    ));
    // The core sees the node as one more connection: proxied SIP goes out as frames.
    let conn = peer_conn(cfg, &peer);
    let generation = match ctx.current.lock() {
        Ok(mut c) => {
            let g = c.get(&peer).copied().unwrap_or(0).wrapping_add(1);
            c.insert(peer.clone(), g);
            g
        }
        Err(_) => return,
    };
    let (tx, mut from_core) = mpsc::channel::<ToConn>(PEER_QUEUE);
    let queued = Arc::new(AtomicUsize::new(0));
    if let (Some(core), Some(conn)) = (&ctx.core, conn) {
        if core
            .send(ToCore::Opened(conn, addr, tx, queued.clone()))
            .await
            .is_err()
        {
            return;
        }
    }
    let limits = commscraft_sip_msg::Limits::default();
    let mut tick = tokio::time::interval(Duration::from_secs(cfg.heartbeat));
    let silence = Duration::from_secs(cfg.down_after);
    // Writing and reading run side by side: a write that waits for the peer to read must never
    // stop us from reading, or two nodes sending a burst to each other at once (a presence
    // wave) wait for each other forever with full TCP buffers. A write that does not finish
    // within the silence limit ends the link (the peer reads nothing any more).
    let writer = async {
        let mut seq = 0u64;
        loop {
            let frame = tokio::select! {
                _ = tick.tick() => {
                    seq = seq.wrapping_add(1);
                    let draining = shared.lock().map(|m| m.draining()).unwrap_or(false);
                    proto::encode(&Msg::Heartbeat {
                        seq,
                        draining,
                        endpoints: u32::try_from(endpoints.load(Ordering::Relaxed)).unwrap_or(u32::MAX),
                    })
                }
                out = from_core.recv(), if ctx.core.is_some() => match out {
                    Some(ToConn::Bytes { data, .. }) => {
                        queued.fetch_sub(data.len(), Ordering::AcqRel);
                        if data.len() > proto::MAX_SIP {
                            audit::warn("cluster: a SIP message too large for the link was dropped");
                            continue;
                        }
                        proto::encode(&Msg::Sip(data))
                    }
                    Some(ToConn::SignedIn) => continue,
                    Some(ToConn::Frame(frame)) => {
                        queued.fetch_sub(frame.len(), Ordering::AcqRel);
                        // A node of an older version would close the link on it (rolling
                        // update): what it cannot read is not sent.
                        if proto::frame_version(&frame) > version {
                            continue;
                        }
                        frame
                    }
                    // The core dropped the link (queue full): reconnect.
                    None => return "send queue full".to_string(),
                },
            };
            if let Err(e) = write_frame(&mut wr, &frame, silence).await {
                return e;
            }
        }
    };
    let reader = async {
        loop {
            // Silence is measured from the last frame received, not from our own heartbeats.
            let m = match next_frame(&mut rd, &mut dec, &mut buf, silence, version).await {
                Ok(m) => m,
                Err(e) => return e,
            };
            match m {
                Msg::Heartbeat { draining, .. } => {
                    let changes = match shared.lock() {
                        Ok(mut ms) => ms.on_heartbeat(&peer, version, draining, now()),
                        Err(_) => return "state".to_string(),
                    };
                    report(&changes);
                }
                Msg::Sip(bytes) => {
                    // Parsed with the same limits as client messages; a node that sends
                    // something unparsable is cut off (fail closed).
                    let Ok(m) = commscraft_sip_msg::parse(&bytes, &limits) else {
                        return "unparsable SIP".to_string();
                    };
                    if let (Some(core), Some(conn)) = (&ctx.core, conn) {
                        if core.send(ToCore::Message(conn, m)).await.is_err() {
                            return "core gone".to_string();
                        }
                    }
                }
                m @ (Msg::Watch(_)
                | Msg::Unwatch(_)
                | Msg::AddSubscriber { .. }
                | Msg::State(_)
                | Msg::ChatPost(_)
                | Msg::Chat(_)
                | Msg::RoomsChanged
                | Msg::RoomUsers { .. }
                | Msg::UsersChanged { .. }) => {
                    if let (Some(core), Some(conn)) = (&ctx.core, conn) {
                        if core.send(ToCore::Cluster(conn, m)).await.is_err() {
                            return "core gone".to_string();
                        }
                    }
                }
                Msg::Bye => return "bye".to_string(),
                Msg::Hello { .. } => return "second hello".to_string(),
                // Front ends do not exchange A/V legs; that is the media nodes' link.
                Msg::AvJoin { .. }
                | Msg::AsJoin { .. }
                | Msg::AvReoffer { .. }
                | Msg::AvAnswer { .. }
                | Msg::AvLeave { .. }
                | Msg::AvHeard { .. }
                | Msg::AvFailed { .. }
                | Msg::AvSource { .. } => return "A/V frame between front ends".to_string(),
            }
        }
    };
    let reason = tokio::select! {
        r = writer => r,
        r = reader => r,
    };
    // Only the session that stands for the node now closes it in the core (a newer
    // connection of the same node may have replaced this one).
    let latest = ctx
        .current
        .lock()
        .map(|c| c.get(&peer) == Some(&generation))
        .unwrap_or(false);
    if let (true, Some(core), Some(conn)) = (latest, &ctx.core, conn) {
        let _ = core.send(ToCore::Closed(conn)).await;
    }
    let changes = match shared.lock() {
        Ok(mut m) => m.on_lost(&peer),
        Err(_) => Vec::new(),
    };
    audit::info(&format!("cluster: connection to {peer} ended ({reason})"));
    report(&changes);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::config::ClusterNode;
    use std::path::PathBuf;

    fn data(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("src/testdata")
            .join(name)
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn config(node: &str, ports: &[(&str, u16)]) -> Cluster {
        let port = ports.iter().find(|(n, _)| *n == node).unwrap().1;
        Cluster {
            node: node.into(),
            listen: format!("127.0.0.1:{port}").parse().unwrap(),
            ca: data("cluster-ca.pem"),
            certificate: data(&format!("cluster-{node}.pem")),
            private_key: data(&format!("cluster-{node}-key.pem")),
            heartbeat: 1,
            down_after: 3,
            hand_over_per_second: 20,
            drain_seconds: 60,
            media: Vec::new(),
            media_legs: 500,
            nodes: ports
                .iter()
                .map(|(n, p)| ClusterNode {
                    id: (*n).into(),
                    address: format!("127.0.0.1:{p}"),
                    sip: format!("{n}.example.org:5061"),
                })
                .collect(),
        }
    }

    fn up(m: &Shared, peer: &str) -> bool {
        m.lock().unwrap().member(peer).unwrap().state
            == commscraft_core_cluster::membership::State::Up
    }

    async fn wait_until(what: &str, f: impl Fn() -> bool) {
        let mut waited = 0;
        while !f() {
            assert!(waited < 100, "{what}");
            tokio::time::sleep(Duration::from_millis(100)).await;
            waited += 1;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_draining_node_hands_its_users_to_the_others_over_mutual_tls() {
        use commscraft_core_frontend::Home;
        let ports = [("fe01", free_port()), ("fe02", free_port())];
        let ep = Arc::new(AtomicU64::new(0));
        let ca = Arc::new(config("fe01", &ports));
        let cb = Arc::new(config("fe02", &ports));
        let a = start(ca.clone(), ep.clone(), None).await.unwrap();
        let b = start(cb.clone(), ep, None).await.unwrap();
        wait_until("nodes did not find each other", || {
            up(&a, "fe02") && up(&b, "fe01")
        })
        .await;
        // A user at home on fe02.
        let aor = (0..10_000)
            .map(|i| format!("sip:user{i}@example.test"))
            .find(|u| b.lock().unwrap().is_home(u))
            .unwrap();
        let (home_a, home_b) = (
            ClusterHome::new(a.clone(), ca),
            ClusterHome::new(b.clone(), cb),
        );
        assert_eq!(home_b.elsewhere(&aor), None);
        assert_eq!(
            home_a.elsewhere(&aor).as_deref(),
            Some("sip:fe02.example.org:5061;transport=tls")
        );
        // Presence asks the same question: fe01 keeps a replica of the user, fe02 the original.
        let (local_a, local_b) = (home_a.local(), home_b.local());
        assert!(!local_a(&aor) && local_b(&aor));
        // fe02 drains: it stays up but the next heartbeat hands all partitions to fe01; fe02
        // now sends the user to fe01 (its hand-over and redirects), fe01 serves the user.
        let _ = b.lock().unwrap().set_draining(true);
        wait_until("fe01 did not take over", || {
            a.lock().unwrap().map().owned_by("fe01")
                == commscraft_core_cluster::partition::PARTITIONS as usize
        })
        .await;
        assert!(up(&a, "fe02"));
        assert_eq!(a.lock().unwrap().map(), b.lock().unwrap().map());
        assert_eq!(
            home_b.elsewhere(&aor).as_deref(),
            Some("sip:fe01.example.org:5061;transport=tls")
        );
        assert_eq!(home_a.elsewhere(&aor), None);
        assert!(local_a(&aor) && !local_b(&aor));
        // Draining called off: fe02 is the user's home again on both nodes.
        let _ = b.lock().unwrap().set_draining(false);
        wait_until("fe02 did not come back", || {
            a.lock().unwrap().map().owned_by("fe02") > 0
        })
        .await;
        assert_eq!(home_b.elsewhere(&aor), None);
        assert_eq!(
            home_a.elsewhere(&aor).as_deref(),
            Some("sip:fe02.example.org:5061;transport=tls")
        );
    }

    /// SRV-SR-37: a renewed node certificate is taken while the node runs (new handshakes use
    /// it, mutual TLS keeps working); one for another node, from another CA or not matching the
    /// key is refused and the current one stays; one from an issuer whose clock is a little
    /// ahead is taken at the start and at the next check.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_renewed_node_certificate_is_taken_and_a_wrong_one_refused() {
        let dir = std::env::temp_dir().join(format!("cc-renew-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let put = |cert: &str, key: &str| {
            std::fs::copy(data(cert), dir.join("tls.crt")).unwrap();
            std::fs::copy(data(key), dir.join("tls.key")).unwrap();
        };
        put("renew-fe01-a.pem", "renew-fe01-a-key.pem");
        let ports = [("fe01", free_port()), ("fe02", free_port())];
        let mut c1 = config("fe01", &ports);
        c1.ca = data("renew-ca.pem");
        c1.certificate = dir.join("tls.crt");
        c1.private_key = dir.join("tls.key");
        let mut c2 = config("fe02", &ports);
        c2.ca = data("renew-ca.pem");
        c2.certificate = data("renew-fe02.pem");
        c2.private_key = data("renew-fe02-key.pem");
        let (server, _, id) = tls_with(&c1).unwrap();
        let der = |f: &str| CertificateDer::from_pem_file(data(f)).unwrap();
        let current = |id: &NodeIdentity| id.get().cert.first().unwrap().clone();
        assert_eq!(current(&id), der("renew-fe01-a.pem"));
        assert!(!refresh_identity(&c1, &id), "unchanged files");
        // Wrong node, wrong CA, key of another certificate: refused, A stays.
        for (cert, key) in [
            ("renew-fe02.pem", "renew-fe02-key.pem"),
            ("cluster-rogue.pem", "cluster-rogue-key.pem"),
            ("renew-fe01-b.pem", "renew-fe01-a-key.pem"),
        ] {
            put(cert, key);
            assert!(!refresh_identity(&c1, &id), "{cert}");
            assert_eq!(current(&id), der("renew-fe01-a.pem"));
        }
        // The issuer's clock a little ahead (cert-manager sets notBefore to its own time): B a
        // second before its notBefore stays unseen and A stays; at the next check B is taken.
        // At the start such a certificate is taken; more than the skew ahead it is refused.
        const NOT_BEFORE: u64 = 1_797_911_610; // of the renew-* test certificates
        let at = |t: u64| rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(t));
        let a = current(&id);
        put("renew-fe01-b.pem", "renew-fe01-b-key.pem");
        let (provider, roots) = (crate::tls::provider(), roots(&c1.ca).unwrap());
        assert!(first_identity(&c1, &provider, &roots, at(NOT_BEFORE - 1)).is_ok());
        assert!(first_identity(&c1, &provider, &roots, at(NOT_BEFORE - ISSUER_SKEW - 1)).is_err());
        assert!(!refresh_identity_at(&c1, &id, at(NOT_BEFORE - 1)));
        assert_eq!(current(&id), a);
        // The renewal: B is taken (the same files, looked at again).
        assert!(refresh_identity(&c1, &id));
        assert_eq!(current(&id), der("renew-fe01-b.pem"));
        // fe02 connects to fe01 with mutual TLS and sees B.
        let listener = TcpListener::bind(c1.listen).await.unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(server);
        let accept = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let s = acceptor.accept(tcp).await.unwrap();
            s.get_ref().1.peer_certificates().unwrap()[0].clone()
        });
        let (_, client, _) = tls_with(&c2).unwrap();
        let tcp = TcpStream::connect(c1.listen).await.unwrap();
        let s = tokio_rustls::TlsConnector::from(client)
            .connect(ServerName::try_from("fe01").unwrap(), tcp)
            .await
            .unwrap();
        assert_eq!(
            s.get_ref().1.peer_certificates().unwrap()[0],
            der("renew-fe01-b.pem")
        );
        assert_eq!(accept.await.unwrap(), der("renew-fe02.pem"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn certificates_name_their_node() {
        let cert =
            |n: &str| CertificateDer::from_pem_file(data(&format!("cluster-{n}.pem"))).unwrap();
        assert!(certificate_names(&cert("fe01"), "fe01"));
        assert!(!certificate_names(&cert("fe01"), "fe02"));
        assert!(certificate_names(&cert("fe02"), "fe02"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_nodes_agree_over_mutual_tls_and_impostors_are_refused() {
        let ports = [("fe01", free_port()), ("fe02", free_port())];
        let ep = Arc::new(AtomicU64::new(0));
        let a = start(Arc::new(config("fe01", &ports)), ep.clone(), None)
            .await
            .unwrap();
        let b = start(Arc::new(config("fe02", &ports)), ep, None)
            .await
            .unwrap();
        let mut waited = 0;
        while !(up(&a, "fe02") && up(&b, "fe01")) {
            assert!(waited < 100, "nodes did not find each other");
            tokio::time::sleep(Duration::from_millis(100)).await;
            waited += 1;
        }
        {
            let (a, b) = (a.lock().unwrap(), b.lock().unwrap());
            assert_eq!(a.map(), b.map());
            let (pa, pb) = (a.map().owned_by("fe01"), a.map().owned_by("fe02"));
            assert_eq!(
                pa + pb,
                commscraft_core_cluster::partition::PARTITIONS as usize
            );
            assert!(pa > 0 && pb > 0);
        }
        // A valid cluster certificate of fe02 claiming to be fe01: refused with Bye.
        let roots = Arc::new(roots(&data("cluster-ca.pem")).unwrap());
        let (chain, key) =
            identity(&data("cluster-fe02.pem"), &data("cluster-fe02-key.pem")).unwrap();
        let client = ClientConfig::builder_with_provider(Arc::new(crate::tls::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_client_auth_cert(chain, key)
            .unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", ports[1].1)).await.unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(ServerName::try_from("fe02").unwrap(), tcp)
            .await
            .unwrap();
        let hello = Msg::Hello {
            node: "fe01".into(),
            min: 1,
            max: 1,
        };
        send(&mut tls, &hello).await.unwrap();
        let mut d = Decoder::default();
        let mut buf = vec![0u8; 4096];
        let first = read_msg(&mut tls, &mut d, &mut buf).await.unwrap();
        assert!(matches!(first, Msg::Hello { .. }));
        assert_eq!(
            read_msg(&mut tls, &mut d, &mut buf).await.unwrap(),
            Msg::Bye
        );
        // A certificate of another CA does not even finish the handshake.
        let (chain, key) =
            identity(&data("cluster-rogue.pem"), &data("cluster-rogue-key.pem")).unwrap();
        let client = ClientConfig::builder_with_provider(Arc::new(crate::tls::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(chain, key)
            .unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", ports[1].1)).await.unwrap();
        let r = async {
            let mut tls = tokio_rustls::TlsConnector::from(Arc::new(client))
                .connect(ServerName::try_from("fe02").unwrap(), tcp)
                .await?;
            // TLS 1.3: the client certificate is checked after the client's Finished.
            send(&mut tls, &hello)
                .await
                .map_err(std::io::Error::other)?;
            let mut d = Decoder::default();
            read_msg(&mut tls, &mut d, &mut buf)
                .await
                .map_err(std::io::Error::other)
        }
        .await;
        assert!(r.is_err(), "{r:?}");
        // The real pair is still up and agreeing.
        assert!(up(&a, "fe02") && up(&b, "fe01"));
    }

    async fn wait(rx: &mut mpsc::Receiver<ToCore>) -> ToCore {
        tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn proxied_sip_crosses_the_link_into_the_other_core() {
        let ports = [("fe01", free_port()), ("fe02", free_port())];
        let ep = Arc::new(AtomicU64::new(0));
        let (a_tx, mut a_rx) = mpsc::channel::<ToCore>(16);
        let (b_tx, mut b_rx) = mpsc::channel::<ToCore>(16);
        let ca = Arc::new(config("fe01", &ports));
        let _a = start(ca.clone(), ep.clone(), Some(a_tx)).await.unwrap();
        let _b = start(Arc::new(config("fe02", &ports)), ep, Some(b_tx))
            .await
            .unwrap();
        // Each core sees the other node as one connection, with its fixed id.
        let ToCore::Opened(conn_a, _, to_b, _) = wait(&mut a_rx).await else {
            panic!("no link on fe01");
        };
        // Kept: dropping a link's sender is how a core closes it.
        let ToCore::Opened(conn_b, _, _to_a, _) = wait(&mut b_rx).await else {
            panic!("no link on fe02");
        };
        assert_eq!(Some(conn_a), peer_conn(&ca, "fe02"));
        assert_eq!(Some(conn_b), peer_conn(&ca, "fe01"));
        assert_ne!(conn_a, conn_b);
        let raw = b"MESSAGE sip:bob@example.test SIP/2.0\r\nVia: SIP/2.0/TLS fe01.example.org:5061;branch=z9hG4bK1\r\nFrom: <sip:alice@example.test>;tag=1\r\nTo: <sip:bob@example.test>\r\nCall-ID: x\r\nCSeq: 1 MESSAGE\r\nContent-Length: 0\r\n\r\n";
        to_b.try_send(ToConn::Bytes {
            data: raw.to_vec(),
            success: false,
        })
        .map_err(|_| "queue")
        .unwrap();
        match wait(&mut b_rx).await {
            ToCore::Message(c, m) => {
                assert_eq!(c, conn_b);
                assert_eq!(m.method(), Some("MESSAGE"));
            }
            _ => panic!("no message on fe02"),
        }
        // Presence frames go the same way and arrive as cluster messages.
        let watch = Msg::Watch("sip:bob@example.test".into());
        to_b.try_send(ToConn::Frame(proto::encode(&watch)))
            .map_err(|_| "queue")
            .unwrap();
        match wait(&mut b_rx).await {
            ToCore::Cluster(c, m) => assert_eq!((c, m), (conn_b, watch)),
            _ => panic!("no cluster message on fe02"),
        }
        // The core of fe01 drops the link (as on a full queue): fe02's core sees it closed.
        drop(to_b);
        loop {
            match wait(&mut b_rx).await {
                ToCore::Closed(c) => {
                    assert_eq!(c, conn_b);
                    break;
                }
                // fe01 may dial again quickly and open a new link.
                _ => continue,
            }
        }
    }

    /// Rolling update: a node of protocol version 1 never gets a frame of version 2 (it would
    /// close the link on it), and a version 2 frame on a link agreed at version 1 closes it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_version_1_node_gets_no_version_2_frames() {
        let ports = [("fe01", free_port()), ("fe02", free_port())];
        let (b_tx, mut b_rx) = mpsc::channel::<ToCore>(16);
        let _b = start(
            Arc::new(config("fe02", &ports)),
            Arc::new(AtomicU64::new(0)),
            Some(b_tx),
        )
        .await
        .unwrap();
        // fe01 of an older build: its own certificate, protocol 1 only.
        let roots = Arc::new(roots(&data("cluster-ca.pem")).unwrap());
        let (chain, key) =
            identity(&data("cluster-fe01.pem"), &data("cluster-fe01-key.pem")).unwrap();
        let client = ClientConfig::builder_with_provider(Arc::new(crate::tls::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(chain, key)
            .unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", ports[1].1)).await.unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(ServerName::try_from("fe02").unwrap(), tcp)
            .await
            .unwrap();
        let hello = Msg::Hello {
            node: "fe01".into(),
            min: 1,
            max: 1,
        };
        send(&mut tls, &hello).await.unwrap();
        let mut d = Decoder::default();
        let mut buf = vec![0u8; 4096];
        assert!(matches!(
            read_msg(&mut tls, &mut d, &mut buf).await.unwrap(),
            Msg::Hello { .. }
        ));
        let to_old = loop {
            if let ToCore::Opened(_, _, tx, _) = wait(&mut b_rx).await {
                break tx;
            }
        };
        // The core of fe02 sends a room chat, then a watch: only the watch arrives.
        let chat = Msg::RoomsChanged;
        let watch = Msg::Watch("sip:bob@example.test".into());
        for m in [&chat, &watch] {
            to_old
                .try_send(ToConn::Frame(proto::encode(m)))
                .map_err(|_| "queue")
                .unwrap();
        }
        loop {
            let m = tokio::time::timeout(
                Duration::from_secs(10),
                read_msg(&mut tls, &mut d, &mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_ne!(m, chat);
            if m == watch {
                break;
            }
        }
        // A version 2 frame from the old node's side ends the link.
        send(&mut tls, &chat).await.unwrap();
        loop {
            match wait(&mut b_rx).await {
                ToCore::Closed(_) => break,
                ToCore::Cluster(_, m) => panic!("taken: {m:?}"),
                _ => {}
            }
        }
    }

    /// Both nodes send a burst larger than the TCP buffers to each other at the same time (as
    /// in a presence wave): every frame arrives and the nodes stay up. Reading and writing in
    /// one loop used to wait for each other on both sides until the nodes called each other
    /// down, for good.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_burst_both_ways_at_once_does_not_stall_the_link() {
        const N: usize = 600;
        let ports = [("fe01", free_port()), ("fe02", free_port())];
        let ep = Arc::new(AtomicU64::new(0));
        let (a_tx, mut a_rx) = mpsc::channel::<ToCore>(16);
        let (b_tx, mut b_rx) = mpsc::channel::<ToCore>(16);
        let a = start(Arc::new(config("fe01", &ports)), ep.clone(), Some(a_tx))
            .await
            .unwrap();
        let b = start(Arc::new(config("fe02", &ports)), ep, Some(b_tx))
            .await
            .unwrap();
        let ToCore::Opened(_, _, to_b, _) = wait(&mut a_rx).await else {
            panic!("no link on fe01");
        };
        let ToCore::Opened(_, _, to_a, _) = wait(&mut b_rx).await else {
            panic!("no link on fe02");
        };
        // About 32 KiB per frame, some 19 MiB each way.
        let state = Msg::State(proto::PresenceState {
            aor: "sip:bob@example.test".into(),
            containers: Vec::new(),
            instances: (0..8)
                .map(|k| (2, "state".to_string(), k, 1, "x".repeat(4000)))
                .collect(),
        });
        let frame = proto::encode(&state);
        // Both "cores" read what arrives, as the real core does.
        let count = |mut rx: mpsc::Receiver<ToCore>| {
            tokio::spawn(async move {
                let mut n = 0;
                while n < N {
                    match tokio::time::timeout(Duration::from_secs(20), rx.recv()).await {
                        Ok(Some(ToCore::Cluster(_, _))) => n += 1,
                        Ok(Some(_)) => {}
                        _ => break,
                    }
                }
                (n, rx)
            })
        };
        let (got_a, got_b) = (count(a_rx), count(b_rx));
        for _ in 0..N {
            to_b.send(ToConn::Frame(frame.clone()))
                .await
                .map_err(|_| "queue")
                .unwrap();
            to_a.send(ToConn::Frame(frame.clone()))
                .await
                .map_err(|_| "queue")
                .unwrap();
        }
        let (n_a, _ra) = got_a.await.unwrap();
        let (n_b, _rb) = got_b.await.unwrap();
        assert_eq!((n_a, n_b), (N, N));
        assert!(up(&a, "fe02") && up(&b, "fe01"));
    }
}
