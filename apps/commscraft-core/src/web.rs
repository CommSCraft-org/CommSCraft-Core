//! HTTPS adapter: the admin API (mutual TLS) and Autodiscover, both HTTP/1.1 over rustls with
//! hyper. The services themselves are the sans-I/O functions of `commscraft-core-web`.
//!
//! Bounds (all input is hostile): connections per listener, 10 s for the TLS handshake and for
//! the request head, 60 s per connection, 64 KiB per request body, no keep-alive beyond that.

use crate::audit;
use crate::config::{Config, Directory};
use commscraft_core_frontend::Source;
use commscraft_core_store::Store;
use commscraft_core_web::admin::{self, Admin, Status};
use commscraft_core_web::autodiscover;
use commscraft_core_web::certprov::{self, Step};
use commscraft_core_web::{abs, dlx};
use commscraft_core_web::{Request, Response};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_BODY: usize = 64 * 1024;

/// State shared between the SIP core task and the HTTPS services.
#[derive(Clone)]
pub struct Shared {
    pub cfg: Arc<Config>,
    pub directory: Arc<RwLock<Directory>>,
    pub status: Arc<Mutex<Status>>,
    pub store: Option<Store>,
    /// The certificate service for TLS-DSK, if configured.
    pub certprov: Option<Arc<CertService>>,
    /// The imported address book (DLX, ABS); replaced as a whole by each import.
    pub address_book: crate::ldap::SharedAddressBook,
    /// The address book prepared for DLX searches.
    pub dlx: Arc<RwLock<Arc<dlx::Index>>>,
    /// The address book file of the last import (ABS).
    pub abs: Arc<RwLock<Arc<abs::File>>>,
    /// Kerberos acceptor for `HTTP/<web_host>` of the address book services (with `[ldap]`).
    pub http_kerberos: Option<Arc<Mutex<commscraft_core_gssapi::KerberosAcceptor>>>,
    /// Access tokens of the OpenID Connect provider, when `[oidc]` is set (the verifier of the
    /// WebSocket, one replay cache; set once it exists).
    pub oidc: Arc<std::sync::OnceLock<Arc<crate::oidc::Verifier>>>,
    /// Wake-ups of the directory watch (SRV-SR-34).
    pub directory_events: Arc<crate::directory::Events>,
    /// Where the directory watch sends revocations for this node's relay (set when it runs).
    pub relay_revocations:
        Arc<std::sync::OnceLock<tokio::sync::mpsc::Sender<crate::directory::Revocation>>>,
    /// Fingerprints of the Core keys of end-to-end meetings, the current first (SRV-SR-53).
    pub core_keys: Arc<Vec<[u8; 48]>>,
    /// Revocations for the relays on the edges (SRV-SR-59), with `[edge_link]` and a relay.
    pub edge_revocations: Option<Arc<crate::directory::Recent>>,
    /// SRV-SR-02: failed sign-ins at the web services, per source.
    pub http_lockout: Arc<HttpLockout>,
}

/// SRV-SR-02: failed sign-ins at the HTTPS services (certificate service, address book
/// services; Negotiate and access tokens) counted per source with the SIP core's source policy
/// (GS++ BER.3.11): once a source reaches the threshold its further requests with credentials
/// get 429 with Retry-After (RFC 6585 §4) until the block ends; the block doubles up to its
/// longest. Identity is never proven on these failures, so nothing is counted per principal
/// (that would let anyone lock out anyone).
pub struct HttpLockout(Mutex<commscraft_core_frontend::lockout::Lockout<Source>>);

impl HttpLockout {
    pub fn new(policy: commscraft_core_frontend::LockoutPolicy) -> Self {
        Self(Mutex::new(commscraft_core_frontend::lockout::Lockout::new(
            policy,
            commscraft_core_frontend::MAX_TRACKED,
        )))
    }

    /// The answer for a blocked source, if `peer` is blocked at `now` (a poisoned lock refuses,
    /// fail closed).
    pub fn refuse(&self, peer: SocketAddr, now: u64) -> Option<Response> {
        let until = match self.0.lock() {
            Ok(l) => l.blocked_until(&Source::from(peer.ip()), now)?,
            Err(_) => now.saturating_add(1),
        };
        let mut r = Response::new(429, "text/plain", Vec::new());
        r.headers
            .push(("retry-after", until.saturating_sub(now).max(1).to_string()));
        Some(r)
    }

    /// A failed sign-in from `peer`; audits a block that starts now.
    pub fn failed(&self, peer: SocketAddr, now: u64) {
        let source = Source::from(peer.ip());
        let until = self.0.lock().ok().and_then(|mut l| l.failure(&source, now));
        if let Some(until) = until {
            audit::event(
                &commscraft_core_frontend::AuditEvent::Blocked {
                    conn: None,
                    subject: format!("web source {source}"),
                    until,
                },
                Some(peer),
            );
        }
    }
}

/// Issuer and HTTP Kerberos acceptor of the certificate service.
pub struct CertService {
    pub issuer: commscraft_core_certprov::CertIssuer,
    /// GSSAPI is blocking: used under the lock in `spawn_blocking`.
    pub kerberos: Mutex<commscraft_core_gssapi::KerberosAcceptor>,
}

impl CertService {
    pub fn from_config(cfg: &Config) -> Result<Option<Self>, String> {
        let Some(t) = &cfg.tls_dsk else {
            return Ok(None);
        };
        let read = |p: &std::path::Path| {
            std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
        };
        let issuer = commscraft_core_certprov::CertIssuer::from_pem(
            &read(&t.user_ca_certificate)?,
            &read(&t.user_ca_key)?,
            t.validity_days,
        )
        .map_err(|e| format!("tls_dsk: {e}"))?;
        let host = cfg.web_host().ok_or("tls_dsk needs [autodiscover]")?;
        let kerberos = http_kerberos(cfg, &host)?;
        Ok(Some(Self {
            issuer,
            kerberos: Mutex::new(kerberos),
        }))
    }
}

/// SRV-SR-47: the HTTP Kerberos acceptor of the web listener, verifying the TLS channel
/// binding of the listener's certificate (RFC 5929 `tls-server-end-point`).
pub(crate) fn http_kerberos(
    cfg: &Config,
    host: &str,
) -> Result<commscraft_core_gssapi::KerberosAcceptor, String> {
    let acceptor = commscraft_core_gssapi::KerberosAcceptor::http(host)?;
    let Some(a) = &cfg.autodiscover else {
        return Ok(acceptor);
    };
    let cert = a
        .certificate
        .clone()
        .unwrap_or_else(|| cfg.server.certificate.clone());
    let require = a.kerberos_channel_binding == crate::config::ChannelBinding::Require;
    let (chain, _) = crate::tls::identity(
        &cert,
        &a.private_key
            .clone()
            .unwrap_or_else(|| cfg.server.private_key.clone()),
    )?;
    let leaf = chain.first().ok_or("web certificate: empty chain")?;
    match commscraft_core_web::channel_binding::tls_server_end_point(leaf.as_ref()) {
        Ok(b) => Ok(acceptor.with_channel_binding(b, require)),
        Err(e) if require => Err(format!(
            "autodiscover: kerberos_channel_binding = \"require\", but {e}"
        )),
        Err(e) => {
            audit::warn(&format!("HTTP Negotiate without TLS channel binding: {e}"));
            Ok(acceptor)
        }
    }
}

impl Shared {
    pub fn set_address_book(&self, book: commscraft_core_store::AddressBook) {
        let index = Arc::new(dlx::Index::build(&book));
        if let Ok(mut w) = self.dlx.write() {
            *w = index;
        }
        let file = Arc::new(abs::File::build(&book));
        if let Ok(mut w) = self.abs.write() {
            *w = file;
        }
        if let Ok(mut w) = self.address_book.write() {
            *w = Arc::new(book);
        }
    }

    /// The address book services answer: with the directory import and a way to sign in.
    fn books(&self) -> bool {
        self.cfg.ldap.is_some() && (self.http_kerberos.is_some() || self.oidc.get().is_some())
    }

    fn abs_file(&self) -> Arc<abs::File> {
        self.abs.read().map(|f| f.clone()).unwrap_or_default()
    }

    fn dlx_index(&self) -> Arc<dlx::Index> {
        self.dlx.read().map(|i| i.clone()).unwrap_or_default()
    }

    /// Rebuilds the directory from the configuration and the store.
    pub async fn reload(&self) -> Result<usize, String> {
        let (stored, revoked) = match &self.store {
            Some(s) => (
                s.users().await.map_err(|e| e.to_string())?,
                s.certificate_revocations()
                    .await
                    .map_err(|e| e.to_string())?,
            ),
            None => (Vec::new(), Vec::new()),
        };
        let d = self
            .cfg
            .directory(&stored)
            .with_certificate_revocations(revoked);
        let n = stored.len();
        match self.directory.write() {
            Ok(mut w) => *w = d,
            Err(_) => return Err("directory lock poisoned".into()),
        }
        Ok(n)
    }
}

/// A verified directory view for the core.
pub struct SharedDirectory(pub Arc<RwLock<Directory>>);

impl commscraft_core_auth::Directory for SharedDirectory {
    fn certificate_valid(&self, principal: &str, valid_from: u64) -> bool {
        // A poisoned lock fails closed.
        self.0
            .read()
            .map(|d| d.certificate_valid(principal, valid_from))
            .unwrap_or(false)
    }

    fn may_use(&self, principal: &str, aor: &str) -> bool {
        // A poisoned lock fails closed.
        self.0
            .read()
            .map(|d| d.may_use(principal, aor))
            .unwrap_or(false)
    }

    fn knows(&self, aor: &str) -> bool {
        self.0.read().map(|d| d.knows(aor)).unwrap_or(false)
    }
}

#[derive(Clone, Copy)]
enum Service {
    Admin,
    Autodiscover,
    Health,
}

/// Probes for container platforms: few connections, the SIP certificate, no client
/// certificate.
pub async fn listen_health(shared: Shared) -> Result<(), String> {
    let Some(h) = shared.cfg.health.clone() else {
        return Ok(());
    };
    let tls = crate::tls::https_config(
        &shared.cfg.server.certificate,
        &shared.cfg.server.private_key,
        None,
    )?;
    serve(h.listen, tls, 8, Service::Health, shared, "health probes").await
}

pub async fn listen_admin(shared: Shared) -> Result<(), String> {
    let Some(a) = shared.cfg.admin.clone() else {
        return Ok(());
    };
    let tls = crate::tls::https_config(
        &shared.cfg.server.certificate,
        &shared.cfg.server.private_key,
        Some(&a.client_ca),
    )?;
    serve(
        a.listen,
        tls,
        64,
        Service::Admin,
        shared,
        "admin API (mutual TLS)",
    )
    .await
}

pub async fn listen_autodiscover(shared: Shared) -> Result<(), String> {
    let Some(a) = shared.cfg.autodiscover.clone() else {
        return Ok(());
    };
    let cert = a
        .certificate
        .clone()
        .unwrap_or_else(|| shared.cfg.server.certificate.clone());
    let key = a
        .private_key
        .clone()
        .unwrap_or_else(|| shared.cfg.server.private_key.clone());
    let tls = crate::tls::https_config(&cert, &key, None)?;
    serve(
        a.listen,
        tls,
        1024,
        Service::Autodiscover,
        shared,
        "Autodiscover",
    )
    .await
}

async fn serve(
    addr: SocketAddr,
    tls: Arc<rustls::ServerConfig>,
    max: usize,
    service: Service,
    shared: Shared,
    what: &str,
) -> Result<(), String> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("{addr}: {e}"))?;
    audit::info(&format!("listening on {addr} ({what}, HTTPS)"));
    let tls = TlsAcceptor::from(tls);
    let slots = Arc::new(Semaphore::new(max));
    let admins = Arc::new(shared.cfg.admins());
    let autodiscover = match service {
        Service::Autodiscover => Some(Arc::new(shared.cfg.autodiscover_config()?)),
        Service::Admin | Service::Health => None,
    };
    let websocket: Option<Arc<str>> = shared.cfg.websocket_url()?.map(Arc::from);
    let oidc: Option<Arc<commscraft_core_web::wellknown::Oidc>> =
        shared.cfg.oidc.as_ref().map(|o| {
            Arc::new(commscraft_core_web::wellknown::Oidc {
                issuer: o.issuer.clone(),
                client_id: o.client_id.clone(),
                scope: o.scope.clone(),
            })
        });
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                audit::warn(&format!("{what}: accept failed: {e}"));
                continue;
            }
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            drop(tcp);
            continue;
        };
        let tls = tls.clone();
        let shared = shared.clone();
        let admins = admins.clone();
        let autodiscover = autodiscover.clone();
        let websocket = websocket.clone();
        let oidc = oidc.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(CONNECTION_TIMEOUT, async move {
                let stream = match tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.accept(tcp)).await {
                    Ok(Ok(s)) => s,
                    _ => return,
                };
                // The verifier has already checked the chain against the admin CA.
                let fingerprint = stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .map(|c| hex(&Sha256::digest(c.as_ref())))
                    .unwrap_or_default();
                let svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                    let shared = shared.clone();
                    let admins = admins.clone();
                    let autodiscover = autodiscover.clone();
                    let websocket = websocket.clone();
                    let oidc = oidc.clone();
                    let fingerprint = fingerprint.clone();
                    async move {
                        let r = match read(req).await {
                            Some(r) if matches!(service, Service::Health) => {
                                let status =
                                    shared.status.lock().map(|s| s.clone()).unwrap_or_default();
                                commscraft_core_web::health::handle(&r, &status)
                            }
                            Some(r) => match (service, &autodiscover, &shared.certprov) {
                                (Service::Autodiscover, Some(_), _)
                                    if dlx::is_service(&r) && shared.books() =>
                                {
                                    book_request(r, &shared, peer, Book::Dlx, None).await
                                }
                                (Service::Autodiscover, Some(_), _)
                                    if abs::is_service(&r) && shared.books() =>
                                {
                                    book_request(r, &shared, peer, Book::Abs, None).await
                                }
                                (Service::Autodiscover, Some(_), Some(svc))
                                    if certprov::is_service(&r) =>
                                {
                                    cert_request(r, svc.clone(), &shared, peer).await
                                }
                                (Service::Autodiscover, Some(_), _)
                                    if commscraft_core_web::wellknown::is_service(&r) =>
                                {
                                    commscraft_core_web::wellknown::handle(
                                        &r,
                                        websocket.as_deref(),
                                        oidc.as_deref(),
                                        commscraft_core_web::wellknown::Media {
                                            dtls_srtp: shared.cfg.media.dtls_srtp,
                                            srtp_gcm: shared.cfg.media.srtp_gcm,
                                            turn_rfc8656: shared.cfg.media.turn_rfc8656,
                                            sfu: shared.cfg.media.sfu,
                                        },
                                        &shared.core_keys,
                                    )
                                }
                                (Service::Autodiscover, Some(cfg), _)
                                    if commscraft_core_web::meet::is_service(&r) =>
                                {
                                    commscraft_core_web::meet::handle(&r, &meet_config(cfg))
                                }
                                (Service::Autodiscover, Some(cfg), _) => {
                                    autodiscover::handle(&r, cfg)
                                }
                                _ => admin_request(&r, &fingerprint, &admins, &shared, peer).await,
                            },
                            None => Response::new(413, "text/plain", Vec::new()),
                        };
                        Ok::<_, std::convert::Infallible>(to_hyper(r))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .timer(hyper_util::rt::TokioTimer::new())
                    .header_read_timeout(HEADER_TIMEOUT)
                    .max_buf_size(64 * 1024)
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
            })
            .await;
            drop(permit);
        });
    }
}

/// GetAndPublishCert: HTTP Negotiate (Kerberos `HTTP/<host>`), then issue (SRV-SR-18).
async fn cert_request(
    r: Request,
    svc: Arc<CertService>,
    shared: &Shared,
    peer: SocketAddr,
) -> Response {
    let token = match certprov::begin(&r) {
        Step::Respond(resp) => return resp,
        Step::Authenticate(t) => t,
    };
    // SRV-SR-02: a blocked source gets no further attempt.
    if let Some(resp) = shared.http_lockout.refuse(peer, crate::server::now()) {
        return resp;
    }
    let k = svc.clone();
    let accepted = tokio::task::spawn_blocking(move || {
        let mut acceptor = k.kerberos.lock().map_err(|_| "lock".to_string())?;
        commscraft_core_auth::Acceptor::accept(&mut *acceptor, &token).map(|a| a.principal)
    })
    .await;
    let principal = match accepted {
        Ok(Ok(p)) => p,
        _ => {
            audit::warn(&format!(
                "certificate service: Kerberos token not accepted (peer {peer})"
            ));
            shared.http_lockout.failed(peer, crate::server::now());
            return certprov::unauthorized();
        }
    };
    let mut serial = [0u8; 16];
    if getrandom::fill(&mut serial).is_err() {
        return Response::new(500, "text/plain", Vec::new());
    }
    let directory = SharedDirectory(shared.directory.clone());
    let cx = certprov::Context {
        issuer: &svc.issuer,
        directory: &directory,
        now: crate::server::now(),
        serial,
    };
    let (resp, a) = certprov::handle(&r, &principal, &cx);
    audit::certificate(&a, peer);
    resp
}

/// [MS-DLX]: HTTP Negotiate (Kerberos `HTTP/<host>`), then search or expansion for a
/// principal that may use a SIP address (SRV-SR-20). Refusals are logged without content.
/// The address book services: search/expansion (DLX) and files (ABS).
#[derive(Clone, Copy)]
enum Book {
    Dlx,
    Abs,
}

impl Book {
    fn of(r: &Request) -> Option<Self> {
        if dlx::is_service(r) {
            Some(Self::Dlx)
        } else if abs::is_service(r) {
            Some(Self::Abs)
        } else {
            None
        }
    }

    /// The request is one the service takes (method), before any authentication.
    fn accepts(self, r: &Request) -> Result<(), Response> {
        match self {
            Self::Dlx => dlx::accepts(r),
            Self::Abs => abs::accepts(r),
        }
    }

    fn handle(self, r: &Request, shared: &Shared) -> Response {
        match self {
            Self::Dlx => dlx::handle(r, &shared.dlx_index()),
            Self::Abs => abs::handle(r, &shared.abs_file()),
        }
    }
}

/// The 401 of the address book services: every scheme they take (Negotiate, DPoP with the
/// profile's algorithms and the error, RFC 9449 §7.1).
fn book_challenge(shared: &Shared, error: Option<&str>, outside: bool) -> Response {
    challenge(
        shared.http_kerberos.is_some(),
        shared.oidc.get().is_some(),
        error,
        outside,
    )
}

/// 401 with the schemes the client may use; from outside (through an edge, SRV-SR-60) only
/// DPoP: Kerberos needs the KDC inside, and the edge carries no Negotiate.
fn challenge(kerberos: bool, oidc: bool, error: Option<&str>, outside: bool) -> Response {
    let mut r = Response::new(401, "text/plain", Vec::new());
    if kerberos && !outside {
        r.headers.push(("www-authenticate", "Negotiate".into()));
    }
    if oidc {
        r.headers
            .push(("www-authenticate", crate::oidc::challenge(error)));
    }
    r
}

/// True if the request carries `Authorization: DPoP …` (RFC 9449 §7.1).
pub(crate) fn names_dpop(r: &Request) -> bool {
    r.headers.iter().any(|(n, v)| {
        n == "authorization"
            && v.trim()
                .split_once(' ')
                .is_some_and(|(s, _)| s.eq_ignore_ascii_case("DPoP"))
    })
}

/// An address book request with an access token: the proof is for the request's method and
/// the `https` URL the provisioning announces with the request's path (no query; RFC 9449
/// §4.2–4.3). The user is the token's SIP address and must be an enabled user (SRV-SR-03).
///
/// `base`: the origin the client sent the request to – ours, or an edge's (`outside`).
async fn book_with_token(
    r: &Request,
    shared: &Shared,
    verifier: &crate::oidc::Verifier,
    peer: SocketAddr,
    base: &str,
    outside: bool,
) -> Result<(), Response> {
    let values = |name: &str| -> Vec<&str> {
        r.headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    };
    // SRV-SR-02: a blocked source gets no further attempt.
    if let Some(resp) = shared.http_lockout.refuse(peer, crate::server::now()) {
        return Err(resp);
    }
    let htu = format!("{base}{}", r.path);
    let checked = verifier.check_request(
        &values("authorization"),
        &values("dpop"),
        &r.method,
        &htu,
        crate::server::now(),
    );
    let aor = match checked {
        // SRV-SR-43: the proof is taken once by the pool.
        Ok(Some(id)) => match verifier.claim(&id, crate::server::now()).await {
            Ok(()) => id.aor,
            Err(refusal) => {
                audit::warn(&format!(
                    "address book service: access token refused: {} (peer {peer})",
                    refusal.reason
                ));
                shared.http_lockout.failed(peer, crate::server::now());
                return Err(book_challenge(shared, refusal.error, outside));
            }
        },
        Ok(None) => return Err(book_challenge(shared, None, outside)),
        Err(refusal) => {
            audit::warn(&format!(
                "address book service: access token refused: {} (peer {peer})",
                refusal.reason
            ));
            shared.http_lockout.failed(peer, crate::server::now());
            return Err(book_challenge(shared, refusal.error, outside));
        }
    };
    let allowed = shared
        .directory
        .read()
        .map(|d| commscraft_core_auth::Directory::may_use(&*d, &aor, &aor))
        .unwrap_or(false);
    if !allowed {
        audit::warn(&format!(
            "address book service: {aor} is no enabled user (peer {peer})"
        ));
        return Err(Response::new(403, "text/plain", Vec::new()));
    }
    Ok(())
}

/// SRV-SR-60: a web request an edge carried in from `peer` outside, for the edge's origin
/// `base`: only the address book services.
pub(crate) async fn edge_request(
    r: Request,
    shared: &Shared,
    base: &str,
    peer: SocketAddr,
) -> Response {
    match Book::of(&r) {
        Some(which) if shared.books() => book_request(r, shared, peer, which, Some(base)).await,
        _ => Response::new(404, "text/plain", Vec::new()),
    }
}

/// `edge`: the origin of the edge that carried the request in (SRV-SR-60) – then only an
/// access token, its proof for that origin, and no Kerberos.
async fn book_request(
    r: Request,
    shared: &Shared,
    peer: SocketAddr,
    which: Book,
    edge: Option<&str>,
) -> Response {
    if let Err(resp) = which.accepts(&r) {
        return resp;
    }
    let outside = edge.is_some();
    // An access token (SRV-SR-31) where the provider is configured.
    match (shared.oidc.get(), names_dpop(&r)) {
        (Some(v), true) => {
            let Some(base) = edge
                .map(str::to_string)
                .or_else(|| shared.cfg.books_origin())
            else {
                return Response::new(404, "text/plain", Vec::new());
            };
            if let Err(resp) = book_with_token(&r, shared, v, peer, &base, outside).await {
                return resp;
            }
            return which.handle(&r, shared);
        }
        (None, _) if outside => return Response::new(404, "text/plain", Vec::new()),
        _ if outside => return book_challenge(shared, None, true),
        _ => {}
    }
    let Some(kerberos) = shared.http_kerberos.clone() else {
        return book_challenge(shared, None, false);
    };
    let token = match commscraft_core_web::negotiate_token(&r) {
        Ok(t) => t,
        Err(_) => return book_challenge(shared, None, false),
    };
    // SRV-SR-02: a blocked source gets no further attempt.
    if let Some(resp) = shared.http_lockout.refuse(peer, crate::server::now()) {
        return resp;
    }
    let accepted = tokio::task::spawn_blocking(move || {
        let mut acceptor = kerberos.lock().map_err(|_| "lock".to_string())?;
        commscraft_core_auth::Acceptor::accept(&mut *acceptor, &token).map(|a| a.principal)
    })
    .await;
    let principal = match accepted {
        Ok(Ok(p)) => p,
        _ => {
            audit::warn(&format!(
                "address book service: Kerberos token not accepted (peer {peer})"
            ));
            shared.http_lockout.failed(peer, crate::server::now());
            return book_challenge(shared, None, false);
        }
    };
    let allowed = shared
        .directory
        .read()
        .map(|d| d.has_principal(&principal))
        .unwrap_or(false);
    if !allowed {
        audit::warn(&format!(
            "address book service: {principal} has no SIP address (peer {peer})"
        ));
        return Response::new(403, "text/plain", Vec::new());
    }
    which.handle(&r, shared)
}

async fn admin_request(
    r: &Request,
    fingerprint: &str,
    admins: &[Admin],
    shared: &Shared,
    peer: SocketAddr,
) -> Response {
    let Some(store) = &shared.store else {
        // Edge and relay nodes: status and metrics only.
        let status = shared.status.lock().map(|s| s.clone()).unwrap_or_default();
        let out = admin::handle_status(r, fingerprint, admins, &status);
        if let Some(a) = &out.audit {
            audit::admin(a, peer);
        }
        return out.response;
    };
    let mut status = shared.status.lock().map(|s| s.clone()).unwrap_or_default();
    status.schema_version = store.schema_version().await.unwrap_or(0);
    status.store = store.kind().into();
    let domains = shared.cfg.domains();
    // SRV-SR-44.
    let dual = shared
        .cfg
        .admin
        .as_ref()
        .map(|a| a.dual_control.clone())
        .unwrap_or_default();
    let mut new_id = [0u8; 16];
    if getrandom::fill(&mut new_id).is_err() {
        return commscraft_core_web::Response::error(503, "no randomness");
    }
    let cx = admin::Context {
        admins,
        domains: &domains,
        store,
        status,
        now: crate::server::now(),
        oidc: shared.oidc.get().is_some(),
        dual_control: &dual,
        approval_ttl: shared
            .cfg
            .admin
            .as_ref()
            .map_or(3600, |a| a.approval_ttl_seconds),
        new_id,
    };
    let out = admin::handle(r, fingerprint, &cx).await;
    // The decision on an approval first, then the change it let through.
    if let Some(a) = &out.approval_audit {
        audit::admin(a, peer);
    }
    if let Some(a) = &out.audit {
        audit::admin(a, peer);
    }
    if out.rooms {
        // The meetings task sees the counter and loads the rooms into the core.
        if let Ok(mut s) = shared.status.lock() {
            s.counters.room_changes = s.counters.room_changes.saturating_add(1);
        }
    }
    // SRV-SR-42: the administrator's action on the provider's key set, at once.
    match (&out.oidc, shared.oidc.get()) {
        (Some(admin::OidcAction::Refresh), Some(v)) => v.fetch_now.notify_one(),
        (Some(admin::OidcAction::Invalidate(kids)), Some(v)) => v.invalidate(kids),
        _ => {}
    }
    if out.reload {
        // SRV-SR-34: the watch loads the new revision, revokes what it no longer allows and
        // tells the other nodes.
        shared.directory_events.here.notify_one();
    }
    out.response
}

pub(crate) async fn read(req: hyper::Request<Incoming>) -> Option<Request> {
    let (parts, body) = req.into_parts();
    let body = Limited::new(body, MAX_BODY)
        .collect()
        .await
        .ok()?
        .to_bytes();
    Some(Request {
        method: parts.method.as_str().to_string(),
        path: parts.uri.path().to_string(),
        query: parts.uri.query().unwrap_or("").to_string(),
        headers: parts
            .headers
            .iter()
            .filter_map(|(n, v)| Some((n.as_str().to_string(), v.to_str().ok()?.to_string())))
            .collect(),
        body: body.to_vec(),
    })
}

/// The head of every answer: status and the hardening headers.
pub(crate) fn head(status: u16) -> hyper::http::response::Builder {
    hyper::Response::builder()
        .status(status)
        .header("x-content-type-options", "nosniff")
        .header("strict-transport-security", "max-age=31536000")
}

pub(crate) fn to_hyper(r: Response) -> hyper::Response<Full<Bytes>> {
    let mut b = head(r.status).header("content-type", r.content_type);
    for (n, v) in &r.headers {
        b = b.header(*n, v.as_str());
    }
    b.body(Full::new(Bytes::from(r.body))).unwrap_or_else(|_| {
        let mut e = hyper::Response::new(Full::new(Bytes::new()));
        *e.status_mut() = hyper::StatusCode::INTERNAL_SERVER_ERROR;
        e
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The Join Manager of meeting links on the Autodiscover service (SRV-SR-23): its host and
/// port are those of the checked Autodiscover configuration (SRV-SR-17).
pub fn meet_config(
    a: &commscraft_core_web::autodiscover::Config,
) -> commscraft_core_web::meet::Config {
    commscraft_core_web::meet::Config {
        base: if a.web_port == 443 {
            format!("https://{}", a.web_host)
        } else {
            format!("https://{}:{}", a.web_host, a.web_port)
        },
        domains: a.domains.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::{challenge, names_dpop, HttpLockout, Request};

    /// SRV-SR-02: failed web sign-ins block their source (IPv6 by /64) after the threshold with
    /// 429 and Retry-After; other sources and the time after the block go on.
    #[test]
    fn failed_web_sign_ins_block_the_source() {
        let l = HttpLockout::new(commscraft_core_frontend::LockoutPolicy {
            threshold: 3,
            window: 300,
            block: 60,
            max_block: 3600,
        });
        let a: std::net::SocketAddr = "192.0.2.7:4000".parse().unwrap();
        let b: std::net::SocketAddr = "192.0.2.8:4000".parse().unwrap();
        for _ in 0..2 {
            l.failed(a, 1000);
        }
        assert!(l.refuse(a, 1000).is_none());
        l.failed(a, 1001);
        let r = l.refuse(a, 1001).unwrap();
        assert_eq!(r.status, 429);
        assert_eq!(r.headers, [("retry-after", "60".to_string())]);
        assert!(l.refuse(b, 1001).is_none());
        assert!(l.refuse(a, 1061).is_none());
        let v6 = |p: u16, host: &str| -> std::net::SocketAddr {
            format!("[2001:db8:0:1::{host}]:{p}").parse().unwrap()
        };
        for i in 0..3 {
            l.failed(v6(1, &format!("{i}")), 2000);
        }
        assert!(l.refuse(v6(9, "ffff"), 2000).is_some());
        let other: std::net::SocketAddr = "[2001:db8:0:2::1]:1".parse().unwrap();
        assert!(l.refuse(other, 2000).is_none());
    }

    /// SRV-SR-60: from outside, only the DPoP challenge.
    #[test]
    fn only_dpop_is_offered_outside() {
        let schemes = |outside| {
            challenge(true, true, None, outside)
                .headers
                .iter()
                .map(|(_, v)| v.split(' ').next().unwrap_or_default().to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(schemes(false), ["Negotiate", "DPoP"]);
        assert_eq!(schemes(true), ["DPoP"]);
        assert_eq!(challenge(true, true, None, true).status, 401);
    }
    use commscraft_core_web::autodiscover::{AccessLocation, Config};

    /// The join links name the Autodiscover host, without the default port.
    #[test]
    fn dpop_is_named_only_by_its_scheme() {
        let req = |v: &str| Request {
            headers: vec![("authorization".into(), v.into())],
            ..Request::default()
        };
        assert!(names_dpop(&req("DPoP eyJ")));
        assert!(names_dpop(&req("dpop eyJ")));
        assert!(!names_dpop(&req("Negotiate YII")));
        assert!(!names_dpop(&req("DPoPx eyJ")));
        assert!(!names_dpop(&Request::default()));
    }

    #[test]
    fn join_links_name_the_autodiscover_host() {
        let mut a = Config {
            domains: vec!["example.test".into()],
            web_host: "cs01.example.test".into(),
            web_port: 443,
            access_location: AccessLocation::Internal,
            internal: None,
            external: None,
        };
        assert_eq!(super::meet_config(&a).base, "https://cs01.example.test");
        a.web_port = 8443;
        let m = super::meet_config(&a);
        assert_eq!(m.base, "https://cs01.example.test:8443");
        assert_eq!(m.domains, vec!["example.test".to_string()]);
    }
}
