//! Sign-in with access tokens of an external OpenID Connect provider at the WebSocket handshake
//! (SRV-SR-31). The server is a resource server only.
//!
//! - The client sends `Authorization: DPoP <access token>` and one `DPoP: <proof>` header with
//!   the handshake request ([RFC 9449] §7.1); the proof is for `GET` and the `https` form of the
//!   WebSocket URL the server announces (inference: RFC 9449 §4.2 names the HTTP target URI, and
//!   [RFC 6455] §3 maps `wss` to `https`).
//! - A bad token or proof is refused with 401 and `WWW-Authenticate: DPoP` naming the algorithms
//!   and the error (`invalid_token`, `invalid_dpop_proof`; RFC 9449 §7.1, [RFC 6750] §3.1); a
//!   request without credentials gets no error code (RFC 6750 §3.1). Without credentials the
//!   connection still works with MS-SIPAE unless `oidc.require` is set.
//! - The user is the SIP address in the configured claim; the directory must know it as an
//!   enabled user (like a TLS-DSK certificate, SRV-SR-03). The connection ends when the token
//!   expires; the client opens a new one with a fresh token.
//! - The provider's key set comes from its metadata (`<issuer>/.well-known/openid-configuration`,
//!   [RFC 8414] §5, pp. 11–12; the `issuer` in it must be identical, §3.3) over HTTPS with the
//!   configured trust anchors; refreshed every `jwks_refresh_seconds` (default 15 minutes), every
//!   minute after a failure, and at once (at most every 10 s) when a token names a key the set
//!   does not have ([OIDC Core] §10.1): a key the provider starts to use takes effect within
//!   10 s. The token that named it is refused; the client takes a new one at its next attempt.
//!   Until a key set is loaded, every token fails (fail closed).
//! - SRV-SR-42: a key set older than `jwks_max_age_seconds` (the provider has not answered for
//!   that long) is no longer used – every token fails until the next successful fetch. Keys in
//!   `denied_key_ids`, or denied by an administrator (`POST /v1/oidc/keys/invalidate`), are
//!   never used; an invalidation without key IDs drops the whole set and fetches it again at
//!   once. The age of the set, its keys and the fetch failures are exported as metrics, and a
//!   set older than twice the refresh interval is warned about.
//!
//! - SRV-SR-43: a proof is taken once by the whole pool. Each node first checks its own replay
//!   cache; then the proof's digest (SHA-256 of the key thumbprint and `jti`) is recorded in the
//!   shared store with one atomic statement until the proof expires (`iat` + 65 s). A proof
//!   another node took is refused. The store must answer within 5 s and at most 256 claims are
//!   under way per node; a store that does not answer, is busy or holds more than 1 000 000
//!   live proofs refuses every token sign-in (fail closed; MS-SIPAE is not affected). Expired
//!   records are removed every 15 s. Without a store (one node) the node's cache is the check.
//!
//! [OIDC Core]: https://openid.net/specs/openid-connect-core-1_0.html
//! [RFC 6455]: https://www.rfc-editor.org/rfc/rfc6455
//! [RFC 6750]: https://www.rfc-editor.org/rfc/rfc6750
//! [RFC 8414]: https://www.rfc-editor.org/rfc/rfc8414
//! [RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449

use crate::audit;
use crate::config::Oidc;
use commscraft_core_token as token;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

/// How old a proof may be and how far ahead of our clock (seconds; RFC 9449 §11.1).
pub const PROOF_AGE: u64 = 60;
pub const PROOF_AHEAD: u64 = 5;
/// Proof identifiers remembered at most (more live ones: refused, fail closed).
pub const REPLAY_ENTRIES: usize = 100_000;
/// Largest metadata or key set document fetched, and the time a fetch may take.
const MAX_DOCUMENT: usize = 64 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const RETRY: Duration = Duration::from_secs(60);
/// The least time between two fetches asked for by tokens naming unknown keys.
const UNKNOWN_KEY_GAP: Duration = Duration::from_secs(10);
/// SRV-SR-43: the shared replay record.
const CLAIM_DEADLINE: Duration = Duration::from_secs(5);
const CLAIMS_UNDER_WAY: usize = 256;
pub const MAX_STORED_PROOFS: u64 = 1_000_000;
const PURGE_EVERY: Duration = Duration::from_secs(15);

/// The key set in use and when it was fetched.
#[derive(Default)]
struct Keys {
    set: Arc<token::Jwks>,
    fetched: Option<u64>,
}

/// SRV-SR-42: the state of the key set for metrics and warnings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyState {
    pub keys: usize,
    /// Seconds since the last successful fetch (none: never).
    pub age: Option<u64>,
    /// Too old to be used: every token is refused.
    pub expired: bool,
}

/// An authenticated WebSocket connection: the SIP address and the token's expiry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub aor: String,
    pub until: u64,
    /// SRV-SR-43: the proof's digest and when it expires, for the pool's replay record.
    pub proof: [u8; 32],
    pub proof_expires: u64,
}

/// Why a handshake is refused: the `error` of the `WWW-Authenticate` header (none: no
/// credentials were sent) and the reason for the security log (never the token).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub error: Option<&'static str>,
    pub reason: String,
}

/// The value of `WWW-Authenticate` for a refusal (RFC 9449 §7.1): the algorithms of the profile
/// and the error, if any.
pub fn challenge(error: Option<&str>) -> String {
    let algs: Vec<&str> = token::Alg::PROFILE.iter().map(|a| a.name()).collect();
    match error {
        Some(e) => format!("DPoP algs=\"{}\", error=\"{e}\"", algs.join(" ")),
        None => format!("DPoP algs=\"{}\"", algs.join(" ")),
    }
}

pub struct Verifier {
    policy: token::Policy,
    /// The `https` form of the WebSocket URL (the `htu` of the proofs at our own listener).
    htu: Option<String>,
    require: bool,
    jwks: RwLock<Keys>,
    replay: Mutex<token::ReplayCache>,
    /// SRV-SR-42.
    max_age: u64,
    denied: RwLock<std::collections::BTreeSet<String>>,
    /// A token named a key the set does not have: fetch again (at most once a minute).
    pub unknown_key: tokio::sync::Notify,
    /// An administrator asked for a fetch now.
    pub fetch_now: tokio::sync::Notify,
    /// Fetches that failed, and invalidations by an administrator.
    pub fetch_failures: std::sync::atomic::AtomicU64,
    pub invalidations: std::sync::atomic::AtomicU64,
    /// SRV-SR-43: the pool's replay record (the shared store), once there is one.
    store: std::sync::OnceLock<commscraft_core_store::Store>,
    claims: tokio::sync::Semaphore,
    /// Live proofs in the store at the last purge; more than the maximum: refused.
    pub stored_proofs: std::sync::atomic::AtomicU64,
    /// Proofs another node had taken, and claims the store did not answer (or refused).
    pub pool_replays: std::sync::atomic::AtomicU64,
    pub claim_failures: std::sync::atomic::AtomicU64,
}

/// The `https` form of a `wss` URL (RFC 6455 §3).
pub fn https_form(wss: &str) -> String {
    match wss.strip_prefix("wss://") {
        Some(rest) => format!("https://{rest}"),
        None => wss.to_string(),
    }
}

impl Verifier {
    /// `websocket_url`: our own WebSocket listener's URL, if there is one.
    pub fn new(cfg: &Oidc, websocket_url: Option<&str>) -> Self {
        let mut policy = token::Policy::new(&cfg.issuer, &cfg.audience);
        if cfg.allow_rs256 {
            policy.algs.push(token::Alg::Rs256);
        }
        policy.types.extend(cfg.accept_types.iter().cloned());
        policy.identity_claim = cfg.identity_claim.clone();
        policy.scopes = cfg.required_scopes.clone();
        Self {
            policy,
            htu: websocket_url.map(https_form),
            require: cfg.require,
            jwks: RwLock::new(Keys::default()),
            replay: Mutex::new(token::ReplayCache::new(REPLAY_ENTRIES)),
            max_age: cfg.jwks_max_age_seconds,
            denied: RwLock::new(cfg.denied_key_ids.iter().cloned().collect()),
            unknown_key: tokio::sync::Notify::new(),
            fetch_now: tokio::sync::Notify::new(),
            fetch_failures: std::sync::atomic::AtomicU64::new(0),
            invalidations: std::sync::atomic::AtomicU64::new(0),
            store: std::sync::OnceLock::new(),
            claims: tokio::sync::Semaphore::new(CLAIMS_UNDER_WAY),
            stored_proofs: std::sync::atomic::AtomicU64::new(0),
            pool_replays: std::sync::atomic::AtomicU64::new(0),
            claim_failures: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// SRV-SR-43: the shared store the pool records proofs in.
    pub fn set_store(&self, store: commscraft_core_store::Store) {
        let _ = self.store.set(store);
    }

    /// SRV-SR-43: takes the proof of `id` for the pool, after [`Verifier::check`] at `now`.
    pub async fn claim(&self, id: &Identity, now: u64) -> Result<(), Refusal> {
        use std::sync::atomic::Ordering::Relaxed;
        let Some(store) = self.store.get() else {
            return Ok(());
        };
        let fail = |reason: &str| {
            self.claim_failures.fetch_add(1, Relaxed);
            Err(Refusal {
                error: Some("invalid_dpop_proof"),
                reason: reason.to_string(),
            })
        };
        if self.stored_proofs.load(Relaxed) > MAX_STORED_PROOFS {
            return fail("replay record full");
        }
        let Ok(_permit) = self.claims.try_acquire() else {
            return fail("replay record busy");
        };
        match tokio::time::timeout(
            CLAIM_DEADLINE,
            store.claim_proof(&id.proof, id.proof_expires, now),
        )
        .await
        {
            Ok(Ok(true)) => Ok(()),
            Ok(Ok(false)) => {
                self.pool_replays.fetch_add(1, Relaxed);
                Err(Refusal {
                    error: Some("invalid_dpop_proof"),
                    reason: "proof replayed (taken at another node)".into(),
                })
            }
            Ok(Err(e)) => fail(&format!("replay record unavailable: {e}")),
            Err(_) => fail("replay record did not answer in time"),
        }
    }

    /// A key set fetched at `now`; denied keys are left out (a key without an ID is kept: a
    /// denial names IDs).
    /// Returns the keys left out.
    pub fn set_jwks(&self, mut jwks: token::Jwks, now: u64) -> usize {
        let all = jwks.keys.len();
        if let Ok(d) = self.denied.read() {
            jwks.keys
                .retain(|k| k.kid.as_ref().is_none_or(|id| !d.contains(id)));
        }
        if let Ok(mut j) = self.jwks.write() {
            *j = Keys {
                set: Arc::new(jwks),
                fetched: Some(now),
            };
        }
        all.saturating_sub(self.key_state(now).keys)
    }

    /// SRV-SR-42, emergency: the keys `kids` are never used again (until a restart, unless
    /// configured); without IDs the whole set goes. Either way a fetch follows at once.
    pub fn invalidate(&self, kids: &[String]) {
        self.invalidations
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Ok(mut d) = self.denied.write() {
            d.extend(kids.iter().cloned());
        }
        if let Ok(mut j) = self.jwks.write() {
            if kids.is_empty() {
                *j = Keys::default();
            } else if let Ok(d) = self.denied.read() {
                let mut set = (*j.set).clone();
                set.keys
                    .retain(|k| k.kid.as_ref().is_none_or(|id| !d.contains(id)));
                j.set = Arc::new(set);
            }
        }
        self.fetch_now.notify_one();
    }

    /// The key set's state at `now`.
    pub fn key_state(&self, now: u64) -> KeyState {
        let Ok(j) = self.jwks.read() else {
            return KeyState::default();
        };
        let age = j.fetched.map(|t| now.saturating_sub(t));
        KeyState {
            keys: j.set.keys.len(),
            age,
            expired: age.is_none_or(|a| a > self.max_age),
        }
    }

    /// The value of `WWW-Authenticate` for a refusal (RFC 9449 §7.1).
    pub fn challenge(&self, error: Option<&str>) -> String {
        challenge(error)
    }

    /// Checks the handshake's `Authorization` and `DPoP` header values at our own listener at
    /// `now`: `Ok(None)` for a request without credentials where they are optional.
    pub fn check(
        &self,
        authorization: &[&str],
        dpop: &[&str],
        now: u64,
    ) -> Result<Option<Identity>, Refusal> {
        let htu = self.htu.clone().unwrap_or_default();
        self.check_for(authorization, dpop, &htu, now)
    }

    /// As [`Verifier::check`] for a handshake at the WebSocket URL `websocket_url` (an edge's).
    pub fn check_at(
        &self,
        authorization: &[&str],
        dpop: &[&str],
        websocket_url: &str,
        now: u64,
    ) -> Result<Option<Identity>, Refusal> {
        self.check_for(authorization, dpop, &https_form(websocket_url), now)
    }

    fn check_for(
        &self,
        authorization: &[&str],
        dpop: &[&str],
        htu: &str,
        now: u64,
    ) -> Result<Option<Identity>, Refusal> {
        self.check_request(authorization, dpop, "GET", htu, now)
    }

    /// As [`Verifier::check`] for an HTTP request of method `method` to `htu` (the target URI
    /// without query and fragment, RFC 9449 §4.2): the address book services.
    pub fn check_request(
        &self,
        authorization: &[&str],
        dpop: &[&str],
        method: &str,
        htu: &str,
        now: u64,
    ) -> Result<Option<Identity>, Refusal> {
        let refuse = |error: &'static str, reason: String| Refusal {
            error: Some(error),
            reason,
        };
        let ours: Vec<&str> = authorization
            .iter()
            .filter_map(|v| {
                let (scheme, rest) = v.trim().split_once(' ')?;
                scheme.eq_ignore_ascii_case("DPoP").then_some(rest.trim())
            })
            .collect();
        let at = match ours.as_slice() {
            [] if dpop.is_empty() && !self.require => return Ok(None),
            [] => {
                return Err(Refusal {
                    error: None,
                    reason: "no DPoP access token".into(),
                })
            }
            [one] => *one,
            _ => return Err(refuse("invalid_request", "more than one DPoP token".into())),
        };
        // RFC 9449 §4.3 check 1: exactly one DPoP header with one value.
        let [proof] = dpop else {
            return Err(refuse(
                "invalid_dpop_proof",
                "not exactly one DPoP header".into(),
            ));
        };
        let jwks = self
            .jwks
            .read()
            .map_err(|_| refuse("invalid_token", "key set unavailable".into()))
            .and_then(|j| match j.fetched {
                // SRV-SR-42: too old a key set is not used (the provider may have revoked keys).
                Some(t) if now.saturating_sub(t) <= self.max_age => Ok(j.set.clone()),
                Some(_) => Err(refuse("invalid_token", "key set too old".into())),
                None => Err(refuse("invalid_token", "no key set".into())),
            })?;
        let t = token::access_token(at, &jwks, &self.policy, now).map_err(|e| {
            // A key the set does not have: the provider may have rotated.
            if e == token::Error::NoKey {
                self.unknown_key.notify_one();
            }
            refuse("invalid_token", format!("access token: {e:?}"))
        })?;
        let req = token::Request {
            method,
            uri: htu,
            now,
            max_age: PROOF_AGE,
            max_ahead: PROOF_AHEAD,
        };
        let p = token::proof(proof.trim(), &req, Some(at), &self.policy.algs)
            .map_err(|e| refuse("invalid_dpop_proof", format!("proof: {e:?}")))?;
        if t.jkt.as_deref() != Some(p.jkt.as_str()) {
            return Err(refuse("invalid_token", "token bound to another key".into()));
        }
        let proof_expires = p.iat.saturating_add(PROOF_AGE).saturating_add(PROOF_AHEAD);
        let fresh = self
            .replay
            .lock()
            .is_ok_and(|mut c| c.check(&p.jti, now, proof_expires));
        if !fresh {
            return Err(refuse("invalid_dpop_proof", "proof replayed".into()));
        }
        let address = if t.identity.starts_with("sip:") {
            t.identity.clone()
        } else {
            format!("sip:{}", t.identity)
        };
        let aor = commscraft_core_auth::normalise_aor(&address)
            .ok_or_else(|| refuse("invalid_token", "identity claim is no SIP address".into()))?;
        let proof: [u8; 32] = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(p.jkt.as_bytes());
            h.update([0]);
            h.update(p.jti.as_bytes());
            h.finalize().into()
        };
        Ok(Some(Identity {
            aor,
            until: t.expires,
            proof,
            proof_expires,
        }))
    }
}

/// Keeps the provider's key set current (see the module documentation).
pub async fn refresh(verifier: Arc<Verifier>, cfg: Oidc) {
    let tls = match client_config(&cfg) {
        Ok(t) => t,
        Err(e) => {
            audit::warn(&format!("oidc: {e}; no tokens are accepted"));
            return;
        }
    };
    let every = Duration::from_secs(cfg.jwks_refresh_seconds);
    loop {
        let fetched_at = tokio::time::Instant::now();
        let wait = match load(&cfg, &tls).await {
            Ok(jwks) => {
                let all = jwks.keys.len();
                let denied = verifier.set_jwks(jwks, crate::server::now());
                audit::info(&format!(
                    "oidc: {} signing keys of {} loaded ({denied} of them denied)",
                    all.saturating_sub(denied),
                    cfg.issuer
                ));
                every
            }
            Err(e) => {
                verifier
                    .fetch_failures
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let st = verifier.key_state(crate::server::now());
                audit::warn(&format!(
                    "oidc: key set of {} not loaded: {e}; {}",
                    cfg.issuer,
                    stale_note(st, cfg.jwks_refresh_seconds)
                ));
                RETRY
            }
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = verifier.fetch_now.notified() => {}
            () = verifier.unknown_key.notified() => {
                // An unknown key: fetch again ([OIDC Core] §10.1), at most every 10 s.
                tokio::time::sleep_until(fetched_at + UNKNOWN_KEY_GAP).await;
            }
        }
    }
}

/// SRV-SR-43: removes expired proofs from the pool's record and counts the live ones.
pub async fn purge_proofs(verifier: Arc<Verifier>) {
    let mut t = tokio::time::interval(PURGE_EVERY);
    let mut warned = false;
    loop {
        t.tick().await;
        let Some(store) = verifier.store.get() else {
            continue;
        };
        match tokio::time::timeout(CLAIM_DEADLINE, store.purge_proofs(crate::server::now())).await {
            Ok(Ok(n)) => {
                verifier
                    .stored_proofs
                    .store(n, std::sync::atomic::Ordering::Relaxed);
                if n > MAX_STORED_PROOFS && !warned {
                    audit::warn(&format!(
                        "oidc: {n} live proofs in the replay record: token sign-ins refused"
                    ));
                }
                warned = n > MAX_STORED_PROOFS;
            }
            Ok(Err(e)) => audit::warn(&format!("oidc: expired proofs not removed: {e}")),
            Err(_) => audit::warn("oidc: expired proofs not removed: no answer in time"),
        }
    }
}

/// SRV-SR-42: how stale the key set in use is, for the log.
fn stale_note(st: KeyState, refresh: u64) -> String {
    match st.age {
        None => "no key set: no token is accepted".to_string(),
        Some(_) if st.expired => {
            "the key set in use is too old: no token is accepted (fail closed)".to_string()
        }
        Some(a) if a > refresh.saturating_mul(2) => {
            format!("the key set in use is {a} s old (warning)")
        }
        Some(a) => format!("the key set in use is {a} s old"),
    }
}

fn client_config(cfg: &Oidc) -> Result<Arc<rustls::ClientConfig>, String> {
    let certs = CertificateDer::pem_file_iter(&cfg.ca)
        .map_err(|e| format!("oidc.ca {}: {e}", cfg.ca.display()))?;
    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        let c = c.map_err(|e| format!("oidc.ca: {e}"))?;
        // Unusable anchors in a system bundle are skipped; at least one must work.
        let _ = roots.add(c);
    }
    if roots.is_empty() {
        return Err("oidc.ca holds no usable certificate".into());
    }
    let c = rustls::ClientConfig::builder_with_provider(Arc::new(crate::tls::provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(c))
}

/// Metadata, then the key set (RFC 8414 §3.3: the issuer must be identical; `jwks_uri` https).
async fn load(cfg: &Oidc, tls: &Arc<rustls::ClientConfig>) -> Result<token::Jwks, String> {
    let meta_url = format!(
        "{}/.well-known/openid-configuration",
        cfg.issuer.trim_end_matches('/')
    );
    let meta = get(&meta_url, tls).await?;
    let (issuer, jwks_uri) = metadata(&meta)?;
    if issuer != cfg.issuer {
        return Err(format!("metadata names issuer {issuer:?}"));
    }
    let doc = get(&jwks_uri, tls).await?;
    token::Jwks::parse(&doc).map_err(|e| format!("key set: {e:?}"))
}

/// `issuer` and `jwks_uri` of an authorization server metadata document (RFC 8414 §2).
pub fn metadata(doc: &[u8]) -> Result<(String, String), String> {
    let v: serde_json::Value = serde_json::from_slice(doc).map_err(|_| "metadata is no JSON")?;
    let issuer = v
        .get("issuer")
        .and_then(|i| i.as_str())
        .ok_or("metadata without issuer")?;
    let jwks = v
        .get("jwks_uri")
        .and_then(|i| i.as_str())
        .filter(|u| u.starts_with("https://"))
        .ok_or("metadata without an https jwks_uri")?;
    Ok((issuer.to_string(), jwks.to_string()))
}

/// Host, port and path-with-query of an `https` URL.
pub fn split_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url.strip_prefix("https://").ok_or("not an https URL")?;
    let rest = rest.split('#').next().unwrap_or("");
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => rest.split_at(i),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("bad authority".into());
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || authority.starts_with('[') => {
            (h, p.parse::<u16>().map_err(|_| "bad port")?)
        }
        _ => (authority, 443),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };
    Ok((host.to_string(), port, path))
}

/// One HTTPS GET with server authentication, no redirects, bounded in size and time.
async fn get(url: &str, tls: &Arc<rustls::ClientConfig>) -> Result<Vec<u8>, String> {
    let (host, port, path) = split_url(url)?;
    let fetch = async {
        let tcp = tokio::net::TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|e| e.to_string())?;
        let name = ServerName::try_from(host.clone()).map_err(|e| e.to_string())?;
        let stream = tokio_rustls::TlsConnector::from(tls.clone())
            .connect(name, tcp)
            .await
            .map_err(|e| e.to_string())?;
        let (mut send, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let authority = if port == 443 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let req = hyper::Request::get(path)
            .header("host", authority)
            .header("accept", "application/json")
            .body(Empty::<Bytes>::new())
            .map_err(|e| e.to_string())?;
        let resp = send.send_request(req).await.map_err(|e| e.to_string())?;
        if resp.status() != hyper::StatusCode::OK {
            return Err(format!("HTTP {}", resp.status().as_u16()));
        }
        let body = Limited::new(resp.into_body(), MAX_DOCUMENT)
            .collect()
            .await
            .map_err(|e| e.to_string())?;
        Ok(body.to_bytes().to_vec())
    };
    tokio::time::timeout(FETCH_TIMEOUT, fetch)
        .await
        .map_err(|_| "timed out".to_string())?
}

#[cfg(test)]
pub(crate) mod tests;
