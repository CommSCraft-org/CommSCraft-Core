#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
use super::*;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};
use std::path::PathBuf;

pub(crate) const NOW: u64 = 1_800_000_000;
const ISS: &str = "https://idp.example.test/realms/cs";
pub(crate) const WSS: &str = "wss://localhost/sip";
const WSS_HTTPS: &str = "https://localhost/sip";

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

pub(crate) struct Key(EcdsaKeyPair);

impl Key {
    pub(crate) fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        Self(EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap())
    }
    fn jwk(&self) -> Value {
        let p = self.0.public_key().as_ref();
        json!({"kty": "EC", "crv": "P-256", "x": b64(&p[1..33]), "y": b64(&p[33..65])})
    }
    pub(crate) fn public(&self) -> token::PublicKey {
        let p = self.0.public_key().as_ref();
        token::PublicKey::Ec {
            crv: token::Curve::P256,
            x: p[1..33].to_vec(),
            y: p[33..65].to_vec(),
        }
    }
    fn sign(&self, header: Value, claims: Value) -> String {
        let input = format!(
            "{}.{}",
            b64(header.to_string().as_bytes()),
            b64(claims.to_string().as_bytes())
        );
        let sig = self.0.sign(&SystemRandom::new(), input.as_bytes()).unwrap();
        format!("{input}.{}", b64(sig.as_ref()))
    }
}

fn cfg(require: bool) -> Oidc {
    Oidc {
        issuer: ISS.into(),
        audience: "commscraft".into(),
        client_id: "commscraft-client".into(),
        scope: "openid".into(),
        required_scopes: Vec::new(),
        identity_claim: "upn".into(),
        accept_types: Vec::new(),
        allow_rs256: false,
        require,
        ca: PathBuf::from("/nonexistent"),
        jwks_refresh_seconds: 900,
        jwks_max_age_seconds: 21_600,
        denied_key_ids: Vec::new(),
    }
}

pub(crate) struct Setup {
    pub(crate) idp: Key,
    pub(crate) device: Key,
    pub(crate) v: Arc<Verifier>,
}

pub(crate) fn setup(require: bool) -> Setup {
    let idp = Key::new();
    let device = Key::new();
    let v = Verifier::new(&cfg(require), Some(WSS));
    let mut k = idp.jwk();
    k["kid"] = json!("k1");
    v.set_jwks(
        token::Jwks::parse(json!({"keys": [k]}).to_string().as_bytes()).unwrap(),
        NOW,
    );
    Setup {
        idp,
        device,
        v: Arc::new(v),
    }
}

impl Setup {
    /// Another front end's verifier (its own cache) for the same provider.
    pub(crate) fn other_node(&self) -> Arc<Verifier> {
        let v = Verifier::new(&cfg(false), Some(WSS));
        let mut k = self.idp.jwk();
        k["kid"] = json!("k1");
        v.set_jwks(
            token::Jwks::parse(json!({"keys": [k]}).to_string().as_bytes()).unwrap(),
            NOW,
        );
        Arc::new(v)
    }
    pub(crate) fn token(&self, bound_to: &Key) -> String {
        self.token_at(bound_to, NOW)
    }
    pub(crate) fn token_at(&self, bound_to: &Key, now: u64) -> String {
        self.idp.sign(
            json!({"alg": "ES256", "typ": "at+jwt", "kid": "k1"}),
            json!({"iss": ISS, "aud": "commscraft", "sub": "u1", "upn": "Alice@Example.test",
                   "exp": now + 600, "cnf": {"jkt": token::thumbprint(&bound_to.public())}}),
        )
    }
    pub(crate) fn proof(&self, at: &str, jti: &str, htu: &str) -> String {
        self.proof_at(at, jti, htu, NOW)
    }
    pub(crate) fn proof_at(&self, at: &str, jti: &str, htu: &str, now: u64) -> String {
        self.proof_for(at, jti, "GET", htu, now)
    }
    pub(crate) fn proof_for(&self, at: &str, jti: &str, htm: &str, htu: &str, now: u64) -> String {
        let ath =
            b64(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, at.as_bytes()).as_ref());
        self.device.sign(
            json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.device.jwk()}),
            json!({"jti": jti, "htm": htm, "htu": htu, "iat": now, "ath": ath}),
        )
    }
}

/// SRV-SR-31: the handshake headers – a good token and proof give the user's SIP address and
/// the token's expiry; each fault gives the right `error` for `WWW-Authenticate`.
#[test]
fn handshake_credentials_are_checked() {
    let s = setup(false);
    let htu = "https://localhost/sip";
    let at = s.token(&s.device);
    let auth = format!("DPoP {at}");
    let ok =
        s.v.check(&[&auth], &[&s.proof(&at, "j1", htu)], NOW)
            .unwrap();
    let ok = ok.unwrap();
    assert_eq!(
        (ok.aor.as_str(), ok.until, ok.proof_expires),
        ("sip:alice@example.test", NOW + 600, NOW + 65)
    );
    let err = |a: &[&str], d: &[&str]| s.v.check(a, d, NOW).unwrap_err().error;
    // The same proof again: a replay.
    assert_eq!(
        err(&[&auth], &[&s.proof(&at, "j1", htu)]),
        Some("invalid_dpop_proof")
    );
    // A proof for another URL, two proofs, none.
    assert_eq!(
        err(
            &[&auth],
            &[&s.proof(&at, "j2", "https://other.example.test/sip")]
        ),
        Some("invalid_dpop_proof")
    );
    let p3 = s.proof(&at, "j3", htu);
    assert_eq!(err(&[&auth], &[&p3, &p3]), Some("invalid_dpop_proof"));
    assert_eq!(err(&[&auth], &[]), Some("invalid_dpop_proof"));
    // A token bound to another key; a bearer token; two tokens.
    let foreign = s.token(&Key::new());
    assert_eq!(
        err(
            &[&format!("DPoP {foreign}")],
            &[&s.proof(&foreign, "j4", htu)]
        ),
        Some("invalid_token")
    );
    assert_eq!(
        err(&[&format!("DPoP {at}"), &auth], &[&s.proof(&at, "j5", htu)]),
        Some("invalid_request")
    );
    // A Bearer token is not ours: like no credentials, but a DPoP proof alone is refused.
    assert_eq!(s.v.check(&[&format!("Bearer {at}")], &[], NOW), Ok(None));
    assert_eq!(err(&[], &[&s.proof(&at, "j6", htu)]), None);
    // Without any key set: every token fails (fail closed).
    let empty = Verifier::new(&cfg(false), Some(WSS));
    assert_eq!(
        empty
            .check(&[&auth], &[&s.proof(&at, "j7", htu)], NOW)
            .unwrap_err()
            .error,
        Some("invalid_token")
    );
    // The case of the scheme does not matter (RFC 9110 §11.1).
    assert!(s
        .v
        .check(&[&format!("dpop {at}")], &[&s.proof(&at, "j8", htu)], NOW)
        .is_ok());
}

/// SRV-SR-31: with `require`, a handshake without a token is refused, without an error code.
#[test]
fn a_token_can_be_required() {
    let s = setup(true);
    let r = s.v.check(&[], &[], NOW).unwrap_err();
    assert_eq!(r.error, None);
    assert_eq!(
        s.v.challenge(None),
        "DPoP algs=\"ES256 ES384 PS256 PS384 PS512\""
    );
    assert_eq!(
        s.v.challenge(Some("invalid_token")),
        "DPoP algs=\"ES256 ES384 PS256 PS384 PS512\", error=\"invalid_token\""
    );
}

#[test]
fn urls_and_metadata() {
    assert_eq!(
        https_form("wss://cs01.example.test:8445/sip"),
        "https://cs01.example.test:8445/sip"
    );
    assert_eq!(
        split_url("https://idp.example.test/realms/cs/certs").unwrap(),
        ("idp.example.test".into(), 443, "/realms/cs/certs".into())
    );
    assert_eq!(
        split_url("https://idp.example.test:8443?x=1").unwrap(),
        ("idp.example.test".into(), 8443, "/?x=1".into())
    );
    assert_eq!(
        split_url("https://[2001:db8::1]:8443/k").unwrap(),
        ("2001:db8::1".into(), 8443, "/k".into())
    );
    assert!(split_url("http://idp.example.test/").is_err());
    assert!(split_url("https://u@idp.example.test/").is_err());
    let m = json!({"issuer": ISS, "jwks_uri": "https://idp.example.test/k"}).to_string();
    assert_eq!(
        metadata(m.as_bytes()).unwrap(),
        (ISS.into(), "https://idp.example.test/k".into())
    );
    let plain = json!({"issuer": ISS, "jwks_uri": "http://idp.example.test/k"}).to_string();
    assert!(metadata(plain.as_bytes()).is_err());
    assert!(metadata(b"[]").is_err());
}

/// SRV-SR-31: the key set is loaded over HTTPS with the configured trust anchors, and only from
/// metadata naming the configured issuer.
#[tokio::test]
async fn the_key_set_is_loaded_from_the_metadata() {
    use rustls::pki_types::PrivateKeyDer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/testdata");
    let provider = Arc::new(crate::tls::provider());
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_file(dir.join("test-cert.pem")).unwrap()],
            PrivateKeyDer::from_pem_file(dir.join("test-key.pem")).unwrap(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let issuer = format!("https://localhost:{port}/realms/cs");
    let key = Key::new();
    let meta_good =
        json!({"issuer": issuer, "jwks_uri": format!("https://localhost:{port}/certs")})
            .to_string();
    let jwks = json!({"keys": [key.jwk()]}).to_string();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            let Ok(mut s) = acceptor.accept(tcp).await else {
                continue;
            };
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let meta = head.starts_with("GET /realms/cs/.well-known/openid-configuration ")
                || head.starts_with("GET /other/.well-known/openid-configuration ");
            let body = if meta {
                meta_good.clone()
            } else if head.starts_with("GET /certs ") {
                jwks.clone()
            } else {
                String::new()
            };
            let status = if body.is_empty() {
                "404 Not Found"
            } else {
                "200 OK"
            };
            let resp = format!("HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
            let _ = s.write_all(resp.as_bytes()).await;
            let _ = s.shutdown().await;
        }
    });
    let mut c = cfg(false);
    c.ca = dir.join("test-ca.pem");
    c.issuer = issuer.clone();
    let tls = client_config(&c).unwrap();
    let got = load(&c, &tls).await.unwrap();
    assert_eq!(got.keys.len(), 1);
    assert_eq!(got.keys[0].key, key.public());
    // Metadata of another issuer is refused (RFC 8414 §3.3).
    c.issuer = format!("https://localhost:{port}/other");
    assert!(load(&c, &tls).await.unwrap_err().contains("issuer"));
    // No document: an error, nothing loaded.
    c.issuer = format!("https://localhost:{port}/none");
    assert!(load(&c, &tls).await.unwrap_err().contains("404"));
    // Untrusted server certificate: refused.
    c.ca = dir.join("cluster-ca.pem");
    c.issuer = issuer;
    let other = client_config(&c).unwrap();
    assert!(load(&c, &other).await.is_err());
}

/// SRV-SR-20, SRV-SR-31: the address book services take the same tokens; the proof must name
/// the request's method and URL.
#[test]
fn address_book_requests_are_checked() {
    let s = setup(false);
    let at = s.token(&s.device);
    let auth = format!("DPoP {at}");
    let dlx = "https://web.example.test:4443/groupexpansion/service.svc";
    let abs = "https://web.example.test:4443/abs/handler/F-1234.lsabs";
    let ok = s.v.check_request(
        &[&auth],
        &[&s.proof_for(&at, "w1", "POST", dlx, NOW)],
        "POST",
        dlx,
        NOW,
    );
    assert_eq!(ok.unwrap().unwrap().aor, "sip:alice@example.test");
    let ok = s.v.check_request(
        &[&auth],
        &[&s.proof_for(&at, "w2", "GET", abs, NOW)],
        "GET",
        abs,
        NOW,
    );
    assert!(matches!(ok, Ok(Some(_))));
    // A proof for another method, another file, or the WebSocket.
    for (jti, htm, htu) in [
        ("w3", "GET", dlx),
        (
            "w4",
            "GET",
            "https://web.example.test:4443/abs/handler/F-1235.lsabs",
        ),
        ("w5", "GET", "https://localhost/sip"),
    ] {
        let r = s.v.check_request(
            &[&auth],
            &[&s.proof_for(&at, jti, htm, htu, NOW)],
            "POST",
            dlx,
            NOW,
        );
        assert_eq!(r.unwrap_err().error, Some("invalid_dpop_proof"), "{jti}");
    }
    // A proof used at the WebSocket is not taken again here (one replay cache).
    let p = s.proof_for(&at, "w6", "GET", abs, NOW);
    assert!(s.v.check_request(&[&auth], &[&p], "GET", abs, NOW).is_ok());
    assert_eq!(
        s.v.check_request(&[&auth], &[&p], "GET", abs, NOW)
            .unwrap_err()
            .error,
        Some("invalid_dpop_proof")
    );
}

/// SRV-SR-42: a key set older than the maximum age is not used; a fresh fetch restores it.
/// Denied keys stay out of every later set; dropping the whole set refuses every token until
/// the next fetch. A token naming an unknown key asks for a fetch.
#[test]
fn stale_denied_and_unknown_keys_are_refused() {
    let s = setup(false);
    let jwks = |kid: &str| {
        let mut k = s.idp.jwk();
        k["kid"] = json!(kid);
        token::Jwks::parse(json!({"keys": [k]}).to_string().as_bytes()).unwrap()
    };
    let ok = |at: u64| {
        let t = s.token_at(&s.device, at);
        let p = s.proof_at(&t, &format!("j{at}"), WSS_HTTPS, at);
        s.v.check(&[&format!("DPoP {t}")], &[&p], at)
    };
    assert!(ok(NOW).unwrap().is_some());
    assert_eq!(
        s.v.key_state(NOW),
        KeyState {
            keys: 1,
            age: Some(0),
            expired: false
        }
    );
    // The provider did not answer for longer than the maximum age: refused, fail closed.
    let late = NOW + 21_600 + 1;
    assert!(s.v.key_state(late).expired);
    assert_eq!(ok(late).unwrap_err().reason, "key set too old");
    s.v.set_jwks(jwks("k1"), late);
    assert!(ok(late + 1).unwrap().is_some());
    // An administrator denies k1: refused at once, and also when the provider still lists it.
    s.v.invalidate(&["k1".to_string()]);
    assert!(ok(late + 2).is_err());
    assert_eq!(s.v.set_jwks(jwks("k1"), late + 3), 1, "one key denied");
    assert_eq!(s.v.key_state(late + 3).keys, 0);
    assert!(ok(late + 4).is_err());
    // A token naming a key the set does not have asks the refresh for a fetch.
    let woke = futures_ready(s.v.unknown_key.notified());
    assert!(woke, "an unknown key asks for a fetch");
    // Dropping the whole set: nothing is accepted until the next fetch.
    let s2 = setup(false);
    s2.v.invalidate(&[]);
    assert_eq!(s2.v.key_state(NOW).age, None);
    let tok = s2.token(&s2.device);
    let p = s2.proof(&tok, "x1", WSS_HTTPS);
    assert_eq!(
        s2.v.check(&[&format!("DPoP {tok}")], &[&p], NOW)
            .unwrap_err()
            .reason,
        "no key set"
    );
    assert_eq!(
        s2.v.invalidations
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

/// Whether a `Notify` permit is waiting (the future completes at once).
fn futures_ready(f: impl std::future::Future<Output = ()>) -> bool {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        tokio::time::timeout(Duration::from_millis(10), f)
            .await
            .is_ok()
    })
}

/// SRV-SR-43: two front ends share one store. A proof taken at one is refused at the other
/// (each has its own cache, so only the pool's record catches it); other proofs of the same
/// token pass at both. A store that fails, a full record or too many claims under way refuse
/// every token sign-in (fail closed).
#[test]
fn a_proof_is_taken_once_by_the_pool() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let dir = std::env::temp_dir().join(format!("cc-pool-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("store.db");
    let _ = std::fs::remove_file(&path);
    let a = setup(false);
    let vb = a.other_node();
    let va = &a.v;
    for v in [va.as_ref(), vb.as_ref()] {
        v.set_store(commscraft_core_store::Store::open_sqlite(&path).unwrap());
    }
    let at = a.token(&a.device);
    let auth = format!("DPoP {at}");
    let p1 = a.proof(&at, "pool-1", WSS_HTTPS);
    let at_node = |v: &Verifier, proof: &str| {
        let id = v.check(&[&auth], &[proof], NOW).unwrap().unwrap();
        rt.block_on(v.claim(&id, NOW))
    };
    assert!(at_node(va, &p1).is_ok());
    let r = at_node(vb.as_ref(), &p1).unwrap_err();
    assert_eq!(
        (r.error, r.reason.as_str()),
        (
            Some("invalid_dpop_proof"),
            "proof replayed (taken at another node)"
        )
    );
    assert_eq!(
        vb.pool_replays.load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    // Regular sign-ins with fresh proofs work at either node (load balancing).
    for (i, v) in [va.as_ref(), vb.as_ref(), va.as_ref(), vb.as_ref()]
        .into_iter()
        .enumerate()
    {
        assert!(at_node(v, &a.proof(&at, &format!("pool-ok-{i}"), WSS_HTTPS)).is_ok());
    }
    // Too many claims under way: refused.
    let held = vb.claims.try_acquire_many(256).unwrap();
    let r = at_node(vb.as_ref(), &a.proof(&at, "pool-busy", WSS_HTTPS)).unwrap_err();
    assert_eq!(r.reason, "replay record busy");
    drop(held);
    // A full record: refused until the purge counts fewer.
    vb.stored_proofs
        .store(MAX_STORED_PROOFS + 1, std::sync::atomic::Ordering::Relaxed);
    let r = at_node(vb.as_ref(), &a.proof(&at, "pool-full", WSS_HTTPS)).unwrap_err();
    assert_eq!(r.reason, "replay record full");
    vb.stored_proofs
        .store(0, std::sync::atomic::Ordering::Relaxed);
    // The store fails: refused, never accepted unchecked.
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("DROP TABLE dpop_proofs")
        .unwrap();
    let r = at_node(va, &a.proof(&at, "pool-down", WSS_HTTPS)).unwrap_err();
    assert!(
        r.reason.starts_with("replay record unavailable"),
        "{}",
        r.reason
    );
    assert_eq!(
        va.claim_failures.load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    assert_eq!(
        vb.claim_failures.load(std::sync::atomic::Ordering::Relaxed),
        2
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir(&dir);
}
