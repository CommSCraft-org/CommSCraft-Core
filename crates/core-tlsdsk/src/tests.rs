use super::*;
use commscraft_core_certprov::{parse_request, CertIssuer};
use commscraft_register::{TlsDskHandshake as ClientHandshake, TlsDskStep};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P384_SHA384,
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::sync::OnceLock;

const HOST: &str = "cs.example.test";
const DEVICE: &str = "{161CCE75-E0C7-5F60-BDD1-054099725B0B}";

fn ca(name: &str) -> (rcgen::Certificate, KeyPair) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, name);
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    (p.self_signed(&key).unwrap(), key)
}

struct Pki {
    server_ca: rcgen::Certificate,
    server_chain: Vec<CertificateDer<'static>>,
    server_key: Vec<u8>,
    user_ca: rcgen::Certificate,
    user_issuer: CertIssuer,
}

fn pki() -> &'static Pki {
    static P: OnceLock<Pki> = OnceLock::new();
    P.get_or_init(|| {
        let (server_ca, server_ca_key) = ca("server CA");
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.distinguished_name = DistinguishedName::new();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "server CA");
        let issuer = rcgen::Issuer::new(ca_params, &server_ca_key);
        let leaf = CertificateParams::new(vec![HOST.into()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        let (user_ca, user_key) = ca("user CA");
        let user_issuer =
            CertIssuer::from_pem(&user_ca.pem(), &user_key.serialize_pem(), 180).unwrap();
        Pki {
            server_chain: vec![leaf.der().clone()],
            server_key: key.serialize_der(),
            server_ca,
            user_ca,
            user_issuer,
        }
    })
}

fn now() -> u64 {
    system_now()
}

/// A client identity made the way the CommSCraft client makes it, issued by `issuer`.
fn identity(issuer: &CertIssuer, entity: &str) -> commscraft_tlsdsk::Identity {
    let req = commscraft_tlsdsk::Request::generate(entity).unwrap();
    let xml = commscraft_ocauthws::certificate_request(
        &format!("sip:{entity}"),
        DEVICE,
        &req.csr,
        "{0f8fad5b-d9cb-469f-a165-70867728950e}",
    )
    .unwrap();
    let parsed = parse_request(&xml).unwrap();
    let der = issuer.issue(&parsed, now(), [7; 16]).unwrap();
    commscraft_tlsdsk::Identity::new(req, der).unwrap()
}

fn server() -> RustlsTlsDsk {
    let p = pki();
    let mut roots = RootCertStore::empty();
    roots.add(p.user_ca.der().clone()).unwrap();
    RustlsTlsDsk::new(
        p.server_chain.clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(p.server_key.clone())),
        roots,
    )
    .unwrap()
}

fn client(id: commscraft_tlsdsk::Identity) -> commscraft_tlsdsk::Handshake {
    let mut roots = RootCertStore::empty();
    roots.add(pki().server_ca.der().clone()).unwrap();
    commscraft_tlsdsk::Handshake::new(HOST, id, Arc::new(roots)).unwrap()
}

/// Runs the three legs of §3.3.5.2 step 4 (pp. 34–35); returns both sides' MICs and what the
/// server accepted.
fn run(c: &mut commscraft_tlsdsk::Handshake) -> Result<(Box<dyn Mic + Send>, Accepted), String> {
    let mut s = server().start()?;
    let hello = c.hello()?;
    let TlsStep::Continue(flight) = s.step(&hello)? else {
        return Err("server finished early".into());
    };
    let TlsDskStep::Send(client_flight) = c.step(&flight)? else {
        return Err("client finished early".into());
    };
    let TlsStep::Finished { out, accepted } = s.step(&client_flight)? else {
        return Err("server did not finish".into());
    };
    let TlsDskStep::Done { mic, .. } = c.step(&out)? else {
        return Err("client did not finish".into());
    };
    Ok((mic, accepted))
}

#[test]
fn the_client_handshake_completes_and_the_keys_match() {
    let mut c = client(identity(&pki().user_issuer, "alice@example.com"));
    let (mut client_mic, mut accepted) = run(&mut c).unwrap();
    assert_eq!(accepted.principal, "sip:alice@example.com");
    let lifetime = accepted.lifetime.unwrap();
    assert!(
        (179 * 86_400..=180 * 86_400).contains(&lifetime),
        "{lifetime}"
    );
    // SRV-SR-67: the certificate's notBefore (issued now, back-dated by the clock skew).
    let from = accepted.valid_from.unwrap();
    assert!((now() - 400..=now() - 300).contains(&from), "{from}");

    // The client signs with the client key; the server checks with it, and the other way round.
    let msg = b"<auth-scheme:TLS-DSK><register>";
    let sig = client_mic.get_mic(msg).unwrap();
    assert!(accepted.mic.verify_mic(msg, &sig));
    assert!(!accepted.mic.verify_mic(b"other", &sig));
    let back = accepted.mic.get_mic(msg).unwrap();
    assert!(client_mic.verify_mic(msg, &back));
    // The server's own signature is not taken as the client's (keys differ by direction).
    assert!(!accepted.mic.verify_mic(msg, &back));
    assert!(!accepted.mic.verify_mic(msg, &sig[..16]));
}

#[test]
fn a_certificate_of_another_ca_is_refused() {
    let (other_ca, other_key) = ca("foreign CA");
    let foreign = CertIssuer::from_pem(&other_ca.pem(), &other_key.serialize_pem(), 30).unwrap();
    let mut c = client(identity(&foreign, "alice@example.com"));
    assert!(run(&mut c).is_err());
}

#[test]
#[allow(deprecated)]
fn hostile_tokens_end_the_handshake() {
    let mut s = server().start().unwrap();
    assert!(s.step(&vec![0x16; MAX_TOKEN + 1]).is_err());
    let mut s = server().start().unwrap();
    assert!(s.step(b"GET / HTTP/1.1\r\n\r\n").is_err());
    // A partial record yields nothing to send: the handshake stalls and fails.
    let mut s = server().start().unwrap();
    assert!(s.step(&[0x16, 0x03, 0x01]).is_err());
    // TLS 1.3 only from the client side is refused (TLS 1.2 is required for the keys).
    let mut roots = RootCertStore::empty();
    roots.add(pki().server_ca.der().clone()).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let mut cc = rustls::ClientConnection::new(Arc::new(cfg), HOST.try_into().unwrap()).unwrap();
    let mut hello = Vec::new();
    cc.write_tls(&mut hello).unwrap();
    let mut s = server().start().unwrap();
    assert!(s.step(&hello).is_err());
}

#[test]
fn the_principal_comes_from_a_plain_sip_address_cn() {
    let id = |cn: &str| {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let mut p = CertificateParams::default();
        p.distinguished_name = DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, cn);
        identity_of(p.self_signed(&key).unwrap().der())
    };
    assert_eq!(id("Alice@Example.COM").unwrap().0, "alice@example.com");
    for bad in [
        "alice",
        "alice@example",
        "a b@example.com",
        "a@b@example.com",
        "@example.com",
        "sip:a@example.com",
        "a\u{0}@example.com",
    ] {
        assert!(id(bad).is_err(), "{bad}");
    }
    // Other subject attributes do not matter.
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name
        .push(DnType::CommonName, "a@example.com");
    p.distinguished_name.push(DnType::OrganizationName, "x");
    assert!(identity_of(p.self_signed(&key).unwrap().der()).is_ok());
    assert!(identity_of(b"\x30\x00").is_err());
}

fn identity_of(der: &[u8]) -> Result<(String, u64, u64), String> {
    super::identity(der)
}

#[test]
fn the_configuration_is_tls12_aes_gcm_only() {
    let p = provider();
    let names: Vec<_> = p
        .cipher_suites
        .iter()
        .map(|s| format!("{:?}", s.suite()))
        .collect();
    assert_eq!(
        names,
        [
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        ]
    );
}

/// Measurement (release build, `--ignored`): the server's share of one TLS-DSK handshake,
/// both legs, as the core task runs it.
#[test]
#[ignore]
fn measure_the_server_side_of_a_handshake() {
    let dir = std::env::temp_dir().join(format!("tlsdsk-measure-{}", std::process::id()));
    identity(&pki().user_issuer, "alice@example.com")
        .store(&dir)
        .unwrap();
    let n = 200u32;
    let mut server_time = std::time::Duration::ZERO;
    for _ in 0..n {
        let mut c = client(commscraft_tlsdsk::Identity::load(&dir, 0).unwrap());
        let mut s = server().start().unwrap();
        let hello = c.hello().unwrap();
        let t = std::time::Instant::now();
        let TlsStep::Continue(flight) = s.step(&hello).unwrap() else {
            panic!()
        };
        server_time += t.elapsed();
        let TlsDskStep::Send(cf) = c.step(&flight).unwrap() else {
            panic!()
        };
        let t = std::time::Instant::now();
        let TlsStep::Finished { .. } = s.step(&cf).unwrap() else {
            panic!()
        };
        server_time += t.elapsed();
    }
    let _ = std::fs::remove_dir_all(&dir);
    eprintln!("server side per handshake: {:?}", server_time / n);
}
