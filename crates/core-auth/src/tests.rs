#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;
use commscraft_sipae::{AuthInfo, Error as SipaeError};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

const NOW: u64 = 1_197_781_879;
const EPID: &str = "2ebb6f264f";

/// Test MIC: HMAC-SHA256 over the buffer with a key shared by "client" and "server".
struct TestMic([u8; 32]);

impl Mic for TestMic {
    fn get_mic(&mut self, buffer: &[u8]) -> Result<Vec<u8>, SipaeError> {
        let mut m =
            <Hmac<Sha256> as KeyInit>::new_from_slice(&self.0).map_err(|_| SipaeError::Mic)?;
        m.update(buffer);
        Ok(m.finalize().into_bytes().to_vec())
    }
    fn verify_mic(&mut self, buffer: &[u8], token: &[u8]) -> bool {
        self.get_mic(buffer).is_ok_and(|t| t == token)
    }
}

const KEY: [u8; 32] = [7; 32];

/// Accepts the token `ok:<principal>`.
struct TestAcceptor;

impl Acceptor for TestAcceptor {
    fn accept(&mut self, token: &[u8]) -> Result<Accepted, String> {
        let t = std::str::from_utf8(token).map_err(|e| e.to_string())?;
        let principal = t.strip_prefix("ok:").ok_or("rejected")?;
        Ok(Accepted {
            principal: principal.to_string(),
            mic: Box::new(TestMic(KEY)),
            lifetime: Some(36_000),
            valid_from: None,
        })
    }
}

struct Dir;

impl Directory for Dir {
    fn certificate_valid(&self, _principal: &str, _valid_from: u64) -> bool {
        true
    }

    fn may_use(&self, principal: &str, aor: &str) -> bool {
        principal == "alice@EXAMPLE.TEST" && aor == "sip:alice@example.test"
    }
}

struct Seq(u32);

impl Random for Seq {
    fn next_u32(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        self.0
    }
}

fn auth() -> Authenticator {
    Authenticator::new(Config {
        realm: DEFAULT_REALM.into(),
        fqdn: "cs01.example.test".into(),
        max_sas: 10,
    })
}

fn register(cseq: u32, epid: &str) -> Message {
    let mut m = Message::request("REGISTER", "sip:example.test");
    m.push_header("Via", "SIP/2.0/TLS 192.0.2.1:4849;branch=z9hG4bK1");
    m.push_header(
        "From",
        &format!("<sip:alice@example.test>;tag=604168c9c0;epid={epid}"),
    );
    m.push_header("To", "<sip:alice@example.test>");
    m.push_header("Call-ID", "c7142b90f8c94668807a382f552a6770");
    m.push_header("CSeq", &format!("{cseq} REGISTER"));
    let inst = commscraft_sip_identity::instance_uuid_from_epid(EPID).unwrap();
    m.push_header(
        "Contact",
        &format!(
            "<sip:192.0.2.1:4849;transport=tls>;proxy=replace;+sip.instance=\"<urn:uuid:{inst}>\""
        ),
    );
    m.push_header("Expires", "7200");
    m
}

/// Adds the Authorization header like a version-`v` client (§3.2.5.1 step 6, §4.3 step 4).
fn authorize(
    m: &mut Message,
    token: Option<&str>,
    v: u32,
    cnum: u32,
    opaque: Option<&str>,
    sign: bool,
) {
    let target = "sip/cs01.example.test";
    let crand = "1d7d4ecf";
    let mut value =
        format!("Kerberos qop=\"auth\", realm=\"{DEFAULT_REALM}\", targetname=\"{target}\"");
    if let Some(t) = token {
        value.push_str(&format!(
            ", gssapi-data=\"{}\"",
            base64::encode(t.as_bytes())
        ));
    }
    if let Some(o) = opaque {
        value.push_str(&format!(", opaque=\"{o}\""));
    }
    value.push_str(&format!(", version={v}"));
    if sign {
        let cnum = cnum.to_string();
        let p = BufferParams {
            scheme: Scheme::Kerberos,
            rand: crand,
            num: &cnum,
            realm: DEFAULT_REALM,
            targetname: target,
            version: Some(v),
        };
        let buf = signature_buffer(&p, m, Direction::Outgoing).unwrap();
        let sig = TestMic(KEY).get_mic(buf.as_bytes()).unwrap();
        value.push_str(&format!(
            ", crand=\"{crand}\", cnum=\"{cnum}\", response=\"{}\"",
            hex_lower(&sig)
        ));
    }
    m.push_header("Authorization", &value);
}

fn process(a: &mut Authenticator, m: &Message, conn: ConnId) -> Outcome {
    a.process(m, conn, NOW, &mut TestAcceptor, &Dir, &mut Seq(1))
}

fn reason(o: &Outcome) -> Option<Reason> {
    match o {
        Outcome::Rejected { reason, .. } => Some(*reason),
        _ => None,
    }
}

/// Signs in; returns the SA and its opaque value.
fn signed_in(a: &mut Authenticator) -> (SaId, String) {
    let mut m = register(2, EPID);
    authorize(&mut m, Some("ok:alice@EXAMPLE.TEST"), 4, 1, None, true);
    let Outcome::Authenticated {
        sa, aor, principal, ..
    } = process(a, &m, 1)
    else {
        panic!("not authenticated");
    };
    assert_eq!(aor, "sip:alice@example.test");
    assert_eq!(principal, "alice@EXAMPLE.TEST");
    let mut ok = response(&m, 200, "OK", Some("9588"));
    ok.push_header("Expires", "7200");
    a.sign(sa, &mut ok, NOW, &mut Seq(9)).unwrap();
    let info = AuthInfo::parse(ok.header_values("Authentication-Info").next().unwrap()).unwrap();
    (sa, info.opaque.unwrap())
}

#[test]
fn the_date_matches_the_specification_example() {
    // [MS-SIPAE] §4.3 step 2: Date: Sun, 16 Dec 2007 05:11:19 GMT.
    assert_eq!(http_date(NOW), "Sun, 16 Dec 2007 05:11:19 GMT");
    assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(http_date(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
}

#[test]
fn a_request_without_credentials_is_challenged_with_kerberos_only() {
    let mut a = auth();
    let m = register(1, EPID);
    let o = process(&mut a, &m, 1);
    let Outcome::Rejected { reply, reason, .. } = o else {
        panic!()
    };
    assert_eq!(reason, Reason::NoCredentials);
    assert_eq!(reply.status_code(), Some(401));
    let chall: Vec<&str> = reply.header_values("WWW-Authenticate").collect();
    assert_eq!(
        chall,
        vec!["Kerberos realm=\"SIP Communications Service\", targetname=\"sip/cs01.example.test\", version=4"]
    );
    assert_eq!(
        reply.single("Date").unwrap(),
        Some("Sun, 16 Dec 2007 05:11:19 GMT")
    );
    assert!(reply.to().unwrap().unwrap().param("tag").is_some());
    assert_eq!(reply.call_id().unwrap(), m.call_id().unwrap());
}

#[test]
fn ack_and_cancel_without_credentials_are_dropped() {
    let mut a = auth();
    let mut m = register(1, EPID);
    m.start = commscraft_sip_msg::StartLine::Request {
        method: "ACK".into(),
        uri: "sip:example.test".into(),
    };
    assert!(matches!(process(&mut a, &m, 1), Outcome::Discard));
}

#[test]
fn a_signed_kerberos_sign_in_is_established_and_the_200_is_signed() {
    let mut a = auth();
    let mut m = register(2, EPID);
    authorize(&mut m, Some("ok:alice@EXAMPLE.TEST"), 4, 1, None, true);
    let Outcome::Authenticated { sa, .. } = process(&mut a, &m, 1) else {
        panic!()
    };
    assert!(a.may_send_request(sa));
    let mut ok = response(&m, 200, "OK", Some("9588"));
    ok.push_header("Expires", "7200");
    a.sign(sa, &mut ok, NOW, &mut Seq(3)).unwrap();
    // The client side checks the signature with the same buffer function (§4.3 step 8).
    let info = AuthInfo::parse(ok.header_values("Authentication-Info").next().unwrap()).unwrap();
    assert_eq!(info.snum, 1);
    let p = BufferParams {
        scheme: Scheme::Kerberos,
        rand: &info.srand,
        num: &info.snum_text,
        realm: &info.realm,
        targetname: &info.targetname,
        version: Some(4),
    };
    let buf = signature_buffer(&p, &ok, Direction::Incoming).unwrap();
    assert!(buf.ends_with("<7200><200>"));
    assert!(TestMic(KEY).verify_mic(buf.as_bytes(), &info.rspauth));
}

#[test]
fn version_4_without_signature_is_challenged_again() {
    let mut a = auth();
    let mut m = register(2, EPID);
    authorize(&mut m, Some("ok:alice@EXAMPLE.TEST"), 4, 1, None, false);
    assert_eq!(
        reason(&process(&mut a, &m, 1)),
        Some(Reason::MissingSignature)
    );
    assert!(a.is_empty());
}

#[test]
fn version_2_is_refused() {
    let mut a = auth();
    let mut m = register(2, EPID);
    authorize(&mut m, Some("ok:alice@EXAMPLE.TEST"), 2, 1, None, false);
    assert_eq!(reason(&process(&mut a, &m, 1)), Some(Reason::VersionTooLow));
}

#[test]
fn a_rejected_token_is_answered_like_no_credentials() {
    let mut a = auth();
    let mut m = register(2, EPID);
    authorize(&mut m, Some("forged"), 4, 1, None, true);
    let o = process(&mut a, &m, 1);
    assert_eq!(reason(&o), Some(Reason::TokenRejected));
    let Outcome::Rejected { reply, .. } = o else {
        panic!()
    };
    assert_eq!(reply.status_code(), Some(401));
}

#[test]
fn a_bad_signature_is_rejected() {
    let mut a = auth();
    let mut m = register(2, EPID);
    authorize(&mut m, Some("ok:alice@EXAMPLE.TEST"), 4, 1, None, true);
    // Change a signed field after signing.
    for h in &mut m.headers {
        if h.name == "Expires" {
            h.value = "60".into();
        }
    }
    assert_eq!(reason(&process(&mut a, &m, 1)), Some(Reason::BadSignature));
}

#[test]
fn a_foreign_address_gets_a_signed_403_and_no_sa() {
    let mut a = auth();
    let mut m = register(2, EPID);
    authorize(&mut m, Some("ok:mallory@EXAMPLE.TEST"), 4, 1, None, true);
    let o = process(&mut a, &m, 1);
    let Outcome::Rejected { reply, reason, .. } = o else {
        panic!()
    };
    assert_eq!(reason, Reason::NotAuthorized);
    assert_eq!(reply.status_code(), Some(403));
    assert!(reply.header_values("Authentication-Info").next().is_some());
    assert!(a.is_empty());
}

#[test]
fn signed_follow_up_requests_are_accepted_once() {
    let mut a = auth();
    let (sa, opaque) = signed_in(&mut a);
    let mut m = register(3, EPID);
    authorize(&mut m, None, 4, 2, Some(&opaque), true);
    let Outcome::Authenticated { sa: same, .. } = process(&mut a, &m, 1) else {
        panic!()
    };
    assert_eq!(same, sa);
    // The same cnum again is a replay (SRV-SR-04).
    assert_eq!(reason(&process(&mut a, &m, 1)), Some(Reason::Replay));
}

#[test]
fn a_follow_up_on_another_connection_or_opaque_finds_no_sa() {
    let mut a = auth();
    let (_, opaque) = signed_in(&mut a);
    let mut m = register(3, EPID);
    authorize(&mut m, None, 4, 2, Some(&opaque), true);
    assert_eq!(reason(&process(&mut a, &m, 2)), Some(Reason::UnknownSa));
    let mut m = register(3, EPID);
    authorize(&mut m, None, 4, 2, Some("00000000"), true);
    assert_eq!(reason(&process(&mut a, &m, 1)), Some(Reason::UnknownSa));
}

#[test]
fn an_instance_not_derived_from_the_epid_is_rejected() {
    let mut a = auth();
    let mut m = register(2, "0123456789");
    authorize(&mut m, Some("ok:alice@EXAMPLE.TEST"), 4, 1, None, true);
    assert_eq!(
        reason(&process(&mut a, &m, 1)),
        Some(Reason::EndpointIdMismatch)
    );
}

#[test]
fn version_3_unsigned_register_waits_for_a_signature() {
    let mut a = auth();
    let mut m = register(2, EPID);
    authorize(&mut m, Some("ok:alice@EXAMPLE.TEST"), 3, 1, None, false);
    let Outcome::Authenticated { sa, .. } = process(&mut a, &m, 1) else {
        panic!()
    };
    assert!(!a.may_send_request(sa));
    let mut req = Message::request("BENOTIFY", "sip:192.0.2.1:4849;transport=tls");
    req.push_header("CSeq", "1 BENOTIFY");
    assert_eq!(
        a.sign(sa, &mut req, NOW, &mut Seq(1)),
        Err(SignError::WaitingForSignature)
    );
}

#[test]
fn the_number_of_sas_is_bounded() {
    let mut a = Authenticator::new(Config {
        max_sas: 0,
        ..auth().config().clone()
    });
    let mut m = register(2, EPID);
    authorize(&mut m, Some("ok:alice@EXAMPLE.TEST"), 4, 1, None, true);
    let o = process(&mut a, &m, 1);
    assert_eq!(reason(&o), Some(Reason::TooManySas));
    let Outcome::Rejected { reply, .. } = o else {
        panic!()
    };
    assert_eq!(reply.status_code(), Some(503));
}

#[test]
fn sas_expire_after_the_register_expiry_or_eight_hours() {
    let mut a = auth();
    let (sa, _) = signed_in(&mut a);
    assert!(a.expire(NOW + 7199).is_empty());
    assert_eq!(a.expire(NOW + 7200), vec![sa]);
    let (sa2, _) = signed_in(&mut a);
    assert_eq!(a.drop_connection(1), vec![sa2]);
}

#[test]
fn aors_are_normalised_and_checked() {
    assert_eq!(
        normalise_aor("sip:Alice@Example.test;user=x").as_deref(),
        Some("sip:alice@example.test")
    );
    assert_eq!(normalise_aor("tel:+123"), None);
    assert_eq!(normalise_aor("sip:alice"), None);
    assert_eq!(normalise_aor("sip:al ice@x"), None);
}

#[test]
fn a_new_sign_in_of_the_same_endpoint_replaces_the_old_connection() {
    let mut a = auth();
    signed_in(&mut a);
    let mut m = register(2, EPID);
    authorize(&mut m, Some("ok:alice@EXAMPLE.TEST"), 4, 1, None, true);
    let Outcome::Authenticated { replaced, .. } = process(&mut a, &m, 2) else {
        panic!()
    };
    assert_eq!(replaced, vec![1]);
    assert_eq!(a.len(), 1);
}

// --- TLS-DSK ([MS-SIPAE] 20250520 §3.3.5.2, pp. 34–37; example §4.4, pp. 47–50) ---

/// Scripted handshake: the first token must be `hello`, the second `finished:<principal>`.
struct ScriptHandshake(u8);

impl TlsDskHandshake for ScriptHandshake {
    fn step(&mut self, input: &[u8]) -> Result<TlsStep, String> {
        self.0 += 1;
        match (self.0, input) {
            (1, b"hello") => Ok(TlsStep::Continue(b"server-flight".to_vec())),
            (2, t) => {
                let t = std::str::from_utf8(t).map_err(|e| e.to_string())?;
                let principal = t.strip_prefix("finished:").ok_or("bad finished")?;
                Ok(TlsStep::Finished {
                    out: b"ccs+finished".to_vec(),
                    accepted: Accepted {
                        principal: principal.to_string(),
                        mic: Box::new(TestMic(KEY)),
                        lifetime: Some(86_400),
                        valid_from: None,
                    },
                })
            }
            _ => Err("unexpected record".into()),
        }
    }
}

struct ScriptAcceptor;

impl TlsDskAcceptor for ScriptAcceptor {
    fn start(&mut self) -> Result<Box<dyn TlsDskHandshake>, String> {
        Ok(Box::new(ScriptHandshake(0)))
    }
}

struct TlsDir;

impl Directory for TlsDir {
    fn certificate_valid(&self, _principal: &str, _valid_from: u64) -> bool {
        true
    }

    fn may_use(&self, principal: &str, aor: &str) -> bool {
        principal == "sip:alice@example.test" && aor == "sip:alice@example.test"
    }
}

const STS: &str = "https://cs01.example.test/CertProv/CertProvisioningService.svc";

fn tls_auth(max_sas: usize) -> Authenticator {
    Authenticator::new(Config {
        realm: DEFAULT_REALM.into(),
        fqdn: "cs01.example.test".into(),
        max_sas,
    })
    .with_tls_dsk(Box::new(ScriptAcceptor), STS.into())
}

fn tls_authorize(m: &mut Message, token: Option<&[u8]>, opaque: Option<&str>, sign: bool) {
    let target = "cs01.example.test";
    let mut value =
        format!("TLS-DSK qop=\"auth\", realm=\"{DEFAULT_REALM}\", targetname=\"{target}\"");
    if let Some(o) = opaque {
        value.push_str(&format!(", opaque=\"{o}\""));
    }
    if let Some(t) = token {
        value.push_str(&format!(", gssapi-data=\"{}\"", base64::encode(t)));
    }
    value.push_str(", version=4");
    if sign {
        let p = BufferParams {
            scheme: Scheme::TlsDsk,
            rand: "671e62f6",
            num: "1",
            realm: DEFAULT_REALM,
            targetname: target,
            version: Some(4),
        };
        let buf = signature_buffer(&p, m, Direction::Outgoing).unwrap();
        let sig = TestMic(KEY).get_mic(buf.as_bytes()).unwrap();
        value.push_str(&format!(
            ", crand=\"671e62f6\", cnum=\"1\", response=\"{}\"",
            hex_lower(&sig)
        ));
    }
    m.push_header("Authorization", &value);
}

fn tls_process(a: &mut Authenticator, m: &Message, conn: ConnId, now: u64) -> Outcome {
    a.process(m, conn, now, &mut TestAcceptor, &TlsDir, &mut Seq(1))
}

/// The opaque and gssapi-data of a TLS-DSK 401.
fn tls_challenge(o: &Outcome) -> (String, Vec<u8>) {
    let reply = match o {
        Outcome::Continue { reply } => reply,
        other => panic!("not a continue: {:?}", reason(other)),
    };
    assert_eq!(reply.status_code(), Some(401));
    let h = reply
        .header_values("WWW-Authenticate")
        .next()
        .unwrap()
        .to_string();
    assert!(h.starts_with("TLS-DSK "), "{h}");
    assert!(h.contains("targetname=\"cs01.example.test\""), "{h}");
    let c = commscraft_sipae::Challenge::parse(&h, false)
        .unwrap()
        .unwrap();
    (
        c.opaque.unwrap(),
        base64::decode(&c.gssapi_data.unwrap()).unwrap(),
    )
}

/// Rounds 1 and 2; returns the opaque.
fn tls_handshake(a: &mut Authenticator, principal: &str, conn: ConnId) -> String {
    let mut m = register(1, EPID);
    tls_authorize(&mut m, Some(b"hello"), None, false);
    let (opaque, flight) = tls_challenge(&tls_process(a, &m, conn, NOW));
    assert_eq!(flight, b"server-flight");
    assert_eq!(a.pending_handshakes(), 1);
    let mut m = register(2, EPID);
    let fin = format!("finished:{principal}");
    tls_authorize(&mut m, Some(fin.as_bytes()), Some(&opaque), false);
    let (same, flight) = tls_challenge(&tls_process(a, &m, conn, NOW));
    assert_eq!(same, opaque);
    assert_eq!(flight, b"ccs+finished");
    assert_eq!(a.pending_handshakes(), 0);
    opaque
}

#[test]
fn the_challenge_offers_tls_dsk_first_with_the_certificate_service() {
    let mut a = tls_auth(10);
    let o = tls_process(&mut a, &register(1, EPID), 1, NOW);
    let Outcome::Rejected { reply, .. } = o else {
        panic!("not a challenge");
    };
    let hs: Vec<_> = reply.header_values("WWW-Authenticate").collect();
    assert_eq!(hs.len(), 2, "{hs:?}");
    assert_eq!(
        hs[0],
        format!(
            "TLS-DSK realm=\"{DEFAULT_REALM}\", targetname=\"cs01.example.test\", version=4, sts-uri=\"{STS}\""
        )
    );
    assert!(hs[1].starts_with("Kerberos "));
    assert!(hs[1].contains("targetname=\"sip/cs01.example.test\""));
}

#[test]
fn a_tls_dsk_sign_in_takes_three_round_trips_and_is_signed() {
    let mut a = tls_auth(10);
    let opaque = tls_handshake(&mut a, "sip:alice@example.test", 1);
    // Round 3: signed REGISTER without gssapi-data.
    let mut m = register(3, EPID);
    tls_authorize(&mut m, None, Some(&opaque), true);
    let Outcome::Authenticated {
        sa,
        aor,
        principal,
        first,
        ..
    } = tls_process(&mut a, &m, 1, NOW)
    else {
        panic!("not authenticated");
    };
    assert!(first);
    assert_eq!(aor, "sip:alice@example.test");
    assert_eq!(principal, "sip:alice@example.test");
    // The reply is signed with the TLS-DSK targetname (the FQDN).
    let mut ok = response(&m, 200, "OK", Some("9588"));
    a.sign(sa, &mut ok, NOW, &mut Seq(3)).unwrap();
    let info = ok.header_values("Authentication-Info").next().unwrap();
    assert!(info.starts_with("TLS-DSK "), "{info}");
    assert!(info.contains("targetname=\"cs01.example.test\""), "{info}");
}

#[test]
fn a_tls_dsk_certificate_for_another_address_gets_a_signed_403() {
    let mut a = tls_auth(10);
    let opaque = tls_handshake(&mut a, "sip:bob@example.test", 1);
    let mut m = register(3, EPID);
    tls_authorize(&mut m, None, Some(&opaque), true);
    let o = tls_process(&mut a, &m, 1, NOW);
    assert_eq!(reason(&o), Some(Reason::NotAuthorized));
    let Outcome::Rejected { reply, .. } = o else {
        panic!()
    };
    assert_eq!(reply.status_code(), Some(403));
    assert!(reply.header_values("Authentication-Info").next().is_some());
    assert!(a.is_empty());
}

#[test]
fn a_tls_dsk_handshake_is_bound_to_its_endpoint_connection_and_deadline() {
    let mut a = tls_auth(10);
    let mut m = register(1, EPID);
    tls_authorize(&mut m, Some(b"hello"), None, false);
    let (opaque, _) = tls_challenge(&tls_process(&mut a, &m, 1, NOW));

    // Another connection, an unknown opaque: refused, the handshake stays for its owner.
    let mut m = register(2, EPID);
    tls_authorize(
        &mut m,
        Some(b"finished:sip:alice@example.test"),
        Some(&opaque),
        false,
    );
    assert_eq!(
        reason(&tls_process(&mut a, &m, 2, NOW)),
        Some(Reason::UnknownSa)
    );
    let mut m = register(2, EPID);
    tls_authorize(
        &mut m,
        Some(b"finished:sip:alice@example.test"),
        Some("DEADBEEF"),
        false,
    );
    assert_eq!(
        reason(&tls_process(&mut a, &m, 1, NOW)),
        Some(Reason::UnknownSa)
    );
    assert_eq!(a.pending_handshakes(), 1);

    // Too late: dropped.
    let mut m = register(2, EPID);
    tls_authorize(
        &mut m,
        Some(b"finished:sip:alice@example.test"),
        Some(&opaque),
        false,
    );
    let late = NOW + TLS_DSK_HANDSHAKE_TIME + 1;
    assert_eq!(
        reason(&tls_process(&mut a, &m, 1, late)),
        Some(Reason::UnknownSa)
    );
    assert_eq!(a.pending_handshakes(), 0);

    // A bad record ends the handshake.
    let mut m = register(1, EPID);
    tls_authorize(&mut m, Some(b"garbage"), None, false);
    assert_eq!(
        reason(&tls_process(&mut a, &m, 1, NOW)),
        Some(Reason::TokenRejected)
    );
    assert_eq!(a.pending_handshakes(), 0);

    // Oversized and non-base64 tokens.
    let mut m = register(1, EPID);
    m.push_header(
        "Authorization",
        &format!(
            "TLS-DSK qop=\"auth\", realm=\"{DEFAULT_REALM}\", targetname=\"cs01.example.test\", gssapi-data=\"{}\", version=4",
            "A".repeat(MAX_TOKEN_TEXT + 4)
        ),
    );
    assert_eq!(
        reason(&tls_process(&mut a, &m, 1, NOW)),
        Some(Reason::MalformedAuthorization)
    );
    let mut m = register(1, EPID);
    m.push_header(
        "Authorization",
        &format!("TLS-DSK qop=\"auth\", realm=\"{DEFAULT_REALM}\", targetname=\"cs01.example.test\", gssapi-data=\"!!\", version=4"),
    );
    assert_eq!(
        reason(&tls_process(&mut a, &m, 1, NOW)),
        Some(Reason::MalformedAuthorization)
    );

    // Closing the connection drops a pending handshake.
    let mut m = register(1, EPID);
    tls_authorize(&mut m, Some(b"hello"), None, false);
    tls_challenge(&tls_process(&mut a, &m, 1, NOW));
    a.drop_connection(1);
    assert_eq!(a.pending_handshakes(), 0);
}

#[test]
fn pending_tls_dsk_handshakes_count_against_the_sa_limit() {
    let mut a = tls_auth(2);
    for conn in 1..=2 {
        let mut m = register(1, EPID);
        tls_authorize(&mut m, Some(b"hello"), None, false);
        tls_challenge(&tls_process(&mut a, &m, conn, NOW));
    }
    let mut m = register(1, EPID);
    tls_authorize(&mut m, Some(b"hello"), None, false);
    let o = tls_process(&mut a, &m, 3, NOW);
    assert_eq!(reason(&o), Some(Reason::TooManySas));
    // Expired handshakes free their places.
    a.expire(NOW + TLS_DSK_HANDSHAKE_TIME + 1);
    assert_eq!(a.pending_handshakes(), 0);
    let mut m = register(1, EPID);
    tls_authorize(&mut m, Some(b"hello"), None, false);
    tls_challenge(&tls_process(
        &mut a,
        &m,
        3,
        NOW + TLS_DSK_HANDSHAKE_TIME + 1,
    ));
}

#[test]
fn without_tls_dsk_configured_a_tls_dsk_token_is_refused() {
    let mut a = auth();
    let mut m = register(1, EPID);
    tls_authorize(&mut m, Some(b"hello"), None, false);
    assert!(matches!(process(&mut a, &m, 1), Outcome::Rejected { .. }));
    assert_eq!(a.pending_handshakes(), 0);
}

// --- NTLM test mode (the exchange itself: commscraft-core-ntlm; end to end: core-frontend) ---

struct FakeNtlm;

impl NtlmExchange for FakeNtlm {
    fn challenge(&self) -> Vec<u8> {
        b"ntlm-challenge".to_vec()
    }
    fn authenticate(&mut self, token: &[u8]) -> Result<Accepted, String> {
        if token != b"ntlm-auth" {
            return Err("rejected".into());
        }
        Ok(Accepted {
            principal: "alice@EXAMPLE.TEST".into(),
            mic: Box::new(TestMic(KEY)),
            lifetime: None,
            valid_from: None,
        })
    }
}

struct FakeNtlmAcceptor;

impl NtlmAcceptor for FakeNtlmAcceptor {
    fn start(&mut self, _now: u64) -> Result<Box<dyn NtlmExchange>, String> {
        Ok(Box::new(FakeNtlm))
    }
}

#[test]
fn ntlm_is_offered_last_and_its_exchange_is_not_mixed_with_tls_dsk() {
    let mut a = tls_auth(10).with_ntlm_test_mode(Box::new(FakeNtlmAcceptor));
    let o = tls_process(&mut a, &register(1, EPID), 1, NOW);
    let Outcome::Rejected { reply, .. } = o else {
        panic!()
    };
    let hs: Vec<_> = reply.header_values("WWW-Authenticate").collect();
    assert_eq!(hs.len(), 3);
    assert!(
        hs[0].starts_with("TLS-DSK ")
            && hs[1].starts_with("Kerberos ")
            && hs[2].starts_with("NTLM ")
    );
    assert!(hs[2].contains("targetname=\"cs01.example.test\""));

    // NTLM round 1: empty token → CHALLENGE with an opaque.
    let mut m = register(1, EPID);
    m.push_header(
        "Authorization",
        &format!("NTLM qop=\"auth\", realm=\"{DEFAULT_REALM}\", targetname=\"cs01.example.test\", gssapi-data=\"\", version=4"),
    );
    let o = tls_process(&mut a, &m, 1, NOW);
    let Outcome::Continue { reply } = o else {
        panic!("{:?}", reason(&o))
    };
    let h = reply
        .header_values("WWW-Authenticate")
        .next()
        .unwrap()
        .to_string();
    let c = commscraft_sipae::Challenge::parse(&h, false)
        .unwrap()
        .unwrap();
    assert_eq!(
        base64::decode(&c.gssapi_data.unwrap()).unwrap(),
        b"ntlm-challenge"
    );
    let opaque = c.opaque.unwrap();

    // Its opaque is no TLS-DSK handshake.
    let mut m = register(2, EPID);
    tls_authorize(
        &mut m,
        Some(b"finished:sip:alice@example.test"),
        Some(&opaque),
        false,
    );
    assert_eq!(
        reason(&tls_process(&mut a, &m, 1, NOW)),
        Some(Reason::UnknownSa)
    );
    assert_eq!(a.pending_handshakes(), 1);

    // A wrong AUTHENTICATE ends the exchange.
    let mut m = register(2, EPID);
    m.push_header(
        "Authorization",
        &format!("NTLM qop=\"auth\", realm=\"{DEFAULT_REALM}\", targetname=\"cs01.example.test\", opaque=\"{opaque}\", gssapi-data=\"{}\", version=4", base64::encode(b"bad")),
    );
    assert_eq!(
        reason(&tls_process(&mut a, &m, 1, NOW)),
        Some(Reason::TokenRejected)
    );
    assert_eq!(a.pending_handshakes(), 0);
}

/// SRV-SR-31: a connection authenticated by its transport (an access token at the WebSocket
/// handshake) needs no MS-SIPAE credentials, but only on that connection, only for addresses the
/// directory allows, and only until the token expires; nothing is signed on it.
#[test]
fn transport_bound_connections() {
    let mut a = auth();
    let mut rng = Seq(1);
    let mut acc = TestAcceptor;
    let reg = register(1, EPID);
    // Not bound: the usual challenge.
    assert!(matches!(
        a.process(&reg, 1, NOW, &mut acc, &Dir, &mut rng),
        Outcome::Rejected {
            reason: Reason::NoCredentials,
            ..
        }
    ));
    a.bind(1, "alice@EXAMPLE.TEST".into(), NOW + 300);
    assert!(a.is_bound(1) && !a.is_bound(2));
    let Outcome::Authenticated {
        sa,
        aor,
        first: true,
        replaced,
        ..
    } = a.process(&reg, 1, NOW, &mut acc, &Dir, &mut rng)
    else {
        panic!("bound connection not accepted")
    };
    assert_eq!(aor, "sip:alice@example.test");
    assert!(replaced.is_empty());
    assert!(a.may_send_request(sa));
    let mut ok = response(&reg, 200, "OK", None);
    a.sign(sa, &mut ok, NOW, &mut rng).unwrap();
    assert_eq!(ok.header_values("Authentication-Info").count(), 0);
    // Follow-up request: the same SA.
    assert!(matches!(
        a.process(&register(2, EPID), 1, NOW + 1, &mut acc, &Dir, &mut rng),
        Outcome::Authenticated { sa: s, first: false, .. } if s == sa
    ));
    // A response from the endpoint on its connection is accepted, on another it is not.
    let mut answer = Message::response(200, "OK");
    answer.push_header("From", "<sip:bob@example.test>;tag=1");
    answer.push_header("To", "<sip:alice@example.test>;tag=2");
    assert_eq!(a.verify_response(&answer, 1), Ok(sa));
    assert!(a.verify_response(&answer, 2).is_err());
    // Another connection is not bound.
    assert!(matches!(
        a.process(&register(3, EPID), 2, NOW, &mut acc, &Dir, &mut rng),
        Outcome::Rejected {
            reason: Reason::NoCredentials,
            ..
        }
    ));
    // The bound principal may not use another address.
    let mut bob = register(4, EPID);
    bob.headers.retain(|h| h.name != "From");
    bob.push_header("From", &format!("<sip:bob@example.test>;tag=9;epid={EPID}"));
    assert!(matches!(
        a.process(&bob, 1, NOW, &mut acc, &Dir, &mut rng),
        Outcome::Rejected {
            reason: Reason::NotAuthorized,
            ..
        }
    ));
    // A second bound connection of the same endpoint and principal takes it over
    // (make-before-break): moved, not replaced.
    a.bind(3, "alice@EXAMPLE.TEST".into(), NOW + 600);
    assert!(matches!(
        a.process(&register(5, EPID), 3, NOW + 2, &mut acc, &Dir, &mut rng),
        Outcome::Authenticated { first: true, replaced, moved, .. }
            if replaced.is_empty() && moved == vec![1]
    ));
    // At the token's expiry the binding and its SA end.
    let gone = a.expire(NOW + 600);
    assert_eq!(gone.len(), 1);
    assert!(!a.is_bound(3));
    assert!(matches!(
        a.process(&register(6, EPID), 3, NOW + 600, &mut acc, &Dir, &mut rng),
        Outcome::Rejected {
            reason: Reason::NoCredentials,
            ..
        }
    ));
}
