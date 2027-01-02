//! SRV-SR-31 without a network: a connection authenticated by an access token at the WebSocket
//! handshake registers without MS-SIPAE; the registration ends with the token.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use commscraft_core_auth::{Accepted, Acceptor, Directory, Random};
use commscraft_core_frontend::{AuditEvent, AuthConfig, Core, Env, Output, RegistrarConfig};
use commscraft_sip_msg::Message;

const NOW: u64 = 1_800_000_000;
const EPID: &str = "8248ca9ebb";

struct NoKerberos;

impl Acceptor for NoKerberos {
    fn accept(&mut self, _token: &[u8]) -> Result<Accepted, String> {
        Err("no Kerberos here".into())
    }
}

/// Like the server's directory for certificate and token identities: the SIP address itself.
struct Dir;

impl Directory for Dir {
    fn certificate_valid(&self, _principal: &str, _valid_from: u64) -> bool {
        true
    }

    fn may_use(&self, principal: &str, aor: &str) -> bool {
        principal == aor && aor == "sip:alice@example.test"
    }
}

struct Lcg(u32);

impl Random for Lcg {
    fn next_u32(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.0
    }
}

fn register(cseq: u32) -> Message {
    register_in("token-reg", cseq)
}

fn register_in(call_id: &str, cseq: u32) -> Message {
    let mut m = Message::request("REGISTER", "sip:example.test");
    m.push_header("Via", "SIP/2.0/WSS df7jal23ls0d.invalid;branch=z9hG4bK1");
    m.push_header(
        "From",
        &format!("<sip:alice@example.test>;tag=1;epid={EPID}"),
    );
    m.push_header("To", "<sip:alice@example.test>");
    m.push_header("Call-ID", call_id);
    m.push_header("CSeq", &format!("{cseq} REGISTER"));
    m.push_header("Max-Forwards", "70");
    let inst = commscraft_sip_identity::instance_uuid_from_epid(EPID).unwrap();
    m.push_header(
        "Contact",
        &format!("<sip:df7jal23ls0d.invalid;transport=ws>;+sip.instance=\"<urn:uuid:{inst}>\""),
    );
    m.push_header("Expires", "7200");
    m.push_header("Content-Length", "0");
    m
}

fn run(core: &mut Core, conn: u64, req: &Message, now: u64) -> (Vec<Message>, Vec<AuditEvent>) {
    let mut rng = Lcg(5);
    let mut env = Env {
        acceptor: &mut NoKerberos,
        directory: &Dir,
        rng: &mut rng,
    };
    let (mut sent, mut audit) = (Vec::new(), Vec::new());
    for o in core.on_message(conn, req, now, &mut env) {
        match o {
            Output::Send(_, m) => sent.push(m),
            Output::Audit(a) => audit.push(a),
            _ => {}
        }
    }
    (sent, audit)
}

#[test]
fn a_token_bound_connection_registers_without_sipae() {
    let mut core = Core::new(
        AuthConfig {
            realm: "SIP Communications Service".into(),
            fqdn: "cs01.example.test".into(),
            max_sas: 100,
        },
        RegistrarConfig {
            domains: vec!["example.test".into()],
            ..RegistrarConfig::default()
        },
    );
    let ip = "192.0.2.7".parse().unwrap();
    core.on_opened(1, ip, NOW);
    core.on_opened(2, ip, NOW);
    core.bind_connection(1, "sip:alice@example.test".into(), NOW + 600);
    // Unbound: the MS-SIPAE challenge.
    let (sent, _) = run(&mut core, 2, &register(1), NOW);
    assert_eq!(sent[0].status_code(), Some(401));
    // Bound: registered, nothing signed, the sign-in audited with the SIP address.
    let (sent, audit) = run(&mut core, 1, &register(2), NOW);
    assert_eq!(sent[0].status_code(), Some(200), "{:?}", sent[0]);
    assert_eq!(sent[0].header_values("Authentication-Info").count(), 0);
    assert!(audit.iter().any(
        |a| matches!(a, AuditEvent::SignedIn { principal, .. } if principal == "sip:alice@example.test")
    ));
    assert_eq!(core.registrar().len(), 1);
    // The token's end ends the registration.
    let mut rng = Lcg(9);
    let _ = core.tick(NOW + 600, &mut rng);
    assert_eq!(core.registrar().len(), 0);
}

/// Make-before-break: before its token ends the client opens a new connection with a fresh
/// token and registers the same endpoint there. The binding moves (no unregistration, nobody
/// sees the user leave), the old connection is closed, and the registration now lasts as long
/// as the new token.
#[test]
fn a_new_token_connection_takes_the_endpoint_over() {
    let mut core = Core::new(
        AuthConfig {
            realm: "SIP Communications Service".into(),
            fqdn: "cs01.example.test".into(),
            max_sas: 100,
        },
        RegistrarConfig {
            domains: vec!["example.test".into()],
            ..RegistrarConfig::default()
        },
    );
    let ip = "192.0.2.7".parse().unwrap();
    core.on_opened(1, ip, NOW);
    core.bind_connection(1, "sip:alice@example.test".into(), NOW + 300);
    let (sent, _) = run(&mut core, 1, &register(1), NOW);
    assert_eq!(sent[0].status_code(), Some(200));
    // The new connection, a new registration dialog (other Call-ID), a later token.
    core.on_opened(3, ip, NOW + 240);
    core.bind_connection(3, "sip:alice@example.test".into(), NOW + 600);
    let req = register_in("token-reg-2", 1);
    let mut rng = Lcg(7);
    let mut env = Env {
        acceptor: &mut NoKerberos,
        directory: &Dir,
        rng: &mut rng,
    };
    let out = core.on_message(3, &req, NOW + 240, &mut env);
    assert!(
        out.iter().any(|o| matches!(o, Output::Close(1))),
        "the old connection closes"
    );
    assert!(
        !out.iter()
            .any(|o| matches!(o, Output::Audit(AuditEvent::Unregistered { .. }))),
        "no unregistration"
    );
    assert!(out
        .iter()
        .any(|o| matches!(o, Output::Send(_, m) if m.status_code() == Some(200))));
    let conns: Vec<u64> = core
        .registrar()
        .lookup("sip:alice@example.test")
        .map(|b| b.conn)
        .collect();
    assert_eq!(conns, vec![3]);
    // The old connection's close ends nothing.
    let mut rng = Lcg(8);
    let closed = core.on_closed(1, NOW + 241, &mut rng);
    assert!(!closed
        .iter()
        .any(|o| matches!(o, Output::Audit(AuditEvent::Unregistered { .. }))));
    // The first token's end does not end it; the new one's does.
    let _ = core.tick(NOW + 301, &mut rng);
    assert_eq!(core.registrar().len(), 1);
    let _ = core.tick(NOW + 600, &mut rng);
    assert_eq!(core.registrar().len(), 0);
}
