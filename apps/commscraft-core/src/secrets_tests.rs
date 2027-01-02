//! SRV-SR-10: marker secrets (password, Kerberos ticket, NTLM messages, signatures) used in real
//! sign-ins never appear in the audit lines the program writes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use crate::audit;
use commscraft_core_auth::{Accepted, Acceptor, Directory, Random};
use commscraft_core_frontend::{AuditEvent, AuthConfig, Core, Env, Output, RegistrarConfig};
use commscraft_core_ntlm::{Names, NtlmTestMode, TestUser};
use commscraft_register::{
    Config as ClientConfig, Event, Password, Random as ClientRandom, Registrar,
};
use commscraft_sip_msg::Message;
use commscraft_sipae::base64;
use zeroize::Zeroizing;

const NOW: u64 = 1_800_000_000;
const PASSWORD: &str = "MarkerPw-7f3a9c2e";
const TICKET: &[u8] = b"MarkerTicket-0b5d81";

/// Rejects every ticket (a Kerberos failure with a marker token).
struct Kdc;

impl Acceptor for Kdc {
    fn accept(&mut self, _: &[u8]) -> Result<Accepted, String> {
        Err(format!("bad ticket {}", String::from_utf8_lossy(TICKET)))
    }
}

struct Dir;

impl Directory for Dir {
    fn certificate_valid(&self, _principal: &str, _valid_from: u64) -> bool {
        true
    }

    fn may_use(&self, principal: &str, aor: &str) -> bool {
        principal == "ntlmtest@EXAMPLE.TEST" && aor == "sip:alice@example.test"
    }
}

struct Lcg(u32);

impl Random for Lcg {
    fn next_u32(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.0
    }
}

struct Rng(u8);

impl ClientRandom for Rng {
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.0 = self.0.wrapping_add(53);
            *b = self.0;
        }
    }
}

fn core() -> Core {
    let mut n = 1u8;
    Core::new(
        AuthConfig {
            realm: "SIP Communications Service".into(),
            fqdn: "cs01.example.test".into(),
            max_sas: 100,
        },
        RegistrarConfig {
            domains: vec!["example.test".into()],
            ..RegistrarConfig::default()
        },
    )
    .with_ntlm_test_mode(Box::new(NtlmTestMode::new(
        vec![TestUser {
            user: "ntlmtest".into(),
            password: Zeroizing::new(PASSWORD.into()),
            principal: "ntlmtest@EXAMPLE.TEST".into(),
        }],
        Names {
            netbios_domain: "EXAMPLE".into(),
            dns_domain: "example.test".into(),
            netbios_computer: "CS01".into(),
            dns_computer: "cs01.example.test".into(),
        },
        Box::new(move |b: &mut [u8]| {
            for x in b {
                n = n.wrapping_mul(31).wrapping_add(7);
                *x = n;
            }
            true
        }),
    )))
}

fn client(password: &str) -> Registrar<Rng> {
    Registrar::new(
        ClientConfig {
            aor: "sip:alice@example.test".into(),
            registrar_uri: "sip:example.test".into(),
            epid: "8248ca9ebb".into(),
            local_host: "192.0.2.1".into(),
            local_port: 4320,
            user_agent: "CommSCraft/test".into(),
            user: "ntlmtest".into(),
            domain: "EXAMPLE".into(),
            workstation: "WS".into(),
            subnet: None,
            policy: commscraft_sipae::Policy::default(),
            ntlm_legacy: false,
            transport: commscraft_register::Transport::Tls,
            auth: commscraft_register::AuthPolicy::default(),
        },
        Password::new(password.into()),
        Rng(3),
    )
    .unwrap()
}

/// The values of auth parameters that carry secrets or proofs.
fn secrets_of(m: &Message, out: &mut Vec<String>) {
    for h in m
        .header_values("Authorization")
        .chain(m.header_values("WWW-Authenticate"))
        .chain(m.header_values("Authentication-Info"))
    {
        if let Ok((_, params)) = commscraft_sipae::parse_auth_params(h) {
            for (k, v) in params {
                if ["gssapi-data", "response", "rspauth"].contains(&k.to_ascii_lowercase().as_str())
                    && v.len() >= 8
                {
                    out.push(v);
                }
            }
        }
    }
}

/// Runs a sign-in; returns the audit events and every secret seen on the wire.
fn sign_in(core: &mut Core, mut c: Registrar<Rng>) -> (Vec<AuditEvent>, Vec<String>) {
    let mut rng = Lcg(5);
    let mut next = Some(c.start(NOW));
    let (mut audit, mut secrets) = (Vec::new(), Vec::new());
    while let Some(req) = next.take() {
        secrets_of(&req, &mut secrets);
        let wire =
            commscraft_sip_msg::parse(&req.to_bytes().unwrap(), &Default::default()).unwrap();
        let mut env = Env {
            acceptor: &mut Kdc,
            directory: &Dir,
            rng: &mut rng,
        };
        for o in core.on_message(1, &wire, NOW, &mut env) {
            match o {
                Output::Send(_, m) => {
                    secrets_of(&m, &mut secrets);
                    next = c.on_message(&m, NOW).into_iter().find_map(|e| match e {
                        Event::Send(m) => Some(m),
                        _ => None,
                    });
                }
                Output::Audit(a) => audit.push(a),
                _ => {}
            }
        }
    }
    (audit, secrets)
}

#[test]
fn secrets_of_real_sign_ins_never_reach_the_audit_log() {
    let mut core = core();
    let (mut audit, mut secrets) = sign_in(&mut core, client(PASSWORD));
    let (a2, s2) = sign_in(&mut core, client("MarkerWrongPw-91c4"));
    audit.extend(a2);
    secrets.extend(s2);
    // A Kerberos request with a marker ticket that the acceptor refuses (its error text names it).
    let mut m = Message::request("REGISTER", "sip:example.test");
    m.push_header("Via", "SIP/2.0/TLS 192.0.2.1:4320;branch=z9hG4bK1");
    m.push_header("From", "<sip:alice@example.test>;tag=1;epid=8248ca9ebb");
    m.push_header("To", "<sip:alice@example.test>");
    m.push_header("Call-ID", "x");
    m.push_header("CSeq", "1 REGISTER");
    m.push_header(
        "Authorization",
        &format!(
            "Kerberos qop=\"auth\", realm=\"SIP Communications Service\", targetname=\"sip/cs01.example.test\", gssapi-data=\"{}\", version=4",
            base64::encode(TICKET)
        ),
    );
    secrets.push(base64::encode(TICKET));
    let mut env = Env {
        acceptor: &mut Kdc,
        directory: &Dir,
        rng: &mut Lcg(1),
    };
    for o in core.on_message(2, &m, NOW, &mut env) {
        if let Output::Audit(a) = o {
            audit.push(a);
        }
    }
    assert!(audit
        .iter()
        .any(|a| matches!(a, AuditEvent::SignedIn { .. })));
    assert!(
        audit
            .iter()
            .filter(|a| matches!(a, AuditEvent::Rejected { .. }))
            .count()
            >= 2
    );
    assert!(secrets.len() >= 5, "{secrets:?}");

    let lines = audit::tests::captured(|| {
        for a in &audit {
            audit::event(a, Some("192.0.2.1:4320".parse().unwrap()));
        }
    });
    assert_eq!(lines.len(), audit.len());
    let markers = [
        PASSWORD.to_string(),
        "MarkerWrongPw".into(),
        String::from_utf8_lossy(TICKET).into_owned(),
        "Marker".into(),
    ];
    for l in &lines {
        for s in markers.iter().chain(secrets.iter()) {
            assert!(!l.contains(s.as_str()), "{l} contains a secret");
        }
    }
}
