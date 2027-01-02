//! End to end without a network: the CommSCraft client's registrar signs in with NTLM against
//! the server's NTLM test mode (`commscraft-core-ntlm`; not in the BSI profile).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use commscraft_core_auth::{Accepted, Acceptor, Directory, Random};
use commscraft_core_frontend::{AuditEvent, AuthConfig, Core, Env, Output, RegistrarConfig};
use commscraft_core_ntlm::{Names, NtlmTestMode, TestUser};
use commscraft_register::{
    Config as ClientConfig, Event, Password, Random as ClientRandom, Registrar as ClientRegistrar,
};
use commscraft_sipae::Policy;
use zeroize::Zeroizing;

const NOW: u64 = 1_800_000_000;

struct NoKerberos;

impl Acceptor for NoKerberos {
    fn accept(&mut self, _: &[u8]) -> Result<Accepted, String> {
        Err("no Kerberos".into())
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

struct ClientRng(u8);

impl ClientRandom for ClientRng {
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.0 = self.0.wrapping_add(53);
            *b = self.0;
        }
    }
}

fn core(ntlm: bool) -> Core {
    let c = Core::new(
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
    if !ntlm {
        return c;
    }
    let mut n = 1u8;
    c.with_ntlm_test_mode(Box::new(NtlmTestMode::new(
        vec![TestUser {
            user: "ntlmtest".into(),
            password: Zeroizing::new("Correct-Horse-7".into()),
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

fn client(password: &str) -> ClientRegistrar<ClientRng> {
    let cfg = ClientConfig {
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
        policy: Policy::default(),
        ntlm_legacy: false,
        transport: commscraft_register::Transport::Tls,
        auth: commscraft_register::AuthPolicy::default(),
    };
    ClientRegistrar::new(cfg, Password::new(password.into()), ClientRng(3)).unwrap()
}

fn run(
    core: &mut Core,
    client: &mut ClientRegistrar<ClientRng>,
) -> (Vec<Event>, Vec<AuditEvent>, Vec<u16>) {
    let mut rng = Lcg(5);
    let mut next = Some(client.start(NOW));
    let (mut events, mut audit, mut codes) = (Vec::new(), Vec::new(), Vec::new());
    let mut rounds = 0;
    while let Some(req) = next.take() {
        rounds += 1;
        assert!(rounds < 8);
        let wire =
            commscraft_sip_msg::parse(&req.to_bytes().unwrap(), &Default::default()).unwrap();
        let mut env = Env {
            acceptor: &mut NoKerberos,
            directory: &Dir,
            rng: &mut rng,
        };
        for o in core.on_message(1, &wire, NOW, &mut env) {
            match o {
                Output::Send(_, m) => {
                    let m = commscraft_sip_msg::parse(&m.to_bytes().unwrap(), &Default::default())
                        .unwrap();
                    if let Some(c) = m.status_code() {
                        codes.push(c);
                    }
                    let ev = client.on_message(&m, NOW);
                    next = ev.iter().find_map(|e| match e {
                        Event::Send(m) => Some(m.clone()),
                        _ => None,
                    });
                    events.extend(ev);
                }
                Output::Audit(a) => audit.push(a),
                Output::Close(_)
                | Output::SourceBlocked { .. }
                | Output::RoomsChanged
                | Output::UsersChanged(_)
                | Output::Cluster(..)
                | Output::Persist(..)
                | Output::Quality(_)
                | Output::QualityOverBudget => {
                    panic!("closed, blocked, cluster or meeting")
                }
            }
        }
    }
    (events, audit, codes)
}

#[test]
fn the_commscraft_registrar_signs_in_with_ntlm_in_test_mode() {
    let mut core = core(true);
    let mut c = client("Correct-Horse-7");
    let (events, audit, codes) = run(&mut core, &mut c);
    // 401 (challenge), 401 (NTLM CHALLENGE_MESSAGE), 200 with a signed AUTHENTICATE (AE-24).
    assert_eq!(codes, [401, 401, 200], "{events:?}");
    assert!(events.iter().any(|e| matches!(e, Event::Registered(_))));
    assert!(audit.iter().any(|a| matches!(
        a,
        AuditEvent::SignedIn { principal, .. } if principal == "ntlmtest@EXAMPLE.TEST"
    )));
    assert_eq!(core.authenticator().pending_handshakes(), 0);
    let bye = c.unregister(NOW).unwrap();
    let wire = commscraft_sip_msg::parse(&bye.to_bytes().unwrap(), &Default::default()).unwrap();
    let mut env = Env {
        acceptor: &mut NoKerberos,
        directory: &Dir,
        rng: &mut Lcg(9),
    };
    let out = core.on_message(1, &wire, NOW, &mut env);
    assert!(out
        .iter()
        .any(|o| matches!(o, Output::Send(_, m) if m.status_code() == Some(200))));
    assert!(core.registrar().is_empty());
}

#[test]
fn a_wrong_password_does_not_sign_in() {
    let mut core = core(true);
    let mut c = client("wrong");
    let (events, audit, codes) = run(&mut core, &mut c);
    assert!(!codes.contains(&200), "{codes:?}");
    assert!(events.iter().any(|e| matches!(e, Event::Failed(_))));
    assert!(audit
        .iter()
        .any(|a| matches!(a, AuditEvent::Rejected { .. })));
    assert!(core.registrar().is_empty());
}

#[test]
fn without_the_test_mode_ntlm_is_not_offered() {
    let mut core = core(false);
    let mut c = client("Correct-Horse-7");
    let (events, _, codes) = run(&mut core, &mut c);
    assert_eq!(codes, [401]);
    assert!(events.iter().any(|e| matches!(e, Event::Failed(_))));
}
