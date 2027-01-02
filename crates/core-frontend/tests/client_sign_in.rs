//! End to end without a network: the CommSCraft client's own registrar state machine
//! (`commscraft-register`) signs in against the server core with a Kerberos stand-in.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use commscraft_core_auth::{Accepted, Acceptor, Directory, Random};
use commscraft_core_frontend::{
    AuditEvent, AuthConfig, Core, Env, LockoutPolicy, Output, RegistrarConfig,
};
use commscraft_register::{
    Config as ClientConfig, Deregistration, Event, KerberosContext, KerberosProvider, Password,
    Random as ClientRandom, Registrar as ClientRegistrar,
};
use commscraft_sip_msg::Message;
use commscraft_sipae::{Error as SipaeError, Mic, Policy};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

const NOW: u64 = 1_800_000_000;

/// Stand-in for a Kerberos context: both sides share a key, the MIC is HMAC-SHA256.
struct SharedMic([u8; 32]);

impl Mic for SharedMic {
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

struct ClientKerberos {
    principal: &'static str,
    targets: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl KerberosProvider for ClientKerberos {
    fn context(&mut self, target: &str) -> Result<KerberosContext, String> {
        self.targets.lock().unwrap().push(target.to_string());
        Ok(KerberosContext {
            token: format!("ticket:{}", self.principal).into_bytes(),
            mic: Box::new(SharedMic([9; 32])),
            lifetime: Some(36_000),
        })
    }
}

struct ServerKerberos;

impl Acceptor for ServerKerberos {
    fn accept(&mut self, token: &[u8]) -> Result<Accepted, String> {
        let t = std::str::from_utf8(token).map_err(|e| e.to_string())?;
        let principal = t.strip_prefix("ticket:").ok_or("not a ticket")?;
        Ok(Accepted {
            principal: principal.to_string(),
            mic: Box::new(SharedMic([9; 32])),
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

fn client(
    principal: &'static str,
) -> (
    ClientRegistrar<ClientRng>,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    client_with_epid(principal, "8248ca9ebb")
}

fn client_with_epid(
    principal: &'static str,
    epid: &str,
) -> (
    ClientRegistrar<ClientRng>,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    let targets = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let cfg = ClientConfig {
        aor: "sip:alice@example.test".into(),
        registrar_uri: "sip:example.test".into(),
        epid: epid.into(),
        local_host: "192.0.2.1".into(),
        local_port: 4320,
        user_agent: "CommSCraft/test".into(),
        user: String::new(),
        domain: String::new(),
        workstation: String::new(),
        subnet: None,
        policy: Policy::default(),
        ntlm_legacy: false,
        transport: commscraft_register::Transport::Tls,
        auth: commscraft_register::AuthPolicy::default(),
    };
    let r = ClientRegistrar::new(cfg, Password::new(String::new()), ClientRng(3))
        .unwrap()
        .with_kerberos(Box::new(ClientKerberos {
            principal,
            targets: targets.clone(),
        }));
    (r, targets)
}

fn core() -> Core {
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
}

/// Runs one request through the server; returns the client events and the audit events.
fn exchange(
    core: &mut Core,
    client: &mut ClientRegistrar<ClientRng>,
    req: Message,
    rng: &mut Lcg,
) -> (Vec<Event>, Vec<AuditEvent>) {
    // Over the wire and back: serialise and parse like the transport does.
    let wire = commscraft_sip_msg::parse(&req.to_bytes().unwrap(), &Default::default()).unwrap();
    let mut env = Env {
        acceptor: &mut ServerKerberos,
        directory: &Dir,
        rng,
    };
    let mut events = Vec::new();
    let mut audit = Vec::new();
    for o in core.on_message(1, &wire, NOW, &mut env) {
        match o {
            Output::Send(_, m) => {
                let m =
                    commscraft_sip_msg::parse(&m.to_bytes().unwrap(), &Default::default()).unwrap();
                events.extend(client.on_message(&m, NOW));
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
    (events, audit)
}

fn sent(events: &[Event]) -> Option<Message> {
    events.iter().find_map(|e| match e {
        Event::Send(m) => Some(m.clone()),
        _ => None,
    })
}

#[test]
fn the_commscraft_registrar_signs_in_with_kerberos_and_out_again() {
    let mut core = core();
    let (mut client, targets) = client("alice@EXAMPLE.TEST");
    let mut rng = Lcg(5);

    // 1. Unauthenticated REGISTER → 401 with the Kerberos challenge → signed REGISTER.
    let first = client.start(NOW);
    let (events, _) = exchange(&mut core, &mut client, first, &mut rng);
    assert_eq!(
        targets.lock().unwrap().as_slice(),
        ["sip/cs01.example.test"]
    );
    let second = sent(&events).expect("the client answers the challenge");

    // 2. The signed REGISTER is accepted and the signed 200 OK verifies on the client.
    let (events, audit) = exchange(&mut core, &mut client, second, &mut rng);
    let reg = events
        .iter()
        .find_map(|e| match e {
            Event::Registered(r) => Some(r.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("not registered: {events:?}"));
    assert_eq!(reg.expires, 7200);
    assert_eq!(reg.keepalive_timeout, Some(300));
    assert!(reg
        .gruu
        .unwrap()
        .starts_with("sip:alice@example.test;opaque=user:epid:"));
    assert!(audit.iter().any(
        |a| matches!(a, AuditEvent::SignedIn { principal, .. } if principal == "alice@EXAMPLE.TEST")
    ));
    assert_eq!(core.registrar().len(), 1);

    // 3. Sign-out: signed REGISTER with Expires 0.
    let bye = client.unregister(NOW).unwrap();
    let (events, _) = exchange(&mut core, &mut client, bye, &mut rng);
    assert!(
        events.iter().any(|e| matches!(e, Event::Unregistered)),
        "{events:?}"
    );
    assert!(core.registrar().is_empty());
    assert!(core.authenticator().is_empty());
}

#[test]
fn a_principal_for_another_address_gets_403() {
    let mut core = core();
    let (mut client, _) = client("mallory@EXAMPLE.TEST");
    let mut rng = Lcg(5);
    let first = client.start(NOW);
    let (events, _) = exchange(&mut core, &mut client, first, &mut rng);
    let second = sent(&events).unwrap();
    let (events, audit) = exchange(&mut core, &mut client, second, &mut rng);
    assert!(
        events.iter().any(|e| matches!(e, Event::Failed(_))),
        "{events:?}"
    );
    assert!(audit
        .iter()
        .any(|a| matches!(a, AuditEvent::Rejected { .. })));
    assert!(core.registrar().is_empty());
}

#[test]
fn closing_the_connection_removes_the_registration() {
    let mut core = core();
    let (mut client, _) = client("alice@EXAMPLE.TEST");
    let mut rng = Lcg(5);
    let first = client.start(NOW);
    let (events, _) = exchange(&mut core, &mut client, first, &mut rng);
    exchange(&mut core, &mut client, sent(&events).unwrap(), &mut rng);
    assert_eq!(core.registrar().len(), 1);
    let out = core.on_closed(1, NOW, &mut Lcg(77));
    assert_eq!(out.len(), 1);
    assert!(core.registrar().is_empty());
    assert!(core.authenticator().is_empty());
}

/// Runs one signed request of the registered client through the server; returns the replies
/// (each verified with the client's security association).
fn signed_exchange(
    core: &mut Core,
    client: &mut ClientRegistrar<ClientRng>,
    mut req: Message,
    rng: &mut Lcg,
) -> Vec<Message> {
    client.sign_request(&mut req).unwrap();
    let wire = commscraft_sip_msg::parse(&req.to_bytes().unwrap(), &Default::default()).unwrap();
    let mut env = Env {
        acceptor: &mut ServerKerberos,
        directory: &Dir,
        rng,
    };
    let mut replies = Vec::new();
    for o in core.on_message(1, &wire, NOW, &mut env) {
        if let Output::Send(_, m) = o {
            let m = commscraft_sip_msg::parse(&m.to_bytes().unwrap(), &Default::default()).unwrap();
            assert!(
                client.verify_message(&m),
                "unsigned or bad signature: {m:?}"
            );
            replies.push(m);
        }
    }
    replies
}

#[test]
fn the_client_gets_its_provisioning_signed_and_piggybacked() {
    let mut core = core();
    let (mut client, _) = client("alice@EXAMPLE.TEST");
    let mut rng = Lcg(9);
    let first = client.start(NOW);
    let (events, _) = exchange(&mut core, &mut client, first, &mut rng);
    let second = sent(&events).unwrap();
    let (events, _) = exchange(&mut core, &mut client, second, &mut rng);
    let gruu = events
        .iter()
        .find_map(|e| match e {
            Event::Registered(r) => r.gruu.clone(),
            _ => None,
        })
        .unwrap();

    let sub = commscraft_provisioning::subscribe(&commscraft_provisioning::Request {
        aor: "sip:alice@example.test",
        gruu: &gruu,
        epid: "8248ca9ebb",
        from_tag: "a1b2c3",
        call_id: "prov-1",
        cseq: 1,
        via: "SIP/2.0/TLS 192.0.2.1:4320;branch=z9hG4bKprov1",
        user_agent: "CommSCraft/test",
        subnet: None,
    });
    let replies = signed_exchange(&mut core, &mut client, sub, &mut rng);
    assert_eq!(replies.len(), 1);
    let doc = commscraft_provisioning::from_message(&replies[0])
        .unwrap()
        .expect("piggybacked document");
    let sc = commscraft_provisioning::ServerConfiguration::from_group(
        doc.group("ServerConfiguration").unwrap(),
        "example.test",
    );
    assert_eq!(
        sc.av_encryption,
        Some(commscraft_provisioning::AvEncryption::Require)
    );
    assert!(doc.group("presencePolicyV2").is_some());

    // An event package the server does not serve: 489 (RFC 3265 §3.1.6.1).
    let mut presence = Message::request("SUBSCRIBE", "sip:alice@example.test");
    for (n, v) in [
        ("Via", "SIP/2.0/TLS 192.0.2.1:4320;branch=z9hG4bKpres1"),
        ("From", "<sip:alice@example.test>;tag=p1;epid=8248ca9ebb"),
        ("To", "<sip:alice@example.test>"),
        ("Call-ID", "pres-1"),
        ("CSeq", "1 SUBSCRIBE"),
        ("Event", "vnd-microsoft-unknown"),
    ] {
        presence.push_header(n, v);
    }
    let replies = signed_exchange(&mut core, &mut client, presence, &mut rng);
    assert_eq!(replies[0].status_code(), Some(489));
    assert!(replies[0]
        .header_values("Allow-Events")
        .next()
        .is_some_and(|v| v.contains("presence")));
}

/// Accepts every ticket but holds another key: every signature check fails (identity proven).
struct WrongKey;

impl Acceptor for WrongKey {
    fn accept(&mut self, token: &[u8]) -> Result<Accepted, String> {
        let t = std::str::from_utf8(token).map_err(|e| e.to_string())?;
        let principal = t.strip_prefix("ticket:").ok_or("not a ticket")?;
        Ok(Accepted {
            principal: principal.to_string(),
            mic: Box::new(SharedMic([1; 32])),
            lifetime: Some(36_000),
            valid_from: None,
        })
    }
}

/// Rejects every ticket (as the GSSAPI acceptor does for a forged or foreign one).
struct Rejecting;

impl Acceptor for Rejecting {
    fn accept(&mut self, _: &[u8]) -> Result<Accepted, String> {
        Err("rejected".into())
    }
}

/// One message through the core on connection `conn` at `now` with `acceptor`.
fn run(
    core: &mut Core,
    conn: u64,
    msg: &Message,
    now: u64,
    acceptor: &mut dyn Acceptor,
) -> Vec<Output> {
    let wire = commscraft_sip_msg::parse(&msg.to_bytes().unwrap(), &Default::default()).unwrap();
    let mut rng = Lcg(11);
    let mut env = Env {
        acceptor,
        directory: &Dir,
        rng: &mut rng,
    };
    core.on_message(conn, &wire, now, &mut env)
}

/// The client's REGISTER with its Kerberos token (after the 401).
fn signed_register(principal: &'static str) -> Message {
    let mut core = core();
    let (mut client, _) = client(principal);
    let mut rng = Lcg(5);
    let first = client.start(NOW);
    let (events, _) = exchange(&mut core, &mut client, first, &mut rng);
    sent(&events).unwrap()
}

fn status_of(out: &[Output]) -> Option<u16> {
    out.iter().find_map(|o| match o {
        Output::Send(_, m) => m.status_code(),
        _ => None,
    })
}

const POLICY: LockoutPolicy = LockoutPolicy {
    threshold: 3,
    window: 60,
    block: 30,
    max_block: 120,
};

#[test]
fn a_source_is_blocked_after_rejected_tickets() {
    let mut core = core().with_lockout(POLICY, POLICY);
    let ip: std::net::IpAddr = "192.0.2.9".parse().unwrap();
    assert!(core.on_opened(1, ip, NOW).is_empty());
    let reg = signed_register("alice@EXAMPLE.TEST");
    for i in 0..2 {
        let out = run(&mut core, 1, &reg, NOW + i, &mut Rejecting);
        assert_eq!(status_of(&out), Some(401), "neutral answer (BER.3.8)");
        assert!(!out.iter().any(|o| matches!(o, Output::Close(_))));
    }
    let out = run(&mut core, 1, &reg, NOW + 2, &mut Rejecting);
    assert!(out.iter().any(|o| matches!(
        o,
        Output::SourceBlocked { until, .. } if *until == NOW + 32
    )));
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Audit(AuditEvent::Blocked { subject, .. }) if subject == "192.0.2.9"
    )));
    assert!(out.iter().any(|o| matches!(o, Output::Close(1))));
    // While blocked: 503 without trying the ticket, even a good one; new connections closed.
    let out = run(&mut core, 1, &reg, NOW + 3, &mut ServerKerberos);
    assert_eq!(status_of(&out), Some(503));
    assert!(out.iter().any(|o| matches!(o, Output::Close(1))));
    assert!(core.authenticator().is_empty());
    assert_eq!(core.on_opened(2, ip, NOW + 4), vec![Output::Close(2)]);
    let other: std::net::IpAddr = "192.0.2.10".parse().unwrap();
    assert!(core.on_opened(3, other, NOW + 4).is_empty());
    // After the block the source may try again.
    assert!(core.on_opened(4, ip, NOW + 33).is_empty());
    let out = run(&mut core, 4, &reg, NOW + 33, &mut ServerKerberos);
    assert_eq!(status_of(&out), Some(200));
}

#[test]
fn a_principal_is_blocked_after_bad_signatures_but_others_are_not() {
    // The source limit is high so that only the principal limit applies.
    let loose = LockoutPolicy {
        threshold: 100,
        ..POLICY
    };
    let mut core = core().with_lockout(loose, POLICY);
    let ip: std::net::IpAddr = "2001:db8::5".parse().unwrap();
    assert!(core.on_opened(1, ip, NOW).is_empty());
    let alice = signed_register("alice@EXAMPLE.TEST");
    let mut blocked = false;
    for i in 0..3 {
        let out = run(&mut core, 1, &alice, NOW + i, &mut WrongKey);
        blocked |= out.iter().any(|o| {
            matches!(
                o,
                Output::Audit(AuditEvent::Blocked { subject, .. }) if subject == "alice@EXAMPLE.TEST"
            )
        });
        assert!(out.iter().any(|o| matches!(
            o,
            Output::Audit(AuditEvent::Rejected { principal: Some(p), .. }) if p == "alice@EXAMPLE.TEST"
        )));
    }
    assert!(blocked);
    // A correct ticket of the blocked principal: signed 403, no SA.
    let out = run(&mut core, 1, &alice, NOW + 4, &mut ServerKerberos);
    assert_eq!(status_of(&out), Some(403));
    assert!(core.authenticator().is_empty());
    // The source is not blocked: another principal goes on (here refused by the directory).
    let mallory = signed_register("mallory@EXAMPLE.TEST");
    let out = run(&mut core, 1, &mallory, NOW + 5, &mut ServerKerberos);
    assert_eq!(status_of(&out), Some(403));
    // After the block alice signs in again.
    let out = run(&mut core, 1, &alice, NOW + 40, &mut ServerKerberos);
    assert_eq!(status_of(&out), Some(200));
}

#[test]
fn requests_without_credentials_do_not_count() {
    let mut core = core().with_lockout(POLICY, POLICY);
    let ip: std::net::IpAddr = "192.0.2.20".parse().unwrap();
    assert!(core.on_opened(1, ip, NOW).is_empty());
    let (mut client, _) = client("alice@EXAMPLE.TEST");
    let first = client.start(NOW);
    for i in 0..10 {
        let out = run(&mut core, 1, &first, NOW + i, &mut ServerKerberos);
        assert_eq!(status_of(&out), Some(401));
        assert!(!out
            .iter()
            .any(|o| matches!(o, Output::SourceBlocked { .. })));
    }
}

/// A cluster that sends alice home to fe02 and keeps everyone else here.
struct AliceElsewhere;

impl commscraft_core_frontend::Home for AliceElsewhere {
    fn elsewhere(&self, aor: &str) -> Option<String> {
        aor.eq_ignore_ascii_case("sip:alice@example.test")
            .then(|| "sip:fe02.example.test:5061;transport=tls".to_string())
    }
    fn home_conn(&self, _aor: &str) -> Option<u64> {
        None
    }

    fn peers(&self) -> (Vec<String>, Vec<u64>) {
        (Vec::new(), Vec::new())
    }
    fn local(&self) -> Box<dyn Fn(&str) -> bool + Send> {
        Box::new(|aor| !aor.eq_ignore_ascii_case("sip:alice@example.test"))
    }
}

#[test]
fn a_user_at_home_on_another_node_is_redirected_there() {
    let mut core = core().with_home(Box::new(AliceElsewhere), 0);
    let (mut client, _) = client("alice@EXAMPLE.TEST");
    let mut rng = Lcg(5);
    let first = client.start(NOW);
    let (events, _) = exchange(&mut core, &mut client, first, &mut rng);
    let second = sent(&events).unwrap();
    // The signed 301 verifies on the client, which names the home node as its next server.
    let (events, audit) = exchange(&mut core, &mut client, second, &mut rng);
    let target = events
        .iter()
        .find_map(|e| match e {
            Event::Redirected(t) => Some(t.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("not redirected: {events:?}"));
    assert_eq!(
        (target.host.as_str(), target.port),
        ("fe02.example.test", 5061)
    );
    assert!(target.in_user_domain);
    assert!(audit.iter().any(|a| matches!(
        a,
        AuditEvent::Redirected { to, .. } if to == "sip:fe02.example.test:5061;transport=tls"
    )));
    // Nothing stays behind here: no binding, no SA.
    assert!(core.registrar().is_empty());
    assert!(core.authenticator().is_empty());
}

/// A cluster whose map changes: alice's home moves to fe02 once `moved` is set.
struct Movable(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl commscraft_core_frontend::Home for Movable {
    fn elsewhere(&self, aor: &str) -> Option<String> {
        (self.0.load(std::sync::atomic::Ordering::SeqCst)
            && aor.eq_ignore_ascii_case("sip:alice@example.test"))
        .then(|| "sip:fe02.example.test:5061;transport=tls".to_string())
    }
    fn home_conn(&self, _aor: &str) -> Option<u64> {
        None
    }
    fn peers(&self) -> (Vec<String>, Vec<u64>) {
        (Vec::new(), Vec::new())
    }
    fn local(&self) -> Box<dyn Fn(&str) -> bool + Send> {
        let moved = self.0.clone();
        Box::new(move |aor| {
            !(moved.load(std::sync::atomic::Ordering::SeqCst)
                && aor.eq_ignore_ascii_case("sip:alice@example.test"))
        })
    }
}

/// Signs `client` in on connection 1; panics unless registered.
fn sign_in(core: &mut Core, client: &mut ClientRegistrar<ClientRng>, rng: &mut Lcg) {
    let first = client.start(NOW);
    let (events, _) = exchange(core, client, first, rng);
    let second = sent(&events).unwrap();
    let (events, _) = exchange(core, client, second, rng);
    assert!(
        events.iter().any(|e| matches!(e, Event::Registered(_))),
        "{events:?}"
    );
}

/// Feeds the messages a tick sends on `conn` to `client`; returns its events and the audit.
fn deliver_to(
    out: Vec<Output>,
    conn: u64,
    client: &mut ClientRegistrar<ClientRng>,
) -> (Vec<Event>, Vec<AuditEvent>) {
    let mut events = Vec::new();
    let mut audit = Vec::new();
    for o in out {
        match o {
            Output::Send(c, m) if c == conn => {
                let m =
                    commscraft_sip_msg::parse(&m.to_bytes().unwrap(), &Default::default()).unwrap();
                events.extend(client.on_message(&m, NOW));
            }
            Output::Audit(a) => audit.push(a),
            _ => {}
        }
    }
    (events, audit)
}

#[test]
fn a_user_whose_home_moved_gets_a_signed_deactivated_notify() {
    let moved = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut core = core().with_home(Box::new(Movable(moved.clone())), 10);
    let (mut client, _) = client("alice@EXAMPLE.TEST");
    let mut rng = Lcg(5);
    sign_in(&mut core, &mut client, &mut rng);
    // At home here: nothing moves.
    let out = core.tick(NOW, &mut rng);
    assert!(
        !out.iter().any(|o| matches!(o, Output::Send(..))),
        "{out:?}"
    );
    assert_eq!(core.registrar().len(), 1);
    // The home moves: the client gets a NOTIFY it verifies and accepts as "deactivated"
    // ([MS-SIPREGE] 20250819 §2.2.1.13), and answers it with a signed 200 OK.
    moved.store(true, std::sync::atomic::Ordering::SeqCst);
    let (events, audit) = deliver_to(core.tick(NOW, &mut rng), 1, &mut client);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Deregistered(Deregistration::Deactivated))),
        "{events:?}"
    );
    assert!(events
        .iter()
        .any(|e| matches!(e, Event::Send(m) if m.status_code() == Some(200))));
    assert!(audit.iter().any(|a| matches!(
        a,
        AuditEvent::Unregistered { why, .. } if *why == "moved to its home node"
    )));
    assert!(core.registrar().is_empty());
    // Its next REGISTER is redirected (tested above); nothing is moved twice.
    let out = core.tick(NOW, &mut rng);
    assert!(
        !out.iter().any(|o| matches!(o, Output::Send(..))),
        "{out:?}"
    );
}

#[test]
fn the_endpoint_dropped_for_the_quota_learns_it_from_a_notify() {
    let mut core = Core::new(
        AuthConfig {
            realm: "SIP Communications Service".into(),
            fqdn: "cs01.example.test".into(),
            max_sas: 100,
        },
        RegistrarConfig {
            domains: vec!["example.test".into()],
            max_endpoints_per_user: 1,
            ..RegistrarConfig::default()
        },
    );
    let mut rng = Lcg(5);
    let (mut old, _) = client("alice@EXAMPLE.TEST");
    sign_in(&mut core, &mut old, &mut rng);
    // A second endpoint of alice on connection 2 pushes the first one out.
    let (mut new, _) = client_with_epid("alice@EXAMPLE.TEST", "1c2d3e4f5a");
    let mut env_rng = Lcg(7);
    let mut run = |core: &mut Core, req: Message| {
        let wire =
            commscraft_sip_msg::parse(&req.to_bytes().unwrap(), &Default::default()).unwrap();
        let mut env = Env {
            acceptor: &mut ServerKerberos,
            directory: &Dir,
            rng: &mut env_rng,
        };
        core.on_message(2, &wire, NOW, &mut env)
    };
    let first = new.start(NOW);
    let (events, _) = deliver_to(run(&mut core, first), 2, &mut new);
    let second = sent(&events).unwrap();
    let out = run(&mut core, second);
    let to_old: Vec<Output> = out
        .iter()
        .filter(|o| matches!(o, Output::Send(1, _)))
        .cloned()
        .collect();
    let (events, _) = deliver_to(out, 2, &mut new);
    assert!(
        events.iter().any(|e| matches!(e, Event::Registered(_))),
        "{events:?}"
    );
    let (events, _) = deliver_to(to_old, 1, &mut old);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Deregistered(Deregistration::Unregistered))),
        "{events:?}"
    );
    assert_eq!(core.registrar().len(), 1);
}

/// A SERVICE to the Media Relay Authentication Service from the signed-in client.
fn mras_request(mras: &str, body: String, n: u32) -> Message {
    let mut m = Message::request("SERVICE", mras);
    for (h, v) in [
        (
            "Via",
            format!("SIP/2.0/TLS 192.0.2.1:4320;branch=z9hG4bKmras{n}"),
        ),
        (
            "From",
            "<sip:alice@example.test>;tag=m1;epid=8248ca9ebb".into(),
        ),
        ("To", format!("<{mras}>")),
        ("Call-ID", format!("mras-{n}")),
        ("CSeq", format!("{n} SERVICE")),
        (
            "Content-Type",
            commscraft_core_relay::mras::CONTENT_TYPE.into(),
        ),
    ] {
        m.push_header(h, &v);
    }
    m.body = body.into_bytes();
    m
}

#[test]
fn the_client_gets_relay_credentials_from_the_announced_service() {
    use commscraft_core_relay::{mras, token::Keys};
    let secret = b"0123456789abcdef0123456789abcdef";
    let mut core = core()
        .with_provisioning(Default::default(), 5061)
        .with_relay(mras::Config {
            keys: Keys::new(&[secret]).unwrap(),
            relay: mras::Relay {
                host: Some("relay.example.test".into()),
                address: "192.0.2.50".parse().unwrap(),
                udp_port: 3478,
                tcp_port: None,
            },
            internet: None,
            minutes: 60,
        });
    let (mut client, _) = client("alice@EXAMPLE.TEST");
    let mut rng = Lcg(11);
    let first = client.start(NOW);
    let (events, _) = exchange(&mut core, &mut client, first, &mut rng);
    let second = sent(&events).unwrap();
    let (events, _) = exchange(&mut core, &mut client, second, &mut rng);
    let gruu = events
        .iter()
        .find_map(|e| match e {
            Event::Registered(r) => r.gruu.clone(),
            _ => None,
        })
        .unwrap();
    // Provisioning announces the service ([MS-SIPREGE] 20250819 §2.2.2.5.1, p. 27).
    let sub = commscraft_provisioning::subscribe(&commscraft_provisioning::Request {
        aor: "sip:alice@example.test",
        gruu: &gruu,
        epid: "8248ca9ebb",
        from_tag: "a1b2c3",
        call_id: "prov-1",
        cseq: 1,
        via: "SIP/2.0/TLS 192.0.2.1:4320;branch=z9hG4bKprov1",
        user_agent: "CommSCraft/test",
        subnet: None,
    });
    let replies = signed_exchange(&mut core, &mut client, sub, &mut rng);
    let doc = commscraft_provisioning::from_message(&replies[0])
        .unwrap()
        .unwrap();
    let sc = commscraft_provisioning::ServerConfiguration::from_group(
        doc.group("ServerConfiguration").unwrap(),
        "example.test",
    );
    let uri = sc.mras_uri.unwrap();
    assert_eq!(uri, mras::uri("sip:alice@example.test"));

    // The client's request: a signed 200 with a token the relay accepts.
    let body = commscraft_avedgea::request(42, "sip:alice@example.test", &uri).unwrap();
    let mut req = mras_request(&uri, body, 2);
    client.sign_request(&mut req).unwrap();
    let wire = commscraft_sip_msg::parse(&req.to_bytes().unwrap(), &Default::default()).unwrap();
    let mut env = Env {
        acceptor: &mut ServerKerberos,
        directory: &Dir,
        rng: &mut rng,
    };
    let out = core.on_message(1, &wire, NOW, &mut env);
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Audit(AuditEvent::RelayIssued {
            count: 1,
            minutes: 60,
            ..
        })
    )));
    let replies: Vec<Message> = out
        .into_iter()
        .filter_map(|o| match o {
            Output::Send(_, m) => {
                let m =
                    commscraft_sip_msg::parse(&m.to_bytes().unwrap(), &Default::default()).unwrap();
                assert!(client.verify_message(&m));
                Some(m)
            }
            _ => None,
        })
        .collect();
    assert_eq!(replies[0].status_code(), Some(200));
    let xml = std::str::from_utf8(&replies[0].body).unwrap();
    let creds = commscraft_avedgea::parse_response(xml, 42).unwrap();
    assert_eq!(creds.duration_minutes, 60);
    let user = commscraft_sipae::base64::decode(&creds.username).unwrap();
    let keys = Keys::new(&[secret]).unwrap();
    assert_eq!(keys.verify(&user, NOW).unwrap().expires, NOW + 3600);

    // A token for someone else: 403, signed, audited (SRV-SR-24).
    let body = commscraft_avedgea::request(43, "sip:bob@example.test", &uri).unwrap();
    let mut req = mras_request(&uri, body, 3);
    client.sign_request(&mut req).unwrap();
    let wire = commscraft_sip_msg::parse(&req.to_bytes().unwrap(), &Default::default()).unwrap();
    let mut env = Env {
        acceptor: &mut ServerKerberos,
        directory: &Dir,
        rng: &mut rng,
    };
    let out = core.on_message(1, &wire, NOW, &mut env);
    assert!(out
        .iter()
        .any(|o| matches!(o, Output::Send(_, m) if m.status_code() == Some(403))));
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Audit(AuditEvent::RelayRefused { aor, .. }) if aor == "sip:alice@example.test"
    )));
    // Another content type: 415 with Accept.
    let mut req = mras_request(&uri, String::new(), 4);
    req.headers
        .retain(|h| !h.name.eq_ignore_ascii_case("Content-Type"));
    req.push_header("Content-Type", "text/plain");
    let replies = signed_exchange(&mut core, &mut client, req, &mut rng);
    assert_eq!(replies[0].status_code(), Some(415));
    assert_eq!(
        replies[0].header_values("Accept").next(),
        Some(commscraft_core_relay::mras::CONTENT_TYPE)
    );
}

#[test]
fn without_a_relay_the_service_is_neither_announced_nor_answered() {
    let mut core = core().with_provisioning(Default::default(), 5061);
    let (mut client, _) = client("alice@EXAMPLE.TEST");
    let mut rng = Lcg(13);
    sign_in(&mut core, &mut client, &mut rng);
    let uri = commscraft_core_relay::mras::uri("sip:alice@example.test");
    let body = commscraft_avedgea::request(1, "sip:alice@example.test", &uri).unwrap();
    let replies = signed_exchange(
        &mut core,
        &mut client,
        mras_request(&uri, body, 2),
        &mut rng,
    );
    assert_eq!(replies[0].status_code(), Some(501));
    assert!(replies[0].body.is_empty());
}

/// A quality report of the client's own call as the CommSCraft Connect client writes it, its
/// LocalPAI `pai`.
fn quality_report(pai: &str) -> String {
    let stream = commscraft_qoe::Stream {
        ssrc: 7,
        packets: 900,
        jitter_avg_ms: Some(8),
        jitter_max_ms: Some(20),
        loss_avg_ppm: Some(2_000),
        loss_max_ppm: Some(9_000),
        rtt_avg_ms: Some(60),
        rtt_max_ms: Some(90),
    };
    commscraft_qoe::report(&commscraft_qoe::Report {
        endpoint: "laptop".into(),
        dialog: commscraft_qoe::DialogInfo {
            call_id: "call-1".into(),
            from_tag: "f1".into(),
            to_tag: "t1".into(),
            start: NOW,
            end: NOW + 60,
            from_uri: "sip:alice@example.test".into(),
            to_uri: "sip:bob@example.test".into(),
            caller: true,
            local_contact: "sip:alice@example.test;gruu".into(),
            remote_contact: "sip:bob@example.test;gruu".into(),
            local_user_agent: "CommSCraft/test".into(),
            remote_user_agent: "CommSCraft/test".into(),
            local_pai: pai.into(),
        },
        audio: commscraft_qoe::AudioLine {
            encrypted: true,
            offerer: true,
            tcp: false,
            local: "192.0.2.10:40000".parse().unwrap(),
            remote: "192.0.2.20:40002".parse().unwrap(),
            inbound: Some(stream),
            outbound: None,
            codec: "OPUS".into(),
            sample_rate: 48_000,
        },
    })
    .unwrap()
}

/// SRV-SR-58: provisioning announces the QoE service; the signed-in user's report is accepted
/// with 202 and gives only its figures; a report naming another user gets 401, signed and
/// audited; another method 405; without the service it is neither announced nor answered.
#[test]
fn the_client_reports_call_quality_to_the_announced_service() {
    use commscraft_core_qoe::{Received, Stream, REPORT_TYPE};
    let mut core = core()
        .with_provisioning(Default::default(), 5061)
        .with_quality_reports();
    let (mut client, _) = client("alice@EXAMPLE.TEST");
    let mut rng = Lcg(14);
    let first = client.start(NOW);
    let (events, _) = exchange(&mut core, &mut client, first, &mut rng);
    let second = sent(&events).unwrap();
    let (events, _) = exchange(&mut core, &mut client, second, &mut rng);
    let gruu = events
        .iter()
        .find_map(|e| match e {
            Event::Registered(r) => r.gruu.clone(),
            _ => None,
        })
        .unwrap();
    // Provisioning announces the service ([MS-SIPREGE] 20250819 §2.2.2.5.1, p. 27).
    let sub = commscraft_provisioning::subscribe(&commscraft_provisioning::Request {
        aor: "sip:alice@example.test",
        gruu: &gruu,
        epid: "8248ca9ebb",
        from_tag: "a1b2c3",
        call_id: "prov-1",
        cseq: 1,
        via: "SIP/2.0/TLS 192.0.2.1:4320;branch=z9hG4bKprov1",
        user_agent: "CommSCraft/test",
        subnet: None,
    });
    let replies = signed_exchange(&mut core, &mut client, sub, &mut rng);
    let doc = commscraft_provisioning::from_message(&replies[0])
        .unwrap()
        .unwrap();
    let sc = commscraft_provisioning::ServerConfiguration::from_group(
        doc.group("ServerConfiguration").unwrap(),
        "example.test",
    );
    let uri = sc.qos_uri.unwrap();
    assert_eq!(uri, commscraft_core_qoe::uri("sip:alice@example.test"));

    let request = |body: String, n: u32, method: &str| {
        let mut m = mras_request(&uri, body, n);
        m.headers
            .retain(|h| !h.name.eq_ignore_ascii_case("Content-Type"));
        m.push_header("Content-Type", REPORT_TYPE);
        if let commscraft_sip_msg::StartLine::Request { method: m0, .. } = &mut m.start {
            *m0 = method.to_string();
        }
        m.headers.retain(|h| !h.name.eq_ignore_ascii_case("CSeq"));
        m.push_header("CSeq", &format!("{n} {method}"));
        m
    };
    let run = |core: &mut Core,
               client: &mut ClientRegistrar<ClientRng>,
               mut req: Message,
               rng: &mut Lcg| {
        client.sign_request(&mut req).unwrap();
        let wire =
            commscraft_sip_msg::parse(&req.to_bytes().unwrap(), &Default::default()).unwrap();
        let mut env = Env {
            acceptor: &mut ServerKerberos,
            directory: &Dir,
            rng,
        };
        core.on_message(1, &wire, NOW, &mut env)
    };
    let code = |out: &[Output]| {
        out.iter().find_map(|o| match o {
            Output::Send(_, m) => m.status_code(),
            _ => None,
        })
    };
    // The own report: 202 and its figures.
    let out = run(
        &mut core,
        &mut client,
        request(quality_report("sip:alice@example.test"), 2, "SERVICE"),
        &mut rng,
    );
    assert_eq!(code(&out), Some(202));
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Quality(Received::Report(s)) if s == &vec![Stream {
            inbound: true,
            jitter_ms: Some(8),
            loss_ppm: Some(2_000),
            rtt_ms: Some(60),
        }]
    )));
    // Another user's report: 401, audited with the code.
    let out = run(
        &mut core,
        &mut client,
        request(quality_report("sip:bob@example.test"), 3, "SERVICE"),
        &mut rng,
    );
    assert_eq!(code(&out), Some(401));
    assert!(!out.iter().any(|o| matches!(o, Output::Quality(_))));
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Audit(AuditEvent::QualityRefused { aor, code: 401, .. })
            if aor == "sip:alice@example.test"
    )));
    // Another method: 405 with Allow.
    let out = run(
        &mut core,
        &mut client,
        request(String::new(), 4, "MESSAGE"),
        &mut rng,
    );
    assert_eq!(code(&out), Some(405));

    // The user's budget (two taken above, the 405 took none): the rest is counted, then 202
    // without counting or auditing.
    for n in 0..commscraft_core_qoe::BUDGET - 2 {
        let out = run(
            &mut core,
            &mut client,
            request(quality_report("sip:alice@example.test"), 5 + n, "SERVICE"),
            &mut rng,
        );
        assert!(out.iter().any(|o| matches!(o, Output::Quality(_))));
    }
    let out = run(
        &mut core,
        &mut client,
        request(quality_report("sip:bob@example.test"), 100, "SERVICE"),
        &mut rng,
    );
    assert_eq!(code(&out), Some(202));
    assert!(out.iter().any(|o| matches!(o, Output::QualityOverBudget)));
    assert!(!out
        .iter()
        .any(|o| matches!(o, Output::Quality(_) | Output::Audit(_))));

    // Without the service: not announced, not answered.
    let mut plain = self::core().with_provisioning(Default::default(), 5061);
    let (mut other, _) = self::client("alice@EXAMPLE.TEST");
    let mut rng = Lcg(15);
    sign_in(&mut plain, &mut other, &mut rng);
    let replies = signed_exchange(
        &mut plain,
        &mut other,
        request(quality_report("sip:alice@example.test"), 2, "SERVICE"),
        &mut rng,
    );
    assert_eq!(replies[0].status_code(), Some(501));
}

/// SRV-SR-53: a signed-in user gets a member credential for its own address only, with a
/// valid proof of possession, signed and audited; a bad proof gets 403; without `[e2ee]` the
/// service is not there.
#[test]
fn the_signed_in_user_gets_a_member_credential_for_itself() {
    use commscraft_e2ee::service::{CoreKey, Issuer};
    use commscraft_e2ee::store::Member;
    use commscraft_e2ee::wire::{
        CredentialRequest, CredentialResponse, CREDENTIAL_REQUEST_TYPE, CREDENTIAL_RESPONSE_TYPE,
    };
    let issuer = Issuer::new(CoreKey::from_root(&[5; 32]).unwrap(), vec![]).unwrap();
    let announced = issuer.fingerprints();
    let run_with = |core: &mut Core, body: Vec<u8>| {
        let (mut client, _) = client("alice@EXAMPLE.TEST");
        let mut rng = Lcg(12);
        let first = client.start(NOW);
        let (events, _) = exchange(core, &mut client, first, &mut rng);
        let second = sent(&events).unwrap();
        exchange(core, &mut client, second, &mut rng);
        let mut req = mras_request("sip:alice@example.test", String::new(), 5);
        req.headers
            .retain(|h| !h.name.eq_ignore_ascii_case("Content-Type"));
        req.push_header("Content-Type", CREDENTIAL_REQUEST_TYPE);
        req.body = body;
        client.sign_request(&mut req).unwrap();
        let wire =
            commscraft_sip_msg::parse(&req.to_bytes().unwrap(), &Default::default()).unwrap();
        let mut env = Env {
            acceptor: &mut ServerKerberos,
            directory: &Dir,
            rng: &mut rng,
        };
        let out = core.on_message(1, &wire, NOW, &mut env);
        let issued = out.iter().find_map(|o| match o {
            Output::Audit(AuditEvent::E2eeCredential { aor, issued, .. }) => {
                assert_eq!(aor, "sip:alice@example.test");
                Some(*issued)
            }
            _ => None,
        });
        let reply = out
            .into_iter()
            .find_map(|o| match o {
                Output::Send(_, m) => Some(
                    commscraft_sip_msg::parse(&m.to_bytes().unwrap(), &Default::default()).unwrap(),
                ),
                _ => None,
            })
            .unwrap();
        assert!(client.verify_message(&reply));
        (reply, issued)
    };
    let member = Member::generate().unwrap();
    let good = CredentialRequest::new("sip:alice@example.test", &member.secret, &member.public)
        .unwrap()
        .encode();
    let mut e2ee_core = core().with_e2ee(issuer);
    let (reply, issued) = run_with(&mut e2ee_core, good.clone());
    assert_eq!((reply.status_code(), issued), (Some(200), Some(true)));
    assert_eq!(
        reply.header_values("Content-Type").next(),
        Some(CREDENTIAL_RESPONSE_TYPE)
    );
    let (credential, keys) = CredentialResponse::decode(&reply.body)
        .unwrap()
        .accept(&announced, "sip:alice@example.test", &member.public, NOW)
        .unwrap();
    assert!(!credential.is_empty() && keys.len() == 1);
    // A proof for another address does not hold for the signed-in one.
    let other = CredentialRequest::new("sip:bob@example.test", &member.secret, &member.public)
        .unwrap()
        .encode();
    let (reply, issued) = run_with(&mut e2ee_core, other);
    assert_eq!((reply.status_code(), issued), (Some(403), Some(false)));
    let (reply, _) = run_with(&mut e2ee_core, vec![0xff; 12]);
    assert_eq!(reply.status_code(), Some(403));
    // Without end-to-end meetings: not a service of this server.
    let mut plain = core();
    let (reply, issued) = run_with(&mut plain, good);
    assert_eq!((reply.status_code(), issued), (Some(501), None));
}
