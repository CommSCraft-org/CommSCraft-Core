//! End to end without a network: two CommSCraft client sessions (`commscraft-session`, the
//! client's own engine) sign in with a Kerberos stand-in and chat through the server core – the
//! P2 milestone "two clients chat" ([MS-OCSPROT] 20250520 §3.1 example 1, p. 58).
//! `TRACE=1 cargo test … -- --nocapture` prints the message flow.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use commscraft_core_auth::{Accepted, Acceptor, Directory, Random};
use commscraft_core_frontend::{AuditEvent, AuthConfig, Core, Env, Output, RegistrarConfig};
use commscraft_register::{
    Config as ClientConfig, KerberosContext, KerberosProvider, Password, Random as ClientRandom,
    Registrar as ClientRegistrar,
};
use commscraft_session::{
    Command, Config as SessionConfig, Engine as Session, Event, Output as SOut,
};
use commscraft_sipae::{Error as SipaeError, Mic, Policy};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;

const NOW: u64 = 1_800_000_000;

/// A per-principal shared key stands in for the Kerberos session key.
struct SharedMic([u8; 32]);

impl SharedMic {
    fn of(principal: &str) -> Self {
        Self(Sha256::digest(principal.as_bytes()).into())
    }
}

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

struct ClientKerberos(&'static str);

impl KerberosProvider for ClientKerberos {
    fn context(&mut self, _target: &str) -> Result<KerberosContext, String> {
        Ok(KerberosContext {
            token: format!("ticket:{}", self.0).into_bytes(),
            mic: Box::new(SharedMic::of(self.0)),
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
            mic: Box::new(SharedMic::of(principal)),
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
        matches!(
            (principal, aor),
            ("alice@EXAMPLE.TEST", "sip:alice@example.test")
                | ("bob@EXAMPLE.TEST", "sip:bob@example.test")
        )
    }
    fn knows(&self, aor: &str) -> bool {
        matches!(
            aor,
            "sip:alice@example.test" | "sip:bob@example.test" | "sip:carol@example.test"
        )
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

fn session(
    user: &'static str,
    principal: &'static str,
    epid: &str,
    seed: u8,
) -> Session<ClientRng> {
    let aor = format!("sip:{user}@example.test");
    let reg = ClientRegistrar::new(
        ClientConfig {
            aor: aor.clone(),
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
        },
        Password::new(String::new()),
        ClientRng(seed),
    )
    .unwrap()
    .with_kerberos(Box::new(ClientKerberos(principal)));
    Session::new(
        SessionConfig {
            aor,
            epid: epid.into(),
            via_host: "192.0.2.1:4320".into(),
            local_ip: "192.0.2.1".parse().unwrap(),
            user_agent: "CommSCraft/test".into(),
            machine_name: "test".into(),
        },
        reg,
    )
}

/// Connection that stands for the other node in a two-node cluster (on both nodes).
const PEER: u64 = 100;

/// A two-node cluster: alice is at home on node 0, everyone else on node 1.
struct TwoNodes(usize);

fn home_of(aor: &str) -> usize {
    usize::from(aor != "sip:alice@example.test")
}

impl commscraft_core_frontend::Home for TwoNodes {
    fn elsewhere(&self, aor: &str) -> Option<String> {
        (home_of(aor) != self.0)
            .then(|| format!("sip:node{}.example.test:5061;transport=tls", home_of(aor)))
    }
    fn home_conn(&self, aor: &str) -> Option<u64> {
        (home_of(aor) != self.0).then_some(PEER)
    }
    fn peers(&self) -> (Vec<String>, Vec<u64>) {
        (vec![format!("node{}.example.test", 1 - self.0)], vec![PEER])
    }
    fn local(&self) -> Box<dyn Fn(&str) -> bool + Send> {
        let me = self.0;
        Box::new(move |aor| home_of(aor) == me)
    }
}

/// Two clients on connections 1 (alice) and 2 (bob), one core between them, or each at
/// their home node of a two-node cluster.
struct World {
    cores: Vec<Core>,
    /// The node of each client.
    node: [usize; 2],
    /// Clients whose connection closed.
    gone: [bool; 2],
    clients: [Session<ClientRng>; 2],
    events: [Vec<Event>; 2],
    audit: Vec<AuditEvent>,
    rng: Box<dyn Random>,
    now: u64,
}

fn wire(m: &commscraft_sip_msg::Message) -> commscraft_sip_msg::Message {
    commscraft_sip_msg::parse(&m.to_bytes().unwrap(), &Default::default()).unwrap()
}

impl World {
    fn core(fqdn: &str) -> Core {
        let mut core = Core::new(
            AuthConfig {
                realm: "SIP Communications Service".into(),
                fqdn: fqdn.into(),
                max_sas: 100,
            },
            RegistrarConfig {
                domains: vec!["example.test".into()],
                ..RegistrarConfig::default()
            },
        );
        for c in [1u64, 2] {
            let _ = core.on_opened(c, [192, 0, 2, c as u8].into(), NOW);
        }
        core
    }

    fn new() -> Self {
        Self::with(vec![Self::core("cs01.example.test")], [0, 0])
    }

    fn cluster() -> Self {
        let cores = (0..2)
            .map(|n| {
                Self::core(&format!("node{n}.example.test")).with_home(Box::new(TwoNodes(n)), 0)
            })
            .collect();
        Self::with(cores, [0, 1])
    }

    fn with(cores: Vec<Core>, node: [usize; 2]) -> Self {
        Self {
            cores,
            node,
            gone: [false; 2],
            clients: [
                session("alice", "alice@EXAMPLE.TEST", "a1a1a1a1", 3),
                session("bob", "bob@EXAMPLE.TEST", "b2b2b2b2", 7),
            ],
            events: [Vec::new(), Vec::new()],
            audit: Vec::new(),
            rng: Box::new(Lcg(11)),
            now: NOW,
        }
    }

    /// Delivers client output to the core and core output to the clients until quiet.
    fn run(&mut self, first: Vec<(usize, Vec<SOut>)>) {
        // (node, connection, message)
        let mut to_core: VecDeque<(usize, u64, commscraft_sip_msg::Message)> = VecDeque::new();
        for (i, outs) in first {
            self.take(i, outs, &mut to_core);
        }
        self.pump(to_core, Vec::new());
    }

    /// Client `i` goes away (its connection closes); everything that follows is delivered.
    fn close(&mut self, i: usize) {
        let n = self.node[i];
        let outs = self.cores[n].on_closed(i as u64 + 1, self.now, &mut Lcg(9));
        self.gone[i] = true;
        self.pump(VecDeque::new(), vec![(n, outs)]);
    }

    fn pump(
        &mut self,
        mut to_core: VecDeque<(usize, u64, commscraft_sip_msg::Message)>,
        mut pending: Vec<(usize, Vec<Output>)>,
    ) {
        // Presence messages between the nodes: (receiving node, message).
        let mut to_node: VecDeque<(usize, commscraft_core_frontend::ClusterMsg)> = VecDeque::new();
        let mut steps = 0;
        loop {
            steps += 1;
            assert!(steps < 2000, "no quiet state");
            let (n, outs) = if let Some(p) = pending.pop() {
                p
            } else if let Some((n, conn, m)) = to_core.pop_front() {
                let mut env = Env {
                    acceptor: &mut ServerKerberos,
                    directory: &Dir,
                    rng: &mut *self.rng,
                };
                if std::env::var_os("TRACE").is_some() {
                    eprintln!(
                        "C{conn} -> node {n}: {:?} {:?} from={:?}",
                        m.start,
                        m.cseq().ok().flatten().map(|x| x.method.to_string()),
                        m.header_values("From").next()
                    );
                }
                (
                    n,
                    self.cores[n].on_message(conn, &wire(&m), self.now, &mut env),
                )
            } else if let Some((n, msg)) = to_node.pop_front() {
                if std::env::var_os("TRACE").is_some() {
                    eprintln!("cluster -> node {n}: {msg:?}");
                }
                (
                    n,
                    self.cores[n].on_cluster(PEER, msg, self.now, &mut *self.rng),
                )
            } else {
                break;
            };
            for o in outs {
                match o {
                    Output::Send(c, m) => {
                        if std::env::var_os("TRACE").is_some() {
                            eprintln!(
                                "  node {n} -> C{c}: {:?} {:?}",
                                m.start,
                                m.cseq().ok().flatten().map(|x| x.method.to_string())
                            );
                        }
                        if c == PEER {
                            // Over the cluster link: to the other node, unsigned.
                            to_core.push_back((1 - n, PEER, m));
                            continue;
                        }
                        let i = (c - 1) as usize;
                        assert_eq!(self.node[i], n, "client {i} is not on node {n}");
                        if self.gone[i] {
                            continue;
                        }
                        let outs = self.clients[i].on_message(&wire(&m), self.now);
                        self.take(i, outs, &mut to_core);
                    }
                    Output::Audit(a) => {
                        if std::env::var_os("TRACE").is_some() {
                            eprintln!("  audit {a:?}");
                        }
                        self.audit.push(a)
                    }
                    Output::Cluster(c, msg) => {
                        assert_eq!(c, PEER);
                        // Through the cluster codec, as on the link.
                        let frame = commscraft_core_cluster::proto::encode(&msg);
                        let back = commscraft_core_cluster::proto::decode(&frame[4..]).unwrap();
                        to_node.push_back((1 - n, back));
                    }
                    Output::Close(_)
                    | Output::SourceBlocked { .. }
                    | Output::Persist(..)
                    | Output::Quality(_)
                    | Output::QualityOverBudget
                    | Output::RoomsChanged
                    | Output::UsersChanged(_) => {
                        panic!("closed, blocked or meeting")
                    }
                }
            }
        }
    }

    fn take(
        &mut self,
        i: usize,
        outs: Vec<SOut>,
        q: &mut VecDeque<(usize, u64, commscraft_sip_msg::Message)>,
    ) {
        for o in outs {
            match o {
                SOut::Send(m) => q.push_back((self.node[i], i as u64 + 1, m)),
                SOut::Event(e) => self.events[i].push(e),
                _ => {}
            }
        }
    }

    fn sign_in(&mut self) {
        let a = self.clients[0].start(self.now);
        let b = self.clients[1].start(self.now);
        self.run(vec![(0, a), (1, b)]);
        for (i, ev) in self.events.iter().enumerate().take(2) {
            assert!(
                ev.iter().any(|e| matches!(e, Event::Registered(_))),
                "{i}: {:?}",
                ev
            );
        }
    }

    fn command(&mut self, i: usize, c: Command) {
        let outs = self.clients[i].command(c, self.now);
        self.run(vec![(i, outs)]);
    }

    fn texts(&self, i: usize) -> Vec<String> {
        self.events[i]
            .iter()
            .filter_map(|e| match e {
                Event::Text { text, .. } => Some(text.clone()),
                _ => None,
            })
            .collect()
    }
}

#[test]
fn two_commscraft_clients_chat_through_the_server() {
    chat(&mut World::new());
}

/// Random numbers that all start with the byte 0xcf: every random hex part of a branch then
/// begins with the two letters of another component's prefix.
struct Cf(Lcg);

impl Random for Cf {
    fn next_u32(&mut self) -> u32 {
        (self.0.next_u32() & 0x00ff_ffff) | 0xcf00_0000
    }
}

/// A branch of the proxy whose random part starts like the conferencing's prefix: the answers
/// still reach the caller (they were taken by the conferencing and dropped before, so a few
/// first IMs in 256 were lost without a trace).
#[test]
fn answers_reach_the_caller_whatever_the_random_branch() {
    for mut w in [World::new(), World::cluster()] {
        w.rng = Box::new(Cf(Lcg(11)));
        chat(&mut w);
    }
}

/// Alice on node 0, Bob on node 1: the request crosses the cluster link once, the responses
/// come back, the dialog's in-dialog requests take the same way (Record-Route of both nodes).
#[test]
fn two_commscraft_clients_at_home_on_different_nodes_chat() {
    let mut w = World::cluster();
    chat(&mut w);
    for c in &w.cores {
        assert_eq!(c.registrar().len(), 1, "each node keeps only its own user");
    }
}

fn chat(w: &mut World) {
    w.sign_in();
    w.command(
        0,
        Command::StartConversation {
            to: "sip:bob@example.test".into(),
            first: Some("Hallo Bob".into()),
        },
    );
    let conv_b = w.events[1]
        .iter()
        .find_map(|e| match e {
            Event::ConversationStarted {
                conversation,
                peer,
                incoming: true,
            } if peer.contains("alice@example.test") => Some(*conversation),
            _ => None,
        })
        .unwrap_or_else(|| panic!("bob: {:?}", w.events[1]));
    let conv_a = w.events[0]
        .iter()
        .find_map(|e| match e {
            Event::ConversationStarted {
                conversation,
                incoming: false,
                ..
            } => Some(*conversation),
            _ => None,
        })
        .unwrap_or_else(|| panic!("alice: {:?}", w.events[0]));
    assert_eq!(w.texts(1), ["Hallo Bob"]);
    w.command(
        1,
        Command::SendText {
            conversation: conv_b,
            text: "Hallo Alice".into(),
        },
    );
    assert_eq!(w.texts(0), ["Hallo Alice"]);
    w.command(
        0,
        Command::SendText {
            conversation: conv_a,
            text: "Zweite Nachricht".into(),
        },
    );
    assert_eq!(w.texts(1), ["Hallo Bob", "Zweite Nachricht"]);
    assert!(w.events[0]
        .iter()
        .any(|e| matches!(e, Event::Delivered { .. })));
    // Nothing is left open in the proxy once the transactions are done.
    for c in &mut w.cores {
        let _ = c.tick(NOW + 100, &mut Lcg(5));
    }
    assert!(
        w.audit
            .iter()
            .filter(|a| matches!(a, AuditEvent::SignedIn { .. }))
            .count()
            == 2
    );
}

#[test]
fn an_offline_or_unknown_peer_fails_cleanly() {
    let mut w = World::new();
    w.sign_in();
    for (to, code) in [
        ("sip:carol@example.test", 480u16),
        ("sip:nobody@example.test", 404),
    ] {
        w.command(
            0,
            Command::StartConversation {
                to: to.into(),
                first: Some("hallo".into()),
            },
        );
        assert!(
            w.events[0]
                .iter()
                .any(|e| matches!(e, Event::ConversationFailed { status, .. } if *status == code)),
            "{to}: {:?}",
            w.events[0]
        );
    }
    assert!(w.texts(1).is_empty());
}

/// P2 milestone with presence: the clients publish their endpoint and state, bob watches
/// alice and sees her change to Busy ([MS-PRES] 20250520 §3.2.5.3, §3.8).
#[test]
fn a_client_sees_the_other_clients_presence() {
    presence(World::new());
}

/// Alice at home on node 0, bob on node 1: bob's node keeps a replica of alice's presence,
/// sent by her node on every change, and computes bob's view with the same rules.
#[test]
fn a_client_sees_the_presence_of_a_user_at_home_on_another_node() {
    presence(World::cluster());
}

fn presence(mut w: World) {
    w.sign_in();
    // No publication failed during the bootstrap (it used to get 501).
    for (i, ev) in w.events.iter().enumerate().take(2) {
        assert!(
            !ev.iter().any(|e| matches!(e, Event::OwnStatusFailed(_))),
            "{i}: {:?}",
            ev
        );
    }
    w.command(
        1,
        Command::WatchPresence {
            uris: vec!["sip:alice@example.test".into()],
        },
    );
    let seen = |w: &World| -> Vec<Option<u32>> {
        w.events[1]
            .iter()
            .filter_map(|e| match e {
                Event::Presence(p) if p.uri == "sip:alice@example.test" => Some(p.availability),
                _ => None,
            })
            .collect()
    };
    let first = seen(&w);
    assert!(
        first.last().copied().flatten().is_some_and(|a| a < 6000),
        "{first:?} / {:?}",
        w.events[1]
    );
    w.command(0, Command::SetStatus(commscraft_presence::UserStatus::Busy));
    let after = seen(&w);
    assert!(
        after
            .last()
            .copied()
            .flatten()
            .is_some_and(|a| (6000..9000).contains(&a)),
        "{after:?}"
    );
    // Alice's sign-out makes her offline for bob.
    w.close(0);
    assert!(seen(&w)
        .last()
        .copied()
        .flatten()
        .is_some_and(|a| a >= 18000));
}

/// The contact list (MS-SIP §3.7): bob adds alice, his client loads the changed list and
/// subscribes to her presence on its own.
#[test]
fn a_contact_added_to_the_list_is_watched() {
    contact_list(World::cluster());
    contact_list_single();
}

fn contact_list_single() {
    contact_list(World::new());
}

fn contact_list(mut w: World) {
    w.sign_in();
    assert!(
        w.events[1]
            .iter()
            .any(|e| matches!(e, Event::ContactList(l) if l.contacts.is_empty())),
        "{:?}",
        w.events[1]
    );
    w.command(
        1,
        Command::EditContacts(commscraft_presence::ContactEdit::Set {
            uri: "sip:alice@example.test".into(),
            name: "Alice".into(),
            groups: vec![1],
            subscribed: true,
        }),
    );
    let list = w.events[1]
        .iter()
        .rev()
        .find_map(|e| match e {
            Event::ContactList(l) => Some(l.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(list.delta_num, Some(1), "{:?}", w.events[1]);
    assert!(list
        .contacts
        .iter()
        .any(|c| c.uri == "sip:alice@example.test"));
    assert!(
        w.events[1].iter().any(
            |e| matches!(e, Event::Presence(p) if p.uri == "sip:alice@example.test" && p.availability.is_some())
        ),
        "{:?}",
        w.events[1]
    );
}

/// What another node sends is limited: only proxied requests with an asserted identity, resolved
/// here only (never sent on to a third node or back), no registrations or server services.
#[test]
fn requests_from_another_node_end_here() {
    let mut w = World::cluster();
    let raw = |method: &str, to: &str, pai: Option<&str>| {
        let mut s = format!(
            "{method} sip:{to}@example.test SIP/2.0\r\nVia: SIP/2.0/TLS node0.example.test:5061;branch=z9hG4bKpeer{method}\r\nMax-Forwards: 69\r\nFrom: <sip:alice@example.test>;tag=1\r\nTo: <sip:{to}@example.test>\r\nCall-ID: peer-{method}\r\nCSeq: 1 {method}\r\n"
        );
        if let Some(p) = pai {
            s.push_str(&format!("P-Asserted-Identity: <{p}>\r\n"));
        }
        s.push_str("Content-Length: 0\r\n\r\n");
        commscraft_sip_msg::parse(s.as_bytes(), &Default::default()).unwrap()
    };
    let mut on_node1 = |m: commscraft_sip_msg::Message| {
        let mut env = Env {
            acceptor: &mut ServerKerberos,
            directory: &Dir,
            rng: &mut Lcg(3),
        };
        w.cores[1].on_message(PEER, &m, NOW, &mut env)
    };
    // Alice is at home on node 0: node 1 does not send it back, it answers 480 there.
    let out = on_node1(raw("MESSAGE", "alice", Some("sip:alice@example.test")));
    let codes: Vec<_> = out
        .iter()
        .map(|o| match o {
            Output::Send(c, m) => (*c, m.status_code()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(codes, [(PEER, Some(480))]);
    // Without an asserted identity, or a registration / server service: nothing at all.
    assert!(on_node1(raw("MESSAGE", "bob", None)).is_empty());
    assert!(on_node1(raw("REGISTER", "alice", Some("sip:alice@example.test"))).is_empty());
    assert!(on_node1(raw("SERVICE", "alice", Some("sip:alice@example.test"))).is_empty());
    // The asserted identity must match From (the node speaks for its own user only).
    let out = on_node1(raw("MESSAGE", "bob", Some("sip:carol@example.test")));
    assert!(out.iter().all(
        |o| matches!(o, Output::Send(PEER, m) if m.status_code() == Some(403))
            || matches!(o, Output::Audit(AuditEvent::PeerRefused { .. }))
    ));
    // SRV-SR-39: node 0 asserts only its own users – not Bob, who is at home here (on node 1),
    // even with a matching From: 403 and audited.
    let mut spoof = raw("MESSAGE", "bob", Some("sip:bob@example.test"));
    spoof
        .headers
        .retain(|h| !h.name.eq_ignore_ascii_case("From"));
    spoof.push_header("From", "<sip:bob@example.test>;tag=1");
    let out = on_node1(spoof);
    assert!(out.iter().any(|o| matches!(o,
        Output::Audit(AuditEvent::PeerRefused { what: "asserted identity", aor, .. }) if aor == "sip:bob@example.test")));
    assert!(out
        .iter()
        .any(|o| matches!(o, Output::Send(PEER, m) if m.status_code() == Some(403))));
    assert!(!out
        .iter()
        .any(|o| matches!(o, Output::Send(c, _) if *c != PEER)));
    assert!(w.cores[1].registrar().is_empty());
}
