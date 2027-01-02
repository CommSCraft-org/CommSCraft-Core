//! End to end without a network: three CommSCraft client sessions (`commscraft-session`, the
//! client's own engine) hold a group chat through the server core: the organizer creates an
//! ad-hoc conference at the focus factory, joins the focus, subscribes to the roster, joins the
//! IM MCU and invites the others, who join by the invitation ([MS-CONFBAS] 20250520 §1.3.2,
//! pp. 17–19; [MS-CONFIM] 20250520 §4.1.1, pp. 28–40, §4.2, pp. 52–58).
//! `TRACE=1 cargo test … -- --nocapture` prints the message flow.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use commscraft_core_auth::{Accepted, Acceptor, Directory, Random};
use commscraft_core_frontend::{
    AuditEvent, AuthConfig, ClusterMsg, Core, Env, Output, RegistrarConfig, RoomChat,
};
use commscraft_register::{
    Config as ClientConfig, KerberosContext, KerberosProvider, Password, Random as ClientRandom,
    Registrar as ClientRegistrar,
};
use commscraft_session::{
    Command, ConferenceAction, Config as SessionConfig, Engine as Session, Event, Output as SOut,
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

/// The directory; `0`: disabled addresses (SRV-SR-34).
struct Dir<'a>(&'a [String]);

impl Directory for Dir<'_> {
    fn certificate_valid(&self, _principal: &str, _valid_from: u64) -> bool {
        true
    }

    fn may_use(&self, principal: &str, aor: &str) -> bool {
        !self.0.iter().any(|d| d == aor)
            && matches!(
                (principal, aor),
                ("alice@EXAMPLE.TEST", "sip:alice@example.test")
                    | ("bob@EXAMPLE.TEST", "sip:bob@example.test")
                    | ("carol@EXAMPLE.TEST", "sip:carol@example.test")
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

const N: usize = 3;
const USERS: [(&str, &str, &str, u8); N] = [
    ("alice", "alice@EXAMPLE.TEST", "a1a1a1a1", 3),
    ("bob", "bob@EXAMPLE.TEST", "b2b2b2b2", 7),
    ("carol", "carol@EXAMPLE.TEST", "c3c3c3c3", 11),
];

fn wire(m: &commscraft_sip_msg::Message) -> commscraft_sip_msg::Message {
    commscraft_sip_msg::parse(&m.to_bytes().unwrap(), &Default::default()).unwrap()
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

/// Three clients on connections 1..=3, one core or each at its home node of two.
struct World {
    cores: Vec<Core>,
    /// The node of each client.
    node: [usize; N],
    clients: Vec<Session<ClientRng>>,
    events: Vec<Vec<Event>>,
    gone: [bool; N],
    audit: Vec<AuditEvent>,
    /// Meeting changes the cores handed out for the store.
    persisted: Vec<commscraft_core_conf::Persist>,
    /// Room changes announced by another node.
    rooms_changed: usize,
    /// The store refuses every change with a ticket (SRV-SR-38).
    store_fails: bool,
    /// The store does not answer changes with a ticket.
    store_silent: bool,
    /// Every message a core sent: (node, connection, message).
    sent: Vec<(usize, u64, commscraft_sip_msg::Message)>,
    /// What the clients sent: (connection, message).
    from_clients: Vec<(u64, commscraft_sip_msg::Message)>,
    /// Disabled addresses (the directory, SRV-SR-34).
    disabled: Vec<String>,
    /// Directory revisions announced by another node, per node.
    users_changed: Vec<Vec<u64>>,
    rng: Lcg,
    now: u64,
}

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
    for c in 1..=N as u64 {
        let _ = core.on_opened(c, [192, 0, 2, c as u8].into(), NOW);
    }
    core
}

impl World {
    fn new() -> Self {
        Self::with(vec![core("cs01.example.test")], [0; N])
    }

    fn cluster() -> Self {
        let cores = (0..2)
            .map(|n| core(&format!("node{n}.example.test")).with_home(Box::new(TwoNodes(n)), 0))
            .collect();
        Self::with(cores, [0, 1, 1])
    }

    fn with(cores: Vec<Core>, node: [usize; N]) -> Self {
        Self {
            cores,
            node,
            clients: USERS
                .iter()
                .map(|(u, p, e, s)| session(u, p, e, *s))
                .collect(),
            events: vec![Vec::new(); N],
            gone: [false; N],
            audit: Vec::new(),
            persisted: Vec::new(),
            rooms_changed: 0,
            store_fails: false,
            store_silent: false,
            sent: Vec::new(),
            from_clients: Vec::new(),
            disabled: Vec::new(),
            users_changed: vec![Vec::new(); 2],
            rng: Lcg(11),
            now: NOW,
        }
    }

    /// Conferences and participants over all nodes.
    fn conferences(&self) -> (usize, usize) {
        self.cores.iter().fold((0, 0), |(c, p), core| {
            let (c2, p2) = core.conferences();
            (c + c2, p + p2)
        })
    }

    fn run(&mut self, first: Vec<(usize, Vec<SOut>)>, pending: Vec<(usize, Vec<Output>)>) {
        // (node, connection, message)
        let mut to_core: VecDeque<(usize, u64, commscraft_sip_msg::Message)> = VecDeque::new();
        let mut to_node: VecDeque<(usize, commscraft_core_frontend::ClusterMsg)> = VecDeque::new();
        for (i, outs) in first {
            self.take(i, outs, &mut to_core);
        }
        let mut pending = pending;
        let mut steps = 0;
        loop {
            steps += 1;
            assert!(steps < 5000, "no quiet state");
            let (n, outs) = if let Some(p) = pending.pop() {
                p
            } else if let Some((n, conn, m)) = to_core.pop_front() {
                let mut env = Env {
                    acceptor: &mut ServerKerberos,
                    directory: &Dir(&self.disabled),
                    rng: &mut self.rng,
                };
                if std::env::var_os("TRACE").is_some() {
                    eprintln!(
                        "C{conn} -> node {n}: {:?} {:?}",
                        m.start,
                        m.cseq().ok().flatten().map(|x| x.method.to_string())
                    );
                }
                (
                    n,
                    self.cores[n].on_message(conn, &wire(&m), self.now, &mut env),
                )
            } else if let Some((n, msg)) = to_node.pop_front() {
                (
                    n,
                    self.cores[n].on_cluster(PEER, msg, self.now, &mut self.rng),
                )
            } else {
                break;
            };
            for o in outs {
                match o {
                    Output::Send(c, m) => {
                        self.sent.push((n, c, m.clone()));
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
                    Output::Audit(a) => self.audit.push(a),
                    // As the app: written at once; a ticket is confirmed unless the store
                    // is set to fail (SRV-SR-38).
                    Output::Persist(p, ticket) => {
                        self.persisted.push(p);
                        if let Some(t) = ticket.filter(|_| !self.store_silent) {
                            let ok = !self.store_fails;
                            let outs = self.cores[n].persisted(t, ok, self.now, &mut Lcg(5));
                            pending.push((n, outs));
                        }
                    }
                    Output::RoomsChanged => self.rooms_changed += 1,
                    Output::Quality(_) | Output::QualityOverBudget => {}
                    // As the app: load the directory, then revoke.
                    Output::UsersChanged(rev) => {
                        self.users_changed[n].push(rev);
                        let outs =
                            self.cores[n].revoke(&Dir(&self.disabled), self.now, &mut Lcg(4));
                        pending.push((n, outs));
                    }
                    Output::Close(c) if c != PEER => {
                        self.gone[(c - 1) as usize] = true;
                    }
                    Output::Cluster(c, msg) => {
                        assert_eq!(c, PEER);
                        let frame = commscraft_core_cluster::proto::encode(&msg);
                        let back = commscraft_core_cluster::proto::decode(&frame[4..]).unwrap();
                        to_node.push_back((1 - n, back));
                    }
                    Output::Close(_) | Output::SourceBlocked { .. } => {
                        panic!("unexpected output")
                    }
                }
            }
        }
    }

    /// Client connection `c` closes on its node.
    fn close(&mut self, c: u64) {
        let i = (c - 1) as usize;
        let n = self.node[i];
        let outs = self.cores[n].on_closed(c, self.now, &mut Lcg(9));
        self.gone[i] = true;
        self.run(Vec::new(), vec![(n, outs)]);
    }

    fn take(
        &mut self,
        i: usize,
        outs: Vec<SOut>,
        q: &mut VecDeque<(usize, u64, commscraft_sip_msg::Message)>,
    ) {
        for o in outs {
            match o {
                SOut::Send(m) => {
                    self.from_clients.push((i as u64 + 1, m.clone()));
                    q.push_back((self.node[i], i as u64 + 1, m));
                }
                SOut::Event(e) => self.events[i].push(e),
                _ => {}
            }
        }
    }

    fn sign_in(&mut self) {
        let starts: Vec<(usize, Vec<SOut>)> = (0..N)
            .map(|i| (i, self.clients[i].start(self.now)))
            .collect();
        self.run(starts, Vec::new());
        for (i, ev) in self.events.iter().enumerate() {
            assert!(
                ev.iter().any(|e| matches!(e, Event::Registered(_))),
                "{i}: {:?}",
                ev
            );
        }
    }

    fn command(&mut self, i: usize, c: Command) {
        let outs = self.clients[i].command(c, self.now);
        self.run(vec![(i, outs)], Vec::new());
    }

    /// Time passes: client and core timers.
    fn advance(&mut self, secs: u64) {
        self.now += secs;
        let ticks: Vec<(usize, Vec<SOut>)> = (0..N)
            .filter(|i| !self.gone[*i])
            .map(|i| (i, self.clients[i].on_tick(self.now)))
            .collect();
        let now = self.now;
        let cores: Vec<(usize, Vec<Output>)> = self
            .cores
            .iter_mut()
            .enumerate()
            .map(|(n, c)| (n, c.tick(now, &mut Lcg(5))))
            .collect();
        self.run(ticks, cores);
    }

    fn texts(&self, i: usize) -> Vec<(Option<String>, String)> {
        self.events[i]
            .iter()
            .filter_map(|e| match e {
                Event::Text { sender, text, .. } => Some((sender.clone(), text.clone())),
                _ => None,
            })
            .collect()
    }

    fn group_conversation(&self, i: usize) -> u32 {
        self.events[i]
            .iter()
            .rev()
            .find_map(|e| match e {
                Event::Participants { conversation, .. } => Some(*conversation),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{i}: no roster: {:?}", self.events[i]))
    }

    fn participants(&self, i: usize) -> Vec<(String, bool)> {
        self.events[i]
            .iter()
            .rev()
            .find_map(|e| match e {
                Event::Participants { participants, .. } => Some(
                    participants
                        .iter()
                        .map(|p| (p.uri.clone(), p.in_chat()))
                        .collect(),
                ),
                _ => None,
            })
            .unwrap_or_default()
    }
}

/// Starts the group with bob and carol invited; both accept by joining the focus.
fn start_group(w: &mut World) -> String {
    w.sign_in();
    w.command(
        0,
        Command::StartGroup {
            invite: vec![
                "sip:bob@example.test".into(),
                "sip:carol@example.test".into(),
            ],
        },
    );
    let mut focus = String::new();
    for i in 1..N {
        let inv = w.events[i]
            .iter()
            .find_map(|e| match e {
                Event::ConferenceInvitation { from, invitation } => {
                    Some((from.clone(), invitation.clone()))
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("{i}: no invitation: {:?}", w.events[i]));
        assert!(inv.0.contains("alice@example.test"));
        focus = inv.1.focus.clone();
        w.command(
            i,
            Command::JoinConference {
                focus: focus.clone(),
            },
        );
    }
    assert!(focus.starts_with("sip:alice@example.test;gruu;opaque=app:conf:focus:id:"));
    focus
}

#[test]
fn three_commscraft_clients_hold_a_group_chat() {
    let mut w = World::new();
    start_group(&mut w);
    // Everyone sees all three in the roster, each in the chat.
    for i in 0..N {
        let mut p = w.participants(i);
        p.sort();
        assert_eq!(
            p,
            [
                ("sip:alice@example.test".to_string(), true),
                ("sip:bob@example.test".to_string(), true),
                ("sip:carol@example.test".to_string(), true)
            ],
            "{i}: {:?}",
            w.events[i]
        );
    }
    let conv = w.group_conversation(1);
    w.command(
        1,
        Command::SendText {
            conversation: conv,
            text: "Hallo zusammen".into(),
        },
    );
    for i in [0, 2] {
        assert_eq!(
            w.texts(i),
            [(
                Some("sip:bob@example.test".to_string()),
                "Hallo zusammen".to_string()
            )],
            "{i}"
        );
    }
    assert!(w.texts(1).is_empty(), "the sender gets no copy");
    // Bob learns the delivery through the IMDN.
    assert!(
        w.events[1]
            .iter()
            .any(|e| matches!(e, Event::Delivered { .. })),
        "{:?}",
        w.events[1]
    );
    assert!(w.audit.iter().any(|a| matches!(
        a,
        AuditEvent::Conference(commscraft_core_conf::Audit::Created { .. })
    )));
    assert_eq!(w.conferences(), (1, 3));
}

#[test]
fn a_participant_who_leaves_is_gone_from_the_roster() {
    let mut w = World::new();
    start_group(&mut w);
    let conv = w.group_conversation(2);
    w.command(2, Command::EndConversation { conversation: conv });
    for i in 0..2 {
        let p = w.participants(i);
        assert!(
            !p.iter().any(|(u, _)| u == "sip:carol@example.test"),
            "{i}: {p:?}"
        );
    }
    let conv = w.group_conversation(0);
    w.command(
        0,
        Command::SendText {
            conversation: conv,
            text: "Nur noch wir".into(),
        },
    );
    assert_eq!(w.texts(1).len(), 1);
    assert!(w.texts(2).is_empty());
    assert_eq!(w.conferences(), (1, 2));
}

#[test]
fn a_recipient_that_does_not_answer_is_reported_with_408() {
    let mut w = World::new();
    start_group(&mut w);
    // Carol's client stops answering (its connection stays open).
    w.gone[2] = true;
    let conv = w.group_conversation(0);
    w.command(
        0,
        Command::SendText {
            conversation: conv,
            text: "Hallo?".into(),
        },
    );
    assert_eq!(w.texts(1).len(), 1);
    w.advance(9);
    assert!(
        w.events[0].iter().any(|e| matches!(
            e,
            Event::NotDeliveredTo { recipient, status: 408, .. } if recipient == "sip:carol@example.test"
        )),
        "{:?}",
        w.events[0]
    );
}

#[test]
fn a_signed_out_participant_leaves_and_an_empty_conference_ends() {
    let mut w = World::new();
    start_group(&mut w);
    for c in 1..=N as u64 {
        w.close(c);
    }
    assert_eq!(w.conferences(), (1, 0));
    w.advance(601);
    assert_eq!(w.conferences(), (0, 0));
    assert!(w.audit.iter().any(|a| matches!(
        a,
        AuditEvent::Conference(commscraft_core_conf::Audit::Ended {
            why: "nobody left",
            ..
        })
    )));
}

#[test]
fn messages_sent_before_the_others_joined_reach_them() {
    let mut w = World::new();
    w.sign_in();
    w.command(
        0,
        Command::StartGroup {
            invite: vec!["sip:bob@example.test".into()],
        },
    );
    let conv = w.group_conversation(0);
    w.command(
        0,
        Command::SendText {
            conversation: conv,
            text: "Vorab".into(),
        },
    );
    let focus = w.events[1]
        .iter()
        .find_map(|e| match e {
            Event::ConferenceInvitation { invitation, .. } => Some(invitation.focus.clone()),
            _ => None,
        })
        .unwrap();
    w.advance(5);
    w.command(1, Command::JoinConference { focus });
    assert_eq!(
        w.texts(1),
        [(
            Some("sip:alice@example.test".to_string()),
            "Vorab".to_string()
        )]
    );
}

/// The conference lives on the organizer's home node (alice, node 0); bob and carol are at
/// home on node 1: their requests to the focus and the MCU, and the MCU's requests to them,
/// cross the cluster link.
#[test]
fn a_group_chat_spans_two_nodes() {
    let mut w = World::cluster();
    start_group(&mut w);
    for i in 0..N {
        let mut p = w.participants(i);
        p.sort();
        assert_eq!(
            p,
            [
                ("sip:alice@example.test".to_string(), true),
                ("sip:bob@example.test".to_string(), true),
                ("sip:carol@example.test".to_string(), true)
            ],
            "{i}: {:?}",
            w.events[i]
        );
    }
    assert_eq!(w.cores[0].conferences(), (1, 3));
    assert_eq!(w.cores[1].conferences(), (0, 0));
    let conv = w.group_conversation(2);
    w.command(
        2,
        Command::SendText {
            conversation: conv,
            text: "Von Knoten 1".into(),
        },
    );
    for i in [0, 1] {
        assert_eq!(
            w.texts(i),
            [(
                Some("sip:carol@example.test".to_string()),
                "Von Knoten 1".to_string()
            )],
            "{i}"
        );
    }
    assert!(w.events[2]
        .iter()
        .any(|e| matches!(e, Event::Delivered { .. })));
    // Bob leaves: everyone's roster follows.
    let conv = w.group_conversation(1);
    w.command(1, Command::EndConversation { conversation: conv });
    for i in [0, 2] {
        assert!(
            !w.participants(i)
                .iter()
                .any(|(u, _)| u == "sip:bob@example.test"),
            "{i}"
        );
    }
    assert_eq!(w.conferences(), (1, 2));
}

/// Carol signs out on node 1; the conference on node 0 learns it from the 480 of her node
/// at the next message and drops her from the roster.
#[test]
fn a_participant_who_signed_out_on_another_node_leaves_at_the_next_message() {
    let mut w = World::cluster();
    start_group(&mut w);
    w.close(3);
    assert_eq!(w.conferences(), (1, 3), "node 0 does not know yet");
    let conv = w.group_conversation(0);
    w.command(
        0,
        Command::SendText {
            conversation: conv,
            text: "Noch da?".into(),
        },
    );
    assert_eq!(w.texts(1).len(), 1);
    assert!(
        w.events[0].iter().any(|e| matches!(
            e,
            Event::NotDeliveredTo { recipient, status: 480, .. } if recipient == "sip:carol@example.test"
        )),
        "{:?}",
        w.events[0]
    );
    assert_eq!(w.conferences(), (1, 2));
    for i in [0, 1] {
        assert!(
            !w.participants(i)
                .iter()
                .any(|(u, _)| u == "sip:carol@example.test"),
            "{i}"
        );
    }
}

/// A request from another node to a conference here needs an asserted identity that matches
/// From; registrations and other services still never cross. An unknown conference is
/// refused, and the answer goes back over the link.
#[test]
fn conference_requests_from_another_node_need_a_matching_identity() {
    let mut w = World::cluster();
    w.sign_in();
    let raw = |method: &str, uri: &str, from: &str, pai: Option<&str>| {
        let mut s = format!(
            "{method} {uri} SIP/2.0\r\nVia: SIP/2.0/TLS node1.example.test:5061;branch=z9hG4bKpeer{method}\r\nMax-Forwards: 69\r\nFrom: <{from}>;tag=1;epid=b2b2b2b2\r\nTo: <{uri}>\r\nCall-ID: peer-{method}\r\nCSeq: 1 {method}\r\nEvent: conference\r\n"
        );
        if let Some(p) = pai {
            s.push_str(&format!("P-Asserted-Identity: <{p}>\r\n"));
        }
        s.push_str("Content-Length: 0\r\n\r\n");
        commscraft_sip_msg::parse(s.as_bytes(), &Default::default()).unwrap()
    };
    let focus =
        "sip:alice@example.test;gruu;opaque=app:conf:focus:id:0123456789ABCDEF0123456789ABCDEF";
    let bob = "sip:bob@example.test";
    let mut on_node0 = |m: commscraft_sip_msg::Message| {
        let mut env = Env {
            acceptor: &mut ServerKerberos,
            directory: &Dir(&[]),
            rng: &mut Lcg(3),
        };
        w.cores[0].on_message(PEER, &m, NOW, &mut env)
    };
    // No asserted identity, or one that is not From: nothing at all.
    assert!(on_node0(raw("SUBSCRIBE", focus, bob, None)).is_empty());
    assert!(on_node0(raw("SUBSCRIBE", focus, bob, Some("sip:carol@example.test"))).is_empty());
    // Matching identity, but no such conference: refused, back over the link.
    let out = on_node0(raw("SUBSCRIBE", focus, bob, Some(bob)));
    assert!(
        matches!(&out[..], [Output::Send(PEER, m)] if m.status_code().is_some_and(|c| c >= 400)),
        "{out:?}"
    );
    // Other subscriptions and services still end here.
    assert!(on_node0(raw("SUBSCRIBE", "sip:alice@example.test", bob, Some(bob))).is_empty());
    assert!(on_node0(raw("SERVICE", "sip:alice@example.test", bob, Some(bob))).is_empty());
    assert_eq!(w.conferences(), (0, 0));
}

fn control(w: &mut World, i: usize, action: ConferenceAction) {
    let conversation = w.group_conversation(i);
    w.command(
        i,
        Command::ConferenceControl {
            conversation,
            action,
        },
    );
}

fn in_lobby(w: &World, i: usize) -> Option<bool> {
    w.events[i].iter().rev().find_map(|e| match e {
        Event::ConferenceLobby { waiting, .. } => Some(*waiting),
        _ => None,
    })
}

fn notices(w: &World, i: usize) -> Vec<String> {
    w.events[i]
        .iter()
        .filter_map(|e| match e {
            Event::Notice(n) => Some(n.clone()),
            _ => None,
        })
        .collect()
}

/// Alice locks the group; carol, who joins late, waits in the lobby (her client says so and
/// sees nobody else) until alice admits her; then she chats with the others.
#[test]
fn a_late_joiner_waits_in_the_lobby_of_a_locked_conference_until_admitted() {
    lobby_flow(World::new());
}

/// The same with the conference on node 0 and bob and carol on node 1.
#[test]
fn the_lobby_works_across_nodes() {
    lobby_flow(World::cluster());
}

fn lobby_flow(mut w: World) {
    w.sign_in();
    w.command(
        0,
        Command::StartGroup {
            invite: vec![
                "sip:bob@example.test".into(),
                "sip:carol@example.test".into(),
            ],
        },
    );
    let focus = w.events[1]
        .iter()
        .find_map(|e| match e {
            Event::ConferenceInvitation { invitation, .. } => Some(invitation.focus.clone()),
            _ => None,
        })
        .unwrap();
    w.command(
        1,
        Command::JoinConference {
            focus: focus.clone(),
        },
    );
    control(&mut w, 0, ConferenceAction::Lock(true));
    assert!(w.events[1].iter().any(|e| matches!(
        e,
        Event::MeetingSettings { settings, .. } if settings.locked == Some(true)
    )));
    w.command(2, Command::JoinConference { focus });
    assert_eq!(in_lobby(&w, 2), Some(true), "{:?}", w.events[2]);
    let seen: Vec<String> = w.participants(2).into_iter().map(|p| p.0).collect();
    assert_eq!(
        seen,
        ["sip:carol@example.test"],
        "the lobby shows nobody else"
    );
    // Alice sees carol waiting, not in the chat.
    assert!(w
        .participants(0)
        .contains(&("sip:carol@example.test".to_string(), false)));
    control(
        &mut w,
        0,
        ConferenceAction::Lobby {
            users: Vec::new(),
            admit: true,
        },
    );
    assert_eq!(in_lobby(&w, 2), Some(false), "{:?}", w.events[2]);
    let mut p = w.participants(2);
    p.sort();
    assert_eq!(
        p,
        [
            ("sip:alice@example.test".to_string(), true),
            ("sip:bob@example.test".to_string(), true),
            ("sip:carol@example.test".to_string(), true)
        ]
    );
    let conv = w.group_conversation(2);
    w.command(
        2,
        Command::SendText {
            conversation: conv,
            text: "Endlich drin".into(),
        },
    );
    assert_eq!(w.texts(0).len(), 1);
    assert_eq!(w.texts(1).len(), 1);
    for action in ["locked", "admitted from the lobby"] {
        assert!(
            w.audit.iter().any(|a| matches!(
                a,
                AuditEvent::Conference(commscraft_core_conf::Audit::Control { action: x, .. }) if x.starts_with(action)
            )),
            "{action}"
        );
    }
}

/// Alice makes bob presenter; bob removes carol, but not alice; alice ends the meeting.
#[test]
fn presenters_change_roles_remove_participants_and_end_the_meeting() {
    control_flow(World::new());
}

/// The same with the conference on node 0 and bob and carol on node 1.
#[test]
fn presenter_commands_work_across_nodes() {
    control_flow(World::cluster());
}

fn control_flow(mut w: World) {
    start_group(&mut w);
    control(
        &mut w,
        0,
        ConferenceAction::Role {
            user: "sip:bob@example.test".into(),
            presenter: true,
        },
    );
    control(
        &mut w,
        1,
        ConferenceAction::Remove {
            user: "sip:carol@example.test".into(),
        },
    );
    for i in 0..2 {
        assert!(
            !w.participants(i)
                .iter()
                .any(|(u, _)| u == "sip:carol@example.test"),
            "{i}"
        );
    }
    assert!(
        w.events[2]
            .iter()
            .any(|e| matches!(e, Event::ConversationEnded { .. })),
        "{:?}",
        w.events[2]
    );
    control(
        &mut w,
        1,
        ConferenceAction::Remove {
            user: "sip:alice@example.test".into(),
        },
    );
    assert!(
        notices(&w, 1)
            .iter()
            .any(|n| n.contains("deleteUser refused (unauthorized)")),
        "{:?}",
        notices(&w, 1)
    );
    assert_eq!(w.conferences(), (1, 2));
    control(&mut w, 0, ConferenceAction::End);
    for (i, ev) in w.events.iter().enumerate().take(2) {
        assert!(
            ev.iter()
                .any(|e| matches!(e, Event::ConversationEnded { .. })),
            "{i}: {:?}",
            ev
        );
    }
    assert_eq!(w.conferences(), (1, 0));
}

/// The client's own scheduling (function 40): schedule, list, change, join, cancel – the
/// server keeps the meeting and hands every change out for the store ([MS-CONFPRO] 20250520
/// §3.2.5.1–3.2.5.5, pp. 38–40).
#[test]
fn a_meeting_scheduled_by_the_client_is_kept_joined_changed_and_cancelled() {
    use commscraft_conf::schedule::{Admission, Extras};
    use commscraft_core_conf::Persist;
    let mut w = World::new();
    w.sign_in();
    w.command(
        0,
        Command::ScheduleMeeting {
            subject: "Planning".into(),
            minutes: 60,
            admission: Admission::OpenAuthenticated,
            extras: Extras::default(),
        },
    );
    let meeting = w.events[0]
        .iter()
        .find_map(|e| match e {
            Event::MeetingScheduled(m) => Some(m.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("not scheduled: {:?}", w.events[0]));
    let focus = meeting.focus.clone().expect("focus URI");
    assert!(focus.starts_with("sip:alice@example.test;gruu;opaque=app:conf:focus:id:"));
    assert!(
        matches!(w.persisted.as_slice(), [Persist::Insert(m)] if m.subject.as_deref() == Some("Planning"))
    );
    // Nobody joined: the meeting is kept, not ended for being empty.
    w.advance(601);
    assert_eq!(w.conferences(), (1, 0));

    w.command(
        0,
        Command::ListMeetings {
            static_meetings: false,
        },
    );
    let listed = w.events[0]
        .iter()
        .rev()
        .find_map(|e| match e {
            Event::Meetings(l) => Some(l.clone()),
            _ => None,
        })
        .expect("listed");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].conference_id, meeting.conference_id);

    w.command(
        0,
        Command::ChangeMeeting {
            conference_id: meeting.conference_id.clone(),
            subject: "Planning, moved".into(),
            minutes: 120,
            admission: Admission::OpenAuthenticated,
            extras: Extras::default(),
        },
    );
    assert!(
        matches!(w.persisted.last(), Some(Persist::Replace { expected: 1, meeting, .. }) if meeting.version == 2),
        "{:?} / {:?}",
        w.persisted,
        w.events[0]
    );

    // Bob joins over the meeting's focus URI: the meeting becomes active.
    w.command(
        1,
        Command::JoinConference {
            focus: focus.clone(),
        },
    );
    assert!(matches!(
        w.persisted.last(),
        Some(Persist::Activated { version: 2, .. })
    ));
    assert_eq!(w.conferences(), (1, 1));

    w.command(
        0,
        Command::CancelMeeting {
            conference_id: meeting.conference_id.clone(),
            static_meeting: false,
        },
    );
    assert!(w.events[0]
        .iter()
        .any(|e| matches!(e, Event::MeetingCancelled { .. })));
    assert!(matches!(w.persisted.last(), Some(Persist::Delete { .. })));
    assert_eq!(w.conferences(), (0, 0));
}

/// Persistent chat end to end: provisioning announces the pool, the client connects through
/// the pool to its channel server, lists and joins its rooms, writes, reads the history
/// ([MS-SIPREGE] 20250819 §2.2.2.5.11, p. 71; [MS-XCCOSIP] 20240820 §3.1, §4).
fn room(guid: &str, name: &str, members: Vec<String>) -> commscraft_core_conf::RoomRecord {
    commscraft_core_conf::RoomRecord {
        guid: guid.into(),
        domain: "example.test".into(),
        name: name.into(),
        description: String::new(),
        behavior: commscraft_core_conf::Behavior::Normal,
        open: false,
        disabled: false,
        created: NOW,
        updated: NOW,
        members,
        managers: vec!["sip:alice@example.test".into()],
        presenters: Vec::new(),
        last_chat_id: 0,
    }
}

fn room_messages(w: &World, i: usize) -> Vec<(String, bool)> {
    w.events[i]
        .iter()
        .filter_map(|e| match e {
            Event::ChatRooms(commscraft_xccos::Event::Message(m)) => Some((m.text.clone(), m.ours)),
            _ => None,
        })
        .collect()
}

#[test]
fn commscraft_clients_meet_in_a_persistent_chat_room() {
    let cores = vec![core("cs01.example.test").with_persistent_chat(Some(86_400), None)];
    let mut w = World::with(cores, [0; N]);
    w.cores[0].load_rooms(vec![
        room(
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "Team",
            vec!["sip:bob@example.test".into()],
        ),
        room("11111111-2222-3333-4444-555555555555", "Board", Vec::new()),
    ]);
    w.sign_in();
    for i in 0..N {
        w.command(i, Command::ChatRooms);
    }
    let rooms = |w: &World, i: usize| -> Vec<String> {
        w.events[i]
            .iter()
            .rev()
            .find_map(|e| match e {
                Event::ChatRooms(commscraft_xccos::Event::Rooms(r)) => {
                    Some(r.iter().map(|r| r.name.clone()).collect())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("{i}: no rooms: {:?}", w.events[i]))
    };
    assert_eq!(rooms(&w, 0), ["Board", "Team"]);
    assert_eq!(rooms(&w, 1), ["Team"]);
    assert!(rooms(&w, 2).is_empty());
    let team = "ma-chan://example.test/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string();
    for i in 0..2 {
        w.command(
            i,
            Command::JoinRooms {
                rooms: vec![team.clone()],
            },
        );
    }
    w.command(
        0,
        Command::SendToRoom {
            room: team.clone(),
            text: "Guten Morgen, Team".into(),
        },
    );
    let said = |w: &World, i: usize| -> Vec<String> {
        w.events[i]
            .iter()
            .filter_map(|e| match e {
                Event::ChatRooms(commscraft_xccos::Event::Message(m)) => Some(m.text.clone()),
                _ => None,
            })
            .collect()
    };
    assert_eq!(said(&w, 1), ["Guten Morgen, Team"]);
    assert_eq!(said(&w, 0), ["Guten Morgen, Team"]);
    assert!(said(&w, 2).is_empty());
    assert!(w.persisted.iter().any(
        |p| matches!(p, commscraft_core_conf::Persist::Chat(c) if c.chat_id == 1 && c.author == "sip:alice@example.test")
    ));
    // Carol cannot get into Team; the refusal is audited.
    w.command(
        2,
        Command::JoinRooms {
            rooms: vec![team.clone()],
        },
    );
    assert!(w.audit.iter().any(|a| matches!(
        a,
        AuditEvent::Conference(commscraft_core_conf::Audit::ChatRefused { .. })
    )));
    w.command(1, Command::RoomHistory { room: team.clone() });
    assert!(
        w.events[1].iter().any(|e| matches!(
            e,
            Event::ChatRooms(commscraft_xccos::Event::History(r)) if r.iter().any(|r| r.messages.len() == 1)
        )),
        "{:?}",
        w.events[1]
    );
    assert_eq!(w.cores[0].rooms(), (2, 2));
    w.command(1, Command::LeaveRooms);
    assert_eq!(w.cores[0].rooms(), (2, 1));
}

/// A room shared by two nodes: its owner (node 1, the home of its URI here) gives every chat its
/// ID and keeps it; a chat of a user at home on node 0 goes there and comes back to node 0 with
/// the author's originatingMessageId; node 0 keeps the history for its own endpoints.
#[test]
fn a_persistent_chat_room_spans_two_nodes() {
    let cores: Vec<Core> = (0..2)
        .map(|n| {
            core(&format!("node{n}.example.test"))
                .with_home(Box::new(TwoNodes(n)), 0)
                .with_persistent_chat(None, None)
        })
        .collect();
    let mut w = World::with(cores, [0, 1, 1]);
    let team = "ma-chan://example.test/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string();
    let rooms = vec![room(
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "Team",
        vec!["sip:bob@example.test".into()],
    )];
    for c in &mut w.cores {
        c.load_rooms(rooms.clone());
    }
    w.sign_in();
    for i in 0..2 {
        w.command(i, Command::ChatRooms);
        w.command(
            i,
            Command::JoinRooms {
                rooms: vec![team.clone()],
            },
        );
    }
    assert_eq!(w.cores[0].rooms(), (1, 1));
    assert_eq!(w.cores[1].rooms(), (1, 1));
    // Bob (node 1) sees Alice (node 0) among the participants of the room.
    let participants = w.events[1]
        .iter()
        .rev()
        .find_map(|e| match e {
            Event::ChatRooms(commscraft_xccos::Event::Joined(r)) => {
                r.first().map(|r| r.participants.clone())
            }
            _ => None,
        })
        .unwrap_or_default();
    assert!(
        participants.iter().any(|p| p == "sip:alice@example.test")
            && participants.iter().any(|p| p == "sip:bob@example.test"),
        "{participants:?}"
    );
    // Alice (node 0) writes: node 1 gives the chat ID, bob gets it, alice gets it back as hers.
    w.command(
        0,
        Command::SendToRoom {
            room: team.clone(),
            text: "Von Knoten 0".into(),
        },
    );
    assert_eq!(room_messages(&w, 1), [("Von Knoten 0".to_string(), false)]);
    assert_eq!(room_messages(&w, 0), [("Von Knoten 0".to_string(), true)]);
    // Bob (node 1, the owner) writes: alice on node 0 gets it once.
    w.command(
        1,
        Command::SendToRoom {
            room: team.clone(),
            text: "Von Knoten 1".into(),
        },
    );
    assert_eq!(
        room_messages(&w, 0),
        [
            ("Von Knoten 0".to_string(), true),
            ("Von Knoten 1".to_string(), false)
        ]
    );
    assert_eq!(room_messages(&w, 1).len(), 2);
    // One chat ID sequence, written once (by the owner).
    let ids: Vec<u64> = w
        .persisted
        .iter()
        .filter_map(|p| match p {
            commscraft_core_conf::Persist::Chat(c) => Some(c.chat_id),
            _ => None,
        })
        .collect();
    assert_eq!(ids, [1, 2]);
    // Node 0 answers alice's history from its own copy.
    w.command(0, Command::RoomHistory { room: team.clone() });
    assert!(
        w.events[0].iter().any(|e| matches!(
            e,
            Event::ChatRooms(commscraft_xccos::Event::History(r)) if r.iter().any(|r| r.messages.len() == 2)
        )),
        "{:?}",
        w.events[0]
    );
    // Room changes made on one node are announced to the other.
    let out = w.cores[0].announce_rooms();
    assert!(matches!(
        out.as_slice(),
        [Output::Cluster(PEER, ClusterMsg::RoomsChanged)]
    ));
    w.run(Vec::new(), vec![(0, out)]);
    assert_eq!(w.rooms_changed, 1);
    // Node 0's link closes: node 1 tells Bob that Alice left.
    let out = w.cores[1].on_closed(PEER, w.now, &mut Lcg(5));
    let part = out.iter().any(|o| match o {
        Output::Send(2, m) => String::from_utf8_lossy(&m.body).contains("ntc:part"),
        _ => false,
    });
    assert!(part, "{out:?}");
}

/// What a node accepts from another node about a room is checked again: no chat for a user
/// without the right, none for a room the node does not own, none without an ID.
#[test]
fn chats_from_other_nodes_are_checked_again() {
    let mut node1 = core("node1.example.test")
        .with_home(Box::new(TwoNodes(1)), 0)
        .with_persistent_chat(None, None);
    let mut node0 = core("node0.example.test")
        .with_home(Box::new(TwoNodes(0)), 0)
        .with_persistent_chat(None, None);
    let r = room(
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "Team",
        vec![
            "sip:alice@example.test".into(),
            "sip:bob@example.test".into(),
        ],
    );
    node1.load_rooms(vec![r.clone()]);
    node0.load_rooms(vec![r]);
    let post = |author: &str| RoomChat {
        room: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
        chat_id: 0,
        author: author.into(),
        author_name: "x".into(),
        at: 0,
        alert: false,
        text: "Hallo".into(),
        origin: (5, 1),
    };
    let mut rng = Lcg(3);
    // SRV-SR-36: bob is at home on node 1 itself – a post in his name from the other node is
    // refused and audited, whatever it claims.
    let out = node1.on_cluster(
        PEER,
        ClusterMsg::ChatPost(post("sip:bob@example.test")),
        NOW,
        &mut rng,
    );
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Audit(AuditEvent::Conference(
                commscraft_core_conf::Audit::ChatRefused { why, .. }
            )) if why.contains("author's home")
        )),
        "{out:?}"
    );
    assert!(!out
        .iter()
        .any(|o| matches!(o, Output::Cluster(..) | Output::Persist(..))));
    // Carol is no member: refused and audited on the owner.
    let out = node1.on_cluster(
        PEER,
        ClusterMsg::ChatPost(post("sip:carol@example.test")),
        NOW,
        &mut rng,
    );
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Audit(AuditEvent::Conference(
            commscraft_core_conf::Audit::ChatRefused { .. }
        ))
    )));
    assert!(!out
        .iter()
        .any(|o| matches!(o, Output::Cluster(..) | Output::Persist(..))));
    // Alice (at home on node 0) may: the owner gives ID 1, keeps it and hands it on.
    let out = node1.on_cluster(
        PEER,
        ClusterMsg::ChatPost(post("sip:alice@example.test")),
        NOW,
        &mut rng,
    );
    let Some(Output::Cluster(PEER, ClusterMsg::Chat(c))) =
        out.iter().find(|o| matches!(o, Output::Cluster(..)))
    else {
        panic!("{out:?}")
    };
    assert_eq!((c.chat_id, c.at, c.origin), (1, NOW, (5, 1)));
    assert!(out.iter().any(|o| matches!(o, Output::Persist(..))));
    // Node 0 does not own the room (and alice is at home there): a post there is dropped.
    assert!(!node0
        .on_cluster(
            PEER,
            ClusterMsg::ChatPost(post("sip:alice@example.test")),
            NOW,
            &mut rng
        )
        .iter()
        .any(|o| matches!(o, Output::Cluster(..) | Output::Persist(..))));
    // SRV-SR-36: an "accepted" chat from a node that does not own the room is refused.
    let out = node1.on_cluster(PEER, ClusterMsg::Chat(c.clone()), NOW, &mut rng);
    assert!(
        out.iter().any(|o| matches!(
            o,
            Output::Audit(AuditEvent::Conference(
                commscraft_core_conf::Audit::ChatRefused { why, .. }
            )) if why.contains("own the room")
        )),
        "{out:?}"
    );
    assert_eq!(out.len(), 1);
    // A post with an empty text, a chat without an ID, one in another's form are dropped.
    let mut empty = post("sip:alice@example.test");
    empty.text = " ".into();
    assert!(node1
        .on_cluster(PEER, ClusterMsg::ChatPost(empty), NOW, &mut rng)
        .is_empty());
    let mut no_id = c.clone();
    no_id.chat_id = 0;
    assert!(node0
        .on_cluster(PEER, ClusterMsg::Chat(no_id), NOW, &mut rng)
        .is_empty());
    // Only from a node connection.
    assert!(node1
        .on_cluster(
            1,
            ClusterMsg::ChatPost(post("sip:bob@example.test")),
            NOW,
            &mut rng
        )
        .is_empty());
}

/// SRV-SR-34 across nodes: an administrator disables bob on node 0, where he is not at home;
/// node 0 tells node 1, which revokes his session at once – the connection closes, his
/// registration ends, he leaves the conference, nobody else is touched – and his sign-in is
/// refused afterwards. Re-enabled, he signs in again.
#[test]
fn a_disabled_account_loses_its_session_on_every_node() {
    let mut w = World::cluster();
    start_group(&mut w);
    assert_eq!(w.conferences(), (1, 3));
    w.disabled.push("sip:bob@example.test".into());
    // Node 0 (the admin's node): nothing of bob here; it announces revision 7.
    let mut outs = w.cores[0].revoke(&Dir(&w.disabled), w.now, &mut Lcg(4));
    assert!(
        !outs
            .iter()
            .any(|o| matches!(o, Output::Audit(AuditEvent::SessionRevoked { .. }))),
        "{outs:?}"
    );
    outs.extend(w.cores[0].announce_users(7));
    w.run(Vec::new(), vec![(0, outs)]);
    assert_eq!(w.users_changed, vec![Vec::new(), vec![7]]);
    assert!(w.gone[1], "bob's connection is closed");
    assert!(!w.gone[0] && !w.gone[2]);
    assert!(w.audit.iter().any(|a| matches!(
        a,
        AuditEvent::SessionRevoked { conn: 2, aor } if aor == "sip:bob@example.test"
    )));
    assert!(w.audit.iter().any(|a| matches!(
        a,
        AuditEvent::Unregistered { aor, why: "connection closed", .. } if aor == "sip:bob@example.test"
    )));
    assert_eq!(
        w.cores[1]
            .registrar()
            .lookup("sip:bob@example.test")
            .count(),
        0
    );
    assert_eq!(
        w.cores[1]
            .registrar()
            .lookup("sip:carol@example.test")
            .count(),
        1
    );
    // A new sign-in of bob: refused.
    let _ = w.cores[1].on_opened(2, [192, 0, 2, 2].into(), w.now);
    w.gone[1] = false;
    w.clients[1] = session("bob", "bob@EXAMPLE.TEST", "b2b2b2b2", 17);
    w.events[1].clear();
    let start = w.clients[1].start(w.now);
    w.run(vec![(1, start)], Vec::new());
    assert!(
        !w.events[1]
            .iter()
            .any(|e| matches!(e, Event::Registered(_))),
        "{:?}",
        w.events[1]
    );
    assert!(w.audit.iter().any(|a| matches!(
        a,
        AuditEvent::Rejected { principal: Some(p), .. } if p == "bob@EXAMPLE.TEST"
    )));
    assert_eq!(
        w.cores[1]
            .registrar()
            .lookup("sip:bob@example.test")
            .count(),
        0
    );
    // Enabled again: the next revocation run leaves everyone, and he signs in.
    w.disabled.clear();
    let outs = w.cores[1].revoke(&Dir(&w.disabled), w.now, &mut Lcg(4));
    assert!(outs.is_empty(), "{outs:?}");
    w.clients[1] = session("bob", "bob@EXAMPLE.TEST", "b2b2b2b2", 19);
    w.events[1].clear();
    let start = w.clients[1].start(w.now);
    w.run(vec![(1, start)], Vec::new());
    assert!(
        w.events[1]
            .iter()
            .any(|e| matches!(e, Event::Registered(_))),
        "{:?}",
        w.events[1]
    );
}

/// SRV-SR-38 with the real client: when the store does not take a change, the organizer gets
/// a failure (no "scheduled", no "changed", no "cancelled") and the server holds the state
/// before – no meeting after a refused creation, the former subject after a refused change,
/// the meeting still there after a refused cancellation. Confirmed changes answer as before.
#[test]
fn a_change_the_store_does_not_take_is_refused_and_undone() {
    use commscraft_conf::schedule::{Admission, Extras};
    use commscraft_core_conf::Persist;
    let schedule = |w: &mut World, subject: &str| {
        w.command(
            0,
            Command::ScheduleMeeting {
                subject: subject.into(),
                minutes: 60,
                admission: Admission::OpenAuthenticated,
                extras: Extras::default(),
            },
        );
    };
    let scheduled = |w: &World| {
        w.events[0].iter().rev().find_map(|e| match e {
            Event::MeetingScheduled(m) => Some(m.clone()),
            _ => None,
        })
    };
    let mut w = World::new();
    w.sign_in();
    // Creation refused: no meeting, the client is told.
    w.store_fails = true;
    schedule(&mut w, "Refused");
    assert!(scheduled(&w).is_none(), "{:?}", w.events[0]);
    assert!(matches!(w.persisted.as_slice(), [Persist::Insert(_)]));
    assert_eq!(w.conferences(), (0, 0));
    assert!(w.audit.iter().any(|a| matches!(a,
        AuditEvent::Conference(commscraft_core_conf::Audit::NotStored { what, .. }) if what.contains("not created"))));
    // Creation stored.
    w.store_fails = false;
    schedule(&mut w, "Planning");
    let meeting = scheduled(&w).expect("scheduled");
    assert_eq!(w.conferences(), (1, 0));
    // A change refused: the client sees no change; the listing still has the old subject.
    w.store_fails = true;
    let before = w.events[0].len();
    w.command(
        0,
        Command::ChangeMeeting {
            conference_id: meeting.conference_id.clone(),
            subject: "Moved".into(),
            minutes: 120,
            admission: Admission::OpenAuthenticated,
            extras: Extras::default(),
        },
    );
    assert!(
        !w.events[0][before..]
            .iter()
            .any(|e| matches!(e, Event::MeetingScheduled(_))),
        "{:?}",
        &w.events[0][before..]
    );
    w.store_fails = false;
    w.command(
        0,
        Command::ListMeetings {
            static_meetings: false,
        },
    );
    let listed = w.events[0]
        .iter()
        .rev()
        .find_map(|e| match e {
            Event::Meetings(l) => Some(l.clone()),
            _ => None,
        })
        .expect("listed");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].subject.as_deref(), Some("Planning"));
    // A cancellation refused: the meeting stays and can be joined.
    w.store_fails = true;
    w.command(
        0,
        Command::CancelMeeting {
            conference_id: meeting.conference_id.clone(),
            static_meeting: false,
        },
    );
    assert!(!w.events[0]
        .iter()
        .any(|e| matches!(e, Event::MeetingCancelled { .. })));
    assert_eq!(w.conferences(), (1, 0));
    w.store_fails = false;
    w.command(
        1,
        Command::JoinConference {
            focus: meeting.focus.clone().expect("focus"),
        },
    );
    assert_eq!(w.conferences(), (1, 1));
}

/// SRV-SR-38: a store that does not answer: after the deadline the change counts as not
/// stored – the organizer gets a failure and no meeting is left.
#[test]
fn a_change_the_store_does_not_confirm_in_time_is_undone() {
    use commscraft_conf::schedule::{Admission, Extras};
    let mut w = World::new();
    w.sign_in();
    w.store_silent = true;
    w.command(
        0,
        Command::ScheduleMeeting {
            subject: "Silent".into(),
            minutes: 60,
            admission: Admission::OpenAuthenticated,
            extras: Extras::default(),
        },
    );
    assert_eq!(w.conferences(), (1, 0), "held, not yet undone");
    w.advance(61);
    assert_eq!(w.conferences(), (0, 0));
    assert!(!w.events[0]
        .iter()
        .any(|e| matches!(e, Event::MeetingScheduled(_))));
    assert!(w.audit.iter().any(|a| matches!(
        a,
        AuditEvent::Conference(commscraft_core_conf::Audit::NotStored { .. })
    )));
}

/// SRV-SR-39: an answer to the conferencing counts only from the home node of the user the
/// request went to. Alice (at home on node 0, the conference's node) does not answer a chat;
/// a "481" for her from node 1 is refused – she stays in the conference.
#[test]
fn an_answer_from_a_node_that_is_not_the_recipients_home_is_refused() {
    let mut w = World::cluster();
    start_group(&mut w);
    assert_eq!(w.cores[0].conferences(), (1, 3));
    // Alice's client no longer answers (its messages are not delivered).
    w.gone[0] = true;
    let conv = w.group_conversation(2);
    let from = w.sent.len();
    w.command(
        2,
        Command::SendText {
            conversation: conv,
            text: "Hallo".into(),
        },
    );
    let to_alice = w.sent[from..]
        .iter()
        .find(|(n, c, m)| *n == 0 && *c == 1 && m.method() == Some("MESSAGE"))
        .map(|(_, _, m)| m.clone())
        .expect("the chat to Alice");
    let gone = commscraft_core_auth::response(
        &to_alice,
        481,
        "Call Leg/Transaction Does Not Exist",
        Some("x"),
    );
    let mut env = Env {
        acceptor: &mut ServerKerberos,
        directory: &Dir(&[]),
        rng: &mut Lcg(8),
    };
    let out = w.cores[0].on_message(PEER, &wire(&gone), w.now, &mut env);
    assert!(out.iter().any(|o| matches!(o,
        Output::Audit(AuditEvent::PeerRefused { what: "response", aor, .. }) if aor == "sip:alice@example.test")), "{out:?}");
    assert_eq!(w.cores[0].conferences(), (1, 3), "Alice is still in");
}

/// SRV-SR-46: Bob's signed answer to his own forward, put on the branch of the forward meant
/// for Carol (the Via is outside the signature, [MS-SIPAE] §3.2.5.1.2): not Carol's answer.
/// Nobody leaves, the delivery waits, and Carol is reported with 408 once it times out.
#[test]
fn an_answer_moved_to_another_transaction_changes_nothing() {
    let mut w = World::new();
    start_group(&mut w);
    w.gone[2] = true;
    let before = w.conferences();
    let conv = w.group_conversation(0);
    let (mark, from_mark) = (w.sent.len(), w.from_clients.len());
    w.command(
        0,
        Command::SendText {
            conversation: conv,
            text: "Hallo?".into(),
        },
    );
    let to_carol = w.sent[mark..]
        .iter()
        .find(|(_, c, m)| *c == 3 && m.method() == Some("MESSAGE"))
        .map(|(_, _, m)| m.clone())
        .unwrap();
    let mut moved = w.from_clients[from_mark..]
        .iter()
        .find(|(c, m)| {
            *c == 2
                && m.status_code() == Some(200)
                && m.cseq()
                    .ok()
                    .flatten()
                    .is_some_and(|q| q.method == "MESSAGE")
        })
        .map(|(_, m)| m.clone())
        .expect("Bob answered his forward");
    let carol_via = to_carol.header_values("Via").next().unwrap().to_string();
    let top = moved
        .headers
        .iter_mut()
        .find(|h| h.name.eq_ignore_ascii_case("Via"))
        .unwrap();
    top.value = carol_via;
    w.run(vec![(1, vec![SOut::Send(moved)])], Vec::new());
    assert_eq!(w.conferences(), before, "nobody left");
    assert!(
        !w.events[0]
            .iter()
            .any(|e| matches!(e, Event::NotDeliveredTo { .. })),
        "{:?}",
        w.events[0]
    );
    w.advance(9);
    assert!(
        w.events[0].iter().any(|e| matches!(
            e,
            Event::NotDeliveredTo { recipient, status: 408, .. } if recipient == "sip:carol@example.test"
        )),
        "{:?}",
        w.events[0]
    );
}
