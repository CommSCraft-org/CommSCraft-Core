//! SRV-SR-39: what another node says about a user or a room counts only when that node is
//! responsible for it – the user's home node. Node identity (mutual TLS, SRV-SR-21/37) says
//! who sent a message; this says what the sender may speak for.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use commscraft_core_auth::Random;
use commscraft_core_frontend::{
    AuditEvent, AuthConfig, ClusterMsg, Core, Env, Output, PresenceState, RegistrarConfig,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

const NOW: u64 = 1_800_000_000;
/// The links to node B and node C, seen from node A (the core under test).
const B: u64 = 201;
const C: u64 = 202;
const ALICE: &str = "sip:alice@example.test";
const BOB: &str = "sip:bob@example.test";
const CAROL: &str = "sip:carol@example.test";

struct Lcg(u32);

impl Random for Lcg {
    fn next_u32(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.0
    }
}

/// Homes that can move (a partition handed over): user → link of its home node; a user not
/// in the map is at home on A.
#[derive(Clone, Default)]
struct Homes(Arc<Mutex<BTreeMap<String, u64>>>);

impl Homes {
    fn set(&self, aor: &str, conn: u64) {
        self.0.lock().unwrap().insert(aor.to_string(), conn);
    }
}

impl commscraft_core_frontend::Home for Homes {
    fn elsewhere(&self, aor: &str) -> Option<String> {
        self.home_conn(aor)
            .map(|c| format!("sip:node{c}.example.test:5061;transport=tls"))
    }
    fn home_conn(&self, aor: &str) -> Option<u64> {
        self.0.lock().unwrap().get(aor).copied()
    }
    fn peers(&self) -> (Vec<String>, Vec<u64>) {
        (
            vec!["nodeb.example.test".into(), "nodec.example.test".into()],
            vec![B, C],
        )
    }
    fn local(&self) -> Box<dyn Fn(&str) -> bool + Send> {
        let m = self.0.clone();
        Box::new(move |aor| !m.lock().unwrap().contains_key(aor))
    }
}

/// Node A with Bob at home on B and Carol on C.
fn node_a() -> (Core, Homes) {
    let homes = Homes::default();
    homes.set(BOB, B);
    homes.set(CAROL, C);
    let core = Core::new(
        AuthConfig {
            realm: "SIP Communications Service".into(),
            fqdn: "nodea.example.test".into(),
            max_sas: 100,
        },
        RegistrarConfig {
            domains: vec!["example.test".into()],
            ..RegistrarConfig::default()
        },
    )
    .with_home(Box::new(homes.clone()), 0);
    (core, homes)
}

fn refused(out: &[Output]) -> Vec<(u64, &'static str, String)> {
    out.iter()
        .filter_map(|o| match o {
            Output::Audit(AuditEvent::PeerRefused { conn, what, aor }) => {
                Some((*conn, *what, aor.clone()))
            }
            _ => None,
        })
        .collect()
}

fn presence(aor: &str) -> ClusterMsg {
    ClusterMsg::State(PresenceState {
        aor: aor.into(),
        containers: Vec::new(),
        instances: vec![(2, "state".into(), 0, 1, "<state/>".into())],
    })
}

/// Presence, subscriber lists and room rosters: only from the node the user is at home on;
/// when the user's partition moves, the new home speaks for it and the old one no longer.
#[test]
fn a_node_speaks_only_for_its_own_users() {
    let (mut a, homes) = node_a();
    let mut rng = Lcg(1);
    // Carol's presence from C (her home): taken. From B: refused and audited.
    assert!(refused(&a.on_cluster(C, presence(CAROL), NOW, &mut rng)).is_empty());
    assert_eq!(
        refused(&a.on_cluster(B, presence(CAROL), NOW, &mut rng)),
        [(B, "presence", CAROL.to_string())]
    );
    // Nobody but A speaks for Alice, who is at home here.
    assert_eq!(
        refused(&a.on_cluster(B, presence(ALICE), NOW, &mut rng)),
        [(B, "presence", ALICE.to_string())]
    );
    // A watcher on B adds itself to Alice's subscribers: only one at home on B.
    let add = |s: &str| ClusterMsg::AddSubscriber {
        publisher: ALICE.into(),
        subscriber: s.into(),
    };
    assert!(refused(&a.on_cluster(B, add(BOB), NOW, &mut rng)).is_empty());
    assert_eq!(
        refused(&a.on_cluster(B, add(CAROL), NOW, &mut rng)),
        [(B, "subscriber", CAROL.to_string())]
    );
    // A room roster from B names only B's users; Carol is left out (and audited).
    let roster = ClusterMsg::RoomUsers {
        room: "room-guid".into(),
        users: vec![BOB.into(), CAROL.into()],
    };
    assert_eq!(
        refused(&a.on_cluster(B, roster, NOW, &mut rng)),
        [(B, "room user", CAROL.to_string())]
    );
    // Carol's partition moves to B: B speaks for her now, C no longer.
    homes.set(CAROL, B);
    assert!(refused(&a.on_cluster(B, presence(CAROL), NOW, &mut rng)).is_empty());
    assert_eq!(
        refused(&a.on_cluster(C, presence(CAROL), NOW, &mut rng)),
        [(C, "presence", CAROL.to_string())]
    );
    // A connection that is no node link is ignored altogether.
    assert!(a.on_cluster(7, presence(CAROL), NOW, &mut rng).is_empty());
}

/// A proxied request asserts the identity of a user at home on the sending node only:
/// otherwise 403 back over the link, audited, nothing goes on.
#[test]
fn a_node_asserts_only_its_own_users() {
    let (mut a, homes) = node_a();
    let request = |from: &str| {
        let s = format!(
            "MESSAGE sip:alice@example.test SIP/2.0\r\nVia: SIP/2.0/TLS nodeb.example.test:5061;branch=z9hG4bKpeer1\r\nMax-Forwards: 69\r\nFrom: <{from}>;tag=1\r\nTo: <sip:alice@example.test>\r\nCall-ID: peer-1\r\nCSeq: 1 MESSAGE\r\nP-Asserted-Identity: <{from}>\r\nContent-Length: 0\r\n\r\n"
        );
        commscraft_sip_msg::parse(s.as_bytes(), &Default::default()).unwrap()
    };
    let send = |a: &mut Core, conn: u64, from: &str| {
        let mut env = Env {
            acceptor: &mut NoKerberos,
            directory: &Everyone,
            rng: &mut Lcg(2),
        };
        a.on_message(conn, &request(from), NOW, &mut env)
    };
    // Carol is at home on C: B may not speak for her.
    let out = send(&mut a, B, CAROL);
    assert_eq!(refused(&out), [(B, "asserted identity", CAROL.to_string())]);
    assert!(out
        .iter()
        .any(|o| matches!(o, Output::Send(B, m) if m.status_code() == Some(403))));
    assert!(!out
        .iter()
        .any(|o| matches!(o, Output::Send(c, _) if *c != B)));
    // Nor for Alice, who is at home here.
    let out = send(&mut a, B, ALICE);
    assert_eq!(refused(&out), [(B, "asserted identity", ALICE.to_string())]);
    // Bob's own node: not refused (Alice is not signed in, so 480 – the request was taken).
    let out = send(&mut a, B, BOB);
    assert!(refused(&out).is_empty());
    assert!(out
        .iter()
        .any(|o| matches!(o, Output::Send(B, m) if m.status_code() == Some(480))));
    // After Bob's partition moved to C, B no longer speaks for him.
    homes.set(BOB, C);
    let out = send(&mut a, B, BOB);
    assert_eq!(refused(&out), [(B, "asserted identity", BOB.to_string())]);
}

struct NoKerberos;

impl commscraft_core_auth::Acceptor for NoKerberos {
    fn accept(&mut self, _token: &[u8]) -> Result<commscraft_core_auth::Accepted, String> {
        Err("no Kerberos here".into())
    }
}

struct Everyone;

impl commscraft_core_auth::Directory for Everyone {
    fn certificate_valid(&self, _principal: &str, _valid_from: u64) -> bool {
        true
    }

    fn may_use(&self, _principal: &str, _aor: &str) -> bool {
        true
    }
    fn knows(&self, _aor: &str) -> bool {
        true
    }
}
