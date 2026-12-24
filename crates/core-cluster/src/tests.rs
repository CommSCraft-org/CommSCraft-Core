#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use crate::membership::{Change, Config, Error as MError, Membership, State};
use crate::partition::{normalise, partition_of, Map, PARTITIONS};
use crate::proto::{self, Decoder, Error, Msg};

fn nodes(n: usize) -> Vec<String> {
    (1..=n).map(|i| format!("fe{i:02}")).collect()
}

#[test]
fn addresses_are_normalised_before_hashing() {
    assert_eq!(
        normalise(" SIP:Alice@Example.test;gruu"),
        "alice@example.test"
    );
    assert_eq!(normalise("sip:alice@example.test"), "alice@example.test");
    assert_eq!(
        partition_of("sip:Alice@example.test"),
        partition_of("alice@EXAMPLE.TEST")
    );
}

#[test]
fn the_tables_are_pinned() {
    // Every node of every version must compute the same homes: a change of hash or salt
    // would split the cluster during a rolling update. Pinned values (recomputed, this build).
    let got: Vec<u32> = [
        "alice@example.test",
        "bob@example.test",
        "user00001@example.test",
    ]
    .iter()
    .map(|a| partition_of(a))
    .collect();
    assert_eq!(got, PINNED_PARTITIONS);
    let m = Map::new(nodes(4));
    let owners: Vec<&str> = [0, 1, 2, 4095]
        .iter()
        .map(|p| m.owner(*p).unwrap())
        .collect();
    assert_eq!(owners, PINNED_OWNERS);
}

// Recomputed independently (Python hashlib, same salts and byte order), 2026-12-16.
const PINNED_PARTITIONS: [u32; 3] = [3448, 313, 3199];
const PINNED_OWNERS: [&str; 4] = ["fe02", "fe03", "fe03", "fe02"];

#[test]
fn partitions_are_spread_evenly() {
    for n in [2usize, 3, 4, 8] {
        let m = Map::new(nodes(n));
        let fair = PARTITIONS as usize / n;
        for node in nodes(n) {
            let owned = m.owned_by(&node);
            // Rendezvous hashing over 4096 partitions: within ±15 % of the fair share.
            assert!(
                owned * 100 >= fair * 85 && owned * 100 <= fair * 115,
                "{n} nodes: {node} owns {owned}, fair {fair}"
            );
        }
    }
}

#[test]
fn a_leaving_node_hands_over_only_its_own_partitions() {
    let all = Map::new(nodes(8));
    let without = Map::new(nodes(8).into_iter().filter(|n| n != "fe03"));
    let own = all.owned_by("fe03");
    assert_eq!(all.moved(&without), own);
    for p in 0..PARTITIONS {
        if all.owner(p) != Some("fe03") {
            assert_eq!(all.owner(p), without.owner(p));
        }
    }
    // Joining again restores the same table.
    assert_eq!(Map::new(nodes(8)), all);
    // No node, no owner.
    assert_eq!(
        Map::new(Vec::<String>::new()).home("alice@example.test"),
        None
    );
}

fn membership(me: &str, n: usize) -> Membership {
    Membership::new(Config {
        node: me.into(),
        nodes: nodes(n),
        heartbeat: 1,
        down_after: 5,
    })
    .unwrap()
}

#[test]
fn heartbeats_bring_nodes_up_and_silence_takes_them_down() {
    let mut m = membership("fe01", 3);
    // Alone at first: this node owns everything.
    assert_eq!(m.map().owned_by("fe01"), PARTITIONS as usize);
    let c = m.on_heartbeat("fe02", 1, false, 10);
    assert!(c.contains(&Change::Up("fe02".into())));
    assert!(c.iter().any(|c| matches!(c, Change::Map { .. })));
    let _ = m.on_heartbeat("fe03", 1, false, 10);
    assert_eq!(m.map().nodes().len(), 3);
    let epoch = m.epoch();
    // A repeated heartbeat changes nothing.
    assert!(m.on_heartbeat("fe02", 1, false, 11).is_empty());
    assert_eq!(m.epoch(), epoch);
    // fe03 falls silent: down after 5 s, its partitions move.
    let _ = m.on_heartbeat("fe02", 1, false, 15);
    assert!(m.tick(14).is_empty());
    let c = m.tick(15);
    assert!(c.contains(&Change::Down("fe03".into())));
    assert_eq!(m.member("fe03").unwrap().state, State::Down);
    assert_eq!(m.map().owned_by("fe03"), 0);
    assert!(m.epoch() > epoch);
    // A lost connection takes a node down at once.
    let c = m.on_lost("fe02");
    assert!(c.contains(&Change::Down("fe02".into())));
    assert_eq!(m.map().owned_by("fe01"), PARTITIONS as usize);
    // Unknown nodes and this node's own id are ignored.
    assert!(m.on_heartbeat("intruder", 1, false, 20).is_empty());
    assert!(m.on_heartbeat("fe01", 1, false, 20).is_empty());
    assert!(m.on_lost("fe01").is_empty());
}

#[test]
fn a_draining_node_stays_up_but_owns_nothing() {
    let mut a = membership("fe01", 2);
    let _ = a.on_heartbeat("fe02", 1, false, 1);
    assert!(a.map().owned_by("fe02") > 0);
    let _ = a.on_heartbeat("fe02", 1, true, 2);
    assert_eq!(a.member("fe02").unwrap().state, State::Up);
    assert_eq!(a.map().owned_by("fe02"), 0);
    // This node drains itself: the other one owns everything; ending it gives them back.
    let mut b = membership("fe02", 2);
    let _ = b.on_heartbeat("fe01", 1, false, 1);
    let _ = b.set_draining(true);
    assert!(b.draining());
    assert!(!b.is_home("alice@example.test"));
    assert_eq!(b.map().owned_by("fe01"), PARTITIONS as usize);
    let _ = b.set_draining(false);
    assert_eq!(b.map(), &Map::new(nodes(2)));
    // Both nodes agree on every home once they see each other.
    let _ = a.on_heartbeat("fe02", 1, false, 3);
    for i in 0..200 {
        let aor = format!("user{i}@example.test");
        assert_eq!(a.map().home(&aor), b.map().home(&aor));
        assert_ne!(a.is_home(&aor), b.is_home(&aor));
    }
}

#[test]
fn bad_configurations_are_refused() {
    let cfg = |node: &str, list: &[&str], hb, down| Config {
        node: node.into(),
        nodes: list.iter().map(|s| s.to_string()).collect(),
        heartbeat: hb,
        down_after: down,
    };
    assert_eq!(
        Membership::new(cfg("fe01", &["fe02"], 1, 5)).unwrap_err(),
        MError::SelfMissing
    );
    assert!(matches!(
        Membership::new(cfg("fe01", &["fe01", "Bad_Id"], 1, 5)),
        Err(MError::BadNodeId(_))
    ));
    assert_eq!(
        Membership::new(cfg("fe01", &["fe01"], 5, 5)).unwrap_err(),
        MError::BadTimers
    );
    assert!(!crate::valid_node_id("-fe"));
    assert!(!crate::valid_node_id(""));
    assert!(!crate::valid_node_id(&"a".repeat(33)));
    assert!(crate::valid_node_id("fe-01"));
}

fn chat(chat_id: u64, at: u64) -> proto::RoomChat {
    proto::RoomChat {
        room: "6f1c2a9e-4b7d-4e21-9a3c-1d2e3f405162".into(),
        chat_id,
        author: "sip:alice@example.test".into(),
        author_name: "alice".into(),
        at,
        alert: true,
        text: "Zeile 1\n<b>Zeile</b> 2 – ü\u{0}".into(),
        origin: (7, 1),
    }
}

#[test]
fn frames_round_trip_in_any_split() {
    let msgs = vec![
        Msg::Hello {
            node: "fe01".into(),
            min: 1,
            max: 3,
        },
        Msg::Heartbeat {
            seq: u64::MAX,
            draining: true,
            endpoints: 40_000,
        },
        Msg::Sip(b"MESSAGE sip:bob@example.test SIP/2.0\r\n\r\n".to_vec()),
        Msg::Watch("sip:bob@example.test".into()),
        Msg::Unwatch("sip:bob@example.test".into()),
        Msg::AddSubscriber {
            publisher: "sip:bob@example.test".into(),
            subscriber: "sip:alice@example.test".into(),
        },
        Msg::State(proto::PresenceState {
            aor: "sip:bob@example.test".into(),
            containers: vec![
                (0, vec![("everyone".into(), String::new())]),
                (100, Vec::new()),
            ],
            instances: vec![(
                100,
                "note".into(),
                0,
                1_800_000_000,
                "<note xmlns=\"x\">\n  zwei\tZeilen – ü</note>".into(),
            )],
        }),
        Msg::ChatPost(chat(0, 0)),
        Msg::Chat(chat(42, 1_800_000_001)),
        Msg::RoomsChanged,
        Msg::UsersChanged { revision: 0 },
        Msg::UsersChanged { revision: u64::MAX },
        Msg::RoomUsers {
            room: "6f1c2a9e-4b7d-4e21-9a3c-1d2e3f405162".into(),
            users: vec![
                "sip:alice@example.test".into(),
                "sip:bob@example.test".into(),
            ],
        },
        Msg::RoomUsers {
            room: "6f1c2a9e-4b7d-4e21-9a3c-1d2e3f405162".into(),
            users: Vec::new(),
        },
        Msg::AvJoin {
            leg: 1,
            conference: "AB12CD34".into(),
            offer: proto::Sdp(b"v=0\r\nm=audio 5000 RTP/SAVP 9\r\n".to_vec()),
        },
        Msg::AsJoin {
            leg: 2,
            conference: "AB12CD34".into(),
            offer: proto::Sdp(b"v=0\r\nm=applicationsharing 0 TCP/RTP/AVP 127\r\n".to_vec()),
        },
        Msg::AvReoffer {
            leg: u64::MAX,
            offer: proto::Sdp(b"v=0\r\n".to_vec()),
        },
        Msg::AvAnswer {
            leg: 1,
            status: 200,
            sdp: proto::Sdp(b"v=0\r\nm=audio 4000 RTP/SAVP 9\r\n".to_vec()),
        },
        Msg::AvAnswer {
            leg: 2,
            status: 488,
            sdp: proto::Sdp::default(),
        },
        Msg::AvLeave { leg: 1 },
        Msg::AvHeard {
            leg: 1,
            heard: false,
        },
        Msg::AvFailed { leg: 1 },
        Msg::AvSource {
            leg: 1,
            ssrc: 0xdead_beef,
        },
        Msg::Bye,
    ];
    let bytes: Vec<u8> = msgs.iter().flat_map(proto::encode).collect();
    for step in [1usize, 2, 3, 7, bytes.len()] {
        let mut d = Decoder::default();
        let mut got = Vec::new();
        for chunk in bytes.chunks(step) {
            d.push(chunk).unwrap();
            while let Some(m) = d.next_message().unwrap() {
                got.push(m);
            }
        }
        assert_eq!(got, msgs, "chunks of {step}");
    }
}

#[test]
fn hostile_frames_close_the_connection() {
    let frame = |payload: &[u8]| {
        let mut f = (payload.len() as u32).to_be_bytes().to_vec();
        f.extend_from_slice(payload);
        f
    };
    let cases: Vec<(Vec<u8>, Error)> = vec![
        // Announced length beyond the limit: refused before buffering it.
        (
            ((proto::MAX_FRAME + 1) as u32).to_be_bytes().to_vec(),
            Error::TooLarge,
        ),
        (frame(&[]), Error::Truncated),
        (frame(&[99]), Error::UnknownType(99)),
        (frame(&[2, 0, 0]), Error::Truncated),
        (frame(&[3, 0]), Error::TrailingBytes),
        // String longer than its frame, invalid UTF-8, control characters, bad bool.
        (frame(&[1, 0, 9, b'a']), Error::Truncated),
        (frame(&[1, 0, 1, 0xff, 0, 1, 0, 1]), Error::BadString),
        (frame(&[1, 0, 1, b'\n', 0, 1, 0, 1]), Error::BadString),
        (
            frame(&[2, 0, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0, 0, 0]),
            Error::BadString,
        ),
        // SIP: empty, longer than its frame, announced beyond the limit, trailing bytes.
        (frame(&[4, 0, 0, 0, 0]), Error::TooLarge),
        (frame(&[4, 0, 0, 0, 5, b'a']), Error::Truncated),
        (frame(&[4, 0x7f, 0xff, 0xff, 0xff, b'a']), Error::TooLarge),
        (frame(&[4, 0, 0, 0, 1, b'a', b'b']), Error::TrailingBytes),
        // Presence state: too many containers, members, instances; data beyond the frame.
        (frame(&[8, 0, 0, 0, 0, 1, 1]), Error::TooLarge),
        (
            frame(&[8, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x27, 0x11]),
            Error::TooLarge,
        ),
        (
            frame(&[8, 0, 0, 0, 0, 0, 0, 0, 0, 0x27, 0x11]),
            Error::TooLarge,
        ),
        // Room chat: text announced beyond the frame, bad alert, bytes after the origin.
        (
            frame(&[
                10, 0, 0, // room ""
                0, 0, 0, 0, 0, 0, 0, 1, // chat id
                0, 0, 0, 0, // author, name
                0, 0, 0, 0, 0, 0, 0, 1, // at
                0, // alert
                0, 1, 0, 0, b'x', // 64 KiB announced
            ]),
            Error::Truncated,
        ),
        (
            frame(&[
                9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
            ]),
            Error::BadString,
        ),
        (frame(&[11, 0]), Error::TrailingBytes),
        // Room users: more than allowed, a user beyond the frame.
        (frame(&[12, 0, 0, 0, 0, 0x27, 0x11]), Error::TooLarge),
        (frame(&[12, 0, 0, 0, 0, 0, 1, 0, 5, b'a']), Error::Truncated),
        // A/V: SDP beyond the limit, invalid UTF-8, a 200 without SDP, an error with SDP, a
        // status that is no final response, a bad bool.
        (
            frame(&[15, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1]),
            Error::TooLarge,
        ),
        (
            frame(&[15, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0xff]),
            Error::BadString,
        ),
        (
            frame(&[16, 0, 0, 0, 0, 0, 0, 0, 1, 0, 200, 0, 0, 0, 0]),
            Error::BadString,
        ),
        (
            frame(&[16, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0xe8, 0, 0, 0, 1, b'v']),
            Error::BadString,
        ),
        (
            frame(&[16, 0, 0, 0, 0, 0, 0, 0, 1, 0, 100, 0, 0, 0, 0]),
            Error::BadString,
        ),
        (frame(&[18, 0, 0, 0, 0, 0, 0, 0, 1, 2]), Error::BadString),
        (
            frame(&[17, 0, 0, 0, 0, 0, 0, 0, 1, 0]),
            Error::TrailingBytes,
        ),
        (
            frame(&[
                8, 0, 0, // aor ""
                0, 0, 0, 0, // no containers
                0, 0, 0, 1, // one instance
                0, 0, 0, 0, 0, 0, // container 0, category ""
                0, 0, 0, 0, // instance 0
                0, 0, 0, 0, 0, 0, 0, 0, // publish time
                0, 0, 0, 9, b'x', // 9 bytes announced, 1 there
            ]),
            Error::Truncated,
        ),
    ];
    for (bytes, want) in cases {
        let mut d = Decoder::default();
        d.push(&bytes).unwrap();
        assert_eq!(d.next_message(), Err(want.clone()), "{bytes:?}");
        // Poisoned: nothing more is read.
        assert_eq!(d.push(&proto::encode(&Msg::Bye)), Err(Error::Poisoned));
        assert_eq!(d.next_message(), Err(Error::Poisoned));
    }
    // The buffer is bounded even when the length looks fine.
    let mut d = Decoder::default();
    assert_eq!(
        d.push(&vec![0u8; proto::MAX_FRAME + 5]),
        Err(Error::TooLarge)
    );
}

#[test]
fn versions_are_negotiated_to_the_highest_common_one() {
    assert_eq!(proto::negotiate(1, 1), Some(1));
    assert_eq!(proto::negotiate(1, 9), Some(proto::VERSION_MAX));
    assert_eq!(proto::negotiate(proto::VERSION_MAX + 1, 9), None);
    assert_eq!(proto::negotiate(3, 2), None);
    assert_eq!(proto::negotiate(0, 0), None);
}

#[test]
fn chat_frames_are_version_2_and_hide_their_text() {
    for (m, v) in [
        (Msg::Watch("sip:bob@example.test".into()), 1),
        (Msg::Bye, 1),
        (Msg::ChatPost(chat(0, 0)), 2),
        (Msg::Chat(chat(1, 1)), 2),
        (Msg::RoomsChanged, 2),
        (
            Msg::RoomUsers {
                room: String::new(),
                users: Vec::new(),
            },
            3,
        ),
        (Msg::UsersChanged { revision: 7 }, 4),
        (Msg::AvLeave { leg: 1 }, 5),
        (Msg::AvSource { leg: 1, ssrc: 1 }, 5),
        (
            Msg::AvJoin {
                leg: 1,
                conference: String::new(),
                offer: proto::Sdp::default(),
            },
            5,
        ),
        (
            Msg::AsJoin {
                leg: 1,
                conference: String::new(),
                offer: proto::Sdp::default(),
            },
            6,
        ),
    ] {
        assert_eq!(proto::version_of(&m), v, "{m:?}");
        assert_eq!(proto::frame_version(&proto::encode(&m)), v, "{m:?}");
    }
    assert_eq!(proto::frame_version(&[0, 0, 0, 1, 99]), u16::MAX);
    assert_eq!(proto::frame_version(&[]), u16::MAX);
    // A v1 node refuses what it does not know (so a v2 node must not send it).
    assert_eq!(proto::VERSION_MAX, 6);
    // SDP carries media keys: never in a log.
    let join = Msg::AvJoin {
        leg: 1,
        conference: "c".into(),
        offer: proto::Sdp(b"a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:SECRETKEY".to_vec()),
    };
    let shown = format!("{join:?}");
    assert!(
        !shown.contains("SECRETKEY") && shown.contains("51 bytes"),
        "{shown}"
    );
    let shown = format!("{:?}", chat(1, 1));
    assert!(!shown.contains("Zeile"), "{shown}");
    // Longer text is cut to the link limit, never refused by the sender.
    let mut long = chat(1, 1);
    long.text = "a".repeat(70_000);
    let Ok(Some(Msg::Chat(c))) = ({
        let mut d = Decoder::default();
        d.push(&proto::encode(&Msg::Chat(long))).unwrap();
        d.next_message()
    }) else {
        panic!("not decoded")
    };
    assert_eq!(c.text.len(), 64 * 1024);
}
