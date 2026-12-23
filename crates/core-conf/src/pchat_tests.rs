//! Persistent chat against the CommSCraft client's own XCCOS engine (`commscraft-xccos`):
//! [MS-XCCOSIP] 20240820 §3.1–3.2, examples §4.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;
use commscraft_xccos as xc;

struct Lcg(u32);

impl Random for Lcg {
    fn next_u32(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.0
    }
}

const NOW: u64 = 1_800_000_000;
const ALICE: &str = "sip:alice@example.test";
const BOB: &str = "sip:bob@example.test";
const CAROL: &str = "sip:carol@example.test";
const OPEN: &str = "11111111-2222-3333-4444-555555555555";
const TEAM: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const STAGE: &str = "99999999-8888-7777-6666-555555555555";

fn room_url(g: &str) -> String {
    room_uri("example.test", g)
}

fn rooms() -> Vec<RoomRecord> {
    let base = RoomRecord {
        guid: String::new(),
        domain: "example.test".into(),
        name: String::new(),
        description: String::new(),
        behavior: Behavior::Normal,
        open: false,
        disabled: false,
        created: NOW - 100,
        updated: NOW - 100,
        members: Vec::new(),
        managers: Vec::new(),
        presenters: Vec::new(),
        last_chat_id: 0,
    };
    vec![
        RoomRecord {
            guid: OPEN.into(),
            name: "Lobby".into(),
            description: "Everybody <here> & there".into(),
            open: true,
            last_chat_id: 41,
            ..base.clone()
        },
        RoomRecord {
            guid: TEAM.into(),
            name: "Team".into(),
            members: vec![BOB.into()],
            managers: vec![ALICE.into()],
            ..base.clone()
        },
        RoomRecord {
            guid: STAGE.into(),
            name: "Stage".into(),
            behavior: Behavior::Auditorium,
            open: true,
            presenters: vec![ALICE.into()],
            ..base
        },
    ]
}

fn engine() -> Conferencing {
    let mut e = Conferencing::new(Config {
        fqdn: "cs01.example.test".into(),
        domains: vec!["example.test".into()],
        persistent_chat: true,
        chat_retention: Some(30 * 86_400),
        ..Config::default()
    });
    e.load_rooms(rooms());
    e
}

/// A client endpoint: its XCCOS engine and its dialog with the server.
struct Ep {
    aor: &'static str,
    epid: &'static str,
    call_id: String,
    tag: String,
    uri: String,
    cseq: u32,
    xc: xc::Client,
}

fn sdp() -> Vec<u8> {
    b"v=0\r\nm=message 5060 sip null\r\na=accept-types:text/plain\r\n".to_vec()
}

fn request(ep: &Ep, method: &str, tag: Option<&str>, body: &str) -> Message {
    let mut m = Message::request(method, &ep.uri);
    m.push_header("Via", "SIP/2.0/TLS 192.0.2.1:4320;branch=z9hG4bKclient");
    m.push_header(
        "From",
        &format!("<{}>;tag=ft{};epid={}", ep.aor, ep.call_id, ep.epid),
    );
    match tag {
        Some(t) => m.push_header("To", &format!("<{}>;tag={t}", ep.uri)),
        None => m.push_header("To", &format!("<{}>", ep.uri)),
    }
    m.push_header("Call-ID", &ep.call_id);
    m.push_header("CSeq", &format!("{} {method}", ep.cseq));
    m.push_header(
        "Contact",
        &format!("<{};opaque=user:epid:{};gruu>", ep.aor, ep.epid),
    );
    if method == "INVITE" {
        m.push_header("Content-Type", "application/sdp");
        m.body = sdp();
    } else if !body.is_empty() {
        m.push_header("Content-Type", "text/plain");
        m.body = body.as_bytes().to_vec();
    }
    m
}

fn reply_of(out: &[Out]) -> &Message {
    out.iter()
        .find_map(|o| match o {
            Out::Reply(m) => Some(m),
            _ => None,
        })
        .unwrap()
}

/// The XCCOS bodies of the INFOs sent to `aor`.
fn infos_to(out: &[Out], aor: &str) -> Vec<String> {
    out.iter()
        .filter_map(|o| match o {
            Out::Send { aor: a, msg, .. } if a == aor && msg.method() == Some("INFO") => {
                Some(String::from_utf8(msg.body.clone()).unwrap())
            }
            _ => None,
        })
        .collect()
}

fn persisted(out: &[Out]) -> Vec<ChatRecord> {
    out.iter()
        .filter_map(|o| match o {
            Out::Persist(Persist::Chat(c)) => Some((**c).clone()),
            _ => None,
        })
        .collect()
}

impl Ep {
    fn new(aor: &'static str, epid: &'static str) -> Self {
        Ep {
            aor,
            epid,
            call_id: format!("pc-{epid}"),
            tag: String::new(),
            uri: pool_uri(aor),
            cseq: 1,
            xc: xc::Client::new(aor, "example.test", "CommSCraft-test", 1000).unwrap(),
        }
    }

    fn send(&mut self, e: &mut Conferencing, m: &Message, now: u64) -> Vec<Out> {
        let t = e.target(&self.uri).unwrap();
        e.on_request(&t, m, &who(self.aor, self.epid), now, &mut Lcg(self.cseq))
    }

    fn invite(&mut self, e: &mut Conferencing) -> u16 {
        let m = request(self, "INVITE", None, "");
        let out = self.send(e, &m, NOW);
        let r = reply_of(&out);
        if r.status_code() == Some(200) {
            self.tag = r.to().unwrap().unwrap().param("tag").unwrap().to_string();
        }
        r.status_code().unwrap()
    }

    /// An INFO with `body`; the events of the client engine from our answers to it.
    fn info(&mut self, e: &mut Conferencing, body: &str, now: u64) -> (Vec<Out>, Vec<xc::Event>) {
        self.cseq += 1;
        let tag = self.tag.clone();
        let m = request(self, "INFO", Some(&tag), body);
        let out = self.send(e, &m, now);
        let mut events = Vec::new();
        for b in infos_to(&out, self.aor) {
            events.extend(self.xc.on_body(&b).unwrap());
        }
        (out, events)
    }

    fn command(&mut self, e: &mut Conferencing, c: &xc::Command) -> (Vec<Out>, Vec<xc::Event>) {
        let body = self.xc.command(c, NOW * 1000).unwrap();
        self.info(e, &body, NOW)
    }

    /// Pool, cmd:requri, BYE, channel server: connected like the client (§3.1.3.5, p. 46).
    fn connect(e: &mut Conferencing, aor: &'static str, epid: &'static str) -> Self {
        let mut ep = Ep::new(aor, epid);
        assert_eq!(ep.invite(e), 200);
        let (out, ev) = ep.command(e, &xc::Command::RequestUri);
        assert_eq!(reply_of(&out).status_code(), Some(200));
        let server = ev
            .iter()
            .find_map(|x| match x {
                xc::Event::ChannelServer(u) => Some(u.clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no channel server: {ev:?}"));
        assert_eq!(server, server_uri(aor));
        ep.cseq += 1;
        let tag = ep.tag.clone();
        let bye = request(&ep, "BYE", Some(&tag), "");
        assert_eq!(reply_of(&ep.send(e, &bye, NOW)).status_code(), Some(200));
        ep.uri = server;
        ep.call_id = format!("pc2-{epid}");
        ep.cseq = 1;
        assert_eq!(ep.invite(e), 200);
        ep
    }
}

fn who<'a>(aor: &'a str, epid: &'a str) -> Requester<'a> {
    Requester {
        aor,
        epid,
        gruu: None,
    }
}

fn joined(ev: &[xc::Event]) -> Vec<xc::Room> {
    ev.iter()
        .find_map(|x| match x {
            xc::Event::Joined(r) => Some(r.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("not joined: {ev:?}"))
}

fn messages(ev: &[xc::Event]) -> Vec<xc::ChatMessage> {
    ev.iter()
        .filter_map(|x| match x {
            xc::Event::Message(m) => Some(m.clone()),
            _ => None,
        })
        .collect()
}

fn failed(ev: &[xc::Event]) -> Vec<(String, u16)> {
    ev.iter()
        .filter_map(|x| match x {
            xc::Event::Failed { command, code } => Some((command.clone(), *code)),
            _ => None,
        })
        .collect()
}

#[test]
fn pool_and_channel_server_uris_are_targets_of_their_user() {
    let e = engine();
    let t = e.target(&pool_uri(ALICE)).unwrap();
    assert_eq!((t.organizer.as_str(), t.kind), (ALICE, Kind::ChatPool));
    let t = e.target(&server_uri(ALICE)).unwrap();
    assert_eq!(t.kind, Kind::ChatServer);
    assert!(e
        .target("sip:alice@example.test;gruu;opaque=app:pchat:other")
        .is_none());
    assert!(e
        .target("sip:alice@elsewhere.test;gruu;opaque=app:pchat:pool")
        .is_none());
    assert_eq!(
        checked_guid(" AAAAAAAA-bbbb-CCCC-dddd-EEEEEEEEEEEE "),
        Some(TEAM.into())
    );
    assert!(checked_guid("aaaaaaaa-bbbb-cccc-dddd").is_none());
    assert!(checked_guid("{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}").is_none());
}

#[test]
fn only_the_user_reaches_its_chat_server_and_only_if_enabled() {
    let mut off = Conferencing::new(Config {
        fqdn: "cs01.example.test".into(),
        domains: vec!["example.test".into()],
        ..Config::default()
    });
    assert_eq!(Ep::new(ALICE, "a1").invite(&mut off), 404);
    let mut e = engine();
    // Bob at Alice's pool.
    let mut ep = Ep::new(ALICE, "a1");
    let m = request(&ep, "INVITE", None, "");
    let t = e.target(&ep.uri).unwrap();
    let out = e.on_request(&t, &m, &who(BOB, "b1"), NOW, &mut Lcg(1));
    assert_eq!(reply_of(&out).status_code(), Some(403));
    assert!(out
        .iter()
        .any(|o| matches!(o, Out::Audit(Audit::ChatRefused { .. }))));
    // Without an IM SDP.
    let mut m = request(&ep, "INVITE", None, "");
    m.body = b"v=0\r\nm=audio 5004 RTP/AVP 0\r\n".to_vec();
    assert_eq!(reply_of(&ep.send(&mut e, &m, NOW)).status_code(), Some(488));
    // Own pool: an IM SDP with text/plain comes back.
    assert_eq!(ep.invite(&mut e), 200);
    // An INFO outside the dialog.
    ep.tag = "wrong".into();
    let (out, _) = ep.info(&mut e, "<xccos/>", NOW);
    assert_eq!(reply_of(&out).status_code(), Some(481));
}

#[test]
fn the_client_connects_reads_the_server_and_lists_its_rooms() {
    let mut e = engine();
    let mut a = Ep::connect(&mut e, ALICE, "a1");
    let (_, ev) = a.command(&mut e, &xc::Command::ServerInfo);
    assert!(
        ev.iter().any(|x| matches!(x, xc::Event::ServerInfo { name, message_limit: 8000, .. } if name == "CommSCraft Core Persistent Chat")),
        "{ev:?}"
    );
    let (_, ev) = a.command(
        &mut e,
        &xc::Command::Associations {
            manager: false,
            max: 100,
        },
    );
    let names: Vec<String> = ev
        .iter()
        .find_map(|x| match x {
            xc::Event::Rooms(r) => Some(r.iter().map(|r| r.name.clone()).collect()),
            _ => None,
        })
        .unwrap();
    assert_eq!(names, ["Lobby", "Stage", "Team"]);
    // Carol is in no list of Team.
    let mut c = Ep::connect(&mut e, CAROL, "c1");
    let (out, ev) = c.command(
        &mut e,
        &xc::Command::Associations {
            manager: false,
            max: 100,
        },
    );
    let names: Vec<String> = ev
        .iter()
        .find_map(|x| match x {
            xc::Event::Rooms(r) => Some(r.iter().map(|r| r.name.clone()).collect()),
            _ => None,
        })
        .unwrap();
    assert_eq!(names, ["Lobby", "Stage"]);
    let body = &infos_to(&out, CAROL)[0];
    assert!(
        body.contains("description=\"Everybody &lt;here&gt; &amp; there\""),
        "{body}"
    );
    assert!(body.contains("<info id=\"urn:parlano:ma:info:visibility\">OPEN</info>"));
    // Managers: Alice manages Team.
    let (_, ev) = a.command(
        &mut e,
        &xc::Command::Associations {
            manager: true,
            max: 100,
        },
    );
    assert!(ev
        .iter()
        .any(|x| matches!(x, xc::Event::Rooms(r) if r.len() == 1 && r[0].name == "Team")));
}

#[test]
fn joining_needs_membership_and_a_chat_reaches_everybody_joined() {
    let mut e = engine();
    let mut a = Ep::connect(&mut e, ALICE, "a1");
    let mut b = Ep::connect(&mut e, BOB, "b1");
    let mut c = Ep::connect(&mut e, CAROL, "c1");
    let (out, ev) = a.command(
        &mut e,
        &xc::Command::BatchJoin {
            rooms: vec![TEAM.into(), OPEN.into()],
        },
    );
    let rooms = joined(&ev);
    assert_eq!(rooms.len(), 2);
    assert!(rooms.iter().all(|r| r.participants == [ALICE]));
    // The bjoin reply and the backchat come in one document (example §4.2, pp. 73–75).
    assert!(infos_to(&out, ALICE)[0].contains("<rpl id=\"rpl:bccontext\" seqid=\"2\">"));
    let (_, ev) = b.command(
        &mut e,
        &xc::Command::BatchJoin {
            rooms: vec![TEAM.into()],
        },
    );
    let team = &joined(&ev)[0];
    assert_eq!(team.participants, [ALICE, BOB]);
    // Carol may not join Team: one failure key for any reason.
    let (out, ev) = c.command(
        &mut e,
        &xc::Command::BatchJoin {
            rooms: vec![TEAM.into(), OPEN.into()],
        },
    );
    assert_eq!(joined(&ev).len(), 1);
    assert!(infos_to(&out, CAROL)[0]
        .contains(&format!("<fib key=\"OPERATION_FAILED\" value=\"{TEAM}\"")));
    assert!(out.iter().any(|o| matches!(
        o,
        Out::Audit(Audit::ChatRefused {
            why: "not a member",
            ..
        })
    )));

    // Alice writes to Team: Bob and she get it, Carol does not; it is kept, numbered.
    let body =
        a.xc.chat(&room_url(TEAM), "Hallo <Team> & Co", "2026-12-19T10:00:00Z")
            .unwrap();
    let (out, ev) = a.info(&mut e, &body, NOW + 5);
    let mine = messages(&ev);
    assert_eq!(mine.len(), 1);
    assert_eq!(
        (mine[0].chat_id, mine[0].text.as_str(), mine[0].ours),
        (1, "Hallo <Team> & Co", true)
    );
    assert_eq!(mine[0].author_name, "alice");
    assert_eq!(
        mine[0].time,
        commscraft_xml::xs_datetime(NOW + 5).unwrap(),
        "server time"
    );
    let to_bob = infos_to(&out, BOB);
    assert_eq!(to_bob.len(), 1);
    assert!(messages(&b.xc.on_body(&to_bob[0]).unwrap())[0].text == "Hallo <Team> & Co");
    assert!(infos_to(&out, CAROL).is_empty());
    let kept = persisted(&out);
    assert_eq!(kept.len(), 1);
    assert_eq!(
        (
            kept[0].room.as_str(),
            kept[0].chat_id,
            kept[0].author.as_str()
        ),
        (TEAM, 1, ALICE)
    );
    // The open room continues its stored numbering.
    let body = a.xc.chat(&room_url(OPEN), "Moin", "x").unwrap();
    let (out, _) = a.info(&mut e, &body, NOW + 6);
    assert_eq!(persisted(&out)[0].chat_id, 42);

    // Carol writes to Team without being in it; nobody gets it.
    let body = c.xc.chat(&room_url(TEAM), "let me in", "x").unwrap();
    let (out, _) = c.info(&mut e, &body, NOW + 7);
    assert!(infos_to(&out, CAROL)[0].contains("<err id=\"error\" seqid=\"1\">"));
    assert!(infos_to(&out, CAROL)[0].contains("<resp code=\"403\">"));
    assert!(infos_to(&out, ALICE).is_empty() && persisted(&out).is_empty());

    // The history: Bob reads the last chats of Team.
    let (_, ev) = b.command(
        &mut e,
        &xc::Command::History {
            room: room_url(TEAM),
            last: 50,
        },
    );
    assert!(ev.iter().any(|x| matches!(x, xc::Event::History(r) if r[0].messages.len() == 1 && r[0].messages[0].chat_id == 1)), "{ev:?}");
    // Carol may not read it.
    let (_, ev) = c.command(
        &mut e,
        &xc::Command::History {
            room: room_url(TEAM),
            last: 50,
        },
    );
    assert_eq!(failed(&ev), [("bccontext".to_string(), 403)]);
}

#[test]
fn nobody_writes_in_another_name_too_long_or_in_an_auditorium_without_being_presenter() {
    let mut e = engine();
    let mut a = Ep::connect(&mut e, ALICE, "a1");
    let mut b = Ep::connect(&mut e, BOB, "b1");
    a.command(
        &mut e,
        &xc::Command::BatchJoin {
            rooms: vec![STAGE.into(), OPEN.into()],
        },
    );
    b.command(
        &mut e,
        &xc::Command::BatchJoin {
            rooms: vec![STAGE.into(), OPEN.into()],
        },
    );
    // Bob, an attendee of the auditorium, may read but not write.
    let body = b.xc.chat(&room_url(STAGE), "question", "x").unwrap();
    let (out, _) = b.info(&mut e, &body, NOW);
    assert!(infos_to(&out, BOB)[0].contains("<resp code=\"403\">"));
    assert!(infos_to(&out, ALICE).is_empty());
    // Alice presents.
    let body = a.xc.chat(&room_url(STAGE), "Welcome", "x").unwrap();
    let (out, _) = a.info(&mut e, &body, NOW);
    assert_eq!(infos_to(&out, BOB).len(), 1);
    // Bob as Alice.
    let body =
        b.xc.chat(&room_url(OPEN), "I am Alice", "x")
            .unwrap()
            .replace(BOB, ALICE);
    let (out, _) = b.info(&mut e, &body, NOW);
    assert!(infos_to(&out, BOB)[0].contains("<resp code=\"403\">"));
    assert!(out.iter().any(|o| matches!(
        o,
        Out::Audit(Audit::ChatRefused {
            why: "chat in another user's name",
            ..
        })
    )));
    // Too long, missing attributes, a foreign domain.
    let long = format!(
        "<xccos ver=\"1\" envid=\"77\" xmlns=\"{NS}\"><grpchat id=\"grpchat\" seqid=\"1\" chanUri=\"{}\" author=\"{BOB}\" authdisp=\"\" alert=\"false\" chatId=\"0\" ts=\"x\"><chat>{}</chat></grpchat></xccos>",
        room_url(OPEN),
        "a".repeat(MESSAGE_LIMIT + 1)
    );
    let (out, _) = b.info(&mut e, &long, NOW);
    assert!(infos_to(&out, BOB)[0].contains("<resp code=\"413\">"));
    let missing = format!(
        "<xccos ver=\"1\" envid=\"78\" xmlns=\"{NS}\"><grpchat id=\"grpchat\" seqid=\"1\" chanUri=\"{}\" author=\"{BOB}\"><chat>x</chat></grpchat></xccos>",
        room_url(OPEN)
    );
    let (out, _) = b.info(&mut e, &missing, NOW);
    assert!(infos_to(&out, BOB)[0]
        .contains("<commandid seqid=\"1\" envid=\"78\" /><resp code=\"400\">"));
    let foreign =
        b.xc.chat(&room_uri("elsewhere.test", OPEN), "x", "x")
            .unwrap();
    let (out, _) = b.info(&mut e, &foreign, NOW);
    assert!(infos_to(&out, BOB)[0].contains("<resp code=\"404\">"));
    assert!(persisted(&out).is_empty());
}

#[test]
fn bad_documents_and_unknown_commands_get_errors() {
    let mut e = engine();
    let mut a = Ep::connect(&mut e, ALICE, "a1");
    let (out, _) = a.info(&mut e, "not xml", NOW);
    assert_eq!(reply_of(&out).status_code(), Some(400));
    let (out, _) = a.info(&mut e, "<xccos xmlns=\"urn:other\"/>", NOW);
    assert_eq!(reply_of(&out).status_code(), Some(400));
    let dtd =
        format!("<!DOCTYPE x [<!ENTITY a \"b\">]><xccos ver=\"1\" envid=\"1\" xmlns=\"{NS}\"/>");
    let (out, _) = a.info(&mut e, &dtd, NOW);
    assert_eq!(reply_of(&out).status_code(), Some(400));
    let unknown = format!("<xccos ver=\"1\" envid=\"5\" xmlns=\"{NS}\"><cmd id=\"cmd:chancreate\" seqid=\"3\"><data/></cmd><ntc id=\"ntc:join\" seqid=\"4\"/></xccos>");
    let (out, _) = a.info(&mut e, &unknown, NOW);
    let body = &infos_to(&out, ALICE)[0];
    assert!(
        body.contains("<commandid seqid=\"3\" envid=\"5\" /><resp code=\"501\">"),
        "{body}"
    );
    assert!(
        body.contains("<commandid seqid=\"4\" envid=\"5\" /><resp code=\"400\">"),
        "{body}"
    );
    // Joining needs a well-formed GUID; not on the pool.
    let bad = format!("<xccos ver=\"1\" envid=\"6\" xmlns=\"{NS}\"><cmd id=\"cmd:bjoin\" seqid=\"1\"><data><chanid key=\"0\" value=\"../x\" domain=\"example.test\"/></data></cmd></xccos>");
    let (out, _) = a.info(&mut e, &bad, NOW);
    assert!(infos_to(&out, ALICE)[0].contains("<resp code=\"400\">"));
    let mut p = Ep::new(BOB, "b1");
    p.invite(&mut e);
    let (_, ev) = p.command(
        &mut e,
        &xc::Command::BatchJoin {
            rooms: vec![OPEN.into()],
        },
    );
    assert!(joined(&ev).is_empty(), "no rooms on the pool");
}

#[test]
fn single_join_part_and_permissions() {
    let mut e = engine();
    let mut a = Ep::connect(&mut e, ALICE, "a1");
    let join = |g: &str, envid: u32| {
        format!("<xccos ver=\"1\" envid=\"{envid}\" xmlns=\"{NS}\"><cmd id=\"cmd:join\" seqid=\"1\"><data><chanid key=\"0\" value=\"{g}\" domain=\"example.test\"/></data></cmd></xccos>")
    };
    let (out, _) = a.info(&mut e, &join(TEAM, 10), NOW);
    let body = &infos_to(&out, ALICE)[0];
    assert!(body.contains("<rpl id=\"rpl:join\""));
    // Alice manages Team: her role key carries the manage bit.
    let key = PERM_MANAGE | PERM_JOIN | PERM_CHAT | PERM_HISTORY | PERM_VIEW;
    assert!(
        body.contains(&format!("<aib key=\"{key}\" value=\"0\"")),
        "{body}"
    );
    assert_eq!(e.rooms(), (3, 1));
    let perms = |g: &str, envid: u32| {
        format!("<xccos ver=\"1\" envid=\"{envid}\" xmlns=\"{NS}\"><cmd id=\"cmd:getroomperms\" seqid=\"1\"><data><chanib uri=\"{}\"/></data></cmd></xccos>", room_url(g))
    };
    let (out, _) = a.info(&mut e, &perms(STAGE, 11), NOW);
    let p = PERM_JOIN | PERM_CHAT | PERM_HISTORY | PERM_VIEW | PERM_AUDITORIUM_CHAT;
    assert!(infos_to(&out, ALICE)[0].contains(&format!("chperms=\"{p}\"")));
    let part = format!("<xccos ver=\"1\" envid=\"12\" xmlns=\"{NS}\"><cmd id=\"cmd:part\" seqid=\"1\"><data><chanib uri=\"{}\"/></data></cmd></xccos>", room_url(TEAM));
    let (out, _) = a.info(&mut e, &part, NOW);
    assert!(infos_to(&out, ALICE)[0].contains("<rpl id=\"rpl:part\""));
    assert_eq!(e.rooms(), (3, 0));
    let mut c = Ep::connect(&mut e, CAROL, "c1");
    let (out, _) = c.info(&mut e, &join(TEAM, 13), NOW);
    assert!(infos_to(&out, CAROL)[0].contains("<err id=\"error\""));
    let (out, _) = c.info(&mut e, &perms(TEAM, 14), NOW);
    assert!(infos_to(&out, CAROL)[0].contains("<resp code=\"403\">"));
}

#[test]
fn endpoints_leave_with_bye_registration_end_and_dead_answers() {
    let mut e = engine();
    let mut a = Ep::connect(&mut e, ALICE, "a1");
    let mut b = Ep::connect(&mut e, BOB, "b1");
    a.command(
        &mut e,
        &xc::Command::BatchJoin {
            rooms: vec![OPEN.into()],
        },
    );
    b.command(
        &mut e,
        &xc::Command::BatchJoin {
            rooms: vec![OPEN.into()],
        },
    );
    assert_eq!(e.rooms(), (3, 2));
    // Bob's endpoint answers 481 to our chat INFO: it is gone.
    let body = a.xc.chat(&room_url(OPEN), "hi", "x").unwrap();
    let (out, _) = a.info(&mut e, &body, NOW);
    let to_bob = out
        .iter()
        .find_map(|o| match o {
            Out::Send { aor, msg, .. } if aor == BOB => Some(msg.clone()),
            _ => None,
        })
        .unwrap();
    // SRV-SR-46: answers with the branch but another CSeq or Call-ID change nothing.
    let dead = |name: &str, value: Option<&str>| {
        let mut r =
            commscraft_core_auth::response(&to_bob, 481, "Call/Transaction Does Not Exist", None);
        if let Some(v) = value {
            r.headers.retain(|h| !h.name.eq_ignore_ascii_case(name));
            r.push_header(name, v);
        }
        r
    };
    let cseq = to_bob.single("CSeq").unwrap().unwrap().to_string();
    let (n, method) = cseq.split_once(' ').unwrap();
    let other_cseq = format!("{} {method}", n.parse::<u32>().unwrap() + 1);
    for wrong in [
        dead("CSeq", Some(&other_cseq)),
        dead("CSeq", Some(&format!("{n} BYE"))),
        dead("Call-ID", Some("forged@example.test")),
    ] {
        assert_eq!(e.response_recipient(&wrong), None);
        assert!(e.on_response(&wrong, NOW, &mut Lcg(1)).is_empty());
    }
    assert_eq!(e.rooms().1, 2, "nobody left");
    let r = dead("CSeq", None);
    assert!(e.response_recipient(&r).is_some());
    // … and Alice learns that Bob left.
    let parts = infos_to(&e.on_response(&r, NOW, &mut Lcg(1)), ALICE);
    assert_eq!(parts.len(), 1, "{parts:?}");
    assert!(
        parts[0].contains("ntc:part") && parts[0].contains(BOB),
        "{}",
        parts[0]
    );
    assert_eq!(e.rooms(), (3, 1));
    // Alice's registration ends.
    e.endpoint_gone(ALICE, "a1", NOW, &mut Lcg(1));
    assert_eq!(e.rooms(), (3, 0));
    // A BYE ends a dialog.
    let mut c = Ep::connect(&mut e, CAROL, "c1");
    c.command(
        &mut e,
        &xc::Command::BatchJoin {
            rooms: vec![OPEN.into()],
        },
    );
    c.cseq += 1;
    let tag = c.tag.clone();
    let bye = request(&c, "BYE", Some(&tag), "");
    assert_eq!(
        reply_of(&c.send(&mut e, &bye, NOW)).status_code(),
        Some(200)
    );
    assert_eq!(e.rooms(), (3, 0));
}

#[test]
fn room_changes_and_stored_history_are_taken_over() {
    let mut e = engine();
    let mut b = Ep::connect(&mut e, BOB, "b1");
    b.command(
        &mut e,
        &xc::Command::BatchJoin {
            rooms: vec![TEAM.into()],
        },
    );
    assert_eq!(e.rooms(), (3, 1));
    // Stored chats, out of order and twice: the history keeps them once, in order.
    let chat = |id: u64, at: u64| ChatRecord {
        room: TEAM.into(),
        chat_id: id,
        author: ALICE.into(),
        author_name: "alice".into(),
        at,
        alert: false,
        text: format!("c{id}"),
    };
    e.load_chats(vec![
        chat(7, NOW - 10),
        chat(5, NOW - 40 * 86_400),
        chat(7, NOW - 10),
        chat(6, NOW - 20),
    ]);
    let (_, ev) = b.command(
        &mut e,
        &xc::Command::History {
            room: room_url(TEAM),
            last: 2,
        },
    );
    let ids: Vec<u64> = ev
        .iter()
        .find_map(|x| match x {
            xc::Event::History(r) => Some(r[0].messages.iter().map(|m| m.chat_id).collect()),
            _ => None,
        })
        .unwrap();
    assert_eq!(ids, [6, 7]);
    // Past the retention a chat leaves the history.
    e.tick(NOW, &mut Lcg(1));
    let (_, ev) = b.command(
        &mut e,
        &xc::Command::History {
            room: room_url(TEAM),
            last: 10,
        },
    );
    assert!(ev
        .iter()
        .any(|x| matches!(x, xc::Event::History(r) if r[0].messages.len() == 2)));
    // Bob is no longer a member: he leaves Team; a new chat goes on from the stored number.
    let mut r = rooms();
    r[1].members.clear();
    e.load_rooms(r);
    assert_eq!(e.rooms(), (3, 0));
    let mut a = Ep::connect(&mut e, ALICE, "a1");
    a.command(
        &mut e,
        &xc::Command::BatchJoin {
            rooms: vec![TEAM.into()],
        },
    );
    let body = a.xc.chat(&room_url(TEAM), "next", "x").unwrap();
    let (out, _) = a.info(&mut e, &body, NOW);
    assert_eq!(persisted(&out)[0].chat_id, 8);
    assert!(infos_to(&out, BOB).is_empty());
    // A disabled room: nobody joins.
    let mut r = rooms();
    r[0].disabled = true;
    e.load_rooms(r);
    let (_, ev) = a.command(
        &mut e,
        &xc::Command::BatchJoin {
            rooms: vec![OPEN.into()],
        },
    );
    assert!(joined(&ev).is_empty());
}

/// Participants: a user who comes is announced to the endpoints joined (ntc:join, §2.2.2.2.5,
/// pp. 40–41), one who leaves too (ntc:part, §3.1.15.5, pp. 57–58); users joined on other nodes
/// count as participants (bjoin's users and ucnt) and leave with their node.
#[test]
fn participants_come_and_go_here_and_on_other_nodes() {
    let mut e = engine();
    e.set_room_owner(Box::new(|_| true));
    let mut a = Ep::connect(&mut e, ALICE, "a1");
    let (out, _) = a.command(
        &mut e,
        &xc::Command::BatchJoin {
            rooms: vec![OPEN.into()],
        },
    );
    // Alice joined: the other nodes learn it; nobody else to tell here.
    assert!(out.iter().any(
        |o| matches!(o, Out::RoomUsersToNodes(g, u) if g == OPEN && u == &vec![ALICE.to_string()])
    ));
    let mut b = Ep::connect(&mut e, BOB, "b1");
    let (out, ev) = b.command(
        &mut e,
        &xc::Command::BatchJoin {
            rooms: vec![OPEN.into()],
        },
    );
    let to_alice = infos_to(&out, ALICE);
    assert_eq!(to_alice.len(), 1);
    assert!(
        to_alice[0].contains("ntc:join") && to_alice[0].contains(BOB) && to_alice[0].contains(OPEN),
        "{}",
        to_alice[0]
    );
    assert!(infos_to(&out, BOB).iter().all(|i| !i.contains("ntc:join")));
    assert!(!joined(&ev).is_empty());
    // Carol joined on another node: Alice and Bob learn it; Carol is a participant here.
    let out = e.room_users_from_node(
        7,
        OPEN,
        vec![CAROL.into(), "not an address".into()],
        NOW,
        &mut Lcg(2),
    );
    assert_eq!(infos_to(&out, ALICE).len(), 1);
    assert_eq!(infos_to(&out, BOB).len(), 1);
    assert!(infos_to(&out, BOB)[0].contains(CAROL));
    assert!(
        !out.iter().any(|o| matches!(o, Out::RoomUsersToNodes(..))),
        "nothing changed here"
    );
    let mut c = Ep::connect(&mut e, CAROL, "c1");
    let (out, _) = c.command(
        &mut e,
        &xc::Command::BatchJoin {
            rooms: vec![OPEN.into()],
        },
    );
    let reply = infos_to(&out, CAROL).concat();
    assert!(reply.contains("urn:parlano:ma:info:ucnt\">3<"), "{reply}");
    // Carol, also here now, is no news for Alice.
    assert!(infos_to(&out, ALICE).is_empty());
    // The same again from the node: nothing new.
    assert!(infos_to(
        &e.room_users_from_node(7, OPEN, vec![CAROL.into()], NOW, &mut Lcg(2)),
        ALICE
    )
    .is_empty());
    // A room nobody knows is left out.
    assert!(e
        .room_users_from_node(
            7,
            "00000000-0000-0000-0000-000000000000",
            vec![CAROL.into()],
            NOW,
            &mut Lcg(2)
        )
        .is_empty());
    // The other node goes away: Carol is still here, so nobody left.
    assert!(infos_to(&e.node_gone(7, NOW, &mut Lcg(3)), ALICE).is_empty());
    // A user only on another node leaves with it.
    let _ = e.room_users_from_node(
        8,
        OPEN,
        vec!["sip:dave@example.test".into()],
        NOW,
        &mut Lcg(2),
    );
    let out = e.node_gone(8, NOW, &mut Lcg(3));
    let parts = infos_to(&out, ALICE);
    assert!(
        parts.len() == 1
            && parts[0].contains("ntc:part")
            && parts[0].contains("sip:dave@example.test"),
        "{parts:?}"
    );
    // Who is joined here, for a node that connects.
    assert_eq!(
        e.room_users(),
        vec![(
            OPEN.to_string(),
            vec![ALICE.to_string(), BOB.to_string(), CAROL.to_string()]
        )]
    );
}

fn xccos(cmd: &str, data: &str) -> String {
    format!(
        "<xccos ver=\"1\" envid=\"7\" xmlns=\"urn:parlano:xml:ns:xccos\"><cmd id=\"{cmd}\" seqid=\"1\"><data>{data}</data></cmd></xccos>"
    )
}

/// cmd:chansrch as in the example of §4.4 (p. 76): rooms by name, with `extended` also by
/// description; only rooms the user may join.
#[test]
fn rooms_are_found_by_name_and_description() {
    let mut e = engine();
    let mut c = Ep::connect(&mut e, CAROL, "c1");
    let ask = |c: &mut Ep, e: &mut Conferencing, q: &str| {
        let (out, _) = c.info(e, &xccos("cmd:chansrch", q), NOW);
        infos_to(&out, CAROL).concat()
    };
    let r = ask(
        &mut c,
        &mut e,
        r#"<qib qtype="BYNAME" criteria="" extended="false" />"#,
    );
    assert!(
        r.contains("rpl:chansrch") && r.contains("Lobby") && r.contains("Stage"),
        "{r}"
    );
    assert!(
        !r.contains("Team") && r.contains("<cnt value=\"2\" over=\"false\""),
        "{r}"
    );
    let r = ask(
        &mut c,
        &mut e,
        r#"<qib qtype="BYNAME" criteria="LOB" extended="false" />"#,
    );
    assert!(r.contains("Lobby") && !r.contains("Stage"), "{r}");
    let r = ask(
        &mut c,
        &mut e,
        r#"<qib qtype="BYNAME" criteria="there" extended="false" />"#,
    );
    assert!(r.contains("<cnt value=\"0\""), "{r}");
    let r = ask(
        &mut c,
        &mut e,
        r#"<qib qtype="BYNAME" criteria="there" extended="true" />"#,
    );
    assert!(r.contains("Lobby") && r.contains("<cnt value=\"1\""), "{r}");
    // Bob, a member of Team, finds it.
    let mut b = Ep::connect(&mut e, BOB, "b1");
    let (out, _) = b.info(
        &mut e,
        &xccos(
            "cmd:chansrch",
            r#"<qib qtype="BYNAME" criteria="team" extended="false" />"#,
        ),
        NOW,
    );
    assert!(infos_to(&out, BOB).concat().contains("Team"));
    // Another query type, a query without qib.
    let r = ask(&mut c, &mut e, r#"<qib qtype="BYKEYWORD" criteria="x" />"#);
    assert!(r.contains("<err") && r.contains("501"), "{r}");
    let r = ask(&mut c, &mut e, "");
    assert!(r.contains("<err") && r.contains("400"), "{r}");
}

/// cmd:bcbydate as in the example of §4.5 (pp. 76–77): words OR'd or AND'd with authors, a date
/// range, newest first, the limit; no search without the history permission.
#[test]
fn the_history_is_searched_by_words_authors_and_date() {
    let mut e = engine();
    let mut a = Ep::connect(&mut e, ALICE, "a1");
    let mut b = Ep::connect(&mut e, BOB, "b1");
    for ep in [&mut a, &mut b] {
        ep.command(
            &mut e,
            &xc::Command::BatchJoin {
                rooms: vec![OPEN.into()],
            },
        );
    }
    for (alice, text, at) in [
        (true, "Hello Joe", NOW),
        (false, "who is joe?", NOW + 10),
        (true, "bye", NOW + 20),
    ] {
        let ep = if alice { &mut a } else { &mut b };
        let body = ep.xc.chat(&room_url(OPEN), text, "x").unwrap();
        ep.info(&mut e, &body, at);
    }
    let uri = room_url(OPEN);
    let search = |a: &mut Ep, e: &mut Conferencing, cmp: &str, inner: &str, room: &str| {
        let q = format!(
            r#"<bcs cmp="{cmp}"><limit cnt="50" />{inner}<matchcase>false</matchcase><searchbkwds>false</searchbkwds><sortbkwds>false</sortbkwds><cib uri="{room}" /></bcs>"#
        );
        let (out, _) = a.info(e, &xccos("cmd:bcbydate", &q), NOW + 30);
        infos_to(&out, ALICE).concat()
    };
    let r = search(&mut a, &mut e, "OR", r#"<text mt="PP">JOE</text>"#, &uri);
    assert!(
        r.contains("rpl:bc") && r.contains("<cnt value=\"2\""),
        "{r}"
    );
    let (newer, older) = (r.find("who is joe?").unwrap(), r.find("Hello Joe").unwrap());
    assert!(newer < older, "newest first");
    let r = search(
        &mut a,
        &mut e,
        "AND",
        &format!(r#"<text mt="PP">joe</text><uib uri="{ALICE}" />"#),
        &uri,
    );
    assert!(
        r.contains("Hello Joe") && r.contains("<cnt value=\"1\""),
        "{r}"
    );
    let r = search(
        &mut a,
        &mut e,
        "OR",
        &format!(r#"<uib uri="{BOB}" />"#),
        &uri,
    );
    assert!(
        r.contains("who is joe?") && r.contains("<cnt value=\"1\""),
        "{r}"
    );
    // A date range: only the last chat; the spec's "from" of 1899 means from the start.
    let r = search(
        &mut a,
        &mut e,
        "OR",
        r#"<date from="2027-01-15T08:00:15Z" to="2099-01-01T00:00:00Z" />"#,
        &uri,
    );
    assert!(r.contains("bye") && r.contains("<cnt value=\"1\""), "{r}");
    let r = search(
        &mut a,
        &mut e,
        "OR",
        r#"<date from="1899-12-30T00:00:00.000Z" to="2099-01-01T00:00:00Z" />"#,
        &uri,
    );
    assert!(r.contains("<cnt value=\"3\" over=\"false\""), "{r}");
    // The limit.
    let (out, _) = a.info(
        &mut e,
        &xccos(
            "cmd:bcbydate",
            &format!(r#"<bcs cmp="OR"><limit cnt="1" /><cib uri="{uri}" /></bcs>"#),
        ),
        NOW + 30,
    );
    let r = infos_to(&out, ALICE).concat();
    assert!(
        r.contains("bye") && r.contains("<cnt value=\"1\" over=\"true\""),
        "{r}"
    );
    // Carol may not read Team's history; a room of another domain, no room.
    let mut c = Ep::connect(&mut e, CAROL, "c1");
    let (out, _) = c.info(
        &mut e,
        &xccos(
            "cmd:bcbydate",
            &format!(r#"<bcs cmp="OR"><cib uri="{}" /></bcs>"#, room_url(TEAM)),
        ),
        NOW,
    );
    assert!(infos_to(&out, CAROL).concat().contains("403"));
    assert!(out.iter().any(|o| matches!(o, Out::Audit(..))), "{out:?}");
    let r = search(
        &mut a,
        &mut e,
        "OR",
        "",
        "ma-chan://elsewhere.test/11111111-2222-3333-4444-555555555555",
    );
    assert!(r.contains("<err") && r.contains("400"), "{r}");
}

fn update(ep: &mut Ep, e: &mut Conferencing, attrs: &str, inner: &str) -> (Vec<Out>, String) {
    let body = xccos(
        "cmd:updatenode",
        &format!(
            r#"<chanib uri="{}" parent="" siopid="" {attrs}><audit />{inner}</chanib>"#,
            room_url(TEAM)
        ),
    );
    let (out, _) = ep.info(e, &body, NOW + 5);
    let r = infos_to(&out, ep.aor).concat();
    (out, r)
}

const TEAM_ATTRS: &str = r#"name="Team 2" description="new" behavior="NORMAL" disabled="false""#;
const SCOPED: &str = r#"<info id="urn:parlano:ma:info:visibility">SCOPED</info><prop id="urn:parlano:ma:prop:invite">False</prop>"#;

/// cmd:updatenode (§3.2.8.5, pp. 71–72): only a manager; the attributes the client must set
/// (§3.1.17.3, p. 60); role lists with A, R and X (§2.2.2.1.12–14, p. 25); the result with its
/// role lists; stored and in force at once.
#[test]
fn a_manager_changes_a_room() {
    let mut e = engine();
    let mut a = Ep::connect(&mut e, ALICE, "a1");
    let mut b = Ep::connect(&mut e, BOB, "b1");
    let mut c = Ep::connect(&mut e, CAROL, "c1");
    b.command(
        &mut e,
        &xc::Command::BatchJoin {
            rooms: vec![TEAM.into()],
        },
    );
    assert_eq!(e.rooms(), (3, 1));
    // Neither a stranger nor a member may.
    for ep in [&mut c, &mut b] {
        let (out, r) = update(ep, &mut e, TEAM_ATTRS, SCOPED);
        assert!(r.contains("<err") && r.contains("403"), "{r}");
        assert!(out
            .iter()
            .any(|o| matches!(o, Out::Audit(Audit::ChatRefused { .. }))));
        assert!(!out.iter().any(|o| matches!(o, Out::Persist(_))));
    }
    // Missing or bad attributes, bad entries, groups.
    for (attrs, inner, code) in [
        (r#"name="x" description="" behavior="NORMAL""#, "", "400"),
        (
            r#"name=" " description="" behavior="NORMAL" disabled="false""#,
            "",
            "400",
        ),
        (
            r#"name="x" description="" behavior="ODD" disabled="false""#,
            "",
            "400",
        ),
        (
            TEAM_ATTRS,
            r#"<info id="urn:parlano:ma:info:visibility">ALL</info>"#,
            "400",
        ),
        (
            TEAM_ATTRS,
            r#"<members><prins verb="Q"><uib uri="sip:carol@example.test" /></prins></members>"#,
            "400",
        ),
        (
            TEAM_ATTRS,
            r#"<members><prins verb="A"><uib uri="sip:eve@elsewhere.test" /></prins></members>"#,
            "400",
        ),
        (
            TEAM_ATTRS,
            r#"<members><prins verb="A"><gib type="3" path="DC=x" /></prins></members>"#,
            "501",
        ),
        (
            r#"name="LOBBY" description="" behavior="NORMAL" disabled="false""#,
            "",
            "409",
        ),
        (
            TEAM_ATTRS,
            r#"<managers><prins verb="R"><uib uri="sip:alice@example.test" /></prins></managers>"#,
            "409",
        ),
    ] {
        let (out, r) = update(&mut a, &mut e, attrs, inner);
        assert!(
            r.contains("<err") && r.contains(code),
            "{attrs} {inner}: {r}"
        );
        assert!(!out.iter().any(|o| matches!(o, Out::Persist(_))));
    }
    // Alice renames the room, adds Carol and removes Bob.
    let (out, r) = update(
        &mut a,
        &mut e,
        TEAM_ATTRS,
        &format!(
            r#"{SCOPED}<members><prins verb="A"><uib uri="{CAROL}" /></prins><prins verb="R"><uib uri="{BOB}" /></prins></members>"#
        ),
    );
    assert!(
        r.contains("rpl:updatenode") && r.contains("name=\"Team 2\""),
        "{r}"
    );
    let members = &r[r.find("<members>").unwrap()..r.find("</members>").unwrap()];
    assert!(
        members.contains(CAROL) && !members.contains(BOB),
        "{members}"
    );
    assert!(
        r.contains("<managers><uib uri=\"sip:alice@example.test\""),
        "{r}"
    );
    let stored = out.iter().find_map(|o| match o {
        Out::Persist(Persist::Room { room: r, .. }) => Some(r.clone()),
        _ => None,
    });
    let stored = stored.expect("stored");
    assert_eq!((stored.name.as_str(), stored.updated), ("Team 2", NOW + 5));
    assert_eq!(stored.members, vec![CAROL.to_string()]);
    assert!(out
        .iter()
        .any(|o| matches!(o, Out::Audit(Audit::RoomChanged { .. }))));
    // Bob is out at once; Carol may join.
    assert_eq!(e.rooms(), (3, 0));
    let (_, ev) = c.command(
        &mut e,
        &xc::Command::BatchJoin {
            rooms: vec![TEAM.into()],
        },
    );
    assert_eq!(joined(&ev).len(), 1);
    // X replaces a list: Bob and Carol in, then Bob alone.
    let (out, r) = update(
        &mut a,
        &mut e,
        TEAM_ATTRS,
        &format!(
            r#"<members><prins verb="X"><uib uri="{BOB}" /></prins><prins verb="X"><uib uri="{CAROL}" /></prins></members>"#
        ),
    );
    assert!(r.contains("rpl:updatenode"), "{r}");
    let stored = out.iter().find_map(|o| match o {
        Out::Persist(Persist::Room { room: r, .. }) => Some(r.members.clone()),
        _ => None,
    });
    assert_eq!(stored, Some(vec![BOB.to_string(), CAROL.to_string()]));
    // SRV-SR-38: the store does not take the next change (Bob out): it is undone, Bob is a
    // member again and the audit says so.
    let (out, _) = update(
        &mut a,
        &mut e,
        TEAM_ATTRS,
        &format!(r#"<members><prins verb="X"><uib uri="{CAROL}" /></prins></members>"#),
    );
    let change = out
        .iter()
        .find_map(|o| match o {
            Out::Persist(p @ Persist::Room { .. }) => Some(p.clone()),
            _ => None,
        })
        .expect("a room change");
    assert!(change.needs_confirmation());
    let undone = e.revert(&change);
    assert!(undone
        .iter()
        .any(|o| matches!(o, Out::Audit(Audit::NotStored { .. }))));
    let back = e
        .room_records()
        .into_iter()
        .find(|r| r.members.contains(&BOB.to_string()));
    assert!(back.is_some(), "Bob is a member again");
}
