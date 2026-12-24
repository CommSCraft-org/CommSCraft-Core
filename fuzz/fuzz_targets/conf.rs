//! Conferencing from the network (SRV-SR-09): C3P documents to the focus factory and the focus,
//! IM SDP and messages (multipart/alternative) to the IM MCU, roster subscriptions, answers to
//! our requests, then timers and endpoints that go away. Scheduled meetings: a hostile
//! scheduling command next to a stored meeting, and what the server would store loaded back.
//! Persistent chat ([MS-XCCOSIP]): a hostile XCCOS document on the channel server after a
//! join, then answers to our INFOs, timers and the endpoint going away. End-to-end meetings:
//! hostile delivery-service messages in the focus dialog after a group was made.
#![no_main]
use commscraft_sip_msg::Message;
use commscraft_core_auth::Random;
use commscraft_core_conf::{
    Answer, AvMedia, Behavior, ChatRecord, Config, Conferencing, MeetingRecord, Out, Persist, Requester,
    RoomRecord,
};

/// A media side that answers every offer (the signalling is under test, not the media); with
/// `true` its answers come later, as from a media node.
struct EchoAv(bool);

impl AvMedia for EchoAv {
    fn join(&mut self, _: u64, _: &str, offer: &[u8]) -> Result<Answer, u16> {
        if self.0 {
            return Ok(Answer::Later);
        }
        Ok(Answer::Now(String::from_utf8_lossy(offer.get(..64).unwrap_or(offer)).into_owned()))
    }
    /// The sharing MCU's answer is the hostile body itself (its direction check is under test).
    fn join_screen(&mut self, _: u64, _: &str, offer: &[u8]) -> Result<Answer, u16> {
        if self.0 {
            return Ok(Answer::Later);
        }
        Ok(Answer::Now(String::from_utf8_lossy(offer).into_owned()))
    }
    fn reoffer(&mut self, _: u64, offer: &[u8]) -> Result<Answer, u16> {
        if offer.is_empty() { Err(488) } else if self.0 { Ok(Answer::Later) } else { Ok(Answer::Now("v=0\r\n".into())) }
    }
    fn leave(&mut self, _: u64) {}
}

struct Lcg(u32);

impl Random for Lcg {
    fn next_u32(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.0
    }
}

const A: &str = "sip:alice@example.test";
const B: &str = "sip:bob@example.test";
const ID: &str = "0123456789ABCDEF";
const FACTORY: &str = "sip:alice@example.test;gruu;opaque=app:conf:focusfactory";

fn uri(kind: &str) -> String {
    uri_of(kind, ID)
}

fn uri_of(kind: &str, id: &str) -> String {
    format!("sip:alice@example.test;gruu;opaque=app:conf:{kind}:id:{id}")
}

/// The conference ID the server chose (SRV-SR-09), from the focus URI in its answer.
fn chosen_id(out: &[Out]) -> Option<String> {
    out.iter().find_map(|o| match o {
        Out::Reply(m) => {
            let b = std::str::from_utf8(&m.body).ok()?;
            let at = b.find("app:conf:focus:id:")? + "app:conf:focus:id:".len();
            let id: String = b.get(at..)?.chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
            Some(id)
        }
        _ => None,
    })
}

const AV_OFFER: &[u8] = b"--b1\r\nContent-Type: application/sdp\r\nContent-Transfer-Encoding: 7bit\r\n\r\nv=0\r\nm=audio 5000 RTP/SAVP 9\r\n\r\n--b1--\r\n";

fn msg(method: &str, to: &str, from: &str, call: &str, tag: Option<&str>, ct: &str, body: &[u8]) -> Message {
    let mut m = Message::request(method, to);
    m.push_header("Via", "SIP/2.0/TLS 192.0.2.1:5000;branch=z9hG4bK1");
    m.push_header("From", &format!("<{from}>;tag=f{call};epid=e"));
    match tag {
        Some(t) => m.push_header("To", &format!("<{to}>;tag={t}")),
        None => m.push_header("To", &format!("<{to}>")),
    }
    m.push_header("Call-ID", call);
    m.push_header("CSeq", &format!("1 {method}"));
    m.push_header("Contact", &format!("<{from};opaque=user:epid:x;gruu>"));
    m.push_header("Supported", "ms-sender, ms-benotify, ms-piggyback-first-notify");
    m.push_header("Event", "conference");
    m.push_header("Content-Type", ct);
    m.body = body.to_vec();
    m
}

fn tag_of(out: &[Out]) -> Option<String> {
    out.iter().find_map(|o| match o {
        Out::Reply(m) => m.to().ok().flatten()?.param("tag").map(str::to_string),
        _ => None,
    })
}

const ADD: &str = "<request xmlns=\"urn:ietf:params:xml:ns:cccp\" requestId=\"1\" from=\"sip:alice@example.test\" to=\"sip:alice@example.test;gruu;opaque=app:conf:focusfactory\"><addConference><ci:conference-info xmlns:ci=\"urn:ietf:params:xml:ns:conference-info\" xmlns:msci=\"http://schemas.microsoft.com/rtc/2005/08/confinfoextensions\" entity=\"\"><ci:conference-description><msci:conference-id>0123456789ABCDEF</msci:conference-id><msci:admission-policy>openAuthenticated</msci:admission-policy></ci:conference-description></ci:conference-info></addConference></request>";

const MEETING: &str = "<request xmlns=\"urn:ietf:params:xml:ns:cccp\" requestId=\"1\" from=\"sip:alice@example.test\" to=\"sip:alice@example.test;gruu;opaque=app:conf:focusfactory\"><addConference><ci:conference-info xmlns:ci=\"urn:ietf:params:xml:ns:conference-info\" xmlns:msci=\"http://schemas.microsoft.com/rtc/2005/08/confinfoextensions\" entity=\"\"><ci:conference-description><ci:subject>s</ci:subject><msci:conference-id>MEETING1</msci:conference-id><msci:expiry-time>1970-01-01T01:00:00Z</msci:expiry-time><msci:admission-policy>openAuthenticated</msci:admission-policy></ci:conference-description><msci:conference-view><msci:entity-view entity=\"chat\"/><msci:entity-view entity=\"data-conf\"/></msci:conference-view></ci:conference-info></addConference></request>";

fn join_body(user: &str) -> String {
    format!("<request xmlns=\"urn:ietf:params:xml:ns:cccp\" requestId=\"2\" from=\"{user}\" to=\"x\"><addUser><ci:user xmlns:ci=\"urn:ietf:params:xml:ns:conference-info\" entity=\"{user}\"><ci:roles><ci:entry>presenter</ci:entry></ci:roles><ci:endpoint entity=\"{{11111111-2222-3333-4444-555555555555}}\"><clientInfo><lobby-capable>true</lobby-capable></clientInfo></ci:endpoint></ci:user></addUser></request>")
}

const SDP: &[u8] = b"v=0\r\nm=message 5060 sip null\r\na=accept-types:text/plain\r\n";

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&kind, rest)) = data.split_first() else {
        return;
    };
    // Content-Type and body, split at the first 0xff.
    let (ct, body) = match rest.iter().position(|b| *b == 0xff) {
        Some(i) => (
            String::from_utf8_lossy(rest.get(..i).unwrap_or_default()).into_owned(),
            rest.get(i + 1..).unwrap_or_default(),
        ),
        None => ("text/plain".to_string(), rest),
    };
    if kind & 0xe0 == 0xe0 {
        pchat(kind, body);
        return;
    }
    let mut c = Conferencing::new(Config {
        fqdn: "cs01.example.test".into(),
        domains: vec!["example.test".into()],
        ..Config::default()
    });
    // The A/V MCU's signalling with a media side that answers every offer.
    c.enable_av(Box::new(EchoAv(kind & 0x40 != 0)), 4);
    let mut rng = Lcg(u32::from(kind));
    let a = Requester { aor: A, epid: "e", gruu: None };
    let b = Requester { aor: B, epid: "e", gruu: None };
    let (Some(factory), Some(focus_t), Some(chat_t)) =
        (c.target(FACTORY), c.target(&uri("focus")), c.target(&uri("chat")))
    else {
        return;
    };
    if kind & 1 == 0 && kind & 0x10 != 0 {
        // A scheduled meeting, then a hostile scheduling command (getConference,
        // modifyConference, deleteConference …) next to it; what was stored loads back.
        let mut stored: Vec<MeetingRecord> = Vec::new();
        for (t, b) in [(1, MEETING.as_bytes()), (2, body)] {
            for o in c.on_request(&factory, &msg("SERVICE", FACTORY, A, "s", None, "application/cccp+xml", b), &a, t, &mut rng) {
                // SRV-SR-38: the store may refuse a change; the state before comes back.
                if let Out::Persist(p) = &o {
                    if kind & 0x20 != 0 && p.needs_confirmation() {
                        let _ = c.revert(p);
                        continue;
                    }
                }
                match o {
                    Out::Persist(Persist::Insert(m)) => stored.push(*m),
                    Out::Persist(Persist::Replace { meeting, .. }) => {
                        stored.retain(|s| !s.conference_id.eq_ignore_ascii_case(&meeting.conference_id));
                        stored.push(*meeting);
                    }
                    Out::Persist(Persist::Delete { conference_id, .. }) => {
                        stored.retain(|s| !s.conference_id.eq_ignore_ascii_case(&conference_id));
                    }
                    _ => {}
                }
            }
        }
        let _ = c.tick(1_000_000_000, &mut rng);
        let mut again = Conferencing::new(Config {
            fqdn: "cs01.example.test".into(),
            domains: vec!["example.test".into()],
            ..Config::default()
        });
        again.load_meetings(stored, &|_| true);
        let _ = again.tick(2, &mut rng);
        return;
    }
    if kind & 1 == 0 {
        // A hostile addConference.
        let _ = c.on_request(&factory, &msg("SERVICE", FACTORY, A, "s", None, "application/cccp+xml", body), &a, 1, &mut rng);
        let _ = c.tick(1_000_000, &mut rng);
        return;
    }
    let added = c.on_request(&factory, &msg("SERVICE", FACTORY, A, "s", None, "application/cccp+xml", ADD.replace("</ci:conference-description>", "</ci:conference-description><msci:conference-view><msci:entity-view entity=\"chat\"/><msci:entity-view entity=\"audio-video\"/><msci:entity-view entity=\"applicationsharing\"/></msci:conference-view>").as_bytes()), &a, 1, &mut rng);
    if kind & 0x40 != 0 {
        av(&mut c, &added, &ct, body, &mut rng);
        return;
    }
    let ja = c.on_request(&focus_t, &msg("INVITE", &uri("focus"), A, "fa", None, "application/cccp+xml", join_body(A).as_bytes()), &a, 1, &mut rng);
    // Locked first: B waits in the lobby, and the hostile INFO below meets a lobby.
    if kind & 8 != 0 {
        if let Some(t) = tag_of(&ja) {
            let lock = format!("<request xmlns=\"urn:ietf:params:xml:ns:cccp\" requestId=\"3\" from=\"{A}\" to=\"x\"><modifyConferenceLock><conferenceKeys confEntity=\"{}\"/><locked>true</locked></modifyConferenceLock></request>", uri("focus"));
            let _ = c.on_request(&focus_t, &msg("INFO", &uri("focus"), A, "fa", Some(&t), "application/cccp+xml", lock.as_bytes()), &a, 1, &mut rng);
        }
    }
    // A hostile join or a valid one.
    let jb_body = if kind & 2 == 0 { body.to_vec() } else { join_body(B).into_bytes() };
    let jb = c.on_request(&focus_t, &msg("INVITE", &uri("focus"), B, "fb", None, "application/cccp+xml", &jb_body), &b, 1, &mut rng);
    // End-to-end meetings (SRV-SR-54): A makes a group, then hostile delivery-service
    // messages of B (perhaps in the lobby) and of A.
    if kind & 0x20 != 0 {
        use commscraft_e2ee::wire::{DsMessage, DS_TYPE};
        c.enable_e2ee();
        if let (Some(ta), Some(tb)) = (tag_of(&ja), tag_of(&jb)) {
            let join = DsMessage::Join { key_package: vec![1; 8] }.encode();
            let created = DsMessage::Created { epoch: 0 }.encode();
            for (who, call, t, m) in [
                (&a, "fa", &ta, &join[..]),
                (&a, "fa", &ta, &created[..]),
                (&b, "fb", &tb, body),
                (&a, "fa", &ta, body),
            ] {
                let _ = c.on_request(&focus_t, &msg("INFO", &uri("focus"), who.aor, call, Some(t), DS_TYPE, m), who, 2, &mut rng);
            }
        }
        let _ = c.endpoint_gone(A, "e", 3, &mut rng);
        let _ = c.tick(1_000_000, &mut rng);
    }
    let _ = c.on_request(&focus_t, &msg("SUBSCRIBE", &uri("focus"), B, "sb", None, "", b""), &b, 1, &mut rng);
    let ca = c.on_request(&chat_t, &msg("INVITE", &uri("chat"), A, "ca", None, "application/sdp", SDP), &a, 1, &mut rng);
    let sdp_b: &[u8] = if kind & 4 == 0 { body } else { SDP };
    let _ = c.on_request(&chat_t, &msg("INVITE", &uri("chat"), B, "cb", None, "application/sdp", sdp_b), &b, 1, &mut rng);
    if let Some(t) = tag_of(&ca) {
        // A hostile message (any content type, multipart included) and a typing INFO.
        let out = c.on_request(&chat_t, &msg("MESSAGE", &uri("chat"), A, "ca", Some(&t), &ct, body), &a, 2, &mut rng);
        for o in &out {
            if let Out::Send { msg: m, .. } = o {
                let mut r = Message::response(u16::from(kind) + 200, "x");
                for v in m.header_values("Via") {
                    r.push_header("Via", v);
                }
                let _ = c.on_response(&r, 2, &mut rng);
            }
        }
        let _ = c.on_request(&chat_t, &msg("INFO", &uri("chat"), A, "ca", Some(&t), &ct, body), &a, 2, &mut rng);
    }
    if let Some(t) = tag_of(&ja) {
        let _ = c.on_request(&focus_t, &msg("INFO", &uri("focus"), A, "fa", Some(&t), "application/cccp+xml", body), &a, 2, &mut rng);
    }
    if let Some(t) = tag_of(&jb) {
        let _ = c.on_request(&focus_t, &msg("BYE", &uri("focus"), B, "fb", Some(&t), "", b""), &b, 3, &mut rng);
    }
    let _ = c.endpoint_gone(A, "e", 4, &mut rng);
    let _ = c.tick(20, &mut rng);
    let _ = c.tick(1_000_000, &mut rng);
});

/// The A/V MCU: A joins the focus with the server's ID, then a hostile INVITE (any content
/// type and body) to the A/V MCU, a valid one, a hostile re-INVITE, UPDATE and BYE, a media
/// failure, timers and the endpoint going away.
fn av(c: &mut Conferencing, added: &[Out], ct: &str, body: &[u8], rng: &mut Lcg) {
    let Some(id) = chosen_id(added) else { return };
    let (focus, av) = (uri_of("focus", &id), uri_of("audio-video", &id));
    let (Some(focus_t), Some(av_t)) = (c.target(&focus), c.target(&av)) else { return };
    let a = Requester { aor: A, epid: "e", gruu: None };
    let ja = c.on_request(&focus_t, &msg("INVITE", &focus, A, "fa", None, "application/cccp+xml", join_body(A).as_bytes()), &a, 1, rng);
    let _ = c.on_request(&av_t, &msg("INVITE", &av, A, "h", None, ct, body), &a, 1, rng);
    // The application sharing MCU: a hostile offer, and a sharer's then a viewer's offer with
    // the hostile body after the role (the role parser and the answer's direction check).
    let share = uri_of("applicationsharing", &id);
    if let Some(as_t) = c.target(&share) {
        let _ = c.on_request(&as_t, &msg("INVITE", &share, A, "s1", None, ct, body), &a, 1, rng);
        for role in ["sharer", "viewer"] {
            let mut offer = format!("v=0\r\nm=applicationsharing 0 TCP/RTP/AVP 127\r\na=x-applicationsharing-role:{role}\r\n").into_bytes();
            offer.extend_from_slice(body);
            let _ = c.on_request(&as_t, &msg("INVITE", &share, A, role, None, "application/sdp", &offer), &a, 1, rng);
        }
    }
    let invite = msg("INVITE", &av, A, "v", None, "multipart/alternative;boundary=\"b1\"", AV_OFFER);
    let mut ok = c.on_request(&av_t, &invite, &a, 1, rng);
    // A media node's answer: the SDP, a refusal, a CANCEL, too late, or the node is lost.
    let waiting = ok.iter().find_map(|o| match o {
        Out::AvPending(l) => Some(*l),
        _ => None,
    });
    if let Some(leg) = waiting {
        let pick = body.last().copied().unwrap_or(0);
        ok = match pick % 5 {
            0 => c.av_answered(leg, Ok(String::from_utf8_lossy(body).into_owned()), 1, rng),
            1 => c.av_answered(leg, Err(u16::from(pick) + 300), 1, rng),
            2 => {
                let mut cancel = msg("CANCEL", &av, A, "v", None, "", b"");
                if pick & 0x80 != 0 {
                    cancel.push_header("X", "y");
                }
                c.on_request(&av_t, &cancel, &a, 1, rng)
            }
            3 => {
                let (replies, rest) = c.av_late(100, rng);
                replies.into_iter().map(|(_, o)| o).chain(rest).collect()
            }
            // A lost node's legs at once (this one and a neighbour, which may not exist).
            _ => {
                let (replies, rest) = c.av_lost(&[leg, leg.wrapping_add(1)], 1, rng);
                replies.into_iter().map(|(_, o)| o).chain(rest).collect()
            }
        };
        // An answer nobody waits for any more.
        let _ = c.av_answered(leg, Ok("v=0\r\n".into()), 2, rng);
    }
    if let Some(t) = tag_of(&ok) {
        let _ = c.on_request(&av_t, &msg("INVITE", &av, A, "v", Some(&t), ct, body), &a, 2, rng);
        let _ = c.on_request(&av_t, &msg("UPDATE", &av, A, "v", Some(&t), ct, body), &a, 2, rng);
        let _ = c.on_request(&focus_t, &msg("SUBSCRIBE", &focus, A, "sa", None, "", b""), &a, 2, rng);
        // A hostile command in the focus dialog while audio runs (modifyEndpointMedia,
        // modifyConference with filter rules …).
        if let Some(ft) = tag_of(&ja) {
            let _ = c.on_request(&focus_t, &msg("INFO", &focus, A, "fa", Some(&ft), "application/cccp+xml", body), &a, 2, rng);
        }
        if body.first().is_some_and(|b| b & 1 == 0) {
            let _ = c.on_request(&av_t, &msg("BYE", &av, A, "v", Some(&t), "", b""), &a, 3, rng);
        }
    }
    let _ = c.av_failed(u64::from(body.first().copied().unwrap_or(0)), 3, rng);
    let _ = c.tick(20_000, rng);
    let _ = c.endpoint_gone(A, "e", 4, rng);
    let _ = c.tick(1_000_000, rng);
}

const ROOM: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

fn pchat(kind: u8, body: &[u8]) {
    let mut c = Conferencing::new(Config {
        fqdn: "cs01.example.test".into(),
        domains: vec!["example.test".into()],
        persistent_chat: true,
        chat_retention: Some(10),
        ..Config::default()
    });
    c.load_rooms(vec![RoomRecord {
        guid: ROOM.into(),
        domain: "example.test".into(),
        name: "Team".into(),
        description: String::new(),
        behavior: if kind & 2 == 0 { Behavior::Normal } else { Behavior::Auditorium },
        open: kind & 4 == 0,
        disabled: false,
        created: 0,
        updated: 0,
        members: vec![B.into()],
        managers: vec![A.into()],
        presenters: Vec::new(),
        last_chat_id: 5,
    }]);
    // A room owned by another node: chats go there (Out::ChatToOwner).
    if kind & 0x10 != 0 {
        c.set_room_owner(Box::new(|_| false));
    }
    let mut rng = Lcg(u32::from(kind));
    let server = "sip:alice@example.test;gruu;opaque=app:pchat:server";
    let pool = "sip:alice@example.test;gruu;opaque=app:pchat:pool";
    let to = if kind & 8 == 0 { server } else { pool };
    let Some(t) = c.target(to) else { return };
    let a = Requester { aor: A, epid: "e", gruu: None };
    let out = c.on_request(&t, &msg("INVITE", to, A, "p", None, "application/sdp", SDP), &a, 1, &mut rng);
    let Some(tag) = tag_of(&out) else { return };
    let join = format!("<xccos ver=\"1\" envid=\"1\" xmlns=\"urn:parlano:xml:ns:xccos\"><cmd id=\"cmd:bjoin\" seqid=\"1\"><data><chanib uri=\"ma-chan://example.test/{ROOM}\"/><chanid key=\"3\" value=\"{ROOM}\" domain=\"example.test\"/></data></cmd></xccos>");
    let mut sent = Vec::new();
    for (i, b) in [join.as_bytes(), body, body].into_iter().enumerate() {
        let m = msg("INFO", to, A, "p", Some(&tag), "text/plain", b);
        for o in c.on_request(&t, &m, &a, 2 + i as u64, &mut rng) {
            if let Out::Send { msg, .. } = o {
                sent.push(msg);
            }
        }
    }
    // Answers to what we sent: a code from the input.
    let code = 200 + u16::from(kind & 0x1f) * 13;
    for m in sent {
        let mut r = Message::response(code, "x");
        for v in m.header_values("Via") {
            r.push_header("Via", v);
        }
        let _ = c.on_response(&r, 9, &mut rng);
    }
    // Chats from other nodes (posted to the owner, accepted by it) with the input as text.
    let rec = ChatRecord {
        room: ROOM.into(),
        chat_id: u64::from(kind),
        author: if kind & 1 == 0 { B.into() } else { String::from_utf8_lossy(body).into_owned() },
        author_name: "b".into(),
        at: 3,
        alert: kind & 0x20 != 0,
        text: String::from_utf8_lossy(body).into_owned(),
    };
    let _ = c.chat_from_node(rec.clone(), (1, u64::from(kind)), 3, &mut rng);
    let _ = c.chat_from_owner(rec.clone(), (1, 1), 4, &mut rng);
    let _ = c.chat_from_owner(rec, (1, 1), 5, &mut rng);
    // Participants from other nodes: the input's lines as users.
    let users: Vec<String> = String::from_utf8_lossy(body).lines().map(str::to_string).collect();
    let _ = c.room_users_from_node(u64::from(kind & 3), ROOM, users, 6, &mut rng);
    let _ = c.room_users();
    let _ = c.node_gone(u64::from(kind & 1), 7, &mut rng);
    let _ = c.tick(100, &mut rng);
    let _ = c.endpoint_gone(A, "e", 101, &mut rng);
    let _ = c.rooms();
}
