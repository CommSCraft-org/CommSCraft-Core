#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;
use commscraft_conf as client;

struct Lcg(u32);

impl Random for Lcg {
    fn next_u32(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.0
    }
}

const NOW: u64 = 1_800_000_000;
const ID: &str = "0123456789ABCDEF0123456789ABCDEF";

fn engine() -> Conferencing {
    Conferencing::new(Config {
        fqdn: "cs01.example.test".into(),
        domains: vec!["example.test".into()],
        ..Config::default()
    })
}

fn who<'a>(aor: &'a str, epid: &'a str) -> Requester<'a> {
    Requester {
        aor,
        epid,
        gruu: None,
    }
}

fn request(method: &str, uri: &str, from: &str, call_id: &str, to_tag: Option<&str>) -> Message {
    let mut m = Message::request(method, uri);
    m.push_header("Via", "SIP/2.0/TLS 192.0.2.1:4320;branch=z9hG4bKclient");
    m.push_header("From", &format!("<{from}>;tag=ft{call_id};epid=e1"));
    match to_tag {
        Some(t) => m.push_header("To", &format!("<{uri}>;tag={t}")),
        None => m.push_header("To", &format!("<{uri}>")),
    }
    m.push_header("Call-ID", call_id);
    m.push_header("CSeq", &format!("1 {method}"));
    m.push_header("Contact", &format!("<{from};opaque=user:epid:x;gruu>"));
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

fn status(out: &[Out]) -> u16 {
    reply_of(out).status_code().unwrap()
}

fn c3p_answer(out: &[Out]) -> client::Response {
    client::parse_response(std::str::from_utf8(&reply_of(out).body).unwrap()).unwrap()
}

fn to_tag(m: &Message) -> String {
    m.to().unwrap().unwrap().param("tag").unwrap().to_string()
}

const ALICE: &str = "sip:alice@example.test";
const FACTORY: &str = "sip:alice@example.test;gruu;opaque=app:conf:focusfactory";

/// The ID of the (one) conference: the server chose it.
fn uri_id(e: &Conferencing) -> String {
    e.conferences
        .values()
        .next()
        .map(|c| c.id.clone())
        .unwrap_or_default()
}

fn focus(e: &Conferencing) -> String {
    format!(
        "sip:alice@example.test;gruu;opaque=app:conf:focus:id:{}",
        uri_id(e)
    )
}

fn chat(e: &Conferencing) -> String {
    format!(
        "sip:alice@example.test;gruu;opaque=app:conf:chat:id:{}",
        uri_id(e)
    )
}

fn create(e: &mut Conferencing, body: String) -> Vec<Out> {
    let mut m = request("SERVICE", FACTORY, ALICE, "svc", None);
    m.push_header("Content-Type", c3p::CONTENT_TYPE);
    m.body = body.into_bytes();
    let t = e.target(FACTORY).unwrap();
    let seed = e.len() as u32 + 1;
    e.on_request(&t, &m, &who(ALICE, "e1"), NOW, &mut Lcg(seed))
}

fn create_chat(e: &mut Conferencing) {
    let body = client::add_conference(1, ALICE, FACTORY, ID, &[client::McuType::Chat]).unwrap();
    let out = create(e, body);
    let r = c3p_answer(&out);
    assert_eq!(r.code, client::Code::Success);
    let f = r.conference.unwrap();
    assert_eq!(f, focus(e));
    // SRV-SR-09: 128 random bits of the server, not the client's conference-id.
    assert_eq!(uri_id(e).len(), 32);
    assert_ne!(uri_id(e), ID);
}

/// `aor` joins the focus; returns the focus dialog's To tag.
fn join(e: &mut Conferencing, aor: &str, epid: &str, call_id: &str) -> (u16, Vec<Out>) {
    join_as(e, &who(aor, epid), call_id)
}

fn join_as(e: &mut Conferencing, w: &Requester<'_>, call_id: &str) -> (u16, Vec<Out>) {
    let aor = w.aor;
    let body = client::add_user_join(
        2,
        aor,
        &focus(e),
        "{11111111-2222-3333-4444-555555555555}",
        client::Role::Presenter,
    )
    .unwrap();
    let mut m = request("INVITE", &focus(e), aor, call_id, None);
    m.push_header("Content-Type", c3p::CONTENT_TYPE);
    m.body = body.into_bytes();
    let t = e.target(&focus(e)).unwrap();
    let out = e.on_request(&t, &m, w, NOW, &mut Lcg(2));
    (status(&out), out)
}

fn join_chat(e: &mut Conferencing, aor: &str, epid: &str, call_id: &str, sender: bool) -> Vec<Out> {
    let mut m = request("INVITE", &chat(e), aor, call_id, None);
    if sender {
        m.push_header("Supported", "ms-sender");
    }
    m.push_header("Content-Type", "application/sdp");
    m.body = b"v=0\r\nm=message 5060 sip null\r\na=accept-types:text/plain text/html\r\n".to_vec();
    let t = e.target(&chat(e)).unwrap();
    e.on_request(&t, &m, &who(aor, epid), NOW, &mut Lcg(3))
}

#[test]
fn only_conference_uris_of_our_domains_are_targets() {
    let f = format!("sip:alice@example.test;gruu;opaque=app:conf:focus:id:{ID}");
    let t = target(&f, &["example.test".into()]).unwrap();
    assert_eq!(t.kind, Kind::Focus);
    assert_eq!(t.organizer, ALICE);
    assert_eq!(t.id, ID);
    assert_eq!(
        target(FACTORY, &["example.test".into()]).unwrap().kind,
        Kind::FocusFactory
    );
    assert!(target(&f, &["other.test".into()]).is_none());
    assert!(target(
        "sip:alice@example.test;gruu;opaque=user:epid:x",
        &["example.test".into()]
    )
    .is_none());
    assert!(target(
        "sip:alice@example.test;gruu;opaque=app:conf:focus:id:A-B",
        &["example.test".into()]
    )
    .is_none());
    let av = target(
        "sip:alice@example.test;gruu;opaque=app:conf:audio-video:id:ABCDEFGH",
        &["example.test".into()],
    )
    .unwrap();
    assert_eq!(av.kind, Kind::AudioVideo);
    let sharing = target(
        "sip:alice@example.test;gruu;opaque=app:conf:applicationsharing:id:ABCDEFGH",
        &["example.test".into()],
    )
    .unwrap();
    assert_eq!(sharing.kind, Kind::AppSharing);
    let other = target(
        "sip:alice@example.test;gruu;opaque=app:conf:data-conf:id:ABCDEFGH",
        &["example.test".into()],
    )
    .unwrap();
    assert_eq!(other.kind, Kind::Other);
}

#[test]
fn a_conference_is_created_only_by_its_organizer() {
    let mut e = engine();
    let body = client::add_conference(1, ALICE, FACTORY, ID, &[client::McuType::Chat]).unwrap();
    let mut m = request("SERVICE", FACTORY, "sip:mallory@example.test", "svc", None);
    m.body = body.into_bytes();
    let t = e.target(FACTORY).unwrap();
    let out = e.on_request(
        &t,
        &m,
        &who("sip:mallory@example.test", "e9"),
        NOW,
        &mut Lcg(1),
    );
    assert_eq!(status(&out), 403);
    assert!(out
        .iter()
        .any(|o| matches!(o, Out::Audit(Audit::Refused { .. }))));
    assert!(e.is_empty());
}

#[test]
fn unavailable_mcu_types_and_bad_documents_are_refused() {
    let mut e = engine();
    let body = client::add_conference(
        1,
        ALICE,
        FACTORY,
        ID,
        &[client::McuType::Chat, client::McuType::AudioVideo],
    )
    .unwrap();
    let r = c3p_answer(&create(&mut e, body));
    assert_eq!(r.code, client::Code::Failure);
    assert_eq!(r.reason.as_deref(), Some("mcuTypeNotAvailable"));
    let anon = client::add_conference(1, ALICE, FACTORY, ID, &[client::McuType::Chat])
        .unwrap()
        .replace("openAuthenticated", "anonymous");
    let r = c3p_answer(&create(&mut e, anon));
    assert_eq!(r.reason.as_deref(), Some("anonymousUsersNotAllowed"));
    let short = client::add_conference(1, ALICE, FACTORY, ID, &[client::McuType::Chat])
        .unwrap()
        .replace(ID, "ABC");
    let r = c3p_answer(&create(&mut e, short));
    assert_eq!(r.reason.as_deref(), Some("invalidConferenceId"));
    assert_eq!(status(&create(&mut e, "<request/>".into())), 400);
    // Two commands in one request.
    let two = client::add_conference(1, ALICE, FACTORY, ID, &[client::McuType::Chat])
        .unwrap()
        .replace("</addConference>", "</addConference><getConferences/>");
    assert_eq!(status(&create(&mut e, two)), 400);
    // A document with a DTD is never read.
    let dtd = format!("<!DOCTYPE x [<!ENTITY a \"b\">]>{}", "<request/>");
    assert_eq!(status(&create(&mut e, dtd)), 400);
    assert!(e.is_empty());
}

#[test]
fn a_conference_id_is_unique_and_the_number_per_organizer_bounded() {
    let mut e = Conferencing::new(Config {
        fqdn: "cs01.example.test".into(),
        domains: vec!["example.test".into()],
        max_per_organizer: 2,
        ..Config::default()
    });
    create_chat(&mut e);
    let again = client::add_conference(1, ALICE, FACTORY, ID, &[client::McuType::Chat]).unwrap();
    let r = c3p_answer(&create(&mut e, again));
    assert_eq!(r.reason.as_deref(), Some("conferenceExistsAlready"));
    let second =
        client::add_conference(1, ALICE, FACTORY, "SECONDCONF1", &[client::McuType::Chat]).unwrap();
    assert_eq!(
        c3p_answer(&create(&mut e, second)).code,
        client::Code::Success
    );
    // A repeated random ID never replaces a running conference.
    let mut m = request("SERVICE", FACTORY, ALICE, "svc", None);
    m.body = client::add_conference(1, ALICE, FACTORY, "OTHERCONF12", &[client::McuType::Chat])
        .unwrap()
        .into_bytes();
    let t = e.target(FACTORY).unwrap();
    let out = e.on_request(&t, &m, &who(ALICE, "e1"), NOW, &mut Lcg(1));
    assert_eq!(c3p_answer(&out).reason.as_deref(), Some("otherFailure"));
    assert_eq!(e.len(), 2);
    let third =
        client::add_conference(1, ALICE, FACTORY, "THIRDCONF12", &[client::McuType::Chat]).unwrap();
    let r = c3p_answer(&create(&mut e, third));
    assert_eq!(r.reason.as_deref(), Some("maxConferencesExceeded"));
}

#[test]
fn joining_grants_at_most_the_allowed_role_and_needs_admission() {
    let mut e = engine();
    create_chat(&mut e);
    let (code, out) = join(&mut e, ALICE, "e1", "f1");
    assert_eq!(code, 200);
    assert_eq!(c3p_answer(&out).role.as_deref(), Some("presenter"));
    let ok = reply_of(&out);
    assert_eq!(
        ok.single("Session-Expires").unwrap(),
        Some("7200;refresher=uac")
    );
    assert!(ok.single("Contact").unwrap().unwrap().contains(";isfocus"));
    // The client asks for presenter; autopromote "company" grants it.
    let (_, out) = join(&mut e, "sip:bob@example.test", "e2", "f2");
    assert_eq!(c3p_answer(&out).role.as_deref(), Some("presenter"));
    // addUser for somebody else.
    let body = client::add_user_join(
        3,
        "sip:carol@example.test",
        &focus(&e),
        "{11111111-2222-3333-4444-555555555555}",
        client::Role::Attendee,
    )
    .unwrap();
    let mut m = request("INVITE", &focus(&e), "sip:mallory@example.test", "f3", None);
    m.body = body.into_bytes();
    let t = e.target(&focus(&e)).unwrap();
    let out = e.on_request(
        &t,
        &m,
        &who("sip:mallory@example.test", "e3"),
        NOW,
        &mut Lcg(4),
    );
    assert_eq!(status(&out), 403);
}

#[test]
fn a_closed_conference_admits_only_its_invitees_and_a_full_one_declines() {
    let mut e = Conferencing::new(Config {
        fqdn: "cs01.example.test".into(),
        domains: vec!["example.test".into()],
        max_users: 2,
        ..Config::default()
    });
    let body = client::add_conference(1, ALICE, FACTORY, ID, &[client::McuType::Chat])
        .unwrap()
        .replace("openAuthenticated", "closedAuthenticated")
        .replace(
            "</ci:conference-description>",
            "</ci:conference-description><ci:users><ci:user entity=\"sip:bob@example.test\"><ci:roles><ci:entry>attendee</ci:entry></ci:roles></ci:user><ci:user entity=\"sip:carol@example.test\"><ci:roles><ci:entry>attendee</ci:entry></ci:roles></ci:user></ci:users>",
        );
    assert_eq!(
        c3p_answer(&create(&mut e, body)).code,
        client::Code::Success
    );
    assert_eq!(join(&mut e, "sip:mallory@example.test", "e9", "x").0, 403);
    assert_eq!(join(&mut e, ALICE, "e1", "f1").0, 200);
    let (code, out) = join(&mut e, "sip:bob@example.test", "e2", "f2");
    assert_eq!(code, 200);
    // Preset as attendee, autopromote stays as the client asked for: company.
    assert_eq!(c3p_answer(&out).role.as_deref(), Some("presenter"));
    assert_eq!(join(&mut e, "sip:carol@example.test", "e3", "f3").0, 603);
}

#[test]
fn the_chat_and_the_roster_need_a_joined_focus() {
    let mut e = engine();
    create_chat(&mut e);
    assert_eq!(status(&join_chat(&mut e, ALICE, "e1", "c1", true)), 403);
    let mut sub = request("SUBSCRIBE", &focus(&e), ALICE, "s1", None);
    sub.push_header("Event", "conference");
    let t = e.target(&focus(&e)).unwrap();
    let out = e.on_request(&t, &sub, &who(ALICE, "e1"), NOW, &mut Lcg(5));
    assert_eq!(status(&out), 403);
    join(&mut e, ALICE, "e1", "f1");
    let out = e.on_request(&t, &sub, &who(ALICE, "e1"), NOW, &mut Lcg(5));
    assert_eq!(status(&out), 200);
    // Without piggyback the full document comes as a NOTIFY.
    assert!(out.iter().any(|o| matches!(o, Out::Send { msg, .. }
        if msg.method() == Some("NOTIFY")
        && std::str::from_utf8(&msg.body).unwrap().contains("state=\"full\""))));
    assert_eq!(status(&join_chat(&mut e, ALICE, "e1", "c1", true)), 200);
}

#[test]
fn a_request_in_a_foreign_dialog_is_refused() {
    let mut e = engine();
    create_chat(&mut e);
    join(&mut e, ALICE, "e1", "f1");
    join(&mut e, "sip:bob@example.test", "e2", "f2");
    let out = join_chat(&mut e, ALICE, "e1", "c1", true);
    let tag = to_tag(reply_of(&out));
    join_chat(&mut e, "sip:bob@example.test", "e2", "c2", true);
    // Bob sends a MESSAGE with Alice's Call-ID and tags: not his dialog.
    let mut m = request("MESSAGE", &chat(&e), ALICE, "c1", Some(&tag));
    m.push_header("Content-Type", "text/plain");
    m.body = b"spoofed".to_vec();
    let t = e.target(&chat(&e)).unwrap();
    let out = e.on_request(&t, &m, &who("sip:bob@example.test", "e2"), NOW, &mut Lcg(6));
    assert_eq!(status(&out), 481);
    assert!(!out.iter().any(|o| matches!(o, Out::Send { .. })));
    // A wrong To tag in Alice's own dialog as well.
    let mut m = request("MESSAGE", &chat(&e), ALICE, "c1", Some("wrong"));
    m.body = b"x".to_vec();
    let out = e.on_request(&t, &m, &who(ALICE, "e1"), NOW, &mut Lcg(6));
    assert_eq!(status(&out), 481);
}

fn message(e: &mut Conferencing, tag: &str, ctype: &str, body: &[u8]) -> Vec<Out> {
    let mut m = request("MESSAGE", &chat(e), ALICE, "c1", Some(tag));
    m.push_header("Content-Type", ctype);
    m.body = body.to_vec();
    let t = e.target(&chat(e)).unwrap();
    e.on_request(&t, &m, &who(ALICE, "e1"), NOW, &mut Lcg(7))
}

fn forwarded(out: &[Out]) -> Vec<(String, Message)> {
    out.iter()
        .filter_map(|o| match o {
            Out::Send { aor, msg, .. } if msg.method() == Some("MESSAGE") => {
                Some((aor.clone(), msg.clone()))
            }
            _ => None,
        })
        .collect()
}

fn three_in_chat(e: &mut Conferencing, bob_sender: bool) -> String {
    create_chat(e);
    join(e, ALICE, "e1", "f1");
    join(e, "sip:bob@example.test", "e2", "f2");
    join(e, "sip:carol@example.test", "e3", "f3");
    let tag = to_tag(reply_of(&join_chat(e, ALICE, "e1", "c1", true)));
    join_chat(e, "sip:bob@example.test", "e2", "c2", bob_sender);
    join_chat(e, "sip:carol@example.test", "e3", "c3", true);
    tag
}

#[test]
fn a_multipart_message_is_cut_to_what_a_participant_takes() {
    let mut e = engine();
    let tag = three_in_chat(&mut e, true);
    let body = b"preamble\r\n--b1\r\nContent-Type: text/rtf\r\nContent-Transfer-Encoding: binary\r\n\r\n{\\rtf1 x}\r\n--b1\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: binary\r\n\r\nHallo\r\n--b1--\r\n";
    let out = message(&mut e, &tag, "multipart/alternative; boundary=\"b1\"", body);
    assert_eq!(status(&out), 202);
    let f = forwarded(&out);
    assert_eq!(f.len(), 2);
    for (_, m) in &f {
        assert_eq!(
            m.single("Content-Type").unwrap(),
            Some("text/plain; charset=UTF-8")
        );
        assert_eq!(m.body, b"Hallo");
        assert!(m.single("Ms-Sender").unwrap().is_some());
    }
    // A part in another transfer encoding is never decoded: nobody gets it, 415 in the IMDN.
    let b64 = b"--b1\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\nSGFsbG8=\r\n--b1--\r\n";
    let out = message(&mut e, &tag, "multipart/alternative; boundary=b1", b64);
    assert!(forwarded(&out).is_empty());
    let imdn = out
        .iter()
        .find_map(|o| match o {
            Out::Send { msg, .. } if msg.method() == Some("BENOTIFY") => Some(msg.clone()),
            _ => None,
        })
        .unwrap();
    let parsed = client::parse_imdn(std::str::from_utf8(&imdn.body).unwrap()).unwrap();
    assert_eq!(parsed.failures.len(), 2);
    assert!(parsed.failures.iter().all(|(_, s)| *s == 415));
}

#[test]
fn without_ms_sender_only_plain_text_arrives_with_the_sender_in_front() {
    let mut e = engine();
    let tag = three_in_chat(&mut e, false);
    let out = message(&mut e, &tag, "text/plain", b"Hallo");
    let bob = forwarded(&out)
        .into_iter()
        .find(|(a, _)| a == "sip:bob@example.test")
        .unwrap()
        .1;
    assert_eq!(bob.body, b"alice@example.test: Hallo");
    assert!(bob.single("Ms-Sender").unwrap().is_none());
    let out = message(&mut e, &tag, "text/html", b"<b>x</b>");
    assert!(!forwarded(&out)
        .iter()
        .any(|(a, _)| a == "sip:bob@example.test"));
}

#[test]
fn the_imdn_follows_the_answers_and_large_messages_are_refused() {
    let mut e = engine();
    let tag = three_in_chat(&mut e, true);
    let out = message(&mut e, &tag, "text/plain", b"Hallo");
    assert_eq!(reply_of(&out).single("Message-Id").unwrap(), Some("1"));
    let f = forwarded(&out);
    assert_eq!(f.len(), 2);
    let mut rng = Lcg(8);
    // Bob answers 200, Carol 480: the IMDN names Carol only.
    let mut ok = response(&f[0].1, 200, "OK", None);
    ok.push_header("Via", f[0].1.header_values("Via").next().unwrap());
    let answer = |m: &Message, code| response(m, code, "x", None);
    let (bob, carol) = if f[0].0.contains("bob") {
        (&f[0].1, &f[1].1)
    } else {
        (&f[1].1, &f[0].1)
    };
    // SRV-SR-46: Carol's branch with Bob's Call-ID, or another CSeq, is no answer from Carol.
    let mut crossed = answer(carol, 480);
    crossed
        .headers
        .retain(|h| !h.name.eq_ignore_ascii_case("Call-ID"));
    crossed.push_header("Call-ID", bob.call_id().unwrap().unwrap());
    let mut later = answer(carol, 480);
    later
        .headers
        .retain(|h| !h.name.eq_ignore_ascii_case("CSeq"));
    later.push_header("CSeq", "999999 MESSAGE");
    let before = e.participants();
    for wrong in [&crossed, &later] {
        assert_eq!(e.response_recipient(wrong), None);
        assert!(e.on_response(wrong, NOW, &mut rng).is_empty());
    }
    assert_eq!(e.participants(), before, "nobody left");
    assert_eq!(
        e.response_recipient(&answer(carol, 480)).as_deref(),
        Some("sip:carol@example.test")
    );
    assert!(Conferencing::owns_response(&answer(bob, 200)));
    assert!(e.on_response(&answer(bob, 200), NOW, &mut rng).is_empty());
    let before = e.participants();
    let out = e.on_response(&answer(carol, 480), NOW, &mut rng);
    let imdns: Vec<&Message> = out
        .iter()
        .filter_map(|o| match o {
            Out::Send { msg, .. }
                if msg
                    .header_values("Content-Type")
                    .any(|c| c.contains("ms-imdn")) =>
            {
                Some(msg)
            }
            _ => None,
        })
        .collect();
    let [imdn] = imdns[..] else { panic!("{out:?}") };
    let imdn = imdn.clone();
    // Carol's endpoint is gone (480): she leaves the conference.
    assert_eq!(e.participants(), before - 1);
    let parsed = client::parse_imdn(std::str::from_utf8(&imdn.body).unwrap()).unwrap();
    assert_eq!(parsed.message_id, 1);
    assert_eq!(
        parsed.failures,
        [("sip:carol@example.test".to_string(), 480)]
    );
    // A second answer to the same branch changes nothing.
    assert!(e.on_response(&answer(carol, 200), NOW, &mut rng).is_empty());
    let big = vec![b'x'; 33 * 1024];
    assert_eq!(status(&message(&mut e, &tag, "text/plain", &big)), 413);
}

#[test]
fn an_unrefreshed_session_ends_with_a_bye_and_leaves_the_roster() {
    let mut e = engine();
    create_chat(&mut e);
    join(&mut e, ALICE, "e1", "f1");
    let mut sub = request("SUBSCRIBE", &focus(&e), ALICE, "s1", None);
    sub.push_header("Event", "conference");
    sub.push_header("Supported", "ms-benotify");
    let t = e.target(&focus(&e)).unwrap();
    e.on_request(&t, &sub, &who(ALICE, "e1"), NOW, &mut Lcg(5));
    join(&mut e, "sip:bob@example.test", "e2", "f2");
    join_chat(&mut e, "sip:bob@example.test", "e2", "c2", true);
    // Bob's chat session (600 s) runs out first; his focus dialog stays.
    let out = e.tick(NOW + 600 + 33, &mut Lcg(9));
    assert!(out.iter().any(|o| matches!(o, Out::Send { aor, msg, .. }
        if aor == "sip:bob@example.test" && msg.method() == Some("BYE"))));
    assert!(out.iter().any(|o| matches!(o, Out::Send { aor, msg, .. }
        if aor == ALICE && msg.method() == Some("BENOTIFY"))));
    assert_eq!(e.participants(), 2);
    // Alice refreshes nothing either: after 7200 s everyone is gone, the subscription with them.
    let out = e.tick(NOW + 7200 + 33, &mut Lcg(9));
    assert_eq!(
        out.iter()
            .filter(|o| matches!(o, Out::Send { msg, .. } if msg.method() == Some("BYE")))
            .count(),
        2
    );
    // Her roster subscription (3600 s) had run out as well.
    assert_eq!(e.participants(), 0);
    let out = e.tick(NOW + 7200 + 33 + 601, &mut Lcg(9));
    assert!(out
        .iter()
        .any(|o| matches!(o, Out::Audit(Audit::Ended { .. }))));
    assert!(e.is_empty());
}

#[test]
fn the_history_is_bounded_and_only_for_the_first_forty_seconds() {
    let mut e = engine();
    create_chat(&mut e);
    join(&mut e, ALICE, "e1", "f1");
    let tag = to_tag(reply_of(&join_chat(&mut e, ALICE, "e1", "c1", true)));
    for _ in 0..40 {
        let out = message(&mut e, &tag, "text/plain", b"x");
        assert_eq!(status(&out), 200, "alone: 200, no IMDN");
    }
    join(&mut e, "sip:bob@example.test", "e2", "f2");
    let out = join_chat(&mut e, "sip:bob@example.test", "e2", "c2", true);
    assert_eq!(forwarded(&out).len(), HISTORY_MESSAGES);
    // Later joiners get nothing.
    let k = key(ALICE, &uri_id(&e));
    if let Some(c) = e.conferences.get_mut(&k) {
        c.chat_started = Some(NOW - 41);
    }
    join(&mut e, "sip:carol@example.test", "e3", "f3");
    let out = join_chat(&mut e, "sip:carol@example.test", "e3", "c3", true);
    assert!(forwarded(&out).is_empty());
}

#[test]
fn mime_pick_reads_only_bounded_binary_parts() {
    let body = b"--x\r\nContent-Type: text/html\r\n\r\n<b>a</b>\r\n--x\r\nContent-Type: text/plain\r\n\r\na\r\n--x--";
    let (t, b) = mime::pick("multipart/alternative; boundary=x", body, |t| {
        t == "text/plain"
    })
    .unwrap();
    assert_eq!(t, "text/plain");
    assert_eq!(b, b"a");
    assert!(mime::pick("multipart/alternative", body, |_| true).is_none());
    let long = format!("multipart/alternative; boundary={}", "b".repeat(71));
    assert!(mime::pick(&long, body, |_| true).is_none());
}

// ----- control commands and lobby (P4 (3a)) -----------------------------------------------

const BOB: &str = "sip:bob@example.test";
const CAROL: &str = "sip:carol@example.test";

/// A conference without automatic promotion: only alice (organizer) is presenter.
fn create_plain(e: &mut Conferencing) {
    let body = client::add_conference(1, ALICE, FACTORY, ID, &[client::McuType::Chat])
        .unwrap()
        .replace(">32768<", ">0<");
    assert_eq!(c3p_answer(&create(e, body)).code, client::Code::Success);
}

/// Joins and returns the focus dialog's To tag.
fn joined(e: &mut Conferencing, aor: &str, epid: &str, call_id: &str) -> String {
    let (code, out) = join(e, aor, epid, call_id);
    assert_eq!(code, 200, "{out:?}");
    to_tag(reply_of(&out))
}

fn info(e: &mut Conferencing, aor: &str, call_id: &str, tag: &str, body: String) -> Vec<Out> {
    let mut m = request("INFO", &focus(e), aor, call_id, Some(tag));
    m.push_header("Content-Type", c3p::CONTENT_TYPE);
    m.body = body.into_bytes();
    let t = e.target(&focus(e)).unwrap();
    e.on_request(&t, &m, &who(aor, "e"), NOW, &mut Lcg(7))
}

/// Subscribes with the first document in the 200 OK; returns that document.
fn roster_of(e: &mut Conferencing, aor: &str, epid: &str, call_id: &str) -> String {
    let mut m = request("SUBSCRIBE", &focus(e), aor, call_id, None);
    m.push_header("Event", "conference");
    m.push_header("Supported", "ms-piggyback-first-notify, ms-benotify");
    let t = e.target(&focus(e)).unwrap();
    let out = e.on_request(&t, &m, &who(aor, epid), NOW, &mut Lcg(8));
    assert_eq!(status(&out), 200);
    String::from_utf8(reply_of(&out).body.clone()).unwrap()
}

fn sends_to<'a>(out: &'a [Out], aor: &str) -> Vec<&'a Message> {
    out.iter()
        .filter_map(|o| match o {
            Out::Send { aor: a, msg, .. } if a == aor => Some(msg),
            _ => None,
        })
        .collect()
}

#[test]
fn a_locked_conference_holds_newcomers_in_the_lobby() {
    let mut e = engine();
    create_plain(&mut e);
    let ta = joined(&mut e, ALICE, "e1", "fa");
    let _ = roster_of(&mut e, ALICE, "e1", "sa");
    let lock = client::modify_conference_lock(5, ALICE, &focus(&e), true).unwrap();
    let out = info(&mut e, ALICE, "fa", &ta, lock);
    let r = c3p_answer(&out);
    assert_eq!(
        (r.code, r.command.as_str()),
        (client::Code::Success, "modifyConferenceLock")
    );
    assert!(out.iter().any(|o| matches!(
        o,
        Out::Audit(Audit::Control {
            action: "locked",
            ..
        })
    )));
    // Alice's roster follows: locked, the settings with lobby-capable.
    let n = sends_to(&out, ALICE);
    let doc = String::from_utf8(n[0].body.clone()).unwrap();
    assert!(doc.contains("<msci:locked>true</msci:locked>") && doc.contains("lobby-capable>true"));
    // Bob joins: on-hold; his roster names only himself, no MCU, no lock state.
    let tb = joined(&mut e, BOB, "e2", "fb");
    let lobby_doc = roster_of(&mut e, BOB, "e2", "sb");
    assert!(
        lobby_doc.contains("<status>on-hold</status>"),
        "{lobby_doc}"
    );
    assert!(!lobby_doc.contains(ALICE) || lobby_doc.matches(ALICE).count() == 1);
    assert!(!lobby_doc.contains("user entity=\"sip:alice"));
    assert!(!lobby_doc.contains("app:conf:chat") && !lobby_doc.contains("locked"));
    // In the lobby: no chat, no commands.
    assert_eq!(status(&join_chat(&mut e, BOB, "e2", "cb", true)), 403);
    let cmd = client::modify_conference_lock(6, BOB, &focus(&e), false).unwrap();
    assert_eq!(status(&info(&mut e, BOB, "fb", &tb, cmd)), 403);
    // A client that cannot wait in the lobby is refused.
    let body = client::add_user_join(
        2,
        CAROL,
        &focus(&e),
        "{11111111-2222-3333-4444-555555555555}",
        client::Role::Attendee,
    )
    .unwrap()
    .replace(">true</lobby-capable>", ">false</lobby-capable>");
    let mut m = request("INVITE", &focus(&e), CAROL, "fc", None);
    m.body = body.into_bytes();
    let t = e.target(&focus(&e)).unwrap();
    assert_eq!(
        status(&e.on_request(&t, &m, &who(CAROL, "e3"), NOW, &mut Lcg(2))),
        403
    );
    // The organizer is never held.
    let (code, _) = join(&mut e, ALICE, "e9", "fa2");
    assert_eq!(code, 200);
    // Alice admits bob: success, his subscription gets the full roster, alice sees him connected.
    let grant =
        client::set_lobby_access(7, ALICE, &focus(&e), &[BOB.into(), CAROL.into()], true).unwrap();
    let out = info(&mut e, ALICE, "fa", &ta, grant);
    let body = String::from_utf8(reply_of(&out).body.clone()).unwrap();
    assert!(
        body.contains("<status reason=\"success\"><userEntity>sip:bob@example.test</userEntity>"),
        "{body}"
    );
    assert!(body.contains(
        "<status reason=\"userDoesntExist\"><userEntity>sip:carol@example.test</userEntity>"
    ));
    let to_bob = sends_to(&out, BOB);
    let full = String::from_utf8(to_bob[0].body.clone()).unwrap();
    assert!(
        full.contains("app:conf:chat") && full.contains("user entity=\"sip:alice"),
        "{full}"
    );
    assert!(sends_to(&out, ALICE)
        .iter()
        .any(|m| String::from_utf8_lossy(&m.body).contains("<status>connected</status>")));
    // Again: alreadyGranted; bob may chat now.
    let grant = client::set_lobby_access(8, ALICE, &focus(&e), &[BOB.into()], true).unwrap();
    let body = String::from_utf8(
        reply_of(&info(&mut e, ALICE, "fa", &ta, grant))
            .body
            .clone(),
    )
    .unwrap();
    assert!(body.contains("alreadyGranted"));
    assert_eq!(status(&join_chat(&mut e, BOB, "e2", "cb", true)), 200);
}

#[test]
fn a_user_denied_in_the_lobby_is_sent_away_with_the_reason() {
    let mut e = engine();
    create_plain(&mut e);
    let ta = joined(&mut e, ALICE, "e1", "fa");
    let lock = client::modify_conference_lock(5, ALICE, &focus(&e), true).unwrap();
    let _ = info(&mut e, ALICE, "fa", &ta, lock);
    let _ = joined(&mut e, BOB, "e2", "fb");
    let _ = roster_of(&mut e, BOB, "e2", "sb");
    let deny = client::set_lobby_access(6, ALICE, &focus(&e), &[BOB.into()], false).unwrap();
    let out = info(&mut e, ALICE, "fa", &ta, deny);
    let to_bob = sends_to(&out, BOB);
    let methods: Vec<_> = to_bob
        .iter()
        .map(|m| m.method().unwrap().to_string())
        .collect();
    // The subscription ends before the dialog (§3.8.5.1).
    assert_eq!(methods, ["NOTIFY", "BYE"]);
    for m in &to_bob {
        assert_eq!(
            m.single("Reason").unwrap(),
            Some("SIP;text=\"Participant Denied\"")
        );
    }
    assert!(to_bob[0]
        .single("subscription-state")
        .unwrap()
        .unwrap()
        .starts_with("terminated"));
    assert_eq!(e.participants(), 1);
}

#[test]
fn control_commands_are_for_presenters_and_never_raise_oneself() {
    let mut e = engine();
    create_plain(&mut e);
    let ta = joined(&mut e, ALICE, "e1", "fa");
    let tb = joined(&mut e, BOB, "e2", "fb");
    let _ = joined(&mut e, CAROL, "e3", "fc");
    let f = focus(&e);
    let refused = |e: &mut Conferencing, body: String| {
        let out = info(e, BOB, "fb", &tb, body);
        assert!(out
            .iter()
            .any(|o| matches!(o, Out::Audit(Audit::Refused { .. }))));
        c3p_answer(&out).reason
    };
    // Bob is an attendee: no lock, no end, no lobby, no roles for others or himself up.
    for body in [
        client::modify_conference_lock(1, BOB, &f, true).unwrap(),
        client::end_conference(2, BOB, &f).unwrap(),
        client::set_lobby_access(3, BOB, &f, &[CAROL.into()], true).unwrap(),
        client::modify_user_roles(4, BOB, &f, CAROL, client::Role::Presenter).unwrap(),
        client::modify_user_roles(5, BOB, &f, BOB, client::Role::Presenter).unwrap(),
        client::delete_user(6, BOB, &f, CAROL).unwrap(),
    ] {
        assert_eq!(refused(&mut e, body).as_deref(), Some("unauthorized"));
    }
    // Alice makes bob presenter; he still cannot demote or eject the organizer.
    let out = info(
        &mut e,
        ALICE,
        "fa",
        &ta,
        client::modify_user_roles(7, ALICE, &f, BOB, client::Role::Presenter).unwrap(),
    );
    let r = c3p_answer(&out);
    assert_eq!(r.code, client::Code::Success);
    assert!(String::from_utf8_lossy(&reply_of(&out).body).contains("<entry>presenter</entry>"));
    assert_eq!(
        refused(
            &mut e,
            client::modify_user_roles(8, BOB, &f, ALICE, client::Role::Attendee).unwrap()
        )
        .as_deref(),
        Some("unauthorized")
    );
    assert_eq!(
        refused(&mut e, client::delete_user(9, BOB, &f, ALICE).unwrap()).as_deref(),
        Some("unauthorized")
    );
    // As presenter he removes carol: BYE with the reason, she is gone.
    let out = info(
        &mut e,
        BOB,
        "fb",
        &tb,
        client::delete_user(10, BOB, &f, CAROL).unwrap(),
    );
    assert_eq!(c3p_answer(&out).code, client::Code::Success);
    let bye = sends_to(&out, CAROL);
    assert_eq!(bye[0].method(), Some("BYE"));
    assert_eq!(
        bye[0].single("Reason").unwrap(),
        Some("SIP;text=\"Participant Removed\"")
    );
    assert_eq!(e.participants(), 2);
    // Unknown users, other conferences, endpoint keys, unknown commands, anonymous.
    let r = c3p_answer(&info(
        &mut e,
        BOB,
        "fb",
        &tb,
        client::delete_user(11, BOB, &f, CAROL).unwrap(),
    ));
    assert_eq!(r.reason.as_deref(), Some("userDoesntExist"));
    let other = f.replace(&uri_id(&e), "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
    let r = c3p_answer(&info(
        &mut e,
        BOB,
        "fb",
        &tb,
        client::modify_conference_lock(12, BOB, &other, true).unwrap(),
    ));
    assert_eq!(r.reason.as_deref(), Some("conferenceDoesntExist"));
    let with_ep = client::delete_user(13, BOB, &f, ALICE)
        .unwrap()
        .replace("userEntity=", "endpointEntity=\"{1}\" userEntity=");
    assert_eq!(
        c3p_answer(&info(&mut e, BOB, "fb", &tb, with_ep))
            .reason
            .as_deref(),
        Some("requestMalformed")
    );
    let two_roles = client::modify_user_roles(14, BOB, &f, BOB, client::Role::Attendee)
        .unwrap()
        .replace(
            "<entry>attendee</entry>",
            "<entry>attendee</entry><entry>presenter</entry>",
        );
    assert_eq!(
        c3p_answer(&info(&mut e, BOB, "fb", &tb, two_roles))
            .reason
            .as_deref(),
        Some("requestMalformed")
    );
    let unknown = client::end_conference(15, BOB, &f)
        .unwrap()
        .replace("deleteConference", "getConference");
    assert_eq!(
        c3p_answer(&info(&mut e, BOB, "fb", &tb, unknown))
            .reason
            .as_deref(),
        Some("notSupported")
    );
    let anonymous = client::modify_conference_options(
        16,
        BOB,
        &f,
        false,
        &client::MeetingOptions {
            admission: client::schedule::Admission::Anonymous,
            autopromote: 0,
            pstn_lobby_bypass: false,
        },
    )
    .unwrap();
    assert_eq!(
        c3p_answer(&info(&mut e, BOB, "fb", &tb, anonymous))
            .reason
            .as_deref(),
        Some("otherFailure")
    );
    // Options: closed admission and promotion of everyone take effect.
    let options = client::modify_conference_options(
        17,
        BOB,
        &f,
        false,
        &client::MeetingOptions {
            admission: client::schedule::Admission::ClosedAuthenticated,
            autopromote: client::AUTOPROMOTE_EVERYONE,
            pstn_lobby_bypass: false,
        },
    )
    .unwrap();
    assert_eq!(
        c3p_answer(&info(&mut e, BOB, "fb", &tb, options)).code,
        client::Code::Success
    );
    let c = e.conferences.values().next().unwrap();
    assert_eq!(
        (c.admission, c.autopromote),
        (Admission::ClosedAuthenticated, c3p::PROMOTE_EVERYONE)
    );
    // An attendee may leave by deleting himself.
    let _ = info(
        &mut e,
        ALICE,
        "fa",
        &ta,
        client::modify_user_roles(18, ALICE, &f, BOB, client::Role::Attendee).unwrap(),
    );
    let out = info(
        &mut e,
        BOB,
        "fb",
        &tb,
        client::delete_user(19, BOB, &f, BOB).unwrap(),
    );
    assert_eq!(c3p_answer(&out).code, client::Code::Success);
    assert_eq!(e.participants(), 1);
}

#[test]
fn ending_the_conference_ejects_everyone_but_keeps_it() {
    let mut e = engine();
    create_plain(&mut e);
    let ta = joined(&mut e, ALICE, "e1", "fa");
    let _ = joined(&mut e, BOB, "e2", "fb");
    let _ = join_chat(&mut e, BOB, "e2", "cb", true);
    let end = client::end_conference(3, ALICE, &focus(&e)).unwrap();
    let out = info(&mut e, ALICE, "fa", &ta, end);
    assert_eq!(c3p_answer(&out).code, client::Code::Success);
    assert_eq!(
        sends_to(&out, BOB)
            .iter()
            .filter(|m| m.method() == Some("BYE"))
            .count(),
        2
    );
    assert_eq!(
        sends_to(&out, ALICE)
            .iter()
            .filter(|m| m.method() == Some("BYE"))
            .count(),
        1
    );
    assert_eq!((e.len(), e.participants()), (1, 0));
    // It can be joined again (§3.9: the provisioning state stays).
    assert_eq!(join(&mut e, BOB, "e2", "fb2").0, 200);
}

// ----- scheduled and static meetings ([MS-CONFPRO] §2.2.2–2.2.3, §3.2.5–3.2.6) ----------

use client::schedule as sch;

fn service(e: &mut Conferencing, from: &str, body: String, now: u64) -> Vec<Out> {
    let mut m = request("SERVICE", FACTORY, from, "svc", None);
    m.push_header("Content-Type", c3p::CONTENT_TYPE);
    m.body = body.into_bytes();
    let t = e.target(FACTORY).unwrap();
    let seed = e.len() as u32 + 7;
    e.on_request(&t, &m, &who(from, "e1"), now, &mut Lcg(seed))
}

fn body_of(out: &[Out]) -> String {
    String::from_utf8(reply_of(out).body.clone()).unwrap()
}

fn meetings_in(out: &[Out]) -> (client::Response, Vec<sch::Meeting>) {
    sch::parse_meetings(&body_of(out)).unwrap()
}

fn persisted(out: &[Out]) -> Vec<&Persist> {
    out.iter()
        .filter_map(|o| match o {
            Out::Persist(p) => Some(p),
            _ => None,
        })
        .collect()
}

fn spec(id: &str, expiry: u64) -> sch::MeetingSpec {
    sch::MeetingSpec {
        conference_id: id.into(),
        subject: "Weekly <review> & plan".into(),
        expiry,
        admission: sch::Admission::ClosedAuthenticated,
        extras: sch::Extras {
            autopromote: Some(0),
            locked: Some(true),
            users: vec![("sip:bob@example.test".into(), true), (ALICE.into(), true)],
        },
    }
}

const MEETING: &str = "TPDD8VYG";

#[test]
fn a_scheduled_meeting_is_created_listed_read_changed_and_deleted() {
    let mut e = engine();
    let expiry = NOW + 3600;
    // The client asks for chat, A/V, sharing and web conferencing: a meeting keeps its views.
    let out = service(
        &mut e,
        ALICE,
        sch::schedule_conference(1, ALICE, FACTORY, &spec(MEETING, expiry)).unwrap(),
        NOW,
    );
    assert_eq!(status(&out), 200);
    let r = c3p_answer(&out);
    assert_eq!(r.code, client::Code::Success, "{}", body_of(&out));
    assert_eq!(r.conference.as_deref(), Some(focus(&e).as_str()));
    // SRV-SR-09: the URI carries 128 random bits of the server.
    assert_eq!(uri_id(&e).len(), 32);
    let Persist::Insert(rec) = persisted(&out)[0] else {
        panic!("no insert");
    };
    assert_eq!(rec.conference_id, MEETING);
    assert_eq!(rec.version, 1);
    assert_eq!(rec.expiry, Some(expiry));
    assert_eq!(rec.admission, "closedAuthenticated");
    assert!(rec.locked);
    // The organizer is implicit ([MS-CONFPRO] §2.2.1.4, p. 16).
    assert_eq!(rec.users, vec![("sip:bob@example.test".to_string(), true)]);
    let views: Vec<&str> = rec.views.iter().map(|(t, _)| t.as_str()).collect();
    assert_eq!(
        views,
        ["chat", "audio-video", "applicationsharing", "data-conf"]
    );
    assert!(out.iter().any(|o| matches!(
        o,
        Out::Audit(Audit::Meeting {
            action: "scheduled",
            ..
        })
    )));

    let out = service(
        &mut e,
        ALICE,
        sch::get_conferences(2, ALICE, FACTORY, false).unwrap(),
        NOW,
    );
    let (r, list) = meetings_in(&out);
    assert_eq!(r.code, client::Code::Success);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].conference_id, MEETING);
    assert_eq!(list[0].version, Some(1));
    assert_eq!(list[0].admission, Some(sch::Admission::ClosedAuthenticated));
    assert_eq!(list[0].subject.as_deref(), Some("Weekly <review> & plan"));
    assert_eq!(list[0].focus.as_deref(), Some(focus(&e).as_str()));
    assert!(body_of(&out).contains("static=\"false\""));

    let out = service(
        &mut e,
        ALICE,
        sch::get_conference(3, ALICE, FACTORY, MEETING).unwrap(),
        NOW,
    );
    let (r, details) = meetings_in(&out);
    assert_eq!(r.code, client::Code::Success);
    assert_eq!(details[0].expiry, sch::xs_datetime(expiry));
    assert!(body_of(&out).contains("state=\"full\""));
    assert!(body_of(&out)
        .contains("<user entity=\"sip:bob@example.test\"><roles><entry>presenter</entry>"));
    assert!(!body_of(&out).contains("is-active"));

    // modifyConference over the version the client read; a stale version is refused.
    let mut changed = spec(MEETING, NOW + 7200);
    changed.subject = "Moved".into();
    changed.admission = sch::Admission::OpenAuthenticated;
    changed.extras.locked = Some(false);
    let out = service(
        &mut e,
        ALICE,
        sch::modify_conference(4, ALICE, FACTORY, 1, &changed).unwrap(),
        NOW + 10,
    );
    assert_eq!(
        c3p_answer(&out).code,
        client::Code::Success,
        "{}",
        body_of(&out)
    );
    assert!(body_of(&out).contains("version=\"2\""));
    let Persist::Replace {
        meeting, expected, ..
    } = persisted(&out)[0]
    else {
        panic!("no replace");
    };
    assert_eq!((*expected, meeting.version), (1, 2));
    assert_eq!(meeting.subject.as_deref(), Some("Moved"));
    assert_eq!(meeting.updated, NOW + 10);
    let out = service(
        &mut e,
        ALICE,
        sch::modify_conference(5, ALICE, FACTORY, 1, &changed).unwrap(),
        NOW,
    );
    assert_eq!(c3p_answer(&out).reason.as_deref(), Some("invalidVersion"));
    assert!(persisted(&out).is_empty());

    let out = service(
        &mut e,
        ALICE,
        sch::delete_conference(6, ALICE, FACTORY, MEETING, false).unwrap(),
        NOW,
    );
    assert_eq!(c3p_answer(&out).code, client::Code::Success);
    assert!(matches!(
        persisted(&out).as_slice(),
        [Persist::Delete { organizer, conference_id, previous: Some(_) }]
            if organizer == ALICE && conference_id == MEETING
    ));
    assert!(e.is_empty());
    let out = service(
        &mut e,
        ALICE,
        sch::delete_conference(7, ALICE, FACTORY, MEETING, false).unwrap(),
        NOW,
    );
    assert_eq!(
        c3p_answer(&out).reason.as_deref(),
        Some("conferenceDoesNotExist")
    );
}

#[test]
fn a_static_meeting_is_one_per_user_and_needs_the_static_flag() {
    let mut e = engine();
    let out = service(
        &mut e,
        ALICE,
        sch::schedule_static(1, ALICE, FACTORY, "WJ7UVUYO").unwrap(),
        NOW,
    );
    assert_eq!(
        c3p_answer(&out).code,
        client::Code::Success,
        "{}",
        body_of(&out)
    );
    let Persist::Insert(rec) = persisted(&out)[0] else {
        panic!("no insert");
    };
    assert!(rec.is_static && rec.expiry.is_none());
    let out = service(
        &mut e,
        ALICE,
        sch::schedule_static(2, ALICE, FACTORY, "OTHER123").unwrap(),
        NOW,
    );
    assert_eq!(
        c3p_answer(&out).reason.as_deref(),
        Some("maxStaticMeetingsExceeded")
    );
    let out = service(
        &mut e,
        ALICE,
        sch::get_conferences(3, ALICE, FACTORY, true).unwrap(),
        NOW,
    );
    let (_, list) = meetings_in(&out);
    assert_eq!(list.len(), 1);
    assert!(list[0].static_meeting);
    let out = service(
        &mut e,
        ALICE,
        sch::get_conferences(4, ALICE, FACTORY, false).unwrap(),
        NOW,
    );
    assert!(meetings_in(&out).1.is_empty());
    // Static meetings are not modified (§2.2.2.2, p. 20).
    let out = service(
        &mut e,
        ALICE,
        sch::modify_conference(5, ALICE, FACTORY, 1, &spec("WJ7UVUYO", NOW + 60)).unwrap(),
        NOW,
    );
    assert_eq!(
        c3p_answer(&out).reason.as_deref(),
        Some("invalidStaticMeetingRequest")
    );
    let out = service(
        &mut e,
        ALICE,
        sch::delete_conference(6, ALICE, FACTORY, "WJ7UVUYO", false).unwrap(),
        NOW,
    );
    assert_eq!(
        c3p_answer(&out).reason.as_deref(),
        Some("staticFlagDoesntMatch")
    );
    let out = service(
        &mut e,
        ALICE,
        sch::delete_conference(7, ALICE, FACTORY, "WJ7UVUYO", true).unwrap(),
        NOW,
    );
    assert_eq!(c3p_answer(&out).code, client::Code::Success);
    assert!(e.is_empty());
}

fn raw(command: &str) -> String {
    format!(
        "<request xmlns=\"{}\" xmlns:ci=\"{}\" xmlns:msci=\"{}\" requestId=\"9\" from=\"{ALICE}\" to=\"{FACTORY}\">{command}</request>",
        c3p::NS_CCCP,
        c3p::NS_CI,
        c3p::NS_MSCI
    )
}

fn add_raw(desc_extra: &str, view: &str) -> String {
    raw(&format!(
        "<addConference><ci:conference-info entity=\"\"><ci:conference-description><msci:conference-id>RAWMEET1</msci:conference-id><msci:expiry-time>{}</msci:expiry-time><msci:admission-policy>openAuthenticated</msci:admission-policy>{desc_extra}</ci:conference-description>{view}</ci:conference-info></addConference>",
        commscraft_xml::xs_datetime(NOW + 600).unwrap()
    ))
}

#[test]
fn scheduling_refuses_bad_foreign_and_too_many_requests() {
    let mut e = Conferencing::new(Config {
        fqdn: "cs01.example.test".into(),
        domains: vec!["example.test".into()],
        max_meetings_per_organizer: 2,
        ..Config::default()
    });
    let reason =
        |e: &mut Conferencing, body: String| c3p_answer(&service(e, ALICE, body, NOW)).reason;
    // The expiry time must lie ahead and within the bound.
    for expiry in [NOW, NOW - 60, NOW + 368 * 86_400] {
        let body = sch::schedule_conference(1, ALICE, FACTORY, &spec("EXPIRY01", expiry)).unwrap();
        assert_eq!(
            reason(&mut e, body).as_deref(),
            Some("invalidExpiryTime"),
            "{expiry}"
        );
    }
    let mut anon = spec("ANONYMO1", NOW + 60);
    anon.admission = sch::Admission::Anonymous;
    let body = sch::schedule_conference(1, ALICE, FACTORY, &anon).unwrap();
    assert_eq!(
        reason(&mut e, body).as_deref(),
        Some("anonymousUsersNotAllowed")
    );
    // Only the organizer himself.
    let body = sch::get_conferences(1, "sip:bob@example.test", FACTORY, false).unwrap();
    let out = service(&mut e, "sip:bob@example.test", body, NOW);
    assert_eq!(status(&out), 403);
    // Too large XML of the organizer: refused with the reason of §2.2.3.1, p. 23–24.
    let big = format!(
        "<msci:organizer-roaming-data><x>{}</x></msci:organizer-roaming-data>",
        "a".repeat(9000)
    );
    assert_eq!(
        reason(&mut e, add_raw(&big, "")).as_deref(),
        Some("organizerRoamingDataTooLarge")
    );
    let big = format!(
        "<msci:notification-data><x>{}</x></msci:notification-data>",
        "a".repeat(9000)
    );
    assert_eq!(
        reason(&mut e, add_raw(&big, "")).as_deref(),
        Some("notificationDataTooLarge")
    );
    let view = format!(
        "<msci:conference-view><msci:entity-view entity=\"data-conf\"><msci:entity-settings><s xmlns=\"urn:s\">{}</s></msci:entity-settings></msci:entity-view></msci:conference-view>",
        "a".repeat(5000)
    );
    assert_eq!(
        reason(&mut e, add_raw("", &view)).as_deref(),
        Some("entitySettingsTooLarge")
    );
    // Duplicate Conference-Id (any case), then the per-organizer bound.
    let body = sch::schedule_conference(1, ALICE, FACTORY, &spec("FIRST001", NOW + 60)).unwrap();
    assert_eq!(reason(&mut e, body), None);
    let body = sch::schedule_conference(1, ALICE, FACTORY, &spec("first001", NOW + 60)).unwrap();
    assert_eq!(
        reason(&mut e, body).as_deref(),
        Some("conferenceExistsAlready")
    );
    let body = sch::schedule_conference(1, ALICE, FACTORY, &spec("SECOND01", NOW + 60)).unwrap();
    assert_eq!(reason(&mut e, body), None);
    let body = sch::schedule_conference(1, ALICE, FACTORY, &spec("THIRD001", NOW + 60)).unwrap();
    assert_eq!(
        reason(&mut e, body).as_deref(),
        Some("maxConferencesExceeded")
    );
    // Unknown meetings and commands without a key.
    let body = sch::get_conference(1, ALICE, FACTORY, "NOTTHERE").unwrap();
    assert_eq!(
        reason(&mut e, body).as_deref(),
        Some("conferenceDoesNotExist")
    );
    assert_eq!(
        reason(&mut e, raw("<getEncryptionKey/>")).as_deref(),
        Some("otherFailure")
    );
    assert_eq!(
        reason(&mut e, raw("<getConference/>")).as_deref(),
        Some("conferenceDoesNotExist")
    );
    // Nothing of the refused requests was kept.
    assert_eq!(e.len(), 2);
}

#[test]
fn stored_xml_is_rewritten_by_the_server_not_copied() {
    let mut e = engine();
    let data = "<msci:organizer-roaming-data><o:Any xmlns:o=\"urn:o\" a=\"1&amp;2\" o:b=\"dropped\">x &lt;y&gt;<o:i/></o:Any></msci:organizer-roaming-data>";
    let view = "<msci:conference-view><msci:entity-view entity=\"chat\"><msci:entity-settings><s xmlns=\"urn:s\"/></msci:entity-settings></msci:entity-view><msci:entity-view entity=\"data-conf\"><msci:entity-settings><msci:settings>on</msci:settings></msci:entity-settings></msci:entity-view></msci:conference-view>";
    let out = service(&mut e, ALICE, add_raw(data, view), NOW);
    assert_eq!(
        c3p_answer(&out).code,
        client::Code::Success,
        "{}",
        body_of(&out)
    );
    let Persist::Insert(rec) = persisted(&out)[0] else {
        panic!("no insert");
    };
    // No autopromote element: the default-autopromote we announce (§2.2.3.8, p. 30).
    assert_eq!(rec.autopromote, client::AUTOPROMOTE_COMPANY);
    assert_eq!(
        rec.roaming.as_deref(),
        Some("<Any xmlns=\"urn:o\" a=\"1&amp;2\">x &lt;y&gt;<i/></Any>")
    );
    // No settings for chat (§2.2.1.5, p. 17); others keep their namespace.
    assert_eq!(
        rec.views,
        vec![
            ("chat".to_string(), None),
            (
                "data-conf".to_string(),
                Some(format!(
                    "<settings xmlns=\"{}\">on</settings>",
                    c3p::NS_MSCI
                ))
            )
        ]
    );
    let out = service(
        &mut e,
        ALICE,
        sch::get_conference(2, ALICE, FACTORY, "RAWMEET1").unwrap(),
        NOW,
    );
    let text = body_of(&out);
    assert!(text.contains("<msci:organizer-roaming-data><Any xmlns=\"urn:o\""));
    // The answer is well-formed for the client.
    assert_eq!(meetings_in(&out).1[0].conference_id, "RAWMEET1");
}

#[test]
fn a_meeting_outlives_its_participants_until_it_expires() {
    let mut e = engine();
    let mut s = spec(MEETING, NOW + 3600);
    s.extras.locked = Some(false);
    s.admission = sch::Admission::OpenAuthenticated;
    service(
        &mut e,
        ALICE,
        sch::schedule_conference(1, ALICE, FACTORY, &s).unwrap(),
        NOW,
    );
    // Nobody in it: it neither ends for being idle nor for its age before it expires.
    let mut s2 = s.clone();
    s2.conference_id = "LONGLIVE".into();
    s2.expiry = NOW + 30 * 86_400;
    service(
        &mut e,
        ALICE,
        sch::schedule_conference(9, ALICE, FACTORY, &s2).unwrap(),
        NOW,
    );
    assert!(e.tick(NOW + 3599, &mut Lcg(1)).is_empty());
    let out = e.tick(NOW + 8 * 86_400, &mut Lcg(1));
    assert_eq!(persisted(&out).len(), 1, "only the first expired");
    assert_eq!(e.len(), 1);
    // Meetings are keyed by URI: drop the long one again for the single-conference helpers.
    e.conferences.clear();
    service(
        &mut e,
        ALICE,
        sch::schedule_conference(1, ALICE, FACTORY, &s).unwrap(),
        NOW,
    );
    assert_eq!(e.len(), 1);
    let (code, out) = join(&mut e, ALICE, "e1", "j1");
    assert_eq!(code, 200);
    assert_eq!(
        persisted(&out),
        [&Persist::Activated {
            organizer: ALICE.into(),
            conference_id: MEETING.into(),
            version: 1,
            at: NOW
        }]
    );
    let out = service(
        &mut e,
        ALICE,
        sch::get_conference(2, ALICE, FACTORY, MEETING).unwrap(),
        NOW,
    );
    assert!(body_of(&out).contains("<msci:is-active>true</msci:is-active>"));
    assert!(body_of(&out).contains("<msci:last-activate>"));
    // A second join while it runs does not activate it again.
    let (_, out) = join(&mut e, "sip:bob@example.test", "e2", "j2");
    assert!(persisted(&out).is_empty());
    // The sessions run out, the conference runs empty and ends after its idle time – the
    // meeting stays, inactive, and can be joined again.
    let after = NOW + FOCUS_SESSION + GRACE + 1;
    e.tick(after, &mut Lcg(1));
    let out = e.tick(after + 601, &mut Lcg(1));
    assert!(out.iter().any(|o| matches!(
        o,
        Out::Audit(Audit::Ended {
            why: "nobody left",
            ..
        })
    )));
    assert_eq!(e.len(), 1);
    let c = e.conferences.values().next().unwrap();
    assert!(!c.is_active());
    assert_eq!(c.meeting.as_deref().unwrap().activated, Some(NOW));
    // After expiry and the grace time it is deleted.
    let out = e.tick(NOW + 3600 + 86_400, &mut Lcg(1));
    assert_eq!(
        persisted(&out),
        [&Persist::Delete {
            organizer: ALICE.into(),
            conference_id: MEETING.into(),
            previous: None,
        }]
    );
    assert!(out.iter().any(|o| matches!(
        o,
        Out::Audit(Audit::Meeting {
            action: "expired",
            ..
        })
    )));
    assert!(e.is_empty());
}

#[test]
fn a_meeting_starts_each_run_from_its_provisioning() {
    let mut e = engine();
    let mut s = spec(MEETING, NOW + 86_400);
    s.extras.locked = Some(false);
    s.admission = sch::Admission::OpenAuthenticated;
    service(
        &mut e,
        ALICE,
        sch::schedule_conference(1, ALICE, FACTORY, &s).unwrap(),
        NOW,
    );
    let tag = joined(&mut e, ALICE, "e1", "j1");
    // A presenter locks the running conference.
    let lock = client::modify_conference_lock(3, ALICE, &focus(&e), true).unwrap();
    let out = info(&mut e, ALICE, "j1", &tag, lock);
    assert_eq!(c3p_answer(&out).code, client::Code::Success);
    assert!(e.conferences.values().next().unwrap().locked);
    // The next run is unlocked again.
    let after = NOW + FOCUS_SESSION + GRACE + 1;
    e.tick(after, &mut Lcg(1));
    e.tick(after + 601, &mut Lcg(1));
    assert!(!e.conferences.values().next().unwrap().locked);
}

#[test]
fn capabilities_and_mcu_types_are_reported() {
    let mut e = engine();
    let out = service(
        &mut e,
        ALICE,
        sch::get_conferencing_capabilities(1, ALICE, FACTORY).unwrap(),
        NOW,
    );
    let (r, c) = sch::parse_capabilities(&body_of(&out)).unwrap();
    assert_eq!(r.code, client::Code::Success);
    assert_eq!(c.anonymous_scheduling, Some(false));
    assert_eq!(c.default_admission, Some(sch::Admission::OpenAuthenticated));
    assert_eq!(c.schedule_locked, Some(true));
    assert_eq!(c.recording_allowed, Some(false));
    assert_eq!(c.default_autopromote, Some(client::AUTOPROMOTE_COMPANY));
    assert!(body_of(&out).contains("capability-version=\"0\""));
    let out = service(&mut e, ALICE, raw("<getAvailableMcuTypes/>"), NOW);
    let text = body_of(&out);
    assert!(text.contains("<mcu-types><mcuType>chat</mcuType></mcu-types>"));
    // §3.2.5.8, p. 40: never "meeting".
    assert!(!text.contains(">meeting<"));
    assert!(e.is_empty());
}

fn record(organizer: &str, id: &str, uri: &str, version: u32) -> MeetingRecord {
    MeetingRecord {
        organizer: organizer.into(),
        conference_id: id.into(),
        uri_id: uri.into(),
        is_static: false,
        version,
        created: NOW,
        updated: NOW,
        activated: None,
        expiry: Some(NOW + 86_400),
        subject: Some(format!("v{version}")),
        admission: "openAuthenticated".into(),
        autopromote: 0,
        locked: false,
        users: Vec::new(),
        views: vec![("chat".into(), None)],
        roaming: None,
        notification: None,
    }
}

#[test]
fn stored_meetings_are_loaded_for_the_organizers_at_home_here() {
    let mut e = engine();
    let only_alice = |a: &str| a == ALICE;
    e.load_meetings(
        vec![
            record(ALICE, MEETING, ID, 1),
            record("sip:carol@example.test", "CAROLS01", ID, 1),
            // A broken record (unknown admission) is skipped.
            MeetingRecord {
                admission: "anonymous".into(),
                ..record(ALICE, "BROKEN01", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", 1)
            },
        ],
        &only_alice,
    );
    assert_eq!(e.len(), 1);
    assert_eq!(uri_id(&e), ID);
    // It can be joined over its stored URI.
    let (code, _) = join(&mut e, "sip:bob@example.test", "e2", "j2");
    assert_eq!(code, 200);
    // A newer stored version does not replace a running meeting.
    e.load_meetings(vec![record(ALICE, MEETING, ID, 2)], &only_alice);
    assert_eq!(
        e.conferences.values().next().unwrap().subject.as_deref(),
        Some("v1")
    );
    // A meeting of an organizer no longer at home here is dropped once it is not running.
    let nobody = |_: &str| false;
    e.load_meetings(Vec::new(), &nobody);
    assert_eq!(e.len(), 1);
    let mut idle = engine();
    idle.load_meetings(vec![record(ALICE, MEETING, ID, 1)], &only_alice);
    idle.load_meetings(vec![record(ALICE, MEETING, ID, 3)], &only_alice);
    assert_eq!(
        idle.conferences.values().next().unwrap().subject.as_deref(),
        Some("v3")
    );
    idle.load_meetings(Vec::new(), &nobody);
    assert!(idle.is_empty());
    // A meeting deleted here is not brought back by a load that read the store before the
    // deletion was written – until the deletion is long past.
    let mut e = engine();
    e.load_meetings(vec![record(ALICE, MEETING, ID, 1)], &only_alice);
    let out = service(
        &mut e,
        ALICE,
        sch::delete_conference(1, ALICE, FACTORY, MEETING, false).unwrap(),
        NOW,
    );
    assert_eq!(c3p_answer(&out).code, client::Code::Success);
    e.load_meetings(vec![record(ALICE, MEETING, ID, 1)], &only_alice);
    assert!(e.is_empty());
    e.tick(NOW + meetings::DELETED_KEPT, &mut Lcg(1));
    e.load_meetings(vec![record(ALICE, MEETING, ID, 1)], &only_alice);
    assert_eq!(e.len(), 1);
}

/// The join-url ([MS-CONFPRO] 20250520 §2.2.1.2, p. 15; [MS-CONFBAS] 20250520 §2.2.2.3, p. 27):
/// with a Join Manager configured, getConference names it and the client reads it; the link
/// carries the 128 random bits of the URI, not the organizer's conference-id (SRV-SR-23).
#[test]
fn a_meeting_names_its_join_url() {
    let mut e = engine();
    e.set_join_url_base(Some("https://cs01.example.test:8443".into()));
    let out = service(
        &mut e,
        ALICE,
        sch::schedule_conference(1, ALICE, FACTORY, &spec(MEETING, NOW + 3600)).unwrap(),
        NOW,
    );
    assert_eq!(status(&out), 200);
    let id = uri_id(&e);
    let out = service(
        &mut e,
        ALICE,
        sch::get_conference(2, ALICE, FACTORY, MEETING).unwrap(),
        NOW,
    );
    let (_, list) = meetings_in(&out);
    assert_eq!(
        list[0].join_url.as_deref(),
        Some(format!("https://cs01.example.test:8443/meet/example.test/alice/{id}").as_str()),
        "{}",
        body_of(&out)
    );
    assert!(!list[0].join_url.as_deref().unwrap_or("").contains(MEETING));
    // The same form the Join Manager parses.
    assert_eq!(
        join_url("https://cs01.example.test:8443", ALICE, &id),
        list[0].join_url
    );
    // Without a Join Manager: no join-url.
    let mut e = engine();
    let _ = service(
        &mut e,
        ALICE,
        sch::schedule_conference(1, ALICE, FACTORY, &spec(MEETING, NOW + 3600)).unwrap(),
        NOW,
    );
    let out = service(
        &mut e,
        ALICE,
        sch::get_conference(2, ALICE, FACTORY, MEETING).unwrap(),
        NOW,
    );
    assert!(meetings_in(&out).1[0].join_url.is_none());
    assert!(!body_of(&out).contains("join-url"));
}

#[path = "av_tests.rs"]
mod av_tests;

/// Leaves the focus: BYE in the focus dialog.
fn leave_focus(e: &mut Conferencing, aor: &str, epid: &str, call_id: &str, tag: &str) {
    let m = request("BYE", &focus(e), aor, call_id, Some(tag));
    let t = e.target(&focus(e)).unwrap();
    let out = e.on_request(&t, &m, &who(aor, epid), NOW, &mut Lcg(6));
    assert_eq!(status(&out), 200, "{out:?}");
}

/// The role the focus grants `aor` joining from `epid` (asking for presenter).
fn granted(e: &mut Conferencing, aor: &str, epid: &str, call_id: &str) -> (String, String) {
    let (code, out) = join(e, aor, epid, call_id);
    assert_eq!(code, 200, "{out:?}");
    (
        c3p_answer(&out).role.unwrap_or_default(),
        to_tag(reply_of(&out)),
    )
}

/// SRV-SR-35: an explicit demotion outlives further endpoints, leaving and re-joining, and
/// the autopromote policy; only an authorized decision lifts it. A promotion lasts the same way.
/// The organizer may make itself presenter again after demoting itself.
#[test]
fn explicit_role_decisions_last_for_the_conference() {
    let mut e = engine();
    // Autopromote "company": everyone would be presenter by policy.
    create_chat(&mut e);
    let (_, ta) = granted(&mut e, ALICE, "e1", "fa");
    let (role, tb) = granted(&mut e, BOB, "e2", "fb");
    assert_eq!(role, "presenter");
    let f = focus(&e);
    let ok = |out: &[Out]| c3p_answer(out).code == client::Code::Success;
    let out = info(
        &mut e,
        ALICE,
        "fa",
        &ta,
        client::modify_user_roles(1, ALICE, &f, BOB, client::Role::Attendee).unwrap(),
    );
    assert!(ok(&out));
    assert!(out.iter().any(|o| matches!(o, Out::Audit(Audit::Control {
        by, action: "made attendee", user: Some(u), .. }) if by == ALICE && u == BOB)));
    // A second endpoint asking for presenter: still attendee, and so is the first.
    let (role, tb2) = granted(&mut e, BOB, "e4", "fb2");
    assert_eq!(role, "attendee");
    // Both endpoints leave; he comes back: attendee, despite autopromote.
    leave_focus(&mut e, BOB, "e2", "fb", &tb);
    leave_focus(&mut e, BOB, "e4", "fb2", &tb2);
    assert_eq!(e.participants(), 1);
    let (role, tb) = granted(&mut e, BOB, "e2", "fb3");
    assert_eq!(role, "attendee");
    // He cannot lift it himself.
    let out = info(
        &mut e,
        BOB,
        "fb3",
        &tb,
        client::modify_user_roles(2, BOB, &f, BOB, client::Role::Presenter).unwrap(),
    );
    assert_eq!(c3p_answer(&out).reason.as_deref(), Some("unauthorized"));
    // Removed and back: the decision stays.
    let out = info(
        &mut e,
        ALICE,
        "fa",
        &ta,
        client::delete_user(3, ALICE, &f, BOB).unwrap(),
    );
    assert!(ok(&out));
    let (role, _) = granted(&mut e, BOB, "e2", "fb4");
    assert_eq!(role, "attendee");
    // The organizer promotes him: that lasts across a re-join too.
    let out = info(
        &mut e,
        ALICE,
        "fa",
        &ta,
        client::modify_user_roles(4, ALICE, &f, BOB, client::Role::Presenter).unwrap(),
    );
    assert!(ok(&out));
    let (role, _) = granted(&mut e, BOB, "e5", "fb5");
    assert_eq!(role, "presenter");
    // The organizer demotes itself, rejoins as attendee, and may make itself presenter again.
    let out = info(
        &mut e,
        ALICE,
        "fa",
        &ta,
        client::modify_user_roles(5, ALICE, &f, ALICE, client::Role::Attendee).unwrap(),
    );
    assert!(ok(&out));
    leave_focus(&mut e, ALICE, "e1", "fa", &ta);
    let (role, ta) = granted(&mut e, ALICE, "e1", "fa2");
    assert_eq!(role, "attendee");
    let out = info(
        &mut e,
        ALICE,
        "fa2",
        &ta,
        client::modify_user_roles(6, ALICE, &f, ALICE, client::Role::Presenter).unwrap(),
    );
    assert!(ok(&out), "{out:?}");
    let (role, _) = granted(&mut e, ALICE, "e6", "fa3");
    assert_eq!(role, "presenter");
}

/// SRV-SR-35: without autopromote a promoted attendee stays presenter after re-joining; a user
/// nobody decided about keeps the policy.
#[test]
fn a_promotion_outlives_a_rejoin_and_others_keep_the_policy() {
    let mut e = engine();
    create_plain(&mut e);
    let ta = joined(&mut e, ALICE, "e1", "fa");
    let (role, tc) = granted(&mut e, CAROL, "e3", "fc");
    assert_eq!(role, "attendee");
    let f = focus(&e);
    let out = info(
        &mut e,
        ALICE,
        "fa",
        &ta,
        client::modify_user_roles(1, ALICE, &f, CAROL, client::Role::Presenter).unwrap(),
    );
    assert_eq!(c3p_answer(&out).code, client::Code::Success);
    leave_focus(&mut e, CAROL, "e3", "fc", &tc);
    let (role, _) = granted(&mut e, CAROL, "e3", "fc2");
    assert_eq!(role, "presenter");
    let (role, _) = granted(&mut e, BOB, "e2", "fb");
    assert_eq!(role, "attendee");
}

/// SRV-SR-36: a participant's Contact (chosen by the client) never becomes its identity. Mallory
/// joins the chat with a Contact naming alice and without a GRUU, then with alice's GRUU: the
/// others see her own address in Ms-Sender and in the roster. A GRUU of her own counts.
#[test]
fn the_sender_identity_comes_from_the_authenticated_user_only() {
    const MALLORY: &str = "sip:mallory@example.test";
    const ALICE_GRUU: &str =
        "sip:alice@example.test;opaque=user:epid:0123456789abcdef0123456789abcdef;gruu";
    let mut e = engine();
    create_chat(&mut e);
    join(&mut e, ALICE, "e1", "f1");
    join(&mut e, MALLORY, "e9", "f9");
    join_chat(&mut e, ALICE, "e1", "c1", true);
    let mut m = request("INVITE", &chat(&e), MALLORY, "c9", None);
    m.headers
        .retain(|h| !h.name.eq_ignore_ascii_case("Contact"));
    m.push_header("Contact", &format!("<{ALICE_GRUU}>"));
    m.push_header("Supported", "ms-sender");
    m.push_header("Content-Type", "application/sdp");
    m.body = b"v=0\r\nm=message 5060 sip null\r\na=accept-types:text/plain\r\n".to_vec();
    let t = e.target(&chat(&e)).unwrap();
    // A GRUU of somebody else is not taken either.
    let forged = Requester {
        aor: MALLORY,
        epid: "e9",
        gruu: Some(ALICE_GRUU),
    };
    let out = e.on_request(&t, &m, &forged, NOW, &mut Lcg(3));
    assert_eq!(status(&out), 200, "{out:?}");
    let tag = to_tag(reply_of(&out));
    let mut msg = request("MESSAGE", &chat(&e), MALLORY, "c9", Some(&tag));
    msg.push_header("Content-Type", "text/plain");
    msg.body = b"Hallo".to_vec();
    let out = e.on_request(&t, &msg, &who(MALLORY, "e9"), NOW, &mut Lcg(7));
    assert_eq!(status(&out), 202);
    let to_alice = forwarded(&out);
    assert_eq!(to_alice.len(), 1);
    assert_eq!(to_alice[0].0, ALICE);
    assert_eq!(
        to_alice[0].1.single("Ms-Sender").unwrap(),
        Some(format!("<{MALLORY}>").as_str())
    );
    let roster = roster_of(&mut e, ALICE, "e1", "s1");
    assert!(!roster.contains(ALICE_GRUU), "{roster}");
    assert!(roster.contains(&format!("msci:endpoint-uri=\"{MALLORY}\"")));
    // A GRUU of the user itself is its endpoint URI.
    let own = "sip:mallory@example.test;opaque=user:epid:fedcba9876543210fedcba9876543210;gruu";
    let who_own = Requester {
        aor: MALLORY,
        epid: "e8",
        gruu: Some(own),
    };
    let (code, _) = {
        let body = client::add_user_join(
            3,
            MALLORY,
            &focus(&e),
            "{11111111-2222-3333-4444-555555555555}",
            client::Role::Attendee,
        )
        .unwrap();
        let mut j = request("INVITE", &focus(&e), MALLORY, "f8", None);
        j.push_header("Content-Type", c3p::CONTENT_TYPE);
        j.body = body.into_bytes();
        let t = e.target(&focus(&e)).unwrap();
        let out = e.on_request(&t, &j, &who_own, NOW, &mut Lcg(2));
        (status(&out), out)
    };
    assert_eq!(code, 200);
    let roster = roster_of(&mut e, ALICE, "e1", "s2");
    assert!(
        roster.contains(&format!("msci:endpoint-uri=\"{own}\"")),
        "{roster}"
    );
}

// ----- end-to-end meetings (SRV-SR-54) ------------------------------------------------------

mod e2ee {
    use super::*;
    use commscraft_e2ee::wire::{DsMessage, DS_TYPE};

    fn ds(
        e: &mut Conferencing,
        aor: &str,
        epid: &str,
        call: &str,
        tag: &str,
        m: &DsMessage,
    ) -> Vec<Out> {
        ds_raw(e, aor, epid, call, tag, m.encode())
    }

    fn ds_raw(
        e: &mut Conferencing,
        aor: &str,
        epid: &str,
        call: &str,
        tag: &str,
        body: Vec<u8>,
    ) -> Vec<Out> {
        ds_at(e, aor, epid, call, tag, body, NOW)
    }

    fn ds_at(
        e: &mut Conferencing,
        aor: &str,
        epid: &str,
        call: &str,
        tag: &str,
        body: Vec<u8>,
        now: u64,
    ) -> Vec<Out> {
        let mut m = request("INFO", &focus(e), aor, call, Some(tag));
        m.push_header("Content-Type", DS_TYPE);
        m.body = body;
        let t = e.target(&focus(e)).unwrap();
        e.on_request(&t, &m, &who(aor, epid), now, &mut Lcg(9))
    }

    /// SRV-SR-61: a member's content goes unread to the other members of the current epoch;
    /// one of another epoch is answered with Later; a participant that is no member forwards
    /// nothing; a member beyond its allowance gets 503 with Retry-After until it refills.
    #[test]
    fn content_goes_to_the_members_within_an_allowance() {
        use crate::e2ee::{CONTENT_BURST_MESSAGES, CONTENT_RATE};
        use commscraft_e2ee::wire::MAX_DS_MESSAGE;
        let mut e = engine();
        e.enable_e2ee();
        create_plain(&mut e);
        let ta = joined(&mut e, ALICE, "ea", "ca");
        let join = |n: u8| DsMessage::Join {
            key_package: vec![n; 8],
        };
        ds(&mut e, ALICE, "ea", "ca", &ta, &join(1));
        ds(
            &mut e,
            ALICE,
            "ea",
            "ca",
            &ta,
            &DsMessage::Created { epoch: 0 },
        );
        let tb = joined(&mut e, BOB, "eb", "cb");
        ds(&mut e, BOB, "eb", "cb", &tb, &join(2));
        let commit = DsMessage::Commit {
            epoch: 0,
            commit: vec![3; 4],
            added: vec![BOB.into()],
            removed: vec![],
            welcome: vec![4; 4],
        };
        ds(&mut e, ALICE, "ea", "ca", &ta, &commit);
        let content = |epoch, size: usize| DsMessage::Application {
            epoch,
            to: vec![],
            message: vec![7; size],
        };
        let out = ds(&mut e, ALICE, "ea", "ca", &ta, &content(1, 16));
        assert_eq!(status(&out), 200);
        assert_eq!(got(&out, BOB, "cb"), vec![content(1, 16)]);
        assert!(got(&out, ALICE, "ca").is_empty());
        // Of an epoch the group left: back to the sender, to send again.
        let out = ds(&mut e, BOB, "eb", "cb", &tb, &content(0, 16));
        assert_eq!(
            got(&out, BOB, "cb"),
            vec![DsMessage::Later {
                epoch: 1,
                message: vec![7; 16]
            }]
        );
        assert!(got(&out, ALICE, "ca").is_empty());
        // Carol is in the meeting, not in the group: nothing goes on.
        let tc = joined(&mut e, CAROL, "ec", "cc");
        let out = ds(&mut e, CAROL, "ec", "cc", &tc, &content(1, 16));
        assert!(got(&out, ALICE, "ca").is_empty() && got(&out, BOB, "cb").is_empty());
        // Nor anything back that could be sent again.
        assert!(got(&out, CAROL, "cc").is_empty());
        // Large messages until the octets run out, then 503 with Retry-After.
        let big = content(1, MAX_DS_MESSAGE - 64).encode();
        let mut sent = 0;
        let refused = loop {
            let out = ds_at(&mut e, ALICE, "ea", "ca", &ta, big.clone(), NOW);
            if status(&out) != 200 {
                break out;
            }
            sent += 1;
            assert!(sent < 100, "never refused");
        };
        assert!(sent >= 16, "a full board's snapshot fits: {sent}");
        assert_eq!(status(&refused), 503);
        assert_eq!(reply_of(&refused).single("Retry-After").unwrap(), Some("1"));
        assert!(got(&refused, BOB, "cb").is_empty());
        // A second later, a second's worth fits again.
        assert!(u64::try_from(big.len()).unwrap() <= CONTENT_RATE);
        let at =
            |e: &mut Conferencing| status(&ds_at(e, ALICE, "ea", "ca", &ta, big.clone(), NOW + 1));
        assert_eq!(at(&mut e), 200);
        assert_eq!(at(&mut e), 503);
        // Bob's own allowance: many small messages until the count runs out.
        let small = content(1, 8).encode();
        let mut n = 0;
        while status(&ds_at(&mut e, BOB, "eb", "cb", &tb, small.clone(), NOW)) == 200 {
            n += 1;
            assert!(n <= CONTENT_BURST_MESSAGES, "never refused");
        }
        // The one answered with Later counted too.
        assert_eq!(n, CONTENT_BURST_MESSAGES - 1);
        // Leaving and coming back does not fill the allowance again.
        leave_focus(&mut e, BOB, "eb", "cb", &tb);
        let remove = DsMessage::Commit {
            epoch: 1,
            commit: vec![5; 4],
            added: vec![],
            removed: vec![BOB.into()],
            welcome: vec![],
        };
        ds(&mut e, ALICE, "ea", "ca", &ta, &remove);
        let tb = joined(&mut e, BOB, "eb", "cb2");
        ds(&mut e, BOB, "eb", "cb2", &tb, &join(6));
        let add = DsMessage::Commit {
            epoch: 2,
            commit: vec![6; 4],
            added: vec![BOB.into()],
            removed: vec![],
            welcome: vec![7; 4],
        };
        ds(&mut e, ALICE, "ea", "ca", &ta, &add);
        let out = ds_at(&mut e, BOB, "eb", "cb2", &tb, content(3, 8).encode(), NOW);
        assert_eq!(status(&out), 503);
        assert!(got(&out, ALICE, "ca").is_empty());
    }

    /// The delivery-service messages for `aor`, each an INFO in its focus dialog.
    fn got(out: &[Out], aor: &str, call: &str) -> Vec<DsMessage> {
        sends_to(out, aor)
            .into_iter()
            .filter(|m| m.method() == Some("INFO") && m.call_id().unwrap() == Some(call))
            .map(|m| {
                assert!(m.header_values("Content-Type").any(|v| v == DS_TYPE));
                DsMessage::decode(&m.body).unwrap()
            })
            .collect()
    }

    /// The parts the focus sent `aor` in dialog `call`, put together (SRV-SR-62).
    fn got_whole(out: &[Out], aor: &str, call: &str) -> Vec<DsMessage> {
        let mut a = commscraft_e2ee::wire::Assembler::default();
        sends_to(out, aor)
            .into_iter()
            .filter(|m| m.method() == Some("INFO") && m.call_id().unwrap() == Some(call))
            .filter_map(|m| a.receive(&m.body).unwrap())
            .collect()
    }

    /// SRV-SR-62: a commit with a welcome above one SIP message comes from the committer's
    /// endpoint in parts and goes on whole only once all are in; the welcome goes to the new
    /// members in parts. Parts from others, broken parts, content in parts and parts left
    /// too long are refused or dropped; joins and commits beyond what the group justifies
    /// are refused.
    #[test]
    fn large_messages_go_in_parts_both_ways() {
        use crate::e2ee::{MAX_KEY_PACKAGE, PART_TIME};
        use commscraft_e2ee::wire::{MAX_DS_MESSAGE, PART_KIND};
        let mut e = engine();
        e.enable_e2ee();
        create_plain(&mut e);
        let ta = joined(&mut e, ALICE, "ea", "ca");
        let join = |n: usize| DsMessage::Join {
            key_package: vec![1; n],
        };
        ds(&mut e, ALICE, "ea", "ca", &ta, &join(8));
        ds(
            &mut e,
            ALICE,
            "ea",
            "ca",
            &ta,
            &DsMessage::Created { epoch: 0 },
        );
        // Forty join; a KeyPackage above the bound is refused.
        let users: Vec<String> = (0..40).map(|i| format!("sip:m{i}@example.test")).collect();
        let mut tags = Vec::new();
        for (i, u) in users.iter().enumerate() {
            let t = joined(&mut e, u, &format!("e{i}"), &format!("c{i}"));
            ds(&mut e, u, &format!("e{i}"), &format!("c{i}"), &t, &join(8));
            tags.push(t);
        }
        let tc = joined(&mut e, CAROL, "ec", "cc");
        let big = ds(&mut e, CAROL, "ec", "cc", &tc, &join(MAX_KEY_PACKAGE + 1));
        assert_eq!(status(&big), 413);
        // Thirty in one commit, then ten with a welcome for 41 members in parts.
        let commit = |epoch, added: &[String], welcome: usize| DsMessage::Commit {
            epoch,
            commit: vec![3; 4],
            added: added.to_vec(),
            removed: vec![],
            welcome: vec![4; welcome],
        };
        let out = ds(&mut e, ALICE, "ea", "ca", &ta, &commit(0, &users[..30], 4));
        assert_eq!(
            got(&out, ALICE, "ca"),
            vec![DsMessage::Accepted { epoch: 1 }]
        );
        let welcome = 1000 * 1024;
        let second = commit(1, &users[30..], welcome);
        let parts = second.encode_parts(5).unwrap();
        assert_eq!(parts.len(), 2);
        // Only the committer's endpoint sends parts.
        assert_eq!(
            status(&ds_raw(&mut e, ALICE, "ex", "ca", &ta, parts[0].clone())),
            403
        );
        let out = ds_raw(&mut e, &users[0], "e0", "c0", &tags[0], parts[0].clone());
        assert_eq!(status(&out), 403);
        assert_eq!(
            status(&ds_raw(&mut e, CAROL, "ec", "cc", &tc, parts[0].clone())),
            403
        );
        // Parts left longer than PART_TIME go: the last part alone makes nothing.
        assert_eq!(
            status(&ds_raw(&mut e, ALICE, "ea", "ca", &ta, parts[0].clone())),
            200
        );
        e.tick(NOW + PART_TIME + 1, &mut Lcg(3));
        let out = ds_raw(&mut e, ALICE, "ea", "ca", &ta, parts[1].clone());
        assert_eq!(status(&out), 200);
        assert!(got_whole(&out, ALICE, "ca").is_empty());
        // In time (a message of its own ID, which drops the part left): accepted, the welcome
        // to the new members in parts.
        let mut out = Vec::new();
        for p in &second.encode_parts(7).unwrap() {
            out = ds_raw(&mut e, ALICE, "ea", "ca", &ta, p.clone());
            assert_eq!(status(&out), 200);
        }
        assert_eq!(
            got_whole(&out, ALICE, "ca"),
            vec![DsMessage::Accepted { epoch: 2 }]
        );
        let to_new = sends_to(&out, &users[30]);
        assert!(to_new.len() > 1 && to_new.iter().all(|m| m.body.len() <= MAX_DS_MESSAGE));
        assert_eq!(
            got_whole(&out, &users[30], "c30"),
            vec![DsMessage::Welcome {
                welcome: vec![4; welcome]
            }]
        );
        // A welcome beyond what 41 members justify.
        let tf = joined(&mut e, "sip:late@example.test", "el", "cl");
        ds(&mut e, "sip:late@example.test", "el", "cl", &tf, &join(8));
        let late = ["sip:late@example.test".to_owned()];
        let out = ds(
            &mut e,
            ALICE,
            "ea",
            "ca",
            &ta,
            &commit(2, &late, 1100 * 1024),
        );
        assert_eq!(status(&out), 413);
        // A broken part, and content in parts: refused.
        let mut lone = vec![PART_KIND];
        lone.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 1, 1]);
        assert_eq!(status(&ds_raw(&mut e, ALICE, "ea", "ca", &ta, lone)), 400);
        let content = DsMessage::Application {
            epoch: 2,
            to: vec![],
            message: vec![7; MAX_DS_MESSAGE],
        };
        let parts = content.encode_parts(6).unwrap();
        let (last, first) = parts.split_last().unwrap();
        for p in first {
            assert_eq!(
                status(&ds_raw(&mut e, ALICE, "ea", "ca", &ta, p.clone())),
                200
            );
        }
        let out = ds_raw(&mut e, ALICE, "ea", "ca", &ta, last.clone());
        assert_eq!(status(&out), 400);
        assert!(got(&out, &users[0], "c0").is_empty());
    }

    /// Off without credentials at the node; on, the first member creates the group, a second
    /// is added by the committer and welcomed, a hostile message and another endpoint's
    /// commit are refused, and whoever leaves the focus is removed from the group.
    #[test]
    fn the_focus_delivers_the_group_and_removes_who_leaves() {
        let mut e = engine();
        create_plain(&mut e);
        let ta = joined(&mut e, ALICE, "ea", "ca");
        let join = |n: u8| DsMessage::Join {
            key_package: vec![n; 8],
        };
        assert_eq!(status(&ds(&mut e, ALICE, "ea", "ca", &ta, &join(1))), 488);
        e.enable_e2ee();
        let out = ds(&mut e, ALICE, "ea", "ca", &ta, &join(1));
        assert_eq!(status(&out), 200);
        assert_eq!(got(&out, ALICE, "ca"), vec![DsMessage::Create]);
        // The client library creates at epoch 0; another one is refused.
        let late = DsMessage::Created { epoch: u64::MAX };
        assert_eq!(status(&ds(&mut e, ALICE, "ea", "ca", &ta, &late)), 400);
        let out = ds(
            &mut e,
            ALICE,
            "ea",
            "ca",
            &ta,
            &DsMessage::Created { epoch: 0 },
        );
        assert_eq!(status(&out), 200);
        assert!(got(&out, ALICE, "ca").is_empty());
        // Bob joins: the committer gets his KeyPackage, he waits.
        let tb = joined(&mut e, BOB, "eb", "cb");
        let out = ds(&mut e, BOB, "eb", "cb", &tb, &join(2));
        assert_eq!(got(&out, BOB, "cb"), vec![DsMessage::Wait]);
        assert_eq!(
            got(&out, ALICE, "ca"),
            vec![DsMessage::Add {
                members: vec![BOB.into()],
                key_packages: vec![vec![2; 8]],
            }]
        );
        // A commit that names a member twice is refused before the service sees it.
        for (added, removed) in [
            (vec![BOB.into(), BOB.into()], vec![]),
            (vec![BOB.into()], vec![CAROL.into(), CAROL.into()]),
        ] {
            let twice = DsMessage::Commit {
                epoch: 0,
                commit: vec![3; 4],
                added,
                removed,
                welcome: vec![4; 4],
            };
            let out = ds(&mut e, ALICE, "ea", "ca", &ta, &twice);
            assert_eq!(status(&out), 400);
            assert!(got(&out, BOB, "cb").is_empty());
        }
        // Nor one that adds a member: alice, who joined twice before her creation, was
        // offered herself.
        let out = ds(&mut e, ALICE, "ea", "ca", &ta, &join(1));
        assert_eq!(status(&out), 200);
        let again = DsMessage::Commit {
            epoch: 0,
            commit: vec![3; 4],
            added: vec![ALICE.into()],
            removed: vec![],
            welcome: vec![4; 4],
        };
        assert_eq!(status(&ds(&mut e, ALICE, "ea", "ca", &ta, &again)), 400);
        let commit = DsMessage::Commit {
            epoch: 0,
            commit: vec![3; 4],
            added: vec![BOB.into()],
            removed: vec![],
            welcome: vec![4; 4],
        };
        let out = ds(&mut e, ALICE, "ea", "ca", &ta, &commit);
        assert_eq!(
            got(&out, ALICE, "ca"),
            vec![DsMessage::Accepted { epoch: 1 }]
        );
        assert_eq!(
            got(&out, BOB, "cb"),
            vec![DsMessage::Welcome {
                welcome: vec![4; 4]
            }]
        );
        // Only the committer commits; only members are removed (names exactly as the
        // service has them); never at the last epoch.
        let by = |removed: Vec<String>, epoch| DsMessage::Commit {
            epoch,
            commit: vec![6],
            added: vec![],
            removed,
            welcome: vec![],
        };
        let out = ds(&mut e, BOB, "eb", "cb", &tb, &by(vec![ALICE.into()], 1));
        assert_eq!(status(&out), 403);
        assert!(got(&out, ALICE, "ca").is_empty());
        let variant = BOB.to_ascii_uppercase().replace("SIP:", "sip:");
        assert_eq!(
            status(&ds(&mut e, ALICE, "ea", "ca", &ta, &by(vec![variant], 1))),
            400
        );
        // Not on another epoch either; the committer's commit on another epoch goes to the
        // service, which answers Stale (so a committer that is behind catches up).
        assert_eq!(
            status(&ds(
                &mut e,
                BOB,
                "eb",
                "cb",
                &tb,
                &by(vec![ALICE.into()], 0)
            )),
            403
        );
        let out = ds(&mut e, ALICE, "ea", "ca", &ta, &by(vec![], u64::MAX));
        assert_eq!(got(&out, ALICE, "ca"), vec![DsMessage::Stale { epoch: 1 }]);
        // Not a message for the service, and not a message at all.
        assert_eq!(
            status(&ds(&mut e, BOB, "eb", "cb", &tb, &DsMessage::Committer)),
            400
        );
        assert_eq!(
            status(&ds_raw(&mut e, BOB, "eb", "cb", &tb, vec![0xff; 9])),
            400
        );
        // Bob's second endpoint is not the member: it may only join (and then replace).
        let tb2 = joined(&mut e, BOB, "eb2", "cb2");
        let stale = DsMessage::Commit {
            epoch: 1,
            commit: vec![5],
            added: vec![],
            removed: vec![],
            welcome: vec![],
        };
        assert_eq!(status(&ds(&mut e, BOB, "eb2", "cb2", &tb2, &stale)), 403);
        // Bob's first endpoint goes: the committer removes him.
        let out = e.endpoint_gone(BOB, "eb", NOW, &mut Lcg(3));
        assert_eq!(
            got(&out, ALICE, "ca"),
            vec![DsMessage::Remove {
                members: vec![BOB.into()]
            }]
        );
        assert!(got(&out, BOB, "cb2").is_empty());
    }

    /// Another endpoint of the same user joining replaces the first in the group.
    #[test]
    fn a_users_newer_endpoint_replaces_the_older_one() {
        let mut e = engine();
        e.enable_e2ee();
        create_plain(&mut e);
        let ta = joined(&mut e, ALICE, "ea", "ca");
        let join = |n: u8| DsMessage::Join {
            key_package: vec![n; 8],
        };
        ds(&mut e, ALICE, "ea", "ca", &ta, &join(1));
        ds(
            &mut e,
            ALICE,
            "ea",
            "ca",
            &ta,
            &DsMessage::Created { epoch: 0 },
        );
        let tb = joined(&mut e, BOB, "eb", "cb");
        ds(&mut e, BOB, "eb", "cb", &tb, &join(2));
        let commit = DsMessage::Commit {
            epoch: 0,
            commit: vec![3],
            added: vec![BOB.into()],
            removed: vec![],
            welcome: vec![4],
        };
        ds(&mut e, ALICE, "ea", "ca", &ta, &commit);
        let tb2 = joined(&mut e, BOB, "eb2", "cb2");
        let out = ds(&mut e, BOB, "eb2", "cb2", &tb2, &join(5));
        let alice = got(&out, ALICE, "ca");
        assert!(alice.contains(&DsMessage::Remove {
            members: vec![BOB.into()]
        }));
        assert!(alice.contains(&DsMessage::Add {
            members: vec![BOB.into()],
            key_packages: vec![vec![5; 8]],
        }));
        assert!(got(&out, BOB, "cb").is_empty());
        assert_eq!(got(&out, BOB, "cb2"), vec![DsMessage::Wait]);
        // His old leaf is still in the group: he is added again only with its removal.
        let add = |removed: Vec<String>| DsMessage::Commit {
            epoch: 1,
            commit: vec![6],
            added: vec![BOB.into()],
            removed,
            welcome: vec![7],
        };
        assert_eq!(
            status(&ds(&mut e, ALICE, "ea", "ca", &ta, &add(vec![]))),
            400
        );
        let out = ds(&mut e, ALICE, "ea", "ca", &ta, &add(vec![BOB.into()]));
        assert_eq!(
            got(&out, ALICE, "ca"),
            vec![DsMessage::Accepted { epoch: 2 }]
        );
        assert_eq!(
            got(&out, BOB, "cb2"),
            vec![DsMessage::Welcome { welcome: vec![7] }]
        );
    }
}
