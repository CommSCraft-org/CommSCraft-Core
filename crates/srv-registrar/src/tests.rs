#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;

const NOW: u64 = 1_800_000_000;
const AOR: &str = "sip:alice@example.test";
const INST: &str = "124841E4-264D-52E8-96C5-D22AA8CDC316";

fn reg() -> Registrar {
    Registrar::new(Config {
        domains: vec!["example.test".into()],
        max_endpoints_per_user: 2,
        ..Config::default()
    })
}

fn request(inst: &str, expires: Option<&str>) -> Message {
    let mut m = Message::request("REGISTER", "sip:example.test");
    m.push_header("Via", "SIP/2.0/TLS 192.0.2.1:4849;branch=z9hG4bK1");
    m.push_header(
        "From",
        "<sip:alice@example.test>;tag=604168c9c0;epid=2ebb6f264f",
    );
    m.push_header("To", "<sip:alice@example.test>");
    m.push_header("Call-ID", "c7142b90");
    m.push_header("CSeq", "2 REGISTER");
    m.push_header(
        "Contact",
        &format!(
            "<sip:192.0.2.1:4849;transport=tls>;proxy=replace;+sip.instance=\"<urn:uuid:{inst}>\""
        ),
    );
    m.push_header("Supported", "gruu-10, adhoclist, msrtc-event-categories");
    m.push_header("ms-keep-alive", "UAC;hop-hop=yes");
    if let Some(e) = expires {
        m.push_header("Expires", e);
    }
    m
}

fn run(r: &mut Registrar, m: &Message) -> Outcome {
    r.register(m, AOR, SaId(1), 7, NOW)
}

#[test]
fn a_new_endpoint_is_added_with_gruu_and_keep_alive() {
    let mut r = reg();
    let o = run(&mut r, &request(INST, Some("7200")));
    assert_eq!(o.reply.status_code(), Some(200));
    let c = o.reply.name_addrs("Contact").unwrap();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].uri, "sip:192.0.2.1:4849;transport=tls");
    assert_eq!(c[0].param("expires"), Some("7200"));
    assert_eq!(
        c[0].param("gruu"),
        Some("\"sip:alice@example.test;opaque=user:epid:124841e4264d52e896c5d22aa8cdc316;gruu\"")
    );
    assert_eq!(o.reply.expires().unwrap(), Some("7200"));
    assert_eq!(
        o.reply.single("presence-state").unwrap(),
        Some("register-action=\"added\"")
    );
    assert_eq!(
        o.reply.single("ms-keep-alive").unwrap(),
        Some("UAS; tcp=no; hop-hop=yes; end-end=no; timeout=300")
    );
    assert_eq!(o.reply.single("Server").unwrap(), Some("RTC/4.0"));
    assert!(matches!(o.changes.as_slice(), [Change::Added(_)]));
    assert_eq!(r.len(), 1);
    let g = r.lookup(AOR).next().unwrap().gruu.clone();
    assert!(r.by_gruu(&g).is_some());
}

#[test]
fn a_second_register_refreshes() {
    let mut r = reg();
    run(&mut r, &request(INST, Some("7200")));
    let o = run(&mut r, &request(INST, Some("600")));
    assert_eq!(
        o.reply.single("presence-state").unwrap(),
        Some("register-action=\"refreshed\"")
    );
    assert_eq!(o.reply.expires().unwrap(), Some("600"));
    assert_eq!(r.len(), 1);
}

#[test]
fn expiry_is_clamped_and_too_short_is_refused() {
    let mut r = reg();
    let o = run(&mut r, &request(INST, Some("999999")));
    assert_eq!(o.reply.expires().unwrap(), Some("7200"));
    let o = run(&mut r, &request(INST, Some("10")));
    assert_eq!(o.reply.status_code(), Some(423));
    assert_eq!(o.reply.single("Min-Expires").unwrap(), Some("30"));
}

#[test]
fn expires_zero_removes_the_binding() {
    let mut r = reg();
    run(&mut r, &request(INST, Some("7200")));
    let o = run(&mut r, &request(INST, Some("0")));
    assert_eq!(o.reply.status_code(), Some(200));
    assert!(matches!(o.changes.as_slice(), [Change::Removed(_)]));
    assert!(r.is_empty());
}

#[test]
fn a_foreign_to_is_forbidden() {
    let mut r = reg();
    let mut m = request(INST, None);
    for h in &mut m.headers {
        if h.name == "To" {
            h.value = "<sip:bob@example.test>".into();
        }
    }
    assert_eq!(run(&mut r, &m).reply.status_code(), Some(403));
}

#[test]
fn a_foreign_domain_is_not_found() {
    let mut r = reg();
    let mut m = request(INST, None);
    m.start = commscraft_sip_msg::StartLine::Request {
        method: "REGISTER".into(),
        uri: "sip:contoso.com".into(),
    };
    assert_eq!(run(&mut r, &m).reply.status_code(), Some(404));
}

#[test]
fn missing_instance_and_bad_event_and_missing_gruu_option_are_refused() {
    let mut r = reg();
    let mut m = request(INST, None);
    m.headers.retain(|h| h.name != "Contact");
    m.push_header("Contact", "<sip:192.0.2.1:4849;transport=tls>");
    let o = run(&mut r, &m);
    assert_eq!(o.reply.status_code(), Some(400));
    assert!(o
        .reply
        .single("ms-diagnostics")
        .unwrap()
        .unwrap()
        .starts_with("4010;"));

    let mut m = request(INST, None);
    m.push_header("Event", "presence");
    assert_eq!(run(&mut r, &m).reply.status_code(), Some(489));

    let mut m = request(INST, None);
    m.headers.retain(|h| h.name != "Supported");
    m.push_header("Supported", "msrtc-event-categories");
    let o = run(&mut r, &m);
    assert_eq!(o.reply.status_code(), Some(421));
    assert_eq!(o.reply.single("Require").unwrap(), Some("gruu-10"));
}

#[test]
fn wildcard_and_several_contacts_are_refused() {
    let mut r = reg();
    let mut m = request(INST, Some("0"));
    m.headers.retain(|h| h.name != "Contact");
    m.push_header("Contact", "*");
    assert_eq!(run(&mut r, &m).reply.status_code(), Some(400));
    let mut m = request(INST, None);
    m.push_header("Contact", "<sip:192.0.2.2:1;transport=tls>");
    assert_eq!(run(&mut r, &m).reply.status_code(), Some(400));
}

#[test]
fn the_oldest_endpoint_is_evicted_over_quota() {
    let mut r = reg();
    run(
        &mut r,
        &request("00000000-0000-0000-0000-000000000001", None),
    );
    run(
        &mut r,
        &request("00000000-0000-0000-0000-000000000002", None),
    );
    let o = run(
        &mut r,
        &request("00000000-0000-0000-0000-000000000003", None),
    );
    assert!(matches!(&o.changes[0], Change::Evicted(b) if b.instance.ends_with("01")));
    assert_eq!(r.len(), 2);
}

#[test]
fn bindings_expire_and_follow_their_connection() {
    let mut r = reg();
    run(&mut r, &request(INST, Some("600")));
    assert!(r.expire(NOW + 599).is_empty());
    assert_eq!(r.expire(NOW + 600).len(), 1);
    run(&mut r, &request(INST, Some("600")));
    assert_eq!(r.drop_connection(7).len(), 1);
    run(&mut r, &request(INST, Some("600")));
    assert_eq!(r.drop_sa(SaId(1)).len(), 1);
}

#[test]
fn keep_alive_is_answered_only_when_offered() {
    let mut r = reg();
    let mut m = request(INST, None);
    m.headers.retain(|h| h.name != "ms-keep-alive");
    let o = run(&mut r, &m);
    assert_eq!(o.reply.status_code(), Some(200));
    assert_eq!(o.reply.single("ms-keep-alive").unwrap(), None);
}

fn with_header(m: &Message, name: &str, value: &str) -> Message {
    let mut n = m.clone();
    n.headers.retain(|h| !h.name.eq_ignore_ascii_case(name));
    n.push_header(name, value);
    n
}

#[test]
fn a_register_without_dialog_identifiers_is_refused() {
    let ok = request(INST, None);
    for bad in [
        with_header(&ok, "From", "<sip:alice@example.test>;epid=2ebb6f264f"),
        with_header(
            &ok,
            "From",
            "<sip:alice@example.test>;tag=a\"b;epid=2ebb6f264f",
        ),
        with_header(
            &ok,
            "From",
            &format!(
                "<sip:alice@example.test>;tag={};epid=2ebb6f264f",
                "a".repeat(129)
            ),
        ),
        with_header(&ok, "Call-ID", &"c".repeat(257)),
    ] {
        let mut r = reg();
        assert_eq!(run(&mut r, &bad).reply.status_code(), Some(400));
        assert!(r.is_empty());
    }
    let mut r = reg();
    assert_eq!(run(&mut r, &ok).reply.status_code(), Some(200));
}

#[test]
fn the_deregister_notify_stays_in_the_register_dialog() {
    let mut r = reg();
    run(&mut r, &request(INST, None));
    let b = r.lookup(AOR).next().unwrap().clone();
    assert_eq!(
        (b.call_id.as_str(), b.from_tag.as_str()),
        ("c7142b90", "604168c9c0")
    );
    let m = deregister_notify(
        &b,
        Deregistration::Deactivated,
        "cs01.example.test",
        5061,
        "t1",
        "b1",
    );
    let text = String::from_utf8(m.to_bytes().unwrap()).unwrap();
    assert!(
        text.starts_with("NOTIFY sip:192.0.2.1:4849;transport=tls SIP/2.0\r\n"),
        "{text}"
    );
    for line in [
        "Via: SIP/2.0/TLS cs01.example.test:5061;branch=z9hG4bKrgb1",
        "From: <sip:alice@example.test>;tag=t1",
        "To: <sip:alice@example.test>;tag=604168c9c0;epid=2ebb6f264f",
        "Call-ID: c7142b90",
        "Event: registration-notify",
        "subscription-state: terminated;expires=0",
        "Content-Type: text/registration-event",
        "ms-diagnostics-public: 4142;reason=\"User moved\"",
    ] {
        assert!(text.contains(&format!("{line}\r\n")), "{line}\n{text}");
    }
    assert!(
        text.ends_with("\r\n\r\nderegistered;event=deactivated"),
        "{text}"
    );
    for (why, body) in [
        (
            Deregistration::Unregistered,
            "deregistered;event=unregistered",
        ),
        (Deregistration::Rejected, "deregistered;event=rejected"),
    ] {
        let m = deregister_notify(&b, why, "cs01.example.test", 5061, "t", "b");
        assert_eq!(m.body, body.as_bytes());
    }
}

#[test]
fn every_binding_of_a_user_can_be_dropped() {
    let mut r = reg();
    run(&mut r, &request(INST, None));
    run(
        &mut r,
        &request("224841E4-264D-52E8-96C5-D22AA8CDC316", None),
    );
    assert_eq!(r.aors(), vec![AOR.to_string()]);
    assert_eq!(r.drop_aor(AOR).len(), 2);
    assert!(r.is_empty() && r.aors().is_empty());
}
