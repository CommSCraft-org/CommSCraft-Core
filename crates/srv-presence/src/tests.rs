#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! The client side of every exchange is the CommSCraft client's own presence crate: its
//! publication bodies and its parsers of what the server sends.

use super::*;
use commscraft_presence as client;

struct Lcg(u32);

impl Random for Lcg {
    fn next_u32(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.0
    }
}

const ALICE: &str = "sip:alice@example.test";
const BOB: &str = "sip:bob@example.test";
const A_ID: &str = "1b2c3d4e-0000-4000-8000-00000000000a";
const B_ID: &str = "1b2c3d4e-0000-4000-8000-00000000000b";

fn presence() -> Presence {
    Presence::new(Config {
        domains: vec!["example.test".into()],
        fqdn: "cs01.example.test".into(),
        ..Config::default()
    })
}

fn ep(aor: &'static str) -> Endpoint<'static> {
    let (epid, instance) = if aor == ALICE {
        ("a1", A_ID)
    } else {
        ("b1", B_ID)
    };
    Endpoint {
        aor,
        epid,
        instance: Some(instance),
    }
}

fn service(aor: &str, to: &str, ct: &str, body: String) -> Message {
    let mut m = Message::request("SERVICE", to);
    m.push_header("Via", "SIP/2.0/TLS 192.0.2.1:5000;branch=z9hG4bK1");
    m.push_header("From", &format!("<{aor}>;tag=f1;epid=a1"));
    m.push_header("To", &format!("<{to}>"));
    m.push_header("Call-ID", "svc-1");
    m.push_header("CSeq", "1 SERVICE");
    m.push_header("Content-Type", ct);
    m.body = body.into_bytes();
    m
}

fn subscribe(aor: &str, to: &str, call_id: &str) -> Message {
    let mut m = Message::request("SUBSCRIBE", to);
    m.push_header("Via", "SIP/2.0/TLS 192.0.2.1:5000;branch=z9hG4bK2");
    m.push_header("From", &format!("<{aor}>;tag=s1;epid=b1"));
    m.push_header("To", &format!("<{to}>"));
    m.push_header("Call-ID", call_id);
    m.push_header("CSeq", "1 SUBSCRIBE");
    m.push_header("Contact", &format!("<{aor};opaque=user:epid:x;gruu>"));
    m
}

fn publish_status(p: &mut Presence, status: client::UserStatus, versions: [u32; 2]) -> Message {
    let body = client::publish_state_body(ALICE, status, versions, Some(A_ID)).unwrap();
    let (m, _, why) = p.service(
        &service(ALICE, ALICE, CT_PUBLISH, body),
        &ep(ALICE),
        100,
        &mut Lcg(1),
    );
    assert_eq!(why, None, "{m:?}");
    m
}

fn publish_endpoint(p: &mut Presence, availability: u32) {
    let body =
        client::publish_endpoint_body(ALICE, A_ID, "pc", availability, "Office 3", [0, 0]).unwrap();
    let (m, _, why) = p.service(
        &service(ALICE, ALICE, CT_PUBLISH, body),
        &ep(ALICE),
        100,
        &mut Lcg(1),
    );
    assert_eq!(why, None, "{}", String::from_utf8_lossy(&m.body));
}

fn batch(p: &mut Presence, call_id: &str, polling: bool) -> (Message, Vec<Notify>) {
    let mut m = subscribe(BOB, BOB, call_id);
    client::batch_headers(&mut m, polling);
    m.body = client::batch_body(BOB, &[ALICE.to_string()], 1, true, &[])
        .unwrap()
        .into_bytes();
    let (r, n, why) = p.subscribe(&m, &ep(BOB), 110, &mut Lcg(2));
    assert_eq!(why, None, "{r:?}");
    (r, n)
}

#[test]
fn publish_answers_with_the_roaming_self_set_and_counts_versions() {
    let mut p = presence();
    let r = publish_status(&mut p, client::UserStatus::Busy, [0, 0]);
    assert_eq!(r.status_code(), Some(200));
    let body = String::from_utf8(r.body.clone()).unwrap();
    assert!(body.starts_with("<roamingData"), "{body}");
    assert!(body.contains("version=\"1\""), "{body}");
    // Same version again: 409 with the current version, read by the client's parser.
    let body =
        client::publish_state_body(ALICE, client::UserStatus::Away, [0, 0], Some(A_ID)).unwrap();
    let (r, _, why) = p.service(
        &service(ALICE, ALICE, CT_PUBLISH, body),
        &ep(ALICE),
        101,
        &mut Lcg(3),
    );
    assert_eq!(why, Some(Refusal::Conflict));
    assert_eq!(r.status_code(), Some(409));
    let faults = client::parse_fault(std::str::from_utf8(&r.body).unwrap()).unwrap();
    assert_eq!(faults.len(), 2);
    assert!(faults.iter().all(|f| f.cur_version == 1));
    // With the right versions it is accepted.
    publish_status(&mut p, client::UserStatus::Away, [1, 1]);
}

#[test]
fn publishing_for_someone_else_or_an_unknown_category_is_refused() {
    let mut p = presence();
    let body = client::publish_state_body(BOB, client::UserStatus::Busy, [0, 0], None).unwrap();
    let (r, _, why) = p.service(
        &service(ALICE, BOB, CT_PUBLISH, body.clone()),
        &ep(ALICE),
        1,
        &mut Lcg(1),
    );
    assert_eq!((r.status_code(), why), (Some(403), Some(Refusal::NotSelf)));
    let (r, _, why) = p.service(
        &service(ALICE, ALICE, CT_PUBLISH, body),
        &ep(ALICE),
        1,
        &mut Lcg(1),
    );
    assert_eq!(
        (r.status_code(), why),
        (Some(400), Some(Refusal::BadDocument))
    );
    let forged = format!(
        "<publish xmlns=\"{NS_PUBLISH}\"><publications uri=\"{ALICE}\"><publication categoryName=\"services\" instance=\"0\" container=\"100\" version=\"0\" expireType=\"user\"><services xmlns=\"{NS_SERVICE}\"/></publication></publications></publish>"
    );
    let (r, _, why) = p.service(
        &service(ALICE, ALICE, CT_PUBLISH, forged),
        &ep(ALICE),
        1,
        &mut Lcg(1),
    );
    assert_eq!(
        (r.status_code(), why),
        (Some(403), Some(Refusal::Forbidden))
    );
    // Another endpoint's ID is refused.
    let body =
        client::publish_state_body(ALICE, client::UserStatus::Busy, [0, 0], Some(B_ID)).unwrap();
    let (r, _, _) = p.service(
        &service(ALICE, ALICE, CT_PUBLISH, body),
        &ep(ALICE),
        1,
        &mut Lcg(1),
    );
    assert_eq!(r.status_code(), Some(403));
    // Entities are refused by the bounded reader.
    let evil = "<!DOCTYPE x [<!ENTITY a \"b\">]><publish/>".to_string();
    let (r, _, _) = p.service(
        &service(ALICE, ALICE, CT_PUBLISH, evil),
        &ep(ALICE),
        1,
        &mut Lcg(1),
    );
    assert_eq!(r.status_code(), Some(400));
}

#[test]
fn a_colleague_sees_the_aggregated_state_and_is_notified_of_changes() {
    let mut p = presence();
    publish_endpoint(&mut p, 3500);
    let (r, _) = batch(&mut p, "batch-1", false);
    assert_eq!(r.status_code(), Some(200));
    let (states, contacts) = client::parse_batch(&r).unwrap();
    assert!(states.is_empty());
    let alice = contacts.iter().find(|c| c.uri == ALICE).expect("alice");
    assert_eq!(alice.availability, Some(3500));
    assert_eq!(alice.video, Some(false));
    assert_eq!(alice.location.as_deref(), Some("Office 3"));
    // Alice sets Busy: bob's dialog gets a NOTIFY with the new aggregated state.
    let body =
        client::publish_state_body(ALICE, client::UserStatus::Busy, [0, 0], Some(A_ID)).unwrap();
    let (_, notifies, _) = p.service(
        &service(ALICE, ALICE, CT_PUBLISH, body),
        &ep(ALICE),
        120,
        &mut Lcg(5),
    );
    let n = notifies
        .iter()
        .find(|n| n.aor == BOB)
        .expect("notify to bob");
    assert_eq!(n.epid, "b1");
    assert_eq!(n.msg.header_values("Event").next(), Some(EVENT_PRESENCE));
    let c = client::parse_categories(std::str::from_utf8(&n.msg.body).unwrap()).unwrap();
    assert_eq!(c.availability, Some(6500));
    // The client publishes no activity for Busy, so the aggregated activity is empty
    // (§3.8.5.1.2.3: "SHOULD be empty if the set of activities is empty").
    assert_eq!(c.activity, None);
    // The subscriber document carries no container, version or expiry (§3.2.5.3).
    let text = String::from_utf8_lossy(&n.msg.body);
    assert!(
        !text.contains("container=") && !text.contains("version="),
        "{text}"
    );
    // Bob became a subscriber of alice (context element).
    assert_eq!(p.publishers.get(ALICE).unwrap().subscribers.len(), 1);
}

#[test]
fn idle_machine_and_manual_state_follow_section_3_8() {
    let mut p = presence();
    publish_endpoint(&mut p, 4500);
    publish_status(&mut p, client::UserStatus::Busy, [0, 0]);
    let (r, _) = batch(&mut p, "poll", true);
    let (_, contacts) = client::parse_batch(&r).unwrap();
    // Busy (6500) while the machine is idle: +1500 → BusyIdle (8000).
    assert_eq!(contacts[0].availability, Some(8000));
    // Appear offline wins as the newest manual state.
    publish_status(&mut p, client::UserStatus::AppearOffline, [1, 1]);
    let (r, _) = batch(&mut p, "poll2", true);
    let (_, contacts) = client::parse_batch(&r).unwrap();
    assert!(contacts[0].availability.unwrap() >= 18000);
    // Polling leaves no dialog.
    assert_eq!(p.dialogs(), 0);
}

#[test]
fn container_membership_selects_what_a_subscriber_sees() {
    let mut p = presence();
    publish_endpoint(&mut p, 3500);
    // Alice puts bob into the blocked container 32000, which has no state.
    let body = client::set_container_members_body(&[client::MemberChange {
        container: 32000,
        version: 0,
        add: true,
        user: client::member_value(BOB).unwrap(),
    }])
    .unwrap();
    let (r, _, why) = p.service(
        &service(ALICE, ALICE, CT_SET_CONTAINERS, body.clone()),
        &ep(ALICE),
        105,
        &mut Lcg(1),
    );
    assert_eq!((r.status_code(), why), (Some(200), None));
    // The same version again is a conflict.
    let (r, _, _) = p.service(
        &service(ALICE, ALICE, CT_SET_CONTAINERS, body),
        &ep(ALICE),
        105,
        &mut Lcg(1),
    );
    assert_eq!(r.status_code(), Some(409));
    // Membership alone changes nothing: only containers holding the category count
    // (§3.2.5.3), so bob still sees the state of container 200.
    let (r, _) = batch(&mut p, "poll", true);
    let (_, contacts) = client::parse_batch(&r).unwrap();
    assert_eq!(contacts[0].availability, Some(3500));
    // With an offline state in container 32000 bob, as its member, sees that one (rule 1).
    let blocked = format!(
        "<publish xmlns=\"{NS_PUBLISH}\"><publications uri=\"{ALICE}\"><publication categoryName=\"state\" instance=\"0\" container=\"32000\" version=\"0\" expireType=\"static\"><state xmlns=\"{NS_STATE}\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" manual=\"true\" xsi:type=\"userState\"><availability>18500</availability></state></publication></publications></publish>"
    );
    let (r, _, why) = p.service(
        &service(ALICE, ALICE, CT_PUBLISH, blocked),
        &ep(ALICE),
        106,
        &mut Lcg(1),
    );
    assert_eq!((r.status_code(), why), (Some(200), None));
    let (r, _) = batch(&mut p, "poll2", true);
    let text = String::from_utf8_lossy(&r.body);
    assert!(
        text.contains("<availability>18500</availability>"),
        "{text}"
    );
    assert!(!text.contains("3500<"), "{text}");
}

#[test]
fn private_categories_are_never_served_to_others() {
    let mut p = presence();
    let routing = client::publish_block_routing_body(ALICE, 0).unwrap();
    let (r, _, why) = p.service(
        &service(ALICE, ALICE, CT_PUBLISH, routing),
        &ep(ALICE),
        1,
        &mut Lcg(1),
    );
    assert_eq!((r.status_code(), why), (Some(200), None));
    let mut m = subscribe(BOB, BOB, "c");
    client::batch_headers(&mut m, true);
    m.body = format!(
        "<batchSub xmlns=\"{NS_BATCH}\" uri=\"{BOB}\" name=\"\"><action name=\"subscribe\" id=\"1\"><adhocList><resource uri=\"{ALICE}\"/></adhocList><categoryList xmlns=\"http://schemas.microsoft.com/2006/09/sip/categorylist\"><category name=\"routing\"/></categoryList></action></batchSub>"
    )
    .into_bytes();
    let (r, _, _) = p.subscribe(&m, &ep(BOB), 2, &mut Lcg(2));
    assert!(!String::from_utf8_lossy(&r.body).contains("routing"));
}

#[test]
fn self_subscription_returns_everything_and_follows_changes() {
    let mut p = presence();
    let mut m = subscribe(ALICE, ALICE, "self-1");
    client::self_subscribe(&mut m);
    let (r, _, why) = p.subscribe(&m, &ep(ALICE), 1, &mut Lcg(1));
    assert_eq!((r.status_code(), why), (Some(200), None));
    let body = String::from_utf8(r.body.clone()).unwrap();
    let containers = client::parse_containers(&body).unwrap().unwrap();
    assert!(containers
        .iter()
        .any(|c| c.id == 200 && !c.members.is_empty()));
    assert!(client::parse_subscribers(&body).unwrap().is_some());
    assert!(client::parse_delegates(&body).unwrap().is_some());
    // A publication notifies the self dialog.
    let body =
        client::publish_state_body(ALICE, client::UserStatus::Busy, [0, 0], Some(A_ID)).unwrap();
    let (_, notifies, _) = p.service(
        &service(ALICE, ALICE, CT_PUBLISH, body),
        &ep(ALICE),
        2,
        &mut Lcg(1),
    );
    let n = notifies
        .iter()
        .find(|n| n.aor == ALICE)
        .expect("self notify");
    assert_eq!(n.msg.header_values("Event").next(), Some(EVENT_SELF));
    // Someone else's self data: refused.
    let mut m = subscribe(BOB, ALICE, "self-2");
    client::self_subscribe(&mut m);
    let (r, _, why) = p.subscribe(&m, &ep(BOB), 3, &mut Lcg(1));
    assert_eq!(why, Some(Refusal::NotSelf));
    assert_ne!(r.status_code(), Some(200));
}

#[test]
fn unregistered_endpoints_and_foreign_dialogs_are_refused() {
    let mut p = presence();
    let mut m = subscribe(BOB, BOB, "x");
    client::batch_headers(&mut m, false);
    m.body = client::batch_body(BOB, &[ALICE.to_string()], 1, false, &[])
        .unwrap()
        .into_bytes();
    let unregistered = Endpoint {
        aor: BOB,
        epid: "b1",
        instance: None,
    };
    let (r, _, why) = p.subscribe(&m, &unregistered, 1, &mut Lcg(1));
    assert_eq!(
        (r.status_code(), why),
        (Some(401), Some(Refusal::NotRegistered))
    );
    let mut m = Message::request("SUBSCRIBE", BOB);
    m.push_header("Via", "SIP/2.0/TLS 192.0.2.1:5000;branch=z9hG4bK3");
    m.push_header("From", &format!("<{BOB}>;tag=s1;epid=b1"));
    m.push_header("To", &format!("<{BOB}>;tag=nope"));
    m.push_header("Call-ID", "x");
    m.push_header("CSeq", "2 SUBSCRIBE");
    client::batch_headers(&mut m, false);
    let (r, _, why) = p.subscribe(&m, &ep(BOB), 1, &mut Lcg(1));
    assert_eq!((r.status_code(), why), (Some(481), Some(Refusal::NoDialog)));
}

#[test]
fn leaving_endpoint_removes_its_data_and_notifies() {
    let mut p = presence();
    publish_endpoint(&mut p, 3500);
    let _ = batch(&mut p, "b", false);
    let notifies = p.endpoint_gone(ALICE, "a1", A_ID, true, 200);
    let n = notifies.iter().find(|n| n.aor == BOB).expect("notify");
    let c = client::parse_categories(std::str::from_utf8(&n.msg.body).unwrap()).unwrap();
    assert_eq!(c.availability, Some(OFFLINE));
    // Subscriptions expire.
    assert!(p.dialogs() > 0);
    let _ = p.tick(200 + 43_200 + 1);
    assert_eq!(p.dialogs(), 0);
}

#[test]
fn stored_xml_round_trips_with_namespaces() {
    let src = "<state xmlns=\"http://schemas.microsoft.com/2006/09/sip/state\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:type=\"userState\"><availability>3500</availability><x xmlns=\"urn:o\">a&amp;b</x></state>";
    let e = commscraft_xml::parse(src, &limits()).unwrap();
    let out = xml::write(&e).unwrap();
    let again = commscraft_xml::parse(&out, &limits()).unwrap();
    assert_eq!(e, again);
    let bad = commscraft_xml::parse("<a xmlns:q=\"urn:q\" q:z=\"1\"/>", &limits()).unwrap();
    assert_eq!(xml::write(&bad), None);
}

fn contacts_sub(p: &mut Presence, call_id: &str, polling: bool) -> client::ContactList {
    let mut m = subscribe(ALICE, ALICE, call_id);
    client::contacts_headers(&mut m, polling);
    let (r, _, why) = p.subscribe(&m, &ep(ALICE), 1, &mut Lcg(4));
    assert_eq!((r.status_code(), why), (Some(200), None), "{r:?}");
    assert_eq!(r.header_values("Content-Type").next(), Some(CT_CONTACTS));
    client::parse_contact_list(std::str::from_utf8(&r.body).unwrap()).unwrap()
}

fn edit(p: &mut Presence, e: client::ContactEdit, delta: u64) -> (Message, Vec<Notify>) {
    let body = client::contact_edit_body(&e, delta).unwrap();
    let (r, n, _) = p.service(
        &service(ALICE, ALICE, client::CONTACT_EDIT_TYPE, body),
        &ep(ALICE),
        2,
        &mut Lcg(5),
    );
    (r, n)
}

#[test]
fn the_contact_list_is_kept_and_changes_are_notified_as_deltas() {
    let mut p = presence();
    let l = contacts_sub(&mut p, "cl-1", false);
    assert_eq!(l.delta_num, Some(0));
    assert_eq!(l.groups.len(), 1);
    assert_eq!(l.groups[0].name, "~");
    // A group, then a contact in it.
    let (r, n) = edit(
        &mut p,
        client::ContactEdit::AddGroup {
            name: "Team".into(),
        },
        0,
    );
    assert_eq!(r.status_code(), Some(200));
    assert!(String::from_utf8_lossy(&r.body).contains("<m:groupID>2</m:groupID>"));
    let delta = std::str::from_utf8(&n[0].msg.body).unwrap();
    assert_eq!(
        client::contact_document_kind(delta),
        client::ContactDocument::Delta
    );
    let (r, _) = edit(
        &mut p,
        client::ContactEdit::Set {
            uri: BOB.into(),
            name: "Bob".into(),
            groups: vec![2],
            subscribed: true,
        },
        1,
    );
    assert_eq!(r.status_code(), Some(200));
    // The client fetches the full list again on a delta.
    let l = contacts_sub(&mut p, "cl-2", true);
    assert_eq!(l.delta_num, Some(2));
    let bob = l.contacts.iter().find(|c| c.uri == BOB).expect("bob");
    assert_eq!(
        (bob.name.as_str(), bob.groups.as_slice()),
        ("Bob", &[2u32][..])
    );
    // A stale version is refused and changes nothing.
    let (r, _) = edit(&mut p, client::ContactEdit::Delete { uri: BOB.into() }, 1);
    assert_eq!(r.status_code(), Some(409));
    // A group with members cannot be deleted; the default group never.
    let (r, _) = edit(&mut p, client::ContactEdit::DeleteGroup { id: 2 }, 2);
    assert_eq!(r.status_code(), Some(409));
    let (r, _) = edit(&mut p, client::ContactEdit::DeleteGroup { id: 1 }, 2);
    assert_eq!(r.status_code(), Some(403));
    let (r, _) = edit(&mut p, client::ContactEdit::Delete { uri: BOB.into() }, 2);
    assert_eq!(r.status_code(), Some(200));
    let (r, _) = edit(&mut p, client::ContactEdit::DeleteGroup { id: 2 }, 3);
    assert_eq!(r.status_code(), Some(200));
    let l = contacts_sub(&mut p, "cl-3", true);
    assert_eq!(
        (l.delta_num, l.groups.len(), l.contacts.len()),
        (Some(4), 1, 0)
    );
}

#[test]
fn another_users_contact_list_is_neither_read_nor_changed() {
    let mut p = presence();
    let mut m = subscribe(BOB, ALICE, "cl-x");
    client::contacts_headers(&mut m, false);
    let (r, _, why) = p.subscribe(&m, &ep(BOB), 1, &mut Lcg(1));
    assert_eq!((r.status_code(), why), (Some(403), Some(Refusal::NotSelf)));
    let body = client::contact_edit_body(
        &client::ContactEdit::Set {
            uri: BOB.into(),
            name: String::new(),
            groups: vec![],
            subscribed: true,
        },
        0,
    )
    .unwrap();
    let (r, _, why) = p.service(
        &service(BOB, ALICE, client::CONTACT_EDIT_TYPE, body),
        &ep(BOB),
        1,
        &mut Lcg(1),
    );
    assert_eq!((r.status_code(), why), (Some(403), Some(Refusal::NotSelf)));
    // Unknown groups and names over 256 bytes are refused.
    let body = client::contact_edit_body(
        &client::ContactEdit::Set {
            uri: BOB.into(),
            name: String::new(),
            groups: vec![7],
            subscribed: true,
        },
        0,
    )
    .unwrap();
    let (r, _, _) = p.service(
        &service(ALICE, ALICE, client::CONTACT_EDIT_TYPE, body),
        &ep(ALICE),
        1,
        &mut Lcg(1),
    );
    assert_eq!(r.status_code(), Some(400));
    let long = format!(
        "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://schemas.xmlsoap.org/soap/envelope/\"><SOAP-ENV:Body><m:addGroup xmlns:m=\"http://schemas.microsoft.com/winrtc/2002/11/sip\"><m:name>{}</m:name><m:deltaNum>0</m:deltaNum></m:addGroup></SOAP-ENV:Body></SOAP-ENV:Envelope>",
        "x".repeat(300)
    );
    let (r, _, _) = p.service(
        &service(ALICE, ALICE, client::CONTACT_EDIT_TYPE, long),
        &ep(ALICE),
        1,
        &mut Lcg(1),
    );
    assert_eq!(r.status_code(), Some(400));
}

#[test]
fn several_batch_dialogs_of_one_endpoint_stay() {
    let mut p = presence();
    publish_endpoint(&mut p, 3500);
    let _ = batch(&mut p, "batch-a", false);
    let _ = batch(&mut p, "batch-b", false);
    assert_eq!(p.dialogs(), 2);
}

/// A watcher `n` (sip:wNNNN@example.test) subscribing to `targets` in one batch.
fn watch(p: &mut Presence, n: usize, targets: &[String], now: u64) -> (Message, Vec<Notify>) {
    let aor = format!("sip:w{n:04}@example.test");
    let mut m = Message::request("SUBSCRIBE", &aor);
    m.push_header("Via", "SIP/2.0/TLS 192.0.2.1:5000;branch=z9hG4bK2");
    m.push_header("From", &format!("<{aor}>;tag=s{n};epid=e{n}"));
    m.push_header("To", &format!("<{aor}>"));
    m.push_header("Call-ID", &format!("batch-{n}"));
    m.push_header("CSeq", "1 SUBSCRIBE");
    m.push_header("Contact", &format!("<{aor};opaque=user:epid:x;gruu>"));
    client::batch_headers(&mut m, false);
    m.body = client::batch_body(&aor, targets, 1, true, &[])
        .unwrap()
        .into_bytes();
    let epid = format!("e{n}");
    let instance = format!("1b2c3d4e-0000-4000-8000-{n:012}");
    let e = Endpoint {
        aor: &aor,
        epid: &epid,
        instance: Some(&instance),
    };
    let (r, notifies, why) = p.subscribe(&m, &e, now, &mut Lcg(7));
    assert_eq!(why, None, "{r:?}");
    (r, notifies)
}

#[test]
fn new_watchers_are_announced_once_per_tick_with_the_whole_list() {
    let mut p = presence();
    let mut m = subscribe(ALICE, ALICE, "self-1");
    client::self_subscribe(&mut m);
    let (r, _, why) = p.subscribe(&m, &ep(ALICE), 1, &mut Lcg(1));
    assert_eq!((r.status_code(), why), (Some(200), None));
    // 50 colleagues add alice within one tick: no NOTIFY to alice per watcher …
    for n in 0..50 {
        let (_, notifies) = watch(&mut p, n, &[ALICE.to_string()], 2);
        assert!(
            notifies.iter().all(|x| x.aor != ALICE),
            "watcher {n} caused an immediate self NOTIFY"
        );
    }
    // … but one at the tick, carrying all 50 (read with the client's parser).
    let notifies = p.tick(3);
    let mine: Vec<&Notify> = notifies.iter().filter(|x| x.aor == ALICE).collect();
    assert_eq!(mine.len(), 1);
    let body = std::str::from_utf8(&mine[0].msg.body).unwrap();
    let subs = client::parse_subscribers(body).unwrap().unwrap();
    assert_eq!(subs.len(), 50);
    // Nothing new: the next tick is quiet.
    assert!(p.tick(4).iter().all(|x| x.aor != ALICE));
    assert!(p.dialogs.check());
}

#[test]
fn the_dialog_indexes_follow_every_change() {
    let mut p = presence();
    publish_endpoint(&mut p, 3500);
    let targets: Vec<String> = (0..20)
        .map(|k| format!("sip:t{k:02}@example.test"))
        .collect();
    for n in 0..30 {
        let _ = watch(&mut p, n, &targets[n % 10..n % 10 + 10], 10);
        let _ = watch(&mut p, n, &[ALICE.to_string()], 10);
    }
    assert!(p.dialogs.check());
    // A publication reaches exactly the watchers of alice, found through the index.
    let notifies = {
        let body = client::publish_state_body(ALICE, client::UserStatus::Busy, [0, 0], Some(A_ID))
            .unwrap();
        p.service(
            &service(ALICE, ALICE, CT_PUBLISH, body),
            &ep(ALICE),
            11,
            &mut Lcg(1),
        )
        .1
    };
    let watchers: BTreeSet<&str> = notifies
        .iter()
        .filter(|n| n.aor != ALICE)
        .map(|n| n.aor.as_str())
        .collect();
    assert_eq!(watchers.len(), 30);
    // Endpoints leave, dialogs expire: the indexes shrink with the table.
    for n in 0..15 {
        let aor = format!("sip:w{n:04}@example.test");
        let instance = format!("1b2c3d4e-0000-4000-8000-{n:012}");
        let _ = p.endpoint_gone(&aor, &format!("e{n}"), &instance, true, 12);
    }
    assert!(p.dialogs.check());
    assert_eq!(p.dialogs(), 30);
    let _ = p.tick(10 + 43_200 + 1);
    assert_eq!(p.dialogs(), 0);
    assert!(p.dialogs.check());
}

/// Replicas (cluster): alice is at home elsewhere. Watching her asks her home node once, a
/// snapshot updates the watchers, the subscriber entry goes to her node, and nothing reaches a
/// replica that nobody here watches or that exceeds the limits.
#[test]
fn replicas_follow_their_home_node_within_limits() {
    let mut p = presence();
    p.set_local(Box::new(|aor| aor != ALICE));
    // Before anyone watches her, a snapshot is ignored.
    let snap = |availability: u32| {
        sync::Snapshot {
        containers: vec![
            (0, vec![("everyone".into(), String::new())]),
            (200, vec![("sameEnterprise".into(), String::new())]),
        ],
        instances: vec![sync::SnapInstance {
            container: 200,
            category: "state".into(),
            instance: 0,
            publish_time: 1,
            data: format!(
                "<state xmlns=\"http://schemas.microsoft.com/2006/09/sip/state\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:type=\"aggregateState\"><availability>{availability}</availability></state>"
            ),
        }],
    }
    };
    assert!(p.apply_snapshot(ALICE, snap(3500), 1).is_empty());
    let (_, _) = watch(&mut p, 1, &[ALICE.to_string()], 1);
    let (_, _) = watch(&mut p, 2, &[ALICE.to_string()], 1);
    let out = p.take_sync();
    assert_eq!(
        out.watch,
        [ALICE.to_string()],
        "one request for two watchers"
    );
    assert_eq!(
        out.subscriber_adds.len(),
        2,
        "her subscriber list is on her node"
    );
    assert!(p
        .publishers
        .get(ALICE)
        .is_none_or(|x| x.subscribers.is_empty()));
    // A snapshot reaches both watchers with her state.
    let n = p.apply_snapshot(ALICE, snap(3500), 2);
    assert_eq!(n.len(), 2);
    assert!(n
        .iter()
        .all(|x| std::str::from_utf8(&x.msg.body).unwrap().contains("3500")));
    // The same data again: nothing to tell.
    assert!(p.apply_snapshot(ALICE, snap(3500), 3).is_empty());
    // Beyond the publisher limit: refused, the replica stays as it was.
    let mut big = snap(6500);
    big.instances.first_mut().unwrap().data = "x".repeat(300 * 1024);
    assert!(p.apply_snapshot(ALICE, big, 4).is_empty());
    // Replicas do not expire here and do not report changes of their own.
    assert!(p
        .tick(10_000_000)
        .iter()
        .all(|x| !std::str::from_utf8(&x.msg.body).unwrap().contains("18500")));
    assert!(p.take_sync().changed.is_empty());
    // A local user's snapshot is never overwritten from outside.
    publish_endpoint(&mut p, 3500);
    assert!(p.apply_snapshot(BOB, snap(9500), 5).is_empty());
}

/// A batch subscription of `aor` from its registered endpoint `epid` to `targets`, adding
/// itself to their subscriber lists.
fn batch_as(p: &mut Presence, aor: &str, epid: &str, call_id: &str, targets: &[String], now: u64) {
    let mut m = Message::request("SUBSCRIBE", aor);
    m.push_header("Via", "SIP/2.0/TLS 192.0.2.1:5000;branch=z9hG4bK2");
    m.push_header("From", &format!("<{aor}>;tag=t{call_id};epid={epid}"));
    m.push_header("To", &format!("<{aor}>"));
    m.push_header("Call-ID", call_id);
    m.push_header("CSeq", "1 SUBSCRIBE");
    m.push_header("Contact", &format!("<{aor};opaque=user:epid:x;gruu>"));
    client::batch_headers(&mut m, false);
    m.body = client::batch_body(aor, targets, 1, true, &[])
        .unwrap()
        .into_bytes();
    let instance = format!(
        "1b2c3d4e-0000-4000-8000-{:0>12}",
        epid.trim_start_matches('e')
    );
    let e = Endpoint {
        aor,
        epid,
        instance: Some(&instance),
    };
    let (r, _, why) = p.subscribe(&m, &e, now, &mut Lcg(7));
    assert_eq!((r.status_code(), why), (Some(200), None), "{r:?}");
}

/// SRV-SR-40: budgets per user, per dialog and per publisher hold, also with more endpoints
/// than the registrar would let in; what nobody needs any more is freed, also the queues for other nodes on a
/// node without a cluster.
#[test]
fn presence_state_stays_within_its_budgets() {
    let mut p = Presence::new(Config {
        domains: vec!["example.test".into()],
        fqdn: "cs01.example.test".into(),
        max_instances: 8,
        max_dialogs_per_user: 5,
        max_contacts: 3,
        ..Config::default()
    });
    let targets = |from: usize, n: usize| -> Vec<String> {
        (from..from + n)
            .map(|i| format!("sip:t{i:04}@example.test"))
            .collect()
    };
    // One user with 20 endpoints, each watching 50 others: at most 5 dialogs of the user stay.
    for i in 0..20 {
        batch_as(
            &mut p,
            BOB,
            &format!("e{i}"),
            &format!("c{i}"),
            &targets(i * 50, 50),
            10,
        );
    }
    // And a self subscription: the oldest batch makes room.
    let mut m = subscribe(BOB, BOB, "self-b");
    client::self_subscribe(&mut m);
    let (r, _, why) = p.subscribe(&m, &ep(BOB), 10, &mut Lcg(3));
    assert_eq!((r.status_code(), why), (Some(200), None));
    let u = p.usage();
    assert_eq!(u.dialogs, 5);
    assert_eq!(u.refused.get("dialogs per user"), Some(&16));
    // Bob added himself to at most 3 subscriber lists, whatever he watched.
    assert_eq!(u.subscriber_entries, 3);
    assert!(u.refused.get("listed").copied().unwrap_or(0) > 0);
    assert!(p.dialogs.check());
    // Publications: at most 8 instances, however small.
    let publication = |i: u32| {
        format!("<publication categoryName=\"state\" instance=\"{i}\" container=\"3\" version=\"0\" expireType=\"static\"><state xmlns=\"{NS_STATE}\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" manual=\"true\" xsi:type=\"userState\"><availability>3500</availability></state></publication>")
    };
    let publish = |p: &mut Presence, from: u32, n: u32| {
        let all: String = (from..from + n).map(publication).collect();
        let body = format!("<publish xmlns=\"{NS_PUBLISH}\"><publications uri=\"{ALICE}\">{all}</publications></publish>");
        let (r, _, why) = p.service(
            &service(ALICE, ALICE, CT_PUBLISH, body),
            &ep(ALICE),
            20,
            &mut Lcg(1),
        );
        (r.status_code(), why)
    };
    assert_eq!(publish(&mut p, 1, 6), (Some(200), None));
    assert_eq!(
        publish(&mut p, 100, 6),
        (Some(413), Some(Refusal::TooLarge))
    );
    assert_eq!(p.usage().refused.get("instances"), Some(&1));
    // The dialogs expire: the watched users nobody needs any more are forgotten, and no
    // queue for other nodes is left behind.
    let before = p.usage().publishers;
    let _ = p.tick(10 + 43_200 + 1);
    let after = p.usage();
    assert_eq!(after.dialogs, 0);
    assert!(
        after.publishers < before,
        "{before} -> {}",
        after.publishers
    );
    // Bob's own entry (from his self subscription) is gone; left: Alice (her publications)
    // and the three users with Bob in their lists.
    assert_eq!(after.publishers, 4);
    assert_eq!(p.dialogs.transitions_waiting(), 0);
}
