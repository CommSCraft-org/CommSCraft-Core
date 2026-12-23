#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use super::*;
use commscraft_abs::book::{decompress, AddressBook as ClientBook};

/// 2026-12-16 12:00 UTC.
const NOON: u64 = 1_797_422_400;

fn person(n: u8, name: &str, sip: Option<&str>, mail: Option<&str>, enabled: bool) -> Person {
    Person {
        id: format!("{n:02x}").repeat(16),
        dn: format!("CN={name},DC=example,DC=org"),
        sip: sip.map(Into::into),
        display_name: Some(name.into()),
        mail: mail.map(Into::into),
        enabled,
        ..Person::default()
    }
}

fn book() -> AddressBook {
    let mut alice = person(
        1,
        "Alice Example",
        Some("sip:alice@example.org"),
        Some("alice@example.org"),
        true,
    );
    alice.given_name = Some("Alice".into());
    alice.surname = Some("Example".into());
    alice.title = Some("Engineer".into());
    alice.phone = Some("+49 30 1234".into());
    alice.mobile = Some("+49 170 5555".into());
    AddressBook {
        imported: NOON,
        people: vec![
            alice,
            person(2, "Bob Disabled", Some("sip:bob@example.org"), None, false),
            person(
                3,
                "Jürgen <Müller> & Co",
                None,
                Some("juergen@example.org"),
                true,
            ),
            person(4, "No Address", None, None, true),
            Person {
                id: "zz".into(),
                ..person(5, "Bad Guid", Some("sip:x@example.org"), None, true)
            },
        ],
        groups: Vec::new(),
    }
}

fn get(path: &str) -> Request {
    Request {
        method: "GET".into(),
        path: path.into(),
        headers: vec![("authorization".into(), "Negotiate YIIB".into())],
        ..Request::default()
    }
}

#[test]
fn the_client_reads_the_file_it_is_served() {
    let f = File::build(&book());
    let today = day(NOON).unwrap();
    assert_eq!(f.name, format!("F-{today:04X}.lsabs"));
    assert_eq!(f.contacts, 2);
    let r = handle(&get(&format!("{PATH}/{}", f.name)), &f);
    assert_eq!(r.status, 200);
    assert_eq!(r.content_type, "application/octet-stream");
    // CommSCraft's own reader: blocks, CRC, header, attributes, contacts, trailer.
    let b = ClientBook::parse(&decompress(&r.body).unwrap()).unwrap();
    assert_eq!(b.created, today);
    assert!(!b.normalized);
    assert_eq!(b.contacts.len(), 2);
    assert!(b.hash.is_some());
    let hits = b.search("alice", 10);
    assert_eq!(hits.len(), 1);
    let a = &hits[0];
    assert_eq!(a.display_name.as_deref(), Some("Alice Example"));
    assert_eq!(a.sip.as_deref(), Some("sip:alice@example.org"));
    assert_eq!(a.mail.as_deref(), Some("alice@example.org"));
    assert_eq!(a.title.as_deref(), Some("Engineer"));
    assert_eq!(a.phones, ["+49 30 1234", "+49 170 5555"]);
    // Directory text goes out as it is (no markup in a binary file); the client cleans it.
    assert_eq!(
        b.search("jürgen", 10)[0].display_name.as_deref(),
        Some("Jürgen <Müller> & Co")
    );
    // Disabled accounts, entries without SIP or mail and broken ids stay out.
    assert!(b.search("bob", 10).is_empty());
    assert!(b.search("no address", 10).is_empty());
    assert!(b.search("bad guid", 10).is_empty());
}

#[test]
fn only_the_current_full_file_is_served() {
    let f = File::build(&book());
    let today = day(NOON).unwrap();
    for name in [
        format!("D-{:04X}-{today:04X}.lsabs", today - 1),
        format!("C-{:04X}-{today:04X}.lsabs", today - 1),
        format!("F-{today:04X}.dabs"),
        format!("F-{:04X}.lsabs", today - 1),
        "../store.db".into(),
        String::new(),
    ] {
        assert_eq!(
            handle(&get(&format!("{PATH}/{name}")), &f).status,
            404,
            "{name}"
        );
    }
    // Lower-case names are the same file.
    let lower = format!("{PATH}/{}", f.name.to_ascii_lowercase());
    assert_eq!(handle(&get(&lower), &f).status, 200);
    // Before the first import there is no file.
    let none = File::build(&AddressBook::default());
    assert_eq!(none, File::default());
    assert_eq!(
        handle(&get(&format!("{PATH}/{}", f.name)), &none).status,
        404
    );
}

#[test]
fn only_get_with_kerberos_goes_on() {
    assert!(is_service(&get("/abs/handler/F-2508.lsabs")));
    assert!(is_service(&get("/ABS/Handler/F-2508.lsabs")));
    assert!(!is_service(&get("/abs/handler")));
    assert!(!is_service(&get("/abs/handlerX/F-2508.lsabs")));
    assert!(!is_service(&get("/groupexpansion/service.svc")));
    let mut post = get("/abs/handler/F-2508.lsabs");
    post.method = "POST".into();
    let r = begin(&post).unwrap_err();
    assert_eq!(r.status, 405);
    let mut anon = get("/abs/handler/F-2508.lsabs");
    anon.headers.clear();
    let r = begin(&anon).unwrap_err();
    assert_eq!(r.status, 401);
    assert!(r
        .headers
        .iter()
        .any(|(k, v)| *k == "www-authenticate" && v == "Negotiate"));
    let mut ntlm = get("/abs/handler/F-2508.lsabs");
    ntlm.headers = vec![("authorization".into(), "NTLM TlRMTVNTUAABAAAA".into())];
    assert_eq!(begin(&ntlm).unwrap_err().status, 401);
    assert!(begin(&get("/abs/handler/F-2508.lsabs")).is_ok());
}

#[test]
fn blocks_and_checksums_follow_the_specification() {
    // CRC-32 check value (the reflected 0xEDB88320 polynomial): "123456789" → 0xCBF43926.
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    assert_eq!(crc32(b"123456789"), commscraft_abs::crc32(b"123456789"));
    // Large input: several blocks of at most 0x10000 bytes, each stored.
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let out = stored_blocks(&data);
    assert_eq!(out.len(), data.len() + 4 * 12);
    assert_eq!(&out[4..8], &0x10000u32.to_le_bytes());
    assert_eq!(commscraft_abs::decompress_file(&out).unwrap(), data);
    assert_eq!(stored_blocks(&[]), Vec::<u8>::new());
    // Day numbers: 2001-01-01 is day 0; earlier times have none.
    assert_eq!(day(978_307_200), Some(0));
    assert_eq!(day(978_307_199), None);
    assert_eq!(day(u64::MAX), None);
}

#[test]
fn many_contacts_build_in_linear_time() {
    let people: Vec<Person> = (0..20_000u32)
        .map(|i| Person {
            id: format!("{:032x}", u128::from(i) + 1),
            dn: format!("CN=U{i},DC=x"),
            sip: Some(format!("sip:u{i}@example.org")),
            display_name: Some(format!("User {i}")),
            enabled: true,
            ..Person::default()
        })
        .collect();
    let book = AddressBook {
        imported: NOON,
        people,
        groups: Vec::new(),
    };
    let start = std::time::Instant::now();
    let f = File::build(&book);
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
    assert_eq!(f.contacts, 20_000);
    let b = ClientBook::parse(&decompress(&f.bytes).unwrap()).unwrap();
    assert_eq!(b.contacts.len(), 20_000);
    assert_eq!(b.search("user 19999", 5).len(), 1);
}
