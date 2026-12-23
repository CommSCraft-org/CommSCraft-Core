//! MS-DLX requests from the network: SOAP body and headers through `begin` and `handle`, against
//! a small fixed address book (the first byte selects the action).
#![no_main]
use commscraft_core_store::{AddressBook, Group, Person};
use commscraft_core_web::dlx::{self, Index};
use commscraft_core_web::Request;
use std::sync::OnceLock;

static INDEX: OnceLock<Index> = OnceLock::new();

fn index() -> Index {
    let person = |n: u8, name: &str, sip: &str| Person {
        id: format!("{n:02x}").repeat(16),
        dn: format!("CN={name},DC=example,DC=org"),
        sip: Some(sip.into()),
        display_name: Some(name.into()),
        mail: Some(sip.trim_start_matches("sip:").into()),
        enabled: true,
        ..Person::default()
    };
    let book = AddressBook {
        imported: 1,
        people: vec![
            person(1, "Alice Example", "sip:alice@example.org"),
            person(2, "Jürgen Müller", "sip:juergen@example.org"),
        ],
        groups: vec![Group {
            id: "aa".repeat(16),
            dn: "CN=Team,DC=example,DC=org".into(),
            name: "Team".into(),
            mail: Some("team@example.org".into()),
            sip: None,
            members: vec![
                "CN=Alice Example,DC=example,DC=org".into(),
                "CN=Team,DC=example,DC=org".into(),
            ],
        }],
    };
    Index::build(&book)
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let action = if mode & 1 == 0 {
        dlx::ACTION_SEARCH
    } else {
        dlx::ACTION_EXPAND
    };
    let req = Request {
        method: "POST".into(),
        path: dlx::PATH.into(),
        headers: vec![
            ("soapaction".into(), format!("\"{action}\"")),
            ("authorization".into(), "Negotiate YIIB".into()),
        ],
        body: rest.to_vec(),
        ..Request::default()
    };
    if dlx::begin(&req).is_ok() {
        let _ = dlx::handle(&req, INDEX.get_or_init(index));
    }
});
