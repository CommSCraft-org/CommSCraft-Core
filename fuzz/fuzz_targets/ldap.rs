//! Directory answers from the network: LDAP message decoding (BER), filter strings from the
//! configuration, the channel binding certificate parser and the entry → address book mapping.
#![no_main]
use commscraft_core_ldap::{ber, client, import, proto};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = ber::frame_len(data);
    let mut r = ber::Reader::new(data);
    while let Some(t) = r.read() {
        let _ = ber::int(t.value);
        let _ = ber::oid_text(t.value);
    }
    let _ = client::tls_server_end_point(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = proto::parse_filter(s);
        let _ = client::Target::parse(s);
    }
    if let Some(m) = proto::decode(data) {
        if let proto::Response::Entry(e) = m.op {
            let settings = import::Settings {
                base: "DC=example,DC=org".into(),
                user_filter: proto::Filter::Present("objectClass".into()),
                group_filter: proto::Filter::Present("objectClass".into()),
                sip_attribute: "mail".into(),
                sip_domain: Some("example.org".into()),
                domains: vec!["example.org".into()],
                realm: "EXAMPLE.ORG".into(),
                page_size: 100,
                max_people: 10,
                max_groups: 10,
            };
            if let Some(p) = import::person(&e, &settings) {
                let book = commscraft_core_store::AddressBook {
                    imported: 0,
                    people: vec![p],
                    groups: Vec::new(),
                };
                let _ = commscraft_core_store::check_address_book(&book);
            }
            let _ = import::members(&e);
        }
    }
});
