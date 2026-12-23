#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use super::*;
use commscraft_core_store::Group;
use commscraft_dlx as client;

fn person(n: u8, name: &str, sip: &str, enabled: bool) -> Person {
    Person {
        id: format!("{n:02x}").repeat(16),
        dn: format!("CN={name},CN=Users,DC=example,DC=org"),
        principal: None,
        sip: Some(sip.into()),
        display_name: Some(name.into()),
        mail: Some(sip.trim_start_matches("sip:").into()),
        phone: Some("+49 30 1234".into()),
        enabled,
        ..Person::default()
    }
}

fn book() -> AddressBook {
    let mut people = vec![
        person(1, "Alice Example", "sip:alice@example.org", true),
        person(2, "Alicia Disabled", "sip:alicia@example.org", false),
        person(3, "Jürgen Müller", "sip:juergen@example.org", true),
        person(4, "<b>Mallory</b> & Co", "sip:mallory@example.org", true),
    ];
    people[0].title = Some("Engineer".into());
    AddressBook {
        imported: 1,
        people,
        groups: vec![
            Group {
                id: "aa".repeat(16),
                dn: "CN=Team,DC=example,DC=org".into(),
                name: "Team".into(),
                mail: Some("team@example.org".into()),
                sip: None,
                members: vec![
                    "CN=Alice Example,CN=Users,DC=example,DC=org".into(),
                    "cn=jürgen müller,cn=users,dc=example,dc=org".into(),
                    "CN=Alicia Disabled,CN=Users,DC=example,DC=org".into(),
                    "CN=Inner,DC=example,DC=org".into(),
                    "CN=Unknown Contact,DC=example,DC=org".into(),
                ],
            },
            Group {
                id: "bb".repeat(16),
                dn: "CN=Inner,DC=example,DC=org".into(),
                name: "Inner".into(),
                mail: Some("inner@example.org".into()),
                sip: None,
                members: vec![],
            },
        ],
    }
}

fn post(action: &str, body: String) -> Request {
    Request {
        method: "POST".into(),
        path: PATH.into(),
        headers: vec![
            ("soapaction".into(), format!("\"{action}\"")),
            ("authorization".into(), "Negotiate YIIB".into()),
        ],
        body: body.into_bytes(),
        ..Request::default()
    }
}

fn raw_search(value: &str, verb: &str, meta: &str) -> String {
    format!(
        "<soap:Envelope xmlns:soap=\"{NS_SOAP}\"><soap:Body><SearchAbEntry xmlns=\"{NS_DLX}\"><AbEntryRequest>\
<BasicSearch><SearchList>displayName,mail,telephoneNumber</SearchList><Value>{value}</Value><Verb>{verb}</Verb></BasicSearch>\
<Metadata>{meta}</Metadata></AbEntryRequest></SearchAbEntry></soap:Body></soap:Envelope>"
    )
}

fn text(r: &Response) -> String {
    String::from_utf8(r.body.clone()).unwrap()
}

#[test]
fn the_client_finds_people_by_prefix_without_disabled_accounts() {
    let ix = Index::build(&book());
    let r = handle(
        &post(ACTION_SEARCH, client::search_request("ali").unwrap()),
        &ix,
    );
    assert_eq!((r.status, r.content_type), (200, CONTENT_TYPE));
    let found = client::parse_response(&text(&r)).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].display_name.as_deref(), Some("Alice Example"));
    assert_eq!(found[0].sip_uri.as_deref(), Some("sip:alice@example.org"));
    assert_eq!(found[0].mail.as_deref(), Some("alice@example.org"));
    assert_eq!(found[0].title.as_deref(), Some("Engineer"));
    assert_eq!(found[0].phone.as_deref(), Some("+49 30 1234"));
    assert!(text(&r).contains("<EntryId>01010101-0101-0101-0101-010101010101</EntryId>"));
    assert!(text(&r).contains("<SourceNetwork>SameEnterprise</SourceNetwork>"));
    // Nothing found.
    let r = handle(
        &post(ACTION_SEARCH, client::search_request("zzz").unwrap()),
        &ix,
    );
    assert_eq!(client::parse_response(&text(&r)).unwrap(), vec![]);
    assert!(text(&r).contains("NoEntryFound"));
}

#[test]
fn search_is_case_and_accent_insensitive_and_groups_are_found() {
    let ix = Index::build(&book());
    for q in ["JURGEN", "jürg", "Juergen@"] {
        let r = handle(
            &post(ACTION_SEARCH, client::search_request(q).unwrap()),
            &ix,
        );
        let f = client::parse_response(&text(&r)).unwrap();
        assert_eq!(f.len(), 1, "{q}");
        assert_eq!(f[0].display_name.as_deref(), Some("Jürgen Müller"));
    }
    let r = handle(
        &post(ACTION_SEARCH, client::search_request("tea").unwrap()),
        &ix,
    );
    let f = client::parse_response(&text(&r)).unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].mail.as_deref(), Some("team@example.org"));
}

#[test]
fn hostile_directory_values_go_out_escaped() {
    let ix = Index::build(&book());
    let r = handle(
        &post(ACTION_SEARCH, client::search_request("<b>").unwrap()),
        &ix,
    );
    assert!(!text(&r).contains("<b>Mallory"));
    let f = client::parse_response(&text(&r)).unwrap();
    assert_eq!(f[0].display_name.as_deref(), Some("<b>Mallory</b> & Co"));
}

#[test]
fn verbs_lists_limits_and_hashes() {
    let ix = Index::build(&book());
    let all =
        "<FromDialPad>false</FromDialPad><MaxResultNum>20</MaxResultNum><ReturnList></ReturnList>";
    // Equals needs the whole value.
    let r = handle(
        &post(ACTION_SEARCH, raw_search("alice example", "Equals", all)),
        &ix,
    );
    assert!(text(&r).contains("Succeeded"));
    assert!(
        text(&r).contains("<Name>msRTCSIP-PrimaryUserAddress</Name>"),
        "empty ReturnList = all"
    );
    let r = handle(
        &post(ACTION_SEARCH, raw_search("alice", "Equals", all)),
        &ix,
    );
    assert!(text(&r).contains("NoEntryFound"));
    // MaxResultNum is respected.
    let one = all.replace("<MaxResultNum>20", "<MaxResultNum>1");
    let r = handle(
        &post(ACTION_SEARCH, raw_search("+49", "BeginsWith", &one)),
        &ix,
    );
    assert_eq!(text(&r).matches("<AbEntry>").count(), 1);
    // Dial pad: 2-5-4-2-3 = "alice".
    let pad = all.replace("<FromDialPad>false", "<FromDialPad>true");
    let r = handle(
        &post(ACTION_SEARCH, raw_search("25423", "BeginsWith", &pad)),
        &ix,
    );
    assert!(text(&r).contains("Alice Example"));
    // AbEntryHash changes when an attribute changes.
    let h = |b: &AddressBook| {
        let r = handle(
            &post(
                ACTION_SEARCH,
                raw_search(
                    "alice",
                    "BeginsWith",
                    &all.replace(
                        "<ReturnList></ReturnList>",
                        "<ReturnList>AbEntryHash</ReturnList>",
                    ),
                ),
            ),
            &Index::build(b),
        );
        let t = text(&r);
        let start = t.find("<Name>AbEntryHash</Name><Value>").unwrap() + 31;
        t[start..start + 32].to_string()
    };
    let mut changed = book();
    changed.people[0].title = Some("Manager".into());
    assert_ne!(h(&book()), h(&changed));
    assert_eq!(h(&book()), h(&book()));
}

#[test]
fn bad_search_requests_get_invalid_argument() {
    let ix = Index::build(&book());
    let ok = "<FromDialPad>false</FromDialPad><MaxResultNum>20</MaxResultNum><ReturnList>displayName</ReturnList>";
    for (value, verb, meta) in [
        ("alice", "Contains", ok),
        ("", "BeginsWith", ok),
        (
            "alice",
            "BeginsWith",
            "<FromDialPad>false</FromDialPad><MaxResultNum>20</MaxResultNum>",
        ),
        (
            "alice",
            "BeginsWith",
            "<FromDialPad>false</FromDialPad><MaxResultNum>-1</MaxResultNum><ReturnList/>",
        ),
    ] {
        let r = handle(&post(ACTION_SEARCH, raw_search(value, verb, meta)), &ix);
        assert!(
            text(&r).contains("InvalidArgumentError"),
            "{value} {verb} {meta}"
        );
    }
    let long = "a".repeat(MAX_VALUE + 1);
    let r = handle(
        &post(ACTION_SEARCH, raw_search(&long, "BeginsWith", ok)),
        &ix,
    );
    assert!(text(&r).contains("InvalidArgumentError"));
    // ChangeSearch is not offered.
    let body = format!(
        "<soap:Envelope xmlns:soap=\"{NS_SOAP}\"><soap:Body><SearchAbEntry xmlns=\"{NS_DLX}\"><AbEntryRequest>\
<ChangeSearch/><Metadata>{ok}</Metadata></AbEntryRequest></SearchAbEntry></soap:Body></soap:Envelope>"
    );
    assert!(text(&handle(&post(ACTION_SEARCH, body), &ix)).contains("InvalidArgumentError"));
}

#[test]
fn the_client_expands_a_list_with_nested_groups() {
    let ix = Index::build(&book());
    let r = handle(
        &post(
            ACTION_EXPAND,
            client::expand_request("Team@Example.org").unwrap(),
        ),
        &ix,
    );
    let e = client::parse_expand_response(&text(&r)).unwrap();
    assert_eq!(e.status, client::ExpandStatus::Success);
    let users: Vec<_> = e
        .users
        .iter()
        .filter_map(|u| u.sip_uri.as_deref())
        .collect();
    assert_eq!(
        users,
        ["sip:alice@example.org", "sip:juergen@example.org"],
        "no disabled, no unknown"
    );
    assert_eq!(e.nested_groups.len(), 1);
    assert_eq!(
        e.nested_groups[0].mail.as_deref(),
        Some("inner@example.org")
    );
    let r = handle(
        &post(
            ACTION_EXPAND,
            client::expand_request("nobody@example.org").unwrap(),
        ),
        &ix,
    );
    assert_eq!(
        client::parse_expand_response(&text(&r)).unwrap().status,
        client::ExpandStatus::NotFound
    );
    let r = handle(
        &post(ACTION_EXPAND, client::expand_request("no-at-sign").unwrap()),
        &ix,
    );
    assert_eq!(
        client::parse_expand_response(&text(&r)).unwrap().status,
        client::ExpandStatus::Invalid
    );
    // Too many members.
    let mut b = book();
    b.groups[0].members = (0..=MAX_MEMBERS)
        .map(|_| "CN=Alice Example,CN=Users,DC=example,DC=org".into())
        .collect();
    let r = handle(
        &post(
            ACTION_EXPAND,
            client::expand_request("team@example.org").unwrap(),
        ),
        &Index::build(&b),
    );
    let e = client::parse_expand_response(&text(&r)).unwrap();
    assert_eq!(e.status, client::ExpandStatus::MemberCountLimitExceeded);
    assert!(e.users.is_empty());
}

#[test]
fn only_post_with_a_known_action_and_kerberos_goes_on() {
    let mut get = post(ACTION_SEARCH, String::new());
    get.method = "GET".into();
    assert_eq!(begin(&get).unwrap_err().status, 405);
    let mut other = post("Other", String::new());
    other.headers[0].1 = "\"x\"".into();
    assert_eq!(begin(&other).unwrap_err().status, 500);
    for auth in [
        None,
        Some("NTLM TlRMTVNTUAABAAAA"),
        Some("Basic YTpi"),
        Some("Negotiate"),
        Some("Negotiate !!"),
    ] {
        let mut r = post(ACTION_SEARCH, String::new());
        r.headers.retain(|(n, _)| n != "authorization");
        if let Some(a) = auth {
            r.headers.push(("authorization".into(), a.into()));
        }
        let resp = begin(&r).unwrap_err();
        assert_eq!(resp.status, 401, "{auth:?}");
        assert_eq!(
            resp.headers,
            vec![("www-authenticate", "Negotiate".to_string())]
        );
    }
    assert!(begin(&post(ACTION_EXPAND, String::new())).is_ok());
}

#[test]
fn hostile_documents_get_a_soap_fault() {
    let ix = Index::build(&book());
    for body in [
        "not xml".to_string(),
        "<!DOCTYPE x [<!ENTITY e \"x\">]><x/>".into(),
        format!("<soap:Envelope xmlns:soap=\"{NS_SOAP}\"><soap:Body><Other/></soap:Body></soap:Envelope>"),
        "<Envelope xmlns=\"urn:x\"><Body/></Envelope>".to_string(),
        "<a>".repeat(10_000),
    ] {
        let r = handle(&post(ACTION_SEARCH, body.clone()), &ix);
        assert_eq!(r.status, 500, "{}", &body[..body.len().min(40)]);
        assert!(text(&r).contains("<faultcode>s:Client</faultcode>"));
    }
    let mut bad = post(ACTION_SEARCH, String::new());
    bad.body = vec![0xff, 0xfe];
    assert_eq!(handle(&bad, &ix).status, 500);
}

#[test]
fn folding_and_dial_pad_follow_the_tables() {
    assert_eq!(fold("ÄÖÜß Œuvre Łódź"), "aouss oeuvre lodz");
    assert_eq!(dial("1ả"), "12");
    assert_eq!(dial("+49 (30) 1234"), "*49*30*1234");
    assert_eq!(dial("Alice"), "25423");
    assert_eq!(
        guid_text("000102030405060708090a0b0c0d0e0f"),
        "03020100-0504-0706-0809-0a0b0c0d0e0f"
    );
}
