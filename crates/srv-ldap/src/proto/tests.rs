#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use super::*;
use crate::testutil;

#[test]
fn ad_style_filters_parse() {
    let f = parse_filter(
        "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
    )
    .unwrap();
    let Filter::And(parts) = f else { panic!() };
    assert_eq!(parts.len(), 3);
    assert_eq!(
        parts[0],
        Filter::Equal("objectCategory".into(), b"person".to_vec())
    );
    assert_eq!(
        parts[2],
        Filter::Not(Box::new(Filter::Extensible {
            rule: Some("1.2.840.113556.1.4.803".into()),
            attr: Some("userAccountControl".into()),
            value: b"2".to_vec(),
            dn: false,
        }))
    );
    assert_eq!(
        parse_filter("(mail=*)"),
        Some(Filter::Present("mail".into()))
    );
    assert_eq!(
        parse_filter("(cn=a*b*c)"),
        Some(Filter::Substrings {
            attr: "cn".into(),
            initial: Some(b"a".to_vec()),
            any: vec![b"b".to_vec()],
            last: Some(b"c".to_vec()),
        })
    );
    assert_eq!(
        parse_filter("(cn=\\2a\\28x)"),
        Some(Filter::Equal("cn".into(), b"*(x".to_vec()))
    );
    assert_eq!(
        parse_filter("(|(uSNChanged>=10)(cn~=x)(cn<=y))")
            .map(|f| matches!(f, Filter::Or(v) if v.len() == 3)),
        Some(true)
    );
    assert_eq!(
        parse_filter("(:dn:2.4.6.8.10:=Dino)"),
        Some(Filter::Extensible {
            rule: Some("2.4.6.8.10".into()),
            attr: None,
            value: b"Dino".to_vec(),
            dn: true,
        })
    );
}

#[test]
fn bad_filters_are_refused() {
    for f in [
        "",
        "cn=x",
        "(cn=x",
        "(cn=x))",
        "(&)",
        "(=x)",
        "(cn=\\zz)",
        "(cn=(x)",
        "(cn>=a*)",
        "(:=x)",
        "(cn:dn:dn:=x)",
    ] {
        assert_eq!(parse_filter(f), None, "{f}");
    }
    let deep = format!("{}(cn=x){}", "(!".repeat(40), ")".repeat(40));
    assert_eq!(parse_filter(&deep), None);
    assert_eq!(parse_filter(&format!("(cn={})", "a".repeat(5000))), None);
}

#[test]
fn escaped_values_survive_the_parser() {
    let v = "a*b(c)d\\e\u{e4}";
    let f = parse_filter(&format!("(cn={})", escape(v))).unwrap();
    assert_eq!(f, Filter::Equal("cn".into(), v.as_bytes().to_vec()));
}

#[test]
fn search_request_carries_the_paging_control() {
    let f = parse_filter("(objectClass=group)").unwrap();
    let msg = search(
        7,
        "DC=example,DC=org",
        Scope::Subtree,
        &f,
        &["cn", "member"],
        Some((500, b"ck")),
    );
    let (id, tag, body, ctl) = testutil::request(&msg);
    assert_eq!((id, tag), (7, 0x63));
    let mut r = Reader::new(&body);
    assert_eq!(r.expect(ber::OCTET_STRING), Some(&b"DC=example,DC=org"[..]));
    assert_eq!(r.expect(ber::ENUMERATED), Some(&[2u8][..]));
    let ctl = ctl.unwrap();
    let mut c = Reader::new(&ctl);
    let mut one = Reader::new(c.expect(ber::SEQUENCE).unwrap());
    assert_eq!(
        one.expect(ber::OCTET_STRING),
        Some(PAGED_RESULTS.as_bytes())
    );
    let v = one.expect(ber::OCTET_STRING).unwrap();
    let mut v = Reader::new(v);
    let mut seq = Reader::new(v.expect(ber::SEQUENCE).unwrap());
    assert_eq!(ber::int(seq.expect(ber::INTEGER).unwrap()), Some(500));
    assert_eq!(seq.expect(ber::OCTET_STRING), Some(&b"ck"[..]));
}

#[test]
fn responses_decode() {
    let m = decode(&testutil::bind_response(3, 14, Some(b"tok"))).unwrap();
    assert_eq!(m.id, 3);
    assert_eq!(
        m.op,
        Response::Bind {
            result: LdapResult {
                code: 14,
                diagnostic: String::new()
            },
            sasl_creds: Some(b"tok".to_vec())
        }
    );
    let m = decode(&testutil::entry(
        4,
        "CN=A,DC=x",
        &[("cn", &[b"A"]), ("member", &[b"x", b"y"])],
    ))
    .unwrap();
    let Response::Entry(e) = m.op else { panic!() };
    assert_eq!(e.dn, "CN=A,DC=x");
    assert_eq!(e.text("CN"), Some("A"));
    assert_eq!(e.values("member").map(<[Vec<u8>]>::len), Some(2));
    let m = decode(&testutil::done(4, 0, Some(b"next"))).unwrap();
    assert_eq!(
        m.op,
        Response::Done {
            result: LdapResult {
                code: 0,
                diagnostic: "x".into()
            },
            cookie: Some(b"next".to_vec())
        }
    );
    let m = decode(&testutil::extended(1, 0)).unwrap();
    assert!(matches!(m.op, Response::Extended { result, .. } if result.code == 0));
}

#[test]
fn malformed_responses_are_refused() {
    let good = testutil::bind_response(3, 0, None);
    for cut in 0..good.len() {
        assert_eq!(decode(&good[..cut]), None);
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(decode(&trailing), None);
    // A request tag (search request) is not a response.
    let req = search(1, "", Scope::Base, &Filter::Present("x".into()), &[], None);
    assert_eq!(decode(&req), None);
}

#[test]
fn filter_boundaries_and_variants() {
    // Depth: 16 nested NOTs are fine, 17 are not.
    let nest = |n: usize| format!("{}(cn=x){}", "(!".repeat(n), ")".repeat(n));
    assert!(parse_filter(&nest(16)).is_some());
    assert!(parse_filter(&nest(17)).is_none());
    let and = |n: usize| format!("{}(cn=x){}", "(&".repeat(n), ")".repeat(n));
    assert!(parse_filter(&and(16)).is_some());
    assert!(parse_filter(&and(17)).is_none());
    // Length: exactly the limit is fine.
    let pad = MAX_FILTER_TEXT - "(cn=)".len();
    assert!(parse_filter(&format!("(cn={})", "a".repeat(pad))).is_some());
    assert!(parse_filter(&format!("(cn={})", "a".repeat(pad + 1))).is_none());
    assert_eq!(
        parse_filter("(cn=a*)"),
        Some(Filter::Substrings {
            attr: "cn".into(),
            initial: Some(b"a".to_vec()),
            any: vec![],
            last: None
        })
    );
    assert_eq!(
        parse_filter("(n>=5)"),
        Some(Filter::GreaterOrEqual("n".into(), b"5".to_vec()))
    );
    assert_eq!(
        parse_filter("(n<=5)"),
        Some(Filter::LessOrEqual("n".into(), b"5".to_vec()))
    );
    assert_eq!(
        parse_filter("(n~=5)"),
        Some(Filter::Approx("n".into(), b"5".to_vec()))
    );
    assert_eq!(parse_filter("(:dn:=x)"), None);
    assert_eq!(
        parse_filter("(cn:dn:=x)"),
        Some(Filter::Extensible {
            rule: None,
            attr: Some("cn".into()),
            value: b"x".to_vec(),
            dn: true
        })
    );
}

#[test]
fn request_encodings_are_exact() {
    assert_eq!(unbind(5), [0x30, 5, 2, 1, 5, 0x42, 0]);
    let mut want = vec![0x30, 0x1d, 2, 1, 1, 0x77, 0x18, 0x80, 0x16];
    want.extend_from_slice(START_TLS.as_bytes());
    assert_eq!(start_tls(1), want);
}

#[test]
fn references_and_entry_limits() {
    let mut r = Vec::new();
    ber::put_with(&mut r, ber::SEQUENCE, |m| {
        ber::put_int(m, ber::INTEGER, 2);
        ber::put_with(m, 0x73, |x| {
            ber::put(x, ber::OCTET_STRING, b"ldap://other/")
        });
    });
    assert_eq!(decode(&r).map(|m| m.op), Some(Response::Reference));
    let names: Vec<String> = (0..=MAX_ATTRIBUTES).map(|i| format!("a{i}")).collect();
    let one: [&[u8]; 1] = [b"v"];
    let attrs: Vec<(&str, &[&[u8]])> = names.iter().map(|n| (n.as_str(), &one[..])).collect();
    assert!(decode(&testutil::entry(1, "x", &attrs[..MAX_ATTRIBUTES])).is_some());
    assert!(decode(&testutil::entry(1, "x", &attrs)).is_none());
    let vals: Vec<&[u8]> = vec![b"v".as_slice(); MAX_VALUES];
    assert!(decode(&testutil::entry(1, "x", &[("member", &vals)])).is_some());
    let vals: Vec<&[u8]> = vec![b"v".as_slice(); MAX_VALUES + 1];
    assert!(decode(&testutil::entry(1, "x", &[("member", &vals)])).is_none());
}
