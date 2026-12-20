use super::*;

const ID: &str = "0123456789ABCDEF0123456789ABCDEF";

fn cfg() -> Config {
    Config {
        base: "https://cs01.example.test:8443".into(),
        domains: vec!["example.test".into()],
    }
}

fn get(path: &str, accept: Option<&str>) -> Request {
    Request {
        method: "GET".into(),
        path: path.into(),
        headers: accept
            .map(|a| vec![("accept".to_string(), a.to_string())])
            .unwrap_or_default(),
        ..Request::default()
    }
}

fn body(r: &Response) -> String {
    String::from_utf8(r.body.clone()).unwrap()
}

/// The join URL of a conference and the client's answer to it: the client's own parser reads
/// the focus (round trip with [MS-CONFBAS] §2.2.6.1 Accept, §2.2.6.3 document).
#[test]
fn the_client_finds_the_focus_of_a_join_url() {
    let url = join_url(&cfg().base, "sip:alice@example.test", ID).unwrap();
    assert_eq!(
        url,
        format!("https://cs01.example.test:8443/meet/example.test/alice/{ID}")
    );
    let path = url.strip_prefix("https://cs01.example.test:8443").unwrap();
    let r = get(
        path,
        Some("Application/vnd.microsoft.lync.meeting+xml;ver=15.0"),
    );
    assert!(is_service(&r));
    let resp = handle(&r, &cfg());
    assert_eq!(resp.status, 200);
    let focus = commscraft_conf::parse_meeting(&body(&resp)).unwrap();
    assert_eq!(
        focus,
        format!("sip:alice@example.test;gruu;opaque=app:conf:focus:id:{ID}")
    );
    assert!(body(&resp).contains(&format!("<conf-key>{ID}</conf-key>")));
    for h in [
        "Cache-Control",
        "Referrer-Policy",
        "Content-Security-Policy",
    ] {
        assert!(resp.headers.iter().any(|(n, _)| *n == h), "{h}");
    }
}

/// SRV-SR-23: what does not parse gets an empty conf-uri (as §2.2.6.3 says), whether a
/// meeting exists is never told; foreign domains, odd users or ids, extra segments, other
/// methods; browsers get a page without script; nothing of the request is echoed.
#[test]
fn bad_links_get_an_empty_focus_and_nothing_is_echoed() {
    let a = Some(ACCEPT);
    for path in [
        format!("/meet/elsewhere.test/alice/{ID}"),
        format!("/meet/example.test/al%3Cice/{ID}"),
        format!("/meet/example.test/{}/{ID}", "a".repeat(65)),
        "/meet/example.test/alice/0123".to_string(),
        format!("/meet/example.test/alice/{}", "g".repeat(32)),
        format!("/meet/example.test/alice/{ID}/x"),
        "/meet/example.test/alice".to_string(),
    ] {
        let resp = handle(&get(&path, a), &cfg());
        assert_eq!(resp.status, 200, "{path}");
        let b = body(&resp);
        assert!(b.contains("<conf-uri></conf-uri>"), "{path}: {b}");
        assert!(commscraft_conf::parse_meeting(&b).is_err());
        assert!(
            !b.contains("alice") && !b.contains("elsewhere"),
            "{path}: {b}"
        );
    }
    let page = handle(
        &get(&format!("/meet/example.test/alice/{ID}"), None),
        &cfg(),
    );
    assert_eq!(page.status, 200);
    assert!(page.content_type.starts_with("text/html"));
    assert!(!body(&page).contains("<script") && !body(&page).contains(ID));
    let mut post = get(&format!("/meet/example.test/alice/{ID}"), a);
    post.method = "POST".into();
    assert_eq!(handle(&post, &cfg()).status, 405);
    assert!(!is_service(&get("/meet/", a)) && !is_service(&get("/meeting", a)));
    // No join URL for addresses or ids that would not parse back.
    assert!(join_url(&cfg().base, "sip:a b@example.test", ID).is_none());
    assert!(join_url(&cfg().base, "sip:alice@example.test", "xyz").is_none());
    assert!(join_url(&cfg().base, "tel:+49", ID).is_none());
}
