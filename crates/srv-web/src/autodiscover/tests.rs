#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use commscraft_discovery as client;

fn cfg() -> Config {
    Config {
        domains: vec!["example.org".into()],
        web_host: "pool.example.org".into(),
        web_port: 443,
        access_location: AccessLocation::Internal,
        internal: Some(SipAccess {
            fqdn: "pool.example.org".into(),
            port: 5061,
        }),
        external: None,
    }
}

fn get(url: &str, accept: Option<&str>) -> Request {
    let rest = url.strip_prefix("https://").unwrap();
    let path_q = &rest[rest.find('/').unwrap()..];
    let (path, query) = path_q.split_once('?').unwrap_or((path_q, ""));
    Request {
        method: "GET".into(),
        path: path.into(),
        query: query.into(),
        headers: accept
            .map(|a| vec![("accept".to_string(), a.to_string())])
            .unwrap_or_default(),
        body: Vec::new(),
    }
}

/// The CommSCraft client's own discovery state machine runs against this service.
#[test]
fn the_client_finds_the_sip_access_point() {
    let cfg = cfg();
    cfg.check().unwrap();
    let mut d = client::Autodiscover::new(&client::Config {
        aor: "sip:alice@example.org".into(),
        allow_plain_http: false,
    })
    .unwrap();
    let mut step = d.start();
    let mut fetched = Vec::new();
    let outcome = loop {
        match step {
            client::Step::Fetch(url) => {
                fetched.push(url.clone());
                let r = handle(&get(&url, Some(client::ACCEPT)), &cfg);
                step = d.on_response(client::Response::Http {
                    status: r.status,
                    location: None,
                    content_type: Some(r.content_type.to_string()),
                    body: String::from_utf8(r.body).unwrap(),
                });
            }
            client::Step::Done(o) => break o,
            client::Step::Failed(e) => panic!("{e:?} after {fetched:?}"),
        }
    };
    assert_eq!(fetched.len(), 2, "{fetched:?}");
    assert!(fetched[0].starts_with("https://lyncdiscoverinternal.example.org/?sipuri="));
    let t = &outcome.targets[0];
    assert_eq!((t.host.as_str(), t.port), ("pool.example.org", 5061));
    assert!(t.in_user_domain);
    assert!(outcome.links.iter().all(|l| l.in_user_domain));
    assert_eq!(
        outcome.access_location,
        Some(client::AccessLocation::Internal)
    );
}

#[test]
fn content_negotiation_follows_the_table() {
    let cfg = cfg();
    let url = "https://x/?sipuri=alice@example.org";
    for (accept, want) in [
        (None, Some(JSON)),
        (Some("*/*"), Some(JSON)),
        (Some(JSON), Some(JSON)),
        (
            Some("Application/vnd.microsoft.rtc.autodiscover+json; v=1"),
            Some(JSON),
        ),
        (Some(XML), Some(XML)),
        (
            Some("text/html, application/vnd.microsoft.rtc.autodiscover+xml;v=1"),
            Some(XML),
        ),
        (Some("text/html"), None),
    ] {
        let r = handle(&get(url, accept), &cfg);
        match want {
            Some(ct) => {
                assert_eq!((r.status, r.content_type), (200, ct), "{accept:?}");
                assert!(r.headers.contains(&("cache-control", "no-cache".into())));
            }
            None => assert_eq!(r.status, 406, "{accept:?}"),
        }
    }
    let r = handle(&get(url, None), &cfg);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["AccessLocation"], "Internal");
    assert_eq!(v["Root"]["Links"][0]["token"], "Domain");
    let r = handle(
        &get(
            "https://x/Autodiscover/AutodiscoverService.svc/root/domain",
            None,
        ),
        &cfg,
    );
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["Domain"]["SipClientInternalAccess"]["port"], "5061");
}

#[test]
fn foreign_domains_and_hostile_requests_never_lead_elsewhere() {
    let cfg = cfg();
    for q in [
        "sipuri=alice@evil.example",
        "sipuri=alice@example.org.evil.example",
        "sipuri=%40example.org",
        "sipuri=alice@example.org%3E%3Cx",
        "originalDomain=evil.example",
        "",
    ] {
        let r = handle(&get(&format!("https://x/?{q}"), Some(XML)), &cfg);
        assert_eq!(r.status, 404, "{q}");
        assert!(r.body.is_empty());
    }
    // Every URL and host in every answer lies inside the configured domain (SRV-SR-17).
    for url in [
        "https://x/?sipuri=sip:Alice@EXAMPLE.ORG",
        "https://x/autodiscover/autodiscoverservice.svc/root?originalDomain=example.org",
        "https://x/autodiscover/autodiscoverservice.svc/root/domain?originalDomain=evil.example",
    ] {
        let r = handle(&get(url, Some(XML)), &cfg);
        assert_eq!(r.status, 200, "{url}");
        let body = String::from_utf8(r.body).unwrap();
        assert!(!body.contains("evil"), "{body}");
        for part in body.split("https://").skip(1) {
            let host = part.split(['/', '"', ':']).next().unwrap();
            assert!(in_domain(host, "example.org"), "{host}");
        }
    }
    let mut post = get("https://x/", Some(XML));
    post.method = "POST".into();
    assert_eq!(handle(&post, &cfg).status, 405);
    let r = handle(
        &get(
            "https://x/autodiscover/autodiscoverservice.svc/root/user",
            Some(XML),
        ),
        &cfg,
    );
    assert_eq!(r.status, 401);
    assert_eq!(handle(&get("https://x/other", None), &cfg).status, 404);
    let long = format!("https://x/?sipuri=a{}@example.org", "b".repeat(300));
    assert_eq!(handle(&get(&long, None), &cfg).status, 404);
}

#[test]
fn a_configuration_outside_the_domains_is_refused() {
    let mut c = cfg();
    c.web_host = "pool.example.org.evil.example".into();
    assert!(c.check().is_err());
    let mut c = cfg();
    c.internal = Some(SipAccess {
        fqdn: "sip.other.example".into(),
        port: 5061,
    });
    assert!(c.check().is_err());
    let mut c = cfg();
    c.web_host = "Pool.example.org".into();
    assert!(c.check().is_err());
    let mut c = cfg();
    c.internal = None;
    assert!(c.check().is_err());
    let mut c = cfg();
    c.web_port = 4443;
    c.check().unwrap();
    let r = handle(&get("https://x/?sipuri=a@example.org", Some(XML)), &c);
    assert!(String::from_utf8(r.body)
        .unwrap()
        .contains("https://pool.example.org:4443/autodiscover"));
    assert!(!in_domain("badexample.org", "example.org"));
    assert!(in_domain("a.example.org", "example.org"));
}
