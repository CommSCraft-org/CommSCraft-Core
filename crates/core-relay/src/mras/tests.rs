use super::*;
use crate::token::Keys;
use commscraft_sip_msg::Message;

const ALICE: &str = "sip:alice@example.test";
const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

fn cfg() -> Config {
    Config {
        keys: Keys::new(&[SECRET]).unwrap(),
        relay: Relay {
            host: Some("relay.example.test".into()),
            address: "192.0.2.50".parse().unwrap(),
            udp_port: 3478,
            tcp_port: Some(443),
        },
        internet: None,
        minutes: DEFAULT_MINUTES,
    }
}

/// The TURN server with two interfaces ([MS-AVEDGEA] 20250520 §1.5): the edge's relay outside.
fn two_interfaces() -> Config {
    Config {
        internet: Some(Relay {
            host: Some("edge.example.test".into()),
            address: "198.51.100.51".parse().unwrap(),
            udp_port: 3478,
            tcp_port: Some(443),
        }),
        ..cfg()
    }
}

#[test]
fn both_interfaces_or_the_one_asked_for() {
    // §3.1.5.1 (p. 23): without location both interfaces, otherwise only the one asked for.
    let c = two_interfaces();
    let ask = |inner: &str| {
        let a = answer(
            &c,
            &service(&request(&std_attrs("2.0"), &creds(inner))),
            ALICE,
            0,
        );
        assert_eq!(a.code, 200);
        a.body.unwrap()
    };
    let both = ask(&format!("<identity>{ALICE}</identity>"));
    assert!(both.contains("<location>intranet</location><hostName>relay.example.test</hostName>"));
    assert!(both.contains(
        "<location>internet</location><hostName>edge.example.test</hostName><udpPort>3478</udpPort><tcpPort>443</tcpPort>"
    ));
    let outside = ask(&format!(
        "<identity>{ALICE}</identity><location>internet</location>"
    ));
    assert!(outside.contains("edge.example.test") && !outside.contains("relay.example.test"));
    let inside = ask(&format!(
        "<identity>{ALICE}</identity><location>intranet</location>"
    ));
    assert!(inside.contains("relay.example.test") && !inside.contains("edge.example.test"));
    // directip: the edge's public address.
    let attrs = format!("{} route=\"directip\"", std_attrs("2.0"));
    let a = answer(
        &c,
        &service(&request(
            &attrs,
            &creds(&format!("<identity>{ALICE}</identity>")),
        )),
        ALICE,
        0,
    );
    assert!(a
        .body
        .unwrap()
        .contains("<directIPAddress>198.51.100.51</directIPAddress>"));
}

fn service(body: &str) -> Message {
    let mut m = Message::request("SERVICE", &uri(ALICE));
    m.push_header("Content-Type", CONTENT_TYPE);
    m.body = body.as_bytes().to_vec();
    m
}

fn creds(inner: &str) -> String {
    format!("<credentialsRequest credentialsRequestID=\"7\">{inner}</credentialsRequest>")
}

fn request(attrs: &str, children: &str) -> String {
    format!("<request xmlns=\"{NAMESPACE}\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" {attrs}>{children}</request>")
}

fn std_attrs(version: &str) -> String {
    format!(
        "requestID=\"7\" from=\"{ALICE}\" version=\"{version}\" to=\"{}\"",
        uri(ALICE)
    )
}

fn phrase(a: &Answer) -> String {
    let b = a.body.as_deref().unwrap_or("");
    let root = commscraft_xml::parse(b, &Limits::default()).unwrap();
    root.attr("reasonPhrase").unwrap_or("").to_string()
}

#[test]
fn the_client_gets_a_token_it_can_read_and_the_relay_can_check() {
    let c = cfg();
    // The request exactly as the CommSCraft client forms it.
    let body = commscraft_avedgea::request(7, ALICE, &uri(ALICE)).unwrap();
    let a = answer(&c, &service(&body), ALICE, 1_000_000);
    assert_eq!((a.code, a.refused, a.issued), (200, None, Some((1, 480))));
    let xml = a.body.unwrap();
    assert!(xml.contains("serverVersion=\"3.0\""));
    let got = commscraft_avedgea::parse_response(&xml, 7).unwrap();
    assert_eq!(got.duration_minutes, 480);
    assert_eq!(got.relays.len(), 1);
    assert_eq!(
        got.relays[0].host,
        commscraft_avedgea::RelayHost::Name("relay.example.test".into())
    );
    assert_eq!(
        (got.relays[0].udp_port, got.relays[0].tcp_port),
        (Some(3478), Some(443))
    );
    // Base64 on the wire (§3.1.5.4, p. 22); the decoded user name is what TURN checks.
    let user = commscraft_sipae::base64::decode(&got.username).unwrap();
    let pass = commscraft_sipae::base64::decode(&got.password).unwrap();
    let v = c.keys.verify(&user, 1_000_000).unwrap();
    assert_eq!(v.password.as_slice(), pass.as_slice());
    assert_eq!(v.expires, 1_000_000 + 480 * 60);
    assert!(c.keys.verify(&user, 1_000_000 + 480 * 60).is_none());
}

#[test]
fn shorter_lifetimes_location_and_directip_are_honoured() {
    let c = cfg();
    let body = request(
        &format!("{} route=\"directip\"", std_attrs("2.0")),
        &creds(&format!(
            "<identity>{ALICE}</identity><location>intranet</location><duration>5</duration>"
        )),
    );
    let a = answer(&c, &service(&body), ALICE, 0);
    assert_eq!(a.code, 200);
    let xml = a.body.unwrap();
    assert!(xml.contains("<duration>5</duration>"));
    assert!(xml.contains("<directIPAddress>192.0.2.50</directIPAddress>"));
    // A longer wish is cut to the configured lifetime (§3.1.5.4, p. 22).
    let body = request(
        &std_attrs("2.0"),
        &creds(&format!(
            "<identity>{ALICE}</identity><duration>99999999999999999999999</duration>"
        )),
    );
    let xml = answer(&c, &service(&body), ALICE, 0).body.unwrap();
    assert!(xml.contains("<duration>480</duration>"));
    // Without a TCP relay no tcpPort.
    let mut c2 = cfg();
    c2.relay.tcp_port = None;
    let body = request(
        &std_attrs("2.0"),
        &creds(&format!("<identity>{ALICE}</identity>")),
    );
    let xml = answer(&c2, &service(&body), ALICE, 0).body.unwrap();
    assert!(xml.contains("<udpPort>3478</udpPort></mediaRelay>"));
    // Version 1.0: no serverVersion (§3.1.5.3, p. 22).
    let body = request(
        &std_attrs("1.0"),
        &creds(&format!("<identity>{ALICE}</identity>")),
    );
    let xml = answer(&c, &service(&body), ALICE, 0).body.unwrap();
    assert!(!xml.contains("serverVersion"));
    assert!(xml.contains("version=\"1.0\""));
}

#[test]
fn tokens_only_for_the_signed_in_user() {
    let c = cfg();
    let mallory = "sip:mallory@example.test";
    // Another identity, another from, or the internet relay we do not have: Forbidden.
    for (attrs, inner) in [
        (std_attrs("2.0"), format!("<identity>{mallory}</identity>")),
        (
            format!(
                "requestID=\"7\" from=\"{mallory}\" version=\"2.0\" to=\"{}\"",
                uri(ALICE)
            ),
            format!("<identity>{ALICE}</identity>"),
        ),
        (
            std_attrs("2.0"),
            format!("<identity>{ALICE}</identity><location>internet</location>"),
        ),
    ] {
        let a = answer(&c, &service(&request(&attrs, &creds(&inner))), ALICE, 0);
        assert_eq!(a.code, 403);
        assert!(a.refused.is_some());
        let b = a.body.as_deref().unwrap();
        assert_eq!(phrase(&a), "Forbidden");
        assert!(b.contains("requestID=\"7\"") && !b.contains("username"));
    }
    // More than our policy allows, and more than the schema allows.
    let many = |n| {
        (0..n)
            .map(|_| creds(&format!("<identity>{ALICE}</identity>")))
            .collect::<String>()
    };
    let a = answer(
        &c,
        &service(&request(&std_attrs("2.0"), &many(MAX_PER_REQUEST + 1))),
        ALICE,
        0,
    );
    assert_eq!(a.code, 403);
    let a = answer(
        &c,
        &service(&request(&std_attrs("2.0"), &many(MAX_OCCURS + 1))),
        ALICE,
        0,
    );
    assert_eq!((a.code, phrase(&a).as_str()), (413, "Request Too Large"));
}

#[test]
fn wrong_requests_get_the_documented_errors() {
    let c = cfg();
    let ok = creds(&format!("<identity>{ALICE}</identity>"));
    // §3.1.5.1: another method, another content type – no body; 415 with Accept.
    let mut m = service(&request(&std_attrs("2.0"), &ok));
    m.start = Message::request("MESSAGE", &uri(ALICE)).start;
    let a = answer(&c, &m, ALICE, 0);
    assert_eq!((a.code, a.body.is_none()), (501, true));
    let mut m = Message::request("SERVICE", &uri(ALICE));
    m.push_header("Content-Type", "application/xml");
    let a = answer(&c, &m, ALICE, 0);
    assert_eq!((a.code, a.accept, a.body.is_none()), (415, true, true));
    // Version mismatch: the highest lower version (§3.1.5.2.2, p. 22).
    let a = answer(&c, &service(&request(&std_attrs("4.0"), &ok)), ALICE, 0);
    assert_eq!((a.code, phrase(&a).as_str()), (501, "Version Mismatch"));
    assert!(a.body.unwrap().contains("version=\"3.0\""));
    // Malformed: 400 with the server version, no copied attributes.
    let malformed = [
        "not xml".to_string(),
        "<!DOCTYPE x [<!ENTITY e \"x\">]><request/>".to_string(),
        request(&std_attrs("2.0"), ""),
        request(&std_attrs("2.0.1"), &ok),
        request(&std_attrs("2.0").replace("from=\"sip:", "from=\"tel:"), &ok),
        request(&format!("{} route=\"other\"", std_attrs("2.0")), &ok),
        request(&std_attrs("2.0"), &creds("<duration>5</duration>")),
        request(
            &std_attrs("2.0"),
            &creds(&format!(
                "<identity>{ALICE}</identity><duration>0</duration>"
            )),
        ),
        request(
            &std_attrs("2.0"),
            &creds(&format!(
                "<identity>{ALICE}</identity><location>mars</location>"
            )),
        ),
        request(
            &std_attrs("2.0"),
            &creds(&format!(
                "<duration>5</duration><identity>{ALICE}</identity>"
            )),
        ),
        request(&std_attrs("2.0"), &format!("<other/>{ok}")),
        request(
            &format!(
                "requestID=\"{}\" from=\"{ALICE}\" version=\"2.0\" to=\"{ALICE}\"",
                "x".repeat(65)
            ),
            &ok,
        ),
        format!(
            "<request xmlns=\"urn:other\" {}>{ok}</request>",
            std_attrs("2.0")
        ),
    ];
    for b in malformed {
        let a = answer(&c, &service(&b), ALICE, 0);
        assert_eq!(
            (a.code, phrase(&a).as_str()),
            (400, "Request Malformed"),
            "{b}"
        );
        assert!(!a.body.unwrap().contains("requestID"));
    }
    let a = answer(&c, &service(&"x".repeat(MAX_BODY + 1)), ALICE, 0);
    assert_eq!(a.code, 413);
}

#[test]
fn the_service_uri_is_recognised() {
    let p = |v: &str| {
        vec![
            ("gruu".to_string(), None),
            ("opaque".to_string(), Some(v.to_string())),
        ]
    };
    assert!(is_service_uri(&p("srvr:MRAS")));
    assert!(is_service_uri(&p("srvr:mras:lvmY26x3w1WbYUtPiviXXgAA")));
    assert!(!is_service_uri(&p("srvr:MRASX")));
    assert!(!is_service_uri(&p("app:conf:focusfactory")));
    assert!(!is_service_uri(&[]));
}
