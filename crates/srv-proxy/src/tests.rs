#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;

struct Lcg(u32);

impl Random for Lcg {
    fn next_u32(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.0
    }
}

/// bob has endpoints on connections 2 and 3; carol is known but offline.
struct Loc;

impl Locator for Loc {
    fn resolve(&self, uri: &Uri, epid: Option<&str>) -> Resolution {
        if uri.host != "example.test" {
            return Resolution::Unknown;
        }
        let bob = [
            Target {
                conn: 2,
                sa: SaId(20),
                contact: "sip:192.0.2.2:5000;transport=tls".into(),
                remote: false,
            },
            Target {
                conn: 3,
                sa: SaId(30),
                contact: "sip:192.0.2.3:5000;transport=tls".into(),
                remote: false,
            },
        ];
        match uri.aor.as_str() {
            "sip:bob@example.test" => match (uri.gruu_instance(), epid) {
                (Some("b2"), _) | (None, Some("e2")) => Resolution::Endpoints(vec![bob[0].clone()]),
                (Some(_), _) => Resolution::Offline,
                (None, _) => Resolution::Endpoints(bob.to_vec()),
            },
            "sip:carol@example.test" => Resolution::Offline,
            "sip:alice@example.test" => Resolution::Endpoints(vec![Target {
                conn: 1,
                sa: SaId(10),
                contact: "sip:192.0.2.1:5000;transport=tls".into(),
                remote: false,
            }]),
            _ => Resolution::Unknown,
        }
    }
}

fn proxy() -> Proxy {
    Proxy::new(Config {
        fqdn: "cs01.example.test".into(),
        port: 5061,
        max_per_connection: 4,
        ..Config::default()
    })
}

fn alice() -> Sender {
    Sender {
        conn: 1,
        sa: SaId(10),
        aor: "sip:alice@example.test".into(),
    }
}

fn request(method: &str, uri: &str, branch: &str) -> Message {
    let mut m = Message::request(method, uri);
    m.push_header(
        "Via",
        &format!("SIP/2.0/TLS 192.0.2.1:5000;branch={branch}"),
    );
    m.push_header("Max-Forwards", "70");
    m.push_header("From", "<sip:alice@example.test>;tag=a1;epid=e1");
    m.push_header("To", "<sip:bob@example.test>");
    m.push_header("Call-ID", "call-1");
    m.push_header("CSeq", &format!("1 {method}"));
    m.push_header("Authorization", "Kerberos qop=\"auth\", response=\"00\"");
    m.push_header("P-Asserted-Identity", "<sip:mallory@example.test>");
    m
}

/// The callee's answer to a forwarded request.
fn answer(forwarded: &Message, code: u16, tag: &str) -> Message {
    let mut r = response(forwarded, code, "X", Some(tag));
    r.push_header("Authorization", "Kerberos response=\"11\"");
    r
}

fn vias(m: &Message) -> Vec<String> {
    m.header_values("Via").map(str::to_string).collect()
}

#[test]
fn an_invite_is_forked_marked_and_answered_back() {
    let mut p = proxy();
    let mut rng = Lcg(1);
    let (out, why) = p.on_request(
        &request("INVITE", "sip:bob@example.test", "z9hG4bKa"),
        &alice(),
        0,
        &Loc,
        &mut rng,
    );
    assert_eq!(why, None);
    // 100 to the caller, one copy per endpoint of bob.
    assert_eq!(out.len(), 3);
    assert_eq!((out[0].conn, out[0].msg.status_code()), (1, Some(100)));
    let (b2, b3) = (&out[1], &out[2]);
    assert_eq!((b2.conn, b2.sa, b3.conn, b3.sa), (2, SaId(20), 3, SaId(30)));
    let StartLine::Request { uri, .. } = &b2.msg.start else {
        panic!()
    };
    assert_eq!(uri, "sip:192.0.2.2:5000;transport=tls");
    assert_eq!(vias(&b2.msg).len(), 2);
    assert!(vias(&b2.msg)[0].starts_with("SIP/2.0/TLS cs01.example.test:5061;branch=z9hG4bK"));
    assert_eq!(b2.msg.single("Max-Forwards").unwrap(), Some("69"));
    assert_eq!(
        b2.msg.single("Record-Route").unwrap(),
        Some("<sip:cs01.example.test:5061;transport=tls;lr>")
    );
    assert_eq!(b2.msg.header_values("Authorization").count(), 0);
    let pai: Vec<_> = b2.msg.header_values("P-Asserted-Identity").collect();
    assert_eq!(pai, ["<sip:alice@example.test>"]);

    // 180 from one endpoint goes up without our Via and without the callee's Authorization.
    let up = p.on_response(&answer(&b2.msg, 180, "t2"), 2, 1);
    assert_eq!(up.len(), 1);
    assert_eq!((up[0].conn, up[0].sa), (1, SaId(10)));
    assert_eq!(
        vias(&up[0].msg),
        ["SIP/2.0/TLS 192.0.2.1:5000;branch=z9hG4bKa"]
    );
    assert_eq!(up[0].msg.header_values("Authorization").count(), 0);
    // A response on the wrong connection is ignored.
    assert!(p.on_response(&answer(&b3.msg, 200, "t3"), 2, 1).is_empty());
    // SRV-SR-46: on the right connection with the right branch, but another Call-ID or CSeq:
    // ignored, and the transaction is unchanged (the real 200 below still goes up).
    let with = |name: &str, value: &str| {
        let mut r = answer(&b3.msg, 200, "t3");
        r.headers.retain(|h| !h.name.eq_ignore_ascii_case(name));
        r.push_header(name, value);
        r
    };
    for wrong in [
        with("Call-ID", "forged@example.test"),
        with("CSeq", "2 INVITE"),
        with("CSeq", "1 BYE"),
        with("CSeq", "1 CANCEL"),
    ] {
        assert!(p.on_response(&wrong, 3, 2).is_empty());
    }
    // 200 from the other: to the caller, and the first branch is cancelled.
    let out2 = p.on_response(&answer(&b3.msg, 200, "t3"), 3, 2);
    assert_eq!(out2.len(), 2);
    assert_eq!((out2[0].conn, out2[0].msg.status_code()), (1, Some(200)));
    assert_eq!(out2[1].conn, 2);
    assert_eq!(out2[1].msg.method(), Some("CANCEL"));
    assert_eq!(top_via(&out2[1].msg), top_via(&b2.msg));
    // The 487 of the cancelled branch is acknowledged and not sent up.
    let out3 = p.on_response(&answer(&b2.msg, 487, "t2"), 2, 3);
    assert_eq!(out3.len(), 1);
    assert_eq!((out3[0].conn, out3[0].msg.method()), (2, Some("ACK")));
    assert!(out3[0]
        .msg
        .single("To")
        .unwrap()
        .unwrap()
        .contains("tag=t2"));
    assert!(p.tick(3 + KEEP_FINISHED).is_empty());
    assert!(p.is_empty());
}

#[test]
fn in_dialog_requests_follow_the_gruu_and_acks_pass() {
    let mut p = proxy();
    let mut rng = Lcg(2);
    let gruu = "sip:bob@example.test;opaque=user:epid:b2;gruu";
    let mut m = request("MESSAGE", gruu, "z9hG4bKm");
    m.headers.retain(|h| h.name != "To");
    m.push_header("To", "<sip:bob@example.test>;tag=t2;epid=e2");
    m.push_header("Route", "<sip:cs01.example.test:5061;transport=tls;lr>");
    let (out, _) = p.on_request(&m, &alice(), 0, &Loc, &mut rng);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].conn, 2);
    let StartLine::Request { uri, .. } = &out[0].msg.start else {
        panic!()
    };
    assert_eq!(uri, gruu, "a GRUU stays the Request-URI");
    assert_eq!(out[0].msg.header_values("Route").count(), 0);
    assert_eq!(out[0].msg.header_values("Record-Route").count(), 0);
    let up = p.on_response(&answer(&out[0].msg, 200, "t2"), 2, 1);
    assert_eq!(up[0].msg.status_code(), Some(200));
    // The ACK of a 2xx is forwarded without a transaction.
    let mut ack = request("ACK", gruu, "z9hG4bKack");
    ack.headers.retain(|h| h.name != "To");
    ack.push_header("To", "<sip:bob@example.test>;tag=t2");
    let (out, _) = p.on_request(&ack, &alice(), 1, &Loc, &mut rng);
    assert_eq!((out.len(), out[0].conn), (1, 2));
    // A stale GRUU is offline; an epid in To picks one endpoint of an AOR.
    let (out, why) = p.on_request(
        &request(
            "MESSAGE",
            "sip:bob@example.test;opaque=user:epid:gone;gruu",
            "z9hG4bKs",
        ),
        &alice(),
        1,
        &Loc,
        &mut rng,
    );
    assert_eq!(
        (why, out[0].msg.status_code()),
        (Some(Refusal::Offline), Some(480))
    );
    let mut e = request("INVITE", "sip:bob@example.test", "z9hG4bKe");
    e.headers.retain(|h| h.name != "To");
    e.push_header("To", "<sip:bob@example.test>;epid=e2");
    let (out, _) = p.on_request(&e, &alice(), 1, &Loc, &mut rng);
    assert_eq!(out.iter().filter(|s| s.msg.method().is_some()).count(), 1);
}

#[test]
fn spoofed_unknown_offline_and_looping_requests_are_answered_here() {
    let mut p = proxy();
    let mut rng = Lcg(3);
    let mut spoof = request("INVITE", "sip:bob@example.test", "z9hG4bK1");
    spoof.headers.retain(|h| h.name != "From");
    spoof.push_header("From", "<sip:bob@example.test>;tag=x");
    let cases = [
        (spoof, 403, Refusal::Spoofed),
        (
            request("INVITE", "sip:nobody@example.test", "z9hG4bK2"),
            404,
            Refusal::Unknown,
        ),
        (
            request("INVITE", "sip:bob@elsewhere.example", "z9hG4bK3"),
            404,
            Refusal::Unknown,
        ),
        (
            request("MESSAGE", "sip:carol@example.test", "z9hG4bK4"),
            480,
            Refusal::Offline,
        ),
        (
            request("MESSAGE", "tel:+4930123", "z9hG4bK5"),
            416,
            Refusal::Malformed,
        ),
        (
            {
                let mut m = request("MESSAGE", "sip:bob@example.test", "z9hG4bK6");
                m.headers.retain(|h| h.name != "Max-Forwards");
                m.push_header("Max-Forwards", "0");
                m
            },
            483,
            Refusal::TooManyHops,
        ),
        (
            {
                let mut m = request("MESSAGE", "sip:bob@example.test", "z9hG4bK7");
                m.push_header("Route", "<sip:relay.example;lr>");
                m
            },
            404,
            Refusal::Unknown,
        ),
        // Only to itself: alice's single endpoint is the sender.
        (
            request("MESSAGE", "sip:alice@example.test", "z9hG4bK8"),
            480,
            Refusal::Offline,
        ),
    ];
    for (m, code, why) in cases {
        let (out, w) = p.on_request(&m, &alice(), 0, &Loc, &mut rng);
        assert_eq!(w, Some(why), "{code}");
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].conn, out[0].msg.status_code()), (1, Some(code)));
    }
    assert!(p.is_empty());
}

#[test]
fn cancel_timeouts_and_closed_connections_end_transactions() {
    let mut p = proxy();
    let mut rng = Lcg(4);
    let inv = request("INVITE", "sip:bob@example.test", "z9hG4bKc");
    let (out, _) = p.on_request(&inv, &alice(), 0, &Loc, &mut rng);
    let branch2 = out[1].msg.clone();
    // CANCEL: 200 to the caller, CANCEL to both endpoints.
    let (out, _) = p.on_request(
        &request("CANCEL", "sip:bob@example.test", "z9hG4bKc"),
        &alice(),
        1,
        &Loc,
        &mut rng,
    );
    assert_eq!(out[0].msg.status_code(), Some(200));
    assert_eq!(
        out.iter()
            .filter(|s| s.msg.method() == Some("CANCEL"))
            .count(),
        2
    );
    let r = p.on_response(&answer(&branch2, 487, "t2"), 2, 2);
    assert_eq!(r.len(), 1, "only the ACK; the other branch is still open");
    // Endpoint 3 never answers: timer C → 408 … and the best (487) goes to the caller.
    let r = p.tick(TIMER_C + 1);
    let up: Vec<_> = r.iter().filter(|s| s.conn == 1).collect();
    assert_eq!(up.len(), 1);
    assert_eq!(up[0].msg.status_code(), Some(487));
    // The caller's ACK of the 487 ends here.
    let (out, _) = p.on_request(
        &request("ACK", "sip:bob@example.test", "z9hG4bKc"),
        &alice(),
        TIMER_C + 2,
        &Loc,
        &mut rng,
    );
    assert!(out.is_empty());
    // A CANCEL without INVITE: 481.
    let (out, w) = p.on_request(
        &request("CANCEL", "sip:bob@example.test", "z9hG4bKx"),
        &alice(),
        0,
        &Loc,
        &mut rng,
    );
    assert_eq!(
        (w, out[0].msg.status_code()),
        (Some(Refusal::NoTransaction), Some(481))
    );

    // A MESSAGE to bob whose endpoints both disconnect: 408 to the caller.
    let (out, _) = p.on_request(
        &request("MESSAGE", "sip:bob@example.test", "z9hG4bKd"),
        &alice(),
        500,
        &Loc,
        &mut rng,
    );
    assert_eq!(out.len(), 2);
    assert!(p.on_closed(2, 501).is_empty());
    let r = p.on_closed(3, 501);
    assert_eq!(
        (r.len(), r[0].conn, r[0].msg.status_code()),
        (1, 1, Some(408))
    );
    // The caller disconnects during an INVITE: the endpoints get a CANCEL.
    let (_, _) = p.on_request(
        &request("INVITE", "sip:bob@example.test", "z9hG4bKf"),
        &alice(),
        600,
        &Loc,
        &mut rng,
    );
    let r = p.on_closed(1, 601);
    assert_eq!(
        r.iter()
            .filter(|s| s.msg.method() == Some("CANCEL"))
            .count(),
        2
    );
    assert!(p.tick(10_000).is_empty());
    assert!(p.is_empty());
}

#[test]
fn transactions_per_connection_are_limited() {
    let mut p = proxy();
    let mut rng = Lcg(5);
    for i in 0..4 {
        let (_, w) = p.on_request(
            &request("MESSAGE", "sip:bob@example.test", &format!("z9hG4bKl{i}")),
            &alice(),
            0,
            &Loc,
            &mut rng,
        );
        assert_eq!(w, None);
    }
    let (out, w) = p.on_request(
        &request("MESSAGE", "sip:bob@example.test", "z9hG4bKl9"),
        &alice(),
        0,
        &Loc,
        &mut rng,
    );
    assert_eq!(
        (w, out[0].msg.status_code()),
        (Some(Refusal::Busy), Some(503))
    );
    // A retransmission of an open transaction is absorbed.
    let (out, w) = p.on_request(
        &request("MESSAGE", "sip:bob@example.test", "z9hG4bKl0"),
        &alice(),
        0,
        &Loc,
        &mut rng,
    );
    assert!(out.is_empty() && w.is_none());
}

#[test]
fn uris_are_parsed_strictly() {
    let u = Uri::parse("<sip:Bob@Example.test:5061;opaque=user:epid:Ab1;gruu>").unwrap();
    assert_eq!(u.aor, "sip:bob@example.test");
    assert_eq!(u.host, "example.test");
    assert_eq!(u.gruu_instance(), Some("Ab1"));
    assert_eq!(
        Uri::parse("sip:cs01.example.test:5061;lr").unwrap().host,
        "cs01.example.test"
    );
    for bad in ["", "tel:+1", "sips", "sip:", "sip:@", "sip:a b@c"] {
        assert!(
            Uri::parse(bad).is_none_or(|u| u.aor.is_empty() || bad == "sip:a b@c"),
            "{bad}"
        );
    }
    assert!(Uri::parse("sip:a b@c").is_none());
}
