//! Presence documents from the network: publications, container and subscriber changes,
//! contact list changes (SOAP),
//! self and category subscriptions, then aggregation and timers on whatever was accepted.
#![no_main]
use commscraft_sip_msg::Message;
use commscraft_core_auth::Random;
use commscraft_core_presence::{self as p, Config, Endpoint, Presence};

struct Lcg(u32);

impl Random for Lcg {
    fn next_u32(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.0
    }
}

const A: &str = "sip:alice@example.test";
const B: &str = "sip:bob@example.test";

fn msg(method: &str, from: &str, to: &str, ct: &str, body: &[u8]) -> Message {
    let mut m = Message::request(method, to);
    m.push_header("Via", "SIP/2.0/TLS 192.0.2.1:5000;branch=z9hG4bK1");
    m.push_header("From", &format!("<{from}>;tag=f;epid=e"));
    m.push_header("To", &format!("<{to}>"));
    m.push_header("Call-ID", "c");
    m.push_header("CSeq", "1 X");
    m.push_header("Contact", &format!("<{from};opaque=user:epid:x;gruu>"));
    m.push_header("Content-Type", ct);
    m.body = body.to_vec();
    m
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&kind, body)) = data.split_first() else {
        return;
    };
    let mut pr = Presence::new(Config {
        domains: vec!["example.test".into()],
        fqdn: "cs01.example.test".into(),
        ..Config::default()
    });
    let a = Endpoint {
        aor: A,
        epid: "e",
        instance: Some("0a0b"),
    };
    let b = Endpoint {
        aor: B,
        epid: "f",
        instance: Some("0c0d"),
    };
    let mut rng = Lcg(1);
    let ct = [
        p::CT_PUBLISH,
        p::CT_SET_CONTAINERS,
        p::CT_SET_SUBSCRIBERS,
        "application/SOAP+xml",
    ][usize::from(kind % 4)];
    let _ = pr.service(&msg("SERVICE", A, A, ct, body), &a, 10, &mut rng);
    let mut sub = msg("SUBSCRIBE", B, B, p::CT_BATCH, body);
    let event = [p::EVENT_PRESENCE, p::EVENT_SELF, p::EVENT_CONTACTS][usize::from((kind >> 2) % 3)];
    sub.push_header("Event", event);
    if kind & 32 != 0 {
        sub.push_header("Require", "adhoclist, categoryList");
    }
    let _ = pr.subscribe(&sub, &b, 11, &mut rng);
    let _ = pr.endpoint_gone(A, "e", "0a0b", kind & 16 != 0, 12);
    let _ = pr.tick(100_000);
});
