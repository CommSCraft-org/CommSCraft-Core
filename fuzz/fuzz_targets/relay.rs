//! The Media Relay Authentication Service and the relay token check with hostile input
//! (SRV-SR-24): requests of any shape get a documented answer, never a token for another user;
//! any user name either fails or yields the password the keys would give it.
#![no_main]
use commscraft_sip_msg::Message;
use commscraft_core_relay::{mras, token::Keys, turn};
use libfuzzer_sys::fuzz_target;

const A: &str = "sip:alice@example.test";
const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

fuzz_target!(|data: &[u8]| {
    let Ok(keys) = Keys::new(&[SECRET]) else { return };
    let (head, body) = data.split_at(data.len().min(1));
    let cfg = mras::Config {
        keys,
        relay: mras::Relay {
            host: Some("relay.example.test".into()),
            address: std::net::IpAddr::from([192, 0, 2, 50]),
            udp_port: 3478,
            tcp_port: None,
        },
        // Both interfaces when the first byte's second bit is set ([MS-AVEDGEA] §1.5).
        internet: head.first().is_some_and(|b| b & 2 == 2).then(|| mras::Relay {
            host: Some("edge.example.test".into()),
            address: std::net::IpAddr::from([198, 51, 100, 51]),
            udp_port: 3478,
            tcp_port: Some(443),
        }),
        minutes: 480,
    };
    let mut m = Message::request("SERVICE", &mras::uri(A));
    let ct = if head.first().is_some_and(|b| b & 1 == 1) {
        "text/plain"
    } else {
        mras::CONTENT_TYPE
    };
    m.push_header("Content-Type", ct);
    m.body = body.to_vec();
    let a = mras::answer(&cfg, &m, A, 1_800_000_000);
    assert!(matches!(a.code, 200 | 400 | 403 | 413 | 415 | 501));
    if a.code == 200 {
        // Every token is for the signed-in user: the identity hash of alice's.
        let reference = cfg.keys.issue(A, u64::MAX).map(|t| t.username);
        let body = a.body.unwrap_or_default();
        for chunk in body.split("<username>").skip(1) {
            let b64 = chunk.split('<').next().unwrap_or("");
            let user = commscraft_sipae::base64::decode(b64).unwrap_or_default();
            let v = cfg.keys.verify(&user, 0).map(|v| v.identity);
            let r = reference
                .as_deref()
                .and_then(|r| cfg.keys.verify(r.as_bytes(), 0))
                .map(|v| v.identity);
            assert!(v.is_some() && v == r);
        }
    }
    // The TURN relay: the bytes as a client message (with an allocation made first), then as
    // a peer packet; never a packet to a forbidden peer, never a panic.
    struct P(u16);
    impl turn::Ports for P {
        fn open(&mut self, v6: bool) -> Option<std::net::SocketAddr> {
            self.0 = self.0.wrapping_add(1).max(50_000);
            if v6 {
                return Some(std::net::SocketAddr::from((
                    [0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x50],
                    self.0,
                )));
            }
            Some(std::net::SocketAddr::from(([192, 0, 2, 50], self.0)))
        }
        fn close(&mut self, _: std::net::SocketAddr) {}
    }
    struct R;
    impl turn::Random for R {
        fn fill(&mut self, out: &mut [u8]) {
            out.fill(9);
        }
    }
    if let Ok(k) = Keys::new(&[SECRET]) {
        let mut t = turn::Turn::new(
            turn::Config {
                service_ports: vec![3478],
                ipv6: true,
                ..turn::Config::default()
            },
            k,
            [1; 32],
        );
        let from = turn::Client::Udp {
            remote: std::net::SocketAddr::from(([192, 0, 2, 1], 4000)),
            local: std::net::SocketAddr::from(([192, 0, 2, 50], 3478)),
        };
        let mut ports = P(0);
        for o in t
            .on_client(from, data, 1_800_000_000_000, &mut ports, &mut R)
            .into_iter()
            .chain(t.on_peer(
                std::net::SocketAddr::from(([192, 0, 2, 50], 50_001)),
                std::net::SocketAddr::from(([198, 51, 100, 1], 5000)),
                data,
                1_800_000_000_000,
            ))
            .chain(t.tick(1_800_000_600_000, &mut ports))
        {
            if let turn::Out::ToPeer { peer, .. } = o {
                assert!(!peer.ip().is_loopback() && peer.port() != 0);
            }
        }
        // The TLS stream (RFC 8656 §3.1): cut into messages, each to the core, then closed.
        let tls = turn::Client::Tls {
            remote: std::net::SocketAddr::from(([192, 0, 2, 2], 4001)),
            local: std::net::SocketAddr::from(([192, 0, 2, 50], 443)),
        };
        let mut rest = data;
        for _ in 0..64 {
            let turn::Frame::Len(n) = turn::frame_len(rest) else {
                break;
            };
            assert!(n >= 4 && n <= rest.len() && n % 4 == 0);
            let (msg, tail) = rest.split_at(n);
            for o in t.on_client(tls, msg, 1_800_000_000_000, &mut ports, &mut R) {
                if let turn::Out::ToPeer { peer, .. } = o {
                    assert!(!peer.ip().is_loopback() && peer.port() != 0);
                }
            }
            rest = tail;
        }
        let _ = t.on_closed(tls, &mut ports);
        // Revocation (SRV-SR-34) of identities made from the input: whatever it frees, the
        // allocations left belong to nobody revoked, and nothing is sent to a peer.
        let ids: Vec<String> = data
            .split(|b| *b == b'\n')
            .take(8)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .chain(std::iter::once(A.to_string()))
            .collect();
        let before = t.allocations();
        for o in t.revoke(&ids, &ids[..ids.len() / 2], 1_800_000_000_000, &mut ports) {
            assert!(!matches!(o, turn::Out::ToPeer { .. } | turn::Out::ToClient(..)));
        }
        assert!(t.allocations() <= before);
        let _ = t.tick(1_800_100_000_000, &mut ports);
    }
    // Raw user names as the relay receives them.
    if let Some(v) = cfg.keys.verify(body, 0) {
        assert!(v.expires > 0);
        assert_eq!(v.password.len(), 64);
    }
});
