#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::*;

fn all() -> Vec<Frame> {
    vec![
        Frame::Hello { version: VERSION },
        Frame::Open {
            conn: 7,
            peer: "192.0.2.10:50000".parse().unwrap(),
        },
        Frame::Open {
            conn: u64::MAX,
            peer: "[2001:db8::1]:443".parse().unwrap(),
        },
        Frame::Data {
            conn: 7,
            data: b"OPTIONS sip:example.test SIP/2.0\r\n\r\n".to_vec(),
        },
        Frame::Close { conn: 7 },
        Frame::Ping,
        Frame::Pong,
        Frame::Announce { idp: None },
        Frame::Announce {
            idp: Some(Idp {
                issuer: "https://idp.example.test/realms/cs".into(),
                client_id: "commscraft-client".into(),
                scope: "openid sip".into(),
            }),
        },
        Frame::Site {
            url: "wss://edge.example.test/sip".into(),
        },
        Frame::CoreKeys {
            fingerprints: vec![],
        },
        Frame::CoreKeys {
            fingerprints: vec![[1; 48], [2; 48]],
        },
        Frame::Revoke {
            revoked: vec![],
            restored: vec![],
        },
        Frame::Revoke {
            revoked: vec![
                "sip:alice@example.test".into(),
                "sip:bob@example.test".into(),
            ],
            restored: vec!["sip:carol@example.test".into()],
        },
        Frame::Auth {
            conn: 7,
            authorization: vec![],
            dpop: vec![],
        },
        Frame::Auth {
            conn: 7,
            authorization: vec!["DPoP eyJhbGciOiJFUzI1NiJ9.e30.c2ln".into()],
            dpop: vec!["eyJ0eXAiOiJkcG9wK2p3dCJ9.e30.c2ln".into(), "x".into()],
        },
        Frame::Accept { conn: 7, until: 0 },
        Frame::Accept {
            conn: 7,
            until: 1_800_000_000,
        },
        Frame::Refuse {
            conn: 7,
            error: None,
        },
        Frame::Refuse {
            conn: 7,
            error: Some(AuthError::InvalidDpopProof),
        },
        Frame::Request {
            conn: 8,
            request: WebRequest {
                peer: "[2001:db8::2]:50001".parse().unwrap(),
                method: "GET".into(),
                path: "/abs/handler/F-0001.lsabs".into(),
                query: String::new(),
                headers: vec![],
                body: vec![],
            },
        },
        Frame::Request {
            conn: 9,
            request: WebRequest {
                peer: "198.51.100.7:40000".parse().unwrap(),
                method: "POST".into(),
                path: "/groupexpansion/service.svc".into(),
                query: "v=1&x".into(),
                headers: vec![
                    ("authorization".into(), "DPoP eyJ.e30.c2ln".into()),
                    ("content-type".into(), "text/xml; charset=utf-8".into()),
                ],
                body: b"<s:Envelope/>".to_vec(),
            },
        },
        Frame::Reply {
            conn: 9,
            reply: WebReply {
                status: 200,
                headers: vec![("content-type".into(), "text/xml".into())],
                length: 13,
            },
        },
        Frame::Reply {
            conn: 8,
            reply: WebReply {
                status: 401,
                headers: vec![],
                length: 0,
            },
        },
        Frame::Credit {
            conn: 8,
            chunks: u32::MAX,
        },
    ]
}

#[test]
fn every_frame_round_trips_also_byte_by_byte() {
    let mut wire = Vec::new();
    for f in all() {
        wire.extend(encode(&f));
    }
    let mut d = Decoder::new(1024);
    let mut got = Vec::new();
    for b in &wire {
        d.push(std::slice::from_ref(b));
        while let Some(f) = d.next_frame().unwrap() {
            got.push(f);
        }
    }
    assert_eq!(got, all());
    assert_eq!(d.buffered(), 0);
}

#[test]
fn hostile_frames_are_refused_before_they_are_buffered() {
    // Longer than the limit: refused from the length alone.
    let mut d = Decoder::new(16);
    d.push(&u32::MAX.to_be_bytes());
    assert_eq!(d.next_frame(), Err(Error::Length(u32::MAX as usize)));
    let mut d = Decoder::new(16);
    d.push(&encode(&Frame::Data {
        conn: 1,
        data: vec![b'x'; 17],
    }));
    assert!(matches!(d.next_frame(), Err(Error::Length(_))));
    // Shorter than the head.
    let mut d = Decoder::new(16);
    d.push(&[0, 0, 0, 3, 1, 0, 0]);
    assert_eq!(d.next_frame(), Err(Error::Length(3)));
    let bad = |kind: u8, conn: u64, body: &[u8]| {
        let mut f = Vec::new();
        f.extend_from_slice(&u32::try_from(9 + body.len()).unwrap().to_be_bytes());
        f.push(kind);
        f.extend_from_slice(&conn.to_be_bytes());
        f.extend_from_slice(body);
        let mut d = Decoder::new(1024);
        d.push(&f);
        d.next_frame()
    };
    assert_eq!(bad(99, 1, b""), Err(Error::Kind(99)));
    assert_eq!(bad(1, 0, b""), Err(Error::Body));
    assert_eq!(bad(1, 5, &[1]), Err(Error::Conn));
    assert_eq!(bad(2, 1, &[4, 1, 2, 3]), Err(Error::Body));
    assert_eq!(bad(2, 1, &[5, 1, 2, 3, 4, 0, 1]), Err(Error::Body));
    assert_eq!(bad(2, 0, &[4, 192, 0, 2, 1, 0, 1]), Err(Error::Conn));
    assert_eq!(bad(3, 1, b""), Err(Error::Body));
    assert_eq!(bad(3, 0, b"x"), Err(Error::Conn));
    assert_eq!(bad(4, 1, b"x"), Err(Error::Body));
    assert_eq!(bad(5, 1, b""), Err(Error::Conn));
    assert_eq!(bad(6, 0, b"x"), Err(Error::Body));
    // Announce: an https issuer and exactly three texts without control characters.
    let texts = |ts: &[&[u8]]| {
        let mut b = Vec::new();
        for t in ts {
            b.extend_from_slice(&u16::try_from(t.len()).unwrap().to_be_bytes());
            b.extend_from_slice(t);
        }
        b
    };
    let good: [&[u8]; 3] = [b"https://idp.example.test", b"c", b"openid"];
    assert!(bad(7, 0, &texts(&good)).is_ok());
    assert_eq!(bad(7, 1, &texts(&good)), Err(Error::Conn));
    assert_eq!(
        bad(7, 0, &texts(&[b"http://idp.example.test", b"c", b"openid"])),
        Err(Error::Body)
    );
    assert_eq!(
        bad(
            7,
            0,
            &texts(&[b"https://idp.example.test", b"c\"\r\n", b"openid"])
        ),
        Err(Error::Body)
    );
    assert_eq!(
        bad(7, 0, &texts(&[b"https://idp.example.test", b"c"])),
        Err(Error::Body)
    );
    let mut extra = texts(&good);
    extra.push(0);
    assert_eq!(bad(7, 0, &extra), Err(Error::Body));
    assert_eq!(bad(7, 0, &[0, 200, b'h']), Err(Error::Body));
    // Site: a wss URL of printable characters.
    assert!(bad(8, 0, b"wss://edge.example.test/sip").is_ok());
    assert_eq!(
        bad(8, 0, b"https://edge.example.test/sip"),
        Err(Error::Body)
    );
    assert_eq!(bad(8, 0, b"wss://edge example"), Err(Error::Body));
    assert_eq!(bad(8, 0, &[b'w'; MAX_TEXT + 1]), Err(Error::Body));
    // Auth: bounded counts and values, all of the body used.
    assert!(bad(9, 1, &[0, 0]).is_ok());
    assert_eq!(bad(9, 0, &[0, 0]), Err(Error::Conn));
    assert_eq!(bad(9, 1, &[0]), Err(Error::Body));
    assert_eq!(bad(9, 1, &[5, 0]), Err(Error::Body));
    assert_eq!(bad(9, 1, &[1, 0, 0, 3, b'a', b'b']), Err(Error::Body));
    assert_eq!(bad(9, 1, &[1, 0, 0, 1, b'a', b'b']), Err(Error::Body));
    assert_eq!(bad(9, 1, &[1, 0, 0, 0]), Err(Error::Body));
    assert_eq!(bad(9, 1, &[1, 0, 0, 2, b'a', 0x7f]), Err(Error::Body));
    let long = vec![b'a'; MAX_VALUE + 1];
    let mut b = vec![1, 0];
    b.extend_from_slice(&u16::try_from(long.len()).unwrap().to_be_bytes());
    b.extend_from_slice(&long);
    assert_eq!(bad(9, 1, &b), Err(Error::Body));
    // Accept and Refuse.
    assert_eq!(bad(10, 1, &[0; 7]), Err(Error::Body));
    assert_eq!(bad(10, 0, &[0; 8]), Err(Error::Conn));
    assert_eq!(bad(11, 1, &[4]), Err(Error::Body));
    assert_eq!(bad(11, 1, &[]), Err(Error::Body));
    assert_eq!(bad(12, 1, b""), Err(Error::Conn));
    assert_eq!(bad(13, 1, &[0, 0, 0, 0]), Err(Error::Conn));
    assert_eq!(bad(13, 0, &[0, 1, 0, 0, 0, 1, b' ']), Err(Error::Body));
    // Request: an address, an uppercase method, a target from the root, token header names.
    let request = |method: &[u8], target: &[u8], headers: &[(&[u8], &[u8])]| {
        let mut b = vec![4, 192, 0, 2, 1, 0, 1];
        b.extend(texts(&[method, target]));
        b.extend([0, 0]);
        b.push(u8::try_from(headers.len()).unwrap());
        for (n, v) in headers {
            b.extend(texts(&[n, v]));
        }
        b
    };
    assert!(bad(14, 1, &request(b"GET", b"/abs/handler/x", &[])).is_ok());
    assert_eq!(bad(14, 0, &request(b"GET", b"/a", &[])), Err(Error::Conn));
    assert_eq!(bad(14, 1, &request(b"get", b"/a", &[])), Err(Error::Body));
    assert_eq!(bad(14, 1, &request(b"GET", b"a", &[])), Err(Error::Body));
    assert_eq!(bad(14, 1, &request(b"GET", b"/a?q", &[])), Err(Error::Body));
    assert_eq!(
        bad(14, 1, &request(b"GET", b"/a", &[(b"Accept", b"x")])),
        Err(Error::Body)
    );
    assert_eq!(
        bad(14, 1, &request(b"GET", b"/a", &[(b"a:b", b"x")])),
        Err(Error::Body)
    );
    assert_eq!(
        bad(14, 1, &request(b"GET", b"/a", &[(b"accept", b"x\r\n")])),
        Err(Error::Body)
    );
    let mut many = request(b"GET", b"/a", &[]);
    if let Some(n) = many.last_mut() {
        *n = u8::try_from(MAX_HEADERS + 1).unwrap();
    }
    assert_eq!(bad(14, 1, &many), Err(Error::Body));
    // Reply: a status code, headers, exactly eight octets of length.
    let mut reply = vec![0, 200, 0];
    reply.extend_from_slice(&5u64.to_be_bytes());
    assert!(bad(15, 1, &reply).is_ok());
    assert_eq!(bad(15, 0, &reply), Err(Error::Conn));
    assert_eq!(bad(15, 1, &reply[..reply.len() - 1]), Err(Error::Body));
    let mut long = reply.clone();
    long.push(0);
    assert_eq!(bad(15, 1, &long), Err(Error::Body));
    let mut odd = reply.clone();
    odd[1] = 99;
    assert_eq!(bad(15, 1, &odd), Err(Error::Body));
    // Credit: four octets, never zero.
    assert!(bad(16, 1, &[0, 0, 0, 1]).is_ok());
    assert_eq!(bad(16, 1, &[0, 0, 0, 0]), Err(Error::Body));
    assert_eq!(bad(16, 0, &[0, 0, 0, 1]), Err(Error::Conn));
    assert_eq!(bad(16, 1, &[0, 0, 1]), Err(Error::Body));
    assert_eq!(bad(17, 1, b""), Err(Error::Kind(17)));
}

/// A request's measured size is its encoded body's, and the limit holds.
#[test]
fn web_requests_measure_what_they_encode() {
    let mut w = WebRequest {
        peer: "[2001:db8::2]:50001".parse().unwrap(),
        method: "POST".into(),
        path: "/groupexpansion/service.svc".into(),
        query: "a=1".into(),
        headers: vec![("content-type".into(), "text/xml".into())],
        body: vec![],
    };
    let size = |w: &WebRequest| {
        encode(&Frame::Request {
            conn: 1,
            request: w.clone(),
        })
        .len()
            - 13
    };
    w.body = vec![b'x'; MAX_CONTROL - size(&w)];
    assert_eq!(size(&w), MAX_CONTROL);
    assert!(w.fits());
    w.body.push(b'x');
    assert!(!w.fits());
    // IPv4 takes fewer octets: the measure stays on the safe side.
    w.peer = "192.0.2.1:1".parse().unwrap();
    w.body.pop();
    assert!(w.fits());
}

#[test]
fn control_frames_have_their_own_limit() {
    // A small Data limit still lets the credentials through; neither grows without bound.
    let auth = Frame::Auth {
        conn: 1,
        authorization: vec![format!("DPoP {}", "a".repeat(8000))],
        dpop: vec!["b".repeat(2000)],
    };
    let mut d = Decoder::new(16);
    d.push(&encode(&auth));
    assert_eq!(d.next_frame(), Ok(Some(auth)));
    let mut d = Decoder::new(16);
    let len = u32::try_from(MAX_CONTROL + 10).unwrap();
    d.push(&len.to_be_bytes());
    d.push(&[9]);
    assert!(matches!(d.next_frame(), Err(Error::Length(_))));
    // A large Data limit does not raise the limit of the others.
    let mut d = Decoder::new(MAX_CONTROL * 4);
    d.push(&len.to_be_bytes());
    d.push(&[9]);
    assert!(matches!(d.next_frame(), Err(Error::Length(_))));
    let names = [
        AuthError::InvalidRequest,
        AuthError::InvalidToken,
        AuthError::InvalidDpopProof,
    ];
    for e in names {
        assert_eq!(AuthError::from_name(e.as_str()), Some(e));
    }
    assert_eq!(AuthError::from_name("other"), None);
    let idp = |issuer: &str, scope: &str| Idp {
        issuer: issuer.into(),
        client_id: "c".into(),
        scope: scope.into(),
    };
    assert!(idp("https://idp.example.test", "openid sip").fits());
    assert!(!idp("http://idp.example.test", "openid").fits());
    assert!(!idp("https://idp.example.test", "openid\n").fits());
    assert!(!idp(&format!("https://{}", "a".repeat(MAX_TEXT)), "openid").fits());
}

/// SRV-SR-53: CoreKeys holds whole fingerprints, at most four.
#[test]
fn core_keys_are_whole_and_bounded() {
    let frame = |body: Vec<u8>| {
        let mut f = Vec::new();
        f.extend_from_slice(&u32::try_from(9 + body.len()).unwrap().to_be_bytes());
        f.push(12);
        f.extend_from_slice(&0u64.to_be_bytes());
        f.extend_from_slice(&body);
        let mut d = Decoder::new(1024);
        d.push(&f);
        d.next_frame()
    };
    assert!(frame(vec![0; 47]).is_err());
    assert!(frame(vec![0; 5 * 48]).is_err());
    assert_eq!(
        frame(vec![3; 96]).unwrap(),
        Some(Frame::CoreKeys {
            fingerprints: vec![[3; 48], [3; 48]]
        })
    );
}

/// SRV-SR-59: revocations travel in frames within the control limit; addresses that cannot
/// travel are counted, not sent; counts beyond the body are refused.
#[test]
fn revocations_are_split_and_bounded() {
    let many: Vec<String> = (0..5000)
        .map(|i| format!("sip:user{i}@example.test"))
        .collect();
    let (frames, skipped) =
        revoke_frames(&many, &["sip:back@example.test".into(), "bad name".into()]);
    assert_eq!(skipped, 1);
    assert!(frames.len() > 1);
    let (mut revoked, mut restored) = (Vec::new(), Vec::new());
    let mut d = Decoder::new(1024);
    for f in &frames {
        let bytes = encode(f);
        assert!(bytes.len() <= 4 + 9 + MAX_CONTROL);
        d.push(&bytes);
        match d.next_frame().unwrap() {
            Some(Frame::Revoke {
                revoked: v,
                restored: s,
            }) => {
                revoked.extend(v);
                restored.extend(s);
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(revoked, many);
    assert_eq!(restored, vec!["sip:back@example.test".to_string()]);
    assert!(revoke_frames(&[], &[]).0.is_empty());
    // A count of 65535 addresses in a body of four octets.
    let mut f = Vec::new();
    f.extend_from_slice(&13u32.to_be_bytes());
    f.push(13);
    f.extend_from_slice(&0u64.to_be_bytes());
    f.extend_from_slice(&[0xFF, 0xFF, 0, 0]);
    let mut d = Decoder::new(1024);
    d.push(&f);
    assert_eq!(d.next_frame(), Err(Error::Body));
}
