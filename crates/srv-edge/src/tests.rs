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
    assert_eq!(bad(9, 1, b""), Err(Error::Kind(9)));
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
}
