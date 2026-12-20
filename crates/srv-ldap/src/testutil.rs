//! Server-side encoders for the tests: a scripted directory on an in-memory stream.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use crate::ber;

fn result_body(o: &mut Vec<u8>, code: i64, diag: &str) {
    ber::put_int(o, ber::ENUMERATED, code);
    ber::put(o, ber::OCTET_STRING, b"");
    ber::put(o, ber::OCTET_STRING, diag.as_bytes());
}

pub fn message(id: i64, op: impl FnOnce(&mut Vec<u8>), controls: Option<Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    ber::put_with(&mut out, ber::SEQUENCE, |m| {
        ber::put_int(m, ber::INTEGER, id);
        op(m);
        if let Some(c) = controls {
            ber::put(m, 0xa0, &c);
        }
    });
    out
}

pub fn bind_response(id: i64, code: i64, creds: Option<&[u8]>) -> Vec<u8> {
    message(
        id,
        |m| {
            ber::put_with(m, 0x61, |b| {
                result_body(b, code, "");
                if let Some(c) = creds {
                    ber::put(b, 0x87, c);
                }
            })
        },
        None,
    )
}

pub fn entry(id: i64, dn: &str, attrs: &[(&str, &[&[u8]])]) -> Vec<u8> {
    message(
        id,
        |m| {
            ber::put_with(m, 0x64, |e| {
                ber::put(e, ber::OCTET_STRING, dn.as_bytes());
                ber::put_with(e, ber::SEQUENCE, |l| {
                    for (name, vals) in attrs {
                        ber::put_with(l, ber::SEQUENCE, |a| {
                            ber::put(a, ber::OCTET_STRING, name.as_bytes());
                            ber::put_with(a, ber::SET, |s| {
                                for v in *vals {
                                    ber::put(s, ber::OCTET_STRING, v);
                                }
                            });
                        });
                    }
                });
            })
        },
        None,
    )
}

pub fn done(id: i64, code: i64, cookie: Option<&[u8]>) -> Vec<u8> {
    let controls = cookie.map(|c| {
        let mut out = Vec::new();
        ber::put_with(&mut out, ber::SEQUENCE, |ctl| {
            ber::put(
                ctl,
                ber::OCTET_STRING,
                crate::proto::PAGED_RESULTS.as_bytes(),
            );
            let mut v = Vec::new();
            ber::put_with(&mut v, ber::SEQUENCE, |s| {
                ber::put_int(s, ber::INTEGER, 0);
                ber::put(s, ber::OCTET_STRING, c);
            });
            ber::put(ctl, ber::OCTET_STRING, &v);
        });
        out
    });
    message(
        id,
        |m| ber::put_with(m, 0x65, |d| result_body(d, code, "x")),
        controls,
    )
}

pub fn extended(id: i64, code: i64) -> Vec<u8> {
    message(
        id,
        |m| ber::put_with(m, 0x78, |d| result_body(d, code, "")),
        None,
    )
}

/// Splits a request into (message id, op tag, op body, controls).
pub fn request(frame: &[u8]) -> (i64, u8, Vec<u8>, Option<Vec<u8>>) {
    let mut o = ber::Reader::new(frame);
    let mut m = ber::Reader::new(o.expect(ber::SEQUENCE).unwrap());
    let id = ber::int(m.expect(ber::INTEGER).unwrap()).unwrap();
    let op = m.read().unwrap();
    let ctl = m.optional(0xa0).map(<[u8]>::to_vec);
    (id, op.tag, op.value.to_vec(), ctl)
}
