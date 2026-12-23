#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
//! The client against a scripted directory on an in-memory stream.

use crate::ber;
use crate::client::{tls_server_end_point, Connection, Error, Gssapi, Target};
use crate::import::{self, Settings};
use crate::proto::parse_filter;
use crate::testutil::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

/// A Kerberos stand-in: two context tokens, wrap = "W:" prefix.
#[derive(Default)]
struct FakeGss {
    steps: usize,
    seen_cb: Option<Vec<u8>>,
}

impl Gssapi for FakeGss {
    fn step(&mut self, token: Option<&[u8]>, cb: Option<&[u8]>) -> Result<Option<Vec<u8>>, String> {
        self.seen_cb = cb.map(<[u8]>::to_vec);
        self.steps += 1;
        match (self.steps, token) {
            (1, None) => Ok(Some(b"apreq".to_vec())),
            (2, Some(b"aprep")) => Ok(None),
            _ => Err("unexpected token".into()),
        }
    }
    fn is_complete(&self) -> bool {
        self.steps >= 2
    }
    fn wrap(&mut self, msg: &[u8]) -> Result<Vec<u8>, String> {
        Ok([b"W:".as_slice(), msg].concat())
    }
    fn unwrap(&mut self, msg: &[u8]) -> Result<Vec<u8>, String> {
        msg.strip_prefix(b"W:")
            .map(<[u8]>::to_vec)
            .ok_or_else(|| "bad wrap".into())
    }
}

async fn read_frame(s: &mut DuplexStream) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    loop {
        if let Ok(Some(n)) = ber::frame_len(&buf) {
            if buf.len() >= n {
                return Some(buf);
            }
        }
        let mut b = [0u8; 4096];
        let n = s.read(&mut b).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&b[..n]);
    }
}

fn sasl_creds(body: &[u8]) -> Vec<u8> {
    let mut r = ber::Reader::new(body);
    r.expect(ber::INTEGER).unwrap();
    r.expect(ber::OCTET_STRING).unwrap();
    let mut s = ber::Reader::new(r.expect(0xa3).unwrap());
    assert_eq!(s.expect(ber::OCTET_STRING), Some(&b"GSSAPI"[..]));
    s.expect(ber::OCTET_STRING).unwrap_or(&[]).to_vec()
}

fn guid(n: u8) -> Vec<u8> {
    vec![n; 16]
}

/// The directory: SASL bind, two user pages, one group with a ranged member list.
async fn directory(mut s: DuplexStream, offer: u8) {
    while let Some(frame) = read_frame(&mut s).await {
        let (id, tag, body, ctl) = request(&frame);
        let mut out = Vec::new();
        match tag {
            0x60 => {
                let creds = sasl_creds(&body);
                out = match creds.as_slice() {
                    b"apreq" => bind_response(id, 14, Some(b"aprep")),
                    b"" => bind_response(
                        id,
                        14,
                        Some(&[b"W:".as_slice(), &[offer, 0, 0x10, 0]].concat()),
                    ),
                    b"W:\x01\x00\x00\x00" => bind_response(id, 0, None),
                    _ => bind_response(id, 49, None),
                };
            }
            0x63 => {
                let text = String::from_utf8_lossy(&body).into_owned();
                let cookie = ctl.map(|c| String::from_utf8_lossy(&c).contains("p2"));
                if text.contains("member;range=2-*") {
                    out.extend(entry(
                        id,
                        "CN=Team,DC=example,DC=org",
                        &[("member;range=2-*", &[b"CN=Carol,DC=example,DC=org"])],
                    ));
                    out.extend(done(id, 0, None));
                } else if text.contains("group") {
                    out.extend(entry(
                        id,
                        "CN=Team,DC=example,DC=org",
                        &[
                            ("objectGUID", &[&guid(9)]),
                            ("cn", &[b"Team"]),
                            ("mail", &[b"team@example.org"]),
                            (
                                "member;range=0-1",
                                &[b"CN=Alice,DC=example,DC=org", b"CN=Bob,DC=example,DC=org"],
                            ),
                        ],
                    ));
                    out.extend(done(id, 0, Some(b"")));
                } else if cookie == Some(true) {
                    out.extend(entry(
                        id,
                        "CN=Bob,DC=example,DC=org",
                        &[
                            ("objectGUID", &[&guid(2)]),
                            ("sAMAccountName", &[b"bob"]),
                            ("userAccountControl", &[b"514"]),
                            ("mail", &[b"Bob@Example.org"]),
                        ],
                    ));
                    out.extend(done(id, 0, Some(b"")));
                } else {
                    out.extend(entry(
                        id,
                        "CN=Alice,DC=example,DC=org",
                        &[
                            ("objectGUID", &[&guid(1)]),
                            ("sAMAccountName", &[b"alice"]),
                            ("userAccountControl", &[b"512"]),
                            ("displayName", &[" Alice Example ".as_bytes()]),
                            ("mail", &[b"alice@example.org"]),
                            ("telephoneNumber", &[b"+49 30 1234"]),
                        ],
                    ));
                    // An entry without objectGUID is skipped.
                    out.extend(entry(
                        id,
                        "CN=Ghost,DC=example,DC=org",
                        &[("cn", &[b"Ghost"])],
                    ));
                    out.extend(done(id, 0, Some(b"p2")));
                }
            }
            0x42 => return,
            _ => out = bind_response(id, 2, None),
        }
        if s.write_all(&out).await.is_err() {
            return;
        }
    }
}

fn settings() -> Settings {
    Settings {
        base: "DC=example,DC=org".into(),
        user_filter: parse_filter("(&(objectCategory=person)(objectClass=user))").unwrap(),
        group_filter: parse_filter("(objectClass=group)").unwrap(),
        sip_attribute: "mail".into(),
        sip_domain: None,
        domains: vec!["example.org".into()],
        realm: "EXAMPLE.ORG".into(),
        page_size: 1,
        max_people: 100,
        max_groups: 100,
    }
}

fn pair(offer: u8) -> Connection {
    let (a, b) = tokio::io::duplex(1 << 16);
    tokio::spawn(directory(b, offer));
    Connection::on_stream(
        Box::new(a),
        Some(b"tls-server-end-point:x".to_vec()),
        Duration::from_secs(5),
    )
}

#[tokio::test]
async fn gssapi_bind_and_paged_import_with_ranged_members() {
    let mut c = pair(0x07);
    let mut gss = FakeGss::default();
    c.bind_gssapi(&mut gss).await.unwrap();
    assert_eq!(gss.seen_cb.as_deref(), Some(&b"tls-server-end-point:x"[..]));
    let book = import::run(&mut c, &settings(), 1_800_000_000)
        .await
        .unwrap();
    c.close().await;
    assert_eq!(book.imported, 1_800_000_000);
    assert_eq!(book.people.len(), 2);
    let alice = &book.people[0];
    assert_eq!(alice.id, "01".repeat(16));
    assert_eq!(alice.display_name.as_deref(), Some("Alice Example"));
    assert_eq!(alice.sip.as_deref(), Some("sip:alice@example.org"));
    assert_eq!(alice.principal.as_deref(), Some("alice@EXAMPLE.ORG"));
    assert_eq!(alice.phone.as_deref(), Some("+49 30 1234"));
    assert!(alice.enabled);
    let bob = &book.people[1];
    assert_eq!(bob.sip.as_deref(), Some("sip:bob@example.org"));
    assert!(!bob.enabled, "ACCOUNTDISABLE");
    assert_eq!(book.groups.len(), 1);
    assert_eq!(book.groups[0].name, "Team");
    assert_eq!(book.groups[0].members.len(), 3, "range 0-1 plus 2-*");
    commscraft_core_store::check_address_book(&book).unwrap();
}

#[tokio::test]
async fn a_server_without_the_none_layer_is_refused() {
    // Only integrity and confidentiality offered: refused, nothing is sent unprotected.
    let mut c = pair(0x06);
    let err = c.bind_gssapi(&mut FakeGss::default()).await.unwrap_err();
    assert!(matches!(err, Error::Sasl(_)), "{err:?}");
}

#[tokio::test]
async fn a_failed_bind_reports_the_code() {
    let (a, mut b) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        if let Some(f) = read_frame(&mut b).await {
            let (id, ..) = request(&f);
            let _ = b.write_all(&bind_response(id, 49, None)).await;
        }
    });
    let mut c = Connection::on_stream(Box::new(a), None, Duration::from_secs(5));
    let err = c.bind_gssapi(&mut FakeGss::default()).await.unwrap_err();
    assert!(
        matches!(
            err,
            Error::Ldap {
                op: "bind",
                code: 49,
                ..
            }
        ),
        "{err:?}"
    );
}

#[tokio::test]
async fn wrong_ids_oversized_messages_and_silence_end_the_connection() {
    // A response with another message id.
    let (a, mut b) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        if read_frame(&mut b).await.is_some() {
            let _ = b.write_all(&bind_response(99, 0, None)).await;
        }
    });
    let mut c = Connection::on_stream(Box::new(a), None, Duration::from_secs(5));
    assert_eq!(
        c.bind_gssapi(&mut FakeGss::default()).await.unwrap_err(),
        Error::Protocol("unexpected message id")
    );
    // A length beyond MAX_MESSAGE.
    let (a, mut b) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        if read_frame(&mut b).await.is_some() {
            let _ = b.write_all(&[0x30, 0x84, 0x7f, 0, 0, 0]).await;
        }
    });
    let mut c = Connection::on_stream(Box::new(a), None, Duration::from_secs(5));
    assert_eq!(
        c.bind_gssapi(&mut FakeGss::default()).await.unwrap_err(),
        Error::Limit("message size")
    );
    // No answer at all.
    let (a, _b) = tokio::io::duplex(4096);
    let mut c = Connection::on_stream(Box::new(a), None, Duration::from_millis(50));
    assert_eq!(
        c.bind_gssapi(&mut FakeGss::default()).await.unwrap_err(),
        Error::Timeout
    );
}

#[tokio::test]
async fn too_many_entries_stop_the_import() {
    let mut c = pair(0x07);
    c.bind_gssapi(&mut FakeGss::default()).await.unwrap();
    let mut s = settings();
    s.max_people = 1;
    assert_eq!(
        import::run(&mut c, &s, 0).await.unwrap_err(),
        Error::Limit("entries")
    );
}

#[test]
fn sip_addresses_are_normalised_and_kept_inside_the_domains() {
    let mut s = settings();
    assert_eq!(
        import::sip_address("SIP:Alice@Example.org", &s).as_deref(),
        Some("sip:alice@example.org")
    );
    assert_eq!(import::sip_address("alice@other.org", &s), None);
    assert_eq!(import::sip_address("alice", &s), None);
    s.sip_domain = Some("example.org".into());
    assert_eq!(
        import::sip_address("alice", &s).as_deref(),
        Some("sip:alice@example.org")
    );
    assert_eq!(import::sip_address("a;b@example.org", &s), None);
}

#[test]
fn targets() {
    assert_eq!(
        Target::parse("ldaps://DC01.example.org"),
        Some(Target {
            host: "dc01.example.org".into(),
            port: 636,
            start_tls: false
        })
    );
    assert_eq!(
        Target::parse("ldap://dc01.example.org:3268/"),
        Some(Target {
            host: "dc01.example.org".into(),
            port: 3268,
            start_tls: true
        })
    );
    for bad in [
        "http://x",
        "ldaps://10.0.0.1",
        "ldaps://",
        "ldaps://a:0",
        "ldaps://a_b",
        "ldaps://a:x",
    ] {
        assert_eq!(Target::parse(bad), None, "{bad}");
    }
}

/// Minimal certificate shell: SEQUENCE { tbs, SEQUENCE { oid }, BIT STRING }.
fn cert_with(oid: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    ber::put_with(&mut out, ber::SEQUENCE, |c| {
        ber::put(c, ber::SEQUENCE, b"tbs");
        ber::put_with(c, ber::SEQUENCE, |a| ber::put(a, ber::OID, oid));
        ber::put(c, 0x03, &[0]);
    });
    out
}

#[test]
fn channel_binding_hash_follows_the_signature_algorithm() {
    use sha2::Digest;
    // sha256WithRSAEncryption and sha1WithRSAEncryption → SHA-256 (RFC 5929 §4.1).
    for oid in [
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b][..],
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05][..],
    ] {
        let c = cert_with(oid);
        let cb = tls_server_end_point(&c).unwrap();
        assert_eq!(&cb[..21], b"tls-server-end-point:");
        assert_eq!(&cb[21..], sha2::Sha256::digest(&c).as_slice());
    }
    // ecdsa-with-SHA384 → SHA-384.
    let c = cert_with(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]);
    assert_eq!(
        &tls_server_end_point(&c).unwrap()[21..],
        sha2::Sha384::digest(&c).as_slice()
    );
    // sha512WithRSAEncryption → SHA-512; RSASSA-PSS without parameters → SHA-256 (SHA-1 default).
    let c = cert_with(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d]);
    assert_eq!(
        &tls_server_end_point(&c).unwrap()[21..],
        sha2::Sha512::digest(&c).as_slice()
    );
    let c = cert_with(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a]);
    assert_eq!(
        &tls_server_end_point(&c).unwrap()[21..],
        sha2::Sha256::digest(&c).as_slice()
    );
    // Ed25519: no channel binding defined.
    assert_eq!(tls_server_end_point(&cert_with(&[0x2b, 0x65, 0x70])), None);
    assert_eq!(tls_server_end_point(b"junk"), None);
}

/// A directory that answers each request with the frames `script` returns for it, written in
/// two pieces (a message split across reads must still be read whole).
fn scripted(
    mut script: impl FnMut(i64, u8, &[u8]) -> Vec<u8> + Send + 'static,
) -> (Connection, tokio::sync::mpsc::UnboundedReceiver<u8>) {
    let (a, mut b) = tokio::io::duplex(1 << 22);
    let (seen_tx, seen) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(f) = read_frame(&mut b).await {
            let (id, tag, body, _) = request(&f);
            let _ = seen_tx.send(tag);
            let out = script(id, tag, &body);
            let mid = out.len() / 2;
            if b.write_all(&out[..mid]).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
            if b.write_all(&out[mid..]).await.is_err() {
                return;
            }
        }
    });
    (
        Connection::on_stream(Box::new(a), None, Duration::from_secs(5)),
        seen,
    )
}

#[tokio::test]
async fn split_and_large_messages_are_read_whole() {
    // A 2 MiB member list arrives in two writes.
    let big: Vec<Vec<u8>> = (0..40_000)
        .map(|i| format!("CN=Member {i:05},DC=example,DC=org").into_bytes())
        .collect();
    let (mut c, _) = scripted(move |id, _, _| {
        let vals: Vec<&[u8]> = big.iter().map(Vec::as_slice).collect();
        let mut out = entry(id, "CN=Big,DC=x", &[("member", &vals)]);
        out.extend(done(id, 0, None));
        out
    });
    let e = c.read("CN=Big,DC=x", &["member"]).await.unwrap().unwrap();
    assert_eq!(e.values("member").map(<[Vec<u8>]>::len), Some(40_000));
}

#[tokio::test]
async fn a_bind_that_ends_early_or_continues_after_the_layer_is_refused() {
    // Success right after the first token: no mutual authentication, no layer.
    let (mut c, _) = scripted(|id, _, _| bind_response(id, 0, None));
    assert_eq!(
        c.bind_gssapi(&mut FakeGss::default()).await.unwrap_err(),
        Error::Protocol("bind ended early")
    );
    // Still "in progress" after the layer was chosen.
    let mut step = 0;
    let (mut c, _) = scripted(move |id, _, _| {
        step += 1;
        match step {
            1 => bind_response(id, 14, Some(b"aprep")),
            2 => bind_response(id, 14, Some(b"W:\x01\x00\x10\x00")),
            _ => bind_response(id, 14, Some(b"more")),
        }
    });
    assert!(matches!(
        c.bind_gssapi(&mut FakeGss::default()).await.unwrap_err(),
        Error::Ldap {
            op: "bind",
            code: 14,
            ..
        }
    ));
}

#[tokio::test]
async fn reads_skip_references_and_report_errors_and_close_unbinds() {
    let (mut c, mut seen) = scripted(|id, _, body| {
        let text = String::from_utf8_lossy(body);
        let mut ref_msg = Vec::new();
        ber::put_with(&mut ref_msg, ber::SEQUENCE, |m| {
            ber::put_int(m, ber::INTEGER, id);
            ber::put_with(m, 0x73, |x| {
                ber::put(x, ber::OCTET_STRING, b"ldap://other/")
            });
        });
        if text.contains("CN=Missing") {
            done(id, 32, None)
        } else {
            let mut out = ref_msg;
            out.extend(entry(id, "CN=A,DC=x", &[("cn", &[b"A"])]));
            out.extend(done(id, 0, None));
            out
        }
    });
    assert_eq!(
        c.read("CN=A,DC=x", &["cn"]).await.unwrap().map(|e| e.dn),
        Some("CN=A,DC=x".into())
    );
    assert!(matches!(
        c.read("CN=Missing,DC=x", &["cn"]).await.unwrap_err(),
        Error::Ldap {
            op: "read",
            code: 32,
            ..
        }
    ));
    let filter = parse_filter("(cn=*)").unwrap();
    // Exactly the maximum is fine (the reference does not count).
    assert_eq!(
        c.search_paged("DC=x", &filter, &["cn"], 10, 1, |_| Ok(()))
            .await,
        Ok(1)
    );
    c.close().await;
    let mut tags = Vec::new();
    while let Some(t) = seen.recv().await {
        tags.push(t);
    }
    assert_eq!(tags.last(), Some(&0x42), "unbind sent last");
}

#[tokio::test]
async fn start_tls_refusals_stop_before_any_handshake() {
    let tls = crate::client::tls_config(include_bytes!("testdata/ca.pem")).unwrap();
    // Refused by the server.
    let (a, mut b) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        if let Some(f) = read_frame(&mut b).await {
            let (id, ..) = request(&f);
            let _ = b.write_all(&extended(id, 2)).await;
        }
    });
    let err = Connection::over_start_tls(a, "dc.example.org", tls.clone(), Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::Ldap {
                op: "starttls",
                code: 2,
                ..
            }
        ),
        "{err:?}"
    );
    // Bytes after the success answer (an injection before TLS) end the connection.
    let (a, mut b) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        if let Some(f) = read_frame(&mut b).await {
            let (id, ..) = request(&f);
            let mut out = extended(id, 0);
            out.extend(bind_response(99, 0, None));
            let _ = b.write_all(&out).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    let err = Connection::over_start_tls(a, "dc.example.org", tls, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert_eq!(err, Error::Protocol("data after the starttls response"));
}

#[tokio::test]
async fn ranged_retrieval_is_bounded() {
    // A server that always promises another range.
    let (mut c, _) = scripted(|id, _, body| {
        let text = String::from_utf8_lossy(body).into_owned();
        if text.contains("member;range=") {
            let mut out = entry(id, "CN=T,DC=x", &[("member;range=0-0", &[b"CN=A,DC=x"])]);
            out.extend(done(id, 0, None));
            out
        } else if text.contains("group") {
            let mut out = entry(
                id,
                "CN=T,DC=x",
                &[
                    ("objectGUID", &[&guid(7)]),
                    ("cn", &[b"T"]),
                    ("member;range=0-0", &[b"CN=A,DC=x"]),
                ],
            );
            out.extend(done(id, 0, None));
            out
        } else {
            done(id, 0, None)
        }
    });
    assert_eq!(
        import::run(&mut c, &settings(), 0).await.unwrap_err(),
        Error::Limit("group members")
    );
}

#[test]
fn errors_print_without_secrets() {
    let e = Error::Ldap {
        op: "bind",
        code: 49,
        diagnostic: "80090308: LdapErr".into(),
    };
    assert_eq!(e.to_string(), "ldap bind: result 49 (80090308: LdapErr)");
    assert_eq!(Error::Timeout.to_string(), "ldap: timeout");
    assert_eq!(
        Error::Limit("entries").to_string(),
        "ldap: limit exceeded: entries"
    );
    assert_eq!(Error::Sasl("x".into()).to_string(), "ldap sasl gssapi: x");
}

#[test]
fn imported_text_is_bounded_and_printable() {
    let s = settings();
    let e = |v: &[u8]| crate::proto::Entry {
        dn: "CN=X".into(),
        attrs: vec![
            ("objectGUID".into(), vec![guid(3)]),
            ("displayName".into(), vec![v.to_vec()]),
        ],
    };
    let name = |v: &[u8]| import::person(&e(v), &s).and_then(|p| p.display_name);
    assert_eq!(name(&[b'a'; 256]).map(|n| n.len()), Some(256));
    assert_eq!(name(&[b'a'; 257]), None);
    assert_eq!(name(b"a\x07b"), None);
    assert_eq!(name(b"   "), None);
}
