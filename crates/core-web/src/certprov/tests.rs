#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P384_SHA384,
};

struct Dir;

impl Directory for Dir {
    fn certificate_valid(&self, _principal: &str, _valid_from: u64) -> bool {
        true
    }

    fn may_use(&self, principal: &str, aor: &str) -> bool {
        principal == "alice@EXAMPLE.TEST" && aor == "sip:alice@example.test"
    }
}

/// alice's certificates issued until `until` are revoked (as the server's directory does it:
/// notBefore plus the back-dating).
struct Revoked {
    until: u64,
}

impl Directory for Revoked {
    fn certificate_valid(&self, principal: &str, valid_from: u64) -> bool {
        principal != "sip:alice@example.test"
            || valid_from + commscraft_core_certprov::SKEW > self.until
    }

    fn may_use(&self, principal: &str, aor: &str) -> bool {
        Dir.may_use(principal, aor)
    }
}

fn not_before(xml: &str) -> u64 {
    let der = commscraft_ocauthws::parse_certificate_answer(xml, "sip:alice@example.test").unwrap();
    let (_, c) = x509_parser::parse_x509_certificate(&der).unwrap();
    c.validity().not_before.timestamp() as u64
}

/// SRV-SR-67: a certificate issued in the second of a revocation is back-dated less, so it does
/// not count as revoked; without a revocation it is back-dated fully; a revocation beyond the
/// skew (another node's clock ahead) refuses the issue.
#[test]
fn a_certificate_issued_after_a_revocation_is_not_revoked() {
    let issuer = issuer();
    let t = now();
    let skew = commscraft_core_certprov::SKEW;
    for (until, expected) in [(0, t - skew), (t, t - skew + 1), (t + 10, t - skew + 11)] {
        let dir = Revoked { until };
        let cx = Context {
            issuer: &issuer,
            directory: &dir,
            now: t,
            serial: [0xab; 16],
        };
        let (resp, audit) = handle(
            &post(&client_body("alice@example.test"), None),
            "alice@EXAMPLE.TEST",
            &cx,
        );
        assert!(matches!(audit, CertAudit::Issued { .. }), "{audit:?}");
        let nb = not_before(&String::from_utf8(resp.body).unwrap());
        assert_eq!(nb, expected, "{until}");
        assert!(dir.certificate_valid("sip:alice@example.test", nb));
    }
    let dir = Revoked {
        until: t + skew + 1,
    };
    let cx = Context {
        issuer: &issuer,
        directory: &dir,
        now: t,
        serial: [0xab; 16],
    };
    let (_, audit) = handle(
        &post(&client_body("alice@example.test"), None),
        "alice@EXAMPLE.TEST",
        &cx,
    );
    assert!(
        matches!(
            audit,
            CertAudit::Refused {
                code: "InternalError",
                ..
            }
        ),
        "{audit:?}"
    );
}

fn issuer() -> CertIssuer {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, "user CA");
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = p.self_signed(&key).unwrap();
    CertIssuer::from_pem(&ca.pem(), &key.serialize_pem(), 180).unwrap()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn post(body: &str, auth: Option<&str>) -> Request {
    let mut headers = vec![
        ("content-type".to_string(), CONTENT_TYPE.to_string()),
        ("soapaction".to_string(), format!("\"{SOAP_ACTION}\"")),
    ];
    if let Some(a) = auth {
        headers.push(("authorization".into(), a.into()));
    }
    Request {
        method: "POST".into(),
        path: PATH.into(),
        query: String::new(),
        headers,
        body: body.as_bytes().to_vec(),
    }
}

fn client_body(entity: &str) -> String {
    let req = commscraft_tlsdsk::Request::generate(entity).unwrap();
    commscraft_ocauthws::certificate_request(
        &format!("sip:{entity}"),
        "{161CCE75-E0C7-5F60-BDD1-054099725B0B}",
        &req.csr,
        "{0f8fad5b-d9cb-469f-a165-70867728950e}",
    )
    .unwrap()
}

#[test]
fn only_a_post_with_the_action_and_a_negotiate_token_goes_on() {
    let r = post("", None);
    assert!(is_service(&r));
    match begin(&r) {
        Step::Respond(resp) => {
            assert_eq!(resp.status, 401);
            assert_eq!(
                resp.headers,
                [("www-authenticate", "Negotiate".to_string())]
            );
        }
        Step::Authenticate(_) => panic!(),
    }
    // NTLM, Basic, a broken or oversized token: 401 again (no NTLM here, BSI profile).
    for a in [
        "NTLM TlRMTVNTUAABAAAA",
        "Basic YTpi",
        "Negotiate !!!",
        "Negotiate",
        "Negotiate ",
    ] {
        let r = post("", Some(a));
        assert!(
            matches!(begin(&r), Step::Respond(ref x) if x.status == 401),
            "{a}"
        );
    }
    let big = format!("Negotiate {}", "A".repeat(MAX_NEGOTIATE + 4));
    assert!(matches!(begin(&post("", Some(&big))), Step::Respond(ref x) if x.status == 401));
    // The token is handed to the adapter.
    let mut r = post("", Some("Negotiate YWJj"));
    assert_eq!(begin(&r), Step::Authenticate(b"abc".to_vec()));
    // Wrong method and action.
    r.headers.retain(|(n, _)| n != "soapaction");
    assert!(matches!(begin(&r), Step::Respond(ref x) if x.status == 400));
    let mut g = post("", Some("Negotiate YWJj"));
    g.method = "GET".into();
    assert!(matches!(begin(&g), Step::Respond(ref x) if x.status == 405));
    g.path = "/other".into();
    assert!(!is_service(&g));
}

#[test]
fn an_allowed_user_gets_a_certificate_and_it_is_audited() {
    let issuer = issuer();
    let cx = Context {
        issuer: &issuer,
        directory: &Dir,
        now: now(),
        serial: [0xab; 16],
    };
    let (resp, audit) = handle(
        &post(&client_body("alice@example.test"), None),
        "alice@EXAMPLE.TEST",
        &cx,
    );
    assert_eq!(resp.status, 200);
    let xml = String::from_utf8(resp.body).unwrap();
    commscraft_ocauthws::parse_certificate_answer(&xml, "sip:alice@example.test").unwrap();
    assert_eq!(
        audit,
        CertAudit::Issued {
            principal: "alice@EXAMPLE.TEST".into(),
            entity: "alice@example.test".into(),
            device: "{161CCE75-E0C7-5F60-BDD1-054099725B0B}".into(),
            serial: format!("2b{}", "ab".repeat(15)),
        }
    );
}

#[test]
fn another_users_entity_is_refused_and_audited() {
    let issuer = issuer();
    let cx = Context {
        issuer: &issuer,
        directory: &Dir,
        now: now(),
        serial: [1; 16],
    };
    // Mallory's ticket asks for Alice's certificate.
    let (resp, audit) = handle(
        &post(&client_body("alice@example.test"), None),
        "mallory@EXAMPLE.TEST",
        &cx,
    );
    assert_eq!(resp.status, 200);
    let xml = String::from_utf8(resp.body).unwrap();
    assert!(xml.contains("ResponseClass=\"Error\""));
    assert!(xml.contains("ResponseCode=\"InvalidSipUri\""));
    assert!(commscraft_ocauthws::parse_certificate_answer(&xml, "sip:alice@example.test").is_err());
    assert!(matches!(
        audit,
        CertAudit::Refused {
            code: "InvalidSipUri",
            ..
        }
    ));

    // Not UTF-8, not SOAP.
    let mut r = post("", None);
    r.body = vec![0xff, 0xfe];
    let (_, audit) = handle(&r, "alice@EXAMPLE.TEST", &cx);
    assert!(matches!(
        audit,
        CertAudit::Refused {
            code: "RequestMalformed",
            ..
        }
    ));
    let (_, audit) = handle(&post("<a/>", None), "alice@EXAMPLE.TEST", &cx);
    assert!(matches!(
        audit,
        CertAudit::Refused {
            code: "RequestMalformed",
            ..
        }
    ));
}
