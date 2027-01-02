use super::*;
use rcgen::{BasicConstraints, IsCa, PKCS_ECDSA_P384_SHA384};
use std::sync::OnceLock;
use x509_parser::extensions::ParsedExtension;

const DEVICE: &str = "{161CCE75-E0C7-5F60-BDD1-054099725B0B}";
const NOW: u64 = 1_800_000_000;

pub(crate) fn test_ca() -> (String, String) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name
        .push(DnType::CommonName, "CommSCraft Core test user CA");
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let cert = p.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem())
}

/// One CSR (RSA 3072, made by the CommSCraft client's own code), shared by the tests.
fn client_csr() -> &'static Vec<u8> {
    static R: OnceLock<Vec<u8>> = OnceLock::new();
    R.get_or_init(|| {
        commscraft_tlsdsk::Request::generate("alice@example.com")
            .unwrap()
            .csr
    })
}

fn client_xml(csr: &[u8]) -> String {
    commscraft_ocauthws::certificate_request(
        "sip:alice@example.com",
        DEVICE,
        csr,
        "{0f8fad5b-d9cb-469f-a165-70867728950e}",
    )
    .unwrap()
}

#[test]
fn the_client_gets_a_certificate_it_can_use() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (ca_pem, key_pem) = test_ca();
    let issuer = CertIssuer::from_pem(&ca_pem, &key_pem, 180).unwrap();
    let creq = commscraft_tlsdsk::Request::generate("alice@example.com").unwrap();
    let req = parse_request(&client_xml(&creq.csr)).unwrap();
    assert_eq!(req.device_id, DEVICE);
    assert_eq!(req.entity, "alice@example.com");
    assert_eq!(req.csr, creq.csr);

    let der = issuer.issue(&req, now, [0xff; 16]).unwrap();
    let xml = response(&req, &der);
    let got = commscraft_ocauthws::parse_certificate_answer(&xml, "sip:alice@example.com").unwrap();
    assert_eq!(got, der);
    // The client accepts it as the certificate of its key.
    commscraft_tlsdsk::Identity::new(creq, der.clone()).unwrap();

    let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
    let cn: Vec<_> = cert.subject().iter_common_name().collect();
    assert_eq!(cn.len(), 1);
    assert_eq!(cn[0].as_str().unwrap(), "alice@example.com");
    assert!(!cert.is_ca());
    assert_eq!(cert.validity().not_before.timestamp(), (now - 300) as i64);
    assert_eq!(
        cert.validity().not_after.timestamp(),
        (now + 180 * 86_400) as i64
    );
    assert!(cert.raw_serial()[0] < 0x80, "positive serial");
    let mut eku_client = false;
    let mut ski = None;
    for ext in cert.extensions() {
        match ext.parsed_extension() {
            ParsedExtension::ExtendedKeyUsage(e) => {
                eku_client = e.client_auth && !e.server_auth && !e.any;
            }
            ParsedExtension::SubjectKeyIdentifier(k) => ski = Some(k.0.to_vec()),
            _ => {}
        }
    }
    assert!(eku_client);
    assert_eq!(ski.unwrap(), guid(DEVICE).unwrap().to_vec());
    // Signed by the CA.
    let ca_der: CertificateDer<'static> =
        rustls_pki_types::pem::PemObject::from_pem_slice(ca_pem.as_bytes()).unwrap();
    let (_, ca) = x509_parser::parse_x509_certificate(&ca_der).unwrap();
    cert.verify_signature(Some(ca.public_key())).unwrap();

    // SRV-SR-67: notBefore as asked, only within the back-dating.
    let der = issuer.issue_from(&req, now - 299, now, [0xff; 16]).unwrap();
    let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
    assert_eq!(cert.validity().not_before.timestamp(), (now - 299) as i64);
    for bad in [now + 1, now - SKEW - 1] {
        assert_eq!(
            issuer.issue_from(&req, bad, now, [0xff; 16]),
            Err(Code::InternalError)
        );
    }
}

#[test]
fn weak_or_foreign_keys_and_names_are_refused() {
    let (ca_pem, key_pem) = test_ca();
    let issuer = CertIssuer::from_pem(&ca_pem, &key_pem, 30).unwrap();
    let base = parse_request(&client_xml(client_csr())).unwrap();

    // RSA 2048 (BSI TR-02102-1 asks for 3000 bits).
    let weak = Request {
        csr: include_bytes!("../tests/fixtures/rsa2048-alice.csr.der").to_vec(),
        ..base.clone()
    };
    assert_eq!(
        issuer.issue(&weak, NOW, [1; 16]),
        Err(Code::InvalidPublicKey)
    );

    // Not RSA.
    let ec = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name
        .push(DnType::CommonName, "alice@example.com");
    let ec_csr = p.serialize_request(&ec).unwrap().der().to_vec();
    let ec_req = Request {
        csr: ec_csr,
        ..base.clone()
    };
    assert_eq!(
        issuer.issue(&ec_req, NOW, [1; 16]),
        Err(Code::InvalidPublicKey)
    );

    // The CSR names somebody else.
    let other = Request {
        entity: "mallory@example.com".into(),
        ..base.clone()
    };
    assert_eq!(issuer.issue(&other, NOW, [1; 16]), Err(Code::InvalidSipUri));

    // A broken signature.
    let mut bad = base.csr.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let bad = Request {
        csr: bad,
        ..base.clone()
    };
    assert_eq!(issuer.issue(&bad, NOW, [1; 16]), Err(Code::InvalidCsr));

    // Trailing bytes and garbage.
    let mut long = base.csr.clone();
    long.push(0);
    for csr in [long, vec![0x30, 0x03, 1, 2, 3], vec![]] {
        let r = Request {
            csr,
            ..base.clone()
        };
        assert_eq!(issuer.issue(&r, NOW, [1; 16]), Err(Code::InvalidCsr));
    }
}

#[test]
fn hostile_requests_are_refused() {
    let csr = client_csr();
    let good = client_xml(csr);
    let code = |x: &str| parse_request(x).unwrap_err().code;

    assert_eq!(code("<x"), Code::RequestMalformed);
    assert_eq!(code("<a/>"), Code::RequestMalformed);
    assert_eq!(
        code(&good.replace("OCS/AuthWebServices/", "OCS/Other/")),
        Code::RequestMalformed
    );
    assert_eq!(code(&good.replace(DEVICE, "{1234}")), Code::InvalidDeviceId);
    let r = parse_request(&good.replace("alice@example.com", "alice@example")).unwrap_err();
    assert_eq!(r.code, Code::InvalidSipUri);
    assert_eq!(r.device_id, DEVICE);
    assert_eq!(
        code(&good.replace("alice@example.com", "<b>@x.y")),
        Code::RequestMalformed
    );
    assert_eq!(
        code(&good.replace("#PKCS10", "#Other")),
        Code::RequestMalformed
    );
    assert_eq!(
        code(&good.replace("200512/Issue", "200512/Renew")),
        Code::RequestMalformed
    );
    assert_eq!(
        code(&good.replace("#X509v3", "#X509")),
        Code::RequestMalformed
    );
    let b64 = base64::encode(csr);
    assert_eq!(code(&good.replace(&b64, "!!!")), Code::InvalidCsr);
    let huge = "A".repeat(MAX_CSR * 2);
    assert_eq!(code(&good.replace(&b64, &huge)), Code::InvalidCsr);
    // Over the body limit.
    assert_eq!(
        code(&format!("{good}{}", " ".repeat(MAX_REQUEST))),
        Code::RequestMalformed
    );
    // External entities are never resolved.
    let xxe = format!(
        "<!DOCTYPE s [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>{}",
        good.replace("alice@example.com", "&x;")
    );
    assert!(parse_request(&xxe).is_err());

    // Armour and line breaks in the token are taken (example §4.1.2).
    let armoured = format!(
        "-----BEGIN NEW CERTIFICATE REQUEST-----\n{}\n{}\n-----END NEW CERTIFICATE REQUEST-----",
        &b64[..40],
        &b64[40..]
    );
    assert_eq!(
        parse_request(&good.replace(&b64, &armoured)).unwrap().csr,
        *csr
    );
    // An entity with sip: and upper case is normalised.
    let r = parse_request(&good.replace("alice@example.com", "sip:Alice@Example.COM")).unwrap();
    assert_eq!(r.entity, "alice@example.com");
}

#[test]
fn errors_are_reported_in_the_response() {
    let r = Refusal {
        code: Code::AccountDisabled,
        device_id: DEVICE.into(),
        entity: "a\"<b>@x.y".into(),
    };
    let xml = error_response(&r);
    assert!(xml.contains("ResponseCode=\"AccountDisabled\""));
    assert!(!xml.contains("<b>"));
    match commscraft_ocauthws::parse_certificate_answer(&xml, "sip:alice@example.com") {
        Err(commscraft_ocauthws::Error::Refused(_)) => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_issuer_configuration_is_checked() {
    let (ca_pem, key_pem) = test_ca();
    let (_, other_key) = test_ca();
    assert!(CertIssuer::from_pem(&ca_pem, &other_key, 180).is_err());
    assert!(CertIssuer::from_pem(&ca_pem, &key_pem, 0).is_err());
    assert!(CertIssuer::from_pem(&ca_pem, &key_pem, 366).is_err());
    assert!(CertIssuer::from_pem("", &key_pem, 180).is_err());
    // An end-entity certificate is no CA.
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let leaf = CertificateParams::new(vec!["x.example".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    assert!(CertIssuer::from_pem(&leaf.pem(), &key.serialize_pem(), 180).is_err());
    assert!(format!(
        "{:?}",
        CertIssuer::from_pem(&ca_pem, &key_pem, 180).unwrap()
    )
    .contains("redacted"));
}
