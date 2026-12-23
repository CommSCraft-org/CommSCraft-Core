//! GetAndPublishCert from the network: the SOAP request parser, and the CSR checks with a
//! fixed CA (the first byte selects which).
#![no_main]
use commscraft_core_certprov::{parse_request, CertIssuer, Request};
use std::sync::OnceLock;

static ISSUER: OnceLock<Option<CertIssuer>> = OnceLock::new();

fn issuer() -> Option<CertIssuer> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).ok()?;
    let mut p = rcgen::CertificateParams::default();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    let ca = p.self_signed(&key).ok()?;
    CertIssuer::from_pem(&ca.pem(), &key.serialize_pem(), 30).ok()
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode & 1 == 0 {
        if let Ok(text) = std::str::from_utf8(rest) {
            let _ = parse_request(text);
        }
        return;
    }
    if let Some(i) = ISSUER.get_or_init(issuer).as_ref() {
        let req = Request {
            device_id: "{161CCE75-E0C7-5F60-BDD1-054099725B0B}".into(),
            entity: "alice@example.test".into(),
            csr: rest.to_vec(),
        };
        let _ = i.issue(&req, 1_800_000_000, [1; 16]);
    }
});
