//! Access tokens, DPoP proofs and JWK sets on arbitrary input: an error or a result, never a
//! panic (SRV-SR-31).
#![no_main]
use commscraft_core_token as t;
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let jwks = t::Jwks::parse(data).unwrap_or_default();
    if let Ok(s) = std::str::from_utf8(data) {
        let mut p = t::Policy::new("https://idp.example.test", "commscraft");
        p.algs.push(t::Alg::Rs256);
        let _ = t::access_token(s, &jwks, &p, 1_800_000_000);
        let req = t::Request {
            method: "GET",
            uri: "https://edge.example.test/sip",
            now: 1_800_000_000,
            max_age: 60,
            max_ahead: 5,
        };
        let _ = t::proof(s, &req, Some("token"), &t::Alg::PROFILE);
        let _ = t::normalize_uri(s);
    }
});
