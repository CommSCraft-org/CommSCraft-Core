//! Autodiscover requests: method, path, query and headers from the network (lines of the input:
//! method, path, query, then `name: value` headers); also the Join Manager of meeting links.
#![no_main]
use commscraft_core_web::autodiscover::{handle, AccessLocation, Config, SipAccess};
use commscraft_core_web::Request;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut lines = text.split('\n');
    let req = Request {
        method: lines.next().unwrap_or("").into(),
        path: lines.next().unwrap_or("").into(),
        query: lines.next().unwrap_or("").into(),
        headers: lines
            .take(32)
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().into()))
            .collect(),
        body: Vec::new(),
    };
    let cfg = Config {
        domains: vec!["example.test".into()],
        web_host: "cs01.example.test".into(),
        web_port: 443,
        access_location: AccessLocation::Internal,
        internal: Some(SipAccess {
            fqdn: "cs01.example.test".into(),
            port: 5061,
        }),
        external: None,
    };
    let _ = handle(&req, &cfg);
    let _ = commscraft_core_web::certprov::begin(&req);
    // The Join Manager: answers stay well-formed; nothing outside our domain is ever named.
    let meet = commscraft_core_web::meet::Config {
        base: "https://cs01.example.test:443".into(),
        domains: vec!["example.test".into()],
    };
    let r = commscraft_core_web::meet::handle(&req, &meet);
    if r.content_type.starts_with("application/") {
        let body = String::from_utf8_lossy(&r.body);
        if let Ok(focus) = commscraft_conf::parse_meeting(&body) {
            assert!(focus.to_ascii_lowercase().contains("@example.test;gruu;opaque=app:conf:focus:id:"));
        }
    }
});
