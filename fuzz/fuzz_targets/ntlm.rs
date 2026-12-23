//! NTLM AUTHENTICATE_MESSAGE from the network (test mode).
#![no_main]
use commscraft_core_auth::NtlmAcceptor;
use commscraft_core_ntlm::{Names, NtlmTestMode, TestUser};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut m = NtlmTestMode::new(
        vec![TestUser {
            user: "ntlmtest".into(),
            password: zeroize::Zeroizing::new("p".into()),
            principal: "a@R".into(),
        }],
        Names {
            netbios_domain: "EXAMPLE".into(),
            dns_domain: "example.test".into(),
            netbios_computer: "CS01".into(),
            dns_computer: "cs01.example.test".into(),
        },
        Box::new(|b: &mut [u8]| {
            b.fill(7);
            true
        }),
    );
    if let Ok(mut x) = m.start(1_800_000_000) {
        let _ = x.authenticate(data);
        let _ = x.authenticate(data);
    }
});
