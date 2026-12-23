//! The audit-chain verifier and state reader on arbitrary log text.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = commscraft_core_audit::verify(text.lines());
        let _ = commscraft_core_audit::parse_state(text);
    }
});
