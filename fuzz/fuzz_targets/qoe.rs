//! Quality report reception with hostile input (SRV-SR-58): any body under either content
//! type gets an answer of the specification's table, never a panic; an accepted report never
//! names another sender and keeps a bounded number of streams.
#![no_main]
use commscraft_core_qoe::{receive, Received, Totals, MAX_STREAMS, RATING_TYPE, REPORT_TYPE};
use libfuzzer_sys::fuzz_target;

const A: &str = "sip:alice@example.test";

fuzz_target!(|data: &[u8]| {
    let (head, body) = data.split_at(data.len().min(1));
    let ct = if head.first().is_some_and(|b| b & 1 == 1) {
        RATING_TYPE
    } else {
        REPORT_TYPE
    };
    let mut totals = Totals::default();
    match receive(Some(ct), body, A) {
        Ok(r) => {
            if let Received::Report(s) = &r {
                assert!(s.len() <= MAX_STREAMS);
            }
            if let Received::Rating(n) = &r {
                assert!((1..=5).contains(n));
            }
            totals.add(&r);
        }
        Err(code) => assert!(matches!(code, 400 | 401 | 413 | 415 | 606)),
    }
});
