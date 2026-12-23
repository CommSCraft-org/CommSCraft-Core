//! The edge tunnel decoder on arbitrary bytes, fed in pieces: frames out or an error, never a
//! panic; every decoded frame encodes back to the same bytes.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let split = data.first().map_or(1, |b| usize::from(*b).max(1));
    let mut d = commscraft_core_edge::Decoder::new(4096);
    for chunk in data.chunks(split) {
        d.push(chunk);
        loop {
            match d.next_frame() {
                Ok(Some(f)) => {
                    let again = commscraft_core_edge::encode(&f);
                    let mut e = commscraft_core_edge::Decoder::new(4096);
                    e.push(&again);
                    assert_eq!(e.next_frame(), Ok(Some(f)));
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
    }
});
