//! Node-to-node frames from the network (SRV-SR-21): the decoder in random chunk sizes (first
//! byte), and whatever it accepts must encode back to the same message.
#![no_main]
use commscraft_core_cluster::proto::{decode, encode, Decoder};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&step, rest)) = data.split_first() else {
        return;
    };
    let step = usize::from(step).max(1);
    let mut d = Decoder::default();
    for chunk in rest.chunks(step) {
        if d.push(chunk).is_err() {
            return;
        }
        loop {
            match d.next_message() {
                Ok(Some(m)) => {
                    let f = encode(&m);
                    if decode(f.get(4..).unwrap_or_default()) != Ok(m) {
                        panic!("round trip");
                    }
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
    }
});
