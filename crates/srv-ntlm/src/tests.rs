#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;
use commscraft_ntlm::messages::{authenticate, choose_flags, AuthenticateInput, Challenge};
use commscraft_sipae::Mic;

const NOW: u64 = 1_800_000_000;

fn mode() -> NtlmTestMode {
    let mut n = 0u8;
    NtlmTestMode::new(
        vec![TestUser {
            user: "ntlmtest".into(),
            password: Zeroizing::new("Correct-Horse-7".into()),
            principal: "ntlmtest@EXAMPLE.TEST".into(),
        }],
        Names {
            netbios_domain: "EXAMPLE".into(),
            dns_domain: "example.test".into(),
            netbios_computer: "CS01".into(),
            dns_computer: "cs01.example.test".into(),
        },
        Box::new(move |b: &mut [u8]| {
            for x in b {
                n = n.wrapping_add(37);
                *x = n;
            }
            true
        }),
    )
}

/// The client's AUTHENTICATE (CommSCraft's own NTLM code) for `raw`.
fn client(raw: &[u8], user: &str, password: &str, modern: bool) -> (Vec<u8>, [u8; 16]) {
    let ch = Challenge::parse(raw).unwrap();
    let flags = choose_flags(ch.flags).unwrap();
    let (msg, key) = authenticate(
        &ch,
        &AuthenticateInput {
            user,
            domain: "EXAMPLE",
            password,
            workstation: "WS",
            flags,
            version: [0; 8],
            client_challenge: [3; 8],
            random_session_key: [9; 16],
            now_filetime: 0,
            modern,
            negotiate: None,
            channel_bindings: None,
        },
    )
    .unwrap();
    (msg, *key.as_bytes())
}

#[test]
fn the_client_authenticates_and_both_sides_share_the_signing_keys() {
    let mut m = mode();
    for modern in [true, false] {
        let mut x = m.start(NOW).unwrap();
        let raw = x.challenge();
        let ch = Challenge::parse(&raw).unwrap();
        assert_eq!(ch.flags, OFFERED);
        assert!(ch.av(av::TIMESTAMP).is_some());
        let (msg, key) = client(&raw, "NTLMTest", "Correct-Horse-7", modern);
        let mut accepted = x.authenticate(&msg).unwrap();
        assert_eq!(accepted.principal, "ntlmtest@EXAMPLE.TEST");
        let mut c = NtlmMic::client(&key);
        let sig = c.get_mic(b"buffer").unwrap();
        assert!(accepted.mic.verify_mic(b"buffer", &sig));
        assert!(!accepted.mic.verify_mic(b"other", &sig));
        let back = accepted.mic.get_mic(b"buffer").unwrap();
        assert!(c.verify_mic(b"buffer", &back));
        // One AUTHENTICATE per exchange.
        assert!(x.authenticate(&msg).is_err());
    }
}

#[test]
fn wrong_passwords_users_and_replays_are_refused() {
    let mut m = mode();
    let mut x = m.start(NOW).unwrap();
    let (msg, _) = client(&x.challenge(), "ntlmtest", "wrong", true);
    assert!(x.authenticate(&msg).is_err());
    let mut x = m.start(NOW).unwrap();
    let (msg, _) = client(&x.challenge(), "nobody", "Correct-Horse-7", true);
    assert!(x.authenticate(&msg).is_err());
    // A response to one challenge does not fit another (other server challenge, timestamp).
    let x1 = m.start(NOW).unwrap();
    let (msg, _) = client(&x1.challenge(), "ntlmtest", "Correct-Horse-7", true);
    let mut x2 = m.start(NOW + 1).unwrap();
    assert!(x2.authenticate(&msg).is_err());
    let mut x3 = m.start(NOW).unwrap();
    assert!(x3.authenticate(&msg).is_err(), "other server challenge");
}

#[test]
fn tampered_and_hostile_messages_are_refused() {
    let mut m = mode();
    let mut x = m.start(NOW).unwrap();
    let raw = x.challenge();
    let (msg, _) = client(&raw, "ntlmtest", "Correct-Horse-7", true);
    // MIC changed.
    let mut t = msg.clone();
    t[80] ^= 1;
    assert!(x.authenticate(&t).is_err());
    // Weaker flags (no key exchange): the client code refuses to build it, so patch them.
    let mut x = m.start(NOW).unwrap();
    let (msg, _) = client(&x.challenge(), "ntlmtest", "Correct-Horse-7", true);
    let mut t = msg.clone();
    let f = u32::from_le_bytes([t[60], t[61], t[62], t[63]]) & !flags::KEY_EXCH;
    t[60..64].copy_from_slice(&f.to_le_bytes());
    assert!(x.authenticate(&t).is_err());
    // Truncated, oversized, wrong type, offsets outside the message.
    for bad in [
        msg[..40].to_vec(),
        vec![0u8; MAX_AUTHENTICATE + 1],
        [SIGNATURE.as_slice(), &2u32.to_le_bytes()].concat(),
        {
            let mut b = msg.clone();
            b[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
            b
        },
    ] {
        let mut x = m.start(NOW).unwrap();
        assert!(x.authenticate(&bad).is_err());
    }
}

#[test]
fn the_challenge_is_bounded_and_secrets_are_not_printed() {
    let u = TestUser {
        user: "a".into(),
        password: Zeroizing::new("secret-marker".into()),
        principal: "a@R".into(),
    };
    assert!(!format!("{u:?}").contains("secret-marker"));
    let mut m = mode();
    let raw = m.start(NOW).unwrap().challenge();
    assert!(raw.len() < 512);
    assert_eq!(&raw[..8], SIGNATURE);
}
