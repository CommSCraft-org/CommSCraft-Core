#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;

fn tone(v: i16, n: usize) -> Vec<i16> {
    vec![v; n]
}

fn of(out: &[(u64, Vec<i16>)], leg: u64) -> &Vec<i16> {
    &out.iter().find(|(l, _)| *l == leg).unwrap().1
}

#[test]
fn everyone_hears_the_others_but_not_himself() {
    let mut m = Mixer::default();
    m.add(1, "c", 16_000);
    m.add(2, "c", 16_000);
    m.add(3, "c", 16_000);
    m.add(9, "other", 16_000);
    m.push(1, &tone(100, FRAME));
    m.push(2, &tone(20, FRAME));
    m.push(9, &tone(5000, FRAME));
    let out = m.mix();
    assert_eq!(of(&out, 1)[0], 20);
    assert_eq!(of(&out, 2)[0], 100);
    assert_eq!(of(&out, 3)[0], 120);
    // Conferences stay apart; a leg alone hears silence.
    assert_eq!(of(&out, 9)[0], 0);
    assert!(out.iter().all(|(_, f)| f.len() == FRAME));
    // Inputs are per frame.
    let out = m.mix();
    assert_eq!(of(&out, 3)[0], 0);
}

#[test]
fn rates_lengths_and_overflow_are_handled() {
    let mut m = Mixer::default();
    m.add(1, "c", 8_000);
    m.add(2, "c", 16_000);
    m.add(3, "c", 16_000);
    // 8 kHz in and out at half the length.
    m.push(1, &tone(1000, FRAME / 2));
    // A short frame is padded, a long one cut.
    m.push(2, &tone(i16::MAX, 10));
    m.push(3, &tone(i16::MAX, FRAME * 3));
    let out = m.mix();
    assert_eq!(of(&out, 1).len(), FRAME / 2);
    assert_eq!(of(&out, 2).len(), FRAME);
    assert_eq!(of(&out, 2)[0], 1000i16.saturating_add(i16::MAX));
    assert_eq!(of(&out, 2)[100], i16::MAX);
    // Clamped, never wrapped.
    assert_eq!(of(&out, 1)[0], i16::MAX);
    assert_eq!(of(&out, 3)[100], 1000);
}

#[test]
fn a_muted_leg_is_not_heard_but_still_hears() {
    let mut m = Mixer::default();
    m.add(1, "c", 16_000);
    m.add(2, "c", 16_000);
    m.set_heard(1, false);
    m.push(1, &tone(300, FRAME));
    m.push(2, &tone(40, FRAME));
    let out = m.mix();
    assert_eq!(of(&out, 2)[0], 0);
    assert_eq!(of(&out, 1)[0], 40);
    m.remove(2);
    assert_eq!(m.len(), 1);
}

#[test]
fn resampling_keeps_the_signal() {
    let ramp: Vec<i16> = (0..(FRAME / 2) as i16).map(|i| i * 10).collect();
    let up = to_mix_rate(&ramp, 8_000);
    assert_eq!(up.len(), FRAME);
    assert_eq!((up[0], up[1], up[2]), (0, 5, 10));
    let down = from_mix_rate(&up, 8_000);
    assert_eq!(down.len(), FRAME / 2);
    assert!(down
        .iter()
        .zip(ramp.iter())
        .all(|(a, b)| (a - b).abs() <= 5));
    assert_eq!(frame_at(8_000), FRAME / 2);
    assert_eq!(frame_at(16_000), FRAME);
}

/// Legs on the forwarding unit's terms hear only the legs without them in the mix (the others
/// come forwarded); the legs without them hear everyone.
#[test]
fn forwarded_legs_get_only_the_unforwarded_mix() {
    let mut m = Mixer::default();
    m.add(1, "c", 16_000);
    m.add(2, "c", 16_000);
    m.add(3, "c", 16_000);
    m.set_forwarded(1);
    m.set_forwarded(2);
    m.push(1, &tone(100, FRAME));
    m.push(2, &tone(20, FRAME));
    m.push(3, &tone(3, FRAME));
    let out = m.mix();
    assert_eq!(of(&out, 1)[0], 3, "only the unforwarded leg");
    assert_eq!(of(&out, 2)[0], 3);
    assert_eq!(of(&out, 3)[0], 120, "everyone but himself");
}

/// SRV-SR-55: an RFC 6464 audio level on the scale of `energy`: 0 dBov is a full-scale square
/// wave, 127 is nearly nothing, and speech at about −30 dBov counts as speaking.
#[test]
fn audio_levels_on_the_energy_scale() {
    let full = vec![i16::MAX; FRAME];
    assert_eq!(energy_of_level(0), energy(&full));
    assert!(energy_of_level(127) < 1);
    assert!(energy_of_level(30) >= crate::video::SPEECH);
    assert!(energy_of_level(50) < crate::video::SPEECH);
    // Louder is more; the quietest levels round to nothing.
    assert!((1..=60).all(|l| energy_of_level(l) < energy_of_level(l - 1)));
    assert!((61..=127).all(|l| energy_of_level(l) <= energy_of_level(l - 1)));
    assert_eq!(energy_of_level(200), energy_of_level(127));
}
