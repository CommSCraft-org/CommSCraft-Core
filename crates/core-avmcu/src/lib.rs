//! The audio mixer of the A/V MCU (sans-I/O): every 20 ms each leg of a conference hands in
//! what it received (decoded PCM at its codec's rate) and gets back the sum of all other legs
//! at its own rate ("mix minus": nobody hears himself).
//!
//! A mixer "combines the media in a type-specific manner, and redistributes the result to
//! each participant" ([MS-CONFAV] 20250520 §1.1, p. 8); the protocol fixes only a medium's
//! type, label and status, the rest is "implementation-specific" (§3.2.5.1.1, p. 35) – so
//! the mixing is our design (documented / inference). Rates: 16 kHz (G.722, RFC 3551
//! §4.5.2) and 8 kHz (G.711) – the mix runs at 16 kHz; 8 kHz legs are taken up by linear
//! interpolation and given back as the mean of each sample pair (a 2-tap low-pass, enough
//! for telephone band speech; inference).
//!
//! Security by design: frames have a fixed length (a shorter one is padded with silence, a
//! longer one cut), sums run in 32 bits and are clamped, the number of legs per conference is
//! bounded by the caller's admission (`core-conf`).

use std::collections::BTreeMap;

pub mod sfu;
pub mod video;

/// Mean square energy of a frame (for the dominant speaker, `video`).
pub fn energy(pcm: &[i16]) -> u64 {
    if pcm.is_empty() {
        return 0;
    }
    let sum: u64 = pcm
        .iter()
        .map(|&x| u64::from(x.unsigned_abs()).pow(2))
        .fold(0u64, u64::saturating_add);
    sum / pcm.len() as u64
}

/// The mean square energy of an RFC 6464 audio level, −`dbov` dBov ([RFC 6464] §3, 0 the
/// loudest, 127 silence), on the scale of [`energy`]: full scale squared, 10^(−dbov/10). An
/// end-to-end leg's audio is ciphertext, so its level is all the video switch can hear
/// (SRV-SR-55).
///
/// [RFC 6464]: https://www.rfc-editor.org/rfc/rfc6464
pub fn energy_of_level(dbov: u8) -> u64 {
    let full = f64::from(i16::MAX).powi(2);
    let e = full * 10f64.powf(-f64::from(dbov.min(127)) / 10.0);
    // In range: at most full scale squared, never negative.
    e as u64
}

/// The mixing rate and frame.
pub const RATE: u32 = 16_000;
pub const FRAME_MS: u32 = 20;
pub const FRAME: usize = (RATE / 1000 * FRAME_MS) as usize;

/// Frame length at `rate` (8 or 16 kHz; anything else counts as 16 kHz).
pub fn frame_at(rate: u32) -> usize {
    if rate == 8_000 {
        FRAME / 2
    } else {
        FRAME
    }
}

/// One frame at `rate` as a 16 kHz frame.
pub fn to_mix_rate(pcm: &[i16], rate: u32) -> Vec<i16> {
    let mut out = vec![0i16; FRAME];
    if rate == 8_000 {
        let n = FRAME / 2;
        for i in 0..n {
            let a = i32::from(pcm.get(i).copied().unwrap_or(0));
            let b = i32::from(
                pcm.get(i + 1)
                    .copied()
                    .unwrap_or(pcm.get(i).copied().unwrap_or(0)),
            );
            if let Some(s) = out.get_mut(2 * i) {
                *s = a as i16;
            }
            if let Some(s) = out.get_mut(2 * i + 1) {
                *s = ((a + b) / 2) as i16;
            }
        }
    } else {
        for (o, s) in out.iter_mut().zip(pcm.iter()) {
            *o = *s;
        }
    }
    out
}

/// A 16 kHz frame at `rate`.
pub fn from_mix_rate(pcm: &[i16], rate: u32) -> Vec<i16> {
    if rate == 8_000 {
        pcm.chunks(2)
            .take(FRAME / 2)
            .map(|c| {
                let sum: i32 = c.iter().map(|&s| i32::from(s)).sum();
                (sum / 2) as i16
            })
            .collect()
    } else {
        pcm.iter().take(FRAME).copied().collect()
    }
}

#[derive(Debug, Clone)]
struct Leg {
    conference: String,
    rate: u32,
    /// The leg's audio of this frame at 16 kHz (`None`: nothing yet or muted).
    input: Option<Vec<i16>>,
    /// Its audio goes into the mix (media-ingress-filter "unblock").
    heard: bool,
    /// On the forwarding unit's terms (`sfu`): it gets the others on its terms forwarded, so
    /// its mix holds only the legs without them; its own audio stays in the others' mix.
    forwarded: bool,
}

/// The mixers of all conferences of a node.
#[derive(Debug, Default)]
pub struct Mixer {
    legs: BTreeMap<u64, Leg>,
}

impl Mixer {
    pub fn add(&mut self, leg: u64, conference: &str, rate: u32) {
        self.legs.insert(
            leg,
            Leg {
                conference: conference.to_string(),
                rate,
                input: None,
                heard: true,
                forwarded: false,
            },
        );
    }

    pub fn remove(&mut self, leg: u64) {
        self.legs.remove(&leg);
    }

    pub fn len(&self) -> usize {
        self.legs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.legs.is_empty()
    }

    /// Whether the leg's audio goes into the mix.
    pub fn set_heard(&mut self, leg: u64, heard: bool) {
        if let Some(l) = self.legs.get_mut(&leg) {
            l.heard = heard;
        }
    }

    /// The leg is on the forwarding unit's terms (see [`sfu`]).
    pub fn set_forwarded(&mut self, leg: u64) {
        if let Some(l) = self.legs.get_mut(&leg) {
            l.forwarded = true;
        }
    }

    /// The leg's received audio of this frame (at its rate).
    pub fn push(&mut self, leg: u64, pcm: &[i16]) {
        if let Some(l) = self.legs.get_mut(&leg) {
            l.input = Some(to_mix_rate(pcm, l.rate));
        }
    }

    /// The frame for every leg: the others of its conference, at its rate. Clears the inputs.
    pub fn mix(&mut self) -> Vec<(u64, Vec<i16>)> {
        // Sum per conference (all, and only the legs not forwarded), then minus one's own
        // contribution.
        let mut sums: BTreeMap<&str, Vec<i32>> = BTreeMap::new();
        let mut unforwarded: BTreeMap<&str, Vec<i32>> = BTreeMap::new();
        for l in self.legs.values() {
            let s = sums
                .entry(l.conference.as_str())
                .or_insert_with(|| vec![0i32; FRAME]);
            let u = unforwarded
                .entry(l.conference.as_str())
                .or_insert_with(|| vec![0i32; FRAME]);
            if let (true, Some(input)) = (l.heard, &l.input) {
                for (a, &x) in s.iter_mut().zip(input.iter()) {
                    *a = a.saturating_add(i32::from(x));
                }
                if !l.forwarded {
                    for (a, &x) in u.iter_mut().zip(input.iter()) {
                        *a = a.saturating_add(i32::from(x));
                    }
                }
            }
        }
        let mut out = Vec::with_capacity(self.legs.len());
        for (&id, l) in &self.legs {
            let table = if l.forwarded { &unforwarded } else { &sums };
            let Some(sum) = table.get(l.conference.as_str()) else {
                continue;
            };
            // A forwarded leg is not in its own (unforwarded) sum.
            let own = l.input.as_ref().filter(|_| l.heard && !l.forwarded);
            let frame: Vec<i16> = sum
                .iter()
                .enumerate()
                .map(|(i, &s)| {
                    let mine = own.and_then(|o| o.get(i)).map_or(0, |&x| i32::from(x));
                    s.saturating_sub(mine)
                        .clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
                })
                .collect();
            out.push((id, from_mix_rate(&frame, l.rate)));
        }
        for l in self.legs.values_mut() {
            l.input = None;
        }
        out
    }
}

#[cfg(test)]
mod tests;
