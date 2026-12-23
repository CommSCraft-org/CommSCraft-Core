//! The selective forwarding unit of conference audio (sans-I/O): legs whose client took the
//! unit's terms (Cryptex and the RFC 6464 audio level) get the packets of the loudest few
//! others forwarded unchanged, each under its own SSRC ([RFC 7667] §3.7), instead of their
//! share of the mix; the mix they still get carries only the legs without the terms (a client
//! that does not forward, decoded by the MCU).
//!
//! The choice of speakers is our design (inference): per leg a running loudness from the audio
//! levels of its packets (`127 − level` with voice activity, 0 without; an average over about
//! ten packets), every frame the [`FORWARDED`] loudest heard legs of a conference are chosen,
//! a chosen leg keeps its place until another is louder by [`MARGIN`] (no flapping between
//! two equal voices). A muted leg is never forwarded.
//!
//! [RFC 7667]: https://www.rfc-editor.org/rfc/rfc7667

use std::collections::{BTreeMap, BTreeSet};

/// Speakers forwarded at once per conference (inference: three voices at a time cover turns
/// and interruptions; the client takes up to eight).
pub const FORWARDED: usize = 3;
/// How much louder (in the running loudness, 0–127) a leg must be to take a chosen leg's place.
pub const MARGIN: u32 = 6;
/// Below this running loudness a leg is not chosen (silence and background noise).
pub const QUIET: u32 = 2;

#[derive(Debug, Clone)]
struct Leg {
    conference: String,
    heard: bool,
    /// Running loudness ×16 (fixed point).
    loudness: u32,
}

/// The forwarding state of all conferences of a node.
#[derive(Debug, Default)]
pub struct Forwarder {
    legs: BTreeMap<u64, Leg>,
    chosen: BTreeSet<u64>,
}

impl Forwarder {
    /// A leg on the unit's terms joins.
    pub fn add(&mut self, leg: u64, conference: &str) {
        self.legs.insert(
            leg,
            Leg {
                conference: conference.to_string(),
                heard: true,
                loudness: 0,
            },
        );
    }

    pub fn remove(&mut self, leg: u64) {
        self.legs.remove(&leg);
        self.chosen.remove(&leg);
    }

    /// True for a leg on the unit's terms.
    pub fn contains(&self, leg: u64) -> bool {
        self.legs.contains_key(&leg)
    }

    /// Muted legs are not forwarded (media-ingress-filter, as for the mix).
    pub fn set_heard(&mut self, leg: u64, heard: bool) {
        if let Some(l) = self.legs.get_mut(&leg) {
            l.heard = heard;
            if !heard {
                l.loudness = 0;
                self.chosen.remove(&leg);
            }
        }
    }

    /// A packet of `leg` with its audio level (`None`: none in the packet, counts as
    /// silence). Returns the legs to forward it to: the conference's other legs on the terms,
    /// if `leg` is chosen.
    pub fn on_packet(&mut self, leg: u64, level: Option<(bool, u8)>) -> Vec<u64> {
        let Some(l) = self.legs.get_mut(&leg) else {
            return Vec::new();
        };
        let x = match level {
            Some((true, db)) => 127u32.saturating_sub(u32::from(db.min(127))),
            _ => 0,
        };
        // loudness ← 0.9·loudness + 0.1·x, in 1/16 units.
        l.loudness = (l.loudness * 9 + x * 16) / 10;
        if !self.chosen.contains(&leg) || !l.heard {
            return Vec::new();
        }
        let conference = l.conference.clone();
        self.legs
            .iter()
            .filter(|(&id, o)| id != leg && o.conference == conference)
            .map(|(&id, _)| id)
            .collect()
    }

    /// Once per frame: choose the loudest heard legs of every conference.
    pub fn tick(&mut self) {
        let mut by_conference: BTreeMap<&str, Vec<(u64, u32)>> = BTreeMap::new();
        for (&id, l) in &self.legs {
            if l.heard {
                by_conference
                    .entry(l.conference.as_str())
                    .or_default()
                    .push((id, l.loudness / 16));
            }
        }
        let mut chosen = BTreeSet::new();
        for (_, mut legs) in by_conference {
            // Chosen legs first among equals, then by loudness.
            legs.sort_by_key(|&(id, v)| std::cmp::Reverse((v, self.chosen.contains(&id))));
            let mut keep: Vec<(u64, u32)> = legs
                .iter()
                .copied()
                .filter(|&(id, v)| self.chosen.contains(&id) && v >= QUIET)
                .collect();
            for &(id, v) in &legs {
                if v < QUIET || keep.iter().any(|&(k, _)| k == id) {
                    continue;
                }
                if keep.len() < FORWARDED {
                    keep.push((id, v));
                } else if let Some(pos) = keep
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, &(_, kv))| kv)
                    .map(|(i, _)| i)
                {
                    // Outranks the quietest chosen one by the margin.
                    if keep.get(pos).is_some_and(|&(_, kv)| v >= kv + MARGIN) {
                        if let Some(slot) = keep.get_mut(pos) {
                            *slot = (id, v);
                        }
                    }
                }
            }
            chosen.extend(keep.into_iter().map(|(id, _)| id));
        }
        self.chosen = chosen;
    }

    /// The legs chosen now (for diagnostics and tests).
    pub fn chosen(&self) -> Vec<u64> {
        self.chosen.iter().copied().collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn speak(f: &mut Forwarder, leg: u64, db: u8, n: usize) -> Vec<u64> {
        let mut out = Vec::new();
        for _ in 0..n {
            out = f.on_packet(leg, Some((true, db)));
        }
        out
    }

    #[test]
    fn the_loudest_are_forwarded_to_the_others() {
        let mut f = Forwarder::default();
        for leg in 1..=5 {
            f.add(leg, "c");
        }
        f.add(9, "other");
        // Nobody speaks: nobody is chosen, nothing is forwarded.
        f.tick();
        assert!(f.chosen().is_empty());
        assert!(f.on_packet(1, None).is_empty());
        // Four speak, one louder than the rest.
        speak(&mut f, 1, 10, 30);
        speak(&mut f, 2, 30, 30);
        speak(&mut f, 3, 30, 30);
        speak(&mut f, 4, 40, 30);
        f.tick();
        assert_eq!(f.chosen(), vec![1, 2, 3]);
        // The first speaker's packet goes to the other legs of its conference only.
        assert_eq!(speak(&mut f, 1, 10, 1), vec![2, 3, 4, 5]);
        assert!(speak(&mut f, 4, 40, 1).is_empty(), "not chosen");
        // A muted leg is not forwarded and gives its place up.
        f.set_heard(1, false);
        assert!(speak(&mut f, 1, 10, 1).is_empty());
        f.tick();
        assert_eq!(f.chosen(), vec![2, 3, 4]);
    }

    #[test]
    fn a_chosen_speaker_keeps_its_place_within_the_margin() {
        let mut f = Forwarder::default();
        for leg in 1..=4 {
            f.add(leg, "c");
        }
        speak(&mut f, 1, 40, 40);
        speak(&mut f, 2, 40, 40);
        speak(&mut f, 3, 40, 40);
        f.tick();
        assert_eq!(f.chosen(), vec![1, 2, 3]);
        // Slightly louder: not enough to take a place.
        speak(&mut f, 4, 37, 40);
        f.tick();
        assert_eq!(f.chosen(), vec![1, 2, 3]);
        // Clearly louder: takes the quietest place; silence lets a chosen one drop out.
        speak(&mut f, 4, 20, 40);
        for _ in 0..60 {
            f.on_packet(3, Some((false, 127)));
        }
        f.tick();
        assert_eq!(f.chosen(), vec![1, 2, 4]);
        f.remove(4);
        f.tick();
        assert_eq!(f.chosen(), vec![1, 2]);
        assert!(!f.contains(4));
    }
}
