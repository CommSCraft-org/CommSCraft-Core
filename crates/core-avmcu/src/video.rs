//! Video of the A/V MCU in the mode "dominant-speaker-switched" ([MS-CONFAV] 20250520
//! §2.2.1.1.2, pp. 15–16): the MCU picks the video source by the audio it receives and forwards
//! that source's video to every other leg of the conference, unchanged (no transcoding). A leg
//! whose own source is shown sees the source shown before (design: nobody watches themselves).
//!
//! A receiver that names a source in its video source request ([MS-RTP] §2.2.12.2; the MSI
//! from the roster) sees that source instead; "any source" returns it to the dominant
//! speaker, "no source" stops its video ([MS-CONFAV] §2.2.1.1.2, p. 16: with source requests
//! the MCU SHOULD NOT choose for the client).
//!
//! Sans-I/O: the adapter reports audio levels per frame, video access units, source and key
//! frame requests; this decides who sees whom and when a source must send a key frame.

use std::collections::BTreeMap;

/// Mean square energy of a 16-bit frame from which a leg counts as speaking (design: about
/// −36 dBFS).
pub const SPEECH: u64 = 300 * 300;
/// Frames a new speaker must stay the loudest before the video switches (design: 1 s at 20 ms,
/// so a cough does not switch).
pub const HOLD: u32 = 50;
/// Further sources a receiver of the forwarding unit may subscribe to besides its main video
/// (design: the gallery of the client shows four tiles at once).
pub const MAX_EXTRA: usize = 3;
/// A sender counts as sending its small simulcast stream (priority ID 1) while one of its
/// access units arrived within this time (design: a dropped stream falls back within a second).
pub const LAYER_FRESH_MS: u64 = 1000;
/// A slot that has not yet taken a stream.
const NO_LAYER: u8 = u8::MAX;

/// What a receiver asked for (its last video source request).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Want {
    /// The dominant speaker (no request yet, or "any source").
    Any,
    /// Nothing ("no source").
    Nothing,
    /// This leg's video.
    Leg(u64),
}

#[derive(Debug)]
struct VLeg {
    want: Want,
    conference: String,
    /// It sends video (a camera; receive-only legs are never a source).
    sends: bool,
    /// The source it sees.
    source: Option<u64>,
    /// It got a key frame of its current source (until then nothing is forwarded: a decoder
    /// cannot start in the middle of a picture sequence).
    synced: bool,
    /// Smoothed audio energy.
    level: u64,
    /// Forwarding unit receivers: further sources besides the main video, each in its own slot
    /// (1 … [`MAX_EXTRA`]) with its own key frame state: `(source, synced)`.
    extra: [Option<(u64, bool)>; MAX_EXTRA],
    /// The simulcast stream each further slot takes (0 or 1; [`NO_LAYER`] before the first).
    extra_prid: [u8; MAX_EXTRA],
    /// As a sender: when its small stream (priority ID 1) last arrived.
    small_at: Option<u64>,
}

#[derive(Debug, Default)]
struct Conf {
    /// The dominant speaker (a sending leg) and the one before.
    current: Option<u64>,
    previous: Option<u64>,
    /// A candidate that is louder than the current one, and for how many frames.
    candidate: Option<(u64, u32)>,
}

/// What the adapter must do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Ask this source for a key frame (a receiver switched to it, or lost a picture).
    KeyFrame(u64),
}

/// The video switch of all conferences of a node.
#[derive(Debug, Default)]
pub struct VideoSwitch {
    legs: BTreeMap<u64, VLeg>,
    confs: BTreeMap<String, Conf>,
}

impl VideoSwitch {
    /// A leg with video; `sends`: it offered to send (sendrecv or sendonly).
    pub fn add(&mut self, leg: u64, conference: &str, sends: bool) -> Vec<Action> {
        self.legs.insert(
            leg,
            VLeg {
                want: Want::Any,
                conference: conference.to_string(),
                sends,
                source: None,
                synced: false,
                level: 0,
                extra: [None; MAX_EXTRA],
                extra_prid: [NO_LAYER; MAX_EXTRA],
                small_at: None,
            },
        );
        let c = self.confs.entry(conference.to_string()).or_default();
        // The first sender is shown until someone speaks.
        if sends && c.current.is_none() {
            c.current = Some(leg);
        }
        self.assign(conference)
    }

    pub fn remove(&mut self, leg: u64) -> Vec<Action> {
        let Some(l) = self.legs.remove(&leg) else {
            return Vec::new();
        };
        let conference = l.conference;
        let empty = !self.legs.values().any(|o| o.conference == conference);
        if empty {
            self.confs.remove(&conference);
            return Vec::new();
        }
        // Nobody keeps a gone source in a further slot.
        for o in self.legs.values_mut() {
            for x in o.extra.iter_mut() {
                if x.is_some_and(|(s, _)| s == leg) {
                    *x = None;
                }
            }
        }
        if let Some(c) = self.confs.get_mut(&conference) {
            if c.previous == Some(leg) {
                c.previous = None;
            }
            if c.candidate.is_some_and(|(x, _)| x == leg) {
                c.candidate = None;
            }
            if c.current == Some(leg) {
                c.current = c.previous.take();
            }
        }
        let fallback = self
            .legs
            .iter()
            .find(|(_, o)| o.conference == conference && o.sends)
            .map(|(&id, _)| id);
        if let Some(c) = self.confs.get_mut(&conference) {
            if c.current.is_none() {
                c.current = fallback;
            }
        }
        self.assign(&conference)
    }

    pub fn has(&self, leg: u64) -> bool {
        self.legs.contains_key(&leg)
    }

    /// The leg's audio of this frame (mean square energy; 0 when muted).
    pub fn audio(&mut self, leg: u64, energy: u64) {
        if let Some(l) = self.legs.get_mut(&leg) {
            // Exponential smoothing over about 8 frames.
            l.level = l.level - l.level / 8 + energy / 8;
        }
    }

    /// Once per frame: switch to a new dominant speaker after `HOLD` frames.
    pub fn tick(&mut self) -> Vec<Action> {
        let names: Vec<String> = self.confs.keys().cloned().collect();
        let mut out = Vec::new();
        for name in names {
            let loudest = self
                .legs
                .iter()
                .filter(|(_, l)| l.conference == name && l.sends && l.level >= SPEECH)
                .max_by_key(|(_, l)| l.level)
                .map(|(&id, l)| (id, l.level));
            let current_level = self
                .confs
                .get(&name)
                .and_then(|c| c.current)
                .and_then(|id| self.legs.get(&id))
                .map_or(0, |l| l.level);
            let Some(c) = self.confs.get_mut(&name) else {
                continue;
            };
            let switch = match loudest {
                Some((id, level)) if Some(id) != c.current && level > current_level => {
                    let n = match c.candidate {
                        Some((x, n)) if x == id => n.saturating_add(1),
                        _ => 1,
                    };
                    c.candidate = Some((id, n));
                    (n >= HOLD).then_some(id)
                }
                _ => {
                    c.candidate = None;
                    None
                }
            };
            if let Some(id) = switch {
                c.previous = c.current;
                c.current = Some(id);
                c.candidate = None;
                out.extend(self.assign(&name));
            }
        }
        out
    }

    /// Gives every leg of the conference its source; key frame requests for changed ones.
    fn assign(&mut self, conference: &str) -> Vec<Action> {
        let (current, previous) = self
            .confs
            .get(conference)
            .map_or((None, None), |c| (c.current, c.previous));
        let other_sender = |me: u64, legs: &BTreeMap<u64, VLeg>| {
            legs.iter()
                .find(|(&id, l)| id != me && l.conference == conference && l.sends)
                .map(|(&id, _)| id)
        };
        let ids: Vec<u64> = self
            .legs
            .iter()
            .filter(|(_, l)| l.conference == conference)
            .map(|(&id, _)| id)
            .collect();
        let mut out = Vec::new();
        for id in ids {
            let asked = self.legs.get(&id).map_or(Want::Any, |l| l.want);
            let named = match asked {
                Want::Leg(s) => self
                    .legs
                    .get(&s)
                    .filter(|l| s != id && l.sends && l.conference == conference)
                    .map(|_| s),
                _ => None,
            };
            let dominant = match current {
                Some(c) if c != id => Some(c),
                _ => previous
                    .filter(|&p| p != id && self.legs.contains_key(&p))
                    .or_else(|| other_sender(id, &self.legs)),
            };
            let want = match asked {
                Want::Nothing => None,
                // A named source that is gone or not sending: the dominant speaker meanwhile.
                Want::Leg(_) => named.or(dominant),
                Want::Any => dominant,
            };
            let Some(l) = self.legs.get_mut(&id) else {
                continue;
            };
            if l.source != want {
                l.source = want;
                l.synced = false;
                // The main video never comes twice: a further slot with it is given up.
                for x in l.extra.iter_mut() {
                    if x.is_some_and(|(s, _)| Some(s) == want) {
                        *x = None;
                    }
                }
                if let Some(s) = want {
                    if !out.contains(&Action::KeyFrame(s)) {
                        out.push(Action::KeyFrame(s));
                    }
                }
            }
        }
        out
    }

    /// An access unit from `from`: the legs to forward it to. A receiver that switched gets
    /// pictures from the first key frame (`idr`) on.
    pub fn forward(&mut self, from: u64, idr: bool) -> Vec<u64> {
        let mut to = Vec::new();
        for (&id, l) in self.legs.iter_mut() {
            if id == from || l.source != Some(from) {
                continue;
            }
            if !l.synced && idr {
                l.synced = true;
            }
            if l.synced {
                to.push(id);
            }
        }
        to
    }

    /// A forwarding unit receiver names the source of one of its further slots (1 …
    /// [`MAX_EXTRA`]; `None` frees it): only a sending leg of its own conference other than
    /// itself, its main source and its other slots. A new source is asked for a key frame; the
    /// same source again changes nothing.
    pub fn set_slot(&mut self, receiver: u64, slot: u8, source: Option<u64>) -> Vec<Action> {
        let Some(i) = usize::from(slot).checked_sub(1).filter(|&i| i < MAX_EXTRA) else {
            return Vec::new();
        };
        let Some(me) = self.legs.get(&receiver) else {
            return Vec::new();
        };
        let valid = source.filter(|&s| {
            s != receiver
                && me.source != Some(s)
                && !me
                    .extra
                    .iter()
                    .enumerate()
                    .any(|(k, x)| k != i && x.is_some_and(|(o, _)| o == s))
                && self
                    .legs
                    .get(&s)
                    .is_some_and(|l| l.sends && l.conference == me.conference)
        });
        let Some(l) = self.legs.get_mut(&receiver) else {
            return Vec::new();
        };
        let Some(x) = l.extra.get_mut(i) else {
            return Vec::new();
        };
        match valid {
            Some(s) if x.is_some_and(|(o, _)| o == s) => Vec::new(),
            Some(s) => {
                *x = Some((s, false));
                if let Some(p) = l.extra_prid.get_mut(i) {
                    *p = NO_LAYER;
                }
                vec![Action::KeyFrame(s)]
            }
            None => {
                *x = None;
                Vec::new()
            }
        }
    }

    /// An access unit from `from` for the forwarding unit: `(receiver, slot)` pairs, slot 0
    /// the main video and 1 … the further sources. Each slot starts at a key frame (`idr`).
    pub fn forward_slots(&mut self, from: u64, idr: bool) -> Vec<(u64, u8)> {
        let mut to: Vec<(u64, u8)> = self
            .forward(from, idr)
            .into_iter()
            .map(|id| (id, 0))
            .collect();
        for (&id, l) in self.legs.iter_mut() {
            if id == from {
                continue;
            }
            for (i, x) in l.extra.iter_mut().enumerate() {
                let Some((s, synced)) = x.as_mut() else {
                    continue;
                };
                if *s != from {
                    continue;
                }
                if !*synced && idr {
                    *synced = true;
                }
                if *synced {
                    to.push((id, (i + 1) as u8));
                }
            }
        }
        to
    }

    /// An access unit of `from`'s simulcast stream `prid` (0: the large one, 1: the small one)
    /// for the forwarding unit: `(receiver, slot)` pairs and key frame requests. The main video
    /// (slot 0) takes stream 0; the further slots take stream 1 while it is fresh
    /// ([`LAYER_FRESH_MS`]), else stream 0, so a sender without simulcast is forwarded as
    /// before. A slot that changes stream starts again at the new stream's key frame, asked
    /// for at once. Further priority IDs are not forwarded.
    pub fn forward_layer(
        &mut self,
        from: u64,
        prid: u8,
        idr: bool,
        now: u64,
    ) -> (Vec<(u64, u8)>, Vec<Action>) {
        if prid > 1 {
            return (Vec::new(), Vec::new());
        }
        let small_fresh = {
            let Some(src) = self.legs.get_mut(&from) else {
                return (Vec::new(), Vec::new());
            };
            if prid == 1 {
                src.small_at = Some(now);
            }
            src.small_at
                .is_some_and(|t| now.saturating_sub(t) < LAYER_FRESH_MS)
        };
        let mut to: Vec<(u64, u8)> = if prid == 0 {
            self.forward(from, idr)
                .into_iter()
                .map(|id| (id, 0))
                .collect()
        } else {
            Vec::new()
        };
        let mut actions = Vec::new();
        let take = u8::from(small_fresh);
        for (&id, l) in self.legs.iter_mut() {
            if id == from {
                continue;
            }
            for (i, (x, p)) in l.extra.iter_mut().zip(l.extra_prid.iter_mut()).enumerate() {
                let Some((s, synced)) = x.as_mut() else {
                    continue;
                };
                if *s != from {
                    continue;
                }
                if *p != take {
                    // A stream change of a running slot needs the new stream's key frame,
                    // unless this unit is one; a new slot asked for one already (set_slot).
                    let at_key = prid == take && idr;
                    if *p != NO_LAYER && !at_key && !actions.contains(&Action::KeyFrame(from)) {
                        actions.push(Action::KeyFrame(from));
                    }
                    *p = take;
                    *synced = false;
                }
                if *p != prid {
                    continue;
                }
                if !*synced && idr {
                    *synced = true;
                }
                if *synced {
                    to.push((id, (i + 1) as u8));
                }
            }
        }
        (to, actions)
    }

    /// The source in a receiver's slot (0: the main video), for its key frame requests.
    pub fn source_in(&self, receiver: u64, slot: u8) -> Option<u64> {
        let l = self.legs.get(&receiver)?;
        match slot {
            0 => l.source,
            n => l
                .extra
                .get(usize::from(n) - 1)
                .and_then(|x| x.map(|(s, _)| s)),
        }
    }

    /// A receiver's video source request: who it wants to see.
    pub fn request(&mut self, receiver: u64, want: Want) -> Vec<Action> {
        let Some(l) = self.legs.get_mut(&receiver) else {
            return Vec::new();
        };
        l.want = want;
        let conference = l.conference.clone();
        self.assign(&conference)
    }

    /// A receiver lost a picture (PLI, VSR key frame flag): the source to ask for a key frame.
    pub fn key_frame_for(&self, receiver: u64) -> Option<u64> {
        self.legs.get(&receiver).and_then(|l| l.source)
    }

    /// The source a leg sees (for tests and the roster).
    pub fn source_of(&self, leg: u64) -> Option<u64> {
        self.legs.get(&leg).and_then(|l| l.source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn speak(s: &mut VideoSwitch, leg: u64, frames: u32) -> Vec<Action> {
        let mut out = Vec::new();
        for _ in 0..frames {
            for id in [1u64, 2, 3, 4] {
                s.audio(id, if id == leg { 4 * SPEECH } else { 0 });
            }
            out.extend(s.tick());
        }
        out
    }

    #[test]
    fn the_dominant_speaker_is_shown_after_the_hold_time() {
        let mut s = VideoSwitch::default();
        assert_eq!(s.add(1, "c", true), vec![]);
        // B joins: sees A (the first sender), A sees B.
        let a = s.add(2, "c", true);
        assert!(a.contains(&Action::KeyFrame(1)) && a.contains(&Action::KeyFrame(2)));
        assert_eq!((s.source_of(1), s.source_of(2)), (Some(2), Some(1)));
        // A receive-only leg never becomes a source.
        s.add(3, "c", false);
        assert_eq!(s.source_of(3), Some(1));
        // B speaks: not at once (a cough), after the hold time everyone but B sees B.
        assert!(speak(&mut s, 2, 10).is_empty());
        assert_eq!(s.source_of(3), Some(1));
        let a = speak(&mut s, 2, HOLD + 10);
        assert!(a.contains(&Action::KeyFrame(2)), "{a:?}");
        assert_eq!(s.source_of(3), Some(2));
        assert_eq!(s.source_of(1), Some(2));
        // B sees the speaker before (A), not itself.
        assert_eq!(s.source_of(2), Some(1));
        // The receive-only leg speaking changes nothing.
        assert!(speak(&mut s, 3, 3 * HOLD).is_empty());
        // Another conference is independent.
        s.add(4, "d", true);
        assert_eq!(s.source_of(4), None);
    }

    #[test]
    fn receivers_start_at_a_key_frame_and_losses_go_to_the_source() {
        let mut s = VideoSwitch::default();
        s.add(1, "c", true);
        s.add(2, "c", true);
        s.add(3, "c", false);
        // From A: nothing until A's key frame, then everything.
        assert!(s.forward(1, false).is_empty());
        let mut to = s.forward(1, true);
        to.sort_unstable();
        assert_eq!(to, vec![2, 3]);
        assert_eq!(s.forward(1, false).len(), 2);
        // Never back to the sender itself; B's video only to A (who sees B).
        assert_eq!(s.forward(2, true), vec![1]);
        assert_eq!(s.key_frame_for(3), Some(1));
        assert_eq!(s.key_frame_for(9), None);
    }

    #[test]
    fn a_leaving_source_is_replaced() {
        let mut s = VideoSwitch::default();
        s.add(1, "c", true);
        s.add(2, "c", true);
        s.add(3, "c", false);
        speak(&mut s, 2, HOLD + 10);
        assert_eq!(s.source_of(3), Some(2));
        // B leaves: back to A.
        let a = s.remove(2);
        assert!(a.contains(&Action::KeyFrame(1)), "{a:?}");
        assert_eq!((s.source_of(3), s.source_of(1)), (Some(1), None));
        // A leaves: nothing to show.
        s.remove(1);
        assert_eq!(s.source_of(3), None);
        assert!(s.forward(1, true).is_empty());
        s.remove(3);
        assert!(!s.has(3));
    }

    #[test]
    fn a_named_source_is_shown_instead_of_the_speaker() {
        let mut s = VideoSwitch::default();
        s.add(1, "c", true);
        s.add(2, "c", true);
        s.add(3, "c", true);
        s.add(4, "d", true);
        // C names A: C sees A whoever speaks.
        let a = s.request(3, Want::Leg(1));
        assert_eq!(s.source_of(3), Some(1));
        assert!(a.contains(&Action::KeyFrame(1)) || s.source_of(3) == Some(1));
        speak(&mut s, 2, HOLD + 10);
        assert_eq!(s.source_of(3), Some(1));
        assert_eq!(s.source_of(1), Some(2));
        // Not oneself, not another conference: the dominant speaker instead.
        s.request(3, Want::Leg(3));
        assert_eq!(s.source_of(3), Some(2));
        s.request(3, Want::Leg(4));
        assert_eq!(s.source_of(3), Some(2));
        // No source: nothing forwarded to C.
        s.request(3, Want::Nothing);
        assert_eq!(s.source_of(3), None);
        assert!(!s.forward(2, true).contains(&3));
        // The named source leaves: the dominant speaker meanwhile.
        s.request(3, Want::Leg(1));
        s.remove(1);
        assert_eq!(s.source_of(3), Some(2));
        s.request(3, Want::Any);
        assert_eq!(s.source_of(3), Some(2));
        assert!(s.request(9, Want::Any).is_empty());
    }

    /// Forwarding unit: a receiver names a source per slot, each from a key frame on;
    /// itself, its main source, another slot's source, other conferences, receive-only legs and
    /// slots outside 1 … `MAX_EXTRA` are refused; the same source again asks nothing; a gone
    /// source leaves its slot.
    #[test]
    fn a_receiver_names_a_source_per_slot() {
        let mut s = VideoSwitch::default();
        for id in 1..=5 {
            let _ = s.add(id, "c", id != 5);
        }
        let _ = s.add(9, "other", true);
        let main = s.source_of(1).unwrap();
        let x = [2u64, 3, 4].into_iter().find(|&x| x != main).unwrap();
        for bad in [1, main, 5, 9, 77] {
            assert!(s.set_slot(1, 1, Some(bad)).is_empty(), "{bad}");
            assert_eq!(s.source_in(1, 1), None);
        }
        assert_eq!(s.set_slot(1, 1, Some(x)), vec![Action::KeyFrame(x)]);
        assert!(s.set_slot(1, 2, Some(x)).is_empty(), "already in slot 1");
        assert!(s.set_slot(1, 0, Some(x)).is_empty() && s.set_slot(1, 4, Some(x)).is_empty());
        assert!(s.forward_slots(x, false).iter().all(|t| *t != (1, 1)));
        assert!(s.forward_slots(x, true).contains(&(1, 1)));
        assert!(s.forward_slots(x, false).contains(&(1, 1)));
        assert!(s.set_slot(1, 1, Some(x)).is_empty(), "same source again");
        assert!(s.forward_slots(x, false).contains(&(1, 1)), "still synced");
        let _ = s.remove(x);
        assert_eq!(s.source_in(1, 1), None);
        assert!(s.set_slot(77, 1, Some(2)).is_empty(), "unknown receiver");
        let y = [2u64, 3, 4]
            .into_iter()
            .find(|&y| y != main && y != x)
            .unwrap();
        let _ = s.set_slot(1, 3, Some(y));
        assert!(s.set_slot(1, 3, None).is_empty());
        assert_eq!(s.source_in(1, 3), None, "freed");
    }

    /// When the main video switches to a subscribed source, that slot is given up (no picture
    /// twice).
    #[test]
    fn the_main_video_is_never_in_a_further_slot() {
        let mut s = VideoSwitch::default();
        for id in 1..=3 {
            let _ = s.add(id, "c", true);
        }
        let main = s.source_of(1).unwrap();
        let other = if main == 2 { 3 } else { 2 };
        let _ = s.set_slot(1, 1, Some(other));
        assert_eq!(s.source_in(1, 1), Some(other));
        let _ = s.request(1, Want::Leg(other));
        assert_eq!(s.source_of(1), Some(other));
        assert_eq!(s.source_in(1, 1), None);
    }

    /// Simulcast (SRV-SR-52): the main video takes a sender's large stream, a further slot its
    /// small one while it is fresh, each from its own key frame; without the small stream the
    /// slot takes the large one (a sender without simulcast as before), and a stream change of a
    /// running slot asks for a key frame once and starts again there; other priority IDs and
    /// unknown senders are not forwarded.
    #[test]
    fn slots_take_the_small_simulcast_stream() {
        let mut s = VideoSwitch::default();
        for id in 1..=3 {
            let _ = s.add(id, "c", true);
        }
        // Receiver 1 sees 2 as its main video and 3 in slot 1; receiver 2 sees 3 as main.
        let _ = s.request(1, Want::Leg(2));
        let _ = s.request(2, Want::Leg(3));
        assert_eq!(s.set_slot(1, 1, Some(3)), vec![Action::KeyFrame(3)]);
        // 3 starts with its large stream: the slot takes it until the small one comes, then
        // moves at the small stream's first key frame without asking again.
        let (big, a) = s.forward_layer(3, 0, true, 0);
        assert!(big.contains(&(2, 0)) && big.contains(&(1, 1)), "{big:?}");
        assert!(a.is_empty(), "{a:?}");
        let (small, a) = s.forward_layer(3, 1, true, 10);
        assert_eq!(small, vec![(1, 1)]);
        assert!(a.is_empty(), "at a key frame: {a:?}");
        let (big, _) = s.forward_layer(3, 0, false, 40);
        assert!(big.contains(&(2, 0)) && !big.contains(&(1, 1)), "{big:?}");
        let (small, _) = s.forward_layer(3, 1, false, 50);
        assert_eq!(small, vec![(1, 1)]);
        // The small stream stops: the slot falls back to the large one at its key frame.
        let late = 50 + LAYER_FRESH_MS;
        let (big, a) = s.forward_layer(3, 0, false, late);
        assert_eq!(a, vec![Action::KeyFrame(3)]);
        assert!(!big.contains(&(1, 1)), "not before the key frame");
        let (big, a) = s.forward_layer(3, 0, true, late + 40);
        assert!(a.is_empty());
        assert!(big.contains(&(1, 1)) && big.contains(&(2, 0)), "{big:?}");
        // It comes back: the slot moves to it at its key frame, once asked for.
        let (small, a) = s.forward_layer(3, 1, false, late + 80);
        assert_eq!(a, vec![Action::KeyFrame(3)]);
        assert!(small.is_empty());
        let (big, _) = s.forward_layer(3, 0, false, late + 90);
        assert!(!big.contains(&(1, 1)), "{big:?}");
        let (small, a) = s.forward_layer(3, 1, true, late + 120);
        assert!(a.is_empty());
        assert_eq!(small, vec![(1, 1)]);
        // A sender without simulcast: its slot takes the only stream.
        assert_eq!(s.set_slot(3, 1, Some(2)), vec![Action::KeyFrame(2)]);
        let (only, _) = s.forward_layer(2, 0, true, late + 200);
        assert!(only.contains(&(3, 1)) && only.contains(&(1, 0)), "{only:?}");
        assert_eq!(
            s.forward_layer(2, 2, true, late + 210),
            (Vec::new(), Vec::new())
        );
        assert_eq!(
            s.forward_layer(77, 0, true, late + 210),
            (Vec::new(), Vec::new())
        );
    }
}
