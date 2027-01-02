//! Hash-chained log lines (SRV-SR-14; GS++ DET.3 audit logging, Kompendium OPS.1.1.5.A12
//! "Schutz der Protokollierungsdaten" – changes to stored log data must be detectable).
//!
//! Every line is one JSON object. The writer appends `"seq"` (counting from 0 per run) and then
//! `"chain"`: the lower-case hex SHA-256 of the previous line's chain value (32 bytes) followed by
//! the bytes of this line up to and including the `"seq"` member. A run starts with a
//! `chain-start` record whose `"prev"` names the last chain value of the previous run (kept in a
//! state file) or `none`.
//!
//! What the chain shows (inference): a changed, inserted or removed line inside the log breaks it;
//! a run that does not continue the previous one shows as a gap. Removing the *end* of the log is
//! only visible against a copy held elsewhere – the operator forwards the log to the SIEM
//! (OPS.1.1.5.A3), which then holds the chain values. The chain is unkeyed on purpose: anyone may
//! verify it without a secret.
//!
//! External anchors (SRV-SR-45): the writer reports its state as an [`Anchor`] – the run (the
//! chain value of its `chain-start` record), the sequence number and the chain value of the
//! last line. The server stores anchors outside the log host (the shared store); [`verify_with`]
//! checks a log against them: a line that differs from its anchor, a log that ends before an
//! anchored line (its end removed) and an anchored run missing from the log are found.

pub mod syslog;

use sha2::{Digest, Sha256};

pub const SEED: [u8; 32] = [0; 32];

/// JSON string escaping (RFC 8259 §7).
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        let pair = s.get(2 * i..2 * i + 2)?;
        *o = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

fn link(prev: &[u8; 32], hashed: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(hashed.as_bytes());
    h.finalize().into()
}

/// The writer's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    seq: u64,
    prev: [u8; 32],
    /// The chain value of the run's `chain-start` record.
    run: [u8; 32],
}

/// SRV-SR-45: where a run stood – the line `seq` of run `run` has the chain value `chain`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Anchor {
    pub run: String,
    pub seq: u64,
    pub chain: String,
}

impl Chain {
    /// A new run. `previous` is the last chain value of the previous run, if known; `node` the
    /// writer's node, named in the record. Returns the chain and the `chain-start` record to
    /// write first.
    pub fn start(previous: Option<[u8; 32]>, ts: u64, node: Option<&str>) -> (Self, String) {
        let mut c = Self {
            seq: 0,
            prev: previous.unwrap_or(SEED),
            run: SEED,
        };
        let prev = previous.map_or_else(|| "none".to_string(), |p| hex(&p));
        let node = node.map_or_else(String::new, |n| format!(",\"node\":\"{}\"", escape(n)));
        let line = c.seal(&format!(
            "{{\"ts\":{ts},\"type\":\"chain-start\"{node},\"prev\":\"{prev}\""
        ));
        c.run = c.prev;
        (c, line)
    }

    /// SRV-SR-45: the state after the last line sealed.
    pub fn anchor(&self) -> Anchor {
        Anchor {
            run: hex(&self.run),
            seq: self.seq.saturating_sub(1),
            chain: hex(&self.prev),
        }
    }

    /// Seals an open JSON object (`{"ts":…,"type":…` without the closing brace).
    pub fn seal(&mut self, open: &str) -> String {
        let hashed = format!("{open},\"seq\":{}", self.seq);
        let value = link(&self.prev, &hashed);
        self.prev = value;
        self.seq = self.seq.saturating_add(1);
        format!("{hashed},\"chain\":\"{}\"}}", hex(&value))
    }

    /// The last chain value (for the state file).
    pub fn last(&self) -> String {
        hex(&self.prev)
    }
}

/// Parses the state file content (the last chain value).
pub fn parse_state(s: &str) -> Option<[u8; 32]> {
    unhex32(s.trim())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// Line `n` (1-based) does not carry a valid chain value or sequence number.
    Malformed(usize),
    /// Line `n` does not follow from the line before it (changed, inserted or removed lines).
    Broken(usize),
    /// Line `n` starts a run that does not continue the previous run.
    Gap(usize),
    /// SRV-SR-45: line `n` is not what its anchor says (changed, or the chain was recomputed).
    AnchorMismatch(usize),
    /// The log ends before line `seq` of run `run`, which is anchored: its end is missing.
    Truncated { run: String, seq: u64 },
    /// An anchored run is not in the log.
    MissingRun(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Chained lines checked.
    pub lines: usize,
    /// Runs (chain-start records).
    pub runs: usize,
    /// Runs that started without a previous value (state lost or first start).
    pub fresh_runs: usize,
    /// Lines that repeat an earlier line exactly (sent again to the SIEM after a reconnect,
    /// SRV-SR-64); skipped.
    pub repeated: usize,
    pub problems: Vec<Problem>,
}

/// SRV-SR-64: lines the SIEM forwarder sends again after a reconnect at most (it holds back
/// further lines while this many are unconfirmed).
pub const MAX_RESEND: u64 = 1 << 16;

/// Chain values remembered to recognise repeated lines: twice what can be sent again.
const REPEAT_WINDOW: usize = 1 << 17;

const CHAIN_KEY: &str = ",\"chain\":\"";

/// Checks a log. Lines that are not JSON objects (systemd messages) are skipped; every JSON line
/// must be chained. Stops collecting after 100 problems.
pub fn verify<'a>(lines: impl IntoIterator<Item = &'a str>) -> Report {
    verify_with(lines, &[])
}

/// SRV-SR-45: checks a log as [`verify`] does, and against `anchors` (all of them expected in
/// the log).
pub fn verify_with<'a>(lines: impl IntoIterator<Item = &'a str>, anchors: &[Anchor]) -> Report {
    // Per run: the anchored sequence numbers and their chain values.
    let mut expected: std::collections::HashMap<String, std::collections::HashMap<u64, String>> =
        std::collections::HashMap::new();
    for a in anchors {
        expected
            .entry(a.run.clone())
            .or_default()
            .insert(a.seq, a.chain.clone());
    }
    // Per run seen: the last sequence number.
    let mut seen: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut run: Option<String> = None;
    let mut r = Report::default();
    let mut prev: Option<[u8; 32]> = None;
    let mut seq = 0u64;
    // The last lines: by chain value, their place among the lines taken and a digest of the
    // whole line; `replay`: inside a repeat, the place the next repeated line must have.
    let mut recent: std::collections::HashMap<[u8; 32], (u64, [u8; 32])> =
        std::collections::HashMap::new();
    let mut order: std::collections::VecDeque<[u8; 32]> = std::collections::VecDeque::new();
    let mut taken = 0u64;
    let mut replay: Option<u64> = None;
    let mut last = 0usize;
    for (i, raw) in lines.into_iter().enumerate() {
        let n = i.saturating_add(1);
        last = n;
        if r.problems.len() >= 100 {
            break;
        }
        let line = raw.trim_end_matches(['\r', '\n']);
        if !line.starts_with('{') {
            continue;
        }
        r.lines = r.lines.saturating_add(1);
        let Some(at) = line.rfind(CHAIN_KEY) else {
            r.problems.push(Problem::Malformed(n));
            prev = None;
            continue;
        };
        let (hashed, tail) = line.split_at(at);
        let value = tail
            .strip_prefix(CHAIN_KEY)
            .and_then(|t| t.strip_suffix("\"}"))
            .and_then(unhex32);
        let line_seq = hashed
            .rsplit_once(",\"seq\":")
            .and_then(|(_, s)| s.parse::<u64>().ok());
        let (Some(value), Some(line_seq)) = (value, line_seq) else {
            r.problems.push(Problem::Malformed(n));
            prev = None;
            continue;
        };
        // A chain value seen before: lines sent again after a reconnect repeat the last lines
        // taken, unchanged, in their order, up to the last one; anything else is a problem.
        let digest: [u8; 32] = Sha256::digest(line.as_bytes()).into();
        if let Some(&(place, d)) = recent.get(&value) {
            if d == digest && replay.is_none_or(|want| want == place) {
                r.repeated = r.repeated.saturating_add(1);
            } else {
                r.problems.push(Problem::Broken(n));
            }
            let next = place.saturating_add(1);
            replay = (next < taken).then_some(next);
            continue;
        }
        if replay.take().is_some() {
            // A repeat that stopped before the last line taken.
            r.problems.push(Problem::Broken(n));
        }
        if order.len() >= REPEAT_WINDOW {
            if let Some(old) = order.pop_front() {
                recent.remove(&old);
            }
        }
        recent.insert(value, (taken, digest));
        order.push_back(value);
        taken = taken.saturating_add(1);
        let start = hashed.contains("\"type\":\"chain-start\"");
        if start {
            run = Some(hex(&value));
        }
        if let Some(id) = &run {
            seen.insert(id.clone(), line_seq);
            if let Some(want) = expected
                .get_mut(id.as_str())
                .and_then(|m| m.remove(&line_seq))
            {
                if want != hex(&value) {
                    r.problems.push(Problem::AnchorMismatch(n));
                }
            }
        }
        let base = if start {
            r.runs = r.runs.saturating_add(1);
            let named = hashed
                .split_once("\"prev\":\"")
                .and_then(|(_, t)| t.split_once('"'))
                .map(|(p, _)| p);
            match named {
                Some("none") => {
                    r.fresh_runs = r.fresh_runs.saturating_add(1);
                    if prev.is_some() {
                        r.problems.push(Problem::Gap(n));
                    }
                    SEED
                }
                Some(p) => match unhex32(p) {
                    Some(p) => {
                        if prev.is_some_and(|q| q != p) {
                            r.problems.push(Problem::Gap(n));
                        }
                        p
                    }
                    None => {
                        r.problems.push(Problem::Malformed(n));
                        prev = None;
                        continue;
                    }
                },
                None => {
                    r.problems.push(Problem::Malformed(n));
                    prev = None;
                    continue;
                }
            }
        } else {
            match prev {
                Some(p) if line_seq == seq => p,
                Some(_) => {
                    r.problems.push(Problem::Broken(n));
                    prev = Some(value);
                    seq = line_seq.saturating_add(1);
                    continue;
                }
                // The log begins in the middle of a run: take this line as the anchor.
                None => {
                    prev = Some(value);
                    seq = line_seq.saturating_add(1);
                    continue;
                }
            }
        };
        if (start && line_seq != 0) || link(&base, hashed) != value {
            r.problems.push(Problem::Broken(n));
        }
        prev = Some(value);
        seq = line_seq.saturating_add(1);
    }
    if replay.is_some() && r.problems.len() < 100 {
        // The log ends inside a repeat: no resend looks like that.
        r.problems.push(Problem::Broken(last));
    }
    // Anchors the log did not reach.
    let mut left: Vec<(String, u64)> = expected
        .into_iter()
        .flat_map(|(id, m)| m.into_keys().map(move |q| (id.clone(), q)))
        .collect();
    left.sort_unstable();
    for (id, at) in left {
        if r.problems.len() >= 100 {
            break;
        }
        match seen.get(&id) {
            Some(last) if at > *last => r.problems.push(Problem::Truncated { run: id, seq: at }),
            // Inside the run but not met: the chain was broken there.
            Some(_) => {}
            None => {
                let missing = Problem::MissingRun(id);
                if !r.problems.contains(&missing) {
                    r.problems.push(missing);
                }
            }
        }
    }
    r
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    fn run(previous: Option<[u8; 32]>, n: usize) -> (Chain, Vec<String>) {
        let (mut c, first) = Chain::start(previous, 100, None);
        let mut lines = vec![first];
        for i in 0..n {
            lines.push(c.seal(&format!(
                "{{\"ts\":{},\"type\":\"audit\",\"event\":\"sign-in\",\"aor\":\"sip:u{i}@example.org\"",
                101 + i
            )));
        }
        (c, lines)
    }

    fn check(lines: &[String]) -> Report {
        verify(lines.iter().map(String::as_str))
    }

    /// SRV-SR-45: anchors taken while writing find a changed line, a recomputed chain, a lost
    /// end and a lost run; a restart that continues the chain passes, also strictly.
    #[test]
    fn anchors_find_what_the_chain_alone_cannot() {
        let (mut c, mut lines) = run(None, 3);
        let mut anchors = vec![c.anchor()];
        lines.push(c.seal("{\"ts\":200,\"type\":\"audit\",\"event\":\"x\""));
        anchors.push(c.anchor());
        // Restart: the next run continues the chain.
        let (mut c2, second) = Chain::start(Some(parse_state(&c.last()).unwrap()), 300, None);
        lines.push(second);
        lines.push(c2.seal("{\"ts\":301,\"type\":\"audit\",\"event\":\"y\""));
        anchors.push(c2.anchor());
        let all = |l: &[String]| verify_with(l.iter().map(String::as_str), &anchors).problems;
        assert_eq!(all(&lines), [], "untouched, across a restart");
        // The end removed: the chain is fine, the anchor finds it.
        let cut = &lines[..lines.len() - 1];
        assert_eq!(check(cut).problems, []);
        assert!(matches!(&all(cut)[..], [Problem::Truncated { seq: 1, .. }]));
        // The whole second run removed.
        let first_run = &lines[..5];
        assert!(matches!(&all(first_run)[..], [Problem::MissingRun(_)]));
        // The log rewritten from scratch with a consistent chain: the anchors differ.
        let (mut f, forged_start) = Chain::start(None, 100, None);
        let mut forged = vec![forged_start];
        for i in 0..4 {
            forged.push(f.seal(&format!("{{\"ts\":{},\"type\":\"audit\"", 101 + i)));
        }
        assert_eq!(check(&forged).problems, []);
        assert!(!all(&forged).is_empty());
        // One line changed and the rest of its run recomputed: the anchor of that run differs.
        let mut changed = lines.clone();
        let (mut g, s0) = Chain::start(None, 100, None);
        changed[0] = s0;
        for (i, line) in changed.iter_mut().enumerate().take(5).skip(1) {
            *line = g.seal(&format!(
                "{{\"ts\":{},\"type\":\"audit\",\"event\":\"other\"",
                100 + i
            ));
        }
        assert!(all(&changed)
            .iter()
            .any(|p| matches!(p, Problem::MissingRun(_) | Problem::AnchorMismatch(_))));
        // A run without a predecessor (the state file lost) after others: a gap.
        let (_, lost) = Chain::start(None, 400, None);
        let mut fresh = lines.clone();
        fresh.push(lost);
        assert!(matches!(&check(&fresh).problems[..], [Problem::Gap(8)]));
    }

    #[test]
    fn an_untouched_log_verifies_across_runs() {
        let (c, mut lines) = run(None, 5);
        let last = parse_state(&c.last()).unwrap();
        let (_, second) = run(Some(last), 3);
        lines.push("Stopped commscraft-core.service - CommSCraft Core.".into());
        lines.extend(second);
        let r = check(&lines);
        assert_eq!(r.problems, []);
        assert_eq!((r.lines, r.runs, r.fresh_runs), (10, 2, 1));
    }

    /// The chain-start record names the node (escaped) and verifies like any other.
    #[test]
    fn a_run_named_by_its_node_verifies() {
        let (mut c, first) = Chain::start(None, 100, Some("fe-\"1"));
        assert!(
            first.starts_with(r#"{"ts":100,"type":"chain-start","node":"fe-\"1","prev":"none","#)
        );
        let lines = vec![first, c.seal(r#"{"ts":101,"type":"info","node":"fe-1""#)];
        let r = check(&lines);
        assert_eq!(r.problems, []);
        assert_eq!((r.lines, r.runs), (2, 1));
    }

    #[test]
    fn lines_sent_again_to_the_siem_are_recognised() {
        // SRV-SR-64: after a reconnect the SIEM may get the last lines again (here the run's
        // start too); a repeated line that was changed is still found.
        let (_, lines) = run(None, 6);
        let mut copy: Vec<String> = lines[..4].to_vec();
        copy.extend_from_slice(&lines);
        let r = check(&copy);
        assert_eq!((r.problems.len(), r.repeated, r.runs), (0, 4, 1), "{r:?}");
        let mut changed = copy.clone();
        changed[5] = changed[5].replace("u0@", "u9@");
        assert_eq!(check(&changed).problems, [Problem::Broken(6)]);
        // Not a resend: an old line again in the middle, or a repeat that stops short.
        let mut moved = lines.clone();
        moved.insert(5, lines[1].clone());
        assert!(!check(&moved).problems.is_empty());
        let mut short = lines[..4].to_vec();
        short.extend_from_slice(&lines[1..3]);
        short.extend_from_slice(&lines[4..]);
        assert!(!check(&short).problems.is_empty());
        let mut appended = lines.clone();
        appended.push(lines[2].clone());
        assert_eq!(check(&appended).problems, [Problem::Broken(appended.len())]);
    }

    #[test]
    fn a_changed_line_breaks_the_chain() {
        let (_, mut lines) = run(None, 5);
        lines[3] = lines[3].replace("sip:u2@", "sip:mallory@");
        assert_eq!(check(&lines).problems, [Problem::Broken(4)]);
    }

    #[test]
    fn a_removed_or_inserted_line_breaks_the_chain() {
        let (_, mut lines) = run(None, 5);
        lines.remove(2);
        assert_eq!(check(&lines).problems, [Problem::Broken(3)]);
        let (_, mut lines) = run(None, 5);
        let copy = lines[2].clone();
        lines.insert(4, copy);
        assert!(!check(&lines).problems.is_empty());
    }

    #[test]
    fn a_run_that_does_not_continue_shows_as_gap() {
        let (_, mut lines) = run(None, 2);
        let (_, other) = run(Some([7; 32]), 2);
        lines.extend(other);
        assert_eq!(check(&lines).problems, [Problem::Gap(4)]);
        let (_, mut lines) = run(None, 2);
        let (_, fresh) = Chain::start(None, 200, None);
        lines.push(fresh);
        assert_eq!(check(&lines).problems, [Problem::Gap(4)]);
    }

    /// SRV-SR-65: a restore that puts back an older state file shows as one gap at the first run
    /// after it; keeping the node's own state file through the restore shows nothing.
    #[test]
    fn a_restored_older_state_shows_as_one_gap() {
        let (c1, mut lines) = run(None, 2);
        let backed_up = parse_state(&c1.last()).unwrap();
        // The run after the backup.
        let (c2, second) = Chain::start(Some(backed_up), 200, None);
        lines.push(second);
        let kept = parse_state(&c2.last()).unwrap();
        let mut keeping = lines.clone();
        // Restored with the backup's state file.
        let (_, restored) = Chain::start(Some(backed_up), 300, None);
        lines.push(restored);
        let r = check(&lines);
        // One gap; the restored run names a predecessor, so it is no fresh start.
        assert_eq!((r.problems, r.fresh_runs), (vec![Problem::Gap(5)], 1));
        // Restored with the state file the node kept.
        let (_, continued) = Chain::start(Some(kept), 300, None);
        keeping.push(continued);
        assert!(check(&keeping).problems.is_empty());
    }

    #[test]
    fn unchained_or_garbled_json_lines_are_reported() {
        let (_, mut lines) = run(None, 2);
        lines.push("{\"ts\":1,\"type\":\"audit\"}".into());
        lines.push("{\"x\":1,\"seq\":9,\"chain\":\"zz\"}".into());
        assert_eq!(
            check(&lines).problems,
            [Problem::Malformed(4), Problem::Malformed(5)]
        );
    }

    #[test]
    fn the_state_holds_the_last_value() {
        let (c, _) = run(None, 1);
        assert_eq!(parse_state(&format!("{}\n", c.last())), Some(c.prev));
        assert_eq!(parse_state("nonsense"), None);
    }
}
