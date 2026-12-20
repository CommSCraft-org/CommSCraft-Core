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

use sha2::{Digest, Sha256};

pub const SEED: [u8; 32] = [0; 32];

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
}

impl Chain {
    /// A new run. `previous` is the last chain value of the previous run, if known. Returns the
    /// chain and the `chain-start` record to write first.
    pub fn start(previous: Option<[u8; 32]>, ts: u64) -> (Self, String) {
        let mut c = Self {
            seq: 0,
            prev: previous.unwrap_or(SEED),
        };
        let prev = previous.map_or_else(|| "none".to_string(), |p| hex(&p));
        let line = c.seal(&format!(
            "{{\"ts\":{ts},\"type\":\"chain-start\",\"prev\":\"{prev}\""
        ));
        (c, line)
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
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Chained lines checked.
    pub lines: usize,
    /// Runs (chain-start records).
    pub runs: usize,
    /// Runs that started without a previous value (state lost or first start).
    pub fresh_runs: usize,
    pub problems: Vec<Problem>,
}

const CHAIN_KEY: &str = ",\"chain\":\"";

/// Checks a log. Lines that are not JSON objects (systemd messages) are skipped; every JSON line
/// must be chained. Stops collecting after 100 problems.
pub fn verify<'a>(lines: impl IntoIterator<Item = &'a str>) -> Report {
    let mut r = Report::default();
    let mut prev: Option<[u8; 32]> = None;
    let mut seq = 0u64;
    for (i, raw) in lines.into_iter().enumerate() {
        let n = i.saturating_add(1);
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
        let start = hashed.contains("\"type\":\"chain-start\"");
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
    r
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    fn run(previous: Option<[u8; 32]>, n: usize) -> (Chain, Vec<String>) {
        let (mut c, first) = Chain::start(previous, 100);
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

    #[test]
    fn an_untouched_log_verifies_across_runs() {
        let (c, mut lines) = run(None, 5);
        let last = parse_state(&c.last()).unwrap();
        let (_, second) = run(Some(last), 3);
        lines.push("Stopped commscraft-server.service - CommsCraft Server.".into());
        lines.extend(second);
        let r = check(&lines);
        assert_eq!(r.problems, []);
        assert_eq!((r.lines, r.runs, r.fresh_runs), (10, 2, 1));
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
        let (_, fresh) = run(None, 1);
        lines.extend(fresh);
        assert_eq!(check(&lines).problems, [Problem::Gap(4)]);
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
