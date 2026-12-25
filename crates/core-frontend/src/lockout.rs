//! Temporary blocking after failed sign-in attempts (GS++ BER.3.11 "Anmeldeversuchsgrenze an der
//! Anwendung": further attempts are blocked for a while once a threshold of failed attempts is
//! reached; the guidance names limits per client or per IP address and a block that grows with
//! every further failure).
//!
//! Design (inference, see `docs/security.md` SRV-SR-02):
//! - Kerberos passwords are never guessed at this server – that happens at the KDC, whose
//!   account lockout is the operator's measure. A block keyed by the claimed SIP address would
//!   only let anyone lock out any user. So failures are counted per **source** (IPv4 address,
//!   IPv6 /64 prefix) for every failed attempt with credentials, and per **principal** only
//!   when the identity is already proven (accepted ticket, then a foreign address or a bad
//!   signature).
//! - A block lasts `block` seconds and doubles with every further block of the same key up to
//!   `max_block`; a key is forgotten one day after its last failure.
//! - Memory is bounded: at most `max_entries` keys; when full, expired keys go first, then the
//!   key with the oldest failure that is not blocked; if every key is blocked, the new key is not
//!   tracked (fail open for the counter, so many addresses cannot block everybody else).

use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::net::IpAddr;

/// A key is forgotten this long after its last failure (escalation memory).
const FORGET_AFTER: u64 = 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Failed attempts within `window` that start a block.
    pub threshold: u32,
    /// Counting window in seconds.
    pub window: u64,
    /// First block in seconds.
    pub block: u64,
    /// Longest block in seconds.
    pub max_block: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct Entry {
    failures: u32,
    window_start: u64,
    blocked_until: u64,
    /// Blocks so far (escalation).
    strikes: u32,
    last_failure: u64,
}

pub struct Lockout<K> {
    policy: Policy,
    max_entries: usize,
    entries: HashMap<K, Entry>,
}

impl<K: Eq + Hash + Clone> Lockout<K> {
    pub fn new(policy: Policy, max_entries: usize) -> Self {
        Self {
            policy,
            max_entries,
            entries: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The end of the block if `key` is blocked at `now`.
    pub fn blocked_until(&self, key: &K, now: u64) -> Option<u64> {
        self.entries
            .get(key)
            .and_then(|e| (e.blocked_until > now).then_some(e.blocked_until))
    }

    /// Records a failure; returns the end of a block that starts now.
    pub fn failure(&mut self, key: &K, now: u64) -> Option<u64> {
        if !self.entries.contains_key(key) && !self.make_room(now) {
            return None;
        }
        let p = self.policy;
        let e = self.entries.entry(key.clone()).or_default();
        if e.blocked_until > now {
            // Already blocked: attempts during a block are not counted again.
            return None;
        }
        if now.saturating_sub(e.window_start) >= p.window || e.failures == 0 {
            e.window_start = now;
            e.failures = 0;
        }
        e.failures = e.failures.saturating_add(1);
        e.last_failure = now;
        if e.failures < p.threshold {
            return None;
        }
        let factor = 1u64.checked_shl(e.strikes.min(32)).unwrap_or(u64::MAX);
        let length = p.block.saturating_mul(factor).min(p.max_block);
        e.strikes = e.strikes.saturating_add(1);
        e.failures = 0;
        e.blocked_until = now.saturating_add(length);
        Some(e.blocked_until)
    }

    /// A successful sign-in: the failure count starts again (the escalation stays).
    pub fn success(&mut self, key: &K) {
        if let Some(e) = self.entries.get_mut(key) {
            e.failures = 0;
        }
    }

    /// Drops keys that are neither blocked nor failed within the last day.
    pub fn expire(&mut self, now: u64) {
        self.entries.retain(|_, e| {
            e.blocked_until > now || now.saturating_sub(e.last_failure) < FORGET_AFTER
        });
    }

    fn make_room(&mut self, now: u64) -> bool {
        if self.entries.len() < self.max_entries {
            return true;
        }
        self.expire(now);
        if self.entries.len() < self.max_entries {
            return true;
        }
        let victim = self
            .entries
            .iter()
            .filter(|(_, e)| e.blocked_until <= now)
            .min_by_key(|(_, e)| e.last_failure)
            .map(|(k, _)| k.clone());
        match victim {
            Some(k) => {
                self.entries.remove(&k);
                true
            }
            None => false,
        }
    }
}

/// Where attempts come from: an IPv4 address or an IPv6 /64 prefix (inference: one subscriber
/// usually holds a whole /64, RFC 6177 §2). An IPv6 address that carries an IPv4 one counts as
/// that: mapped (`::ffff:0:0/96`), the NAT64 well-known prefix (`64:ff9b::/96`, RFC 6052 §2.1)
/// and Teredo (`2001::/32`, the client's address inverted, RFC 4380 §4) – their users would
/// otherwise share one /64.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    V4([u8; 4]),
    V6([u8; 8]),
}

impl From<IpAddr> for Source {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(a) => Source::V4(a.octets()),
            IpAddr::V6(a) => match embedded_ipv4(a) {
                Some(v4) => Source::V4(v4),
                None => {
                    let o = a.octets();
                    let mut p = [0u8; 8];
                    for (d, s) in p.iter_mut().zip(o.iter()) {
                        *d = *s;
                    }
                    Source::V6(p)
                }
            },
        }
    }
}

/// The IPv4 address an IPv6 one carries (see [`Source`]).
fn embedded_ipv4(a: std::net::Ipv6Addr) -> Option<[u8; 4]> {
    if let Some(v4) = a.to_ipv4_mapped() {
        return Some(v4.octets());
    }
    let n = u128::from(a);
    let low = u32::try_from(n & u128::from(u32::MAX)).ok()?;
    if n >> 32 == 0x0064_ff9b_0000_0000_0000_0000 {
        return Some(low.to_be_bytes());
    }
    if n >> 96 == 0x2001_0000 {
        return Some((!low).to_be_bytes());
    }
    None
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Source::V4([a, b, c, d]) => write!(f, "{a}.{b}.{c}.{d}"),
            Source::V6([a, b, c, d, e, g, h, i]) => {
                let groups = [[*a, *b], [*c, *d], [*e, *g], [*h, *i]]
                    .map(|x| format!("{:x}", u16::from_be_bytes(x)));
                write!(f, "{}::/64", groups.join(":"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    const P: Policy = Policy {
        threshold: 3,
        window: 60,
        block: 10,
        max_block: 35,
    };

    #[test]
    fn the_threshold_starts_a_block_that_grows() {
        let mut l: Lockout<u8> = Lockout::new(P, 10);
        assert_eq!(l.failure(&1, 100), None);
        assert_eq!(l.failure(&1, 101), None);
        assert_eq!(l.failure(&1, 102), Some(112));
        assert_eq!(l.blocked_until(&1, 105), Some(112));
        // Attempts during the block are not counted.
        assert_eq!(l.failure(&1, 111), None);
        assert_eq!(l.blocked_until(&1, 112), None);
        for t in 113..115 {
            assert_eq!(l.failure(&1, t), None);
        }
        assert_eq!(l.failure(&1, 115), Some(135)); // 20 s
        for t in 136..138 {
            assert_eq!(l.failure(&1, t), None);
        }
        assert_eq!(l.failure(&1, 138), Some(173)); // capped at 35 s
        assert_eq!(l.blocked_until(&2, 140), None);
    }

    #[test]
    fn failures_outside_the_window_and_success_reset_the_count() {
        let mut l: Lockout<u8> = Lockout::new(P, 10);
        l.failure(&1, 0);
        l.failure(&1, 1);
        assert_eq!(l.failure(&1, 70), None); // new window
        assert_eq!(l.failure(&1, 71), None);
        l.success(&1);
        assert_eq!(l.failure(&1, 72), None);
        assert_eq!(l.failure(&1, 73), None);
        assert_eq!(l.failure(&1, 74), Some(84));
    }

    #[test]
    fn memory_is_bounded_and_blocked_keys_are_kept() {
        let mut l: Lockout<u32> = Lockout::new(P, 2);
        for t in 0..3 {
            l.failure(&1, t);
        }
        assert!(l.blocked_until(&1, 3).is_some());
        l.failure(&2, 3);
        l.failure(&3, 4); // evicts 2, the oldest unblocked key
        assert_eq!(l.len(), 2);
        assert!(l.blocked_until(&1, 5).is_some());
        for t in 5..8 {
            l.failure(&3, t);
        }
        // Both keys blocked: a new key is not tracked.
        assert_eq!(l.failure(&4, 8), None);
        assert_eq!(l.len(), 2);
        l.expire(8 + FORGET_AFTER);
        assert!(l.is_empty());
    }

    #[test]
    fn sources_group_ipv6_by_prefix() {
        let a: Source = "2001:db8:1:2:aaaa::1".parse::<IpAddr>().unwrap().into();
        let b: Source = "2001:db8:1:2:bbbb::9".parse::<IpAddr>().unwrap().into();
        let c: Source = "2001:db8:1:3::1".parse::<IpAddr>().unwrap().into();
        assert_eq!(a, b);
        assert_ne!(a, c);
        let m: Source = "::ffff:192.0.2.7".parse::<IpAddr>().unwrap().into();
        assert_eq!(m, Source::V4([192, 0, 2, 7]));
        assert_eq!(m.to_string(), "192.0.2.7");
        assert_eq!(a.to_string(), "2001:db8:1:2::/64");
    }

    /// NAT64 (RFC 6052 §2.1) and Teredo (RFC 4380 §4) users count by the IPv4 address they
    /// carry, not as one /64.
    #[test]
    fn sources_with_an_embedded_ipv4_count_as_it() {
        let s = |t: &str| Source::from(t.parse::<IpAddr>().unwrap());
        assert_eq!(s("64:ff9b::192.0.2.7"), Source::V4([192, 0, 2, 7]));
        assert_ne!(s("64:ff9b::192.0.2.7"), s("64:ff9b::192.0.2.8"));
        // Teredo: server 192.0.2.1, client 198.51.100.9 inverted (0x39cc9bf6).
        assert_eq!(
            s("2001:0:c000:201:0:0:39cc:9bf6"),
            Source::V4([198, 51, 100, 9])
        );
        // Only those prefixes: others stay /64 prefixes.
        assert_eq!(s("64:ff9b:1::1"), s("64:ff9b:1::2"));
        assert!(matches!(s("2001:db8::c000:207"), Source::V6(_)));
    }
}
