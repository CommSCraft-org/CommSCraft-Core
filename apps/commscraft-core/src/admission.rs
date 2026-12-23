//! Budgets for connections that have not signed in yet (SRV-SR-41).
//!
//! Every client connection, SIP over TLS and over WebSocket alike, counts against two budgets
//! until it signs in:
//! - at most `max_unauthenticated` of them in all;
//! - at most `max_unauthenticated_per_source` from one source (an IPv4 address or an IPv6 /64,
//!   as the sign-in lockout counts them).
//!
//! Signing in frees the place. From then on only the overall `max_connections` limit applies.
//! So a flood of connections that never sign in cannot take the capacity of the users who do:
//! - one source is held to its share;
//! - all sources together are held to their budget;
//! - the rest of the connection limit stays free for signed-in users.
//!
//! Each unauthenticated connection also ends after 32 s without a successful transaction, so
//! its place is not held longer than that.
use commscraft_core_frontend::lockout::Source;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Why a connection was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Too many connections from this source have not signed in.
    Source,
    /// Too many connections in all have not signed in.
    Total,
}

#[derive(Default)]
struct Waiting {
    by_source: HashMap<Source, usize>,
    total: usize,
}

/// The budgets of one server (shared by its listeners).
pub struct Admission {
    waiting: Mutex<Waiting>,
    per_source: usize,
    total: usize,
    /// Connections refused for a budget, in all.
    pub refused: AtomicU64,
}

/// The place of one connection that has not signed in yet; freed when it signs in or ends.
pub struct Pending {
    admission: Arc<Admission>,
    source: Source,
    held: bool,
}

impl Admission {
    pub fn new(total: usize, per_source: usize) -> Arc<Self> {
        Arc::new(Self {
            waiting: Mutex::new(Waiting::default()),
            per_source: per_source.max(1),
            total: total.max(1),
            refused: AtomicU64::new(0),
        })
    }

    /// A new connection from `ip`: its place, or why there is none.
    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Result<Pending, Refused> {
        let source = Source::from(ip);
        let Ok(mut w) = self.waiting.lock() else {
            return Err(Refused::Total);
        };
        let from_source = w.by_source.get(&source).copied().unwrap_or(0);
        let why = if w.total >= self.total {
            Some(Refused::Total)
        } else if from_source >= self.per_source {
            Some(Refused::Source)
        } else {
            None
        };
        if let Some(why) = why {
            drop(w);
            self.refused.fetch_add(1, Ordering::Relaxed);
            return Err(why);
        }
        w.total = w.total.saturating_add(1);
        w.by_source.insert(source, from_source.saturating_add(1));
        Ok(Pending {
            admission: self.clone(),
            source,
            held: true,
        })
    }

    /// Connections waiting to sign in now.
    pub fn waiting(&self) -> usize {
        self.waiting.lock().map_or(0, |w| w.total)
    }

    fn release(&self, source: Source) {
        let Ok(mut w) = self.waiting.lock() else {
            return;
        };
        w.total = w.total.saturating_sub(1);
        if let Some(n) = w.by_source.get_mut(&source) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                w.by_source.remove(&source);
            }
        }
    }
}

impl Pending {
    /// The connection signed in: its place is free for others.
    pub fn signed_in(&mut self) {
        if std::mem::take(&mut self.held) {
            self.admission.release(self.source);
        }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.signed_in();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// SRV-SR-41: one source gets its share, all sources together the total; signing in or
    /// closing frees the place; IPv6 counts per /64.
    #[test]
    fn connections_that_have_not_signed_in_stay_within_their_budgets() {
        let a = Admission::new(5, 2);
        let x: IpAddr = "192.0.2.10".parse().unwrap();
        let mut held = vec![a.admit(x).unwrap(), a.admit(x).unwrap()];
        assert_eq!(a.admit(x).err(), Some(Refused::Source));
        // One signs in: the source may open another.
        held[0].signed_in();
        assert_eq!(a.waiting(), 1);
        held.push(a.admit(x).unwrap());
        // Two addresses of one /64 are one source; another /64 is not.
        let v6a: IpAddr = "2001:db8:1:2::a".parse().unwrap();
        let v6b: IpAddr = "2001:db8:1:2::b".parse().unwrap();
        let v6c: IpAddr = "2001:db8:1:3::a".parse().unwrap();
        held.push(a.admit(v6a).unwrap());
        held.push(a.admit(v6b).unwrap());
        assert_eq!(a.admit(v6a).err(), Some(Refused::Source));
        // 2 + 2 waiting; one more fills the total.
        held.push(a.admit(v6c).unwrap());
        assert_eq!(a.waiting(), 5);
        let y: IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(a.admit(y).err(), Some(Refused::Total));
        assert_eq!(a.refused.load(Ordering::Relaxed), 3);
        // Closing frees the places.
        held.clear();
        assert_eq!(a.waiting(), 0);
        assert!(a.admit(y).is_ok());
    }
}
