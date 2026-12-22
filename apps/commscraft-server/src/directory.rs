//! The directory watch (SRV-SR-34): every node keeps the users of the store current and revokes
//! what they no longer allow – within a deadline, on every node, also when a cluster message is
//! lost or the store is out.
//!
//! - The store raises one revision in the transaction of every change of the users
//!   (`directory_revision`). Each node reads it every `poll_seconds` and loads the users when it
//!   changed; an administrator's change on this node, or a node that announces one
//!   (`UsersChanged`, cluster protocol v4), makes it read at once. Deadline: `poll_seconds`
//!   plus one load, whatever the cluster does.
//! - After every load the core ends the sessions the directory no longer allows (their
//!   connections close: registrations, subscriptions, dialogs and conference legs end), and the
//!   relay frees the allocations of the revoked identities and refuses their tokens.
//! - Store out: the last loaded users stay valid for `stale_seconds` after the last successful
//!   read. Then the node fails closed: only the users of the configuration file may sign in
//!   and the stored users' sessions are revoked; the node stays ready for the file's users,
//!   `commscraft_directory_stale` is 1 and the audit log says so. When the store answers
//!   again, the users are loaded and the stored users may sign in again. (The availability
//!   trade-off is documented in `docs/security.md`, SRV-SR-34.)
use crate::server::ToCore;
use crate::web::Shared;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Notify};

/// Longest wait for one read of the store (SRV-SR-34): a store that does not answer counts as
/// out at once, so the stale deadline runs on the wall clock and not on a hanging connection.
pub const READ_DEADLINE: Duration = Duration::from_secs(10);

/// One read of the store within [`READ_DEADLINE`].
async fn bounded<T, E: std::fmt::Display>(
    f: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, String> {
    match tokio::time::timeout(READ_DEADLINE, f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!("no answer within {} s", READ_DEADLINE.as_secs())),
    }
}

/// What the watch does after a read of the revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Nothing,
    /// Load the users (a new revision, or the store is back after failing closed).
    Load,
    /// The store has been out for longer than allowed: only the file's users.
    FailClosed,
}

/// The watch's state, without I/O or a clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watch {
    loaded: Option<u64>,
    last_ok: u64,
    stale_after: u64,
    closed: bool,
}

impl Watch {
    pub fn new(stale_after: u64, now: u64) -> Self {
        Self {
            loaded: None,
            last_ok: now,
            stale_after,
            closed: false,
        }
    }

    /// A read of the revision: `None` when the store did not answer.
    pub fn polled(&mut self, revision: Option<u64>, now: u64) -> Step {
        match revision {
            Some(r) => {
                self.last_ok = now;
                if self.closed || self.loaded != Some(r) {
                    Step::Load
                } else {
                    Step::Nothing
                }
            }
            None => self.failed(now),
        }
    }

    /// Loading the users failed.
    pub fn failed(&mut self, now: u64) -> Step {
        if !self.closed && now.saturating_sub(self.last_ok) >= self.stale_after {
            self.closed = true;
            Step::FailClosed
        } else {
            Step::Nothing
        }
    }

    /// The users of `revision` are in place.
    pub fn loaded(&mut self, revision: u64, now: u64) {
        self.loaded = Some(revision);
        self.last_ok = now;
        self.closed = false;
    }

    pub fn closed(&self) -> bool {
        self.closed
    }
}

/// Addresses allowed before and not after (revoked), and the other way round (restored).
pub fn transitions(
    before: &BTreeSet<String>,
    after: &BTreeSet<String>,
) -> (Vec<String>, Vec<String>) {
    (
        before.difference(after).cloned().collect(),
        after.difference(before).cloned().collect(),
    )
}

/// What the relay is told after a load: revoked and restored addresses.
pub type Revocation = (Vec<String>, Vec<String>);

/// Wake-ups of the watch: a change by an administrator here (announced to the other nodes), or
/// one another node announced.
#[derive(Default)]
pub struct Events {
    pub here: Notify,
    pub elsewhere: Notify,
}

/// The watch task. `core`: the front end's core (none on a relay-only node).
pub async fn watch(
    shared: Shared,
    core: Option<mpsc::Sender<ToCore>>,
    poll: Duration,
    stale_after: u64,
) {
    let Some(store) = shared.store.clone() else {
        return;
    };
    let events: Arc<Events> = shared.directory_events.clone();
    let mut w = Watch::new(stale_after, crate::server::now());
    let mut allowed: BTreeSet<String> = shared
        .directory
        .read()
        .map(|d| d.aors().clone())
        .unwrap_or_default();
    // Whether the last read failed: the first failure and the return are logged.
    let mut out = false;
    let mut tick = tokio::time::interval(poll);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let announce = tokio::select! {
            _ = tick.tick() => false,
            () = events.here.notified() => true,
            () = events.elsewhere.notified() => false,
        };
        let read = bounded(store.directory_revision()).await;
        match (&read, out) {
            (Err(e), false) => crate::audit::warn(&format!(
                "directory: cannot read the revision: {e}; the users loaded last stay valid \
                 for at most {stale_after} s"
            )),
            (Ok(_), true) => crate::audit::info("directory: the store answers again"),
            _ => {}
        }
        out = read.is_err();
        let step = w.polled(read.ok(), crate::server::now());
        let (users, revision) = match step {
            Step::Nothing => continue,
            Step::Load => match bounded(store.users_at()).await {
                Ok((u, r)) => (u, Some(r)),
                Err(e) => {
                    out = true;
                    crate::audit::warn(&format!("directory: cannot load the users: {e}"));
                    if w.failed(crate::server::now()) != Step::FailClosed {
                        continue;
                    }
                    (Vec::new(), None)
                }
            },
            Step::FailClosed => (Vec::new(), None),
        };
        let d = shared.cfg.directory(&users);
        let now_allowed = d.aors().clone();
        match shared.directory.write() {
            Ok(mut g) => *g = d,
            Err(_) => {
                crate::audit::fatal("directory lock poisoned");
                std::process::exit(1);
            }
        }
        let (revoked, restored) = transitions(&allowed, &now_allowed);
        allowed = now_allowed;
        match revision {
            Some(r) => {
                w.loaded(r, crate::server::now());
                crate::audit::info(&format!(
                    "directory: revision {r}, {} user(s) from the store, {} revoked, {} restored",
                    users.len(),
                    revoked.len(),
                    restored.len()
                ));
            }
            None => crate::audit::warn(&format!(
                "directory: the store has not answered for {stale_after} s; failing closed – \
                 only the configuration file's users may sign in ({} revoked)",
                revoked.len()
            )),
        }
        if let Ok(mut s) = shared.status.lock() {
            s.directory_revision = revision.unwrap_or(s.directory_revision);
            s.directory_stale = w.closed();
        }
        if let Some(core) = &core {
            let announce = revision.filter(|_| announce);
            if core.send(ToCore::Revoke(announce)).await.is_err() {
                return;
            }
        }
        if revoked.is_empty() && restored.is_empty() {
            continue;
        }
        if let Some(relay) = shared.relay_revocations.get() {
            if relay.send((revoked, restored)).await.is_err() {
                crate::audit::warn("directory: the relay is gone; revocations not delivered");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    /// SRV-SR-34: a store that does not answer (a black-holed connection) counts as out after
    /// the read deadline; an answer or an error comes through as it is.
    #[tokio::test(start_paused = true)]
    async fn a_read_the_store_does_not_answer_fails_after_the_deadline() {
        let start = tokio::time::Instant::now();
        let hung = bounded(std::future::pending::<Result<u64, String>>()).await;
        assert!(hung.unwrap_err().contains("no answer within 10 s"));
        assert_eq!(start.elapsed(), READ_DEADLINE);
        assert_eq!(bounded(async { Ok::<_, String>(7) }).await, Ok(7));
        assert_eq!(
            bounded(async { Err::<u64, _>("refused") }).await,
            Err("refused".to_string())
        );
    }

    /// SRV-SR-34: a new revision loads; the same one does nothing; a lost announcement is
    /// caught by the next poll (the deadline holds without the cluster); the store out for
    /// less than the limit keeps the last users, longer fails closed once; back, it loads
    /// even at the old revision.
    #[test]
    fn the_watch_loads_new_revisions_and_fails_closed_when_the_store_is_out() {
        let mut w = Watch::new(300, 1000);
        assert_eq!(w.polled(Some(0), 1000), Step::Load);
        w.loaded(0, 1000);
        assert_eq!(w.polled(Some(0), 1010), Step::Nothing);
        // Changed elsewhere, the announcement lost: the next poll sees it.
        assert_eq!(w.polled(Some(1), 1020), Step::Load);
        w.loaded(1, 1020);
        // The store goes out.
        assert_eq!(w.polled(None, 1030), Step::Nothing);
        assert_eq!(w.polled(None, 1319), Step::Nothing);
        assert!(!w.closed());
        assert_eq!(w.polled(None, 1320), Step::FailClosed);
        assert!(w.closed());
        assert_eq!(w.polled(None, 1330), Step::Nothing, "once");
        // Back with the same revision: loaded again (the stored users count again).
        assert_eq!(w.polled(Some(1), 1340), Step::Load);
        w.loaded(1, 1340);
        assert!(!w.closed());
        assert_eq!(w.polled(Some(1), 1350), Step::Nothing);
        // A failing load counts like an unanswered poll.
        assert_eq!(w.polled(Some(2), 1360), Step::Load);
        assert_eq!(w.failed(1500), Step::Nothing);
        assert_eq!(w.failed(1660), Step::FailClosed);
    }

    #[test]
    fn transitions_name_revoked_and_restored_addresses() {
        let set = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<BTreeSet<_>>();
        let (revoked, restored) = transitions(
            &set(&["sip:a@example.test", "sip:b@example.test"]),
            &set(&["sip:b@example.test", "sip:c@example.test"]),
        );
        assert_eq!(revoked, vec!["sip:a@example.test".to_string()]);
        assert_eq!(restored, vec!["sip:c@example.test".to_string()]);
        assert_eq!(transitions(&set(&[]), &set(&[])), (Vec::new(), Vec::new()));
    }
}
