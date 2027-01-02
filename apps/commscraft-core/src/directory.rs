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

/// Users revoked or allowed again within the last token lifetime, for the relays on the edges
/// (SRV-SR-59): an edge has no store, so each tunnel gets the whole list when it comes up
/// (changes made while it was down included) and every change as it happens.
pub struct Recent {
    state: std::sync::Mutex<Changes>,
    changes: tokio::sync::broadcast::Sender<Revocation>,
    /// The relay tokens' lifetime in seconds.
    lifetime: u64,
}

/// Address → (revoked, until when it matters, Unix seconds), and the same in the order they
/// run out (all have the same lifetime, so in the order they were made).
#[derive(Default)]
struct Changes {
    last: std::collections::HashMap<String, (bool, u64)>,
    order: std::collections::VecDeque<(u64, String)>,
}

impl Changes {
    /// Drops what ran out by `now`, the oldest while more than `keep` are held, and entries of
    /// the order an address changed again since.
    fn trim(&mut self, now: u64, keep: usize) {
        while let Some((u, a)) = self.order.front() {
            if *u > now && self.last.len() <= keep {
                break;
            }
            if self.last.get(a).is_some_and(|(_, until)| until == u) {
                self.last.remove(a);
            }
            self.order.pop_front();
        }
        // Repeated changes of the same addresses leave stale entries: rebuilt when they
        // outnumber the live ones.
        if self.order.len() > self.last.len().saturating_mul(2).saturating_add(1024) {
            let mut live: Vec<(u64, String)> = self
                .last
                .iter()
                .map(|(a, (_, u))| (*u, a.clone()))
                .collect();
            live.sort();
            self.order = live.into();
        }
    }
}

/// Changes kept at most. Beyond: the oldest – those whose tokens run out first – are dropped
/// and audited (more than the users this server is built for).
const MAX_RECENT: usize = 200_000;

impl Recent {
    pub fn new(lifetime: u64) -> Self {
        Self {
            state: std::sync::Mutex::default(),
            changes: tokio::sync::broadcast::channel(64).0,
            lifetime,
        }
    }

    /// Notes a change of the directory and passes it on to the tunnels.
    pub fn note(&self, revoked: &[String], restored: &[String], now: u64) {
        if let Ok(mut m) = self.state.lock() {
            let until = now.saturating_add(self.lifetime);
            for (a, is_revoked) in restored
                .iter()
                .map(|a| (a, false))
                .chain(revoked.iter().map(|a| (a, true)))
            {
                m.last.insert(a.clone(), (is_revoked, until));
                m.order.push_back((until, a.clone()));
            }
            let before = m.last.len();
            m.trim(now, MAX_RECENT);
            if before > MAX_RECENT && m.last.len() < before {
                crate::audit::warn("directory: more changes than the edges' list holds; the oldest are no longer sent to the edges");
            }
        }
        if self.changes.receiver_count() > 0 {
            let _ = self.changes.send((revoked.to_vec(), restored.to_vec()));
        }
    }

    /// The changes that still matter: revoked and restored addresses.
    pub fn snapshot(&self, now: u64) -> Revocation {
        let mut out: Revocation = (Vec::new(), Vec::new());
        if let Ok(m) = self.state.lock() {
            for (a, (is_revoked, until)) in &m.last {
                if *until > now {
                    if *is_revoked {
                        out.0.push(a.clone());
                    } else {
                        out.1.push(a.clone());
                    }
                }
            }
        }
        out
    }

    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<Revocation> {
        self.changes.subscribe()
    }

    pub fn lifetime(&self) -> u64 {
        self.lifetime
    }
}

/// Wake-ups of the watch: a change by an administrator here (announced to the other nodes), or
/// one another node announced.
#[derive(Default)]
pub struct Events {
    pub here: Notify,
    pub elsewhere: Notify,
}

/// The users with their revision, and the certificate revocations (SRV-SR-67; read after the
/// users: a revocation made in between is already in, and its revision makes the next poll
/// load again).
async fn load(
    store: &commscraft_core_store::Store,
) -> Result<(Vec<commscraft_core_store::User>, u64, Vec<(String, u64)>), String> {
    let (users, revision) = bounded(store.users_at()).await?;
    let revoked = bounded(store.certificate_revocations()).await?;
    Ok((users, revision, revoked))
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
    // SRV-SR-59: users disabled within a token lifetime before this start, for the edges.
    if let Some(edges) = &shared.edge_revocations {
        let now = crate::server::now();
        match bounded(store.users_at()).await {
            Ok((users, _)) => {
                let disabled: Vec<String> = users
                    .into_iter()
                    .filter(|u| !u.enabled && u.updated.saturating_add(edges.lifetime()) > now)
                    .map(|u| u.sip)
                    .collect();
                edges.note(&disabled, &[], now);
            }
            Err(e) => crate::audit::warn(&format!(
                "directory: cannot read the disabled users for the edges: {e}"
            )),
        }
    }
    let mut w = Watch::new(stale_after, crate::server::now());
    let mut allowed: BTreeSet<String> = shared
        .directory
        .read()
        .map(|d| d.aors().clone())
        .unwrap_or_default();
    // SRV-SR-67: the certificate revocations loaded last (at first those of the start).
    let mut certificates: Vec<(String, u64)> = shared
        .directory
        .read()
        .map(|d| d.certificate_revocations())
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
            Step::Load => match load(&store).await {
                Ok((u, r, c)) => {
                    certificates = c;
                    (u, Some(r))
                }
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
        // SRV-SR-67: failing closed keeps the revocations loaded last (none is lifted).
        let d = shared
            .cfg
            .directory(&users)
            .with_certificate_revocations(certificates.clone());
        let now_allowed = d.aors().clone();
        let poisoned = match shared.directory.write() {
            Ok(mut g) => {
                *g = d;
                false
            }
            Err(_) => true,
        };
        if poisoned {
            crate::audit::fatal("directory lock poisoned");
            crate::syslog::exit(1).await;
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
        if let Some(edges) = &shared.edge_revocations {
            edges.note(&revoked, &restored, crate::server::now());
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
    fn the_edges_list_keeps_restorations_and_stays_bounded() {
        let r = Recent::new(600);
        let a = |n: u32| format!("sip:u{n}@example.test");
        r.note(&[a(1)], &[], 1000);
        r.note(&[], &[a(1)], 1100);
        // A tunnel that was down meanwhile learns the restoration too.
        assert_eq!(r.snapshot(1200), (vec![], vec![a(1)]));
        assert_eq!(r.snapshot(1700), (vec![], vec![]));
        // The same users revoked and restored over and over: the order stays bounded.
        for t in 0..200u64 {
            let users: Vec<String> = (0..100).map(a).collect();
            r.note(&users, &[], 2000 + t);
            r.note(&[], &users, 2000 + t);
        }
        let m = r.state.lock().unwrap();
        assert_eq!(m.last.len(), 100);
        assert!(m.order.len() <= 2 * 100 + 1024 + 200);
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
