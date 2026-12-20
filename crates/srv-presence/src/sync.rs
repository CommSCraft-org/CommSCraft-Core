//! Presence across cluster nodes (plan §5, our own design). A user's presence data lives on the
//! user's home node. A node with watchers of a user at home elsewhere keeps a replica of that
//! user's containers and instances, sent by the home node whenever they change; the watcher's
//! view (§3.2.5.3 container rules) is then computed on the watcher's node with the same code as
//! for local users. Subscriber list entries (`context`) go to the home node.
//!
//! The nodes form one trust domain (SRV-SR-21): a replica is what the home node accepted from
//! the publisher; it is still bounded here like a publication.

use super::{Container, Expire, Instance, Notify, Presence, Publisher, Subscriber};
use std::collections::{BTreeMap, BTreeSet};

/// Which users are at home on this node.
pub type IsLocal = Box<dyn Fn(&str) -> bool + Send>;

/// A publisher's data as another node needs it for its watchers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Container id → members (type, value).
    pub containers: Vec<(u32, Vec<(String, String)>)>,
    pub instances: Vec<SnapInstance>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapInstance {
    pub container: u32,
    pub category: String,
    pub instance: u32,
    pub publish_time: u64,
    pub data: String,
}

/// What the node has to tell other nodes, collected since the last [`Presence::take_sync`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outbox {
    /// Users at home elsewhere that watchers here started to watch.
    pub watch: Vec<String>,
    /// … that nobody here watches any more.
    pub unwatch: Vec<String>,
    /// (publisher at home elsewhere, subscriber here) for the publisher's subscriber list.
    pub subscriber_adds: Vec<(String, String)>,
    /// Users at home here whose containers or instances changed.
    pub changed: Vec<String>,
}

#[derive(Default)]
pub(crate) struct State {
    /// Users at home elsewhere whose home node knows we watch them.
    remote_watched: BTreeSet<String>,
    pub(crate) subscriber_adds: Vec<(String, String)>,
    changed: BTreeSet<String>,
}

/// Most containers in a replica (the defaults are 9; more are rare).
const MAX_CONTAINERS: usize = 64;

impl Presence {
    /// Sets which users are at home on this node (default: all).
    pub fn set_local(&mut self, local: IsLocal) {
        self.local = Some(local);
    }

    pub(crate) fn is_local(&self, aor: &str) -> bool {
        self.local.as_ref().is_none_or(|f| f(aor))
    }

    pub(crate) fn mark_changed(&mut self, aor: &str) {
        if self.local.is_some() && self.is_local(aor) {
            self.sync.changed.insert(aor.to_string());
        }
    }

    /// The node's messages for other nodes since the last call.
    pub fn take_sync(&mut self) -> Outbox {
        let mut out = Outbox::default();
        for (p, watched) in self.dialogs.take_transitions() {
            if self.is_local(&p) {
                continue;
            }
            if watched && self.sync.remote_watched.insert(p.clone()) {
                out.watch.push(p);
            } else if !watched && self.sync.remote_watched.remove(&p) {
                // Nobody here needs the replica any more.
                self.publishers.remove(&p);
                out.unwatch.push(p);
            }
        }
        out.subscriber_adds = std::mem::take(&mut self.sync.subscriber_adds);
        out.changed = std::mem::take(&mut self.sync.changed).into_iter().collect();
        out
    }

    /// Users at home elsewhere watched from here (to watch again after a node reconnects).
    pub fn remote_watched(&self) -> impl Iterator<Item = &String> {
        self.sync.remote_watched.iter()
    }

    /// The data of `aor` (at home here) for the watchers on another node.
    pub fn snapshot(&self, aor: &str) -> Snapshot {
        let default = Publisher::new();
        let p = self.publishers.get(aor).unwrap_or(&default);
        Snapshot {
            containers: p
                .containers
                .iter()
                .map(|(id, c)| (*id, c.members.iter().cloned().collect()))
                .collect(),
            instances: p
                .instances
                .iter()
                .map(|((c, n, i), inst)| SnapInstance {
                    container: *c,
                    category: n.clone(),
                    instance: *i,
                    publish_time: inst.publish_time,
                    data: inst.data.clone(),
                })
                .collect(),
        }
    }

    /// The home node sent the data of `aor`: the replica is replaced and the watchers here
    /// whose view changed are notified. Ignored for users at home here, for users nobody here
    /// watches, and beyond the limits of a publication.
    pub fn apply_snapshot(&mut self, aor: &str, snap: Snapshot, now: u64) -> Vec<Notify> {
        self.now = now;
        if self.is_local(aor) || !self.sync.remote_watched.contains(aor) {
            return Vec::new();
        }
        let size: usize = snap.instances.iter().map(|i| i.data.len()).sum();
        let members_ok = snap
            .containers
            .iter()
            .all(|(_, m)| m.len() <= self.cfg.max_members);
        if snap.containers.len() > MAX_CONTAINERS
            || !members_ok
            || size > self.cfg.max_publisher
            || snap
                .instances
                .iter()
                .any(|i| i.data.len() > self.cfg.max_publication || i.category.len() > 64)
        {
            return Vec::new();
        }
        let containers: BTreeMap<u32, Container> = snap
            .containers
            .into_iter()
            .map(|(id, m)| {
                (
                    id,
                    Container {
                        version: 0,
                        members: m.into_iter().collect(),
                    },
                )
            })
            .collect();
        let instances: BTreeMap<(u32, String, u32), Instance> = snap
            .instances
            .into_iter()
            .map(|i| {
                (
                    (i.container, i.category, i.instance),
                    Instance {
                        version: 0,
                        expire: Expire::Static,
                        publish_time: i.publish_time,
                        data: i.data,
                    },
                )
            })
            .collect();
        let old = self.publishers.remove(aor).unwrap_or_default();
        let pairs = |m: &BTreeMap<(u32, String, u32), Instance>| -> BTreeSet<(u32, String)> {
            m.keys().map(|(c, n, _)| (*c, n.clone())).collect()
        };
        let mut changed: BTreeSet<(u32, String)> = if old.containers != containers {
            // Members moved: every watcher's container may differ (as in set_containers).
            pairs(&old.instances)
                .union(&pairs(&instances))
                .cloned()
                .collect()
        } else {
            pairs(&old.instances)
                .union(&pairs(&instances))
                .filter(|(c, n)| {
                    let of = |m: &BTreeMap<(u32, String, u32), Instance>| {
                        m.iter()
                            .filter(|((cc, nn, _), _)| cc == c && nn == n)
                            .map(|(k, v)| (k.2, v.publish_time, v.data.clone()))
                            .collect::<Vec<_>>()
                    };
                    of(&old.instances) != of(&instances)
                })
                .cloned()
                .collect()
        };
        self.publishers.insert(
            aor.to_string(),
            Publisher {
                containers,
                instances,
                ..Publisher::new()
            },
        );
        if changed.is_empty() {
            return Vec::new();
        }
        let changed = std::mem::take(&mut changed);
        self.notify_watchers(aor, &changed)
    }

    /// A watcher on another node added itself to the subscriber list of `publisher` (at home
    /// here; §3.4.5.1.3 `context`).
    pub fn add_subscriber(&mut self, publisher: &str, subscriber: &str) {
        if !self.is_local(publisher) {
            return;
        }
        let max = self.cfg.max_subscribers;
        let p = self.publisher(publisher);
        if !p.subscribers.contains_key(subscriber) && p.subscribers.len() < max {
            p.subscribers
                .insert(subscriber.to_string(), Subscriber::default());
            p.subscribers_version = p.subscribers_version.saturating_add(1);
            self.subscribers_changed.insert(publisher.to_string());
        }
    }
}
