//! Membership: the static node list from the configuration (plan §5), liveness by heartbeats,
//! draining. Partitions are owned by the nodes that are up and not draining; every change of
//! that set gives a new partition map with a higher epoch.
//!
//! Stage 1 (plan §5): no quorum. When the network splits, both sides may own the same
//! partitions until it heals; volatile state is rebuilt by the clients (re-register,
//! re-subscribe). Owner decision (2026-12-16): no quorum in stage 1; for two sites a light
//! witness node at a third place is planned, so that a majority rule becomes possible without
//! a site failure stopping everything.

use crate::partition::Map;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// This node.
    pub node: String,
    /// All nodes of the cluster, this one included.
    pub nodes: Vec<String>,
    /// Seconds between heartbeats.
    pub heartbeat: u64,
    /// A node not heard from for this many seconds is down.
    pub down_after: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Up,
    Down,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub state: State,
    pub draining: bool,
    /// Last heartbeat (seconds).
    pub last_seen: Option<u64>,
    /// Protocol version agreed with this node.
    pub version: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Up(String),
    Down(String),
    /// The partition map changed; `moved` partitions have a new owner.
    Map {
        epoch: u64,
        moved: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    BadNodeId(String),
    SelfMissing,
    BadTimers,
}

#[derive(Debug)]
pub struct Membership {
    cfg: Config,
    members: BTreeMap<String, Member>,
    map: Map,
    epoch: u64,
}

impl Membership {
    /// Every other node starts down until it is heard from; this node is up.
    pub fn new(cfg: Config) -> Result<Self, Error> {
        if let Some(bad) = cfg.nodes.iter().find(|n| !crate::valid_node_id(n)) {
            return Err(Error::BadNodeId(bad.clone()));
        }
        if !cfg.nodes.contains(&cfg.node) {
            return Err(Error::SelfMissing);
        }
        if cfg.heartbeat == 0 || cfg.down_after <= cfg.heartbeat {
            return Err(Error::BadTimers);
        }
        let members = cfg
            .nodes
            .iter()
            .map(|n| {
                let me = *n == cfg.node;
                (
                    n.clone(),
                    Member {
                        state: if me { State::Up } else { State::Down },
                        draining: false,
                        last_seen: None,
                        version: None,
                    },
                )
            })
            .collect();
        let map = Map::new([cfg.node.as_str()]);
        Ok(Self {
            cfg,
            members,
            map,
            epoch: 1,
        })
    }

    pub fn node(&self) -> &str {
        &self.cfg.node
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    pub fn map(&self) -> &Map {
        &self.map
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn member(&self, node: &str) -> Option<&Member> {
        self.members.get(node)
    }

    /// The other nodes (for the adapter: whom to connect to).
    pub fn peers(&self) -> impl Iterator<Item = &str> {
        self.members
            .keys()
            .map(String::as_str)
            .filter(move |n| *n != self.cfg.node)
    }

    /// Is `aor` at home on this node?
    pub fn is_home(&self, aor: &str) -> bool {
        self.map.home(aor) == Some(self.cfg.node.as_str())
    }

    fn remap(&mut self, out: &mut Vec<Change>) {
        let owners = self
            .members
            .iter()
            .filter(|(_, m)| m.state == State::Up && !m.draining)
            .map(|(n, _)| n.as_str());
        let map = Map::new(owners);
        if map != self.map {
            let moved = self.map.moved(&map);
            self.map = map;
            self.epoch = self.epoch.saturating_add(1);
            out.push(Change::Map {
                epoch: self.epoch,
                moved,
            });
        }
    }

    /// A heartbeat from `node` (authenticated by the adapter). Unknown nodes are ignored.
    pub fn on_heartbeat(
        &mut self,
        node: &str,
        version: u16,
        draining: bool,
        now: u64,
    ) -> Vec<Change> {
        let mut out = Vec::new();
        if node == self.cfg.node {
            return out;
        }
        let Some(m) = self.members.get_mut(node) else {
            return out;
        };
        m.last_seen = Some(now);
        m.version = Some(version);
        let was = (m.state, m.draining);
        m.state = State::Up;
        m.draining = draining;
        if was.0 == State::Down {
            out.push(Change::Up(node.to_string()));
        }
        if was != (State::Up, draining) {
            self.remap(&mut out);
        }
        out
    }

    /// The connection to `node` ended: it is down at once (a new connection brings it back).
    pub fn on_lost(&mut self, node: &str) -> Vec<Change> {
        let mut out = Vec::new();
        if let Some(m) = self.members.get_mut(node) {
            if node != self.cfg.node && m.state == State::Up {
                m.state = State::Down;
                out.push(Change::Down(node.to_string()));
                self.remap(&mut out);
            }
        }
        out
    }

    /// This node starts or stops draining (maintenance): it keeps serving its connections but
    /// hands its partitions to the others; the adapter tells the peers in the next heartbeat.
    pub fn set_draining(&mut self, draining: bool) -> Vec<Change> {
        let mut out = Vec::new();
        let node = self.cfg.node.clone();
        if let Some(m) = self.members.get_mut(&node) {
            if m.draining != draining {
                m.draining = draining;
                self.remap(&mut out);
            }
        }
        out
    }

    pub fn draining(&self) -> bool {
        self.members.get(&self.cfg.node).is_some_and(|m| m.draining)
    }

    /// Timers: nodes not heard from within `down_after` are down.
    pub fn tick(&mut self, now: u64) -> Vec<Change> {
        let mut out = Vec::new();
        let limit = self.cfg.down_after;
        let me = self.cfg.node.clone();
        let mut changed = false;
        for (n, m) in &mut self.members {
            if *n == me || m.state == State::Down {
                continue;
            }
            if m.last_seen.is_none_or(|t| now.saturating_sub(t) >= limit) {
                m.state = State::Down;
                out.push(Change::Down(n.clone()));
                changed = true;
            }
        }
        if changed {
            self.remap(&mut out);
        }
        out
    }
}
