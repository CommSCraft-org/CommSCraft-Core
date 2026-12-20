//! Home partitions. A SIP address maps to a partition by a hash of its normalised form; a
//! partition maps to a node by rendezvous (highest random weight) hashing over the nodes that
//! may own partitions. Both hashes are SHA-256 and fixed by this module: every node of every
//! version computes the same table (pinned by tests).

use sha2::{Digest, Sha256};

/// Number of partitions. Fixed for the life of an installation; changing it moves every user.
pub const PARTITIONS: u32 = 4096;

/// The normalised form of a SIP address: without `sip:`, parameters and port, lower case.
pub fn normalise(aor: &str) -> String {
    let a = aor.trim();
    let a = a
        .strip_prefix("sip:")
        .or_else(|| a.strip_prefix("SIP:"))
        .unwrap_or(a);
    let a = a.split([';', '?', '>']).next().unwrap_or("");
    a.to_ascii_lowercase()
}

fn first_u64(d: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    for (t, s) in b.iter_mut().zip(d.iter()) {
        *t = *s;
    }
    u64::from_be_bytes(b)
}

/// The home partition of a SIP address.
pub fn partition_of(aor: &str) -> u32 {
    let mut h = Sha256::new();
    h.update(b"commscraft-partition-v1\0");
    h.update(normalise(aor).as_bytes());
    let p = first_u64(&h.finalize()) % u64::from(PARTITIONS);
    u32::try_from(p).unwrap_or(0)
}

/// Rendezvous weight of `node` for `partition`.
fn weight(partition: u32, node: &str) -> u64 {
    let mut h = Sha256::new();
    h.update(b"commscraft-owner-v1\0");
    h.update(partition.to_be_bytes());
    h.update(node.as_bytes());
    first_u64(&h.finalize())
}

/// Owner of every partition for one set of nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Map {
    /// The owning nodes, sorted.
    nodes: Vec<String>,
    /// Index into `nodes` per partition.
    owner: Vec<u16>,
}

impl Map {
    /// The map for `nodes` (duplicates are ignored). Empty: nobody owns anything.
    pub fn new<I, S>(nodes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut nodes: Vec<String> = nodes.into_iter().map(|n| n.as_ref().to_string()).collect();
        nodes.sort();
        nodes.dedup();
        // At most u16::MAX nodes can be indexed; more is no supported cluster.
        nodes.truncate(usize::from(u16::MAX));
        let owner = (0..PARTITIONS)
            .map(|p| {
                nodes
                    .iter()
                    .enumerate()
                    .max_by(|(_, a), (_, b)| {
                        weight(p, a)
                            .cmp(&weight(p, b))
                            // Equal weights (practically never): the smaller name wins.
                            .then_with(|| b.cmp(a))
                    })
                    .and_then(|(i, _)| u16::try_from(i).ok())
                    .unwrap_or(0)
            })
            .collect();
        Self { nodes, owner }
    }

    /// The nodes that own partitions.
    pub fn nodes(&self) -> &[String] {
        &self.nodes
    }

    /// The node that owns `partition`, if any node is in the map.
    pub fn owner(&self, partition: u32) -> Option<&str> {
        let i = self.owner.get(usize::try_from(partition).ok()?)?;
        self.nodes.get(usize::from(*i)).map(String::as_str)
    }

    /// The home node of a SIP address.
    pub fn home(&self, aor: &str) -> Option<&str> {
        self.owner(partition_of(aor))
    }

    /// Partitions owned by `node`.
    pub fn owned_by(&self, node: &str) -> usize {
        (0..PARTITIONS)
            .filter(|p| self.owner(*p) == Some(node))
            .count()
    }

    /// Partitions whose owner differs between `self` and `other`.
    pub fn moved(&self, other: &Map) -> usize {
        (0..PARTITIONS)
            .filter(|p| self.owner(*p) != other.owner(*p))
            .count()
    }
}
