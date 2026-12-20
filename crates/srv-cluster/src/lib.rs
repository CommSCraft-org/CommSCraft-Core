//! Cluster core of the CommsCraft Server (plan §5, our own design – **inference**, no Microsoft
//! interface is involved): which node is home for a user, which nodes are alive, and the
//! messages nodes exchange. Sans-I/O: no sockets, no clock; the adapter feeds bytes and time.
//!
//! - [`partition`]: every SIP address belongs to one of [`partition::PARTITIONS`] partitions
//!   (hash of the normalised address); every partition belongs to the alive node with the highest
//!   rendezvous weight. A node that leaves hands over only its own partitions.
//! - [`membership`]: the static node list from the configuration, heartbeats, down after a
//!   timeout, draining (alive, but owns no partitions).
//! - [`proto`]: length-prefixed, versioned frames; bounded and fail-closed (SRV-SR-05, SRV-SR-21).

pub mod membership;
pub mod partition;
pub mod proto;

/// A node's identity in the cluster: 1 to 32 of `a-z`, `0-9`, `-`, not starting with `-`. The
/// adapter binds it to the node's certificate (SRV-SR-21).
pub fn valid_node_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[cfg(test)]
mod tests;
