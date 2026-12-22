//! The TURN relay ([MS-TURN] 20250520 on draft-rosenberg-midcom-turn-08), sans-I/O: messages
//! from clients and packets from peers go in, packets to send and audit events come out. UDP
//! clients with IPv4 relays (SRV-SR-25).
//!
//! Evidence: framing and verification §3.1.8–3.1.10 (pp. 38–39); digest challenge with
//! long-term credentials §3.1.12 (p. 39); MESSAGE-INTEGRITY §2.2.2.3 (pp. 23–25); Allocate
//! §3.3.5.1 (pp. 45–47) on turn-08 §7.2; Send §3.3.5.2 (p. 47) on turn-08 §7.3; Set Active
//! Destination §3.3.5.3 (pp. 47–48) on turn-08 §7.5; data on the relay §3.3.5.4 (p. 48) on
//! turn-08 §7.4; raw data from the client §3.3.5.5 (p. 48) on turn-08 §7.6; lifetime §3.3.6
//! (p. 48) on turn-08 §7.7; MS-Sequence Number §2.2.2.21 (pp. 34–35).
//!
//! Security by design (SRV-SR-25):
//! - only tokens of our Media Relay Authentication Service open an allocation; HMAC-SHA-256
//!   integrity (MS-Version ≥ 3) unless SHA-1 is allowed by configuration;
//! - nonces are bound to the client's address and expire; sequence numbers stop replays;
//! - unauthenticated challenges are rate-limited per source (no amplification at scale);
//! - peers: never loopback, unspecified, multicast, broadcast, link-local, the relay's own
//!   service ports or configured networks; at most a configured number of permissions;
//! - allocations per user and in all, a bandwidth cap per allocation, idle allocations expire;
//! - everything malformed is dropped without an answer.

use crate::token::Keys;
use commscraft_stun::{self as stun, Integrity, Message};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use zeroize::Zeroizing;

pub const ALLOCATE: u16 = 0x0003;
pub const ALLOCATE_RESPONSE: u16 = 0x0103;
pub const ALLOCATE_ERROR: u16 = 0x0113;
pub const SEND: u16 = 0x0004;
pub const DATA_INDICATION: u16 = 0x0115;
pub const SET_ACTIVE_DESTINATION: u16 = 0x0006;
pub const SET_ACTIVE_DESTINATION_RESPONSE: u16 = 0x0106;
pub const SET_ACTIVE_DESTINATION_ERROR: u16 = 0x0116;
/// UNKNOWN-ATTRIBUTES (STUN-02 §10.2.10; [MS-TURN] §2.2.2.5, p. 25).
pub const UNKNOWN_ATTRIBUTES: u16 = 0x000A;

/// The version we announce: MS-ICE2 with HMAC-SHA-256 (§2.2.2.17, pp. 32–33); 4 when the
/// relay also has IPv6 addresses (`Config::ipv6`). Not 5/6: no multiplexed TURN.
pub const OUR_VERSION: u32 = 3;
pub const OUR_VERSION_IPV6: u32 = 4;
/// Nonces stay valid this long (seconds; our choice).
pub const NONCE_SECONDS: u64 = 3600;
/// Responses kept per allocation to answer retransmissions (turn-08 retransmits the request).
const KEPT_RESPONSES: usize = 4;
/// Attributes a request may carry with types up to 0x7fff (turn-08 §7.2.2: others → 420).
const KNOWN: [u16; 11] = [
    stun::USERNAME,
    stun::MESSAGE_INTEGRITY,
    stun::LIFETIME,
    stun::MS_MAGIC_COOKIE,
    stun::BANDWIDTH,
    stun::DESTINATION_ADDRESS,
    stun::REMOTE_ADDRESS,
    stun::DATA,
    stun::NONCE,
    stun::REALM,
    stun::REQUESTED_ADDRESS_FAMILY,
];

/// Where a client message came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Client {
    /// A UDP datagram: the client's address and the listener address it reached.
    Udp {
        remote: SocketAddr,
        local: SocketAddr,
    },
    /// One message of a TLS-over-TCP connection (RFC 8656 §3.1): RFC 8656 only, ChannelData
    /// padded (§12.5); the adapter cuts the stream with [`frame_len`].
    Tls {
        remote: SocketAddr,
        local: SocketAddr,
    },
}

impl Client {
    fn remote(&self) -> SocketAddr {
        match self {
            Client::Udp { remote, .. } | Client::Tls { remote, .. } => *remote,
        }
    }

    fn is_stream(&self) -> bool {
        matches!(self, Client::Tls { .. })
    }
}

/// Opens and closes relay ports (the adapter binds sockets).
pub trait Ports {
    /// A new relay transport address of the configured IPv4 (`v6` false) or IPv6 address, or
    /// `None` when none is free.
    fn open(&mut self, v6: bool) -> Option<SocketAddr>;
    fn close(&mut self, relay: SocketAddr);
}

/// Random bytes for connection IDs.
pub trait Random {
    fn fill(&mut self, out: &mut [u8]);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The Realm of the digest challenge (§2.2.2.14, p. 30: the provider's domain name).
    pub realm: String,
    /// Allocation lifetime in seconds without a LIFETIME attribute, and the most granted.
    pub lifetime: u32,
    pub max_lifetime: u32,
    pub max_allocations: usize,
    /// Allocations per user (by the token's identity hash).
    pub max_per_user: usize,
    /// Permissions (peer addresses) per allocation.
    pub max_permissions: usize,
    /// Peak bandwidth per allocation and direction in kbit/s (BANDWIDTH, turn-08 §7.2.2).
    pub kbps: u32,
    /// Accept clients without HMAC-SHA-256 (MS-Version < 3). Off: they are refused.
    pub allow_sha1: bool,
    /// The relay's own service ports on its address (never a peer).
    pub service_ports: Vec<u16>,
    /// Networks peers must not be in, besides the built-in ones.
    pub deny: Vec<(IpAddr, u8)>,
    /// Challenges per source address and second (unauthenticated answers).
    pub challenges_per_second: u32,
    /// The relay also has an IPv6 address (`Ports::open(true)`): clients of MS-Version 4 get
    /// IPv6 relayed addresses ([MS-TURN] §3.3.5.1, pp. 45–46).
    pub ipv6: bool,
    /// Also serve TURN after RFC 8656 on the same listener (SRV-SR-33). Off: RFC-form requests
    /// are dropped; existing RFC allocations run out.
    pub rfc8656: bool,
    /// The longest token lifetime in seconds (MRAS `lifetime_minutes`): how long a revoked
    /// identity is remembered (SRV-SR-34; afterwards every token issued before has run out).
    pub token_lifetime: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            realm: "commscraft".into(),
            lifetime: 600,
            max_lifetime: 3600,
            max_allocations: 10_000,
            max_per_user: 32,
            max_permissions: 64,
            kbps: 20_000,
            allow_sha1: false,
            service_ports: Vec::new(),
            deny: Vec::new(),
            challenges_per_second: 20,
            ipv6: false,
            rfc8656: true,
            token_lifetime: 480 * 60,
        }
    }
}

/// What happened, for the audit log (never credentials).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Allocated {
        identity: [u8; 12],
        client: SocketAddr,
        relay: SocketAddr,
        /// The IPv6 relay of an allocation for both families.
        relay6: Option<SocketAddr>,
        lifetime: u32,
    },
    Freed {
        identity: [u8; 12],
        relay: SocketAddr,
        why: &'static str,
        up: u64,
        down: u64,
    },
    /// An authenticated request failed (at most one per source and minute).
    Refused { client: SocketAddr, code: u16 },
    /// A peer address was refused by policy (at most one per allocation and minute).
    PeerDenied {
        identity: [u8; 12],
        peer: SocketAddr,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    ToClient(Client, Vec<u8>),
    /// A packet from a relay address to a peer.
    ToPeer {
        relay: SocketAddr,
        peer: SocketAddr,
        data: Vec<u8>,
    },
    Audit(Event),
}

/// Counters for metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub allocations: u64,
    pub refused: u64,
    pub dropped: u64,
    pub peers_denied: u64,
    pub over_bandwidth: u64,
}

impl Alloc {
    /// The relayed address of `peer`'s family (an allocation for both has one each).
    fn relay_for(&self, peer: SocketAddr) -> SocketAddr {
        match self.relay6 {
            Some(r6) if peer.is_ipv6() && !self.relay.is_ipv6() => r6,
            _ => self.relay,
        }
    }
}

struct Bucket {
    tokens: u64,
    at: u64,
}

impl Bucket {
    /// Takes `n` bytes if the rate allows (`per_ms` bytes per millisecond, one second burst).
    fn take(&mut self, n: usize, per_ms: u64, now: u64) -> bool {
        let cap = per_ms.saturating_mul(1000);
        let add = now.saturating_sub(self.at).saturating_mul(per_ms);
        self.tokens = self.tokens.saturating_add(add).min(cap);
        self.at = now;
        let n = n as u64;
        if self.tokens >= n {
            self.tokens -= n;
            true
        } else {
            false
        }
    }
}

struct Alloc {
    relay: SocketAddr,
    /// The IPv6 relayed address of an allocation for both families (MS-Alternate Mapped
    /// Address, §2.2.2.23, p. 37).
    relay6: Option<SocketAddr>,
    username: Vec<u8>,
    identity: [u8; 12],
    token_expires: u64,
    sha256: bool,
    /// The key of the current nonce and the one before (Sends keep the old one until the
    /// client's next refresh brings the new nonce).
    key: Zeroizing<Vec<u8>>,
    old_key: Option<Zeroizing<Vec<u8>>>,
    nonce: Vec<u8>,
    connection: [u8; 20],
    seq_high: u32,
    seq_seen: u64,
    seq_started: bool,
    /// Permitted peer IP addresses and the peers sent to (external 5-tuples).
    permissions: Vec<IpAddr>,
    peers: Vec<SocketAddr>,
    active: Option<SocketAddr>,
    lifetime: u32,
    timer_at: u64,
    active_since_timer: bool,
    up: Bucket,
    down: Bucket,
    bytes_up: u64,
    bytes_down: u64,
    responses: VecDeque<([u8; 16], Vec<u8>)>,
    denied_logged: u64,
    /// The RFC 8656 state; `None` for an MS-TURN allocation.
    rfc: Option<rfc::Rfc>,
}

struct Limiter {
    map: HashMap<IpAddr, (u64, u32)>,
    max: usize,
}

impl Limiter {
    fn new(max: usize) -> Self {
        Self {
            map: HashMap::new(),
            max,
        }
    }
    /// Counts one event of `ip` in the window `[start, start + window)`; true while at most
    /// `limit` events happened in it.
    fn allow(&mut self, ip: IpAddr, now: u64, window: u64, limit: u32) -> bool {
        if self.map.len() >= self.max && !self.map.contains_key(&ip) {
            self.map
                .retain(|_, (start, _)| now.saturating_sub(*start) < window);
            if self.map.len() >= self.max {
                return false;
            }
        }
        let e = self.map.entry(ip).or_insert((now, 0));
        if now.saturating_sub(e.0) >= window {
            *e = (now, 0);
        }
        e.1 = e.1.saturating_add(1);
        e.1 <= limit
    }
}

/// An authenticated request: who, until when, and the key of its integrity.
struct Proof {
    user: Vec<u8>,
    identity: [u8; 12],
    expires: u64,
    key: Zeroizing<Vec<u8>>,
    sha256: bool,
    nonce: Vec<u8>,
}

pub struct Turn {
    cfg: Config,
    keys: Keys,
    nonce_key: Zeroizing<[u8; 32]>,
    allocs: HashMap<Client, Alloc>,
    by_relay: HashMap<SocketAddr, Client>,
    per_user: HashMap<[u8; 12], usize>,
    challenges: Limiter,
    refusals: Limiter,
    stats: Stats,
    /// SRV-SR-34: identity hashes whose tokens are refused → when that ends (Unix seconds).
    revoked: HashMap<[u8; 12], u64>,
    /// More revocations than [`MAX_REVOKED`] at once: every token is refused until then (fail
    /// closed; clients fetch new tokens, which a disabled account no longer gets).
    refuse_all_until: u64,
}

/// Revoked identity hashes remembered at most (two per user and key at 100 000 users is far
/// below; reaching it refuses all tokens for one token lifetime rather than forget one).
const MAX_REVOKED: usize = 1_000_000;

fn be32(v: &[u8]) -> Option<u32> {
    <[u8; 4]>::try_from(v).ok().map(u32::from_be_bytes)
}

/// A TURN message: at least 28 bytes with the MS magic cookie as the first attribute (turn-08
/// §7.2.3: bytes 25–28; §3.1.10).
pub fn is_turn(p: &[u8]) -> bool {
    p.len() >= 28
        && p.first().is_some_and(|b| b & 0xC0 == 0)
        && p.get(20..24) == Some(&[0x00, 0x0F, 0x00, 0x04][..])
        && p.get(24..28) == Some(&stun::MS_MAGIC_COOKIE_VALUE.to_be_bytes()[..])
}

fn unquoted(v: &[u8]) -> &[u8] {
    match v {
        [b'"', inner @ .., b'"'] => inner,
        _ => v,
    }
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    use hmac::{Hmac, KeyInit, Mac};
    let Ok(mut m) = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key) else {
        return [0; 32];
    };
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// A peer the relay must never send to (SRV-SR-25).
fn forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || v.is_broadcast()
                || v.is_link_local()
                || v.octets().first() == Some(&0)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (s.first().is_some_and(|s| s & 0xffc0 == 0xfe80))
                || v.to_ipv4_mapped().is_some()
                // IPv4-compatible ::a.b.c.d ([RFC 4291] §2.5.5.1, deprecated): never a peer.
                || s.get(..6) == Some(&[0; 6])
                // IPv4 inside IPv6 that a translator or relay on the way would reach: the
                // well-known NAT64 prefix 64:ff9b::/96 ([RFC 6052] §2.1), the local-use
                // 64:ff9b:1::/48 ([RFC 8215]) and 6to4 2002::/16 ([RFC 3056] §2) – refused
                // as a whole (inference: the relay cannot know what the translator allows,
                // and `deny` lists IPv4 networks).
                || s.get(..2) == Some(&[0x64, 0xff9b])
                || s.first() == Some(&0x2002)
        }
    }
}

fn in_net(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let bits = u32::from(bits.min(32));
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let bits = u32::from(bits.min(128));
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

impl Turn {
    /// `nonce_key`: random per process (nonces need not survive a restart).
    pub fn new(cfg: Config, keys: Keys, nonce_key: [u8; 32]) -> Self {
        Self {
            cfg,
            keys,
            nonce_key: Zeroizing::new(nonce_key),
            allocs: HashMap::new(),
            by_relay: HashMap::new(),
            per_user: HashMap::new(),
            challenges: Limiter::new(100_000),
            refusals: Limiter::new(100_000),
            stats: Stats::default(),
            revoked: HashMap::new(),
            refuse_all_until: 0,
        }
    }

    /// SRV-SR-34: the directory no longer allows `revoked` (account disabled or deleted) and
    /// allows `restored` again. Tokens of a revoked identity are refused from now on and its
    /// allocations are freed at once; a restored one's tokens count again. A revocation is
    /// remembered for one token lifetime: afterwards no token issued before it is valid.
    pub fn revoke(
        &mut self,
        revoked: &[String],
        restored: &[String],
        now_ms: u64,
        ports: &mut dyn Ports,
    ) -> Vec<Out> {
        let now_s = now_ms / 1000;
        let until = now_s.saturating_add(self.cfg.token_lifetime);
        for id in restored {
            for h in self.keys.identity_hashes(id) {
                self.revoked.remove(&h);
            }
        }
        let mut hashes = Vec::new();
        for id in revoked {
            hashes.extend(self.keys.identity_hashes(id));
        }
        for h in &hashes {
            if self.revoked.len() >= MAX_REVOKED && !self.revoked.contains_key(h) {
                self.refuse_all_until = until;
                break;
            }
            self.revoked.insert(*h, until);
        }
        let gone: Vec<Client> = self
            .allocs
            .iter()
            .filter(|(_, a)| hashes.contains(&a.identity))
            .map(|(c, _)| *c)
            .collect();
        let mut out = Vec::new();
        for c in gone {
            out.extend(self.free(c, "account revoked", ports));
        }
        out
    }

    /// A token of a revoked identity (SRV-SR-34).
    fn token_revoked(&self, identity: &[u8; 12], now_s: u64) -> bool {
        now_s < self.refuse_all_until || self.revoked.get(identity).is_some_and(|u| now_s < *u)
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    pub fn allocations(&self) -> usize {
        self.allocs.len()
    }

    fn nonce(&self, client: SocketAddr, now_s: u64) -> Vec<u8> {
        let expires = now_s.saturating_add(NONCE_SECONDS);
        let mac = hmac(
            self.nonce_key.as_slice(),
            &[&expires.to_be_bytes(), client.to_string().as_bytes()],
        );
        let mut s = format!("\"{expires:016x}");
        for b in mac.get(..12).unwrap_or(&[]) {
            s.push_str(&format!("{b:02x}"));
        }
        s.push('"');
        s.into_bytes()
    }

    /// `Some(true)` valid, `Some(false)` ours but expired, `None` not ours.
    fn nonce_valid(&self, nonce: &[u8], client: SocketAddr, now_s: u64) -> Option<bool> {
        let text = std::str::from_utf8(unquoted(nonce)).ok()?;
        if text.len() != 40 {
            return None;
        }
        let expires = u64::from_str_radix(text.get(..16)?, 16).ok()?;
        let mac = hmac(
            self.nonce_key.as_slice(),
            &[&expires.to_be_bytes(), client.to_string().as_bytes()],
        );
        let mut want = String::new();
        for b in mac.get(..12)? {
            want.push_str(&format!("{b:02x}"));
        }
        use subtle::ConstantTimeEq;
        if !bool::from(want.as_bytes().ct_eq(text.get(16..)?.as_bytes())) {
            return None;
        }
        Some(expires > now_s)
    }

    fn quoted_realm(&self) -> Vec<u8> {
        format!("\"{}\"", self.cfg.realm).into_bytes()
    }

    fn base(kind: u16, transaction: [u8; 16]) -> Message {
        let mut m = Message::new(kind, transaction);
        m.push(
            stun::MS_MAGIC_COOKIE,
            stun::MS_MAGIC_COOKIE_VALUE.to_be_bytes().to_vec(),
        );
        m
    }

    /// An unauthenticated error with a fresh challenge (§3.3.5.1 step 2).
    fn challenge(&mut self, req: &Message, client: Client, code: u16, now_ms: u64) -> Vec<Out> {
        let src = client.remote();
        // Loopback is this host's own processes (the A/V MCU allocating for its legs): no
        // amplification there, and a burst of joins must not starve.
        if !src.ip().is_loopback()
            && !self
                .challenges
                .allow(src.ip(), now_ms / 1000, 1, self.cfg.challenges_per_second)
        {
            self.stats.dropped += 1;
            return Vec::new();
        }
        let error = if req.kind == SET_ACTIVE_DESTINATION {
            SET_ACTIVE_DESTINATION_ERROR
        } else {
            ALLOCATE_ERROR
        };
        let mut m = Self::base(error, req.transaction);
        m.push(stun::ERROR_CODE, stun::encode_error(code, reason(code)));
        m.push(stun::REALM, self.quoted_realm());
        m.push(stun::NONCE, self.nonce(src, now_ms / 1000));
        m.push(stun::MS_VERSION, OUR_VERSION.to_be_bytes().to_vec());
        m.encode()
            .map(|b| vec![Out::ToClient(client, b)])
            .unwrap_or_default()
    }

    fn refusal_event(&mut self, src: SocketAddr, code: u16, now_ms: u64) -> Vec<Out> {
        self.stats.refused += 1;
        if self.refusals.allow(src.ip(), now_ms / 1000, 60, 1) {
            vec![Out::Audit(Event::Refused { client: src, code })]
        } else {
            Vec::new()
        }
    }

    fn error_plain(
        req: &Message,
        kind: u16,
        code: u16,
        extra: Option<(u16, Vec<u8>)>,
    ) -> Option<Vec<u8>> {
        let mut m = Self::base(kind, req.transaction);
        m.push(stun::ERROR_CODE, stun::encode_error(code, reason(code)));
        if let Some((k, v)) = extra {
            m.push(k, v);
        }
        m.encode().ok()
    }

    /// A message from a client (one UDP datagram). `now_ms` in milliseconds.
    pub fn on_client(
        &mut self,
        client: Client,
        p: &[u8],
        now_ms: u64,
        ports: &mut dyn Ports,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        // RFC 8656 (SRV-SR-33): a 5-tuple with an RFC allocation, or a new one in the RFC
        // format. A 5-tuple with an MS-TURN allocation keeps its raw data raw (ICE checks to
        // the active destination are RFC 5389 messages).
        let ms = self.allocs.get(&client).is_some_and(|a| a.rfc.is_none());
        // A TLS connection carries RFC 8656 only (SRV-SR-33); without it, nothing.
        if client.is_stream() {
            if !self.cfg.rfc8656 {
                self.stats.dropped += 1;
                return Vec::new();
            }
            return self.rfc_from_client(client, p, now_ms, ports);
        }
        if self.has_rfc(&client) || (self.cfg.rfc8656 && !ms && rfc::is_rfc_stun(p)) {
            return self.rfc_from_client(client, p, now_ms, ports);
        }
        if !is_turn(p) {
            return self.raw_from_client(client, p, now_ms);
        }
        let Ok(req) = Message::decode(p) else {
            self.stats.dropped += 1;
            return Vec::new();
        };
        // §3.1.10: the MS form only (128-bit transaction ID, no padding), magic cookie first.
        if req.format() != stun::Format::Legacy
            || req.attributes.first().map(|a| a.kind) != Some(stun::MS_MAGIC_COOKIE)
        {
            self.stats.dropped += 1;
            return Vec::new();
        }
        // A retransmission of an answered request: the same answer again.
        if let Some(a) = self.allocs.get(&client) {
            if let Some((_, r)) = a.responses.iter().find(|(t, _)| *t == req.transaction) {
                return vec![Out::ToClient(client, r.clone())];
            }
        }
        match req.kind {
            ALLOCATE => self.allocate(&req, p, client, now_ms, ports, rng),
            SEND => self.send(&req, p, client, now_ms),
            SET_ACTIVE_DESTINATION => self.set_active(&req, p, client, now_ms),
            _ => {
                self.stats.dropped += 1;
                Vec::new()
            }
        }
    }

    /// Checks the authentication of a request on an allocation (or for a new one).
    /// `Err(code)`: the error to answer (`0`: drop silently).
    fn key_for(
        &self,
        req: &Message,
        p: &[u8],
        client: SocketAddr,
        now_s: u64,
        fresh_nonce: bool,
    ) -> Result<Proof, u16> {
        let user = req.get(stun::USERNAME).ok_or(432u16)?;
        let realm = req.get(stun::REALM).ok_or(434u16)?;
        let nonce = req.get(stun::NONCE).ok_or(435u16)?;
        if realm.len() > 128 || nonce.len() > 128 || user.len() > 512 {
            return Err(400);
        }
        let v = self.keys.verify(user, now_s).ok_or(436u16)?;
        if self.token_revoked(&v.identity, now_s) {
            return Err(436);
        }
        match self.nonce_valid(nonce, client, now_s) {
            Some(true) => {}
            Some(false) if !fresh_nonce => {}
            _ => return Err(438),
        }
        let version = req.get(stun::MS_VERSION).and_then(be32).unwrap_or(0);
        let sha256 = version >= 3 && OUR_VERSION >= 3;
        if !sha256 && !self.cfg.allow_sha1 {
            return Err(400);
        }
        let realm = unquoted(realm);
        let key: Zeroizing<Vec<u8>> = if sha256 {
            Zeroizing::new(stun::ms_turn_sha256_key(nonce, &v.password, user, realm).to_vec())
        } else {
            Zeroizing::new(stun::long_term_key(user, realm, &v.password).to_vec())
        };
        let integrity = if sha256 {
            Integrity::LegacySha256(&key)
        } else {
            Integrity::LegacySha1(&key)
        };
        stun::verify_integrity(p, integrity).map_err(|_| 431u16)?;
        Ok(Proof {
            user: user.to_vec(),
            identity: v.identity,
            expires: v.expires,
            key,
            sha256,
            nonce: nonce.to_vec(),
        })
    }

    fn sign(alloc: &Alloc, m: &Message) -> Option<Vec<u8>> {
        let integrity = if alloc.sha256 {
            Integrity::LegacySha256(&alloc.key)
        } else {
            Integrity::LegacySha1(&alloc.key)
        };
        stun::with_integrity(m.encode().ok()?, integrity).ok()
    }

    /// The MS-Sequence Number check (§2.2.2.21): the connection ID echoed, the number not seen
    /// before (a window of 64 tolerates reordering).
    fn sequence_ok(alloc: &mut Alloc, req: &Message) -> bool {
        let Some(v) = req.get(stun::MS_SEQUENCE_NUMBER) else {
            return false;
        };
        let (Some(id), Some(n)) = (v.get(..20), v.get(20..24).and_then(be32)) else {
            return false;
        };
        if v.len() != 24 || id != alloc.connection {
            return false;
        }
        if !alloc.seq_started || n > alloc.seq_high {
            let shift = n.wrapping_sub(alloc.seq_high);
            alloc.seq_seen = if !alloc.seq_started || shift >= 64 {
                1
            } else {
                (alloc.seq_seen << shift) | 1
            };
            alloc.seq_high = n;
            alloc.seq_started = true;
            return true;
        }
        let back = alloc.seq_high - n;
        if back >= 64 || alloc.seq_seen & (1 << back) != 0 {
            return false;
        }
        alloc.seq_seen |= 1 << back;
        true
    }

    fn unknown(req: &Message) -> Vec<u16> {
        let mut u: Vec<u16> = req
            .attributes
            .iter()
            .map(|a| a.kind)
            .filter(|k| *k <= 0x7fff && !KNOWN.contains(k))
            .collect();
        u.dedup();
        u.truncate(16);
        u
    }

    fn allocate(
        &mut self,
        req: &Message,
        p: &[u8],
        client: Client,
        now_ms: u64,
        ports: &mut dyn Ports,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let now_s = now_ms / 1000;
        let src = client.remote();
        // §3.3.5.1: without integrity the digest challenge.
        if req.get(stun::MESSAGE_INTEGRITY).is_none() {
            return self.challenge(req, client, 401, now_ms);
        }
        let Proof {
            user,
            identity,
            expires: token_expires,
            key,
            sha256,
            nonce,
        } = match self.key_for(req, p, src, now_s, true) {
            Ok(k) => k,
            Err(code @ (431 | 432 | 434 | 435 | 436 | 438)) => {
                let mut out = self.challenge(req, client, code, now_ms);
                out.extend(self.refusal_event(src, code, now_ms));
                return out;
            }
            Err(code) => {
                let mut out = Vec::new();
                if let Some(b) = Self::error_plain(req, ALLOCATE_ERROR, code, None) {
                    out.push(Out::ToClient(client, b));
                }
                out.extend(self.refusal_event(src, code, now_ms));
                return out;
            }
        };
        // turn-08 §7.2.2: unknown comprehension-required attributes → 420.
        let unknown = Self::unknown(req);
        if !unknown.is_empty() {
            let mut v: Vec<u8> = unknown.iter().flat_map(|k| k.to_be_bytes()).collect();
            if unknown.len() % 2 == 1 {
                v.extend_from_slice(&unknown.first().copied().unwrap_or(0).to_be_bytes());
            }
            return Self::error_plain(req, ALLOCATE_ERROR, 420, Some((UNKNOWN_ATTRIBUTES, v)))
                .map(|b| vec![Out::ToClient(client, b)])
                .unwrap_or_default();
        }
        let requested = req.get(stun::LIFETIME).and_then(be32);
        let version = if self.cfg.ipv6 {
            OUR_VERSION_IPV6
        } else {
            OUR_VERSION
        };
        if let Some(a) = self.allocs.get_mut(&client) {
            // turn-08 §7.2.3: a subsequent request on the allocation, with its credentials.
            if a.username != user {
                let mut out = Vec::new();
                if let Some(b) = Self::error_plain(req, ALLOCATE_ERROR, 441, None) {
                    out.push(Out::ToClient(client, b));
                }
                out.extend(self.refusal_event(src, 441, now_ms));
                return out;
            }
            if !Self::sequence_ok(a, req) {
                self.stats.dropped += 1;
                return Vec::new();
            }
            if a.nonce != nonce {
                a.old_key = Some(std::mem::replace(&mut a.key, key));
                a.nonce = nonce;
            }
            a.token_expires = token_expires;
            if requested == Some(0) {
                // §2.2.2.6 (p. 26): lifetime 0 tears it down.
                let mut m = Self::base(ALLOCATE_RESPONSE, req.transaction);
                m.push(stun::LIFETIME, 0u32.to_be_bytes().to_vec());
                let reply = Self::sign(a, &m);
                let mut out = Vec::new();
                if let Some(b) = reply {
                    out.push(Out::ToClient(client, b));
                }
                out.extend(self.free(client, "torn down", ports));
                return out;
            }
            let lifetime = requested
                .unwrap_or(self.cfg.lifetime)
                .min(self.cfg.max_lifetime)
                .max(1);
            a.lifetime = lifetime;
            a.timer_at = now_s.saturating_add(u64::from(lifetime));
            a.active_since_timer = false;
            let mut m = Self::base(ALLOCATE_RESPONSE, req.transaction);
            m.push(stun::MS_VERSION, version.to_be_bytes().to_vec());
            m.push(stun::MAPPED_ADDRESS, stun::encode_address(a.relay));
            if let Some(r6) = a.relay6 {
                m.push(stun::MS_ALTERNATE_MAPPED_ADDRESS, stun::encode_address(r6));
            }
            m.push(
                stun::MS_XOR_MAPPED_ADDRESS,
                stun::encode_xor_address(src, &req.transaction),
            );
            m.push(stun::LIFETIME, lifetime.to_be_bytes().to_vec());
            m.push(stun::BANDWIDTH, self.cfg.kbps.to_be_bytes().to_vec());
            let Some(b) = Self::sign(a, &m) else {
                return Vec::new();
            };
            a.responses.push_back((req.transaction, b.clone()));
            while a.responses.len() > KEPT_RESPONSES {
                a.responses.pop_front();
            }
            return vec![Out::ToClient(client, b)];
        }
        // An initial request (turn-08 §7.2.2). Lifetime 0 on nothing: nothing to do.
        if requested == Some(0) {
            return Vec::new();
        }
        // §3.3.5.1 (pp. 45–46): up to MS-Version 3 IPv4; from 4 the Requested Address Family
        // (§2.2.2.15, p. 31) picks one, without it both families the relay has. A family the
        // relay does not have (or an unknown one) → 500 Server Error.
        let client_version = req.get(stun::MS_VERSION).and_then(be32).unwrap_or(0);
        let raf = req
            .get(stun::REQUESTED_ADDRESS_FAMILY)
            .map(|v| v.first().copied().unwrap_or(0));
        let (want4, want6) = match (client_version >= 4, raf) {
            (false, _) => (true, false),
            (true, Some(1)) => (true, false),
            (true, Some(2)) => (false, true),
            (true, Some(_)) => (false, false),
            (true, None) => (true, self.cfg.ipv6),
        };
        if (!want4 && !want6) || (want6 && !self.cfg.ipv6) {
            return Self::error_plain(req, ALLOCATE_ERROR, 500, None)
                .map(|b| vec![Out::ToClient(client, b)])
                .unwrap_or_default();
        }
        let users = self.per_user.get(&identity).copied().unwrap_or(0);
        if self.allocs.len() >= self.cfg.max_allocations || users >= self.cfg.max_per_user {
            // §3.3.5.1 (pp. 46–47): no alternate server known → 500.
            let mut out = Vec::new();
            if let Some(b) = Self::error_plain(req, ALLOCATE_ERROR, 500, None) {
                out.push(Out::ToClient(client, b));
            }
            out.extend(self.refusal_event(src, 500, now_ms));
            return out;
        }
        let Some(relay) = ports.open(!want4) else {
            return Self::error_plain(req, ALLOCATE_ERROR, 500, None)
                .map(|b| vec![Out::ToClient(client, b)])
                .unwrap_or_default();
        };
        // Both families: without a free IPv6 port the client still gets IPv4 (inference: a
        // working relay matters more than the second family; the client asked for no family).
        let relay6 = if want4 && want6 {
            ports.open(true)
        } else {
            None
        };
        let lifetime = requested
            .unwrap_or(self.cfg.lifetime)
            .min(self.cfg.max_lifetime)
            .max(1);
        let mut connection = [0u8; 20];
        rng.fill(&mut connection);
        let per_ms = u64::from(self.cfg.kbps) / 8;
        let mut a = Alloc {
            relay,
            relay6,
            username: user,
            identity,
            token_expires,
            sha256,
            key,
            old_key: None,
            nonce,
            connection,
            seq_high: 0,
            seq_seen: 0,
            seq_started: false,
            permissions: Vec::new(),
            peers: Vec::new(),
            active: None,
            lifetime,
            timer_at: now_s.saturating_add(u64::from(lifetime)),
            active_since_timer: false,
            up: Bucket {
                tokens: per_ms.saturating_mul(1000),
                at: now_ms,
            },
            down: Bucket {
                tokens: per_ms.saturating_mul(1000),
                at: now_ms,
            },
            bytes_up: 0,
            bytes_down: 0,
            responses: VecDeque::new(),
            denied_logged: 0,
            rfc: None,
        };
        let mut m = Self::base(ALLOCATE_RESPONSE, req.transaction);
        m.push(stun::MS_VERSION, version.to_be_bytes().to_vec());
        m.push(stun::MAPPED_ADDRESS, stun::encode_address(relay));
        if let Some(r6) = relay6 {
            m.push(stun::MS_ALTERNATE_MAPPED_ADDRESS, stun::encode_address(r6));
        }
        m.push(
            stun::MS_XOR_MAPPED_ADDRESS,
            stun::encode_xor_address(src, &req.transaction),
        );
        m.push(stun::LIFETIME, lifetime.to_be_bytes().to_vec());
        m.push(stun::BANDWIDTH, self.cfg.kbps.to_be_bytes().to_vec());
        let mut seq = connection.to_vec();
        seq.extend_from_slice(&0u32.to_be_bytes());
        m.push(stun::MS_SEQUENCE_NUMBER, seq);
        let Some(b) = Self::sign(&a, &m) else {
            ports.close(relay);
            if let Some(r6) = relay6 {
                ports.close(r6);
            }
            return Vec::new();
        };
        a.responses.push_back((req.transaction, b.clone()));
        self.allocs.insert(client, a);
        self.by_relay.insert(relay, client);
        if let Some(r6) = relay6 {
            self.by_relay.insert(r6, client);
        }
        *self.per_user.entry(identity).or_insert(0) += 1;
        self.stats.allocations += 1;
        vec![
            Out::ToClient(client, b),
            Out::Audit(Event::Allocated {
                identity,
                client: src,
                relay,
                relay6,
                lifetime,
            }),
        ]
    }

    /// Checks integrity of a Send or Set Active Destination with the allocation's key (the
    /// current or the previous nonce), its user name and its sequence number.
    fn authenticated(&mut self, client: Client, req: &Message, p: &[u8], now_s: u64) -> bool {
        let Some(a) = self.allocs.get_mut(&client) else {
            return false;
        };
        if req.get(stun::USERNAME) != Some(a.username.as_slice()) || a.token_expires <= now_s {
            return false;
        }
        let check = |k: &[u8]| {
            let integrity = if a.sha256 {
                Integrity::LegacySha256(k)
            } else {
                Integrity::LegacySha1(k)
            };
            stun::verify_integrity(p, integrity).is_ok()
        };
        let ok = check(&a.key) || a.old_key.as_ref().is_some_and(|k| check(k));
        ok && Self::sequence_ok(a, req)
    }

    fn peer_allowed(&self, relay: SocketAddr, peer: SocketAddr) -> bool {
        let ip = peer.ip();
        if peer.port() == 0 || forbidden_ip(ip) {
            return false;
        }
        if ip == relay.ip() && self.cfg.service_ports.contains(&peer.port()) {
            return false;
        }
        if self.cfg.deny.iter().any(|(n, b)| in_net(ip, *n, *b)) {
            return false;
        }
        // Same family as the relay (no translation).
        ip.is_ipv4() == relay.ip().is_ipv4()
    }

    fn send(&mut self, req: &Message, p: &[u8], client: Client, now_ms: u64) -> Vec<Out> {
        let now_s = now_ms / 1000;
        // §3.3.5.2: failures are dropped silently, never answered.
        if !self.authenticated(client, req, p, now_s) {
            self.stats.dropped += 1;
            return Vec::new();
        }
        let (Some(dest), Some(data)) = (
            req.get(stun::DESTINATION_ADDRESS)
                .and_then(|v| stun::decode_address(v).ok()),
            req.get(stun::DATA),
        ) else {
            self.stats.dropped += 1;
            return Vec::new();
        };
        let Some(relay) = self.allocs.get(&client).map(|a| a.relay_for(dest)) else {
            return Vec::new();
        };
        if !self.peer_allowed(relay, dest) {
            self.stats.peers_denied += 1;
            let Some(a) = self.allocs.get_mut(&client) else {
                return Vec::new();
            };
            if now_s.saturating_sub(a.denied_logged) >= 60 {
                a.denied_logged = now_s;
                return vec![Out::Audit(Event::PeerDenied {
                    identity: a.identity,
                    peer: dest,
                })];
            }
            return Vec::new();
        }
        let max_permissions = self.cfg.max_permissions;
        let per_ms = u64::from(self.cfg.kbps) / 8;
        let Some(a) = self.allocs.get_mut(&client) else {
            return Vec::new();
        };
        if !a.permissions.contains(&dest.ip()) {
            if a.permissions.len() >= max_permissions {
                self.stats.dropped += 1;
                return Vec::new();
            }
            a.permissions.push(dest.ip());
        }
        if !a.peers.contains(&dest) && a.peers.len() < max_permissions.saturating_mul(4) {
            a.peers.push(dest);
        }
        a.active_since_timer = true;
        if !a.up.take(data.len(), per_ms, now_ms) {
            self.stats.over_bandwidth += 1;
            return Vec::new();
        }
        a.bytes_up = a.bytes_up.saturating_add(data.len() as u64);
        let data = data.to_vec();
        self.relay_out(relay, dest, data, now_ms)
    }

    /// Data from relay address `relay` to `peer`. A peer that is another allocation of this
    /// relay gets it directly, with `relay` as source: through the network it would come back
    /// from the host's own address – translated in Kubernetes (hairpin NAT to the pod
    /// network's gateway, which the permission check and `deny` rightly refuse).
    ///
    /// SRV-SR-25: the one way out to peers. The peer policy is checked here again for every
    /// packet, whichever method (MS-TURN Send or active destination, RFC 8656 Send indication
    /// or ChannelData, the hand-over inside the relay) chose the peer: RFC 8656 permissions
    /// are per IP (§9), so a Send indication may name a port no CreatePermission was asked for.
    fn relay_out(
        &mut self,
        relay: SocketAddr,
        peer: SocketAddr,
        data: Vec<u8>,
        now_ms: u64,
    ) -> Vec<Out> {
        if !self.peer_allowed(relay, peer) {
            self.stats.peers_denied += 1;
            return Vec::new();
        }
        if self.by_relay.contains_key(&peer) {
            return self.on_peer(peer, relay, &data, now_ms);
        }
        vec![Out::ToPeer { relay, peer, data }]
    }

    fn set_active(&mut self, req: &Message, p: &[u8], client: Client, now_ms: u64) -> Vec<Out> {
        let now_s = now_ms / 1000;
        if !self.allocs.contains_key(&client) {
            // turn-08 §7.5: no binding.
            return Self::error_plain(req, SET_ACTIVE_DESTINATION_ERROR, 437, None)
                .map(|b| vec![Out::ToClient(client, b)])
                .unwrap_or_default();
        }
        if !self.authenticated(client, req, p, now_s) {
            self.stats.dropped += 1;
            return self.refusal_event(client.remote(), 431, now_ms);
        }
        let dest = req
            .get(stun::DESTINATION_ADDRESS)
            .and_then(|v| stun::decode_address(v).ok());
        let Some(a) = self.allocs.get_mut(&client) else {
            return Vec::new();
        };
        let mut m;
        match dest {
            None => {
                m = Self::base(SET_ACTIVE_DESTINATION_ERROR, req.transaction);
                m.push(stun::ERROR_CODE, stun::encode_error(400, reason(400)));
            }
            Some(d) if !a.peers.contains(&d) => {
                m = Self::base(SET_ACTIVE_DESTINATION_ERROR, req.transaction);
                m.push(stun::ERROR_CODE, stun::encode_error(440, reason(440)));
            }
            Some(d) => {
                // §3.3.5.3 (p. 48): set before answering; no transition state machine.
                a.active = Some(d);
                a.active_since_timer = true;
                m = Self::base(SET_ACTIVE_DESTINATION_RESPONSE, req.transaction);
            }
        }
        let Some(b) = Self::sign(a, &m) else {
            return Vec::new();
        };
        a.responses.push_back((req.transaction, b.clone()));
        while a.responses.len() > KEPT_RESPONSES {
            a.responses.pop_front();
        }
        vec![Out::ToClient(client, b)]
    }

    /// Non-TURN data from a client: to its active destination, else dropped (turn-08 §7.6).
    fn raw_from_client(&mut self, client: Client, p: &[u8], now_ms: u64) -> Vec<Out> {
        let per_ms = u64::from(self.cfg.kbps) / 8;
        let Some(a) = self.allocs.get_mut(&client) else {
            self.stats.dropped += 1;
            return Vec::new();
        };
        let Some(peer) = a.active else {
            self.stats.dropped += 1;
            return Vec::new();
        };
        if p.is_empty() || !a.up.take(p.len(), per_ms, now_ms) {
            self.stats.over_bandwidth += 1;
            return Vec::new();
        }
        a.active_since_timer = true;
        a.bytes_up = a.bytes_up.saturating_add(p.len() as u64);
        let relay = a.relay_for(peer);
        self.relay_out(relay, peer, p.to_vec(), now_ms)
    }

    /// A packet from `peer` on the relay address `relay` (turn-08 §7.4; §3.3.5.4).
    pub fn on_peer(
        &mut self,
        relay: SocketAddr,
        peer: SocketAddr,
        p: &[u8],
        now_ms: u64,
    ) -> Vec<Out> {
        let per_ms = u64::from(self.cfg.kbps) / 8;
        let Some(client) = self.by_relay.get(&relay).copied() else {
            return Vec::new();
        };
        if self.has_rfc(&client) {
            return self.rfc_to_client(client, peer, p, now_ms);
        }
        let Some(a) = self.allocs.get_mut(&client) else {
            return Vec::new();
        };
        // Address-restricted: only peers whose IP the client sent to.
        if !a.permissions.contains(&peer.ip()) || p.is_empty() {
            self.stats.dropped += 1;
            return Vec::new();
        }
        if !a.down.take(p.len(), per_ms, now_ms) {
            self.stats.over_bandwidth += 1;
            return Vec::new();
        }
        a.active_since_timer = true;
        a.bytes_down = a.bytes_down.saturating_add(p.len() as u64);
        if a.active == Some(peer) {
            return vec![Out::ToClient(client, p.to_vec())];
        }
        // A fresh transaction ID from the byte counter and the connection ID (no response is
        // expected; it only must not look like RFC 5389).
        let mut t = [0u8; 16];
        for (d, s) in t
            .iter_mut()
            .zip(a.bytes_down.to_be_bytes().iter().chain(a.connection.iter()))
        {
            *d = *s;
        }
        if t.get(4..8) == Some(&stun::MAGIC_COOKIE.to_be_bytes()[..]) {
            if let Some(b) = t.first_mut() {
                *b ^= 0xff;
            }
        }
        let mut m = Self::base(DATA_INDICATION, t);
        m.push(stun::REMOTE_ADDRESS, stun::encode_address(peer));
        m.push(stun::DATA, p.to_vec());
        match m.encode() {
            Ok(b) => vec![Out::ToClient(client, b)],
            Err(_) => {
                self.stats.dropped += 1;
                Vec::new()
            }
        }
    }

    /// The client's TLS connection ended: its allocation goes with it (inference from RFC 8656
    /// §5: an allocation is identified by its 5-tuple, which ends with the connection; design:
    /// no relay port outlives the client that can still use it).
    pub fn on_closed(&mut self, client: Client, ports: &mut dyn Ports) -> Vec<Out> {
        self.free(client, "connection closed", ports)
    }

    fn free(&mut self, client: Client, why: &'static str, ports: &mut dyn Ports) -> Vec<Out> {
        let Some(a) = self.allocs.remove(&client) else {
            return Vec::new();
        };
        self.by_relay.remove(&a.relay);
        if let Some(r6) = a.relay6 {
            self.by_relay.remove(&r6);
            ports.close(r6);
        }
        if let Some(n) = self.per_user.get_mut(&a.identity) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_user.remove(&a.identity);
            }
        }
        ports.close(a.relay);
        vec![Out::Audit(Event::Freed {
            identity: a.identity,
            relay: a.relay,
            why,
            up: a.bytes_up,
            down: a.bytes_down,
        })]
    }

    /// Lifetime timers (turn-08 §7.7): an allocation with activity since the last firing gets
    /// another lifetime, an idle one is freed; so is one whose token ran out. Call about once a
    /// second.
    pub fn tick(&mut self, now_ms: u64, ports: &mut dyn Ports) -> Vec<Out> {
        let now_s = now_ms / 1000;
        self.revoked.retain(|_, until| now_s < *until);
        let mut gone = Vec::new();
        for (c, a) in self.allocs.iter_mut() {
            if a.token_expires <= now_s {
                gone.push((*c, "token expired"));
            } else if let Some(r) = a.rfc.as_mut() {
                // RFC 8656 §7.5: the lifetime is a hard expiry; only a Refresh extends it.
                if a.timer_at <= now_s {
                    gone.push((*c, "expired"));
                } else {
                    r.expire(now_s);
                }
            } else if a.timer_at <= now_s {
                if a.active_since_timer {
                    a.active_since_timer = false;
                    a.timer_at = now_s.saturating_add(u64::from(a.lifetime));
                } else {
                    gone.push((*c, "idle"));
                }
            }
        }
        let mut out = Vec::new();
        for (c, why) in gone {
            out.extend(self.free(c, why, ports));
        }
        out
    }
}

fn reason(code: u16) -> &'static str {
    // STUN-02 §10.2.9 and turn-08 §9.2.10.
    match code {
        400 => "Bad Request",
        401 => "Unauthorized",
        420 => "Unknown Attribute",
        431 => "Integrity Check Failure",
        432 => "Missing Username",
        434 => "Missing Realm",
        435 => "Missing Nonce",
        436 => "Unknown Username",
        437 => "No Binding",
        438 => "Stale Nonce",
        440 => "No Destination",
        441 => "Wrong Username",
        _ => "Server Error",
    }
}

mod rfc;
pub use rfc::{frame_len, is_channel_data, is_rfc_stun, Frame};

#[cfg(test)]
mod tests;
