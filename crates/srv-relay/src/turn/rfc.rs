//! TURN after RFC 8656 on the same relay and port as MS-TURN (SRV-SR-33): the CommSCraft client
//! uses it at this server instead of MS-TURN. UDP or TLS-over-TCP to the server (§3.1, for
//! networks that block UDP; the adapter cuts the stream with [`frame_len`]), relayed UDP.
//!
//! Evidence: [RFC 8656] §7.2 (receiving an Allocate: REQUESTED-TRANSPORT, 437, 442, 440,
//! XOR-RELAYED-ADDRESS, LIFETIME, XOR-MAPPED-ADDRESS), §7.5 (Refresh, LIFETIME 0 deletes, the
//! lifetime is a hard expiry), §9 (permissions per IP address, 300 s), §10.2 (CreatePermission,
//! 403), §11.2 (Send indication: dropped without a permission), §11.3 (Data indication),
//! §12.2 (ChannelBind: 0x4000–0x4FFF, one peer per channel and one channel per peer, 600 s,
//! installs the permission), §12.4 and §12.5 (ChannelData; padded to four over a stream);
//! [RFC 8489] §6.3 (the message length is a multiple of four), §6.3.4 (unknown
//! comprehension-required attributes → 420), §9.2 (long-term credentials: nonce cookie,
//! PASSWORD-ALGORITHMS, 400 on a bid-down, 438 Stale Nonce, 441 Wrong Credentials), §14.6
//! (MESSAGE-INTEGRITY-SHA256).
//!
//! Security by design:
//! - the same MRAS tokens as MS-TURN, SHA-256 only: the challenge offers only SHA-256 and its
//!   nonce carries the "obMatJos2" cookie with the Password algorithms feature; requests with
//!   SHA-1 MESSAGE-INTEGRITY or another algorithm, or with a changed algorithm list, are refused;
//! - nonces are bound to the client's address and expire (as for MS-TURN); responses are signed
//!   with MESSAGE-INTEGRITY-SHA256 and FINGERPRINT;
//! - the same peer policy, limits per user and in all, permission cap and bandwidth buckets as
//!   MS-TURN; permissions, channels and allocations expire by the RFC's timers;
//! - a 5-tuple with an MS-TURN allocation never reaches this code (its raw data stays raw data).
//!
//! [RFC 8656]: https://www.rfc-editor.org/rfc/rfc8656
//! [RFC 8489]: https://www.rfc-editor.org/rfc/rfc8489

use super::*;

pub const REFRESH: u16 = 0x0004;
pub const SEND_INDICATION: u16 = 0x0016;
pub const DATA_INDICATION_RFC: u16 = 0x0017;
pub const CREATE_PERMISSION: u16 = 0x0008;
pub const CHANNEL_BIND: u16 = 0x0009;
/// The nonce cookie with the 24 features "Password algorithms" set: base64 of 0x000001
/// (RFC 8489 §9.2; bit position as in the CommSCraft client).
pub const NONCE_PREFIX: &[u8] = b"obMatJos2AAAB";
/// PASSWORD-ALGORITHMS as we send it: SHA-256 only (RFC 8489 §14.11).
pub const ALGORITHMS: [u8; 4] = [0, 2, 0, 0];
/// Permission lifetime (§9) and channel lifetime (§12), seconds.
pub const PERMISSION_SECONDS: u64 = 300;
pub const CHANNEL_SECONDS: u64 = 600;
const FIRST_CHANNEL: u16 = 0x4000;
const LAST_CHANNEL: u16 = 0x4FFF;
/// Channels per allocation (our limit).
const MAX_CHANNELS: usize = 16;
/// Attributes up to 0x7fff a request may carry (RFC 8489 §6.3.4: others → 420).
const KNOWN_RFC: [u16; 11] = [
    stun::USERNAME,
    stun::MESSAGE_INTEGRITY_SHA256,
    stun::REALM,
    stun::NONCE,
    stun::PASSWORD_ALGORITHM,
    stun::LIFETIME,
    stun::REQUESTED_TRANSPORT,
    stun::REQUESTED_ADDRESS_FAMILY,
    stun::XOR_PEER_ADDRESS,
    stun::CHANNEL_NUMBER,
    stun::DATA,
];

/// The RFC 8656 state of an allocation.
#[derive(Default)]
pub(super) struct Rfc {
    /// Permitted peer IP addresses and when they expire (seconds).
    pub(super) permissions: HashMap<IpAddr, u64>,
    /// Channel number, peer, expiry (seconds).
    pub(super) channels: Vec<(u16, SocketAddr, u64)>,
}

impl Rfc {
    pub(super) fn permitted(&self, ip: IpAddr, now_s: u64) -> bool {
        self.permissions.get(&ip).is_some_and(|e| *e > now_s)
    }
    fn channel_of(&self, peer: SocketAddr, now_s: u64) -> Option<u16> {
        self.channels
            .iter()
            .find(|(_, p, e)| *p == peer && *e > now_s)
            .map(|(n, _, _)| *n)
    }
    fn peer_of(&self, number: u16, now_s: u64) -> Option<SocketAddr> {
        self.channels
            .iter()
            .find(|(n, _, e)| *n == number && *e > now_s)
            .map(|(_, p, _)| *p)
    }
    /// Drops expired permissions and channels.
    pub(super) fn expire(&mut self, now_s: u64) {
        self.permissions.retain(|_, e| *e > now_s);
        self.channels.retain(|(_, _, e)| *e > now_s);
    }
}

/// An RFC 5389/8489 message: the magic cookie at bytes 4–8 and the first two bits zero.
pub fn is_rfc_stun(p: &[u8]) -> bool {
    p.len() >= 20
        && p.first().is_some_and(|b| b & 0xC0 == 0)
        && p.get(4..8) == Some(&stun::MAGIC_COOKIE.to_be_bytes()[..])
}

/// A ChannelData message (§12.4: the first two bits 01).
pub fn is_channel_data(p: &[u8]) -> bool {
    p.len() >= 4 && p.first().is_some_and(|b| b & 0xC0 == 0x40)
}

/// The error kind of a request kind (class bits 11).
fn error_kind(kind: u16) -> u16 {
    kind | 0x0110
}

fn success_kind(kind: u16) -> u16 {
    kind | 0x0100
}

impl Turn {
    /// True when `client` has an RFC 8656 allocation.
    pub(super) fn has_rfc(&self, client: &Client) -> bool {
        self.allocs.get(client).is_some_and(|a| a.rfc.is_some())
    }

    fn rfc_nonce(&self, client: SocketAddr, now_s: u64) -> Vec<u8> {
        let mut n = NONCE_PREFIX.to_vec();
        n.extend_from_slice(unquoted(&self.nonce(client, now_s)));
        n
    }

    /// A 401/438 with realm, a fresh nonce and the algorithm list (RFC 8489 §9.2.4).
    fn rfc_challenge(&mut self, req: &Message, client: Client, code: u16, now_ms: u64) -> Vec<Out> {
        let src = client.remote();
        if !src.ip().is_loopback()
            && !self
                .challenges
                .allow(src.ip(), now_ms / 1000, 1, self.cfg.challenges_per_second)
        {
            self.stats.dropped += 1;
            return Vec::new();
        }
        let mut m = Message::new(error_kind(req.kind), req.transaction);
        m.push(stun::ERROR_CODE, stun::encode_error(code, rfc_reason(code)));
        m.push(stun::REALM, self.cfg.realm.as_bytes().to_vec());
        m.push(stun::NONCE, self.rfc_nonce(src, now_ms / 1000));
        m.push(stun::PASSWORD_ALGORITHMS, ALGORITHMS.to_vec());
        m.encode()
            .ok()
            .and_then(|b| stun::with_fingerprint(b).ok())
            .map(|b| vec![Out::ToClient(client, b)])
            .unwrap_or_default()
    }

    /// An unsigned error (before the credentials are known to be right).
    fn rfc_error_plain(req: &Message, code: u16) -> Option<Vec<u8>> {
        let mut m = Message::new(error_kind(req.kind), req.transaction);
        m.push(stun::ERROR_CODE, stun::encode_error(code, rfc_reason(code)));
        stun::with_fingerprint(m.encode().ok()?).ok()
    }

    fn rfc_sign(key: &[u8], m: &Message) -> Option<Vec<u8>> {
        let b = stun::with_integrity(m.encode().ok()?, Integrity::Sha256(key)).ok()?;
        stun::with_fingerprint(b).ok()
    }

    /// RFC 8489 §9.2.4 for one request. `Err(code)`: 0 drops, 401/438 challenge, others answer.
    fn rfc_proof(
        &self,
        req: &Message,
        p: &[u8],
        client: SocketAddr,
        now_s: u64,
    ) -> Result<Proof, u16> {
        if req.get(stun::MESSAGE_INTEGRITY_SHA256).is_none() {
            // Without integrity (or with SHA-1 only): the challenge, never SHA-1.
            return Err(401);
        }
        let user = req.get(stun::USERNAME).ok_or(400u16)?;
        let realm = req.get(stun::REALM).ok_or(400u16)?;
        let nonce = req.get(stun::NONCE).ok_or(400u16)?;
        if realm.len() > 128 || nonce.len() > 128 || user.len() > 512 {
            return Err(400);
        }
        // Bid-down prevention: our cookie, our algorithm list unchanged, SHA-256 chosen.
        let inner = nonce.strip_prefix(NONCE_PREFIX).ok_or(438u16)?;
        if req.get(stun::PASSWORD_ALGORITHMS) != Some(&ALGORITHMS[..])
            || req.get(stun::PASSWORD_ALGORITHM) != Some(&ALGORITHMS[..])
        {
            return Err(400);
        }
        if realm != self.cfg.realm.as_bytes() {
            return Err(401);
        }
        let v = self.keys.verify(user, now_s).ok_or(401u16)?;
        if self.token_revoked(&v.identity, now_s) {
            return Err(401);
        }
        match self.nonce_valid(inner, client, now_s) {
            Some(true) => {}
            _ => return Err(438),
        }
        let key = Zeroizing::new(stun::long_term_key_sha256(user, realm, &v.password).to_vec());
        stun::verify_integrity(p, Integrity::Sha256(&key)).map_err(|_| 401u16)?;
        Ok(Proof {
            user: user.to_vec(),
            identity: v.identity,
            expires: v.expires,
            key,
            sha256: true,
            nonce: nonce.to_vec(),
        })
    }

    fn rfc_unknown(req: &Message) -> Vec<u16> {
        let mut u: Vec<u16> = req
            .attributes
            .iter()
            .map(|a| a.kind)
            .filter(|k| *k <= 0x7fff && !KNOWN_RFC.contains(k) && *k != stun::PASSWORD_ALGORITHMS)
            .collect();
        u.dedup();
        u.truncate(16);
        u
    }

    /// One RFC 8656 message or ChannelData from a client without an MS-TURN allocation.
    pub(super) fn rfc_from_client(
        &mut self,
        client: Client,
        p: &[u8],
        now_ms: u64,
        ports: &mut dyn Ports,
    ) -> Vec<Out> {
        if is_channel_data(p) {
            return self.rfc_channel_data(client, p, now_ms);
        }
        let Ok(req) = Message::decode(p) else {
            self.stats.dropped += 1;
            return Vec::new();
        };
        if req.format() != stun::Format::Rfc5389 {
            self.stats.dropped += 1;
            return Vec::new();
        }
        if req.kind == SEND_INDICATION {
            return self.rfc_send(client, &req, now_ms);
        }
        if !matches!(
            req.kind,
            ALLOCATE | REFRESH | CREATE_PERMISSION | CHANNEL_BIND
        ) {
            self.stats.dropped += 1;
            return Vec::new();
        }
        // A retransmission: the same answer again (RFC 8489 §6.3.1).
        if let Some(a) = self.allocs.get(&client) {
            if let Some((_, r)) = a.responses.iter().find(|(t, _)| *t == req.transaction) {
                return vec![Out::ToClient(client, r.clone())];
            }
        }
        let src = client.remote();
        let now_s = now_ms / 1000;
        if req.kind != ALLOCATE && !self.allocs.contains_key(&client) {
            // §7.5, §10.2, §12.2: no allocation on this 5-tuple → 437.
            return Self::rfc_error_plain(&req, 437)
                .map(|b| vec![Out::ToClient(client, b)])
                .unwrap_or_default();
        }
        let proof = match self.rfc_proof(&req, p, src, now_s) {
            Ok(proof) => proof,
            Err(code @ (401 | 438)) => {
                let mut out = self.rfc_challenge(&req, client, code, now_ms);
                if req.get(stun::MESSAGE_INTEGRITY_SHA256).is_some() {
                    out.extend(self.refusal_event(src, code, now_ms));
                }
                return out;
            }
            Err(code) => {
                let mut out: Vec<Out> = Self::rfc_error_plain(&req, code)
                    .map(|b| vec![Out::ToClient(client, b)])
                    .unwrap_or_default();
                out.extend(self.refusal_event(src, code, now_ms));
                return out;
            }
        };
        if let Some(a) = self.allocs.get(&client) {
            if a.username != proof.user {
                let mut out: Vec<Out> = Self::rfc_error_plain(&req, 441)
                    .map(|b| vec![Out::ToClient(client, b)])
                    .unwrap_or_default();
                out.extend(self.refusal_event(src, 441, now_ms));
                return out;
            }
        }
        let unknown = Self::rfc_unknown(&req);
        if !unknown.is_empty() {
            let mut m = Message::new(error_kind(req.kind), req.transaction);
            m.push(stun::ERROR_CODE, stun::encode_error(420, rfc_reason(420)));
            m.push(
                UNKNOWN_ATTRIBUTES,
                unknown
                    .iter()
                    .flat_map(|k| k.to_be_bytes())
                    .collect::<Vec<u8>>(),
            );
            return Self::rfc_sign(&proof.key, &m)
                .map(|b| vec![Out::ToClient(client, b)])
                .unwrap_or_default();
        }
        match req.kind {
            ALLOCATE => self.rfc_allocate(&req, client, proof, now_ms, ports),
            REFRESH => self.rfc_refresh(&req, client, proof, now_ms, ports),
            CREATE_PERMISSION => self.rfc_permission(&req, client, proof, now_ms),
            _ => self.rfc_bind(&req, client, proof, now_ms),
        }
    }

    /// Answers with `m` signed, remembers it for retransmissions.
    fn rfc_answer(
        &mut self,
        client: Client,
        key: &[u8],
        transaction: [u8; 16],
        m: &Message,
    ) -> Vec<Out> {
        let Some(b) = Self::rfc_sign(key, m) else {
            return Vec::new();
        };
        if let Some(a) = self.allocs.get_mut(&client) {
            a.responses.push_back((transaction, b.clone()));
            while a.responses.len() > KEPT_RESPONSES {
                a.responses.pop_front();
            }
        }
        vec![Out::ToClient(client, b)]
    }

    fn rfc_error_signed(
        &mut self,
        req: &Message,
        client: Client,
        key: &[u8],
        code: u16,
    ) -> Vec<Out> {
        let mut m = Message::new(error_kind(req.kind), req.transaction);
        m.push(stun::ERROR_CODE, stun::encode_error(code, rfc_reason(code)));
        self.rfc_answer(client, key, req.transaction, &m)
    }

    fn rfc_allocate(
        &mut self,
        req: &Message,
        client: Client,
        proof: Proof,
        now_ms: u64,
        ports: &mut dyn Ports,
    ) -> Vec<Out> {
        let now_s = now_ms / 1000;
        let src = client.remote();
        if self.allocs.contains_key(&client) {
            // §7.2 step 2: an allocation exists on this 5-tuple.
            return self.rfc_error_signed(req, client, &proof.key, 437);
        }
        // §7.2 step 3: UDP only.
        match req.get(stun::REQUESTED_TRANSPORT) {
            Some(v) if v.first() == Some(&17) => {}
            Some(_) => return self.rfc_error_signed(req, client, &proof.key, 442),
            None => return self.rfc_error_signed(req, client, &proof.key, 400),
        }
        // §7.2 step 9 / RFC 8656 §18.10: one family; IPv4 by default.
        let v6 = match req
            .get(stun::REQUESTED_ADDRESS_FAMILY)
            .map(|v| v.first().copied())
        {
            None | Some(Some(1)) => false,
            Some(Some(2)) if self.cfg.ipv6 => true,
            _ => return self.rfc_error_signed(req, client, &proof.key, 440),
        };
        let users = self.per_user.get(&proof.identity).copied().unwrap_or(0);
        if self.allocs.len() >= self.cfg.max_allocations || users >= self.cfg.max_per_user {
            // §7.2 step 10 (quota) and §7.2 (no capacity).
            let code = if users >= self.cfg.max_per_user {
                486
            } else {
                508
            };
            let mut out = self.rfc_error_signed(req, client, &proof.key, code);
            out.extend(self.refusal_event(src, code, now_ms));
            return out;
        }
        let Some(relay) = ports.open(v6) else {
            return self.rfc_error_signed(req, client, &proof.key, 508);
        };
        let requested = req.get(stun::LIFETIME).and_then(be32);
        let lifetime = requested
            .unwrap_or(self.cfg.lifetime)
            .clamp(1, self.cfg.max_lifetime.max(1));
        let per_ms = u64::from(self.cfg.kbps) / 8;
        let identity = proof.identity;
        let a = Alloc {
            relay,
            relay6: None,
            username: proof.user,
            identity,
            token_expires: proof.expires,
            sha256: true,
            key: proof.key,
            old_key: None,
            nonce: proof.nonce,
            connection: [0; 20],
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
            rfc: Some(Rfc::default()),
        };
        let mut m = Message::new(success_kind(ALLOCATE), req.transaction);
        m.push(
            stun::XOR_RELAYED_ADDRESS,
            stun::encode_xor_address(relay, &req.transaction),
        );
        m.push(stun::LIFETIME, lifetime.to_be_bytes().to_vec());
        m.push(
            stun::XOR_MAPPED_ADDRESS,
            stun::encode_xor_address(src, &req.transaction),
        );
        let key = a.key.clone();
        self.allocs.insert(client, a);
        self.by_relay.insert(relay, client);
        *self.per_user.entry(identity).or_insert(0) += 1;
        self.stats.allocations += 1;
        let mut out = self.rfc_answer(client, &key, req.transaction, &m);
        if out.is_empty() {
            return self.free(client, "encoding", ports);
        }
        out.push(Out::Audit(Event::Allocated {
            identity,
            client: src,
            relay,
            relay6: None,
            lifetime,
        }));
        out
    }

    fn rfc_refresh(
        &mut self,
        req: &Message,
        client: Client,
        proof: Proof,
        now_ms: u64,
        ports: &mut dyn Ports,
    ) -> Vec<Out> {
        let now_s = now_ms / 1000;
        let requested = req.get(stun::LIFETIME).and_then(be32);
        let max = self.cfg.max_lifetime.max(1);
        let default = self.cfg.lifetime;
        let Some(a) = self.allocs.get_mut(&client) else {
            return Vec::new();
        };
        a.token_expires = proof.expires;
        if a.nonce != proof.nonce {
            a.key = proof.key.clone();
            a.nonce = proof.nonce;
        }
        let mut m = Message::new(success_kind(REFRESH), req.transaction);
        if requested == Some(0) {
            // §7.5: LIFETIME 0 deletes the allocation; the answer says 0.
            m.push(stun::LIFETIME, 0u32.to_be_bytes().to_vec());
            let mut out = self.rfc_answer(client, &proof.key, req.transaction, &m);
            out.extend(self.free(client, "deleted", ports));
            return out;
        }
        let lifetime = requested.unwrap_or(default).clamp(1, max);
        a.lifetime = lifetime;
        a.timer_at = now_s.saturating_add(u64::from(lifetime));
        m.push(stun::LIFETIME, lifetime.to_be_bytes().to_vec());
        self.rfc_answer(client, &proof.key, req.transaction, &m)
    }

    /// The peers of a CreatePermission or ChannelBind, checked against the policy; `Err` with the
    /// error code (403 policy, 400 malformed, 443 family mismatch).
    fn rfc_peers(
        &mut self,
        req: &Message,
        client: Client,
        now_s: u64,
    ) -> Result<(SocketAddr, Vec<SocketAddr>), (u16, Vec<Out>)> {
        let Some(relay) = self.allocs.get(&client).map(|a| a.relay) else {
            return Err((437, Vec::new()));
        };
        let mut peers = Vec::new();
        for attr in req
            .attributes
            .iter()
            .filter(|a| a.kind == stun::XOR_PEER_ADDRESS)
            .take(16)
        {
            let Ok(peer) = stun::decode_xor_address(&attr.value, &req.transaction) else {
                return Err((400, Vec::new()));
            };
            if peer.is_ipv4() != relay.is_ipv4() {
                // §10.2, §12.2: a peer of another family than the relayed address.
                return Err((443, Vec::new()));
            }
            if !self.peer_allowed(relay, peer) {
                self.stats.peers_denied += 1;
                let mut audit = Vec::new();
                if let Some(a) = self.allocs.get_mut(&client) {
                    if now_s.saturating_sub(a.denied_logged) >= 60 {
                        a.denied_logged = now_s;
                        audit.push(Out::Audit(Event::PeerDenied {
                            identity: a.identity,
                            peer,
                        }));
                    }
                }
                return Err((403, audit));
            }
            peers.push(peer);
        }
        if peers.is_empty() {
            return Err((400, Vec::new()));
        }
        Ok((relay, peers))
    }

    fn rfc_permission(
        &mut self,
        req: &Message,
        client: Client,
        proof: Proof,
        now_ms: u64,
    ) -> Vec<Out> {
        let now_s = now_ms / 1000;
        let peers = match self.rfc_peers(req, client, now_s) {
            Ok((_, peers)) => peers,
            Err((code, audit)) => {
                let mut out = self.rfc_error_signed(req, client, &proof.key, code);
                out.extend(audit);
                return out;
            }
        };
        let max = self.cfg.max_permissions;
        let Some(rfc) = self.allocs.get_mut(&client).and_then(|a| {
            a.active_since_timer = true;
            a.rfc.as_mut()
        }) else {
            return Vec::new();
        };
        rfc.expire(now_s);
        let new = peers
            .iter()
            .filter(|p| !rfc.permissions.contains_key(&p.ip()))
            .count();
        if rfc.permissions.len().saturating_add(new) > max {
            // §10.2: the server's limit → 508 Insufficient Capacity.
            return self.rfc_error_signed(req, client, &proof.key, 508);
        }
        for p in peers {
            rfc.permissions
                .insert(p.ip(), now_s.saturating_add(PERMISSION_SECONDS));
        }
        let m = Message::new(success_kind(CREATE_PERMISSION), req.transaction);
        self.rfc_answer(client, &proof.key, req.transaction, &m)
    }

    fn rfc_bind(&mut self, req: &Message, client: Client, proof: Proof, now_ms: u64) -> Vec<Out> {
        let now_s = now_ms / 1000;
        let number = req
            .get(stun::CHANNEL_NUMBER)
            .and_then(|v| v.get(..2))
            .map(|v| {
                u16::from_be_bytes([
                    v.first().copied().unwrap_or(0),
                    v.get(1).copied().unwrap_or(0),
                ])
            });
        let Some(number) = number.filter(|n| (FIRST_CHANNEL..=LAST_CHANNEL).contains(n)) else {
            return self.rfc_error_signed(req, client, &proof.key, 400);
        };
        let peer = match self.rfc_peers(req, client, now_s) {
            Ok((_, peers)) if peers.len() == 1 => peers.first().copied(),
            Ok(_) => None,
            Err((code, audit)) => {
                let mut out = self.rfc_error_signed(req, client, &proof.key, code);
                out.extend(audit);
                return out;
            }
        };
        let Some(peer) = peer else {
            return self.rfc_error_signed(req, client, &proof.key, 400);
        };
        let max = self.cfg.max_permissions;
        let Some(rfc) = self.allocs.get_mut(&client).and_then(|a| {
            a.active_since_timer = true;
            a.rfc.as_mut()
        }) else {
            return Vec::new();
        };
        rfc.expire(now_s);
        // §12.2: the number bound to another peer, or the peer to another number → 400.
        let clash = rfc
            .channels
            .iter()
            .any(|(n, p, _)| (*n == number) != (*p == peer));
        let full = !rfc.channels.iter().any(|(n, _, _)| *n == number)
            && rfc.channels.len() >= MAX_CHANNELS;
        let perm_full = !rfc.permissions.contains_key(&peer.ip()) && rfc.permissions.len() >= max;
        if clash {
            return self.rfc_error_signed(req, client, &proof.key, 400);
        }
        if full || perm_full {
            return self.rfc_error_signed(req, client, &proof.key, 508);
        }
        let until = now_s.saturating_add(CHANNEL_SECONDS);
        match rfc.channels.iter_mut().find(|(n, _, _)| *n == number) {
            Some(c) => c.2 = until,
            None => rfc.channels.push((number, peer, until)),
        }
        rfc.permissions
            .insert(peer.ip(), now_s.saturating_add(PERMISSION_SECONDS));
        let m = Message::new(success_kind(CHANNEL_BIND), req.transaction);
        self.rfc_answer(client, &proof.key, req.transaction, &m)
    }

    /// A Send indication (§11.2): relayed with a permission, else dropped without an answer.
    fn rfc_send(&mut self, client: Client, req: &Message, now_ms: u64) -> Vec<Out> {
        let now_s = now_ms / 1000;
        let (Some(peer), Some(data)) = (
            req.get(stun::XOR_PEER_ADDRESS)
                .and_then(|v| stun::decode_xor_address(v, &req.transaction).ok()),
            req.get(stun::DATA),
        ) else {
            self.stats.dropped += 1;
            return Vec::new();
        };
        self.rfc_relay(client, peer, data, now_s, now_ms)
    }

    /// ChannelData from the client (§12.5): to the channel's peer.
    fn rfc_channel_data(&mut self, client: Client, p: &[u8], now_ms: u64) -> Vec<Out> {
        let now_s = now_ms / 1000;
        let (Some(n), Some(len)) = (
            p.get(..2).map(|b| {
                u16::from_be_bytes([
                    b.first().copied().unwrap_or(0),
                    b.get(1).copied().unwrap_or(0),
                ])
            }),
            p.get(2..4).map(|b| {
                usize::from(u16::from_be_bytes([
                    b.first().copied().unwrap_or(0),
                    b.get(1).copied().unwrap_or(0),
                ]))
            }),
        ) else {
            self.stats.dropped += 1;
            return Vec::new();
        };
        // Over UDP the datagram may carry padding (§12.5); a shorter one is dropped.
        let Some(data) = p.get(4..4usize.saturating_add(len)) else {
            self.stats.dropped += 1;
            return Vec::new();
        };
        let Some(peer) = self
            .allocs
            .get(&client)
            .and_then(|a| a.rfc.as_ref())
            .and_then(|r| r.peer_of(n, now_s))
        else {
            self.stats.dropped += 1;
            return Vec::new();
        };
        self.rfc_relay(client, peer, data, now_s, now_ms)
    }

    fn rfc_relay(
        &mut self,
        client: Client,
        peer: SocketAddr,
        data: &[u8],
        now_s: u64,
        now_ms: u64,
    ) -> Vec<Out> {
        let per_ms = u64::from(self.cfg.kbps) / 8;
        let Some(a) = self.allocs.get_mut(&client) else {
            self.stats.dropped += 1;
            return Vec::new();
        };
        let permitted = a
            .rfc
            .as_ref()
            .is_some_and(|r| r.permitted(peer.ip(), now_s));
        if !permitted || data.is_empty() || a.token_expires <= now_s {
            self.stats.dropped += 1;
            return Vec::new();
        }
        if !a.up.take(data.len(), per_ms, now_ms) {
            self.stats.over_bandwidth += 1;
            return Vec::new();
        }
        a.bytes_up = a.bytes_up.saturating_add(data.len() as u64);
        let relay = a.relay;
        self.relay_out(relay, peer, data.to_vec(), now_ms)
    }

    /// A packet from a peer to an RFC 8656 allocation (§11.3, §12.5): ChannelData when a
    /// channel is bound, else a Data indication; nothing without a permission.
    pub(super) fn rfc_to_client(
        &mut self,
        client: Client,
        peer: SocketAddr,
        p: &[u8],
        now_ms: u64,
    ) -> Vec<Out> {
        let now_s = now_ms / 1000;
        let per_ms = u64::from(self.cfg.kbps) / 8;
        let Some(a) = self.allocs.get_mut(&client) else {
            return Vec::new();
        };
        let Some(rfc) = a.rfc.as_ref() else {
            return Vec::new();
        };
        if !rfc.permitted(peer.ip(), now_s) || p.is_empty() {
            self.stats.dropped += 1;
            return Vec::new();
        }
        let channel = rfc.channel_of(peer, now_s);
        if !a.down.take(p.len(), per_ms, now_ms) {
            self.stats.over_bandwidth += 1;
            return Vec::new();
        }
        a.bytes_down = a.bytes_down.saturating_add(p.len() as u64);
        if let Some(n) = channel {
            let Ok(len) = u16::try_from(p.len()) else {
                self.stats.dropped += 1;
                return Vec::new();
            };
            let mut w = Vec::with_capacity(p.len().saturating_add(7));
            w.extend_from_slice(&n.to_be_bytes());
            w.extend_from_slice(&len.to_be_bytes());
            w.extend_from_slice(p);
            // Over a stream ChannelData is padded to a multiple of four (§12.5).
            if client.is_stream() {
                w.resize(w.len().next_multiple_of(4), 0);
            }
            return vec![Out::ToClient(client, w)];
        }
        // A transaction ID from the byte counter and the relay address (no answer expected).
        let mut id = [0u8; 12];
        let seed = a.bytes_down.to_be_bytes();
        let relay = a.relay.to_string();
        for (d, s) in id.iter_mut().zip(seed.iter().chain(relay.as_bytes())) {
            *d = *s;
        }
        let t = Message::rfc5389_transaction(id);
        let mut m = Message::new(DATA_INDICATION_RFC, t);
        m.push(stun::XOR_PEER_ADDRESS, stun::encode_xor_address(peer, &t));
        m.push(stun::DATA, p.to_vec());
        match m.encode() {
            Ok(b) => vec![Out::ToClient(client, b)],
            Err(_) => {
                self.stats.dropped += 1;
                Vec::new()
            }
        }
    }
}

/// Where the next message of a TURN stream ends (RFC 8656 §12.5, [RFC 8489] §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame {
    /// Not enough bytes yet.
    Incomplete,
    /// The first `n` bytes are one message (ChannelData with its padding).
    Len(usize),
    /// Neither a STUN nor a ChannelData message: the connection is closed (fail closed).
    Invalid,
}

/// Cuts a TURN stream: a STUN message (first two bits 00, 20-byte header, length a multiple of
/// four) or ChannelData (first two bits 01, channel 0x4000–0x4FFF, padded to four). At most
/// 65 535 + 20 bytes per message.
pub fn frame_len(buf: &[u8]) -> Frame {
    let (Some(&b0), Some(&b1), Some(&l0), Some(&l1)) =
        (buf.first(), buf.get(1), buf.get(2), buf.get(3))
    else {
        return Frame::Incomplete;
    };
    let len = usize::from(u16::from_be_bytes([l0, l1]));
    let n = match b0 & 0xC0 {
        0x00 if len % 4 == 0 => 20 + len,
        0x40 if (0x4000..=0x4FFF).contains(&u16::from_be_bytes([b0, b1])) => {
            (4 + len).next_multiple_of(4)
        }
        _ => return Frame::Invalid,
    };
    if buf.len() >= n {
        Frame::Len(n)
    } else {
        Frame::Incomplete
    }
}

fn rfc_reason(code: u16) -> &'static str {
    // RFC 8489 §14.8 and RFC 8656 §19.
    match code {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        420 => "Unknown Attribute",
        437 => "Allocation Mismatch",
        438 => "Stale Nonce",
        440 => "Address Family not Supported",
        441 => "Wrong Credentials",
        442 => "Unsupported Transport Protocol",
        443 => "Peer Address Family Mismatch",
        486 => "Allocation Quota Reached",
        508 => "Insufficient Capacity",
        _ => "Server Error",
    }
}
