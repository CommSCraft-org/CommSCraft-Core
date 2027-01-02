//! The delivery service of end-to-end meetings at the focus (SRV-SR-54; the client's
//! `commscraft-e2ee` crate holds the service itself, sans I/O).
//!
//! - Members send their MLS messages by INFO in their focus dialog with content type
//!   [`DS_TYPE`]; the focus feeds them to the conference's [`Ds`] under the user's
//!   authenticated address and sends what comes out by INFO in the receivers' focus dialogs.
//! - It never reads keys: KeyPackages, commits and welcomes pass through unread.
//! - One endpoint per user is the member (the group names members by SIP address): a join of
//!   another endpoint of the same user replaces the first (it is removed from the group).
//! - Whoever leaves the focus, goes to the lobby or is ejected is removed from the group on the
//!   next roster change, so it gets no key of a later epoch.
//! - Off unless the node issues credentials (`[e2ee]`): then such an INFO gets 488.
//! - The meeting's content (SRV-SR-61): MLS application messages of members, forwarded unread
//!   to the other members on the group's current epoch only (the service checks both). Each
//!   member's content is bounded by a token bucket ([`CONTENT_RATE`] octets and
//!   [`CONTENT_MESSAGES`] messages a second, bursts up to [`CONTENT_BURST`] and
//!   [`CONTENT_BURST_MESSAGES`]); beyond it the INFO gets 503 with Retry-After
//!   ([RFC 3261] §21.5.4) and nothing goes on; the bucket outlives leaving. Nothing of the
//!   content is kept.

use crate::{in_dialog_request, random_hex, reply, Conferencing, Key, Out, Requester, BRANCH};
use commscraft_core_auth::Random;
use commscraft_e2ee::ds::{self, Ds};
use commscraft_e2ee::wire::{Assembler, DsMessage, DS_TYPE, MAX_DS_MESSAGE, PART_KIND};
use commscraft_sip_msg::Message;
use std::collections::{BTreeMap, BTreeSet};

/// Octets of content one member may send a second, on average (SRV-SR-61).
pub const CONTENT_RATE: u64 = 1024 * 1024;
/// The parts of a snapshot of a full board: 8 MiB in parts of at most 900 KiB (the client's
/// `meeting-content` bounds), each padded inside MLS to at most one delivery message.
const SNAPSHOT_PARTS: u64 = (8 * 1024 * 1024u64).div_ceil(900 * 1024);
/// Octets of content one member may send at once: a snapshot of a full board, padded, to two
/// members joining one after the other (about 18.8 MiB).
pub const CONTENT_BURST: u64 = 2 * SNAPSHOT_PARTS * MAX_DS_MESSAGE as u64;
/// Content messages one member may send a second, on average, and at once.
pub const CONTENT_MESSAGES: u64 = 40;
pub const CONTENT_BURST_MESSAGES: u64 = 400;

/// The largest KeyPackage of a join: the client's post-quantum one is about 23 KB.
pub const MAX_KEY_PACKAGE: usize = 32 * 1024;
/// A commit's and a welcome's size beyond what their members bring: the update path, the
/// group's context and extensions.
const COMMIT_BASE: usize = 64 * 1024;
/// A welcome's size per member of the group after it (its ratchet tree; the client measures
/// about 17 KB with the post-quantum suite).
const WELCOME_PER_MEMBER: usize = 24 * 1024;
/// Seconds a commit sent in parts may take to come whole.
pub const PART_TIME: u64 = 60;

/// One token bucket: `level` tokens, `rate` more a second up to `burst`.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    level: u64,
    rate: u64,
    burst: u64,
}

impl Bucket {
    fn full(rate: u64, burst: u64) -> Self {
        Self {
            level: burst,
            rate,
            burst,
        }
    }

    fn refill(&mut self, secs: u64) {
        self.level = self
            .level
            .saturating_add(secs.saturating_mul(self.rate))
            .min(self.burst);
    }

    /// Seconds until `n` tokens are there (0: now).
    fn wait(&self, n: u64) -> u64 {
        n.saturating_sub(self.level).div_ceil(self.rate.max(1))
    }
}

/// A member's content allowance: a token bucket in octets and one in messages.
#[derive(Debug, Clone, Copy)]
struct Allowance {
    at: u64,
    octets: Bucket,
    messages: Bucket,
}

impl Allowance {
    fn full(now: u64) -> Self {
        Self {
            at: now,
            octets: Bucket::full(CONTENT_RATE, CONTENT_BURST),
            messages: Bucket::full(CONTENT_MESSAGES, CONTENT_BURST_MESSAGES),
        }
    }

    /// Takes `octets` and one message if the buckets hold them (refilled for the seconds
    /// since); else the seconds until they will (at least 1).
    fn take(&mut self, octets: u64, now: u64) -> Result<(), u64> {
        let secs = now.saturating_sub(self.at);
        self.at = self.at.max(now);
        self.octets.refill(secs);
        self.messages.refill(secs);
        let wait = self.octets.wait(octets).max(self.messages.wait(1));
        if wait > 0 {
            return Err(wait);
        }
        self.octets.level -= octets;
        self.messages.level -= 1;
        Ok(())
    }
}

/// Whether `names` holds one of them more than once.
fn twice(names: &[String]) -> bool {
    names
        .iter()
        .enumerate()
        .any(|(i, a)| names.iter().skip(i + 1).any(|b| b == a))
}

/// The group of one conference: the service and which endpoint of each user is the member.
#[derive(Debug, Default)]
pub(crate) struct Group {
    ds: Ds,
    endpoints: BTreeMap<String, String>,
    /// Content allowances by member.
    content: BTreeMap<String, Allowance>,
    /// The commit the committer sends in parts: who, since when (SRV-SR-62).
    parts: Option<(String, u64, Assembler)>,
    /// The ID of the next message the service sends in parts.
    next_part: u64,
    /// Members who left and whom no commit has removed yet (their leaf is still in the group).
    leaving: BTreeSet<String>,
}

impl Group {
    /// `aor` leaves the group; until a commit removes it, it is added only with its removal.
    fn leave(&mut self, aor: &str) -> Vec<ds::Out> {
        if self.ds.members().iter().any(|m| m == aor) {
            self.leaving.insert(aor.to_owned());
        }
        let outs = self.ds.leave(aor);
        if self.ds.members().is_empty() {
            self.leaving.clear();
        }
        outs
    }

    /// One INFO's body from `aor` at endpoint `epid`: the message, `None` while its parts
    /// come, or the status that refuses it. SRV-SR-62: parts only from the member's own
    /// endpoint (a join is never in parts), put together within the client library's bounds,
    /// and never content – it fits one message padded, and in parts it would pass the
    /// allowance (SRV-SR-61).
    fn message(
        &mut self,
        aor: &str,
        epid: &str,
        body: &[u8],
        now: u64,
    ) -> Result<Option<DsMessage>, (u16, &'static str)> {
        const BAD: (u16, &str) = (400, "Bad Request");
        let message = if body.first() == Some(&PART_KIND) {
            // Only the committer's commit needs parts (its welcome); only its own endpoint
            // sends them, and what it began goes after PART_TIME.
            if self.ds.committer() != Some(aor)
                || self.endpoints.get(aor).map(String::as_str) != Some(epid)
            {
                return Err((403, "Forbidden"));
            }
            let fresh = matches!(&self.parts, Some((a, at, _))
                if a == aor && now.saturating_sub(*at) <= PART_TIME);
            if !fresh {
                self.parts = Some((aor.to_owned(), now, Assembler::default()));
            }
            let Some((_, _, parts)) = self.parts.as_mut() else {
                return Err(BAD);
            };
            match parts.receive(body) {
                Ok(None) => return Ok(None),
                Ok(Some(m @ DsMessage::Commit { .. })) => {
                    self.parts = None;
                    m
                }
                Ok(Some(_)) | Err(_) => {
                    self.parts = None;
                    return Err(BAD);
                }
            }
        } else {
            DsMessage::decode(body).map_err(|_| BAD)?
        };
        // Within what the group's members justify, so a member cannot make the service send
        // many times more than an honest one would (each welcome and commit goes to many).
        let fits = match &message {
            DsMessage::Join { key_package } => key_package.len() <= MAX_KEY_PACKAGE,
            DsMessage::Commit {
                commit,
                added,
                welcome,
                ..
            } => {
                let after = self.ds.members().len().saturating_add(added.len());
                added.len() <= commscraft_e2ee::engine::MAX_COMMIT_ADDS
                    && commit.len() <= COMMIT_BASE + added.len() * MAX_KEY_PACKAGE
                    && welcome.len() <= COMMIT_BASE + after * WELCOME_PER_MEMBER
            }
            _ => true,
        };
        if !fits {
            return Err((413, "Request Entity Too Large"));
        }
        // What the service would take but leaves it inconsistent with the group it serves:
        match &message {
            // The client library creates its group at epoch 0 (a later one could reach the
            // last epoch, where the next commit has none).
            DsMessage::Created { epoch } if *epoch != 0 => return Err(BAD),
            // Only the committer commits, on any epoch (as for parts; the client library
            // commits only as committer): another member removing it would leave the service
            // with a committer that does not know it is one, and its stale commits would only
            // make the focus send.
            DsMessage::Commit { .. } if self.ds.committer() != Some(aor) => {
                return Err((403, "Forbidden"))
            }
            // The committer's commit on another epoch goes on: the service answers it Stale,
            // which lets it catch up (it keeps its commit on an error).
            DsMessage::Commit {
                epoch,
                added,
                removed,
                ..
            } if self.ds.epoch() == Some(*epoch) => {
                // Each name once; nobody added who is a member already (the creator can get
                // itself offered by joining twice before its creation) or whose leaf is still
                // in the group (it left and came back) unless the commit removes that too;
                // only members removed (the service compares names exactly, the group its
                // leaves); and an epoch after it.
                let members = self.ds.members();
                if *epoch == u64::MAX
                    || twice(added)
                    || twice(removed)
                    || added.iter().any(|a| {
                        members.contains(a) || (self.leaving.contains(a) && !removed.contains(a))
                    })
                    || removed
                        .iter()
                        .any(|r| !members.contains(r) && !self.leaving.contains(r))
                {
                    return Err(BAD);
                }
            }
            _ => {}
        }
        Ok(Some(message))
    }

    /// What the committer began in parts and left for longer than [`PART_TIME`] goes.
    pub(crate) fn expire_parts(&mut self, now: u64) {
        if self
            .parts
            .as_ref()
            .is_some_and(|(_, at, _)| now.saturating_sub(*at) > PART_TIME)
        {
            self.parts = None;
        }
    }
}

/// The request carries a delivery-service message.
pub(crate) fn is_ds(msg: &Message) -> bool {
    msg.header_values("Content-Type")
        .next()
        .and_then(|v| v.split(';').next())
        .is_some_and(|t| t.trim().eq_ignore_ascii_case(DS_TYPE))
}

impl Conferencing {
    /// End-to-end meetings on: the node issues credentials (`[e2ee]`).
    pub fn enable_e2ee(&mut self) {
        self.e2ee = true;
    }

    /// An INFO with [`DS_TYPE`] of an admitted endpoint in its focus dialog (checked by the
    /// caller).
    pub(crate) fn ds_info(
        &mut self,
        k: &Key,
        msg: &Message,
        who: &Requester<'_>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        if !self.e2ee {
            return vec![Out::Reply(reply(msg, 488, "Not Acceptable Here", None))];
        }
        if msg.body.len() > MAX_DS_MESSAGE {
            return vec![Out::Reply(reply(
                msg,
                413,
                "Request Entity Too Large",
                None,
            ))];
        }
        let aor = who.aor.to_ascii_lowercase();
        let group = self.groups.entry(k.clone()).or_default();
        let message = match group.message(&aor, who.epid, &msg.body, now) {
            Ok(Some(m)) => m,
            Ok(None) => return vec![Out::Reply(reply(msg, 200, "OK", None))],
            Err((code, why)) => return vec![Out::Reply(reply(msg, code, why, None))],
        };
        let mut outs = Vec::new();
        // Another endpoint of the user joins: the first one leaves the group.
        if matches!(message, DsMessage::Join { .. })
            && group
                .endpoints
                .get(&aor)
                .is_some_and(|e| e.as_str() != who.epid)
        {
            outs.extend(group.leave(&aor));
        }
        // Only the member endpoint speaks for the user once it joined.
        let member = group.endpoints.get(&aor);
        if member.is_some_and(|e| e.as_str() != who.epid)
            && !matches!(message, DsMessage::Join { .. })
        {
            return vec![Out::Reply(reply(msg, 403, "Forbidden", None))];
        }
        // SRV-SR-61: a member's content within its allowance (members only: the service
        // answers others without forwarding).
        if matches!(message, DsMessage::Application { .. }) && member.is_some() {
            let octets = u64::try_from(msg.body.len()).unwrap_or(u64::MAX);
            let taken = group
                .content
                .entry(aor.clone())
                .or_insert_with(|| Allowance::full(now))
                .take(octets, now);
            if let Err(wait) = taken {
                // When the allowance will hold it ([RFC 3261] §20.33: delta-seconds).
                let mut r = reply(msg, 503, "Service Unavailable", None);
                r.push_header("Retry-After", &wait.to_string());
                return vec![Out::Reply(r)];
            }
        }
        let is_join = matches!(message, DsMessage::Join { .. });
        let removed = match &message {
            DsMessage::Commit { removed, .. } => removed.clone(),
            _ => Vec::new(),
        };
        let Some(received) = group.ds.receive(&aor, message) else {
            return vec![Out::Reply(reply(msg, 400, "Bad Request", None))];
        };
        if received
            .first()
            .is_some_and(|o| matches!(o.message, DsMessage::Accepted { .. }))
        {
            group.leaving.retain(|l| !removed.contains(l));
        }
        if is_join {
            group.endpoints.insert(aor.clone(), who.epid.to_string());
        }
        outs.extend(received);
        let mut out = vec![Out::Reply(reply(msg, 200, "OK", None))];
        out.extend(self.ds_send(k, outs, rng));
        out
    }

    /// Members whose endpoint left the focus or went to the lobby leave the group.
    pub(crate) fn ds_sync(&mut self, k: &Key, rng: &mut dyn Random) -> Vec<Out> {
        let Some(group) = self.groups.get_mut(k) else {
            return Vec::new();
        };
        let conf = self.conferences.get(k);
        let gone: Vec<String> = group
            .endpoints
            .iter()
            .filter(|(aor, epid)| {
                !conf
                    .and_then(|c| c.members.get(aor.as_str()))
                    .is_some_and(|m| !m.lobby && m.focus.iter().any(|f| &f.epid == *epid))
            })
            .map(|(a, _)| a.clone())
            .collect();
        let mut outs = Vec::new();
        for aor in gone {
            group.endpoints.remove(&aor);
            outs.extend(group.leave(&aor));
        }
        // A member's allowance outlives its leaving, so leaving and coming back does not fill
        // it again; only beyond twice the members are those of users gone forgotten.
        if group.content.len() > 2 * commscraft_e2ee::MAX_MEMBERS {
            let endpoints = &group.endpoints;
            group.content.retain(|aor, _| endpoints.contains_key(aor));
        }
        if group.endpoints.is_empty() || conf.is_none() {
            self.groups.remove(k);
            return Vec::new();
        }
        self.ds_send(k, outs, rng)
    }

    /// Delivery-service messages by INFO in the receivers' focus dialogs.
    fn ds_send(&mut self, k: &Key, outs: Vec<ds::Out>, rng: &mut dyn Random) -> Vec<Out> {
        let Some(group) = self.groups.get_mut(k) else {
            return Vec::new();
        };
        let Some(c) = self.conferences.get_mut(k) else {
            return Vec::new();
        };
        let focus = c.focus_uri();
        let mut sent = Vec::new();
        for o in outs {
            let Some(epid) = group.endpoints.get(&o.to) else {
                continue;
            };
            // SRV-SR-62: a welcome above one SIP message goes in parts, one INFO each.
            group.next_part = group.next_part.wrapping_add(1);
            let Some(bodies) = o.message.encode_parts(group.next_part) else {
                continue;
            };
            let Some((aor, m)) = c
                .members
                .iter_mut()
                .find(|(a, _)| a.eq_ignore_ascii_case(&o.to))
            else {
                continue;
            };
            let Some(ep) = m.focus.iter_mut().find(|f| &f.epid == epid) else {
                continue;
            };
            for body in bodies {
                ep.dlg.cseq = ep.dlg.cseq.saturating_add(1);
                let branch = format!("{BRANCH}{}", random_hex(rng));
                let mut f = in_dialog_request(&self.cfg, "INFO", &focus, &ep.dlg, &branch);
                f.push_header("Content-Type", DS_TYPE);
                f.body = body;
                sent.push(Out::Send {
                    aor: aor.clone(),
                    epid: ep.epid.clone(),
                    msg: f,
                });
            }
        }
        sent
    }
}

#[cfg(test)]
mod allowance_tests {
    use super::*;

    /// SRV-SR-61: Retry-After names the seconds until the allowance holds the message.
    #[test]
    fn the_wait_is_what_the_allowance_lacks() {
        let mut a = Allowance::full(0);
        a.octets.level = 0;
        assert_eq!(a.take(3 * CONTENT_RATE, 0), Err(3));
        assert_eq!(a.take(3 * CONTENT_RATE + 1, 0), Err(4));
        assert_eq!(a.take(CONTENT_RATE, 1), Ok(()));
        a.messages.level = 0;
        assert_eq!(a.take(0, 1), Err(1));
        assert_eq!(a.take(0, 2), Ok(()));
    }

    /// SRV-SR-61: a full board's snapshot, every part padded to a whole delivery message,
    /// goes to two joining members at once.
    #[test]
    fn a_padded_snapshot_goes_to_two_joiners_at_once() {
        let mut a = Allowance::full(0);
        for _ in 0..2 * SNAPSHOT_PARTS {
            assert_eq!(a.take(MAX_DS_MESSAGE as u64, 0), Ok(()));
        }
        assert!(a.take(MAX_DS_MESSAGE as u64, 0).is_err());
    }
}
