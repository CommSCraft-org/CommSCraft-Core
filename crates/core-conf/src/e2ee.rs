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

use crate::{in_dialog_request, random_hex, reply, Conferencing, Key, Out, Requester, BRANCH};
use commscraft_core_auth::Random;
use commscraft_e2ee::ds::{self, Ds};
use commscraft_e2ee::wire::{DsMessage, DS_TYPE, MAX_DS_MESSAGE};
use commscraft_sip_msg::Message;
use std::collections::BTreeMap;

/// The group of one conference: the service and which endpoint of each user is the member.
#[derive(Debug, Default)]
pub(crate) struct Group {
    ds: Ds,
    endpoints: BTreeMap<String, String>,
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
        let Ok(message) = DsMessage::decode(&msg.body) else {
            return vec![Out::Reply(reply(msg, 400, "Bad Request", None))];
        };
        let aor = who.aor.to_ascii_lowercase();
        let group = self.groups.entry(k.clone()).or_default();
        let mut outs = Vec::new();
        // Another endpoint of the user joins: the first one leaves the group.
        if matches!(message, DsMessage::Join { .. })
            && group
                .endpoints
                .get(&aor)
                .is_some_and(|e| e.as_str() != who.epid)
        {
            outs.extend(group.ds.leave(&aor));
        }
        // Only the member endpoint speaks for the user once it joined.
        let member = group.endpoints.get(&aor);
        if member.is_some_and(|e| e.as_str() != who.epid)
            && !matches!(message, DsMessage::Join { .. })
        {
            return vec![Out::Reply(reply(msg, 403, "Forbidden", None))];
        }
        let is_join = matches!(message, DsMessage::Join { .. });
        let Some(received) = group.ds.receive(&aor, message) else {
            return vec![Out::Reply(reply(msg, 400, "Bad Request", None))];
        };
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
            outs.extend(group.ds.leave(&aor));
        }
        if group.endpoints.is_empty() || conf.is_none() {
            self.groups.remove(k);
            return Vec::new();
        }
        self.ds_send(k, outs, rng)
    }

    /// Delivery-service messages by INFO in the receivers' focus dialogs.
    fn ds_send(&mut self, k: &Key, outs: Vec<ds::Out>, rng: &mut dyn Random) -> Vec<Out> {
        let Some(group) = self.groups.get(k) else {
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
            let body = o.message.encode();
            if body.len() > MAX_DS_MESSAGE {
                continue;
            }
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
        sent
    }
}
