//! The A/V MCU's signalling ([MS-CONFAV] 20250520): dial-in by INVITE to the MCU's conference
//! URI, the user's audio endpoint in the roster, the MCU's view. The media (ICE, SRTP, the
//! mixer) sit behind [`AvMedia`], which the adapter implements; this module never touches a
//! socket.
//!
//! Design: focus and A/V MCU of a conference run on the same node; their interface is a
//! function call, not a protocol ([MS-CONFBAS] §3.5 leaves focus ↔ MCU out of scope). The
//! INVITE itself is the dial-in (implicit addUser at the focus, [MS-CONFAV] §3.1.5.1, p. 26).
//!
//! Scope: the conference media `main-audio` (mixed) and `main-video` (the dominant speaker
//! forwarded), muting (modifyEndpointMedia, mediaFiltersRules). Announcements, dial-out,
//! manual video switching and panoramic video are not implemented.
//!
//! Security by design (SRV-SR-26): only an admitted member (not in the lobby) whose focus
//! endpoint the INVITE maps to may join (§3.2.7.1.2, pp. 44–45: else 404); legs per user and
//! in all are bounded; the media adapter answers only encrypted offers.

use super::*;
use std::collections::BTreeSet;

/// Namespaces of the A/V and common MCU extensions ([MS-CONFAV] §2.2.1.1.3, p. 16;
/// §2.2.2.2.1.5, p. 22).
pub const NS_MSAV: &str = "http://schemas.microsoft.com/rtc/2005/08/avconfinfoextensions";
pub const NS_MSMCU: &str = "http://schemas.microsoft.com/rtc/2009/03/commonmcuextensions";
/// The MCU type ([MS-CONFPRO] §2.2.1.5, p. 17) and the purpose in conf-uris ([MS-CONFAV]
/// §3.1.5.2, p. 26).
pub const AV: &str = "audio-video";
/// The label of the conference's audio mixer ([MS-CONFAV] §2.2.2.2.1.1.1, p. 21: assigned by
/// the MCU; the name follows the client's evidence CA-01).
pub const MAIN_AUDIO: &str = "main-audio";
/// The conference medium of video ([MS-CONFAV] §2.2.2.2.1.1, the example of §3.2.3.1.1, p. 33).
pub const MAIN_VIDEO: &str = "main-video";
/// Session timer of an A/V dialog when the client asks for one (bounds: design).
const AV_SESSION_MIN: u64 = 90;
const AV_SESSION_MAX: u64 = 7200;

/// The Reason of a BYE when the media node is lost (RFC 3326 §2: protocol SIP, cause 503).
pub const LOST: &str = "SIP;cause=503;text=\"media node lost\"";

/// How long an answer from a media node may take (inference: well below the client's INVITE
/// transaction timeout, 64·T1 = 32 s by RFC 3261 §17.1.1.2); then 503.
pub const AV_ANSWER_WITHIN: u64 = 10;

/// The media side's answer to an offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The SDP answer, at once (the MCU on this node).
    Now(String),
    /// It follows with [`Conferencing::av_answered`]: from a media node over the cluster link,
    /// or from this node's MCU once the leg's relayed candidates are in
    /// ([`AvMedia::complete`]).
    Later,
}

/// The media side of the A/V MCU (the adapter: sockets, ICE, SRTP, codecs, mixer).
pub trait AvMedia: Send {
    /// A new leg `leg` in conference `conference` with the client's SDP offer: the SDP answer,
    /// or the SIP status to refuse with (488 offer not usable, 503 no capacity).
    fn join(&mut self, leg: u64, conference: &str, offer: &[u8]) -> Result<Answer, u16>;
    /// A new offer in the leg's dialog (re-INVITE): the answer, or the status to refuse with.
    fn reoffer(&mut self, leg: u64, offer: &[u8]) -> Result<Answer, u16>;
    /// The leg ended (BYE, conference end, endpoint gone).
    fn leave(&mut self, leg: u64);
    /// Whether the leg's audio goes into the mix (media-ingress-filter; mute).
    fn set_heard(&mut self, _leg: u64, _heard: bool) {}
    /// The answer of a join this MCU answered [`Answer::Later`] (its adapter reported it
    /// ready): `None` if it is not ready or the leg left meanwhile.
    fn complete(&mut self, _leg: u64) -> Option<Result<String, u16>> {
        None
    }
}

/// No media: every offer is refused (a node without the A/V MCU).
pub struct NoAv;

impl AvMedia for NoAv {
    fn join(&mut self, _: u64, _: &str, _: &[u8]) -> Result<Answer, u16> {
        Err(488)
    }
    fn reoffer(&mut self, _: u64, _: &[u8]) -> Result<Answer, u16> {
        Err(488)
    }
    fn leave(&mut self, _: u64) {}
}

/// A user's endpoint in the A/V MCU.
#[derive(Debug, Clone)]
pub(crate) struct AvEp {
    pub(crate) entity: String,
    pub(crate) epid: String,
    pub(crate) gruu: String,
    pub(crate) dlg: Dlg,
    pub(crate) leg: u64,
    /// media-ingress-filter "block": the audio is not mixed (muted by the MCU).
    pub(crate) blocked: bool,
    /// The MCU took the leg's video line (the answer has `m=video` with a port).
    pub(crate) video: bool,
    /// The SSRC the client sends its audio under, once the MCU has authenticated a packet of
    /// it (RFC 4575 §5.8.4 `src-id`; for the forwarding unit's clients, SRV-SR-49).
    pub(crate) ssrc: Option<u32>,
    /// Session timer: `None` when the client asked for none.
    pub(crate) interval: Option<u64>,
    pub(crate) expires_at: u64,
}

/// A dial-in: who joins with it, and its dialog (the local tag comes with the 200).
#[derive(Debug, Clone)]
pub(crate) struct DialIn {
    k: Key,
    aor: String,
    epid: String,
    /// The endpoint URI for the roster.
    gruu: String,
    /// The GRUU the INVITE came from (the endpoint is mapped by it, else by EPID).
    via: Option<String>,
    dlg: Dlg,
}

/// An offer waiting for a media node's answer.
#[derive(Debug, Clone)]
pub(crate) enum Waiting {
    DialIn(Box<DialIn>),
    /// A re-INVITE in the leg's dialog (the leg stays where it is).
    Reoffer,
}

#[derive(Debug, Clone)]
pub(crate) struct PendingAv {
    pub(crate) what: Waiting,
    /// The INVITE (the final response goes to it).
    pub(crate) msg: Message,
    pub(crate) since: u64,
}

impl PendingAv {
    fn dial_in(&self) -> Option<&DialIn> {
        match &self.what {
            Waiting::DialIn(d) => Some(d),
            Waiting::Reoffer => None,
        }
    }
}

/// The dialog an INVITE opens: Call-ID, From tag and URI, Contact ([RFC 3261] §12.1.1).
///
/// [RFC 3261]: https://www.rfc-editor.org/rfc/rfc3261
fn dialog_of(msg: &Message) -> Option<Dlg> {
    let from = msg.from().ok().flatten()?;
    Some(Dlg {
        call_id: msg.call_id().ok().flatten()?.to_string(),
        remote_tag: from.param("tag")?.to_string(),
        local_tag: String::new(),
        target: contact_of(msg)?,
        remote: from.uri,
        cseq: 0,
    })
}

/// A refusal by the media: 503 stays 503 (the node is full or gone), else 488.
fn refused(msg: &Message, code: u16) -> Out {
    Out::Reply(if code == 503 {
        reply(msg, 503, "Service Unavailable", None)
    } else {
        reply(msg, 488, "Not Acceptable Here", None)
    })
}

/// [MS-CONFAV] §3.2.7.1.2 steps 1–2: the dial-in maps to a focus endpoint by GRUU, else by
/// EPID (the From URI is the authenticated user, checked by the core).
fn maps_to(focus: &[crate::FocusEp], via: Option<&str>, epid: &str) -> bool {
    focus
        .iter()
        .any(|f| via.is_some_and(|g| g.eq_ignore_ascii_case(&f.gruu)) || f.epid == epid)
}

/// The audio SDP of an INVITE body: `application/sdp`, or the last such part with an audio
/// line in a `multipart/alternative` (one level of `multipart/mixed` around it allowed;
/// [MS-SIPRE] §3.15.5.1: the preferred ICE-19 SDP is last).
pub(crate) fn sdp_offer(msg: &Message) -> Option<Vec<u8>> {
    let ct = msg.single("Content-Type").ok().flatten()?.to_string();
    let has_audio = |b: &[u8]| {
        std::str::from_utf8(b)
            .is_ok_and(|t| t.lines().any(|l| l.trim_start().starts_with("m=audio ")))
    };
    if mime::media_type(&ct) == "application/sdp" {
        return has_audio(&msg.body).then(|| msg.body.clone());
    }
    let mut found = None;
    for (pct, body) in mime::parts(&ct, &msg.body) {
        match mime::media_type(&pct).as_str() {
            "application/sdp" if has_audio(&body) => found = Some(body),
            "multipart/alternative" => {
                for (qct, inner) in mime::parts(&pct, &body) {
                    if mime::media_type(&qct) == "application/sdp" && has_audio(&inner) {
                        found = Some(inner);
                    }
                }
            }
            _ => {}
        }
    }
    found
}

/// The session interval the client asked for (RFC 4028 §4: `Session-Expires: delta`).
fn session_interval(msg: &Message) -> Option<u64> {
    let v = msg
        .single("Session-Expires")
        .ok()
        .flatten()
        .or_else(|| msg.single("x").ok().flatten())?;
    let n: u64 = v.split(';').next()?.trim().parse().ok()?;
    Some(n.clamp(AV_SESSION_MIN, AV_SESSION_MAX))
}

impl Conferencing {
    /// The conference's ID as the other audit events name it.
    fn conf_id(&self, k: &Key) -> String {
        self.conferences
            .get(k)
            .map_or_else(|| k.1.clone(), |c| c.id.clone())
    }

    /// Legs in all conferences of this node.
    pub fn av_legs(&self) -> usize {
        self.conferences
            .values()
            .flat_map(|c| c.members.values())
            .map(|m| m.av.len())
            .sum()
    }

    /// Requests to the A/V MCU URI.
    pub(crate) fn avmcu(
        &mut self,
        k: &Key,
        method: &str,
        msg: &Message,
        who: &Requester<'_>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let in_dialog = msg
            .to()
            .ok()
            .flatten()
            .is_some_and(|t| t.param("tag").is_some());
        match (method, in_dialog) {
            ("INVITE", false) => self.join_av(k, msg, who, now, rng),
            ("INVITE", true) => self.reinvite_av(k, msg, who, now),
            ("UPDATE", true) => self.refresh_av(k, msg, who, now),
            ("BYE", true) => self.bye_av(k, msg, who, now, rng),
            ("CANCEL", false) => match self.pending_of(msg, who) {
                Some(leg) => self.cancel_av(leg, msg),
                None => vec![Out::Reply(reply(
                    msg,
                    481,
                    "Call/Transaction Does Not Exist",
                    None,
                ))],
            },
            ("CANCEL", true) | (_, true) => vec![Out::Reply(reply(
                msg,
                481,
                "Call/Transaction Does Not Exist",
                None,
            ))],
            _ => vec![Out::Reply(allow(msg, "INVITE, ACK, BYE, CANCEL, UPDATE"))],
        }
    }

    /// Dial-in by INVITE ([MS-CONFAV] §3.2.7.1.2, pp. 44–45): the INVITE must map to the
    /// user's endpoint in the conference – by GRUU, else by EPID and From – else 404; an offer
    /// without a usable audio line gets 488 (§3.2.7.1.2.1, p. 45).
    fn join_av(
        &mut self,
        k: &Key,
        msg: &Message,
        who: &Requester<'_>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let Some(dlg) = dialog_of(msg) else {
            return vec![Out::Reply(reply(msg, 400, "Bad Request", None))];
        };
        let Some(offer) = sdp_offer(msg) else {
            return vec![Out::Reply(reply(msg, 488, "Not Acceptable Here", None))];
        };
        let (max_ep, max_legs) = (self.cfg.max_endpoints, self.cfg.max_av_legs);
        // Dial-ins waiting for a media node's answer count too: all against the legs, the
        // member's against its endpoints. RFC 3261 §14.2 by analogy: one offer of an
        // endpoint at a time; a second dial-in while the first waits gets 491.
        let dial_ins = || self.av_pending.values().filter_map(PendingAv::dial_in);
        let legs = self.av_legs() + dial_ins().count();
        let member_waits = || dial_ins().filter(|d| d.k == *k && d.aor == who.aor);
        if member_waits().any(|d| d.epid == who.epid) {
            return vec![Out::Reply(reply(msg, 491, "Request Pending", None))];
        }
        let waiting = member_waits().count();
        let Some(conf) = self.conferences.get_mut(k) else {
            return vec![Out::Reply(reply(msg, 404, "Not Found", None))];
        };
        let conference = conf.id.clone();
        let refuse = |why: &'static str, code: u16, text: &str| {
            vec![
                Out::Audit(Audit::Refused {
                    aor: who.aor.to_string(),
                    conference: conference.clone(),
                    why,
                }),
                Out::Reply(reply(msg, code, text, None)),
            ]
        };
        let Some(member) = conf.members.get_mut(who.aor) else {
            return refuse("audio without joining the focus", 404, "Not Found");
        };
        if member.lobby {
            return refuse("audio from the lobby", 403, "Forbidden");
        }
        if !maps_to(&member.focus, who.gruu, who.epid) {
            return refuse(
                "audio from an endpoint not in the conference",
                404,
                "Not Found",
            );
        }
        // Joining again from the same endpoint replaces the old leg.
        let mut out = Vec::new();
        let old: Vec<u64> = member
            .av
            .iter()
            .filter(|e| e.epid == who.epid)
            .map(|e| e.leg)
            .collect();
        member.av.retain(|e| e.epid != who.epid);
        if member.av.len() + waiting >= max_ep {
            return vec![Out::Reply(reply(msg, 486, "Busy Here", None))];
        }
        if legs.saturating_sub(old.len()) >= max_legs {
            return vec![Out::Reply(reply(msg, 503, "Service Unavailable", None))];
        }
        let replaced = !old.is_empty();
        for l in old {
            self.av_media.leave(l);
        }
        // The old leg is gone whatever the new one's fate: the others learn it now.
        if replaced {
            out.extend(self.user_changed(k, who.aor, rng));
        }
        let leg = self.next_leg;
        self.next_leg = self.next_leg.wrapping_add(1).max(1);
        let d = DialIn {
            k: k.clone(),
            aor: who.aor.to_string(),
            epid: who.epid.to_string(),
            gruu: crate::endpoint_uri(who),
            via: who.gruu.map(str::to_string),
            dlg,
        };
        match self.av_media.join(leg, &conference, &offer) {
            Ok(Answer::Now(a)) => out.extend(self.joined_av(d, msg, leg, a, now, rng)),
            Ok(Answer::Later) => {
                self.av_pending.insert(
                    leg,
                    PendingAv {
                        what: Waiting::DialIn(Box::new(d)),
                        msg: msg.clone(),
                        since: now,
                    },
                );
                // RFC 3261 §17.2.1: a provisional response while the answer is on its way.
                out.push(Out::Reply(reply(msg, 100, "Trying", None)));
                out.push(Out::AvPending(leg));
            }
            Err(code) => out.push(refused(msg, code)),
        }
        out
    }

    /// The media took leg `leg` of dial-in `d` (INVITE `msg`) with `answer`: the endpoint
    /// joins, 200 OK, the roster.
    fn joined_av(
        &mut self,
        d: DialIn,
        msg: &Message,
        leg: u64,
        answer: String,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let DialIn {
            k,
            aor,
            epid,
            gruu,
            via,
            mut dlg,
        } = d;
        let (k, aor) = (&k, aor.as_str());
        let Some(conf) = self.conferences.get_mut(k) else {
            self.av_media.leave(leg);
            return vec![Out::Reply(reply(msg, 404, "Not Found", None))];
        };
        let av_uri = conf.av_uri();
        let rules = conf.av_rules;
        let Some(member) = conf.members.get_mut(aor) else {
            self.av_media.leave(leg);
            return vec![Out::Reply(reply(msg, 404, "Not Found", None))];
        };
        // While the answer was on its way the endpoint may have left the focus or gone to the
        // lobby: then the leg is not taken (as at the dial-in).
        if member.lobby || !maps_to(&member.focus, via.as_deref(), &epid) {
            self.av_media.leave(leg);
            return vec![Out::Reply(reply(msg, 404, "Not Found", None))];
        }
        // §2.2.1.1.5.2 (p. 18): the initial filter of the user's role.
        let blocked = rules.initial_block(member.role);
        if blocked {
            self.av_media.set_heard(leg, false);
        }
        let tag = random_hex(rng);
        let interval = session_interval(msg);
        dlg.local_tag.clone_from(&tag);
        member.av.push(AvEp {
            entity: guid(rng),
            epid,
            gruu,
            dlg,
            leg,
            blocked,
            video: answer_has_video(&answer),
            ssrc: None,
            interval,
            expires_at: interval.map_or(u64::MAX, |i| now + i + GRACE),
        });
        // §3.2.7.1.2.2 (p. 45): 200 OK with the answer, then the user's full state.
        let mut ok = reply(msg, 200, "OK", Some(&tag));
        ok.push_header("Contact", &format!("<{av_uri}>;isfocus"));
        ok.push_header("Allow", "INVITE, BYE, ACK, CANCEL, UPDATE");
        if let Some(i) = interval {
            ok.push_header("Session-Expires", &format!("{i};refresher=uac"));
            ok.push_header("Require", "timer");
        }
        ok.push_header("Supported", "timer");
        ok.push_header("Content-Type", "application/sdp");
        ok.body = answer.into_bytes();
        let mut out = vec![
            Out::Reply(ok),
            Out::Audit(Audit::Av {
                aor: aor.to_string(),
                conference: self.conf_id(k),
                why: "joined",
            }),
        ];
        out.extend(self.user_changed(k, aor, rng));
        out
    }

    /// This node's MCU has the answer of leg `leg` ready (after [`Answer::Later`]): taken from
    /// it and given as [`Conferencing::av_answered`]; nothing if it is not there.
    pub fn av_complete(&mut self, leg: u64, now: u64, rng: &mut dyn Random) -> Vec<Out> {
        match self.av_media.complete(leg) {
            Some(answer) => self.av_answered(leg, answer, now, rng),
            None => Vec::new(),
        }
    }

    /// A media node answered leg `leg` (after [`Answer::Later`]): the waiting INVITE gets its
    /// final response. An answer nobody waits for (late, cancelled) releases the leg unless it
    /// is a re-offer of a leg that stays.
    pub fn av_answered(
        &mut self,
        leg: u64,
        answer: Result<String, u16>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let Some(p) = self.av_pending.remove(&leg) else {
            if answer.is_ok() && !self.has_leg(leg) {
                self.av_media.leave(leg);
            }
            return Vec::new();
        };
        match (p.what, answer) {
            (Waiting::DialIn(d), Ok(a)) => self.joined_av(*d, &p.msg, leg, a, now, rng),
            (Waiting::DialIn(_), Err(code)) => vec![refused(&p.msg, code)],
            (Waiting::Reoffer, Ok(a)) => match self.leg_interval(leg) {
                Some(i) => vec![Out::Reply(reoffer_ok(&p.msg, i, a))],
                // The leg ended meanwhile.
                None => vec![Out::Reply(reply(
                    &p.msg,
                    481,
                    "Call/Transaction Does Not Exist",
                    None,
                ))],
            },
            // RFC 3261 §14.2: a refused re-INVITE leaves the session as it was.
            (Waiting::Reoffer, Err(_)) => {
                vec![Out::Reply(reply(&p.msg, 488, "Not Acceptable Here", None))]
            }
        }
    }

    /// Answers waiting longer than [`AV_ANSWER_WITHIN`]: 503 per leg. A dial-in's leg is
    /// released. A re-offer's leg ends too (BYE with `Reason: SIP;cause=503`): the media node
    /// may have taken the new offer the client now drops (RFC 3261 §14.2), so the client
    /// dials in again. The core sends each reply where the leg's INVITE came from.
    pub fn av_late(&mut self, now: u64, rng: &mut dyn Random) -> Vec<(u64, Out)> {
        let late: Vec<u64> = self
            .av_pending
            .iter()
            .filter(|(_, p)| now >= p.since + AV_ANSWER_WITHIN)
            .map(|(l, _)| *l)
            .collect();
        late.into_iter()
            .flat_map(|leg| {
                self.abandon(leg, now, rng)
                    .into_iter()
                    .map(move |o| (leg, o))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The offer of leg `leg` gets no answer (late, node lost): 503 to its INVITE. A dial-in's
    /// leg is released; a re-offer's leg ends with a BYE with `Reason: SIP;cause=503` (the
    /// media node may hold the offer the client drops). Nothing waits: the leg's end alone.
    fn abandon(&mut self, leg: u64, now: u64, rng: &mut dyn Random) -> Vec<Out> {
        let (replies, rest) = self.av_lost(&[leg], now, rng);
        replies.into_iter().map(|(_, o)| o).chain(rest).collect()
    }

    /// Whether leg `leg` waits for a media node's answer.
    pub fn av_waits(&self, leg: u64) -> bool {
        self.av_pending.contains_key(&leg)
    }

    /// The dial-in a CANCEL names (RFC 3261 §9.2: Call-ID, From tag and CSeq number of the
    /// INVITE), from the same user and endpoint.
    fn pending_of(&self, cancel: &Message, who: &Requester<'_>) -> Option<u64> {
        let call_id = cancel.call_id().ok().flatten()?;
        let from = cancel.from().ok().flatten()?;
        let tag = from.param("tag")?;
        let seq = cancel.cseq().ok().flatten()?.number;
        self.av_pending.iter().find_map(|(leg, p)| {
            let d = p.dial_in()?;
            let same = d.aor == who.aor
                && d.epid == who.epid
                && d.dlg.call_id == call_id
                && d.dlg.remote_tag == tag
                && p.msg.cseq().ok().flatten().map(|c| c.number) == Some(seq);
            same.then_some(*leg)
        })
    }

    /// CANCEL of a dial-in still waiting for the media node: 200 to the CANCEL, 487 to the
    /// INVITE (RFC 3261 §9.2), the leg released.
    fn cancel_av(&mut self, leg: u64, msg: &Message) -> Vec<Out> {
        let Some(p) = self.av_pending.remove(&leg) else {
            return Vec::new();
        };
        self.av_media.leave(leg);
        vec![
            Out::Reply(reply(msg, 200, "OK", None)),
            Out::Reply(reply(&p.msg, 487, "Request Terminated", None)),
        ]
    }

    /// Whether leg `leg` belongs to an endpoint in a conference.
    fn has_leg(&self, leg: u64) -> bool {
        self.leg_interval(leg).is_some()
    }

    /// The session interval of leg `leg` (`Some(None)`: no timer), if the leg is taken.
    fn leg_interval(&self, leg: u64) -> Option<Option<u64>> {
        self.conferences
            .values()
            .flat_map(|c| c.members.values())
            .flat_map(|m| m.av.iter())
            .find(|e| e.leg == leg)
            .map(|e| e.interval)
    }

    fn av_ep_mut(&mut self, k: &Key, msg: &Message, who: &Requester<'_>) -> Option<&mut AvEp> {
        self.conferences
            .get_mut(k)?
            .members
            .get_mut(who.aor)?
            .av
            .iter_mut()
            .find(|e| e.dlg.matches(msg))
    }

    /// A re-INVITE ([MS-CONFAV] §3.2.7.1.3, p. 45): the new offer to the media; it also
    /// refreshes the session.
    fn reinvite_av(&mut self, k: &Key, msg: &Message, who: &Requester<'_>, now: u64) -> Vec<Out> {
        let Some(ep) = self.av_ep_mut(k, msg, who) else {
            return vec![Out::Reply(reply(
                msg,
                481,
                "Call/Transaction Does Not Exist",
                None,
            ))];
        };
        let (leg, interval) = (ep.leg, ep.interval);
        if let Some(i) = interval {
            ep.expires_at = now + i + GRACE;
        }
        let Some(offer) = sdp_offer(msg) else {
            return vec![Out::Reply(reply(msg, 488, "Not Acceptable Here", None))];
        };
        if self.av_pending.contains_key(&leg) {
            // RFC 3261 §14.2: an offer while ours is outstanding gets 491.
            return vec![Out::Reply(reply(msg, 491, "Request Pending", None))];
        }
        match self.av_media.reoffer(leg, &offer) {
            Ok(Answer::Now(answer)) => vec![Out::Reply(reoffer_ok(msg, interval, answer))],
            Ok(Answer::Later) => {
                self.av_pending.insert(
                    leg,
                    PendingAv {
                        what: Waiting::Reoffer,
                        msg: msg.clone(),
                        since: now,
                    },
                );
                vec![
                    Out::Reply(reply(msg, 100, "Trying", None)),
                    Out::AvPending(leg),
                ]
            }
            // RFC 3261 §14.2: a refused re-INVITE leaves the session as it was.
            Err(_) => vec![Out::Reply(reply(msg, 488, "Not Acceptable Here", None))],
        }
    }

    /// UPDATE without a body: a session refresh (RFC 4028 §7.4).
    fn refresh_av(&mut self, k: &Key, msg: &Message, who: &Requester<'_>, now: u64) -> Vec<Out> {
        let Some(ep) = self.av_ep_mut(k, msg, who) else {
            return vec![Out::Reply(reply(
                msg,
                481,
                "Call/Transaction Does Not Exist",
                None,
            ))];
        };
        if !msg.body.is_empty() {
            // An offer in UPDATE is not supported here.
            return vec![Out::Reply(reply(msg, 488, "Not Acceptable Here", None))];
        }
        let mut ok = reply(msg, 200, "OK", None);
        if let Some(i) = ep.interval {
            ep.expires_at = now + i + GRACE;
            ok.push_header("Session-Expires", &format!("{i};refresher=uac"));
            ok.push_header("Require", "timer");
        }
        vec![Out::Reply(ok)]
    }

    fn bye_av(
        &mut self,
        k: &Key,
        msg: &Message,
        who: &Requester<'_>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let removed: Vec<u64> = self
            .conferences
            .get_mut(k)
            .and_then(|c| c.members.get_mut(who.aor))
            .map(|m| {
                let legs =
                    m.av.iter()
                        .filter(|e| e.dlg.matches(msg))
                        .map(|e| e.leg)
                        .collect();
                m.av.retain(|e| !e.dlg.matches(msg));
                legs
            })
            .unwrap_or_default();
        if removed.is_empty() {
            return vec![Out::Reply(reply(
                msg,
                481,
                "Call/Transaction Does Not Exist",
                None,
            ))];
        }
        for l in removed {
            self.av_media.leave(l);
        }
        let mut out = vec![
            Out::Reply(reply(msg, 200, "OK", None)),
            Out::Audit(Audit::Av {
                aor: who.aor.to_string(),
                conference: self.conf_id(k),
                why: "hung up",
            }),
        ];
        out.extend(self.after_change(k, who.aor, now, rng));
        out
    }

    /// The media of leg `leg` failed (no ICE pair, consent lost, RTCP BYE): BYE to the client,
    /// the endpoint leaves the roster.
    pub fn av_failed(&mut self, leg: u64, now: u64, rng: &mut dyn Random) -> Vec<Out> {
        self.av_ended(leg, None, now, rng)
    }

    /// The media node of leg `leg` is lost (link down, no heartbeat): BYE with
    /// `Reason: SIP;cause=503` (RFC 3326 §2), so that the client can dial in again (the next
    /// dial-in goes to another media node); a dial-in still waiting gets 503.
    ///
    /// All legs of a lost node come at once: per conference one partial roster carries every
    /// user whose legs ended (not one per leg to every subscriber). The replies to waiting
    /// INVITEs come apart, per leg, for the core to send where each INVITE came from.
    pub fn av_lost(
        &mut self,
        legs: &[u64],
        now: u64,
        rng: &mut dyn Random,
    ) -> (Vec<(u64, Out)>, Vec<Out>) {
        let mut replies = Vec::new();
        let mut out = Vec::new();
        let mut changed: BTreeMap<Key, BTreeSet<String>> = BTreeMap::new();
        for &leg in legs {
            match self.av_pending.remove(&leg) {
                Some(PendingAv {
                    what: Waiting::DialIn(_),
                    msg,
                    ..
                }) => {
                    self.av_media.leave(leg);
                    replies.push((
                        leg,
                        Out::Reply(reply(&msg, 503, "Service Unavailable", None)),
                    ));
                    continue;
                }
                Some(p) => {
                    replies.push((
                        leg,
                        Out::Reply(reply(&p.msg, 503, "Service Unavailable", None)),
                    ));
                }
                None => {}
            }
            if let Some((k, aor, ended)) = self.av_end(leg, Some(LOST), rng) {
                out.extend(ended);
                changed.entry(k).or_default().insert(aor);
            }
        }
        for (k, aors) in changed {
            let aors: Vec<&str> = aors.iter().map(String::as_str).collect();
            out.extend(self.after_changes(&k, &aors, now, rng));
        }
        (replies, out)
    }

    fn av_ended(
        &mut self,
        leg: u64,
        reason: Option<&str>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        match self.av_end(leg, reason, rng) {
            Some((k, aor, mut out)) => {
                out.extend(self.after_change(&k, &aor, now, rng));
                out
            }
            None => Vec::new(),
        }
    }

    /// Leg `leg` ends: media released, the BYE (`reason`: a Reason header text) and the audit
    /// record; the conference and user it belonged to, for the roster.
    fn av_end(
        &mut self,
        leg: u64,
        reason: Option<&str>,
        rng: &mut dyn Random,
    ) -> Option<(Key, String, Vec<Out>)> {
        let found = self.conferences.iter_mut().find_map(|(k, c)| {
            let av_uri = c.av_uri();
            c.members.iter_mut().find_map(|(aor, m)| {
                let i = m.av.iter().position(|e| e.leg == leg)?;
                let e = m.av.remove(i);
                Some((k.clone(), aor.clone(), av_uri.clone(), e))
            })
        });
        let (k, aor, av_uri, mut e) = found?;
        self.av_media.leave(leg);
        let mut bye = bye_msg(&self.cfg, &av_uri, &aor, &e.epid, &mut e.dlg, rng);
        if let (Some(r), Out::Send { msg, .. }) = (reason, &mut bye) {
            msg.push_header("Reason", r);
        }
        let out = vec![
            bye,
            Out::Audit(Audit::Av {
                aor: aor.clone(),
                conference: self.conf_id(&k),
                why: if reason.is_some() {
                    "media node lost"
                } else {
                    "media failed"
                },
            }),
        ];
        Some((k, aor, out))
    }

    /// The SSRC of a leg's audio, learned by the MCU from the client's first authenticated
    /// packet: into the roster as `src-id` ([RFC 4575] §5.8.4: "the SSRC identifier value
    /// generated by the endpoint for the stream it sends"), so that clients of the forwarding
    /// unit know whose stream a source is. A partial roster goes out when it changes.
    ///
    /// [RFC 4575]: https://www.rfc-editor.org/rfc/rfc4575
    pub fn av_source(&mut self, leg: u64, ssrc: u32, now: u64, rng: &mut dyn Random) -> Vec<Out> {
        let found = self.conferences.iter_mut().find_map(|(k, c)| {
            c.members.iter_mut().find_map(|(aor, m)| {
                let e = m.av.iter_mut().find(|e| e.leg == leg)?;
                let changed = e.ssrc != Some(ssrc);
                e.ssrc = Some(ssrc);
                Some((k.clone(), aor.clone(), changed))
            })
        });
        match found {
            Some((k, aor, true)) => self.after_change(&k, &aor, now, rng),
            _ => Vec::new(),
        }
    }

    /// The legs of a member that leaves: media released, a BYE per dialog (`reason`: a
    /// Reason header text).
    pub(crate) fn av_release(
        &mut self,
        av_uri: &str,
        aor: &str,
        eps: &mut [AvEp],
        reason: Option<&str>,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let mut out = Vec::new();
        for e in eps.iter_mut() {
            self.av_media.leave(e.leg);
            let b = bye_msg(&self.cfg, av_uri, aor, &e.epid, &mut e.dlg, rng);
            out.push(match reason {
                Some(r) => with_reason(b, r),
                None => b,
            });
        }
        out
    }
}

/// 200 OK to a re-INVITE with the media's answer.
fn reoffer_ok(msg: &Message, interval: Option<u64>, answer: String) -> Message {
    let mut ok = reply(msg, 200, "OK", None);
    if let Some(i) = interval {
        ok.push_header("Session-Expires", &format!("{i};refresher=uac"));
        ok.push_header("Require", "timer");
    }
    ok.push_header("Content-Type", "application/sdp");
    ok.body = answer.into_bytes();
    ok
}

/// The keys and change of a modifyEndpointMedia request.
pub(crate) struct EndpointMedia<'a> {
    pub(crate) mcu: &'a str,
    pub(crate) user: &'a str,
    pub(crate) endpoint: &'a str,
    pub(crate) media_id: &'a str,
    pub(crate) block: Option<bool>,
}

impl Conferencing {
    /// modifyEndpointMedia ([MS-CONFAV] §3.2.5.4, pp. 39–41). Authorization as for the
    /// focus's user-level commands ([MS-CONFBAS] §3.5.4.2.2, p. 101): the user itself or a
    /// presenter; unblocking needs mayModifyOwnFilters of the originator's role (§3.2.5.4,
    /// p. 40). The filter takes effect in the mixer at once; we do not renegotiate SDP (a
    /// SHOULD of step 5, documented deviation: the status stays sendrecv, the audio is just
    /// not mixed). Codes: failure with the reason (inference: [MS-CONFBAS] has no response
    /// code "unauthorized"; it is the reason as for the other commands).
    pub(crate) fn endpoint_media(
        &mut self,
        k: &Key,
        by: &str,
        by_role: Role,
        req: EndpointMedia<'_>,
        answer: &dyn Fn(bool, Option<&str>) -> Out,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let Some(c) = self.conferences.get_mut(k) else {
            return vec![answer(false, Some("conferenceDoesntExist"))];
        };
        if !c.av || !req.mcu.eq_ignore_ascii_case(&c.av_uri()) {
            return vec![answer(false, Some("notSupported"))];
        }
        let rules = c.av_rules;
        let conference = c.id.clone();
        let Some(m) = c.members.get_mut(req.user).filter(|m| !m.av.is_empty()) else {
            return vec![answer(false, Some("UserDoesntExist"))];
        };
        let own = req.user == by;
        let refused = |why: &'static str| {
            vec![
                Out::Audit(Audit::Refused {
                    aor: by.to_string(),
                    conference: conference.clone(),
                    why,
                }),
                answer(false, Some("unauthorized")),
            ]
        };
        if !own && by_role != Role::Presenter {
            return refused("muting another user without being presenter");
        }
        let Some(e) = m.av.iter_mut().find(|e| e.entity == req.endpoint) else {
            return vec![answer(false, Some("EndpointDoesntExist"))];
        };
        if req.media_id != "1" {
            return vec![answer(false, Some("OtherFailure"))];
        }
        if req.block == Some(false) && !rules.may_modify(by_role) {
            return vec![
                Out::Audit(Audit::Refused {
                    aor: by.to_string(),
                    conference,
                    why: "unmuting not allowed for the role",
                }),
                answer(false, Some("OtherFailure")),
            ];
        }
        let changed = req.block.is_some_and(|b| b != e.blocked);
        if let Some(b) = req.block {
            e.blocked = b;
            self.av_media.set_heard(e.leg, !b);
        }
        let mut out = vec![answer(true, None)];
        if changed {
            out.push(Out::Audit(Audit::Av {
                aor: req.user.to_string(),
                conference: self.conf_id(k),
                why: if req.block == Some(true) {
                    "muted"
                } else {
                    "unmuted"
                },
            }));
            out.extend(self.user_changed(k, req.user, rng));
        }
        out
    }

    /// modifyConference with audio mediaFiltersRules (§3.2.5.6.1, p. 42): the rules change;
    /// a role whose initial filter is now "block" gets every endpoint of that role blocked,
    /// except the originator's (no re-INVITE, as the section says); "unblock" changes no
    /// endpoint. The caller checked the presenter role.
    pub(crate) fn media_rules(
        &mut self,
        k: &Key,
        by: &str,
        mcu: &str,
        rules: &[c3p::RoleRule],
        answer: &dyn Fn(bool, Option<&str>) -> Out,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let Some(c) = self.conferences.get_mut(k) else {
            return vec![answer(false, Some("conferenceDoesntExist"))];
        };
        if !c.av || !mcu.eq_ignore_ascii_case(&c.av_uri()) {
            return vec![answer(false, Some("notSupported"))];
        }
        for r in rules {
            match r.role.as_str() {
                "presenter" => {
                    c.av_rules.presenter_may = r.may_modify.unwrap_or(c.av_rules.presenter_may);
                    c.av_rules.presenter_block = r.block.unwrap_or(c.av_rules.presenter_block);
                }
                "default" | "attendee" => {
                    c.av_rules.default_may = r.may_modify.unwrap_or(c.av_rules.default_may);
                    c.av_rules.default_block = r.block.unwrap_or(c.av_rules.default_block);
                }
                _ => {}
            }
        }
        let rules = c.av_rules;
        for (aor, m) in c.members.iter_mut() {
            if aor == by || !rules.initial_block(m.role) {
                continue;
            }
            for e in m.av.iter_mut().filter(|e| !e.blocked) {
                e.blocked = true;
                self.av_media.set_heard(e.leg, false);
            }
        }
        let mut out = vec![
            answer(true, None),
            Out::Audit(Audit::Av {
                aor: by.to_string(),
                conference: self.conf_id(k),
                why: if rules.default_block {
                    "audience muted"
                } else {
                    "audience rules changed"
                },
            }),
        ];
        out.extend(self.full_to(k, None, rng));
        out
    }
}

/// The user's A/V endpoints in the roster ([MS-CONFAV] §2.2.2.1, pp. 19–20): media `main-audio`
/// sendrecv, not blocked ([MS-CONFAV] §3.2.3.1.1.2.2 default rule; `media-ingress-filter` in
/// the msci namespace, [MS-CONFBAS] §6 schema, p. 220).
pub(crate) fn av_endpoints_xml(eps: &[AvEp]) -> String {
    let mut s = String::new();
    for e in eps {
        // The status stays sendrecv: we do not renegotiate on a filter change (see
        // `endpoint_media`), as the example of §4.3 (p. 57) shows before its re-INVITE.
        // Video: a second medium `main-video` (§3.2.5.1, the example of §4.2, p. 53).
        let (audio_msi, video_msi) = media_source_ids(e.leg);
        let video = if e.video {
            format!("<media id=\"2\"><type>video</type><label>{MAIN_VIDEO}</label><status>sendrecv</status><msci:media-source-id>{video_msi}</msci:media-source-id></media>")
        } else {
            String::new()
        };
        // RFC 4575 §5.8 order: type, label, src-id, status.
        let src = e
            .ssrc
            .map_or(String::new(), |s| format!("<src-id>{s}</src-id>"));
        s.push_str(&format!(
            "<endpoint entity=\"{}\" msci:session-type=\"audio-video\" msci:endpoint-uri=\"{}\"><status>connected</status><joining-method>dialed-in</joining-method><media id=\"1\"><type>audio</type><label>{MAIN_AUDIO}</label>{src}<status>sendrecv</status><msci:media-ingress-filter>{}</msci:media-ingress-filter><msci:media-source-id>{audio_msi}</msci:media-source-id></media>{video}</endpoint>",
            escape(&e.entity),
            escape(&e.gruu),
            if e.blocked { "block" } else { "unblock" }
        ));
    }
    s
}

/// The media source IDs of a leg's audio and video ([MS-SDPEXT] 20250520 §3.1.5.32, p. 46:
/// allocated by the MCU, unique within the conference, 1 … 4 294 967 040). Legs are numbered
/// per node and a conference lives on one node, so the leg number makes them unique; with
/// ICE they are not put into the SDP (§3.1.5.32.1, p. 46), only into the roster
/// ([MS-CONFAV] §2.2.2.1.2.3, p. 20).
pub fn media_source_ids(leg: u64) -> (u32, u32) {
    let base = 1 + (leg % 8_000_000) as u32 * 512;
    (base, base + 256)
}

/// Whether an SDP answer has a video line with a port (the MCU took the video).
pub(crate) fn answer_has_video(answer: &str) -> bool {
    answer.lines().any(|l| {
        let mut f = l.trim().split(' ');
        f.next() == Some("m=video") && f.next().is_some_and(|p| p != "0")
    })
}

/// The audio filter rules of a conference ([MS-CONFAV] §2.2.1.1.5, pp. 17–18): per role
/// whether users may change their own ingress filter and the filter they start with. Roles:
/// `presenter`, and `default` for everyone else (the form of the client's request, CA-22;
/// `attendee` is read as `default`). Defaults per §3.2.3.1.1.2.2 (p. 31): may modify, unblocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rules {
    pub presenter_may: bool,
    pub default_may: bool,
    pub presenter_block: bool,
    pub default_block: bool,
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            presenter_may: true,
            default_may: true,
            presenter_block: false,
            default_block: false,
        }
    }
}

impl Rules {
    pub(crate) fn may_modify(&self, role: Role) -> bool {
        match role {
            Role::Presenter => self.presenter_may,
            Role::Attendee => self.default_may,
        }
    }

    pub(crate) fn initial_block(&self, role: Role) -> bool {
        match role {
            Role::Presenter => self.presenter_block,
            Role::Attendee => self.default_block,
        }
    }

    fn xml(&self) -> String {
        let rule = |role: &str, may: bool, block: bool| {
            format!(
                "<msci:mayModifyOwnFilters><msci:role>{role}</msci:role><msci:value>{may}</msci:value></msci:mayModifyOwnFilters><msci:initialFilters><msci:role>{role}</msci:role><msci:ingressFilter>{}</msci:ingressFilter></msci:initialFilters>",
                if block { "block" } else { "unblock" }
            )
        };
        let mut s = String::new();
        if *self != Self::default() {
            s.push_str(&rule("presenter", self.presenter_may, self.presenter_block));
        }
        s.push_str(&rule("default", self.default_may, self.default_block));
        s
    }
}

/// The A/V MCU's entity-view ([MS-CONFAV] §3.2.3.1.1, pp. 30–33): audio and video;
/// announcements not modifiable (we play none – a documented deviation from the default
/// `modifiable true` of §3.2.3.1.1.2.1, so the client does not offer a switch that does
/// nothing); the default audio filter rules (§3.2.3.1.1.2.2); the media `main-audio` and
/// `main-video` in the mode "dominant-speaker-switched" (§2.2.1.1.2, pp. 15–16); one video
/// stream per client (multi-view-capable false, §2.2.2.2.1.5, p. 21) and no video filters
/// (video-presentation-mode-capable false, §3.2.3.1.1.2.6, p. 32); no panoramic video.
pub(crate) fn av_view_xml(av_uri: &str, rules: &Rules) -> String {
    format!(
        "<msci:entity-view entity=\"{}\"><msci:entity-capabilities><msav:capabilities xmlns:msav=\"{NS_MSAV}\"><msav:supports-audio>true</msav:supports-audio><msav:supports-video>true</msav:supports-video></msav:capabilities></msci:entity-capabilities><msci:entity-state><msci:locked>false</msci:locked><msci:media><entry label=\"{MAIN_AUDIO}\"><type>audio</type><status>sendrecv</status></entry><entry label=\"{MAIN_VIDEO}\"><type>video</type><status>sendrecv</status><msci:modal-parameters><msci:video-parameters><msav:video-mode xmlns:msav=\"{NS_MSAV}\">dominant-speaker-switched</msav:video-mode></msci:video-parameters></msci:modal-parameters></entry></msci:media><msmcu:entry-exit-announcements xmlns:msmcu=\"{NS_MSMCU}\"><msmcu:modifiable>false</msmcu:modifiable><msmcu:enabled>false</msmcu:enabled></msmcu:entry-exit-announcements><msmcu:multi-view-capable xmlns:msmcu=\"{NS_MSMCU}\">false</msmcu:multi-view-capable><msmcu:video-presentation-mode-capable xmlns:msmcu=\"{NS_MSMCU}\">false</msmcu:video-presentation-mode-capable><msci:mediaFiltersRules xmlns:msav=\"{NS_MSAV}\">{}<msav:type>audio</msav:type></msci:mediaFiltersRules></msci:entity-state></msci:entity-view>",
        escape(av_uri),
        rules.xml()
    )
}
