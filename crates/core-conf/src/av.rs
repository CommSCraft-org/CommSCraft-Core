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
    /// It follows with [`Conferencing::av_answered`] (a media node over the cluster link).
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

/// An offer waiting for a media node's answer.
#[derive(Debug, Clone)]
pub(crate) struct PendingAv {
    pub(crate) k: Key,
    pub(crate) aor: String,
    pub(crate) epid: String,
    /// The endpoint URI for the roster.
    pub(crate) gruu: String,
    /// The GRUU the INVITE came from (the endpoint is mapped by it, else by EPID).
    pub(crate) via: Option<String>,
    /// The INVITE (the answer and its dialog come from it).
    pub(crate) msg: Message,
    /// A re-INVITE in the leg's dialog, else a dial-in.
    pub(crate) reoffer: bool,
    pub(crate) since: u64,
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
            ("CANCEL", false) if self.pending_of(msg, who).is_some() => self.cancel_av(msg, who),
            ("CANCEL", _) | (_, true) => vec![Out::Reply(reply(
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
        // The dialog's parts must be there (they are taken when the media answered).
        let complete = msg.call_id().ok().flatten().is_some()
            && msg
                .from()
                .ok()
                .flatten()
                .is_some_and(|f| f.param("tag").is_some())
            && contact_of(msg).is_some();
        if !complete {
            return vec![Out::Reply(reply(msg, 400, "Bad Request", None))];
        }
        let Some(offer) = sdp_offer(msg) else {
            return vec![Out::Reply(reply(msg, 488, "Not Acceptable Here", None))];
        };
        let (max_ep, max_legs) = (self.cfg.max_endpoints, self.cfg.max_av_legs);
        // Legs waiting for a media node's answer count too.
        let legs = self.av_legs() + self.av_pending.values().filter(|p| !p.reoffer).count();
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
        // RFC 3261 §14.2 by analogy: one offer of an endpoint at a time; a second dial-in
        // while the first waits for the media node gets 491 (the client may try again).
        let waiting = self
            .av_pending
            .values()
            .filter(|p| !p.reoffer && p.k == *k && p.aor == who.aor)
            .map(|p| p.epid.as_str())
            .collect::<Vec<_>>();
        if waiting.contains(&who.epid) {
            return vec![Out::Reply(reply(msg, 491, "Request Pending", None))];
        }
        let waiting = waiting.len();
        let Some(member) = self
            .conferences
            .get_mut(k)
            .and_then(|c| c.members.get_mut(who.aor))
        else {
            return vec![Out::Reply(reply(msg, 404, "Not Found", None))];
        };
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
        let p = PendingAv {
            k: k.clone(),
            aor: who.aor.to_string(),
            epid: who.epid.to_string(),
            gruu: crate::endpoint_uri(who),
            via: who.gruu.map(str::to_string),
            msg: msg.clone(),
            reoffer: false,
            since: now,
        };
        match self.av_media.join(leg, &conference, &offer) {
            Ok(Answer::Now(a)) => out.extend(self.joined_av(&p, leg, a, now, rng)),
            Ok(Answer::Later) => {
                self.av_pending.insert(leg, p);
                // RFC 3261 §17.2.1: a provisional response while the answer is on its way.
                out.push(Out::Reply(reply(msg, 100, "Trying", None)));
                out.push(Out::AvPending(leg));
            }
            Err(503) => out.push(Out::Reply(reply(msg, 503, "Service Unavailable", None))),
            Err(_) => out.push(Out::Reply(reply(msg, 488, "Not Acceptable Here", None))),
        }
        out
    }

    /// The media took leg `leg` of dial-in `p` with `answer`: the endpoint joins, 200 OK, the
    /// roster.
    fn joined_av(
        &mut self,
        p: &PendingAv,
        leg: u64,
        answer: String,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let (k, msg, aor, epid) = (&p.k, &p.msg, p.aor.as_str(), p.epid.as_str());
        let Some(call_id) = msg.call_id().ok().flatten().map(str::to_string) else {
            self.av_media.leave(leg);
            return vec![Out::Reply(reply(msg, 400, "Bad Request", None))];
        };
        let (Some(remote_tag), Some(from), Some(contact)) = (
            msg.from()
                .ok()
                .flatten()
                .and_then(|f| f.param("tag").map(str::to_string)),
            msg.from().ok().flatten().map(|f| f.uri),
            contact_of(msg),
        ) else {
            self.av_media.leave(leg);
            return vec![Out::Reply(reply(msg, 400, "Bad Request", None))];
        };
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
        if member.lobby || !maps_to(&member.focus, p.via.as_deref(), epid) {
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
        member.av.push(AvEp {
            entity: guid(rng),
            epid: epid.to_string(),
            gruu: p.gruu.clone(),
            dlg: Dlg {
                call_id,
                remote_tag,
                local_tag: tag.clone(),
                target: contact,
                remote: from,
                cseq: 0,
            },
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
        if p.reoffer {
            let interval = self.leg_interval(leg);
            return match (answer, interval) {
                (Ok(a), Some(i)) => vec![Out::Reply(reoffer_ok(&p.msg, i, a))],
                // The leg ended meanwhile.
                (Ok(_), None) => vec![Out::Reply(reply(
                    &p.msg,
                    481,
                    "Call/Transaction Does Not Exist",
                    None,
                ))],
                // RFC 3261 §14.2: a refused re-INVITE leaves the session as it was.
                (Err(_), _) => vec![Out::Reply(reply(&p.msg, 488, "Not Acceptable Here", None))],
            };
        }
        match answer {
            Ok(a) => self.joined_av(&p, leg, a, now, rng),
            Err(503) => vec![Out::Reply(reply(&p.msg, 503, "Service Unavailable", None))],
            Err(_) => vec![Out::Reply(reply(&p.msg, 488, "Not Acceptable Here", None))],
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
        let mut out = Vec::new();
        for leg in late {
            if let Some(p) = self.av_pending.remove(&leg) {
                out.push((
                    leg,
                    Out::Reply(reply(&p.msg, 503, "Service Unavailable", None)),
                ));
                if p.reoffer {
                    let ended = self.av_ended(leg, Some(LOST), now, rng);
                    out.extend(ended.into_iter().map(|o| (leg, o)));
                } else {
                    self.av_media.leave(leg);
                }
            }
        }
        out
    }

    /// Whether leg `leg` waits for a media node's answer.
    pub fn av_waits(&self, leg: u64) -> bool {
        self.av_pending.contains_key(&leg)
    }

    /// The dial-in a CANCEL names (RFC 3261 §9.2: Call-ID, From tag and CSeq number of the
    /// INVITE), from the same user and endpoint.
    fn pending_of(&self, cancel: &Message, who: &Requester<'_>) -> Option<u64> {
        let call_id = cancel.call_id().ok().flatten()?;
        let tag = cancel.from().ok().flatten()?.param("tag")?.to_string();
        let seq = cancel.cseq().ok().flatten()?.number;
        self.av_pending.iter().find_map(|(leg, p)| {
            let same = !p.reoffer
                && p.aor == who.aor
                && p.epid == who.epid
                && p.msg.call_id().ok().flatten() == Some(call_id)
                && p.msg
                    .from()
                    .ok()
                    .flatten()
                    .and_then(|f| f.param("tag").map(str::to_string))
                    == Some(tag.clone())
                && p.msg.cseq().ok().flatten().map(|c| c.number) == Some(seq);
            same.then_some(*leg)
        })
    }

    /// CANCEL of a dial-in still waiting for the media node: 200 to the CANCEL, 487 to the
    /// INVITE (RFC 3261 §9.2), the leg released.
    fn cancel_av(&mut self, msg: &Message, who: &Requester<'_>) -> Vec<Out> {
        let Some(leg) = self.pending_of(msg, who) else {
            return Vec::new();
        };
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
                        k: k.clone(),
                        aor: who.aor.to_string(),
                        epid: who.epid.to_string(),
                        gruu: String::new(),
                        via: None,
                        msg: msg.clone(),
                        reoffer: true,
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
    pub fn av_lost(&mut self, leg: u64, now: u64, rng: &mut dyn Random) -> Vec<Out> {
        let mut out = Vec::new();
        if let Some(p) = self.av_pending.remove(&leg) {
            out.push(Out::Reply(reply(&p.msg, 503, "Service Unavailable", None)));
            if !p.reoffer {
                self.av_media.leave(leg);
                return out;
            }
        }
        out.extend(self.av_ended(leg, Some(LOST), now, rng));
        out
    }

    fn av_ended(
        &mut self,
        leg: u64,
        reason: Option<&str>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let found = self.conferences.iter_mut().find_map(|(k, c)| {
            let av_uri = c.av_uri();
            c.members.iter_mut().find_map(|(aor, m)| {
                let i = m.av.iter().position(|e| e.leg == leg)?;
                let e = m.av.remove(i);
                Some((k.clone(), aor.clone(), av_uri.clone(), e))
            })
        });
        let Some((k, aor, av_uri, mut e)) = found else {
            return Vec::new();
        };
        self.av_media.leave(leg);
        let bye = bye_msg(&self.cfg, &av_uri, &aor, &e.epid, &mut e.dlg, rng);
        let bye = match (reason, bye) {
            (Some(r), Out::Send { aor, epid, mut msg }) => {
                msg.push_header("Reason", r);
                Out::Send { aor, epid, msg }
            }
            (_, b) => b,
        };
        let mut out = vec![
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
        out.extend(self.after_change(&k, &aor, now, rng));
        out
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
