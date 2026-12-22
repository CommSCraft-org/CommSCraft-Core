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

/// The media side of the A/V MCU (the adapter: sockets, ICE, SRTP, codecs, mixer).
pub trait AvMedia: Send {
    /// A new leg `leg` in conference `conference` with the client's SDP offer: the SDP answer,
    /// or the SIP status to refuse with (488 offer not usable, 503 no capacity).
    fn join(&mut self, leg: u64, conference: &str, offer: &[u8]) -> Result<String, u16>;
    /// A new offer in the leg's dialog (re-INVITE): the answer, or the status to refuse with.
    fn reoffer(&mut self, leg: u64, offer: &[u8]) -> Result<String, u16>;
    /// The leg ended (BYE, conference end, endpoint gone).
    fn leave(&mut self, leg: u64);
    /// Whether the leg's audio goes into the mix (media-ingress-filter; mute).
    fn set_heard(&mut self, _leg: u64, _heard: bool) {}
}

/// No media: every offer is refused (a node without the A/V MCU).
pub struct NoAv;

impl AvMedia for NoAv {
    fn join(&mut self, _: u64, _: &str, _: &[u8]) -> Result<String, u16> {
        Err(488)
    }
    fn reoffer(&mut self, _: u64, _: &[u8]) -> Result<String, u16> {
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
        let (Some(call_id), Some(remote_tag), Some(from), Some(contact)) = (
            msg.call_id().ok().flatten().map(str::to_string),
            msg.from()
                .ok()
                .flatten()
                .and_then(|f| f.param("tag").map(str::to_string)),
            msg.from().ok().flatten().map(|f| f.uri),
            contact_of(msg),
        ) else {
            return vec![Out::Reply(reply(msg, 400, "Bad Request", None))];
        };
        let Some(offer) = sdp_offer(msg) else {
            return vec![Out::Reply(reply(msg, 488, "Not Acceptable Here", None))];
        };
        let (max_ep, max_legs) = (self.cfg.max_endpoints, self.cfg.max_av_legs);
        let legs = self.av_legs();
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
        // §3.2.7.1.2 steps 1–2: GRUU against the endpoint URI, else EPID (the From URI is the
        // authenticated user, checked by the core).
        let mapped = member.focus.iter().any(|f| {
            who.gruu.is_some_and(|g| g.eq_ignore_ascii_case(&f.gruu)) || f.epid == who.epid
        });
        if !mapped {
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
        if member.av.len() >= max_ep {
            return vec![Out::Reply(reply(msg, 486, "Busy Here", None))];
        }
        if legs.saturating_sub(old.len()) >= max_legs {
            return vec![Out::Reply(reply(msg, 503, "Service Unavailable", None))];
        }
        for l in old {
            self.av_media.leave(l);
        }
        let leg = self.next_leg;
        self.next_leg = self.next_leg.wrapping_add(1).max(1);
        let answer = match self.av_media.join(leg, &conference, &offer) {
            Ok(a) => a,
            Err(503) => return vec![Out::Reply(reply(msg, 503, "Service Unavailable", None))],
            Err(_) => return vec![Out::Reply(reply(msg, 488, "Not Acceptable Here", None))],
        };
        let Some(conf) = self.conferences.get_mut(k) else {
            self.av_media.leave(leg);
            return vec![Out::Reply(reply(msg, 404, "Not Found", None))];
        };
        let av_uri = conf.av_uri();
        let rules = conf.av_rules;
        let Some(member) = conf.members.get_mut(who.aor) else {
            self.av_media.leave(leg);
            return vec![Out::Reply(reply(msg, 404, "Not Found", None))];
        };
        // §2.2.1.1.5.2 (p. 18): the initial filter of the user's role.
        let blocked = rules.initial_block(member.role);
        if blocked {
            self.av_media.set_heard(leg, false);
        }
        let tag = random_hex(rng);
        let interval = session_interval(msg);
        member.av.push(AvEp {
            entity: guid(rng),
            epid: who.epid.to_string(),
            gruu: crate::endpoint_uri(who),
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
        out.push(Out::Reply(ok));
        out.push(Out::Audit(Audit::Av {
            aor: who.aor.to_string(),
            conference: self.conf_id(k),
            why: "joined",
        }));
        out.extend(self.user_changed(k, who.aor, rng));
        out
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
        match self.av_media.reoffer(leg, &offer) {
            Ok(answer) => {
                let mut ok = reply(msg, 200, "OK", None);
                if let Some(i) = interval {
                    ok.push_header("Session-Expires", &format!("{i};refresher=uac"));
                    ok.push_header("Require", "timer");
                }
                ok.push_header("Content-Type", "application/sdp");
                ok.body = answer.into_bytes();
                vec![Out::Reply(ok)]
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
        let mut out = vec![
            bye_msg(&self.cfg, &av_uri, &aor, &e.epid, &mut e.dlg, rng),
            Out::Audit(Audit::Av {
                aor: aor.clone(),
                conference: self.conf_id(&k),
                why: "media failed",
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
