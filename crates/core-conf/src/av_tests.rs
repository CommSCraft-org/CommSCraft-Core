//! The A/V MCU's signalling ([MS-CONFAV]) with the CommSCraft client's conference parser and a
//! media side that records what it is asked.

use super::*;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Log {
    joined: Vec<(u64, String, Vec<u8>)>,
    reoffered: Vec<u64>,
    left: Vec<u64>,
    heard: Vec<(u64, bool)>,
    /// Answers come later (a media node over the cluster link).
    later: bool,
    /// Answers this node's MCU has ready ([`AvMedia::complete`]).
    ready: Vec<(u64, Result<String, u16>)>,
    /// Legs of the application sharing MCU.
    screens: Vec<u64>,
    /// The sharing answer takes the screen video in the wrong direction.
    wrong_direction: bool,
}

struct FakeAv(Arc<Mutex<Log>>, Option<u16>);

impl Log {
    fn heard(&self, leg: u64) -> Option<bool> {
        self.heard
            .iter()
            .rev()
            .find(|(l, _)| *l == leg)
            .map(|(_, h)| *h)
    }
}

impl AvMedia for FakeAv {
    fn join(&mut self, leg: u64, conference: &str, offer: &[u8]) -> Result<Answer, u16> {
        if let Some(code) = self.1 {
            return Err(code);
        }
        let mut l = self.0.lock().unwrap();
        l.joined.push((leg, conference.to_string(), offer.to_vec()));
        if l.later {
            return Ok(Answer::Later);
        }
        // Video taken when offered (as the MCU does).
        let video = if String::from_utf8_lossy(offer).contains("m=video 5002") {
            "m=video 4002 RTP/SAVP 122\r\n"
        } else {
            ""
        };
        Ok(Answer::Now(format!(
            "v=0\r\nm=audio 4000 RTP/SAVP 9\r\na=x-leg:{leg}\r\n{video}"
        )))
    }
    fn join_screen(&mut self, leg: u64, _: &str, offer: &[u8]) -> Result<Answer, u16> {
        let mut l = self.0.lock().unwrap();
        l.screens.push(leg);
        if l.later {
            return Ok(Answer::Later);
        }
        // The reverse direction of the role (as the MCU answers).
        let sharer = String::from_utf8_lossy(offer).contains("role:sharer");
        let direction = if sharer != l.wrong_direction {
            "recvonly"
        } else {
            "sendonly"
        };
        Ok(Answer::Now(format!(
            "v=0\r\nm=applicationsharing 0 TCP/RTP/AVP 127\r\nm=video 4004 RTP/SAVP 122\r\na=label:applicationsharing-video\r\na={direction}\r\na=x-leg:{leg}\r\n"
        )))
    }
    fn reoffer(&mut self, leg: u64, _: &[u8]) -> Result<Answer, u16> {
        let mut l = self.0.lock().unwrap();
        l.reoffered.push(leg);
        if l.later {
            return Ok(Answer::Later);
        }
        Ok(Answer::Now(
            "v=0\r\nm=audio 4000 RTP/SAVP 9\r\na=x-again\r\n".into(),
        ))
    }
    fn leave(&mut self, leg: u64) {
        self.0.lock().unwrap().left.push(leg);
    }
    fn set_heard(&mut self, leg: u64, heard: bool) {
        self.0.lock().unwrap().heard.push((leg, heard));
    }
    fn complete(&mut self, leg: u64) -> Option<Result<String, u16>> {
        let mut l = self.0.lock().unwrap();
        let i = l.ready.iter().position(|(r, _)| *r == leg)?;
        Some(l.ready.remove(i).1)
    }
}

fn av_engine(fail: Option<u16>) -> (Conferencing, Arc<Mutex<Log>>) {
    let mut e = Conferencing::new(Config {
        fqdn: "cs01.example.test".into(),
        domains: vec!["example.test".into()],
        av: true,
        max_av_legs: 2,
        ..Config::default()
    });
    let log = Arc::new(Mutex::new(Log::default()));
    e.set_av_media(Box::new(FakeAv(log.clone(), fail)));
    let body = client::add_conference(
        1,
        ALICE,
        FACTORY,
        ID,
        &[client::McuType::Chat, client::McuType::AudioVideo],
    )
    .unwrap()
    .replace(">32768<", ">0<");
    assert_eq!(
        c3p_answer(&create(&mut e, body)).code,
        client::Code::Success
    );
    (e, log)
}

fn av(e: &Conferencing) -> String {
    format!(
        "sip:alice@example.test;gruu;opaque=app:conf:audio-video:id:{}",
        uri_id(e)
    )
}

/// The client's offer form: multipart/alternative, the ICE-19 SDP last (MS-SIPRE §3.15.4.1).
fn av_invite(e: &Conferencing, aor: &str, call_id: &str, tag: Option<&str>) -> Message {
    let mut m = request("INVITE", &av(e), aor, call_id, tag);
    m.push_header("Content-Type", "multipart/alternative;boundary=\"b1\"");
    m.body = b"--b1\r\nContent-Type: application/sdp\r\nContent-Transfer-Encoding: 7bit\r\nContent-ID: <audio-ice19@commscraft>\r\n\r\nv=0\r\nm=audio 5000 RTP/SAVP 9 0\r\n\r\n--b1--\r\n".to_vec();
    m
}

fn invite_av(
    e: &mut Conferencing,
    aor: &str,
    call_id: &str,
    tag: Option<&str>,
    epid: &str,
) -> Vec<Out> {
    let m = av_invite(e, aor, call_id, tag);
    send_av(e, &m, aor, epid)
}

fn send_av(e: &mut Conferencing, m: &Message, aor: &str, epid: &str) -> Vec<Out> {
    let t = e.target(&av(e)).unwrap();
    e.on_request(&t, m, &who(aor, epid), NOW, &mut Lcg(11))
}

#[test]
fn the_av_mcu_is_announced_and_joined_with_an_invite() {
    let (mut e, log) = av_engine(None);
    // Offered only where the node runs it.
    assert!(e.mcu_types().contains(&AV));
    assert!(!engine().mcu_types().contains(&AV));
    let _ = joined(&mut e, ALICE, "e1", "fa");
    let mut roster = client::Roster::default();
    roster
        .apply(&roster_of(&mut e, ALICE, "e1", "sa"), &focus(&e))
        .unwrap();
    // CA-01: the A/V MCU URI from conf-uris.
    assert_eq!(roster.av_uri.as_deref(), Some(av(&e).as_str()));
    let out = invite_av(&mut e, ALICE, "ca", None, "e1");
    let ok = reply_of(&out);
    assert_eq!(ok.status_code(), Some(200));
    assert_eq!(ok.single("Content-Type").unwrap(), Some("application/sdp"));
    assert!(String::from_utf8_lossy(&ok.body).contains("a=x-leg:1"));
    // The media got the ICE-19 SDP out of the multipart body.
    {
        let l = log.lock().unwrap();
        assert_eq!(l.joined.len(), 1);
        assert_eq!(l.joined[0].1, uri_id(&e));
        assert!(l.joined[0].2.starts_with(b"v=0\r\nm=audio 5000"));
    }
    // The roster names the user's audio (CA-12): the client finds its own audio keys.
    let ab = to_tag(ok);
    let full = roster_of(&mut e, ALICE, "e1", "sa2");
    let mut r2 = client::Roster::default();
    r2.apply(&full, &focus(&e)).unwrap();
    let keys = r2
        .own_audio(ALICE, "sip:alice@example.test;opaque=user:epid:x;gruu")
        .unwrap();
    assert_eq!(keys.media_id, "1");
    assert!(full.contains("main-audio") && full.contains("supports-audio>true"));
    // Re-INVITE: the new offer to the media, 200 with its answer.
    let out = invite_av(&mut e, ALICE, "ca", Some(&ab), "e1");
    assert_eq!(status(&out), 200);
    assert!(String::from_utf8_lossy(&reply_of(&out).body).contains("a=x-again"));
    // BYE: the leg ends, the endpoint leaves the roster.
    let bye = request("BYE", &av(&e), ALICE, "ca", Some(&ab));
    assert_eq!(status(&send_av(&mut e, &bye, ALICE, "e1")), 200);
    assert_eq!(log.lock().unwrap().left, vec![1]);
    assert!(!roster_of(&mut e, ALICE, "e1", "sa3").contains("audio-video\" msci:endpoint-uri"));
}

#[test]
fn only_admitted_members_from_their_own_endpoint_get_audio() {
    let (mut e, log) = av_engine(None);
    // Not in the conference: 404 (§3.2.7.1.2), audited.
    let out = invite_av(&mut e, BOB, "cb", None, "e2");
    assert_eq!(status(&out), 404);
    assert!(out
        .iter()
        .any(|o| matches!(o, Out::Audit(Audit::Refused { .. }))));
    // In the conference, but from another endpoint: 404.
    let _ = joined(&mut e, BOB, "e2", "fb");
    assert_eq!(status(&invite_av(&mut e, BOB, "cb", None, "e9")), 404);
    // No audio line: 488 (§3.2.7.1.2.1).
    let mut m = av_invite(&e, BOB, "cb", None);
    m.body = b"--b1\r\nContent-Type: application/sdp\r\n\r\nv=0\r\nm=video 5000 RTP/AVP 34\r\n--b1--\r\n".to_vec();
    assert_eq!(status(&send_av(&mut e, &m, BOB, "e2")), 488);
    assert!(log.lock().unwrap().joined.is_empty());
    // The legs in all are bounded (503), a foreign dialog gets 481.
    assert_eq!(status(&invite_av(&mut e, BOB, "cb", None, "e2")), 200);
    let _ = joined(&mut e, ALICE, "e1", "fa");
    let _ = joined(&mut e, CAROL, "e3", "fc");
    assert_eq!(status(&invite_av(&mut e, ALICE, "ca", None, "e1")), 200);
    assert_eq!(status(&invite_av(&mut e, CAROL, "cc", None, "e3")), 503);
    let bye = request("BYE", &av(&e), CAROL, "cc", Some("nope"));
    assert_eq!(status(&send_av(&mut e, &bye, CAROL, "e3")), 481);
    // Joining again from the same endpoint replaces the leg.
    assert_eq!(status(&invite_av(&mut e, BOB, "cb2", None, "e2")), 200);
    assert_eq!(log.lock().unwrap().left, vec![1]);
}

#[test]
fn the_audio_ends_with_the_conference_the_user_and_failed_media() {
    let (mut e, log) = av_engine(None);
    let ta = joined(&mut e, ALICE, "e1", "fa");
    let _ = joined(&mut e, BOB, "e2", "fb");
    assert_eq!(status(&invite_av(&mut e, BOB, "cb", None, "e2")), 200);
    // Failed media: a BYE to the client, the leg released.
    let out = e.av_failed(1, NOW, &mut Lcg(3));
    assert!(sends_to(&out, BOB)
        .iter()
        .any(|m| m.method() == Some("BYE")));
    assert_eq!(log.lock().unwrap().left, vec![1]);
    assert!(e.av_failed(1, NOW, &mut Lcg(3)).is_empty());
    // The endpoint signs out: its leg goes without a BYE.
    assert_eq!(status(&invite_av(&mut e, BOB, "cb2", None, "e2")), 200);
    let _ = e.endpoint_gone(BOB, "e2", NOW, &mut Lcg(4));
    assert_eq!(log.lock().unwrap().left, vec![1, 2]);
    // The conference ends: BYE on the A/V dialog too.
    assert_eq!(status(&invite_av(&mut e, ALICE, "ca", None, "e1")), 200);
    let end = client::end_conference(3, ALICE, &focus(&e)).unwrap();
    let out = info(&mut e, ALICE, "fa", &ta, end);
    assert_eq!(
        sends_to(&out, ALICE)
            .iter()
            .filter(|m| m.method() == Some("BYE"))
            .count(),
        2
    );
    assert_eq!(log.lock().unwrap().left, vec![1, 2, 3]);
}

#[test]
fn without_the_av_mcu_audio_is_not_available() {
    // A node without it refuses the MCU type (the client retries with fewer types).
    let mut e = engine();
    let body = client::add_conference(
        1,
        ALICE,
        FACTORY,
        ID,
        &[client::McuType::Chat, client::McuType::AudioVideo],
    )
    .unwrap();
    assert_eq!(
        c3p_answer(&create(&mut e, body)).reason.as_deref(),
        Some("mcuTypeNotAvailable")
    );
    // A conference without it has no A/V URI; its A/V URI is not served.
    let (mut e2, _) = av_engine(Some(488));
    let _ = joined(&mut e2, ALICE, "e1", "fa");
    assert_eq!(status(&invite_av(&mut e2, ALICE, "ca", None, "e1")), 488);
    create_plain(&mut e);
    let _ = joined(&mut e, ALICE, "e1", "fa");
    assert!(!roster_of(&mut e, ALICE, "e1", "sa").contains("audio-video"));
    let t = e.target(&av(&e)).unwrap();
    let out = e.on_request(
        &t,
        &av_invite(&e, ALICE, "ca", None),
        &who(ALICE, "e1"),
        NOW,
        &mut Lcg(1),
    );
    assert_eq!(status(&out), 404);
}

fn own_keys(e: &mut Conferencing, aor: &str, epid: &str, call: &str) -> client::AudioKeys {
    let mut r = client::Roster::default();
    r.apply(&roster_of(e, aor, epid, call), &focus(e)).unwrap();
    let gruu = format!("{aor};opaque=user:epid:x;gruu");
    r.own_audio(aor, &gruu).unwrap()
}

fn muted_in_roster(e: &mut Conferencing, of: &str) -> Option<bool> {
    let mut r = client::Roster::default();
    r.apply(&roster_of(e, ALICE, "e1", "sm"), &focus(e))
        .unwrap();
    r.participants
        .iter()
        .find(|p| p.uri == of)
        .and_then(|p| p.audio_muted())
}

/// CA-20/CA-22 with the client's own requests: a presenter mutes an attendee, the attendee
/// unmutes himself while the rules allow it; muting the audience blocks every attendee and
/// forbids unmuting; nobody else mutes another; wrong keys get the documented reasons.
#[test]
fn presenters_mute_users_and_the_audience() {
    let (mut e, log) = av_engine(None);
    let ta = joined(&mut e, ALICE, "e1", "fa");
    let tb = joined(&mut e, BOB, "e2", "fb");
    let tc = joined(&mut e, CAROL, "e3", "fc");
    let mut e2 = e;
    let e = &mut e2;
    e.cfg.max_av_legs = 10;
    for (who, call, epid) in [(ALICE, "ca", "e1"), (BOB, "cb", "e2"), (CAROL, "cc", "e3")] {
        assert_eq!(status(&invite_av(e, who, call, None, epid)), 200);
    }
    let bob_keys = own_keys(e, BOB, "e2", "sb");
    let av_uri = av(e);
    let mute = |e: &mut Conferencing,
                from: &str,
                call: &str,
                tag: &str,
                k: &client::AudioKeys,
                block: bool| {
        let body = client::modify_endpoint_media(9, from, &focus(e), &av_uri, k, block).unwrap();
        c3p_answer(&info(e, from, call, tag, body))
    };
    // Alice (organizer, presenter) mutes Bob: the mixer stops hearing him, the roster says so.
    let r = mute(e, ALICE, "fa", &ta, &bob_keys, true);
    assert_eq!(r.code, client::Code::Success, "{r:?}");
    assert_eq!(log.lock().unwrap().heard(2), Some(false));
    assert_eq!(muted_in_roster(e, BOB), Some(true));
    // Carol (attendee) may not mute Bob or unmute him.
    let r = mute(e, CAROL, "fc", &tc, &bob_keys, false);
    assert_eq!(
        (r.code, r.reason.as_deref()),
        (client::Code::Failure, Some("unauthorized"))
    );
    // Bob unmutes himself (default rule: may modify).
    let r = mute(e, BOB, "fb", &tb, &bob_keys, false);
    assert_eq!(r.code, client::Code::Success);
    assert_eq!(log.lock().unwrap().heard(2), Some(true));
    assert_eq!(muted_in_roster(e, BOB), Some(false));
    // Wrong keys: endpoint and media.
    let mut wrong = bob_keys.clone();
    wrong.endpoint = "{00000000-0000-0000-0000-000000000000}".into();
    let r = mute(e, ALICE, "fa", &ta, &wrong, true);
    assert_eq!(r.reason.as_deref(), Some("EndpointDoesntExist"));
    let mut wrong = bob_keys.clone();
    wrong.media_id = "2".into();
    assert_eq!(
        mute(e, ALICE, "fa", &ta, &wrong, true).reason.as_deref(),
        Some("OtherFailure")
    );
    let mut wrong = bob_keys.clone();
    wrong.user = "sip:nobody@example.test".into();
    assert_eq!(
        mute(e, ALICE, "fa", &ta, &wrong, true).reason.as_deref(),
        Some("UserDoesntExist")
    );

    // Mute the audience: attendees blocked (Alice, the originator, untouched), unmuting refused.
    let body = client::mute_audience(10, ALICE, &focus(e), &av_uri, true).unwrap();
    assert_eq!(
        c3p_answer(&info(e, ALICE, "fa", &ta, body.clone())).code,
        client::Code::Success
    );
    assert_eq!(log.lock().unwrap().heard(2), Some(false));
    assert_eq!(log.lock().unwrap().heard(3), Some(false));
    assert_eq!(log.lock().unwrap().heard(1), None);
    assert_eq!(muted_in_roster(e, CAROL), Some(true));
    let full = roster_of(e, ALICE, "e1", "sv");
    assert!(
        full.contains("<msci:role>default</msci:role><msci:value>false</msci:value>"),
        "{full}"
    );
    let r = mute(e, BOB, "fb", &tb, &bob_keys, false);
    assert_eq!(
        (r.code, r.reason.as_deref()),
        (client::Code::Failure, Some("OtherFailure"))
    );
    // Attendees may not change the rules; a newcomer starts blocked.
    let body_c = client::mute_audience(11, CAROL, &focus(e), &av_uri, false).unwrap();
    assert_eq!(
        c3p_answer(&info(e, CAROL, "fc", &tc, body_c))
            .reason
            .as_deref(),
        Some("unauthorized")
    );
    assert_eq!(status(&invite_av(e, CAROL, "cc2", None, "e3")), 200);
    assert_eq!(log.lock().unwrap().heard(4), Some(false));
    // Unmuting the audience restores the rules but unblocks nobody (§3.2.5.6.1).
    let body = client::mute_audience(12, ALICE, &focus(e), &av_uri, false).unwrap();
    assert_eq!(
        c3p_answer(&info(e, ALICE, "fa", &ta, body)).code,
        client::Code::Success
    );
    assert_eq!(log.lock().unwrap().heard(2), Some(false));
    assert_eq!(
        mute(e, BOB, "fb", &tb, &bob_keys, false).code,
        client::Code::Success
    );
    assert_eq!(log.lock().unwrap().heard(2), Some(true));
}

/// [MS-CONFAV] §2.2.1.1.2 (pp. 15–16), §3.2.3.1.1 (pp. 30–33): the MCU offers video in the
/// mode "dominant-speaker-switched"; a leg whose video the MCU took has the medium
/// `main-video` in the roster, one without video only `main-audio`.
#[test]
fn video_is_announced_and_named_per_endpoint() {
    let (mut e, _log) = av_engine(None);
    let _ = joined(&mut e, ALICE, "e1", "fa");
    let _ = joined(&mut e, BOB, "e2", "fb");
    let mut m = av_invite(&e, ALICE, "ca", None);
    m.body = b"--b1\r\nContent-Type: application/sdp\r\n\r\nv=0\r\nm=audio 5000 RTP/SAVP 9\r\nm=video 5002 RTP/SAVP 122\r\n--b1--\r\n".to_vec();
    assert_eq!(status(&send_av(&mut e, &m, ALICE, "e1")), 200);
    assert_eq!(status(&invite_av(&mut e, BOB, "cb", None, "e2")), 200);
    let full = roster_of(&mut e, ALICE, "e1", "sa");
    assert!(full.contains("supports-video>true"), "{full}");
    assert!(full.contains("<entry label=\"main-video\"><type>video</type>"));
    assert!(full.contains("dominant-speaker-switched"));
    assert!(full.contains("multi-view-capable xmlns:msmcu=\"http://schemas.microsoft.com/rtc/2009/03/commonmcuextensions\">false"));
    // Alice's endpoint has video, Bob's not.
    let alice = full
        .split("<user ")
        .skip(1)
        .find(|u| u.contains("alice@"))
        .unwrap();
    let bob = full
        .split("<user ")
        .skip(1)
        .find(|u| u.contains("bob@"))
        .unwrap();
    assert!(alice.contains("<label>main-video</label>"), "{alice}");
    assert!(!bob.contains("<label>main-video</label>"));
    // The client reads the roster as before, and finds Alice's video source (CA-12): the MSI
    // the MCU allocated for her leg, unique in the conference.
    let mut r = client::Roster::default();
    r.apply(&full, &focus(&e)).unwrap();
    let (a_audio, a_video) = crate::media_source_ids(1);
    let (b_audio, _) = crate::media_source_ids(2);
    assert!(alice.contains(&format!("<msci:media-source-id>{a_video}<")));
    assert!(alice.contains(&format!("<msci:media-source-id>{a_audio}<")));
    assert!(bob.contains(&format!("<msci:media-source-id>{b_audio}<")));
    let sources: Vec<u32> = r
        .participants
        .iter()
        .filter_map(|p| p.video_source())
        .collect();
    assert_eq!(sources, vec![a_video]);
    assert!(r
        .own_audio(ALICE, "sip:alice@example.test;opaque=user:epid:x;gruu")
        .is_some());
}

#[test]
fn only_an_answered_video_line_counts() {
    use crate::av::answer_has_video;
    assert!(answer_has_video(
        "v=0\r\nm=audio 1 RTP/SAVP 9\r\nm=video 4002 RTP/SAVP 122\r\n"
    ));
    assert!(!answer_has_video(
        "v=0\r\nm=audio 1 RTP/SAVP 9\r\nm=video 0 RTP/SAVP 122\r\n"
    ));
    assert!(!answer_has_video("v=0\r\nm=audio 1 RTP/SAVP 9\r\n"));
    assert!(!answer_has_video("m=videox 4002 RTP/SAVP 122"));
}

#[test]
fn media_source_ids_are_unique_and_in_range() {
    let mut seen = std::collections::HashSet::new();
    for leg in [1u64, 2, 3, 7_999_999, 8_000_000, u64::MAX] {
        let (a, v) = crate::media_source_ids(leg);
        assert!(a >= 1 && v <= 4_294_967_040 && a != v, "{leg}: {a} {v}");
        if leg < 8_000_000 {
            assert!(seen.insert(a) && seen.insert(v));
        }
    }
}

/// SRV-SR-49: the SSRC of a leg's audio, learned by the MCU, goes into the roster as `src-id`
/// (RFC 4575 §5.8.4, between label and status) with a partial notification; the same SSRC again
/// changes nothing, an unknown leg nothing either.
#[test]
fn the_source_of_a_leg_is_in_the_roster() {
    let (mut e, _log) = av_engine(None);
    let _ = joined(&mut e, ALICE, "e1", "fa");
    let _ = joined(&mut e, BOB, "e2", "fb");
    assert_eq!(status(&invite_av(&mut e, ALICE, "ca", None, "e1")), 200);
    assert_eq!(status(&invite_av(&mut e, BOB, "cb", None, "e2")), 200);
    let before = roster_of(&mut e, BOB, "e2", "sb");
    assert!(!before.contains("<src-id>"));
    let out = e.av_source(1, 0x1234_5678, NOW, &mut Lcg(5));
    assert!(
        sends_to(&out, BOB)
            .iter()
            .any(|m| String::from_utf8_lossy(&m.body).contains("<src-id>305419896</src-id>")),
        "a partial roster with Alice's source"
    );
    assert!(e.av_source(1, 0x1234_5678, NOW, &mut Lcg(5)).is_empty());
    assert!(e.av_source(99, 7, NOW, &mut Lcg(5)).is_empty());
    let full = roster_of(&mut e, BOB, "e2", "sb2");
    assert!(
        full.contains(
            "<label>main-audio</label><src-id>305419896</src-id><status>sendrecv</status>"
        ),
        "{full}"
    );
}

fn replies(out: &[Out]) -> Vec<u16> {
    out.iter()
        .filter_map(|o| match o {
            Out::Reply(m) => m.status_code(),
            _ => None,
        })
        .collect()
}

fn pending(out: &[Out]) -> Option<u64> {
    out.iter().find_map(|o| match o {
        Out::AvPending(l) => Some(*l),
        _ => None,
    })
}

const ANSWER: &str = "v=0\r\nm=audio 4000 RTP/SAVP 9\r\na=x-node\r\n";

#[test]
fn a_media_node_answers_later() {
    let (mut e, log) = av_engine(None);
    log.lock().unwrap().later = true;
    let _ = joined(&mut e, ALICE, "e1", "fa");
    // 100 Trying at once, the final answer when the node's comes (RFC 3261 §17.2.1).
    let out = invite_av(&mut e, ALICE, "ca", None, "e1");
    assert_eq!(replies(&out), vec![100]);
    let leg = pending(&out).unwrap();
    assert!(!roster_of(&mut e, ALICE, "e1", "sa").contains("audio-video\" msci:endpoint-uri"));
    let out = e.av_answered(leg, Ok(ANSWER.into()), NOW + 1, &mut Lcg(5));
    let ok = reply_of(&out);
    assert_eq!(ok.status_code(), Some(200));
    assert!(String::from_utf8_lossy(&ok.body).contains("a=x-node"));
    assert_eq!(e.av_legs(), 1);
    assert!(roster_of(&mut e, ALICE, "e1", "sa2").contains("audio-video\" msci:endpoint-uri"));
    // A re-offer waits too; another offer meanwhile gets 491 (RFC 3261 §14.2).
    let ab = to_tag(ok);
    let out = invite_av(&mut e, ALICE, "ca", Some(&ab), "e1");
    assert_eq!((replies(&out), pending(&out)), (vec![100], Some(leg)));
    assert_eq!(
        replies(&invite_av(&mut e, ALICE, "ca", Some(&ab), "e1")),
        vec![491]
    );
    let out = e.av_answered(leg, Ok(ANSWER.into()), NOW + 2, &mut Lcg(6));
    assert_eq!(replies(&out), vec![200]);
    // A refused re-offer leaves the leg as it was.
    let _ = invite_av(&mut e, ALICE, "ca", Some(&ab), "e1");
    assert_eq!(
        replies(&e.av_answered(leg, Err(488), NOW + 3, &mut Lcg(7))),
        vec![488]
    );
    assert_eq!(e.av_legs(), 1);
    assert!(log.lock().unwrap().left.is_empty());
    // An answer nobody waits for changes nothing.
    assert!(e
        .av_answered(leg, Ok(ANSWER.into()), NOW + 4, &mut Lcg(8))
        .is_empty());
    assert_eq!(e.av_legs(), 1);
}

/// This node's MCU answers later too (its relayed candidates): the answer is taken from it
/// when it reports the leg ready, once; a report without an answer changes nothing.
#[test]
fn the_own_mcu_answers_once_its_candidates_are_in() {
    let (mut e, log) = av_engine(None);
    log.lock().unwrap().later = true;
    let _ = joined(&mut e, ALICE, "e1", "fa");
    let out = invite_av(&mut e, ALICE, "ca", None, "e1");
    assert_eq!(replies(&out), vec![100]);
    let leg = pending(&out).unwrap();
    assert!(e.av_complete(leg, NOW + 1, &mut Lcg(1)).is_empty());
    assert!(e.av_waits(leg));
    log.lock().unwrap().ready.push((leg, Ok(ANSWER.into())));
    let out = e.av_complete(leg, NOW + 1, &mut Lcg(2));
    assert_eq!(replies(&out), vec![200]);
    assert_eq!(e.av_legs(), 1);
    assert!(e.av_complete(leg, NOW + 2, &mut Lcg(3)).is_empty());
    // A join that fails at the end is refused with its status.
    let _ = joined(&mut e, BOB, "e2", "fb");
    let b = pending(&invite_av(&mut e, BOB, "cb", None, "e2")).unwrap();
    log.lock().unwrap().ready.push((b, Err(488)));
    assert_eq!(replies(&e.av_complete(b, NOW + 3, &mut Lcg(4))), vec![488]);
    assert_eq!(e.av_legs(), 1);
}

#[test]
fn a_media_node_that_does_not_answer_in_time_gets_503() {
    let (mut e, log) = av_engine(None);
    log.lock().unwrap().later = true;
    let _ = joined(&mut e, ALICE, "e1", "fa");
    let _ = joined(&mut e, BOB, "e2", "fb");
    let _ = joined(&mut e, CAROL, "e3", "fc");
    let a = pending(&invite_av(&mut e, ALICE, "ca", None, "e1")).unwrap();
    // Waiting dial-ins count against the bound of legs (2 here).
    let b = pending(&invite_av(&mut e, BOB, "cb", None, "e2")).unwrap();
    assert_eq!(
        replies(&invite_av(&mut e, CAROL, "cc", None, "e3")),
        vec![503]
    );
    // Before the deadline nothing; at it 503 per leg and the leg is released.
    let (none, rest) = e.av_late(NOW + AV_ANSWER_WITHIN - 1, &mut Lcg(1));
    assert!(none.is_empty() && rest.is_empty());
    let (late, _) = e.av_late(NOW + AV_ANSWER_WITHIN, &mut Lcg(2));
    let mut legs: Vec<u64> = late.iter().map(|(l, _)| *l).collect();
    legs.sort_unstable();
    assert_eq!(legs, vec![a, b]);
    let out: Vec<Out> = late.into_iter().map(|(_, o)| o).collect();
    assert_eq!(replies(&out), vec![503, 503]);
    assert!(!e.av_waits(a) && !e.av_waits(b));
    let mut left = log.lock().unwrap().left.clone();
    left.sort_unstable();
    assert_eq!(left, vec![a, b]);
    // The late answer: released again, nobody joins.
    let _ = e.av_answered(a, Ok(ANSWER.into()), NOW + 11, &mut Lcg(3));
    assert_eq!(e.av_legs(), 0);
    assert_eq!(
        log.lock().unwrap().left.iter().filter(|l| **l == a).count(),
        2
    );
}

#[test]
fn a_waiting_dial_in_can_be_cancelled() {
    let (mut e, log) = av_engine(None);
    log.lock().unwrap().later = true;
    let _ = joined(&mut e, ALICE, "e1", "fa");
    let invite = av_invite(&e, ALICE, "ca", None);
    let leg = pending(&send_av(&mut e, &invite, ALICE, "e1")).unwrap();
    // Someone else's CANCEL does not match (481).
    let cancel = request("CANCEL", &av(&e), ALICE, "ca", None);
    assert_eq!(replies(&send_av(&mut e, &cancel, ALICE, "e9")), vec![481]);
    // RFC 3261 §9.2: 200 to the CANCEL, 487 to the INVITE.
    assert_eq!(
        replies(&send_av(&mut e, &cancel, ALICE, "e1")),
        vec![200, 487]
    );
    assert_eq!(log.lock().unwrap().left, vec![leg]);
    assert!(!e.av_waits(leg));
    assert!(e.av_answered(leg, Err(503), NOW, &mut Lcg(1)).is_empty());
    assert_eq!(e.av_legs(), 0);
}

/// What a lost media node's legs bring, the replies first.
fn lost(e: &mut Conferencing, legs: &[u64], now: u64, seed: u32) -> Vec<Out> {
    let (replies, rest) = e.av_lost(legs, now, &mut Lcg(seed));
    replies.into_iter().map(|(_, o)| o).chain(rest).collect()
}

#[test]
fn a_lost_media_node_ends_its_legs_with_503() {
    let (mut e, log) = av_engine(None);
    let _ = joined(&mut e, ALICE, "e1", "fa");
    let _ = joined(&mut e, BOB, "e2", "fb");
    assert_eq!(status(&invite_av(&mut e, ALICE, "ca", None, "e1")), 200);
    // The BYE says why (RFC 3326), so the client dials in again.
    let out = lost(&mut e, &[1], NOW, 3);
    let bye = sends_to(&out, ALICE)
        .into_iter()
        .find(|m| m.method() == Some("BYE"))
        .unwrap();
    assert_eq!(bye.single("Reason").unwrap(), Some(LOST));
    assert!(out.iter().any(|o| matches!(
        o,
        Out::Audit(Audit::Av {
            why: "media node lost",
            ..
        })
    )));
    assert_eq!(e.av_legs(), 0);
    // A dial-in still waiting gets 503.
    log.lock().unwrap().later = true;
    let leg = pending(&invite_av(&mut e, BOB, "cb", None, "e2")).unwrap();
    assert_eq!(replies(&lost(&mut e, &[leg], NOW, 4)), vec![503]);
    assert_eq!(log.lock().unwrap().left, vec![1, leg]);
}

/// All legs of a lost node at once: each dialog ends, but every subscriber (carol too, who
/// has no audio) gets one partial roster with all the users whose legs ended, not one per leg.
#[test]
fn a_lost_media_node_sends_one_roster_per_conference() {
    let (mut e, _log) = av_engine(None);
    let _ = joined(&mut e, ALICE, "e1", "fa");
    let _ = joined(&mut e, BOB, "e2", "fb");
    let _ = joined(&mut e, CAROL, "e3", "fc");
    for (who, epid, call) in [(ALICE, "e1", "sa"), (BOB, "e2", "sb"), (CAROL, "e3", "sc")] {
        let _ = roster_of(&mut e, who, epid, call);
    }
    assert_eq!(status(&invite_av(&mut e, ALICE, "ca", None, "e1")), 200);
    assert_eq!(status(&invite_av(&mut e, BOB, "cb", None, "e2")), 200);
    let (replies_of, out) = e.av_lost(&[1, 2], NOW, &mut Lcg(3));
    assert!(replies_of.is_empty());
    for who in [ALICE, BOB, CAROL] {
        let notifies: Vec<String> = sends_to(&out, who)
            .into_iter()
            .filter(|m| matches!(m.method(), Some("NOTIFY" | "BENOTIFY")))
            .map(|m| String::from_utf8_lossy(&m.body).into_owned())
            .collect();
        assert_eq!(notifies.len(), 1, "{who}: {notifies:?}");
        let doc = notifies.first().unwrap();
        assert!(doc.contains("state=\"partial\""), "{doc}");
        assert!(doc.contains(ALICE) && doc.contains(BOB), "{doc}");
        assert!(!doc.contains("audio-video\" msci:endpoint-uri"), "{doc}");
    }
    assert_eq!(
        sends_to(&out, ALICE)
            .into_iter()
            .filter(|m| m.method() == Some("BYE"))
            .count(),
        1
    );
    assert_eq!(e.av_legs(), 0);
}

/// An established leg with a waiting re-offer: alice in audio, her re-INVITE pending.
fn reoffer_waiting(e: &mut Conferencing, log: &Arc<Mutex<Log>>) -> u64 {
    let _ = joined(e, ALICE, "e1", "fa");
    let ok = invite_av(e, ALICE, "ca", None, "e1");
    assert_eq!(status(&ok), 200);
    log.lock().unwrap().later = true;
    let ab = to_tag(reply_of(&ok));
    pending(&invite_av(e, ALICE, "ca", Some(&ab), "e1")).unwrap()
}

fn bye_with_lost(out: &[Out]) -> bool {
    sends_to(out, ALICE)
        .into_iter()
        .any(|m| m.method() == Some("BYE") && m.single("Reason").ok().flatten() == Some(LOST))
}

#[test]
fn a_lost_media_node_also_ends_a_leg_whose_reoffer_waits() {
    let (mut e, log) = av_engine(None);
    let leg = reoffer_waiting(&mut e, &log);
    let out = lost(&mut e, &[leg], NOW + 1, 3);
    // 503 to the re-INVITE and a BYE for the dialog: no call stays without media.
    assert_eq!(replies(&out), vec![503]);
    assert!(bye_with_lost(&out));
    assert_eq!(e.av_legs(), 0);
    assert_eq!(log.lock().unwrap().left, vec![leg]);
}

#[test]
fn a_reoffer_answered_too_late_ends_its_leg() {
    let (mut e, log) = av_engine(None);
    let leg = reoffer_waiting(&mut e, &log);
    let (late, rest) = e.av_late(NOW + AV_ANSWER_WITHIN, &mut Lcg(4));
    assert!(late.iter().all(|(l, _)| *l == leg));
    let out: Vec<Out> = late.into_iter().map(|(_, o)| o).chain(rest).collect();
    // The media node may have taken the offer the client drops: the leg ends, the client
    // dials in again.
    assert_eq!(replies(&out), vec![503]);
    assert!(bye_with_lost(&out));
    assert_eq!(e.av_legs(), 0);
    // Its answer then finds nobody and is released again.
    assert!(e
        .av_answered(leg, Ok(ANSWER.into()), NOW + 11, &mut Lcg(5))
        .is_empty());
    assert_eq!(e.av_legs(), 0);
}

#[test]
fn a_dial_in_mapped_by_its_gruu_joins_after_a_late_answer() {
    let (mut e, log) = av_engine(None);
    log.lock().unwrap().later = true;
    let gruu = format!("{ALICE};opaque=user:epid:0123456789abcdef0123456789abcdef;gruu");
    let w = Requester {
        aor: ALICE,
        epid: "e1",
        gruu: Some(&gruu),
    };
    let (code, _) = join_as(&mut e, &w, "fa");
    assert_eq!(code, 200);
    // The same endpoint by GRUU, with another EPID ([MS-CONFAV] §3.2.7.1.2 step 1).
    let d = Requester {
        aor: ALICE,
        epid: "e9",
        gruu: Some(&gruu),
    };
    let invite = av_invite(&e, ALICE, "ca", None);
    let t = e.target(&av(&e)).unwrap();
    let leg = pending(&e.on_request(&t, &invite, &d, NOW, &mut Lcg(1))).unwrap();
    let out = e.av_answered(leg, Ok(ANSWER.into()), NOW + 1, &mut Lcg(2));
    assert_eq!(status(&out), 200);
    assert_eq!(e.av_legs(), 1);
}

#[test]
fn a_second_dial_in_while_one_waits_gets_491() {
    let (mut e, log) = av_engine(None);
    log.lock().unwrap().later = true;
    let _ = joined(&mut e, ALICE, "e1", "fa");
    let leg = pending(&invite_av(&mut e, ALICE, "ca", None, "e1")).unwrap();
    // The same endpoint again (a new dialog): 491, no second leg.
    assert_eq!(
        replies(&invite_av(&mut e, ALICE, "ca2", None, "e1")),
        vec![491]
    );
    let out = e.av_answered(leg, Ok(ANSWER.into()), NOW + 1, &mut Lcg(2));
    assert_eq!(status(&out), 200);
    assert_eq!(e.av_legs(), 1);
    assert_eq!(log.lock().unwrap().joined.len(), 1);
}

#[test]
fn the_others_learn_at_once_that_a_replaced_leg_is_gone() {
    let (mut e, log) = av_engine(None);
    let _ = joined(&mut e, ALICE, "e1", "fa");
    let _ = joined(&mut e, BOB, "e2", "fb");
    let _ = roster_of(&mut e, BOB, "e2", "sb");
    assert_eq!(status(&invite_av(&mut e, ALICE, "ca", None, "e1")), 200);
    // alice dials in again; the old leg goes before the media node answers.
    log.lock().unwrap().later = true;
    let out = invite_av(&mut e, ALICE, "ca2", None, "e1");
    assert!(pending(&out).is_some());
    assert!(sends_to(&out, BOB)
        .into_iter()
        .any(|m| m.method() == Some("BENOTIFY") || m.method() == Some("NOTIFY")));
    assert_eq!(e.av_legs(), 0);
}

// ---------------------------------------------------------------------------------------
// The application sharing MCU ([MS-CONFAS] 20250520).

fn as_engine() -> (Conferencing, Arc<Mutex<Log>>) {
    let mut e = Conferencing::new(Config {
        fqdn: "cs01.example.test".into(),
        domains: vec!["example.test".into()],
        av: true,
        max_av_legs: 8,
        ..Config::default()
    });
    let log = Arc::new(Mutex::new(Log::default()));
    e.set_av_media(Box::new(FakeAv(log.clone(), None)));
    let body = client::add_conference(
        1,
        ALICE,
        FACTORY,
        ID,
        &[
            client::McuType::Chat,
            client::McuType::AudioVideo,
            client::McuType::ApplicationSharing,
        ],
    )
    .unwrap()
    .replace(">32768<", ">0<");
    assert_eq!(
        c3p_answer(&create(&mut e, body)).code,
        client::Code::Success
    );
    (e, log)
}

fn as_uri(e: &Conferencing) -> String {
    format!(
        "sip:alice@example.test;gruu;opaque=app:conf:applicationsharing:id:{}",
        uri_id(e)
    )
}

/// The client's offer to the application sharing MCU: the RDP line disabled in the role, the
/// screen video line (CS-02, CS-03).
fn share_offer(role: &str) -> Vec<u8> {
    let direction = if role == "sharer" {
        "sendonly"
    } else {
        "recvonly"
    };
    format!("v=0\r\nm=applicationsharing 0 TCP/RTP/AVP 127\r\na=x-applicationsharing-role:{role}\r\nm=video 5002 RTP/SAVP 122\r\na=label:applicationsharing-video\r\na={direction}\r\n").into_bytes()
}

fn invite_as(
    e: &mut Conferencing,
    aor: &str,
    call_id: &str,
    epid: &str,
    body: Vec<u8>,
) -> Vec<Out> {
    let mut m = request("INVITE", &as_uri(e), aor, call_id, None);
    m.push_header("Content-Type", "application/sdp");
    m.body = body;
    let t = e.target(&as_uri(e)).unwrap();
    e.on_request(&t, &m, &who(aor, epid), NOW, &mut Lcg(17))
}

fn roster(e: &mut Conferencing, aor: &str, epid: &str, call_id: &str) -> client::Roster {
    let mut r = client::Roster::default();
    r.apply(&roster_of(e, aor, epid, call_id), &focus(e))
        .unwrap();
    r
}

#[test]
fn one_sharer_shares_its_screen_to_the_viewers() {
    let (mut e, log) = as_engine();
    assert!(e.mcu_types().contains(&APPSHARING));
    let ta = joined(&mut e, ALICE, "e1", "fa");
    let _ = joined(&mut e, BOB, "e2", "fb");
    let _ = joined(&mut e, CAROL, "e3", "fc");
    let f = focus(&e);
    // CS-01: the MCU's URI from conf-uris.
    let r = roster(&mut e, ALICE, "e1", "s1");
    assert_eq!(r.as_uri.as_deref(), Some(as_uri(&e).as_str()));
    // Alice shares: 200 with the MCU's answer, the MCU as Contact.
    let out = invite_as(&mut e, ALICE, "ca", "e1", share_offer("sharer"));
    let ok = reply_of(&out);
    assert_eq!(ok.status_code(), Some(200));
    assert!(ok
        .single("Contact")
        .unwrap()
        .unwrap()
        .contains("app:conf:applicationsharing:id:"));
    assert_eq!(log.lock().unwrap().screens, vec![1]);
    // CS-10, CA-13: the roster names her the sharer with her screen's source.
    let r = roster(&mut e, BOB, "e2", "s2");
    let sharer = r.screen_sharer().unwrap();
    assert_eq!(sharer.uri, ALICE);
    let src = sharer.endpoints.iter().find_map(|x| x.screen_source);
    assert_eq!(src, Some(media_source_ids(1).1));
    // Bob views.
    assert_eq!(
        status(&invite_as(&mut e, BOB, "cb", "e2", share_offer("viewer"))),
        200
    );
    let r = roster(&mut e, CAROL, "e3", "s3");
    let bob = r.participants.iter().find(|p| p.uri == BOB).unwrap();
    assert!(bob.endpoints.iter().any(|x| x.sharing == Some(false)));
    // Bob is an attendee: he may not share ([MS-CONFAS] §3.3.5.7.2, server mode 14).
    let out = invite_as(&mut e, BOB, "cb2", "e2", share_offer("sharer"));
    assert_eq!(status(&out), 403);
    assert!(reply_of(&out)
        .single("ms-diagnostics-public")
        .unwrap()
        .unwrap()
        .starts_with("21002;"));
    // Carol, made presenter, shares: Alice is ejected by BYE ([MS-CONFAS] §3.3.5.6), Carol is
    // the sharer.
    let roles = client::modify_user_roles(7, ALICE, &f, CAROL, client::Role::Presenter).unwrap();
    let _ = info(&mut e, ALICE, "fa", &ta, roles);
    let out = invite_as(&mut e, CAROL, "cc", "e3", share_offer("sharer"));
    assert_eq!(status(&out), 200);
    let bye = sends_to(&out, ALICE)
        .into_iter()
        .find(|m| m.method() == Some("BYE"))
        .unwrap();
    assert!(bye
        .single("ms-diagnostics-public")
        .unwrap()
        .unwrap()
        .starts_with("21000;"));
    assert!(bye
        .single("From")
        .unwrap()
        .unwrap()
        .contains("applicationsharing"));
    assert!(log.lock().unwrap().left.contains(&1));
    let r = roster(&mut e, BOB, "e2", "s4");
    assert_eq!(r.screen_sharer().unwrap().uri, CAROL);
    assert!(out.iter().any(|o| matches!(
        o,
        Out::Audit(Audit::Av {
            why: "sharer replaced",
            ..
        })
    )));
    // Carol made attendee again: her sharing ends with a BYE.
    let roles = client::modify_user_roles(8, ALICE, &f, CAROL, client::Role::Attendee).unwrap();
    let out = info(&mut e, ALICE, "fa", &ta, roles);
    let bye = sends_to(&out, CAROL)
        .into_iter()
        .find(|m| m.method() == Some("BYE"))
        .unwrap();
    assert!(bye
        .single("ms-diagnostics-public")
        .unwrap()
        .unwrap()
        .starts_with("21002;"));
    assert!(roster(&mut e, BOB, "e2", "s5").screen_sharer().is_none());
    // Bob, viewing and made presenter, shares: his viewing leg ends with a BYE (the refused
    // attempt above left it in place).
    let roles = client::modify_user_roles(9, ALICE, &f, BOB, client::Role::Presenter).unwrap();
    let _ = info(&mut e, ALICE, "fa", &ta, roles);
    let out = invite_as(&mut e, BOB, "cb3", "e2", share_offer("sharer"));
    assert_eq!(status(&out), 200);
    let bye = sends_to(&out, BOB)
        .into_iter()
        .find(|m| m.method() == Some("BYE"))
        .unwrap();
    assert_eq!(bye.single("Call-ID").unwrap().unwrap(), "cb");
    assert_eq!(
        roster(&mut e, CAROL, "e3", "s6")
            .screen_sharer()
            .unwrap()
            .uri,
        BOB
    );
}

/// A sharer's dial-in that a media node answers later is checked again on the answer: made
/// attendee meanwhile, it does not share (403, 21002), and its leg is released. Audio and
/// sharing of one endpoint may wait at the same time (separate legs, no 491).
#[test]
fn a_late_sharing_answer_is_checked_against_the_role() {
    let (mut e, log) = as_engine();
    log.lock().unwrap().later = true;
    let ta = joined(&mut e, ALICE, "e1", "fa");
    let _ = joined(&mut e, BOB, "e2", "fb");
    let f = focus(&e);
    let roles = client::modify_user_roles(7, ALICE, &f, BOB, client::Role::Presenter).unwrap();
    let _ = info(&mut e, ALICE, "fa", &ta, roles);
    let out = invite_as(&mut e, BOB, "cb", "e2", share_offer("sharer"));
    assert_eq!(replies(&out), vec![100]);
    let leg = pending(&out).unwrap();
    assert_eq!(
        replies(&invite_av(&mut e, BOB, "ca", None, "e2")),
        vec![100]
    );
    // A second sharing dial-in of the endpoint meanwhile: 491 (RFC 3261 §14.2).
    assert_eq!(
        replies(&invite_as(&mut e, BOB, "cb2", "e2", share_offer("viewer"))),
        vec![491]
    );
    let roles = client::modify_user_roles(8, ALICE, &f, BOB, client::Role::Attendee).unwrap();
    let _ = info(&mut e, ALICE, "fa", &ta, roles);
    let answer = "v=0\r\nm=applicationsharing 0 TCP/RTP/AVP 127\r\nm=video 4004 RTP/SAVP 122\r\na=label:applicationsharing-video\r\na=recvonly\r\n";
    let out = e.av_answered(leg, Ok(answer.into()), NOW + 1, &mut Lcg(5));
    let no = reply_of(&out);
    assert_eq!(no.status_code(), Some(403));
    assert!(no
        .single("ms-diagnostics-public")
        .unwrap()
        .unwrap()
        .starts_with("21002;"));
    assert!(log.lock().unwrap().left.contains(&leg));
    assert!(roster(&mut e, ALICE, "e1", "s1").screen_sharer().is_none());
}

#[test]
fn sharing_offers_are_checked_and_kept_apart_from_audio() {
    let (mut e, log) = as_engine();
    let _ = joined(&mut e, ALICE, "e1", "fa");
    // No m=applicationsharing line, two of them, no role: 488 (§3.3.5.2.1).
    let video_only = b"v=0\r\nm=video 5002 RTP/SAVP 122\r\n".to_vec();
    assert_eq!(
        status(&invite_as(&mut e, ALICE, "c1", "e1", video_only)),
        488
    );
    let mut two = share_offer("sharer");
    two.extend_from_slice(
        b"m=applicationsharing 0 TCP/RTP/AVP 127\r\na=x-applicationsharing-role:viewer\r\n",
    );
    assert_eq!(status(&invite_as(&mut e, ALICE, "c2", "e1", two)), 488);
    let no_role = String::from_utf8(share_offer("sharer"))
        .unwrap()
        .replace("a=x-applicationsharing-role:sharer\r\n", "")
        .into_bytes();
    assert_eq!(status(&invite_as(&mut e, ALICE, "c3", "e1", no_role)), 488);
    // A role against the screen video's direction: the media would take the other role.
    let viewer_sending = String::from_utf8(share_offer("viewer"))
        .unwrap()
        .replace("a=recvonly", "a=sendonly")
        .into_bytes();
    assert_eq!(
        status(&invite_as(&mut e, ALICE, "c3b", "e1", viewer_sending)),
        488
    );
    assert!(log.lock().unwrap().screens.is_empty());
    // The media's answer in the wrong direction: refused, the leg released.
    log.lock().unwrap().wrong_direction = true;
    assert_eq!(
        status(&invite_as(&mut e, ALICE, "c4", "e1", share_offer("sharer"))),
        488
    );
    assert_eq!(log.lock().unwrap().left, vec![1]);
    log.lock().unwrap().wrong_direction = false;
    // Audio and sharing from one endpoint: two legs, neither replaces the other.
    assert_eq!(status(&invite_av(&mut e, ALICE, "ca", None, "e1")), 200);
    assert_eq!(
        status(&invite_as(&mut e, ALICE, "c5", "e1", share_offer("sharer"))),
        200
    );
    assert_eq!(log.lock().unwrap().left, vec![1]);
    let r = roster(&mut e, ALICE, "e1", "s1");
    assert!(r
        .own_audio(ALICE, "sip:alice@example.test;opaque=user:epid:x;gruu")
        .is_some());
    assert_eq!(r.screen_sharer().unwrap().uri, ALICE);
    // Not in the conference: 404 as for audio.
    assert_eq!(
        status(&invite_as(&mut e, BOB, "cb", "e2", share_offer("viewer"))),
        404
    );
    // A conference without the sharing MCU: no URI, 404.
    let (mut plain, _) = av_engine(None);
    let _ = joined(&mut plain, ALICE, "e1", "fa");
    assert_eq!(roster(&mut plain, ALICE, "e1", "s2").as_uri, None);
    assert_eq!(
        status(&invite_as(
            &mut plain,
            ALICE,
            "c6",
            "e1",
            share_offer("sharer")
        )),
        404
    );
}
