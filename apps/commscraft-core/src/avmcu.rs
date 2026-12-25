//! The A/V MCU's media on this node (SRV-SR-26): per leg the CommSCraft client's call media
//! (`commscraft-call-media`: host candidates, ICE as the controlled agent, SRTP, G.722/G.711,
//! H.264 UC video) and one mixer and one video switch for all conferences
//! (`commscraft-core-avmcu`), on a thread of its own. Video: the dominant speaker's access units
//! are forwarded to the others unchanged, packetized anew per leg ([MS-CONFAV] §2.2.1.1.2).
//!
//! The application sharing MCU ([MS-CONFAS] 20250520) runs on the same thread, for
//! video-based screen sharing: the one sharer's screen video goes to the conference's viewers
//! unchanged, an end-to-end meeting's as SFrame ciphertext (SRV-SR-57). No RDP: its line is
//! answered with port 0 (§3.3.5.2.1, p. 19).
//!
//! The SDP answer is made on the caller's thread (it binds two UDP sockets and returns at
//! once); the leg then moves to the media thread. A leg whose media fails (no ICE pair,
//! consent lost, RTCP BYE) is reported to the core, which ends its dialog.

use commscraft_call_media::{CallMedia, Event};
use commscraft_core_avmcu::sfu::Forwarder;
use commscraft_core_avmcu::video::{Action, VideoSwitch, Want};
use commscraft_core_avmcu::{energy, frame_at, Mixer, FRAME_MS};
use commscraft_core_conf::{Answer, AvMedia};
use commscraft_media::VideoEvent;
use commscraft_rtp::feedback;
use commscraft_sdp as sdp;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The CNAME of our RTCP (RFC 3550 §6.5.1: unique per source; the MCU is one).
const CNAME: &str = "commscraft-avmcu";
/// How often every leg's sockets are read between frames.
const POLL: Duration = Duration::from_millis(2);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// What the media thread reports to the core (it never waits: a full queue may drop one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Report {
    /// The leg's media failed (no ICE pair, consent lost, RTCP BYE).
    Failed(u64),
    /// The SSRC a forwarding unit's leg sends its audio under (from its first authenticated
    /// packet; again when it changes): the roster's `src-id`.
    Source(u64, u32),
}

/// For a `ready` callback of [`Av::start`] over a tokio queue: `true` unless the queue is
/// full (then the gather thread asks again; a closed queue has nobody to tell).
pub fn delivered<T>(r: Result<(), tokio::sync::mpsc::error::TrySendError<T>>) -> bool {
    !matches!(r, Err(tokio::sync::mpsc::error::TrySendError::Full(_)))
}

/// A leg whose answer waits for its relayed candidates.
struct Prepared {
    conference: String,
    offer: Vec<u8>,
    media: CallMedia,
    video: Option<(CallMedia, commscraft_call_media::InitialAllocates)>,
    /// Allocations on the own relay are under way: the answer waits for their candidates.
    waits: bool,
    /// A leg of the application sharing MCU: `media` is its screen video stream.
    screen: bool,
}

impl Prepared {
    /// Whether the candidates are in; moves the allocations on while not.
    fn gathered(&mut self, now: u64) -> bool {
        let audio = self.media.gathered(now);
        let video = self.video.as_ref().is_none_or(|(v, _)| v.gathered(now));
        if !(audio && video) {
            self.media.poll(now);
            if let Some((v, _)) = self.video.as_mut() {
                v.poll(now);
            }
        }
        audio && video
    }
}

/// What the gather thread is told.
enum Gather {
    /// A leg whose candidates are to be gathered.
    Add(u64, Box<Prepared>),
    /// The leg left (CANCEL, BYE): its sockets and allocations go at once.
    Drop(u64),
}

/// The gather thread: polls the legs waiting for their relayed candidates, each until it has
/// them or `GATHER_WAIT` is over, and hands them back. No join waits on anyone's thread: the
/// relay may run on the same runtime with a single worker (a pod's CPU limit). Every pass
/// takes all that came meanwhile, so a burst of joins starts its waits together.
///
/// `ready(leg)` tells the core a leg's answer is due; `false` means its queue is full, and the
/// thread tries again on the next pass instead of waiting (the other legs keep their bound).
fn gather_thread(
    rx: mpsc::Receiver<Gather>,
    done: mpsc::Sender<(u64, Prepared)>,
    ready: impl Fn(u64) -> bool,
) {
    let mut waiting: Vec<(u64, Prepared, Instant)> = Vec::new();
    let mut unsent: Vec<u64> = Vec::new();
    loop {
        // Idle: sleep until a leg comes; else wake for the next poll or at once for news.
        let first = if waiting.is_empty() && unsent.is_empty() {
            rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected)
        } else {
            rx.recv_timeout(GATHER_POLL)
        };
        match first {
            Ok(g) => take(&mut waiting, g),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
        while let Ok(g) = rx.try_recv() {
            take(&mut waiting, g);
        }
        let now = now_ms();
        let at = Instant::now();
        let finished = waiting.extract_if(.., |(_, p, until)| p.gathered(now) || at >= *until);
        for (leg, p, _) in finished {
            if done.send((leg, p)).is_err() {
                return;
            }
            unsent.push(leg);
        }
        unsent.retain(|leg| !ready(*leg));
    }
}

fn take(waiting: &mut Vec<(u64, Prepared, Instant)>, g: Gather) {
    match g {
        Gather::Add(leg, p) => waiting.push((leg, *p, Instant::now() + GATHER_WAIT)),
        Gather::Drop(leg) => waiting.retain(|(l, _, _)| *l != leg),
    }
}

enum Cmd {
    Join {
        leg: u64,
        conference: String,
        media: Box<CallMedia>,
        /// The video stream, whether the client sends video, and whether its video line took
        /// the forwarding unit's terms (then it is asked for simulcast, SRV-SR-52).
        video: Option<(Box<CallMedia>, bool, bool)>,
        /// The client took the forwarding unit's terms (SRV-SR-49).
        forwarded: bool,
        /// Its audio is SFrame of an end-to-end meeting (SRV-SR-55): forwarded only to the
        /// other SFrame legs, never decoded, mixed or sent a mix.
        sframe: bool,
    },
    /// A leg of the application sharing MCU: its screen video stream; the sharer's or a
    /// viewer's; SFrame of an end-to-end meeting (SRV-SR-57).
    Screen {
        leg: u64,
        conference: String,
        video: Box<CallMedia>,
        sharer: bool,
        sframe: bool,
    },
    Update(u64, Box<sdp::Negotiated>),
    Heard(u64, bool),
    Leave(u64),
}

/// Relayed candidates on this node's own relay: tokens issued here with the relay's key, one
/// identity per leg (the relay's per-user limit counts legs apart).
pub struct OwnRelay {
    /// Where the relay listens, seen from this process (loopback when it binds all addresses).
    pub server: std::net::SocketAddr,
    pub keys: std::sync::Arc<commscraft_core_relay::token::Keys>,
    /// Token lifetime; the allocations end with it.
    pub minutes: u32,
    /// The relay serves RFC 8656 TURN (`[media] turn_rfc8656`): the legs use it (SRV-SR-33).
    pub rfc8656: bool,
}

/// How long a join may wait for the relayed candidates (the relay is local: milliseconds).
const GATHER_WAIT: Duration = Duration::from_millis(1000);
/// How often the gather thread moves the waiting allocations on.
const GATHER_POLL: Duration = Duration::from_millis(1);

/// The media side the conferencing calls (`AvMedia`).
pub struct Av {
    address: IpAddr,
    ports: Option<(u16, u16)>,
    relay: Option<OwnRelay>,
    tx: mpsc::Sender<Cmd>,
    /// Our SDP parameters per leg (for answers to re-INVITEs: same key, same candidates).
    locals: HashMap<u64, sdp::Local>,
    videos: HashMap<u64, sdp::video::VideoLocal>,
    /// The screen video line of an application sharing leg, and whether it is the sharer's.
    screens: HashMap<u64, Screen>,
    /// Answer the forwarding unit's terms (`[media] sfu`, SRV-SR-49).
    sfu: bool,
    /// Offer and take AEAD_AES_256_GCM over SDES on every leg (`[media] srtp_gcm`, SRV-SR-50).
    gcm: bool,
    /// DTLS-SRTP on the legs (SRV-SR-51).
    dtls: bool,
    /// Joins waiting for their relayed candidates.
    gathering: std::collections::HashSet<u64>,
    to_gather: mpsc::Sender<Gather>,
    gathered: mpsc::Receiver<(u64, Prepared)>,
    /// Gathered legs not yet completed.
    ready: HashMap<u64, Prepared>,
}

/// What the MCU sends: VGA at 30 fps, one base layer (what the CommSCraft client sends; the
/// sources' pictures are forwarded as they are).
fn layout() -> Option<commscraft_h264uc::StreamLayout> {
    commscraft_h264uc::StreamLayout::full(vec![commscraft_h264uc::LayerDescription {
        coded_width: 640,
        coded_height: 480,
        display_width: 640,
        display_height: 480,
        bitrate: 600_000,
        fps_idx: commscraft_h264uc::fps_index(300)?,
        layer_type: 0,
        prid: 0,
        constrained_baseline: true,
    }])
    .ok()
}

/// What the MCU asks a sending client for ([MS-RTP] §2.2.12.2, p. 32): H.264 UC up to VGA,
/// 15 or 30 fps, constrained baseline, 500 … 600 kbit/s – as the CommSCraft client asks.
/// The small simulcast stream the MCU asks a sender on the forwarding unit's terms for besides
/// [`wanted`], for the further slots (SRV-SR-52; design: a quarter of the pixels, the gallery's
/// small tiles).
fn wanted_small() -> feedback::VsrEntry {
    feedback::VsrEntry {
        max_width: 320,
        max_height: 240,
        max_pixels: 320 * 240,
        min_bitrate: 50_000,
        bitrate_per_level: 50_000,
        ..wanted()
    }
}

/// What the MCU asks a sharer for: a desktop, as the CommSCraft client asks a sharer (up to
/// 1920×1200, 7.5 or 15 fps, about 1.5 Mbit/s; design).
fn wanted_screen() -> feedback::VsrEntry {
    let (width, height) = (1920u16, 1200u16);
    feedback::VsrEntry {
        max_width: width,
        max_height: height,
        max_pixels: u32::from(width) * u32::from(height),
        min_bitrate: 100_000,
        bitrate_per_level: 300_000,
        frame_rates: feedback::FPS_7_5 | feedback::FPS_15,
        ..wanted()
    }
}

fn wanted() -> feedback::VsrEntry {
    feedback::VsrEntry {
        payload_type: sdp::video::H264UC_PT,
        ucconfig_mode: 1,
        flags: feedback::FLAG_CONSTRAINED_BASELINE,
        aspect_ratios: feedback::ASPECT_4_3 | feedback::ASPECT_16_9,
        max_width: 640,
        max_height: 480,
        min_bitrate: 100_000,
        bitrate_per_level: 100_000,
        bitrate_histogram: [0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
        frame_rates: feedback::FPS_15 | feedback::FPS_30,
        must_instances: 1,
        max_pixels: 640 * 480,
        ..Default::default()
    }
}

/// A random SSRC range for the MCU's video to one leg ([MS-SDPEXT] x-ssrc-range).
fn ssrc_range() -> (u32, u32) {
    let mut r = [0u8; 4];
    commscraft_call_media::os_random(&mut r);
    let start = 1 + u32::from_be_bytes(r) % (sdp::video::SSRC_RANGE_MAX - 200);
    (start, start + sdp::video::VIDEO_SSRC_RANGE - 1)
}

/// The 90 kHz RTP clock of the MCU's video (wraps).
fn video_clock(now_ms: u64) -> u32 {
    (now_ms.wrapping_mul(90) & u64::from(u32::MAX)) as u32
}

impl Av {
    /// Starts the media thread and the gather thread: `report` gets what the media thread
    /// learns, `ready` the joins answered [`Answer::Later`] whose answer is due
    /// ([`AvMedia::complete`]; `false`: not delivered, asked again).
    pub fn start(
        address: IpAddr,
        ports: Option<(u16, u16)>,
        relay: Option<OwnRelay>,
        sfu: bool,
        report: impl Fn(Report) + Send + 'static,
        ready: impl Fn(u64) -> bool + Send + 'static,
    ) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("avmcu".into())
            .spawn(move || media_thread(rx, report))
            .map_err(|e| format!("avmcu: thread: {e}"))?;
        let (to_gather, gather_rx) = mpsc::channel();
        let (done_tx, gathered) = mpsc::channel();
        std::thread::Builder::new()
            .name("avmcu-gather".into())
            .spawn(move || gather_thread(gather_rx, done_tx, ready))
            .map_err(|e| format!("avmcu: gather thread: {e}"))?;
        Ok(Self {
            address,
            ports,
            relay,
            tx,
            locals: HashMap::new(),
            videos: HashMap::new(),
            screens: HashMap::new(),
            sfu,
            gcm: false,
            dtls: false,
            gathering: std::collections::HashSet::new(),
            to_gather,
            gathered,
            ready: HashMap::new(),
        })
    }

    /// AEAD_AES_256_GCM over SDES on the legs (SRV-SR-50): a leg whose client offers a GCM key
    /// is answered with one; others keep AES_CM.
    pub fn with_gcm(mut self, on: bool) -> Self {
        self.gcm = on;
        self
    }

    /// DTLS-SRTP on the legs (SRV-SR-51): a leg whose client offers a DTLS fingerprint is
    /// answered with DTLS 1.3, keyed by a hybrid post-quantum group (SecP384r1MLKEM1024 first),
    /// so the leg's keys are agreed on the media path and never travel in the signalling; a
    /// client without DTLS keeps SDES (GCM where offered, else AES_CM).
    pub fn with_dtls(mut self, on: bool) -> Self {
        self.dtls = on;
        self
    }
}

impl AvMedia for Av {
    fn join(&mut self, leg: u64, conference: &str, offer: &[u8]) -> Result<Answer, u16> {
        let now = now_ms();
        let p = self.prepare(leg, conference, offer, now)?;
        self.answer_or_gather(leg, p, now)
    }

    fn join_screen(&mut self, leg: u64, conference: &str, offer: &[u8]) -> Result<Answer, u16> {
        let now = now_ms();
        let p = self.prepare_screen(leg, conference, offer, now)?;
        self.answer_or_gather(leg, p, now)
    }

    fn complete(&mut self, leg: u64) -> Option<Result<String, u16>> {
        self.collect();
        let p = self.ready.remove(&leg)?;
        self.gathering.remove(&leg);
        Some(self.finish(leg, p, now_ms()))
    }

    fn reoffer(&mut self, leg: u64, offer: &[u8]) -> Result<Answer, u16> {
        self.reoffer_now(leg, offer).map(Answer::Now)
    }

    fn leave(&mut self, leg: u64) {
        if self.gathering.remove(&leg) {
            let _ = self.to_gather.send(Gather::Drop(leg));
            self.ready.remove(&leg);
        }
        self.collect();
        self.locals.remove(&leg);
        self.videos.remove(&leg);
        self.screens.remove(&leg);
        let _ = self.tx.send(Cmd::Leave(leg));
    }

    fn set_heard(&mut self, leg: u64, heard: bool) {
        let _ = self.tx.send(Cmd::Heard(leg, heard));
    }
}

impl Av {
    /// A prepared leg's answer now, or once its relayed candidates are in.
    fn answer_or_gather(&mut self, leg: u64, p: Prepared, now: u64) -> Result<Answer, u16> {
        if !p.waits {
            return self.finish(leg, p, now).map(Answer::Now);
        }
        // The relayed candidates belong in the answer: gathered on the gather thread, the
        // answer follows once it reports the leg ready.
        self.to_gather
            .send(Gather::Add(leg, Box::new(p)))
            .map_err(|_| 503u16)?;
        self.gathering.insert(leg);
        Ok(Answer::Later)
    }
}

impl Av {
    /// Takes what the gather thread finished; legs that left meanwhile are dropped with their
    /// sockets and allocations.
    fn collect(&mut self) {
        while let Ok((l, p)) = self.gathered.try_recv() {
            if self.gathering.contains(&l) {
                self.ready.insert(l, p);
            }
        }
    }

    /// A new leg without relayed candidates (tests): the SDP answer at once.
    #[cfg(test)]
    pub fn join_now(&mut self, leg: u64, conference: &str, offer: &[u8]) -> Result<String, u16> {
        let now = now_ms();
        let p = self.prepare(leg, conference, offer, now)?;
        self.finish(leg, p, now)
    }

    /// A new leg's media: sockets, keys and the first allocations on the own relay.
    fn prepare(
        &mut self,
        leg: u64,
        conference: &str,
        offer: &[u8],
        now: u64,
    ) -> Result<Prepared, u16> {
        let relay_for = |stream: &str| self.relay_for(leg, stream, now);
        let relay = relay_for("");
        let (mut media, first) = match self.ports {
            Some(p) => CallMedia::prepare_in(self.address, relay.as_ref(), p, now),
            None => CallMedia::prepare(self.address, relay.as_ref(), now),
        }
        .map_err(|_| 503u16)?;
        drop(relay);
        self.harden(&mut media);
        // Video only when offered; without sockets for it the leg gets audio alone.
        let mut video = if sdp::video::offered_video(offer) {
            let relay = relay_for("-v");
            match self.ports {
                Some(p) => CallMedia::prepare_video_in(self.address, relay.as_ref(), p, now),
                None => CallMedia::prepare_video(self.address, relay.as_ref(), now),
            }
            .ok()
        } else {
            None
        };
        // The same terms on the video line (with the unit: further sources in slots).
        if let Some((v, _)) = video.as_mut() {
            self.harden(v);
        }
        let video_first = video.as_mut().map(|(_, f)| std::mem::take(f));
        let gathers = !first.is_empty() || video_first.as_ref().is_some_and(|f| !f.is_empty());
        if gathers {
            media.send_initial(first);
            if let (Some((v, _)), Some(f)) = (video.as_mut(), video_first) {
                v.send_initial(f);
            }
        }
        Ok(Prepared {
            conference: conference.to_string(),
            offer: offer.to_vec(),
            media,
            video,
            waits: gathers,
            screen: false,
        })
    }

    /// The terms of every stream of a leg: the forwarding unit's side, AES-GCM (SRV-SR-50) and
    /// DTLS-SRTP (SRV-SR-51). Without a certificate the stream keeps SDES (the answer then
    /// simply has no fingerprint).
    fn harden(&self, m: &mut CallMedia) {
        if self.sfu {
            m.serve_forwarding();
        }
        if self.gcm {
            m.enable_gcm();
        }
        if self.dtls {
            let _ = m.enable_dtls();
        }
    }

    /// The relay identity of one stream of a leg (the relay's per-user limit counts them
    /// apart).
    fn relay_for(&self, leg: u64, stream: &str, now: u64) -> Option<commscraft_call_media::Relay> {
        self.relay.as_ref().and_then(|r| {
            let expires = (now / 1000).saturating_add(u64::from(r.minutes) * 60);
            let t = r.keys.issue(&format!("avmcu-leg-{leg}{stream}"), expires)?;
            Some(commscraft_call_media::Relay {
                server: r.server,
                tcp_server: None,
                username: t.username.into_bytes(),
                password: zeroize::Zeroizing::new(t.password.as_bytes().to_vec()),
                ipv4_only: true,
                rfc8656: r.rfc8656,
                // The MCU reaches its own relay over UDP on the same host; TURN over TLS is
                // for clients behind firewalls without UDP.
                tls: None,
            })
        })
    }

    /// A new application sharing leg's media: the screen video stream alone (sockets, keys,
    /// the first allocations). An offer without a screen video line is refused (no RDP).
    fn prepare_screen(
        &mut self,
        leg: u64,
        conference: &str,
        offer: &[u8],
        now: u64,
    ) -> Result<Prepared, u16> {
        if !sdp::screen::offered(offer) {
            return Err(488);
        }
        let relay = self.relay_for(leg, "-s", now);
        let (mut media, first) = match self.ports {
            Some(p) => CallMedia::prepare_video_in(self.address, relay.as_ref(), p, now),
            None => CallMedia::prepare_video(self.address, relay.as_ref(), now),
        }
        .map_err(|_| 503u16)?;
        drop(relay);
        // SRV-SR-57: the unit's side too, so SFrame frames are forwarded without keys.
        self.harden(&mut media);
        let waits = !first.is_empty();
        if waits {
            media.send_initial(first);
        }
        Ok(Prepared {
            conference: conference.to_string(),
            offer: offer.to_vec(),
            media,
            video: None,
            waits,
            screen: true,
        })
    }

    /// The application sharing leg's answer ([MS-CONFAS] §3.3.5.2.1, p. 19): the screen video
    /// line in the reverse direction (the sharer's received, a viewer's sent to), every other
    /// line – RDP among them – rejected with port 0. Encrypted only (SRV-SR-26); SFrame with
    /// the forwarding unit (SRV-SR-57).
    fn finish_screen(&mut self, leg: u64, p: Prepared, now: u64) -> Result<String, u16> {
        let Prepared {
            conference,
            offer,
            mut media,
            ..
        } = p;
        let range = ssrc_range();
        let mut local = video_local(&media, range);
        local.media.sframe = self.sfu;
        // The unit forwards one screen unchanged: every leg of a conference's screen in one
        // codec, the first leg's (`screen_codecs`).
        let current = self
            .screens
            .values()
            .find(|s| s.conference == conference)
            .map(|s| s.codec);
        local.codecs = screen_codecs(current);
        let key = local.media.key.clone().ok_or(503u16)?;
        let (body, n) = sdp::screen::answer(&offer, &local, key, sdp::Encryption::Required)
            .map_err(|_| 488u16)?;
        // A leg without the conference's AV1 would see or send nothing (no transcoding).
        if current == Some(sdp::video::VideoCodec::Av1) && n.codec != sdp::video::VideoCodec::Av1 {
            return Err(488);
        }
        if n.remote_key.is_none() && n.dtls.is_none() {
            return Err(488);
        }
        let sharer = match n.direction {
            sdp::Direction::SendOnly => true,
            sdp::Direction::RecvOnly => false,
            _ => return Err(488),
        };
        let layout = layout().ok_or(503u16)?;
        media
            .start_video(&n, range, layout, false, CNAME, now)
            .map_err(|_| 488u16)?;
        if let (Some(k), Some(tag)) = (
            local.media.key.as_mut(),
            n.remote_key.as_ref().map(|r| r.tag),
        ) {
            k.tag = tag;
        }
        local.media.sframe = n.sframe;
        self.screens.insert(
            leg,
            Screen {
                local,
                sharer,
                peer: Peer::of(&n),
                conference: conference.clone(),
                codec: n.codec,
            },
        );
        self.tx
            .send(Cmd::Screen {
                leg,
                conference,
                video: Box::new(media),
                sharer,
                sframe: n.sframe,
            })
            .map_err(|_| 503u16)?;
        Ok(body)
    }

    /// The answer for a prepared leg; the leg joins its conference.
    fn finish(&mut self, leg: u64, p: Prepared, now: u64) -> Result<String, u16> {
        if p.screen {
            return self.finish_screen(leg, p, now);
        }
        let Prepared {
            conference,
            offer,
            mut media,
            video,
            ..
        } = p;
        let mut local = media.local_description();
        // SRV-SR-55: SFrame (draft-ietf-avtcore-rtp-sframe-03 §6) only with the forwarding
        // unit: the MCU cannot mix what it cannot decrypt.
        local.sframe = self.sfu;
        let key = local.key.clone().ok_or(503u16)?;
        let range = ssrc_range();
        // H.264 UC only until the MCU chooses the conference's common codec.
        let mut vlocal = video.as_ref().map(|(v, _)| video_local(v, range));
        // SRV-SR-55: SFrame video too, with the forwarding unit only.
        if let Some(v) = vlocal.as_mut() {
            v.media.sframe = self.sfu;
        }
        let vkey = vlocal.as_ref().and_then(|v| v.media.key.clone());
        // SRV-SR-26: encrypted media only (SRTP; [MS-SDPEXT] §3.1.5.8).
        let (body, n, nv) = sdp::video::answer_with_video(
            &offer,
            &local,
            key,
            vlocal.as_ref().zip(vkey),
            sdp::Encryption::Required,
        )
        .map_err(|_| 488u16)?;
        // Keyed: an SDES key of the client's, or DTLS-SRTP (SRV-SR-51).
        let audio_keyed = n.remote_key.is_some() || n.dtls.is_some();
        let video_keyed = nv
            .as_ref()
            .is_none_or(|v| v.remote_key.is_some() || v.dtls.is_some());
        if !audio_keyed || !video_keyed {
            return Err(488);
        }
        // SFrame without the forwarding unit's terms could only be mixed: refused.
        if n.sframe && n.sfu.is_none() {
            return Err(488);
        }
        // An end-to-end leg sends SFrame video or none; a plain leg no SFrame video (the two
        // never cross, SRV-SR-55).
        if nv.as_ref().is_some_and(|v| v.sframe != n.sframe) {
            return Err(488);
        }
        local.sframe = n.sframe;
        if let (Some(vl), Some(v)) = (vlocal.as_mut(), nv.as_ref()) {
            vl.media.sframe = v.sframe;
        }
        media.start(&n, false, CNAME, now).map_err(|_| 488u16)?;
        if let (Some(k), Some(tag)) = (local.key.as_mut(), n.remote_key.as_ref().map(|r| r.tag)) {
            k.tag = tag;
        }
        let video = match (video, nv) {
            (Some((mut v, _)), Some(nv)) => {
                let layout = layout().ok_or(503u16)?;
                v.start_video(&nv, range, layout, false, CNAME, now)
                    .map_err(|_| 488u16)?;
                if let (Some(vl), Some(tag)) =
                    (vlocal.as_mut(), nv.remote_key.as_ref().map(|r| r.tag))
                {
                    if let Some(k) = vl.media.key.as_mut() {
                        k.tag = tag;
                    }
                }
                let sends = matches!(
                    nv.direction,
                    sdp::Direction::SendRecv | sdp::Direction::SendOnly
                );
                Some((Box::new(v), sends, self.sfu && nv.sfu))
            }
            _ => {
                vlocal = None;
                None
            }
        };
        let forwarded = media.forwards();
        self.locals.insert(leg, local);
        if let Some(v) = vlocal {
            self.videos.insert(leg, v);
        }
        self.tx
            .send(Cmd::Join {
                leg,
                conference,
                media: Box::new(media),
                video,
                forwarded,
                sframe: n.sframe,
            })
            .map_err(|_| 503u16)?;
        Ok(body)
    }

    /// A new offer in a leg's dialog: the answer at once, or the status to refuse with.
    pub fn reoffer_now(&mut self, leg: u64, offer: &[u8]) -> Result<String, u16> {
        // An application sharing leg: the same line again (same key, same candidates) in the
        // same role; switching roles in the dialog is refused ([MS-CONFAS] §3.3.5.2.3 allows
        // it; here the client dials in again).
        // A re-offer that changes the peer's terms or the codec is refused too (the client dials
        // in again): the media would not take them and the screen would stop.
        if let Some(Screen {
            local,
            sharer,
            peer,
            codec,
            ..
        }) = self.screens.get(&leg)
        {
            let key = local.media.key.clone().ok_or(488u16)?;
            let (body, n) = sdp::screen::answer(offer, local, key, sdp::Encryption::Required)
                .map_err(|_| 488u16)?;
            let same_role = match n.direction {
                sdp::Direction::SendOnly => *sharer,
                sdp::Direction::RecvOnly => !*sharer,
                _ => false,
            };
            if (n.remote_key.is_none() && n.dtls.is_none())
                || !same_role
                || n.sframe != local.media.sframe
                || Peer::of(&n) != *peer
                || n.codec != *codec
            {
                return Err(488);
            }
            return Ok(body);
        }
        let local = self.locals.get(&leg).ok_or(481u16)?;
        let key = local.key.clone().ok_or(488u16)?;
        // The video line stays as answered at the join (same key, same candidates).
        let video = self
            .videos
            .get(&leg)
            .and_then(|v| v.media.key.clone().map(|k| (v, k)));
        let (body, n, _) =
            sdp::video::answer_with_video(offer, local, key, video, sdp::Encryption::Required)
                .map_err(|_| 488u16)?;
        // The peer keeps encrypting ([MS-SDPEXT] SD-13 in the client's evidence): an SDES
        // key, or the DTLS association of the join (SRV-SR-51).
        if n.remote_key.is_none() && n.dtls.is_none() {
            return Err(488);
        }
        // SRV-SR-55: an end-to-end leg stays SFrame (rtp-sframe §6: a re-offer keeps it).
        if local.sframe && !n.sframe {
            return Err(488);
        }
        self.tx
            .send(Cmd::Update(leg, Box::new(n)))
            .map_err(|_| 503u16)?;
        Ok(body)
    }
}

/// A video stream's line: its key and candidates, H.264 UC (no further codecs), `range`.
fn video_local(v: &CallMedia, range: (u32, u32)) -> sdp::video::VideoLocal {
    sdp::video::VideoLocal {
        codecs: Vec::new(),
        media: sdp::Local {
            key: Some(v.key().clone()),
            ..v.local_description()
        },
        ssrc_range: range,
    }
}

/// An application sharing leg as answered: our line, the role, the peer's terms, its
/// conference and the screen's codec.
struct Screen {
    local: sdp::video::VideoLocal,
    sharer: bool,
    peer: Peer,
    conference: String,
    codec: sdp::video::VideoCodec,
}

/// The codecs a screen leg is answered in besides H.264 UC, from the codec of the conference's
/// screen (`current`, its first leg's): AV1 (with its screen content tools about a quarter of
/// H.264's bit rate for text, measured) while it is AV1 or there is no leg yet; H.264 UC only
/// otherwise. The unit does not transcode, so one codec per conference.
fn screen_codecs(current: Option<sdp::video::VideoCodec>) -> Vec<sdp::video::VideoCodec> {
    match current {
        None | Some(sdp::video::VideoCodec::Av1) => vec![sdp::video::VideoCodec::Av1],
        Some(_) => Vec::new(),
    }
}

/// The peer's terms of a screen leg that a re-offer must keep: the media takes no new key,
/// ICE credentials or DTLS association within the dialog, nor (without ICE) a new address.
#[derive(PartialEq)]
struct Peer {
    key: Option<sdp::Key>,
    ice: Option<(String, String)>,
    direct: Option<(sdp::Endpoint, sdp::Endpoint)>,
    dtls: Option<sdp::Dtls>,
}

impl Peer {
    fn of(n: &sdp::video::NegotiatedVideo) -> Self {
        Peer {
            key: n.remote_key.clone(),
            ice: n
                .remote_ice
                .as_ref()
                .map(|i| (i.ufrag.clone(), i.pwd.clone())),
            direct: n
                .remote_ice
                .is_none()
                .then_some((n.remote_rtp, n.remote_rtcp)),
            dtls: n.dtls,
        }
    }
}

struct Leg {
    media: Box<CallMedia>,
    video: Option<Box<CallMedia>>,
    /// Its audio is mixed (not muted): only then it can become the dominant speaker.
    heard: bool,
    /// The SSRC of its client's audio as last reported (forwarding unit legs).
    ssrc: Option<u32>,
    /// SFrame audio and video of an end-to-end meeting (SRV-SR-55).
    sframe: bool,
    /// An SFrame leg: its loudest audio level since the last frame (RFC 6464, from its
    /// packets' header extension), for the video switch.
    level: u64,
}

/// The forwarding group of a leg: SFrame legs only among themselves (SRV-SR-55), so no
/// client gets audio it cannot play.
fn forwarding_group(conference: &str, sframe: bool) -> String {
    if sframe {
        format!("{conference}\u{0}sframe")
    } else {
        conference.to_string()
    }
}

/// A leg of the application sharing MCU on the media thread.
struct ScreenLeg {
    video: Box<CallMedia>,
    /// Its conference's forwarding group (SFrame legs apart, SRV-SR-57).
    group: String,
    sharer: bool,
    sframe: bool,
    /// A viewer got a key frame of the current sharer (until then nothing is forwarded).
    synced: bool,
}

/// The sharer shown in a forwarding group (the conferencing keeps one; the latest if two
/// overlap).
fn current_sharer(screens: &HashMap<u64, ScreenLeg>, group: &str) -> Option<u64> {
    screens
        .iter()
        .filter(|(_, s)| s.sharer && s.group == group)
        .map(|(id, _)| *id)
        .max()
}

/// The group's viewers wait for a key frame of the sharer shown now, and it is asked for one
/// (a sharer joined or left).
fn resync(screens: &mut HashMap<u64, ScreenLeg>, group: &str, now: u64) {
    for v in screens
        .values_mut()
        .filter(|v| !v.sharer && v.group == group)
    {
        v.synced = false;
    }
    let current = current_sharer(screens, group);
    if let Some(s) = current.and_then(|id| screens.get_mut(&id)) {
        s.video.request_key_frame(now);
    }
}

/// One pass over the application sharing legs: the shown sharers' access units to the
/// viewers of their group (from a key frame on), the viewers' key frame requests to the
/// sharer; legs whose media failed are returned.
fn screen_pass(screens: &mut HashMap<u64, ScreenLeg>, now: u64) -> Vec<u64> {
    let mut gone = Vec::new();
    // The shown sharer of each group, once per pass.
    let mut shown: HashMap<String, u64> = HashMap::new();
    for (&id, s) in screens.iter().filter(|(_, s)| s.sharer) {
        let e = shown.entry(s.group.clone()).or_insert(id);
        *e = (*e).max(id);
    }
    let mut units: Vec<(u64, Vec<u8>, bool)> = Vec::new();
    let mut asks: Vec<u64> = Vec::new();
    for (&id, s) in screens.iter_mut() {
        let current = shown.get(&s.group).copied();
        for e in s.video.poll(now) {
            match e {
                // SRV-SR-57: an SFrame leg's unit is ciphertext with the sender's I bit; only
                // the shown sharer's units go on.
                Event::Video(VideoEvent::AccessUnit { data, idr }) if current == Some(id) => {
                    units.push((id, data, idr))
                }
                Event::Video(VideoEvent::KeyFrameRequested) if !s.sharer => asks.extend(current),
                Event::Failed(_) | Event::PeerBye | Event::Video(VideoEvent::Bye) => gone.push(id),
                _ => {}
            }
        }
    }
    let ts = video_clock(now);
    for (from, data, idr) in units {
        let Some(group) = screens.get(&from).map(|s| s.group.clone()) else {
            continue;
        };
        for v in screens
            .values_mut()
            .filter(|v| !v.sharer && v.group == group)
        {
            if !v.synced && idr {
                v.synced = true;
            }
            if !v.synced {
                continue;
            }
            if v.sframe {
                v.video.send_sframe_unit(0, &data, idr, ts, now);
            } else {
                v.video.send_access_unit(&data, ts, now);
            }
        }
    }
    asks.sort_unstable();
    asks.dedup();
    for id in asks {
        if let Some(s) = screens.get_mut(&id) {
            s.video.request_key_frame(now);
        }
    }
    gone
}

/// A new application sharing leg on the media thread: a sharer is asked for its screen and
/// its group resynchronised to it; a viewer's key frame is asked for.
fn screen_join(
    screens: &mut HashMap<u64, ScreenLeg>,
    leg: u64,
    conference: &str,
    mut video: Box<CallMedia>,
    sharer: bool,
    sframe: bool,
    now: u64,
) {
    let group = forwarding_group(conference, sframe);
    if sharer {
        video.request_video(feedback::SOURCE_ANY, wanted_screen(), now);
    }
    screens.insert(
        leg,
        ScreenLeg {
            video,
            group: group.clone(),
            sharer,
            sframe,
            synced: false,
        },
    );
    if sharer {
        resync(screens, &group, now);
    } else if let Some(s) = current_sharer(screens, &group).and_then(|id| screens.get_mut(&id)) {
        s.video.request_key_frame(now);
    }
}

/// An application sharing leg leaves the media thread. When a sharer goes, its group waits
/// for a key frame of the sharer shown now (if one still overlaps): else the viewers would
/// get its pictures without one.
fn screen_leave(screens: &mut HashMap<u64, ScreenLeg>, leg: u64, now: u64) {
    let Some(mut s) = screens.remove(&leg) else {
        return;
    };
    s.video.stop(now);
    if s.sharer {
        resync(screens, &s.group, now);
    }
}

/// Key frame requests of the video switch to the sources.
fn key_frames(legs: &mut HashMap<u64, Leg>, actions: Vec<Action>, now: u64) {
    for Action::KeyFrame(src) in actions {
        if let Some(v) = legs.get_mut(&src).and_then(|l| l.video.as_mut()) {
            v.request_key_frame(now);
        }
    }
}

fn media_thread(rx: mpsc::Receiver<Cmd>, report: impl Fn(Report)) {
    let mut legs: HashMap<u64, Leg> = HashMap::new();
    let mut screens: HashMap<u64, ScreenLeg> = HashMap::new();
    let mut mixer = Mixer::default();
    let mut switch = VideoSwitch::default();
    let mut forwarder = Forwarder::default();
    let frame = Duration::from_millis(u64::from(FRAME_MS));
    let mut next_frame = Instant::now() + frame;
    loop {
        // Idle: wait for the first leg without spinning.
        let first = if legs.is_empty() && screens.is_empty() {
            match rx.recv() {
                Ok(c) => Some(c),
                Err(_) => return,
            }
        } else {
            None
        };
        for c in first.into_iter().chain(rx.try_iter()) {
            match c {
                Cmd::Join {
                    leg,
                    conference,
                    media,
                    video,
                    forwarded,
                    sframe,
                } => {
                    // SRV-SR-55: SFrame legs are neither mixed nor sent a mix.
                    if !sframe {
                        mixer.add(leg, &conference, media.sample_rate());
                    }
                    if forwarded {
                        mixer.set_forwarded(leg);
                        forwarder.add(leg, &forwarding_group(&conference, sframe));
                    }
                    let now = now_ms();
                    let video = video.map(|(mut v, sends, layered)| {
                        // Ask a sender for its video (as a CommSCraft client asks its peer); on
                        // the forwarding unit's terms in two sizes, the small one for the slots.
                        // SFrame: one stream, no further simulcast stream.
                        if sends && layered && !sframe {
                            v.request_video_entries(
                                feedback::SOURCE_ANY,
                                vec![wanted(), wanted_small()],
                                now,
                            );
                        } else if sends {
                            v.request_video(feedback::SOURCE_ANY, wanted(), now);
                        }
                        // SRV-SR-55: SFrame video only among SFrame legs.
                        let a = switch.add(leg, &forwarding_group(&conference, sframe), sends);
                        (v, a)
                    });
                    let (video, actions) = match video {
                        Some((v, a)) => (Some(v), a),
                        None => (None, Vec::new()),
                    };
                    legs.insert(
                        leg,
                        Leg {
                            media,
                            video,
                            heard: true,
                            ssrc: None,
                            sframe,
                            level: 0,
                        },
                    );
                    key_frames(&mut legs, actions, now);
                    next_frame = next_frame.max(Instant::now());
                }
                Cmd::Screen {
                    leg,
                    conference,
                    video,
                    sharer,
                    sframe,
                } => {
                    screen_join(
                        &mut screens,
                        leg,
                        &conference,
                        video,
                        sharer,
                        sframe,
                        now_ms(),
                    );
                    next_frame = next_frame.max(Instant::now());
                }
                Cmd::Update(leg, n) => {
                    if let Some(l) = legs.get_mut(&leg) {
                        l.media.update(&n);
                    }
                }
                Cmd::Heard(leg, heard) => {
                    mixer.set_heard(leg, heard);
                    forwarder.set_heard(leg, heard);
                    if let Some(l) = legs.get_mut(&leg) {
                        l.heard = heard;
                    }
                }
                Cmd::Leave(leg) => {
                    screen_leave(&mut screens, leg, now_ms());
                    if let Some(mut l) = legs.remove(&leg) {
                        l.media.stop(now_ms());
                        if let Some(v) = l.video.as_mut() {
                            v.stop(now_ms());
                        }
                    }
                    mixer.remove(leg);
                    forwarder.remove(leg);
                    let a = switch.remove(leg);
                    key_frames(&mut legs, a, now_ms());
                }
            }
        }
        let now = now_ms();
        let mut gone = Vec::new();
        let mut video_gone = Vec::new();
        let mut units = Vec::new();
        let mut lost = Vec::new();
        let mut asks = Vec::new();
        let mut slot_asks: Vec<(u64, u8, u32)> = Vec::new();
        let mut slot_lost: Vec<(u64, u8)> = Vec::new();
        let mut forwards: Vec<(Vec<u64>, Vec<u8>)> = Vec::new();
        let mut sources: Vec<(u64, u32)> = Vec::new();
        for (&id, l) in legs.iter_mut() {
            for e in l.media.poll(now) {
                if matches!(e, Event::Failed(_) | Event::PeerBye) {
                    gone.push(id);
                }
            }
            // The forwarding unit: the chosen speakers' packets go to the others on its terms.
            for p in l.media.take_received() {
                // RFC 3550 §5.1: the SSRC at octets 8–11 of the (authenticated) header.
                let ssrc = p
                    .get(8..12)
                    .and_then(|b| b.try_into().ok())
                    .map(u32::from_be_bytes);
                if let Some(s) = ssrc.filter(|&s| l.ssrc != Some(s)) {
                    l.ssrc = Some(s);
                    sources.push((id, s));
                }
                let level = l.media.level_of(&p);
                // The video switch hears an SFrame leg by its audio level alone.
                if let Some((true, dbov)) = level.filter(|_| l.sframe) {
                    l.level = l.level.max(commscraft_core_avmcu::energy_of_level(dbov));
                }
                let to = forwarder.on_packet(id, level);
                if !to.is_empty() {
                    forwards.push((to, p));
                }
            }
            let Some(v) = l.video.as_mut() else {
                continue;
            };
            for e in v.poll(now) {
                match e {
                    // An SFrame leg's frame is ciphertext with the sender's I bit (SRV-SR-55).
                    Event::Video(VideoEvent::AccessUnit { data, idr }) => {
                        units.push((id, data, idr, 0, l.sframe))
                    }
                    Event::Video(VideoEvent::LayerAccessUnit { prid, data, idr }) => {
                        units.push((id, data, idr, prid, l.sframe))
                    }
                    Event::Video(VideoEvent::KeyFrameRequested) => lost.push(id),
                    Event::Video(VideoEvent::SourceRequested { msi, .. }) => asks.push((id, msi)),
                    Event::Video(VideoEvent::SlotRequested { slot, msi }) => {
                        slot_asks.push((id, slot, msi))
                    }
                    Event::Video(VideoEvent::SlotKeyFrameRequested { slot }) => {
                        slot_lost.push((id, slot))
                    }
                    // The video alone failed or ended: the leg keeps its audio.
                    Event::Failed(_) | Event::PeerBye | Event::Video(VideoEvent::Bye) => {
                        video_gone.push(id);
                    }
                    _ => {}
                }
            }
        }
        for (id, ssrc) in sources {
            report(Report::Source(id, ssrc));
        }
        for (to, p) in forwards {
            for t in to {
                if let Some(l) = legs.get_mut(&t) {
                    l.media.forward_rtp(&p, now);
                }
            }
        }
        // Source requests: the MSI from the roster names a leg's video.
        for (id, msi) in asks {
            let want = match msi {
                feedback::SOURCE_ANY => Want::Any,
                feedback::SOURCE_NONE => Want::Nothing,
                m => legs
                    .keys()
                    .find(|&&l| commscraft_core_conf::media_source_ids(l).1 == m)
                    .map_or(Want::Any, |&l| Want::Leg(l)),
            };
            let a = switch.request(id, want);
            key_frames(&mut legs, a, now);
        }
        // Slot requests of the forwarding unit's receivers (SRV-SR-49): the MSI names a leg.
        for (id, slot, msi) in slot_asks {
            let source = legs
                .keys()
                .find(|&&l| commscraft_core_conf::media_source_ids(l).1 == msi)
                .copied();
            let a = switch.set_slot(id, slot, source);
            key_frames(&mut legs, a, now);
        }
        // The dominant speaker's pictures to those who see it, and every slot's source to its
        // receivers.
        let ts = video_clock(now);
        for (from, data, idr, prid, sframe) in units {
            let (targets, asked) = switch.forward_layer(from, prid, idr, now);
            key_frames(&mut legs, asked, now);
            for (to, slot) in targets {
                let Some(l) = legs.get_mut(&to) else {
                    continue;
                };
                // SFrame and plain video never cross (the switch's groups keep them apart).
                if l.sframe != sframe {
                    continue;
                }
                let Some(v) = l.video.as_mut() else {
                    continue;
                };
                match (sframe, slot) {
                    (true, _) => v.send_sframe_unit(slot, &data, idr, ts, now),
                    (false, 0) => v.send_access_unit(&data, ts, now),
                    (false, _) => v.send_slot_access_unit(slot, &data, ts, now),
                }
            }
        }
        let sources: Vec<Action> = lost
            .into_iter()
            .filter_map(|r| switch.key_frame_for(r).map(Action::KeyFrame))
            .chain(
                slot_lost
                    .into_iter()
                    .filter_map(|(r, k)| switch.source_in(r, k).map(Action::KeyFrame)),
            )
            .collect();
        key_frames(&mut legs, sources, now);
        for id in video_gone {
            if let Some(mut v) = legs.get_mut(&id).and_then(|l| l.video.take()) {
                v.stop(now);
            }
            let a = switch.remove(id);
            key_frames(&mut legs, a, now);
        }
        for id in screen_pass(&mut screens, now) {
            screen_leave(&mut screens, id, now);
            report(Report::Failed(id));
        }
        for id in gone {
            if let Some(mut l) = legs.remove(&id) {
                l.media.stop(now);
                if let Some(v) = l.video.as_mut() {
                    v.stop(now);
                }
            }
            mixer.remove(id);
            forwarder.remove(id);
            let a = switch.remove(id);
            key_frames(&mut legs, a, now);
            report(Report::Failed(id));
        }
        if Instant::now() >= next_frame {
            next_frame += frame;
            // Behind by more than a frame (the thread was starved): skip, do not burst.
            if Instant::now() > next_frame {
                next_frame = Instant::now() + frame;
            }
            for (&id, l) in legs.iter_mut() {
                // An SFrame leg's audio is ciphertext to the MCU: never played out or mixed.
                if l.sframe {
                    switch.audio(id, if l.heard { l.level } else { 0 });
                    l.level = 0;
                    continue;
                }
                let pcm = l.media.playout();
                switch.audio(id, if l.heard { energy(&pcm) } else { 0 });
                mixer.push(id, &pcm);
            }
            let a = switch.tick();
            key_frames(&mut legs, a, now);
            forwarder.tick();
            for (id, pcm) in mixer.mix() {
                if let Some(l) = legs.get_mut(&id) {
                    let rate = l.media.sample_rate();
                    if pcm.len() == frame_at(rate) && pcm.len() == l.media.frame_samples() {
                        l.media.send_frame(&pcm, now);
                    }
                }
            }
        }
        std::thread::sleep(POLL);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn energy(pcm: &[i16]) -> f64 {
        pcm.iter().map(|&s| f64::from(s).powi(2)).sum()
    }

    /// A client leg as the CommSCraft client makes it: offer, the MCU's answer, ICE controlling.
    fn client(av: &mut Av, leg: u64, ip: IpAddr) -> CallMedia {
        let now = now_ms();
        let (mut c, _) = CallMedia::prepare(ip, None, now).unwrap();
        let local = c.local_description();
        let offer = sdp::offer(&local, sdp::Encryption::Required);
        let answer = av.join_now(leg, "conf", offer.as_bytes()).unwrap();
        let n = sdp::answer_to_offer(
            answer.as_bytes(),
            local.key.as_ref(),
            sdp::Encryption::Required,
        )
        .unwrap();
        assert!(n.remote_key.is_some(), "SRTP only");
        c.start(&n, true, "client@test", now).unwrap();
        c
    }

    /// A client on the forwarding unit's terms (as the CommSCraft client at this server).
    fn sfu_client(av: &mut Av, leg: u64, ip: IpAddr) -> CallMedia {
        let now = now_ms();
        let (mut c, _) = CallMedia::prepare(ip, None, now).unwrap();
        c.allow_sources();
        let local = c.local_description();
        let offer = sdp::offer(&local, sdp::Encryption::Required);
        let answer = av.join_now(leg, "conf", offer.as_bytes()).unwrap();
        let n = sdp::answer_to_offer(
            answer.as_bytes(),
            local.key.as_ref(),
            sdp::Encryption::Required,
        )
        .unwrap();
        assert!(n.sfu.is_some(), "the unit took the terms");
        c.start(&n, true, "client@test", now).unwrap();
        c
    }

    /// SRV-SR-50: with `[media] srtp_gcm` a forwarding leg whose client offers a GCM key is
    /// answered with AES-256-GCM alone; a client without GCM keeps AES_CM; A's voice, sent
    /// with GCM, reaches the AES_CM client in the mix and the GCM client forwarded.
    #[test]
    fn legs_take_aes_256_gcm_when_offered() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut av = Av::start(ip, None, None, true, |_| {}, |_| true)
            .unwrap()
            .with_gcm(true);
        let join = |av: &mut Av, leg: u64, gcm: bool| {
            let now = now_ms();
            let (mut c, _) = CallMedia::prepare(ip, None, now).unwrap();
            c.allow_sources();
            if gcm {
                c.enable_gcm();
            }
            let local = c.local_description();
            let offer = sdp::offer(&local, sdp::Encryption::Required);
            let answer = av.join_now(leg, "conf", offer.as_bytes()).unwrap();
            assert_eq!(
                answer.matches("a=crypto:").count(),
                1,
                "one key in the answer"
            );
            assert_eq!(answer.contains("AEAD_AES_256_GCM"), gcm, "{answer}");
            let n = sdp::answer_to_offer_keys(
                answer.as_bytes(),
                local.key.as_ref(),
                local.gcm.as_ref(),
                sdp::Encryption::Required,
            )
            .unwrap();
            let suite = n.remote_key.as_ref().map(|k| k.suite);
            assert_eq!(
                suite,
                Some(if gcm {
                    sdp::Suite::AeadAes256Gcm
                } else {
                    sdp::Suite::AesCm128HmacSha1_80
                })
            );
            c.start(&n, true, "client@test", now).unwrap();
            c
        };
        let mut a = join(&mut av, 1, true);
        let mut b = join(&mut av, 2, true);
        let mut c = join(&mut av, 3, false);
        let tone: Vec<i16> = (0..320)
            .map(|i| {
                (8000.0 * (2.0 * std::f64::consts::PI * 1020.0 * f64::from(i) / 16000.0).sin())
                    as i16
            })
            .collect();
        let silence = vec![0i16; 320];
        let (mut at_b, mut at_c) = (0f64, 0f64);
        let deadline = now_ms() + 15_000;
        let mut next = Instant::now();
        while now_ms() < deadline && (at_b < 1e9 || at_c < 1e9) {
            let now = now_ms();
            a.poll(now);
            b.poll(now);
            c.poll(now);
            if Instant::now() >= next {
                next += Duration::from_millis(20);
                a.send_frame(&tone, now);
                b.send_frame(&silence, now);
                c.send_frame(&silence, now);
                a.playout();
                at_b += energy(&b.playout());
                at_c += energy(&c.playout());
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(at_b > 1e9, "A forwarded to B with GCM: {at_b}");
        assert!(at_c > 1e9, "A mixed for C with AES_CM: {at_c}");
        for m in [&a, &b, &c] {
            assert!(m.quality().is_none_or(|q| q.encrypted));
        }
        let gcm = a.quality().and_then(|q| q.cipher);
        assert!(gcm.is_none_or(|c| c == "AES-256-GCM"), "{gcm:?}");
        av.leave(1);
        av.leave(2);
        av.leave(3);
    }

    /// SRV-SR-51: with `[media] dtls_srtp` a forwarding leg whose client offers a DTLS
    /// fingerprint (beside its GCM key) is answered with DTLS alone and keyed by
    /// SecP384r1MLKEM1024; a client without DTLS keeps the GCM SDES key; A's voice reaches B
    /// forwarded and C in the mix; a re-INVITE keeps the leg's DTLS keys.
    #[test]
    fn legs_take_post_quantum_dtls_when_offered() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut av = Av::start(ip, None, None, true, |_| {}, |_| true)
            .unwrap()
            .with_gcm(true)
            .with_dtls(true);
        let mut offers = Vec::new();
        let mut join = |av: &mut Av, leg: u64, dtls: bool| {
            let now = now_ms();
            let (mut c, _) = CallMedia::prepare(ip, None, now).unwrap();
            c.allow_sources();
            c.enable_gcm();
            if dtls {
                c.enable_dtls().unwrap();
            }
            let local = c.local_description();
            let offer = sdp::offer(&local, sdp::Encryption::Required);
            let answer = av.join_now(leg, "conf", offer.as_bytes()).unwrap();
            assert_eq!(answer.contains("a=fingerprint:"), dtls, "{answer}");
            assert_eq!(answer.contains("a=crypto:"), !dtls, "{answer}");
            let n = sdp::answer_to_offer_keys(
                answer.as_bytes(),
                local.key.as_ref(),
                local.gcm.as_ref(),
                sdp::Encryption::Required,
            )
            .unwrap();
            assert_eq!(n.dtls.is_some(), dtls);
            c.start(&n, true, "client@test", now).unwrap();
            offers.push((leg, offer));
            c
        };
        let mut a = join(&mut av, 1, true);
        let mut b = join(&mut av, 2, true);
        let mut c = join(&mut av, 3, false);
        // A re-INVITE of A (the same offer again) is answered and keeps the leg.
        let (leg, offer) = offers[0].clone();
        let again = av.reoffer_now(leg, offer.as_bytes()).unwrap();
        assert!(again.contains("a=fingerprint:") && !again.contains("a=crypto:"));
        let tone: Vec<i16> = (0..320)
            .map(|i| {
                (8000.0 * (2.0 * std::f64::consts::PI * 1020.0 * f64::from(i) / 16000.0).sin())
                    as i16
            })
            .collect();
        let silence = vec![0i16; 320];
        let (mut at_b, mut at_c) = (0f64, 0f64);
        let deadline = now_ms() + 15_000;
        let mut next = Instant::now();
        while now_ms() < deadline && (at_b < 1e9 || at_c < 1e9) {
            let now = now_ms();
            a.poll(now);
            b.poll(now);
            c.poll(now);
            if Instant::now() >= next {
                next += Duration::from_millis(20);
                a.send_frame(&tone, now);
                b.send_frame(&silence, now);
                c.send_frame(&silence, now);
                a.playout();
                at_b += energy(&b.playout());
                at_c += energy(&c.playout());
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(at_b > 1e9, "A forwarded to B over DTLS: {at_b}");
        assert!(at_c > 1e9, "A mixed for C with GCM SDES: {at_c}");
        for m in [&a, &b] {
            let q = m.quality();
            assert!(q.is_none_or(|q| q.encrypted && q.dtls_srtp));
            assert!(q.is_none_or(|q| q.key_exchange == Some("SecP384r1MLKEM1024")));
        }
        assert!(c.quality().is_none_or(|q| q.encrypted && !q.dtls_srtp));
        av.leave(1);
        av.leave(2);
        av.leave(3);
    }

    /// A client of an end-to-end meeting (SRV-SR-55): on the unit's terms, SFrame under the
    /// meeting's key as member `own` of `size`.
    fn e2ee_client(av: &mut Av, leg: u64, ip: IpAddr, own: u32, size: u32) -> CallMedia {
        let now = now_ms();
        let (mut c, _) = CallMedia::prepare(ip, None, now).unwrap();
        c.allow_sources();
        c.enable_e2ee();
        c.add_e2ee_key(&commscraft_sframe::media::EpochKey {
            epoch: 1,
            base_key: zeroize::Zeroizing::new(vec![9; commscraft_sframe::mls::EXPORTER_LEN]),
            group_size: size,
            own_index: own,
        });
        let local = c.local_description();
        assert!(local.sframe);
        let offer = sdp::offer(&local, sdp::Encryption::Required);
        let answer = av.join_now(leg, "conf", offer.as_bytes()).unwrap();
        let n = sdp::answer_to_offer(
            answer.as_bytes(),
            local.key.as_ref(),
            sdp::Encryption::Required,
        )
        .unwrap();
        assert!(n.sframe && n.sfu.is_some(), "SFrame on the unit's terms");
        c.start(&n, true, "client@test", now).unwrap();
        c
    }

    /// SRV-SR-55: two members of an end-to-end meeting and a client on the unit's terms without
    /// it. A's SFrame voice reaches B forwarded and decrypted; C gets it neither forwarded nor
    /// mixed; A's leg gets no mix, and a re-offer without `a=sframe` is refused. Without the
    /// unit, SFrame is not answered.
    #[test]
    fn end_to_end_audio_is_forwarded_only_between_members() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut av = Av::start(ip, None, None, true, |_| {}, |_| true).unwrap();
        let mut a = e2ee_client(&mut av, 1, ip, 0, 2);
        let mut b = e2ee_client(&mut av, 2, ip, 1, 2);
        let mut c = sfu_client(&mut av, 3, ip);
        let tone: Vec<i16> = (0..320)
            .map(|i| {
                (8000.0 * (2.0 * std::f64::consts::PI * 1020.0 * f64::from(i) / 16000.0).sin())
                    as i16
            })
            .collect();
        let silence = vec![0i16; 320];
        let (mut at_b, mut at_c, mut at_a) = (0f64, 0f64, 0f64);
        let deadline = now_ms() + 15_000;
        let mut next = Instant::now();
        let mut frames = 0;
        while now_ms() < deadline && (at_b < 1e9 || frames < 150) {
            let now = now_ms();
            a.poll(now);
            b.poll(now);
            c.poll(now);
            if Instant::now() >= next {
                next += Duration::from_millis(20);
                frames += 1;
                a.send_frame(&tone, now);
                b.send_frame(&silence, now);
                c.send_frame(&tone, now);
                at_a += energy(&a.playout());
                at_b += energy(&b.playout());
                at_c += energy(&c.playout());
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(at_b > 1e9, "A forwarded to B and decrypted: {at_b}");
        assert!(at_c < at_b / 100.0, "nothing of A at C: {at_c}");
        assert!(at_a < at_b / 100.0, "no mix of C for A: {at_a}");
        // A re-offer without SFrame: refused.
        let mut plain = a.local_description();
        plain.sframe = false;
        let offer = sdp::offer(&plain, sdp::Encryption::Required);
        assert_eq!(av.reoffer_now(1, offer.as_bytes()), Err(488));
        for (leg, m) in [(1, &mut a), (2, &mut b), (3, &mut c)] {
            av.leave(leg);
            m.stop(now_ms());
        }
        // Without the forwarding unit the MCU does not answer SFrame, and the member's
        // stream does not start (no plaintext fallback).
        let mut mixing = Av::start(ip, None, None, false, |_| {}, |_| true).unwrap();
        let now = now_ms();
        let (mut d, _) = CallMedia::prepare(ip, None, now).unwrap();
        d.enable_e2ee();
        let local = d.local_description();
        let offer = sdp::offer(&local, sdp::Encryption::Required);
        let answer = mixing.join_now(9, "conf", offer.as_bytes()).unwrap();
        assert!(!answer.contains("a=sframe"));
        let n = sdp::answer_to_offer(
            answer.as_bytes(),
            local.key.as_ref(),
            sdp::Encryption::Required,
        )
        .unwrap();
        assert!(d.start(&n, true, "client@test", now).is_err());
        mixing.leave(9);
        d.stop(now_ms());
    }

    /// SRV-SR-55: the unit forwards an SFrame leg's packets only to the conference's other
    /// SFrame legs, and a plain leg's only to the plain ones.
    #[test]
    fn sframe_legs_forward_only_among_themselves() {
        let mut f = Forwarder::default();
        f.add(1, &forwarding_group("conf", true));
        f.add(2, &forwarding_group("conf", true));
        f.add(3, &forwarding_group("conf", false));
        f.add(4, &forwarding_group("conf", false));
        f.add(5, &forwarding_group("other", true));
        for _ in 0..40 {
            for leg in 1..=5 {
                f.on_packet(leg, Some((true, 10)));
            }
            f.tick();
        }
        assert_eq!(f.on_packet(1, Some((true, 10))), vec![2]);
        assert_eq!(f.on_packet(3, Some((true, 10))), vec![4]);
        assert!(f.on_packet(5, Some((true, 10))).is_empty());
    }

    /// SRV-SR-49: two clients on the forwarding unit's terms and one without. A's voice reaches
    /// B forwarded (a further source under A's SSRC, not in B's mix) and C in the mix; A hears
    /// neither itself nor anything forwarded back.
    #[test]
    fn the_forwarding_unit_forwards_the_speaker() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let reports = Arc::new(Mutex::new(Vec::new()));
        let r = reports.clone();
        let mut av = Av::start(
            ip,
            None,
            None,
            true,
            move |x| r.lock().unwrap().push(x),
            |_| true,
        )
        .unwrap();
        let mut a = sfu_client(&mut av, 1, ip);
        let mut b = sfu_client(&mut av, 2, ip);
        let mut c = client(&mut av, 3, ip);
        let tone: Vec<i16> = (0..320)
            .map(|i| {
                (8000.0 * (2.0 * std::f64::consts::PI * 1020.0 * f64::from(i) / 16000.0).sin())
                    as i16
            })
            .collect();
        let silence = vec![0i16; 320];
        let (mut at_b, mut at_c, mut at_a) = (0f64, 0f64, 0f64);
        let deadline = now_ms() + 15_000;
        let mut next = Instant::now();
        while now_ms() < deadline && (at_b < 1e9 || at_c < 1e9) {
            let now = now_ms();
            a.poll(now);
            b.poll(now);
            c.poll(now);
            if Instant::now() >= next {
                next += Duration::from_millis(20);
                a.send_frame(&tone, now);
                b.send_frame(&silence, now);
                c.send_frame(&silence, now);
                at_a += energy(&a.playout());
                at_b += energy(&b.playout());
                at_c += energy(&c.playout());
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(at_b > 1e9, "A forwarded to B: {at_b}");
        assert!(at_c > 1e9, "A mixed for C: {at_c}");
        assert!(at_a < at_b / 100.0, "A hears nothing of itself: {at_a}");
        // The unit's first sender report makes its stream B's peer; A stays a source.
        let deadline = now_ms() + 15_000;
        while now_ms() < deadline && b.audio_sources() != 1 {
            let now = now_ms();
            a.poll(now);
            b.poll(now);
            c.poll(now);
            if Instant::now() >= next {
                next += Duration::from_millis(20);
                a.send_frame(&tone, now);
                b.send_frame(&silence, now);
                c.send_frame(&silence, now);
                a.playout();
                b.playout();
                c.playout();
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(b.audio_sources(), 1, "A under its own SSRC");
        // The SSRCs of the legs on the terms are reported once each (the roster's src-id); a
        // leg without the terms is not.
        let sources: Vec<u64> = reports
            .lock()
            .unwrap()
            .iter()
            .filter_map(|r| match r {
                Report::Source(leg, _) => Some(*leg),
                Report::Failed(_) => None,
            })
            .collect();
        assert!(sources.contains(&1) && sources.contains(&2) && !sources.contains(&3));
        assert_eq!(sources.len(), 2, "{sources:?}");
        assert_eq!(c.audio_sources(), 0);
        for (leg, m) in [(1, &mut a), (2, &mut b), (3, &mut c)] {
            av.leave(leg);
            m.stop(now_ms());
        }
    }

    /// Two clients over loopback: ICE completes, A's tone reaches B through the mixer, A does
    /// not hear itself; a client that hangs up (RTCP BYE) is reported as failed.
    #[test]
    fn two_clients_hear_each_other_through_the_mixer() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let failed = Arc::new(Mutex::new(Vec::new()));
        let f = failed.clone();
        let mut av = Av::start(
            ip,
            None,
            None,
            false,
            move |r| {
                if let Report::Failed(leg) = r {
                    f.lock().unwrap().push(leg);
                }
            },
            |_| true,
        )
        .unwrap();
        let mut a = client(&mut av, 1, ip);
        let mut b = client(&mut av, 2, ip);
        // A plain RTP offer is refused (SRV-SR-26).
        let (c, _) = CallMedia::prepare(ip, None, now_ms()).unwrap();
        let plain = sdp::offer(&c.local_description(), sdp::Encryption::Off);
        assert_eq!(av.join_now(3, "conf", plain.as_bytes()), Err(488));

        let tone: Vec<i16> = (0..320)
            .map(|i| {
                (8000.0 * (2.0 * std::f64::consts::PI * 1020.0 * f64::from(i) / 16000.0).sin())
                    as i16
            })
            .collect();
        let silence = vec![0i16; 320];
        let (mut at_b, mut at_a) = (0f64, 0f64);
        let deadline = now_ms() + 15_000;
        let mut next = Instant::now();
        while now_ms() < deadline && at_b < 1e9 {
            let now = now_ms();
            a.poll(now);
            b.poll(now);
            if Instant::now() >= next {
                next += Duration::from_millis(20);
                a.send_frame(&tone, now);
                b.send_frame(&silence, now);
                at_b += energy(&b.playout());
                at_a += energy(&a.playout());
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(at_b > 1e9, "A's audio reached B: {at_b}");
        assert!(
            at_a < at_b / 100.0,
            "A does not hear itself: {at_a} vs {at_b}"
        );

        b.stop(now_ms());
        let deadline = now_ms() + 5_000;
        while now_ms() < deadline && failed.lock().unwrap().is_empty() {
            a.poll(now_ms());
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(*failed.lock().unwrap(), vec![2]);
        av.leave(1);
        a.stop(now_ms());
    }

    /// With `relay = true` the answer carries a relayed candidate from this node's relay (a
    /// token issued here, the allocation over loopback), and the host candidates stay in the
    /// configured port range.
    /// One worker as in a pod with one CPU: the join runs on it, as on the core task.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn the_answer_offers_the_own_relay_and_the_port_range() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let free = |n| {
            let s = std::net::UdpSocket::bind((ip, 0)).unwrap();
            let p = s.local_addr().unwrap().port();
            drop(s);
            p.saturating_add(n)
        };
        let udp = free(0);
        assert!(udp != 0);
        let secret = [7u8; 32];
        let keys = commscraft_core_relay::token::Keys::new(&[&secret]).unwrap();
        let turn = commscraft_core_relay::turn::Turn::new(
            commscraft_core_relay::turn::Config::default(),
            keys,
            [1u8; 32],
        );
        // One base for all ranges (ephemeral ports are random; the ranges must not overlap).
        let base = free(0).clamp(20_000, 60_000);
        let relay_ports = (base + 100, base + 199);
        let at = crate::relay::At {
            bind: "0.0.0.0".parse().unwrap(),
            // As on a media node: the TURN port on loopback, the relay addresses on all.
            turn_bind: "127.0.0.1".parse().unwrap(),
            announce: "192.0.2.61".parse().unwrap(),
            announce6: None,
            udp_port: udp,
            ports: relay_ports,
            tls: None,
        };
        let status = Arc::new(Mutex::new(commscraft_core_web::admin::Status::default()));
        let (_revoke, revocations) = tokio::sync::mpsc::channel(1);
        tokio::spawn(crate::relay::run(turn, at, status, revocations));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let own = OwnRelay {
            server: std::net::SocketAddr::new(ip, udp),
            keys: Arc::new(commscraft_core_relay::token::Keys::new(&[&secret]).unwrap()),
            minutes: 60,
            rfc8656: true,
        };
        let range = (base + 10, base + 19);
        // On the only worker, as the core task does: the join must not hold it, or the relay
        // task never answers. The join answers later; the gather thread says when.
        let answer = tokio::spawn(async move {
            let (gathered_tx, mut gathered) = tokio::sync::mpsc::unbounded_channel();
            let mut av = Av::start(
                ip,
                Some(range),
                Some(own),
                false,
                |_| {},
                move |leg| gathered_tx.send(leg).is_ok(),
            )
            .unwrap();
            let (c, _) = CallMedia::prepare(ip, None, now_ms()).unwrap();
            let offer = sdp::offer(&c.local_description(), sdp::Encryption::Required);
            assert_eq!(av.join(1, "conf", offer.as_bytes()), Ok(Answer::Later));
            // Nothing before the report.
            assert_eq!(av.complete(1), None);
            let leg = tokio::time::timeout(Duration::from_secs(5), gathered.recv())
                .await
                .unwrap();
            assert_eq!(leg, Some(1));
            let answer = av.complete(1).unwrap().unwrap();
            // Taken once.
            assert_eq!(av.complete(1), None);
            // A leg that leaves while it gathers (CANCEL) has nothing to complete, also once
            // its report would have come.
            assert_eq!(av.join(2, "conf", offer.as_bytes()), Ok(Answer::Later));
            av.leave(2);
            tokio::time::sleep(GATHER_WAIT + Duration::from_millis(200)).await;
            while gathered.try_recv().is_ok() {}
            assert_eq!(av.complete(2), None);
            assert!(av.ready.is_empty() && av.gathering.is_empty());
            av.leave(1);
            answer
        })
        .await
        .unwrap();
        let relayed: Vec<&str> = answer.lines().filter(|l| l.contains("typ relay")).collect();
        assert!(!relayed.is_empty(), "{answer}");
        assert!(relayed.iter().all(|l| l.contains("192.0.2.61")), "{answer}");
        let host_ports: Vec<u16> = answer
            .lines()
            .filter(|l| l.contains("typ host") && l.contains("UDP"))
            .filter_map(|l| l.split_whitespace().nth(5)?.parse().ok())
            .collect();
        assert!(!host_ports.is_empty(), "{answer}");
        assert!(
            host_ports.iter().all(|p| (range.0..=range.1).contains(p)),
            "{host_ports:?} in {range:?}"
        );
    }

    /// A client with audio and video as the CommSCraft client joins (`/confvideo`): one offer
    /// with both lines, the MCU's answer, ICE controlling on both streams.
    fn video_client(av: &mut Av, leg: u64, ip: IpAddr) -> (CallMedia, CallMedia) {
        video_client_on(av, leg, ip, false)
    }

    /// A client with video; `sfu`: it offers the forwarding unit's terms.
    fn video_client_on(av: &mut Av, leg: u64, ip: IpAddr, sfu: bool) -> (CallMedia, CallMedia) {
        let now = now_ms();
        let (mut a, _) = CallMedia::prepare(ip, None, now).unwrap();
        let (mut v, _) = CallMedia::prepare_video(ip, None, now).unwrap();
        if sfu {
            a.allow_sources();
            v.allow_sources();
        }
        let local = a.local_description();
        let range = ssrc_range();
        let vlocal = video_local(&v, range);
        let offer =
            sdp::video::offer_with_video(&local, &vlocal, sdp::Encryption::Required).unwrap();
        let answer = av.join_now(leg, "conf", offer.as_bytes()).unwrap();
        let n = sdp::answer_to_offer(
            answer.as_bytes(),
            local.key.as_ref(),
            sdp::Encryption::Required,
        )
        .unwrap();
        let nv = sdp::video::video_answer_to_offer(
            answer.as_bytes(),
            vlocal.media.key.as_ref(),
            sdp::Encryption::Required,
        )
        .unwrap()
        .expect("the MCU takes video");
        assert!(nv.remote_key.is_some(), "SRTP only");
        a.start(&n, true, "client@test", now).unwrap();
        v.start_video(&nv, range, layout().unwrap(), true, "client@test", now)
            .unwrap();
        (a, v)
    }

    /// [MS-CONFAV] §2.2.1.1.2: two clients with video; the first sender is shown to the other
    /// until someone speaks, its pictures arrive from its key frame on, and the MCU asks it for
    /// video (VSR) and a key frame. A client without video gets audio alone.
    #[test]
    fn video_of_one_client_reaches_the_other_through_the_mcu() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut av = Av::start(ip, None, None, false, |_| {}, |_| true).unwrap();
        let (mut aa, mut av_a) = video_client(&mut av, 1, ip);
        let (mut ab, mut av_b) = video_client(&mut av, 2, ip);
        // Audio only: no video line in the answer.
        let mut c = client(&mut av, 3, ip);
        // An IDR access unit (SPS, PPS, IDR slice; Annex B) and an ordinary one.
        let idr = test_idr(0);
        let (mut got_idr, mut asked) = (false, false);
        let deadline = now_ms() + 15_000;
        let mut next = Instant::now();
        let mut ts = 0u32;
        while now_ms() < deadline && !(got_idr && asked) {
            let now = now_ms();
            aa.poll(now);
            ab.poll(now);
            c.poll(now);
            for e in av_a.poll(now) {
                if matches!(
                    e,
                    Event::Video(
                        VideoEvent::KeyFrameRequested | VideoEvent::SourceRequested { .. }
                    )
                ) {
                    asked = true;
                }
            }
            for e in av_b.poll(now) {
                if let Event::Video(VideoEvent::AccessUnit { idr: true, data }) = e {
                    assert!(
                        data.windows(5).any(|w| w == [0, 0, 1, 0x65, 0x88]),
                        "{data:?}"
                    );
                    got_idr = true;
                }
            }
            if Instant::now() >= next {
                next += Duration::from_millis(33);
                ts = ts.wrapping_add(3000);
                av_a.send_access_unit(&idr, ts, now);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(asked, "the MCU asked A for video");
        assert!(got_idr, "A's key frame reached B");
        for l in 1..=3 {
            av.leave(l);
        }
        for m in [&mut aa, &mut ab, &mut av_a, &mut av_b, &mut c] {
            m.stop(now_ms());
        }
    }

    /// A member of an end-to-end meeting with audio and video, on the unit's terms; `e2ee_video`
    /// false: its video line offers no SFrame (a client that would send video in clear).
    fn e2ee_video_client(
        av: &mut Av,
        leg: u64,
        ip: IpAddr,
        own: u32,
        e2ee_video: bool,
    ) -> Result<(CallMedia, CallMedia), u16> {
        let now = now_ms();
        let key = commscraft_sframe::media::EpochKey {
            epoch: 1,
            base_key: zeroize::Zeroizing::new(vec![9; commscraft_sframe::mls::EXPORTER_LEN]),
            group_size: 3,
            own_index: own,
        };
        let (mut a, _) = CallMedia::prepare(ip, None, now).unwrap();
        let (mut v, _) = CallMedia::prepare_video(ip, None, now).unwrap();
        for m in [&mut a, &mut v] {
            m.allow_sources();
        }
        a.enable_e2ee();
        a.add_e2ee_key(&key);
        if e2ee_video {
            v.enable_e2ee();
            v.add_e2ee_key(&key);
        }
        let local = a.local_description();
        let range = ssrc_range();
        let vlocal = video_local(&v, range);
        let offer =
            sdp::video::offer_with_video(&local, &vlocal, sdp::Encryption::Required).unwrap();
        let answer = av.join_now(leg, "conf", offer.as_bytes())?;
        let n = sdp::answer_to_offer(
            answer.as_bytes(),
            local.key.as_ref(),
            sdp::Encryption::Required,
        )
        .unwrap();
        let nv = sdp::video::video_answer_to_offer(
            answer.as_bytes(),
            vlocal.media.key.as_ref(),
            sdp::Encryption::Required,
        )
        .unwrap()
        .expect("the MCU takes video");
        assert!(
            nv.sframe && nv.frame_marking.is_some(),
            "SFrame video answered"
        );
        a.start(&n, true, "client@test", now).unwrap();
        v.start_video(&nv, range, layout().unwrap(), true, "client@test", now)
            .unwrap();
        Ok((a, v))
    }

    /// SRV-SR-55: end-to-end video at the unit.
    /// - A member's key frame reaches the other member, who decrypts it. It is forwarded as
    ///   SFrame and passes the unit as ciphertext.
    /// - A client on the unit's terms without SFrame gets none of it.
    /// - A member that offers its video in clear is refused.
    #[test]
    fn end_to_end_video_reaches_only_members() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut av = Av::start(ip, None, None, true, |_| {}, |_| true).unwrap();
        let (mut aa, mut va) = e2ee_video_client(&mut av, 1, ip, 0, true).unwrap();
        let (mut ab, mut vb) = e2ee_video_client(&mut av, 2, ip, 1, true).unwrap();
        let (mut ac, mut vc) = video_client_on(&mut av, 3, ip, true);
        let idr = test_idr(2500);
        let (mut at_b, mut at_c) = (0, 0);
        let deadline = now_ms() + 15_000;
        let mut next = Instant::now();
        let mut ts = 0u32;
        while now_ms() < deadline && at_b < 3 {
            let now = now_ms();
            for m in [&mut aa, &mut ab, &mut ac, &mut va] {
                m.poll(now);
            }
            for e in vb.poll(now) {
                if let Event::Video(VideoEvent::AccessUnit { idr: true, data }) = e {
                    assert_eq!(data, idr, "decrypted by B");
                    at_b += 1;
                }
            }
            for e in vc.poll(now) {
                if let Event::Video(VideoEvent::AccessUnit { .. }) = e {
                    at_c += 1;
                }
            }
            if Instant::now() >= next {
                next += Duration::from_millis(33);
                ts = ts.wrapping_add(3000);
                va.send_access_unit(&idr, ts, now);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(at_b >= 3, "A's key frames reached B: {at_b}");
        assert_eq!(at_c, 0, "nothing of A's video at C");
        assert_eq!(vb.video_e2ee_dropped(), 0);
        // End-to-end audio with video in clear: refused.
        assert_eq!(e2ee_video_client(&mut av, 4, ip, 2, false).err(), Some(488));
        for (leg, m) in [(1, &mut aa), (2, &mut ab), (3, &mut ac)] {
            av.leave(leg);
            m.stop(now_ms());
        }
        for m in [&mut va, &mut vb, &mut vc] {
            m.stop(now_ms());
        }
    }

    /// A client of the application sharing MCU as the CommSCraft client offers (CS-02, CS-03):
    /// the sharer's or a viewer's screen video line beside the disabled RDP line; `member`: an
    /// end-to-end meeting's member with this leaf index (SFrame).
    /// An H.264 key frame (SPS, PPS, IDR slice) with `pad` more bytes of slice data.
    fn test_idr(pad: usize) -> Vec<u8> {
        [
            &[0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1e, 0xd9][..],
            &[0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80][..],
            &[0, 0, 0, 1, 0x65, 0x88, 0x84, 0x21, 0xa0][..],
            &vec![0x5a; pad][..],
        ]
        .concat()
    }

    fn screen_client(
        av: &mut Av,
        leg: u64,
        ip: IpAddr,
        sharer: bool,
        member: Option<u32>,
    ) -> Result<CallMedia, u16> {
        let now = now_ms();
        let (mut v, _) = CallMedia::prepare_video(ip, None, now).unwrap();
        if let Some(own) = member {
            v.enable_e2ee();
            v.add_e2ee_key(&commscraft_sframe::media::EpochKey {
                epoch: 1,
                base_key: zeroize::Zeroizing::new(vec![7; commscraft_sframe::mls::EXPORTER_LEN]),
                group_size: 3,
                own_index: own,
            });
        }
        let range = ssrc_range();
        let local = video_local(&v, range);
        let offer = if sharer {
            sdp::screen::sharer_offer(&local, sdp::Encryption::Required)
        } else {
            sdp::screen::viewer_offer(&local, sdp::Encryption::Required)
        }
        .unwrap();
        let answer = match av.join_screen(leg, "conf", offer.as_bytes())? {
            Answer::Now(a) => a,
            Answer::Later => panic!("no relay: answered at once"),
        };
        // [MS-CONFAS] §3.3.5.2.1: no RDP, the screen video in the reverse direction.
        assert!(answer.contains("m=applicationsharing 0 "), "{answer}");
        let want = if sharer { "a=recvonly" } else { "a=sendonly" };
        assert!(answer.contains(want), "{answer}");
        let n = sdp::video::video_answer_to_offer(
            answer.as_bytes(),
            local.media.key.as_ref(),
            sdp::Encryption::Required,
        )
        .unwrap()
        .expect("the MCU takes the screen video");
        assert!(n.remote_key.is_some(), "SRTP only");
        assert_eq!(n.sframe, member.is_some(), "SFrame for members only");
        v.start_video(&n, range, layout().unwrap(), true, "client@test", now)
            .unwrap();
        Ok(v)
    }

    /// The sharer's key frames reach every viewer through the application sharing MCU; the MCU
    /// asks the sharer for its screen. A re-offer is answered in the same role; a camera offer
    /// to the sharing MCU is refused.
    /// The newest sharer leaves while an older one still overlaps: the viewers wait for a key
    /// frame of the one shown now, never get its pictures without one.
    #[test]
    fn viewers_wait_for_a_key_frame_when_a_sharer_leaves() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut screens = HashMap::new();
        for (leg, sharer) in [(1, true), (2, true), (3, false)] {
            let (video, _) = CallMedia::prepare_video(ip, None, now_ms()).unwrap();
            screens.insert(
                leg,
                ScreenLeg {
                    video: Box::new(video),
                    group: "conf".into(),
                    sharer,
                    sframe: false,
                    synced: true,
                },
            );
        }
        screen_leave(&mut screens, 3, now_ms());
        assert_eq!(screens.len(), 2);
        let (video, _) = CallMedia::prepare_video(ip, None, now_ms()).unwrap();
        screens.insert(
            3,
            ScreenLeg {
                video: Box::new(video),
                group: "conf".into(),
                sharer: false,
                sframe: false,
                synced: true,
            },
        );
        screen_leave(&mut screens, 2, now_ms());
        assert!(!screens[&3].synced);
        assert_eq!(current_sharer(&screens, "conf"), Some(1));
        assert!(screens.contains_key(&1));
    }

    #[test]
    fn a_shared_screen_reaches_the_viewers() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut av = Av::start(ip, None, None, false, |_| {}, |_| true).unwrap();
        let mut sharer = screen_client(&mut av, 1, ip, true, None).unwrap();
        let mut v1 = screen_client(&mut av, 2, ip, false, None).unwrap();
        let mut v2 = screen_client(&mut av, 3, ip, false, None).unwrap();
        let (_, camera) = video_client_offer(ip);
        assert_eq!(
            av.join_screen(4, "conf", camera.as_bytes()).err(),
            Some(488)
        );
        let idr = test_idr(0);
        let (mut at1, mut at2, mut asked) = (0, 0, false);
        let deadline = now_ms() + 15_000;
        let mut next = Instant::now();
        let mut ts = 0u32;
        while now_ms() < deadline && !(at1 >= 2 && at2 >= 2 && asked) {
            let now = now_ms();
            for e in sharer.poll(now) {
                if matches!(e, Event::Video(VideoEvent::SourceRequested { .. })) {
                    asked = true;
                }
            }
            for (v, at) in [(&mut v1, &mut at1), (&mut v2, &mut at2)] {
                for e in v.poll(now) {
                    if let Event::Video(VideoEvent::AccessUnit { idr: true, data }) = e {
                        assert_eq!(data, idr);
                        *at += 1;
                    }
                }
            }
            if Instant::now() >= next {
                next += Duration::from_millis(33);
                ts = ts.wrapping_add(3000);
                sharer.send_access_unit(&idr, ts, now);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(asked, "the MCU asked the sharer for its screen");
        assert!(
            at1 >= 2 && at2 >= 2,
            "both viewers see the screen: {at1} {at2}"
        );
        // A re-offer of the same viewer in the same role is answered; the other role, or new
        // terms (another key and ICE credentials, which the media would not take), refused.
        let line = |c: &CallMedia| video_local(c, ssrc_range());
        let same = line(&v1);
        let again = sdp::screen::viewer_offer(&same, sdp::Encryption::Required).unwrap();
        assert!(av.reoffer_now(2, again.as_bytes()).is_ok());
        let switched = sdp::screen::sharer_offer(&same, sdp::Encryption::Required).unwrap();
        assert_eq!(av.reoffer_now(2, switched.as_bytes()).err(), Some(488));
        let (c, _) = CallMedia::prepare_video(ip, None, now_ms()).unwrap();
        let other = sdp::screen::viewer_offer(&line(&c), sdp::Encryption::Required).unwrap();
        assert_eq!(av.reoffer_now(2, other.as_bytes()).err(), Some(488));
        for l in 1..=3 {
            av.leave(l);
        }
        assert!(av.screens.is_empty());
        for m in [&mut sharer, &mut v1, &mut v2] {
            m.stop(now_ms());
        }
    }

    /// One screen codec per conference, the first leg's: AV1 while it takes it, H.264 UC
    /// otherwise; a leg without the conference's AV1 is refused (it would see or send nothing),
    /// as is a re-offer that changes a leg's codec.
    #[test]
    fn a_conference_screen_takes_one_codec() {
        use sdp::video::VideoCodec::{Av1, H264Uc};
        assert_eq!(screen_codecs(None), vec![Av1]);
        assert_eq!(screen_codecs(Some(Av1)), vec![Av1]);
        assert!(screen_codecs(Some(H264Uc)).is_empty());
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut av = Av::start(ip, None, None, false, |_| {}, |_| true).unwrap();
        let mut kept = Vec::new();
        let mut lines = HashMap::new();
        let mut join = |av: &mut Av, leg: u64, conf: &str, sharer: bool, av1: bool| {
            let (v, _) = CallMedia::prepare_video(ip, None, now_ms()).unwrap();
            let mut l = video_local(&v, ssrc_range());
            if av1 {
                l.codecs = vec![Av1];
            }
            kept.push(v);
            lines.insert(leg, l.clone());
            let offer = if sharer {
                sdp::screen::sharer_offer(&l, sdp::Encryption::Required)
            } else {
                sdp::screen::viewer_offer(&l, sdp::Encryption::Required)
            }
            .unwrap();
            av.join_screen(leg, conf, offer.as_bytes())
                .map(|a| match a {
                    Answer::Now(a) => a.contains("AV1/90000"),
                    Answer::Later => panic!("no relay: answered at once"),
                })
        };
        assert_eq!(join(&mut av, 1, "a", true, true), Ok(true));
        assert_eq!(join(&mut av, 2, "a", false, true), Ok(true));
        assert_eq!(join(&mut av, 3, "a", false, false), Err(488));
        assert_eq!(join(&mut av, 4, "b", false, false), Ok(false));
        assert_eq!(join(&mut av, 5, "b", true, true), Ok(false));
        // A re-offer keeps the codec: the same line again is answered, without AV1 refused.
        let mut line = lines.remove(&2).unwrap();
        let again = sdp::screen::viewer_offer(&line, sdp::Encryption::Required).unwrap();
        assert!(av.reoffer_now(2, again.as_bytes()).is_ok());
        line.codecs.clear();
        let h264 = sdp::screen::viewer_offer(&line, sdp::Encryption::Required).unwrap();
        assert_eq!(av.reoffer_now(2, h264.as_bytes()), Err(488));
        for l in [1, 2, 4, 5] {
            av.leave(l);
        }
        assert!(av.screens.is_empty());
        for mut m in kept {
            m.stop(now_ms());
        }
    }

    /// SRV-SR-57: an end-to-end meeting's shared screen passes the MCU as SFrame ciphertext;
    /// the member viewer decrypts it, a viewer without SFrame gets nothing of it.
    #[test]
    fn an_end_to_end_shared_screen_reaches_only_members() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut av = Av::start(ip, None, None, true, |_| {}, |_| true).unwrap();
        let mut sharer = screen_client(&mut av, 1, ip, true, Some(0)).unwrap();
        let mut member = screen_client(&mut av, 2, ip, false, Some(1)).unwrap();
        let mut plain = screen_client(&mut av, 3, ip, false, None).unwrap();
        let idr = test_idr(2500);
        let (mut at_member, mut at_plain) = (0, 0);
        let deadline = now_ms() + 15_000;
        let mut next = Instant::now();
        let mut ts = 0u32;
        while now_ms() < deadline && at_member < 3 {
            let now = now_ms();
            sharer.poll(now);
            for e in member.poll(now) {
                if let Event::Video(VideoEvent::AccessUnit { idr: true, data }) = e {
                    assert_eq!(data, idr, "decrypted by the member");
                    at_member += 1;
                }
            }
            for e in plain.poll(now) {
                if let Event::Video(VideoEvent::AccessUnit { .. }) = e {
                    at_plain += 1;
                }
            }
            if Instant::now() >= next {
                next += Duration::from_millis(33);
                ts = ts.wrapping_add(3000);
                sharer.send_access_unit(&idr, ts, now);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(at_member >= 3, "the screen reached the member: {at_member}");
        assert_eq!(at_plain, 0, "nothing at the viewer without SFrame");
        assert_eq!(member.video_e2ee_dropped(), 0);
        for l in 1..=3 {
            av.leave(l);
        }
        for m in [&mut sharer, &mut member, &mut plain] {
            m.stop(now_ms());
        }
    }

    /// A camera client's offer (audio and video), for refusals.
    fn video_client_offer(ip: IpAddr) -> (CallMedia, String) {
        let now = now_ms();
        let (a, _) = CallMedia::prepare(ip, None, now).unwrap();
        let (v, _) = CallMedia::prepare_video(ip, None, now).unwrap();
        let vlocal = video_local(&v, ssrc_range());
        let offer = sdp::video::offer_with_video(
            &a.local_description(),
            &vlocal,
            sdp::Encryption::Required,
        )
        .unwrap();
        (a, offer)
    }

    /// SRV-SR-49: a receiver of the forwarding unit names a further source in slot 1 by its
    /// MSI; that source's pictures reach it in the slot from a key frame on, beside its main
    /// video.
    #[test]
    fn the_forwarding_unit_forwards_a_video_slot() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut av = Av::start(ip, None, None, true, |_| {}, |_| true).unwrap();
        let (mut aa, mut va) = video_client_on(&mut av, 1, ip, true);
        let (mut ab, mut vb) = video_client_on(&mut av, 2, ip, true);
        let (mut ac, mut vc) = video_client_on(&mut av, 3, ip, true);
        let unit = |mark: u8| -> Vec<u8> {
            [
                &[0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1e, 0xd9][..],
                &[0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80][..],
                &[0, 0, 0, 1, 0x65, 0x88, mark, 0x21, 0xa0][..],
            ]
            .concat()
        };
        let msi_b = commscraft_core_conf::media_source_ids(2).1;
        let (mut main, mut slot) = (false, false);
        let deadline = now_ms() + 15_000;
        let mut next = Instant::now();
        let mut asked_at = None;
        let mut ts = 0u32;
        while now_ms() < deadline && !(main && slot) {
            let now = now_ms();
            for m in [&mut aa, &mut ab, &mut ac, &mut va, &mut vb] {
                m.poll(now);
            }
            if asked_at.is_none_or(|t| now.saturating_sub(t) > 1000) {
                asked_at = Some(now);
                vc.request_video_slot(1, msi_b, commscraft_rtp::feedback::VsrEntry::default(), now);
            }
            for e in vc.poll(now) {
                match e {
                    Event::Video(VideoEvent::AccessUnit { idr: true, .. }) => main = true,
                    Event::Video(VideoEvent::SlotAccessUnit { slot: 1, data, .. }) => {
                        assert!(
                            data.windows(3).any(|w| w == [0x65, 0x88, 0xbb]),
                            "B's picture"
                        );
                        slot = true;
                    }
                    _ => {}
                }
            }
            if Instant::now() >= next {
                next += Duration::from_millis(33);
                ts = ts.wrapping_add(3000);
                va.send_access_unit(&unit(0xaa), ts, now);
                vb.send_access_unit(&unit(0xbb), ts, now);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(main, "the main video");
        assert!(slot, "B in slot 1");
        for l in 1..=3 {
            av.leave(l);
        }
        for m in [&mut aa, &mut ab, &mut ac, &mut va, &mut vb, &mut vc] {
            m.stop(now_ms());
        }
    }

    /// SRV-SR-52: a sender on the forwarding unit's terms is asked for two sizes; it sends both
    /// streams, and a receiver's slot gets the small one (priority ID 1), never the large one.
    #[test]
    fn a_slot_takes_the_small_simulcast_stream() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut av = Av::start(ip, None, None, true, |_| {}, |_| true).unwrap();
        let (mut aa, mut va) = video_client_on(&mut av, 1, ip, true);
        let (mut ab, mut vb) = video_client_on(&mut av, 2, ip, true);
        let (mut ac, mut vc) = video_client_on(&mut av, 3, ip, true);
        let layer = |prid: u8, w: u16, h: u16| commscraft_h264uc::LayerDescription {
            coded_width: w,
            coded_height: h,
            display_width: w,
            display_height: h,
            bitrate: 300_000,
            fps_idx: commscraft_h264uc::fps_index(300).unwrap(),
            layer_type: 0,
            prid,
            constrained_baseline: true,
        };
        let both =
            commscraft_h264uc::StreamLayout::full(vec![layer(0, 640, 480), layer(1, 320, 240)])
                .unwrap();
        assert!(vb.set_video_layout(both));
        let unit = |mark: u8| -> Vec<u8> {
            [
                &[0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1e, 0xd9][..],
                &[0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80][..],
                &[0, 0, 0, 1, 0x65, 0x88, mark, 0x21, 0xa0][..],
            ]
            .concat()
        };
        let msi_b = commscraft_core_conf::media_source_ids(2).1;
        let (mut two_sizes, mut small, mut large_in_slot) = (false, false, false);
        let deadline = now_ms() + 15_000;
        let mut next = Instant::now();
        let mut asked_at = None;
        let mut ts = 0u32;
        while now_ms() < deadline && !(two_sizes && small) {
            let now = now_ms();
            for m in [&mut aa, &mut ab, &mut ac, &mut va] {
                m.poll(now);
            }
            for e in vb.poll(now) {
                if let Event::Video(VideoEvent::SourceRequested { entries, .. }) = e {
                    let sizes: Vec<(u16, u16)> = entries
                        .iter()
                        .map(|e| (e.max_width, e.max_height))
                        .collect();
                    if sizes == [(640, 480), (320, 240)] {
                        two_sizes = true;
                    }
                }
            }
            if asked_at.is_none_or(|t| now.saturating_sub(t) > 1000) {
                asked_at = Some(now);
                vc.request_video_slot(1, msi_b, commscraft_rtp::feedback::VsrEntry::default(), now);
            }
            for e in vc.poll(now) {
                if let Event::Video(VideoEvent::SlotAccessUnit { slot: 1, data, .. }) = e {
                    if data.windows(3).any(|w| w == [0x65, 0x88, 0xcc]) {
                        small = true;
                    }
                    if data.windows(3).any(|w| w == [0x65, 0x88, 0xbb]) {
                        large_in_slot = true;
                    }
                }
            }
            if Instant::now() >= next {
                next += Duration::from_millis(33);
                ts = ts.wrapping_add(3000);
                va.send_access_unit(&unit(0xaa), ts, now);
                vb.send_layer_access_unit(0, &unit(0xbb), ts, now);
                vb.send_layer_access_unit(1, &unit(0xcc), ts, now);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(two_sizes, "B asked for two sizes");
        assert!(small, "B's small stream in C's slot 1");
        // Before the small stream's first picture the slot may take the large one
        // (`large_in_slot`); once the small one runs, the slot keeps it.
        let _ = large_in_slot;
        let mut large_after = false;
        let until = now_ms() + 1500;
        while now_ms() < until {
            let now = now_ms();
            for m in [&mut aa, &mut ab, &mut ac, &mut va, &mut vb] {
                m.poll(now);
            }
            for e in vc.poll(now) {
                if let Event::Video(VideoEvent::SlotAccessUnit { slot: 1, data, .. }) = e {
                    if data.windows(3).any(|w| w == [0x65, 0x88, 0xbb]) {
                        large_after = true;
                    }
                }
            }
            if Instant::now() >= next {
                next += Duration::from_millis(33);
                ts = ts.wrapping_add(3000);
                va.send_access_unit(&unit(0xaa), ts, now);
                vb.send_layer_access_unit(0, &unit(0xbb), ts, now);
                vb.send_layer_access_unit(1, &unit(0xcc), ts, now);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(!large_after, "the slot keeps the small stream");
        for l in 1..=3 {
            av.leave(l);
        }
        for m in [&mut aa, &mut ab, &mut ac, &mut va, &mut vb, &mut vc] {
            m.stop(now_ms());
        }
    }
}
