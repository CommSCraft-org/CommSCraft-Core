//! Conferencing as a sans-I/O state machine: the focus factory (create a conference), the focus
//! (join, roster subscription, control commands) and the IM MCU (group chat) of one front-end
//! node. The core passes every request whose Request-URI is a conference URI of our domains,
//! authenticated; it signs and sends what comes back.
//!
//! Sources: flow [MS-CONFBAS] 20250520 §1.3.2 (pp. 17–19); focus factory [MS-CONFPRO] 20250520
//! §2.2.2.1 (p. 19), §2.2.3.1 (pp. 22–24), example §4.1 (pp. 41–42); focus join [MS-CONFBAS]
//! §2.2.1.1–2.2.1.3 (pp. 22–23), §3.2.5 (pp. 88–89); roster [MS-CONFBAS] §2.2.2 (pp. 24–34),
//! §3.4.5 (pp. 96–97), RFC 4575 §3.7; IM MCU [MS-CONFIM] 20250520 §3.1.3.5 (p. 19), §3.3.2
//! (pp. 23–25), §3.4.2 (pp. 26–27), examples §4.1.1 (pp. 28–40) and §4.2 (pp. 52–58).
//!
//! Design (inference, `docs/architecture/conferencing.md`): conference URIs have the form of
//! the examples, `sip:<organizer>;gruu;opaque=app:conf:<type>:id:<ID>`, the ID 128 random bits
//! of the server (SRV-SR-09). Our 200 OKs name the
//! conference URI itself as Contact, so every in-dialog request comes back with it as
//! Request-URI and reaches the node of the conference. Ad-hoc conferences live in memory (stage
//! 1: a failed node ends them; the clients create a new one).
//!
//! Security by design (SRV-SR-09): only the organizer creates a conference in his own name;
//! joining needs an authenticated user and follows the admission policy; requests in a dialog
//! must match that dialog (Call-ID and both tags) and come from its user; every document read
//! is bounded; conferences, users, endpoints, stored messages and open deliveries are bounded;
//! message content is never logged.

mod av;
pub mod c3p;
mod e2ee;
pub mod meetings;
pub mod mime;
pub mod pchat;

pub use av::{media_source_ids, Answer, AvMedia, NoAv, APPSHARING, AV, AV_ANSWER_WITHIN, LOST};
use c3p::{Admission, Role};
use commscraft_core_auth::{response, Random, TxKey};
use commscraft_sip_msg::Message;
use commscraft_xml::escape;
pub use meetings::{MeetingRecord, Persist};
pub use pchat::{Behavior, ChatRecord, RoomRecord};
use std::collections::{BTreeMap, HashMap};

pub const ROSTER_TYPE: &str = "application/conference-info+xml";
pub const IMDN_TYPE: &str = "application/ms-imdn+xml";
pub const NS_IMDN: &str = "http://schemas.microsoft.com/rtc/2005/08/imdn";
/// MCU types this node offers.
pub const MCU_TYPES: [&str; 1] = ["chat"];
/// Branch prefix of the requests we send (responses to them come back to us).
const BRANCH: &str = commscraft_core_auth::branch::CONFERENCING;
/// Session timers: focus 7200 s, IM MCU 600 s, the client refreshes ([MS-CONFIM] §4.1.1 steps 4
/// and 12, pp. 31 and 37). A session ends 32 s after its interval without refresh (RFC 4028
/// §10: BYE once the session expired; the margin is ours).
const FOCUS_SESSION: u64 = 7200;
const CHAT_SESSION: u64 = 600;
const GRACE: u64 = 32;
/// Message history window of the IM MCU ([MS-CONFIM] §3.3.2.2, p. 23).
const HISTORY_WINDOW: u64 = 40;
/// Bounds of the message history (design).
const HISTORY_MESSAGES: usize = 32;
const HISTORY_BYTES: usize = 256 * 1024;
/// Roster subscription: default and bounds of Expires (design; the example grants 3348 s).
const SUB_DEFAULT: u64 = 3600;
const SUB_MIN: u64 = 60;

#[derive(Debug, Clone)]
pub struct Config {
    pub fqdn: String,
    pub port: u16,
    pub domains: Vec<String>,
    /// Conferences on this node, at most.
    pub max_conferences: usize,
    /// Conferences per organizer, at most (`maxConferencesExceeded`).
    pub max_per_organizer: usize,
    /// Users in a conference, at most (603, [MS-CONFBAS] §3.2.5.2.4, p. 89).
    pub max_users: usize,
    /// Focus or chat endpoints per user, at most.
    pub max_endpoints: usize,
    /// A conference nobody is in ends after this many seconds.
    pub idle_end: u64,
    /// Every conference ends after this many seconds.
    pub max_age: u64,
    /// A forwarded MESSAGE not answered within this time counts as 408 in the IMDN (below the
    /// client's 10 s sendMessageTimer, [MS-CONFIM] §3.3.1.6, p. 22).
    pub delivery_timeout: u64,
    /// Largest instant message forwarded.
    pub max_message: usize,
    /// Deliveries waiting for answers, at most (a MESSAGE beyond gets 503).
    pub max_deliveries: usize,
    /// Scheduled meetings per organizer, at most (static: one, `meetings`).
    pub max_meetings_per_organizer: usize,
    /// Meetings in memory on this node, at most.
    pub max_meetings: usize,
    /// Latest expiry time accepted, in seconds from now (`invalidExpiryTime` beyond).
    pub max_meeting_lifetime: u64,
    /// A meeting nobody is in is deleted this long after its expiry time ([MS-CONFPRO]
    /// §3.2.6.1, p. 40: "an added implementation-specific buffer").
    pub expiry_grace: u64,
    /// Persistent chat ([MS-XCCOSIP], `pchat`): off unless configured (it stores message
    /// content, SRV-SR-16).
    pub persistent_chat: bool,
    /// The server name the chat client shows (getserverinfo displayName).
    pub chat_display_name: String,
    /// roomManagementUrl, if a room management web application exists.
    pub chat_management_url: Option<String>,
    /// `https://host:port` of the Join Manager (core-web `meet`): conferences carry their
    /// join-url ([MS-CONFBAS] 20250520 §2.2.2.3, p. 27; [MS-CONFPRO] 20250520 §2.2.1.2, p. 15).
    pub join_url_base: Option<String>,
    /// Chat dialogs on this node, at most.
    pub max_chat_sessions: usize,
    /// Rooms, at most.
    pub max_rooms: usize,
    /// Endpoints joined to one room, at most.
    pub max_room_endpoints: usize,
    /// Rooms one endpoint joins, at most.
    pub max_rooms_per_session: usize,
    /// Chats per room kept in memory for the history.
    pub chat_history_kept: usize,
    /// Chats older than this many seconds leave the history (`None`: kept).
    pub chat_retention: Option<u64>,
    /// The A/V MCU runs on this node ([MS-CONFAV]; the media through [`AvMedia`]).
    pub av: bool,
    /// A/V legs on this node, at most (503 beyond).
    pub max_av_legs: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            fqdn: String::new(),
            port: 5061,
            domains: Vec::new(),
            max_conferences: 10_000,
            max_per_organizer: 32,
            max_users: 250,
            max_endpoints: 8,
            idle_end: 600,
            max_age: 7 * 86_400,
            delivery_timeout: 8,
            max_message: 32 * 1024,
            max_deliveries: 10_000,
            max_meetings_per_organizer: 200,
            max_meetings: 100_000,
            max_meeting_lifetime: 367 * 86_400,
            expiry_grace: 86_400,
            persistent_chat: false,
            chat_display_name: "CommSCraft Core Persistent Chat".to_string(),
            chat_management_url: None,
            join_url_base: None,
            max_chat_sessions: 20_000,
            max_rooms: 10_000,
            max_room_endpoints: 5_000,
            max_rooms_per_session: 500,
            chat_history_kept: 200,
            chat_retention: None,
            av: false,
            max_av_legs: 200,
        }
    }
}

/// The authenticated sender of a request (the core knows its SA and binding).
#[derive(Debug, Clone, Copy)]
pub struct Requester<'a> {
    pub aor: &'a str,
    pub epid: &'a str,
    /// The endpoint's GRUU, if it registered with one.
    pub gruu: Option<&'a str>,
}

/// Security-relevant conference events (no message content).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Audit {
    Created {
        organizer: String,
        conference: String,
    },
    Ended {
        organizer: String,
        conference: String,
        why: &'static str,
    },
    Refused {
        aor: String,
        conference: String,
        why: &'static str,
    },
    /// Audio of a user at the A/V MCU (`why`: "joined", "hung up", "media failed", "muted",
    /// "unmuted", "audience muted", "audience rules changed").
    Av {
        aor: String,
        conference: String,
        why: &'static str,
    },
    /// A meeting was scheduled, changed, deleted or expired at the focus factory.
    Meeting {
        organizer: String,
        conference: String,
        action: &'static str,
    },
    /// A persistent chat request was refused (room GUID, empty if none).
    ChatRefused {
        aor: String,
        room: String,
        why: &'static str,
    },
    /// A manager changed a persistent chat room over XCCOS (cmd:updatenode).
    RoomChanged { aor: String, room: String },
    /// SRV-SR-38: the store did not take a change; the state before it is back.
    NotStored { aor: String, what: &'static str },
    /// A presenter's control command took effect (lock, options, roles, removal, lobby, end).
    Control {
        organizer: String,
        conference: String,
        by: String,
        action: &'static str,
        user: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    /// The response to the request being processed (the core signs it for the requester).
    Reply(Message),
    /// A request to the endpoint `epid` of `aor` (the core signs it with that endpoint's SA).
    Send {
        aor: String,
        epid: String,
        msg: Message,
    },
    Audit(Audit),
    /// A meeting change for the store.
    Persist(Persist),
    /// A chat for a room owned by another node, to that node (it gives the chat ID); the
    /// room's URI places it in the partition map.
    ChatToOwner(String, Box<ChatRecord>, (u64, u64)),
    /// A chat this node accepted as the room's owner, to every other node.
    ChatToNodes(Box<ChatRecord>, (u64, u64)),
    /// The users joined to a room on this node, to every other node.
    RoomUsersToNodes(String, Vec<String>),
    /// The response to the request being processed follows later: the A/V leg waits for a
    /// media node's answer ([`Conferencing::av_answered`]); the core keeps where it goes.
    AvPending(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    FocusFactory,
    Focus,
    Chat,
    /// The A/V MCU ([MS-CONFAV]).
    AudioVideo,
    /// The application sharing MCU ([MS-CONFAS]).
    AppSharing,
    /// An MCU type this node does not run.
    Other,
    /// The persistent chat pool and channel server of the user (`pchat`).
    ChatPool,
    ChatServer,
}

/// A conference URI of our domains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// `sip:user@host` of the organizer, lower case.
    pub organizer: String,
    pub kind: Kind,
    /// Conference ID (empty for the focus factory).
    pub id: String,
}

/// The conference URI `uri` names, if it is one of `domains`.
pub fn target(uri: &str, domains: &[String]) -> Option<Target> {
    let organizer = c3p::aor_of(uri)?;
    let host = organizer.rsplit_once('@')?.1;
    if !domains.iter().any(|d| d.eq_ignore_ascii_case(host)) {
        return None;
    }
    let opaque = uri.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("opaque")
            .then(|| v.trim().to_string())
    })?;
    if let Some(p) = opaque.strip_prefix("app:pchat:") {
        let kind = match p.to_ascii_lowercase().as_str() {
            "pool" => Kind::ChatPool,
            "server" => Kind::ChatServer,
            _ => return None,
        };
        return Some(Target {
            organizer,
            kind,
            id: String::new(),
        });
    }
    let rest = opaque.strip_prefix("app:conf:")?;
    if rest.eq_ignore_ascii_case("focusfactory") {
        return Some(Target {
            organizer,
            kind: Kind::FocusFactory,
            id: String::new(),
        });
    }
    let (kind, id) = rest.split_once(":id:")?;
    if id.is_empty() || id.len() > 32 || !id.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let kind = match kind.to_ascii_lowercase().as_str() {
        "focus" => Kind::Focus,
        "chat" => Kind::Chat,
        "audio-video" => Kind::AudioVideo,
        "applicationsharing" => Kind::AppSharing,
        _ => Kind::Other,
    };
    Some(Target {
        organizer,
        kind,
        id: id.to_string(),
    })
}

/// The focus factory URI of a user ([MS-SIPREGE] 20250819 §2.2.2.5.1, p. 28; form of the
/// examples in [MS-CONFPRO] §4, p. 41).
pub fn focus_factory_uri(aor: &str) -> String {
    format!("{aor};gruu;opaque=app:conf:focusfactory")
}

/// The join URL of a conference: `<base>/meet/<domain>/<user>/<id>` (the form the Join Manager
/// of core-web parses, SRV-SR-23); `None` for addresses or ids it would not parse.
pub fn join_url(base: &str, organizer: &str, id: &str) -> Option<String> {
    // Spelled as in the focus URI: the Join Manager gives back exactly these parts.
    let (user, domain) = organizer.strip_prefix("sip:")?.rsplit_once('@')?;
    let user_ok = !user.is_empty()
        && user.len() <= 64
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    let domain_ok = !domain.is_empty()
        && domain.len() <= 253
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    let id_ok = id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit());
    (user_ok && domain_ok && id_ok).then(|| format!("{base}/meet/{domain}/{user}/{id}"))
}

fn conf_uri(organizer: &str, kind: &str, id: &str) -> String {
    format!("{organizer};gruu;opaque=app:conf:{kind}:id:{id}")
}

type Key = (String, String);

#[derive(Debug, Clone)]
struct Dlg {
    call_id: String,
    remote_tag: String,
    local_tag: String,
    /// Remote target: the Contact of the client.
    target: String,
    /// The client's From URI.
    remote: String,
    cseq: u32,
}

impl Dlg {
    fn matches(&self, m: &Message) -> bool {
        let call_id = m.call_id().ok().flatten().unwrap_or("");
        let from_tag = m.from().ok().flatten();
        let to_tag = m.to().ok().flatten();
        call_id == self.call_id
            && from_tag.as_ref().and_then(|f| f.param("tag")) == Some(self.remote_tag.as_str())
            && to_tag.as_ref().and_then(|t| t.param("tag")) == Some(self.local_tag.as_str())
    }
}

#[derive(Debug, Clone)]
struct FocusEp {
    entity: String,
    epid: String,
    gruu: String,
    dlg: Dlg,
    expires_at: u64,
}

#[derive(Debug, Clone)]
struct Sub {
    epid: String,
    dlg: Dlg,
    expires_at: u64,
    benotify: bool,
}

#[derive(Debug, Clone)]
struct ChatEp {
    entity: String,
    epid: String,
    gruu: String,
    dlg: Dlg,
    expires_at: u64,
    /// IM formats of a=accept-types, lower case ([MS-CONFIM] §3.1.3.5.1, p. 19).
    formats: Vec<String>,
    ms_sender: bool,
    user_agent: Option<String>,
}

/// SRV-SR-36: the URI a participant's endpoint stands for in rosters and in `Ms-Sender`. It
/// comes from the authenticated identity only: the server's GRUU of the authenticated user
/// (`<aor>;opaque=user:epid:<instance>;gruu`, the registrar's form) or else the user's address
/// itself, never the client's Contact (a routing target the client chooses).
fn endpoint_uri(who: &Requester<'_>) -> String {
    who.gruu
        .filter(|g| is_own_gruu(who.aor, g))
        .unwrap_or(who.aor)
        .to_string()
}

/// `g` is a GRUU of `aor` in the registrar's form with a 32-digit hex instance.
fn is_own_gruu(aor: &str, g: &str) -> bool {
    g.strip_prefix(aor)
        .and_then(|r| r.strip_prefix(";opaque=user:epid:"))
        .and_then(|r| r.strip_suffix(";gruu"))
        .is_some_and(|i| i.len() == 32 && i.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl ChatEp {
    fn accepts(&self, media: &str) -> bool {
        self.formats.iter().any(|f| f == media || f == "*")
    }
}

#[derive(Debug, Clone)]
struct Member {
    role: Role,
    /// Waiting in the lobby ([MS-CONFBAS] §3.4.4.2, p. 95): focus endpoints "on-hold", no
    /// chat, no commands, a roster with only the user itself.
    lobby: bool,
    focus: Vec<FocusEp>,
    chat: Vec<ChatEp>,
    av: Vec<av::AvEp>,
    subs: Vec<Sub>,
}

impl Member {
    fn is_empty(&self) -> bool {
        self.focus.is_empty() && self.chat.is_empty() && self.av.is_empty() && self.subs.is_empty()
    }
}

#[derive(Debug, Clone)]
struct Stored {
    ctype: String,
    body: Vec<u8>,
    sender_gruu: String,
    sender_epid: String,
    sender_aor: String,
    message_id: u32,
}

#[derive(Debug, Clone)]
struct Conference {
    organizer: String,
    /// ID in the conference URIs: 128 random bits from the server (SRV-SR-09).
    id: String,
    /// The organizer's conference-id (unique per organizer, [MS-CONFPRO] §2.2.1.2, p. 14).
    conference_id: String,
    created: u64,
    admission: Admission,
    autopromote: u32,
    locked: bool,
    subject: Option<String>,
    preset: Vec<(String, Role)>,
    version: u32,
    members: BTreeMap<String, Member>,
    empty_since: Option<u64>,
    chat_started: Option<u64>,
    history: Vec<Stored>,
    history_bytes: usize,
    next_message_id: u32,
    /// The provisioning of a scheduled or static meeting (`None`: ad-hoc). For a meeting,
    /// `created` is when the current run started.
    meeting: Option<Box<meetings::Schedule>>,
    /// Its `<msci:join-url>` element, or empty (no Join Manager configured).
    join: String,
    /// The organizer asked for the A/V MCU (it runs if the node has one, `Config::av`).
    av: bool,
    /// The organizer asked for the application sharing MCU (it runs with the A/V MCU).
    share: bool,
    /// The audio filter rules of the A/V MCU (mediaFiltersRules).
    av_rules: av::Rules,
    /// SRV-SR-35: explicit role decisions of presenters (or a user about itself), kept for
    /// the conference's whole life: they win over the initial policy (organizer, preset
    /// presenters, autopromote) on every further endpoint and every re-join, and only another
    /// authorized decision changes them. At most [`MAX_ROLE_DECISIONS`].
    decided: BTreeMap<String, Role>,
}

/// Explicit role decisions one conference keeps, at most (beyond, a decision about a further
/// user is refused rather than one forgotten).
const MAX_ROLE_DECISIONS: usize = 4096;

impl Conference {
    fn focus_uri(&self) -> String {
        conf_uri(&self.organizer, "focus", &self.id)
    }
    fn chat_uri(&self) -> String {
        conf_uri(&self.organizer, "chat", &self.id)
    }
    fn av_uri(&self) -> String {
        conf_uri(&self.organizer, AV, &self.id)
    }
    fn as_uri(&self) -> String {
        conf_uri(&self.organizer, av::APPSHARING, &self.id)
    }

    /// `<msci:join-url>` when a Join Manager is configured and the link would parse back.
    fn join_xml(organizer: &str, id: &str, base: Option<&str>) -> String {
        base.and_then(|b| join_url(b, organizer, id))
            .map(|u| format!("<msci:join-url>{}</msci:join-url>", escape(&u)))
            .unwrap_or_default()
    }

    /// Users admitted and users in the lobby.
    fn counts(&self) -> (usize, usize) {
        let waiting = self.members.values().filter(|m| m.lobby).count();
        (self.members.len().saturating_sub(waiting), waiting)
    }

    /// The role a joining user gets: the organizer and preset presenters are presenters;
    /// automatic promotion follows `autopromote` ([MS-CONFPRO] §2.2.1.2, p. 15: every user
    /// here is an authenticated user of the organization); never more than asked for.
    fn role_for(&self, aor: &str, asked: Role) -> Role {
        // SRV-SR-35: an explicit decision wins over the initial policy.
        if let Some(r) = self.decided.get(aor) {
            return (*r).min(asked);
        }
        let allowed = if aor == self.organizer
            || self
                .preset
                .iter()
                .any(|(a, r)| a == aor && *r == Role::Presenter)
            || self.autopromote & (c3p::PROMOTE_COMPANY | c3p::PROMOTE_EVERYONE) != 0
        {
            Role::Presenter
        } else {
            Role::Attendee
        };
        allowed.min(asked)
    }

    /// May `aor` join at all ([MS-CONFPRO] §2.2.1.2, p. 15; §2.2.1.4, p. 19: closedAuthenticated
    /// admits only the preset users). A locked conference sends new users to the lobby
    /// ([MS-CONFBAS] §2.2.2.3 server-mode, p. 28).
    fn admits(&self, aor: &str) -> bool {
        if aor == self.organizer || self.members.contains_key(aor) {
            return true;
        }
        match self.admission {
            Admission::OpenAuthenticated => true,
            Admission::ClosedAuthenticated => self.preset.iter().any(|(a, _)| a == aor),
        }
    }
}

struct Delivery {
    key: Key,
    sender_aor: String,
    sender_epid: String,
    message_id: u32,
    outstanding: usize,
    failures: Vec<(String, u16)>,
    deadline: u64,
}

pub struct Conferencing {
    cfg: Config,
    conferences: HashMap<Key, Conference>,
    deliveries: HashMap<u64, Delivery>,
    next_delivery: u64,
    /// Our MESSAGE branches → (delivery, recipient AOR, recipient epid, the request's
    /// transaction key: SRV-SR-46).
    pending: HashMap<String, (u64, String, String, TxKey)>,
    /// Meetings deleted lately (organizer, lower-case Conference-Id) → when: a load from the
    /// store must not bring one back before its deletion was written (`meetings`).
    deleted: HashMap<(String, String), u64>,
    pchat: pchat::State,
    av_media: Box<dyn AvMedia>,
    next_leg: u64,
    /// A/V offers waiting for a media node's answer, by leg.
    av_pending: HashMap<u64, av::PendingAv>,
    /// End-to-end meetings on (`e2ee`).
    e2ee: bool,
    /// The MLS groups of end-to-end meetings (`e2ee`).
    groups: HashMap<Key, e2ee::Group>,
}

fn key(organizer: &str, id: &str) -> Key {
    (organizer.to_ascii_lowercase(), id.to_ascii_lowercase())
}

fn random_hex(rng: &mut dyn Random) -> String {
    format!("{:08x}{:08x}", rng.next_u32(), rng.next_u32())
}

fn guid(rng: &mut dyn Random) -> String {
    let (a, b, c, d) = (
        rng.next_u32(),
        rng.next_u32(),
        rng.next_u32(),
        rng.next_u32(),
    );
    format!(
        "{{{a:08X}-{:04X}-{:04X}-{:04X}-{:04X}{d:08X}}}",
        b >> 16,
        b & 0xffff,
        c >> 16,
        c & 0xffff
    )
}

fn header_has_token(m: &Message, name: &'static str, token: &str) -> bool {
    m.header_values(name)
        .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
}

fn reply(req: &Message, code: u16, reason: &str, tag: Option<&str>) -> Message {
    let mut m = response(req, code, reason, tag);
    m.push_header("Server", "RTC/4.0");
    m
}

/// The Contact URI of a request (the remote target of the dialog it creates).
fn contact_of(m: &Message) -> Option<String> {
    let na = m.name_addrs("Contact").ok()?.into_iter().next()?;
    c3p::checked_uri(&na.uri)
}

/// IM formats of an IM SDP ([MS-CONFIM] §2.2.5, p. 14): `m=message` required, a=accept-types
/// optional (text/plain without it); `*` from a client is not allowed (§3.1.1.1, p. 16).
fn im_formats(body: &[u8]) -> Option<Vec<String>> {
    let text = std::str::from_utf8(body).ok()?;
    if text.len() > 4096 || !text.lines().any(|l| l.trim().starts_with("m=message ")) {
        return None;
    }
    let formats: Vec<String> = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("a=accept-types:"))
        .map(|v| {
            v.split_whitespace()
                .take(16)
                .map(|t| t.to_ascii_lowercase())
                .filter(|t| t != "*" && t.len() <= 64 && t.contains('/'))
                .collect()
        })
        .unwrap_or_else(|| vec!["text/plain".to_string()]);
    (!formats.is_empty()).then_some(formats)
}

/// Our IM SDP: all offered types ([MS-CONFIM] §2.2.5, p. 14; example §4.1.1 step 12, p. 37).
fn im_answer() -> String {
    "v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=session\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\nm=message 5060 sip null\r\na=accept-types:*\r\n".to_string()
}

impl Conferencing {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            conferences: HashMap::new(),
            deliveries: HashMap::new(),
            next_delivery: 1,
            pending: HashMap::new(),
            deleted: HashMap::new(),
            pchat: pchat::State::default(),
            av_media: Box::new(NoAv),
            next_leg: 1,
            av_pending: HashMap::new(),
            e2ee: false,
            groups: HashMap::new(),
        }
    }

    /// The media side of the A/V MCU (with `Config::av`).
    pub fn set_av_media(&mut self, m: Box<dyn AvMedia>) {
        self.av_media = m;
    }

    /// Runs the A/V MCU with `media`, at most `max_legs` legs.
    pub fn enable_av(&mut self, media: Box<dyn AvMedia>, max_legs: usize) {
        self.cfg.av = true;
        self.cfg.max_av_legs = max_legs;
        self.av_media = media;
    }

    /// The A/V MCU's media and limit, if it runs (to carry it into a new `Conferencing`).
    pub fn take_av(&mut self) -> Option<(Box<dyn AvMedia>, usize)> {
        if !self.cfg.av {
            return None;
        }
        self.cfg.av = false;
        Some((
            std::mem::replace(&mut self.av_media, Box::new(NoAv)),
            self.cfg.max_av_legs,
        ))
    }

    /// The MCU types this node offers ([MS-CONFPRO] §2.2.3.5, getAvailableMcuTypes).
    pub fn mcu_types(&self) -> Vec<&'static str> {
        let mut t = MCU_TYPES.to_vec();
        // The application sharing MCU runs with the A/V MCU, on its media (video-based screen
        // sharing; [MS-CONFAS]).
        if self.cfg.av {
            t.push(AV);
            t.push(av::APPSHARING);
        }
        t
    }

    pub fn len(&self) -> usize {
        self.conferences.len()
    }

    pub fn is_empty(&self) -> bool {
        self.conferences.is_empty()
    }

    /// Participants (users) over all conferences, for metrics.
    pub fn participants(&self) -> usize {
        self.conferences.values().map(|c| c.members.len()).sum()
    }

    pub fn target(&self, uri: &str) -> Option<Target> {
        target(uri, &self.cfg.domains)
    }

    /// A request to the conference URI `t` from the authenticated `who`.
    pub fn on_request(
        &mut self,
        t: &Target,
        msg: &Message,
        who: &Requester<'_>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let method = msg.method().unwrap_or("").to_ascii_uppercase();
        // An ACK is never answered (RFC 3261 §17.2.1); ours are for 2xx without state.
        if method == "ACK" {
            return Vec::new();
        }
        match t.kind {
            Kind::FocusFactory if method == "SERVICE" => self.factory(t, msg, who, now, rng),
            Kind::FocusFactory => vec![Out::Reply(allow(msg, "SERVICE"))],
            Kind::Other => vec![Out::Reply(reply(msg, 404, "Not Found", None))],
            Kind::ChatPool | Kind::ChatServer => {
                let mut out = self.pchat_request(t, &method, msg, who, now, rng);
                out.extend(self.pchat_flush(now, rng));
                out
            }
            Kind::Focus | Kind::Chat | Kind::AudioVideo | Kind::AppSharing => {
                let k = key(&t.organizer, &t.id);
                let Some(c) = self.conferences.get(&k) else {
                    return vec![Out::Reply(reply(msg, 404, "Not Found", None))];
                };
                match t.kind {
                    Kind::Focus => self.focus(&k, &method, msg, who, now, rng),
                    Kind::Chat => self.chat(&k, &method, msg, who, now, rng),
                    Kind::AppSharing if self.cfg.av && c.share => {
                        self.avmcu(&k, &method, msg, who, now, rng, true)
                    }
                    Kind::AudioVideo if self.cfg.av && c.av => {
                        self.avmcu(&k, &method, msg, who, now, rng, false)
                    }
                    _ => vec![Out::Reply(reply(msg, 404, "Not Found", None))],
                }
            }
        }
    }

    // ----- focus factory ----------------------------------------------------------------

    fn factory(
        &mut self,
        t: &Target,
        msg: &Message,
        who: &Requester<'_>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        // Only the organizer himself (delegation, PV-02, is not supported).
        if who.aor != t.organizer {
            return vec![
                Out::Audit(Audit::Refused {
                    aor: who.aor.to_string(),
                    conference: focus_factory_uri(&t.organizer),
                    why: "conference for another organizer",
                }),
                Out::Reply(reply(msg, 403, "Forbidden", None)),
            ];
        }
        if msg.body.len() > c3p::MAX_BODY {
            return vec![Out::Reply(reply(
                msg,
                413,
                "Request Entity Too Large",
                None,
            ))];
        }
        let Ok(req) = c3p::parse_request(&msg.body) else {
            return vec![Out::Reply(reply(msg, 400, "Bad Request", None))];
        };
        if c3p::aor_of(&req.from).as_deref() != Some(who.aor) {
            return vec![Out::Reply(reply(msg, 403, "Forbidden", None))];
        }
        let tag = random_hex(rng);
        // A meeting: addConference with an expiry time or static="true", and every other
        // command of the focus factory ([MS-CONFPRO] §2.2.2, pp. 19–22).
        let scheduled = req.command.name != "addConference"
            || req.command.child("conference-info").is_some_and(|ci| {
                ci.attr("static").is_some_and(|v| v.trim() == "true")
                    || ci
                        .child("conference-description")
                        .and_then(|d| d.child("expiry-time"))
                        .is_some()
            });
        if scheduled {
            let a = self.schedule(&t.organizer, &req.command, now, rng);
            let body = c3p::response_attrs(&req, a.success, a.reason, &a.attrs, &a.inner);
            let mut out = a.out;
            out.push(Out::Reply(c3p_reply(msg, &tag, body)));
            return out;
        }
        let types = self.mcu_types();
        let new = match c3p::new_conference(&req.command, &types) {
            Ok(n) => n,
            Err(r) => {
                // A C3P failure in a 200 OK: the client reads the reason only there and
                // retries mcuTypeNotAvailable with fewer MCU types (inference, PV-12).
                let body = c3p::response(&req, false, Some(r.as_str()), "");
                return vec![Out::Reply(c3p_reply(msg, &tag, body))];
            }
        };
        let fail = |reason: &str| {
            let body = c3p::response(&req, false, Some(reason), "");
            vec![Out::Reply(c3p_reply(msg, &tag, body))]
        };
        if self.conferences.values().any(|c| {
            c.organizer == t.organizer && c.conference_id.eq_ignore_ascii_case(&new.conference_id)
        }) {
            return fail("conferenceExistsAlready");
        }
        // SRV-SR-09: the URI carries 128 random bits of the server, whatever conference-id the
        // client chose (the URI's ID and the conference-id differ in [MS-CONFPRO] §4.1, p. 41:
        // TPDD8VYG and SDFBSD12).
        let uri_id = format!(
            "{:08X}{:08X}{:08X}{:08X}",
            rng.next_u32(),
            rng.next_u32(),
            rng.next_u32(),
            rng.next_u32()
        );
        let k = key(&t.organizer, &uri_id);
        // Never replace a running conference (a collision of 128 random bits, or a broken RNG).
        if self.conferences.contains_key(&k) {
            return fail("otherFailure");
        }
        let mine = self
            .conferences
            .values()
            .filter(|c| c.organizer == t.organizer && c.meeting.is_none())
            .count();
        let ad_hoc = self
            .conferences
            .values()
            .filter(|c| c.meeting.is_none())
            .count();
        if mine >= self.cfg.max_per_organizer || ad_hoc >= self.cfg.max_conferences {
            return fail("maxConferencesExceeded");
        }
        let conf = Conference {
            organizer: t.organizer.clone(),
            id: uri_id.clone(),
            conference_id: new.conference_id,
            created: now,
            admission: new.admission,
            autopromote: new.autopromote,
            locked: new.locked,
            subject: new.subject,
            preset: new.users,
            version: 1,
            members: BTreeMap::new(),
            empty_since: Some(now),
            chat_started: None,
            history: Vec::new(),
            history_bytes: 0,
            next_message_id: 1,
            meeting: None,
            join: Conference::join_xml(&t.organizer, &uri_id, self.cfg.join_url_base.as_deref()),
            av: self.cfg.av && new.mcus.iter().any(|m| m == AV),
            share: self.cfg.av && new.mcus.iter().any(|m| m == av::APPSHARING),
            av_rules: av::Rules::default(),
            decided: BTreeMap::new(),
        };
        let focus = conf.focus_uri();
        self.conferences.insert(k, conf);
        let inner = format!(
            "<conference-info xmlns=\"{}\" entity=\"{}\" state=\"partial\" version=\"1\"/>",
            c3p::NS_CI,
            escape(&focus)
        );
        let body = c3p::response(&req, true, None, &inner);
        vec![
            Out::Audit(Audit::Created {
                organizer: t.organizer.clone(),
                conference: uri_id,
            }),
            Out::Reply(c3p_reply(msg, &tag, body)),
        ]
    }

    // ----- focus ------------------------------------------------------------------------

    fn focus(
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
            ("INVITE", false) => self.join_focus(k, msg, who, now, rng),
            ("SUBSCRIBE", _) => self.subscribe(k, msg, who, now, rng),
            ("INVITE" | "UPDATE", true) => self.refresh(k, msg, who, now, false),
            ("INFO", true) => self.command(k, msg, who, now, rng),
            ("BYE", true) => self.bye_focus(k, msg, who, now, rng),
            ("CANCEL", _) => vec![Out::Reply(reply(
                msg,
                481,
                "Call/Transaction Does Not Exist",
                None,
            ))],
            (_, true) => vec![Out::Reply(reply(
                msg,
                481,
                "Call/Transaction Does Not Exist",
                None,
            ))],
            _ => vec![Out::Reply(allow(
                msg,
                "INVITE, ACK, BYE, CANCEL, UPDATE, INFO, SUBSCRIBE",
            ))],
        }
    }

    /// INVITE with addUser ([MS-CONFBAS] §3.2.5, pp. 88–89; example [MS-CONFIM] §4.1.1 steps
    /// 1–6, pp. 29–33).
    fn join_focus(
        &mut self,
        k: &Key,
        msg: &Message,
        who: &Requester<'_>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        if msg.body.len() > c3p::MAX_BODY {
            return vec![Out::Reply(reply(
                msg,
                413,
                "Request Entity Too Large",
                None,
            ))];
        }
        let parsed = c3p::parse_request(&msg.body)
            .ok()
            .and_then(|r| c3p::join(&r.command).map(|j| (r, j)));
        let (Some((req, join)), Some(contact)) = (parsed, contact_of(msg)) else {
            return vec![Out::Reply(reply(msg, 400, "Bad Request", None))];
        };
        let (Some(call_id), Some(remote_tag), Some(from)) = (
            msg.call_id().ok().flatten().map(str::to_string),
            msg.from()
                .ok()
                .flatten()
                .and_then(|f| f.param("tag").map(str::to_string)),
            msg.from().ok().flatten().map(|f| f.uri),
        ) else {
            return vec![Out::Reply(reply(msg, 400, "Bad Request", None))];
        };
        let Some(conf) = self.conferences.get_mut(k) else {
            return vec![Out::Reply(reply(msg, 404, "Not Found", None))];
        };
        // CB-11: the user element names the sender itself.
        if join.user != who.aor || !conf.admits(who.aor) {
            return vec![
                Out::Audit(Audit::Refused {
                    aor: who.aor.to_string(),
                    conference: conf.id.clone(),
                    why: "not admitted",
                }),
                Out::Reply(reply(msg, 403, "Forbidden", None)),
            ];
        }
        let known = conf.members.get(who.aor).map(|m| m.lobby);
        let lobby = known.unwrap_or(conf.locked && who.aor != conf.organizer);
        // A client that cannot wait in the lobby would leave at once ([MS-CONFBAS] §3.4.4.1,
        // p. 95); it is refused instead (inference).
        if lobby && !join.lobby_capable {
            return vec![
                Out::Audit(Audit::Refused {
                    aor: who.aor.to_string(),
                    conference: conf.id.clone(),
                    why: "locked",
                }),
                Out::Reply(reply(msg, 403, "Forbidden", None)),
            ];
        }
        let (admitted, waiting) = conf.counts();
        if known.is_none()
            && ((!lobby && admitted >= self.cfg.max_users)
                || (lobby && waiting >= self.cfg.max_users))
        {
            return vec![Out::Reply(reply(msg, 603, "Decline", None))];
        }
        let role = conf.role_for(who.aor, join.role);
        let decided = conf.decided.get(who.aor).copied();
        let starts = conf.meeting.is_some() && !conf.is_active();
        let member = conf.members.entry(who.aor.to_string()).or_insert(Member {
            role,
            lobby,
            focus: Vec::new(),
            chat: Vec::new(),
            av: Vec::new(),
            subs: Vec::new(),
        });
        // Re-joining from the same endpoint replaces the old dialog.
        member.focus.retain(|f| f.epid != who.epid);
        if member.focus.len() >= self.cfg.max_endpoints {
            if member.is_empty() {
                conf.members.remove(who.aor);
            }
            return vec![Out::Reply(reply(msg, 486, "Busy Here", None))];
        }
        // A further endpoint takes the user's role; without an explicit decision a higher one
        // the policy allows and the endpoint asks for raises it (SRV-SR-35).
        member.role = decided.unwrap_or(member.role.max(role));
        let tag = random_hex(rng);
        member.focus.push(FocusEp {
            entity: join.endpoint.clone(),
            epid: who.epid.to_string(),
            gruu: endpoint_uri(who),
            dlg: Dlg {
                call_id,
                remote_tag,
                local_tag: tag.clone(),
                target: contact,
                remote: from,
                cseq: 0,
            },
            expires_at: now + FOCUS_SESSION + GRACE,
        });
        let granted = member.role;
        conf.empty_since = None;
        let focus = conf.focus_uri();
        let inner = format!(
            "<conferenceKeys confEntity=\"{}\"/><ci:user entity=\"{}\"><ci:roles><ci:entry>{}</ci:entry></ci:roles></ci:user>",
            escape(&focus),
            escape(who.aor),
            granted.as_str()
        );
        let body = c3p::response(&req, true, None, &inner);
        let mut ok = reply(msg, 200, "Invite dialog created", Some(&tag));
        ok.push_header("Contact", &format!("<{focus}>;isfocus"));
        ok.push_header("Allow", "INVITE, BYE, ACK, CANCEL, INFO, UPDATE");
        ok.push_header("Session-Expires", &format!("{FOCUS_SESSION};refresher=uac"));
        ok.push_header("Require", "timer");
        ok.push_header("Supported", "timer");
        ok.push_header("Content-Type", c3p::CONTENT_TYPE);
        ok.body = body.into_bytes();
        let mut out = vec![Out::Reply(ok)];
        // The first join of an inactive meeting starts its run (last-activate).
        if starts {
            out.extend(self.activate(k, now));
        }
        out.extend(self.user_changed(k, who.aor, rng));
        out
    }

    /// UPDATE or re-INVITE: the session refresh (RFC 4028 §9; [MS-CONFBAS] §2.2.1.3, p. 23).
    fn refresh(
        &mut self,
        k: &Key,
        msg: &Message,
        who: &Requester<'_>,
        now: u64,
        chat: bool,
    ) -> Vec<Out> {
        let interval = if chat { CHAT_SESSION } else { FOCUS_SESSION };
        let found = self
            .conferences
            .get_mut(k)
            .and_then(|c| c.members.get_mut(who.aor))
            .and_then(|m| {
                if chat {
                    m.chat
                        .iter_mut()
                        .find(|e| e.dlg.matches(msg))
                        .map(|e| &mut e.expires_at)
                } else {
                    m.focus
                        .iter_mut()
                        .find(|e| e.dlg.matches(msg))
                        .map(|e| &mut e.expires_at)
                }
            });
        let Some(expires_at) = found else {
            return vec![Out::Reply(reply(
                msg,
                481,
                "Call/Transaction Does Not Exist",
                None,
            ))];
        };
        *expires_at = now + interval + GRACE;
        let mut ok = reply(msg, 200, "OK", None);
        ok.push_header("Session-Expires", &format!("{interval};refresher=uac"));
        ok.push_header("Require", "timer");
        ok.push_header("Supported", "timer");
        if chat
            && msg
                .method()
                .is_some_and(|m| m.eq_ignore_ascii_case("INVITE"))
        {
            ok.push_header("Content-Type", "application/sdp");
            ok.body = im_answer().into_bytes();
        }
        vec![Out::Reply(ok)]
    }

    /// A C3P command in the focus dialog ([MS-CONFBAS] §3.5, pp. 98–103): only from a dialog
    /// that is not in the lobby (§3.5.4.2.1, p. 100); the final answer in the 200 OK
    /// (§3.5.5.1.2, p. 102). Authorization (§3.5.4.2.2, p. 101): conference-level commands
    /// (lock, end, lobby) only for presenters, user-level commands (roles, eject) for
    /// presenters or the user itself. Beyond the specification (SRV-SR-09, inference): nobody
    /// promotes himself, and only the organizer demotes or ejects the organizer.
    fn command(
        &mut self,
        k: &Key,
        msg: &Message,
        who: &Requester<'_>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let sender = self
            .conferences
            .get(k)
            .and_then(|c| c.members.get(who.aor))
            .filter(|m| m.focus.iter().any(|f| f.dlg.matches(msg)))
            .map(|m| (m.role, m.lobby));
        let Some((role, in_lobby)) = sender else {
            return vec![Out::Reply(reply(
                msg,
                481,
                "Call/Transaction Does Not Exist",
                None,
            ))];
        };
        if in_lobby {
            return vec![Out::Reply(reply(msg, 403, "Forbidden", None))];
        }
        if e2ee::is_ds(msg) {
            return self.ds_info(k, msg, who, now, rng);
        }
        if msg.body.len() > c3p::MAX_BODY {
            return vec![Out::Reply(reply(
                msg,
                413,
                "Request Entity Too Large",
                None,
            ))];
        }
        let Ok(req) = c3p::parse_request(&msg.body) else {
            return vec![Out::Reply(reply(msg, 400, "Bad Request", None))];
        };
        let Some((focus, organizer, id)) = self
            .conferences
            .get(k)
            .map(|c| (c.focus_uri(), c.organizer.clone(), c.id.clone()))
        else {
            return vec![Out::Reply(reply(msg, 404, "Not Found", None))];
        };
        let answer = |success: bool, reason: Option<&str>, inner: &str| {
            let mut ok = reply(msg, 200, "OK", None);
            ok.push_header("Content-Type", c3p::CONTENT_TYPE);
            ok.body = c3p::response(&req, success, reason, inner).into_bytes();
            Out::Reply(ok)
        };
        let control = match c3p::control(&req.command, &focus) {
            Ok(c) => c,
            Err(e) => {
                let reason = match e {
                    c3p::ControlError::NotSupported => "notSupported",
                    c3p::ControlError::Malformed => "requestMalformed",
                    c3p::ControlError::OtherConference => "conferenceDoesntExist",
                    c3p::ControlError::Anonymous => "otherFailure",
                };
                return vec![answer(false, Some(reason), "")];
            }
        };
        let audit = |action: &'static str, user: Option<String>| {
            Out::Audit(Audit::Control {
                organizer: organizer.clone(),
                conference: id.clone(),
                by: who.aor.to_string(),
                action,
                user,
            })
        };
        let unauthorized = || {
            vec![
                Out::Audit(Audit::Refused {
                    aor: who.aor.to_string(),
                    conference: id.clone(),
                    why: "control command not allowed",
                }),
                answer(false, Some("unauthorized"), ""),
            ]
        };
        let presenter = role == Role::Presenter;
        let keys = format!("<conferenceKeys confEntity=\"{}\"/>", escape(&focus));
        match control {
            c3p::Control::Lock { locked, options } => {
                if !presenter {
                    return unauthorized();
                }
                let allowed = c3p::PROMOTE_COMPANY | c3p::PROMOTE_EVERYONE;
                // No phone network here: lobby bypass for phone callers is not allowed.
                if options.is_some_and(|o| o.autopromote & !allowed != 0 || o.pstn_lobby_bypass) {
                    return vec![answer(false, Some("otherFailure"), "")];
                }
                let Some(c) = self.conferences.get_mut(k) else {
                    return vec![answer(false, Some("conferenceDoesntExist"), "")];
                };
                c.locked = locked;
                let mut inner = format!(
                    "<conference-info entity=\"{}\"/><locked>{locked}</locked>",
                    escape(&focus)
                );
                if let Some(o) = options {
                    c.admission = o.admission;
                    c.autopromote = o.autopromote;
                    inner.push_str(&format!(
                        "<separator xmlns=\"urn:ietf:params:xml:ns:conference-info-separator\"/><msci:admission-policy>{}</msci:admission-policy><msci:autopromote>{}</msci:autopromote><msci:pstn-lobby-bypass>false</msci:pstn-lobby-bypass>",
                        o.admission.as_str(),
                        o.autopromote
                    ));
                }
                let action = match (locked, options.is_some()) {
                    (true, false) => "locked",
                    (false, false) => "unlocked",
                    (true, true) => "locked with options",
                    (false, true) => "unlocked with options",
                };
                let mut out = vec![answer(true, None, &inner), audit(action, None)];
                out.extend(self.full_to(k, None, rng));
                out
            }
            c3p::Control::Roles { user, role: new } => {
                let own = user == who.aor;
                // Attendees change only themselves and never upwards; only the organizer
                // demotes the organizer, who may always make itself presenter again (else a
                // demotion of its own would lock it out for the conference's life, SRV-SR-35).
                let organizer_self = own && user == organizer;
                if !organizer_self
                    && ((!presenter && (!own || new == Role::Presenter))
                        || (!own && user == organizer && new != Role::Presenter))
                {
                    return unauthorized();
                }
                let Some(c) = self.conferences.get_mut(k) else {
                    return vec![answer(false, Some("conferenceDoesntExist"), "")];
                };
                if c.decided.len() >= MAX_ROLE_DECISIONS && !c.decided.contains_key(&user) {
                    return vec![answer(false, Some("otherFailure"), "")];
                }
                let Some(m) = c.members.get_mut(&user).filter(|m| !m.lobby) else {
                    return vec![answer(false, Some("userDoesntExist"), "")];
                };
                m.role = new;
                // [MS-CONFAS] §3.3.5.7.2 (p. 26): attendees do not share; a sharer made
                // attendee stops sharing.
                let sharing: Vec<u64> = if new == Role::Attendee {
                    m.av.iter()
                        .filter(|e| e.share == Some(av::Share::Sharer))
                        .map(|e| e.leg)
                        .collect()
                } else {
                    Vec::new()
                };
                // SRV-SR-35: kept for every further endpoint and re-join.
                c.decided.insert(user.clone(), new);
                let inner = format!(
                    "{keys}<user entity=\"{}\"><roles><entry>{}</entry></roles></user>",
                    escape(&user),
                    new.as_str()
                );
                let action = match new {
                    Role::Presenter => "made presenter",
                    Role::Attendee => "made attendee",
                };
                let mut out = vec![
                    answer(true, None, &inner),
                    audit(action, Some(user.clone())),
                ];
                for leg in sharing {
                    out.extend(self.av_stop_sharing(leg, rng));
                }
                out.extend(self.user_changed(k, &user, rng));
                out
            }
            c3p::Control::DeleteUser { user } => {
                let own = user == who.aor;
                if !own && (!presenter || user == organizer) {
                    return unauthorized();
                }
                let lobby = match self.conferences.get(k).and_then(|c| c.members.get(&user)) {
                    Some(m) => m.lobby,
                    None => return vec![answer(false, Some("userDoesntExist"), "")],
                };
                let inner = format!("{keys}<user entity=\"{}\"/>", escape(&user));
                let mut out = vec![
                    answer(true, None, &inner),
                    audit("removed", Some(user.clone())),
                ];
                out.extend(self.eject(k, &user, lobby, now, rng));
                out
            }
            c3p::Control::DeleteConference => {
                if !presenter {
                    return unauthorized();
                }
                // §3.9, p. 107: everyone is ejected, the conference itself stays (it can be
                // joined again until it ends for being idle).
                let users: Vec<String> = self
                    .conferences
                    .get(k)
                    .map(|c| c.members.keys().cloned().collect())
                    .unwrap_or_default();
                let inner = format!("<conference-info entity=\"{}\"/>", escape(&focus));
                let mut out = vec![answer(true, None, &inner), audit("ended", None)];
                for u in users {
                    out.extend(self.end_for(k, &u, now, rng));
                }
                if let Some(c) = self.conferences.get_mut(k) {
                    c.history.clear();
                    c.history_bytes = 0;
                    c.chat_started = None;
                }
                out
            }
            c3p::Control::EndpointMedia {
                mcu,
                user,
                endpoint,
                media_id,
                block,
            } => {
                let inner = format!(
                    "<mediaKeys confEntity=\"{}\" userEntity=\"{}\" endpointEntity=\"{}\" mediaId=\"{}\"/>",
                    escape(&focus),
                    escape(&user),
                    escape(&endpoint),
                    escape(&media_id)
                );
                self.endpoint_media(
                    k,
                    who.aor,
                    role,
                    av::EndpointMedia {
                        mcu: &mcu,
                        user: &user,
                        endpoint: &endpoint,
                        media_id: &media_id,
                        block,
                    },
                    &|ok: bool, reason: Option<&str>| {
                        answer(ok, reason, if ok { &inner } else { "" })
                    },
                    rng,
                )
            }
            c3p::Control::MediaRules { mcu, rules } => {
                // §3.2.5.6, p. 42: presenters only.
                if !presenter {
                    return unauthorized();
                }
                self.media_rules(
                    k,
                    who.aor,
                    &mcu,
                    &rules,
                    &|ok, reason| answer(ok, reason, ""),
                    rng,
                )
            }
            c3p::Control::Lobby { users, grant } => {
                if !presenter {
                    return unauthorized();
                }
                let max = self.cfg.max_users;
                let mut statuses = String::new();
                let mut admitted = Vec::new();
                let mut denied = Vec::new();
                if let Some(c) = self.conferences.get_mut(k) {
                    for u in &users {
                        let (count, _) = c.counts();
                        let reason = match c.members.get_mut(u) {
                            None => "userDoesntExist",
                            Some(m) if !m.lobby => "alreadyGranted",
                            Some(_) if grant && count >= max => "conferenceFull",
                            Some(m) if grant => {
                                m.lobby = false;
                                admitted.push(u.clone());
                                "success"
                            }
                            Some(_) => {
                                denied.push(u.clone());
                                "success"
                            }
                        };
                        statuses.push_str(&format!(
                            "<status reason=\"{reason}\"><userEntity>{}</userEntity></status>",
                            escape(u)
                        ));
                    }
                }
                let inner = format!("{keys}{statuses}");
                let mut out = vec![answer(true, None, &inner)];
                for u in admitted {
                    out.push(audit("admitted from the lobby", Some(u.clone())));
                    out.extend(self.full_to(k, Some(&u), rng));
                    out.extend(self.user_changed(k, &u, rng));
                }
                for u in denied {
                    out.push(audit("denied in the lobby", Some(u.clone())));
                    out.extend(self.eject(k, &u, true, now, rng));
                }
                out
            }
        }
    }

    /// deleteConference for one user: its subscriptions end and its dialogs get a BYE
    /// ([MS-CONFBAS] §3.2.4.2, p. 89: the focus that ends a conference ejects everybody).
    fn end_for(&mut self, k: &Key, aor: &str, now: u64, rng: &mut dyn Random) -> Vec<Out> {
        let Some(c) = self.conferences.get_mut(k) else {
            return Vec::new();
        };
        let Some(mut m) = c.members.remove(aor) else {
            return Vec::new();
        };
        if c.members.is_empty() {
            c.empty_since = Some(now);
        }
        let focus = c.focus_uri();
        let chat = c.chat_uri();
        let mut out = Vec::new();
        for s in &mut m.subs {
            out.push(notify(
                &self.cfg,
                &focus,
                aor,
                s,
                "terminated;reason=noresource",
                None,
                rng,
            ));
        }
        out.extend(self.av_release(aor, &mut m.av, None, rng));
        for e in &mut m.chat {
            out.push(bye_msg(&self.cfg, &chat, aor, &e.epid, &mut e.dlg, rng));
        }
        for f in &mut m.focus {
            out.push(bye_msg(&self.cfg, &focus, aor, &f.epid, &mut f.dlg, rng));
        }
        out
    }

    fn bye_focus(
        &mut self,
        k: &Key,
        msg: &Message,
        who: &Requester<'_>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let removed = self
            .conferences
            .get_mut(k)
            .and_then(|c| c.members.get_mut(who.aor))
            .map(|m| {
                let before = m.focus.len();
                m.focus.retain(|f| !f.dlg.matches(msg));
                before != m.focus.len()
            })
            .unwrap_or(false);
        if !removed {
            return vec![Out::Reply(reply(
                msg,
                481,
                "Call/Transaction Does Not Exist",
                None,
            ))];
        }
        let mut out = vec![Out::Reply(reply(msg, 200, "OK", None))];
        out.extend(self.after_change(k, who.aor, now, rng));
        out
    }

    /// SUBSCRIBE to the roster ([MS-CONFBAS] §3.4, pp. 92–97; example [MS-CONFIM] §4.1.1
    /// steps 8–9, pp. 33–36): only from an endpoint in the conference (CB-20); the first
    /// document in the 200 OK with `ms-piggyback-first-notify`, else in a NOTIFY.
    fn subscribe(
        &mut self,
        k: &Key,
        msg: &Message,
        who: &Requester<'_>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let event = msg.single("Event").ok().flatten().map(|e| {
            e.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        });
        if event.as_deref() != Some("conference") {
            let mut m = reply(msg, 489, "Bad Event", None);
            m.push_header("Allow-Events", "conference");
            return vec![Out::Reply(m)];
        }
        let expires = msg
            .expires()
            .ok()
            .flatten()
            .and_then(|e| e.trim().parse::<u64>().ok())
            .unwrap_or(SUB_DEFAULT);
        let in_dialog = msg
            .to()
            .ok()
            .flatten()
            .is_some_and(|t| t.param("tag").is_some());
        let Some(conf) = self.conferences.get_mut(k) else {
            return vec![Out::Reply(reply(msg, 404, "Not Found", None))];
        };
        let focus = conf.focus_uri();
        let doc = if conf.members.get(who.aor).is_some_and(|m| m.lobby) {
            lobby_roster(conf, who.aor)
        } else {
            full_roster(conf)
        };
        let Some(member) = conf.members.get_mut(who.aor) else {
            return vec![Out::Reply(reply(msg, 403, "Forbidden", None))];
        };
        if in_dialog {
            let Some(pos) = member.subs.iter().position(|s| s.dlg.matches(msg)) else {
                return vec![Out::Reply(reply(
                    msg,
                    481,
                    "Call/Transaction Does Not Exist",
                    None,
                ))];
            };
            if expires == 0 {
                let mut sub = member.subs.remove(pos);
                let mut ok = reply(msg, 200, "OK", None);
                ok.push_header("Expires", "0");
                let mut out = vec![Out::Reply(ok)];
                out.push(notify(
                    &self.cfg,
                    &focus,
                    who.aor,
                    &mut sub,
                    "terminated;reason=timeout",
                    None,
                    rng,
                ));
                return out;
            }
            let granted = expires.clamp(SUB_MIN, SUB_DEFAULT);
            if let Some(s) = member.subs.get_mut(pos) {
                s.expires_at = now + granted;
            }
            let mut ok = reply(msg, 200, "OK", None);
            ok.push_header("Expires", &granted.to_string());
            return vec![Out::Reply(ok)];
        }
        if !member.focus.iter().any(|f| f.epid == who.epid) {
            return vec![Out::Reply(reply(msg, 403, "Forbidden", None))];
        }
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
        if expires == 0 {
            let mut ok = reply(msg, 200, "OK", None);
            ok.push_header("Expires", "0");
            return vec![Out::Reply(ok)];
        }
        let granted = expires.clamp(SUB_MIN, SUB_DEFAULT);
        let tag = random_hex(rng);
        member.subs.retain(|s| s.epid != who.epid);
        let mut sub = Sub {
            epid: who.epid.to_string(),
            dlg: Dlg {
                call_id,
                remote_tag,
                local_tag: tag.clone(),
                target: contact,
                remote: from,
                cseq: 0,
            },
            expires_at: now + granted,
            benotify: header_has_token(msg, "Supported", "ms-benotify"),
        };
        let mut ok = reply(msg, 200, "OK", Some(&tag));
        ok.push_header("Contact", &format!("<{focus}>;isfocus"));
        ok.push_header("Expires", &granted.to_string());
        ok.push_header("Event", "conference");
        let mut out = Vec::new();
        if header_has_token(msg, "Supported", "ms-piggyback-first-notify") {
            ok.push_header("subscription-state", &format!("active;expires={granted}"));
            ok.push_header("ms-piggyback-cseq", "1");
            ok.push_header("Supported", "ms-benotify, ms-piggyback-first-notify");
            ok.push_header("Content-Type", ROSTER_TYPE);
            ok.body = doc.into_bytes();
            sub.dlg.cseq = 1;
            out.push(Out::Reply(ok));
        } else {
            out.push(Out::Reply(ok));
            let state = format!("active;expires={granted}");
            out.push(notify(
                &self.cfg,
                &focus,
                who.aor,
                &mut sub,
                &state,
                Some(doc),
                rng,
            ));
        }
        member.subs.push(sub);
        out
    }

    // ----- IM MCU -----------------------------------------------------------------------

    fn chat(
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
            ("INVITE", false) => self.join_chat(k, msg, who, now, rng),
            ("INVITE" | "UPDATE", true) => self.refresh(k, msg, who, now, true),
            ("MESSAGE", true) => self.message(k, msg, who, now, rng),
            ("INFO", true) => self.typing(k, msg, who, rng),
            ("BYE", true) => self.bye_chat(k, msg, who, now, rng),
            ("CANCEL", _) | (_, true) => vec![Out::Reply(reply(
                msg,
                481,
                "Call/Transaction Does Not Exist",
                None,
            ))],
            _ => vec![Out::Reply(allow(
                msg,
                "INVITE, ACK, BYE, CANCEL, UPDATE, INFO, MESSAGE",
            ))],
        }
    }

    /// INVITE to the IM MCU ([MS-CONFIM] §3.1.3.5, p. 19; example §4.1.1 steps 10–16,
    /// pp. 36–40): only a user in the conference (joined through the focus) may join.
    fn join_chat(
        &mut self,
        k: &Key,
        msg: &Message,
        who: &Requester<'_>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let Some(formats) = im_formats(&msg.body) else {
            return vec![Out::Reply(reply(msg, 488, "Not Acceptable Here", None))];
        };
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
        let max = self.cfg.max_endpoints;
        let Some(conf) = self.conferences.get_mut(k) else {
            return vec![Out::Reply(reply(msg, 404, "Not Found", None))];
        };
        let Some(member) = conf.members.get_mut(who.aor) else {
            return vec![
                Out::Audit(Audit::Refused {
                    aor: who.aor.to_string(),
                    conference: conf.id.clone(),
                    why: "chat without joining the focus",
                }),
                Out::Reply(reply(msg, 403, "Forbidden", None)),
            ];
        };
        if member.lobby {
            return vec![Out::Reply(reply(msg, 403, "Forbidden", None))];
        }
        member.chat.retain(|c| c.epid != who.epid);
        if member.chat.len() >= max {
            return vec![Out::Reply(reply(msg, 486, "Busy Here", None))];
        }
        let ms_sender = header_has_token(msg, "Supported", "ms-sender");
        let tag = random_hex(rng);
        let ep = ChatEp {
            entity: guid(rng),
            epid: who.epid.to_string(),
            gruu: endpoint_uri(who),
            dlg: Dlg {
                call_id,
                remote_tag,
                local_tag: tag.clone(),
                target: contact,
                remote: from,
                cseq: 0,
            },
            expires_at: now + CHAT_SESSION + GRACE,
            // §3.1.3.5.2 (p. 19): without Ms-Sender only text/plain.
            formats: if ms_sender {
                formats
            } else {
                vec!["text/plain".to_string()]
            },
            ms_sender,
            user_agent: msg
                .single("User-Agent")
                .ok()
                .flatten()
                .map(|u| c3p::printable(u.trim(), 128))
                .filter(|u| !u.is_empty()),
        };
        member.chat.push(ep.clone());
        let started = *conf.chat_started.get_or_insert(now);
        let chat = conf.chat_uri();
        let mut ok = reply(msg, 200, "OK", Some(&tag));
        ok.push_header("Contact", &format!("<{chat}>;isfocus"));
        ok.push_header("Allow", "INVITE, BYE, ACK, CANCEL, INFO, MESSAGE, UPDATE");
        ok.push_header("Session-Expires", &format!("{CHAT_SESSION};refresher=uac"));
        ok.push_header("Require", "timer");
        ok.push_header("Supported", "timer, ms-sender");
        ok.push_header("Content-Type", "application/sdp");
        ok.body = im_answer().into_bytes();
        let mut out = vec![Out::Reply(ok)];
        // §3.1.3.5.2 (p. 19): the history of the first 40 s goes to who joins in that time.
        if now <= started + HISTORY_WINDOW {
            let history: Vec<Stored> = conf
                .history
                .iter()
                .filter(|s| !(s.sender_aor == who.aor && s.sender_epid == who.epid))
                .cloned()
                .collect();
            for s in history {
                if let Some(o) = self.forward(k, &s, who.aor, &ep, None, rng) {
                    out.push(o);
                }
            }
        }
        out.extend(self.user_changed(k, who.aor, rng));
        out
    }

    /// The sender's chat endpoint for an in-dialog request, if the request matches it.
    fn chat_ep(&self, k: &Key, msg: &Message, who: &Requester<'_>) -> Option<ChatEp> {
        self.conferences
            .get(k)?
            .members
            .get(who.aor)?
            .chat
            .iter()
            .find(|e| e.dlg.matches(msg))
            .cloned()
    }

    /// MESSAGE to the IM MCU ([MS-CONFIM] §3.3.2.5.1, p. 24; example §4.2.1, pp. 52–57).
    fn message(
        &mut self,
        k: &Key,
        msg: &Message,
        who: &Requester<'_>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let Some(sender) = self.chat_ep(k, msg, who) else {
            return vec![Out::Reply(reply(
                msg,
                481,
                "Call/Transaction Does Not Exist",
                None,
            ))];
        };
        if msg.body.len() > self.cfg.max_message {
            return vec![Out::Reply(reply(
                msg,
                413,
                "Request Entity Too Large",
                None,
            ))];
        }
        let ctype = msg
            .single("Content-Type")
            .ok()
            .flatten()
            .map(|c| c3p::printable(c.trim(), 512))
            .unwrap_or_else(|| "text/plain".to_string());
        if self.deliveries.len() >= self.cfg.max_deliveries {
            return vec![Out::Reply(reply(msg, 503, "Service Unavailable", None))];
        }
        let Some(conf) = self.conferences.get_mut(k) else {
            return Vec::new();
        };
        let message_id = conf.next_message_id;
        conf.next_message_id = conf.next_message_id.wrapping_add(1).max(1);
        let stored = Stored {
            ctype,
            body: msg.body.clone(),
            sender_gruu: sender.gruu.clone(),
            sender_epid: sender.epid.clone(),
            sender_aor: who.aor.to_string(),
            message_id,
        };
        // §3.3.2.2 (p. 23): the history of the first 40 s, bounded.
        if conf.chat_started.is_some_and(|s| now <= s + HISTORY_WINDOW)
            && conf.history.len() < HISTORY_MESSAGES
            && conf.history_bytes + stored.body.len() <= HISTORY_BYTES
        {
            conf.history_bytes += stored.body.len();
            conf.history.push(stored.clone());
        }
        let recipients: Vec<(String, ChatEp)> = conf
            .members
            .iter()
            .flat_map(|(aor, m)| m.chat.iter().map(move |e| (aor.clone(), e.clone())))
            .filter(|(aor, e)| !(aor == who.aor && e.epid == sender.epid))
            .collect();
        if recipients.is_empty() {
            // §3.3.2.5.1: 200 when the sender is the only one.
            let mut ok = reply(msg, 200, "OK", None);
            ok.push_header("Message-Id", &message_id.to_string());
            return vec![Out::Reply(ok)];
        }
        let id = self.next_delivery;
        self.next_delivery = self.next_delivery.wrapping_add(1);
        let mut out = Vec::new();
        let mut delivery = Delivery {
            key: k.clone(),
            sender_aor: who.aor.to_string(),
            sender_epid: sender.epid.clone(),
            message_id,
            outstanding: 0,
            failures: Vec::new(),
            deadline: now + self.cfg.delivery_timeout,
        };
        for (aor, ep) in recipients {
            match self.forward(k, &stored, &aor, &ep, Some(id), rng) {
                Some(o) => {
                    delivery.outstanding += 1;
                    out.push(o);
                }
                None => delivery.failures.push((aor, 415)),
            }
        }
        let mut accepted = reply(msg, 202, "Accepted", None);
        accepted.push_header("Message-Id", &message_id.to_string());
        let mut all = vec![Out::Reply(accepted)];
        all.extend(out);
        if delivery.outstanding == 0 {
            all.extend(self.imdn(&delivery, rng));
        } else {
            self.deliveries.insert(id, delivery);
        }
        all
    }

    /// The MESSAGE `s` forwarded to one chat endpoint ([MS-CONFIM] §3.3.2.5.1, p. 24): with
    /// Ms-Sender and Message-Id; a part of a multipart/alternative it accepts if it does not
    /// take multipart; without Ms-Sender support only text/plain with the sender in front.
    /// None when the endpoint cannot take the message (415).
    fn forward(
        &mut self,
        k: &Key,
        s: &Stored,
        aor: &str,
        ep: &ChatEp,
        delivery: Option<u64>,
        rng: &mut dyn Random,
    ) -> Option<Out> {
        let media = mime::media_type(&s.ctype);
        let (ctype, mut body) = if media == "multipart/alternative" && !ep.accepts(&media) {
            mime::pick(&s.ctype, &s.body, |t| ep.accepts(t))?
        } else {
            (s.ctype.clone(), s.body.clone())
        };
        if !ep.ms_sender {
            if mime::media_type(&ctype) != "text/plain" {
                return None;
            }
            let mut b = format!("{}: ", s.sender_aor.trim_start_matches("sip:")).into_bytes();
            b.extend_from_slice(&body);
            body = b;
        }
        let conf = self.conferences.get_mut(k)?;
        let chat = conf.chat_uri();
        let member = conf.members.get_mut(aor)?;
        let target = member.chat.iter_mut().find(|e| e.epid == ep.epid)?;
        target.dlg.cseq = target.dlg.cseq.saturating_add(1);
        let branch = format!("{BRANCH}{}", random_hex(rng));
        let mut m = in_dialog_request(&self.cfg, "MESSAGE", &chat, &target.dlg, &branch);
        m.push_header("Content-Type", &ctype);
        if ep.ms_sender {
            m.push_header("Ms-Sender", &format!("<{}>", s.sender_gruu));
        }
        m.push_header("Message-Id", &s.message_id.to_string());
        m.body = body;
        if let (Some(d), Some(tx)) = (delivery, TxKey::of(&m)) {
            self.pending
                .insert(branch, (d, aor.to_string(), ep.epid.clone(), tx));
        }
        Some(Out::Send {
            aor: aor.to_string(),
            epid: ep.epid.clone(),
            msg: m,
        })
    }

    /// The IMDN to the sender once every forward is answered ([MS-CONFIM] §3.3.2.5.2,
    /// pp. 24–25; example §4.2.1 step 7, p. 57): failures as recipient entries.
    fn imdn(&mut self, d: &Delivery, rng: &mut dyn Random) -> Vec<Out> {
        let Some(conf) = self.conferences.get_mut(&d.key) else {
            return Vec::new();
        };
        let chat = conf.chat_uri();
        let Some(ep) = conf
            .members
            .get_mut(&d.sender_aor)
            .and_then(|m| m.chat.iter_mut().find(|e| e.epid == d.sender_epid))
        else {
            return Vec::new();
        };
        let mut body = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><imdn xmlns=\"{NS_IMDN}\"><message-id>{}</message-id>",
            d.message_id
        );
        for (uri, status) in &d.failures {
            body.push_str(&format!(
                "<recipient uri=\"{}\"><status>{status}</status></recipient>",
                escape(uri)
            ));
        }
        body.push_str("</imdn>");
        ep.dlg.cseq = ep.dlg.cseq.saturating_add(1);
        let branch = format!("{BRANCH}{}", random_hex(rng));
        let mut m = in_dialog_request(&self.cfg, "BENOTIFY", &chat, &ep.dlg, &branch);
        m.push_header("Content-Type", IMDN_TYPE);
        m.body = body.into_bytes();
        vec![Out::Send {
            aor: d.sender_aor.clone(),
            epid: d.sender_epid.clone(),
            msg: m,
        }]
    }

    /// INFO (typing) to the IM MCU ([MS-CONFIM] §3.4.2.5.1, p. 27): 202, forwarded unchanged
    /// with Ms-Sender to the endpoints that support it; answers are ignored.
    fn typing(
        &mut self,
        k: &Key,
        msg: &Message,
        who: &Requester<'_>,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let Some(sender) = self.chat_ep(k, msg, who) else {
            return vec![Out::Reply(reply(
                msg,
                481,
                "Call/Transaction Does Not Exist",
                None,
            ))];
        };
        if msg.body.len() > 4096 {
            return vec![Out::Reply(reply(
                msg,
                413,
                "Request Entity Too Large",
                None,
            ))];
        }
        let ctype = msg
            .single("Content-Type")
            .ok()
            .flatten()
            .map(|c| c3p::printable(c.trim(), 128));
        let mut out = vec![Out::Reply(reply(msg, 202, "Accepted", None))];
        let Some(conf) = self.conferences.get_mut(k) else {
            return out;
        };
        let chat = conf.chat_uri();
        for (aor, m) in conf.members.iter_mut() {
            for ep in m.chat.iter_mut() {
                if (aor == who.aor && ep.epid == sender.epid) || !ep.ms_sender {
                    continue;
                }
                ep.dlg.cseq = ep.dlg.cseq.saturating_add(1);
                let branch = format!("{BRANCH}{}", random_hex(rng));
                let mut f = in_dialog_request(&self.cfg, "INFO", &chat, &ep.dlg, &branch);
                if let Some(c) = &ctype {
                    f.push_header("Content-Type", c);
                }
                f.push_header("Ms-Sender", &format!("<{}>", sender.gruu));
                f.body = msg.body.clone();
                out.push(Out::Send {
                    aor: aor.clone(),
                    epid: ep.epid.clone(),
                    msg: f,
                });
            }
        }
        out
    }

    fn bye_chat(
        &mut self,
        k: &Key,
        msg: &Message,
        who: &Requester<'_>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let removed = self
            .conferences
            .get_mut(k)
            .and_then(|c| c.members.get_mut(who.aor))
            .map(|m| {
                let before = m.chat.len();
                m.chat.retain(|e| !e.dlg.matches(msg));
                before != m.chat.len()
            })
            .unwrap_or(false);
        if !removed {
            return vec![Out::Reply(reply(
                msg,
                481,
                "Call/Transaction Does Not Exist",
                None,
            ))];
        }
        let mut out = vec![Out::Reply(reply(msg, 200, "OK", None))];
        out.extend(self.after_change(k, who.aor, now, rng));
        out
    }

    // ----- responses, endpoints that went away, timers ----------------------------------

    /// Whether `msg` (a response) answers a request of ours.
    pub fn owns_response(msg: &Message) -> bool {
        top_branch(msg).is_some_and(|b| b.starts_with(BRANCH))
    }

    /// The user a response to one of our requests has to come from (SRV-SR-39): the
    /// recipient of the request with the response's branch, if one is waiting and the
    /// response carries that request's Call-ID and CSeq (SRV-SR-46).
    pub fn response_recipient(&self, msg: &Message) -> Option<String> {
        let b = top_branch(msg)?;
        match self.pending.get(&b) {
            Some((_, r, _, tx)) => tx.answered_by(msg, None).then(|| r.clone()),
            None => self.pchat_recipient(&b, msg),
        }
    }

    /// A response to a request we sent: a forwarded MESSAGE counts for its IMDN; other answers
    /// (BENOTIFY gets none, NOTIFY, INFO, BYE) are ignored.
    /// An answer that says the endpoint is no longer there (404, 410, 480; 481 for the dialog,
    /// RFC 5057 §5.1) makes it leave the conference: in a cluster its node is the only one
    /// that knows it signed out (inference).
    pub fn on_response(&mut self, msg: &Message, now: u64, rng: &mut dyn Random) -> Vec<Out> {
        let Some(code) = msg.status_code() else {
            return Vec::new();
        };
        if code < 200 {
            return Vec::new();
        }
        if self.pchat_response(msg, code) {
            return self.pchat_flush(now, rng);
        }
        let Some(branch) = top_branch(msg) else {
            return Vec::new();
        };
        // SRV-SR-46: an answer that does not match the request changes nothing.
        if !self
            .pending
            .get(&branch)
            .is_some_and(|(_, _, _, tx)| tx.answered_by(msg, None))
        {
            return Vec::new();
        }
        let Some((id, recipient, epid, _)) = self.pending.remove(&branch) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if matches!(code, 404 | 410 | 480 | 481) {
            if let Some(k) = self.deliveries.get(&id).map(|d| d.key.clone()) {
                out.extend(self.leave(&k, &recipient, &epid, now, rng));
            }
        }
        let done = match self.deliveries.get_mut(&id) {
            Some(d) => {
                if code >= 300 {
                    d.failures.push((recipient, code));
                }
                d.outstanding = d.outstanding.saturating_sub(1);
                d.outstanding == 0
            }
            None => false,
        };
        if done {
            if let Some(d) = self.deliveries.remove(&id) {
                out.extend(self.imdn(&d, rng));
            }
        }
        out
    }

    /// The registration of endpoint `epid` of `aor` ended: its dialogs end too.
    pub fn endpoint_gone(
        &mut self,
        aor: &str,
        epid: &str,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        self.pchat_gone(aor, epid);
        let mut out = self.pchat_flush(now, rng);
        let keys: Vec<Key> = self
            .conferences
            .iter()
            .filter(|(_, c)| c.members.contains_key(aor))
            .map(|(k, _)| k.clone())
            .collect();
        for k in keys {
            out.extend(self.leave(&k, aor, epid, now, rng));
        }
        out
    }

    /// Endpoint `epid` of `aor` leaves conference `k` (no BYE: it is gone).
    fn leave(
        &mut self,
        k: &Key,
        aor: &str,
        epid: &str,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        if let Some(m) = self
            .conferences
            .get_mut(k)
            .and_then(|c| c.members.get_mut(aor))
        {
            m.focus.retain(|f| f.epid != epid);
            m.chat.retain(|e| e.epid != epid);
            m.subs.retain(|s| s.epid != epid);
            let legs: Vec<u64> =
                m.av.iter()
                    .filter(|e| e.epid == epid)
                    .map(|e| e.leg)
                    .collect();
            m.av.retain(|e| e.epid != epid);
            for l in legs {
                self.av_media.leave(l);
            }
        } else {
            return Vec::new();
        }
        self.after_change(k, aor, now, rng)
    }

    /// Expired sessions and subscriptions, unanswered deliveries, conferences that end.
    pub fn tick(&mut self, now: u64, rng: &mut dyn Random) -> Vec<Out> {
        let mut out = Vec::new();
        // Groups of conferences that ended.
        let conferences = &self.conferences;
        self.groups.retain(|k, _| conferences.contains_key(k));
        for g in self.groups.values_mut() {
            g.expire_parts(now);
        }
        // Deliveries past their deadline: the rest counts as 408.
        let late: Vec<u64> = self
            .deliveries
            .iter()
            .filter(|(_, d)| d.deadline <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in late {
            let missing: Vec<String> = self
                .pending
                .iter()
                .filter(|(_, (d, _, _, _))| *d == id)
                .map(|(_, (_, r, _, _))| r.clone())
                .collect();
            self.pending.retain(|_, (d, _, _, _)| *d != id);
            if let Some(mut d) = self.deliveries.remove(&id) {
                for r in missing {
                    d.failures.push((r, 408));
                }
                out.extend(self.imdn(&d, rng));
            }
        }
        // Sessions without refresh (RFC 4028 §10: BYE) and subscriptions that ran out.
        let keys: Vec<Key> = self.conferences.keys().cloned().collect();
        for k in keys {
            let mut changed: Vec<String> = Vec::new();
            let mut byes: Vec<(String, String, Dlg, bool)> = Vec::new();
            let mut end: Option<&'static str> = None;
            let mut av_expired: Vec<(String, av::AvEp)> = Vec::new();
            if let Some(c) = self.conferences.get_mut(&k) {
                for (aor, m) in c.members.iter_mut() {
                    let before = (m.focus.len(), m.chat.len(), m.subs.len(), m.av.len());
                    for f in m.focus.iter().filter(|f| f.expires_at <= now) {
                        byes.push((aor.clone(), f.epid.clone(), f.dlg.clone(), false));
                    }
                    for e in m.chat.iter().filter(|e| e.expires_at <= now) {
                        byes.push((aor.clone(), e.epid.clone(), e.dlg.clone(), true));
                    }
                    for e in m.av.iter().filter(|e| e.expires_at <= now) {
                        av_expired.push((aor.clone(), e.clone()));
                    }
                    m.av.retain(|e| e.expires_at > now);
                    m.focus.retain(|f| f.expires_at > now);
                    m.chat.retain(|e| e.expires_at > now);
                    m.subs.retain(|s| s.expires_at > now);
                    if before != (m.focus.len(), m.chat.len(), m.subs.len(), m.av.len()) {
                        changed.push(aor.clone());
                    }
                }
                // An inactive meeting has nothing that could end.
                if !c.is_active() {
                } else if c.created.saturating_add(self.cfg.max_age) <= now {
                    end = Some("maximum age");
                } else if c
                    .empty_since
                    .is_some_and(|s| s.saturating_add(self.cfg.idle_end) <= now)
                {
                    end = Some("nobody left");
                }
                if c.chat_started
                    .is_some_and(|s| now > s + HISTORY_WINDOW && !c.history.is_empty())
                {
                    c.history.clear();
                    c.history_bytes = 0;
                }
            }
            for (aor, epid, dlg, chat) in byes {
                out.push(self.bye(&k, &aor, &epid, dlg, chat, rng));
            }
            for (aor, e) in av_expired {
                out.extend(self.av_release(&aor, &mut [e], None, rng));
            }
            for aor in changed {
                out.extend(self.after_change(&k, &aor, now, rng));
            }
            if let Some(why) = end {
                // A meeting stays provisioned and starts again with the next join.
                let kept = self.conferences.get(&k).and_then(Conference::record);
                out.extend(self.end(&k, why, rng));
                if let Some(r) = kept {
                    self.keep_meeting(&r);
                }
            }
        }
        out.extend(self.expired(now));
        self.deleted
            .retain(|_, at| at.saturating_add(meetings::DELETED_KEPT) > now);
        self.pchat_tick(now);
        out.extend(self.pchat_flush(now, rng));
        out
    }

    /// Ends a conference: BYE on every dialog, the subscriptions terminated.
    fn end(&mut self, k: &Key, why: &'static str, rng: &mut dyn Random) -> Vec<Out> {
        let Some(mut c) = self.conferences.remove(k) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let focus = c.focus_uri();
        let chat = c.chat_uri();
        for (aor, m) in c.members.iter_mut() {
            out.extend(self.av_release(aor, &mut m.av, None, rng));
            for e in &mut m.chat {
                out.push(bye_msg(&self.cfg, &chat, aor, &e.epid, &mut e.dlg, rng));
            }
            for f in &mut m.focus {
                out.push(bye_msg(&self.cfg, &focus, aor, &f.epid, &mut f.dlg, rng));
            }
            for s in &mut m.subs {
                out.push(notify(
                    &self.cfg,
                    &focus,
                    aor,
                    s,
                    "terminated;reason=noresource",
                    None,
                    rng,
                ));
            }
        }
        self.deliveries.retain(|_, d| d.key != *k);
        let live: std::collections::HashSet<u64> = self.deliveries.keys().copied().collect();
        self.pending.retain(|_, (d, _, _, _)| live.contains(d));
        out.push(Out::Audit(Audit::Ended {
            organizer: c.organizer.clone(),
            conference: c.id.clone(),
            why,
        }));
        out
    }

    fn bye(
        &mut self,
        k: &Key,
        aor: &str,
        epid: &str,
        mut dlg: Dlg,
        chat: bool,
        rng: &mut dyn Random,
    ) -> Out {
        let uri = self
            .conferences
            .get(k)
            .map(|c| if chat { c.chat_uri() } else { c.focus_uri() })
            .unwrap_or_default();
        bye_msg(&self.cfg, &uri, aor, epid, &mut dlg, rng)
    }

    /// After an endpoint of `aor` went: the user leaves when nothing of it is left; the
    /// others learn it; an empty conference starts its idle time.
    fn after_change(&mut self, k: &Key, aor: &str, now: u64, rng: &mut dyn Random) -> Vec<Out> {
        self.after_changes(k, &[aor], now, rng)
    }

    /// [`Self::after_change`] for several users of one conference at once: members left with
    /// nothing are removed, then one partial roster carries them all.
    pub(crate) fn after_changes(
        &mut self,
        k: &Key,
        aors: &[&str],
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let Some(c) = self.conferences.get_mut(k) else {
            return Vec::new();
        };
        for aor in aors {
            if c.members.get(*aor).is_some_and(Member::is_empty) {
                c.members.remove(*aor);
                if c.members.is_empty() {
                    c.empty_since = Some(now);
                }
            }
        }
        self.users_changed(k, aors, rng)
    }

    /// A partial roster with user `aor` (full, or deleted when gone) to every subscriber
    /// (RFC 4575 §3.7; [MS-CONFIM] §4.1.1 steps 5–6, pp. 31–33).
    fn user_changed(&mut self, k: &Key, aor: &str, rng: &mut dyn Random) -> Vec<Out> {
        self.users_changed(k, &[aor], rng)
    }

    /// [`Self::user_changed`] for several users: one partial roster with all of them (RFC 4575
    /// §3.7 lets a partial notification carry any number of `user` elements).
    fn users_changed(&mut self, k: &Key, aors: &[&str], rng: &mut dyn Random) -> Vec<Out> {
        let mut out = self.ds_sync(k, rng);
        out.extend(self.roster_changed(k, aors, rng));
        out
    }

    fn roster_changed(&mut self, k: &Key, aors: &[&str], rng: &mut dyn Random) -> Vec<Out> {
        let Some(c) = self.conferences.get_mut(k) else {
            return Vec::new();
        };
        c.version = c.version.saturating_add(1);
        let users: String = aors
            .iter()
            .map(|aor| match c.members.get(*aor) {
                Some(m) => user_xml(aor, m),
                None => format!("<user entity=\"{}\" state=\"deleted\"/>", escape(aor)),
            })
            .collect();
        let doc = format!(
            "{}state=\"partial\" version=\"{}\"><users state=\"partial\">{users}</users></conference-info>",
            roster_root(&c.focus_uri()),
            c.version
        );
        let focus = c.focus_uri();
        // A user in the lobby sees only itself ([MS-CONFBAS] §3.4.4.2, p. 95), and only when
        // it is one of the changed users.
        let own: Vec<(&str, String)> = aors
            .iter()
            .filter(|aor| {
                c.members
                    .get(**aor)
                    .is_some_and(|m| m.lobby && !m.subs.is_empty())
            })
            .map(|aor| (*aor, lobby_roster(c, aor)))
            .collect();
        let mut out = Vec::new();
        for (subscriber, m) in c.members.iter_mut() {
            let d = if m.lobby {
                match own.iter().find(|(a, _)| *a == subscriber.as_str()) {
                    Some((_, own)) => own.clone(),
                    None => continue,
                }
            } else {
                doc.clone()
            };
            for s in &mut m.subs {
                out.push(notify(
                    &self.cfg,
                    &focus,
                    subscriber,
                    s,
                    "active",
                    Some(d.clone()),
                    rng,
                ));
            }
        }
        out
    }

    /// The full roster to every subscriber after a conference-level change (lock, options), or
    /// to `only` after its admission from the lobby ([MS-CONFBAS] §3.14.5.1, p. 116).
    fn full_to(&mut self, k: &Key, only: Option<&str>, rng: &mut dyn Random) -> Vec<Out> {
        let Some(c) = self.conferences.get_mut(k) else {
            return Vec::new();
        };
        c.version = c.version.saturating_add(1);
        let full = full_roster(c);
        let lobby: BTreeMap<String, String> = c
            .members
            .iter()
            .filter(|(a, m)| m.lobby && only.is_none_or(|o| o == a.as_str()))
            .map(|(a, _)| (a.clone(), lobby_roster(c, a)))
            .collect();
        let focus = c.focus_uri();
        let mut out = Vec::new();
        for (subscriber, m) in c.members.iter_mut() {
            if only.is_some_and(|o| o != subscriber) {
                continue;
            }
            let d = if m.lobby {
                match lobby.get(subscriber) {
                    Some(d) => d.clone(),
                    None => continue,
                }
            } else {
                full.clone()
            };
            for s in &mut m.subs {
                out.push(notify(
                    &self.cfg,
                    &focus,
                    subscriber,
                    s,
                    "active",
                    Some(d.clone()),
                    rng,
                ));
            }
        }
        out
    }

    /// Ejects user `aor` ([MS-CONFBAS] §3.8.5.1, p. 105): its subscriptions end first, then
    /// its focus and MCU dialogs, each with the Reason the specification names; the others
    /// learn it.
    fn eject(
        &mut self,
        k: &Key,
        aor: &str,
        denied: bool,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let Some(c) = self.conferences.get_mut(k) else {
            return Vec::new();
        };
        let Some(mut m) = c.members.remove(aor) else {
            return Vec::new();
        };
        if c.members.is_empty() {
            c.empty_since = Some(now);
        }
        let focus = c.focus_uri();
        let chat = c.chat_uri();
        let (sub_text, bye_text) = if denied {
            ("Participant Denied", "Participant Denied")
        } else {
            ("ParticipantRemoved", "Participant Removed")
        };
        let mut out = self.av_release(aor, &mut m.av, Some(bye_text), rng);
        for s in &mut m.subs {
            let n = notify(
                &self.cfg,
                &focus,
                aor,
                s,
                "terminated;reason=rejected",
                None,
                rng,
            );
            out.push(with_reason(n, sub_text));
        }
        for e in &mut m.chat {
            let b = bye_msg(&self.cfg, &chat, aor, &e.epid, &mut e.dlg, rng);
            out.push(with_reason(b, bye_text));
        }
        for f in &mut m.focus {
            let b = bye_msg(&self.cfg, &focus, aor, &f.epid, &mut f.dlg, rng);
            out.push(with_reason(b, bye_text));
        }
        out.extend(self.user_changed(k, aor, rng));
        out
    }
}

/// A Reason header (RFC 3326 §2) on a request to an endpoint.
fn with_reason(o: Out, text: &str) -> Out {
    match o {
        Out::Send { aor, epid, mut msg } => {
            msg.push_header("Reason", &format!("SIP;text=\"{text}\""));
            Out::Send { aor, epid, msg }
        }
        other => other,
    }
}

fn allow(msg: &Message, methods: &str) -> Message {
    let mut m = reply(msg, 405, "Method Not Allowed", None);
    m.push_header("Allow", methods);
    m
}

fn c3p_reply(msg: &Message, tag: &str, body: String) -> Message {
    let mut m = reply(msg, 200, "OK", Some(tag));
    m.push_header("Content-Type", c3p::CONTENT_TYPE);
    m.body = body.into_bytes();
    m
}

fn top_branch(msg: &Message) -> Option<String> {
    let via = msg.header_values("Via").next()?;
    let first = via.split(',').next()?;
    first.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("branch")
            .then(|| v.trim().to_string())
    })
}

/// A request in dialog `d` from the conference URI `local` to user `aor`.
fn in_dialog_request(cfg: &Config, method: &str, local: &str, d: &Dlg, branch: &str) -> Message {
    let mut m = Message::request(method, &d.target);
    m.push_header(
        "Via",
        &format!("SIP/2.0/TLS {}:{};branch={branch}", cfg.fqdn, cfg.port),
    );
    m.push_header("Max-Forwards", "70");
    m.push_header("From", &format!("<{local}>;tag={}", d.local_tag));
    m.push_header("To", &format!("<{}>;tag={}", d.remote, d.remote_tag));
    m.push_header("Call-ID", &d.call_id);
    m.push_header("CSeq", &format!("{} {method}", d.cseq));
    m.push_header("Contact", &format!("<{local}>;isfocus"));
    m
}

fn bye_msg(
    cfg: &Config,
    local: &str,
    aor: &str,
    epid: &str,
    d: &mut Dlg,
    rng: &mut dyn Random,
) -> Out {
    d.cseq = d.cseq.saturating_add(1);
    let branch = format!("{BRANCH}{}", random_hex(rng));
    let m = in_dialog_request(cfg, "BYE", local, d, &branch);
    Out::Send {
        aor: aor.to_string(),
        epid: epid.to_string(),
        msg: m,
    }
}

/// A roster notification in subscription `s` (BENOTIFY when the client supports it,
/// [MS-CONFBAS] §2.2.2.1, p. 24).
fn notify(
    cfg: &Config,
    focus: &str,
    aor: &str,
    s: &mut Sub,
    state: &str,
    doc: Option<String>,
    rng: &mut dyn Random,
) -> Out {
    s.dlg.cseq = s.dlg.cseq.saturating_add(1);
    let method = if s.benotify && doc.is_some() {
        "BENOTIFY"
    } else {
        "NOTIFY"
    };
    let branch = format!("{BRANCH}{}", random_hex(rng));
    let mut m = in_dialog_request(cfg, method, focus, &s.dlg, &branch);
    m.push_header("Event", "conference");
    m.push_header("subscription-state", state);
    if let Some(d) = doc {
        m.push_header("Content-Type", ROSTER_TYPE);
        m.body = d.into_bytes();
    }
    Out::Send {
        aor: aor.to_string(),
        epid: s.epid.clone(),
        msg: m,
    }
}

/// The opening of a conference-info document up to (not including) its state attribute.
fn roster_root(focus: &str) -> String {
    format!(
        "<conference-info xmlns=\"{}\" xmlns:msci=\"{}\" xmlns:msim=\"http://schemas.microsoft.com/rtc/2005/08/imconfinfoextensions\" xmlns:cis=\"urn:ietf:params:xml:ns:conference-info-separator\" entity=\"{}\" ",
        c3p::NS_CI,
        c3p::NS_MSCI,
        escape(focus)
    )
}

/// One user of the roster ([MS-CONFBAS] §2.2.2.5–2.2.2.6, pp. 30–31; endpoints as in
/// [MS-CONFIM] §4.1.1 step 9, pp. 34–35).
fn user_xml(aor: &str, m: &Member) -> String {
    let mut s = format!(
        "<user entity=\"{}\" state=\"full\"><roles><entry>{}</entry></roles>",
        escape(aor),
        m.role.as_str()
    );
    // [MS-CONFBAS] §2.2.4.2.1, p. 47: "on-hold" for a user placed in the lobby.
    let status = if m.lobby { "on-hold" } else { "connected" };
    for f in &m.focus {
        s.push_str(&format!(
            "<endpoint entity=\"{}\" msci:session-type=\"focus\" msci:epid=\"{}\" msci:endpoint-uri=\"{}\"><status>{status}</status></endpoint>",
            escape(&f.entity),
            escape(&f.epid),
            escape(&f.gruu)
        ));
    }
    for e in &m.chat {
        let ua = e
            .user_agent
            .as_deref()
            .map(|u| format!("<msim:user-agent>{}</msim:user-agent>", escape(u)))
            .unwrap_or_default();
        s.push_str(&format!(
            "<endpoint entity=\"{}\" msci:session-type=\"chat\" msci:endpoint-uri=\"{}\"><status>connected</status><joining-method>dialed-in</joining-method><media id=\"1\"><type>chat</type></media><msci:endpoint-capabilities><msim:endpoint-capabilities><msim:supported-im-formats>{}</msim:supported-im-formats>{ua}</msim:endpoint-capabilities></msci:endpoint-capabilities></endpoint>",
            escape(&e.entity),
            escape(&e.gruu),
            escape(&e.formats.join(" "))
        ));
    }
    s.push_str(&av::av_endpoints_xml(&m.av));
    s.push_str("</user>");
    s
}

/// The meeting settings in the conference-description ([MS-CONFBAS] §2.2.2.3, pp. 26–28;
/// order of the schema, §6, msci elements after two separators): the admission policy can be
/// changed (lobby-capable "MUST be true"), anonymous is not allowed (SRV-SR-09), autopromote
/// for the organization or everyone, no phone network (no lobby bypass), server-mode 14 (a
/// locked conference puts new users in the lobby).
fn settings_xml(c: &Conference, join: &str) -> String {
    format!(
        "<msci:admission-policy>{}</msci:admission-policy><cis:separator/><cis:separator/><msci:lobby-capable>true</msci:lobby-capable><msci:anonymous-type-allowed>false</msci:anonymous-type-allowed>{join}<msci:autopromote>{}</msci:autopromote><msci:autopromote-allowed>{}</msci:autopromote-allowed><msci:pstn-lobby-bypass>false</msci:pstn-lobby-bypass><msci:pstn-lobby-bypass-allowed>false</msci:pstn-lobby-bypass-allowed><msci:server-mode>14</msci:server-mode>",
        c.admission.as_str(),
        c.autopromote,
        c3p::PROMOTE_COMPANY | c3p::PROMOTE_EVERYONE
    )
}

/// The limited roster of a user in the lobby ([MS-CONFBAS] §3.4.4.1–3.4.4.2, p. 95): the
/// settings (lobby-capable) and the user itself; no MCUs, no other users, no lock state.
fn lobby_roster(c: &Conference, aor: &str) -> String {
    let user = c
        .members
        .get(aor)
        .map(|m| user_xml(aor, m))
        .unwrap_or_default();
    format!(
        "{}state=\"full\" version=\"{}\"><conference-description>{}</conference-description><users state=\"full\">{user}</users></conference-info>",
        roster_root(&c.focus_uri()),
        c.version,
        settings_xml(c, &c.join)
    )
}

/// The full roster ([MS-CONFBAS] §2.2.2, pp. 24–34; example [MS-CONFIM] §4.1.1 step 9,
/// pp. 34–36): description with the MCU URIs, users, the views of focus and IM MCU.
fn full_roster(c: &Conference) -> String {
    let focus = c.focus_uri();
    let chat = c.chat_uri();
    let subject = c
        .subject
        .as_deref()
        .map(|s| format!("<subject>{}</subject>", escape(s)))
        .unwrap_or_default();
    let mut av_entry = if c.av {
        format!(
            "<entry><uri>{}</uri><display-text>{AV}</display-text><purpose>{AV}</purpose></entry>",
            escape(&c.av_uri())
        )
    } else {
        String::new()
    };
    // [MS-CONFAS] §3.2.5.1.1 (p. 15): the client finds the MCU by the purpose.
    let as_uri = c.share.then(|| c.as_uri());
    if let Some(u) = &as_uri {
        av_entry.push_str(&format!(
            "<entry><uri>{}</uri><display-text>{}</display-text><purpose>{}</purpose></entry>",
            escape(u),
            av::APPSHARING,
            av::APPSHARING
        ));
    }
    let mut doc = format!(
        "{}state=\"full\" version=\"{}\"><conference-description>{subject}<conf-uris><entry><uri>{}</uri><display-text>chat</display-text><purpose>chat</purpose></entry>{av_entry}</conf-uris>{}</conference-description><users state=\"full\">",
        roster_root(&focus),
        c.version,
        escape(&chat),
        settings_xml(c, &c.join)
    );
    for (aor, m) in &c.members {
        doc.push_str(&user_xml(aor, m));
    }
    doc.push_str(&format!(
        "</users><msci:conference-view><msci:entity-view entity=\"{}\"><msci:entity-state><msci:locked>{}</msci:locked></msci:entity-state></msci:entity-view><msci:entity-view entity=\"{}\"><msci:entity-state><msci:locked>false</msci:locked><msci:media><entry label=\"chat\"><type>chat</type></entry></msci:media></msci:entity-state></msci:entity-view>{}</msci:conference-view></conference-info>",
        escape(&focus),
        c.locked,
        escape(&chat),
        if c.av { av::av_view_xml(&c.av_uri(), &c.av_rules) } else { String::new() }
            + &as_uri.as_deref().map(av::as_view_xml).unwrap_or_default()
    ));
    doc
}

#[cfg(test)]
mod tests;
