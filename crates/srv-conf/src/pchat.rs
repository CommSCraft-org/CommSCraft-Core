//! Persistent chat: chat rooms over XCCOS in SIP INFO ([MS-XCCOSIP] 20240820). Design in
//! `docs/architecture/persistent-chat.md`.
//!
//! The client opens an INVITE dialog with the pool URI it got by provisioning
//! (`DefaultPersistentChatPoolUri`, [MS-SIPREGE] 20250819 §2.2.2.5.11, p. 71), asks for the
//! channel server (cmd:requri), ends that dialog and opens one with the channel server
//! ([MS-XCCOSIP] §3.1.3.5, p. 46). Commands and chats travel as XCCOS documents in INFO
//! requests; the 200 to an INFO is only the delivery status, replies come back in INFO requests
//! of the server (§1.4, pp. 12–13). The document defines neither the SDP of the INVITE nor the
//! Content-Type of the INFO; we answer an IM SDP and send `text/plain`, as the CommSCraft client
//! does (inference).
//!
//! Rooms are not managed over XCCOS ("This protocol does not provide access or channel
//! management mechanism", §1.3, p. 12): the administrator provisions them (admin API) and the
//! program hands them to us with `load_rooms`. Chats are kept for the history (a bounded tail in
//! memory) and handed out as `Persist::Chat` for the store, which encrypts them (SRV-SR-16).

use super::*;
use commscraft_xml::{escape, parse, parse_xs_datetime, xs_datetime, Element, Limits};
use std::collections::{BTreeSet, VecDeque};

/// The XCCOS namespace ([MS-XCCOSIP] §2.2.1, p. 14).
pub const NS: &str = "urn:parlano:xml:ns:xccos";
/// Largest XCCOS document we read (design).
pub const MAX_DOCUMENT: usize = 64 * 1024;
/// Largest chat text (messageSizeLimit, the value of the example in §4.1, p. 73).
pub const MESSAGE_LIMIT: usize = 8000;
/// Most chats one history request returns (design; the client asks for 50, the example 100).
pub const MAX_BACKCHAT: usize = 100;
/// Most rooms in one bjoin (design).
pub const MAX_JOIN: usize = 100;
/// Most rooms an association reply lists (the default of maxResult, §2.2.2.1.20, p. 30).
pub const MAX_ASSOCIATIONS: usize = 100;
/// Most primitives we process from one XCCOS document (design).
const MAX_PRIMITIVES: usize = 16;
/// A request of ours unanswered this long is forgotten (design).
const PENDING_TTL: u64 = 64;
/// Join and part notices per endpoint and change, at most (a node gone with many users).
const MAX_NOTICES: usize = 50;
/// Hits of a search (chansrch, bcbydate), at most.
pub const MAX_SEARCH: usize = 100;
/// Words and authors of a history search, at most each.
const MAX_SEARCH_TERMS: usize = 16;
/// Users of one role list of a room, at most (the store's limit).
pub const MAX_ROLE_USERS: usize = 1000;
/// Name and description of a room, at most (bytes; the store's limits).
const MAX_ROOM_NAME: usize = 256;
const MAX_ROOM_DESCRIPTION: usize = 1024;

/// Permission bits of `chperms` ([MS-XCCOSIP] §2.2.2.1.4, p. 16).
pub const PERM_MANAGE: u32 = 1 << 2;
pub const PERM_JOIN: u32 = 1 << 7;
pub const PERM_CHAT: u32 = 1 << 8;
pub const PERM_HISTORY: u32 = 1 << 10;
pub const PERM_VIEW: u32 = 1 << 11;
pub const PERM_AUDITORIUM_CHAT: u32 = 1 << 12;

/// The type of a room (`behavior`, §2.2.2.1.7.1, p. 18).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behavior {
    /// "all members can post and read chats"
    Normal,
    /// "presenters can post, all members can read"
    Auditorium,
}

impl Behavior {
    pub fn as_str(self) -> &'static str {
        match self {
            Behavior::Normal => "NORMAL",
            Behavior::Auditorium => "AUDITORIUM",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "NORMAL" => Some(Behavior::Normal),
            "AUDITORIUM" => Some(Behavior::Auditorium),
            _ => None,
        }
    }
}

/// A room as the administrator provisioned it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomRecord {
    /// Lower-case GUID without braces (the last part of `ma-chan://<domain>/<guid>`).
    pub guid: String,
    /// One of our SIP domains.
    pub domain: String,
    /// Unique per domain (§2.2.2.1.7.1, p. 18; the store enforces it).
    pub name: String,
    pub description: String,
    pub behavior: Behavior,
    /// Every user of our domains is a member (our form of a member scope).
    pub open: bool,
    pub disabled: bool,
    pub created: u64,
    pub updated: u64,
    /// SIP addresses, lower case.
    pub members: Vec<String>,
    pub managers: Vec<String>,
    /// Who may post in an auditorium.
    pub presenters: Vec<String>,
    /// The largest chat ID stored for the room.
    pub last_chat_id: u64,
}

/// A chat in a room, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatRecord {
    pub room: String,
    pub chat_id: u64,
    pub author: String,
    pub author_name: String,
    /// Server time of the chat (§3.2.6.5 step 4, p. 69).
    pub at: u64,
    pub alert: bool,
    pub text: String,
}

/// The pool URI of a user, announced by provisioning (design: the user's address, so that the
/// dialog lives on the user's home node like a conference of the user).
pub fn pool_uri(aor: &str) -> String {
    format!("{aor};gruu;opaque=app:pchat:pool")
}

/// The channel server URI of a user, returned by cmd:requri.
pub fn server_uri(aor: &str) -> String {
    format!("{aor};gruu;opaque=app:pchat:server")
}

/// `ma-chan://<domain>/<guid>` (§2.2.2.1.9, p. 23; example §4.2, p. 74).
pub fn room_uri(domain: &str, guid: &str) -> String {
    format!("ma-chan://{domain}/{guid}")
}

/// A room GUID: 8-4-4-4-12 hexadecimal digits, returned in lower case.
pub fn checked_guid(s: &str) -> Option<String> {
    let s = s.trim();
    let groups: Vec<&str> = s.split('-').collect();
    let ok = groups.len() == 5
        && groups
            .iter()
            .zip([8usize, 4, 4, 4, 12])
            .all(|(g, n)| g.len() == n && g.chars().all(|c| c.is_ascii_hexdigit()));
    ok.then(|| s.to_ascii_lowercase())
}

/// The domain and GUID of a room URI.
fn parse_room_uri(uri: &str) -> Option<(String, String)> {
    let (domain, guid) = uri.trim().strip_prefix("ma-chan://")?.split_once('/')?;
    let domain = domain.to_ascii_lowercase();
    let ok = !domain.is_empty()
        && domain.len() <= 253
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    ok.then_some(())?;
    Some((domain, checked_guid(guid)?))
}

/// What `aor` may do in `room` (§2.2.2.1.4, p. 16). Our roles: managers do everything; members
/// (named, or everybody in an open room) join, read and – in a normal room – chat; presenters
/// chat in an auditorium.
pub fn permissions(room: &RoomRecord, aor: &str) -> u32 {
    if room.disabled {
        return 0;
    }
    let has = |l: &[String]| l.iter().any(|u| u.eq_ignore_ascii_case(aor));
    let manager = has(&room.managers);
    let presenter = has(&room.presenters);
    let in_domain = aor
        .rsplit_once('@')
        .is_some_and(|(_, d)| d.eq_ignore_ascii_case(&room.domain));
    let member = manager || presenter || has(&room.members) || (room.open && in_domain);
    if !member {
        return 0;
    }
    let mut p = PERM_JOIN | PERM_HISTORY | PERM_VIEW;
    match room.behavior {
        Behavior::Normal => p |= PERM_CHAT,
        Behavior::Auditorium if manager || presenter => {
            p |= PERM_CHAT | PERM_AUDITORIUM_CHAT;
        }
        Behavior::Auditorium => {}
    }
    if manager {
        p |= PERM_MANAGE;
    }
    p
}

/// A stable GUID for a user (uib requires one, §2.2.2.1.4, p. 15). We do not hand out the
/// directory's objectGUID; this one is derived from the SIP address (design).
fn user_guid(aor: &str) -> String {
    let fnv = |seed: u64| {
        aor.bytes().fold(seed, |h, b| {
            (h ^ u64::from(b.to_ascii_lowercase())).wrapping_mul(0x0000_0100_0000_01b3)
        })
    };
    let (a, b) = (fnv(0xcbf2_9ce4_8422_2325), fnv(0x6c62_272e_07bb_0142));
    format!(
        "{:08X}-{:04X}-{:04X}-{:04X}-{:012X}",
        a >> 32,
        (a >> 16) & 0xffff,
        a & 0xffff,
        b >> 48,
        b & 0xffff_ffff_ffff
    )
}

/// The name shown for a user: the user part of the address (we have no display names here;
/// `authdisp` "SHOULD" carry one, §3.2.6.5 step 5, p. 69).
fn user_name(aor: &str) -> String {
    let local = aor.trim_start_matches("sip:");
    local.split('@').next().unwrap_or(local).to_string()
}

/// Text we keep and send: control characters dropped except line breaks and tabs.
fn chat_text(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect()
}

fn limits() -> Limits {
    Limits {
        max_input: MAX_DOCUMENT,
        max_depth: 12,
        max_attributes: 16,
        max_name_len: 64,
        max_nodes: 4096,
    }
}

struct Room {
    rec: RoomRecord,
    last_chat_id: u64,
    history: VecDeque<ChatRecord>,
    /// Joined endpoints (aor, epid).
    joined: BTreeSet<(String, String)>,
}

struct Session {
    dlg: Dlg,
    /// Our URI in the dialog (pool or channel server).
    local: String,
    pool: bool,
    rooms: BTreeSet<String>,
}

/// Whether a room (its `ma-chan` URI) is owned by this node.
pub type RoomHere = Box<dyn Fn(&str) -> bool + Send>;

/// The persistent chat state of a node.
#[derive(Default)]
pub(crate) struct State {
    rooms: HashMap<String, Room>,
    /// In a cluster: which rooms this node owns (design: the room's URI is placed like a SIP
    /// address in the partition map); `None`: every room.
    here: Option<RoomHere>,
    /// Users joined to a room on other nodes: room → node → users (as the nodes said).
    remote: HashMap<String, BTreeMap<u64, BTreeSet<String>>>,
    /// Rooms whose participants may have changed since the last [`Conferencing::pchat_flush`]:
    /// their participants and the users joined here before.
    touched: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)>,
    sessions: HashMap<(String, String), Session>,
    /// Our INFO branches → (aor, epid, sent, the request's transaction key: SRV-SR-46).
    pending: HashMap<String, (String, String, u64, TxKey)>,
    next_envid: u64,
}

/// One primitive of a server document: element name, id, further attributes, inner XML.
struct Prim {
    name: &'static str,
    id: String,
    attrs: String,
    inner: String,
}

impl Prim {
    fn reply(id: &str, cmd: (u64, u64), code: u16, data: Option<String>) -> Self {
        let mut inner = format!(
            "<commandid seqid=\"{}\" envid=\"{}\" /><resp code=\"{code}\">{}</resp>",
            cmd.1,
            cmd.0,
            if (200..300).contains(&code) {
                "SUCCESS_OK"
            } else {
                "FAILED"
            }
        );
        if let Some(d) = data {
            inner.push_str(&format!("<data>{d}</data>"));
        }
        Prim {
            name: "rpl",
            id: id.to_string(),
            attrs: String::new(),
            inner,
        }
    }

    /// An XccosErrorPrimitive (§2.2.2.2.6, p. 41).
    fn error(cmd: (u64, u64), code: u16) -> Self {
        Prim {
            name: "err",
            id: "error".to_string(),
            attrs: String::new(),
            inner: format!(
                "<commandid seqid=\"{}\" envid=\"{}\" /><resp code=\"{code}\">FAILED</resp>",
                cmd.1, cmd.0
            ),
        }
    }
}

/// A chat as a server sends it (GroupChatDataBlock, §2.2.2.2.9, p. 42; example §4.6, p. 77):
/// the attributes after `id` and `seqid`, and the content.
fn grpchat_xml(domain: &str, c: &ChatRecord, origin: Option<(u64, u64)>) -> (String, String) {
    let origin = origin
        .map(|(env, seq)| format!("<originatingMessageId seqid=\"{seq}\" envid=\"{env}\" />"))
        .unwrap_or_default();
    (
        format!(
            " chanUri=\"{}\" author=\"{}\" authdisp=\"{}\" alert=\"{}\" chatId=\"{}\" ts=\"{}\"",
            escape(&room_uri(domain, &c.room)),
            escape(&c.author),
            escape(&c.author_name),
            c.alert,
            c.chat_id,
            xs_datetime(c.at).unwrap_or_default()
        ),
        format!("{origin}<chat>{}</chat>", escape(&c.text)),
    )
}

/// A uib start tag (children follow): the user block of a notice.
fn uib_open(aor: &str) -> String {
    let name = escape(&user_name(aor));
    format!(
        "<uib uri=\"{}\" guid=\"{}\" type=\"5\" uname=\"{name}\" disabled=\"false\" dispname=\"{name}\">",
        escape(aor),
        user_guid(aor)
    )
}

fn uib(aor: &str, id: Option<usize>, perms: Option<u32>) -> String {
    let name = escape(&user_name(aor));
    let id = id.map(|i| format!(" id=\"{i}\"")).unwrap_or_default();
    let perms = perms
        .map(|p| format!(" chperms=\"{p}\""))
        .unwrap_or_default();
    format!(
        "<uib uri=\"{}\" guid=\"{}\" type=\"5\" uname=\"{name}\" disabled=\"false\" dispname=\"{name}\"{id}{perms} />",
        escape(aor),
        user_guid(aor)
    )
}

impl Room {
    /// The chanib of a room (§2.2.2.1.7, pp. 18–20): attributes, `aib` with the joined users
    /// by role (indexes into `users`), info and properties.
    fn chanib(&self, users: Option<&[String]>, present: &BTreeSet<String>) -> String {
        let r = &self.rec;
        let mut out = format!(
            "<chanib name=\"{}\" description=\"{}\" uri=\"{}\" overridemembers=\"false\" behavior=\"{}\" topic=\"\" disabled=\"{}\">",
            escape(&r.name),
            escape(&r.description),
            escape(&room_uri(&r.domain, &r.guid)),
            r.behavior.as_str(),
            r.disabled
        );
        if let Some(users) = users {
            // aib key: the role's permission bits (the keys of the example, §4.2, p. 74, are
            // such bitmaps; inference).
            let mut by_role: Vec<(u32, Vec<usize>)> = Vec::new();
            for a in present {
                let Some(i) = users.iter().position(|u| u == a) else {
                    continue;
                };
                let p = permissions(r, a);
                match by_role.iter_mut().find(|(k, _)| *k == p) {
                    Some((_, l)) => l.push(i),
                    None => by_role.push((p, vec![i])),
                }
            }
            for (k, l) in by_role {
                let v: Vec<String> = l.iter().map(usize::to_string).collect();
                out.push_str(&format!(
                    "<aib key=\"{k}\" value=\"{}\" domain=\"{}\" />",
                    v.join(","),
                    escape(&r.domain)
                ));
            }
        }
        let users_in = present.len();
        out.push_str(&format!(
            "<audit createdon=\"{}\" updatedon=\"{}\" /><info id=\"urn:parlano:ma:info:ucnt\">{users_in}</info><info id=\"urn:parlano:ma:info:visibility\">{}</info><prop id=\"urn:parlano:ma:prop:logged\">True</prop><prop id=\"urn:parlano:ma:prop:invite\">False</prop><prop id=\"urn:parlano:ma:prop:filepost\">False</prop></chanib>",
            xs_datetime(r.created).unwrap_or_default(),
            xs_datetime(r.updated).unwrap_or_default(),
            if r.open { "OPEN" } else { "SCOPED" }
        ));
        out
    }

    /// The last `n` chats as a history chanib (example §4.3, pp. 75–76).
    fn backchat(&self, n: usize) -> String {
        let r = &self.rec;
        let skip = self.history.len().saturating_sub(n);
        let msgs: Vec<String> = self
            .history
            .iter()
            .skip(skip)
            .map(|c| {
                let (attrs, inner) = grpchat_xml(&r.domain, c, None);
                format!("<msg id=\"grpchat\"{attrs}>{inner}</msg>")
            })
            .collect();
        format!(
            "<chanib uri=\"{}\" overridemembers=\"false\" behavior=\"UNSET\" topic=\"\" disabled=\"false\">{}</chanib><cnt value=\"{}\" over=\"false\" />",
            escape(&room_uri(&r.domain, &r.guid)),
            msgs.concat(),
            msgs.len()
        )
    }
}

impl Conferencing {
    /// The rooms, after a change by the administrator or at start. Rooms keep their joined
    /// endpoints and history; endpoints of users who may no longer join leave the room.
    pub fn load_rooms(&mut self, records: Vec<RoomRecord>) {
        let before: Vec<String> = self.pchat.rooms.keys().cloned().collect();
        for g in before {
            self.touch(&g);
        }
        let max = self.cfg.max_rooms;
        let mut rooms: HashMap<String, Room> = HashMap::new();
        for r in records.into_iter().take(max) {
            if !self
                .cfg
                .domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&r.domain))
            {
                continue;
            }
            let old = self.pchat.rooms.remove(&r.guid);
            let (last, history, joined) = match old {
                Some(o) => (o.last_chat_id.max(r.last_chat_id), o.history, o.joined),
                None => (r.last_chat_id, VecDeque::new(), BTreeSet::new()),
            };
            let joined = joined
                .into_iter()
                .filter(|(a, _)| permissions(&r, a) & PERM_JOIN != 0)
                .collect();
            rooms.insert(
                r.guid.clone(),
                Room {
                    last_chat_id: last,
                    history,
                    joined,
                    rec: r,
                },
            );
        }
        for ((aor, epid), s) in &mut self.pchat.sessions {
            s.rooms.retain(|g| {
                rooms
                    .get(g)
                    .is_some_and(|r| r.joined.contains(&(aor.clone(), epid.clone())))
            });
        }
        self.pchat.rooms = rooms;
        let known: BTreeSet<String> = self.pchat.rooms.keys().cloned().collect();
        self.pchat.remote.retain(|g, _| known.contains(g));
        self.pchat.touched.retain(|g, _| known.contains(g));
    }

    /// Stored chats for the history (oldest first per room is not required).
    pub fn load_chats(&mut self, chats: Vec<ChatRecord>) {
        let keep = self.cfg.chat_history_kept;
        for c in chats {
            let Some(room) = self.pchat.rooms.get_mut(&c.room) else {
                continue;
            };
            if room.history.iter().any(|h| h.chat_id == c.chat_id) {
                continue;
            }
            room.last_chat_id = room.last_chat_id.max(c.chat_id);
            let at = room
                .history
                .iter()
                .position(|h| h.chat_id > c.chat_id)
                .unwrap_or(room.history.len());
            room.history.insert(at, c);
            while room.history.len() > keep {
                room.history.pop_front();
            }
        }
    }

    /// In a cluster: tells which rooms this node owns. The owner gives each chat its ID and
    /// time, keeps it in the store and hands it to every other node; the other nodes send it
    /// the chats of their users ([`Out::ChatToOwner`]) and take its chats for their history
    /// and joined endpoints ([`Conferencing::chat_from_owner`]).
    /// The Join Manager's `https://host:port` (join-url of new and loaded conferences).
    pub fn set_join_url_base(&mut self, base: Option<String>) {
        self.cfg.join_url_base = base;
    }

    pub fn join_url_base(&self) -> Option<String> {
        self.cfg.join_url_base.clone()
    }

    pub fn set_room_owner(&mut self, here: RoomHere) {
        self.pchat.here = Some(here);
    }

    fn owned_here(&self, domain: &str, guid: &str) -> bool {
        self.pchat
            .here
            .as_ref()
            .is_none_or(|f| f(&room_uri(domain, guid)))
    }

    /// A chat of a user at home on another node for a room owned here (`chat_id` and `at`
    /// are not taken). The sending node checked the user's endpoint; the room's rules are
    /// checked again here (SRV-SR-22).
    pub fn chat_from_node(
        &mut self,
        c: ChatRecord,
        origin: (u64, u64),
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let mut out = Vec::new();
        let Some(author) = c3p::aor_of(&c.author) else {
            return out;
        };
        let text = chat_text(&c.text);
        if text.trim().is_empty() || text.len() > MESSAGE_LIMIT || origin.0 == 0 || origin.1 == 0 {
            return out;
        }
        let Some(room) = self.pchat.rooms.get(&c.room) else {
            return out;
        };
        // Owned elsewhere by now (the partition map moved): dropped, as a lost INFO.
        if !self.owned_here(&room.rec.domain, &c.room) {
            return out;
        }
        if !may_chat(&room.rec, &author) {
            out.push(refused(&author, &c.room, "chat without permission"));
            return out;
        }
        self.accept_chat(&c.room, author, c.alert, text, origin, now, rng, &mut out);
        out
    }

    /// The records of the rooms known here.
    pub(crate) fn room_records(&self) -> Vec<RoomRecord> {
        self.pchat.rooms.values().map(|r| r.rec.clone()).collect()
    }

    /// The `ma-chan` URI of a room known here (its owner node is the home of this URI).
    pub fn room_uri_of(&self, guid: &str) -> Option<String> {
        self.pchat
            .rooms
            .get(guid)
            .map(|r| room_uri(&r.rec.domain, guid))
    }

    /// A chat the owner of its room accepted: kept for the history and sent to the endpoints
    /// joined here. A chat already known (the same chat ID) is not sent twice.
    pub fn chat_from_owner(
        &mut self,
        c: ChatRecord,
        origin: (u64, u64),
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let keep = self.cfg.chat_history_kept;
        let Some(room) = self.pchat.rooms.get_mut(&c.room) else {
            return Vec::new();
        };
        if c.chat_id == 0
            || c.text.len() > MESSAGE_LIMIT
            || room.history.iter().any(|h| h.chat_id == c.chat_id)
            || c3p::aor_of(&c.author).as_deref() != Some(c.author.as_str())
        {
            return Vec::new();
        }
        room.last_chat_id = room.last_chat_id.max(c.chat_id);
        let at = room
            .history
            .iter()
            .position(|h| h.chat_id > c.chat_id)
            .unwrap_or(room.history.len());
        room.history.insert(at, c.clone());
        while room.history.len() > keep {
            room.history.pop_front();
        }
        let (attrs, inner) = grpchat_xml(&room.rec.domain, &c, Some(origin));
        let to: Vec<(String, String)> = room.joined.iter().cloned().collect();
        let mut out = Vec::new();
        for k in to {
            let prim = Prim {
                name: "grpchat",
                id: "grpchat".to_string(),
                attrs: attrs.clone(),
                inner: inner.clone(),
            };
            out.extend(self.pchat_send(&k, vec![prim], now, rng));
        }
        out
    }

    /// The users joined to room `guid` on this node.
    fn local_users(&self, guid: &str) -> BTreeSet<String> {
        self.pchat
            .rooms
            .get(guid)
            .map(|r| r.joined.iter().map(|(a, _)| a.clone()).collect())
            .unwrap_or_default()
    }

    /// The participants of room `guid`: joined here or on another node.
    fn room_participants(&self, guid: &str) -> BTreeSet<String> {
        let mut p = self.local_users(guid);
        if let Some(nodes) = self.pchat.remote.get(guid) {
            for users in nodes.values() {
                p.extend(users.iter().cloned());
            }
        }
        p
    }

    /// Notes the participants of `guid` before a change (once until the next flush).
    fn touch(&mut self, guid: &str) {
        if self.pchat.touched.contains_key(guid) || !self.pchat.rooms.contains_key(guid) {
            return;
        }
        let before = (self.room_participants(guid), self.local_users(guid));
        self.pchat.touched.insert(guid.to_string(), before);
    }

    /// After changes: the other nodes learn who is joined here ([`Out::RoomUsersToNodes`]),
    /// and the endpoints joined here learn who came (ntc:join) and who left (ntc:part) –
    /// [MS-XCCOSIP] 20240820 §2.2.2.2.5, pp. 40–41 (example of ntc:join); the client's handling
    /// §3.1.15.5, pp. 57–58. At most [`MAX_NOTICES`] notices per endpoint and change.
    pub(crate) fn pchat_flush(&mut self, now: u64, rng: &mut dyn Random) -> Vec<Out> {
        let touched = std::mem::take(&mut self.pchat.touched);
        let clustered = self.pchat.here.is_some();
        let mut out = Vec::new();
        for (g, (p_before, l_before)) in touched {
            let (p_now, l_now) = (self.room_participants(&g), self.local_users(&g));
            if clustered && l_now != l_before {
                out.push(Out::RoomUsersToNodes(
                    g.clone(),
                    l_now.into_iter().collect(),
                ));
            }
            let Some(room) = self.pchat.rooms.get(&g) else {
                continue;
            };
            let came: Vec<&String> = p_now.difference(&p_before).collect();
            let left: Vec<&String> = p_before.difference(&p_now).collect();
            if came.is_empty() && left.is_empty() {
                continue;
            }
            let domain = room.rec.domain.clone();
            let uri = room_uri(&domain, &g);
            let mut sends = Vec::new();
            for k in &room.joined {
                let mut prims = Vec::new();
                for u in came.iter().filter(|u| ***u != k.0) {
                    let perms = permissions(&room.rec, u);
                    prims.push(Prim {
                        name: "ntc",
                        id: "ntc:join".to_string(),
                        attrs: String::new(),
                        inner: format!(
                            "<data>{}<aib key=\"{perms}\" value=\"{}\" domain=\"{}\" /></uib></data>",
                            uib_open(u),
                            escape(&g),
                            escape(&domain)
                        ),
                    });
                }
                for u in &left {
                    prims.push(Prim {
                        name: "ntc",
                        id: "ntc:part".to_string(),
                        attrs: String::new(),
                        inner: format!(
                            "<data><chanib uri=\"{}\" overridemembers=\"false\" behavior=\"UNSET\" topic=\"\" disabled=\"false\">{}</chanib></data>",
                            escape(&uri),
                            uib(u, None, None)
                        ),
                    });
                }
                prims.truncate(MAX_NOTICES);
                if !prims.is_empty() {
                    sends.push((k.clone(), prims));
                }
            }
            for (k, prims) in sends {
                out.extend(self.pchat_send(&k, prims, now, rng));
            }
        }
        out
    }

    /// Who is joined to room `guid` on the node `node` (all of them, replacing what it said
    /// before); an unknown room or a bad address is left out.
    pub fn room_users_from_node(
        &mut self,
        node: u64,
        guid: &str,
        users: Vec<String>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        if !self.pchat.rooms.contains_key(guid) {
            return Vec::new();
        }
        let max = self.cfg.max_room_endpoints;
        let users: BTreeSet<String> = users
            .into_iter()
            .filter(|u| c3p::aor_of(u).as_deref() == Some(u.as_str()))
            .take(max)
            .collect();
        self.touch(guid);
        let nodes = self.pchat.remote.entry(guid.to_string()).or_default();
        if users.is_empty() {
            nodes.remove(&node);
        } else {
            nodes.insert(node, users);
        }
        if nodes.is_empty() {
            self.pchat.remote.remove(guid);
        }
        self.pchat_flush(now, rng)
    }

    /// The node `node` is gone (its link closed): its users leave every room.
    pub fn node_gone(&mut self, node: u64, now: u64, rng: &mut dyn Random) -> Vec<Out> {
        let rooms: Vec<String> = self
            .pchat
            .remote
            .iter()
            .filter(|(_, n)| n.contains_key(&node))
            .map(|(g, _)| g.clone())
            .collect();
        for g in rooms {
            self.touch(&g);
            if let Some(n) = self.pchat.remote.get_mut(&g) {
                n.remove(&node);
                if n.is_empty() {
                    self.pchat.remote.remove(&g);
                }
            }
        }
        self.pchat_flush(now, rng)
    }

    /// Who is joined here, per room with anybody joined (for a node that (re)connects).
    pub fn room_users(&self) -> Vec<(String, Vec<String>)> {
        let mut v: Vec<(String, Vec<String>)> = self
            .pchat
            .rooms
            .keys()
            .map(|g| {
                (
                    g.clone(),
                    self.local_users(g).into_iter().collect::<Vec<_>>(),
                )
            })
            .filter(|(_, u)| !u.is_empty())
            .collect();
        v.sort();
        v
    }

    /// Rooms and joined endpoints, for metrics.
    pub fn rooms(&self) -> (usize, usize) {
        let joined = self.pchat.rooms.values().map(|r| r.joined.len()).sum();
        (self.pchat.rooms.len(), joined)
    }

    /// A request to the pool or channel server URI of `t.organizer`.
    pub(crate) fn pchat_request(
        &mut self,
        t: &Target,
        method: &str,
        msg: &Message,
        who: &Requester<'_>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        if !self.cfg.persistent_chat {
            return vec![Out::Reply(reply(msg, 404, "Not Found", None))];
        }
        let key = (who.aor.to_ascii_lowercase(), who.epid.to_string());
        let in_dialog = msg
            .to()
            .ok()
            .flatten()
            .and_then(|t| t.param("tag").map(str::to_string));
        if in_dialog.is_some() {
            let matches = self
                .pchat
                .sessions
                .get(&key)
                .is_some_and(|s| s.dlg.matches(msg));
            if !matches {
                return vec![Out::Reply(reply(
                    msg,
                    481,
                    "Call/Transaction Does Not Exist",
                    None,
                ))];
            }
            return match method {
                "INFO" => self.pchat_info(&key, msg, now, rng),
                "BYE" => {
                    self.pchat_drop(&key);
                    vec![Out::Reply(reply(msg, 200, "OK", None))]
                }
                // A re-INVITE or UPDATE refreshes the session: the same answer.
                "INVITE" | "UPDATE" => {
                    let tag = in_dialog.unwrap_or_default();
                    let mut ok = reply(msg, 200, "OK", Some(&tag));
                    if let Some(s) = self.pchat.sessions.get(&key) {
                        ok.push_header("Contact", &format!("<{}>", s.local));
                    }
                    ok.push_header("Content-Type", "application/sdp");
                    ok.body = chat_answer().into_bytes();
                    vec![Out::Reply(ok)]
                }
                _ => vec![Out::Reply(allow(msg, "INVITE, ACK, BYE, INFO, UPDATE"))],
            };
        }
        if method != "INVITE" {
            return vec![Out::Reply(allow(msg, "INVITE"))];
        }
        // Only the user's own pool and channel server (SRV-SR-22).
        if t.organizer != key.0 {
            return vec![
                Out::Audit(Audit::ChatRefused {
                    aor: who.aor.to_string(),
                    room: String::new(),
                    why: "another user's chat server",
                }),
                Out::Reply(reply(msg, 403, "Forbidden", None)),
            ];
        }
        if im_formats(&msg.body).is_none() {
            return vec![Out::Reply(reply(msg, 488, "Not Acceptable Here", None))];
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
        // One dialog per endpoint: a new one replaces the old (the client ends the pool
        // dialog before it opens the channel server dialog, §3.1.3.5, p. 46).
        self.pchat_drop(&key);
        if self.pchat.sessions.len() >= self.cfg.max_chat_sessions {
            return vec![Out::Reply(reply(msg, 503, "Service Unavailable", None))];
        }
        let pool = t.kind == Kind::ChatPool;
        let local = if pool {
            pool_uri(&t.organizer)
        } else {
            server_uri(&t.organizer)
        };
        let tag = random_hex(rng);
        self.pchat.sessions.insert(
            key,
            Session {
                dlg: Dlg {
                    call_id,
                    remote_tag,
                    local_tag: tag.clone(),
                    target: contact,
                    remote: from,
                    cseq: 0,
                },
                local: local.clone(),
                pool,
                rooms: BTreeSet::new(),
            },
        );
        let mut ok = reply(msg, 200, "OK", Some(&tag));
        ok.push_header("Contact", &format!("<{local}>"));
        ok.push_header("Allow", "INVITE, ACK, BYE, INFO, UPDATE");
        ok.push_header("Content-Type", "application/sdp");
        ok.body = chat_answer().into_bytes();
        vec![Out::Reply(ok)]
    }

    /// The endpoint's dialog ends: it leaves its rooms.
    fn pchat_drop(&mut self, key: &(String, String)) {
        if let Some(s) = self.pchat.sessions.remove(key) {
            for g in s.rooms {
                self.touch(&g);
                if let Some(r) = self.pchat.rooms.get_mut(&g) {
                    r.joined.remove(key);
                }
            }
        }
    }

    /// An INFO with an XCCOS document: 200 (the delivery status), then the replies in an INFO of
    /// ours; chats go to every endpoint joined to the room.
    fn pchat_info(
        &mut self,
        key: &(String, String),
        msg: &Message,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Out> {
        let doc = std::str::from_utf8(&msg.body)
            .ok()
            .filter(|b| b.len() <= MAX_DOCUMENT)
            .and_then(|b| parse(b, &limits()).ok())
            .filter(|r| r.name == "xccos" && r.namespace.as_deref() == Some(NS));
        let Some(doc) = doc else {
            return vec![Out::Reply(reply(msg, 400, "Bad Request", None))];
        };
        let envid = doc
            .attr("envid")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let mut out = vec![Out::Reply(reply(msg, 200, "OK", None))];
        let mut prims = Vec::new();
        for p in doc.elements().take(MAX_PRIMITIVES) {
            let seq = p
                .attr("seqid")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(0);
            match p.name.as_str() {
                "cmd" => prims.extend(self.pchat_command(key, p, (envid, seq), now, &mut out)),
                "grpchat" => {
                    if let Err(code) = self.pchat_chat(key, p, (envid, seq), now, rng, &mut out) {
                        prims.push(Prim::error((envid, seq), code));
                    }
                }
                // Only commands and chats come from a client (§2.2.2.2.1, pp. 35–36).
                _ => prims.push(Prim::error((envid, seq), 400)),
            }
        }
        if !prims.is_empty() {
            out.extend(self.pchat_send(key, prims, now, rng));
        }
        out
    }

    /// Our INFO with `prims` to the endpoint `key`.
    fn pchat_send(
        &mut self,
        key: &(String, String),
        prims: Vec<Prim>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Option<Out> {
        self.pchat.next_envid = self.pchat.next_envid.wrapping_add(1).max(1);
        let envid = self.pchat.next_envid;
        let s = self.pchat.sessions.get_mut(key)?;
        let mut body = format!("<xccos ver=\"1\" envid=\"{envid}\" xmlns=\"{NS}\">");
        for (i, p) in prims.iter().enumerate() {
            body.push_str(&format!(
                "<{n} id=\"{}\" seqid=\"{}\"{}>{}</{n}>",
                escape(&p.id),
                i.saturating_add(1),
                p.attrs,
                p.inner,
                n = p.name
            ));
        }
        body.push_str("</xccos>");
        s.dlg.cseq = s.dlg.cseq.saturating_add(1);
        let branch = format!("{BRANCH}{}", random_hex(rng));
        let mut m = in_dialog_request(&self.cfg, "INFO", &s.local, &s.dlg, &branch);
        m.push_header("Content-Type", "text/plain");
        m.body = body.into_bytes();
        if let Some(tx) = TxKey::of(&m) {
            if self.pchat.pending.len() < self.cfg.max_chat_sessions.saturating_mul(4) {
                self.pchat
                    .pending
                    .insert(branch, (key.0.clone(), key.1.clone(), now, tx));
            }
        }
        Some(Out::Send {
            aor: key.0.clone(),
            epid: key.1.clone(),
            msg: m,
        })
    }

    /// One command (§2.2.2.2.2, pp. 36–37): its replies, or an error for what we do not
    /// implement (§3.2.1.5, p. 64).
    fn pchat_command(
        &mut self,
        key: &(String, String),
        cmd: &Element,
        id: (u64, u64),
        now: u64,
        out: &mut Vec<Out>,
    ) -> Vec<Prim> {
        let name = cmd.attr("id").unwrap_or("").trim().to_string();
        let data = cmd.child("data");
        let aor = key.0.clone();
        let domain = aor
            .rsplit_once('@')
            .map(|(_, d)| d.to_string())
            .unwrap_or_default();
        match name.as_str() {
            // §3.1.3.5 (p. 46): the channel server URI in a uib.
            "cmd:requri" => vec![Prim::reply(
                "rpl:requri",
                id,
                200,
                Some(uib(&server_uri(&aor), None, None)),
            )],
            "cmd:getserverinfo" => {
                let Some(sib) = data.and_then(|d| d.child("sib")) else {
                    return vec![Prim::error(id, 400)];
                };
                let asked = sib
                    .attr("infoType")
                    .and_then(|v| v.trim().parse::<u32>().ok())
                    .unwrap_or(0);
                vec![Prim::reply(
                    "rpl:getserverinfo",
                    id,
                    200,
                    Some(self.server_info(&domain, asked, now)),
                )]
            }
            "cmd:getassociations" => {
                let Some(a) = data.and_then(|d| d.child("association")) else {
                    return vec![Prim::error(id, 400)];
                };
                let manager = match a.attr("type").map(str::trim) {
                    Some("MEMBER") => false,
                    Some("MANAGER") => true,
                    _ => return vec![Prim::error(id, 400)],
                };
                let max = a
                    .attr("maxResult")
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(MAX_ASSOCIATIONS)
                    .min(MAX_ASSOCIATIONS);
                let mut rooms: Vec<&Room> = self
                    .pchat
                    .rooms
                    .values()
                    .filter(|r| {
                        let p = permissions(&r.rec, &aor);
                        if manager {
                            p & PERM_MANAGE != 0
                        } else {
                            p & PERM_JOIN != 0
                        }
                    })
                    .collect();
                rooms.sort_by(|a, b| a.rec.name.cmp(&b.rec.name));
                let list: String = rooms
                    .iter()
                    .take(max)
                    .map(|r| r.chanib(None, &BTreeSet::new()))
                    .collect();
                vec![Prim::reply(
                    "rpl:getassociations",
                    id,
                    200,
                    Some(format!(
                        "<association domain=\"{}\" type=\"{}\">{list}</association>",
                        escape(&domain),
                        if manager { "MANAGER" } else { "MEMBER" }
                    )),
                )]
            }
            "cmd:bjoin" => self.bjoin(key, data, id, out),
            "cmd:join" => {
                let guid = data
                    .and_then(|d| d.child("chanid"))
                    .and_then(|c| c.attr("value"))
                    .and_then(checked_guid);
                let Some(guid) = guid else {
                    return vec![Prim::error(id, 400)];
                };
                if !self.join_room(key, &guid, out) {
                    return vec![Prim::error(id, 403)];
                }
                let present = self.room_participants(&guid);
                let Some(room) = self.pchat.rooms.get(&guid) else {
                    return vec![Prim::error(id, 403)];
                };
                let users: Vec<String> = present.iter().cloned().collect();
                let mut d = room.chanib(Some(&users), &present);
                for (i, u) in users.iter().enumerate() {
                    d.push_str(&uib(u, Some(i), None));
                }
                vec![Prim::reply("rpl:join", id, 200, Some(d))]
            }
            "cmd:part" => {
                if let Some(g) = self.room_of(data) {
                    self.touch(&g);
                    if let Some(r) = self.pchat.rooms.get_mut(&g) {
                        r.joined.remove(key);
                    }
                    if let Some(s) = self.pchat.sessions.get_mut(key) {
                        s.rooms.remove(&g);
                    }
                }
                vec![Prim::reply("rpl:part", id, 200, None)]
            }
            "cmd:chansrch" => self.chansrch(&aor, data, id),
            "cmd:updatenode" => self.updatenode(&aor, data, id, now, out),
            "cmd:bcbydate" => self.bcbydate(&aor, data, id, out),
            "cmd:bccontext" => {
                let Some(g) = self.room_of(data) else {
                    return vec![Prim::error(id, 400)];
                };
                let Some(cnt) = data
                    .and_then(|d| d.child("bcq"))
                    .and_then(|b| b.child("last"))
                    .and_then(|l| l.attr("cnt"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                else {
                    return vec![Prim::error(id, 400)];
                };
                match self.pchat.rooms.get(&g) {
                    Some(r) if permissions(&r.rec, &aor) & PERM_HISTORY != 0 => {
                        vec![Prim::reply(
                            "rpl:bccontext",
                            id,
                            200,
                            Some(r.backchat(cnt.min(MAX_BACKCHAT))),
                        )]
                    }
                    _ => {
                        out.push(refused(&aor, &g, "history without permission"));
                        vec![Prim::error(id, 403)]
                    }
                }
            }
            // §3.2.7.5 (pp. 70–71).
            "cmd:getroomperms" => {
                let Some(g) = self.room_of(data) else {
                    return vec![Prim::error(id, 400)];
                };
                match self.pchat.rooms.get(&g) {
                    Some(r) if permissions(&r.rec, &aor) & PERM_VIEW != 0 => {
                        let p = permissions(&r.rec, &aor);
                        vec![Prim::reply(
                            "rpl:getroomperms",
                            id,
                            200,
                            Some(format!(
                                "<chanib uri=\"{}\">{}</chanib>",
                                escape(&room_uri(&r.rec.domain, &r.rec.guid)),
                                uib(&aor, None, Some(p))
                            )),
                        )]
                    }
                    _ => vec![Prim::error(id, 403)],
                }
            }
            _ => vec![Prim::error(id, 501)],
        }
    }

    /// The room a `chanib uri` names, if it is one of our domains.
    fn room_of(&self, data: Option<&Element>) -> Option<String> {
        let uri = data?.child("chanib")?.attr("uri")?;
        let (domain, guid) = parse_room_uri(uri)?;
        self.cfg
            .domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&domain))
            .then_some(guid)
    }

    /// The sib of getserverinfo: the bits asked for that we can answer (§2.2.2.1.10, p. 23;
    /// §3.2.2.5, p. 64).
    fn server_info(&self, domain: &str, asked: u32, now: u64) -> String {
        let mut bits = 0u32;
        let mut attrs = String::new();
        let mut add = |bit: u32, name: &str, value: String| {
            if asked & bit != 0 {
                bits |= bit;
                attrs.push_str(&format!(" {name}=\"{}\"", escape(&value)));
            }
        };
        add(1, "serverTime", xs_datetime(now).unwrap_or_default());
        add(2, "searchLimit", MAX_BACKCHAT.to_string());
        add(32, "messageSizeLimit", MESSAGE_LIMIT.to_string());
        add(64, "storySizeLimit", MESSAGE_LIMIT.to_string());
        add(128, "serverVersion", env!("CARGO_PKG_VERSION").to_string());
        add(512, "displayName", self.cfg.chat_display_name.clone());
        if let Some(u) = &self.cfg.chat_management_url {
            add(1024, "roomManagementUrl", u.clone());
        }
        format!(
            "<sib domain=\"{}\" infoType=\"{bits}\"{attrs} />",
            escape(domain)
        )
    }

    /// Joins endpoint `key` to room `guid` if its user may.
    fn join_room(&mut self, key: &(String, String), guid: &str, out: &mut Vec<Out>) -> bool {
        let max_joined = self.cfg.max_room_endpoints;
        let max_rooms = self.cfg.max_rooms_per_session;
        let Some(s) = self.pchat.sessions.get(key) else {
            return false;
        };
        if s.pool {
            return false;
        }
        let in_rooms = s.rooms.len();
        let Some(r) = self.pchat.rooms.get(guid) else {
            out.push(refused(&key.0, guid, "no such room"));
            return false;
        };
        if permissions(&r.rec, &key.0) & PERM_JOIN == 0 {
            out.push(refused(&key.0, guid, "not a member"));
            return false;
        }
        if !r.joined.contains(key) && (r.joined.len() >= max_joined || in_rooms >= max_rooms) {
            return false;
        }
        self.touch(guid);
        if let Some(r) = self.pchat.rooms.get_mut(guid) {
            r.joined.insert(key.clone());
        }
        if let Some(s) = self.pchat.sessions.get_mut(key) {
            s.rooms.insert(guid.to_string());
        }
        true
    }

    /// cmd:updatenode (§3.2.8.5, pp. 71–72; the client's side §3.1.17, pp. 60–61): a manager
    /// changes name, description, behavior, disabled, the visibility (OPEN: everybody of the
    /// domain may join; SCOPED or PRIVATE: only the role lists) and the role lists (prins with
    /// verb A, R or X, §2.2.2.1.12–14, p. 25; user principals only). The change is stored and
    /// announced ([`Persist::Room`]). Name unique per domain, at least one manager left, and a
    /// disabled room only enabled again by an administrator (its permissions are none) – ours.
    fn updatenode(
        &mut self,
        aor: &str,
        data: Option<&Element>,
        id: (u64, u64),
        now: u64,
        out: &mut Vec<Out>,
    ) -> Vec<Prim> {
        // Rules 1, 2 and 4: data, chanib, a room URI of ours.
        let Some(c) = data.and_then(|d| d.child("chanib")) else {
            return vec![Prim::error(id, 400)];
        };
        let Some(g) = self.room_of(data) else {
            return vec![Prim::error(id, 400)];
        };
        let Some(room) = self.pchat.rooms.get(&g) else {
            return vec![Prim::error(id, 404)];
        };
        // Rule 5: permission (rule 3, a known user: the session is authenticated).
        if permissions(&room.rec, aor) & PERM_MANAGE == 0 {
            out.push(refused(aor, &g, "change without permission"));
            return vec![Prim::error(id, 403)];
        }
        // Rule 6: the attributes the client must set (§3.1.17.3).
        let (Some(name), Some(description), Some(behavior), Some(disabled)) = (
            c.attr("name").map(str::trim),
            c.attr("description"),
            c.attr("behavior").and_then(|b| Behavior::parse(b.trim())),
            c.attr("disabled").map(str::trim),
        ) else {
            return vec![Prim::error(id, 400)];
        };
        let disabled = match disabled {
            v if v.eq_ignore_ascii_case("true") => true,
            v if v.eq_ignore_ascii_case("false") => false,
            _ => return vec![Prim::error(id, 400)],
        };
        let text_ok = |t: &str, max: usize| t.len() <= max && !t.chars().any(char::is_control);
        if name.is_empty()
            || !text_ok(name, MAX_ROOM_NAME)
            || !text_ok(description, MAX_ROOM_DESCRIPTION)
        {
            return vec![Prim::error(id, 400)];
        }
        let mut rec = room.rec.clone();
        rec.name = name.to_string();
        rec.description = description.to_string();
        rec.behavior = behavior;
        rec.disabled = disabled;
        if let Some(v) = c
            .children_named("info")
            .find(|i| i.attr("id") == Some("urn:parlano:ma:info:visibility"))
        {
            rec.open = match v.text().trim() {
                "OPEN" => true,
                "SCOPED" | "PRIVATE" => false,
                _ => return vec![Prim::error(id, 400)],
            };
        }
        for (list, role) in [
            (&mut rec.members, "members"),
            (&mut rec.managers, "managers"),
            (&mut rec.presenters, "presenters"),
        ] {
            if let Some(l) = c.child(role) {
                if let Err(code) = self.apply_roles(list, l) {
                    return vec![Prim::error(id, code)];
                }
            }
        }
        if rec.managers.is_empty() {
            return vec![Prim::error(id, 409)];
        }
        let taken = self.pchat.rooms.values().any(|r| {
            r.rec.guid != g
                && r.rec.domain.eq_ignore_ascii_case(&rec.domain)
                && r.rec.name.trim().to_lowercase() == rec.name.to_lowercase()
        });
        if taken {
            return vec![Prim::error(id, 409)];
        }
        rec.updated = now;
        // Rule 7: the room changes here at once (joined users who lost it leave), the store
        // and the other nodes follow; the answer waits for the store (SRV-SR-38).
        let previous = room.rec.clone();
        let records: Vec<RoomRecord> = self
            .pchat
            .rooms
            .values()
            .map(|r| {
                if r.rec.guid == g {
                    rec.clone()
                } else {
                    r.rec.clone()
                }
            })
            .collect();
        self.load_rooms(records);
        out.push(Out::Audit(Audit::RoomChanged {
            aor: aor.to_string(),
            room: g.clone(),
        }));
        out.push(Out::Persist(Persist::Room {
            room: Box::new(rec.clone()),
            previous: Box::new(previous),
        }));
        // Rules 8 to 12: the resulting room with its role lists.
        let present = self.room_participants(&g);
        let Some(room) = self.pchat.rooms.get(&g) else {
            return vec![Prim::error(id, 500)];
        };
        let mut d = room.chanib(None, &present);
        let lists: String = [
            ("members", &rec.members),
            ("managers", &rec.managers),
            ("presenters", &rec.presenters),
        ]
        .iter()
        .map(|(n, l)| {
            let u: String = l.iter().map(|a| uib(a, None, None)).collect();
            format!("<{n}>{u}</{n}>")
        })
        .collect();
        if let Some(i) = d.rfind("</chanib>") {
            d.insert_str(i, &lists);
        }
        vec![Prim::reply("rpl:updatenode", id, 200, Some(d))]
    }

    /// One role list of cmd:updatenode applied: 400 for a bad entry, 501 for a group.
    fn apply_roles(&self, list: &mut Vec<String>, l: &Element) -> Result<(), u16> {
        let mut replaced = false;
        for p in l
            .children_named("prins")
            .take(MAX_ROLE_USERS.saturating_add(1))
        {
            if p.child("gib").is_some() {
                return Err(501);
            }
            let u = p
                .child("uib")
                .and_then(|u| u.attr("uri"))
                .map(str::trim)
                .filter(|u| c3p::aor_of(u).as_deref() == Some(*u))
                .filter(|u| {
                    u.rsplit_once('@').is_some_and(|(_, d)| {
                        self.cfg.domains.iter().any(|x| x.eq_ignore_ascii_case(d))
                    })
                })
                .ok_or(400u16)?;
            match p.attr("verb").map(str::trim) {
                Some("A") => {
                    if !list.iter().any(|x| x.eq_ignore_ascii_case(u)) {
                        list.push(u.to_string());
                    }
                }
                Some("R") => list.retain(|x| !x.eq_ignore_ascii_case(u)),
                // X: the list is the X entries (with the A entries after them).
                Some("X") => {
                    if !replaced {
                        list.clear();
                        replaced = true;
                    }
                    if !list.iter().any(|x| x.eq_ignore_ascii_case(u)) {
                        list.push(u.to_string());
                    }
                }
                _ => return Err(400),
            }
        }
        if list.len() > MAX_ROLE_USERS {
            return Err(400);
        }
        Ok(())
    }

    /// cmd:chansrch: rooms whose name (with `extended`, also description) contains the
    /// criteria, case ignored; only rooms the user may join. The client's side and the reply are
    /// documented ([MS-XCCOSIP] 20240820 §3.1.9, pp. 51–52; example §4.4, p. 76); the matching
    /// rule is ours (inference: no server rule is given).
    fn chansrch(&self, aor: &str, data: Option<&Element>, id: (u64, u64)) -> Vec<Prim> {
        let Some(q) = data.and_then(|d| d.child("qib")) else {
            return vec![Prim::error(id, 400)];
        };
        if !q
            .attr("qtype")
            .is_some_and(|t| t.trim().eq_ignore_ascii_case("BYNAME"))
        {
            return vec![Prim::error(id, 501)];
        }
        let words = q.attr("criteria").unwrap_or("").trim().to_lowercase();
        let extended = q
            .attr("extended")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
        let mut hits: Vec<&Room> = self
            .pchat
            .rooms
            .values()
            .filter(|r| permissions(&r.rec, aor) & PERM_JOIN != 0)
            .filter(|r| {
                r.rec.name.to_lowercase().contains(&words)
                    || (extended && r.rec.description.to_lowercase().contains(&words))
            })
            .collect();
        hits.sort_by(|a, b| a.rec.name.cmp(&b.rec.name));
        let over = hits.len() > MAX_SEARCH;
        let list: String = hits
            .iter()
            .take(MAX_SEARCH)
            .map(|r| r.chanib(None, &self.room_participants(&r.rec.guid)))
            .collect();
        vec![Prim::reply(
            "rpl:chansrch",
            id,
            200,
            Some(format!(
                "{list}<cnt value=\"{}\" over=\"{over}\" />",
                hits.len().min(MAX_SEARCH)
            )),
        )]
    }

    /// cmd:bcbydate: chats of one room (the history this node keeps) by words, authors and date
    /// range, newest first. The request and the reply are documented ([MS-XCCOSIP] 20240820
    /// §3.1.8, pp. 50–51; §2.2.2.1.18; example §4.5, pp. 76–77); the matching rule (OR or AND
    /// over words and authors, case ignored unless `matchcase`) is ours (inference).
    fn bcbydate(
        &self,
        aor: &str,
        data: Option<&Element>,
        id: (u64, u64),
        out: &mut Vec<Out>,
    ) -> Vec<Prim> {
        let Some(bcs) = data.and_then(|d| d.child("bcs")) else {
            return vec![Prim::error(id, 400)];
        };
        let Some(g) = bcs
            .child("cib")
            .or_else(|| bcs.child("chanib"))
            .and_then(|c| c.attr("uri"))
            .and_then(parse_room_uri)
            .filter(|(d, _)| self.cfg.domains.iter().any(|x| x.eq_ignore_ascii_case(d)))
            .map(|(_, g)| g)
        else {
            return vec![Prim::error(id, 400)];
        };
        let Some(room) = self.pchat.rooms.get(&g) else {
            return vec![Prim::error(id, 404)];
        };
        if permissions(&room.rec, aor) & PERM_HISTORY == 0 {
            out.push(refused(aor, &g, "search without permission"));
            return vec![Prim::error(id, 403)];
        }
        let flag = |n: &str| {
            bcs.child(n)
                .is_some_and(|e| e.text().trim().eq_ignore_ascii_case("true"))
        };
        let case = flag("matchcase");
        let all = bcs
            .attr("cmp")
            .is_some_and(|c| c.trim().eq_ignore_ascii_case("AND"));
        let limit = bcs
            .child("limit")
            .and_then(|l| l.attr("cnt"))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(MAX_SEARCH)
            .min(MAX_SEARCH);
        let fold = |t: &str| {
            if case {
                t.to_string()
            } else {
                t.to_lowercase()
            }
        };
        let words: Vec<String> = bcs
            .children_named("text")
            .map(|t| fold(t.text().trim()))
            .filter(|t| !t.is_empty())
            .take(MAX_SEARCH_TERMS)
            .collect();
        let authors: Vec<String> = bcs
            .children_named("uib")
            .filter_map(|u| u.attr("uri"))
            .map(|u| u.trim().to_lowercase())
            .take(MAX_SEARCH_TERMS)
            .collect();
        let date = bcs.child("date");
        let from = date
            .and_then(|d| d.attr("from"))
            .map(|v| parse_xs_datetime(v).unwrap_or(0))
            .unwrap_or(0);
        let to = date
            .and_then(|d| d.attr("to"))
            .and_then(parse_xs_datetime)
            .unwrap_or(u64::MAX);
        let tests = words.len().saturating_add(authors.len());
        let hits: Vec<&ChatRecord> = room
            .history
            .iter()
            .rev()
            .filter(|c| c.at >= from && c.at <= to)
            .filter(|c| {
                if tests == 0 {
                    return true;
                }
                let text = fold(&c.text);
                let author = c.author.to_lowercase();
                let n = words.iter().filter(|w| text.contains(w.as_str())).count()
                    + authors.iter().filter(|a| **a == author).count();
                if all {
                    n == tests
                } else {
                    n > 0
                }
            })
            .collect();
        let over = hits.len() > limit;
        let msgs: String = hits
            .iter()
            .take(limit)
            .map(|c| {
                let (attrs, inner) = grpchat_xml(&room.rec.domain, c, None);
                format!("<msg id=\"grpchat\"{attrs}>{inner}</msg>")
            })
            .collect();
        vec![Prim::reply(
            "rpl:bc",
            id,
            200,
            Some(format!(
                "<chanib uri=\"{}\">{msgs}</chanib><cnt value=\"{}\" over=\"{over}\" />",
                escape(&room_uri(&room.rec.domain, &g)),
                hits.len().min(limit)
            )),
        )]
    }

    /// cmd:bjoin (§3.2.3.5, pp. 66–67).
    fn bjoin(
        &mut self,
        key: &(String, String),
        data: Option<&Element>,
        id: (u64, u64),
        out: &mut Vec<Out>,
    ) -> Vec<Prim> {
        let Some(data) = data else {
            return vec![Prim::error(id, 400)];
        };
        let mut wanted: Vec<(String, usize)> = Vec::new();
        for c in data.children_named("chanid").take(MAX_JOIN) {
            // The key "is the number of backchat messages" (step 4); the client sends 0.
            let n = c
                .attr("key")
                .and_then(|k| k.trim().parse::<usize>().ok())
                .unwrap_or(0)
                .min(MAX_BACKCHAT);
            for v in c.attr("value").unwrap_or("").split(',') {
                if wanted.len() >= MAX_JOIN {
                    break;
                }
                match checked_guid(v) {
                    Some(g) if !wanted.iter().any(|(w, _)| *w == g) => wanted.push((g, n)),
                    Some(_) => {}
                    None => return vec![Prim::error(id, 400)],
                }
            }
        }
        if wanted.is_empty() {
            return vec![Prim::error(id, 400)];
        }
        let domain = key
            .0
            .rsplit_once('@')
            .map(|(_, d)| d.to_string())
            .unwrap_or_default();
        let mut ok: Vec<(String, usize)> = Vec::new();
        let mut failed: Vec<String> = Vec::new();
        for (g, n) in wanted {
            if self.join_room(key, &g, out) {
                ok.push((g, n));
            } else {
                failed.push(g);
            }
        }
        // Step 8: the users joined to any of the rooms, numbered.
        let present: Vec<(String, BTreeSet<String>)> = ok
            .iter()
            .map(|(g, _)| (g.clone(), self.room_participants(g)))
            .collect();
        let users: Vec<String> = present
            .iter()
            .flat_map(|(_, p)| p.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut d = String::new();
        for (g, p) in &present {
            if let Some(r) = self.pchat.rooms.get(g) {
                d.push_str(&r.chanib(Some(&users), p));
            }
        }
        for (i, u) in users.iter().enumerate() {
            d.push_str(&uib(u, Some(i), None));
        }
        // Step 13: one key for every failure, so that a refusal does not tell whether a room
        // exists (design).
        if !failed.is_empty() {
            d.push_str(&format!(
                "<fib key=\"OPERATION_FAILED\" value=\"{}\" domain=\"{}\" />",
                failed.join(","),
                escape(&domain)
            ));
        }
        let mut prims = vec![Prim::reply("rpl:bjoin", id, 200, Some(d))];
        // Step 14: the backchat of each joined room.
        for (g, n) in &ok {
            if let Some(r) = self.pchat.rooms.get(g) {
                prims.push(Prim::reply("rpl:bccontext", id, 200, Some(r.backchat(*n))));
            }
        }
        prims
    }

    /// A chat from a client (§3.2.6.5, pp. 69–70): checked, numbered, kept and sent to every
    /// endpoint joined to the room, the sender's included (example §4.6, p. 77).
    fn pchat_chat(
        &mut self,
        key: &(String, String),
        g: &Element,
        origin: (u64, u64),
        now: u64,
        rng: &mut dyn Random,
        out: &mut Vec<Out>,
    ) -> Result<(), u16> {
        // Step 1: the mandatory attributes.
        for a in ["chanUri", "author", "authdisp", "alert", "chatId", "ts"] {
            if g.attr(a).is_none() {
                return Err(400);
            }
        }
        if origin.0 == 0 || origin.1 == 0 {
            return Err(400);
        }
        let (domain, guid) = g.attr("chanUri").and_then(parse_room_uri).ok_or(400u16)?;
        if !self
            .cfg
            .domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&domain))
        {
            return Err(404);
        }
        // Nobody writes in another's name (SRV-SR-22).
        let author = g.attr("author").and_then(c3p::aor_of);
        if author.as_deref() != Some(key.0.as_str()) {
            out.push(refused(&key.0, &guid, "chat in another user's name"));
            return Err(403);
        }
        let text = chat_text(&g.child("chat").map(|c| c.text()).unwrap_or_default());
        if text.trim().is_empty() {
            return Err(400);
        }
        if text.len() > MESSAGE_LIMIT {
            return Err(413);
        }
        let Some(room) = self.pchat.rooms.get(&guid) else {
            return Err(404);
        };
        if !room.joined.contains(key) || !may_chat(&room.rec, &key.0) {
            out.push(refused(&key.0, &guid, "chat without permission"));
            return Err(403);
        }
        let alert = g.attr("alert").map(str::trim) == Some("true");
        if !self.owned_here(&domain, &guid) {
            // The owner gives the chat its ID and hands it back to every node, this one too.
            out.push(Out::ChatToOwner(
                room_uri(&domain, &guid),
                Box::new(ChatRecord {
                    room: guid,
                    chat_id: 0,
                    author: key.0.clone(),
                    author_name: user_name(&key.0),
                    at: 0,
                    alert,
                    text,
                }),
                origin,
            ));
            return Ok(());
        }
        self.accept_chat(&guid, key.0.clone(), alert, text, origin, now, rng, out);
        Ok(())
    }

    /// Steps 2–8 of §3.2.6.5 (pp. 69–70) on the room's owner: chat ID and time, history,
    /// store, every other node, every endpoint joined here.
    #[allow(clippy::too_many_arguments)]
    fn accept_chat(
        &mut self,
        guid: &str,
        author: String,
        alert: bool,
        text: String,
        origin: (u64, u64),
        now: u64,
        rng: &mut dyn Random,
        out: &mut Vec<Out>,
    ) {
        let keep = self.cfg.chat_history_kept;
        let clustered = self.pchat.here.is_some();
        let Some(room) = self.pchat.rooms.get_mut(guid) else {
            return;
        };
        room.last_chat_id = room.last_chat_id.saturating_add(1);
        let c = ChatRecord {
            room: guid.to_string(),
            chat_id: room.last_chat_id,
            author_name: user_name(&author),
            author,
            at: now,
            alert,
            text,
        };
        room.history.push_back(c.clone());
        while room.history.len() > keep {
            room.history.pop_front();
        }
        let (attrs, inner) = grpchat_xml(&room.rec.domain, &c, Some(origin));
        let to: Vec<(String, String)> = room.joined.iter().cloned().collect();
        if clustered {
            out.push(Out::ChatToNodes(Box::new(c.clone()), origin));
        }
        // Step 7: kept for the history and compliance (encrypted by the store).
        out.push(Out::Persist(Persist::Chat(Box::new(c))));
        // Step 8.
        for k in to {
            let prim = Prim {
                name: "grpchat",
                id: "grpchat".to_string(),
                attrs: attrs.clone(),
                inner: inner.clone(),
            };
            out.extend(self.pchat_send(&k, vec![prim], now, rng));
        }
    }

    /// Whether `msg` answers one of our persistent chat INFOs; an answer that says the endpoint
    /// is gone (404, 408, 410, 480, 481) ends its dialog.
    /// The user a pending chat request with `branch` went to.
    pub(crate) fn pchat_recipient(&self, branch: &str, msg: &Message) -> Option<String> {
        self.pchat
            .pending
            .get(branch)
            .filter(|(_, _, _, tx)| tx.answered_by(msg, None))
            .map(|(a, _, _, _)| a.clone())
    }

    pub(crate) fn pchat_response(&mut self, msg: &Message, code: u16) -> bool {
        let Some(branch) = top_branch(msg) else {
            return false;
        };
        let Some((_, _, _, tx)) = self.pchat.pending.get(&branch) else {
            return false;
        };
        // SRV-SR-46: ours, but not an answer to that request: ignored, nothing changes.
        if !tx.answered_by(msg, None) {
            return true;
        }
        let Some((aor, epid, _, _)) = self.pchat.pending.remove(&branch) else {
            return false;
        };
        if matches!(code, 404 | 408 | 410 | 480 | 481) {
            self.pchat_drop(&(aor, epid));
        }
        true
    }

    pub(crate) fn pchat_gone(&mut self, aor: &str, epid: &str) {
        self.pchat_drop(&(aor.to_ascii_lowercase(), epid.to_string()));
    }

    /// Forgotten requests; chats older than the retention leave the history.
    pub(crate) fn pchat_tick(&mut self, now: u64) {
        self.pchat
            .pending
            .retain(|_, (_, _, sent, _)| sent.saturating_add(PENDING_TTL) > now);
        if let Some(keep) = self.cfg.chat_retention {
            for r in self.pchat.rooms.values_mut() {
                while r
                    .history
                    .front()
                    .is_some_and(|c| c.at.saturating_add(keep) <= now)
                {
                    r.history.pop_front();
                }
            }
        }
    }
}

/// Whether `aor` may post in `room` (joining aside): chat in a NORMAL room, auditorium chat in an
/// AUDITORIUM ([MS-XCCOSIP] 20240820 §2.2.2.1.4, pp. 15–16).
fn may_chat(room: &RoomRecord, aor: &str) -> bool {
    let p = permissions(room, aor);
    match room.behavior {
        Behavior::Normal => p & PERM_CHAT != 0,
        Behavior::Auditorium => p & PERM_AUDITORIUM_CHAT != 0,
    }
}

fn refused(aor: &str, room: &str, why: &'static str) -> Out {
    Out::Audit(Audit::ChatRefused {
        aor: aor.to_string(),
        room: room.to_string(),
        why,
    })
}

/// Our SDP for the chat dialog: IM, text/plain (inference, see the module documentation).
fn chat_answer() -> String {
    "v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=session\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\nm=message 5060 sip null\r\na=accept-types:text/plain\r\n".to_string()
}

#[cfg(test)]
#[path = "pchat_tests.rs"]
mod tests;
