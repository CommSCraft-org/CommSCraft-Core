//! Scheduled and static meetings at the focus factory ([MS-CONFPRO] 20250520): addConference
//! with an expiry time or `static="true"` (§2.2.2.1, pp. 19–20), modifyConference (§2.2.2.2,
//! p. 20; §3.2.5.3, p. 39), deleteConference (§2.2.2.3, p. 20; §3.2.5.4, p. 39), getConference
//! (§2.2.2.4, p. 21; §2.2.3.4, pp. 25–26), getConferences (§2.2.2.5, p. 21; §2.2.3.5, p. 26),
//! getAvailableMcuTypes (§2.2.3.7, pp. 27–28) and getConferencingCapabilities (§2.2.3.8,
//! pp. 28–31); expiry (§3.2.6.1, p. 40).
//!
//! Design (inference, `docs/architecture/conferencing.md`): a meeting is a conference that
//! stays provisioned when nobody is in it. It lives in the memory of its organizer's home node
//! like an ad-hoc conference; every change goes out as [`Persist`] so that the node writes it
//! to the store, and a node loads the meetings of its organizers from the store at start and
//! when partitions move ([`Conferencing::load_meetings`]). An addConference without
//! expiry-time stays an ad-hoc conference (memory only, ends when idle).
//!
//! Security by design (SRV-SR-09): only the organizer manages his meetings; every value is
//! checked and bounded before it is kept; the XML fragments that are stored and returned
//! (organizer-roaming-data, notification-data, entity-settings) are written by the server from
//! the parsed document, never copied as raw text; meetings per organizer and per node are
//! bounded; a meeting can only be changed over the version the organizer saw.

use super::*;
use commscraft_xml::{Element, Node};

/// The organizer's static meeting at most (§2.2.3.8, p. 30: "The maximum value is 1").
pub const STATIC_MEETING_LIMIT: usize = 1;
/// Largest organizer-roaming-data and notification-data kept (design; §2.2.1.2, p. 15: at
/// least 4096 bytes); larger gets `…TooLarge`.
pub const MAX_DATA: usize = 8192;
/// Largest entity-settings of one view (design; §2.2.1.5, p. 17: at least 2048 bytes).
pub const MAX_SETTINGS: usize = 4096;
/// How long a deleted meeting is remembered against loads from the store (design: far longer
/// than the store queue takes).
pub const DELETED_KEPT: u64 = 600;
/// Longest SIP address of an invitee we keep (the store's bound for SIP addresses).
const MAX_INVITEE: usize = 256;

pub(crate) const NS_MSCP: &str = "http://schemas.microsoft.com/rtc/2005/08/cccpextensions";
pub(crate) const NS_SEPARATOR: &str = "urn:ietf:params:xml:ns:conference-info-separator";

/// A meeting as it is stored (the store's own record is converted to and from this one).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MeetingRecord {
    pub organizer: String,
    pub conference_id: String,
    /// The ID in the conference URIs (32 hex digits of the server).
    pub uri_id: String,
    pub is_static: bool,
    pub version: u32,
    pub created: u64,
    pub updated: u64,
    pub activated: Option<u64>,
    pub expiry: Option<u64>,
    pub subject: Option<String>,
    /// `openAuthenticated` or `closedAuthenticated`.
    pub admission: String,
    pub autopromote: u32,
    pub locked: bool,
    /// Invitees, `true` = presenter.
    pub users: Vec<(String, bool)>,
    pub views: Vec<(String, Option<String>)>,
    pub roaming: Option<String>,
    pub notification: Option<String>,
}

/// A change the node writes to the store (in this order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Persist {
    /// A new meeting (refused by the store if the Conference-Id is taken).
    Insert(Box<MeetingRecord>),
    /// A changed meeting, only over the stored version `expected` (`previous`: the meeting
    /// before, restored if the store does not take the change, SRV-SR-38).
    Replace {
        meeting: Box<MeetingRecord>,
        expected: u32,
        previous: Box<MeetingRecord>,
    },
    /// Somebody joined the inactive meeting (last-activate).
    Activated {
        organizer: String,
        conference_id: String,
        version: u32,
        at: u64,
    },
    /// A deleted meeting; `previous` is set when its organizer deleted it (confirmed by the
    /// store before the answer, SRV-SR-38) and empty when it expired.
    Delete {
        organizer: String,
        conference_id: String,
        previous: Option<Box<MeetingRecord>>,
    },
    /// A persistent chat for the store (encrypted there, SRV-SR-16).
    Chat(Box<crate::pchat::ChatRecord>),
    /// A room a manager changed (cmd:updatenode): stored, then announced to the other nodes
    /// (`previous`: the room before, restored if the store does not take the change).
    Room {
        room: Box<crate::pchat::RoomRecord>,
        previous: Box<crate::pchat::RoomRecord>,
    },
}

impl Persist {
    /// SRV-SR-38: a change of access rules or meeting policy a user made. The answer to the
    /// user waits until the store confirmed it; if the store does not take it, the user gets
    /// a failure and [`Conferencing::revert`] restores the state before.
    pub fn needs_confirmation(&self) -> bool {
        match self {
            Persist::Insert(_) | Persist::Replace { .. } | Persist::Room { .. } => true,
            Persist::Delete { previous, .. } => previous.is_some(),
            Persist::Activated { .. } | Persist::Chat(_) => false,
        }
    }
}

/// What a meeting keeps beyond the running conference: its provisioning.
#[derive(Debug, Clone)]
pub(crate) struct Schedule {
    pub(crate) is_static: bool,
    /// Provisioning version (§2.2.1.1, p. 14), not the roster's.
    pub(crate) version: u32,
    pub(crate) created: u64,
    pub(crate) updated: u64,
    pub(crate) activated: Option<u64>,
    pub(crate) expiry: Option<u64>,
    /// The provisioned options; the running conference starts from them each time.
    pub(crate) admission: Admission,
    pub(crate) autopromote: u32,
    pub(crate) locked: bool,
    pub(crate) views: Vec<(String, Option<String>)>,
    pub(crate) roaming: Option<String>,
    pub(crate) notification: Option<String>,
}

/// Admission policy from its stored name.
fn admission_of(s: &str) -> Option<Admission> {
    match s {
        "openAuthenticated" => Some(Admission::OpenAuthenticated),
        "closedAuthenticated" => Some(Admission::ClosedAuthenticated),
        _ => None,
    }
}

impl Conference {
    /// An inactive conference for a provisioned meeting.
    pub(crate) fn from_record(
        r: &MeetingRecord,
        join_base: Option<&str>,
        av: bool,
    ) -> Option<Self> {
        let admission = admission_of(&r.admission)?;
        let preset = r
            .users
            .iter()
            .map(|(a, p)| (a.clone(), if *p { Role::Presenter } else { Role::Attendee }))
            .collect();
        Some(Conference {
            organizer: r.organizer.clone(),
            id: r.uri_id.clone(),
            conference_id: r.conference_id.clone(),
            created: r.created,
            admission,
            autopromote: r.autopromote,
            locked: r.locked,
            subject: r.subject.clone(),
            preset,
            version: 1,
            members: BTreeMap::new(),
            empty_since: None,
            chat_started: None,
            history: Vec::new(),
            history_bytes: 0,
            next_message_id: 1,
            join: Conference::join_xml(&r.organizer, &r.uri_id, join_base),
            av: av && r.views.iter().any(|(t, _)| t == crate::AV),
            share: av && r.views.iter().any(|(t, _)| t == crate::av::APPSHARING),
            av_rules: crate::av::Rules::default(),
            decided: std::collections::BTreeMap::new(),
            meeting: Some(Box::new(Schedule {
                is_static: r.is_static,
                version: r.version,
                created: r.created,
                updated: r.updated,
                activated: r.activated,
                expiry: r.expiry,
                admission,
                autopromote: r.autopromote,
                locked: r.locked,
                views: r.views.clone(),
                roaming: r.roaming.clone(),
                notification: r.notification.clone(),
            })),
        })
    }

    /// The record of a meeting (`None` for an ad-hoc conference).
    pub(crate) fn record(&self) -> Option<MeetingRecord> {
        let s = self.meeting.as_deref()?;
        Some(MeetingRecord {
            organizer: self.organizer.clone(),
            conference_id: self.conference_id.clone(),
            uri_id: self.id.clone(),
            is_static: s.is_static,
            version: s.version,
            created: s.created,
            updated: s.updated,
            activated: s.activated,
            expiry: s.expiry,
            subject: self.subject.clone(),
            admission: s.admission.as_str().to_string(),
            autopromote: s.autopromote,
            locked: s.locked,
            users: self
                .preset
                .iter()
                .map(|(a, r)| (a.clone(), *r == Role::Presenter))
                .collect(),
            views: s.views.clone(),
            roaming: s.roaming.clone(),
            notification: s.notification.clone(),
        })
    }

    /// Someone is in the conference or it waits for its idle end.
    pub(crate) fn is_active(&self) -> bool {
        !self.members.is_empty() || self.empty_since.is_some()
    }
}

/// Writes an element and its content as XML: the element's namespace as a default namespace
/// declaration where it changes, unprefixed attributes, escaped text without control
/// characters (tab and line feed kept). Prefixed attributes are left out: their prefixes may
/// be declared outside the fragment (design).
pub(crate) fn element_xml(e: &Element, parent_ns: Option<&str>, out: &mut String) {
    out.push('<');
    out.push_str(&e.name);
    let ns = e.namespace.as_deref();
    if ns != parent_ns {
        out.push_str(&format!(" xmlns=\"{}\"", escape(ns.unwrap_or(""))));
    }
    for a in e.attributes.iter().filter(|a| !a.name.contains(':')) {
        out.push_str(&format!(" {}=\"{}\"", a.name, escape(&a.value)));
    }
    if e.children.is_empty() {
        out.push_str("/>");
        return;
    }
    out.push('>');
    for n in &e.children {
        match n {
            Node::Element(c) => element_xml(c, ns, out),
            Node::Text(t) => {
                let t: String = t
                    .chars()
                    .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
                    .collect();
                out.push_str(&escape(&t));
            }
        }
    }
    out.push_str("</");
    out.push_str(&e.name);
    out.push('>');
}

/// The element children of `e` as one XML fragment (`None` without element children);
/// `Err` beyond `max` bytes.
fn fragment(e: &Element, max: usize) -> Result<Option<String>, ()> {
    let mut out = String::new();
    for c in e.elements() {
        element_xml(c, None, &mut out);
        if out.len() > max {
            return Err(());
        }
    }
    Ok((!out.is_empty()).then_some(out))
}

/// A meeting document of addConference or modifyConference beyond what an ad-hoc conference
/// has ([MS-CONFPRO] §2.2.1.2, pp. 14–16; §2.2.1.5, pp. 16–19).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MeetingDoc {
    pub(crate) base: c3p::NewConference,
    pub(crate) expiry: u64,
    pub(crate) views: Vec<(String, Option<String>)>,
    pub(crate) roaming: Option<String>,
    pub(crate) notification: Option<String>,
}

/// Reads the scheduling parts of a conference-info. `ci` is the conference-info element.
pub(crate) fn meeting_doc(
    ci: &Element,
    base: c3p::NewConference,
    now: u64,
    max_lifetime: u64,
) -> Result<MeetingDoc, &'static str> {
    let desc = ci.child("conference-description");
    let expiry = desc
        .and_then(|d| d.child("expiry-time"))
        .and_then(|e| commscraft_xml::parse_xs_datetime(&e.text()))
        .filter(|t| *t > now && *t <= now.saturating_add(max_lifetime))
        .ok_or("invalidExpiryTime")?;
    let data = |name: &str, too_large: &'static str| -> Result<Option<String>, &'static str> {
        match desc.and_then(|d| d.child(name)) {
            Some(e) => fragment(e, MAX_DATA).map_err(|()| too_large),
            None => Ok(None),
        }
    };
    let roaming = data("organizer-roaming-data", "organizerRoamingDataTooLarge")?;
    let notification = data("notification-data", "notificationDataTooLarge")?;
    let mut views = Vec::new();
    if let Some(view) = ci.child("conference-view") {
        for v in view.children_named("entity-view") {
            let t = c3p::attr_local(v, "entity")
                .unwrap_or("")
                .trim()
                .to_string();
            if !base.mcus.contains(&t) {
                continue;
            }
            // "An XML fragment MUST NOT be specified for the chat MCU-Type" (§2.2.1.5, p. 17).
            let settings = match v.child("entity-settings") {
                Some(s) if t != "chat" => {
                    fragment(s, MAX_SETTINGS).map_err(|()| "entitySettingsTooLarge")?
                }
                _ => None,
            };
            views.push((t, settings));
        }
    }
    Ok(MeetingDoc {
        base,
        expiry,
        views,
        roaming,
        notification,
    })
}

/// The `conference-id` attribute of the conferenceKeys of a getConference or deleteConference
/// (§2.2.2.3–2.2.2.4, pp. 20–21; extension namespace).
fn keyed_id(cmd: &Element) -> Option<String> {
    let keys = cmd.child("conferenceKeys")?;
    let id = c3p::attr_local(keys, "conference-id")?.trim().to_string();
    ((8..=32).contains(&id.len()) && id.chars().all(|c| c.is_ascii_alphanumeric())).then_some(id)
}

fn static_attr(e: &Element) -> bool {
    e.attr("static").is_some_and(|v| v.trim() == "true")
}

fn datetime(t: u64) -> String {
    commscraft_xml::xs_datetime(t).unwrap_or_default()
}

/// The conference-description of a getConference or getConferences entry.
fn description(c: &Conference, full: bool) -> String {
    let s = c.meeting.as_deref();
    let mut d = String::from("<conference-description>");
    if let Some(subject) = &c.subject {
        d.push_str(&format!("<subject>{}</subject>", escape(subject)));
    }
    d.push_str(&format!(
        "<msci:conference-id>{}</msci:conference-id>",
        escape(&c.conference_id)
    ));
    if let Some(e) = s.and_then(|s| s.expiry) {
        d.push_str(&format!(
            "<msci:expiry-time>{}</msci:expiry-time>",
            datetime(e)
        ));
    }
    let admission = s.map_or(c.admission, |s| s.admission);
    d.push_str(&format!(
        "<msci:admission-policy>{}</msci:admission-policy>",
        admission.as_str()
    ));
    if full {
        let updated = s.map_or(c.created, |s| s.updated);
        d.push_str(&format!(
            "<msci:last-update>{}</msci:last-update>",
            datetime(updated)
        ));
        let activated = match s {
            Some(s) => s.activated,
            None => Some(c.created),
        };
        if let Some(a) = activated {
            d.push_str(&format!(
                "<msci:last-activate>{}</msci:last-activate>",
                datetime(a)
            ));
        }
        // §2.2.3.4, p. 26: is-active only when "true".
        if c.is_active() {
            d.push_str("<msci:is-active>true</msci:is-active>");
        }
        if let Some(r) = s.and_then(|s| s.roaming.as_deref()) {
            d.push_str(&format!(
                "<msci:organizer-roaming-data>{r}</msci:organizer-roaming-data>"
            ));
        }
        if let Some(n) = s.and_then(|s| s.notification.as_deref()) {
            d.push_str(&format!(
                "<msci:notification-data>{n}</msci:notification-data>"
            ));
        }
        let autopromote = s.map_or(c.autopromote, |s| s.autopromote);
        d.push_str(&format!(
            "<cis:separator xmlns:cis=\"{NS_SEPARATOR}\"/><cis:separator xmlns:cis=\"{NS_SEPARATOR}\"/>{}<msci:autopromote>{autopromote}</msci:autopromote><msci:pstn-lobby-bypass>false</msci:pstn-lobby-bypass>",
            c.join
        ));
    }
    d.push_str("</conference-description>");
    d
}

/// A conference-info of a getConference (`full`) or getConferences answer.
fn conference_info(c: &Conference, full: bool) -> String {
    let s = c.meeting.as_deref();
    let version = s.map_or(1, |s| s.version);
    let static_attr = if s.is_some_and(|s| s.is_static) {
        " static=\"true\""
    } else {
        ""
    };
    let state = if full { "full" } else { "partial" };
    let locked = s.map_or(c.locked, |s| s.locked);
    let mut x = format!(
        "<conference-info xmlns=\"{}\" entity=\"{}\" state=\"{state}\" version=\"{version}\"{static_attr}>{}<conference-state><locked>{locked}</locked></conference-state>",
        c3p::NS_CI,
        escape(&c.focus_uri()),
        description(c, full)
    );
    if full {
        if !c.preset.is_empty() {
            x.push_str("<users>");
            for (aor, role) in &c.preset {
                x.push_str(&format!(
                    "<user entity=\"{}\"><roles><entry>{}</entry></roles></user>",
                    escape(aor),
                    role.as_str()
                ));
            }
            x.push_str("</users>");
        }
        x.push_str("<msci:conference-view>");
        match s {
            Some(s) => {
                for (t, settings) in &s.views {
                    match settings {
                        Some(f) => x.push_str(&format!(
                            "<msci:entity-view entity=\"{}\"><msci:entity-settings>{f}</msci:entity-settings></msci:entity-view>",
                            escape(t)
                        )),
                        None => x.push_str(&format!(
                            "<msci:entity-view entity=\"{}\"/>",
                            escape(t)
                        )),
                    }
                }
            }
            None => x.push_str("<msci:entity-view entity=\"chat\"/>"),
        }
        x.push_str("</msci:conference-view>");
    }
    x.push_str("</conference-info>");
    x
}

/// getConferencingCapabilities answer (§2.2.3.8, pp. 28–31; element order and namespaces of
/// the example §4.8, p. 52): IM only, no anonymous meetings, no phone network, no recording;
/// locked meetings can be scheduled, autopromote for the organization or everyone (default:
/// the organization, like the client's ad-hoc meetings), one static meeting, which is not the
/// default.
fn capabilities(types: &[&str]) -> String {
    let mut x = String::from("<mcu-types>");
    for t in types {
        x.push_str(&format!("<mcuType>{t}</mcuType>"));
    }
    x.push_str(&format!(
        "</mcu-types><anonymous-scheduling>false</anonymous-scheduling><default-admission-policy>openAuthenticated</default-admission-policy><cis:separator xmlns:cis=\"{NS_SEPARATOR}\"/><mscp:schedule-locked xmlns:mscp=\"{NS_MSCP}\">true</mscp:schedule-locked><msci:autopromote-allowed>{}</msci:autopromote-allowed><mscp:default-autopromote xmlns:mscp=\"{NS_MSCP}\">{}</mscp:default-autopromote><msci:pstn-lobby-bypass-allowed>false</msci:pstn-lobby-bypass-allowed><mscp:static-meeting-limit xmlns:mscp=\"{NS_MSCP}\">{STATIC_MEETING_LIMIT}</mscp:static-meeting-limit><mscp:default-meeting-static xmlns:mscp=\"{NS_MSCP}\">false</mscp:default-meeting-static><msci:recording-allowed>false</msci:recording-allowed><msci:externaluser-recording-allowed>false</msci:externaluser-recording-allowed><msci:default-entry-exit-announcements>false</msci:default-entry-exit-announcements>",
        c3p::PROMOTE_COMPANY | c3p::PROMOTE_EVERYONE,
        c3p::PROMOTE_COMPANY
    ));
    x
}

/// The answer of the focus factory to one command.
pub(crate) struct Answer {
    pub(crate) success: bool,
    pub(crate) reason: Option<&'static str>,
    pub(crate) attrs: String,
    pub(crate) inner: String,
    pub(crate) out: Vec<Out>,
}

impl Answer {
    fn ok(inner: String) -> Self {
        Answer {
            success: true,
            reason: None,
            attrs: String::new(),
            inner,
            out: Vec::new(),
        }
    }
    fn fail(reason: &'static str) -> Self {
        Answer {
            success: false,
            reason: Some(reason),
            attrs: String::new(),
            inner: String::new(),
            out: Vec::new(),
        }
    }
}

impl Conferencing {
    /// The conference of `organizer` with this Conference-Id (any case).
    fn find_id(&self, organizer: &str, conference_id: &str) -> Option<Key> {
        self.conferences
            .iter()
            .find(|(_, c)| {
                c.organizer == organizer && c.conference_id.eq_ignore_ascii_case(conference_id)
            })
            .map(|(k, _)| k.clone())
    }

    fn meetings_of(&self, organizer: &str) -> (usize, usize) {
        let mut ordinary = 0;
        let mut fixed = 0;
        for c in self
            .conferences
            .values()
            .filter(|c| c.organizer == organizer)
        {
            match c.meeting.as_deref() {
                Some(s) if s.is_static => fixed += 1,
                Some(_) => ordinary += 1,
                None => {}
            }
        }
        (ordinary, fixed)
    }

    fn meeting_count(&self) -> usize {
        self.conferences
            .values()
            .filter(|c| c.meeting.is_some())
            .count()
    }

    /// A new URI ID that no conference of this node has (128 random bits, SRV-SR-09).
    fn new_uri_id(&self, organizer: &str, rng: &mut dyn Random) -> Option<String> {
        let id = format!(
            "{:08X}{:08X}{:08X}{:08X}",
            rng.next_u32(),
            rng.next_u32(),
            rng.next_u32(),
            rng.next_u32()
        );
        // A collision of 128 random bits means a broken RNG: refuse.
        (!self.conferences.contains_key(&key(organizer, &id))).then_some(id)
    }

    /// Commands of the focus factory other than an ad-hoc addConference.
    pub(crate) fn schedule(
        &mut self,
        organizer: &str,
        cmd: &Element,
        now: u64,
        rng: &mut dyn Random,
    ) -> Answer {
        match cmd.name.as_str() {
            "addConference" => self.add_meeting(organizer, cmd, now, rng),
            "modifyConference" => self.modify_meeting(organizer, cmd, now),
            "deleteConference" => self.delete_meeting(organizer, cmd, now, rng),
            "getConference" => match keyed_id(cmd).and_then(|id| self.find_id(organizer, &id)) {
                Some(k) => match self.conferences.get(&k) {
                    Some(c) => Answer::ok(conference_info(c, true)),
                    None => Answer::fail("conferenceDoesNotExist"),
                },
                None => Answer::fail("conferenceDoesNotExist"),
            },
            "getConferences" => {
                let want_static = static_attr(cmd);
                let mut list: Vec<&Conference> = self
                    .conferences
                    .values()
                    .filter(|c| {
                        c.organizer == organizer
                            && c.meeting
                                .as_deref()
                                .is_some_and(|s| s.is_static == want_static)
                    })
                    .collect();
                list.sort_by(|a, b| a.conference_id.cmp(&b.conference_id));
                let mut inner = String::from("<conferences>");
                for c in list {
                    inner.push_str(&conference_info(c, false));
                }
                inner.push_str("</conferences>");
                let mut a = Answer::ok(inner);
                // §2.2.2.5, p. 21: the answer repeats the static attribute.
                a.attrs = format!(" static=\"{want_static}\"");
                a
            }
            "getAvailableMcuTypes" => {
                let mut inner = String::from("<mcu-types>");
                for t in self.mcu_types() {
                    inner.push_str(&format!("<mcuType>{t}</mcuType>"));
                }
                inner.push_str("</mcu-types>");
                Answer::ok(inner)
            }
            "getConferencingCapabilities" => {
                let mut a = Answer::ok(capabilities(&self.mcu_types()));
                a.attrs = " capability-version=\"0\"".to_string();
                a
            }
            // getEncryptionKey: the conference key is deprecated (§2.2.1.2, p. 14); no focus
            // factory certificate. Unknown commands likewise.
            _ => Answer::fail("otherFailure"),
        }
    }

    /// addConference with expiry-time (a scheduled meeting) or `static="true"`.
    fn add_meeting(
        &mut self,
        organizer: &str,
        cmd: &Element,
        now: u64,
        rng: &mut dyn Random,
    ) -> Answer {
        let Some(ci) = cmd.child("conference-info") else {
            return Answer::fail("otherFailure");
        };
        let is_static = static_attr(ci);
        let (base, doc) = if is_static {
            // §2.2.2.1, p. 20: only the conference-id; the administrator's defaults apply
            // (ours: like the client's ad-hoc meetings, open to the organization, users of the
            // organization become presenters, IM).
            let Some(id) = ci
                .child("conference-description")
                .and_then(|d| d.child("conference-id"))
                .map(|e| e.text().trim().to_string())
                .filter(|id| {
                    (8..=32).contains(&id.len()) && id.chars().all(|c| c.is_ascii_alphanumeric())
                })
            else {
                return Answer::fail("invalidStaticMeetingRequest");
            };
            (
                c3p::NewConference {
                    conference_id: id,
                    subject: None,
                    admission: Admission::OpenAuthenticated,
                    autopromote: c3p::PROMOTE_COMPANY,
                    locked: false,
                    mcus: self.mcu_types().iter().map(|t| t.to_string()).collect(),
                    users: Vec::new(),
                },
                None,
            )
        } else {
            let base = match c3p::conference_info(ci, None) {
                Ok(b) => b,
                Err(r) => return Answer::fail(r.as_str()),
            };
            match meeting_doc(ci, base.clone(), now, self.cfg.max_meeting_lifetime) {
                Ok(d) => (base, Some(d)),
                Err(r) => return Answer::fail(r),
            }
        };
        if base.users.iter().any(|(u, _)| u.len() > MAX_INVITEE) {
            return Answer::fail("invalidUserEntity");
        }
        if self.find_id(organizer, &base.conference_id).is_some() {
            return Answer::fail("conferenceExistsAlready");
        }
        let (ordinary, fixed) = self.meetings_of(organizer);
        if is_static && fixed >= STATIC_MEETING_LIMIT {
            return Answer::fail("maxStaticMeetingsExceeded");
        }
        if (!is_static && ordinary >= self.cfg.max_meetings_per_organizer)
            || self.meeting_count() >= self.cfg.max_meetings
        {
            return Answer::fail("maxConferencesExceeded");
        }
        let Some(uri_id) = self.new_uri_id(organizer, rng) else {
            return Answer::fail("otherFailure");
        };
        let record = MeetingRecord {
            organizer: organizer.to_string(),
            conference_id: base.conference_id.clone(),
            uri_id: uri_id.clone(),
            is_static,
            version: 1,
            created: now,
            updated: now,
            activated: None,
            expiry: doc.as_ref().map(|d| d.expiry),
            subject: base.subject.clone(),
            admission: base.admission.as_str().to_string(),
            autopromote: base.autopromote,
            locked: base.locked,
            users: base
                .users
                .iter()
                .filter(|(u, _)| u != organizer)
                .map(|(u, r)| (u.clone(), *r == Role::Presenter))
                .collect(),
            views: match &doc {
                Some(d) => d.views.clone(),
                None => self
                    .mcu_types()
                    .iter()
                    .map(|t| (t.to_string(), None))
                    .collect(),
            },
            roaming: doc.as_ref().and_then(|d| d.roaming.clone()),
            notification: doc.as_ref().and_then(|d| d.notification.clone()),
        };
        let Some(conf) =
            Conference::from_record(&record, self.cfg.join_url_base.as_deref(), self.cfg.av)
        else {
            return Answer::fail("otherFailure");
        };
        let focus = conf.focus_uri();
        let summary = description(&conf, false);
        self.conferences.insert(key(organizer, &uri_id), conf);
        // §2.2.3.1, p. 24: entity, state partial, version 1, the description SHOULD follow.
        let mut a = Answer::ok(format!(
            "<conference-info xmlns=\"{}\" entity=\"{}\" state=\"partial\" version=\"1\">{summary}</conference-info>",
            c3p::NS_CI,
            escape(&focus)
        ));
        a.out = vec![
            Out::Persist(Persist::Insert(Box::new(record))),
            Out::Audit(Audit::Meeting {
                organizer: organizer.to_string(),
                conference: uri_id,
                action: if is_static {
                    "static meeting created"
                } else {
                    "scheduled"
                },
            }),
        ];
        a
    }

    /// modifyConference: the same document as addConference over the current version
    /// (§3.2.5.3, p. 39). Static meetings cannot be modified (§2.2.2.2, p. 20).
    fn modify_meeting(&mut self, organizer: &str, cmd: &Element, now: u64) -> Answer {
        let Some(ci) = cmd.child("conference-info") else {
            return Answer::fail("otherFailure");
        };
        let Some(id) = ci
            .child("conference-description")
            .and_then(|d| d.child("conference-id"))
            .map(|e| e.text().trim().to_string())
        else {
            return Answer::fail("invalidConferenceId");
        };
        let Some(k) = self.find_id(organizer, &id) else {
            return Answer::fail("conferenceDoesNotExist");
        };
        let Some(conf) = self.conferences.get(&k) else {
            return Answer::fail("conferenceDoesNotExist");
        };
        let Some(s) = conf.meeting.as_deref() else {
            // An ad-hoc conference is not provisioned beyond its run.
            return Answer::fail("conferenceDoesNotExist");
        };
        if s.is_static || static_attr(ci) {
            return Answer::fail("invalidStaticMeetingRequest");
        }
        let current = s.version;
        if ci
            .attr("version")
            .and_then(|v| v.trim().parse::<u32>().ok())
            != Some(current)
        {
            return Answer::fail("invalidVersion");
        }
        let base = match c3p::conference_info(ci, None) {
            Ok(b) => b,
            Err(r) => return Answer::fail(r.as_str()),
        };
        let doc = match meeting_doc(ci, base, now, self.cfg.max_meeting_lifetime) {
            Ok(d) => d,
            Err(r) => return Answer::fail(r),
        };
        if doc.base.users.iter().any(|(u, _)| u.len() > MAX_INVITEE) {
            return Answer::fail("invalidUserEntity");
        }
        let Some(conf) = self.conferences.get_mut(&k) else {
            return Answer::fail("conferenceDoesNotExist");
        };
        let Some(previous) = conf.record() else {
            return Answer::fail("conferenceDoesNotExist");
        };
        let Some(s) = conf.meeting.as_deref_mut() else {
            return Answer::fail("conferenceDoesNotExist");
        };
        let version = current.saturating_add(1);
        s.version = version;
        s.updated = now;
        s.expiry = Some(doc.expiry);
        s.admission = doc.base.admission;
        s.autopromote = doc.base.autopromote;
        s.locked = doc.base.locked;
        s.views = doc.views;
        s.roaming = doc.roaming;
        s.notification = doc.notification;
        conf.subject = doc.base.subject;
        conf.preset = doc
            .base
            .users
            .into_iter()
            .filter(|(u, _)| u != organizer)
            .collect();
        // A running conference keeps its options until it ends; the next run starts from the
        // new provisioning (design).
        if !conf.is_active() {
            conf.admission = doc.base.admission;
            conf.autopromote = doc.base.autopromote;
            conf.locked = doc.base.locked;
        }
        let focus = conf.focus_uri();
        let uri_id = conf.id.clone();
        let Some(record) = conf.record() else {
            return Answer::fail("otherFailure");
        };
        let mut a = Answer::ok(format!(
            "<conference-info xmlns=\"{}\" entity=\"{}\" state=\"partial\" version=\"{version}\"/>",
            c3p::NS_CI,
            escape(&focus)
        ));
        a.out = vec![
            Out::Persist(Persist::Replace {
                meeting: Box::new(record),
                expected: current,
                previous: Box::new(previous),
            }),
            Out::Audit(Audit::Meeting {
                organizer: organizer.to_string(),
                conference: uri_id,
                action: "changed",
            }),
        ];
        a
    }

    /// deleteConference (§3.2.5.4, p. 39): a running conference ends; the static attribute
    /// must match the meeting (§2.2.3.3, p. 25: staticFlagDoesntMatch).
    fn delete_meeting(
        &mut self,
        organizer: &str,
        cmd: &Element,
        now: u64,
        rng: &mut dyn Random,
    ) -> Answer {
        let Some(k) = keyed_id(cmd).and_then(|id| self.find_id(organizer, &id)) else {
            return Answer::fail("conferenceDoesNotExist");
        };
        let Some(conf) = self.conferences.get(&k) else {
            return Answer::fail("conferenceDoesNotExist");
        };
        let is_static = conf.meeting.as_deref().is_some_and(|s| s.is_static);
        if is_static != static_attr(cmd) {
            return Answer::fail("staticFlagDoesntMatch");
        }
        let persisted = conf.meeting.is_some();
        let (uri_id, conference_id) = (conf.id.clone(), conf.conference_id.clone());
        let previous = conf.record().map(Box::new);
        let mut out = self.end(&k, "deleted by the organizer", rng);
        if persisted {
            self.remember_deleted(organizer, &conference_id, now);
            out.push(Out::Persist(Persist::Delete {
                organizer: organizer.to_string(),
                conference_id,
                previous,
            }));
            out.push(Out::Audit(Audit::Meeting {
                organizer: organizer.to_string(),
                conference: uri_id,
                action: "deleted",
            }));
        }
        let mut a = Answer::ok(String::new());
        a.out = out;
        a
    }

    /// After a running meeting ended (idle, maximum age): it stays provisioned and starts
    /// again from its provisioning when somebody joins.
    pub(crate) fn keep_meeting(&mut self, r: &MeetingRecord) {
        if let Some(c) = Conference::from_record(r, self.cfg.join_url_base.as_deref(), self.cfg.av)
        {
            self.conferences.insert(key(&r.organizer, &r.uri_id), c);
        }
    }

    /// Takes over the stored meetings of the organizers at home here (`local`): at start and
    /// after partitions moved. Meetings of organizers no longer at home here are dropped
    /// unless they are running (they end on their own; new requests go to the new home).
    /// A meeting already here is kept unless the store has a newer version and it is not
    /// running. A meeting deleted here lately is not brought back. Bounded by `max_meetings`.
    pub fn load_meetings(&mut self, records: Vec<MeetingRecord>, local: &dyn Fn(&str) -> bool) {
        self.conferences
            .retain(|_, c| c.meeting.is_none() || c.is_active() || local(&c.organizer));
        for r in records {
            let gone = self
                .deleted
                .contains_key(&(r.organizer.clone(), r.conference_id.to_ascii_lowercase()));
            if !local(&r.organizer) || gone {
                continue;
            }
            let here = self.find_id(&r.organizer, &r.conference_id);
            if let Some(k) = &here {
                let replace = self.conferences.get(k).is_some_and(|c| {
                    !c.is_active() && c.meeting.as_deref().is_some_and(|s| s.version < r.version)
                });
                if !replace {
                    continue;
                }
                self.conferences.remove(k);
            } else if self.meeting_count() >= self.cfg.max_meetings {
                continue;
            }
            let k = key(&r.organizer, &r.uri_id);
            if self.conferences.contains_key(&k) {
                continue;
            }
            if let Some(c) =
                Conference::from_record(&r, self.cfg.join_url_base.as_deref(), self.cfg.av)
            {
                self.conferences.insert(k, c);
            }
        }
    }

    /// Meetings past their expiry time and grace that nobody is in (§3.2.6.1, p. 40).
    pub(crate) fn expired(&mut self, now: u64) -> Vec<Out> {
        let grace = self.cfg.expiry_grace;
        let gone: Vec<Key> = self
            .conferences
            .iter()
            .filter(|(_, c)| {
                !c.is_active()
                    && c.meeting
                        .as_deref()
                        .and_then(|s| s.expiry)
                        .is_some_and(|e| e.saturating_add(grace) <= now)
            })
            .map(|(k, _)| k.clone())
            .collect();
        let mut out = Vec::new();
        for k in gone {
            if let Some(c) = self.conferences.remove(&k) {
                self.remember_deleted(&c.organizer, &c.conference_id, now);
                out.push(Out::Persist(Persist::Delete {
                    organizer: c.organizer.clone(),
                    conference_id: c.conference_id.clone(),
                    previous: None,
                }));
                out.push(Out::Audit(Audit::Meeting {
                    organizer: c.organizer,
                    conference: c.id,
                    action: "expired",
                }));
            }
        }
        out
    }

    fn remember_deleted(&mut self, organizer: &str, conference_id: &str, now: u64) {
        if self.deleted.len() < self.cfg.max_meetings {
            self.deleted.insert(
                (organizer.to_string(), conference_id.to_ascii_lowercase()),
                now,
            );
        }
    }

    /// SRV-SR-38: the store did not take `change` (or did not answer in time): the state before
    /// it comes back. A new meeting is gone again; a changed meeting gets its former
    /// provisioning (a running conference keeps its options until it ends, as for any change);
    /// a deleted meeting is provisioned again (inactive: its participants already left); a
    /// changed room is restored. Audited.
    pub fn revert(&mut self, change: &Persist) -> Vec<Out> {
        let (who, what) = match change {
            Persist::Insert(m) => {
                if let Some(k) = self.find_id(&m.organizer, &m.conference_id) {
                    if self.conferences.get(&k).is_some_and(|c| !c.is_active()) {
                        self.conferences.remove(&k);
                    } else if let Some(c) = self.conferences.get_mut(&k) {
                        // Somebody joined in the meantime: it ends as an ad-hoc conference.
                        c.meeting = None;
                    }
                }
                (m.organizer.clone(), "meeting not stored: not created")
            }
            Persist::Replace { previous, .. } => {
                self.restore_meeting(previous);
                (
                    previous.organizer.clone(),
                    "meeting change not stored: undone",
                )
            }
            Persist::Delete {
                organizer,
                conference_id,
                previous: Some(previous),
            } => {
                self.deleted
                    .remove(&(organizer.clone(), conference_id.to_ascii_lowercase()));
                self.restore_meeting(previous);
                (
                    organizer.clone(),
                    "meeting deletion not stored: provisioned again",
                )
            }
            Persist::Room { previous, .. } => {
                let records: Vec<crate::pchat::RoomRecord> = self
                    .room_records()
                    .into_iter()
                    .map(|r| {
                        if r.guid == previous.guid {
                            (**previous).clone()
                        } else {
                            r
                        }
                    })
                    .collect();
                self.load_rooms(records);
                (String::new(), "room change not stored: undone")
            }
            Persist::Delete { .. } | Persist::Activated { .. } | Persist::Chat(_) => {
                return Vec::new()
            }
        };
        vec![Out::Audit(Audit::NotStored { aor: who, what })]
    }

    /// Puts a stored meeting back: an inactive conference is replaced by it, a running one gets
    /// its provisioning.
    fn restore_meeting(&mut self, r: &MeetingRecord) {
        let Some(fresh) =
            Conference::from_record(r, self.cfg.join_url_base.as_deref(), self.cfg.av)
        else {
            return;
        };
        match self.find_id(&r.organizer, &r.conference_id) {
            Some(k) if self.conferences.get(&k).is_some_and(|c| c.is_active()) => {
                if let Some(c) = self.conferences.get_mut(&k) {
                    c.meeting = fresh.meeting;
                    c.preset = fresh.preset;
                    c.subject = fresh.subject;
                }
            }
            Some(k) => {
                self.conferences.remove(&k);
                self.conferences.insert(key(&r.organizer, &r.uri_id), fresh);
            }
            None => {
                self.conferences.insert(key(&r.organizer, &r.uri_id), fresh);
            }
        }
    }

    /// The first join of an inactive meeting (the caller checked): last-activate, and the run
    /// starts now.
    pub(crate) fn activate(&mut self, k: &Key, now: u64) -> Option<Out> {
        let c = self.conferences.get_mut(k)?;
        c.created = now;
        // SRV-SR-35: role decisions belong to one run; a new run starts from the preset.
        c.decided.clear();
        let s = c.meeting.as_deref_mut()?;
        s.activated = Some(now);
        Some(Out::Persist(Persist::Activated {
            organizer: c.organizer.clone(),
            conference_id: c.conference_id.clone(),
            version: s.version,
            at: now,
        }))
    }
}
