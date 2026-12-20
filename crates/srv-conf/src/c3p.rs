//! C3P documents (sans-I/O): reading requests, writing responses.
//!
//! Sources: [MS-CONFBAS] 20250520 §2.2.3.1–2.2.3.2 (request and response, pp. 35–37),
//! §2.2.3.3 addUser (p. 38); [MS-CONFPRO] 20250520 §2.2.2 (requests, p. 19), §2.2.2.1
//! addConference (p. 19), §2.2.3 responses and failure reasons (pp. 22–24), example §4.1
//! (pp. 41–42).
//!
//! Security by design: documents are read with the bounded XML reader (no DTD, no entities,
//! small limits, SRV-SR-05); every URI we keep is checked (`sip:` only, no characters that
//! could break a header or XML); every value we write into XML is escaped.

use commscraft_xml::{escape, Element, Limits};

pub const CONTENT_TYPE: &str = "application/cccp+xml";
pub const NS_CCCP: &str = "urn:ietf:params:xml:ns:cccp";
pub const NS_CI: &str = "urn:ietf:params:xml:ns:conference-info";
pub const NS_MSCI: &str = "http://schemas.microsoft.com/rtc/2005/08/confinfoextensions";
/// Largest C3P document accepted (design; the examples are below 2 KiB).
pub const MAX_BODY: usize = 64 * 1024;
/// Most invitees an addConference may name (design).
pub const MAX_PRESET_USERS: usize = 250;

fn limits() -> Limits {
    Limits {
        max_input: MAX_BODY,
        max_depth: 12,
        max_attributes: 16,
        max_name_len: 128,
        max_nodes: 4096,
    }
}

/// A checked SIP URI: `sip:`, at most 512 characters, nothing that could end a header, a
/// header parameter or an XML attribute.
pub fn checked_uri(raw: &str) -> Option<String> {
    let u = raw.trim();
    let ok = u.len() <= 512
        && u.get(..4).is_some_and(|s| s.eq_ignore_ascii_case("sip:"))
        && u.len() > 4
        && !u
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || "<>\"'&,\\".contains(c));
    ok.then(|| u.to_string())
}

/// The address part of a URI, `sip:user@host` in lower case, without parameters.
pub fn aor_of(uri: &str) -> Option<String> {
    let u = checked_uri(uri)?;
    let base = u.split(';').next()?;
    let base = base.split('?').next()?;
    let (user, host) = base.get(4..)?.rsplit_once('@')?;
    let host = host.split(':').next()?;
    (!user.is_empty() && !host.is_empty())
        .then(|| format!("sip:{}@{}", user, host).to_ascii_lowercase())
}

/// A C3P request ([MS-CONFBAS] §2.2.3.1, p. 35): exactly one command element.
#[derive(Debug, Clone)]
pub struct Request {
    pub request_id: String,
    pub from: String,
    pub to: String,
    pub command: Element,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    Malformed,
}

pub fn parse_request(body: &[u8]) -> Result<Request, ParseError> {
    let text = std::str::from_utf8(body).map_err(|_| ParseError::Malformed)?;
    let root = commscraft_xml::parse(text, &limits()).map_err(|_| ParseError::Malformed)?;
    if root.name != "request" || root.namespace.as_deref() != Some(NS_CCCP) {
        return Err(ParseError::Malformed);
    }
    let request_id = root
        .attr("requestId")
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= 10 && v.chars().all(|c| c.is_ascii_digit()))
        .ok_or(ParseError::Malformed)?
        .to_string();
    let from = root
        .attr("from")
        .and_then(checked_uri)
        .ok_or(ParseError::Malformed)?;
    let to = root
        .attr("to")
        .and_then(checked_uri)
        .ok_or(ParseError::Malformed)?;
    let mut commands = root.elements();
    let command = commands.next().cloned().ok_or(ParseError::Malformed)?;
    if commands.next().is_some() {
        return Err(ParseError::Malformed);
    }
    Ok(Request {
        request_id,
        from,
        to,
        command,
    })
}

/// A response to `req` ([MS-CONFBAS] §2.2.3.2, p. 36; [MS-CONFPRO] §2.2.3, p. 22): from and
/// to swapped, the command element named again with `inner` as its content, `reason` on the
/// command element for a failure (example [MS-CONFPRO] §4.1, p. 42).
pub fn response(req: &Request, success: bool, reason: Option<&str>, inner: &str) -> String {
    response_attrs(req, success, reason, "", inner)
}

/// Like [`response`], with further attributes on the command element (`attrs`, written by
/// the server, e.g. ` static="true"`).
pub fn response_attrs(
    req: &Request,
    success: bool,
    reason: Option<&str>,
    attrs: &str,
    inner: &str,
) -> String {
    let code = if success { "success" } else { "failure" };
    let reason = reason
        .map(|r| format!(" reason=\"{}\"", escape(r)))
        .unwrap_or_default();
    format!(
        "<response xmlns=\"{NS_CCCP}\" xmlns:ci=\"{NS_CI}\" xmlns:msci=\"{NS_MSCI}\" \
         requestId=\"{}\" C3PVersion=\"1\" from=\"{}\" to=\"{}\" code=\"{code}\">\
         <{cmd}{reason}{attrs}>{inner}</{cmd}></response>",
        escape(&req.request_id),
        escape(&req.to),
        escape(&req.from),
        cmd = req.command.name,
    )
}

/// Roles ([MS-CONFBAS] §2.2.2.5, p. 30).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Attendee,
    Presenter,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Attendee => "attendee",
            Role::Presenter => "presenter",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "attendee" => Some(Role::Attendee),
            "presenter" => Some(Role::Presenter),
            _ => None,
        }
    }
}

/// Admission policy ([MS-CONFPRO] §2.2.1.2, pp. 14–15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    ClosedAuthenticated,
    OpenAuthenticated,
}

impl Admission {
    pub fn as_str(self) -> &'static str {
        match self {
            Admission::ClosedAuthenticated => "closedAuthenticated",
            Admission::OpenAuthenticated => "openAuthenticated",
        }
    }
}

/// `autopromote` bits ([MS-CONFPRO] §2.2.1.2, p. 15): users of the organization, everyone.
pub const PROMOTE_COMPANY: u32 = 0x8000;
pub const PROMOTE_EVERYONE: u32 = 0x8000_0000;

/// What addConference asks for ([MS-CONFPRO] §2.2.2.1, p. 19; §2.2.1, pp. 12–19).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewConference {
    pub conference_id: String,
    pub subject: Option<String>,
    pub admission: Admission,
    pub autopromote: u32,
    pub locked: bool,
    /// MCU types of the conference-view (each at most once).
    pub mcus: Vec<String>,
    /// Preset users with their role (closedAuthenticated: the definitive list).
    pub users: Vec<(String, Role)>,
}

/// Failure reasons of addConference ([MS-CONFPRO] §2.2.3.1, pp. 23–24).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    InvalidConferenceId,
    InvalidAdmissionPolicy,
    AnonymousUsersNotAllowed,
    InvalidUserEntity,
    InvalidRole,
    McuTypeNotAvailable,
    OtherFailure,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::InvalidConferenceId => "invalidConferenceId",
            Refusal::InvalidAdmissionPolicy => "invalidAdmissionPolicy",
            Refusal::AnonymousUsersNotAllowed => "anonymousUsersNotAllowed",
            Refusal::InvalidUserEntity => "invalidUserEntity",
            Refusal::InvalidRole => "invalidRole",
            Refusal::McuTypeNotAvailable => "mcuTypeNotAvailable",
            Refusal::OtherFailure => "otherFailure",
        }
    }
}

/// Local name of an attribute (`msci:x` → `x`).
pub(crate) fn attr_local<'a>(e: &'a Element, local: &str) -> Option<&'a str> {
    e.attributes
        .iter()
        .find(|a| a.name == local || a.name.rsplit_once(':').is_some_and(|(_, l)| l == local))
        .map(|a| a.value.as_str())
}

/// Printable text: control characters dropped, at most `max` characters.
pub fn printable(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// Reads the conference-info of an addConference (`cmd` is the addConference element).
/// `mcu_types` are the MCU types this server offers.
pub fn new_conference(cmd: &Element, mcu_types: &[&str]) -> Result<NewConference, Refusal> {
    let ci = cmd.child("conference-info").ok_or(Refusal::OtherFailure)?;
    if ci.attr("static").is_some_and(|v| v.trim() == "true") {
        // Static meetings are scheduling (`meetings`), not an ad-hoc conference.
        return Err(Refusal::OtherFailure);
    }
    conference_info(ci, Some(mcu_types))
}

/// Reads a conference-info of addConference or modifyConference ([MS-CONFPRO] §2.2.1,
/// pp. 12–19). With `mcu_types`, an MCU type not among them is refused
/// (`mcuTypeNotAvailable`); without, every well-formed MCU type is kept (a scheduled meeting
/// keeps its views for later; design).
pub fn conference_info(ci: &Element, mcu_types: Option<&[&str]>) -> Result<NewConference, Refusal> {
    let desc = ci.child("conference-description");
    // conference-id: 8–32 alphanumeric characters ([MS-CONFPRO] §2.2.1.2, p. 14).
    let conference_id = desc
        .and_then(|d| d.child("conference-id"))
        .map(|e| e.text().trim().to_string())
        .filter(|id| (8..=32).contains(&id.len()) && id.chars().all(|c| c.is_ascii_alphanumeric()))
        .ok_or(Refusal::InvalidConferenceId)?;
    let admission = match desc
        .and_then(|d| d.child("admission-policy"))
        .map(|e| e.text().trim().to_string())
        .as_deref()
    {
        Some("openAuthenticated") => Admission::OpenAuthenticated,
        Some("closedAuthenticated") => Admission::ClosedAuthenticated,
        Some("anonymous") => return Err(Refusal::AnonymousUsersNotAllowed),
        _ => return Err(Refusal::InvalidAdmissionPolicy),
    };
    let subject = desc
        .and_then(|d| d.child("subject"))
        .map(|e| printable(e.text().trim(), 256))
        .filter(|s| !s.is_empty());
    // Without the element the server's default-autopromote applies, which we announce as
    // company ([MS-CONFPRO] 20250520 §2.2.3.8, p. 30: "the default autopromote value … if it is
    // not specified in addConference or modifyConference"; found in the lab: we announced 32768
    // but used 0).
    let autopromote = desc
        .and_then(|d| d.child("autopromote"))
        .map_or(Some(PROMOTE_COMPANY), |e| {
            e.text().trim().parse::<u32>().ok()
        })
        .unwrap_or(0)
        & (PROMOTE_COMPANY | PROMOTE_EVERYONE);
    let locked = ci
        .child("conference-state")
        .and_then(|s| s.child("locked"))
        .is_some_and(|l| l.text().trim() == "true");
    let mut mcus: Vec<String> = Vec::new();
    if let Some(view) = ci.child("conference-view") {
        for v in view.children_named("entity-view") {
            let t = attr_local(v, "entity").unwrap_or("").trim().to_string();
            if t.is_empty()
                || t.len() > 64
                || !t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || mcus.contains(&t)
                || mcus.len() >= 16
            {
                return Err(Refusal::OtherFailure);
            }
            if mcu_types.is_some_and(|m| !m.contains(&t.as_str())) {
                return Err(Refusal::McuTypeNotAvailable);
            }
            mcus.push(t);
        }
    }
    let mut users: Vec<(String, Role)> = Vec::new();
    if let Some(us) = ci.child("users") {
        for u in us.children_named("user") {
            if users.len() >= MAX_PRESET_USERS {
                return Err(Refusal::OtherFailure);
            }
            let aor = u
                .attr("entity")
                .and_then(aor_of)
                .ok_or(Refusal::InvalidUserEntity)?;
            let mut roles = u
                .child("roles")
                .map(|r| r.children_named("entry").collect::<Vec<_>>())
                .unwrap_or_default()
                .into_iter();
            let role = roles
                .next()
                .and_then(|e| Role::parse(&e.text()))
                .ok_or(Refusal::InvalidRole)?;
            if roles.next().is_some() || users.iter().any(|(a, _)| *a == aor) {
                return Err(Refusal::InvalidRole);
            }
            users.push((aor, role));
        }
    }
    Ok(NewConference {
        conference_id,
        subject,
        admission,
        autopromote,
        locked,
        mcus,
        users,
    })
}

/// An addUser for joining the focus ([MS-CONFBAS] §2.2.3.3, p. 38; CB-11): the user, the
/// requested role and the endpoint GUID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Join {
    pub user: String,
    pub role: Role,
    pub endpoint: String,
    pub lobby_capable: bool,
}

/// An endpoint entity GUID: `{` hex and dashes `}`, at most 64 characters.
fn guid_ok(s: &str) -> bool {
    s.len() <= 64
        && s.starts_with('{')
        && s.ends_with('}')
        && s.chars()
            .all(|c| c.is_ascii_hexdigit() || c == '-' || c == '{' || c == '}')
}

pub fn join(cmd: &Element) -> Option<Join> {
    if cmd.name != "addUser" {
        return None;
    }
    let mut users = cmd.children_named("user");
    let u = users.next()?;
    if users.next().is_some() {
        return None;
    }
    let user = u.attr("entity").and_then(aor_of)?;
    let role = u
        .child("roles")
        .and_then(|r| r.child("entry"))
        .and_then(|e| Role::parse(&e.text()))
        .unwrap_or(Role::Attendee);
    let ep = u.child("endpoint")?;
    let endpoint = ep.attr("entity").map(str::trim).filter(|g| guid_ok(g))?;
    let lobby_capable = ep
        .child("clientInfo")
        .and_then(|c| c.child("lobby-capable"))
        .is_some_and(|l| l.text().trim() == "true");
    Some(Join {
        user,
        role,
        endpoint: endpoint.to_string(),
        lobby_capable,
    })
}

/// Most users one setLobbyAccess may name (design, like the invitees).
pub const MAX_LOBBY_USERS: usize = MAX_PRESET_USERS;

/// The meeting options of a modifyConferenceLock ([MS-CONFBAS] §2.2.3.9, p. 39: all three or
/// none).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockOptions {
    pub admission: Admission,
    pub autopromote: u32,
    pub pstn_lobby_bypass: bool,
}

/// A conference control command to the focus ([MS-CONFBAS] §2.2.3.7–2.2.3.14, pp. 38–45;
/// §2.2.3.21, p. 49).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control {
    Lock {
        locked: bool,
        options: Option<LockOptions>,
    },
    Roles {
        user: String,
        role: Role,
    },
    DeleteUser {
        user: String,
    },
    DeleteConference,
    Lobby {
        users: Vec<String>,
        grant: bool,
    },
    /// modifyEndpointMedia ([MS-CONFAV] §2.2.3.3, p. 24): a user's audio filter (`block`:
    /// Some(true) mutes, Some(false) unmutes, None leaves it).
    EndpointMedia {
        mcu: String,
        user: String,
        endpoint: String,
        media_id: String,
        block: Option<bool>,
    },
    /// modifyConference to the A/V MCU with audio mediaFiltersRules (§3.2.5.6.1, p. 42): per
    /// role (`presenter`, `default`) may-modify and the initial ingress filter.
    MediaRules {
        mcu: String,
        rules: Vec<RoleRule>,
    },
}

/// One role's audio filter rule from a modifyConference request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleRule {
    pub role: String,
    pub may_modify: Option<bool>,
    pub block: Option<bool>,
}

/// Rules per request, at most (two roles are known; a few more are tolerated and ignored).
const MAX_RULES: usize = 8;

fn filter(e: &Element) -> Result<bool, ControlError> {
    match e.text().trim() {
        "block" => Ok(true),
        "unblock" => Ok(false),
        _ => Err(ControlError::Malformed),
    }
}

fn mcu_uri(cmd: &Element) -> Result<String, ControlError> {
    // The attribute keeps its prefix (`mscp:mcuUri`, [MS-CONFAV] §4.3, p. 55); any prefix.
    let mut all = cmd.attributes.iter().filter(|a| {
        a.name == "mcuUri" || a.name.rsplit_once(':').is_some_and(|(_, n)| n == "mcuUri")
    });
    let a = all.next().ok_or(ControlError::Malformed)?;
    if all.next().is_some() {
        return Err(ControlError::Malformed);
    }
    checked_uri(&a.value).ok_or(ControlError::Malformed)
}

fn rules_of(r: &Element, rules: &mut Vec<RoleRule>) -> Result<(), ControlError> {
    for (name, is_may) in [("mayModifyOwnFilters", true), ("initialFilters", false)] {
        for e in r.children_named(name) {
            let role = e
                .child("role")
                .map(|x| x.text().trim().to_ascii_lowercase())
                .filter(|x| !x.is_empty() && x.len() <= 32)
                .ok_or(ControlError::Malformed)?;
            let i = match rules.iter().position(|x| x.role == role) {
                Some(i) => i,
                None => {
                    if rules.len() >= MAX_RULES {
                        return Err(ControlError::Malformed);
                    }
                    rules.push(RoleRule {
                        role,
                        may_modify: None,
                        block: None,
                    });
                    rules.len() - 1
                }
            };
            let Some(rule) = rules.get_mut(i) else {
                return Err(ControlError::Malformed);
            };
            if is_may {
                rule.may_modify = Some(
                    e.child("value")
                        .and_then(flag)
                        .ok_or(ControlError::Malformed)?,
                );
            } else if let Some(f) = e.child("ingressFilter") {
                rule.block = Some(filter(f)?);
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlError {
    /// A command this focus does not run (`notSupported`).
    NotSupported,
    /// Against the syntax rules of the command (`requestMalformed`).
    Malformed,
    /// The keys name another conference (`conferenceDoesntExist`).
    OtherConference,
    /// The anonymous admission policy (`otherFailure`; SRV-SR-09: anonymous join off).
    Anonymous,
}

fn flag(e: &Element) -> Option<bool> {
    match e.text().trim().to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// `confEntity` of the keys element `keys` must be the focus URI (§2.2.3.7, §2.2.3.9,
/// §2.2.3.11, §2.2.3.13, §2.2.3.21: it "MUST match" the To header field).
fn keys<'a>(cmd: &'a Element, keys: &'a str, focus: &str) -> Result<&'a Element, ControlError> {
    let mut all = cmd.children_named(keys);
    let k = all.next().ok_or(ControlError::Malformed)?;
    if all.next().is_some() {
        return Err(ControlError::Malformed);
    }
    let conf = k
        .attr("confEntity")
        .and_then(checked_uri)
        .ok_or(ControlError::Malformed)?;
    if !conf.eq_ignore_ascii_case(focus) {
        return Err(ControlError::OtherConference);
    }
    Ok(k)
}

fn user_entity(k: &Element) -> Result<String, ControlError> {
    k.attr("userEntity")
        .and_then(aor_of)
        .ok_or(ControlError::Malformed)
}

/// The control command `cmd` for the conference whose focus URI is `focus`.
pub fn control(cmd: &Element, focus: &str) -> Result<Control, ControlError> {
    match cmd.name.as_str() {
        // §2.2.3.9, p. 39; options after the separator (second example, p. 40).
        "modifyConferenceLock" => {
            keys(cmd, "conferenceKeys", focus)?;
            let locked = cmd
                .child("locked")
                .and_then(flag)
                .ok_or(ControlError::Malformed)?;
            let admission = cmd.child("admission-policy");
            let autopromote = cmd.child("autopromote");
            let bypass = cmd.child("pstn-lobby-bypass");
            let options = match (admission, autopromote, bypass) {
                (None, None, None) => None,
                (Some(a), Some(p), Some(b)) => {
                    let admission = match a.text().trim() {
                        "openAuthenticated" => Admission::OpenAuthenticated,
                        "closedAuthenticated" => Admission::ClosedAuthenticated,
                        "anonymous" => return Err(ControlError::Anonymous),
                        _ => return Err(ControlError::Malformed),
                    };
                    let autopromote = p
                        .text()
                        .trim()
                        .parse::<u32>()
                        .map_err(|_| ControlError::Malformed)?;
                    let pstn_lobby_bypass = flag(b).ok_or(ControlError::Malformed)?;
                    Some(LockOptions {
                        admission,
                        autopromote,
                        pstn_lobby_bypass,
                    })
                }
                _ => return Err(ControlError::Malformed),
            };
            Ok(Control::Lock { locked, options })
        }
        // §2.2.3.7, p. 38: exactly one role.
        "modifyUserRoles" => {
            let k = keys(cmd, "userKeys", focus)?;
            let user = user_entity(k)?;
            let roles = cmd.child("user-roles").ok_or(ControlError::Malformed)?;
            let mut entries = roles.children_named("entry");
            let role = entries
                .next()
                .and_then(|e| Role::parse(&e.text()))
                .ok_or(ControlError::Malformed)?;
            if entries.next().is_some() {
                return Err(ControlError::Malformed);
            }
            Ok(Control::Roles { user, role })
        }
        // §2.2.3.11, p. 41; §3.8.5.1, p. 105: no endpointEntity.
        "deleteUser" => {
            let k = keys(cmd, "userKeys", focus)?;
            if k.attr("endpointEntity").is_some() {
                return Err(ControlError::Malformed);
            }
            Ok(Control::DeleteUser {
                user: user_entity(k)?,
            })
        }
        // §2.2.3.13, p. 44.
        "deleteConference" => {
            keys(cmd, "conferenceKeys", focus)?;
            Ok(Control::DeleteConference)
        }
        // §2.2.3.21, p. 49: one or more userEntity, one access.
        "setLobbyAccess" => {
            keys(cmd, "conferenceKeys", focus)?;
            let mut users = Vec::new();
            for u in cmd.children_named("userEntity") {
                if users.len() >= MAX_LOBBY_USERS {
                    return Err(ControlError::Malformed);
                }
                let u = aor_of(&u.text()).ok_or(ControlError::Malformed)?;
                if !users.contains(&u) {
                    users.push(u);
                }
            }
            if users.is_empty() {
                return Err(ControlError::Malformed);
            }
            let mut access = cmd.children_named("access");
            let grant = match access.next().map(|a| a.text()) {
                Some(a) if a.trim() == "granted" => true,
                Some(a) if a.trim() == "denied" => false,
                _ => return Err(ControlError::Malformed),
            };
            if access.next().is_some() {
                return Err(ControlError::Malformed);
            }
            Ok(Control::Lobby { users, grant })
        }
        // [MS-CONFAV] §2.2.3.3, p. 24: mediaKeys with userEntity, endpointEntity, mediaId;
        // an optional ingress filter; label, status, src-id and type are ignored.
        "modifyEndpointMedia" => {
            let mcu = mcu_uri(cmd)?;
            let k = keys(cmd, "mediaKeys", focus)?;
            let user = user_entity(k)?;
            let endpoint = k
                .attr("endpointEntity")
                .filter(|e| !e.is_empty() && e.len() <= 64)
                .ok_or(ControlError::Malformed)?
                .to_string();
            let media_id = k
                .attr("mediaId")
                .filter(|e| !e.is_empty() && e.len() <= 16)
                .ok_or(ControlError::Malformed)?
                .to_string();
            let media = cmd.child("media").ok_or(ControlError::Malformed)?;
            if media.child("media-egress-filter").is_some() {
                return Err(ControlError::NotSupported);
            }
            let block = media
                .child("media-ingress-filter")
                .map(filter)
                .transpose()?;
            Ok(Control::EndpointMedia {
                mcu,
                user,
                endpoint,
                media_id,
                block,
            })
        }
        // §3.2.5.6, pp. 41–42: only the audio mediaFiltersRules of the A/V MCU's entity-view;
        // anything else in a modifyConference is not run here.
        "modifyConference" => {
            let mcu = mcu_uri(cmd)?;
            let ci = cmd
                .child("conference-info")
                .ok_or(ControlError::Malformed)?;
            let entity = ci
                .attr("entity")
                .and_then(checked_uri)
                .ok_or(ControlError::Malformed)?;
            if !entity.eq_ignore_ascii_case(focus) {
                return Err(ControlError::OtherConference);
            }
            let mut rules = Vec::new();
            let views = ci
                .children_named("conference-view")
                .flat_map(|v| v.children_named("entity-view"));
            for v in views {
                if !v
                    .attr("entity")
                    .is_some_and(|e| e.eq_ignore_ascii_case(&mcu))
                {
                    return Err(ControlError::NotSupported);
                }
                for st in v.children_named("entity-state") {
                    for r in st.children_named("mediaFiltersRules") {
                        if r.child("type").map(|t| t.text().trim().to_string())
                            != Some("audio".into())
                        {
                            return Err(ControlError::NotSupported);
                        }
                        rules_of(r, &mut rules)?;
                    }
                }
            }
            if rules.is_empty() {
                return Err(ControlError::NotSupported);
            }
            Ok(Control::MediaRules { mcu, rules })
        }
        _ => Err(ControlError::NotSupported),
    }
}
