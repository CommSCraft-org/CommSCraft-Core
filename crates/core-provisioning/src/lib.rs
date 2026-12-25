//! In-band provisioning: the answer to `SUBSCRIBE` with `Event: vnd-microsoft-provisioning-v2`.
//!
//! Sources: [MS-SIPREGE] 20250819 §2.2.2.1 request rules (pp. 19–20), §2.2.2.2 response
//! (p. 20), §2.2.2.4 request body (pp. 20–22), §2.2.2.5 response body (p. 22),
//! §2.2.2.5.1 ServerConfiguration (pp. 22–29), §2.2.2.5.5 userSetting (pp. 48–49),
//! §2.2.2.5.9 presencePolicyV2 (pp. 58–59), §3.3.2.4.1 server processing (pp. 83–84),
//! example §4.2 (pp. 97–98); RFC 3265 §3.1.6 (SUBSCRIBE processing), §3.2.4 (NOTIFY).
//!
//! The crate is sans-I/O. The caller authenticates the request (`commscraft-core-auth`), passes
//! the authenticated AOR, and signs every returned message.
//!
//! What is served (inference, phase P1): only the groups whose content this server can state
//! truthfully – `ServerConfiguration`, `userSetting` and `presencePolicyV2`. §3.3.2.4.1 says the
//! server lists "each supported provisioning group"; requested groups it does not support are
//! left out. The ServerConfiguration XSD (§2.2.2.5.1, pp. 24–26) makes every element optional
//! (`minOccurs="0"`) while the prose says "all the properties are required"; the XSD is
//! normative ("MUST conform"), so only values that apply are sent and no service URL is named
//! before the service exists.
//!
//! Security by design: the requester may provision only its own AOR (To and From equal the
//! authenticated AOR; delegation is refused until it is implemented – SRV-SR-03, SRV-SR-08);
//! the body is parsed by a bounded XML reader without DTD or entities and with small limits
//! (SRV-SR-05); audio/video encryption is required and the client security mode is `High`
//! (BSI high protection needs, `docs/bsi/krypto-abgleich.md`).

use commscraft_core_auth::{normalise_aor, response};
use commscraft_sip_msg::Message;
use commscraft_xml::{escape, Limits};

/// `Event` value of the provisioning subscription (§2.2.2.1, p. 19).
pub const EVENT: &str = "vnd-microsoft-provisioning-v2";
/// `Accept` and `Content-Type` of request and response (§2.2.2.1, p. 20; §2.2.2.2, p. 20).
pub const CONTENT_TYPE: &str = "application/vnd-microsoft-roaming-provisioning-v2+xml";
/// Namespace of the request document (§2.2.2.4; example §4.2.1, p. 98).
pub const REQUEST_NS: &str = "http://schemas.microsoft.com/2006/09/sip/provisioninggrouplist";
/// Namespace of the response document (§2.2.2.5.1 XSD, p. 24; example §4.2.2, p. 98).
pub const RESPONSE_NS: &str =
    "http://schemas.microsoft.com/2006/09/sip/provisiongrouplist-notification";
/// Largest request body accepted (inference: the example body has 625 bytes, §4.2.1).
pub const MAX_BODY: usize = 16 * 1024;
/// Most groups a request may name (§2.2.2.4 defines 12 names).
pub const MAX_GROUPS: usize = 32;

/// The groups this server answers, in the spelling of §2.2.2.5.
const SERVED: [&str; 4] = [
    "ServerConfiguration",
    "userSetting",
    "presencePolicyV2",
    "persistentChatConfiguration",
];

/// `ucMaxVideoRateAllowed` (§2.2.2.5.1, p. 26).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoRate {
    Hd720p,
    Vga,
    Cif,
}

impl VideoRate {
    pub fn as_str(self) -> &'static str {
        match self {
            VideoRate::Hd720p => "HD720P-1.5M",
            VideoRate::Vga => "VGA-600K",
            VideoRate::Cif => "CIF-250K",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// `organization` (§2.2.2.5.1, p. 26); left out when not set.
    pub organization: Option<String>,
    /// `EnablePrivacyMode` (§2.2.2.5.9, p. 59).
    pub privacy_mode: bool,
    pub max_video_rate: VideoRate,
    /// `disableFileTransfer` is its negation (§2.2.2.5.5, p. 49). Off until the server relays
    /// file transfers.
    pub file_transfer: bool,
    /// `PersonalNoteHistoryDepth` (§2.2.2.5.9, p. 59).
    pub note_history_depth: u32,
    /// HTTPS URL of the group expansion web service ([MS-DLX]); announced as `dlxInternalUrl`,
    /// `dlxExternalUrl` and `dlxEnabled` (§2.2.2.5.1, pp. 27–28) only when the service runs.
    pub dlx_url: Option<String>,
    /// HTTPS URL of the virtual directory of the address book files ([MS-ABS]); announced as
    /// `absInternalServerUrl` and `absExternalServerUrl` (§2.2.2.5.1, p. 26) only when served.
    pub abs_url: Option<String>,
    /// The same services as reached from outside, through an edge (SRV-SR-60):
    /// `dlxExternalUrl` and `absExternalServerUrl`; without, the internal URLs.
    pub dlx_external_url: Option<String>,
    pub abs_external_url: Option<String>,
    /// Announce the user's focus factory (`focusFactoryUri`, §2.2.2.5.1, p. 28: "required for
    /// creating conferences"), in the form of [MS-CONFPRO] 20250520 §4.1 (p. 41).
    pub conferencing: bool,
    /// Announce the user's persistent chat pool (`persistentChatConfiguration`, §2.2.2.5.11,
    /// p. 71); `EnablePersistentChat` is false without it.
    pub persistent_chat: bool,
    /// Announce the Media Relay Authentication Service (`mrasUri`, §2.2.2.5.1, p. 27) as
    /// `<aor>;gruu;opaque=srvr:MRAS` (the form of [MS-AVEDGEA] 20250520 §4.2.2, p. 27).
    pub mras: bool,
    /// Announce the QoE service (`qosUri`, §2.2.2.5.1, p. 27) as `<aor>;gruu;opaque=srvr:QoS`
    /// (SRV-SR-58; the form of [MS-QoE] 20250520 §4.1, p. 82).
    pub qos: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            organization: None,
            privacy_mode: false,
            max_video_rate: VideoRate::Hd720p,
            file_transfer: false,
            note_history_depth: 3,
            dlx_url: None,
            abs_url: None,
            dlx_external_url: None,
            abs_external_url: None,
            conferencing: true,
            persistent_chat: false,
            mras: false,
            qos: false,
        }
    }
}

/// Values of the server that go into the messages.
pub struct Local<'a> {
    /// `Contact` of the server, e.g. `<sip:pool.example.org:5061;transport=tls>`.
    pub contact: &'a str,
    /// Top `Via` of a server-initiated NOTIFY, e.g. `SIP/2.0/TLS pool.example.org:5061;branch=…`.
    pub via: &'a str,
    /// The server's `To` tag for this subscription.
    pub to_tag: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// 200 OK carrying the document (`ms-piggyback-first-notify`, §2.2.2.2).
    Piggyback(Message),
    /// 200 OK without document, then one NOTIFY carrying it (§2.2.2.2).
    Notify { reply: Message, notify: Message },
    /// An error response.
    Rejected(Message),
}

/// Whether `req` is a provisioning SUBSCRIBE (one `Event` header with this package).
pub fn is_provisioning(req: &Message) -> bool {
    let mut events = req.header_values("Event");
    let first = events.next().map(event_package);
    events.next().is_none() && first.is_some_and(|e| e.eq_ignore_ascii_case(EVENT))
}

fn event_package(v: &str) -> &str {
    v.split(';').next().unwrap_or("").trim()
}

fn media_type(v: &str) -> String {
    v.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn error(req: &Message, local: &Local<'_>, code: u16, reason: &str) -> Message {
    let mut m = response(req, code, reason, Some(local.to_tag));
    m.push_header("Server", "RTC/4.0");
    m
}

fn reject(req: &Message, local: &Local<'_>, code: u16, reason: &str) -> Outcome {
    Outcome::Rejected(error(req, local, code, reason))
}

/// The group names of a request body, in order and without repeats (§2.2.2.4).
fn requested_groups(body: &[u8]) -> Result<Vec<String>, ()> {
    let text = std::str::from_utf8(body).map_err(|_| ())?;
    let limits = Limits {
        max_input: MAX_BODY,
        max_depth: 8,
        max_attributes: 16,
        max_name_len: 128,
        max_nodes: 4 * MAX_GROUPS + 16,
    };
    let root = commscraft_xml::parse(text, &limits).map_err(|_| ())?;
    if root.name != "provisioningGroupList" || root.namespace.as_deref() != Some(REQUEST_NS) {
        return Err(());
    }
    let mut names: Vec<String> = Vec::new();
    for (i, g) in root.children_named("provisioningGroup").enumerate() {
        if i >= MAX_GROUPS {
            return Err(());
        }
        let name = g.attr("name").ok_or(())?.trim();
        if name.is_empty() || name.len() > 64 {
            return Err(());
        }
        if !names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            names.push(name.to_string());
        }
    }
    Ok(names)
}

fn bool_text(b: bool) -> &'static str {
    if b {
        "true"
    } else {
        "false"
    }
}

fn group_xml(cfg: &Config, aor: &str, name: &str, out: &mut String) {
    match name {
        "ServerConfiguration" => {
            out.push_str("<provisionGroup name=\"ServerConfiguration\">");
            let mut el = |n: &str, v: &str| {
                out.push_str(&format!("<{n}>{}</{n}>", escape(v)));
            };
            if let Some(o) = &cfg.organization {
                el("organization", o);
            }
            // BSI high protection needs: media is always encrypted (SRTP).
            el("ucPC2PCAVEncryption", "RequireEncryption");
            el("ucMaxVideoRateAllowed", cfg.max_video_rate.as_str());
            el("ucEnableSIPSecurityMode", "High");
            // The group expansion service runs with the directory import ([ldap]); from
            // outside through an edge where one carries it (SRV-SR-60), else at the same URL.
            match &cfg.dlx_url {
                Some(u) => {
                    el("dlxInternalUrl", u);
                    el(
                        "dlxExternalUrl",
                        cfg.dlx_external_url.as_deref().unwrap_or(u),
                    );
                    el("dlxEnabled", "true");
                }
                None => el("dlxEnabled", "false"),
            }
            if let Some(u) = &cfg.abs_url {
                el("absInternalServerUrl", u);
                el(
                    "absExternalServerUrl",
                    cfg.abs_external_url.as_deref().unwrap_or(u),
                );
            }
            // No fixed port ranges yet.
            el("ucPortRangeEnabled", "false");
            el("qosEnabled", "false");
            if cfg.conferencing {
                el(
                    "focusFactoryUri",
                    &format!("{aor};gruu;opaque=app:conf:focusfactory"),
                );
            }
            if cfg.mras {
                el("mrasUri", &format!("{aor};gruu;opaque=srvr:MRAS"));
            }
            if cfg.qos {
                el("qosUri", &commscraft_core_qoe::uri(aor));
            }
            out.push_str("</provisionGroup>");
        }
        "userSetting" => {
            out.push_str("<provisionGroup name=\"userSetting\">");
            out.push_str(&format!(
                "<disableFileTransfer>{}</disableFileTransfer>",
                bool_text(!cfg.file_transfer)
            ));
            // Required element (XSD p. 48); no location profile for voice yet (inference: empty).
            out.push_str("<ucUserLocationProfile></ucUserLocationProfile>");
            out.push_str("</provisionGroup>");
        }
        "presencePolicyV2" => {
            out.push_str("<provisionGroup name=\"presencePolicyV2\"><propertyEntryList>");
            // All six properties MUST be present (§2.2.2.5.9, p. 59). Location is not published
            // by default (data minimisation, inference from BSI CON.2).
            let depth = cfg.note_history_depth.to_string();
            for (n, v) in [
                ("EnablePrivacyMode", bool_text(cfg.privacy_mode)),
                ("AutoInitiateContacts", "false"),
                ("PublishLocationDataDefault", "false"),
                ("DisplayPublishedPhotoDefault", "true"),
                ("PersonalNoteHistoryDepth", depth.as_str()),
                ("SubscribeToCollapsedDG", "false"),
            ] {
                out.push_str(&format!("<property name=\"{n}\">{v}</property>"));
            }
            out.push_str("</propertyEntryList></provisionGroup>");
        }
        "persistentChatConfiguration" => {
            out.push_str(
                "<provisionGroup name=\"persistentChatConfiguration\"><propertyEntryList>",
            );
            out.push_str(&format!(
                "<property name=\"EnablePersistentChat\">{}</property>",
                bool_text(cfg.persistent_chat)
            ));
            // One pool per user, the user's own address (example §4.2.2: one URI as default and
            // the same in the list); no room management web application (inference).
            if cfg.persistent_chat {
                let pool = escape(&format!("{aor};gruu;opaque=app:pchat:pool"));
                out.push_str(&format!(
                    "<property name=\"DefaultPersistentChatPoolUri\">{pool}</property><property name=\"PersistentChatPoolUris\">{pool}</property>"
                ));
            }
            out.push_str("</propertyEntryList></provisionGroup>");
        }
        _ => {}
    }
}

/// The response document for the requested groups (§2.2.2.5) of user `aor`.
pub fn document(cfg: &Config, aor: &str, requested: &[String]) -> String {
    let mut out = format!("<provisionGroupList xmlns=\"{RESPONSE_NS}\">");
    for name in requested {
        if let Some(served) = SERVED.iter().find(|s| s.eq_ignore_ascii_case(name)) {
            group_xml(cfg, aor, served, &mut out);
        }
    }
    out.push_str("</provisionGroupList>");
    out
}

/// Answers a provisioning SUBSCRIBE from the authenticated `aor` (§3.3.2.4.1).
pub fn handle(cfg: &Config, req: &Message, aor: &str, local: &Local<'_>) -> Outcome {
    if !is_provisioning(req) {
        return reject(req, local, 489, "Bad Event");
    }
    // §2.2.2.1: "No Require headers are present in the request" (RFC 3261 §8.2.2.3: 420).
    let required: Vec<&str> = req.header_values("Require").collect();
    if !required.is_empty() {
        let mut m = error(req, local, 420, "Bad Extension");
        m.push_header("Unsupported", &required.join(", "));
        return Outcome::Rejected(m);
    }
    // Own AOR only: self-request (From = To = AOR). Delegation (p-session-on-behalf-of) and
    // server entities are not supported yet (open).
    let to = req.to().ok().flatten().and_then(|t| normalise_aor(&t.uri));
    let from = req
        .from()
        .ok()
        .flatten()
        .and_then(|f| normalise_aor(&f.uri));
    if to.as_deref() != Some(aor)
        || from.as_deref() != Some(aor)
        || req.header_values("p-session-on-behalf-of").next().is_some()
    {
        return reject(req, local, 403, "Forbidden");
    }
    // §2.2.2.1: "SHOULD reject a request with a 406 response if the Accept header is not set to
    // this value".
    let accepts = req
        .header_values("Accept")
        .flat_map(|v| v.split(','))
        .any(|t| media_type(t) == CONTENT_TYPE);
    if !accepts {
        return reject(req, local, 406, "Not Acceptable");
    }
    // RFC 3261 §21.4.13: an unsupported body type gets 415 with Accept.
    let ctype_ok =
        matches!(req.single("Content-Type"), Ok(Some(t)) if media_type(t) == CONTENT_TYPE);
    if !ctype_ok {
        let mut m = error(req, local, 415, "Unsupported Media Type");
        m.push_header("Accept", CONTENT_TYPE);
        return Outcome::Rejected(m);
    }
    if req.body.len() > MAX_BODY {
        return reject(req, local, 413, "Request Entity Too Large");
    }
    // `Expires: 0` is asked for (§2.2.2.1); another value is answered with 0 as well
    // (RFC 3265 §3.1.6.1 lets the notifier shorten it), a malformed one is refused.
    match req.expires() {
        Ok(None) => {}
        Ok(Some(e)) if e.trim().parse::<u32>().is_ok() => {}
        _ => return reject(req, local, 400, "Bad Request"),
    }
    let Ok(groups) = requested_groups(&req.body) else {
        return reject(req, local, 400, "Bad Request");
    };
    let body = document(cfg, aor, &groups).into_bytes();
    let cseq = match req.cseq() {
        Ok(Some(c)) => c.number,
        _ => return reject(req, local, 400, "Bad Request"),
    };
    let piggyback = req
        .header_values("Supported")
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("ms-piggyback-first-notify"));
    let mut reply = response(req, 200, "OK", Some(local.to_tag));
    reply.push_header("Contact", local.contact);
    reply.push_header("Expires", "0");
    reply.push_header("Server", "RTC/4.0");
    if piggyback {
        // Example §4.2.2, p. 98.
        reply.push_header("Event", EVENT);
        reply.push_header("subscription-state", "terminated;expires=0");
        reply.push_header("ms-piggyback-cseq", &cseq.to_string());
        reply.push_header("Supported", "ms-piggyback-first-notify");
        reply.push_header("Content-Type", CONTENT_TYPE);
        reply.body = body;
        return Outcome::Piggyback(reply);
    }
    // RFC 3265 §3.2.4: the NOTIFY goes to the subscriber's Contact in the dialog the 200 made.
    let (Ok(Some(target)), Ok(Some(from_value)), Ok(Some(call_id))) = (
        req.single_name_addr("Contact"),
        req.single("From"),
        req.call_id(),
    ) else {
        return reject(req, local, 400, "Bad Request");
    };
    let mut n = Message::request("NOTIFY", &target.uri);
    n.push_header("Via", local.via);
    n.push_header("Max-Forwards", "70");
    n.push_header("From", &format!("<{aor}>;tag={}", local.to_tag));
    n.push_header("To", from_value);
    n.push_header("Call-ID", call_id);
    n.push_header("CSeq", "1 NOTIFY");
    n.push_header("Contact", local.contact);
    n.push_header("Event", EVENT);
    n.push_header("Subscription-State", "terminated;reason=timeout");
    n.push_header("Content-Type", CONTENT_TYPE);
    n.body = body;
    Outcome::Notify { reply, notify: n }
}

#[cfg(test)]
mod tests;
