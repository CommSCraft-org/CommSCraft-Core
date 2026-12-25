//! The Media Relay Authentication Service ([MS-AVEDGEA] 20250520): a SIP SERVICE with an XML
//! request gives the signed-in user a relay token and the relay's address (SRV-SR-24).

use crate::token::Keys;
use commscraft_sip_msg::Message;
use commscraft_xml::{escape, Element, Limits};
use std::net::IpAddr;

/// §3.1.5.1, p. 21.
pub const CONTENT_TYPE: &str = "application/msrtc-media-relay-auth+xml";
/// §2.2.1, p. 11 (and the example of §4.2.2, p. 27).
pub const NAMESPACE: &str = "http://schemas.microsoft.com/2006/09/sip/mrasp";
/// The `opaque` URI parameter of the service ([MS-SIPREGE] 20250819 §4.2.2 example and
/// [MS-AVEDGEA] §4.2.2, p. 27: `opaque=srvr:MRAS:…`).
pub const OPAQUE: &str = "srvr:MRAS";
/// The version this server implements (§1.5, p. 9: "3.0").
pub const SERVER_VERSION: &str = "3.0";
/// Default token lifetime in minutes (§2.2.2.1.3.2, p. 13: 480).
pub const DEFAULT_MINUTES: u32 = 480;
/// `maxOccurs` of credentialsRequest (§2.2.2.1.2, p. 11).
pub const MAX_OCCURS: usize = 100;
/// Server policy (§3.1.5.1.2, p. 22): credentials requests per request. A client asks for one.
pub const MAX_PER_REQUEST: usize = 8;
/// Largest request body (a policy of ours; one request with a few identities is far smaller).
pub const MAX_BODY: usize = 16 * 1024;
const MAX_URI: usize = 512;

/// Where a relay is reached: the intranet one (`Config::relay`) and, with an edge in the DMZ,
/// the internet one (`Config::internet`), as the TURN server with two interfaces of
/// [MS-AVEDGEA] 20250520 §1.5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relay {
    /// The name for load-balanced requests; the address when not set.
    pub host: Option<String>,
    /// The address for `directip` requests (§3.1.5.4, p. 23).
    pub address: IpAddr,
    pub udp_port: u16,
    /// The TCP port, when a relay serves TCP; not announced otherwise (`tcpPort` is optional,
    /// §2.2.4.4, p. 17).
    pub tcp_port: Option<u16>,
}

#[derive(Debug)]
pub struct Config {
    pub keys: Keys,
    /// The relay for clients inside (`intranet`).
    pub relay: Relay,
    /// The relay for clients outside (`internet`), on the edge; `None`: no relay towards the
    /// internet.
    pub internet: Option<Relay>,
    /// The configured lifetime in minutes (at most [`DEFAULT_MINUTES`]·3 by configuration).
    pub minutes: u32,
}

/// The answer to a request to the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub code: u16,
    pub reason: &'static str,
    /// The XML body (`None` for the two errors without one, §3.1.5.1, p. 21).
    pub body: Option<String>,
    /// Add `Accept: application/msrtc-media-relay-auth+xml` (415, §3.1.5.1, p. 21).
    pub accept: bool,
    /// Why a request was refused by policy (for the audit log), never with token data.
    pub refused: Option<&'static str>,
    /// Tokens issued and their lifetime in minutes (for the audit log).
    pub issued: Option<(usize, u64)>,
}

/// The reason phrases of §2.2.4.7 (p. 18) with their SIP codes (§3.1.5.6, pp. 23–24).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fail {
    Malformed,
    TooLarge,
    Forbidden,
    VersionMismatch,
    Internal,
}

impl Fail {
    fn phrase(self) -> &'static str {
        match self {
            Fail::Malformed => "Request Malformed",
            Fail::TooLarge => "Request Too Large",
            Fail::Forbidden => "Forbidden",
            Fail::VersionMismatch => "Version Mismatch",
            Fail::Internal => "Internal Server Error",
        }
    }
    fn code(self) -> (u16, &'static str) {
        match self {
            Fail::Malformed => (400, "Bad Request"),
            Fail::TooLarge => (413, "Request Entity Too Large"),
            Fail::Forbidden => (403, "Forbidden"),
            Fail::VersionMismatch => (501, "Not Implemented"),
            Fail::Internal => (500, "Server Internal Error"),
        }
    }
}

/// The service's URI for `aor` (announced by provisioning as `mrasUri`, [MS-SIPREGE] 20250819
/// §2.2.2.5.1, p. 27); the request URI is checked with [`is_service_uri`].
pub fn uri(aor: &str) -> String {
    format!("{aor};gruu;opaque={OPAQUE}")
}

/// A request URI of the service: its `opaque` parameter (case-insensitive) is ours.
pub fn is_service_uri(params: &[(String, Option<String>)]) -> bool {
    params.iter().any(|(n, v)| {
        n == "opaque"
            && v.as_deref().is_some_and(|v| {
                let v = v.trim_matches('"');
                v.eq_ignore_ascii_case(OPAQUE)
                    || v.get(..OPAQUE.len() + 1)
                        .is_some_and(|p| p.eq_ignore_ascii_case(&format!("{OPAQUE}:")))
            })
    })
}

fn sip_uri(v: &str) -> bool {
    v.len() <= MAX_URI
        && v.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("sip:"))
        && v.len() > 4
        && !v
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || "<>\"".contains(c))
}

fn version_ok(v: &str) -> bool {
    // versionType (§2.2.4.12, p. 20): [0-9]+\.[0-9]+, at most 5 characters.
    let mut parts = v.split('.');
    v.len() <= 5
        && matches!((parts.next(), parts.next(), parts.next()),
            (Some(a), Some(b), None) if !a.is_empty() && !b.is_empty()
                && a.bytes().all(|c| c.is_ascii_digit()) && b.bytes().all(|c| c.is_ascii_digit()))
}

/// The response version on a mismatch: the highest supported below the client's (§3.1.5.2.2,
/// p. 22), else ours.
fn lower_version(v: &str) -> &'static str {
    let major = v
        .split('.')
        .next()
        .and_then(|m| m.parse::<u32>().ok())
        .unwrap_or(0);
    match major {
        0 | 1 => SERVER_VERSION,
        2 => "1.0",
        3 => "2.0",
        _ => SERVER_VERSION,
    }
}

/// One `mediaRelay` (§2.2.4.4, p. 17): its location, the address (`directip`, §3.1.5.4) or
/// the name, the UDP port and the TCP port when it serves TCP.
fn media_relay(location: &str, r: &Relay, direct: bool) -> String {
    let host = if direct {
        format!("<directIPAddress>{}</directIPAddress>", r.address)
    } else {
        let h = r.host.clone().unwrap_or_else(|| r.address.to_string());
        format!("<hostName>{}</hostName>", escape(&h))
    };
    format!(
        "<mediaRelay><location>{location}</location>{host}<udpPort>{}</udpPort>{}</mediaRelay>",
        r.udp_port,
        r.tcp_port
            .map(|p| format!("<tcpPort>{p}</tcpPort>"))
            .unwrap_or_default()
    )
}

fn media_type(msg: &Message) -> String {
    msg.header_values("Content-Type")
        .next()
        .and_then(|v| v.split(';').next())
        .map(|v| v.trim().to_ascii_lowercase())
        .unwrap_or_default()
}

fn same_user(uri: &str, aor: &str) -> bool {
    // The SIP URI without parameters, case-insensitive (the AOR is lower case).
    uri.split(';')
        .next()
        .is_some_and(|u| u.eq_ignore_ascii_case(aor))
}

struct Request {
    id: String,
    version: String,
    to: String,
    from: String,
    direct: bool,
    creds: Vec<Creds>,
}

struct Creds {
    id: String,
    identity: String,
    location: Option<String>,
    minutes: Option<u64>,
}

fn text_of(e: &Element) -> Option<String> {
    // Simple content only: an element child makes the request malformed.
    if e.elements().next().is_some() {
        return None;
    }
    Some(e.text().trim().to_string())
}

/// Parses and schema-checks the request (§2.2.2, pp. 11–13; §3.1.5.1.1, p. 21).
fn parse(body: &str) -> Result<Request, Fail> {
    let root = commscraft_xml::parse(
        body,
        &Limits {
            max_input: MAX_BODY,
            max_depth: 4,
            max_attributes: 16,
            max_name_len: 64,
            max_nodes: 2000,
        },
    )
    .map_err(|_| Fail::Malformed)?;
    if root.name != "request" || root.namespace.as_deref() != Some(NAMESPACE) {
        return Err(Fail::Malformed);
    }
    let attr64 = |e: &Element, n: &str| {
        e.attr(n)
            .filter(|v| v.chars().count() <= 64)
            .map(str::to_string)
            .ok_or(Fail::Malformed)
    };
    let id = attr64(&root, "requestID")?;
    let version = root
        .attr("version")
        .filter(|v| version_ok(v))
        .ok_or(Fail::Malformed)?
        .to_string();
    let to = root
        .attr("to")
        .filter(|v| sip_uri(v))
        .ok_or(Fail::Malformed)?
        .to_string();
    let from = root
        .attr("from")
        .filter(|v| sip_uri(v))
        .ok_or(Fail::Malformed)?
        .to_string();
    let direct = match root.attr("route") {
        None | Some("loadbalanced") => false,
        Some("directip") => true,
        Some(_) => return Err(Fail::Malformed),
    };
    let mut creds = Vec::new();
    let mut count = 0usize;
    for e in root.elements() {
        if e.name != "credentialsRequest" || e.namespace.as_deref() != Some(NAMESPACE) {
            return Err(Fail::Malformed);
        }
        count = count.saturating_add(1);
        if count > MAX_OCCURS {
            continue;
        }
        let cid = attr64(e, "credentialsRequestID")?;
        let (mut identity, mut location, mut minutes) = (None, None, None);
        // Sequence identity, location?, duration? (§2.2.2.1.3.2, p. 13).
        let mut order = 0u8;
        for c in e.elements() {
            let v = text_of(c).ok_or(Fail::Malformed)?;
            match (c.name.as_str(), order) {
                ("identity", 0) => {
                    if v.is_empty() || v.chars().count() > 64_000 {
                        return Err(Fail::Malformed);
                    }
                    identity = Some(v);
                    order = 1;
                }
                ("location", 1) => {
                    if v != "intranet" && v != "internet" {
                        return Err(Fail::Malformed);
                    }
                    location = Some(v);
                    order = 2;
                }
                ("duration", 1 | 2) => {
                    // positiveInteger; a value beyond u64 is still positive.
                    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(Fail::Malformed);
                    }
                    let n = v.parse::<u64>().unwrap_or(u64::MAX);
                    if n == 0 {
                        return Err(Fail::Malformed);
                    }
                    minutes = Some(n);
                    order = 3;
                }
                _ => return Err(Fail::Malformed),
            }
        }
        creds.push(Creds {
            id: cid,
            identity: identity.ok_or(Fail::Malformed)?,
            location,
            minutes,
        });
    }
    if count == 0 {
        return Err(Fail::Malformed);
    }
    if count > MAX_OCCURS {
        // Schema-valid but too many (§3.1.5.1.1, p. 21); the attributes are still copied.
        return Err(Fail::TooLarge);
    }
    Ok(Request {
        id,
        version,
        to,
        from,
        direct,
        creds,
    })
}

fn response_xml(
    version: &str,
    server_version: bool,
    ids: Option<&Request>,
    phrase: &str,
) -> String {
    let mut s = format!("<?xml version=\"1.0\"?><response xmlns=\"{NAMESPACE}\"");
    if let Some(r) = ids {
        s.push_str(&format!(
            " requestID=\"{}\" to=\"{}\" from=\"{}\"",
            escape(&r.id),
            escape(&r.to),
            escape(&r.from)
        ));
    }
    s.push_str(&format!(" version=\"{}\"", escape(version)));
    if server_version {
        s.push_str(&format!(" serverVersion=\"{SERVER_VERSION}\""));
    }
    s.push_str(&format!(" reasonPhrase=\"{phrase}\">"));
    s
}

fn failure(
    fail: Fail,
    version: &str,
    req: Option<&Request>,
    refused: Option<&'static str>,
) -> Answer {
    let (code, reason) = fail.code();
    let server_version = req.is_some_and(|r| r.version != "1.0");
    let mut body = response_xml(version, server_version, req, fail.phrase());
    body.push_str("</response>");
    Answer {
        code,
        reason,
        body: Some(body),
        accept: false,
        refused,
        issued: None,
    }
}

/// Answers a request to the service from the authenticated user `aor` at `now` (Unix seconds).
pub fn answer(cfg: &Config, msg: &Message, aor: &str, now: u64) -> Answer {
    let bare = |code, reason, accept| Answer {
        code,
        reason,
        body: None,
        accept,
        refused: None,
        issued: None,
    };
    // §3.1.5.1 (p. 21): only SERVICE, only our content type – both without an XML body.
    if !msg
        .method()
        .is_some_and(|m| m.eq_ignore_ascii_case("SERVICE"))
    {
        return bare(501, "Not Implemented", false);
    }
    if media_type(msg) != CONTENT_TYPE {
        return bare(415, "Unsupported Media Type", true);
    }
    if msg.body.len() > MAX_BODY {
        return failure(Fail::TooLarge, SERVER_VERSION, None, None);
    }
    let Ok(body) = std::str::from_utf8(&msg.body) else {
        return failure(Fail::Malformed, SERVER_VERSION, None, None);
    };
    let req = match parse(body) {
        Ok(r) => r,
        // Not readable: the server version (§3.1.5.2.2, p. 22), no copied attributes
        // (§2.2.3.1.2, p. 14).
        Err(f) => return failure(f, SERVER_VERSION, None, None),
    };
    // §3.1.5.2.1 (p. 22).
    if !matches!(req.version.as_str(), "1.0" | "2.0" | "3.0") {
        let v = lower_version(&req.version);
        return failure(Fail::VersionMismatch, v, Some(&req), None);
    }
    let version = req.version.clone();
    // Server policies (§3.1.5.1.2, p. 22; §5.1.3, p. 29: the service authenticates the client
    // and checks the request before it hands out tokens): tokens only for the signed-in user.
    let refuse = |why| failure(Fail::Forbidden, &version, Some(&req), Some(why));
    if !same_user(&req.from, aor) {
        return refuse("from is not the signed-in user");
    }
    if req.creds.len() > MAX_PER_REQUEST {
        return refuse("too many credentials requests");
    }
    if req.creds.iter().any(|c| !same_user(&c.identity, aor)) {
        return refuse("identity is not the signed-in user");
    }
    if cfg.internet.is_none()
        && req
            .creds
            .iter()
            .any(|c| c.location.as_deref() == Some("internet"))
    {
        return refuse("no internet relay");
    }
    let mut out = response_xml(&version, version != "1.0", Some(&req), "OK");
    let mut longest = 0u64;
    for c in &req.creds {
        let minutes = c
            .minutes
            .unwrap_or(u64::from(cfg.minutes))
            .min(u64::from(cfg.minutes))
            .max(1);
        longest = longest.max(minutes);
        let expires = now.saturating_add(minutes.saturating_mul(60));
        let Some(t) = cfg.keys.issue(aor, expires) else {
            // §3.1.5.5 (p. 23): an unexpected server error.
            return failure(Fail::Internal, &version, Some(&req), None);
        };
        let user = commscraft_sipae::base64::encode(t.username.as_bytes());
        let pass = zeroize::Zeroizing::new(commscraft_sipae::base64::encode(t.password.as_bytes()));
        // §3.1.5.1 (p. 23): the relays of the location asked for, else both interfaces.
        let relays: String = [
            ("intranet", Some(&cfg.relay)),
            ("internet", cfg.internet.as_ref()),
        ]
        .into_iter()
        .filter(|(l, _)| c.location.as_deref().is_none_or(|w| w == *l))
        .filter_map(|(l, r)| r.map(|r| media_relay(l, r, req.direct)))
        .collect();
        out.push_str(&format!(
            "<credentialsResponse credentialsRequestID=\"{}\"><credentials><username>{user}</username><password>{}</password><duration>{minutes}</duration></credentials><mediaRelayList>{relays}</mediaRelayList></credentialsResponse>",
            escape(&c.id),
            pass.as_str(),
        ));
    }
    out.push_str("</response>");
    Answer {
        code: 200,
        reason: "OK",
        body: Some(out),
        accept: false,
        refused: None,
        issued: Some((req.creds.len(), longest)),
    }
}

#[cfg(test)]
mod tests;
