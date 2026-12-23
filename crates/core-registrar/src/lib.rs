//! The SIP registrar: REGISTER after authentication, bindings keyed by `+sip.instance`, GRUU,
//! expiry, and the 200 OK with `presence-state`, `ms-keep-alive` and `Server`.
//!
//! Sources: [MS-SIPREGE] 20250819 §2.2.1.1–2.2.1.2 (p. 14), §2.2.1.4 presence-state (p. 15),
//! §2.2.1.9 Server header, §2.2.1.10 no wildcard Contact, §3.1.2 server role (pp. 77–80);
//! [MS-SIPRE] 20250520 §2.2.2–2.2.3 GRUU syntax (pp. 21–23); [MS-CONMGMT] 20250520 §2.2.1
//! ms-keep-alive (pp. 10–11); RFC 3261 §10.3.
//!
//! The crate is sans-I/O. The caller authenticates the request first (`commscraft-core-auth`),
//! passes the authenticated AOR and SA, and signs the returned response.
//!
//! Security by design: the binding belongs to the authenticated AOR only (To must equal it,
//! SRV-SR-03); the number of bindings per user and in total is bounded (SRV-SR-07); expiry values
//! are clamped.

use commscraft_core_auth::{normalise_aor, response, ConnId, SaId};
use commscraft_sip_msg::{Message, NameAddr};
use std::collections::HashMap;

/// Lowest expiry the registrar grants ([MS-SIPREGE] §3.1.2.2, p. 77: "no less than 30 seconds").
pub const MIN_EXPIRES: u64 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// SIP domains this registrar serves (lower case), e.g. `example.test`.
    pub domains: Vec<String>,
    /// Expiry granted when the client asks for more or names none (inference: 7200 s as in
    /// [MS-SIPAE] §4.3 step 7).
    pub max_expires: u64,
    /// Keep-alive timeout offered in `ms-keep-alive` (seconds).
    pub keepalive_timeout: u64,
    pub max_endpoints_per_user: usize,
    pub max_bindings: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            domains: Vec::new(),
            max_expires: 7200,
            keepalive_timeout: 300,
            max_endpoints_per_user: 8,
            max_bindings: 200_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub aor: String,
    pub epid: String,
    /// `+sip.instance` UUID, lower case without `urn:uuid:`.
    pub instance: String,
    pub gruu: String,
    /// The Contact URI as the client sent it.
    pub contact: String,
    pub conn: ConnId,
    pub sa: SaId,
    pub expires_at: u64,
    /// Order of creation, to find the oldest endpoint of a user.
    pub serial: u64,
    /// Call-ID and From tag of the last REGISTER: the dialog a deregister NOTIFY uses
    /// ([MS-SIPREGE] 20250819 §3.2.2.4.1, p. 81).
    pub call_id: String,
    pub from_tag: String,
}

/// Why the registrar ends a registration on its own ([MS-SIPREGE] 20250819 §2.2.1.13,
/// pp. 18–19).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deregistration {
    /// Policy, e.g. the endpoint quota (ErrorId 4140).
    Unregistered,
    /// The user is disabled for SIP (ErrorId 4141).
    Rejected,
    /// Service temporarily unavailable for the user, e.g. while being moved (ErrorId 4142).
    Deactivated,
}

impl Deregistration {
    fn body(self) -> &'static str {
        match self {
            Self::Unregistered => "deregistered;event=unregistered",
            Self::Rejected => "deregistered;event=rejected",
            Self::Deactivated => "deregistered;event=deactivated",
        }
    }

    fn diagnostics(self) -> &'static str {
        match self {
            Self::Unregistered => "4140;reason=\"Endpoint quota exceeded\"",
            Self::Rejected => "4141;reason=\"User disabled\"",
            Self::Deactivated => "4142;reason=\"User moved\"",
        }
    }
}

/// Upper bounds for the dialog identifiers kept per binding.
const MAX_CALL_ID: usize = 256;
const MAX_TAG: usize = 128;

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.!%*_+`'~".contains(&b))
}

fn is_call_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_CALL_ID && s.bytes().all(|b| b.is_ascii_graphic())
}

/// The deregister NOTIFY for binding `b` ([MS-SIPREGE] 20250819 §2.2.1.11, p. 17;
/// §2.2.1.13, p. 18; §3.2.2.4.1, p. 81; example §4.1.3, p. 96): inside the REGISTER dialog
/// (its Call-ID, the client's From tag as To tag), `Event: registration-notify`,
/// `subscription-state: terminated;expires=0`, `Content-Type: text/registration-event`.
/// Unsigned: the caller signs it with the binding's SA. `local_tag` and `branch` come from the
/// caller's random source.
pub fn deregister_notify(
    b: &Binding,
    why: Deregistration,
    fqdn: &str,
    port: u16,
    local_tag: &str,
    branch: &str,
) -> Message {
    let mut m = Message::request("NOTIFY", &b.contact);
    m.push_header(
        "Via",
        &format!(
            "SIP/2.0/TLS {fqdn}:{port};branch={}{branch}",
            commscraft_core_auth::branch::REGISTRAR
        ),
    );
    m.push_header("Max-Forwards", "70");
    m.push_header("From", &format!("<{}>;tag={local_tag}", b.aor));
    m.push_header(
        "To",
        &format!("<{}>;tag={};epid={}", b.aor, b.from_tag, b.epid),
    );
    m.push_header("Call-ID", &b.call_id);
    // Inference: the example (§4.1.3) uses 1; the client does not check it.
    m.push_header("CSeq", "1 NOTIFY");
    m.push_header("Content-Type", "text/registration-event");
    m.push_header("Event", "registration-notify");
    m.push_header("subscription-state", "terminated;expires=0");
    m.push_header("ms-diagnostics-public", why.diagnostics());
    m.body = why.body().as_bytes().to_vec();
    m
}

/// What happened besides the response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Added(Binding),
    Refreshed(Binding),
    Removed(Binding),
    /// The user's oldest endpoint was dropped to stay within the quota ([MS-SIPREGE] §3.2,
    /// p. 80: deregister NOTIFY with "unregistered" – sent by the caller).
    Evicted(Binding),
}

pub struct Outcome {
    /// The response to send (unsigned).
    pub reply: Message,
    pub changes: Vec<Change>,
}

pub struct Registrar {
    cfg: Config,
    /// Key: (AOR, instance).
    bindings: HashMap<(String, String), Binding>,
    serial: u64,
}

/// [MS-OCER] 20250520 §2.2.1: `ms-diagnostics: <id>;reason="…"`.
fn error(req: &Message, code: u16, reason: &str, diag: Option<(u32, &str)>) -> Outcome {
    let mut m = response(req, code, reason, None);
    if let Some((id, text)) = diag {
        m.push_header(
            "ms-diagnostics",
            &format!("{id};reason=\"{text}\";source=\"commscraft-core\""),
        );
    }
    Outcome {
        reply: m,
        changes: Vec::new(),
    }
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches('"')
}

/// `urn:uuid:XXXX` → 32 lower-case hex digits; `None` if it is no UUID.
/// The `+sip.instance` UUID of a Contact parameter: lower case hex without `urn:uuid:`, or
/// `None` if it is no UUID.
pub fn instance_key(value: &str) -> Option<String> {
    let v = unquote(value).trim_start_matches('<').trim_end_matches('>');
    let lower = v.to_ascii_lowercase();
    let u = lower.strip_prefix("urn:uuid:")?;
    let hex: String = u.chars().filter(|c| *c != '-').collect();
    (hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then_some(hex)
}

fn dashed(hex: &str) -> String {
    let p = |a: usize, b: usize| hex.get(a..b).unwrap_or("");
    format!(
        "{}-{}-{}-{}-{}",
        p(0, 8),
        p(8, 12),
        p(12, 16),
        p(16, 20),
        p(20, 32)
    )
}

/// `encoded-uuid-val` ([MS-SIPRE] §2.2.2: 1*paramchar): the instance hex digits. The encoding
/// is the registrar's choice (inference); the client treats the GRUU as opaque.
fn gruu_for(aor: &str, instance: &str) -> String {
    format!("{aor};opaque=user:epid:{instance};gruu")
}

impl Registrar {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            bindings: HashMap::new(),
            serial: 0,
        }
    }

    pub fn max_endpoints_per_user(&self) -> usize {
        self.cfg.max_endpoints_per_user
    }

    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }

    /// Bindings of an AOR.
    pub fn lookup<'a>(&'a self, aor: &'a str) -> impl Iterator<Item = &'a Binding> + 'a {
        self.bindings.values().filter(move |b| b.aor == aor)
    }

    /// The binding a GRUU names.
    pub fn by_gruu(&self, gruu: &str) -> Option<&Binding> {
        let g = gruu.to_ascii_lowercase();
        self.bindings
            .values()
            .find(|b| b.gruu.eq_ignore_ascii_case(&g))
    }

    /// Processes an authenticated REGISTER from `aor` ([MS-SIPREGE] §3.1.2.5.1, pp. 78–79).
    pub fn register(
        &mut self,
        req: &Message,
        aor: &str,
        sa: SaId,
        conn: ConnId,
        now: u64,
    ) -> Outcome {
        // RFC 3261 §10.3 step 1: the Request-URI names one of our domains.
        let ruri = match &req.start {
            commscraft_sip_msg::StartLine::Request { uri, .. } => uri.to_ascii_lowercase(),
            commscraft_sip_msg::StartLine::Response { .. } => {
                return error(req, 400, "Bad Request", None)
            }
        };
        let domain = ruri
            .strip_prefix("sip:")
            .and_then(|r| r.split([';', ':']).next())
            .unwrap_or("");
        if !self.cfg.domains.iter().any(|d| d == domain) {
            return error(req, 404, "Not Found", None);
        }
        // §2.2.1.1: an Event header must be "registration" (489, ErrorId 4055).
        let mut events = req.header_values("Event");
        if let Some(e) = events.next() {
            if !e.trim().eq_ignore_ascii_case("registration") || events.next().is_some() {
                return error(
                    req,
                    489,
                    "Bad Event",
                    Some((4055, "Event header is not set to registration")),
                );
            }
        }
        // §3.1.2.5.1 table: msrtc-event-categories without gruu-10 → 421, ErrorId 2057.
        let supported: Vec<String> = req
            .header_values("Supported")
            .flat_map(|v| v.split(','))
            .map(|t| t.trim().to_ascii_lowercase())
            .collect();
        let has = |t: &str| supported.iter().any(|s| s == t);
        if has("msrtc-event-categories") && !has("gruu-10") {
            let mut o = error(
                req,
                421,
                "Extension Required",
                Some((2057, "Supported header does not have gruu-10")),
            );
            o.reply.push_header("Require", "gruu-10");
            return o;
        }
        // RFC 3261 §10.3 steps 3–5: the To AOR is the authenticated one.
        let to_aor = req.to().ok().flatten().and_then(|t| normalise_aor(&t.uri));
        if to_aor.as_deref() != Some(aor) {
            return error(req, 403, "Forbidden", None);
        }
        let epid = req
            .from()
            .ok()
            .flatten()
            .and_then(|f| f.param("epid").map(str::to_ascii_lowercase));
        let contacts: Vec<NameAddr> = match req.name_addrs("Contact") {
            Ok(c) => c,
            Err(_) => return error(req, 400, "Bad Request", None),
        };
        // §2.2.1.10: no wildcard; one Contact per REGISTER (inference: the client sends one).
        let [contact] = contacts.as_slice() else {
            return error(req, 400, "Bad Request", None);
        };
        if contact.uri.trim() == "*" {
            return error(req, 400, "Bad Request", None);
        }
        let instance = match contact.param("+sip.instance").and_then(instance_key) {
            Some(i) => i,
            None => {
                return error(
                    req,
                    400,
                    "Bad Request",
                    Some((4010, "Missing endpoint identifier")),
                )
            }
        };
        let Some(epid) = epid else {
            return error(
                req,
                400,
                "Bad Request",
                Some((4010, "Missing endpoint identifier")),
            );
        };
        // RFC 3261 §8.1.1.3–4: a request carries a Call-ID and a From tag; both name the
        // dialog of a later deregister NOTIFY, so they are bounded and of plain characters.
        let call_id = req.call_id().ok().flatten().map(str::to_string);
        let from_tag = req
            .from()
            .ok()
            .flatten()
            .and_then(|f| f.param("tag").map(str::to_string));
        let (Some(call_id), Some(from_tag)) = (call_id, from_tag) else {
            return error(req, 400, "Bad Request", None);
        };
        if !is_call_id(&call_id) || from_tag.len() > MAX_TAG || !is_token(&from_tag) {
            return error(req, 400, "Bad Request", None);
        }
        // Expiry: Contact parameter, else Expires header, else the maximum.
        let asked = contact
            .param("expires")
            .or(req.expires().ok().flatten())
            .map(|e| e.trim().parse::<u64>());
        let asked = match asked {
            None => self.cfg.max_expires,
            Some(Ok(e)) => e,
            Some(Err(_)) => return error(req, 400, "Bad Request", None),
        };
        let key = (aor.to_string(), instance.clone());
        if asked == 0 {
            let mut reply = response(req, 200, "OK", None);
            reply.push_header("Expires", "0");
            reply.push_header("Server", "RTC/4.0");
            let changes = self
                .bindings
                .remove(&key)
                .map(Change::Removed)
                .into_iter()
                .collect();
            return Outcome { reply, changes };
        }
        if asked < MIN_EXPIRES {
            let mut o = error(req, 423, "Interval Too Brief", None);
            o.reply.push_header("Min-Expires", &MIN_EXPIRES.to_string());
            return o;
        }
        let expires = asked.min(self.cfg.max_expires);
        let mut changes = Vec::new();
        let existing = self.bindings.get(&key).cloned();
        if existing.is_none() {
            if self.bindings.len() >= self.cfg.max_bindings {
                let mut o = error(req, 503, "Service Unavailable", None);
                o.reply.push_header("Retry-After", "60");
                return o;
            }
            // Quota per user: drop the oldest endpoint.
            let mut own: Vec<&Binding> = self.lookup(aor).collect();
            if own.len() >= self.cfg.max_endpoints_per_user {
                own.sort_by_key(|b| b.serial);
                if let Some(oldest) = own.first().map(|b| (b.aor.clone(), b.instance.clone())) {
                    if let Some(b) = self.bindings.remove(&oldest) {
                        changes.push(Change::Evicted(b));
                    }
                }
            }
        }
        self.serial = self.serial.saturating_add(1);
        let binding = Binding {
            aor: aor.to_string(),
            epid,
            instance: instance.clone(),
            gruu: gruu_for(aor, &instance),
            contact: contact.uri.clone(),
            conn,
            sa,
            expires_at: now.saturating_add(expires),
            serial: existing.as_ref().map_or(self.serial, |b| b.serial),
            call_id,
            from_tag,
        };
        let action = if existing.is_some() {
            changes.push(Change::Refreshed(binding.clone()));
            "refreshed"
        } else {
            changes.push(Change::Added(binding.clone()));
            "added"
        };
        let mut reply = response(req, 200, "OK", None);
        reply.push_header(
            "Contact",
            &format!(
                "<{}>;expires={expires};+sip.instance=\"<urn:uuid:{}>\";gruu=\"{}\"",
                binding.contact,
                dashed(&instance),
                binding.gruu
            ),
        );
        reply.push_header("Expires", &expires.to_string());
        // [MS-CONMGMT] §3.4.5.2 (p. 18): answer only a UAC offer with hop-hop=yes.
        let offered = req.header_values("ms-keep-alive").count() == 1
            && req.header_values("ms-keep-alive").any(|v| {
                let mut parts = v.split(';').map(str::trim);
                parts.next().is_some_and(|r| r.eq_ignore_ascii_case("UAC"))
                    && parts.any(|p| {
                        p.split_once('=').is_some_and(|(k, v)| {
                            k.trim().eq_ignore_ascii_case("hop-hop")
                                && v.trim().eq_ignore_ascii_case("yes")
                        })
                    })
            });
        if offered {
            reply.push_header(
                "ms-keep-alive",
                &format!(
                    "UAS; tcp=no; hop-hop=yes; end-end=no; timeout={}",
                    self.cfg.keepalive_timeout
                ),
            );
        }
        reply.push_header("presence-state", &format!("register-action=\"{action}\""));
        reply.push_header("Supported", "gruu-10");
        reply.push_header("Server", "RTC/4.0");
        self.bindings.insert(key, binding);
        Outcome { reply, changes }
    }

    /// Removes expired bindings ([MS-SIPREGE] §3.1.2.6, p. 79).
    pub fn expire(&mut self, now: u64) -> Vec<Binding> {
        self.remove_where(|b| now >= b.expires_at)
    }

    /// Removes the bindings of a closed connection or a discarded SA.
    pub fn drop_connection(&mut self, conn: ConnId) -> Vec<Binding> {
        self.remove_where(|b| b.conn == conn)
    }

    /// The bindings of connection `from` now go over `to` with security association `sa`
    /// (make-before-break of a token sign-in): they stay registered, nobody sees them leave.
    /// Returns how many moved.
    pub fn move_connection(&mut self, from: ConnId, to: ConnId, sa: SaId) -> usize {
        let mut n = 0;
        for b in self.bindings.values_mut().filter(|b| b.conn == from) {
            b.conn = to;
            b.sa = sa;
            n += 1;
        }
        n
    }

    pub fn drop_sa(&mut self, sa: SaId) -> Vec<Binding> {
        self.remove_where(|b| b.sa == sa)
    }

    /// Removes every binding of `aor` (the registrar ends them itself, e.g. to move the user).
    pub fn drop_aor(&mut self, aor: &str) -> Vec<Binding> {
        self.remove_where(|b| b.aor == aor)
    }

    /// The AORs with at least one binding, sorted (bounded by `max_bindings`).
    pub fn aors(&self) -> Vec<String> {
        let mut v: Vec<String> = self.bindings.keys().map(|(a, _)| a.clone()).collect();
        v.sort();
        v.dedup();
        v
    }

    fn remove_where(&mut self, f: impl Fn(&Binding) -> bool) -> Vec<Binding> {
        let keys: Vec<(String, String)> = self
            .bindings
            .iter()
            .filter(|(_, b)| f(b))
            .map(|(k, _)| k.clone())
            .collect();
        keys.iter()
            .filter_map(|k| self.bindings.remove(k))
            .collect()
    }
}

#[cfg(test)]
mod tests;
