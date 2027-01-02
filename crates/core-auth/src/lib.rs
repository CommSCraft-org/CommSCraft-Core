//! MS-SIPAE, server side: challenges, security associations (SA), acceptance of the client's
//! authentication token, signature verification with replay protection and signing of outgoing
//! messages.
//!
//! Sources: [MS-SIPAE] 20250520 §3.3.1 abstract data model (pp. 29–30), §3.3.2 timers
//! (pp. 30–31), §3.3.3 initialization (p. 31), §3.3.4.1 sending messages (pp. 31–33), §3.3.5.1
//! unauthenticated messages (p. 33), §3.3.5.2 authentication response (pp. 34–37), §3.3.5.3
//! authorized messages (pp. 37–38); example §4.3 (pp. 45–47). The signature buffer and the
//! replay window come from the CommSCraft client crate `commscraft-sipae`, so client and server
//! build the buffer with the same code.
//!
//! Security by design (`docs/security.md`):
//! - SRV-SR-02: Kerberos and TLS-DSK (§3.3.5.2 step 4: the TLS handshake tunnelled in three
//!   round trips; the client certificate comes from the server's own certificate service).
//!   NTLM only in an explicit, insecure test mode ([`Authenticator::with_ntlm_test_mode`]; not in
//!   the BSI profile), Digest never. A TLS-DSK handshake or NTLM exchange in progress is bounded
//!   in time and counts against `max_sas`.
//! - SRV-SR-03: the authenticated identity is the principal of the SA; the From address must be
//!   one the directory allows for that principal, otherwise 403.
//! - SRV-SR-04: every signed request is checked against the SA's sliding window of 256.
//! - Protocol versions below 3 are refused, because version 2 signs neither the To URI nor the
//!   asserted identity (inference, same policy as the client).
//! - The crate is sans-I/O: the caller supplies the clock (Unix seconds), random numbers and the
//!   token acceptor (the system Kerberos in production, a fake in tests).

use commscraft_sip_msg::{Message, NameAddr};
use commscraft_sipae::{
    base64, parse_auth_params, signature_buffer, BufferParams, Direction, Mic, ReplayWindow, Scheme,
};
use std::collections::HashMap;

/// The realm used by SfB servers in all examples ([MS-SIPAE] §4.3, p. 45).
/// Via branch prefixes of the requests this server sends, one per component. A branch starts
/// with the magic cookie `z9hG4bK` and is unique per transaction ([RFC 3261] §8.1.1.7, §17.2.3);
/// the component's own two letters after it decide who a response belongs to, never chance.
/// (A random branch of one component could otherwise start like another's and its answer be
/// taken and dropped by the wrong one.)
pub mod branch {
    /// Requests the proxy forwards.
    pub const PROXY: &str = "z9hG4bKpx";
    /// Requests of the conferencing and the persistent chat.
    pub const CONFERENCING: &str = "z9hG4bKcf";
    /// NOTIFYs of the presence service.
    pub const PRESENCE: &str = "z9hG4bKps";
    /// NOTIFYs of the registration event package.
    pub const REGISTRAR: &str = "z9hG4bKrg";
    /// Requests of the core's own services.
    pub const CORE: &str = "z9hG4bKco";

    /// Who sent the request a response with this top Via branch answers.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Owner {
        Proxy,
        Conferencing,
        /// The presence service, the registrar or the core: nothing waits for the answer.
        Unanswered,
        /// Not a branch of ours.
        Unknown,
    }

    pub fn owner(branch: &str) -> Owner {
        if branch.starts_with(PROXY) {
            Owner::Proxy
        } else if branch.starts_with(CONFERENCING) {
            Owner::Conferencing
        } else if [PRESENCE, REGISTRAR, CORE]
            .iter()
            .any(|p| branch.starts_with(p))
        {
            Owner::Unanswered
        } else {
            Owner::Unknown
        }
    }
}

pub const DEFAULT_REALM: &str = "SIP Communications Service";
/// Implemented protocol version (§1.7; version 4 = signature in the authentication request).
pub const VERSION: u32 = 4;
/// Lowest client version accepted (inference, see the crate documentation).
pub const MIN_CLIENT_VERSION: u32 = 3;
/// SA expiration: 8 hours (§3.3.2, p. 30).
pub const SA_LIFETIME: u64 = 8 * 3600;
/// Idle timer when no Expires/Session-Expires value applies (§3.3.2 item 3, p. 31).
pub const IDLE_DEFAULT: u64 = 900;
/// Upper bound for a gssapi-data value (base64 text); a Kerberos AP-REQ with a PAC is a few KiB
/// (inference).
pub const MAX_TOKEN_TEXT: usize = 64 * 1024;

/// A transport connection, assigned by the caller.
pub type ConnId = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SaId(pub u64);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub realm: String,
    /// The server's FQDN; the Kerberos targetname is `sip/<fqdn>` (§3.3.3, p. 31).
    pub fqdn: String,
    /// Upper bound of security associations held at once (SRV-SR-07).
    pub max_sas: usize,
}

impl Config {
    pub fn kerberos_target(&self) -> String {
        format!("sip/{}", self.fqdn)
    }

    /// The targetname per protocol: `sip/<fqdn>` for Kerberos, the FQDN for TLS-DSK (§4.4
    /// step 2, p. 47).
    pub fn target(&self, scheme: Scheme) -> String {
        match scheme {
            Scheme::Kerberos => self.kerberos_target(),
            _ => self.fqdn.clone(),
        }
    }
}

/// Seconds a TLS-DSK handshake may take from the client_hello to its last round trip
/// (inference: three round trips on one connection; [MS-CONMGMT] allows 32 s without a
/// successful response).
pub const TLS_DSK_HANDSHAKE_TIME: u64 = 32;

/// One step of a server-side TLS handshake tunnelled in `gssapi-data` (§3.3.5.2 step 4).
pub enum TlsStep {
    /// Send these TLS records in the next 401.
    Continue(Vec<u8>),
    /// The handshake is complete: send the last records (change_cipher_spec, finished); the
    /// client is identified by its certificate (`principal` = its SIP URI) and the MIC signs
    /// with the derived keys (§3.3.5.2 step 6.1).
    Finished { out: Vec<u8>, accepted: Accepted },
}

pub trait TlsDskHandshake: Send {
    fn step(&mut self, input: &[u8]) -> Result<TlsStep, String>;
}

/// Starts server-side TLS-DSK handshakes (rustls in production, a fake in tests).
pub trait TlsDskAcceptor: Send {
    fn start(&mut self) -> Result<Box<dyn TlsDskHandshake>, String>;
}

/// One connectionless NTLM exchange ([MS-NLMP] 20260330 §3.1.5.2, §3.2.5.2; [MS-SIPAE]
/// §3.3.5.2): the server's CHALLENGE_MESSAGE, then the check of the AUTHENTICATE_MESSAGE.
pub trait NtlmExchange: Send {
    /// The CHALLENGE_MESSAGE sent in the first 401.
    fn challenge(&self) -> Vec<u8>;
    /// Checks the AUTHENTICATE_MESSAGE; the principal is the configured one of the test user.
    fn authenticate(&mut self, token: &[u8]) -> Result<Accepted, String>;
}

/// Starts NTLM exchanges (test mode only).
pub trait NtlmAcceptor: Send {
    fn start(&mut self, now: u64) -> Result<Box<dyn NtlmExchange>, String>;
}

enum Exchange {
    Tls(Box<dyn TlsDskHandshake>),
    Ntlm(Box<dyn NtlmExchange>),
}

impl Exchange {
    fn scheme(&self) -> Scheme {
        match self {
            Exchange::Tls(_) => Scheme::TlsDsk,
            Exchange::Ntlm(_) => Scheme::Ntlm,
        }
    }
}

struct Pending {
    aor: String,
    epid: String,
    conn: ConnId,
    version: u32,
    exchange: Exchange,
    deadline: u64,
}

/// The result of accepting a client token.
pub struct Accepted {
    /// The authenticated principal, e.g. `alice@EXAMPLE.TEST`.
    pub principal: String,
    /// GSS_GetMIC / GSS_VerifyMIC bound to the established context.
    pub mic: Box<dyn Mic + Send>,
    /// Seconds the client's ticket stays valid, if known.
    pub lifetime: Option<u64>,
    /// SRV-SR-67: the start of the credential's validity (Unix seconds) for a credential the
    /// server revokes by its issue time (a TLS-DSK user certificate: its notBefore); `None` for
    /// the others.
    pub valid_from: Option<u64>,
}

/// GSS_Accept_sec_context for one authentication protocol (§3.3.5.2 step 4).
pub trait Acceptor {
    fn accept(&mut self, token: &[u8]) -> Result<Accepted, String>;
}

/// Which addresses-of-record an authenticated principal may use (§3.3.1: "a database that maps
/// users identified through authentication protocol processing to the address-of-records").
pub trait Directory {
    fn may_use(&self, principal: &str, aor: &str) -> bool;
    /// SRV-SR-67: whether a certificate of `principal` valid from `valid_from` (its notBefore,
    /// Unix seconds) is still valid – false once the certificates of that principal issued
    /// until then were revoked. Required (no default), so no wrapper can forget to pass it on.
    fn certificate_valid(&self, principal: &str, valid_from: u64) -> bool;
    /// True if `aor` is an enabled user (routing answers 480 for it, 404 otherwise).
    fn knows(&self, _aor: &str) -> bool {
        false
    }
}

/// Random numbers for `opaque` and `srand` (from a CSPRNG in production).
pub trait Random {
    fn next_u32(&mut self) -> u32;
}

/// Why a request was not accepted; for the security log (SRV-SR-10: no secrets inside).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// No usable authorization header: a normal first request.
    NoCredentials,
    MalformedAuthorization,
    MissingEndpointId,
    EndpointIdMismatch,
    VersionTooLow,
    TokenRejected,
    MissingSignature,
    BadSignature,
    Replay,
    UnknownSa,
    NotAuthorized,
    TooManySas,
}

pub enum Outcome {
    /// The request is authenticated; continue processing it.
    Authenticated {
        sa: SaId,
        /// Normalised address-of-record (`sip:user@domain`, lower case).
        aor: String,
        principal: String,
        /// Other connections whose SA for the same endpoint was replaced; the transport closes
        /// them ([MS-CONMGMT] 20250520 §3.5.5, p. 20).
        replaced: Vec<ConnId>,
        /// Connections authenticated by their transport (an access token) for the same endpoint
        /// and principal that this one takes over (make-before-break before the token ends):
        /// their bindings move here instead of ending, the transport closes them.
        moved: Vec<ConnId>,
        /// This request established the SA (a sign-in, not a follow-up request).
        first: bool,
    },
    /// Send this response (already signed where the SA allows it) and stop. `principal` is
    /// set when the Kerberos token was accepted, i.e. the identity is proven (for the
    /// per-account attempt limit, GS++ BER.3.11).
    Rejected {
        reply: Message,
        reason: Reason,
        principal: Option<String>,
    },
    /// Drop the message silently (ACK or CANCEL without credentials, §3.3.5.1).
    Discard,
    /// A TLS-DSK handshake goes on: send this 401 with the next TLS records. Not a failure.
    Continue { reply: Message },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignError {
    UnknownSa,
    /// Version 4: the client has not yet sent a signed message; server requests must be
    /// rejected with 500 instead of being sent (§3.3.4.1 step 1).
    WaitingForSignature,
    CounterExhausted,
    Mic,
    Message,
}

struct Sa {
    scheme: Scheme,
    aor: String,
    epid: String,
    principal: String,
    client_version: u32,
    opaque: String,
    /// `None`: an SA of a connection authenticated by its transport (SRV-SR-31); its messages
    /// carry no MS-SIPAE signature, TLS protects them.
    mic: Option<Box<dyn Mic + Send>>,
    conn: ConnId,
    expires_at: u64,
    idle_at: u64,
    idle_from_expires: bool,
    snum: u64,
    window: ReplayWindow,
    waiting: bool,
    /// TLS-DSK: the handshake is done, the first signed request (third round trip) has not come
    /// yet; authorization and replacement of older SAs happen then (§3.3.5.2 steps 7–10).
    fresh: bool,
    /// SRV-SR-67: the start of the credential's validity, if it can be revoked by that.
    valid_from: Option<u64>,
}

impl Sa {
    /// SRV-SR-34, SRV-SR-67: the directory still lets this SA's principal use its address
    /// with its credential.
    fn allowed(&self, directory: &dyn Directory) -> bool {
        directory.may_use(&self.principal, &self.aor)
            && self
                .valid_from
                .is_none_or(|t| directory.certificate_valid(&self.principal, t))
    }
}

pub struct Authenticator {
    cfg: Config,
    sas: HashMap<SaId, Sa>,
    next: u64,
    tls_dsk: Option<(Box<dyn TlsDskAcceptor>, String)>,
    ntlm: Option<Box<dyn NtlmAcceptor>>,
    pending: HashMap<String, Pending>,
    /// Connections authenticated by their transport (an access token at the WebSocket
    /// handshake, SRV-SR-31): principal and end of validity.
    bound: HashMap<ConnId, (String, u64)>,
}

/// SRV-SR-46: what ties a response to one of our requests besides the Via branch: the Call-ID
/// and the CSeq number and method (RFC 3261 §8.2.6.2: a response copies them; §17.1.3 matches
/// a client transaction by branch and CSeq method).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxKey {
    call_id: String,
    number: u32,
    method: String,
}

impl TxKey {
    /// The key of a request we send; `None` for a request without Call-ID or CSeq.
    pub fn of(req: &Message) -> Option<Self> {
        let call_id = req.call_id().ok().flatten()?.to_string();
        let cseq = req.cseq().ok().flatten()?;
        Some(Self {
            call_id,
            number: cseq.number,
            method: cseq.method.to_string(),
        })
    }

    /// Whether `resp` answers the request: the same Call-ID (compared byte for byte, §19.3),
    /// CSeq number and method (`also` names a second method on the same transaction, CANCEL).
    pub fn answered_by(&self, resp: &Message, also: Option<&str>) -> bool {
        let Some(cseq) = resp.cseq().ok().flatten() else {
            return false;
        };
        resp.call_id().ok().flatten() == Some(self.call_id.as_str())
            && cseq.number == self.number
            && (cseq.method == self.method || also.is_some_and(|m| cseq.method == m))
    }
}

/// A response to `req` with the dialog-forming headers copied (RFC 3261 §8.2.6.2).
pub fn response(req: &Message, code: u16, reason: &str, to_tag: Option<&str>) -> Message {
    let mut m = Message::response(code, reason);
    for h in &req.headers {
        let copy = ["Via", "From", "Call-ID", "CSeq"]
            .iter()
            .any(|n| commscraft_sip_msg::header_name_matches(&h.name, n));
        if copy {
            m.push_header(&h.name, &h.value);
        } else if commscraft_sip_msg::header_name_matches(&h.name, "To") {
            let has_tag = req
                .to()
                .ok()
                .flatten()
                .is_some_and(|t| t.param("tag").is_some());
            match to_tag {
                Some(tag) if !has_tag => m.push_header(&h.name, &format!("{};tag={tag}", h.value)),
                _ => m.push_header(&h.name, &h.value),
            }
        }
    }
    m
}

/// RFC 1123 date (RFC 3261 §20.17) for a Unix time.
pub fn http_date(unix: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = unix / 86_400;
    let secs = unix % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm), all in u64/i64.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let wd = DAYS.get((days % 7) as usize).copied().unwrap_or("Thu");
    let mon = MONTHS.get((m - 1) as usize).copied().unwrap_or("Jan");
    format!(
        "{wd}, {d:02} {mon} {y} {:02}:{:02}:{:02} GMT",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

fn hex_lower(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if !rest.is_empty() || s.len() > 1024 {
        return None;
    }
    pairs
        .iter()
        .map(|[h, l]| {
            let hi = char::from(*h).to_digit(16)?;
            let lo = char::from(*l).to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect()
}

/// `sip:user@domain` in lower case, without URI parameters; `None` for anything else.
pub fn normalise_aor(uri: &str) -> Option<String> {
    let base = uri.split(';').next()?.trim().to_ascii_lowercase();
    let rest = base.strip_prefix("sip:")?;
    let (user, host) = rest.split_once('@')?;
    let ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 256
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,=%".contains(&b))
    };
    (ok(user) && ok(host)).then_some(base)
}

fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// The client's endpoint: AOR from From plus `epid`; a `+sip.instance` in the Contact must be
/// the one derived from that EPID (§3.3.5.2 step 1, [MS-SIPRE] §3.3).
/// The AOR of From alone.
fn from_aor(req: &Message) -> Option<String> {
    normalise_aor(&req.from().ok().flatten()?.uri)
}

fn endpoint(req: &Message) -> Result<(String, String), Reason> {
    let from: NameAddr = req.from().ok().flatten().ok_or(Reason::MissingEndpointId)?;
    let aor = normalise_aor(&from.uri).ok_or(Reason::MissingEndpointId)?;
    let epid = from
        .param("epid")
        .filter(|e| !e.is_empty() && e.len() <= 64 && e.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(Reason::MissingEndpointId)?
        .to_ascii_lowercase();
    let contacts = req
        .name_addrs("Contact")
        .map_err(|_| Reason::EndpointIdMismatch)?;
    let expected = commscraft_sip_identity::instance_uuid_from_epid(&epid)
        .map_err(|_| Reason::MissingEndpointId)?;
    for c in &contacts {
        if let Some(inst) = c.param("+sip.instance") {
            let got = inst
                .trim_matches('"')
                .trim_start_matches('<')
                .trim_end_matches('>')
                .to_ascii_lowercase();
            let got = got
                .strip_prefix("urn:uuid:")
                .unwrap_or(&got)
                .replace('-', "");
            if got != expected.to_ascii_lowercase().replace('-', "") {
                return Err(Reason::EndpointIdMismatch);
            }
        }
    }
    Ok((aor, epid))
}

/// The client's protocol version (§3.3.5.2 step 3: none means 2); below 3 is refused.
fn client_version(params: &[(String, String)]) -> Result<u32, Reason> {
    let v = match param(params, "version") {
        None => 2,
        Some(v) => v
            .parse::<u32>()
            .map_err(|_| Reason::MalformedAuthorization)?,
    };
    if v < MIN_CLIENT_VERSION {
        return Err(Reason::VersionTooLow);
    }
    Ok(v)
}

/// A bounded base64 `gssapi-data` token.
fn decode_token(token: &str) -> Result<Vec<u8>, Reason> {
    if token.len() > MAX_TOKEN_TEXT {
        return Err(Reason::MalformedAuthorization);
    }
    base64::decode(token).map_err(|_| Reason::MalformedAuthorization)
}

impl Authenticator {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            sas: HashMap::new(),
            next: 1,
            tls_dsk: None,
            ntlm: None,
            pending: HashMap::new(),
            bound: HashMap::new(),
        }
    }

    /// Marks `conn` as authenticated by its transport for `principal` until `until` (an access
    /// token checked at the WebSocket handshake, SRV-SR-31). Requests on it need no MS-SIPAE
    /// credentials; the principal must still be allowed to use the From address (SRV-SR-03).
    pub fn bind(&mut self, conn: ConnId, principal: String, until: u64) {
        self.bound.insert(conn, (principal, until));
    }

    /// True if `conn` is authenticated by its transport.
    pub fn is_bound(&self, conn: ConnId) -> bool {
        self.bound.contains_key(&conn)
    }

    /// A request without MS-SIPAE credentials on a connection authenticated by its transport:
    /// the SA of its endpoint, created on the first request (SRV-SR-31, SRV-SR-03).
    fn bound_request(
        &mut self,
        req: &Message,
        conn: ConnId,
        now: u64,
        directory: &dyn Directory,
        rng: &mut dyn Random,
    ) -> Outcome {
        let Some((principal, until)) = self.bound.get(&conn).cloned() else {
            return self.reject(req, now, rng, Reason::NoCredentials);
        };
        if now >= until {
            return self.reject(req, now, rng, Reason::TokenRejected);
        }
        // In-dialog requests may lack the `epid` (as in `authorized`); they need an SA of this
        // connection for the From address.
        let (aor, epid) = match endpoint(req) {
            Ok((aor, epid)) => (aor, Some(epid)),
            Err(Reason::MissingEndpointId) => match from_aor(req) {
                Some(aor) => (aor, None),
                None => return self.reject(req, now, rng, Reason::MissingEndpointId),
            },
            Err(r) => return self.reject(req, now, rng, r),
        };
        let found = self.sas.iter().find_map(|(id, s)| {
            (s.mic.is_none()
                && s.conn == conn
                && s.aor == aor
                && epid.as_ref().is_none_or(|e| s.epid == *e))
            .then_some(*id)
        });
        if let Some(id) = found {
            if let Some(sa) = self.sas.get_mut(&id) {
                if !sa.idle_from_expires {
                    sa.idle_at = now.saturating_add(IDLE_DEFAULT);
                }
            }
            return Outcome::Authenticated {
                sa: id,
                aor,
                principal,
                replaced: Vec::new(),
                moved: Vec::new(),
                first: false,
            };
        }
        let Some(epid) = epid else {
            return self.reject(req, now, rng, Reason::UnknownSa);
        };
        if !directory.may_use(&principal, &aor) {
            return Outcome::Rejected {
                reply: response(req, 403, "Forbidden", None),
                reason: Reason::NotAuthorized,
                principal: Some(principal),
            };
        }
        if self.sas.len().saturating_add(self.pending.len()) >= self.cfg.max_sas {
            let mut m = response(req, 503, "Service Unavailable", None);
            m.push_header("Retry-After", "60");
            return Outcome::Rejected {
                reply: m,
                reason: Reason::TooManySas,
                principal: None,
            };
        }
        // The same endpoint on another connection: one signed in the same way by the same
        // principal moves here (make-before-break, SRV-SR-31); any other is replaced.
        let mut replaced: Vec<ConnId> = Vec::new();
        let mut moved: Vec<ConnId> = Vec::new();
        for s in self
            .sas
            .values()
            .filter(|s| s.aor == aor && s.epid == epid && s.conn != conn)
        {
            if s.mic.is_none() && s.principal == principal && self.bound.contains_key(&s.conn) {
                moved.push(s.conn);
            } else {
                replaced.push(s.conn);
            }
        }
        for v in [&mut replaced, &mut moved] {
            v.sort_unstable();
            v.dedup();
        }
        self.sas.retain(|_, s| !(s.aor == aor && s.epid == epid));
        let opaque = self.unique_opaque(rng);
        let id = SaId(self.next);
        self.next = self.next.saturating_add(1);
        self.sas.insert(
            id,
            Sa {
                scheme: Scheme::Kerberos,
                aor: aor.clone(),
                epid,
                principal: principal.clone(),
                client_version: VERSION,
                opaque,
                mic: None,
                conn,
                expires_at: until.min(now.saturating_add(SA_LIFETIME)),
                idle_at: now.saturating_add(IDLE_DEFAULT),
                idle_from_expires: false,
                snum: 0,
                window: ReplayWindow::default(),
                waiting: false,
                fresh: false,
                valid_from: None,
            },
        );
        Outcome::Authenticated {
            sa: id,
            aor,
            principal,
            replaced,
            moved,
            first: true,
        }
    }

    /// Offers NTLM after Kerberos: an insecure test mode (MD4/MD5/RC4, password-equivalent
    /// hashes; not in the BSI profile, SRV-SR-02).
    pub fn with_ntlm_test_mode(mut self, acceptor: Box<dyn NtlmAcceptor>) -> Self {
        self.ntlm = Some(acceptor);
        self
    }

    /// Offers TLS-DSK with the certificate provisioning service at `sts_uri` ([MS-OCAUTHWS]).
    pub fn with_tls_dsk(mut self, acceptor: Box<dyn TlsDskAcceptor>, sts_uri: String) -> Self {
        self.tls_dsk = Some((acceptor, sts_uri));
        self
    }

    /// TLS-DSK handshakes and NTLM exchanges in progress.
    pub fn pending_handshakes(&self) -> usize {
        self.pending.len()
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// Number of SAs held.
    pub fn len(&self) -> usize {
        self.sas.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sas.is_empty()
    }

    /// The 401 challenge of §3.3.5.1 (p. 33): one header per supported protocol and a Date.
    pub fn challenge(&self, req: &Message, now: u64, rng: &mut dyn Random) -> Message {
        let tag = format!("{:08X}{:08X}", rng.next_u32(), rng.next_u32());
        let mut m = response(req, 401, "Unauthorized", Some(&tag));
        m.push_header("Date", &http_date(now));
        if let Some((_, sts_uri)) = &self.tls_dsk {
            m.push_header(
                "WWW-Authenticate",
                &format!(
                    "TLS-DSK realm=\"{}\", targetname=\"{}\", version={VERSION}, sts-uri=\"{sts_uri}\"",
                    self.cfg.realm, self.cfg.fqdn
                ),
            );
        }
        m.push_header(
            "WWW-Authenticate",
            &format!(
                "Kerberos realm=\"{}\", targetname=\"{}\", version={VERSION}",
                self.cfg.realm,
                self.cfg.kerberos_target()
            ),
        );
        if self.ntlm.is_some() {
            m.push_header(
                "WWW-Authenticate",
                &format!(
                    "NTLM realm=\"{}\", targetname=\"{}\", version={VERSION}",
                    self.cfg.realm, self.cfg.fqdn
                ),
            );
        }
        m
    }

    fn reject(&self, req: &Message, now: u64, rng: &mut dyn Random, reason: Reason) -> Outcome {
        Outcome::Rejected {
            reply: self.challenge(req, now, rng),
            reason,
            principal: None,
        }
    }

    /// Like [`Self::reject`], for a failure after the principal was proven.
    fn reject_known(
        &self,
        req: &Message,
        now: u64,
        rng: &mut dyn Random,
        reason: Reason,
        principal: &str,
    ) -> Outcome {
        Outcome::Rejected {
            reply: self.challenge(req, now, rng),
            reason,
            principal: Some(principal.to_string()),
        }
    }

    /// Processes a request from a client on connection `conn` (§3.3.5.1–§3.3.5.3).
    pub fn process(
        &mut self,
        req: &Message,
        conn: ConnId,
        now: u64,
        acceptor: &mut dyn Acceptor,
        directory: &dyn Directory,
        rng: &mut dyn Random,
    ) -> Outcome {
        let method = req.method().unwrap_or("");
        let ours = self.credentials(req);
        if ours.is_empty() && self.bound.contains_key(&conn) {
            return self.bound_request(req, conn, now, directory, rng);
        }
        let Some((scheme, params)) = ours.first() else {
            if method.eq_ignore_ascii_case("ACK") || method.eq_ignore_ascii_case("CANCEL") {
                return Outcome::Discard;
            }
            return self.reject(req, now, rng, Reason::NoCredentials);
        };
        if ours.len() > 1 {
            return self.reject(req, now, rng, Reason::MalformedAuthorization);
        }
        let has_response = param(params, "response").is_some();
        match param(params, "gssapi-data") {
            Some(token) if !token.is_empty() && *scheme == Scheme::TlsDsk => {
                self.tls_round(req, params, token, conn, now, rng)
            }
            Some(token) if !token.is_empty() && *scheme == Scheme::Ntlm => {
                self.ntlm_authenticate(req, params, token, conn, now, directory, rng)
            }
            // Connectionless NTLM starts with an empty token (AE-24).
            _ if *scheme == Scheme::Ntlm && !has_response && param(params, "opaque").is_none() => {
                self.ntlm_start(req, params, conn, now, rng)
            }
            Some(token) if !token.is_empty() => {
                self.handshake(req, params, token, conn, now, acceptor, directory, rng)
            }
            _ if param(params, "response").is_some() => {
                self.authorized(req, *scheme, params, conn, now, directory, rng)
            }
            _ => self.reject(req, now, rng, Reason::MalformedAuthorization),
        }
    }

    /// A response from an endpoint to a request the server forwarded: it is signed like every
    /// message after the SA is established ([MS-SIPAE] 20250520 §3.2.4.1, p. 23); the SA is
    /// found by scheme, `opaque` and connection. Returns the SA that signed it.
    pub fn verify_response(&mut self, resp: &Message, conn: ConnId) -> Result<SaId, Reason> {
        let ours = self.credentials(resp);
        // A connection authenticated by its transport: the SA of the answering endpoint (To).
        if ours.is_empty() && self.bound.contains_key(&conn) {
            let to = resp.to().ok().flatten().and_then(|t| normalise_aor(&t.uri));
            return self
                .sas
                .iter()
                .find_map(|(id, s)| {
                    (s.mic.is_none() && s.conn == conn && Some(&s.aor) == to.as_ref())
                        .then_some(*id)
                })
                .ok_or(Reason::UnknownSa);
        }
        let [(scheme, params)] = ours.as_slice() else {
            return Err(if ours.is_empty() {
                Reason::NoCredentials
            } else {
                Reason::MalformedAuthorization
            });
        };
        let opaque = param(params, "opaque").ok_or(Reason::UnknownSa)?;
        let id = self
            .sas
            .iter()
            .find_map(|(id, s)| {
                (s.scheme == *scheme && s.opaque == opaque && s.conn == conn && !s.waiting)
                    .then_some(*id)
            })
            .ok_or(Reason::UnknownSa)?;
        let mut sa = self.sas.remove(&id).ok_or(Reason::UnknownSa)?;
        let r = self.verify(&mut sa, resp, params);
        self.sas.insert(id, sa);
        r.map(|()| id)
    }

    /// The Authorization headers meant for this server: an offered scheme, our realm and target.
    fn credentials(&self, req: &Message) -> Vec<(Scheme, Vec<(String, String)>)> {
        let mut offered = vec![Scheme::Kerberos];
        if self.tls_dsk.is_some() {
            offered.push(Scheme::TlsDsk);
        }
        if self.ntlm.is_some() {
            offered.push(Scheme::Ntlm);
        }
        req.header_values("Authorization")
            .filter_map(|v| parse_auth_params(v).ok())
            .filter_map(|(name, p)| {
                offered
                    .iter()
                    .find(|s| name.eq_ignore_ascii_case(s.name()))
                    .map(|s| (*s, p))
            })
            .filter(|(scheme, p)| {
                param(p, "realm") == Some(self.cfg.realm.as_str())
                    && param(p, "targetname")
                        .is_some_and(|t| t.eq_ignore_ascii_case(&self.cfg.target(*scheme)))
            })
            .collect()
    }

    /// §3.3.5.2: the request carries the Kerberos AP-REQ.
    #[allow(clippy::too_many_arguments)]
    fn handshake(
        &mut self,
        req: &Message,
        params: &[(String, String)],
        token: &str,
        conn: ConnId,
        now: u64,
        acceptor: &mut dyn Acceptor,
        directory: &dyn Directory,
        rng: &mut dyn Random,
    ) -> Outcome {
        let (aor, epid) = match endpoint(req) {
            Ok(e) => e,
            Err(r) => return self.reject(req, now, rng, r),
        };
        let version = match client_version(params) {
            Ok(v) => v,
            Err(r) => return self.reject(req, now, rng, r),
        };
        let bytes = match decode_token(token) {
            Ok(b) => b,
            Err(r) => return self.reject(req, now, rng, r),
        };
        // Step 4/5: accept the context; a failure is answered like a request without credentials.
        let accepted = match acceptor.accept(&bytes) {
            Ok(a) => a,
            Err(_) => return self.reject(req, now, rng, Reason::TokenRejected),
        };
        let ep = (aor, epid);
        self.establish(
            req,
            params,
            Scheme::Kerberos,
            accepted,
            (version, None),
            ep,
            conn,
            now,
            directory,
            rng,
        )
    }

    /// Steps 6–10 of §3.3.5.2 once the client's token was accepted (Kerberos, NTLM): the SA,
    /// the signature of this request (required from version 4), authorization and replacement.
    #[allow(clippy::too_many_arguments)]
    fn establish(
        &mut self,
        req: &Message,
        params: &[(String, String)],
        scheme: Scheme,
        accepted: Accepted,
        (version, opaque): (u32, Option<String>),
        (aor, epid): (String, String),
        conn: ConnId,
        now: u64,
        directory: &dyn Directory,
        rng: &mut dyn Random,
    ) -> Outcome {
        if self.sas.len().saturating_add(self.pending.len()) >= self.cfg.max_sas {
            let mut m = response(req, 503, "Service Unavailable", None);
            m.push_header("Retry-After", "60");
            return Outcome::Rejected {
                reply: m,
                reason: Reason::TooManySas,
                principal: None,
            };
        }
        let mut sa = Sa {
            scheme,
            aor: aor.clone(),
            epid,
            principal: accepted.principal,
            client_version: version,
            opaque: String::new(),
            mic: Some(accepted.mic),
            conn,
            expires_at: now.saturating_add(
                accepted
                    .lifetime
                    .map_or(SA_LIFETIME, |l| l.min(SA_LIFETIME)),
            ),
            idle_at: now.saturating_add(IDLE_DEFAULT),
            idle_from_expires: false,
            snum: 0,
            window: ReplayWindow::default(),
            waiting: false,
            fresh: false,
            valid_from: accepted.valid_from,
        };
        sa.opaque = match opaque {
            Some(o) => o,
            None => self.unique_opaque(rng),
        };
        // Steps 7/8: version 4 requires the signature in this request.
        let signed = ["response", "crand", "cnum"]
            .iter()
            .all(|n| param(params, n).is_some());
        if version >= 4 && !signed {
            return self.reject_known(req, now, rng, Reason::MissingSignature, &sa.principal);
        }
        if signed {
            if let Err(r) = self.verify(&mut sa, req, params) {
                return self.reject_known(req, now, rng, r, &sa.principal);
            }
        } else {
            let register = method_is(req, "REGISTER")
                && req
                    .expires()
                    .ok()
                    .flatten()
                    .and_then(|e| e.trim().parse::<u64>().ok())
                    .is_some_and(|e| e > 0);
            let provisioning = method_is(req, "SUBSCRIBE")
                && req.header_values("Event").any(|e| {
                    e.trim()
                        .eq_ignore_ascii_case("vnd-microsoft-provisioning-v2")
                });
            if !(register || provisioning) {
                return self.reject_known(req, now, rng, Reason::MissingSignature, &sa.principal);
            }
            sa.waiting = true;
        }
        let id = SaId(self.next);
        self.next = self.next.saturating_add(1);
        // Step 9: is the principal allowed to use the From address?
        if !sa.allowed(directory) {
            let principal = sa.principal.clone();
            self.sas.insert(id, sa);
            let mut reply = response(req, 403, "Forbidden", None);
            let _ = self.sign(id, &mut reply, now, rng);
            self.sas.remove(&id);
            return Outcome::Rejected {
                reply,
                reason: Reason::NotAuthorized,
                principal: Some(principal),
            };
        }
        // A new SA for the same endpoint replaces the old one (inference: the client starts a new
        // sign-in, e.g. after its SA expired).
        let (scheme, ep_aor, ep_id) = (sa.scheme, sa.aor.clone(), sa.epid.clone());
        let mut replaced: Vec<ConnId> = self
            .sas
            .values()
            .filter(|s| s.aor == ep_aor && s.epid == ep_id && s.conn != conn)
            .map(|s| s.conn)
            .collect();
        replaced.sort_unstable();
        replaced.dedup();
        self.sas
            .retain(|_, s| !(s.scheme == scheme && s.aor == ep_aor && s.epid == ep_id));
        let principal = sa.principal.clone();
        // Step 10: established.
        self.sas.insert(id, sa);
        Outcome::Authenticated {
            sa: id,
            aor,
            principal,
            replaced,
            moved: Vec::new(),
            first: true,
        }
    }

    /// §3.3.5.2 for TLS-DSK: the first or second round trip with TLS records.
    fn tls_round(
        &mut self,
        req: &Message,
        params: &[(String, String)],
        token: &str,
        conn: ConnId,
        now: u64,
        rng: &mut dyn Random,
    ) -> Outcome {
        let (aor, epid) = match endpoint(req) {
            Ok(e) => e,
            Err(r) => return self.reject(req, now, rng, r),
        };
        let version = match client_version(params) {
            Ok(v) => v,
            Err(r) => return self.reject(req, now, rng, r),
        };
        let bytes = match decode_token(token) {
            Ok(b) => b,
            Err(r) => return self.reject(req, now, rng, r),
        };
        // Step 2: the SA of the first round trip, by opaque and endpoint.
        let (opaque, mut p) = match param(params, "opaque") {
            Some(o) => match self.take_pending(o, Scheme::TlsDsk, &aor, &epid, conn, now) {
                Some(p) => (o.to_string(), p),
                None => return self.reject(req, now, rng, Reason::UnknownSa),
            },
            None => {
                // Step 3: a new handshake.
                if self.sas.len().saturating_add(self.pending.len()) >= self.cfg.max_sas {
                    let mut m = response(req, 503, "Service Unavailable", None);
                    m.push_header("Retry-After", "60");
                    return Outcome::Rejected {
                        reply: m,
                        reason: Reason::TooManySas,
                        principal: None,
                    };
                }
                let Some((acceptor, _)) = self.tls_dsk.as_mut() else {
                    return self.reject(req, now, rng, Reason::MalformedAuthorization);
                };
                let Ok(handshake) = acceptor.start() else {
                    return self.reject(req, now, rng, Reason::TokenRejected);
                };
                let opaque = self.unique_opaque(rng);
                let p = Pending {
                    aor: aor.clone(),
                    epid: epid.clone(),
                    conn,
                    version,
                    exchange: Exchange::Tls(handshake),
                    deadline: now.saturating_add(TLS_DSK_HANDSHAKE_TIME),
                };
                (opaque, p)
            }
        };
        // Steps 4–6.
        let step = match &mut p.exchange {
            Exchange::Tls(h) => h.step(&bytes),
            Exchange::Ntlm(_) => Err("not a TLS-DSK handshake".into()),
        };
        let step = match step {
            Ok(s) => s,
            Err(_) => return self.reject(req, now, rng, Reason::TokenRejected),
        };
        let out = match step {
            TlsStep::Continue(out) => {
                self.pending.insert(opaque.clone(), p);
                out
            }
            TlsStep::Finished { out, accepted } => {
                let sa = Sa {
                    scheme: Scheme::TlsDsk,
                    aor: p.aor,
                    epid: p.epid,
                    principal: accepted.principal,
                    client_version: p.version,
                    opaque: opaque.clone(),
                    mic: Some(accepted.mic),
                    conn,
                    expires_at: now.saturating_add(
                        accepted
                            .lifetime
                            .map_or(SA_LIFETIME, |l| l.min(SA_LIFETIME)),
                    ),
                    idle_at: now.saturating_add(TLS_DSK_HANDSHAKE_TIME),
                    idle_from_expires: false,
                    snum: 0,
                    window: ReplayWindow::default(),
                    waiting: true,
                    fresh: true,
                    valid_from: accepted.valid_from,
                };
                let id = SaId(self.next);
                self.next = self.next.saturating_add(1);
                self.sas.insert(id, sa);
                out
            }
        };
        let tag = format!("{:08X}{:08X}", rng.next_u32(), rng.next_u32());
        let mut reply = response(req, 401, "Unauthorized", Some(&tag));
        reply.push_header("Date", &http_date(now));
        reply.push_header(
            "WWW-Authenticate",
            &format!(
                "TLS-DSK opaque=\"{opaque}\", gssapi-data=\"{}\", targetname=\"{}\", realm=\"{}\", version={VERSION}",
                base64::encode(&out),
                self.cfg.fqdn,
                self.cfg.realm
            ),
        );
        Outcome::Continue { reply }
    }

    /// §3.3.5.3: a signed request on an established SA.
    #[allow(clippy::too_many_arguments)]
    fn authorized(
        &mut self,
        req: &Message,
        scheme: Scheme,
        params: &[(String, String)],
        conn: ConnId,
        now: u64,
        directory: &dyn Directory,
        rng: &mut dyn Random,
    ) -> Outcome {
        // In-dialog requests of the CommSCraft client (and, as its sign-ins against Skype for
        // Business show, accepted there) carry no `epid` in From although [MS-SIPRE] §3.2.4.1
        // (p. 39) asks for it; the SA is then found by its `opaque` on this connection
        // (inference; the signature below still proves the sender).
        let (aor, epid) = match endpoint(req) {
            Ok((aor, epid)) => (aor, Some(epid)),
            Err(Reason::MissingEndpointId) => match from_aor(req) {
                Some(aor) => (aor, None),
                None => return self.reject(req, now, rng, Reason::MissingEndpointId),
            },
            Err(r) => return self.reject(req, now, rng, r),
        };
        let opaque = param(params, "opaque").unwrap_or("");
        let found = self.sas.iter().find_map(|(id, s)| {
            (s.scheme == scheme
                && s.opaque == opaque
                && s.aor == aor
                && epid.as_ref().is_none_or(|e| s.epid == *e)
                && s.conn == conn)
                .then_some(*id)
        });
        let Some(id) = found else {
            return self.reject(req, now, rng, Reason::UnknownSa);
        };
        let Some(mut sa) = self.sas.remove(&id) else {
            return self.reject(req, now, rng, Reason::UnknownSa);
        };
        if let Err(r) = self.verify(&mut sa, req, params) {
            let principal = sa.principal.clone();
            self.sas.insert(id, sa);
            return self.reject_known(req, now, rng, r, &principal);
        }
        sa.waiting = false;
        if !sa.idle_from_expires {
            sa.idle_at = now.saturating_add(IDLE_DEFAULT);
        }
        let principal = sa.principal.clone();
        let mut replaced = Vec::new();
        let first = sa.fresh;
        if sa.fresh {
            // TLS-DSK third round trip (§3.3.5.2 steps 9–10): the certificate names the SIP
            // address itself; the directory decides whether that address may sign in.
            sa.fresh = false;
            if principal != aor || !sa.allowed(directory) {
                self.sas.insert(id, sa);
                let mut reply = response(req, 403, "Forbidden", None);
                let _ = self.sign(id, &mut reply, now, rng);
                self.sas.remove(&id);
                return Outcome::Rejected {
                    reply,
                    reason: Reason::NotAuthorized,
                    principal: Some(principal),
                };
            }
            let Some(epid) = epid else {
                self.sas.insert(id, sa);
                return self.reject(req, now, rng, Reason::MissingEndpointId);
            };
            replaced = self
                .sas
                .values()
                .filter(|s| s.aor == aor && s.epid == epid && s.conn != conn)
                .map(|s| s.conn)
                .collect();
            replaced.sort_unstable();
            replaced.dedup();
            self.sas
                .retain(|_, s| !(s.scheme == scheme && s.aor == aor && s.epid == epid));
        }
        self.sas.insert(id, sa);
        Outcome::Authenticated {
            sa: id,
            aor,
            principal,
            replaced,
            moved: Vec::new(),
            first,
        }
    }

    /// Signature check and replay window (§3.3.5.3 steps 2–5).
    fn verify(
        &self,
        sa: &mut Sa,
        req: &Message,
        params: &[(String, String)],
    ) -> Result<(), Reason> {
        let crand = param(params, "crand").ok_or(Reason::MissingSignature)?;
        let cnum_text = param(params, "cnum").ok_or(Reason::MissingSignature)?;
        let response = param(params, "response").ok_or(Reason::MissingSignature)?;
        if crand.len() != 8 || !crand.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Reason::MalformedAuthorization);
        }
        if cnum_text.is_empty()
            || cnum_text.len() > 10
            || !cnum_text.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(Reason::MalformedAuthorization);
        }
        let cnum: u64 = cnum_text
            .parse()
            .map_err(|_| Reason::MalformedAuthorization)?;
        let token = decode_hex(response).ok_or(Reason::MalformedAuthorization)?;
        let target = self.cfg.target(sa.scheme);
        let p = BufferParams {
            scheme: sa.scheme,
            rand: crand,
            num: cnum_text,
            realm: &self.cfg.realm,
            targetname: &target,
            version: Some(sa.client_version),
        };
        // The client built this buffer for an outgoing message: fields 13/14 from
        // P-Asserted-Identity or P-Preferred-Identity (§3.3.5.3 step 2).
        let buffer =
            signature_buffer(&p, req, Direction::Outgoing).map_err(|_| Reason::BadSignature)?;
        sa.window.check(cnum).map_err(|_| Reason::Replay)?;
        let Some(mic) = sa.mic.as_mut() else {
            return Err(Reason::BadSignature);
        };
        if !mic.verify_mic(buffer.as_bytes(), &token) {
            return Err(Reason::BadSignature);
        }
        sa.window.record(cnum).map_err(|_| Reason::Replay)
    }

    /// Takes the exchange in progress for `opaque` if it belongs to this scheme, endpoint and
    /// connection and is within its deadline; a foreign one stays for its owner, an expired one
    /// is dropped (fail closed).
    fn take_pending(
        &mut self,
        opaque: &str,
        scheme: Scheme,
        aor: &str,
        epid: &str,
        conn: ConnId,
        now: u64,
    ) -> Option<Pending> {
        let p = self.pending.remove(opaque)?;
        if p.deadline < now {
            return None;
        }
        if p.exchange.scheme() == scheme && p.aor == aor && p.epid == epid && p.conn == conn {
            return Some(p);
        }
        self.pending.insert(opaque.to_string(), p);
        None
    }

    /// NTLM, first round trip: the CHALLENGE_MESSAGE with a new opaque (AE-24).
    fn ntlm_start(
        &mut self,
        req: &Message,
        params: &[(String, String)],
        conn: ConnId,
        now: u64,
        rng: &mut dyn Random,
    ) -> Outcome {
        let (aor, epid) = match endpoint(req) {
            Ok(e) => e,
            Err(r) => return self.reject(req, now, rng, r),
        };
        let version = match client_version(params) {
            Ok(v) => v,
            Err(r) => return self.reject(req, now, rng, r),
        };
        if self.sas.len().saturating_add(self.pending.len()) >= self.cfg.max_sas {
            let mut m = response(req, 503, "Service Unavailable", None);
            m.push_header("Retry-After", "60");
            return Outcome::Rejected {
                reply: m,
                reason: Reason::TooManySas,
                principal: None,
            };
        }
        let Some(acceptor) = self.ntlm.as_mut() else {
            return self.reject(req, now, rng, Reason::MalformedAuthorization);
        };
        let Ok(exchange) = acceptor.start(now) else {
            return self.reject(req, now, rng, Reason::TokenRejected);
        };
        let challenge = exchange.challenge();
        let opaque = self.unique_opaque(rng);
        self.pending.insert(
            opaque.clone(),
            Pending {
                aor,
                epid,
                conn,
                version,
                exchange: Exchange::Ntlm(exchange),
                deadline: now.saturating_add(TLS_DSK_HANDSHAKE_TIME),
            },
        );
        let tag = format!("{:08X}{:08X}", rng.next_u32(), rng.next_u32());
        let mut reply = response(req, 401, "Unauthorized", Some(&tag));
        reply.push_header("Date", &http_date(now));
        reply.push_header(
            "WWW-Authenticate",
            &format!(
                "NTLM opaque=\"{opaque}\", gssapi-data=\"{}\", targetname=\"{}\", realm=\"{}\", version={VERSION}",
                base64::encode(&challenge),
                self.cfg.fqdn,
                self.cfg.realm
            ),
        );
        Outcome::Continue { reply }
    }

    /// NTLM, second round trip: the AUTHENTICATE_MESSAGE (signed from version 4).
    #[allow(clippy::too_many_arguments)]
    fn ntlm_authenticate(
        &mut self,
        req: &Message,
        params: &[(String, String)],
        token: &str,
        conn: ConnId,
        now: u64,
        directory: &dyn Directory,
        rng: &mut dyn Random,
    ) -> Outcome {
        let (aor, epid) = match endpoint(req) {
            Ok(e) => e,
            Err(r) => return self.reject(req, now, rng, r),
        };
        let bytes = match decode_token(token) {
            Ok(b) => b,
            Err(r) => return self.reject(req, now, rng, r),
        };
        let Some(opaque) = param(params, "opaque") else {
            return self.reject(req, now, rng, Reason::UnknownSa);
        };
        let Some(mut p) = self.take_pending(opaque, Scheme::Ntlm, &aor, &epid, conn, now) else {
            return self.reject(req, now, rng, Reason::UnknownSa);
        };
        let accepted = match &mut p.exchange {
            Exchange::Ntlm(x) => x.authenticate(&bytes),
            Exchange::Tls(_) => Err("not an NTLM exchange".into()),
        };
        let Ok(accepted) = accepted else {
            return self.reject(req, now, rng, Reason::TokenRejected);
        };
        self.establish(
            req,
            params,
            Scheme::Ntlm,
            accepted,
            (p.version, Some(opaque.to_string())),
            (aor, epid),
            conn,
            now,
            directory,
            rng,
        )
    }

    fn unique_opaque(&self, rng: &mut dyn Random) -> String {
        loop {
            let o = format!("{:08X}", rng.next_u32());
            if !self.sas.values().any(|s| s.opaque == o) && !self.pending.contains_key(&o) {
                return o;
            }
        }
    }

    /// True if the server may send a request to the client on this SA (§3.3.4.1 step 1).
    pub fn may_send_request(&self, sa: SaId) -> bool {
        self.sas.get(&sa).is_some_and(|s| !s.waiting)
    }

    /// The principal and AOR of an SA.
    pub fn identity(&self, sa: SaId) -> Option<(&str, &str)> {
        self.sas
            .get(&sa)
            .map(|s| (s.principal.as_str(), s.aor.as_str()))
    }

    /// Adds the Authentication-Info header to an outgoing message (§3.3.4.1 steps 2–5).
    pub fn sign(
        &mut self,
        sa: SaId,
        msg: &mut Message,
        now: u64,
        rng: &mut dyn Random,
    ) -> Result<(), SignError> {
        let realm = self.cfg.realm.clone();
        let s = self.sas.get_mut(&sa).ok_or(SignError::UnknownSa)?;
        // A connection authenticated by its transport: nothing to sign (SRV-SR-31).
        if s.mic.is_none() {
            return Ok(());
        }
        let target = self.cfg.target(s.scheme);
        if !msg.is_response() && s.waiting {
            return Err(SignError::WaitingForSignature);
        }
        s.snum = s.snum.checked_add(1).ok_or(SignError::CounterExhausted)?;
        if s.snum > u64::from(u32::MAX) {
            return Err(SignError::CounterExhausted);
        }
        let srand = format!("{:08X}", rng.next_u32());
        let snum = s.snum.to_string();
        msg.headers
            .retain(|h| !commscraft_sip_msg::header_name_matches(&h.name, "Authentication-Info"));
        let p = BufferParams {
            scheme: s.scheme,
            rand: &srand,
            num: &snum,
            realm: &realm,
            targetname: &target,
            version: Some(s.client_version),
        };
        // A server message: fields 13/14 only from P-Asserted-Identity (§3.3.4.1 step 3).
        let buffer =
            signature_buffer(&p, msg, Direction::Incoming).map_err(|_| SignError::Message)?;
        let token = s
            .mic
            .as_mut()
            .ok_or(SignError::Mic)?
            .get_mic(buffer.as_bytes())
            .map_err(|_| SignError::Mic)?;
        msg.push_header(
            "Authentication-Info",
            &format!(
                "{} realm=\"{realm}\", targetname=\"{target}\", opaque=\"{}\", qop=\"auth\", snum=\"{snum}\", srand=\"{srand}\", rspauth=\"{}\", version={VERSION}",
                s.scheme.name(),
                s.opaque,
                hex_lower(&token)
            ),
        );
        // Idle timer (§3.3.2 item 1): the Expires of a 2xx to REGISTER.
        let register_ok = msg.status_code().is_some_and(|c| (200..300).contains(&c))
            && msg
                .cseq()
                .ok()
                .flatten()
                .is_some_and(|c| c.method.eq_ignore_ascii_case("REGISTER"));
        if register_ok {
            if let Some(e) = msg
                .expires()
                .ok()
                .flatten()
                .and_then(|e| e.trim().parse::<u64>().ok())
            {
                s.idle_at = now.saturating_add(e);
                s.idle_from_expires = true;
            }
        }
        Ok(())
    }

    /// Removes expired and idle SAs (§3.3.6); returns them. Unfinished TLS-DSK handshakes are
    /// dropped after [`TLS_DSK_HANDSHAKE_TIME`].
    pub fn expire(&mut self, now: u64) -> Vec<SaId> {
        self.pending.retain(|_, p| now < p.deadline);
        self.bound.retain(|_, (_, until)| now < *until);
        let gone: Vec<SaId> = self
            .sas
            .iter()
            .filter(|(_, s)| now >= s.expires_at || now >= s.idle_at)
            .map(|(id, _)| *id)
            .collect();
        for id in &gone {
            self.sas.remove(id);
        }
        gone
    }

    /// Removes an SA (sign-out, 403, connection loss).
    pub fn remove(&mut self, sa: SaId) {
        self.sas.remove(&sa);
    }

    /// SRV-SR-34: after the directory changed, the connections whose SAs it no longer allows
    /// (account disabled or deleted, principal moved to another address). Their SAs are removed
    /// at once (no further request is accepted on them); the caller closes the connections,
    /// which ends their registrations, subscriptions and dialogs. A connection authenticated
    /// by its transport whose principal may no longer use its own address goes as well.
    pub fn revoke(&mut self, directory: &dyn Directory) -> Vec<(ConnId, String)> {
        let gone: Vec<(SaId, ConnId, String)> = self
            .sas
            .iter()
            .filter(|(_, s)| !s.allowed(directory))
            .map(|(id, s)| (*id, s.conn, s.aor.clone()))
            .collect();
        let mut conns: Vec<(ConnId, String)> = Vec::new();
        for (id, conn, aor) in gone {
            self.sas.remove(&id);
            if !conns.iter().any(|(c, _)| *c == conn) {
                conns.push((conn, aor));
            }
        }
        for (conn, (principal, _)) in &self.bound {
            if !conns.iter().any(|(c, _)| c == conn) && !directory.may_use(principal, principal) {
                conns.push((*conn, principal.clone()));
            }
        }
        for (conn, _) in &conns {
            self.pending.retain(|_, p| p.conn != *conn);
            self.bound.remove(conn);
        }
        conns.sort_unstable_by_key(|(c, _)| *c);
        conns
    }

    /// Removes all SAs of a connection; returns them.
    pub fn drop_connection(&mut self, conn: ConnId) -> Vec<SaId> {
        self.pending.retain(|_, p| p.conn != conn);
        self.bound.remove(&conn);
        let gone: Vec<SaId> = self
            .sas
            .iter()
            .filter(|(_, s)| s.conn == conn)
            .map(|(id, _)| *id)
            .collect();
        for id in &gone {
            self.sas.remove(id);
        }
        gone
    }
}

fn method_is(req: &Message, m: &str) -> bool {
    req.method().is_some_and(|x| x.eq_ignore_ascii_case(m))
}

#[cfg(test)]
mod tests;
