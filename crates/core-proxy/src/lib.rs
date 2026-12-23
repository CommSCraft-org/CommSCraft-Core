//! Transaction-stateful SIP proxy between registered endpoints (sans-I/O).
//!
//! Routes requests that are not for the server itself (IM sessions: INVITE, ACK, MESSAGE, INFO,
//! BYE, CANCEL, …) to the endpoints of the target and their responses back. Sources:
//! RFC 3261 §16 (proxy behaviour: §16.3 request validation, §16.5–16.6 forwarding, §16.7
//! response processing, §16.8 timer C, §16.10 CANCEL), §17.1.1.3 (ACK for non-2xx);
//! RFC 3325 §9.1 (P-Asserted-Identity in a trust domain); [MS-SIPRE] 20250520 §3.4 (GRUU,
//! pp. 42–43), §3.2.4.1 (epid in To targets one endpoint, p. 39); [MS-OCSPROT] 20250520 §3.1
//! example 1 (IM through the front end, p. 58).
//!
//! Security (SRV-SR-03, SRV-SR-07): the From URI of every forwarded request must be the AOR the sender
//! authenticated as; the sender's Authorization and identity headers are removed and the server
//! asserts the authenticated identity. Requests are forwarded only to registered endpoints of
//! the server's own domains (no open relay); every message the core sends on is signed with the
//! receiving endpoint's security association. Bounded: transactions in total and per
//! connection, fork targets, timers.

use commscraft_core_auth::{normalise_aor, response, ConnId, Random, SaId};
use commscraft_sip_msg::{header_name_matches, split_list, Header, Message, StartLine};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

/// Why a response from an endpoint or a node changed nothing (index into [`RESPONSE_DROPS`]).
pub const DROP_REASONS: [&str; 7] = [
    "not_ours",
    "no_transaction",
    "other_connection",
    "other_transaction",
    "after_final",
    "no_caller",
    "unauthenticated",
];
/// Responses that changed nothing, by reason, for INVITE (first row) and other methods: an
/// answer that is lost here is visible to the operator (metrics), never only as a missing
/// message at the caller.
pub static RESPONSE_DROPS: [[AtomicU64; 7]; 2] = [const { [const { AtomicU64::new(0) }; 7] }; 2];

/// Counts a response dropped for `reason` (an index into [`DROP_REASONS`]).
pub fn count_drop(resp: &Message, reason: usize) {
    let invite = resp
        .cseq()
        .ok()
        .flatten()
        .is_some_and(|c| c.method.eq_ignore_ascii_case("INVITE"));
    if let Some(c) = RESPONSE_DROPS
        .get(usize::from(!invite))
        .and_then(|row| row.get(reason))
    {
        c.fetch_add(1, Ordering::Relaxed);
    }
}

/// Non-INVITE transaction lifetime (RFC 3261 §17.1.2.2: 64·T1).
pub const NON_INVITE_TIMEOUT: u64 = 32;
/// Timer C (RFC 3261 §16.6 step 11: more than 3 minutes).
pub const TIMER_C: u64 = 181;
/// How long a finished INVITE server transaction is kept to absorb the ACK of a non-2xx
/// (RFC 3261 §17.2.1, timer H: 64·T1).
pub const KEEP_FINISHED: u64 = 32;
/// Max-Forwards when the request has none (RFC 3261 §16.6 step 3).
const DEFAULT_MAX_FORWARDS: u32 = 70;

#[derive(Debug, Clone)]
pub struct Config {
    /// The server's FQDN and SIP/TLS port (Via, Record-Route).
    pub fqdn: String,
    pub port: u16,
    /// Open transactions in total and per sending connection (excess: 503).
    pub max_transactions: usize,
    pub max_per_connection: usize,
    /// Endpoints one request is forked to at most.
    pub max_targets: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            fqdn: String::new(),
            port: 5061,
            max_transactions: 100_000,
            max_per_connection: 256,
            max_targets: 16,
        }
    }
}

/// The authenticated sender of a request.
#[derive(Debug, Clone)]
pub struct Sender {
    pub conn: ConnId,
    pub sa: SaId,
    pub aor: String,
}

/// One registered endpoint a request goes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub conn: ConnId,
    pub sa: SaId,
    /// The endpoint's registered contact (the new Request-URI, RFC 3261 §16.6 step 2).
    pub contact: String,
    /// The user's home node in a cluster: the Request-URI stays, that node resolves it.
    pub remote: bool,
}

/// Where a Request-URI leads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    Endpoints(Vec<Target>),
    /// A user of ours without a registered (or matching) endpoint.
    Offline,
    /// No such user, or a domain that is not ours.
    Unknown,
}

/// Resolves Request-URIs: the core answers from the registrar and the directory.
pub trait Locator {
    /// `uri` is the Request-URI; `epid` the `epid` of the To header for out-of-dialog requests.
    fn resolve(&self, uri: &Uri, epid: Option<&str>) -> Resolution;
}

/// A message for the core to sign with `sa` and send on `conn`.
#[derive(Debug, Clone)]
pub struct Send {
    pub conn: ConnId,
    pub sa: SaId,
    pub msg: Message,
}

/// A parsed SIP URI (only what routing needs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uri {
    /// `sip:user@host` in lower case.
    pub aor: String,
    pub host: String,
    /// URI parameters, names in lower case.
    pub params: Vec<(String, Option<String>)>,
}

impl Uri {
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim().trim_start_matches('<');
        let raw = raw.split('>').next()?;
        let rest = raw
            .get(..4)?
            .eq_ignore_ascii_case("sip:")
            .then(|| raw.get(4..))??;
        let rest = rest.split('?').next()?;
        let mut parts = rest.split(';');
        let userhost = parts.next()?;
        let params = parts
            .filter(|p| !p.is_empty())
            .map(|p| match p.split_once('=') {
                Some((k, v)) => (k.to_ascii_lowercase(), Some(v.to_string())),
                None => (p.to_ascii_lowercase(), None),
            })
            .collect();
        let hostport = userhost.rsplit_once('@').map_or(userhost, |(_, h)| h);
        let host = hostport
            .split(':')
            .next()
            .filter(|h| !h.is_empty())?
            .to_ascii_lowercase();
        let aor = match userhost.rsplit_once('@') {
            Some((user, _)) => normalise_aor(&format!("sip:{user}@{host}"))?,
            None => String::new(),
        };
        Some(Self { aor, host, params })
    }

    pub fn param(&self, name: &str) -> Option<Option<&str>> {
        self.params
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_deref())
    }

    /// The endpoint instance of a user GRUU (`opaque=user:epid:<instance>;gruu`, [MS-SIPRE]
    /// §3.4, RE-10).
    pub fn gruu_instance(&self) -> Option<&str> {
        self.param("gruu")?;
        self.param("opaque")??.strip_prefix("user:epid:")
    }
}

/// Why a request was answered by the proxy itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Spoofed,
    TooManyHops,
    Unknown,
    Offline,
    Busy,
    NoTransaction,
    Malformed,
}

struct ClientTx {
    server: String,
    conn: ConnId,
    sa: SaId,
    /// The forwarded request (for CANCEL and the ACK of a non-2xx).
    request: Message,
    final_code: Option<u16>,
    cancelled: bool,
    deadline: u64,
}

struct ServerTx {
    caller: Sender,
    request: Message,
    invite: bool,
    branches: Vec<String>,
    best: Option<Message>,
    /// A final response went to the caller (or the 2xx of a fork).
    answered: bool,
    finished_at: Option<u64>,
    deadline: u64,
}

/// The proxy.
pub struct Proxy {
    cfg: Config,
    clients: HashMap<String, ClientTx>,
    servers: HashMap<String, ServerTx>,
    /// Other cluster nodes: their host names count as ours in Route, their connections are
    /// not limited per connection (they carry many users).
    peer_hosts: Vec<String>,
    peer_conns: std::collections::HashSet<ConnId>,
}

fn via_branch(via: &str) -> Option<&str> {
    via.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim().eq_ignore_ascii_case("branch").then_some(v.trim())
    })
}

fn via_host(via: &str) -> Option<String> {
    let sent_by = via.split(';').next()?.split_whitespace().nth(1)?;
    let host = if let Some(v6) = sent_by.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        sent_by.split(':').next()?
    };
    Some(host.to_ascii_lowercase())
}

/// The top Via element.
fn top_via(m: &Message) -> Option<String> {
    let first = m.header_values("Via").next()?;
    split_list(first)
        .ok()?
        .first()
        .map(|s| s.trim().to_string())
}

/// Removes the top Via element (RFC 3261 §16.7 step 3).
fn pop_via(m: &mut Message) {
    let Some(i) = m
        .headers
        .iter()
        .position(|h| header_name_matches(&h.name, "Via"))
    else {
        return;
    };
    let rest = m
        .headers
        .get(i)
        .and_then(|h| split_list(&h.value).ok())
        .map(|l| {
            l.iter()
                .skip(1)
                .map(|s| s.trim().to_string())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if rest.is_empty() {
        m.headers.remove(i);
    } else if let Some(h) = m.headers.get_mut(i) {
        h.value = rest.join(", ");
    }
}

fn remove(m: &mut Message, names: &[&str]) {
    m.headers
        .retain(|h| !names.iter().any(|n| header_name_matches(&h.name, n)));
}

/// The key of a server transaction: the sender's connection, the top Via branch and INVITE or
/// not (a CANCEL matches its INVITE, RFC 3261 §9.2).
fn server_key(conn: ConnId, branch: &str, invite: bool) -> String {
    format!(
        "{conn}/{}/{}",
        u8::from(invite),
        branch.to_ascii_lowercase()
    )
}

/// RFC 3261 §16.7 step 6: 6xx first, then the lowest class; within a class the first.
fn better(new: u16, old: u16) -> bool {
    let class = |c: u16| if c >= 600 { 0 } else { c / 100 };
    class(new) < class(old)
}

impl Proxy {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            clients: HashMap::new(),
            servers: HashMap::new(),
            peer_hosts: Vec::new(),
            peer_conns: std::collections::HashSet::new(),
        }
    }

    /// The other cluster nodes: host names (Record-Route) and node connections.
    pub fn set_peers(&mut self, hosts: Vec<String>, conns: Vec<ConnId>) {
        self.peer_hosts = hosts;
        self.peer_conns = conns.into_iter().collect();
    }

    pub fn len(&self) -> usize {
        self.servers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.servers.is_empty()
    }

    fn ours(&self, host: &str) -> bool {
        host.eq_ignore_ascii_case(&self.cfg.fqdn)
            || self.peer_hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
    }

    fn record_route(&self) -> String {
        format!("<sip:{}:{};transport=tls;lr>", self.cfg.fqdn, self.cfg.port)
    }

    fn reply(
        &self,
        req: &Message,
        sender: &Sender,
        code: u16,
        reason: &str,
        rng: &mut dyn Random,
    ) -> Send {
        let tag = format!("{:08X}{:08X}", rng.next_u32(), rng.next_u32());
        let mut msg = response(req, code, reason, (code > 100).then_some(tag.as_str()));
        msg.push_header("Server", "RTC/4.0");
        Send {
            conn: sender.conn,
            sa: sender.sa,
            msg,
        }
    }

    /// A request from an authenticated endpoint that is not for the server itself.
    pub fn on_request(
        &mut self,
        req: &Message,
        sender: &Sender,
        now: u64,
        locator: &dyn Locator,
        rng: &mut dyn Random,
    ) -> (Vec<Send>, Option<Refusal>) {
        let method = req.method().unwrap_or("").to_ascii_uppercase();
        let Some(branch) = top_via(req).and_then(|v| via_branch(&v).map(str::to_string)) else {
            return (Vec::new(), Some(Refusal::Malformed));
        };
        if method == "CANCEL" {
            return self.cancel(req, sender, &branch, rng);
        }
        // The ACK of a non-2xx ends at the proxy (RFC 3261 §16.7 step 1/§17.2.1).
        if method == "ACK"
            && self
                .servers
                .contains_key(&server_key(sender.conn, &branch, true))
        {
            return (Vec::new(), None);
        }
        let refuse = |s: &Self, code, reason, why, rng: &mut dyn Random| {
            if method == "ACK" {
                (Vec::new(), Some(why))
            } else {
                (vec![s.reply(req, sender, code, reason, rng)], Some(why))
            }
        };
        // A retransmission (only on unreliable transports, or a broken client) is absorbed.
        let key = server_key(sender.conn, &branch, method == "INVITE");
        if method != "ACK" && self.servers.contains_key(&key) {
            return (Vec::new(), None);
        }
        // SRV-SR-07: the sender speaks only for itself.
        let from = req
            .from()
            .ok()
            .flatten()
            .and_then(|f| normalise_aor(&f.uri));
        if from.as_deref() != Some(sender.aor.as_str()) {
            return refuse(self, 403, "Forbidden", Refusal::Spoofed, rng);
        }
        // RFC 3261 §16.3 step 3.
        let max_forwards = match req.single("Max-Forwards") {
            Ok(Some(v)) => match v.trim().parse::<u32>() {
                Ok(n) => n,
                Err(_) => return refuse(self, 400, "Bad Request", Refusal::Malformed, rng),
            },
            Ok(None) => DEFAULT_MAX_FORWARDS,
            Err(_) => return refuse(self, 400, "Bad Request", Refusal::Malformed, rng),
        };
        if max_forwards == 0 {
            return refuse(self, 483, "Too Many Hops", Refusal::TooManyHops, rng);
        }
        // Route: our own entries are removed (RFC 3261 §16.4); a route beyond us is not
        // followed (no relaying to other hosts). Entries of other cluster nodes count as ours:
        // the Request-URI leads to the user's home node anyway.
        let mut routes = Vec::new();
        for v in req.header_values("Route") {
            match split_list(v) {
                Ok(l) => routes.extend(l.iter().map(|s| s.trim().to_string())),
                Err(_) => return refuse(self, 400, "Bad Request", Refusal::Malformed, rng),
            }
        }
        while routes
            .first()
            .and_then(|r| Uri::parse(r))
            .is_some_and(|u| self.ours(&u.host))
        {
            routes.remove(0);
        }
        if !routes.is_empty() {
            return refuse(self, 404, "Not Found", Refusal::Unknown, rng);
        }
        let StartLine::Request { uri, .. } = &req.start else {
            return (Vec::new(), Some(Refusal::Malformed));
        };
        let Some(target_uri) = Uri::parse(uri) else {
            return refuse(self, 416, "Unsupported URI Scheme", Refusal::Malformed, rng);
        };
        let to = req.to().ok().flatten();
        let in_dialog = to.as_ref().is_some_and(|t| t.param("tag").is_some());
        let epid = to
            .as_ref()
            .and_then(|t| t.param("epid"))
            .filter(|_| !in_dialog)
            .map(str::to_string);
        let mut targets = match locator.resolve(&target_uri, epid.as_deref()) {
            Resolution::Endpoints(t) if !t.is_empty() => t,
            Resolution::Endpoints(_) | Resolution::Offline => {
                return refuse(self, 480, "Temporarily Unavailable", Refusal::Offline, rng)
            }
            Resolution::Unknown => return refuse(self, 404, "Not Found", Refusal::Unknown, rng),
        };
        // Never back to the sending endpoint itself (a user's other endpoints do get it).
        targets.retain(|t| t.conn != sender.conn);
        targets.truncate(self.cfg.max_targets);
        if targets.is_empty() {
            return refuse(self, 480, "Temporarily Unavailable", Refusal::Offline, rng);
        }

        let forwarded = |target: &Target, via: &str| {
            let mut m = req.clone();
            if let StartLine::Request { uri, .. } = &mut m.start {
                // A GRUU stays (it names the endpoint); an AOR becomes the contact (§16.6 step 2).
                if target_uri.gruu_instance().is_none() && !target.remote {
                    uri.clone_from(&target.contact);
                }
            }
            remove(
                &mut m,
                &[
                    "Authorization",
                    "Proxy-Authorization",
                    "Authentication-Info",
                    "P-Asserted-Identity",
                    "P-Preferred-Identity",
                    "Route",
                    "Max-Forwards",
                ],
            );
            m.headers.insert(
                0,
                Header {
                    name: "Via".into(),
                    value: via.to_string(),
                },
            );
            m.push_header("Max-Forwards", &(max_forwards - 1).to_string());
            m.push_header("P-Asserted-Identity", &format!("<{}>", sender.aor));
            m
        };

        if method == "ACK" {
            // The ACK of a 2xx is end to end (RFC 3261 §13.2.2.4): forwarded without a
            // transaction.
            let out = targets
                .iter()
                .take(1)
                .map(|t| {
                    let via = self.new_via(rng);
                    Send {
                        conn: t.conn,
                        sa: t.sa,
                        msg: forwarded(t, &via),
                    }
                })
                .collect();
            return (out, None);
        }
        let per_conn = self
            .servers
            .values()
            .filter(|s| s.caller.conn == sender.conn && s.finished_at.is_none())
            .count();
        if self.servers.len() >= self.cfg.max_transactions
            || (per_conn >= self.cfg.max_per_connection && !self.peer_conns.contains(&sender.conn))
        {
            let mut s = self.reply(req, sender, 503, "Service Unavailable", rng);
            s.msg.push_header("Retry-After", "10");
            return (vec![s], Some(Refusal::Busy));
        }
        let invite = method == "INVITE";
        let mut out = Vec::new();
        if invite {
            out.push(self.reply(req, sender, 100, "Trying", rng));
        }
        let deadline = now.saturating_add(if invite { TIMER_C } else { NON_INVITE_TIMEOUT });
        let dialog_creating =
            !in_dialog && matches!(method.as_str(), "INVITE" | "SUBSCRIBE" | "REFER");
        let mut branches = Vec::new();
        for t in &targets {
            let via = self.new_via(rng);
            let Some(b) = via_branch(&via).map(str::to_string) else {
                continue;
            };
            let mut m = forwarded(t, &via);
            if dialog_creating {
                m.headers.insert(
                    1,
                    Header {
                        name: "Record-Route".into(),
                        value: self.record_route(),
                    },
                );
            }
            self.clients.insert(
                b.clone(),
                ClientTx {
                    server: key.clone(),
                    conn: t.conn,
                    sa: t.sa,
                    request: m.clone(),
                    final_code: None,
                    cancelled: false,
                    deadline,
                },
            );
            branches.push(b);
            out.push(Send {
                conn: t.conn,
                sa: t.sa,
                msg: m,
            });
        }
        self.servers.insert(
            key,
            ServerTx {
                caller: sender.clone(),
                request: req.clone(),
                invite,
                branches,
                best: None,
                answered: false,
                finished_at: None,
                deadline,
            },
        );
        (out, None)
    }

    fn new_via(&self, rng: &mut dyn Random) -> String {
        format!(
            "SIP/2.0/TLS {}:{};branch={}{:08x}{:08x}{:08x}",
            self.cfg.fqdn,
            self.cfg.port,
            commscraft_core_auth::branch::PROXY,
            rng.next_u32(),
            rng.next_u32(),
            rng.next_u32()
        )
    }

    /// CANCEL (RFC 3261 §16.10): 200 to the caller, CANCEL to every branch still open.
    fn cancel(
        &mut self,
        req: &Message,
        sender: &Sender,
        branch: &str,
        rng: &mut dyn Random,
    ) -> (Vec<Send>, Option<Refusal>) {
        let key = server_key(sender.conn, branch, true);
        let Some(tx) = self.servers.get(&key) else {
            return (
                vec![self.reply(req, sender, 481, "Call/Transaction Does Not Exist", rng)],
                Some(Refusal::NoTransaction),
            );
        };
        let mut ok = response(req, 200, "OK", None);
        ok.push_header("Server", "RTC/4.0");
        let mut out = vec![Send {
            conn: sender.conn,
            sa: sender.sa,
            msg: ok,
        }];
        if !tx.answered {
            let branches = tx.branches.clone();
            out.extend(self.cancel_branches(&branches));
        }
        (out, None)
    }

    fn cancel_branches(&mut self, branches: &[String]) -> Vec<Send> {
        let mut out = Vec::new();
        for b in branches {
            let Some(c) = self.clients.get_mut(b) else {
                continue;
            };
            if c.final_code.is_some() || c.cancelled {
                continue;
            }
            c.cancelled = true;
            out.push(Send {
                conn: c.conn,
                sa: c.sa,
                msg: derived(&c.request, "CANCEL", None),
            });
        }
        out
    }

    /// A response from an endpoint (its signature checked by the core).
    pub fn on_response(&mut self, resp: &Message, conn: ConnId, now: u64) -> Vec<Send> {
        let drop = |reason| {
            count_drop(resp, reason);
            Vec::new()
        };
        let Some(via) = top_via(resp) else {
            return drop(0);
        };
        if !via_host(&via).is_some_and(|h| self.ours(&h)) {
            return drop(0);
        }
        let Some(branch) = via_branch(&via)
            .filter(|b| {
                commscraft_core_auth::branch::owner(b) == commscraft_core_auth::branch::Owner::Proxy
            })
            .map(str::to_string)
        else {
            return drop(0);
        };
        let Some(code) = resp.status_code() else {
            return drop(0);
        };
        let Some(c) = self.clients.get_mut(&branch) else {
            return drop(1);
        };
        if c.conn != conn {
            return drop(2);
        }
        // SRV-SR-46: the response carries the forwarded request's Call-ID and CSeq (or is the
        // answer to our CANCEL of it); anything else changes nothing.
        if !commscraft_core_auth::TxKey::of(&c.request)
            .is_some_and(|tx| tx.answered_by(resp, c.cancelled.then_some("CANCEL")))
        {
            return drop(3);
        }
        let cseq_method = resp
            .cseq()
            .ok()
            .flatten()
            .map(|c| c.method.to_ascii_uppercase())
            .unwrap_or_default();
        // The 200 to our own CANCEL ends here.
        if cseq_method == "CANCEL" {
            return Vec::new();
        }
        if code < 200 && c.final_code.is_some() {
            return drop(4);
        }
        let mut out = Vec::new();
        if code >= 200 {
            if c.final_code.is_some() && code < 300 && cseq_method == "INVITE" {
                // A retransmitted 2xx goes on; anything else after a final is dropped.
            } else if c.final_code.is_some() {
                count_drop(resp, 4);
                return out;
            }
            c.final_code = Some(code);
            if cseq_method == "INVITE" && code >= 300 {
                out.push(Send {
                    conn: c.conn,
                    sa: c.sa,
                    msg: derived(&c.request, "ACK", Some(resp)),
                });
            }
        }
        let server_key = c.server.clone();
        let mut up = resp.clone();
        pop_via(&mut up);
        remove(
            &mut up,
            &[
                "Authorization",
                "Proxy-Authorization",
                "Authentication-Info",
            ],
        );
        let Some(tx) = self.servers.get_mut(&server_key) else {
            count_drop(resp, 5);
            return out;
        };
        if code == 100 {
            return out;
        }
        if code < 200 {
            if !tx.answered {
                out.push(Send {
                    conn: tx.caller.conn,
                    sa: tx.caller.sa,
                    msg: up,
                });
            }
            return out;
        }
        if code < 300 {
            // Every 2xx goes to the caller (RFC 3261 §16.7 step 5); the other branches of an
            // INVITE are cancelled (§16.7 step 10).
            tx.answered = true;
            let branches = tx.branches.clone();
            let invite = tx.invite;
            out.push(Send {
                conn: tx.caller.conn,
                sa: tx.caller.sa,
                msg: up,
            });
            if invite {
                out.extend(self.cancel_branches(&branches));
            }
            self.finish_if_done(&server_key, now, &mut out);
            return out;
        }
        if tx
            .best
            .as_ref()
            .and_then(Message::status_code)
            .is_none_or(|b| better(code, b))
        {
            tx.best = Some(up);
        }
        if code >= 600 && tx.invite && !tx.answered {
            let branches = tx.branches.clone();
            out.extend(self.cancel_branches(&branches));
        }
        self.finish_if_done(&server_key, now, &mut out);
        out
    }

    /// When every branch has a final response, the best goes to the caller unless a 2xx did.
    fn finish_if_done(&mut self, key: &str, now: u64, out: &mut Vec<Send>) {
        let Some(tx) = self.servers.get_mut(key) else {
            return;
        };
        let done = tx
            .branches
            .iter()
            .all(|b| self.clients.get(b).is_none_or(|c| c.final_code.is_some()));
        if !done || tx.finished_at.is_some() {
            return;
        }
        if !tx.answered {
            tx.answered = true;
            let msg = tx.best.take().unwrap_or_else(|| {
                let mut m = response(&tx.request, 408, "Request Timeout", None);
                m.push_header("Server", "RTC/4.0");
                m
            });
            out.push(Send {
                conn: tx.caller.conn,
                sa: tx.caller.sa,
                msg,
            });
        }
        tx.finished_at = Some(now);
        for b in &tx.branches {
            self.clients.remove(b);
        }
    }

    /// Timers: open branches past their deadline end with 408 (an INVITE branch is cancelled,
    /// timer C); finished INVITE transactions are dropped after [`KEEP_FINISHED`].
    pub fn tick(&mut self, now: u64) -> Vec<Send> {
        let mut out = Vec::new();
        let late: Vec<String> = self
            .clients
            .iter()
            .filter(|(_, c)| c.final_code.is_none() && now >= c.deadline)
            .map(|(b, _)| b.clone())
            .collect();
        let mut touched = Vec::new();
        for b in late {
            if let Some(c) = self.clients.get_mut(&b) {
                let invite = c
                    .request
                    .method()
                    .is_some_and(|m| m.eq_ignore_ascii_case("INVITE"));
                if invite && !c.cancelled {
                    out.push(Send {
                        conn: c.conn,
                        sa: c.sa,
                        msg: derived(&c.request, "CANCEL", None),
                    });
                }
                c.final_code = Some(408);
                touched.push(c.server.clone());
            }
        }
        touched.sort();
        touched.dedup();
        for key in touched {
            self.finish_if_done(&key, now, &mut out);
        }
        self.servers.retain(|_, s| match s.finished_at {
            Some(t) => now < t.saturating_add(KEEP_FINISHED),
            None => now < s.deadline.saturating_add(KEEP_FINISHED),
        });
        let servers = &self.servers;
        self.clients.retain(|_, c| servers.contains_key(&c.server));
        out
    }

    /// A connection closed: its open branches end as if unanswered (408), its own requests are
    /// cancelled downstream and forgotten.
    pub fn on_closed(&mut self, conn: ConnId, now: u64) -> Vec<Send> {
        let mut out = Vec::new();
        let own: Vec<String> = self
            .servers
            .iter()
            .filter(|(_, s)| s.caller.conn == conn)
            .map(|(k, _)| k.clone())
            .collect();
        for k in own {
            if let Some(s) = self.servers.remove(&k) {
                if !s.answered {
                    let mut cancels = self.cancel_branches(&s.branches);
                    cancels.retain(|c| c.conn != conn);
                    out.extend(cancels);
                }
                for b in &s.branches {
                    self.clients.remove(b);
                }
            }
        }
        let mut touched = Vec::new();
        for c in self.clients.values_mut() {
            if c.conn == conn && c.final_code.is_none() {
                c.final_code = Some(408);
                touched.push(c.server.clone());
            }
        }
        for key in touched {
            self.finish_if_done(&key, now, &mut out);
        }
        out
    }
}

/// CANCEL or the ACK of a non-2xx for a forwarded INVITE (RFC 3261 §9.1, §17.1.1.3): same
/// Request-URI, top Via, Call-ID, From, CSeq number and Route; the ACK takes To from the
/// response.
fn derived(req: &Message, method: &str, resp: Option<&Message>) -> Message {
    let uri = match &req.start {
        StartLine::Request { uri, .. } => uri.clone(),
        StartLine::Response { .. } => String::new(),
    };
    let mut m = Message::request(method, &uri);
    if let Some(v) = top_via(req) {
        m.push_header("Via", &v);
    }
    m.push_header("Max-Forwards", "70");
    for name in ["From", "Call-ID"] {
        if let Some(v) = req.header_values(name).next() {
            m.push_header(name, v);
        }
    }
    let to = resp
        .and_then(|r| r.header_values("To").next())
        .or_else(|| req.header_values("To").next());
    if let Some(v) = to {
        m.push_header("To", v);
    }
    if let Ok(Some(c)) = req.cseq() {
        m.push_header("CSeq", &format!("{} {method}", c.number));
    }
    for v in req.header_values("Route") {
        m.push_header("Route", v);
    }
    m
}

#[cfg(test)]
mod tests;
