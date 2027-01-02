//! The front-end core as a sans-I/O state machine: every SIP request from a client connection
//! goes through MS-SIPAE authentication (`commscraft-core-auth`) and is then dispatched; in phase
//! P1 REGISTER and the provisioning SUBSCRIBE are served, in P2 the proxy between endpoints
//! and presence (`commscraft-core-presence`). The transport adapter feeds decoded messages, connection closes
//! and clock ticks in and carries out the returned [`Output`]s.
//!
//! Security by design: every response to an authenticated client is signed; requests the core
//! does not serve yet get a signed 501 (fail closed); every authentication result is reported
//! as an [`AuditEvent`] without secrets (SRV-SR-10, GS++ DET.3.1).

pub mod lockout;

use commscraft_core_auth::{
    response, Acceptor, Authenticator, ConnId, Directory, Outcome as AuthOutcome, Random, Reason,
    SaId, SignError,
};
use commscraft_core_conf::{self as conf, Conferencing};
use commscraft_core_presence::{self as presence, Endpoint, Notify, Presence};
use commscraft_core_provisioning::{self as provisioning, Local, Outcome as ProvOutcome};
use commscraft_core_proxy::{
    Config as ProxyConfig, Locator, Proxy, Resolution, Send as ProxySend, Sender, Target, Uri,
};
use commscraft_core_registrar::{deregister_notify, Binding, Change, Deregistration, Registrar};
use commscraft_core_relay::mras;
use commscraft_sip_msg::Message;
use lockout::Lockout;
pub use lockout::{Policy as LockoutPolicy, Source};
use std::collections::HashMap;
use std::net::IpAddr;

pub use commscraft_core_auth::Config as AuthConfig;

/// A response to one of the requests nothing waits for (the presence service's, the
/// registrar's and the core's own NOTIFYs), by its top Via branch.
fn unanswered(msg: &Message) -> bool {
    msg.header_values("Via")
        .next()
        .and_then(|v| v.split(',').next())
        .and_then(|v| {
            v.split(';').skip(1).find_map(|p| {
                let (k, b) = p.split_once('=')?;
                k.trim()
                    .eq_ignore_ascii_case("branch")
                    .then(|| b.trim().to_string())
            })
        })
        .is_some_and(|b| {
            commscraft_core_auth::branch::owner(&b)
                == commscraft_core_auth::branch::Owner::Unanswered
        })
}
pub use commscraft_core_provisioning::{Config as ProvisioningConfig, VideoRate};
pub use commscraft_core_proxy::{DROP_REASONS, RESPONSE_DROPS};
pub use commscraft_core_registrar::Config as RegistrarConfig;

/// Security-relevant events for the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditEvent {
    SignedIn {
        conn: ConnId,
        aor: String,
        principal: String,
    },
    Rejected {
        conn: ConnId,
        reason: Reason,
        /// Set when the identity was proven before the failure.
        principal: Option<String>,
    },
    /// Further attempts from a source or by a principal are blocked until `until` (Unix time,
    /// GS++ BER.3.11).
    Blocked {
        conn: Option<ConnId>,
        subject: String,
        until: u64,
    },
    Registered {
        conn: ConnId,
        aor: String,
        instance: String,
    },
    /// A conference was created, ended, or a request to it refused (SRV-SR-09).
    Conference(conf::Audit),
    Unregistered {
        aor: String,
        instance: String,
        why: &'static str,
    },
    /// A new registration was sent to the user's home node.
    Redirected {
        conn: ConnId,
        aor: String,
        to: String,
    },
    /// The Media Relay Authentication Service issued `count` tokens valid for up to
    /// `minutes` (SRV-SR-24; never the token).
    RelayIssued {
        conn: ConnId,
        aor: String,
        count: usize,
        minutes: u64,
    },
    /// A member credential of end-to-end meetings issued, or refused (SRV-SR-53; never the
    /// key or the credential).
    E2eeCredential {
        conn: ConnId,
        aor: String,
        issued: bool,
    },
    /// SRV-SR-58: a quality report or rating refused, with the response code (never its
    /// content).
    QualityRefused {
        conn: ConnId,
        aor: String,
        code: u16,
    },
    /// The Media Relay Authentication Service refused a request by policy (SRV-SR-24).
    RelayRefused {
        conn: ConnId,
        aor: String,
        why: &'static str,
    },
    /// SRV-SR-34: the directory no longer allows the session's identity (account disabled or
    /// deleted, address given to another principal): its connection is closed.
    SessionRevoked { conn: ConnId, aor: String },
    /// SRV-SR-39: a node sent something about a user (or for a room) it is not responsible
    /// for; it was dropped.
    PeerRefused {
        conn: ConnId,
        what: &'static str,
        aor: String,
    },
}

/// Where a user is at home in a cluster (plan §5, owner decision: redirect to the home node).
pub trait Home {
    /// The SIP URI of the user's home node if that is another node that is up, e.g.
    /// `sip:fe02.example.org:5061;transport=tls`; `None`: serve the user here.
    fn elsewhere(&self, aor: &str) -> Option<String>;
    /// The connection to the user's home node if that is another node that is connected
    /// (requests for the user go there).
    fn home_conn(&self, aor: &str) -> Option<ConnId>;
    /// The other nodes: their SIP host names and the connections that stand for them. Messages
    /// on these connections come from a node authenticated by mutual TLS (SRV-SR-21), not from
    /// an endpoint: they carry no MS-SIPAE signature and get none.
    fn peers(&self) -> (Vec<String>, Vec<ConnId>);
    /// Which users are at home on this node (for presence replicas). No default: a cluster
    /// home that called every user local would keep presence from crossing node borders.
    fn local(&self) -> Box<dyn Fn(&str) -> bool + Send>;
}

pub use commscraft_core_cluster::proto::{Msg as ClusterMsg, PresenceState, RoomChat};

fn peer_refused(conn: ConnId, what: &'static str, aor: &str) -> Output {
    Output::Audit(AuditEvent::PeerRefused {
        conn,
        what,
        aor: aor.to_string(),
    })
}

fn room_chat(c: conf::ChatRecord, origin: (u64, u64)) -> RoomChat {
    RoomChat {
        room: c.room,
        chat_id: c.chat_id,
        author: c.author,
        author_name: c.author_name,
        at: c.at,
        alert: c.alert,
        text: c.text,
        origin,
    }
}

/// The failure answer for a held answer whose change the store did not take (SRV-SR-38): the
/// same response with 500 and without a body.
fn not_stored(m: &Message) -> Message {
    let mut f = m.clone();
    f.start = commscraft_sip_msg::StartLine::Response {
        code: 500,
        reason: "Server Internal Error".to_string(),
    };
    f.headers.retain(|h| {
        !h.name.eq_ignore_ascii_case("Content-Type")
            && !h.name.eq_ignore_ascii_case("Content-Length")
    });
    f.body.clear();
    f
}

fn chat_record(c: RoomChat) -> conf::ChatRecord {
    conf::ChatRecord {
        room: c.room,
        chat_id: c.chat_id,
        author: c.author,
        author_name: c.author_name,
        at: c.at,
        alert: c.alert,
        text: c.text,
    }
}

/// Users at home here watched from other nodes, at most.
const MAX_REMOTE_WATCHED: usize = 1_000_000;

/// The SA used for messages to other nodes (never a real SA: those count from 1).
const PEER_SA: SaId = SaId(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    Send(ConnId, Message),
    /// Close the connection (protocol violation).
    Close(ConnId),
    /// A presence message for another node (its connection).
    Cluster(ConnId, ClusterMsg),
    Audit(AuditEvent),
    /// SRV-SR-58: what an accepted quality report or rating gives (figures and stars only);
    /// the app counts it.
    Quality(commscraft_core_qoe::Received),
    /// SRV-SR-58: a report or rating over its user's budget, answered but not counted.
    QualityOverBudget,
    /// A meeting or room change for the store (the app writes these in order). With a ticket
    /// (SRV-SR-38) the app reports the outcome with [`Core::persisted`]: the answer to the user
    /// waits for it.
    Persist(conf::Persist, Option<u64>),
    /// Another node says an administrator changed the persistent chat rooms: the app reads
    /// them from the store again.
    RoomsChanged,
    /// Another node says the store's directory is at this revision now (SRV-SR-34): the app
    /// loads it if it has not yet, then calls [`Core::revoke`].
    UsersChanged(u64),
    /// The transport refuses new connections from `source` until `until` (before TLS).
    SourceBlocked {
        source: Source,
        until: u64,
    },
}

/// Defaults for [`Core::with_lockout`] (inference: a client that signs in normally needs at
/// most a few attempts; a NAT of many users shares one source, hence the higher value there).
pub const SOURCE_POLICY: LockoutPolicy = LockoutPolicy {
    threshold: 30,
    window: 300,
    block: 60,
    max_block: 3600,
};
pub const PRINCIPAL_POLICY: LockoutPolicy = LockoutPolicy {
    threshold: 10,
    window: 900,
    block: 60,
    max_block: 1800,
};
/// Most sources and principals tracked each.
pub const MAX_TRACKED: usize = 100_000;

/// Failed attempts that count against the limit: every failure with credentials. Not counted:
/// the first request without credentials, an SA the server no longer knows (after a restart),
/// replays and overload.
fn counts(reason: Reason) -> bool {
    !matches!(
        reason,
        Reason::NoCredentials | Reason::UnknownSa | Reason::Replay | Reason::TooManySas
    )
}

/// The directory with blocked principals left out (their sign-in gets the signed 403).
struct Guarded<'a> {
    inner: &'a dyn Directory,
    blocked: &'a Lockout<String>,
    now: u64,
}

impl Directory for Guarded<'_> {
    fn certificate_valid(&self, principal: &str, valid_from: u64) -> bool {
        self.inner.certificate_valid(principal, valid_from)
    }

    fn may_use(&self, principal: &str, aor: &str) -> bool {
        self.blocked
            .blocked_until(&principal.to_string(), self.now)
            .is_none()
            && self.inner.may_use(principal, aor)
    }

    fn knows(&self, aor: &str) -> bool {
        self.inner.knows(aor)
    }
}

/// What the core needs from its environment.
pub struct Env<'a> {
    pub acceptor: &'a mut dyn Acceptor,
    pub directory: &'a dyn Directory,
    pub rng: &'a mut dyn Random,
}

/// Where the answers of a conference request go (SRV-SR-38 may hold them).
#[derive(Debug, Clone)]
enum ReplyTo {
    Nobody,
    /// An endpoint signed in here (answers signed with its SA).
    Endpoint {
        conn: ConnId,
        sa: SaId,
        aor: String,
    },
    /// A user at home on another node: answers go back unsigned over the node link.
    Node {
        conn: ConnId,
        aor: String,
    },
}

impl ReplyTo {
    fn aor(&self) -> Option<&str> {
        match self {
            ReplyTo::Nobody => None,
            ReplyTo::Endpoint { aor, .. } | ReplyTo::Node { aor, .. } => Some(aor),
        }
    }
}

/// A change the store has not confirmed yet, with the answer it holds back (SRV-SR-38).
struct Held {
    change: conf::Persist,
    to: ReplyTo,
    /// The answer to the request, and what goes to the requesting user's endpoints.
    reply: Option<Message>,
    sends: Vec<conf::Out>,
    since: u64,
}

/// Changes waiting for the store, at most; beyond, a change is refused at once.
const MAX_HELD: usize = 4096;
/// A change the store has not confirmed within this many seconds counts as not stored.
const PERSIST_TIMEOUT: u64 = 60;

pub struct Core {
    /// SRV-SR-38: changes waiting for the store, by ticket.
    held: std::collections::BTreeMap<u64, Held>,
    /// A/V legs waiting for a media node's answer → where the answer goes.
    av_waiting: HashMap<u64, ReplyTo>,
    next_ticket: u64,
    auth: Authenticator,
    registrar: Registrar,
    sources: HashMap<ConnId, Source>,
    by_source: Lockout<Source>,
    by_principal: Lockout<String>,
    /// Next sweep of the attempt counters (once a minute, not every tick).
    next_sweep: u64,
    provisioning: ProvisioningConfig,
    /// TLS port of the SIP listener (for Contact and Via of server messages).
    port: u16,
    proxy: Proxy,
    domains: Vec<String>,
    presence: Presence,
    home: Option<Box<dyn Home + Send>>,
    peer_conns: std::collections::HashSet<ConnId>,
    peer_hosts: Vec<String>,
    /// Users at home here → the nodes that watch them (they get every change).
    remote_watchers: HashMap<String, std::collections::BTreeSet<ConnId>>,
    /// Users handed over to their home node per tick, at most.
    hand_over_per_tick: usize,
    /// Focus factory, focus and IM MCU of the conferences at home here.
    conferencing: Conferencing,
    relay: Option<mras::Config>,
    /// SRV-SR-58: the QoE service and its budget per user (`None`: not served).
    qoe: Option<commscraft_core_qoe::Budget>,
    /// The issuer of member credentials of end-to-end meetings (SRV-SR-53).
    e2ee: Option<Box<commscraft_e2ee::service::Issuer>>,
}

/// A credential request of the user for itself (SRV-SR-53): SERVICE to the own address with
/// the request's content type.
fn is_credential_request(msg: &Message, request_uri: &str, aor: &str) -> bool {
    let typed = msg
        .header_values("Content-Type")
        .next()
        .and_then(|v| v.split(';').next())
        .is_some_and(|t| {
            t.trim()
                .eq_ignore_ascii_case(commscraft_e2ee::wire::CREDENTIAL_REQUEST_TYPE)
        });
    let own = Uri::parse(request_uri)
        .zip(Uri::parse(aor))
        .is_some_and(|(r, a)| r.aor.eq_ignore_ascii_case(&a.aor));
    typed && own
}

fn conf_config(fqdn: &str, port: u16, domains: &[String]) -> conf::Config {
    conf::Config {
        fqdn: fqdn.to_string(),
        port,
        domains: domains.to_vec(),
        ..conf::Config::default()
    }
}

fn presence_config(fqdn: &str, port: u16, domains: &[String]) -> presence::Config {
    presence::Config {
        domains: domains.to_vec(),
        fqdn: fqdn.to_string(),
        port,
        ..presence::Config::default()
    }
}

/// Request-URIs → endpoints, from the registrar, the SAs and the directory.
struct CoreLocator<'a> {
    registrar: &'a Registrar,
    auth: &'a Authenticator,
    directory: &'a dyn Directory,
    domains: &'a [String],
    /// The cluster; `None` for a request from another node (resolved here only, so a request
    /// crosses at most one node boundary).
    home: Option<&'a dyn Home>,
}

impl Locator for CoreLocator<'_> {
    fn resolve(&self, uri: &Uri, epid: Option<&str>) -> Resolution {
        if uri.aor.is_empty()
            || !self
                .domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&uri.host))
        {
            return Resolution::Unknown;
        }
        let instance = uri.gruu_instance();
        let mut any = false;
        let targets: Vec<Target> = self
            .registrar
            .lookup(&uri.aor)
            .inspect(|_| any = true)
            .filter(|b| instance.is_none_or(|i| b.instance.eq_ignore_ascii_case(i)))
            .filter(|b| instance.is_some() || epid.is_none_or(|e| b.epid.eq_ignore_ascii_case(e)))
            .filter(|b| self.auth.may_send_request(b.sa))
            .map(|b| Target {
                conn: b.conn,
                sa: b.sa,
                contact: b.contact.clone(),
                remote: false,
            })
            .collect();
        // A user at home on another node: that node gets the request as well (it forks to the
        // user's endpoints there; endpoints still registered here get it from here).
        let mut targets = targets;
        if let Some(conn) = self.home.and_then(|h| h.home_conn(&uri.aor)) {
            targets.push(Target {
                conn,
                sa: PEER_SA,
                contact: String::new(),
                remote: true,
            });
        }
        if !targets.is_empty() {
            Resolution::Endpoints(targets)
        } else if any || instance.is_some() || self.directory.knows(&uri.aor) {
            Resolution::Offline
        } else {
            Resolution::Unknown
        }
    }
}

/// `msg` with a P-Asserted-Identity of its From URI (a request of the conferencing to another
/// node, whose proxy requires the asserted identity to match From).
fn asserted(mut msg: Message) -> Message {
    let from = msg.from().ok().flatten().map(|f| f.uri.clone());
    if let Some(uri) = from {
        msg.push_header("P-Asserted-Identity", &format!("<{uri}>"));
    }
    msg
}

/// Sends every request to one node: the home node of a conference's organizer.
struct NodeLocator(ConnId);

impl Locator for NodeLocator {
    fn resolve(&self, _uri: &Uri, _epid: Option<&str>) -> Resolution {
        Resolution::Endpoints(vec![Target {
            conn: self.0,
            sa: PEER_SA,
            contact: String::new(),
            remote: true,
        }])
    }
}

impl Core {
    pub fn new(auth: AuthConfig, registrar: RegistrarConfig) -> Self {
        let proxy = Proxy::new(ProxyConfig {
            fqdn: auth.fqdn.clone(),
            port: 5061,
            max_targets: registrar.max_endpoints_per_user.max(1),
            ..ProxyConfig::default()
        });
        let domains = registrar.domains.clone();
        let presence = Presence::new(presence_config(&auth.fqdn, 5061, &domains));
        let conferencing = Conferencing::new(conf_config(&auth.fqdn, 5061, &domains));
        Self {
            conferencing,
            presence,
            proxy,
            domains,
            auth: Authenticator::new(auth),
            registrar: Registrar::new(registrar),
            sources: HashMap::new(),
            held: std::collections::BTreeMap::new(),
            av_waiting: HashMap::new(),
            next_ticket: 0,
            by_source: Lockout::new(SOURCE_POLICY, MAX_TRACKED),
            by_principal: Lockout::new(PRINCIPAL_POLICY, MAX_TRACKED),
            next_sweep: 0,
            provisioning: ProvisioningConfig::default(),
            port: 5061,
            home: None,
            peer_conns: std::collections::HashSet::new(),
            peer_hosts: Vec::new(),
            remote_watchers: HashMap::new(),
            hand_over_per_tick: 0,
            relay: None,
            qoe: None,
            e2ee: None,
        }
    }

    /// Provisioning values and the listener port (default: [`ProvisioningConfig::default`], 5061).
    pub fn with_provisioning(mut self, cfg: ProvisioningConfig, port: u16) -> Self {
        self.provisioning = cfg;
        self.port = port;
        self.proxy = Proxy::new(ProxyConfig {
            fqdn: self.auth.config().fqdn.clone(),
            port,
            max_targets: self.registrar.max_endpoints_per_user().max(1),
            ..ProxyConfig::default()
        });
        self.proxy.set_peers(
            self.peer_hosts.clone(),
            self.peer_conns.iter().copied().collect(),
        );
        self.presence = Presence::new(presence_config(
            &self.auth.config().fqdn,
            port,
            &self.domains,
        ));
        if let Some(h) = &self.home {
            self.presence.set_local(h.local());
        }
        let join = self.conferencing.join_url_base();
        let av = self.conferencing.take_av();
        self.conferencing =
            Conferencing::new(conf_config(&self.auth.config().fqdn, port, &self.domains));
        self.conferencing.set_join_url_base(join);
        if let Some((m, n)) = av {
            self.conferencing.enable_av(m, n);
        }
        self
    }

    /// Persistent chat ([MS-XCCOSIP]): announced by provisioning and served by the
    /// conferencing; chats older than `retention` seconds leave the history. Call after
    /// `with_provisioning`.
    pub fn with_persistent_chat(
        mut self,
        retention: Option<u64>,
        display_name: Option<String>,
    ) -> Self {
        let mut c = conf_config(&self.auth.config().fqdn, self.port, &self.domains);
        c.persistent_chat = true;
        c.chat_retention = retention;
        c.join_url_base = self.conferencing.join_url_base();
        if let Some(n) = display_name {
            c.chat_display_name = n;
        }
        let av = self.conferencing.take_av();
        self.conferencing = Conferencing::new(c);
        if let Some((m, n)) = av {
            self.conferencing.enable_av(m, n);
        }
        if let Some(h) = &self.home {
            self.conferencing.set_room_owner(h.local());
        }
        self.provisioning.persistent_chat = true;
        self
    }

    /// The A/V MCU ([MS-CONFAV], SRV-SR-26): conferences may ask for audio; `media` carries
    /// it, at most `max_legs` legs on this node.
    pub fn with_av(mut self, media: Box<dyn conf::AvMedia>, max_legs: usize) -> Self {
        self.conferencing.enable_av(media, max_legs);
        self
    }

    /// The media of A/V leg `leg` failed: its dialog ends.
    pub fn av_failed(&mut self, leg: u64, now: u64, rng: &mut dyn Random) -> Vec<Output> {
        let outs = self.conferencing.av_failed(leg, now, rng);
        self.conf_out(outs, ReplyTo::Nobody, now, rng)
    }

    /// A media node answered A/V leg `leg`: the waiting INVITE gets its response.
    pub fn av_answered(
        &mut self,
        leg: u64,
        answer: Result<String, u16>,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Output> {
        let to = self.waiter(leg);
        let outs = self.conferencing.av_answered(leg, answer, now, rng);
        self.conf_out(outs, to, now, rng)
    }

    /// This node's MCU has leg `leg`'s answer ready (its relayed candidates are in).
    pub fn av_complete(&mut self, leg: u64, now: u64, rng: &mut dyn Random) -> Vec<Output> {
        let to = self.waiter(leg);
        let outs = self.conferencing.av_complete(leg, now, rng);
        self.conf_out(outs, to, now, rng)
    }

    /// A/V answers that did not come in time: 503 to where each INVITE came from; answers
    /// nobody waits for any more (cancelled) are forgotten.
    fn av_late(&mut self, now: u64, rng: &mut dyn Random) -> Vec<Output> {
        let ended = self.conferencing.av_late(now, rng);
        self.av_ended(ended, now, rng)
    }

    /// What ending A/V legs at once brings: each reply where its INVITE came from, the rest
    /// (BYEs, one roster per conference) as it is; waiters of legs gone are forgotten.
    fn av_ended(
        &mut self,
        (replies, rest): (Vec<(u64, conf::Out)>, Vec<conf::Out>),
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Output> {
        let mut out = Vec::new();
        for (leg, o) in replies {
            let to = self.waiter(leg);
            out.extend(self.conf_out_now(vec![o], to, now, rng));
        }
        let conferencing = &self.conferencing;
        self.av_waiting.retain(|leg, _| conferencing.av_waits(*leg));
        out.extend(self.conf_out(rest, ReplyTo::Nobody, now, rng));
        out
    }

    /// Where the response to the INVITE of A/V leg `leg` goes (nowhere once it went).
    fn waiter(&mut self, leg: u64) -> ReplyTo {
        self.av_waiting.remove(&leg).unwrap_or(ReplyTo::Nobody)
    }

    /// The media node of A/V legs `legs` is lost: their dialogs end with 503 (the clients dial
    /// in again), dial-ins still waiting get 503 where their INVITEs came from; one partial
    /// roster per conference.
    pub fn av_lost(&mut self, legs: &[u64], now: u64, rng: &mut dyn Random) -> Vec<Output> {
        let ended = self.conferencing.av_lost(legs, now, rng);
        self.av_ended(ended, now, rng)
    }

    /// The SSRC of a leg's audio, learned by the MCU: into the roster (`src-id`).
    pub fn av_source(
        &mut self,
        leg: u64,
        ssrc: u32,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Output> {
        let outs = self.conferencing.av_source(leg, ssrc, now, rng);
        self.conf_out(outs, ReplyTo::Nobody, now, rng)
    }

    /// A/V legs on this node.
    pub fn av_legs(&self) -> usize {
        self.conferencing.av_legs()
    }

    /// Quality reports and ratings of the clients (SRV-SR-58): announced as `qosUri`, received
    /// here within each user's budget.
    pub fn with_quality_reports(mut self) -> Self {
        self.provisioning.qos = true;
        self.qoe = Some(commscraft_core_qoe::Budget::default());
        self
    }

    /// The Media Relay Authentication Service ([MS-AVEDGEA], SRV-SR-24): announced by
    /// provisioning (`mrasUri`) and answered here, on the user's node.
    pub fn with_relay(mut self, cfg: mras::Config) -> Self {
        self.relay = Some(cfg);
        self.provisioning.mras = true;
        self
    }

    /// End-to-end meetings (SRV-SR-53, SRV-SR-54): member credentials from `issuer`, the
    /// delivery of MLS messages at the focus.
    pub fn with_e2ee(mut self, issuer: commscraft_e2ee::service::Issuer) -> Self {
        self.e2ee = Some(Box::new(issuer));
        self.conferencing.enable_e2ee();
        self
    }

    /// The Join Manager of meeting links at `base` (`https://host:port`, SRV-SR-23): conferences
    /// carry their join-url.
    pub fn with_join_url(mut self, base: String) -> Self {
        self.conferencing.set_join_url_base(Some(base));
        self
    }

    /// NTLM as an insecure test mode (not in the BSI profile; SRV-SR-02).
    pub fn with_ntlm_test_mode(
        mut self,
        acceptor: Box<dyn commscraft_core_auth::NtlmAcceptor>,
    ) -> Self {
        self.auth = self.auth.with_ntlm_test_mode(acceptor);
        self
    }

    /// Offers TLS-DSK with the server-side handshake and the certificate service URL.
    pub fn with_tls_dsk(
        mut self,
        acceptor: Box<dyn commscraft_core_auth::TlsDskAcceptor>,
        sts_uri: String,
    ) -> Self {
        self.auth = self.auth.with_tls_dsk(acceptor, sts_uri);
        self
    }

    /// In a cluster: new registrations of users at home elsewhere get a redirect, and users
    /// registered here whose home moved are handed over, `per_tick` users per [`Core::tick`].
    pub fn with_home(mut self, home: Box<dyn Home + Send>, per_tick: usize) -> Self {
        self.hand_over_per_tick = per_tick;
        let (hosts, conns) = home.peers();
        self.proxy.set_peers(hosts.clone(), conns.clone());
        self.peer_hosts = hosts;
        self.peer_conns = conns.into_iter().collect();
        self.presence.set_local(home.local());
        // Rooms are placed like users: the owner of a room is the home of its URI.
        self.conferencing.set_room_owner(home.local());
        self.home = Some(home);
        self
    }

    /// Attempt limits per source and per principal (defaults [`SOURCE_POLICY`],
    /// [`PRINCIPAL_POLICY`]).
    pub fn with_lockout(mut self, source: LockoutPolicy, principal: LockoutPolicy) -> Self {
        self.by_source = Lockout::new(source, MAX_TRACKED);
        self.by_principal = Lockout::new(principal, MAX_TRACKED);
        self
    }

    /// The transport accepted connection `conn` from `ip`. A blocked source is closed at once.
    pub fn on_opened(&mut self, conn: ConnId, ip: IpAddr, now: u64) -> Vec<Output> {
        // A node (re)connected: it lost what we watch there, so we watch again.
        if self.peer_conns.contains(&conn) {
            let Some(home) = &self.home else {
                return Vec::new();
            };
            let mut out: Vec<Output> = self
                .presence
                .remote_watched()
                .filter(|p| home.home_conn(p) == Some(conn))
                .map(|p| Output::Cluster(conn, ClusterMsg::Watch(p.clone())))
                .collect();
            // … and who is joined to which room here.
            out.extend(
                self.conferencing
                    .room_users()
                    .into_iter()
                    .map(|(room, users)| {
                        Output::Cluster(conn, ClusterMsg::RoomUsers { room, users })
                    }),
            );
            return out;
        }
        let source = Source::from(ip);
        if self.by_source.blocked_until(&source, now).is_some() {
            return vec![Output::Close(conn)];
        }
        self.sources.insert(conn, source);
        Vec::new()
    }

    pub fn registrar(&self) -> &Registrar {
        &self.registrar
    }

    /// What presence holds and how often its budgets refused something (SRV-SR-40).
    pub fn presence_usage(&self) -> presence::Usage {
        self.presence.usage()
    }

    /// A connection authenticated by its transport (an access token at the WebSocket handshake,
    /// SRV-SR-31) for `principal` until `until`.
    pub fn bind_connection(&mut self, conn: ConnId, principal: String, until: u64) {
        self.auth.bind(conn, principal, until);
    }

    pub fn authenticator(&self) -> &Authenticator {
        &self.auth
    }

    /// A complete message from connection `conn`.
    pub fn on_message(
        &mut self,
        conn: ConnId,
        msg: &Message,
        now: u64,
        env: &mut Env<'_>,
    ) -> Vec<Output> {
        let mut out = self.on_message_inner(conn, msg, now, env);
        out.extend(self.flush_sync());
        out
    }

    /// SRV-SR-36: `conn` is the connection to the node where `uri` (a user or a room) is at
    /// home. Without a cluster there are no node connections.
    fn sent_by_home_of(&self, conn: ConnId, uri: &str) -> bool {
        self.home
            .as_ref()
            .and_then(|h| h.home_conn(uri))
            .is_some_and(|c| c == conn)
    }

    /// A presence message from another node (SRV-SR-21: only on a node connection).
    pub fn on_cluster(
        &mut self,
        conn: ConnId,
        msg: ClusterMsg,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Output> {
        if !self.peer_conns.contains(&conn) {
            return Vec::new();
        }
        let mut out = Vec::new();
        match msg {
            ClusterMsg::Watch(aor) => {
                // Only users at home here are watched here.
                let here = |a: &String| self.home.as_ref().is_none_or(|h| h.home_conn(a).is_none());
                let Some(aor) = commscraft_core_auth::normalise_aor(&aor).filter(here) else {
                    return out;
                };
                if self.remote_watchers.len() < MAX_REMOTE_WATCHED
                    || self.remote_watchers.contains_key(&aor)
                {
                    self.remote_watchers
                        .entry(aor.clone())
                        .or_default()
                        .insert(conn);
                    out.push(Output::Cluster(conn, self.state(&aor)));
                }
            }
            ClusterMsg::Unwatch(aor) => {
                if let Some(set) = self.remote_watchers.get_mut(&aor) {
                    set.remove(&conn);
                    if set.is_empty() {
                        self.remote_watchers.remove(&aor);
                    }
                }
            }
            ClusterMsg::AddSubscriber {
                publisher,
                subscriber,
            } => {
                if let (Some(p), Some(s)) = (
                    commscraft_core_auth::normalise_aor(&publisher),
                    commscraft_core_auth::normalise_aor(&subscriber),
                ) {
                    // SRV-SR-39: the watcher is a user at home on the sender.
                    if !self.sent_by_home_of(conn, &s) {
                        out.push(peer_refused(conn, "subscriber", &s));
                        return out;
                    }
                    self.presence.add_subscriber(&p, &s);
                }
            }
            ClusterMsg::State(st) => {
                // SRV-SR-39: a user's presence comes only from the user's home node.
                if !self.sent_by_home_of(conn, &st.aor) {
                    out.push(peer_refused(conn, "presence", &st.aor));
                    return out;
                }
                let snap = presence::sync::Snapshot {
                    containers: st.containers,
                    instances: st
                        .instances
                        .into_iter()
                        .map(|(container, category, instance, publish_time, data)| {
                            presence::sync::SnapInstance {
                                container,
                                category,
                                instance,
                                publish_time,
                                data,
                            }
                        })
                        .collect(),
                };
                let notifies = self.presence.apply_snapshot(&st.aor, snap, now);
                out.extend(self.deliver(notifies, now, rng));
            }
            ClusterMsg::ChatPost(c) => {
                // SRV-SR-36: only the author's home node vouches for the author.
                if !self.sent_by_home_of(conn, &c.author) {
                    out.push(Output::Audit(AuditEvent::Conference(
                        conf::Audit::ChatRefused {
                            aor: c.author,
                            room: c.room,
                            why: "chat from a node that is not the author's home",
                        },
                    )));
                    return out;
                }
                let origin = c.origin;
                let outs = self
                    .conferencing
                    .chat_from_node(chat_record(c), origin, now, rng);
                out.extend(self.conf_out(outs, ReplyTo::Nobody, now, rng));
            }
            ClusterMsg::Chat(c) => {
                // SRV-SR-36: an accepted chat comes only from the room's owner node.
                let owner = self
                    .conferencing
                    .room_uri_of(&c.room)
                    .is_some_and(|u| self.sent_by_home_of(conn, &u));
                if !owner {
                    out.push(Output::Audit(AuditEvent::Conference(
                        conf::Audit::ChatRefused {
                            aor: c.author,
                            room: c.room,
                            why: "chat from a node that does not own the room",
                        },
                    )));
                    return out;
                }
                let origin = c.origin;
                let outs = self
                    .conferencing
                    .chat_from_owner(chat_record(c), origin, now, rng);
                out.extend(self.conf_out(outs, ReplyTo::Nobody, now, rng));
            }
            ClusterMsg::RoomsChanged => out.push(Output::RoomsChanged),
            ClusterMsg::UsersChanged { revision } => out.push(Output::UsersChanged(revision)),
            ClusterMsg::RoomUsers { room, users } => {
                // SRV-SR-39: a node reports only its own users joined.
                let (users, foreign): (Vec<String>, Vec<String>) = users
                    .into_iter()
                    .partition(|u| self.sent_by_home_of(conn, u));
                if let Some(u) = foreign.first() {
                    out.push(peer_refused(conn, "room user", u));
                }
                let outs = self
                    .conferencing
                    .room_users_from_node(conn, &room, users, now, rng);
                out.extend(self.conf_out(outs, ReplyTo::Nobody, now, rng));
            }
            // Link-level messages are the adapter's.
            _ => {}
        }
        out.extend(self.flush_sync());
        out
    }

    fn state(&self, aor: &str) -> ClusterMsg {
        let snap = self.presence.snapshot(aor);
        ClusterMsg::State(PresenceState {
            aor: aor.to_string(),
            containers: snap.containers,
            instances: snap
                .instances
                .into_iter()
                .map(|i| (i.container, i.category, i.instance, i.publish_time, i.data))
                .collect(),
        })
    }

    /// What presence has to tell other nodes after an event.
    fn flush_sync(&mut self) -> Vec<Output> {
        let Some(home) = &self.home else {
            return Vec::new();
        };
        let o = self.presence.take_sync();
        let mut out = Vec::new();
        for p in o.watch {
            if let Some(c) = home.home_conn(&p) {
                out.push(Output::Cluster(c, ClusterMsg::Watch(p)));
            }
        }
        for p in o.unwatch {
            if let Some(c) = home.home_conn(&p) {
                out.push(Output::Cluster(c, ClusterMsg::Unwatch(p)));
            }
        }
        for (publisher, subscriber) in o.subscriber_adds {
            if let Some(c) = home.home_conn(&publisher) {
                out.push(Output::Cluster(
                    c,
                    ClusterMsg::AddSubscriber {
                        publisher,
                        subscriber,
                    },
                ));
            }
        }
        for p in o.changed {
            let conns: Vec<ConnId> = self
                .remote_watchers
                .get(&p)
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();
            if !conns.is_empty() {
                let st = self.state(&p);
                out.extend(conns.into_iter().map(|c| Output::Cluster(c, st.clone())));
            }
        }
        out
    }

    fn on_message_inner(
        &mut self,
        conn: ConnId,
        msg: &Message,
        now: u64,
        env: &mut Env<'_>,
    ) -> Vec<Output> {
        if self.peer_conns.contains(&conn) {
            return self.on_peer(conn, msg, now, env);
        }
        // Responses: to requests the proxy forwarded, signed by the answering endpoint.
        if msg.is_response() {
            return match self.auth.verify_response(msg, conn) {
                Ok(sa) if Conferencing::owns_response(msg) => {
                    // SRV-SR-46: an answer to the conferencing comes from the user the request
                    // went to, and matches that request; anything else changes nothing.
                    let from = self
                        .auth
                        .identity(sa)
                        .and_then(|(_, aor)| commscraft_core_auth::normalise_aor(aor));
                    let to = self
                        .conferencing
                        .response_recipient(msg)
                        .and_then(|r| commscraft_core_auth::normalise_aor(&r));
                    if from.is_none() || from != to {
                        return Vec::new();
                    }
                    let outs = self.conferencing.on_response(msg, now, &mut *env.rng);
                    self.conf_out(outs, ReplyTo::Nobody, now, &mut *env.rng)
                }
                // Answers to our own NOTIFYs: nothing waits for them.
                Ok(_) if unanswered(msg) => Vec::new(),
                Ok(_) => {
                    let sends = self.proxy.on_response(msg, conn, now);
                    self.signed(sends, now, &mut *env.rng)
                }
                Err(_) => {
                    commscraft_core_proxy::count_drop(msg, 6);
                    Vec::new()
                }
            };
        }
        let mut out = Vec::new();
        let source = self.sources.get(&conn).copied();
        // A blocked source gets no further attempt (GS++ BER.3.11); the answer names no account
        // (BER.3.8).
        if let Some(until) = source.and_then(|s| self.by_source.blocked_until(&s, now)) {
            if !msg.method().is_some_and(|m| m.eq_ignore_ascii_case("ACK")) {
                let mut m = response(msg, 503, "Service Unavailable", None);
                m.push_header("Retry-After", &until.saturating_sub(now).to_string());
                out.push(Output::Send(conn, m));
            }
            out.push(Output::Close(conn));
            return out;
        }
        let guarded = Guarded {
            inner: env.directory,
            blocked: &self.by_principal,
            now,
        };
        let outcome =
            self.auth
                .process(msg, conn, now, &mut *env.acceptor, &guarded, &mut *env.rng);
        let (sa, aor, principal, first) = match outcome {
            AuthOutcome::Discard => return out,
            AuthOutcome::Continue { reply } => {
                out.push(Output::Send(conn, reply));
                return out;
            }
            AuthOutcome::Rejected {
                reply,
                reason,
                principal,
            } => {
                if reason != Reason::NoCredentials {
                    out.push(Output::Audit(AuditEvent::Rejected {
                        conn,
                        reason,
                        principal: principal.clone(),
                    }));
                }
                // An ACK is never answered (RFC 3261 §17.2.1).
                if !msg.method().is_some_and(|m| m.eq_ignore_ascii_case("ACK")) {
                    out.push(Output::Send(conn, reply));
                }
                if counts(reason) {
                    self.count_failure(conn, source, principal, now, &mut out);
                }
                return out;
            }
            AuthOutcome::Authenticated {
                sa,
                aor,
                principal,
                replaced,
                moved,
                first,
            } => {
                self.by_principal.success(&principal);
                // Make-before-break (SRV-SR-31): the endpoint's bindings move to this
                // connection, its presence and dialogs go on; the old connection closes.
                for old in moved {
                    self.registrar.move_connection(old, conn, sa);
                    out.push(Output::Close(old));
                }
                for old in replaced {
                    let gone = self.registrar.drop_connection(old);
                    for b in &gone {
                        out.push(Output::Audit(audit_for(conn, Change::Removed(b.clone()))));
                    }
                    out.extend(self.gone(gone, now, &mut *env.rng));
                    out.push(Output::Close(old));
                }
                (sa, aor, principal, first)
            }
        };
        if first {
            out.push(Output::Audit(AuditEvent::SignedIn {
                conn,
                aor: aor.clone(),
                principal,
            }));
        }
        let method = msg.method().unwrap_or("").to_ascii_uppercase();
        let mut signed_out = false;
        // A new registration of a user at home on another node: a signed 301 with that node in
        // the Contact (RFC 3261 §21.3.2: retry at the new address; inference that the client
        // starts its sign-in there, as it does for a home pool). An endpoint already
        // registered here stays (moving it is a deregistration, not a redirect).
        let redirect = if method == "REGISTER" && !self.registrar.lookup(&aor).any(|b| b.sa == sa) {
            self.home.as_ref().and_then(|h| h.elsewhere(&aor))
        } else {
            None
        };
        if let Some(to) = redirect {
            let mut m = response(msg, 301, "Moved Permanently", None);
            m.push_header("Contact", &format!("<{to}>"));
            m.push_header("Server", "RTC/4.0");
            if self.sign(sa, &mut m, now, env).is_ok() {
                out.push(Output::Send(conn, m));
            }
            out.push(Output::Audit(AuditEvent::Redirected { conn, aor, to }));
            // The client drops the SA with the redirect; so does the server.
            self.auth.remove(sa);
            return out;
        }
        // Conference URIs of our domains: focus factory, focus and IM MCU (SRV-SR-09).
        let request_uri = match &msg.start {
            commscraft_sip_msg::StartLine::Request { uri, .. } => uri.clone(),
            commscraft_sip_msg::StartLine::Response { .. } => String::new(),
        };
        if let Some(t) = self.conferencing.target(&request_uri) {
            // A conference lives on its organizer's home node; requests to it go there through
            // the proxy (inference, docs/architecture/conferencing.md).
            if let Some(node) = self.home.as_ref().and_then(|h| h.home_conn(&t.organizer)) {
                let sender = Sender { conn, sa, aor };
                let (sends, _) =
                    self.proxy
                        .on_request(msg, &sender, now, &NodeLocator(node), &mut *env.rng);
                out.extend(self.signed(sends, now, &mut *env.rng));
                return out;
            }
            let (epid, instance) = self.endpoint(msg, &aor, sa);
            let gruu = instance
                .as_ref()
                .map(|i| format!("{aor};opaque=user:epid:{i};gruu"));
            let who = conf::Requester {
                aor: &aor,
                epid: &epid,
                gruu: gruu.as_deref(),
            };
            let outs = self
                .conferencing
                .on_request(&t, msg, &who, now, &mut *env.rng);
            let to = ReplyTo::Endpoint {
                conn,
                sa,
                aor: aor.clone(),
            };
            out.extend(self.conf_out(outs, to, now, &mut *env.rng));
            return out;
        }
        // The Media Relay Authentication Service of our domains (SRV-SR-24): every method to
        // it is answered here ([MS-AVEDGEA] 20250520 §3.1.5.1, p. 21).
        if let Some(cfg) = &self.relay {
            let ours = Uri::parse(&request_uri)
                .filter(|u| mras::is_service_uri(&u.params))
                .is_some_and(|u| self.domains.iter().any(|d| d.eq_ignore_ascii_case(&u.host)));
            if ours {
                let a = mras::answer(cfg, msg, &aor, now);
                let mut m = response(msg, a.code, a.reason, None);
                m.push_header("Server", "RTC/4.0");
                if a.accept {
                    m.push_header("Accept", mras::CONTENT_TYPE);
                }
                if let Some(b) = a.body {
                    m.push_header("Content-Type", mras::CONTENT_TYPE);
                    m.body = b.into_bytes();
                }
                if let Some((count, minutes)) = a.issued {
                    out.push(Output::Audit(AuditEvent::RelayIssued {
                        conn,
                        aor: aor.clone(),
                        count,
                        minutes,
                    }));
                }
                if let Some(why) = a.refused {
                    out.push(Output::Audit(AuditEvent::RelayRefused {
                        conn,
                        aor: aor.clone(),
                        why,
                    }));
                }
                if self.sign(sa, &mut m, now, env).is_ok() {
                    out.push(Output::Send(conn, m));
                }
                return out;
            }
        }
        // SRV-SR-58: the QoE service of our domains ([MS-QoE] 20250520 §3.2, p. 79): a SERVICE
        // gets 202 or the specification's error code, another method 405; over the user's
        // budget 202 without counting or auditing.
        if self.qoe.is_some() {
            let ours = Uri::parse(&request_uri)
                .filter(|u| commscraft_core_qoe::is_service_uri(&u.params))
                .is_some_and(|u| self.domains.iter().any(|d| d.eq_ignore_ascii_case(&u.host)));
            if ours {
                // Only a SERVICE takes from the budget.
                let within =
                    method != "SERVICE" || self.qoe.as_mut().is_some_and(|b| b.take(&aor, now));
                let mut m = if method != "SERVICE" {
                    let mut m = response(msg, 405, "Method Not Allowed", None);
                    m.push_header("Allow", "SERVICE");
                    m
                } else if !within {
                    out.push(Output::QualityOverBudget);
                    response(msg, 202, "Accepted", None)
                } else {
                    let types: Vec<&str> = msg.header_values("Content-Type").take(2).collect();
                    match commscraft_core_qoe::receive(&types, &msg.body, &aor) {
                        Ok(r) => {
                            out.push(Output::Quality(r));
                            response(msg, 202, "Accepted", None)
                        }
                        Err(code) => {
                            out.push(Output::Audit(AuditEvent::QualityRefused {
                                conn,
                                aor: aor.clone(),
                                code,
                            }));
                            response(msg, code, commscraft_core_qoe::reason(code), None)
                        }
                    }
                };
                m.push_header("Server", "RTC/4.0");
                if self.sign(sa, &mut m, now, env).is_ok() {
                    out.push(Output::Send(conn, m));
                }
                return out;
            }
        }
        let mut reply = match method.as_str() {
            "REGISTER" => {
                let o = self.registrar.register(msg, &aor, sa, conn, now);
                let mut gone = Vec::new();
                for c in o.changes {
                    signed_out |= matches!(&c, Change::Removed(b) if b.sa == sa);
                    if let Change::Evicted(b) = &c {
                        // [MS-SIPREGE] 20250819 §2.2.1.13 (p. 18): the dropped endpoint learns
                        // why ("unregistered", ErrorId 4140).
                        out.extend(self.deregister(b, Deregistration::Unregistered, now, env.rng));
                    }
                    if let Change::Removed(b) | Change::Evicted(b) = &c {
                        gone.push(b.clone());
                    }
                    out.push(Output::Audit(audit_for(conn, c)));
                }
                out.extend(self.gone(gone, now, &mut *env.rng));
                o.reply
            }
            "SUBSCRIBE" if provisioning::is_provisioning(msg) => {
                return self.provision(msg, conn, sa, &aor, now, env, out);
            }
            "SUBSCRIBE" if presence::is_subscribe(msg) => {
                let ep = self.endpoint(msg, &aor, sa);
                let ep = Endpoint {
                    aor: &aor,
                    epid: &ep.0,
                    instance: ep.1.as_deref(),
                };
                let (reply, notifies, _) = self.presence.subscribe(msg, &ep, now, &mut *env.rng);
                let mut reply = reply;
                if self.sign(sa, &mut reply, now, env).is_ok() {
                    out.push(Output::Send(conn, reply));
                }
                out.extend(self.deliver(notifies, now, &mut *env.rng));
                return out;
            }
            // SRV-SR-53: the credential names the authenticated address, never one of the
            // request's; the proof of possession must hold for it.
            "SERVICE" if self.e2ee.is_some() && is_credential_request(msg, &request_uri, &aor) => {
                let issued = self
                    .e2ee
                    .as_ref()
                    .and_then(|i| i.issue(&aor, &msg.body, now).ok());
                out.push(Output::Audit(AuditEvent::E2eeCredential {
                    conn,
                    aor: aor.clone(),
                    issued: issued.is_some(),
                }));
                let mut m = match issued {
                    Some(r) => {
                        let mut m = response(msg, 200, "OK", None);
                        m.push_header(
                            "Content-Type",
                            commscraft_e2ee::wire::CREDENTIAL_RESPONSE_TYPE,
                        );
                        m.body = r.encode();
                        m
                    }
                    None => response(msg, 403, "Forbidden", None),
                };
                m.push_header("Server", "RTC/4.0");
                if self.sign(sa, &mut m, now, env).is_ok() {
                    out.push(Output::Send(conn, m));
                }
                return out;
            }
            "SERVICE" if presence::is_service(msg) => {
                let ep = self.endpoint(msg, &aor, sa);
                let ep = Endpoint {
                    aor: &aor,
                    epid: &ep.0,
                    instance: ep.1.as_deref(),
                };
                let (reply, notifies, _) = self.presence.service(msg, &ep, now, &mut *env.rng);
                let mut reply = reply;
                if self.sign(sa, &mut reply, now, env).is_ok() {
                    out.push(Output::Send(conn, reply));
                }
                out.extend(self.deliver(notifies, now, &mut *env.rng));
                return out;
            }
            // Other event packages (RFC 3265 §3.1.6.1: 489 with Allow-Events).
            "SUBSCRIBE" => {
                let mut m = response(msg, 489, "Bad Event", None);
                m.push_header(
                    "Allow-Events",
                    &format!(
                        "{}, {}, {}, {}",
                        provisioning::EVENT,
                        presence::EVENT_SELF,
                        presence::EVENT_PRESENCE,
                        presence::EVENT_CONTACTS
                    ),
                );
                m.push_header("Server", "RTC/4.0");
                m
            }
            // Other services of the server itself.
            "SERVICE" | "PUBLISH" => {
                let mut m = response(msg, 501, "Not Implemented", None);
                m.push_header("Server", "RTC/4.0");
                m
            }
            // Everything else goes to other endpoints (IM sessions, RFC 3261 §16).
            _ => {
                let sender = Sender { conn, sa, aor };
                let locator = CoreLocator {
                    registrar: &self.registrar,
                    auth: &self.auth,
                    directory: env.directory,
                    domains: &self.domains,
                    home: self.home.as_deref().map(|h| h as &dyn Home),
                };
                let (sends, _) = self
                    .proxy
                    .on_request(msg, &sender, now, &locator, &mut *env.rng);
                out.extend(self.signed(sends, now, &mut *env.rng));
                return out;
            }
        };
        if self.sign(sa, &mut reply, now, env).is_ok() {
            out.push(Output::Send(conn, reply));
        }
        // A sign-out ends the SA as well (inference: the client starts a new handshake).
        if signed_out {
            self.auth.remove(sa);
        }
        out
    }

    /// A message from another node over the cluster link: a request the node forwarded for one
    /// of its authenticated users (P-Asserted-Identity, RFC 3325 §9.1: the nodes form one trust
    /// domain), or a response to a request we forwarded there. Only proxied traffic crosses;
    /// registrations and the server's own services never do.
    fn on_peer(&mut self, conn: ConnId, msg: &Message, now: u64, env: &mut Env<'_>) -> Vec<Output> {
        if msg.is_response() {
            if Conferencing::owns_response(msg) {
                // SRV-SR-39: an answer to the conferencing comes from the home node of the
                // user the request went to.
                match self.conferencing.response_recipient(msg) {
                    Some(r) if self.sent_by_home_of(conn, &r) => {}
                    Some(r) => return vec![peer_refused(conn, "response", &r)],
                    None => return Vec::new(),
                }
                let outs = self.conferencing.on_response(msg, now, &mut *env.rng);
                return self.conf_out(outs, ReplyTo::Nobody, now, &mut *env.rng);
            }
            if unanswered(msg) {
                return Vec::new();
            }
            let sends = self.proxy.on_response(msg, conn, now);
            return self.signed(sends, now, &mut *env.rng);
        }
        let asserted = msg
            .single("P-Asserted-Identity")
            .ok()
            .flatten()
            .and_then(|v| Uri::parse(v.trim()))
            .map(|u| u.aor)
            .filter(|a| !a.is_empty());
        let Some(aor) = asserted else {
            return Vec::new();
        };
        // A request to a conference at home here, for a user of another node: that node's
        // proxy checked the sender (From = authenticated user) and asserts it. This includes
        // the roster SUBSCRIBE and the focus factory SERVICE; other services never cross.
        let request_uri = match &msg.start {
            commscraft_sip_msg::StartLine::Request { uri, .. } => uri.as_str(),
            commscraft_sip_msg::StartLine::Response { .. } => "",
        };
        if let Some(t) = self.conferencing.target(request_uri) {
            let from = msg.from().ok().flatten();
            let from_aor = from
                .as_ref()
                .and_then(|f| Uri::parse(&f.uri))
                .map(|u| u.aor);
            // SRV-SR-36: the asserting node must be the user's home node, and From names
            // the asserted user.
            if from_aor.as_deref() != Some(aor.as_str()) || !self.sent_by_home_of(conn, &aor) {
                return Vec::new();
            }
            let epid = from
                .as_ref()
                .and_then(|f| f.param("epid"))
                .unwrap_or_default()
                .to_string();
            // The endpoint's GRUU from the authenticated user and the Contact's instance (the
            // registrar's form, SRV-SR-36); the Contact URI itself only routes.
            let gruu = msg
                .name_addrs("Contact")
                .ok()
                .and_then(|c| c.into_iter().next())
                .and_then(|c| {
                    c.param("+sip.instance")
                        .and_then(commscraft_core_registrar::instance_key)
                })
                .map(|i| format!("{aor};opaque=user:epid:{i};gruu"));
            let who = conf::Requester {
                aor: &aor,
                epid: &epid,
                gruu: gruu.as_deref(),
            };
            let outs = self
                .conferencing
                .on_request(&t, msg, &who, now, &mut *env.rng);
            // The answer goes back unsigned over the link (mutual TLS, SRV-SR-21).
            let to = ReplyTo::Node {
                conn,
                aor: aor.clone(),
            };
            return self.conf_out(outs, to, now, &mut *env.rng);
        }
        let method = msg.method().unwrap_or("").to_ascii_uppercase();
        if matches!(
            method.as_str(),
            "REGISTER" | "SUBSCRIBE" | "SERVICE" | "PUBLISH"
        ) {
            return Vec::new();
        }
        // SRV-SR-39: a node asserts only its own users (never one at home here or elsewhere).
        // A request gets its 403 (no transaction left waiting on the other node).
        if !self.sent_by_home_of(conn, &aor) {
            let mut out = vec![peer_refused(conn, "asserted identity", &aor)];
            if method != "ACK" {
                let no = commscraft_core_auth::response(msg, 403, "Forbidden", Some("refused"));
                out.push(Output::Send(conn, no));
            }
            return out;
        }
        let sender = Sender {
            conn,
            sa: PEER_SA,
            aor,
        };
        let locator = CoreLocator {
            registrar: &self.registrar,
            auth: &self.auth,
            directory: env.directory,
            domains: &self.domains,
            home: None,
        };
        let (sends, _) = self
            .proxy
            .on_request(msg, &sender, now, &locator, &mut *env.rng);
        self.signed(sends, now, &mut *env.rng)
    }

    fn count_failure(
        &mut self,
        conn: ConnId,
        source: Option<Source>,
        principal: Option<String>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        if let Some(s) = source {
            if let Some(until) = self.by_source.failure(&s, now) {
                out.push(Output::Audit(AuditEvent::Blocked {
                    conn: Some(conn),
                    subject: s.to_string(),
                    until,
                }));
                out.push(Output::SourceBlocked { source: s, until });
                out.push(Output::Close(conn));
            }
        }
        if let Some(p) = principal {
            if let Some(until) = self.by_principal.failure(&p, now) {
                out.push(Output::Audit(AuditEvent::Blocked {
                    conn: Some(conn),
                    subject: p,
                    until,
                }));
            }
        }
    }

    /// The provisioning SUBSCRIBE ([MS-SIPREGE] §3.3.2.4.1): a signed 200 with the document, or
    /// a signed 200 and a signed NOTIFY.
    #[allow(clippy::too_many_arguments)]
    fn provision(
        &mut self,
        msg: &Message,
        conn: ConnId,
        sa: SaId,
        aor: &str,
        now: u64,
        env: &mut Env<'_>,
        mut out: Vec<Output>,
    ) -> Vec<Output> {
        let fqdn = self.auth.config().fqdn.clone();
        let contact = format!("<sip:{fqdn}:{};transport=tls>", self.port);
        let to_tag = format!("{:08X}{:08X}", env.rng.next_u32(), env.rng.next_u32());
        let via = format!(
            "SIP/2.0/TLS {fqdn}:{};branch={}{:08x}{:08x}",
            self.port,
            commscraft_core_auth::branch::CORE,
            env.rng.next_u32(),
            env.rng.next_u32()
        );
        let local = Local {
            contact: &contact,
            via: &via,
            to_tag: &to_tag,
        };
        let (reply, notify) = match provisioning::handle(&self.provisioning, msg, aor, &local) {
            ProvOutcome::Piggyback(m) | ProvOutcome::Rejected(m) => (m, None),
            ProvOutcome::Notify { reply, notify } => (reply, Some(notify)),
        };
        let mut reply = reply;
        if self.sign(sa, &mut reply, now, env).is_ok() {
            out.push(Output::Send(conn, reply));
            if let Some(mut n) = notify {
                if self.sign(sa, &mut n, now, env).is_ok() {
                    out.push(Output::Send(conn, n));
                }
            }
        }
        out
    }

    /// The requesting endpoint: its epid and, if registered with this SA, its instance.
    fn endpoint(&self, msg: &Message, aor: &str, sa: SaId) -> (String, Option<String>) {
        if let Some(b) = self.registrar.lookup(aor).find(|b| b.sa == sa) {
            return (b.epid.clone(), Some(b.instance.clone()));
        }
        let epid = msg
            .from()
            .ok()
            .flatten()
            .and_then(|f| f.param("epid").map(str::to_string))
            .unwrap_or_default();
        (epid, None)
    }

    /// Signs presence NOTIFYs with the SA of the subscribing endpoint and sends them on its
    /// connection; an endpoint that is gone gets nothing.
    fn deliver(&mut self, notifies: Vec<Notify>, now: u64, rng: &mut dyn Random) -> Vec<Output> {
        let mut out = Vec::new();
        for mut n in notifies {
            let target = self
                .registrar
                .lookup(&n.aor)
                .find(|b| b.epid.eq_ignore_ascii_case(&n.epid))
                .map(|b| (b.conn, b.sa));
            if let Some((conn, sa)) = target {
                if self.auth.may_send_request(sa)
                    && self.auth.sign(sa, &mut n.msg, now, rng).is_ok()
                {
                    out.push(Output::Send(conn, n.msg));
                }
            }
        }
        out
    }

    /// The signed deregister NOTIFY for binding `b` ([MS-SIPREGE] 20250819 §3.2.2.4,
    /// p. 81: SHOULD when the registrar removes a binding prematurely); none if its SA cannot
    /// sign any more.
    fn deregister(
        &mut self,
        b: &Binding,
        why: Deregistration,
        now: u64,
        rng: &mut dyn Random,
    ) -> Option<Output> {
        if !self.auth.may_send_request(b.sa) {
            return None;
        }
        let tag = format!("{:08x}{:08x}", rng.next_u32(), rng.next_u32());
        let branch = format!("{:08x}{:08x}", rng.next_u32(), rng.next_u32());
        let fqdn = self.auth.config().fqdn.clone();
        let mut m = deregister_notify(b, why, &fqdn, self.port, &tag, &branch);
        self.auth.sign(b.sa, &mut m, now, rng).ok()?;
        Some(Output::Send(b.conn, m))
    }

    /// Moves users registered here whose home is now another node (a node came back, or this
    /// one drains): at most `max` users per call, so that their clients do not all sign in at
    /// once. Each endpoint gets a deregister NOTIFY "deactivated" ([MS-SIPREGE] 20250819
    /// §2.2.1.13, p. 18: the user is being moved to another server; ErrorId 4142), its binding
    /// ends here, and its next REGISTER is redirected to the home node. Returns the outputs and
    /// how many users were moved.
    pub fn hand_over(
        &mut self,
        max: usize,
        now: u64,
        rng: &mut dyn Random,
    ) -> (Vec<Output>, usize) {
        let mut out = Vec::new();
        let Some(home) = &self.home else {
            return (out, 0);
        };
        let movers: Vec<String> = self
            .registrar
            .aors()
            .into_iter()
            .filter(|a| home.elsewhere(a).is_some())
            .take(max)
            .collect();
        let mut gone = Vec::new();
        for aor in &movers {
            for b in self.registrar.drop_aor(aor) {
                out.extend(self.deregister(&b, Deregistration::Deactivated, now, rng));
                out.push(Output::Audit(AuditEvent::Unregistered {
                    aor: b.aor.clone(),
                    instance: b.instance.clone(),
                    why: "moved to its home node",
                }));
                gone.push(b);
            }
        }
        out.extend(self.gone(gone, now, rng));
        out.extend(self.flush_sync());
        (out, movers.len())
    }

    /// Endpoints whose registration ended: their presence data and subscriptions go away
    /// ([MS-PRES] 20250520 §3.2.5.5, pp. 93–94).
    fn gone(&mut self, bindings: Vec<Binding>, now: u64, rng: &mut dyn Random) -> Vec<Output> {
        let mut notifies = Vec::new();
        let mut confs = Vec::new();
        for b in bindings {
            confs.extend(self.conferencing.endpoint_gone(&b.aor, &b.epid, now, rng));
            let last = self.registrar.lookup(&b.aor).next().is_none();
            notifies.extend(
                self.presence
                    .endpoint_gone(&b.aor, &b.epid, &b.instance, last, now),
            );
        }
        let mut out = self.conf_out(confs, ReplyTo::Nobody, now, rng);
        out.extend(self.deliver(notifies, now, rng));
        out
    }

    /// Carries out what the conferencing answered: the reply signed for the requester on its
    /// connection, requests to endpoints signed with their SA, audit events.
    /// SRV-SR-38: the store's answer for `ticket`. Confirmed: the held answer goes out.
    /// Not stored: the state before the change comes back, the user gets a failure (500) and
    /// only the ends of dialogs that already ended are delivered.
    pub fn persisted(
        &mut self,
        ticket: u64,
        stored: bool,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Output> {
        let Some(h) = self.held.remove(&ticket) else {
            return Vec::new();
        };
        self.release(h, stored, now, rng)
    }

    fn release(&mut self, h: Held, stored: bool, now: u64, rng: &mut dyn Random) -> Vec<Output> {
        let mut outs = Vec::new();
        if stored {
            outs.extend(h.reply.map(conf::Out::Reply));
            outs.extend(h.sends);
        } else {
            outs.extend(self.conferencing.revert(&h.change));
            outs.extend(h.reply.map(|m| conf::Out::Reply(not_stored(&m))));
            outs.extend(h.sends.into_iter().filter(
                |o| matches!(o, conf::Out::Send { msg, .. } if msg.method() == Some("BYE")),
            ));
        }
        let mut out = self.conf_out(outs, h.to, now, rng);
        out.extend(self.flush_sync());
        out
    }

    /// Changes the store did not confirm in time count as not stored.
    fn expire_held(&mut self, now: u64, rng: &mut dyn Random) -> Vec<Output> {
        let late: Vec<u64> = self
            .held
            .iter()
            .filter(|(_, h)| h.since.saturating_add(PERSIST_TIMEOUT) <= now)
            .map(|(t, _)| *t)
            .collect();
        let mut out = Vec::new();
        for t in late {
            if let Some(h) = self.held.remove(&t) {
                out.extend(self.release(h, false, now, rng));
            }
        }
        out
    }

    fn conf_out(
        &mut self,
        outs: Vec<conf::Out>,
        to: ReplyTo,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Output> {
        // SRV-SR-38: a change that needs the store's confirmation holds back the answer and
        // what goes to the requesting user; everything else goes now.
        let guarded = outs
            .iter()
            .position(|o| matches!(o, conf::Out::Persist(p) if p.needs_confirmation()));
        let mut outs = outs;
        if let Some(i) = guarded {
            let change = match outs.remove(i) {
                conf::Out::Persist(p) => p,
                o => {
                    outs.insert(i, o);
                    return self.conf_out_now(outs, to, now, rng);
                }
            };
            let mut held = Held {
                change: change.clone(),
                to: to.clone(),
                reply: None,
                sends: Vec::new(),
                since: now,
            };
            let requester = to.aor().map(str::to_string);
            let mut rest = Vec::new();
            for o in outs {
                match o {
                    conf::Out::Reply(m) => held.reply = Some(m),
                    conf::Out::Send { ref aor, .. }
                        if requester.as_deref() == Some(aor.as_str()) =>
                    {
                        held.sends.push(o)
                    }
                    o => rest.push(o),
                }
            }
            let mut out = self.conf_out_now(rest, to, now, rng);
            if self.held.len() >= MAX_HELD {
                // Too many changes waiting: refused at once (fail closed).
                out.extend(self.release(held, false, now, rng));
                return out;
            }
            self.next_ticket = self.next_ticket.wrapping_add(1).max(1);
            let ticket = self.next_ticket;
            self.held.insert(ticket, held);
            out.push(Output::Persist(change, Some(ticket)));
            return out;
        }
        self.conf_out_now(outs, to, now, rng)
    }

    fn conf_out_now(
        &mut self,
        outs: Vec<conf::Out>,
        to: ReplyTo,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Output> {
        let mut out = Vec::new();
        let mut sends = Vec::new();
        for o in outs {
            match o {
                conf::Out::Reply(mut m) => match &to {
                    ReplyTo::Endpoint { conn, sa, .. } => {
                        if self.auth.sign(*sa, &mut m, now, rng).is_ok() {
                            out.push(Output::Send(*conn, m));
                        }
                    }
                    ReplyTo::Node { conn, .. } => out.push(Output::Send(*conn, m)),
                    ReplyTo::Nobody => {}
                },
                conf::Out::Send { aor, epid, msg } => {
                    let local = self
                        .registrar
                        .lookup(&aor)
                        .any(|b| b.epid.eq_ignore_ascii_case(&epid));
                    let node = self.home.as_ref().and_then(|h| h.home_conn(&aor));
                    match node.filter(|_| !local) {
                        // A participant at home on another node: its proxy delivers there
                        // (the conference asserts itself, RFC 3325 §9.1).
                        Some(node) => out.push(Output::Send(node, asserted(msg))),
                        None => sends.push(Notify { aor, epid, msg }),
                    }
                }
                conf::Out::Audit(a) => out.push(Output::Audit(AuditEvent::Conference(a))),
                conf::Out::Persist(p) => out.push(Output::Persist(p, None)),
                conf::Out::ChatToOwner(uri, c, origin) => {
                    // Not connected to the owner (it just went down): the chat is lost like
                    // an unanswered INFO; the client shows it as not delivered.
                    if let Some(node) = self.home.as_ref().and_then(|h| h.home_conn(&uri)) {
                        let msg = ClusterMsg::ChatPost(room_chat(*c, origin));
                        out.push(Output::Cluster(node, msg));
                    }
                }
                conf::Out::AvPending(leg) => {
                    self.av_waiting.insert(leg, to.clone());
                }
                conf::Out::RoomUsersToNodes(room, users) => {
                    let msg = ClusterMsg::RoomUsers { room, users };
                    let mut nodes: Vec<ConnId> = self.peer_conns.iter().copied().collect();
                    nodes.sort_unstable();
                    out.extend(nodes.into_iter().map(|n| Output::Cluster(n, msg.clone())));
                }
                conf::Out::ChatToNodes(c, origin) => {
                    let msg = ClusterMsg::Chat(room_chat(*c, origin));
                    let mut nodes: Vec<ConnId> = self.peer_conns.iter().copied().collect();
                    nodes.sort_unstable();
                    out.extend(nodes.into_iter().map(|n| Output::Cluster(n, msg.clone())));
                }
            }
        }
        out.extend(self.deliver(sends, now, rng));
        out
    }

    /// Tells the other nodes that an administrator changed the persistent chat rooms (after
    /// they were loaded here from the store).
    pub fn announce_rooms(&self) -> Vec<Output> {
        let mut nodes: Vec<ConnId> = self.peer_conns.iter().copied().collect();
        nodes.sort_unstable();
        nodes
            .into_iter()
            .map(|n| Output::Cluster(n, ClusterMsg::RoomsChanged))
            .collect()
    }

    /// Tells the other nodes that the store's directory is at `revision` (SRV-SR-34; after an
    /// administrator changed it here).
    pub fn announce_users(&self, revision: u64) -> Vec<Output> {
        let mut nodes: Vec<ConnId> = self.peer_conns.iter().copied().collect();
        nodes.sort_unstable();
        nodes
            .into_iter()
            .map(|n| Output::Cluster(n, ClusterMsg::UsersChanged { revision }))
            .collect()
    }

    /// SRV-SR-34: the directory changed; every session it no longer allows ends now. Its SAs
    /// are gone at once (no further request on them is accepted), its registrations,
    /// subscriptions, dialogs and conference legs end as if the connection had closed, and the
    /// connection is closed. Sign-ins blocked by the lockout count as allowed here (they end
    /// with their SA).
    pub fn revoke(
        &mut self,
        directory: &dyn Directory,
        now: u64,
        rng: &mut dyn Random,
    ) -> Vec<Output> {
        let mut out = Vec::new();
        for (conn, aor) in self.auth.revoke(directory) {
            if self.peer_conns.contains(&conn) {
                continue;
            }
            out.push(Output::Audit(AuditEvent::SessionRevoked {
                conn,
                aor: aor.clone(),
            }));
            out.extend(self.on_closed_inner(conn, now, rng));
            out.push(Output::Close(conn));
        }
        out.extend(self.flush_sync());
        out
    }

    /// Takes over the stored meetings of the organizers at home on this node (at start and
    /// after partitions moved; without a cluster every organizer is at home here).
    pub fn load_meetings(&mut self, records: Vec<conf::MeetingRecord>) {
        match &self.home {
            Some(h) => {
                let local = h.local();
                self.conferencing.load_meetings(records, &|a| local(a));
            }
            None => self.conferencing.load_meetings(records, &|_| true),
        }
    }

    /// The persistent chat rooms (at start and after every change by the administrator).
    pub fn load_rooms(&mut self, rooms: Vec<conf::RoomRecord>) {
        self.conferencing.load_rooms(rooms);
    }

    /// Stored chats for the history of the rooms.
    pub fn load_chats(&mut self, chats: Vec<conf::ChatRecord>) {
        self.conferencing.load_chats(chats);
    }

    /// Persistent chat rooms and the endpoints joined to them (for metrics).
    pub fn rooms(&self) -> (usize, usize) {
        self.conferencing.rooms()
    }

    /// Conferences on this node and their participants (for metrics).
    pub fn conferences(&self) -> (usize, usize) {
        (self.conferencing.len(), self.conferencing.participants())
    }

    /// Signs every proxy message with the receiving endpoint's SA; unsignable ones are dropped
    /// (the client discards unsigned messages, AE-32).
    fn signed(&mut self, sends: Vec<ProxySend>, now: u64, rng: &mut dyn Random) -> Vec<Output> {
        let mut out = Vec::new();
        for mut s in sends {
            // Other nodes get messages unsigned (mutual TLS protects that link).
            if self.peer_conns.contains(&s.conn)
                || self.auth.sign(s.sa, &mut s.msg, now, rng).is_ok()
            {
                out.push(Output::Send(s.conn, s.msg));
            }
        }
        out
    }

    fn sign(
        &mut self,
        sa: SaId,
        msg: &mut Message,
        now: u64,
        env: &mut Env<'_>,
    ) -> Result<(), SignError> {
        self.auth.sign(sa, msg, now, &mut *env.rng)
    }

    /// The transport closed connection `conn`: its SAs and bindings go away
    /// ([MS-SIPREGE] §3.1.2.6: the binding SHOULD be removed when keep-alive fails).
    pub fn on_closed(&mut self, conn: ConnId, now: u64, rng: &mut dyn Random) -> Vec<Output> {
        let mut out = Vec::new();
        if self.peer_conns.contains(&conn) {
            self.remote_watchers.retain(|_, s| {
                s.remove(&conn);
                !s.is_empty()
            });
            // Its users leave the rooms they were joined to there.
            let outs = self.conferencing.node_gone(conn, now, rng);
            out.extend(self.conf_out(outs, ReplyTo::Nobody, now, rng));
        }
        out.extend(self.on_closed_inner(conn, now, rng));
        out.extend(self.flush_sync());
        out
    }

    fn on_closed_inner(&mut self, conn: ConnId, now: u64, rng: &mut dyn Random) -> Vec<Output> {
        self.sources.remove(&conn);
        self.auth.drop_connection(conn);
        let sends = self.proxy.on_closed(conn, now);
        let mut out = self.signed(sends, now, rng);
        let gone = self.registrar.drop_connection(conn);
        out.extend(gone.iter().map(|b| {
            Output::Audit(AuditEvent::Unregistered {
                aor: b.aor.clone(),
                instance: b.instance.clone(),
                why: "connection closed",
            })
        }));
        out.extend(self.gone(gone, now, rng));
        out
    }

    /// Timers: binding and SA expiry, presence instances and subscriptions.
    pub fn tick(&mut self, now: u64, rng: &mut dyn Random) -> Vec<Output> {
        let mut out = self.tick_inner(now, rng);
        out.extend(self.expire_held(now, rng));
        out.extend(self.av_late(now, rng));
        if self.hand_over_per_tick > 0 {
            out.extend(self.hand_over(self.hand_over_per_tick, now, rng).0);
        }
        out.extend(self.flush_sync());
        out
    }

    fn tick_inner(&mut self, now: u64, rng: &mut dyn Random) -> Vec<Output> {
        if now >= self.next_sweep {
            self.by_source.expire(now);
            self.by_principal.expire(now);
            self.next_sweep = now.saturating_add(60);
        }
        let expired = self.registrar.expire(now);
        let mut out: Vec<Output> = expired
            .iter()
            .map(|b| {
                Output::Audit(AuditEvent::Unregistered {
                    aor: b.aor.clone(),
                    instance: b.instance.clone(),
                    why: "expired",
                })
            })
            .collect();
        let mut gone = expired;
        for sa in self.auth.expire(now) {
            for b in self.registrar.drop_sa(sa) {
                out.push(Output::Audit(AuditEvent::Unregistered {
                    aor: b.aor.clone(),
                    instance: b.instance.clone(),
                    why: "security association expired",
                }));
                gone.push(b);
            }
        }
        out.extend(self.gone(gone, now, rng));
        let notifies = self.presence.tick(now);
        out.extend(self.deliver(notifies, now, rng));
        let sends = self.proxy.tick(now);
        out.extend(self.signed(sends, now, rng));
        let confs = self.conferencing.tick(now, rng);
        out.extend(self.conf_out(confs, ReplyTo::Nobody, now, rng));
        out
    }
}

fn audit_for(conn: ConnId, c: Change) -> AuditEvent {
    match c {
        Change::Added(b) | Change::Refreshed(b) => AuditEvent::Registered {
            conn,
            aor: b.aor,
            instance: b.instance,
        },
        Change::Removed(b) => AuditEvent::Unregistered {
            aor: b.aor,
            instance: b.instance,
            why: "signed out",
        },
        Change::Evicted(b) => AuditEvent::Unregistered {
            aor: b.aor,
            instance: b.instance,
            why: "endpoint quota",
        },
    }
}
