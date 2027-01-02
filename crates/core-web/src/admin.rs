//! The admin API (JSON over HTTPS with mutual TLS).
//!
//! Administrators are identified by the SHA-256 fingerprint of their client certificate, which
//! the TLS adapter has already verified against the admin CA; each has a name and roles
//! (plan §3.4: read, users, conferences, system – P1 uses read and users). Every change and every
//! refused request is returned as an [`AdminAudit`] for the audit log (OPS.1.1.5, ORP.4).
//! No endpoint returns message content (SRV-SR-11).
//!
//! | Method | Path | Role |
//! |---|---|---|
//! | GET | `/v1/status` | read |
//! | GET | `/metrics` | read (OpenMetrics) |
//! | GET | `/v1/users` | read |
//! | PUT | `/v1/users/<sip>` body `{"principal": "…", "enabled": true}` | users |
//! | GET | `/v1/rooms` | read |
//! | PUT | `/v1/rooms/<guid>` body `{"domain": "…", "name": "…", …}` (see [`PutRoom`]) | chat |
//! | DELETE | `/v1/rooms/<guid>` (with its chats) | chat |
//! | DELETE | `/v1/users/<sip>` | users |
//! | POST | `/v1/users/<sip>/certificates/revoke` (every user certificate issued until now) | users |

use crate::{percent_decode, Request, Response};
use commscraft_core_auth::normalise_aor;
use commscraft_core_store::{check_room, check_user, Room, Store, User};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Read,
    Users,
    System,
    /// Persistent chat rooms and their users.
    Chat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admin {
    pub name: String,
    /// Lower-case hex SHA-256 of the client certificate (DER).
    pub fingerprint: String,
    pub roles: Vec<Role>,
}

/// Counters since start (monotonic).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Counters {
    pub sign_ins: u64,
    pub rejected: u64,
    pub blocked: u64,
    pub registrations: u64,
    pub unregistrations: u64,
    /// New registrations sent to the user's home node (cluster).
    pub redirects: u64,
    /// Conferences created and ended, requests to conferences refused.
    pub conferences_created: u64,
    pub conferences_ended: u64,
    pub conference_refusals: u64,
    /// Presenter control commands that took effect.
    pub conference_controls: u64,
    /// Meetings scheduled, changed, deleted or expired at the focus factory.
    pub meeting_changes: u64,
    /// Meeting changes or loads the store refused or failed (or that found its queue full).
    pub meeting_store_errors: u64,
    /// SRV-SR-38: changes the store did not take (undone, the user got a failure).
    pub changes_not_stored: u64,
    /// Persistent chat requests refused (not a member, another user's name, limits).
    pub chat_refusals: u64,
    /// Conference audio legs joined at the A/V MCU.
    pub av_joined: u64,
    /// Conference audio legs ended by the client.
    pub av_ended: u64,
    /// Conference audio legs whose media failed (no ICE pair, consent lost).
    pub av_media_failed: u64,
    /// Mute changes at the A/V MCU (a user muted or unmuted, audience rules).
    pub av_mute_changes: u64,
    /// Rooms created, changed or deleted by an administrator or changed by a manager.
    pub room_changes: u64,
    /// Sessions ended because the directory no longer allows them (SRV-SR-34).
    pub sessions_revoked: u64,
    /// SRV-SR-39: cluster messages about users or rooms the sending node is not responsible for.
    pub peer_refusals: u64,
    /// SRV-SR-41: connections refused for the unauthenticated budget, and connections closed
    /// because the peer did not take our data in time.
    pub unauthenticated_refused: u64,
    pub write_stalls: u64,
    /// SRV-SR-45: audit lines and chain states not written, and anchors not stored.
    pub audit_write_failures: u64,
    pub audit_state_failures: u64,
    pub audit_anchor_failures: u64,
    /// SRV-SR-64: log lines the SIEM took, and lines dropped for a full queue.
    pub syslog_sent: u64,
    pub syslog_dropped: u64,
    /// SRV-SR-42: failed fetches of the provider's key set, and invalidations.
    pub oidc_fetch_failures: u64,
    pub oidc_invalidations: u64,
    /// SRV-SR-43: proofs another node had taken, and claims the store did not answer.
    pub dpop_pool_replays: u64,
    pub dpop_claim_failures: u64,
    /// Chats or room loads the store refused or failed; chats that did not open.
    pub chat_store_errors: u64,
    /// Relay token requests answered with tokens (SRV-SR-24).
    pub relay_tokens: u64,
    /// Relay token requests refused by policy (SRV-SR-24).
    pub relay_refusals: u64,
    /// Member credentials of end-to-end meetings issued (SRV-SR-53).
    pub e2ee_credentials: u64,
    /// Credential requests refused: no valid proof of possession (SRV-SR-53).
    pub e2ee_refusals: u64,
    /// Client connections the edge refused: no front end, per-source or overall limit
    /// (SRV-SR-30).
    pub edge_refused: u64,
    /// Client connections the edge closed for malformed SIP or a failed handshake.
    pub edge_malformed: u64,
    /// SRV-SR-60: web requests the edge carried to a front end, and those it answered itself
    /// (no token, no identity provider, no front end, out of bounds).
    pub edge_web: u64,
    pub edge_web_refused: u64,
    /// SRV-SR-58: quality reports and ratings refused (another sender, invalid, too large), and
    /// those over their user's budget (answered, not counted).
    pub qoe_refused: u64,
    pub qoe_over_budget: u64,
}

/// A snapshot of the running server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Status {
    pub version: String,
    pub uptime_seconds: u64,
    pub connections: u64,
    pub registered_endpoints: u64,
    pub security_associations: u64,
    /// SRV-SR-41: client connections that have not signed in yet.
    pub unauthenticated_connections: u64,
    /// SRV-SR-42: keys in the provider's key set in use, its age in seconds (0: none), and
    /// whether it is too old to be used.
    pub oidc_keys: u64,
    pub oidc_keys_age_seconds: u64,
    pub oidc_keys_expired: bool,
    /// SRV-SR-45: the last audit line could not be written (the node reports not ready), and
    /// the sequence number of the last anchor stored.
    pub audit_failing: bool,
    pub audit_anchor_seq: u64,
    /// SRV-SR-64: connected to the SIEM (only with `[syslog]`).
    pub syslog_connected: bool,
    /// Responses from endpoints and nodes that changed nothing: (method class, reason, count).
    pub sip_response_drops: Vec<(String, String, u64)>,
    /// SRV-SR-43: live proofs in the pool's replay record at the last purge.
    pub dpop_proofs_stored: u64,
    /// SRV-SR-40: presence state held (users, publications, subscription dialogs,
    /// subscriber list entries) and requests a presence budget refused or cut back.
    pub presence_publishers: u64,
    pub presence_instances: u64,
    pub presence_dialogs: u64,
    pub presence_subscriber_entries: u64,
    pub presence_budget_refusals: u64,
    pub store: String,
    pub schema_version: i64,
    pub counters: Counters,
    /// SRV-SR-58: what the clients' quality reports and ratings gave (only in `/metrics`).
    #[serde(skip)]
    pub quality: commscraft_core_qoe::Totals,
    /// Cluster nodes up, this one included (1 without a cluster).
    pub cluster_nodes_up: u64,
    /// Partitions this node is home for (of 4096).
    pub cluster_partitions: u64,
    /// Version of the partition map (changes when nodes come, go or drain).
    pub cluster_epoch: u64,
    /// Conferences at home on this node and their participants.
    pub conferences: u64,
    pub conference_participants: u64,
    /// Persistent chat rooms and the endpoints joined to them on this node.
    pub chat_rooms: u64,
    /// TURN allocations on this node's relay; requests it refused, peers it refused by policy
    /// and packets it dropped (malformed, unauthenticated, over the bandwidth cap).
    pub relay_allocations: u64,
    /// A/V MCU legs (conference audio) on this node.
    pub av_legs: u64,
    pub relay_refused: u64,
    pub relay_peers_denied: u64,
    pub relay_dropped: u64,
    /// Changes of the rooms other nodes announced (the meetings task reads the rooms again).
    #[serde(skip)]
    pub rooms_changed_elsewhere: u64,
    pub chat_endpoints: u64,
    /// Edge: tunnels from front ends that are up, client connections it carries.
    pub edge_tunnels: u64,
    pub edge_clients: u64,
    /// Front end: tunnels to edges that are up.
    pub edge_links_up: u64,
    /// SRV-SR-34: the directory revision loaded from the store; the store unanswered for
    /// longer than allowed (only the configuration file's users may sign in).
    pub directory_revision: u64,
    pub directory_stale: bool,
    /// The SIP listener is up.
    pub ready: bool,
    /// The node drains before it stops (it takes no new users).
    pub draining: bool,
}

/// What the audit log records about an admin request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminAudit {
    UserPut {
        admin: String,
        sip: String,
        principal: String,
        enabled: bool,
    },
    UserDeleted {
        admin: String,
        sip: String,
    },
    /// SRV-SR-67: the user certificates of `sip` issued until `until` are revoked.
    CertificatesRevoked {
        admin: String,
        sip: String,
        until: u64,
    },
    RoomPut {
        admin: String,
        guid: String,
        domain: String,
        users: usize,
    },
    RoomDeleted {
        admin: String,
        guid: String,
    },
    /// SRV-SR-44: a change waits for a second administrator.
    ApprovalRequested {
        admin: String,
        id: String,
        area: &'static str,
        method: String,
        path: String,
    },
    /// A second administrator approved: the change follows (with its own record).
    ApprovalGranted {
        admin: String,
        requester: String,
        id: String,
    },
    /// Rejected by another administrator, or withdrawn by the requester.
    ApprovalRejected {
        admin: String,
        requester: String,
        id: String,
    },
    /// An approval that was not allowed: by the requester, without the role, or too late.
    ApprovalRefused {
        admin: String,
        id: String,
        why: &'static str,
    },
    /// SRV-SR-42: a fetch of the key set, or keys invalidated (none named: all).
    OidcKeys {
        admin: String,
        action: &'static str,
        kids: Vec<String>,
    },
    /// A request without the needed role or by an unknown certificate.
    Denied {
        admin: Option<String>,
        method: String,
        path: String,
    },
}

pub struct Context<'a> {
    pub admins: &'a [Admin],
    /// SIP domains served (lower case); users must be in one of them.
    pub domains: &'a [String],
    pub store: &'a Store,
    pub status: Status,
    pub now: u64,
    /// Whether `[oidc]` is configured (SRV-SR-42).
    pub oidc: bool,
    /// SRV-SR-44: the changes that need a second administrator, how long they wait (seconds),
    /// and 16 random bytes for the identifier of a new one.
    pub dual_control: &'a [Area],
    pub approval_ttl: u64,
    pub new_id: [u8; 16],
}

pub struct Outcome {
    pub response: Response,
    pub audit: Option<AdminAudit>,
    /// The users changed: the directory has to be reloaded.
    pub reload: bool,
    /// The rooms changed: the core has to load them again.
    pub rooms: bool,
    /// SRV-SR-42: what to do with the provider's key set.
    pub oidc: Option<OidcAction>,
    /// SRV-SR-44: the decision on an approval, logged besides the change's own record.
    pub approval_audit: Option<AdminAudit>,
}

/// SRV-SR-44: the kinds of change that may need a second administrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Area {
    /// `PUT`/`DELETE /v1/users/…` (role `users`).
    Users,
    /// `PUT`/`DELETE /v1/rooms/…` (role `chat`).
    Rooms,
    /// `POST /v1/oidc/keys/…` (role `system`).
    Oidc,
}

impl Area {
    pub fn name(self) -> &'static str {
        match self {
            Area::Users => "users",
            Area::Rooms => "rooms",
            Area::Oidc => "oidc",
        }
    }
    /// The role that makes and approves such changes.
    pub fn role(self) -> Role {
        match self {
            Area::Users => Role::Users,
            Area::Rooms => Role::Chat,
            Area::Oidc => Role::System,
        }
    }
    fn of(method: &str, path: &str) -> Option<Self> {
        match (method, path) {
            ("PUT" | "DELETE", p) if p.starts_with("/v1/users/") => Some(Area::Users),
            ("PUT" | "DELETE", p) if p.starts_with("/v1/rooms/") => Some(Area::Rooms),
            ("POST", OIDC_REFRESH | OIDC_INVALIDATE) => Some(Area::Oidc),
            _ => None,
        }
    }
    fn parse(name: &str) -> Option<Self> {
        [Area::Users, Area::Rooms, Area::Oidc]
            .into_iter()
            .find(|a| a.name() == name)
    }
}

/// SRV-SR-44: changes waiting at most, in the whole pool.
pub const MAX_PENDING_APPROVALS: u64 = 1000;

/// SRV-SR-42: an administrator's action on the OpenID Connect key set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OidcAction {
    /// Fetch the key set now.
    Refresh,
    /// Never use these keys again (none: drop the whole set), then fetch at once.
    Invalidate(Vec<String>),
}

/// Body of `POST /v1/oidc/keys/invalidate` (empty body: the whole set).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invalidate {
    #[serde(default)]
    kids: Vec<String>,
}

impl Outcome {
    fn plain(response: Response) -> Self {
        Self {
            response,
            audit: None,
            reload: false,
            rooms: false,
            oidc: None,
            approval_audit: None,
        }
    }

    fn with_approval(mut self, a: AdminAudit) -> Self {
        self.approval_audit = Some(a);
        self
    }
}

/// A room as the administrator sends it (`PUT /v1/rooms/<guid>`). Users are SIP addresses of
/// the served domains; `behavior` is `NORMAL` or `AUDITORIUM` ([MS-XCCOSIP] 20240820
/// §2.2.2.1.7.1, p. 18); an open room lets every user of its domain in.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutRoom {
    domain: String,
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default = "normal")]
    behavior: String,
    #[serde(default)]
    open: bool,
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    members: Vec<String>,
    #[serde(default)]
    managers: Vec<String>,
    #[serde(default)]
    presenters: Vec<String>,
}

fn normal() -> String {
    "NORMAL".into()
}

const ROOMS: &str = "/v1/rooms";

fn room_json(r: &Room) -> serde_json::Value {
    serde_json::json!({
        "guid": r.guid, "domain": r.domain, "name": r.name, "description": r.description,
        "behavior": r.behavior, "open": r.open, "disabled": r.disabled,
        "members": r.members, "managers": r.managers, "presenters": r.presenters,
        "updated": r.updated, "last_chat_id": r.last_chat_id,
    })
}

/// Normalised users of the served domains, sorted, without duplicates; `None` if one is not.
fn users_of(list: &[String], domains: &[String]) -> Option<Vec<String>> {
    let mut out = list
        .iter()
        .map(|u| normalise_aor(u).filter(|a| in_domains(a, domains)))
        .collect::<Option<Vec<String>>>()?;
    out.sort();
    out.dedup();
    Some(out)
}

async fn rooms(method: &str, path: &str, body: &[u8], admin: &str, cx: &Context<'_>) -> Outcome {
    if method == "GET" {
        return match cx.store.rooms().await {
            Ok(rooms) => {
                let list: Vec<serde_json::Value> = rooms.iter().map(room_json).collect();
                Outcome::plain(Response::json(200, &serde_json::json!({ "rooms": list })))
            }
            Err(_) => Outcome::plain(Response::error(503, "store unavailable")),
        };
    }
    let guid = path
        .strip_prefix("/v1/rooms/")
        .and_then(percent_decode)
        .map(|g| g.to_ascii_lowercase())
        .filter(|g| commscraft_core_store::chat::guid_ok(g));
    let Some(guid) = guid else {
        return Outcome::plain(Response::error(400, "not a room GUID (8-4-4-4-12)"));
    };
    if method == "DELETE" {
        return match cx.store.delete_room(&guid).await {
            Ok(true) => Outcome {
                response: Response::new(204, "text/plain", Vec::new()),
                audit: Some(AdminAudit::RoomDeleted {
                    admin: admin.to_string(),
                    guid,
                }),
                reload: false,
                rooms: true,
                oidc: None,
                approval_audit: None,
            },
            Ok(false) => Outcome::plain(Response::error(404, "no such room")),
            Err(_) => Outcome::plain(Response::error(503, "store unavailable")),
        };
    }
    let Ok(b) = serde_json::from_slice::<PutRoom>(body) else {
        return Outcome::plain(Response::error(
            400,
            "body must be {\"domain\", \"name\", \"description\", \"behavior\", \"open\", \"disabled\", \"members\", \"managers\", \"presenters\"}",
        ));
    };
    let domain = b.domain.to_ascii_lowercase();
    if !cx.domains.contains(&domain) {
        return Outcome::plain(Response::error(400, "not a domain of this server"));
    }
    let (Some(members), Some(managers), Some(presenters)) = (
        users_of(&b.members, cx.domains),
        users_of(&b.managers, cx.domains),
        users_of(&b.presenters, cx.domains),
    ) else {
        return Outcome::plain(Response::error(400, "not a SIP address of this server"));
    };
    let room = Room {
        guid: guid.clone(),
        domain: domain.clone(),
        name: b.name.trim().to_string(),
        description: b.description,
        behavior: b.behavior.to_ascii_uppercase(),
        open: b.open,
        disabled: b.disabled,
        created: cx.now,
        updated: cx.now,
        members,
        managers,
        presenters,
        last_chat_id: 0,
    };
    if check_room(&room).is_err() {
        return Outcome::plain(Response::error(400, "invalid room"));
    }
    let users = room.members.len() + room.managers.len() + room.presenters.len();
    match cx.store.put_room(&room).await {
        Ok(true) => Outcome {
            response: Response::json(200, &room_json(&room)),
            audit: Some(AdminAudit::RoomPut {
                admin: admin.to_string(),
                guid,
                domain,
                users,
            }),
            reload: false,
            rooms: true,
            oidc: None,
            approval_audit: None,
        },
        Ok(false) => Outcome::plain(Response::error(409, "the name is taken in the domain")),
        Err(_) => Outcome::plain(Response::error(503, "store unavailable")),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutUser {
    principal: String,
    #[serde(default = "yes")]
    enabled: bool,
}

fn yes() -> bool {
    true
}

/// OpenMetrics text ([OpenMetrics 1.0]; content type
/// `application/openmetrics-text; version=1.0.0`).
pub fn metrics(s: &Status) -> String {
    let mut out = String::new();
    let mut metric = |name: &str, kind: &str, help: &str, value: u64| {
        let sample = if kind == "counter" {
            format!("{name}_total")
        } else {
            name.to_string()
        };
        out.push_str(&format!(
            "# TYPE {name} {kind}\n# HELP {name} {help}\n{sample} {value}\n"
        ));
    };
    metric(
        "commscraft_uptime_seconds",
        "gauge",
        "Seconds since start.",
        s.uptime_seconds,
    );
    metric(
        "commscraft_connections",
        "gauge",
        "Open SIP connections.",
        s.connections,
    );
    metric(
        "commscraft_directory_revision",
        "gauge",
        "Directory revision loaded from the store.",
        s.directory_revision,
    );
    metric(
        "commscraft_directory_stale",
        "gauge",
        "1 while the store has not answered for longer than allowed (failed closed).",
        u64::from(s.directory_stale),
    );
    metric(
        "commscraft_sessions_revoked",
        "counter",
        "Sessions ended because the directory no longer allows them.",
        s.counters.sessions_revoked,
    );
    metric(
        "commscraft_peer_refusals",
        "counter",
        "Cluster messages dropped: the sending node is not responsible for the user or room.",
        s.counters.peer_refusals,
    );
    for (name, help, v) in [
        (
            "commscraft_presence_publishers",
            "Users presence holds state for (at home here or watched from here).",
            s.presence_publishers,
        ),
        (
            "commscraft_presence_instances",
            "Presence publications held.",
            s.presence_instances,
        ),
        (
            "commscraft_presence_dialogs",
            "Presence subscription dialogs.",
            s.presence_dialogs,
        ),
        (
            "commscraft_presence_subscriber_entries",
            "Entries in the users' subscriber lists.",
            s.presence_subscriber_entries,
        ),
    ] {
        metric(name, "gauge", help, v);
    }
    metric(
        "commscraft_oidc_keys",
        "gauge",
        "Signing keys of the OpenID Connect provider in use.",
        s.oidc_keys,
    );
    metric(
        "commscraft_oidc_keys_age_seconds",
        "gauge",
        "Seconds since the provider's key set was fetched.",
        s.oidc_keys_age_seconds,
    );
    metric(
        "commscraft_oidc_keys_expired",
        "gauge",
        "1 while the key set is too old to be used (every token is refused).",
        u64::from(s.oidc_keys_expired),
    );
    metric(
        "commscraft_audit_write_failures",
        "counter",
        "Audit lines that could not be written.",
        s.counters.audit_write_failures,
    );
    metric(
        "commscraft_audit_state_failures",
        "counter",
        "Writes of the audit chain's state file that failed.",
        s.counters.audit_state_failures,
    );
    metric(
        "commscraft_audit_anchor_failures",
        "counter",
        "Audit chain anchors that could not be stored.",
        s.counters.audit_anchor_failures,
    );
    metric(
        "commscraft_audit_failing",
        "gauge",
        "1 while audit lines cannot be written (the node reports not ready).",
        u64::from(s.audit_failing),
    );
    metric(
        "commscraft_syslog_sent",
        "counter",
        "Log lines the SIEM's collector took (syslog over TLS).",
        s.counters.syslog_sent,
    );
    metric(
        "commscraft_syslog_dropped",
        "counter",
        "Log lines not forwarded to the SIEM because its queue was full (the journal has them).",
        s.counters.syslog_dropped,
    );
    metric(
        "commscraft_syslog_connected",
        "gauge",
        "1 while connected to the SIEM's collector.",
        u64::from(s.syslog_connected),
    );
    metric(
        "commscraft_dpop_proofs_stored",
        "gauge",
        "Live DPoP proofs in the pool's replay record.",
        s.dpop_proofs_stored,
    );
    metric(
        "commscraft_dpop_pool_replays",
        "counter",
        "DPoP proofs refused because another node had taken them.",
        s.counters.dpop_pool_replays,
    );
    metric(
        "commscraft_dpop_claim_failures",
        "counter",
        "Token sign-ins refused because the replay record did not answer, was busy or full.",
        s.counters.dpop_claim_failures,
    );
    metric(
        "commscraft_oidc_fetch_failures",
        "counter",
        "Failed fetches of the provider's key set.",
        s.counters.oidc_fetch_failures,
    );
    metric(
        "commscraft_oidc_invalidations",
        "counter",
        "Key invalidations by an administrator.",
        s.counters.oidc_invalidations,
    );
    metric(
        "commscraft_unauthenticated_connections",
        "gauge",
        "Client connections that have not signed in yet.",
        s.unauthenticated_connections,
    );
    metric(
        "commscraft_unauthenticated_refused",
        "counter",
        "Connections refused: too many that have not signed in (per source or in all).",
        s.counters.unauthenticated_refused,
    );
    metric(
        "commscraft_write_stalls",
        "counter",
        "Connections closed because the peer did not take our data within 30 s.",
        s.counters.write_stalls,
    );
    metric(
        "commscraft_presence_budget_refusals",
        "counter",
        "Presence requests a budget refused or cut back (instances, dialogs per user, lists).",
        s.presence_budget_refusals,
    );
    metric(
        "commscraft_registered_endpoints",
        "gauge",
        "Registered endpoints.",
        s.registered_endpoints,
    );
    metric(
        "commscraft_security_associations",
        "gauge",
        "MS-SIPAE security associations.",
        s.security_associations,
    );
    metric(
        "commscraft_cluster_nodes_up",
        "gauge",
        "Cluster nodes up, this one included.",
        s.cluster_nodes_up,
    );
    metric(
        "commscraft_cluster_partitions",
        "gauge",
        "Partitions this node is home for.",
        s.cluster_partitions,
    );
    metric(
        "commscraft_cluster_epoch",
        "gauge",
        "Version of the partition map.",
        s.cluster_epoch,
    );
    metric(
        "commscraft_conferences",
        "gauge",
        "Conferences at home on this node.",
        s.conferences,
    );
    metric(
        "commscraft_conference_participants",
        "gauge",
        "Users in the conferences of this node.",
        s.conference_participants,
    );
    let c = &s.counters;
    metric(
        "commscraft_sign_ins",
        "counter",
        "Successful sign-ins.",
        c.sign_ins,
    );
    metric(
        "commscraft_rejected",
        "counter",
        "Rejected authentication attempts.",
        c.rejected,
    );
    metric(
        "commscraft_blocked",
        "counter",
        "Blocks after failed attempts.",
        c.blocked,
    );
    metric(
        "commscraft_registrations",
        "counter",
        "Registrations added or refreshed.",
        c.registrations,
    );
    metric(
        "commscraft_unregistrations",
        "counter",
        "Registrations ended.",
        c.unregistrations,
    );
    metric(
        "commscraft_redirects",
        "counter",
        "New registrations sent to the home node.",
        c.redirects,
    );
    metric(
        "commscraft_conferences_created",
        "counter",
        "Conferences created.",
        c.conferences_created,
    );
    metric(
        "commscraft_conferences_ended",
        "counter",
        "Conferences ended.",
        c.conferences_ended,
    );
    metric(
        "commscraft_conference_refusals",
        "counter",
        "Requests to conferences refused.",
        c.conference_refusals,
    );
    metric(
        "commscraft_conference_controls",
        "counter",
        "Presenter control commands that took effect.",
        c.conference_controls,
    );
    metric(
        "commscraft_meeting_changes",
        "counter",
        "Meetings scheduled, changed, deleted or expired.",
        c.meeting_changes,
    );
    metric(
        "commscraft_meeting_store_errors",
        "counter",
        "Meeting changes or loads the store refused or failed.",
        c.meeting_store_errors,
    );
    metric(
        "commscraft_changes_not_stored",
        "counter",
        "Access or meeting changes the store did not take: undone, the user got a failure.",
        c.changes_not_stored,
    );
    metric(
        "commscraft_relay_tokens",
        "counter",
        "Relay token requests answered with tokens.",
        c.relay_tokens,
    );
    metric(
        "commscraft_relay_refusals",
        "counter",
        "Relay token requests refused by policy.",
        c.relay_refusals,
    );
    metric(
        "commscraft_e2ee_credentials",
        "counter",
        "Member credentials of end-to-end meetings issued.",
        c.e2ee_credentials,
    );
    metric(
        "commscraft_e2ee_refusals",
        "counter",
        "Member credential requests refused.",
        c.e2ee_refusals,
    );
    metric(
        "commscraft_chat_refusals",
        "counter",
        "Persistent chat requests refused.",
        c.chat_refusals,
    );
    metric(
        "commscraft_av_joined",
        "counter",
        "Conference audio legs joined at the A/V MCU.",
        c.av_joined,
    );
    metric(
        "commscraft_av_ended",
        "counter",
        "Conference audio legs ended by the client.",
        c.av_ended,
    );
    metric(
        "commscraft_av_media_failed",
        "counter",
        "Conference audio legs whose media failed.",
        c.av_media_failed,
    );
    metric(
        "commscraft_av_mute_changes",
        "counter",
        "Mute changes at the A/V MCU.",
        c.av_mute_changes,
    );
    metric(
        "commscraft_room_changes",
        "counter",
        "Persistent chat rooms changed by an administrator.",
        c.room_changes,
    );
    metric(
        "commscraft_chat_store_errors",
        "counter",
        "Chats or room loads the store refused or failed.",
        c.chat_store_errors,
    );
    metric(
        "commscraft_av_legs",
        "gauge",
        "Conference audio legs on this node's A/V MCU.",
        s.av_legs,
    );
    metric(
        "commscraft_relay_allocations",
        "gauge",
        "TURN allocations on this node's relay.",
        s.relay_allocations,
    );
    metric(
        "commscraft_relay_auth_refused",
        "counter",
        "TURN requests refused (authentication, limits).",
        s.relay_refused,
    );
    metric(
        "commscraft_relay_peers_denied",
        "counter",
        "TURN sends to peers refused by policy.",
        s.relay_peers_denied,
    );
    metric(
        "commscraft_relay_dropped",
        "counter",
        "TURN packets dropped (malformed, unauthenticated, over the bandwidth cap).",
        s.relay_dropped,
    );
    metric(
        "commscraft_chat_rooms",
        "gauge",
        "Persistent chat rooms.",
        s.chat_rooms,
    );
    metric(
        "commscraft_chat_endpoints",
        "gauge",
        "Endpoints joined to persistent chat rooms on this node.",
        s.chat_endpoints,
    );
    metric(
        "commscraft_edge_tunnels",
        "gauge",
        "Edge: tunnels from front ends that are up.",
        s.edge_tunnels,
    );
    metric(
        "commscraft_edge_clients",
        "gauge",
        "Edge: client connections carried to the front ends.",
        s.edge_clients,
    );
    metric(
        "commscraft_edge_refused",
        "counter",
        "Edge: client connections refused (no front end, limits).",
        s.counters.edge_refused,
    );
    metric(
        "commscraft_edge_malformed",
        "counter",
        "Edge: client connections closed for a failed handshake or malformed SIP.",
        s.counters.edge_malformed,
    );
    metric(
        "commscraft_edge_web_requests",
        "counter",
        "Edge: address book requests carried to a front end.",
        s.counters.edge_web,
    );
    metric(
        "commscraft_edge_web_refused",
        "counter",
        "Edge: address book requests answered at the edge (no token, no front end, bounds).",
        s.counters.edge_web_refused,
    );
    metric(
        "commscraft_edge_links_up",
        "gauge",
        "Front end: tunnels to edges that are up.",
        s.edge_links_up,
    );
    metric(
        "commscraft_qoe_reports",
        "counter",
        "Quality reports of the clients accepted.",
        s.quality.reports,
    );
    metric(
        "commscraft_qoe_refused",
        "counter",
        "Quality reports and ratings refused (another sender, invalid, too large).",
        s.counters.qoe_refused,
    );
    metric(
        "commscraft_qoe_over_budget",
        "counter",
        "Quality reports and ratings over their user's budget (answered, not counted).",
        s.counters.qoe_over_budget,
    );
    out.push_str(
        "# TYPE commscraft_qoe_ratings counter\n# HELP commscraft_qoe_ratings Call ratings of the users, by stars.\n",
    );
    for (i, n) in s.quality.ratings.iter().enumerate() {
        let stars = i + 1;
        out.push_str(&format!(
            "commscraft_qoe_ratings_total{{stars=\"{stars}\"}} {n}\n"
        ));
    }
    histogram(
        &mut out,
        "commscraft_qoe_jitter_milliseconds",
        "Inter-arrival jitter of the reported streams.",
        &s.quality.jitter,
    );
    histogram(
        &mut out,
        "commscraft_qoe_loss_ppm",
        "Packet loss rate of the reported streams, in parts per million.",
        &s.quality.loss,
    );
    histogram(
        &mut out,
        "commscraft_qoe_round_trip_milliseconds",
        "Network round trip of the reported streams.",
        &s.quality.rtt,
    );
    if !s.sip_response_drops.is_empty() {
        out.push_str(
            "# TYPE commscraft_sip_responses_dropped counter\n# HELP commscraft_sip_responses_dropped Responses that changed nothing, by reason.\n",
        );
        for (method, reason, n) in &s.sip_response_drops {
            out.push_str(&format!(
                "commscraft_sip_responses_dropped_total{{method=\"{method}\",reason=\"{reason}\"}} {n}\n"
            ));
        }
    }
    out.push_str("# EOF\n");
    out
}

/// An OpenMetrics histogram: cumulative buckets with their upper bound, then count and sum.
fn histogram(out: &mut String, name: &str, help: &str, h: &commscraft_core_qoe::Histogram) {
    out.push_str(&format!("# TYPE {name} histogram\n# HELP {name} {help}\n"));
    let mut total = 0u64;
    for (i, n) in h.buckets.iter().enumerate() {
        total = total.saturating_add(*n);
        let le = h
            .bounds
            .get(i)
            .map_or_else(|| "+Inf".to_string(), u32::to_string);
        out.push_str(&format!("{name}_bucket{{le=\"{le}\"}} {total}\n"));
    }
    out.push_str(&format!("{name}_count {}\n{name}_sum {}\n", h.count, h.sum));
}

const USERS: &str = "/v1/users";
const OIDC_REFRESH: &str = "/v1/oidc/keys/refresh";
const OIDC_INVALIDATE: &str = "/v1/oidc/keys/invalidate";

/// SRV-SR-42: fetch the provider's key set now, or invalidate keys (an emergency: a key was
/// compromised or the provider revoked it). 202: the server acts at once; 409 without `[oidc]`.
fn oidc_keys(path: &str, body: &[u8], admin: &str, cx: &Context<'_>) -> Outcome {
    if !cx.oidc {
        return Outcome::plain(Response::error(409, "no [oidc] configured"));
    }
    let action = if path == OIDC_REFRESH {
        OidcAction::Refresh
    } else {
        let kids = if body.iter().all(u8::is_ascii_whitespace) {
            Vec::new()
        } else {
            match serde_json::from_slice::<Invalidate>(body) {
                Ok(i)
                    if i.kids.len() <= 256
                        && i.kids.iter().all(|k| {
                            !k.is_empty() && k.len() <= 256 && !k.chars().any(char::is_control)
                        }) =>
                {
                    i.kids
                }
                _ => return Outcome::plain(Response::error(400, "kids: up to 256 key IDs")),
            }
        };
        OidcAction::Invalidate(kids)
    };
    let (name, kids) = match &action {
        OidcAction::Refresh => ("refresh", Vec::new()),
        OidcAction::Invalidate(k) => ("invalidate", k.clone()),
    };
    Outcome {
        response: Response::json(202, &serde_json::json!({ "action": name })),
        audit: Some(AdminAudit::OidcKeys {
            admin: admin.to_string(),
            action: name,
            kids,
        }),
        reload: false,
        rooms: false,
        oidc: Some(action),
        approval_audit: None,
    }
}

/// Status and metrics on a node without a store (edge, relay; SRV-SR-30): the same certificate
/// check and `read` role as [`handle`]; every other request is 404.
pub fn handle_status(
    req: &Request,
    fingerprint: &str,
    admins: &[Admin],
    status: &Status,
) -> Outcome {
    let admin = admins
        .iter()
        .find(|a| a.fingerprint.eq_ignore_ascii_case(fingerprint));
    let method = req.method.to_ascii_uppercase();
    if method != "GET" || !matches!(req.path.as_str(), "/v1/status" | "/metrics") {
        return Outcome::plain(Response::error(404, "not found"));
    }
    if !admin.is_some_and(|a| a.roles.contains(&Role::Read)) {
        return Outcome {
            response: Response::error(403, "forbidden"),
            audit: Some(AdminAudit::Denied {
                admin: admin.map(|a| a.name.clone()),
                method,
                path: req.path.chars().take(200).collect(),
            }),
            reload: false,
            rooms: false,
            oidc: None,
            approval_audit: None,
        };
    }
    if req.path == "/metrics" {
        return Outcome::plain(Response::new(
            200,
            "application/openmetrics-text; version=1.0.0; charset=utf-8",
            metrics(status),
        ));
    }
    Outcome::plain(Response::json(200, &serde_json::json!(status)))
}

/// Handles one admin request. `fingerprint` is the verified client certificate's.
pub async fn handle(req: &Request, fingerprint: &str, cx: &Context<'_>) -> Outcome {
    let admin = cx
        .admins
        .iter()
        .find(|a| a.fingerprint.eq_ignore_ascii_case(fingerprint));
    let method = req.method.to_ascii_uppercase();
    let denied = |admin: Option<&Admin>| Outcome {
        response: Response::error(403, "forbidden"),
        audit: Some(AdminAudit::Denied {
            admin: admin.map(|a| a.name.clone()),
            method: method.clone(),
            path: req.path.chars().take(200).collect(),
        }),
        reload: false,
        rooms: false,
        oidc: None,
        approval_audit: None,
    };
    // SRV-SR-44: a decision on a waiting change; the role is that of the change.
    if let (Some(rest), "POST") = (req.path.strip_prefix(APPROVALS_PREFIX), method.as_str()) {
        let Some(admin) = admin else {
            return denied(None);
        };
        return match rest.split_once('/') {
            Some((id, "approve")) => approve(id, admin, cx).await,
            Some((id, "reject")) => reject(id, admin, cx).await,
            _ => Outcome::plain(Response::error(404, "not found")),
        };
    }
    let need = match (method.as_str(), req.path.as_str()) {
        ("GET", "/v1/status" | "/metrics" | USERS | ROOMS | APPROVALS) => Some(Role::Read),
        ("PUT" | "DELETE", p) if p.starts_with("/v1/users/") => Some(Role::Users),
        ("POST", p) if revoke_path(p).is_some() => Some(Role::Users),
        ("PUT" | "DELETE", p) if p.starts_with("/v1/rooms/") => Some(Role::Chat),
        ("POST", OIDC_REFRESH | OIDC_INVALIDATE) => Some(Role::System),
        _ => None,
    };
    let Some(need) = need else {
        return Outcome::plain(Response::error(404, "not found"));
    };
    let Some(admin) = admin.filter(|a| a.roles.contains(&need)) else {
        return denied(admin);
    };
    if method == "GET" && req.path == APPROVALS {
        return list_approvals(cx).await;
    }
    // SRV-SR-44: a change of the catalogue waits for a second administrator.
    if let Some(area) = Area::of(&method, &req.path).filter(|a| cx.dual_control.contains(a)) {
        return request_approval(area, &method, req, admin, cx).await;
    }
    dispatch(&method, &req.path, &req.body, &admin.name, cx).await
}

/// SRV-SR-67: the raw address segment of `/v1/users/<sip>/certificates/revoke`.
fn revoke_path(p: &str) -> Option<&str> {
    p.strip_prefix("/v1/users/")?
        .strip_suffix("/certificates/revoke")
        .filter(|s| !s.is_empty() && !s.contains('/'))
}

/// SRV-SR-67: revokes every user certificate of the address issued until now (a user who keeps
/// the account gets a new one from the certificate service). Not subject to the
/// four-eyes rule: it only takes access away, and waiting for a second administrator would
/// keep a stolen certificate usable.
async fn revoke_certificates(raw: &str, admin: &str, cx: &Context<'_>) -> Outcome {
    let Some(sip) = percent_decode(raw)
        .and_then(|s| normalise_aor(&s))
        .filter(|s| in_domains(s, cx.domains))
    else {
        return Outcome::plain(Response::error(400, "not a SIP address of this server"));
    };
    // No certificate is older than the longest validity plus the back-dating.
    let oldest = commscraft_core_certprov::MAX_VALIDITY_DAYS
        .saturating_mul(86_400)
        .saturating_add(commscraft_core_certprov::SKEW);
    match cx
        .store
        .revoke_certificates(&sip, cx.now, cx.now.saturating_sub(oldest))
        .await
    {
        Ok(()) => Outcome {
            response: Response::json(
                200,
                &serde_json::json!({ "sip": sip, "revoked_until": cx.now }),
            ),
            audit: Some(AdminAudit::CertificatesRevoked {
                admin: admin.to_string(),
                sip,
                until: cx.now,
            }),
            reload: true,
            rooms: false,
            oidc: None,
            approval_audit: None,
        },
        Err(_) => Outcome::plain(Response::error(503, "store unavailable")),
    }
}

/// Carries out a request an administrator with the needed role made (`admin`: their name).
async fn dispatch(method: &str, path: &str, body: &[u8], admin: &str, cx: &Context<'_>) -> Outcome {
    let req = Request {
        method: method.to_string(),
        path: path.to_string(),
        body: body.to_vec(),
        ..Request::default()
    };
    let admin = Admin {
        name: admin.to_string(),
        fingerprint: String::new(),
        roles: Vec::new(),
    };
    let method = req.method.clone();
    match (method.as_str(), req.path.as_str()) {
        ("GET", "/v1/status") => Outcome::plain(Response::json(200, &serde_json::json!(cx.status))),
        ("POST", p @ (OIDC_REFRESH | OIDC_INVALIDATE)) => oidc_keys(p, &req.body, &admin.name, cx),
        ("GET", "/metrics") => Outcome::plain(Response::new(
            200,
            "application/openmetrics-text; version=1.0.0; charset=utf-8",
            metrics(&cx.status),
        )),
        (m, p) if p == ROOMS || p.starts_with("/v1/rooms/") => {
            rooms(m, p, &req.body, &admin.name, cx).await
        }
        ("POST", p) if revoke_path(p).is_some() => {
            revoke_certificates(revoke_path(p).unwrap_or_default(), &admin.name, cx).await
        }
        ("GET", USERS) => match cx.store.users().await {
            Ok(users) => {
                let list: Vec<serde_json::Value> = users
                    .iter()
                    .map(|u| {
                        serde_json::json!({
                            "sip": u.sip, "principal": u.principal,
                            "enabled": u.enabled, "updated": u.updated,
                        })
                    })
                    .collect();
                Outcome::plain(Response::json(200, &serde_json::json!({ "users": list })))
            }
            Err(_) => Outcome::plain(Response::error(503, "store unavailable")),
        },
        (m, p) => {
            let raw = p.strip_prefix("/v1/users/").unwrap_or("");
            let Some(sip) = percent_decode(raw)
                .and_then(|s| normalise_aor(&s))
                .filter(|s| in_domains(s, cx.domains))
            else {
                return Outcome::plain(Response::error(400, "not a SIP address of this server"));
            };
            if m == "DELETE" {
                return match cx.store.delete_user(&sip).await {
                    Ok(true) => Outcome {
                        response: Response::new(204, "text/plain", Vec::new()),
                        audit: Some(AdminAudit::UserDeleted {
                            admin: admin.name.clone(),
                            sip,
                        }),
                        reload: true,
                        rooms: false,
                        oidc: None,
                        approval_audit: None,
                    },
                    Ok(false) => Outcome::plain(Response::error(404, "no such user")),
                    Err(_) => Outcome::plain(Response::error(503, "store unavailable")),
                };
            }
            let Ok(body) = serde_json::from_slice::<PutUser>(&req.body) else {
                return Outcome::plain(Response::error(
                    400,
                    "body must be {\"principal\": \"name@REALM\", \"enabled\": true}",
                ));
            };
            let user = User {
                sip: sip.clone(),
                principal: body.principal,
                enabled: body.enabled,
                updated: cx.now,
            };
            if check_user(&user).is_err() {
                return Outcome::plain(Response::error(400, "invalid principal"));
            }
            match cx.store.put_user(&user).await {
                Ok(()) => Outcome {
                    response: Response::json(
                        200,
                        &serde_json::json!({
                            "sip": user.sip, "principal": user.principal, "enabled": user.enabled,
                        }),
                    ),
                    audit: Some(AdminAudit::UserPut {
                        admin: admin.name.clone(),
                        sip,
                        principal: user.principal,
                        enabled: user.enabled,
                    }),
                    reload: true,
                    rooms: false,
                    oidc: None,
                    approval_audit: None,
                },
                Err(_) => Outcome::plain(Response::error(503, "store unavailable")),
            }
        }
    }
}

const APPROVALS: &str = "/v1/approvals";
const APPROVALS_PREFIX: &str = "/v1/approvals/";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// SRV-SR-44: stores the change; 202 with its identifier and when it expires.
async fn request_approval(
    area: Area,
    method: &str,
    req: &Request,
    admin: &Admin,
    cx: &Context<'_>,
) -> Outcome {
    let a = commscraft_core_store::Approval {
        id: hex(&cx.new_id),
        requester: admin.name.clone(),
        area: area.name().to_string(),
        method: method.to_string(),
        path: req.path.clone(),
        body: req.body.clone(),
        created: cx.now,
        expires: cx.now.saturating_add(cx.approval_ttl),
    };
    match cx
        .store
        .put_approval(&a, cx.now, MAX_PENDING_APPROVALS)
        .await
    {
        Ok(true) => Outcome {
            response: Response::json(
                202,
                &serde_json::json!({
                    "approval": a.id, "expires": a.expires,
                    "note": "waits for a second administrator with the same role",
                }),
            ),
            audit: Some(AdminAudit::ApprovalRequested {
                admin: a.requester,
                id: a.id,
                area: area.name(),
                method: a.method,
                path: a.path.chars().take(200).collect(),
            }),
            reload: false,
            rooms: false,
            oidc: None,
            approval_audit: None,
        },
        Ok(false) => Outcome::plain(Response::error(429, "too many changes wait for approval")),
        Err(commscraft_core_store::Error::Invalid(_)) => {
            Outcome::plain(Response::error(400, "request too large"))
        }
        Err(_) => Outcome::plain(Response::error(503, "store unavailable")),
    }
}

/// SRV-SR-44: the changes waiting, with their request (an approver sees what they approve).
async fn list_approvals(cx: &Context<'_>) -> Outcome {
    match cx.store.approvals().await {
        Ok(list) => {
            let list: Vec<serde_json::Value> = list
                .iter()
                .filter(|a| a.expires >= cx.now)
                .map(|a| {
                    serde_json::json!({
                        "id": a.id, "requester": a.requester, "area": a.area,
                        "method": a.method, "path": a.path,
                        "body": String::from_utf8_lossy(&a.body),
                        "created": a.created, "expires": a.expires,
                    })
                })
                .collect();
            Outcome::plain(Response::json(
                200,
                &serde_json::json!({ "approvals": list }),
            ))
        }
        Err(_) => Outcome::plain(Response::error(503, "store unavailable")),
    }
}

/// The waiting change `id`, or the answer to give.
async fn waiting(
    id: &str,
    cx: &Context<'_>,
) -> Result<commscraft_core_store::Approval, Box<Outcome>> {
    match cx.store.approvals().await {
        Ok(list) => list
            .into_iter()
            .find(|a| a.id == id)
            .ok_or_else(|| Box::new(Outcome::plain(Response::error(404, "no such approval")))),
        Err(_) => Err(Box::new(Outcome::plain(Response::error(
            503,
            "store unavailable",
        )))),
    }
}

fn refused(status: u16, text: &str, admin: &Admin, id: &str, why: &'static str) -> Outcome {
    Outcome::plain(Response::error(status, text)).with_approval(AdminAudit::ApprovalRefused {
        admin: admin.name.clone(),
        id: id.chars().take(64).collect(),
        why,
    })
}

/// SRV-SR-44: a second administrator with the change's role approves: the change is carried
/// out as the requester's, and both are recorded.
async fn approve(id: &str, admin: &Admin, cx: &Context<'_>) -> Outcome {
    let a = match waiting(id, cx).await {
        Ok(a) => a,
        Err(o) => return *o,
    };
    let Some(area) = Area::parse(&a.area) else {
        return Outcome::plain(Response::error(500, "unknown kind of change"));
    };
    if a.requester == admin.name {
        return refused(
            403,
            "a change needs another administrator",
            admin,
            id,
            "self",
        );
    }
    if !admin.roles.contains(&area.role()) {
        return refused(403, "forbidden", admin, id, "role");
    }
    if a.expires < cx.now {
        let _ = cx.store.take_approval(id).await;
        return refused(410, "the approval expired", admin, id, "expired");
    }
    // Of two who decide at once, one gets it.
    let a = match cx.store.take_approval(id).await {
        Ok(Some(a)) => a,
        Ok(None) => return Outcome::plain(Response::error(409, "already decided")),
        Err(_) => return Outcome::plain(Response::error(503, "store unavailable")),
    };
    dispatch(&a.method, &a.path, &a.body, &a.requester, cx)
        .await
        .with_approval(AdminAudit::ApprovalGranted {
            admin: admin.name.clone(),
            requester: a.requester,
            id: a.id,
        })
}

/// SRV-SR-44: the requester withdraws, or another administrator with the role rejects.
async fn reject(id: &str, admin: &Admin, cx: &Context<'_>) -> Outcome {
    let a = match waiting(id, cx).await {
        Ok(a) => a,
        Err(o) => return *o,
    };
    let may = a.requester == admin.name
        || Area::parse(&a.area).is_some_and(|x| admin.roles.contains(&x.role()));
    if !may {
        return refused(403, "forbidden", admin, id, "role");
    }
    match cx.store.take_approval(id).await {
        Ok(Some(a)) => Outcome::plain(Response::json(200, &serde_json::json!({"rejected": a.id})))
            .with_approval(AdminAudit::ApprovalRejected {
                admin: admin.name.clone(),
                requester: a.requester,
                id: a.id,
            }),
        Ok(None) => Outcome::plain(Response::error(409, "already decided")),
        Err(_) => Outcome::plain(Response::error(503, "store unavailable")),
    }
}

fn in_domains(aor: &str, domains: &[String]) -> bool {
    aor.rsplit_once('@')
        .is_some_and(|(_, d)| domains.iter().any(|x| x == d))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use std::path::Path;

    fn admins() -> Vec<Admin> {
        vec![
            Admin {
                name: "reader".into(),
                fingerprint: "aa".repeat(32),
                roles: vec![Role::Read],
            },
            Admin {
                name: "operator".into(),
                fingerprint: "bb".repeat(32),
                roles: vec![Role::Read, Role::Users],
            },
            Admin {
                name: "chatadmin".into(),
                fingerprint: "dd".repeat(32),
                roles: vec![Role::Read, Role::Chat],
            },
            Admin {
                name: "security".into(),
                fingerprint: "5e".repeat(32),
                roles: vec![Role::Read, Role::System],
            },
        ]
    }

    /// SRV-SR-44: a change of the catalogue waits for a second administrator with the same
    /// role; self-approval, approval without the role and late approval are refused and
    /// recorded; rejection and withdrawal end it; each decision is taken once.
    #[test]
    fn changes_of_the_catalogue_need_a_second_administrator() {
        run(async {
            let store = Store::open_sqlite(Path::new(":memory:")).unwrap();
            let mut admins = admins();
            admins.push(Admin {
                name: "operator2".into(),
                fingerprint: "b2".repeat(32),
                roles: vec![Role::Read, Role::Users],
            });
            let domains = vec!["example.org".to_string()];
            let mut cx = Context {
                admins: &admins,
                domains: &domains,
                store: &store,
                status: Status::default(),
                now: 1_000,
                oidc: false,
                dual_control: &[Area::Users],
                approval_ttl: 3600,
                new_id: [1; 16],
            };
            let (op, op2, reader) = ("bb".repeat(32), "b2".repeat(32), "aa".repeat(32));
            let put = req(
                "PUT",
                "/v1/users/sip:bob@example.org",
                r#"{"principal":"bob@EXAMPLE.ORG"}"#,
            );
            let o = handle(&put, &op, &cx).await;
            assert_eq!(o.response.status, 202);
            assert!(!o.reload);
            assert!(
                matches!(&o.audit, Some(AdminAudit::ApprovalRequested { admin, area: "users", .. }) if admin == "operator")
            );
            assert!(store.users().await.unwrap().is_empty(), "not yet in effect");
            let id = "01".repeat(16);
            let o = handle(&req("GET", "/v1/approvals", ""), &reader, &cx).await;
            assert_eq!(body(&o)["approvals"][0]["id"], id.as_str());
            assert_eq!(body(&o)["approvals"][0]["requester"], "operator");
            let decide =
                |what: &str, id: &str| req("POST", &format!("/v1/approvals/{id}/{what}"), "");
            // The requester and an administrator without the role may not approve.
            for (fp, why) in [(&op, "self"), (&reader, "role")] {
                let o = handle(&decide("approve", &id), fp, &cx).await;
                assert_eq!(o.response.status, 403);
                assert!(
                    matches!(&o.approval_audit, Some(AdminAudit::ApprovalRefused { why: w, .. }) if *w == why)
                );
            }
            let o = handle(&decide("approve", &id), &"ff".repeat(32), &cx).await;
            assert!(matches!(
                o.audit,
                Some(AdminAudit::Denied { admin: None, .. })
            ));
            assert!(store.users().await.unwrap().is_empty());
            // A second administrator with the role: in effect, as the requester's change.
            let o = handle(&decide("approve", &id), &op2, &cx).await;
            assert_eq!(o.response.status, 200);
            assert!(o.reload);
            assert!(
                matches!(&o.audit, Some(AdminAudit::UserPut { admin, .. }) if admin == "operator")
            );
            assert!(
                matches!(&o.approval_audit, Some(AdminAudit::ApprovalGranted { admin, requester, .. }) if admin == "operator2" && requester == "operator")
            );
            assert_eq!(store.users().await.unwrap().len(), 1);
            assert_eq!(
                handle(&decide("approve", &id), &op2, &cx)
                    .await
                    .response
                    .status,
                404
            );
            // Too late: refused, and gone.
            cx.new_id = [2; 16];
            let del = req("DELETE", "/v1/users/sip:bob@example.org", "");
            assert_eq!(handle(&del, &op, &cx).await.response.status, 202);
            let late = "02".repeat(16);
            cx.now += 3601;
            let o = handle(&decide("approve", &late), &op2, &cx).await;
            assert_eq!(o.response.status, 410);
            assert!(matches!(
                &o.approval_audit,
                Some(AdminAudit::ApprovalRefused { why: "expired", .. })
            ));
            assert_eq!(
                handle(&decide("approve", &late), &op2, &cx)
                    .await
                    .response
                    .status,
                404
            );
            assert_eq!(
                store.users().await.unwrap().len(),
                1,
                "the late deletion did not happen"
            );
            // Rejected by another administrator with the role; withdrawn by the requester.
            for (n, by, status) in [(3u8, &reader, 403), (3, &op2, 200), (4, &op, 200)] {
                cx.new_id = [n; 16];
                let _ = handle(&del, &op, &cx).await;
                let id = format!("{n:02x}").repeat(16);
                let o = handle(&decide("reject", &id), by, &cx).await;
                assert_eq!(o.response.status, status);
            }
            assert!(handle(&req("GET", "/v1/approvals", ""), &reader, &cx)
                .await
                .response
                .body
                .windows(4)
                .all(|w| w != b"\"id\""));
            assert_eq!(store.users().await.unwrap().len(), 1);
            // Changes outside the catalogue take effect at once.
            cx.dual_control = &[];
            assert_eq!(handle(&del, &op, &cx).await.response.status, 204);
        });
    }

    /// SRV-SR-42: fetching or invalidating the provider's keys needs the system role; without
    /// `[oidc]` there is nothing to do; key IDs are checked; every action is audited.
    #[test]
    fn oidc_key_actions_need_the_system_role() {
        run(async {
            let store = Store::open_sqlite(Path::new(":memory:")).unwrap();
            let admins = admins();
            let domains = vec!["example.org".to_string()];
            let mut cx = Context {
                admins: &admins,
                domains: &domains,
                store: &store,
                status: Status::default(),
                now: 1,
                oidc: true,
                dual_control: &[],
                approval_ttl: 3600,
                new_id: [0; 16],
            };
            let sec = "5e".repeat(32);
            for fp in ["aa".repeat(32), "bb".repeat(32), "dd".repeat(32)] {
                let o = handle(&req("POST", OIDC_INVALIDATE, ""), &fp, &cx).await;
                assert_eq!(o.response.status, 403);
                assert_eq!(o.oidc, None);
                assert!(matches!(o.audit, Some(AdminAudit::Denied { .. })));
            }
            let o = handle(&req("POST", OIDC_REFRESH, ""), &sec, &cx).await;
            assert_eq!(
                (o.response.status, o.oidc),
                (202, Some(OidcAction::Refresh))
            );
            let o = handle(&req("POST", OIDC_INVALIDATE, ""), &sec, &cx).await;
            assert_eq!(o.oidc, Some(OidcAction::Invalidate(Vec::new())));
            let o = handle(
                &req("POST", OIDC_INVALIDATE, r#"{"kids":["k1","k2"]}"#),
                &sec,
                &cx,
            )
            .await;
            assert_eq!(
                o.oidc,
                Some(OidcAction::Invalidate(vec!["k1".into(), "k2".into()]))
            );
            assert!(matches!(&o.audit,
                Some(AdminAudit::OidcKeys { admin, action: "invalidate", kids }) if admin == "security" && kids.len() == 2));
            for bad in [r#"{"kids":[""]}"#, r#"{"other":1}"#, "not json"] {
                let o = handle(&req("POST", OIDC_INVALIDATE, bad), &sec, &cx).await;
                assert_eq!((o.response.status, o.oidc), (400, None), "{bad}");
            }
            assert_eq!(
                handle(&req("GET", OIDC_REFRESH, ""), &sec, &cx)
                    .await
                    .response
                    .status,
                404
            );
            cx.oidc = false;
            let o = handle(&req("POST", OIDC_REFRESH, ""), &sec, &cx).await;
            assert_eq!((o.response.status, o.oidc), (409, None));
        });
    }

    fn req(method: &str, path: &str, body: &str) -> Request {
        Request {
            method: method.into(),
            path: path.into(),
            body: body.as_bytes().to_vec(),
            ..Request::default()
        }
    }

    fn run<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    fn body(o: &Outcome) -> serde_json::Value {
        serde_json::from_slice(&o.response.body).unwrap()
    }

    /// SRV-SR-67: role users revokes an address's certificates (stored, audited, reloaded),
    /// also under the four-eyes rule for users; others are refused, foreign addresses too.
    #[test]
    fn certificates_are_revoked_by_the_users_role() {
        run(async {
            let store = Store::open_sqlite(Path::new(":memory:")).unwrap();
            let admins = admins();
            let domains = vec!["example.org".to_string()];
            let cx = Context {
                admins: &admins,
                domains: &domains,
                store: &store,
                status: Status::default(),
                now: 40_000_000,
                oidc: false,
                dual_control: &[Area::Users],
                approval_ttl: 3600,
                new_id: [0; 16],
            };
            let path = "/v1/users/sip%3Aalice%40example.org/certificates/revoke";
            let o = handle(&req("POST", path, ""), &"aa".repeat(32), &cx).await;
            assert_eq!(o.response.status, 403);
            assert!(!o.reload);
            let o = handle(&req("POST", path, ""), &"bb".repeat(32), &cx).await;
            assert_eq!(o.response.status, 200, "{:?}", body(&o));
            assert_eq!(body(&o)["revoked_until"], 40_000_000);
            assert!(o.reload);
            assert!(matches!(
                o.audit,
                Some(AdminAudit::CertificatesRevoked { ref admin, ref sip, until: 40_000_000 })
                    if admin == "operator" && sip == "sip:alice@example.org"
            ));
            assert_eq!(
                store.certificate_revocations().await.unwrap(),
                vec![("sip:alice@example.org".to_string(), 40_000_000)]
            );
            for bad in [
                "/v1/users/sip%3Aalice%40other.org/certificates/revoke",
                "/v1/users/alice/certificates/revoke",
            ] {
                let o = handle(&req("POST", bad, ""), &"bb".repeat(32), &cx).await;
                assert_eq!(o.response.status, 400, "{bad}");
            }
            for unknown in [
                "/v1/users//certificates/revoke",
                "/v1/users/a/b/certificates/revoke",
                "/v1/users/sip%3Aalice%40example.org/certificates",
            ] {
                let o = handle(&req("POST", unknown, ""), &"bb".repeat(32), &cx).await;
                assert_eq!(o.response.status, 404, "{unknown}");
            }
        });
    }

    #[test]
    fn roles_decide_and_refusals_are_audited() {
        run(async {
            let store = Store::open_sqlite(Path::new(":memory:")).unwrap();
            let admins = admins();
            let domains = vec!["example.org".to_string()];
            let cx = Context {
                admins: &admins,
                domains: &domains,
                store: &store,
                status: Status::default(),
                now: 1,
                oidc: false,
                dual_control: &[],
                approval_ttl: 3600,
                new_id: [0; 16],
            };
            let put = req(
                "PUT",
                "/v1/users/sip:alice@example.org",
                r#"{"principal":"alice@EXAMPLE.ORG"}"#,
            );
            // Reader may read but not change.
            let o = handle(&put, &"aa".repeat(32), &cx).await;
            assert_eq!(o.response.status, 403);
            assert!(
                matches!(o.audit, Some(AdminAudit::Denied { admin: Some(ref n), .. }) if n == "reader")
            );
            assert!(!o.reload);
            // Unknown certificate: refused, audited without a name.
            let o = handle(&req("GET", "/v1/users", ""), &"cc".repeat(32), &cx).await;
            assert_eq!(o.response.status, 403);
            assert!(matches!(
                o.audit,
                Some(AdminAudit::Denied { admin: None, .. })
            ));
            // Operator changes; the change is audited and asks for a reload.
            let o = handle(&put, &"bb".repeat(32), &cx).await;
            assert_eq!(o.response.status, 200);
            assert!(o.reload);
            assert_eq!(
                o.audit,
                Some(AdminAudit::UserPut {
                    admin: "operator".into(),
                    sip: "sip:alice@example.org".into(),
                    principal: "alice@EXAMPLE.ORG".into(),
                    enabled: true,
                })
            );
            let o = handle(&req("GET", "/v1/users", ""), &"aa".repeat(32), &cx).await;
            assert_eq!(body(&o)["users"][0]["principal"], "alice@EXAMPLE.ORG");
            // Percent-encoded path, then delete twice.
            let del = req("DELETE", "/v1/users/sip%3Aalice%40example.org", "");
            let o = handle(&del, &"bb".repeat(32), &cx).await;
            assert_eq!(o.response.status, 204);
            assert!(matches!(o.audit, Some(AdminAudit::UserDeleted { .. })));
            let o = handle(&del, &"bb".repeat(32), &cx).await;
            assert_eq!(o.response.status, 404);
        });
    }

    #[test]
    fn bad_input_is_refused() {
        run(async {
            let store = Store::open_sqlite(Path::new(":memory:")).unwrap();
            let admins = admins();
            let domains = vec!["example.org".to_string()];
            let cx = Context {
                admins: &admins,
                domains: &domains,
                store: &store,
                status: Status::default(),
                now: 1,
                oidc: false,
                dual_control: &[],
                approval_ttl: 3600,
                new_id: [0; 16],
            };
            let op = "bb".repeat(32);
            for (path, body) in [
                ("/v1/users/sip:alice@other.org", r#"{"principal":"a@R"}"#),
                ("/v1/users/alice", r#"{"principal":"a@R"}"#),
                ("/v1/users/sip:alice@example.org", r#"{"principal":"a"}"#),
                (
                    "/v1/users/sip:alice@example.org",
                    r#"{"principal":"a@R","admin":true}"#,
                ),
                ("/v1/users/sip:alice@example.org", "not json"),
                ("/v1/users/%zz", r#"{"principal":"a@R"}"#),
            ] {
                let o = handle(&req("PUT", path, body), &op, &cx).await;
                assert_eq!(o.response.status, 400, "{path} {body}");
                assert!(!o.reload);
            }
            assert_eq!(
                handle(&req("GET", "/v1/other", ""), &op, &cx)
                    .await
                    .response
                    .status,
                404
            );
            assert_eq!(
                handle(&req("POST", "/v1/users", ""), &op, &cx)
                    .await
                    .response
                    .status,
                404
            );
            assert!(store.users().await.unwrap().is_empty());
        });
    }

    #[test]
    fn rooms_need_the_chat_role_and_are_checked() {
        run(async {
            let store = Store::open_sqlite(Path::new(":memory:")).unwrap();
            let admins = admins();
            let domains = vec!["example.org".to_string()];
            let cx = Context {
                admins: &admins,
                domains: &domains,
                store: &store,
                status: Status::default(),
                now: 1_800_000_000,
                oidc: false,
                dual_control: &[],
                approval_ttl: 3600,
                new_id: [0; 16],
            };
            let path = "/v1/rooms/AAAAAAAA-bbbb-cccc-dddd-eeeeeeeeeeee";
            let put = r#"{"domain":"Example.org","name":" Team ","managers":["sip:Alice@example.org"],
                "members":["sip:bob@example.org","sip:bob@example.org"],"behavior":"auditorium"}"#;
            // The user administrator may not touch rooms.
            let o = handle(&req("PUT", path, put), &"bb".repeat(32), &cx).await;
            assert_eq!(o.response.status, 403);
            let chat = "dd".repeat(32);
            let o = handle(&req("PUT", path, put), &chat, &cx).await;
            assert_eq!(
                o.response.status,
                200,
                "{:?}",
                String::from_utf8_lossy(&o.response.body)
            );
            assert!(o.rooms && !o.reload);
            assert_eq!(
                o.audit,
                Some(AdminAudit::RoomPut {
                    admin: "chatadmin".into(),
                    guid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
                    domain: "example.org".into(),
                    users: 2,
                })
            );
            let o = handle(&req("GET", "/v1/rooms", ""), &"aa".repeat(32), &cx).await;
            let r = &body(&o)["rooms"][0];
            assert_eq!(r["name"], "Team");
            assert_eq!(r["behavior"], "AUDITORIUM");
            assert_eq!(r["members"], serde_json::json!(["sip:bob@example.org"]));
            assert_eq!(r["managers"], serde_json::json!(["sip:alice@example.org"]));
            // The same name in the domain under another GUID.
            let other = "/v1/rooms/11111111-2222-3333-4444-555555555555";
            let o = handle(
                &req("PUT", other, r#"{"domain":"example.org","name":"team"}"#),
                &chat,
                &cx,
            )
            .await;
            assert_eq!(o.response.status, 409);
            for (p, b) in [
                ("/v1/rooms/x", r#"{"domain":"example.org","name":"A"}"#),
                (other, r#"{"domain":"other.org","name":"A"}"#),
                (
                    other,
                    r#"{"domain":"example.org","name":"A","members":["sip:x@other.org"]}"#,
                ),
                (
                    other,
                    r#"{"domain":"example.org","name":"A","behavior":"stage"}"#,
                ),
                (other, r#"{"domain":"example.org","name":""}"#),
                (other, r#"{"domain":"example.org","name":"A","owner":"x"}"#),
            ] {
                let o = handle(&req("PUT", p, b), &chat, &cx).await;
                assert_eq!(o.response.status, 400, "{p} {b}");
                assert!(!o.rooms);
            }
            let o = handle(&req("DELETE", path, ""), &chat, &cx).await;
            assert_eq!(o.response.status, 204);
            assert!(matches!(o.audit, Some(AdminAudit::RoomDeleted { .. })) && o.rooms);
            let o = handle(&req("DELETE", path, ""), &chat, &cx).await;
            assert_eq!(o.response.status, 404);
        });
    }

    #[test]
    fn status_and_metrics_carry_no_identities() {
        run(async {
            let store = Store::open_sqlite(Path::new(":memory:")).unwrap();
            let admins = admins();
            let domains = vec!["example.org".to_string()];
            let status = Status {
                version: "0.1.0".into(),
                connections: 3,
                counters: Counters {
                    sign_ins: 7,
                    ..Counters::default()
                },
                sip_response_drops: vec![("INVITE".into(), "no_transaction".into(), 2)],
                quality: {
                    use commscraft_core_qoe::{Received, Stream, Totals};
                    let mut t = Totals::default();
                    t.add(&Received::Report(vec![Stream {
                        inbound: true,
                        jitter_ms: Some(12),
                        loss_ppm: Some(3_000),
                        rtt_ms: Some(600),
                    }]));
                    t.add(&Received::Rating(4));
                    t
                },
                ..Status::default()
            };
            let cx = Context {
                admins: &admins,
                domains: &domains,
                store: &store,
                status,
                now: 1,
                oidc: false,
                dual_control: &[],
                approval_ttl: 3600,
                new_id: [0; 16],
            };
            let o = handle(&req("GET", "/metrics", ""), &"aa".repeat(32), &cx).await;
            let text = String::from_utf8(o.response.body).unwrap();
            assert!(text.contains("commscraft_sign_ins_total 7\n"));
            assert!(text.contains("commscraft_connections 3\n"));
            assert!(text.contains("commscraft_cluster_nodes_up 0\n"));
            assert!(text.contains(
                "commscraft_sip_responses_dropped_total{method=\"INVITE\",reason=\"no_transaction\"} 2\n"
            ));
            // SRV-SR-58: quality figures as counts and histograms (cumulative buckets).
            assert!(text.contains("commscraft_qoe_reports_total 1\n"));
            assert!(text.contains("commscraft_qoe_ratings_total{stars=\"4\"} 1\n"));
            assert!(text.contains("commscraft_qoe_ratings_total{stars=\"5\"} 0\n"));
            assert!(text.contains("# TYPE commscraft_qoe_jitter_milliseconds histogram\n"));
            assert!(text.contains("commscraft_qoe_jitter_milliseconds_bucket{le=\"10\"} 0\n"));
            assert!(text.contains("commscraft_qoe_jitter_milliseconds_bucket{le=\"20\"} 1\n"));
            assert!(text.contains("commscraft_qoe_jitter_milliseconds_bucket{le=\"+Inf\"} 1\n"));
            assert!(text.contains("commscraft_qoe_loss_ppm_bucket{le=\"5000\"} 1\n"));
            assert!(text.contains("commscraft_qoe_round_trip_milliseconds_bucket{le=\"500\"} 0\n"));
            assert!(text.contains("commscraft_qoe_round_trip_milliseconds_sum 600\n"));
            assert!(text.ends_with("# EOF\n"));
            assert!(!text.contains('@'));
            let o = handle(&req("GET", "/v1/status", ""), &"aa".repeat(32), &cx).await;
            assert_eq!(body(&o)["counters"]["sign_ins"], 7);
        });
    }

    /// SRV-SR-30: a node without a store (edge, relay) shows status and metrics to readers only
    /// and nothing else.
    #[test]
    fn without_a_store_only_status_and_metrics_for_readers() {
        let admins = admins();
        let status = Status {
            edge_tunnels: 2,
            edge_clients: 5,
            counters: Counters {
                edge_refused: 3,
                ..Counters::default()
            },
            ..Status::default()
        };
        let o = handle_status(
            &req("GET", "/metrics", ""),
            &"aa".repeat(32),
            &admins,
            &status,
        );
        let text = String::from_utf8(o.response.body).unwrap();
        assert!(text.contains("commscraft_edge_tunnels 2\n"), "{text}");
        assert!(text.contains("commscraft_edge_clients 5\n"));
        assert!(text.contains("commscraft_edge_refused_total 3\n"));
        let o = handle_status(
            &req("GET", "/v1/status", ""),
            &"AA".repeat(32),
            &admins,
            &status,
        );
        assert_eq!(body(&o)["edge_tunnels"], 2);
        let o = handle_status(
            &req("GET", "/metrics", ""),
            &"ee".repeat(32),
            &admins,
            &status,
        );
        assert_eq!(o.response.status, 403);
        assert!(matches!(
            o.audit,
            Some(AdminAudit::Denied { admin: None, .. })
        ));
        for (m, p) in [
            ("GET", "/v1/users"),
            ("PUT", "/v1/users/x"),
            ("POST", "/metrics"),
        ] {
            let o = handle_status(&req(m, p, ""), &"bb".repeat(32), &admins, &status);
            assert_eq!(o.response.status, 404, "{m} {p}");
        }
    }
}
