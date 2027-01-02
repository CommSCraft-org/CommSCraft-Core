//! Log and audit output as JSON lines on standard output (collected by journald), hash-chained
//! (`commscraft-core-audit`, SRV-SR-14). The last chain value is kept in
//! `$STATE_DIRECTORY/audit-chain` (systemd `StateDirectory=`) so that the next run continues it.
//!
//! SRV-SR-10: only identities, reasons, addresses and times – never tokens, keys, signatures
//! or message content. GS++ DET.3.1.1: what, when, where.

use commscraft_core_audit::{parse_state, Anchor, Chain};
use commscraft_core_auth::ConnId;
use commscraft_core_frontend::AuditEvent;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

struct Writer {
    chain: Chain,
    state: Option<PathBuf>,
}

static WRITER: Mutex<Option<Writer>> = Mutex::new(None);

/// GS++ DET.3.1.1 (where): this node's id, named in every line from the chain's start on (the
/// configuration is read before it; only the line of a configuration error names none).
static NODE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Names `node` in every later line (once per process; a second call changes nothing).
pub fn set_node(node: &str) {
    let _ = NODE.set(node.to_string());
}

/// SRV-SR-45: failures of the log output and of the state file, and whether the last line
/// could not be written (the node then reports not ready).
static WRITE_FAILURES: AtomicU64 = AtomicU64::new(0);
static STATE_FAILURES: AtomicU64 = AtomicU64::new(0);

/// Counts a failure; `true` for the first and then every 1000th (reported, not every one).
fn once_in_1000(failures: &AtomicU64) -> bool {
    failures
        .fetch_add(1, Ordering::Relaxed)
        .is_multiple_of(1000)
}
static FAILING: AtomicBool = AtomicBool::new(false);

/// SRV-SR-45: the audit output's health.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Health {
    pub write_failures: u64,
    pub state_failures: u64,
    /// The last line could not be written.
    pub failing: bool,
}

pub fn health() -> Health {
    Health {
        write_failures: WRITE_FAILURES.load(Ordering::Relaxed),
        state_failures: STATE_FAILURES.load(Ordering::Relaxed),
        failing: FAILING.load(Ordering::Relaxed),
    }
}

/// SRV-SR-45: where this run's chain stands (none before the chain starts).
pub fn anchor() -> Option<Anchor> {
    WRITER
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|w| w.chain.anchor()))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Writes the last chain value: a temporary file, then rename (no torn state).
fn save(path: &PathBuf, value: &str) -> bool {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, format!("{value}\n")).is_ok() && std::fs::rename(&tmp, path).is_ok()
}

/// Starts the chain of this run (once, before the first line).
pub fn init() {
    let state = std::env::var_os("STATE_DIRECTORY")
        .and_then(|d| std::env::split_paths(&d).next())
        .map(|d| d.join("audit-chain"));
    let previous = state
        .as_ref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| parse_state(&s));
    let (chain, first) = Chain::start(previous, unix_now());
    let w = Writer { chain, state };
    let _ = emit(&first, &w);
    // SRV-SR-64: the run's first record too, so that the SIEM links the runs.
    crate::syslog::forward("chain-start", first);
    if let Ok(mut g) = WRITER.lock() {
        *g = Some(w);
    }
}

/// Writes a sealed line and the state; returns whether the state file failed for the first
/// time in 1000 (to be warned about once the writer is free again).
fn emit(line: &str, w: &Writer) -> bool {
    let mut out = std::io::stdout().lock();
    let written = writeln!(out, "{line}").and_then(|()| out.flush()).is_ok();
    drop(out);
    if written {
        FAILING.store(false, Ordering::Relaxed);
    } else {
        FAILING.store(true, Ordering::Relaxed);
        // Standard output is gone: tell standard error, once in 1000.
        if once_in_1000(&WRITE_FAILURES) {
            let _ = writeln!(
                std::io::stderr(),
                "commscraft-core: audit lines cannot be written; the node reports not ready"
            );
        }
    }
    match &w.state {
        Some(p) if !save(p, &w.chain.last()) => once_in_1000(&STATE_FAILURES),
        _ => false,
    }
}

/// JSON string escaping (RFC 8259 §7).
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// The line without its closing brace (the chain adds `seq` and `chain`).
fn open_line(ts: u64, kind: &str, node: Option<&str>, fields: &[(&str, String)]) -> String {
    let mut s = format!("{{\"ts\":{ts},\"type\":\"{kind}\"");
    if let Some(node) = node {
        s.push_str(&format!(",\"node\":\"{}\"", escape(node)));
    }
    for (k, v) in fields {
        s.push_str(&format!(",\"{k}\":\"{}\"", escape(v)));
    }
    s
}

pub fn line(kind: &str, fields: &[(&str, String)]) {
    let mut s = open_line(unix_now(), kind, NODE.get().map(String::as_str), fields);
    #[cfg(test)]
    if tests::capture(&s) {
        return;
    }
    // One lock for sealing and writing keeps the order of the chain and of the output equal.
    let Ok(mut g) = WRITER.lock() else {
        return;
    };
    match g.as_mut() {
        Some(w) => {
            let sealed = w.chain.seal(&s);
            let state_failed = emit(&sealed, w);
            // SRV-SR-64: the same sealed line to the SIEM, in the chain's order.
            crate::syslog::forward(kind, sealed);
            if state_failed {
                drop(g);
                // SRV-SR-45: a controlled warning; the next run would not continue the chain.
                line(
                    "warn",
                    &[(
                        "msg",
                        "audit: the chain state file cannot be written; a restart will show a gap"
                            .to_string(),
                    )],
                );
            }
        }
        None => {
            // Before the chain starts (command-line use): unchained.
            s.push('}');
            let _ = writeln!(std::io::stdout().lock(), "{s}");
        }
    }
}

pub fn info(msg: &str) {
    line("info", &[("msg", msg.to_string())]);
}

pub fn warn(msg: &str) {
    line("warn", &[("msg", msg.to_string())]);
}

pub fn fatal(msg: &str) {
    line("fatal", &[("msg", msg.to_string())]);
}

pub fn conn_of(a: &AuditEvent) -> Option<ConnId> {
    match a {
        AuditEvent::SignedIn { conn, .. }
        | AuditEvent::Rejected { conn, .. }
        | AuditEvent::Registered { conn, .. }
        | AuditEvent::Redirected { conn, .. }
        | AuditEvent::RelayIssued { conn, .. }
        | AuditEvent::RelayRefused { conn, .. }
        | AuditEvent::QualityRefused { conn, .. }
        | AuditEvent::E2eeCredential { conn, .. }
        | AuditEvent::SessionRevoked { conn, .. }
        | AuditEvent::PeerRefused { conn, .. } => Some(*conn),
        AuditEvent::Blocked { conn, .. } => *conn,
        AuditEvent::Unregistered { .. } | AuditEvent::Conference(_) => None,
    }
}

pub fn event(a: &AuditEvent, peer: Option<SocketAddr>) {
    let peer = peer.map_or(String::new(), |p| p.to_string());
    match a {
        AuditEvent::SignedIn { aor, principal, .. } => line(
            "audit",
            &[
                ("event", "sign-in".into()),
                ("aor", aor.clone()),
                ("principal", principal.clone()),
                ("peer", peer),
            ],
        ),
        AuditEvent::Rejected {
            reason, principal, ..
        } => line(
            "audit",
            &[
                ("event", "rejected".into()),
                ("reason", format!("{reason:?}")),
                ("principal", principal.clone().unwrap_or_default()),
                ("peer", peer),
            ],
        ),
        AuditEvent::Blocked { subject, until, .. } => line(
            "audit",
            &[
                ("event", "blocked".into()),
                ("subject", subject.clone()),
                ("until", until.to_string()),
                ("peer", peer),
            ],
        ),
        AuditEvent::Registered { aor, instance, .. } => line(
            "audit",
            &[
                ("event", "registered".into()),
                ("aor", aor.clone()),
                ("instance", instance.clone()),
                ("peer", peer),
            ],
        ),
        AuditEvent::SessionRevoked { aor, .. } => line(
            "audit",
            &[
                ("event", "session-revoked".into()),
                ("aor", aor.clone()),
                ("peer", peer),
            ],
        ),
        AuditEvent::PeerRefused { what, aor, .. } => line(
            "audit",
            &[
                ("event", "peer-refused".into()),
                ("what", (*what).into()),
                ("aor", aor.clone()),
                ("peer", peer),
            ],
        ),
        AuditEvent::Unregistered { aor, instance, why } => line(
            "audit",
            &[
                ("event", "unregistered".into()),
                ("aor", aor.clone()),
                ("instance", instance.clone()),
                ("why", (*why).to_string()),
            ],
        ),
        AuditEvent::Redirected { aor, to, .. } => line(
            "audit",
            &[
                ("event", "redirected".into()),
                ("aor", aor.clone()),
                ("to", to.clone()),
                ("peer", peer),
            ],
        ),
        // SRV-SR-24: who got relay tokens and for how long; never the token.
        AuditEvent::RelayIssued {
            aor,
            count,
            minutes,
            ..
        } => line(
            "audit",
            &[
                ("event", "relay-token".into()),
                ("aor", aor.clone()),
                ("count", count.to_string()),
                ("minutes", minutes.to_string()),
                ("peer", peer),
            ],
        ),
        // SRV-SR-53: who got a member credential, or was refused one; never key or credential.
        AuditEvent::E2eeCredential { aor, issued, .. } => line(
            "audit",
            &[
                (
                    "event",
                    if *issued {
                        "e2ee-credential"
                    } else {
                        "e2ee-credential-refused"
                    }
                    .into(),
                ),
                ("aor", aor.clone()),
                ("peer", peer),
            ],
        ),
        // SRV-SR-58: a quality report or rating refused, with its code; never its content.
        AuditEvent::QualityRefused { aor, code, .. } => line(
            "audit",
            &[
                ("event", "quality-report-refused".into()),
                ("aor", aor.clone()),
                ("code", code.to_string()),
                ("peer", peer),
            ],
        ),
        // SRV-SR-24: why a relay token was refused; never the token.
        AuditEvent::RelayRefused { aor, why, .. } => line(
            "audit",
            &[
                ("event", "relay-refused".into()),
                ("aor", aor.clone()),
                ("why", (*why).to_string()),
                ("peer", peer),
            ],
        ),
        // SRV-SR-09: conferences created and ended, meetings scheduled, changed, deleted and
        // expired, refused requests; never message content, subjects or invitees.
        AuditEvent::Conference(c) => {
            use commscraft_core_conf::Audit;
            match c {
                Audit::Created {
                    organizer,
                    conference,
                } => line(
                    "audit",
                    &[
                        ("event", "conference-created".into()),
                        ("organizer", organizer.clone()),
                        ("conference", conference.clone()),
                    ],
                ),
                Audit::Ended {
                    organizer,
                    conference,
                    why,
                } => line(
                    "audit",
                    &[
                        ("event", "conference-ended".into()),
                        ("organizer", organizer.clone()),
                        ("conference", conference.clone()),
                        ("why", (*why).to_string()),
                    ],
                ),
                Audit::Control {
                    organizer,
                    conference,
                    by,
                    action,
                    user,
                } => line(
                    "audit",
                    &[
                        ("event", "conference-control".into()),
                        ("organizer", organizer.clone()),
                        ("conference", conference.clone()),
                        ("by", by.clone()),
                        ("action", (*action).to_string()),
                        ("user", user.clone().unwrap_or_default()),
                    ],
                ),
                Audit::RoomChanged { aor, room } => line(
                    "audit",
                    &[
                        ("event", "room-changed".into()),
                        ("aor", aor.clone()),
                        ("room", room.clone()),
                    ],
                ),
                Audit::NotStored { aor, what } => line(
                    "audit",
                    &[
                        ("event", "change-not-stored".into()),
                        ("aor", aor.clone()),
                        ("what", (*what).into()),
                    ],
                ),
                Audit::ChatRefused { aor, room, why } => line(
                    "audit",
                    &[
                        ("event", "chat-refused".into()),
                        ("aor", aor.clone()),
                        ("room", room.clone()),
                        ("why", (*why).to_string()),
                    ],
                ),
                Audit::Meeting {
                    organizer,
                    conference,
                    action,
                } => line(
                    "audit",
                    &[
                        ("event", "meeting".into()),
                        ("organizer", organizer.clone()),
                        ("conference", conference.clone()),
                        ("action", (*action).to_string()),
                    ],
                ),
                Audit::Refused {
                    aor,
                    conference,
                    why,
                } => line(
                    "audit",
                    &[
                        ("event", "conference-refused".into()),
                        ("aor", aor.clone()),
                        ("conference", conference.clone()),
                        ("why", (*why).to_string()),
                    ],
                ),
                Audit::Av {
                    aor,
                    conference,
                    why,
                } => line(
                    "audit",
                    &[
                        ("event", "conference-audio".into()),
                        ("aor", aor.clone()),
                        ("conference", conference.clone()),
                        ("why", (*why).to_string()),
                    ],
                ),
            }
        }
    }
}

/// The certificate service (SRV-SR-18): every issue and refusal.
pub fn certificate(a: &commscraft_core_web::certprov::CertAudit, peer: SocketAddr) {
    use commscraft_core_web::certprov::CertAudit;
    let peer = peer.to_string();
    match a {
        CertAudit::Issued {
            principal,
            entity,
            device,
            serial,
        } => line(
            "audit",
            &[
                ("event", "certificate-issued".into()),
                ("principal", principal.clone()),
                ("aor", format!("sip:{entity}")),
                ("device", device.clone()),
                ("serial", serial.clone()),
                ("peer", peer),
            ],
        ),
        CertAudit::Refused {
            principal,
            entity,
            code,
        } => line(
            "audit",
            &[
                ("event", "certificate-refused".into()),
                ("principal", principal.clone()),
                ("aor", format!("sip:{entity}")),
                ("reason", (*code).into()),
                ("peer", peer),
            ],
        ),
    }
}

/// Admin API actions (OPS.1.1.5: every administrative change is logged with its author).
pub fn admin(a: &commscraft_core_web::admin::AdminAudit, peer: SocketAddr) {
    use commscraft_core_web::admin::AdminAudit;
    let peer = peer.to_string();
    match a {
        AdminAudit::UserPut {
            admin,
            sip,
            principal,
            enabled,
        } => line(
            "audit",
            &[
                ("event", "admin-user-put".into()),
                ("admin", admin.clone()),
                ("aor", sip.clone()),
                ("principal", principal.clone()),
                ("enabled", enabled.to_string()),
                ("peer", peer),
            ],
        ),
        AdminAudit::RoomPut {
            admin,
            guid,
            domain,
            users,
        } => line(
            "audit",
            &[
                ("event", "admin-room-put".into()),
                ("admin", admin.clone()),
                ("room", guid.clone()),
                ("domain", domain.clone()),
                ("users", users.to_string()),
                ("peer", peer),
            ],
        ),
        AdminAudit::ApprovalRequested {
            admin,
            id,
            area,
            method,
            path,
        } => line(
            "audit",
            &[
                ("event", "admin-approval-requested".into()),
                ("admin", admin.clone()),
                ("approval", id.clone()),
                ("area", (*area).into()),
                ("method", method.clone()),
                ("path", path.clone()),
                ("peer", peer),
            ],
        ),
        AdminAudit::ApprovalGranted {
            admin,
            requester,
            id,
        } => line(
            "audit",
            &[
                ("event", "admin-approval-granted".into()),
                ("admin", admin.clone()),
                ("requester", requester.clone()),
                ("approval", id.clone()),
                ("peer", peer),
            ],
        ),
        AdminAudit::ApprovalRejected {
            admin,
            requester,
            id,
        } => line(
            "audit",
            &[
                ("event", "admin-approval-rejected".into()),
                ("admin", admin.clone()),
                ("requester", requester.clone()),
                ("approval", id.clone()),
                ("peer", peer),
            ],
        ),
        AdminAudit::ApprovalRefused { admin, id, why } => line(
            "audit",
            &[
                ("event", "admin-approval-refused".into()),
                ("admin", admin.clone()),
                ("approval", id.clone()),
                ("why", (*why).into()),
                ("peer", peer),
            ],
        ),
        AdminAudit::OidcKeys {
            admin,
            action,
            kids,
        } => line(
            "audit",
            &[
                ("event", "admin-oidc-keys".into()),
                ("admin", admin.clone()),
                ("action", (*action).into()),
                (
                    "keys",
                    if kids.is_empty() && *action == "invalidate" {
                        "all".into()
                    } else {
                        kids.join(",")
                    },
                ),
                ("peer", peer),
            ],
        ),
        AdminAudit::RoomDeleted { admin, guid } => line(
            "audit",
            &[
                ("event", "admin-room-deleted".into()),
                ("admin", admin.clone()),
                ("room", guid.clone()),
                ("peer", peer),
            ],
        ),
        AdminAudit::CertificatesRevoked { admin, sip, until } => line(
            "audit",
            &[
                ("event", "admin-certificates-revoked".into()),
                ("admin", admin.clone()),
                ("aor", sip.clone()),
                ("until", until.to_string()),
                ("peer", peer),
            ],
        ),
        AdminAudit::UserDeleted { admin, sip } => line(
            "audit",
            &[
                ("event", "admin-user-deleted".into()),
                ("admin", admin.clone()),
                ("aor", sip.clone()),
                ("peer", peer),
            ],
        ),
        AdminAudit::Denied {
            admin,
            method,
            path,
        } => line(
            "audit",
            &[
                ("event", "admin-denied".into()),
                ("admin", admin.clone().unwrap_or_default()),
                ("method", method.clone()),
                ("path", path.clone()),
                ("peer", peer),
            ],
        ),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::escape;
    use std::cell::RefCell;

    thread_local! {
        static CAPTURED: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
    }

    /// In tests: keeps the line instead of writing it, while a capture runs on this thread.
    pub(super) fn capture(line: &str) -> bool {
        CAPTURED.with(|c| match c.borrow_mut().as_mut() {
            Some(v) => {
                v.push(line.to_string());
                true
            }
            None => false,
        })
    }

    /// Runs `f` and returns the audit lines it wrote.
    pub(crate) fn captured(f: impl FnOnce()) -> Vec<String> {
        CAPTURED.with(|c| *c.borrow_mut() = Some(Vec::new()));
        f();
        CAPTURED.with(|c| c.borrow_mut().take().unwrap_or_default())
    }

    /// The node id follows the type, before the fields; without a cluster, no node.
    #[test]
    fn lines_name_the_node() {
        let f = [("event", "sign-in".to_string())];
        assert_eq!(
            super::open_line(7, "audit", Some("fe-2"), &f),
            r#"{"ts":7,"type":"audit","node":"fe-2","event":"sign-in""#
        );
        assert_eq!(
            super::open_line(7, "audit", None, &f),
            r#"{"ts":7,"type":"audit","event":"sign-in""#
        );
    }

    #[test]
    fn control_characters_and_quotes_are_escaped() {
        assert_eq!(escape("a\"b\\c\n\u{1}"), "a\\\"b\\\\c\\u000a\\u0001");
    }
}
