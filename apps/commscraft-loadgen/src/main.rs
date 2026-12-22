//! Load generator: many CommSCraft endpoints – each the client's own session engine
//! (`commscraft-session`, the same code the CommSCraft client runs) on its own TLS connection –
//! against one CommsCraft Server. Plan §6 (5): sign-in wave, presence fan-out, IM rate.
//!
//! Scenario per endpoint i of N (times from the start, `rate` endpoints per second):
//! 1. sign in at i/rate (NTLM test mode or Kerberos is the server's choice; the load users sign
//!    in with NTLM because the lab has no keytabs for thousands of users – the authentication
//!    cost of Kerberos is measured separately);
//! 2. after all signed in: watch the presence of the next `watch` endpoints;
//! 3. set the own state to Busy at i/rate in the status phase; the watchers measure how long
//!    the change takes to reach them;
//! 4. send one IM to endpoint i+1 at i/rate in the IM phase; the receiver measures the delay;
//! 5. stay signed in for `hold` seconds (keep-alives, refreshes), then sign out.
//!
//! Several front-end nodes: `--server` may be given more than once (like several DNS SRV
//! targets; endpoint i starts at entry i mod n); a signed redirect to the user's home node is
//! followed (node names mapped with `--resolve HOST=IP:PORT` where the lab has no DNS for them).
//! With `--reconnect`, an endpoint whose connection is lost or whose registration the server
//! ends (node failure, draining) signs in again after a random 0 … `--reconnect-spread` seconds,
//! at the next entry; the time from the loss to the new registration is measured, and the
//! presence subscriptions and the own state are restored.
//! `LOADGEN_DEBUG=1` prints, per incomplete watcher, the endpoints whose change it missed, and
//! per endpoint that got no IM the conversation requests and answers it saw (`=2`: for every
//! endpoint).
//! Acceptance: the run ends with exit code 1 if an IM was lost, a watcher missed a change or
//! an endpoint failed.
//!
//! Only for the operator's own lab: `--authorized` is required. Passwords come from a file and
//! are never printed.

use commscraft_register::{Config as RegConfig, Password, Random, Registrar};
use commscraft_session::{Command, Config as SessionConfig, Engine, Event, Output};
use commscraft_sip_msg::{Limits, StreamDecoder};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// TCP connect and TLS handshake, each.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

struct OsRandom;

impl Random for OsRandom {
    fn fill(&mut self, buf: &mut [u8]) {
        if getrandom::fill(buf).is_err() {
            // No randomness: the endpoint must not run with predictable values.
            buf.fill(0);
            std::process::exit(2);
        }
    }
}

/// A SIP server to connect to: the host name is the TLS name; the address comes from
/// `--resolve` (lab without DNS for the node names) or from DNS.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Target {
    host: String,
    port: u16,
}

#[derive(Clone)]
struct Args {
    /// Entry servers (several = like several DNS SRV targets): endpoint i starts at entry
    /// i mod n and tries the next one after a failure.
    servers: Vec<Target>,
    /// HOST → address, for the entry servers and for redirect targets.
    resolve: std::collections::HashMap<String, std::net::SocketAddr>,
    ca: String,
    domain: String,
    ntlm_domain: String,
    prefix: String,
    first: usize,
    count: usize,
    rate: f64,
    watch: usize,
    hold: u64,
    /// Sign in again after a lost connection or a deregistration (node failure, draining).
    reconnect: bool,
    /// Random delay before signing in again: 0 … `spread` seconds.
    spread: f64,
    password: zeroize::Zeroizing<String>,
}

const USAGE: &str = "usage: commscraft-loadgen --server HOST[:PORT] [--server …] \
[--resolve HOST=IP:PORT …] --ca PEM --domain SIPDOMAIN --ntlm-domain NETBIOS --password-file FILE \
[--prefix load] [--first 1] [--count 100] [--rate 20] [--watch 10] [--hold 60] \
[--reconnect [--reconnect-spread 10]] --authorized";

fn target(s: &str) -> Result<Target, String> {
    let (host, port) = match s.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().map_err(|_| format!("{s}: port"))?),
        None => (s, 5061),
    };
    if host.is_empty() {
        return Err(format!("{s}: host"));
    }
    Ok(Target {
        host: host.to_ascii_lowercase(),
        port,
    })
}

fn resolve_entry(s: &str) -> Result<(String, std::net::SocketAddr), String> {
    let (h, addr) = s.split_once('=').ok_or("--resolve HOST=IP:PORT")?;
    let addr = addr.parse().map_err(|_| "--resolve HOST=IP:PORT")?;
    Ok((h.to_ascii_lowercase(), addr))
}

fn args() -> Result<Args, String> {
    let mut a = std::env::args().skip(1);
    let mut servers = Vec::new();
    let mut resolve = std::collections::HashMap::new();
    let mut ca = None;
    let mut domain = None;
    let mut ntlm_domain = None;
    let mut password_file = None;
    let mut prefix = "load".to_string();
    let (mut first, mut count, mut rate, mut watch, mut hold) =
        (1usize, 100usize, 20.0f64, 10usize, 60u64);
    let (mut reconnect, mut spread) = (false, 10.0f64);
    let mut authorized = false;
    while let Some(k) = a.next() {
        let mut v = || a.next().ok_or(format!("{k} needs a value"));
        match k.as_str() {
            "--server" => servers.push(target(&v()?)?),
            "--resolve" => {
                let (h, addr) = resolve_entry(&v()?)?;
                resolve.insert(h, addr);
            }
            "--ca" => ca = Some(v()?),
            "--domain" => domain = Some(v()?),
            "--ntlm-domain" => ntlm_domain = Some(v()?),
            "--password-file" => password_file = Some(v()?),
            "--prefix" => prefix = v()?,
            "--first" => first = v()?.parse().map_err(|_| "--first")?,
            "--count" => count = v()?.parse().map_err(|_| "--count")?,
            "--rate" => rate = v()?.parse().map_err(|_| "--rate")?,
            "--watch" => watch = v()?.parse().map_err(|_| "--watch")?,
            "--hold" => hold = v()?.parse().map_err(|_| "--hold")?,
            "--reconnect" => reconnect = true,
            "--reconnect-spread" => spread = v()?.parse().map_err(|_| "--reconnect-spread")?,
            "--authorized" => authorized = true,
            _ => return Err(USAGE.into()),
        }
    }
    if !authorized {
        return Err("--authorized: only against your own lab".into());
    }
    if count == 0 || count > 50_000 || !(0.1..=5000.0).contains(&rate) || watch >= count.max(1) {
        return Err("--count 1..50000, --rate 0.1..5000, --watch below --count".into());
    }
    if !(0.0..=600.0).contains(&spread) {
        return Err("--reconnect-spread 0..600".into());
    }
    if servers.is_empty() || servers.len() > 64 {
        return Err(USAGE.into());
    }
    let pw_path = password_file.ok_or(USAGE)?;
    let pw = std::fs::read_to_string(&pw_path).map_err(|e| format!("{pw_path}: {e}"))?;
    Ok(Args {
        servers,
        resolve,
        ca: ca.ok_or(USAGE)?,
        domain: domain.ok_or(USAGE)?,
        ntlm_domain: ntlm_domain.ok_or(USAGE)?,
        prefix,
        first,
        count,
        rate,
        watch,
        hold,
        reconnect,
        spread,
        password: zeroize::Zeroizing::new(pw.trim_end_matches(['\r', '\n']).to_string()),
    })
}

/// Latencies in milliseconds, and counters.
#[derive(Default)]
struct Stats {
    sign_in: Vec<u64>,
    presence: Vec<u64>,
    im: Vec<u64>,
    /// From the loss of a registration (connection lost, deregistered) to the next one.
    re_sign_in: Vec<u64>,
    /// Registrations lost while the run was on.
    lost: usize,
    /// Redirects to the home node followed.
    redirects: usize,
    failures: Vec<String>,
    /// Error answers of the server (by method, status and diagnostic) and of the endpoints.
    errors: std::collections::BTreeMap<String, usize>,
    /// Why registrations were lost.
    lost_why: std::collections::BTreeMap<String, usize>,
    /// Watchers that did not see every watched endpoint turn Busy.
    incomplete_watchers: usize,
}

struct Shared {
    args: Args,
    start: Instant,
    /// When endpoint i set Busy (ms since start; 0 = not yet).
    busy_at: Vec<AtomicU64>,
    signed_in: AtomicUsize,
    stats: Mutex<Stats>,
}

impl Shared {
    fn ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
    fn record(&self, f: impl FnOnce(&mut Stats)) {
        if let Ok(mut s) = self.stats.lock() {
            f(&mut s);
        }
    }
    fn user(&self, i: usize) -> String {
        format!("{}{:05}", self.args.prefix, self.args.first + i)
    }
    fn aor(&self, i: usize) -> String {
        format!("sip:{}@{}", self.user(i), self.args.domain)
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Phase start times in seconds from the start.
struct Plan {
    wave: f64,
    watch_at: f64,
    status_at: f64,
    im_at: f64,
    end_at: f64,
}

fn plan(a: &Args) -> Plan {
    // usize → f64 is exact below 2^53.
    let wave = a.count as f64 / a.rate;
    let watch_at = wave + 10.0;
    let status_at = watch_at + 10.0 + a.watch as f64 * a.count as f64 / 2000.0;
    let im_at = status_at + wave + 10.0;
    let end_at = im_at + wave + 10.0 + a.hold as f64;
    Plan {
        wave,
        watch_at,
        status_at,
        im_at,
        end_at,
    }
}

async fn endpoint(i: usize, shared: Arc<Shared>, tls: Arc<rustls::ClientConfig>) {
    if let Err(e) = run(i, &shared, tls).await {
        shared.record(|s| s.failures.push(format!("{}: {e}", shared.user(i))));
    }
}

/// What an endpoint has done so far; kept across connections (redirect, signing in again).
#[derive(Default)]
struct Progress {
    /// Signed in at least once.
    registered: bool,
    watched: bool,
    status_set: bool,
    im_sent: bool,
    /// The IM of the previous endpoint arrived.
    im_got: bool,
    /// LOADGEN_DEBUG: conversation requests and answers the endpoint saw or sent (Call-ID, ms).
    seen_requests: Vec<String>,
    seen_busy: std::collections::HashSet<usize>,
    /// When the registration was lost (ms since start), until the next one.
    lost_at: Option<u64>,
}

/// How a connection ended.
enum End {
    /// The scenario is over (signed out).
    Done,
    /// The registrar sent the user to the home node.
    Redirected(Target),
    /// Connection lost or registration ended by the server.
    Lost(String),
}

fn jitter(max_s: f64) -> Duration {
    let mut b = [0u8; 4];
    if getrandom::fill(&mut b).is_err() {
        return Duration::from_secs_f64(max_s / 2.0);
    }
    Duration::from_secs_f64(max_s * f64::from(u32::from_le_bytes(b)) / f64::from(u32::MAX))
}

async fn run(i: usize, shared: &Shared, tls: Arc<rustls::ClientConfig>) -> Result<(), String> {
    let a = &shared.args;
    let p = plan(a);
    let offset = i as f64 / a.rate;
    tokio::time::sleep_until((shared.start + Duration::from_secs_f64(offset)).into()).await;
    let end_at = shared.start + Duration::from_secs_f64(p.end_at);
    let t0 = shared.ms();
    let mut entry = i % a.servers.len();
    let mut to = a.servers.get(entry).cloned().ok_or("no server")?;
    let mut redirects = 0u32;
    let mut progress = Progress::default();
    loop {
        let why = match connection(i, shared, &tls, &to, t0, &mut progress).await {
            Ok(End::Done) => return Ok(()),
            Ok(End::Redirected(t)) => {
                redirects += 1;
                shared.record(|s| s.redirects += 1);
                if redirects <= 3 {
                    to = t;
                    continue;
                }
                // The nodes' maps disagree for a moment (a node comes or goes): like the
                // client, stop following and try again later.
                format!("more than 3 redirects (last to {})", t.host)
            }
            Ok(End::Lost(why)) => why,
            Err(e) => e,
        };
        // Only a registration that existed is signed in again; the first sign-in must work.
        if !(a.reconnect && progress.registered) || Instant::now() >= end_at {
            return Err(why);
        }
        if progress.lost_at.is_none() {
            progress.lost_at = Some(shared.ms());
            let key: String = why.chars().take(70).collect();
            shared.record(|s| {
                s.lost += 1;
                *s.lost_why.entry(key).or_default() += 1;
            });
            tokio::time::sleep(jitter(a.spread)).await;
        } else {
            // The entry did not answer either: next entry after a short pause.
            tokio::time::sleep(Duration::from_secs(1) + jitter(1.0)).await;
        }
        entry = (entry + 1) % a.servers.len();
        to = a.servers.get(entry).cloned().ok_or("no server")?;
        redirects = 0;
    }
}

/// One TLS connection: sign in (or again), run the scenario's remaining steps.
async fn connection(
    i: usize,
    shared: &Shared,
    tls: &Arc<rustls::ClientConfig>,
    to: &Target,
    t0: u64,
    pr: &mut Progress,
) -> Result<End, String> {
    let a = &shared.args;
    let p = plan(a);
    let offset = i as f64 / a.rate;
    let at = |s: f64| shared.start + Duration::from_secs_f64(s.max(0.0));
    let began = Instant::now();
    // Bounded like a client's connect: a node without a ready listener (NodePort with
    // externalTrafficPolicy Local while its pod restarts) drops the SYN instead of refusing.
    let connect = async {
        match a.resolve.get(&to.host) {
            Some(addr) => TcpStream::connect(*addr).await,
            None => TcpStream::connect((to.host.as_str(), to.port)).await,
        }
    };
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, connect)
        .await
        .map_err(|_| format!("connect {}: timed out", to.host))?
        .map_err(|e| format!("connect {}: {e}", to.host))?;
    let _ = tcp.set_nodelay(true);
    let local = tcp.local_addr().map_err(|e| e.to_string())?;
    let name = ServerName::try_from(to.host.clone()).map_err(|e| e.to_string())?;
    let stream = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio_rustls::TlsConnector::from(tls.clone()).connect(name, tcp),
    )
    .await
    .map_err(|_| format!("tls {}: timed out", to.host))?
    .map_err(|e| format!("tls {}: {e}", to.host))?;
    let (mut rd, mut wr) = tokio::io::split(stream);
    let user = shared.user(i);
    let aor = shared.aor(i);
    let epid = format!(
        "{:08x}{:08x}",
        0x10ad_0000u32,
        u32::try_from(i).unwrap_or(0)
    );
    let reg = Registrar::new(
        RegConfig {
            aor: aor.clone(),
            registrar_uri: format!("sip:{}", a.domain),
            epid: epid.clone(),
            local_host: local.ip().to_string(),
            local_port: local.port(),
            user_agent: "CommSCraft-loadgen".into(),
            user,
            domain: a.ntlm_domain.clone(),
            workstation: "LOADGEN".into(),
            subnet: None,
            policy: commscraft_sipae::Policy::default(),
            ntlm_legacy: false,
            transport: commscraft_register::Transport::Tls,
            auth: commscraft_register::AuthPolicy::default(),
        },
        Password::new(a.password.to_string()),
        OsRandom,
    )
    .map_err(|e| format!("config: {e:?}"))?;
    let mut engine = Engine::new(
        SessionConfig {
            aor: aor.clone(),
            epid,
            via_host: local.to_string(),
            local_ip: local.ip(),
            user_agent: "CommSCraft-loadgen".into(),
            machine_name: "loadgen".into(),
        },
        reg,
    );
    let mut decoder = StreamDecoder::new(Limits::default());
    let mut buf = vec![0u8; 16 * 1024];
    let mut pending = engine.start(unix_now());
    let mut registered = false;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let watch_at = at(p.watch_at + offset * 0.1);
    let status_at = at(p.status_at + offset);
    let im_at = at(p.im_at + offset);
    let end_at = at(p.end_at);
    loop {
        // Outputs of the engine: bytes out, events measured.
        for o in std::mem::take(&mut pending) {
            match o {
                Output::Send(m) => {
                    // Error answers of this endpoint (e.g. 481 to an unknown dialog).
                    if let Some(code) = m.status_code().filter(|c| *c >= 400) {
                        shared.record(|s| {
                            *s.errors
                                .entry(format!("endpoint answered {code}"))
                                .or_default() += 1
                        });
                    }
                    if std::env::var_os("LOADGEN_DEBUG").is_some() && pr.seen_requests.len() < 32 {
                        if let (Some(c), Ok(Some(q))) = (m.status_code(), m.cseq()) {
                            if ["INVITE", "MESSAGE"].contains(&q.method.to_string().as_str()) {
                                pr.seen_requests.push(format!(
                                    "out {c}/{} {} @{}",
                                    q.method,
                                    m.call_id().ok().flatten().unwrap_or("-"),
                                    shared.ms()
                                ));
                            }
                        }
                    }
                    let b = m.to_bytes().map_err(|e| format!("encode: {e:?}"))?;
                    wr.write_all(&b).await.map_err(|e| format!("write: {e}"))?;
                    wr.flush().await.map_err(|e| format!("write: {e}"))?;
                }
                Output::SendRaw(b) => {
                    wr.write_all(b).await.map_err(|e| format!("write: {e}"))?;
                    wr.flush().await.map_err(|e| format!("write: {e}"))?;
                }
                Output::Event(e) => match e {
                    Event::Registered(_) if !registered => {
                        registered = true;
                        let now = shared.ms();
                        if !pr.registered {
                            pr.registered = true;
                            shared.record(|s| s.sign_in.push(now.saturating_sub(t0)));
                            shared.signed_in.fetch_add(1, Ordering::Relaxed);
                        }
                        if let Some(lost) = pr.lost_at.take() {
                            shared.record(|s| s.re_sign_in.push(now.saturating_sub(lost)));
                            // Back again: the subscriptions and the own state come back too.
                            if pr.watched {
                                let uris = (1..=a.watch)
                                    .map(|k| shared.aor((i + k) % a.count))
                                    .collect();
                                pending.extend(
                                    engine.command(Command::WatchPresence { uris }, unix_now()),
                                );
                            }
                            if pr.status_set {
                                pending.extend(engine.command(
                                    Command::SetStatus(commscraft_presence::UserStatus::Busy),
                                    unix_now(),
                                ));
                            }
                        }
                    }
                    Event::Redirected {
                        host,
                        port,
                        in_user_domain,
                    } => {
                        if !in_user_domain {
                            return Err(format!("redirect outside the SIP domain: {host}"));
                        }
                        let _ = wr.shutdown().await;
                        return Ok(End::Redirected(Target {
                            host: host.to_ascii_lowercase(),
                            port,
                        }));
                    }
                    Event::RegistrationEnded(why) => {
                        let _ = wr.shutdown().await;
                        return Ok(End::Lost(format!("registration ended: {why}")));
                    }
                    Event::Presence(pp)
                        if pp.availability.is_some_and(|v| (6000..7500).contains(&v)) =>
                    {
                        if let Some(j) = index_of(shared, &pp.uri) {
                            let set = shared
                                .busy_at
                                .get(j)
                                .map_or(0, |x| x.load(Ordering::Relaxed));
                            if set > 0 && pr.seen_busy.insert(j) {
                                let d = shared.ms().saturating_sub(set);
                                shared.record(|s| s.presence.push(d));
                            }
                        }
                    }
                    Event::Text { text, .. } => {
                        if let Some(sent) = text
                            .strip_prefix("load ")
                            .and_then(|t| t.parse::<u64>().ok())
                        {
                            let d = shared.ms().saturating_sub(sent);
                            pr.im_got = true;
                            shared.record(|s| s.im.push(d));
                        }
                    }
                    other => {
                        // LOADGEN_DEBUG: conversations that failed or ended (lost IMs).
                        if std::env::var_os("LOADGEN_DEBUG").is_some() {
                            let t = format!("{other:?}");
                            if ["Fail", "Ended", "Declin", "Error", "Closed"]
                                .iter()
                                .any(|w| t.contains(w))
                            {
                                eprintln!(
                                    "DEBUG {i} at {} event {}",
                                    to.host,
                                    t.chars().take(300).collect::<String>()
                                );
                            }
                        }
                    }
                },
            }
        }
        let now = Instant::now();
        if registered && !pr.watched && now >= watch_at {
            pr.watched = true;
            let uris = (1..=a.watch)
                .map(|k| shared.aor((i + k) % a.count))
                .collect();
            pending.extend(engine.command(Command::WatchPresence { uris }, unix_now()));
            continue;
        }
        if registered && !pr.status_set && now >= status_at {
            pr.status_set = true;
            if let Some(x) = shared.busy_at.get(i) {
                x.store(shared.ms().max(1), Ordering::Relaxed);
            }
            pending.extend(engine.command(
                Command::SetStatus(commscraft_presence::UserStatus::Busy),
                unix_now(),
            ));
            continue;
        }
        if registered && !pr.im_sent && now >= im_at {
            pr.im_sent = true;
            pending.extend(engine.command(
                Command::StartConversation {
                    to: shared.aor((i + 1) % a.count),
                    first: Some(format!("load {}", shared.ms())),
                },
                unix_now(),
            ));
            continue;
        }
        if now >= end_at {
            if std::env::var("LOADGEN_DEBUG").is_ok_and(|v| v == "2") {
                eprintln!("DEBUGALL {i} at {}: {:?}", to.host, pr.seen_requests);
            }
            if !pr.im_got && std::env::var_os("LOADGEN_DEBUG").is_some() {
                eprintln!(
                    "DEBUG {i} at {} got no IM from {}; requests seen: {:?}",
                    to.host,
                    (i + a.count - 1) % a.count,
                    pr.seen_requests
                );
            }
            if pr.seen_busy.len() < a.watch {
                if std::env::var_os("LOADGEN_DEBUG").is_some() {
                    let miss: Vec<usize> = (1..=a.watch)
                        .map(|k| (i + k) % a.count)
                        .filter(|j| !pr.seen_busy.contains(j))
                        .collect();
                    eprintln!("DEBUG {} at {} missing {:?}", i, to.host, miss);
                }
                shared.record(|s| s.incomplete_watchers += 1);
            }
            for o in engine.command(Command::SignOut, unix_now()) {
                if let Output::Send(m) = o {
                    if let Ok(b) = m.to_bytes() {
                        let _ = wr.write_all(&b).await;
                        let _ = wr.flush().await;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            let _ = wr.shutdown().await;
            return Ok(End::Done);
        }
        tokio::select! {
            r = rd.read(&mut buf) => {
                let n = match r {
                    Ok(0) => return Ok(End::Lost("connection closed by the server".into())),
                    Ok(n) => n,
                    Err(e) => return Ok(End::Lost(format!("read: {e}"))),
                };
                decoder.push(buf.get(..n).unwrap_or_default()).map_err(|e| format!("sip: {e:?}"))?;
                while let Some(m) = decoder.next_message().map_err(|e| format!("sip: {e:?}"))? {
                    if let Some(code) = m.status_code().filter(|c| *c >= 300 && *c != 401) {
                        let method = m
                            .cseq()
                            .ok()
                            .flatten()
                            .map(|c| c.method.to_string())
                            .unwrap_or_default();
                        let diag = m
                            .header_values("ms-diagnostics")
                            .next()
                            .map(|d| d.chars().take(60).collect::<String>())
                            .unwrap_or_default();
                        shared.record(|s| {
                            *s.errors.entry(format!("{method} {code} {diag}")).or_default() += 1
                        });
                    }
                    // LOADGEN_DEBUG: the conversation requests and answers that reached this endpoint.
                    if std::env::var_os("LOADGEN_DEBUG").is_some() {
                        let what = match (m.method(), m.status_code()) {
                            (Some(x), _) => Some(x.to_string()),
                            (None, Some(c)) => m
                                .cseq()
                                .ok()
                                .flatten()
                                .map(|q| format!("{c}/{}", q.method)),
                            _ => None,
                        };
                        if let Some(w) = what.filter(|w| ["INVITE", "MESSAGE", "ACK", "BYE"].iter().any(|k| w.ends_with(k))) {
                            if pr.seen_requests.len() < 32 {
                                pr.seen_requests.push(format!(
                                    "{w} {} @{}",
                                    m.call_id().ok().flatten().unwrap_or("-"),
                                    shared.ms()
                                ));
                            }
                        }
                    }
                    pending.extend(engine.on_message(&m, unix_now()));
                }
            }
            _ = tick.tick() => {
                pending.extend(engine.on_tick(unix_now()));
            }
            _ = tokio::time::sleep_until(watch_at.min(status_at).min(im_at).min(end_at).max(Instant::now()).into()) => {}
        }
        if !registered && began.elapsed() > Duration::from_secs(60) {
            return Err(format!("not signed in at {} within 60 s", to.host));
        }
    }
}

fn index_of(shared: &Shared, uri: &str) -> Option<usize> {
    let a = &shared.args;
    let local = uri
        .trim_start_matches("sip:")
        .strip_suffix(&format!("@{}", a.domain))?;
    let n: usize = local.strip_prefix(&a.prefix)?.parse().ok()?;
    n.checked_sub(a.first).filter(|i| *i < a.count)
}

fn percentiles(v: &mut [u64]) -> String {
    if v.is_empty() {
        return "none".into();
    }
    v.sort_unstable();
    let at = |q: f64| {
        let k = ((v.len() - 1) as f64 * q).round() as usize;
        v.get(k).copied().unwrap_or(0)
    };
    format!(
        "n={} p50={} ms p95={} ms p99={} ms max={} ms",
        v.len(),
        at(0.5),
        at(0.95),
        at(0.99),
        v.last().copied().unwrap_or(0)
    )
}

#[tokio::main]
async fn main() {
    let a = match args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let mut roots = rustls::RootCertStore::empty();
    match CertificateDer::pem_file_iter(&a.ca) {
        Ok(certs) => {
            for c in certs.flatten() {
                let _ = roots.add(c);
            }
        }
        Err(e) => {
            eprintln!("{}: {e}", a.ca);
            std::process::exit(2);
        }
    }
    // ring as in the server and the client: TR-02102-2 does not yet recommend a hybrid group.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = match rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
    {
        Ok(b) => Arc::new(b.with_root_certificates(roots).with_no_client_auth()),
        Err(e) => {
            eprintln!("tls: {e}");
            std::process::exit(2);
        }
    };
    let p = plan(&a);
    println!(
        "{} endpoints at {}/s to {}; wave {:.0} s, end after {:.0} s{}",
        a.count,
        a.rate,
        a.servers
            .iter()
            .map(|t| format!("{}:{}", t.host, t.port))
            .collect::<Vec<_>>()
            .join(", "),
        p.wave,
        p.end_at,
        if a.reconnect {
            ", signing in again after a loss"
        } else {
            ""
        }
    );
    let shared = Arc::new(Shared {
        busy_at: (0..a.count).map(|_| AtomicU64::new(0)).collect(),
        args: a.clone(),
        start: Instant::now(),
        signed_in: AtomicUsize::new(0),
        stats: Mutex::new(Stats::default()),
    });
    let tasks: Vec<_> = (0..a.count)
        .map(|i| tokio::spawn(endpoint(i, shared.clone(), tls.clone())))
        .collect();
    let reporter = {
        let shared = shared.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                let (s, f) = shared
                    .stats
                    .lock()
                    .map(|s| (s.sign_in.len(), s.failures.len()))
                    .unwrap_or_default();
                println!(
                    "t={:>5.0} s signed in {s}, failed {f}",
                    shared.start.elapsed().as_secs_f64()
                );
            }
        })
    };
    for t in tasks {
        let _ = t.await;
    }
    reporter.abort();
    let Ok(mut s) = shared.stats.lock() else {
        return;
    };
    println!("sign-in:  {}", percentiles(&mut s.sign_in));
    println!(
        "presence: {} (expected {})",
        percentiles(&mut s.presence),
        a.count * a.watch
    );
    println!(
        "im:       {} (expected {})",
        percentiles(&mut s.im),
        a.count
    );
    println!("incomplete watchers: {}", s.incomplete_watchers);
    println!("redirects followed: {}", s.redirects);
    println!("registrations lost: {}", s.lost);
    for (k, n) in &s.lost_why {
        println!("  {n} × {k}");
    }
    println!("signed in again: {}", percentiles(&mut s.re_sign_in));
    for (k, n) in &s.errors {
        println!("error answer: {n} × {k}");
    }
    println!("failures: {}", s.failures.len());
    s.failures.sort();
    for f in s.failures.iter().take(10) {
        println!("  {f}");
    }
    let lost = a.count.saturating_sub(s.im.len());
    println!("lost IMs: {lost}");
    if lost > 0 || s.incomplete_watchers > 0 || !s.failures.is_empty() {
        println!("result: FAILED");
        std::process::exit(1);
    }
    println!("result: ok");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_and_resolve_entries_parse() {
        assert_eq!(
            target("FE-0.cluster.test:32019"),
            Ok(Target {
                host: "fe-0.cluster.test".into(),
                port: 32019
            })
        );
        assert_eq!(target("sip.cluster.test").map(|t| t.port), Ok(5061));
        assert!(target(":5061").is_err());
        assert!(target("a:b").is_err());
        let (h, addr) = resolve_entry("Fe-1.cluster.test=192.0.2.62:32502").unwrap();
        assert_eq!((h.as_str(), addr.port()), ("fe-1.cluster.test", 32502));
        assert!(resolve_entry("fe-1.cluster.test").is_err());
        assert!(resolve_entry("fe-1.cluster.test=nowhere").is_err());
    }

    #[test]
    fn jitter_stays_within_its_bound() {
        for _ in 0..100 {
            assert!(jitter(2.0) <= Duration::from_secs(2));
        }
        assert_eq!(jitter(0.0), Duration::ZERO);
    }
}
