//! Every log line also to a SIEM (SRV-SR-64): syslog messages ([RFC 5424]) over TLS with mutual
//! authentication ([RFC 5425], port 6514), formatted by `commscraft_core_audit::syslog`.
//!
//! - The journal (standard output) stays the complete copy; the SIEM gets the same sealed lines,
//!   so the hash chain (SRV-SR-14) verifies there too and shows what is missing.
//! - Never blocking the server: [`forward`] puts the message into a bounded queue
//!   (`[syslog] queue`) and counts it as dropped when the queue is full (collector away or too
//!   slow); the drops are reported once a minute at most, and in `/metrics`.
//!   The queue holds at most `queue` lines and 64 MiB of them.
//! - One connection. Neither TLS nor [RFC 5425] acknowledge a message, so a batch counts as sent
//!   once the connection has stayed up 2 s after its write; if it fails before, the batch goes
//!   again on the next connection (the SIEM may see a line twice, with the same `seq` and
//!   `chain`). A collector that refuses the client certificate does so right after the TLS 1.3
//!   handshake: that loses nothing and backs off. What a collector loses that crashes later is
//!   lost to the SIEM (the journal has it; the chain shows the gap). Writes time out after 10 s;
//!   reconnects wait 1 s, doubling up to 60 s, plus up to 1 s of jitter, reset only after a
//!   connection held 2 s. At the end of the run the queue is sent within 5 s ([`stop`]).
//! - The collector sends nothing in this transport ([RFC 5425] §4.3): what it sends is read and
//!   dropped, and its close ends the connection.

use crate::audit;
use crate::config::Syslog;
use commscraft_core_audit::syslog::Header;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Seconds between reconnects at most (plus the jitter of [`crate::cluster::back_off`]).
const MAX_BACKOFF: u64 = 60;
const REPORT_EVERY: Duration = Duration::from_secs(60);
/// Messages written together at most (one TLS write).
const BATCH: usize = 64 * 1024;
/// Neither TLS nor [RFC 5425] acknowledge a message: a batch counts as taken once the
/// connection has stayed up this long after its write, and goes again if it fails before.
const CONFIRM: Duration = Duration::from_secs(2);
/// Bytes of lines in the queue at most (the queue also bounds their number).
const QUEUE_BYTES: usize = 64 * 1024 * 1024;
/// Lines kept from before the configuration is read.
const EARLY_MAX: usize = 256;

/// A sealed line, its type and its time (Unix milliseconds); framed by the sending task, so the
/// audit writer only moves it into the queue.
type Line = (String, u64, String);

enum State {
    /// Before [`start`] or [`none`]: the run's first lines (`chain-start` first), at most
    /// [`EARLY_MAX`], the rest counted as dropped.
    Early(Vec<Line>),
    On(mpsc::Sender<Line>),
    Off,
}

/// Taken only by the audit writer (under its own lock, in the chain's order) and by [`start`].
static STATE: Mutex<State> = Mutex::new(State::Early(Vec::new()));

/// Messages the collector took, messages dropped for a full queue, and the connection.
pub static SENT: AtomicU64 = AtomicU64::new(0);
pub static DROPPED: AtomicU64 = AtomicU64::new(0);
pub static CONNECTED: AtomicBool = AtomicBool::new(false);
/// Bytes of the lines in the queue.
static QUEUED: AtomicUsize = AtomicUsize::new(0);
/// The sending task, for [`stop`].
static TASK: Mutex<Option<tokio::task::JoinHandle<()>>> = Mutex::new(None);

/// A sealed log line of type `kind` for the collector (called by the audit writer in the
/// chain's order). Never waits: a full queue drops the line and counts it.
pub fn forward(kind: &str, line: String) {
    let Ok(mut g) = STATE.lock() else {
        return;
    };
    let entry = || {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        (kind.to_string(), ms, line)
    };
    match &mut *g {
        State::Off => {}
        State::Early(early) if early.len() < EARLY_MAX => early.push(entry()),
        State::Early(_) => {
            DROPPED.fetch_add(1, Ordering::Relaxed);
        }
        State::On(tx) => send(tx, entry()),
    }
}

/// Never waits: a full queue (lines or [`QUEUE_BYTES`]) drops the line and counts it.
fn send(tx: &mpsc::Sender<Line>, l: Line) {
    let n = l.2.len();
    if QUEUED.fetch_add(n, Ordering::Relaxed).saturating_add(n) > QUEUE_BYTES
        || tx.try_send(l).is_err()
    {
        QUEUED.fetch_sub(n, Ordering::Relaxed);
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
}

/// Ends the process after a fatal error, the queue sent first (within 5 s).
pub async fn exit(code: i32) -> ! {
    stop().await;
    std::process::exit(code)
}

/// At the end of the run: what is queued to the collector, within 5 s.
pub async fn stop() {
    if let Ok(mut g) = STATE.lock() {
        // Dropping the sender ends the task's queue once it is empty.
        *g = State::Off;
    }
    let task = TASK.lock().ok().and_then(|mut t| t.take());
    if let Some(t) = task {
        let _ = tokio::time::timeout(Duration::from_secs(5), t).await;
    }
}

/// No `[syslog]`: nothing is kept.
pub fn none() {
    if let Ok(mut g) = STATE.lock() {
        *g = State::Off;
    }
}

/// Starts forwarding to the configured collector, the early lines first.
pub fn start(cfg: &Syslog, fqdn: &str) -> Result<(), String> {
    let (host, port) = cfg.target()?;
    let header = cfg.header(fqdn)?;
    let tls = TlsConnector::from(crate::tls::mutual_client_config(
        &cfg.ca,
        &cfg.certificate,
        &cfg.private_key,
        "syslog",
    )?);
    let (tx, rx) = mpsc::channel(cfg.queue);
    let mut g = STATE.lock().map_err(|_| "syslog: poisoned".to_string())?;
    let State::Early(early) = std::mem::replace(&mut *g, State::Off) else {
        return Err("syslog: started twice".into());
    };
    for l in early {
        send(&tx, l);
    }
    *g = State::On(tx);
    drop(g);
    let task = tokio::spawn(async move {
        run(&host, port, || connect(&host, port, &tls), header, rx).await;
    });
    if let Ok(mut t) = TASK.lock() {
        *t = Some(task);
    }
    Ok(())
}

async fn connect(
    host: &str,
    port: u16,
    tls: &TlsConnector,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let s = crate::tls::connect(host, port, tls).await?;
    // What protects the lines on the way (SRV-SR-64: a post-quantum group where the collector
    // offers one).
    let c = s.get_ref().1;
    audit::info(&format!(
        "syslog: connected to {host}:{port}: {:?}, {:?}, {:?}",
        c.protocol_version(),
        c.negotiated_cipher_suite().map(|s| s.suite()),
        c.negotiated_key_exchange_group().map(|g| g.name())
    ));
    Ok(s)
}

/// Keeps the collector connected until the queue closes.
async fn run<S, F, Fut>(
    host: &str,
    port: u16,
    mut dial: F,
    header: Header,
    mut rx: mpsc::Receiver<Line>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<S, String>>,
{
    let mut backoff = 1;
    let mut out = Outbox {
        header,
        pending: Vec::new(),
        count: 0,
        unconfirmed: VecDeque::new(),
    };
    let mut report = Report::default();
    loop {
        match dial().await {
            Ok(mut s) => {
                let why = session(&mut s, &mut rx, &mut out, &mut report).await;
                if CONNECTED.swap(false, Ordering::Relaxed) {
                    backoff = 1;
                }
                // What may not have reached the collector goes again (TLS and RFC 5425 have no
                // acknowledgement; see [`CONFIRM`]).
                out.requeue();
                match why {
                    End::Stopped => return,
                    End::Lost(why) => audit::warn(&format!("syslog: {host}:{port}: {why}")),
                }
            }
            Err(e) => audit::warn(&format!("syslog: {host}:{port}: {e}")),
        }
        report.check();
        crate::cluster::back_off(&mut backoff, MAX_BACKOFF).await;
    }
}

enum End {
    Stopped,
    Lost(String),
}

/// Reports drops at most once a minute (the report is a log line itself).
#[derive(Default)]
struct Report {
    reported: u64,
    at: Option<Instant>,
}

impl Report {
    fn check(&mut self) {
        let d = DROPPED.load(Ordering::Relaxed);
        if d > self.reported && self.at.is_none_or(|t| t.elapsed() >= REPORT_EVERY) {
            audit::warn(&format!(
                "syslog: {} line(s) not forwarded (queue full; the journal has them)",
                d - self.reported
            ));
            self.reported = d;
            self.at = Some(Instant::now());
        }
    }
}

/// Messages to write (`pending`, `count` of them), and those written in the last [`CONFIRM`]
/// (when, the bytes, how many).
struct Outbox {
    header: Header,
    pending: Vec<u8>,
    count: u64,
    unconfirmed: VecDeque<(tokio::time::Instant, Vec<u8>, u64)>,
}

impl Outbox {
    fn add(&mut self, (kind, ms, line): Line) {
        QUEUED.fetch_sub(line.len(), Ordering::Relaxed);
        self.header.frame_into(&mut self.pending, &kind, ms, &line);
        self.count = self.count.saturating_add(1);
    }

    /// The unconfirmed messages before the pending ones, in their order.
    fn requeue(&mut self) {
        if self.unconfirmed.is_empty() {
            return;
        }
        let mut bytes = Vec::new();
        let mut count = 0u64;
        for (_, b, n) in self.unconfirmed.drain(..) {
            bytes.extend_from_slice(&b);
            count = count.saturating_add(n);
        }
        bytes.append(&mut self.pending);
        self.pending = bytes;
        self.count = self.count.saturating_add(count);
    }

    /// Counts as sent what the connection carried for [`CONFIRM`] without failing.
    fn confirm(&mut self, now: tokio::time::Instant) {
        while let Some((at, _, n)) = self.unconfirmed.front() {
            if now.saturating_duration_since(*at) < CONFIRM {
                break;
            }
            SENT.fetch_add(*n, Ordering::Relaxed);
            self.unconfirmed.pop_front();
        }
    }
}

/// Sends until the connection fails or the queue closes (then the connection is closed).
async fn session<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    rx: &mut mpsc::Receiver<Line>,
    out: &mut Outbox,
    report: &mut Report,
) -> End {
    let mut sink = [0u8; 512];
    let since = tokio::time::Instant::now();
    loop {
        if out.count > 0 {
            let write = async {
                s.write_all(&out.pending).await?;
                s.flush().await
            };
            match tokio::time::timeout(WRITE_TIMEOUT, write).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return End::Lost(e.to_string()),
                Err(_) => return End::Lost("the collector takes nothing (10 s)".into()),
            }
            let bytes = std::mem::take(&mut out.pending);
            out.unconfirmed
                .push_back((tokio::time::Instant::now(), bytes, out.count));
            out.count = 0;
            report.check();
        }
        // The next moment something counts as confirmed: the oldest unconfirmed batch, or the
        // connection itself (a collector that refuses the client certificate under TLS 1.3 does
        // so after the handshake, at once).
        let connected = CONNECTED.load(Ordering::Relaxed);
        let next = out
            .unconfirmed
            .front()
            .map(|(at, _, _)| *at + CONFIRM)
            .or((!connected).then(|| since + CONFIRM));
        tokio::select! {
            m = rx.recv() => match m {
                Some(f) => {
                    out.add(f);
                    // More that waits, up to one batch.
                    while out.pending.len() < BATCH {
                        match rx.try_recv() {
                            Ok(f) => out.add(f),
                            Err(_) => break,
                        }
                    }
                }
                None => {
                    // Shutting down: what is written, then TLS close_notify, then the
                    // collector's close (bounded by [`stop`]).
                    let _ = s.shutdown().await;
                    while let Ok(n) = s.read(&mut sink).await {
                        if n == 0 {
                            break;
                        }
                    }
                    out.confirm(tokio::time::Instant::now() + CONFIRM);
                    return End::Stopped;
                }
            },
            r = s.read(&mut sink) => match r {
                Ok(0) => return End::Lost("closed by the collector".into()),
                Ok(_) => {}
                Err(e) => return End::Lost(e.to_string()),
            },
            () = sleep_until(next) => {
                let now = tokio::time::Instant::now();
                if now >= since + CONFIRM && !CONNECTED.swap(true, Ordering::Relaxed) {
                    audit::info("syslog: forwarding");
                }
                out.confirm(now);
            }
        }
    }
}

/// Until `at`, or forever.
async fn sleep_until(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
#[path = "syslog_tests.rs"]
mod tests;
