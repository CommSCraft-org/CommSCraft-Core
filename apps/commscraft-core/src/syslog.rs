//! Every log line also to a SIEM (SRV-SR-64): syslog messages ([RFC 5424]) over TLS with mutual
//! authentication ([RFC 5425], port 6514), formatted by `commscraft_core_audit::syslog`.
//!
//! - The journal (standard output) stays the complete copy; the SIEM gets the same sealed lines,
//!   so the hash chain (SRV-SR-14) verifies there too and shows what is missing.
//! - Never blocking the server: [`forward`] puts the message into a bounded queue
//!   (`[syslog] queue`) and counts it as dropped when the queue is full (collector away or too
//!   slow); the drops are reported once a minute at most, and in `/metrics`.
//! - One connection; a message the collector did not take is sent again on the next one (at
//!   least once: the SIEM may see a line twice, with the same `seq` and `chain`). Writes time
//!   out after 10 s; reconnects wait 1 s, doubling up to 60 s.
//! - The collector sends nothing in this transport ([RFC 5425] §4.3): what it sends is read and
//!   dropped, and its close ends the connection.

use crate::audit;
use crate::config::Syslog;
use commscraft_core_audit::syslog::Header;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const REPORT_EVERY: Duration = Duration::from_secs(60);
/// Messages written together at most (one TLS write).
const BATCH: usize = 64 * 1024;

struct Queue {
    tx: mpsc::Sender<Vec<u8>>,
    header: Header,
}

static QUEUE: OnceLock<Queue> = OnceLock::new();

/// Lines from before the configuration is read (the run's `chain-start` first), kept for the
/// collector until [`start`] or [`none`]; at most [`EARLY_MAX`], the rest counted as dropped.
static EARLY: std::sync::Mutex<Option<Vec<(String, u64, String)>>> =
    std::sync::Mutex::new(Some(Vec::new()));
const EARLY_MAX: usize = 256;

/// Messages the collector took, messages dropped for a full queue, and the connection.
pub static SENT: AtomicU64 = AtomicU64::new(0);
pub static DROPPED: AtomicU64 = AtomicU64::new(0);
pub static CONNECTED: AtomicBool = AtomicBool::new(false);

/// A sealed log line of type `kind` for the collector (called by the audit writer in the
/// chain's order); nothing before [`start`].
pub fn forward(kind: &str, line: &str) {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    if let Some(q) = QUEUE.get() {
        return q.push(kind, ms, line);
    }
    if let Ok(mut g) = EARLY.lock() {
        match g.as_mut() {
            Some(early) if early.len() < EARLY_MAX => {
                early.push((kind.to_string(), ms, line.to_string()));
            }
            Some(_) => {
                DROPPED.fetch_add(1, Ordering::Relaxed);
            }
            // Started while this line waited for the lock: the queue is there now.
            None => {
                if let Some(q) = QUEUE.get() {
                    q.push(kind, ms, line);
                }
            }
        }
    }
}

/// No `[syslog]`: the early lines are not kept.
pub fn none() {
    if let Ok(mut g) = EARLY.lock() {
        *g = None;
    }
}

impl Queue {
    /// Never waits: a full queue drops the message and counts it.
    fn push(&self, kind: &str, unix_millis: u64, line: &str) {
        if self
            .tx
            .try_send(self.header.frame(kind, unix_millis, line))
            .is_err()
        {
            DROPPED.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Starts forwarding to the configured collector.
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
    // The early lines first, under the lock that holds new ones back (the chain's order).
    let mut early = EARLY.lock().map_err(|_| "syslog: poisoned".to_string())?;
    let q = Queue { tx, header };
    for (kind, ms, line) in early.take().unwrap_or_default() {
        q.push(&kind, ms, &line);
    }
    QUEUE
        .set(q)
        .map_err(|_| "syslog: started twice".to_string())?;
    drop(early);
    tokio::spawn(async move {
        run(&host, port, || connect(&host, port, &tls), rx).await;
    });
    Ok(())
}

async fn connect(
    host: &str,
    port: u16,
    tls: &TlsConnector,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let name =
        rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let go = async {
        let tcp = TcpStream::connect((host, port))
            .await
            .map_err(|e| e.to_string())?;
        let _ = tcp.set_nodelay(true);
        tls.connect(name, tcp).await.map_err(|e| e.to_string())
    };
    let s = tokio::time::timeout(CONNECT_TIMEOUT, go)
        .await
        .map_err(|_| "timed out".to_string())??;
    // What protects the lines on the way (SRV-SR-64: a post-quantum group where the collector
    // offers one).
    let c = s.get_ref().1;
    audit::info(&format!(
        "syslog: {host}:{port}: {:?}, {:?}, {:?}",
        c.protocol_version(),
        c.negotiated_cipher_suite().map(|s| s.suite()),
        c.negotiated_key_exchange_group().map(|g| g.name())
    ));
    Ok(s)
}

/// Keeps the collector connected until the queue closes.
async fn run<S, F, Fut>(host: &str, port: u16, mut dial: F, mut rx: mpsc::Receiver<Vec<u8>>)
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<S, String>>,
{
    let mut backoff = Duration::from_secs(1);
    let mut pending = Batch::default();
    let mut report = Report::default();
    loop {
        match dial().await {
            Ok(mut s) => {
                CONNECTED.store(true, Ordering::Relaxed);
                backoff = Duration::from_secs(1);
                audit::info(&format!("syslog: forwarding to {host}:{port}"));
                let why = session(&mut s, &mut rx, &mut pending, &mut report).await;
                CONNECTED.store(false, Ordering::Relaxed);
                match why {
                    End::Stopped => return,
                    End::Lost(why) => audit::warn(&format!("syslog: {host}:{port}: {why}")),
                }
            }
            Err(e) => audit::warn(&format!("syslog: {host}:{port}: {e}")),
        }
        report.check();
        tokio::time::sleep(backoff).await;
        backoff = backoff.saturating_mul(2).min(MAX_BACKOFF);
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

/// Messages to write together.
#[derive(Default)]
struct Batch {
    bytes: Vec<u8>,
    count: u64,
}

impl Batch {
    fn add(&mut self, frame: &[u8]) {
        self.bytes.extend_from_slice(frame);
        self.count = self.count.saturating_add(1);
    }
}

/// Sends until the connection fails (`pending` keeps what was not taken) or the queue closes.
async fn session<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    pending: &mut Batch,
    report: &mut Report,
) -> End {
    let mut sink = [0u8; 512];
    loop {
        if pending.count > 0 {
            let write = async {
                s.write_all(&pending.bytes).await?;
                s.flush().await
            };
            match tokio::time::timeout(WRITE_TIMEOUT, write).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return End::Lost(e.to_string()),
                Err(_) => return End::Lost("the collector takes nothing (10 s)".into()),
            }
            SENT.fetch_add(pending.count, Ordering::Relaxed);
            *pending = Batch::default();
            report.check();
        }
        tokio::select! {
            m = rx.recv() => match m {
                Some(f) => {
                    pending.add(&f);
                    // More that waits, up to one batch.
                    while pending.bytes.len() < BATCH {
                        match rx.try_recv() {
                            Ok(f) => pending.add(&f),
                            Err(_) => break,
                        }
                    }
                }
                None => return End::Stopped,
            },
            r = s.read(&mut sink) => match r {
                Ok(0) => return End::Lost("closed by the collector".into()),
                Ok(_) => {}
                Err(e) => return End::Lost(e.to_string()),
            },
        }
    }
}

#[cfg(test)]
#[path = "syslog_tests.rs"]
mod tests;
