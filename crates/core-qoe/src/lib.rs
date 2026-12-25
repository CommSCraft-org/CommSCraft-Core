//! Quality report reception (SRV-SR-58, [MS-QoE] 20250520): the reports a client sends after a
//! call (`VQReportEvent`, §2.2.1) and the user's call rating (`CallQualityFeedbackReport`,
//! §2.2.2) arrive in a SIP SERVICE at the QoE URI of the in-band provisioning (`qosUri`,
//! [MS-SIPREGE] 20250819 §2.2.2.5.1, p. 27). The server is the UAS of §3.2 (p. 79): 202 for an
//! accepted report, else the error codes of its table.
//!
//! Our data model is our own (no Microsoft QoE schema): of a report only the network figures of
//! its streams are kept (jitter, loss rate, round trip), of a rating only its stars. Addresses,
//! URIs, user agents, device names and the feedback text are personal data the operator does
//! not need for the service's quality; they are read for the sender check and dropped.
//! Sans-I/O: no sockets, no clock.

use commscraft_xml::{Element, Limits};
use std::collections::HashMap;

/// `Content-Type` of a report (§2.2.1, p. 13).
pub const REPORT_TYPE: &str = "application/vq-rtcpxr+xml";
/// `Content-Type` of a rating (§2.2.2, p. 75).
pub const RATING_TYPE: &str = "application/ms-cqf+xml";
/// Namespace of a report's root; the extensions are `ms-rtcp-metrics.v2` … (§2.2.1).
const NS_REPORT: &str = "ms-rtcp-metrics";
/// Namespace of a rating's root (§2.2.2).
const NS_RATING: &str = "ms-cqf";

/// The `opaque` of the QoE URI, as in the example of §4.1 (p. 82: `;gruu;opaque=srvr:QoS:…`).
pub const OPAQUE: &str = "srvr:QoS";

/// The QoE URI for `aor`, announced by provisioning as `qosUri` ([MS-SIPREGE] 20250819
/// §2.2.2.5.1, p. 27: "a SIP URI that can be used to address the QoE Service").
pub fn uri(aor: &str) -> String {
    format!("{aor};gruu;opaque={OPAQUE}")
}

/// A request URI of the QoE service: its `opaque` parameter (case-insensitive) is ours, alone
/// or with a suffix after `:`.
pub fn is_service_uri(params: &[(String, Option<String>)]) -> bool {
    params.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("opaque")
            && v.as_deref().is_some_and(|v| {
                let v = v.trim_matches('"');
                v.get(..OPAQUE.len())
                    .is_some_and(|p| p.eq_ignore_ascii_case(OPAQUE))
                    && v.get(OPAQUE.len()..)
                        .is_some_and(|r| r.is_empty() || r.starts_with(':'))
            })
    })
}

/// The largest body taken (§3.2, p. 80: 413 above the agent's limit, there 300 kilobytes). Our
/// limit is lower: a report of one call with a few media lines is a few kilobytes (the example
/// of §4.1 has 3283 bytes); 64 KiB leaves room for many lines and bounds the parse.
pub const MAX_BODY: usize = 64 * 1024;
/// Streams kept of one report (design bound: audio, video, screen in both directions with
/// room to spare); further ones are not counted.
pub const MAX_STREAMS: usize = 16;

/// The network figures of one stream (its `Network` element: Jitter §2.2.1.27, p. 66;
/// PacketLoss §2.2.1.24, p. 64; Delay §2.2.1.26, p. 65).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stream {
    /// `InboundStream` (true) or `OutboundStream`.
    pub inbound: bool,
    /// `Jitter/InterArrival`, milliseconds.
    pub jitter_ms: Option<u32>,
    /// `PacketLoss/LossRate` (a fraction 0…1), in parts per million.
    pub loss_ppm: Option<u32>,
    /// `Delay/RoundTrip`, milliseconds.
    pub rtt_ms: Option<u32>,
}

/// What an accepted SERVICE gives the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// A quality report: its streams' figures (at most [`MAX_STREAMS`]).
    Report(Vec<Stream>),
    /// A call rating: 1 to 5 stars (`Rating`, §2.2.2.1.1, p. 76).
    Rating(u8),
}

/// Checks a SERVICE body sent by the authenticated `sender` (its SIP address) with its
/// `Content-Type` headers and takes what the server keeps. The error is the response code of
/// §3.2 (pp. 79–80): 415 another (or no) content type, 413 too large, 606 neither report nor
/// rating, 400 more than one content type, not well-formed or an invalid value, 401 the report
/// names another sender.
pub fn receive(content_types: &[&str], body: &[u8], sender: &str) -> Result<Received, u16> {
    let content_type = match content_types {
        [] => None,
        [one] => Some(*one),
        _ => return Err(400),
    };
    let kind = content_type
        .and_then(|t| t.split(';').next())
        .map(|t| t.trim().to_ascii_lowercase());
    let report = match kind.as_deref() {
        Some(REPORT_TYPE) => true,
        Some(RATING_TYPE) => false,
        _ => return Err(415),
    };
    if body.len() > MAX_BODY {
        return Err(413);
    }
    let text = std::str::from_utf8(body).map_err(|_| 400u16)?;
    let limits = Limits {
        max_input: MAX_BODY,
        max_depth: 16,
        max_attributes: 32,
        max_name_len: 128,
        max_nodes: 8192,
    };
    let root = commscraft_xml::parse(text, &limits).map_err(|_| 400u16)?;
    let ns = root.namespace.as_deref().unwrap_or_default();
    match (report, root.name.as_str()) {
        (true, "VQReportEvent") if ns == NS_REPORT => report_of(&root, sender),
        (false, "CallQualityFeedbackReport") if ns == NS_RATING => rating_of(&root, sender),
        _ => Err(606),
    }
}

/// The reason phrase of an error code of [`receive`] (RFC 3261 §21; 606 §21.6.4).
pub fn reason(code: u16) -> &'static str {
    match code {
        400 => "Bad Request",
        401 => "Unauthorized",
        413 => "Request Entity Too Large",
        415 => "Unsupported Media Type",
        606 => "Not Acceptable",
        _ => "Server Internal Error",
    }
}

/// The payload's address is the sender's: both as the authenticator keeps addresses
/// (`normalise_aor`: lower case, no parameters), a name-addr's URI taken out of `<…>`.
fn same_address(named: &str, sender: &str) -> bool {
    let named = named.trim();
    let named = named
        .strip_prefix('<')
        .and_then(|n| n.split('>').next())
        .unwrap_or(named);
    match (
        commscraft_core_auth::normalise_aor(named),
        commscraft_core_auth::normalise_aor(sender),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Reports and ratings one user may send per window (inference: a report and a rating per
/// call, a few calls in ten minutes; more is a misuse that must not skew the figures).
pub const BUDGET: u32 = 30;
/// The window of [`BUDGET`], seconds.
pub const BUDGET_WINDOW: u64 = 600;
/// Users the budget follows at once (design bound: the largest deployment's users); beyond
/// that, after dropping expired windows, a new user's report is not counted (fail closed).
pub const BUDGET_USERS: usize = 100_000;

/// SRV-SR-58: how many reports and ratings each user has sent in the current window. A
/// request over the budget is answered 202 (accepted, not processed: §1.3) but neither counted
/// nor audited, so a client in a loop can skew neither the figures nor the audit log.
#[derive(Debug, Default)]
pub struct Budget {
    users: HashMap<String, (u64, u32)>,
}

impl Budget {
    /// Whether `user` may send one more at `now` (seconds); takes it from the budget.
    pub fn take(&mut self, user: &str, now: u64) -> bool {
        if !self.users.contains_key(user) && self.users.len() >= BUDGET_USERS {
            self.users
                .retain(|_, (start, _)| now < start.saturating_add(BUDGET_WINDOW));
            if self.users.len() >= BUDGET_USERS {
                return false;
            }
        }
        let (start, n) = self.users.entry(user.to_string()).or_insert((now, 0));
        if now >= start.saturating_add(BUDGET_WINDOW) {
            (*start, *n) = (now, 0);
        }
        if *n >= BUDGET {
            return false;
        }
        *n += 1;
        true
    }
}

fn report_of(root: &Element, sender: &str) -> Result<Received, u16> {
    let mut sessions = root.children_named("VQSessionReport").peekable();
    if sessions.peek().is_none() {
        return Err(400);
    }
    let mut streams = Vec::new();
    for session in sessions {
        // §3.2 (p. 79): 401 if From does not match LocalPAI, or FromURI without LocalPAI.
        let dialog = session.child("DialogInfo").ok_or(400u16)?;
        let named = dialog
            .child("LocalPAI")
            .or_else(|| dialog.child("FromURI"))
            .ok_or(401u16)?
            .text();
        if !same_address(&named, sender) {
            return Err(401);
        }
        for line in session.children_named("MediaLine") {
            for s in line.elements() {
                let inbound = match s.name.as_str() {
                    "InboundStream" => true,
                    "OutboundStream" => false,
                    _ => continue,
                };
                let stream = stream_of(s, inbound)?;
                if streams.len() < MAX_STREAMS {
                    streams.push(stream);
                }
            }
        }
    }
    Ok(Received::Report(streams))
}

/// A whole number of milliseconds (xs:int ≥ 0 in the schema).
fn millis(e: Option<&Element>) -> Result<Option<u32>, u16> {
    e.map(|e| e.text().trim().parse::<u32>().map_err(|_| 400u16))
        .transpose()
}

/// A loss rate 0…1 (xs:float) in parts per million; outside the range: 400.
fn rate(e: Option<&Element>) -> Result<Option<u32>, u16> {
    e.map(|e| {
        let v = e.text().trim().parse::<f64>().map_err(|_| 400u16)?;
        if !(0.0..=1.0).contains(&v) {
            return Err(400u16);
        }
        // In 0…1_000_000 after the check above, so the cast keeps the value.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Ok((v * 1_000_000.0).round() as u32)
    })
    .transpose()
}

fn stream_of(s: &Element, inbound: bool) -> Result<Stream, u16> {
    let network = s.child("Network");
    let get = |block: &str, item: &str| {
        network
            .and_then(|n| n.child(block))
            .and_then(|b| b.child(item))
    };
    Ok(Stream {
        inbound,
        jitter_ms: millis(get("Jitter", "InterArrival"))?,
        loss_ppm: rate(get("PacketLoss", "LossRate"))?,
        rtt_ms: millis(get("Delay", "RoundTrip"))?,
    })
}

fn rating_of(root: &Element, sender: &str) -> Result<Received, u16> {
    // The rating names its user in ReportingUserURI, the From of the reporting endpoint
    // (§2.2.2.1.1, p. 76); checked like a report's sender (inference from §3.2).
    let user = root.child("ReportingUserURI").ok_or(400u16)?.text();
    if !same_address(&user, sender) {
        return Err(401);
    }
    let stars = root
        .child("Rating")
        .ok_or(400u16)?
        .text()
        .trim()
        .parse::<u8>()
        .map_err(|_| 400u16)?;
    if !(1..=5).contains(&stars) {
        return Err(400);
    }
    Ok(Received::Rating(stars))
}

/// A histogram of one figure: counts per bucket (upper bounds `bounds`, the last one open),
/// their number and sum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Histogram {
    pub bounds: &'static [u32],
    /// Per bucket, not cumulative; one more than `bounds` (the open bucket).
    pub buckets: Vec<u64>,
    pub count: u64,
    pub sum: u64,
}

impl Histogram {
    fn new(bounds: &'static [u32]) -> Self {
        Self {
            bounds,
            buckets: vec![0; bounds.len() + 1],
            count: 0,
            sum: 0,
        }
    }

    fn add(&mut self, v: u32) {
        let i = self
            .bounds
            .iter()
            .position(|b| v <= *b)
            .unwrap_or(self.bounds.len());
        if let Some(n) = self.buckets.get_mut(i) {
            *n = n.saturating_add(1);
        }
        self.count = self.count.saturating_add(1);
        self.sum = self.sum.saturating_add(u64::from(v));
    }
}

/// Jitter buckets in milliseconds (inference: below 30 ms a jitter buffer hides it).
pub const JITTER_MS: &[u32] = &[5, 10, 20, 30, 50, 100];
/// Loss buckets in parts per million (0.1 % … 10 %).
pub const LOSS_PPM: &[u32] = &[1_000, 5_000, 10_000, 20_000, 50_000, 100_000];
/// Round trip buckets in milliseconds (inference from ITU-T G.114: up to 150 ms one way, so
/// 300 ms round trip, is acceptable for most uses).
pub const RTT_MS: &[u32] = &[50, 100, 150, 200, 300, 500];

/// What the node received since start (SRV-SR-58): counts and figures, no users.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Totals {
    pub reports: u64,
    /// Ratings per star, 1 to 5.
    pub ratings: [u64; 5],
    pub jitter: Histogram,
    pub loss: Histogram,
    pub rtt: Histogram,
}

impl Default for Totals {
    fn default() -> Self {
        Self {
            reports: 0,
            ratings: [0; 5],
            jitter: Histogram::new(JITTER_MS),
            loss: Histogram::new(LOSS_PPM),
            rtt: Histogram::new(RTT_MS),
        }
    }
}

impl Totals {
    pub fn add(&mut self, r: &Received) {
        match r {
            Received::Report(streams) => {
                self.reports = self.reports.saturating_add(1);
                for s in streams {
                    if let Some(v) = s.jitter_ms {
                        self.jitter.add(v);
                    }
                    if let Some(v) = s.loss_ppm {
                        self.loss.add(v);
                    }
                    if let Some(v) = s.rtt_ms {
                        self.rtt.add(v);
                    }
                }
            }
            Received::Rating(stars) => {
                if let Some(n) = usize::from(*stars)
                    .checked_sub(1)
                    .and_then(|i| self.ratings.get_mut(i))
                {
                    *n = n.saturating_add(1);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
