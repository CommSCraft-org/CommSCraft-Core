//! The HTTPS services of the CommsCraft Server as plain functions: request in, response out.
//! The transport (hyper, rustls, mTLS) is the program's adapter.
//!
//! - [`admin`]: the admin API (only over mTLS, roles per administrator certificate;
//!   SRV-SR-11, plan §3.4 "Administration"), status and OpenMetrics.
//! - [`autodiscover`]: Lync Autodiscover ([MS-OCDISCWS]).
//! - [`certprov`]: the certificate provisioning service for TLS-DSK ([MS-OCAUTHWS]).
//! - [`dlx`]: address book search and distribution list expansion ([MS-DLX]).

pub mod abs;
pub mod admin;
pub mod autodiscover;
pub mod certprov;
pub mod channel_binding;
pub mod dlx;
pub mod health;
pub mod meet;
pub mod wellknown;

/// Largest Negotiate token taken (base64 text): Kerberos AP-REQs with a PAC stay well below.
pub const MAX_NEGOTIATE: usize = 48 * 1024;

/// The 401 that asks for HTTP Negotiate (RFC 4559 §4.1); NTLM and Basic are never offered.
pub fn negotiate_challenge() -> Response {
    let mut r = Response::new(401, "text/plain", Vec::new());
    r.headers.push(("www-authenticate", "Negotiate".into()));
    r
}

/// The Kerberos token of an `Authorization: Negotiate …` header (RFC 4559 §4.2), or the 401.
pub fn negotiate_token(req: &Request) -> Result<Vec<u8>, Response> {
    let auth = req
        .header("authorization")
        .ok_or_else(negotiate_challenge)?;
    let (scheme, token) = auth
        .trim()
        .split_once(' ')
        .ok_or_else(negotiate_challenge)?;
    if !scheme.eq_ignore_ascii_case("Negotiate") || token.len() > MAX_NEGOTIATE {
        return Err(negotiate_challenge());
    }
    match commscraft_sipae::base64::decode(token.trim()) {
        Ok(t) if !t.is_empty() => Ok(t),
        _ => Err(negotiate_challenge()),
    }
}

/// A request as the adapter hands it in (body already bounded by the adapter).
#[derive(Debug, Clone, Default)]
pub struct Request {
    pub method: String,
    /// Path without query, as received (percent-encoded).
    pub path: String,
    /// Raw query string without `?`.
    pub query: String,
    /// Header names in lower case.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// A query parameter, percent-decoded.
    pub fn query_param(&self, name: &str) -> Option<String> {
        self.query.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            k.eq_ignore_ascii_case(name)
                .then(|| percent_decode(v))
                .flatten()
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn new(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    pub fn json(status: u16, value: &serde_json::Value) -> Self {
        Self::new(
            status,
            "application/json",
            serde_json::to_vec(value).unwrap_or_default(),
        )
    }

    /// An error with a short reason (no internal details).
    pub fn error(status: u16, reason: &str) -> Self {
        Self::json(status, &serde_json::json!({ "error": reason }))
    }
}

/// Decodes `%XX` and `+` (form encoding in queries); `None` for broken escapes or non-UTF-8.
pub fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        match c {
            b'%' => {
                let hex = s.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}
