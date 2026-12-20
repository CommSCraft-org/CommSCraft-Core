//! `GET /.well-known/commscraft` ([RFC 8615] §3): tells the CommSCraft client that this is a
//! CommsCraft server and where SIP over secure WebSocket ([RFC 7118]) is reached. A Skype for
//! Business deployment has no such document, so the client finds out without trying.
//!
//! The document is JSON ([RFC 8259]) in our own format (**inference**: no standard names
//! SIP-over-WebSocket endpoints); clients ignore unknown members, so later versions can add
//! endpoints:
//!
//! ```json
//! { "version": 1, "sip": { "websocket": "wss://pool.contoso.test:8445/sip" } }
//! ```
//!
//! It is public by nature (it is fetched before sign-in): it holds nothing but the endpoint the
//! operator configured, no version, no user data (SRV-SR-28). The client only accepts endpoints
//! inside the user's SIP domain.
//!
//! [RFC 8615]: https://www.rfc-editor.org/rfc/rfc8615
//! [RFC 7118]: https://www.rfc-editor.org/rfc/rfc7118
//! [RFC 8259]: https://www.rfc-editor.org/rfc/rfc8259

use crate::{Request, Response};

/// The well-known path (RFC 8615 §3).
pub const PATH: &str = "/.well-known/commscraft";
/// The document version.
pub const VERSION: u32 = 1;

pub fn is_service(req: &Request) -> bool {
    req.path == PATH
}

/// Checks a configured `wss://host[:port]/path` ([RFC 6455] §3): DNS host name, no user info, no
/// query or fragment, nothing that could break the JSON or a header.
///
/// [RFC 6455]: https://www.rfc-editor.org/rfc/rfc6455
pub fn check_url(url: &str) -> Result<(), String> {
    let rest = url
        .strip_prefix("wss://")
        .ok_or("the WebSocket URL must start with wss://")?;
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let numeric_tld = host
        .rsplit('.')
        .next()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
    if host.len() > 253 || !host.contains('.') || numeric_tld || !host.split('.').all(label_ok) {
        return Err("the WebSocket URL needs a DNS host name".into());
    }
    if let Some(p) = port {
        if p.starts_with('0') || p.parse::<u16>().map_or(true, |n| n == 0) {
            return Err("the WebSocket URL has a bad port".into());
        }
    }
    if !path.starts_with('/')
        || path
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || "?#\"<>\\^`{|}".contains(c))
    {
        return Err("the WebSocket URL needs a plain path starting with /".into());
    }
    Ok(())
}

/// The document for the configured endpoint (checked with [`check_url`] at start-up); 404 when
/// SIP over WebSocket is off.
pub fn handle(req: &Request, websocket: Option<&str>) -> Response {
    if req.method != "GET" && req.method != "HEAD" {
        return Response::error(405, "method not allowed");
    }
    let Some(url) = websocket else {
        return Response::error(404, "not found");
    };
    let doc = serde_json::json!({ "version": VERSION, "sip": { "websocket": url } });
    let mut r = Response::new(200, "application/json", doc.to_string());
    // Cached for an hour, like other discovery answers; changes are rare.
    r.headers.push(("Cache-Control", "max-age=3600".into()));
    r
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn req(method: &str, path: &str) -> Request {
        Request {
            method: method.into(),
            path: path.into(),
            query: String::new(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    #[test]
    fn names_only_the_websocket_endpoint() {
        let r = handle(&req("GET", PATH), Some("wss://pool.contoso.test:8445/sip"));
        assert_eq!((r.status, r.content_type), (200, "application/json"));
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"version": 1, "sip": {"websocket": "wss://pool.contoso.test:8445/sip"}})
        );
        assert_eq!(handle(&req("GET", PATH), None).status, 404);
        assert_eq!(
            handle(&req("POST", PATH), Some("wss://a.contoso.test/sip")).status,
            405
        );
        assert!(is_service(&req("GET", PATH)));
        assert!(!is_service(&req("GET", "/.well-known/commscraft/x")));
    }

    #[test]
    fn only_plain_wss_urls_are_configured() {
        assert!(check_url("wss://pool.contoso.test/sip").is_ok());
        assert!(check_url("wss://pool.contoso.test:8445/sip").is_ok());
        for bad in [
            "ws://pool.contoso.test/sip",
            "wss://192.0.2.1/sip",
            "wss://[2001:db8::1]/sip",
            "wss://user@pool.contoso.test/sip",
            "wss://pool.contoso.test:0/sip",
            "wss://pool.contoso.test:99999/sip",
            "wss://pool.contoso.test",
            "wss://pool.contoso.test/sip?x",
            "wss://pool.contoso.test/s\"ip",
            "wss://pool.contoso.test/sip\r\n",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
    }
}
