//! `GET /.well-known/commscraft` ([RFC 8615] §3): tells the CommSCraft client that this is a
//! CommSCraft Core and where SIP over secure WebSocket ([RFC 7118]) is reached. A Skype for
//! Business deployment has no such document, so the client finds out without trying.
//!
//! The document is JSON ([RFC 8259]) in our own format (**inference**: no standard names
//! SIP-over-WebSocket endpoints); clients ignore unknown members, so later versions can add
//! endpoints:
//!
//! ```json
//! { "version": 1, "sip": { "websocket": "wss://pool.contoso.test:8445/sip" },
//!   "auth": { "oidc": { "issuer": "https://idp.contoso.test/realms/cs",
//!                       "client_id": "commscraft", "scope": "openid", "dpop": true } } }
//! ```
//!
//! `media.dtls_srtp` (**inference**, our own member) tells the client that calls between
//! CommSCraft clients at this server may key SRTP with DTLS-SRTP ([RFC 5764], AES-GCM per
//! [RFC 7714]) instead of SDES ([RFC 4568]): the keys then never pass through the server's SIP
//! side, so neither the server nor its logs can see them (SRV-SR-32). Default on; `[media]
//! dtls_srtp = false` leaves it out and clients keep SDES. A Skype for Business Server has no
//! such document, so its clients and calls never see DTLS offers.
//!
//! `media.srtp_gcm` (**inference**, our own member) tells the client that the server's clients
//! and its conferencing unit take AEAD_AES_256_GCM SDES keys ([RFC 7714] §14.1). The key then
//! travels in the SIP signalling, over TLS with a hybrid post-quantum key exchange, so clients
//! prefer it to DTLS-SRTP, whose key exchange is classical (SRV-SR-50). Default on; `[media]
//! srtp_gcm = false` leaves it out and clients keep AES_CM or DTLS-SRTP.
//!
//! `media.turn_rfc8656` (**inference**, our own member) tells the client that the media relay
//! named by the Media Relay Authentication Service also speaks TURN after [RFC 8656] on the same
//! address and port, with the same credentials and SHA-256 integrity ([RFC 8489] §9.2), so it
//! need not use MS-TURN (SRV-SR-33). Default on; `[media] turn_rfc8656 = false` leaves it out.
//!
//! `auth.oidc` names the identity provider whose DPoP-bound access tokens the WebSocket accepts
//! (SRV-SR-31): the "preconfigured" authorization server of [RFC 8898] §1.4.2; the client finds
//! the provider's endpoints in its metadata ([RFC 8414]). Only when `[oidc]` is configured.
//!
//! `e2ee.core_keys` (**inference**, our own member) names the SHA-384 fingerprints of the keys
//! that sign member credentials of end-to-end meetings (SRV-SR-53), 96 hex digits each, the
//! current key first: the client takes credentials only under these. Only when `[e2ee]` is on.
//!
//! It is public by nature (it is fetched before sign-in): it holds nothing but the endpoint the
//! operator configured, no version, no user data (SRV-SR-28). The client only accepts endpoints
//! inside the user's SIP domain.
//!
//! [RFC 8615]: https://www.rfc-editor.org/rfc/rfc8615
//! [RFC 7118]: https://www.rfc-editor.org/rfc/rfc7118
//! [RFC 8259]: https://www.rfc-editor.org/rfc/rfc8259
//! [RFC 8414]: https://www.rfc-editor.org/rfc/rfc8414
//! [RFC 8898]: https://www.rfc-editor.org/rfc/rfc8898
//! [RFC 5764]: https://www.rfc-editor.org/rfc/rfc5764
//! [RFC 7714]: https://www.rfc-editor.org/rfc/rfc7714
//! [RFC 4568]: https://www.rfc-editor.org/rfc/rfc4568

use crate::{Request, Response};

/// The well-known path (RFC 8615 §3).
pub const PATH: &str = "/.well-known/commscraft";
/// The document version.
pub const VERSION: u32 = 1;

/// The identity provider named to clients (`auth.oidc`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Oidc {
    pub issuer: String,
    pub client_id: String,
    pub scope: String,
}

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

/// What the document announces about calls (`[media]`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Media {
    pub dtls_srtp: bool,
    /// AEAD_AES_256_GCM over SDES (SRV-SR-50).
    pub srtp_gcm: bool,
    pub turn_rfc8656: bool,
    /// Conferences forward each participant's audio to clients on the unit's terms.
    pub sfu: bool,
}

/// The document for the configured endpoint (checked with [`check_url`] at start-up); 404 when
/// SIP over WebSocket is off.
pub fn handle(
    req: &Request,
    websocket: Option<&str>,
    oidc: Option<&Oidc>,
    media: Media,
    core_keys: &[[u8; 48]],
) -> Response {
    document(req, websocket, false, oidc, media, core_keys)
}

/// The same document from an edge: `sip.access` is `"external"`, so the client knows it signs
/// in from outside and takes the internet relay ([MS-AVEDGEA] 20250520 §1.5).
pub fn handle_external(
    req: &Request,
    websocket: Option<&str>,
    oidc: Option<&Oidc>,
    media: Media,
    core_keys: &[[u8; 48]],
) -> Response {
    document(req, websocket, true, oidc, media, core_keys)
}

fn document(
    req: &Request,
    websocket: Option<&str>,
    external: bool,
    oidc: Option<&Oidc>,
    media: Media,
    core_keys: &[[u8; 48]],
) -> Response {
    if req.method != "GET" && req.method != "HEAD" {
        return Response::error(405, "method not allowed");
    }
    let Some(url) = websocket else {
        return Response::error(404, "not found");
    };
    let mut sip = serde_json::Map::new();
    sip.insert("websocket".into(), url.into());
    if external {
        sip.insert("access".into(), "external".into());
    }
    let mut doc = serde_json::json!({ "version": VERSION, "sip": sip });
    let mut announced = serde_json::Map::new();
    if media.dtls_srtp {
        announced.insert("dtls_srtp".into(), true.into());
    }
    if media.srtp_gcm {
        announced.insert("srtp_gcm".into(), true.into());
    }
    if media.turn_rfc8656 {
        announced.insert("turn_rfc8656".into(), true.into());
    }
    if media.sfu {
        announced.insert("sfu".into(), true.into());
    }
    if let (false, Some(m)) = (announced.is_empty(), doc.as_object_mut()) {
        m.insert("media".into(), announced.into());
    }
    if let (Some(o), Some(m)) = (oidc, doc.as_object_mut()) {
        m.insert(
            "auth".into(),
            serde_json::json!({ "oidc": {
                "issuer": o.issuer, "client_id": o.client_id, "scope": o.scope, "dpop": true
            } }),
        );
    }
    if let (false, Some(m)) = (core_keys.is_empty(), doc.as_object_mut()) {
        let hex: Vec<String> = core_keys
            .iter()
            .take(4)
            .map(|k| k.iter().map(|b| format!("{b:02x}")).collect())
            .collect();
        m.insert("e2ee".into(), serde_json::json!({ "core_keys": hex }));
    }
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
        let r = handle(
            &req("GET", PATH),
            Some("wss://pool.contoso.test:8445/sip"),
            None,
            Media::default(),
            &[],
        );
        assert_eq!((r.status, r.content_type), (200, "application/json"));
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"version": 1, "sip": {"websocket": "wss://pool.contoso.test:8445/sip"}})
        );
        assert_eq!(
            handle(&req("GET", PATH), None, None, Media::default(), &[]).status,
            404
        );
        assert_eq!(
            handle(
                &req("POST", PATH),
                Some("wss://a.contoso.test/sip"),
                None,
                Media::default(),
                &[],
            )
            .status,
            405
        );
        // From an edge: the client is told it is outside, nothing else changes.
        let r = handle_external(
            &req("GET", PATH),
            Some("wss://edge.contoso.test/sip"),
            None,
            Media::default(),
            &[],
        );
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["sip"]["access"], "external");
        assert_eq!(v["sip"]["websocket"], "wss://edge.contoso.test/sip");
        assert!(is_service(&req("GET", PATH)));
        assert!(!is_service(&req("GET", "/.well-known/commscraft/x")));
    }

    /// SRV-SR-31: the provider appears only when configured, with nothing but its public data.
    #[test]
    fn names_the_identity_provider_when_configured() {
        let o = Oidc {
            issuer: "https://idp.contoso.test/realms/cs".into(),
            client_id: "commscraft".into(),
            scope: "openid".into(),
        };
        let r = handle(
            &req("GET", PATH),
            Some("wss://pool.contoso.test/sip"),
            Some(&o),
            Media::default(),
            &[],
        );
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(
            v["auth"],
            serde_json::json!({"oidc": {"issuer": "https://idp.contoso.test/realms/cs",
                "client_id": "commscraft", "scope": "openid", "dpop": true}})
        );
    }

    /// SRV-SR-32, SRV-SR-33: DTLS-SRTP and RFC 8656 TURN are announced unless the operator
    /// switched them off.
    #[test]
    fn announces_dtls_srtp_and_rfc_turn_when_on() {
        let doc = |dtls_srtp: bool, turn_rfc8656: bool| -> serde_json::Value {
            let r = handle(
                &req("GET", PATH),
                Some("wss://pool.contoso.test/sip"),
                None,
                Media {
                    dtls_srtp,
                    turn_rfc8656,
                    ..Media::default()
                },
                &[],
            );
            serde_json::from_slice(&r.body).unwrap()
        };
        assert_eq!(
            doc(true, true)["media"],
            serde_json::json!({"dtls_srtp": true, "turn_rfc8656": true})
        );
        assert_eq!(
            doc(true, false)["media"],
            serde_json::json!({"dtls_srtp": true})
        );
        assert_eq!(
            doc(false, true)["media"],
            serde_json::json!({"turn_rfc8656": true})
        );
        assert!(doc(false, false).get("media").is_none());
    }

    /// SRV-SR-50: AES-256-GCM over SDES is announced unless switched off.
    #[test]
    fn announces_srtp_gcm_when_on() {
        let doc = |srtp_gcm: bool| -> serde_json::Value {
            let r = handle(
                &req("GET", PATH),
                Some("wss://pool.contoso.test/sip"),
                None,
                Media {
                    srtp_gcm,
                    ..Media::default()
                },
                &[],
            );
            serde_json::from_slice(&r.body).unwrap()
        };
        assert_eq!(doc(true)["media"], serde_json::json!({"srtp_gcm": true}));
        assert!(doc(false).get("media").is_none());
    }

    /// SRV-SR-49: the forwarding unit is announced unless switched off.
    #[test]
    fn announces_the_forwarding_unit_when_on() {
        let doc = |sfu: bool| -> serde_json::Value {
            let r = handle(
                &req("GET", PATH),
                Some("wss://pool.contoso.test/sip"),
                None,
                Media {
                    sfu,
                    ..Media::default()
                },
                &[],
            );
            serde_json::from_slice(&r.body).unwrap()
        };
        assert_eq!(doc(true)["media"], serde_json::json!({"sfu": true}));
        assert!(doc(false).get("media").is_none());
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

    /// SRV-SR-53: the fingerprints of the Core keys, in hex, only when end-to-end meetings
    /// are on; the client's parser takes them.
    #[test]
    fn names_the_core_keys_of_end_to_end_meetings() {
        let get = |keys: &[[u8; 48]]| {
            let r = handle(
                &req("GET", PATH),
                Some("wss://pool.contoso.test/sip"),
                None,
                Media::default(),
                keys,
            );
            serde_json::from_slice::<serde_json::Value>(&r.body).unwrap()
        };
        assert!(get(&[]).get("e2ee").is_none());
        let v = get(&[[0xab; 48], [0x01; 48]]);
        assert_eq!(
            v["e2ee"]["core_keys"],
            serde_json::json!(["ab".repeat(48), "01".repeat(48)])
        );
    }
}
