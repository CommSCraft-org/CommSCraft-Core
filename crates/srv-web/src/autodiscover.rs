//! Lync Autodiscover, server side ([MS-OCDISCWS] 20250520).
//!
//! Served resources (paths compared case-insensitively):
//! - Root: `/` and `/autodiscover/autodiscoverservice.svc/root` with `sipuri` (§3.1.5.2, p. 19):
//!   links `Domain`, `User`, `Self` (example §4.1, p. 24);
//! - Domain: `…/root/domain` – always 200 with `SipClientInternalAccess` and
//!   `SipClientExternalAccess` when configured (§3.1.5.4, pp. 20–21);
//! - User: `…/root/user` – needs `X-Ms-WebTicket` (§3.1.5.3, p. 19); the web ticket service
//!   comes later, so the answer is always 401 with an HTML body (documented for 401).
//!
//! Content negotiation per §3.1.5.1 (p. 18): no Accept, `*/*` or the JSON type → JSON; the XML
//! type → XML; anything else → 406. GET only.
//!
//! Security by design (SRV-SR-17): every URL and host in an answer comes from the configuration,
//! which [`Config::check`] has proven to lie inside the configured SIP domains; nothing from the
//! request (Host header, sipuri) is echoed into a URL except a configured domain name. A sipuri
//! of a foreign domain gets 404 instead of the documented `Redirect` (inference: this server
//! knows no next hop, and it must never send a client elsewhere).

use crate::{Request, Response};

pub const XML: &str = "application/vnd.microsoft.rtc.autodiscover+xml;v=1";
pub const JSON: &str = "application/vnd.microsoft.rtc.autodiscover+json;v=1";

const ROOT: &str = "/autodiscover/autodiscoverservice.svc/root";
const MAX_SIPURI: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessLocation {
    Internal,
    External,
}

impl AccessLocation {
    /// The examples write "Internal" (§4.1, p. 24); §2.2.5.1 (p. 16) "internal" – clients compare
    /// case-insensitively (inference from the conflict).
    fn as_str(self) -> &'static str {
        match self {
            AccessLocation::Internal => "Internal",
            AccessLocation::External => "External",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipAccess {
    pub fqdn: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The SIP domains served (lower case).
    pub domains: Vec<String>,
    /// Host and port under which this HTTPS service is reached (for the links).
    pub web_host: String,
    pub web_port: u16,
    pub access_location: AccessLocation,
    pub internal: Option<SipAccess>,
    pub external: Option<SipAccess>,
}

fn dns_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// `host` is `domain` or below it.
pub fn in_domain(host: &str, domain: &str) -> bool {
    host == domain || host.strip_suffix(domain).is_some_and(|p| p.ends_with('.'))
}

impl Config {
    /// SRV-SR-17: all names are DNS names in lower case and lie inside a configured domain.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.domains.is_empty() || !self.domains.iter().all(|d| dns_name(d)) {
            return Err("domains must be lower-case DNS names");
        }
        let inside = |h: &str| dns_name(h) && self.domains.iter().any(|d| in_domain(h, d));
        if !inside(&self.web_host) || self.web_port == 0 {
            return Err("autodiscover web host must lie inside a SIP domain");
        }
        for a in [&self.internal, &self.external].into_iter().flatten() {
            if !inside(&a.fqdn) || a.port == 0 {
                return Err("SIP access fqdn must lie inside a SIP domain");
            }
        }
        if self.internal.is_none() && self.external.is_none() {
            return Err("at least one SIP access point is needed");
        }
        Ok(())
    }

    fn base(&self) -> String {
        if self.web_port == 443 {
            format!("https://{}{ROOT}", self.web_host)
        } else {
            format!("https://{}:{}{ROOT}", self.web_host, self.web_port)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Xml,
    Json,
}

fn media_type_is(value: &str, wanted: &str) -> bool {
    let norm = |s: &str| {
        s.split(';')
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.starts_with("q="))
            .collect::<Vec<_>>()
            .join(";")
    };
    norm(value) == norm(wanted)
}

/// §3.1.5.1 table (p. 18); the first acceptable entry wins.
fn negotiate(accept: Option<&str>) -> Option<Format> {
    let Some(accept) = accept.filter(|a| !a.trim().is_empty()) else {
        return Some(Format::Json);
    };
    accept.split(',').find_map(|v| {
        if media_type_is(v, XML) {
            Some(Format::Xml)
        } else if media_type_is(v, JSON) || media_type_is(v, "*/*") {
            Some(Format::Json)
        } else {
            None
        }
    })
}

/// The domain of a sipuri (with or without `sip:`, footnote <1>, p. 30), if it is served.
fn served_domain(sipuri: &str, cfg: &Config) -> Option<String> {
    if sipuri.len() > MAX_SIPURI {
        return None;
    }
    let s = sipuri.trim();
    let s = s
        .get(..4)
        .filter(|p| p.eq_ignore_ascii_case("sip:"))
        .and_then(|_| s.get(4..))
        .unwrap_or(s);
    let (user, domain) = s.rsplit_once('@')?;
    if user.is_empty() {
        return None;
    }
    let domain = domain.to_ascii_lowercase();
    cfg.domains.iter().find(|d| **d == domain).cloned()
}

fn escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            _ => o.push(c),
        }
    }
    o
}

enum Body {
    Root(Vec<(&'static str, String)>),
    Domain(Vec<(&'static str, SipAccess)>),
}

fn render(cfg: &Config, body: &Body, format: Format) -> Response {
    let loc = cfg.access_location.as_str();
    let (content_type, text) = match format {
        Format::Xml => {
            let mut x = format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
                 <AutodiscoverResponse AccessLocation=\"{loc}\">"
            );
            match body {
                Body::Root(links) => {
                    x.push_str("<Root>");
                    for (t, h) in links {
                        x.push_str(&format!("<Link token=\"{t}\" href=\"{}\"/>", escape(h)));
                    }
                    x.push_str("</Root>");
                }
                Body::Domain(access) => {
                    x.push_str("<Domain>");
                    for (n, a) in access {
                        x.push_str(&format!(
                            "<{n} fqdn=\"{}\" port=\"{}\"/>",
                            escape(&a.fqdn),
                            a.port
                        ));
                    }
                    x.push_str("</Domain>");
                }
            }
            x.push_str("</AutodiscoverResponse>");
            (XML, x)
        }
        Format::Json => {
            // §2.2.4.1 JSON schema: all three members are present, two of them null.
            let (root, domain) = match body {
                Body::Root(links) => {
                    let l: Vec<_> = links
                        .iter()
                        .map(|(t, h)| serde_json::json!({ "token": t, "href": h }))
                        .collect();
                    (serde_json::json!({ "Links": l }), serde_json::Value::Null)
                }
                Body::Domain(access) => {
                    let mut d = serde_json::Map::new();
                    for (n, a) in access {
                        d.insert(
                            (*n).to_string(),
                            serde_json::json!({ "fqdn": a.fqdn, "port": a.port.to_string() }),
                        );
                    }
                    d.insert("Links".into(), serde_json::json!([]));
                    (serde_json::Value::Null, serde_json::Value::Object(d))
                }
            };
            let v = serde_json::json!({
                "AccessLocation": loc, "Root": root, "User": null, "Domain": domain,
            });
            (JSON, v.to_string())
        }
    };
    let mut r = Response::new(200, content_type, text);
    r.headers.push(("cache-control", "no-cache".into()));
    r
}

/// Handles one Autodiscover request. `cfg` must have passed [`Config::check`].
pub fn handle(req: &Request, cfg: &Config) -> Response {
    let path = req.path.to_ascii_lowercase();
    let path = path
        .strip_suffix('/')
        .filter(|p| !p.is_empty())
        .unwrap_or(&path);
    enum Res {
        Root,
        Domain,
        User,
    }
    let res = match path {
        "/" => Res::Root,
        p if p == ROOT => Res::Root,
        p if p.strip_prefix(ROOT) == Some("/domain") => Res::Domain,
        p if p.strip_prefix(ROOT) == Some("/user") => Res::User,
        _ => return Response::new(404, "text/plain", Vec::new()),
    };
    if !req.method.eq_ignore_ascii_case("GET") {
        let mut r = Response::new(405, "text/plain", Vec::new());
        r.headers.push(("allow", "GET".into()));
        return r;
    }
    let Some(format) = negotiate(req.header("accept")) else {
        return Response::new(406, "text/plain", Vec::new());
    };
    match res {
        Res::User => Response::new(
            401,
            "text/html; charset=utf-8",
            "<html><body>401 Unauthorized: a web ticket is required.</body></html>",
        ),
        Res::Domain => {
            let mut access = Vec::new();
            if let Some(a) = &cfg.internal {
                access.push(("SipClientInternalAccess", a.clone()));
            }
            if let Some(a) = &cfg.external {
                access.push(("SipClientExternalAccess", a.clone()));
            }
            render(cfg, &Body::Domain(access), format)
        }
        Res::Root => {
            // §3.1.5.2: the Root request MUST carry sipuri; `originalDomain` is what the links
            // of the example carry (§4.1) and is accepted on a Self request.
            let domain = req
                .query_param("sipuri")
                .and_then(|s| served_domain(&s, cfg))
                .or_else(|| {
                    req.query_param("originalDomain")
                        .map(|d| d.to_ascii_lowercase())
                        .and_then(|d| cfg.domains.iter().find(|x| **x == d).cloned())
                });
            let Some(domain) = domain else {
                return Response::new(404, "text/plain", Vec::new());
            };
            let base = cfg.base();
            let q = format!("?originalDomain={domain}");
            render(
                cfg,
                &Body::Root(vec![
                    ("Domain", format!("{base}/domain{q}")),
                    ("User", format!("{base}/user{q}")),
                    ("Self", format!("{base}{q}")),
                ]),
                format,
            )
        }
    }
}

#[cfg(test)]
mod tests;
