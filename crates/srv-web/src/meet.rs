//! The Join Manager for meeting links ([MS-CONFBAS] 20250520 §2.2.6, pp. 54–56).
//!
//! A client asks `GET <join-url>` with `Accept: Application/vnd.microsoft.lync.meeting+xml;
//! ver=15.0` (§2.2.6.1, p. 54) and gets the ocsmeet `conf-info` document (§2.2.6.3, p. 55) whose
//! `conf-uri` is the focus of the meeting. The join URL is
//! `https://<web host>:<port>/meet/<domain>/<user>/<id>` (inference: the example of §2.2.6.3 has
//! `/meet/<user>/<key>` on a host of the domain; one web service here serves several domains,
//! so the domain is in the path). The `id` is the 128 random bits of the conference URI
//! (SRV-SR-09), so a link cannot be guessed.
//!
//! Security by design (SRV-SR-23): "conf-uri: This element MUST be set to the parsed conference
//! URI … or an empty string if the conferencing join web URL could not be parsed" – the answer
//! is computed from the path alone, so it tells nothing about whether a meeting exists (no
//! oracle, no state); only our domains, bounded user parts and 32 hex digits parse; the echoed
//! URL is rebuilt from the configured base and the parsed parts, never the raw request. No
//! credentials are asked for (the focus admits or puts in the lobby). Browsers (no such Accept)
//! get a static page without script (we have no web client). GET and HEAD only.

use crate::{Request, Response};

/// The Accept type of a client (§2.2.6.1, p. 54), compared without case and parameters.
pub const ACCEPT: &str = "application/vnd.microsoft.lync.meeting+xml";
/// The document namespace (§2.2.6.3 example, p. 55).
pub const NS: &str = "http://schemas.microsoft.com/rtc/2009/05/simplejoinconfdoc";
/// Path prefix of the join URLs.
pub const PATH: &str = "/meet/";
/// User part of a join URL, at most (bytes).
const MAX_USER: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// `https://host:port` of this web service (from the Autodiscover configuration).
    pub base: String,
    /// Our SIP domains, lower case.
    pub domains: Vec<String>,
}

/// Whether `r` is for the Join Manager.
pub fn is_service(r: &Request) -> bool {
    r.path.len() > PATH.len()
        && r.path
            .get(..PATH.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(PATH))
}

/// The join URL of a conference of organizer `aor` with URI id `id` (`None` where the address
/// or the id would not parse back).
pub fn join_url(base: &str, aor: &str, id: &str) -> Option<String> {
    let (user, domain) = aor.strip_prefix("sip:")?.rsplit_once('@')?;
    (user_ok(user) && domain_ok(domain) && id_ok(id))
        .then(|| format!("{base}{PATH}{domain}/{user}/{id}"))
}

fn user_ok(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= MAX_USER
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn domain_ok(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn id_ok(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// (domain, user, id) of a join path of ours.
fn parse(path: &str, cfg: &Config) -> Option<(String, String, String)> {
    let rest = path.get(PATH.len()..)?;
    let mut parts = rest.split('/');
    let (domain, user, id) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    // The parts as spelled in the focus URI (the conference is found by them); the domain only
    // one of ours.
    let ours = cfg.domains.iter().any(|d| d.eq_ignore_ascii_case(domain));
    (user_ok(user) && id_ok(id) && ours)
        .then(|| (domain.to_string(), user.to_string(), id.to_string()))
}

fn wants_xml(r: &Request) -> bool {
    r.header("accept").is_some_and(|a| {
        a.split(',').any(|t| {
            t.split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case(ACCEPT))
        })
    })
}

fn hardened(mut r: Response) -> Response {
    r.headers.push(("Cache-Control", "no-store".into()));
    r.headers.push((
        "Content-Security-Policy",
        "default-src 'none'; frame-ancestors 'none'".into(),
    ));
    r.headers.push(("Referrer-Policy", "no-referrer".into()));
    r
}

/// Answers a Join Manager request.
pub fn handle(r: &Request, cfg: &Config) -> Response {
    if r.method != "GET" && r.method != "HEAD" {
        let mut resp = Response::new(405, "text/plain", Vec::new());
        resp.headers.push(("Allow", "GET, HEAD".into()));
        return hardened(resp);
    }
    if !wants_xml(r) {
        return hardened(Response::new(
            200,
            "text/html; charset=utf-8",
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Meeting</title></head><body><p>Open this meeting link in your communications client.</p></body></html>",
        ));
    }
    let doc = match parse(&r.path, cfg) {
        Some((domain, user, id)) => format!(
            "<conf-uri>sip:{user}@{domain};gruu;opaque=app:conf:focus:id:{id}</conf-uri><server-time>0</server-time><original-incoming-url>{}{PATH}{domain}/{user}/{id}</original-incoming-url><conf-key>{id}</conf-key>",
            commscraft_xml::escape(&cfg.base)
        ),
        None => "<conf-uri></conf-uri><server-time>0</server-time>".to_string(),
    };
    hardened(Response::new(
        200,
        "application/vnd.microsoft.lync.meeting+xml; charset=utf-8",
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><conf-info xmlns=\"{NS}\">{doc}</conf-info>"
        ),
    ))
}

#[cfg(test)]
mod tests;
