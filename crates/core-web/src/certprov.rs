//! The certificate provisioning service for TLS-DSK over HTTPS ([MS-OCAUTHWS] 20250520
//! §3.1.4.1, pp. 25–30): HTTP Negotiate with Kerberos (RFC 4559 §4), then GetAndPublishCert
//! (`commscraft-core-certprov`).
//!
//! - Only POST to [`PATH`] with the operation's SOAPAction; everything else is 404/405/400.
//! - Without a Kerberos token: 401 with `WWW-Authenticate: Negotiate` (RFC 4559 §4.1). The token
//!   is accepted by the adapter (GSSAPI, service `HTTP/<host>`); this module only takes it out of
//!   the header and acts on the resulting principal.
//! - SRV-SR-18: a certificate is issued only for an Entity the authenticated principal may use
//!   (the same directory as the SIP sign-in); every issue and refusal is audited.
//! - SOAP-level refusals are HTTP 200 with `ResponseClass="Error"` (§3.1.4.1.3.2, p. 28;
//!   the status code itself is not specified: inference).

use crate::{Request, Response};
use commscraft_core_auth::Directory;
use commscraft_core_certprov::{
    error_response, parse_request, response, CertIssuer, Code, Refusal, CONTENT_TYPE, PATH,
    SOAP_ACTION,
};

pub use crate::MAX_NEGOTIATE;

/// What happened, for the audit log (no keys, no tokens, no certificate content).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertAudit {
    Issued {
        principal: String,
        entity: String,
        device: String,
        /// Serial number of the certificate, hex.
        serial: String,
    },
    Refused {
        principal: String,
        entity: String,
        code: &'static str,
    },
}

/// What the adapter has to do with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Answer directly (wrong path, method, action, or no credentials).
    Respond(Response),
    /// Accept this Kerberos token, then call [`handle`] with the principal.
    Authenticate(Vec<u8>),
}

/// Is this request for the service at all?
pub fn is_service(req: &Request) -> bool {
    req.path.eq_ignore_ascii_case(PATH)
}

/// The 401 that asks for HTTP Negotiate (RFC 4559 §4.1).
pub fn unauthorized() -> Response {
    crate::negotiate_challenge()
}

/// First look at a request for [`PATH`]: method, action and the Negotiate token.
pub fn begin(req: &Request) -> Step {
    if req.method != "POST" {
        let mut r = Response::new(405, "text/plain", Vec::new());
        r.headers.push(("allow", "POST".into()));
        return Step::Respond(r);
    }
    let action = req
        .header("soapaction")
        .map(|a| a.trim().trim_matches('"'))
        .unwrap_or_default();
    if action != SOAP_ACTION {
        return Step::Respond(Response::new(400, "text/plain", Vec::new()));
    }
    match crate::negotiate_token(req) {
        Ok(t) => Step::Authenticate(t),
        Err(r) => Step::Respond(r),
    }
}

/// Everything [`handle`] needs besides the request.
pub struct Context<'a> {
    pub issuer: &'a CertIssuer,
    pub directory: &'a dyn Directory,
    pub now: u64,
    /// 16 random bytes from the OS for the serial number.
    pub serial: [u8; 16],
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn soap(status: u16, body: String) -> Response {
    Response::new(status, CONTENT_TYPE, body)
}

/// GetAndPublishCert for the authenticated `principal`.
pub fn handle(req: &Request, principal: &str, cx: &Context<'_>) -> (Response, CertAudit) {
    let refused = |r: &Refusal| {
        (
            soap(200, error_response(r)),
            CertAudit::Refused {
                principal: principal.to_string(),
                entity: r.entity.clone(),
                code: r.code.as_str(),
            },
        )
    };
    let Ok(text) = std::str::from_utf8(&req.body) else {
        return refused(&Refusal {
            code: Code::RequestMalformed,
            device_id: String::new(),
            entity: String::new(),
        });
    };
    let parsed = match parse_request(text) {
        Ok(p) => p,
        Err(r) => return refused(&r),
    };
    let refusal = |code| Refusal {
        code,
        device_id: parsed.device_id.clone(),
        entity: parsed.entity.clone(),
    };
    // SRV-SR-18: the principal must be allowed to act as the Entity.
    if !cx
        .directory
        .may_use(principal, &format!("sip:{}", parsed.entity))
    {
        return refused(&refusal(Code::InvalidSipUri));
    }
    // SRV-SR-67: back-dated as far as a revocation of the address allows (a certificate
    // issued now must not count as issued before a revocation of this second).
    let entity = format!("sip:{}", parsed.entity.to_ascii_lowercase());
    let Some(not_before) = (cx.now.saturating_sub(commscraft_core_certprov::SKEW)..=cx.now)
        .find(|t| cx.directory.certificate_valid(&entity, *t))
    else {
        return refused(&refusal(Code::InternalError));
    };
    match cx.issuer.issue_from(&parsed, not_before, cx.now, cx.serial) {
        Ok(der) => {
            let mut serial = cx.serial;
            if let Some(b) = serial.first_mut() {
                *b &= 0x7f;
            }
            (
                soap(200, response(&parsed, &der)),
                CertAudit::Issued {
                    principal: principal.to_string(),
                    entity: parsed.entity.clone(),
                    device: parsed.device_id.clone(),
                    serial: hex(&serial),
                },
            )
        }
        Err(code) => refused(&refusal(code)),
    }
}

#[cfg(test)]
mod tests;
