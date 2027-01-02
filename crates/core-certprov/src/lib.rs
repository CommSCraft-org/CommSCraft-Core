//! The certificate provisioning service for TLS-DSK, without I/O: [MS-OCAUTHWS] 20250520
//! GetAndPublishCert (§3.1.4.1, pp. 25–30; example §4.1, pp. 60–62).
//!
//! - **Request** (§3.1.4.1.2.3, p. 26; §3.1.4.1.3.1, p. 28): `GetAndPublishCert` with the
//!   attributes `DeviceId` and `Entity` and a `wst:RequestSecurityToken` whose
//!   `BinarySecurityToken` holds a base64 PKCS#10 request. Documented.
//! - **Response** (§3.1.4.1.2.4, p. 27; §3.1.4.1.3.2, p. 28): `ResponseClass`, the request's
//!   `DeviceId` and `Entity`, on success a `RequestSecurityTokenResponse` with the disposition
//!   "Issued" (`xml:lang="en-US"`), the issued certificate and the request's token; on failure
//!   `ErrorInfo` with a `ResponseCode` (§3.1.4.1.4.1, p. 29). Documented.
//! - **Certificate:** CN = Entity (item 5, documented), subject key identifier = the DeviceId's 16
//!   bytes (item 6, SHOULD; byte order as written: inference), key usage digital signature and key
//!   encipherment, extended key usage client authentication only, bounded validity (SfB issues for
//!   180 days: observed on the wire; here configurable).
//! - **Key policy (BSI TR-02102-1):** RSA with at least 3000 bits (at most 8192); other key types
//!   are refused with `InvalidPublicKey`. The CSR's own signature is verified.
//! - Authentication (HTTP Negotiate) and the check that the authenticated user may act as the
//!   Entity belong to the adapter; this crate only parses, checks and issues.

use commscraft_sipae::base64;
use commscraft_xml::{escape, Element, Limits};
use rcgen::{
    CertificateParams, CertificateSigningRequestParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, SerialNumber,
};
use rustls_pki_types::{CertificateDer, CertificateSigningRequestDer};
use x509_parser::prelude::FromDer;

/// The service path (default of Skype for Business; the challenge's `sts-uri` names it).
pub const PATH: &str = "/CertProv/CertProvisioningService.svc";
/// The SOAPAction of the operation (§3.1.4.1, p. 25).
pub const SOAP_ACTION: &str = "http://schemas.microsoft.com/OCS/AuthWebServices/GetAndPublishCert";
/// SOAP 1.1 content type.
pub const CONTENT_TYPE: &str = "text/xml; charset=utf-8";
/// Largest request body taken.
pub const MAX_REQUEST: usize = 64 * 1024;
/// Largest CSR (DER).
pub const MAX_CSR: usize = 16 * 1024;
/// BSI TR-02102-1: RSA moduli of at least 3000 bits.
pub const MIN_RSA_BITS: usize = 3000;
/// Upper bound of RSA moduli (keeps verification cost bounded).
pub const MAX_RSA_BITS: usize = 8192;
/// Upper bound of the validity of an issued certificate.
pub const MAX_VALIDITY_DAYS: u64 = 365;
/// Back-dating of notBefore against clock skew (a certificate was issued this long after its
/// notBefore; SRV-SR-67 compares issue times).
pub const SKEW: u64 = 300;

const NS_SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const NS_AUTH: &str = "http://schemas.microsoft.com/OCS/AuthWebServices/";
const NS_TRUST: &str = "http://docs.oasis-open.org/ws-sx/ws-trust/200512/";
const NS_WSSE: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd";
const NS_ENROLL: &str = "http://schemas.microsoft.com/windows/pki/2009/01/enrollment";
const X509V3: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3";
const BASE64BINARY: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd#base64binary";
const PKCS10: &str = "http://schemas.microsoft.com/OCS/AuthWebServices.xsd#PKCS10";
const ISSUE: &str = "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue";

/// GetAndPublishCertResponseCodeType (§3.1.4.1.4.1, p. 29); the codes this service uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    InternalError,
    InvalidPublicKey,
    InvalidEku,
    InvalidSipUri,
    InvalidCsr,
    InvalidDeviceId,
    RequestMalformed,
    AccountDisabled,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Code::InternalError => "InternalError",
            Code::InvalidPublicKey => "InvalidPublicKey",
            Code::InvalidEku => "InvalidEKU",
            Code::InvalidSipUri => "InvalidSipUri",
            Code::InvalidCsr => "InvalidCSR",
            Code::InvalidDeviceId => "InvalidDeviceId",
            Code::RequestMalformed => "RequestMalformed",
            Code::AccountDisabled => "AccountDisabled",
        }
    }
}

/// A parsed GetAndPublishCert request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`, upper case.
    pub device_id: String,
    /// `user@domain`, lower case.
    pub entity: String,
    /// The PKCS#10 request (DER).
    pub csr: Vec<u8>,
}

/// What a failed parse still knows, for the error response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: Code,
    pub device_id: String,
    pub entity: String,
}

/// The 16 bytes of a GUID written as `{8-4-4-4-12}` (with or without braces), in written order.
fn guid(id: &str) -> Option<[u8; 16]> {
    let g = id.trim().strip_prefix('{').unwrap_or(id.trim());
    let g = g.strip_suffix('}').unwrap_or(g);
    let groups: Vec<&str> = g.split('-').collect();
    let shape = groups.len() == 5
        && groups
            .iter()
            .zip([8usize, 4, 4, 4, 12])
            .all(|(p, n)| p.len() == n && p.bytes().all(|b| b.is_ascii_hexdigit()));
    if !shape {
        return None;
    }
    let hex: String = groups.concat();
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// `user@domain` with a conservative character set (SRV-SR-01).
pub fn valid_entity(e: &str) -> bool {
    e.len() <= 256
        && e.split_once('@').is_some_and(|(u, d)| {
            !u.is_empty()
                && d.contains('.')
                && !d.contains('@')
                && !d.starts_with('.')
                && !d.ends_with('.')
        })
        && e.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._-+".contains(&b))
}

fn is(e: &Element, name: &str, ns: &str) -> bool {
    e.name == name && e.namespace.as_deref() == Some(ns)
}

/// Strips an optional PEM-like armour (`-----BEGIN NEW CERTIFICATE REQUEST-----`, seen in the
/// response example §4.1.2, p. 61) and white space.
fn token_text(t: &str) -> String {
    t.lines()
        .filter(|l| !l.trim_start().starts_with("-----"))
        .flat_map(|l| l.chars())
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// Parses the request body.
pub fn parse_request(xml: &str) -> Result<Request, Refusal> {
    let refuse = |code, d: &str, e: &str| Refusal {
        code,
        device_id: d.to_string(),
        entity: e.to_string(),
    };
    let root = commscraft_xml::parse(
        xml,
        &Limits {
            max_input: MAX_REQUEST,
            ..Limits::default()
        },
    )
    .map_err(|_| refuse(Code::RequestMalformed, "", ""))?;
    let op = Some(&root)
        .filter(|r| is(r, "Envelope", NS_SOAP))
        .and_then(|r| r.elements().find(|e| is(e, "Body", NS_SOAP)))
        .and_then(|b| b.elements().find(|e| is(e, "GetAndPublishCert", NS_AUTH)))
        .ok_or_else(|| refuse(Code::RequestMalformed, "", ""))?;
    let raw_device = op.attr("DeviceId").unwrap_or_default();
    let raw_entity = op.attr("Entity").unwrap_or_default();
    let shown = |s: &str| -> String { s.chars().filter(|c| !c.is_control()).take(256).collect() };
    let (sd, se) = (shown(raw_device), shown(raw_entity));
    if guid(raw_device).is_none() {
        return Err(refuse(Code::InvalidDeviceId, &sd, &se));
    }
    let device_id = {
        let g = raw_device
            .trim()
            .trim_start_matches('{')
            .trim_end_matches('}');
        format!("{{{}}}", g.to_ascii_uppercase())
    };
    let entity = raw_entity
        .trim()
        .strip_prefix("sip:")
        .unwrap_or(raw_entity.trim())
        .to_ascii_lowercase();
    if !valid_entity(&entity) {
        return Err(refuse(Code::InvalidSipUri, &device_id, &se));
    }
    let malformed = || refuse(Code::RequestMalformed, &device_id, &entity);
    let rst = op
        .elements()
        .find(|e| is(e, "RequestSecurityToken", NS_TRUST))
        .ok_or_else(malformed)?;
    let text_of = |name: &str| {
        rst.elements()
            .find(|e| is(e, name, NS_TRUST))
            .map(|e| e.text().trim().to_string())
    };
    if text_of("RequestType").as_deref() != Some(ISSUE)
        || text_of("TokenType").as_deref() != Some(X509V3)
    {
        return Err(malformed());
    }
    let bst = rst
        .elements()
        .find(|e| is(e, "BinarySecurityToken", NS_WSSE))
        .ok_or_else(malformed)?;
    if bst.attr("ValueType") != Some(PKCS10) || bst.attr("EncodingType") != Some(BASE64BINARY) {
        return Err(malformed());
    }
    let text = token_text(&bst.text());
    if text.len() > MAX_CSR * 4 / 3 + 4 {
        return Err(refuse(Code::InvalidCsr, &device_id, &entity));
    }
    let csr = base64::decode(&text).map_err(|_| refuse(Code::InvalidCsr, &device_id, &entity))?;
    Ok(Request {
        device_id,
        entity,
        csr,
    })
}

/// The CSR's subject CN (exactly one).
fn csr_cn(
    req: &x509_parser::certification_request::X509CertificationRequest<'_>,
) -> Option<String> {
    let subject = &req.certification_request_info.subject;
    let mut cns = subject.iter_common_name();
    let cn = cns.next()?.as_str().ok()?.to_string();
    cns.next().is_none().then_some(cn)
}

/// Issues user certificates from one CA.
pub struct CertIssuer {
    ca_der: Vec<u8>,
    key: KeyPair,
    validity: u64,
}

impl std::fmt::Debug for CertIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CertIssuer { key: <redacted> }")
    }
}

impl CertIssuer {
    /// `ca_pem`: the CA certificate; `key_pem`: its PKCS#8 key; `validity_days`: 1–365.
    pub fn from_pem(ca_pem: &str, key_pem: &str, validity_days: u64) -> Result<Self, String> {
        if !(1..=MAX_VALIDITY_DAYS).contains(&validity_days) {
            return Err(format!("validity must be 1 to {MAX_VALIDITY_DAYS} days"));
        }
        let ca_der = rustls_pki_types::pem::PemObject::from_pem_slice(ca_pem.as_bytes())
            .map(|c: CertificateDer<'static>| c.to_vec())
            .map_err(|e| format!("CA certificate: {e}"))?;
        let key = KeyPair::from_pem(key_pem).map_err(|e| format!("CA key: {e}"))?;
        // The key must belong to the certificate.
        let (_, ca) = x509_parser::parse_x509_certificate(&ca_der)
            .map_err(|e| format!("CA certificate: {e}"))?;
        if ca.public_key().raw != rcgen::PublicKeyData::subject_public_key_info(&key).as_slice() {
            return Err("the CA key does not match the CA certificate".into());
        }
        if !ca.is_ca() {
            return Err("the CA certificate is not a CA".into());
        }
        Ok(Self {
            ca_der,
            key,
            validity: validity_days.saturating_mul(86_400),
        })
    }

    /// Checks the CSR and issues the certificate (DER). `now`: Unix seconds; `serial`: 16
    /// random bytes from the OS. notBefore is back-dated by [`SKEW`].
    pub fn issue(&self, req: &Request, now: u64, serial: [u8; 16]) -> Result<Vec<u8>, Code> {
        self.issue_from(req, now.saturating_sub(SKEW), now, serial)
    }

    /// [`Self::issue`] with notBefore `not_before` (at most `now`, at most [`SKEW`] before it):
    /// SRV-SR-67 back-dates less when a revocation of the address lies within the skew, so that
    /// a certificate issued after the revocation does not count as issued before it.
    pub fn issue_from(
        &self,
        req: &Request,
        not_before: u64,
        now: u64,
        serial: [u8; 16],
    ) -> Result<Vec<u8>, Code> {
        if not_before > now || now.saturating_sub(not_before) > SKEW {
            return Err(Code::InternalError);
        }
        if req.csr.len() > MAX_CSR {
            return Err(Code::InvalidCsr);
        }
        let (rest, parsed) =
            x509_parser::certification_request::X509CertificationRequest::from_der(&req.csr)
                .map_err(|_| Code::InvalidCsr)?;
        if !rest.is_empty() {
            return Err(Code::InvalidCsr);
        }
        // Key policy before the (costly) signature check.
        match parsed.certification_request_info.subject_pki.parsed() {
            Ok(x509_parser::public_key::PublicKey::RSA(rsa))
                if (MIN_RSA_BITS..=MAX_RSA_BITS).contains(&rsa.key_size()) => {}
            _ => return Err(Code::InvalidPublicKey),
        }
        if !csr_cn(&parsed).is_some_and(|cn| cn.eq_ignore_ascii_case(&req.entity)) {
            return Err(Code::InvalidSipUri);
        }
        if let Some(exts) = parsed.requested_extensions() {
            for ext in exts {
                if let x509_parser::extensions::ParsedExtension::ExtendedKeyUsage(eku) = ext {
                    let only_client = eku.client_auth
                        && !eku.any
                        && !eku.server_auth
                        && !eku.code_signing
                        && !eku.email_protection
                        && !eku.time_stamping
                        && !eku.ocsp_signing
                        && eku.other.is_empty();
                    if !only_client {
                        return Err(Code::InvalidEku);
                    }
                }
            }
        }
        // Verifies the CSR's signature and takes its public key; the requested attributes are
        // not used (the certificate below is built from our own parameters).
        let csr = CertificateSigningRequestParams::from_der(&CertificateSigningRequestDer::from(
            req.csr.as_slice(),
        ))
        .map_err(|_| Code::InvalidCsr)?;
        let device = guid(&req.device_id).ok_or(Code::InvalidDeviceId)?;
        let not_before = i64::try_from(not_before).map_err(|_| Code::InternalError)?;
        let not_after =
            i64::try_from(now.saturating_add(self.validity)).map_err(|_| Code::InternalError)?;
        let mut serial = serial;
        if let Some(b) = serial.first_mut() {
            *b &= 0x7f; // positive INTEGER (RFC 5280 §4.1.2.2)
        }
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, req.entity.as_str());
        let mut params = CertificateParams::default();
        params.distinguished_name = dn;
        params.not_before = time::OffsetDateTime::from_unix_timestamp(not_before)
            .map_err(|_| Code::InternalError)?;
        params.not_after = time::OffsetDateTime::from_unix_timestamp(not_after)
            .map_err(|_| Code::InternalError)?;
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.is_ca = rcgen::IsCa::ExplicitNoCa;
        params.use_authority_key_identifier_extension = true;
        params.key_identifier_method = KeyIdMethod::PreSpecified(device.to_vec());
        let issuer =
            Issuer::from_ca_cert_der(&CertificateDer::from(self.ca_der.as_slice()), &self.key)
                .map_err(|_| Code::InternalError)?;
        let request = CertificateSigningRequestParams {
            params,
            public_key: csr.public_key,
        };
        let cert = request
            .signed_by(&issuer)
            .map_err(|_| Code::InternalError)?;
        Ok(cert.der().to_vec())
    }
}

fn envelope(body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<s:Envelope xmlns:s=\"{NS_SOAP}\"><s:Header>\
<Action s:mustUnderstand=\"1\" xmlns=\"http://schemas.microsoft.com/ws/2005/05/addressing/none\">\
http://schemas.microsoft.com/OCS/AuthWebServices/GetAndPublishCertResponse</Action>\
</s:Header><s:Body>{body}</s:Body></s:Envelope>"
    )
}

/// The success response (§3.1.4.1.2.4, p. 27; example §4.1.2, pp. 60–62).
pub fn response(req: &Request, certificate: &[u8]) -> String {
    envelope(&format!(
        "<GetAndPublishCertResponse ResponseClass=\"Success\" DeviceId=\"{}\" Entity=\"{}\" xmlns=\"{NS_AUTH}\">\
<RequestSecurityTokenResponse xmlns=\"{NS_TRUST}\">\
<TokenType>{X509V3}</TokenType>\
<DispositionMessage xml:lang=\"en-US\" xmlns=\"{NS_ENROLL}\">Issued</DispositionMessage>\
<BinarySecurityToken EncodingType=\"{BASE64BINARY}\" ValueType=\"{PKCS10}\" xmlns=\"{NS_WSSE}\">{}</BinarySecurityToken>\
<RequestedSecurityToken>\
<BinarySecurityToken EncodingType=\"{BASE64BINARY}\" ValueType=\"{X509V3}\" xmlns=\"{NS_WSSE}\">{}</BinarySecurityToken>\
</RequestedSecurityToken></RequestSecurityTokenResponse></GetAndPublishCertResponse>",
        escape(&req.device_id),
        escape(&req.entity),
        base64::encode(&req.csr),
        base64::encode(certificate),
    ))
}

/// The error response (§3.1.4.1.3.2–3.1.4.1.3.3, pp. 28–29): no RequestSecurityTokenResponse.
pub fn error_response(r: &Refusal) -> String {
    envelope(&format!(
        "<GetAndPublishCertResponse ResponseClass=\"Error\" DeviceId=\"{}\" Entity=\"{}\" xmlns=\"{NS_AUTH}\">\
<ErrorInfo ResponseCode=\"{}\"><Description>{}</Description></ErrorInfo>\
</GetAndPublishCertResponse>",
        escape(&r.device_id),
        escape(&r.entity),
        r.code.as_str(),
        r.code.as_str(),
    ))
}

#[cfg(test)]
mod tests;
