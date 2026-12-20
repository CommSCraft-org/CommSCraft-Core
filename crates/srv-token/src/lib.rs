//! Access tokens of an external OpenID Connect / OAuth 2.0 identity provider, checked by the
//! CommsCraft Server as a resource server (SRV-SR-31), without I/O:
//!
//! - compact JWS ([RFC 7515] §7.1) with the algorithms of the BSI profile: ES256, ES384 (ECDSA,
//!   TR-02102-1 2026-01 Table 5.5, p. 58) and PS256/PS384/PS512 with moduli of at least 3000 bits
//!   (EMSA-PSS, §5.3.1 Table 5.4, p. 57); RS256 only when the operator allows it as a documented
//!   deviation (PKCS#1 v1.5 is a legacy method, §1.5, p. 24). Never `none`, never a MAC.
//! - JWK sets ([RFC 7517] §5) of the provider, bounded in size and count.
//! - JWT access tokens ([RFC 9068] §4): `typ`, `iss`, `aud`, signature, `exp`/`nbf` with a small
//!   leeway, following the JWT BCP ([RFC 8725] §3).
//! - DPoP proofs ([RFC 9449] §4.3, all twelve checks) and the binding of the token to the proof key
//!   through `cnf.jkt` (§6.1), the JWK SHA-256 thumbprint of [RFC 7638] §3.
//!
//! Every input is hostile: lengths are bounded before decoding, base64url must be canonical
//! without padding, unknown `crit` parameters fail ([RFC 7515] §4.1.11), keys with private parts
//! are refused.
//!
//! [RFC 7515]: https://www.rfc-editor.org/rfc/rfc7515
//! [RFC 7517]: https://www.rfc-editor.org/rfc/rfc7517
//! [RFC 7638]: https://www.rfc-editor.org/rfc/rfc7638
//! [RFC 8725]: https://www.rfc-editor.org/rfc/rfc8725
//! [RFC 9068]: https://www.rfc-editor.org/rfc/rfc9068
//! [RFC 9449]: https://www.rfc-editor.org/rfc/rfc9449

use aws_lc_rs::digest;
use aws_lc_rs::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{Map, Value};
use std::collections::HashMap;

/// Longest token or proof accepted (octets of the compact form).
pub const MAX_TOKEN: usize = 8 * 1024;
/// Largest JWK set accepted (octets) and most keys in it.
pub const MAX_JWKS: usize = 64 * 1024;
pub const MAX_KEYS: usize = 32;
/// Smallest RSA modulus accepted (bits; TR-02102-1 §5.3.1, p. 57).
pub const MIN_RSA_BITS: usize = 3000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alg {
    Es256,
    Es384,
    Ps256,
    Ps384,
    Ps512,
    /// RSASSA-PKCS1-v1_5 with SHA-256: legacy (TR-02102-1 §1.5); only if allowed.
    Rs256,
}

impl Alg {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "ES256" => Self::Es256,
            "ES384" => Self::Es384,
            "PS256" => Self::Ps256,
            "PS384" => Self::Ps384,
            "PS512" => Self::Ps512,
            "RS256" => Self::Rs256,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::Rs256 => "RS256",
        }
    }

    /// The algorithms of the BSI profile (no RS256).
    pub const PROFILE: [Alg; 5] = [
        Self::Es256,
        Self::Es384,
        Self::Ps256,
        Self::Ps384,
        Self::Ps512,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Too long, not three parts, not canonical base64url, not a JSON object.
    Malformed(&'static str),
    /// `alg` missing, `none`, a MAC, unknown or not allowed here.
    Algorithm,
    /// A `crit` header parameter (none is understood).
    Critical,
    /// `typ` is not the one required.
    Type,
    /// No key of the provider fits (`kid`, `kty`, curve, size).
    NoKey,
    /// The signature does not verify.
    Signature,
    /// A required claim is missing or of the wrong type.
    Claim(&'static str),
    Issuer,
    Audience,
    Expired,
    NotYetValid,
    /// The token is bound to another key than the proof's, or not bound when it must be.
    Binding,
    /// A proof claim does not match the request (`htm`, `htu`, `ath`).
    Request(&'static str),
    /// The proof is too old, from the future, or seen before.
    Replay,
    /// A key carries private members.
    PrivateKey,
    /// The JWK set is too large or has too many keys.
    Jwks(&'static str),
}

/// A public key of the provider or of a DPoP proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// P-256 or P-384: uncompressed point coordinates.
    Ec {
        crv: Curve,
        x: Vec<u8>,
        y: Vec<u8>,
    },
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
}

impl Curve {
    fn len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
        }
    }
}

/// One key of a JWK set with its identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub kid: Option<String>,
    pub key: PublicKey,
}

/// The provider's signing keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Jwks {
    pub keys: Vec<Key>,
}

fn b64(s: &str, what: &'static str) -> Result<Vec<u8>, Error> {
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| Error::Malformed(what))
}

fn b64e(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

fn object(bytes: &[u8], what: &'static str) -> Result<Map<String, Value>, Error> {
    match serde_json::from_slice::<Value>(bytes) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(Error::Malformed(what)),
    }
}

fn text<'a>(m: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    m.get(k).and_then(Value::as_str)
}

/// Members of a JWK that carry private key material ([RFC 7518] §6.2.2, §6.3.2).
const PRIVATE: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// A public key from a JWK object; `Ok(None)` for keys of other types or curves (a JWK set may
/// hold them), an error for a key with private members or broken values.
fn jwk(m: &Map<String, Value>) -> Result<Option<PublicKey>, Error> {
    if PRIVATE.iter().any(|p| m.contains_key(*p)) {
        return Err(Error::PrivateKey);
    }
    match text(m, "kty") {
        Some("EC") => {
            let crv = match text(m, "crv") {
                Some("P-256") => Curve::P256,
                Some("P-384") => Curve::P384,
                _ => return Ok(None),
            };
            let x = b64(text(m, "x").ok_or(Error::Malformed("jwk x"))?, "jwk x")?;
            let y = b64(text(m, "y").ok_or(Error::Malformed("jwk y"))?, "jwk y")?;
            if x.len() != crv.len() || y.len() != crv.len() {
                return Err(Error::Malformed("jwk coordinates"));
            }
            Ok(Some(PublicKey::Ec { crv, x, y }))
        }
        Some("RSA") => {
            let n = b64(text(m, "n").ok_or(Error::Malformed("jwk n"))?, "jwk n")?;
            let e = b64(text(m, "e").ok_or(Error::Malformed("jwk e"))?, "jwk e")?;
            if n.first() == Some(&0) || e.is_empty() || e.len() > 8 {
                return Err(Error::Malformed("jwk rsa"));
            }
            Ok(Some(PublicKey::Rsa { n, e }))
        }
        _ => Ok(None),
    }
}

impl Jwks {
    /// The keys of a JWK set document; keys for other uses (`use` not `sig`), types or curves
    /// are skipped.
    pub fn parse(doc: &[u8]) -> Result<Self, Error> {
        if doc.len() > MAX_JWKS {
            return Err(Error::Jwks("too large"));
        }
        let m = object(doc, "jwks")?;
        let list = m
            .get("keys")
            .and_then(Value::as_array)
            .ok_or(Error::Malformed("jwks keys"))?;
        if list.len() > MAX_KEYS {
            return Err(Error::Jwks("too many keys"));
        }
        let mut keys = Vec::new();
        for k in list {
            let Value::Object(k) = k else {
                return Err(Error::Malformed("jwks key"));
            };
            if text(k, "use").is_some_and(|u| u != "sig") {
                continue;
            }
            if let Some(key) = jwk(k)? {
                keys.push(Key {
                    kid: text(k, "kid").map(str::to_string),
                    key,
                });
            }
        }
        Ok(Self { keys })
    }
}

/// The JWK SHA-256 thumbprint of a public key ([RFC 7638] §3.2: the required members in
/// lexicographic order, no whitespace), base64url.
pub fn thumbprint(key: &PublicKey) -> String {
    let json = match key {
        PublicKey::Ec { crv, x, y } => format!(
            r#"{{"crv":"{}","kty":"EC","x":"{}","y":"{}"}}"#,
            crv.name(),
            b64e(x),
            b64e(y)
        ),
        PublicKey::Rsa { n, e } => {
            format!(r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#, b64e(e), b64e(n))
        }
    };
    b64e(digest::digest(&digest::SHA256, json.as_bytes()).as_ref())
}

/// A compact JWS, split and decoded, not yet verified.
#[derive(Debug, Clone)]
pub struct Jws<'a> {
    pub header: Map<String, Value>,
    pub claims: Map<String, Value>,
    pub alg: Alg,
    signing_input: &'a str,
    signature: Vec<u8>,
}

/// Splits and decodes a compact JWS ([RFC 7515] §7.1) whose `alg` is in `algs`.
pub fn parse<'a>(token: &'a str, algs: &[Alg]) -> Result<Jws<'a>, Error> {
    if token.len() > MAX_TOKEN {
        return Err(Error::Malformed("too long"));
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Error::Malformed("not three parts"));
    };
    let header = object(&b64(h, "header")?, "header")?;
    let claims = object(&b64(p, "payload")?, "payload")?;
    let signature = b64(s, "signature")?;
    if header.contains_key("crit") {
        return Err(Error::Critical);
    }
    let alg = text(&header, "alg")
        .and_then(Alg::parse)
        .filter(|a| algs.contains(a))
        .ok_or(Error::Algorithm)?;
    let signing_input = token
        .get(..h.len().saturating_add(1).saturating_add(p.len()))
        .ok_or(Error::Malformed("split"))?;
    Ok(Jws {
        header,
        claims,
        alg,
        signing_input,
        signature,
    })
}

fn rsa_bits(n: &[u8]) -> usize {
    let lead = n.first().map_or(0, |b| b.leading_zeros() as usize);
    n.len().saturating_mul(8).saturating_sub(lead)
}

impl Jws<'_> {
    /// Verifies the signature with `key` ([RFC 7518] §3.4 for ECDSA: R ‖ S of fixed length).
    pub fn verify(&self, key: &PublicKey) -> Result<(), Error> {
        let msg = self.signing_input.as_bytes();
        let sig = self.signature.as_slice();
        match (self.alg, key) {
            (Alg::Es256 | Alg::Es384, PublicKey::Ec { crv, x, y }) => {
                let alg: &'static dyn signature::VerificationAlgorithm = match (self.alg, crv) {
                    (Alg::Es256, Curve::P256) => &signature::ECDSA_P256_SHA256_FIXED,
                    (Alg::Es384, Curve::P384) => &signature::ECDSA_P384_SHA384_FIXED,
                    _ => return Err(Error::NoKey),
                };
                let mut point = Vec::with_capacity(1 + x.len() + y.len());
                point.push(4);
                point.extend_from_slice(x);
                point.extend_from_slice(y);
                UnparsedPublicKey::new(alg, point)
                    .verify(msg, sig)
                    .map_err(|_| Error::Signature)
            }
            (Alg::Ps256 | Alg::Ps384 | Alg::Ps512 | Alg::Rs256, PublicKey::Rsa { n, e }) => {
                if rsa_bits(n) < MIN_RSA_BITS {
                    return Err(Error::NoKey);
                }
                let params: &'static signature::RsaParameters = match self.alg {
                    Alg::Ps256 => &signature::RSA_PSS_2048_8192_SHA256,
                    Alg::Ps384 => &signature::RSA_PSS_2048_8192_SHA384,
                    Alg::Ps512 => &signature::RSA_PSS_2048_8192_SHA512,
                    _ => &signature::RSA_PKCS1_2048_8192_SHA256,
                };
                RsaPublicKeyComponents { n, e }
                    .verify(params, msg, sig)
                    .map_err(|_| Error::Signature)
            }
            _ => Err(Error::NoKey),
        }
    }

    /// Verifies with the provider key named by `kid` (or, without `kid`, any fitting key).
    pub fn verify_with(&self, jwks: &Jwks) -> Result<(), Error> {
        let kid = text(&self.header, "kid");
        let mut tried = false;
        for k in &jwks.keys {
            if kid.is_some() && k.kid.as_deref() != kid {
                continue;
            }
            match self.verify(&k.key) {
                Ok(()) => return Ok(()),
                Err(Error::NoKey) => {}
                Err(e) => {
                    tried = true;
                    if kid.is_some() {
                        return Err(e);
                    }
                }
            }
        }
        Err(if tried {
            Error::Signature
        } else {
            Error::NoKey
        })
    }
}

/// What the resource server expects of an access token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// `iss` must equal this exactly ([RFC 9068] §4).
    pub issuer: String,
    /// `aud` must contain this.
    pub audience: String,
    pub algs: Vec<Alg>,
    /// Accepted `typ` values (default `at+jwt`, `application/at+jwt`; [RFC 9068] §4).
    pub types: Vec<String>,
    /// Clock skew tolerated for `exp` and `nbf` (seconds).
    pub leeway: u64,
    /// The claim that names the user (e.g. `sip`, `upn`, `preferred_username`).
    pub identity_claim: String,
    /// Scopes the token must carry (space-separated `scope` claim).
    pub scopes: Vec<String>,
    /// Only tokens bound to a DPoP key (`cnf.jkt`).
    pub require_dpop: bool,
}

impl Policy {
    pub fn new(issuer: &str, audience: &str) -> Self {
        Self {
            issuer: issuer.to_string(),
            audience: audience.to_string(),
            algs: Alg::PROFILE.to_vec(),
            types: vec!["at+jwt".into(), "application/at+jwt".into()],
            leeway: 60,
            identity_claim: "sub".into(),
            scopes: Vec::new(),
            require_dpop: true,
        }
    }
}

/// A checked access token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessToken {
    pub subject: String,
    /// The value of the identity claim.
    pub identity: String,
    pub expires: u64,
    /// `cnf.jkt`: the thumbprint of the key the token is bound to.
    pub jkt: Option<String>,
}

fn number(m: &Map<String, Value>, k: &'static str) -> Result<Option<u64>, Error> {
    match m.get(k) {
        None => Ok(None),
        Some(v) => v
            .as_u64()
            .or_else(|| {
                v.as_f64()
                    .filter(|f| *f >= 0.0 && f.is_finite())
                    .map(|f| f as u64)
            })
            .map(Some)
            .ok_or(Error::Claim(k)),
    }
}

/// Checks a JWT access token ([RFC 9068] §4) at time `now` (seconds since the epoch).
pub fn access_token(token: &str, jwks: &Jwks, p: &Policy, now: u64) -> Result<AccessToken, Error> {
    let jws = parse(token, &p.algs)?;
    let typ = text(&jws.header, "typ").unwrap_or("");
    if !p.types.iter().any(|t| t.eq_ignore_ascii_case(typ)) {
        return Err(Error::Type);
    }
    jws.verify_with(jwks)?;
    let c = &jws.claims;
    if text(c, "iss") != Some(p.issuer.as_str()) {
        return Err(Error::Issuer);
    }
    let aud_ok = match c.get("aud") {
        Some(Value::String(a)) => a == &p.audience,
        Some(Value::Array(list)) => list.iter().any(|a| a.as_str() == Some(p.audience.as_str())),
        _ => false,
    };
    if !aud_ok {
        return Err(Error::Audience);
    }
    let exp = number(c, "exp")?.ok_or(Error::Claim("exp"))?;
    if now >= exp.saturating_add(p.leeway) {
        return Err(Error::Expired);
    }
    if number(c, "nbf")?.is_some_and(|nbf| now.saturating_add(p.leeway) < nbf) {
        return Err(Error::NotYetValid);
    }
    let subject = text(c, "sub").ok_or(Error::Claim("sub"))?.to_string();
    let identity = text(c, &p.identity_claim)
        .filter(|v| !v.is_empty() && v.len() <= 256)
        .ok_or(Error::Claim("identity"))?
        .to_string();
    let granted: Vec<&str> = text(c, "scope").unwrap_or("").split(' ').collect();
    if !p.scopes.iter().all(|s| granted.contains(&s.as_str())) {
        return Err(Error::Claim("scope"));
    }
    let jkt = match c.get("cnf") {
        None => None,
        Some(Value::Object(cnf)) => text(cnf, "jkt").map(str::to_string),
        Some(_) => return Err(Error::Claim("cnf")),
    };
    if p.require_dpop && jkt.is_none() {
        return Err(Error::Binding);
    }
    Ok(AccessToken {
        subject,
        identity,
        expires: exp,
        jkt,
    })
}

/// The request a DPoP proof must match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request<'a> {
    /// HTTP method, e.g. `GET`.
    pub method: &'a str,
    /// HTTP target URI, e.g. `https://edge.example.test/sip`.
    pub uri: &'a str,
    pub now: u64,
    /// How old a proof may be, and how far in the future (seconds; [RFC 9449] §11.1).
    pub max_age: u64,
    pub max_ahead: u64,
}

/// A checked DPoP proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// Thumbprint of the proof key ([RFC 7638]).
    pub jkt: String,
    pub jti: String,
    pub iat: u64,
}

/// Syntax- and scheme-based normalization of an http(s) URI for the `htu` comparison
/// ([RFC 9449] §4.3, [RFC 3986] §6.2.2–6.2.3): lower-case scheme and host, default port dropped,
/// empty path as `/`, query and fragment dropped.
pub fn normalize_uri(uri: &str) -> Option<String> {
    let (scheme, rest) = uri.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default = match scheme.as_str() {
        "https" | "wss" => "443",
        "http" | "ws" => "80",
        _ => return None,
    };
    let rest = rest.split(['?', '#']).next().unwrap_or("");
    let (authority, path) = match rest.find('/') {
        Some(i) => (rest.get(..i)?, rest.get(i..)?),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let authority = authority.to_ascii_lowercase();
    let authority = authority
        .strip_suffix(&format!(":{default}"))
        .map_or(authority.clone(), str::to_string);
    Some(format!("{scheme}://{authority}{path}"))
}

/// Checks a DPoP proof ([RFC 9449] §4.3) for `req`; with `access_token` also its `ath` (check 12).
/// The caller still compares the returned `jkt` with the token's `cnf.jkt` and checks the `jti`
/// against its replay cache.
pub fn proof(
    proof: &str,
    req: &Request<'_>,
    access_token: Option<&str>,
    algs: &[Alg],
) -> Result<Proof, Error> {
    let algs: Vec<Alg> = algs.iter().copied().filter(|a| *a != Alg::Rs256).collect();
    let jws = parse(proof, &algs)?;
    if text(&jws.header, "typ") != Some("dpop+jwt") {
        return Err(Error::Type);
    }
    let Some(Value::Object(k)) = jws.header.get("jwk") else {
        return Err(Error::Claim("jwk"));
    };
    let key = jwk(k)?.ok_or(Error::NoKey)?;
    jws.verify(&key)?;
    let c = &jws.claims;
    let jti = text(c, "jti")
        .filter(|j| !j.is_empty() && j.len() <= 256)
        .ok_or(Error::Claim("jti"))?;
    if text(c, "htm") != Some(req.method) {
        return Err(Error::Request("htm"));
    }
    let htu = text(c, "htu").and_then(normalize_uri);
    if htu.is_none() || htu != normalize_uri(req.uri) {
        return Err(Error::Request("htu"));
    }
    let iat = number(c, "iat")?.ok_or(Error::Claim("iat"))?;
    if iat.saturating_add(req.max_age) < req.now || iat > req.now.saturating_add(req.max_ahead) {
        return Err(Error::Replay);
    }
    if let Some(at) = access_token {
        let ath = b64e(digest::digest(&digest::SHA256, at.as_bytes()).as_ref());
        if text(c, "ath") != Some(ath.as_str()) {
            return Err(Error::Request("ath"));
        }
    }
    Ok(Proof {
        jkt: thumbprint(&key),
        jti: jti.to_string(),
        iat,
    })
}

/// Proof identifiers seen within the acceptance window ([RFC 9449] §11.1), bounded.
#[derive(Debug, Default)]
pub struct ReplayCache {
    seen: HashMap<String, u64>,
    max: usize,
}

impl ReplayCache {
    pub fn new(max: usize) -> Self {
        Self {
            seen: HashMap::new(),
            max,
        }
    }

    /// Records `jti` until `until`; `false` if it was seen before (a replay) or the cache is
    /// full of live entries (fail closed).
    pub fn check(&mut self, jti: &str, now: u64, until: u64) -> bool {
        if self.seen.get(jti).is_some_and(|t| *t > now) {
            return false;
        }
        if self.seen.len() >= self.max {
            self.seen.retain(|_, t| *t > now);
            if self.seen.len() >= self.max {
                return false;
            }
        }
        self.seen.insert(jti.to_string(), until);
        true
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
