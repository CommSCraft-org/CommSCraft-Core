//! TLS-DSK, server side: the TLS handshake tunnelled in `gssapi-data` ([MS-SIPAE] 20250520
//! §3.3.5.2 step 4, pp. 34–35; example §4.4, pp. 47–50), as an adapter over rustls.
//!
//! - TLS 1.2 only: the signing keys come from the TLS 1.2 PRF, PRF(master secret, "client EAP
//!   encryption", client_random ‖ server_random), 128 bytes; client key = bytes 64–95, server
//!   key = bytes 96–127, each truncated to the hash length (§3.3.5.2 step 6.1, p. 35). That is
//!   the RFC 5705 exporter with this label and no context (recomputed in the CommSCraft client).
//! - Cipher suites: ECDHE with AES-128-GCM and SHA-256 only. SHA-256 because the CommSCraft
//!   client computes HMAC-SHA256 (its TLS-DSK suites all use SHA-256); AES-GCM with ECDHE is in
//!   BSI TR-02102-2 (Table 3); ChaCha20, which the client also offers, is not.
//! - The client certificate is required and checked against the user CA of the server's own
//!   certificate service only; its subject CN is the SIP address (`user@domain`, MS-OCAUTHWS
//!   §3.1.4.1.5.2: the Entity), which becomes the principal `sip:user@domain`.
//! - Every input is bounded; a TLS error ends the handshake (the server answers like a request
//!   without credentials).

use commscraft_core_auth::{Accepted, TlsDskAcceptor, TlsDskHandshake, TlsStep};
use commscraft_sipae::{Error as SipaeError, Mic};
use hmac::{Hmac, KeyInit, Mac};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection};
use sha2::Sha256;
use std::path::Path;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The exporter label (§3.3.5.2 step 6.1).
pub const KEY_LABEL: &[u8] = b"client EAP encryption";
/// Upper bound of the TLS bytes of one round trip in either direction.
pub const MAX_TOKEN: usize = 32 * 1024;

/// The provider: TLS 1.2 ECDHE AES-128-GCM SHA-256 suites with P-384 only (TR-02102-2; no
/// curve under 384 bits, which NIST disallows for key establishment after 2027-12-31: Crypto
/// Transitions timelines, SP 800-131A Rev. 3). Classical only: TLS-DSK is TLS 1.2 inside
/// MS-SIPAE, where no hybrid group exists; the CommSCraft Connect client offers P-384.
pub fn provider() -> CryptoProvider {
    use aws_lc_rs::cipher_suite as cs;
    let base = aws_lc_rs::default_provider();
    CryptoProvider {
        cipher_suites: vec![
            cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![aws_lc_rs::kx_group::SECP384R1],
        ..base
    }
}

/// Starts handshakes with one server identity and one user CA.
pub struct RustlsTlsDsk {
    config: Arc<ServerConfig>,
    now: fn() -> u64,
}

fn pem_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("{}: no certificate", path.display()));
    }
    Ok(certs)
}

fn system_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl RustlsTlsDsk {
    /// `cert`/`key`: the server's chain and key (the SIP certificate: the client checks it
    /// against the targetname, the FQDN); `user_ca`: the CA of the certificate service.
    pub fn from_files(cert: &Path, key: &Path, user_ca: &Path) -> Result<Self, String> {
        let chain = pem_certs(cert)?;
        let key =
            PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
        let mut roots = RootCertStore::empty();
        for c in pem_certs(user_ca)? {
            roots
                .add(c)
                .map_err(|e| format!("{}: {e}", user_ca.display()))?;
        }
        Self::new(chain, key, roots)
    }

    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        roots: RootCertStore,
    ) -> Result<Self, String> {
        let provider = Arc::new(provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(|e| e.to_string())?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .map_err(|e| e.to_string())?
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .map_err(|e| e.to_string())?;
        // No resumption: every handshake proves the certificate again.
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(Self {
            config: Arc::new(config),
            now: system_now,
        })
    }
}

impl TlsDskAcceptor for RustlsTlsDsk {
    fn start(&mut self) -> Result<Box<dyn TlsDskHandshake>, String> {
        let conn = ServerConnection::new(self.config.clone()).map_err(|e| e.to_string())?;
        Ok(Box::new(Handshake {
            conn,
            now: self.now,
        }))
    }
}

struct Handshake {
    conn: ServerConnection,
    now: fn() -> u64,
}

impl Handshake {
    fn output(&mut self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        while self.conn.wants_write() {
            self.conn.write_tls(&mut out).map_err(|e| e.to_string())?;
            if out.len() > MAX_TOKEN {
                return Err("TLS output too large".into());
            }
        }
        Ok(out)
    }

    fn accepted(&self) -> Result<Accepted, String> {
        let cert = self
            .conn
            .peer_certificates()
            .and_then(|c| c.first())
            .ok_or("no client certificate")?;
        let (entity, not_before, not_after) = identity(cert.as_ref())?;
        let mut block = Zeroizing::new([0u8; 128]);
        self.conn
            .export_keying_material(&mut block[..], KEY_LABEL, None)
            .map_err(|e| e.to_string())?;
        let (Some(client), Some(server)) = (block.get(64..96), block.get(96..128)) else {
            return Err("key block".into());
        };
        let mut mic = ServerMic {
            client: Zeroizing::new([0u8; 32]),
            server: Zeroizing::new([0u8; 32]),
        };
        mic.client.copy_from_slice(client);
        mic.server.copy_from_slice(server);
        Ok(Accepted {
            principal: format!("sip:{entity}"),
            mic: Box::new(mic),
            lifetime: Some(not_after.saturating_sub((self.now)())),
            // SRV-SR-67: the directory may have revoked the certificates issued until then.
            valid_from: Some(not_before),
        })
    }
}

impl TlsDskHandshake for Handshake {
    fn step(&mut self, input: &[u8]) -> Result<TlsStep, String> {
        if input.len() > MAX_TOKEN {
            return Err("TLS input too large".into());
        }
        let mut rest = input;
        while !rest.is_empty() {
            let n = self.conn.read_tls(&mut rest).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            self.conn.process_new_packets().map_err(|e| e.to_string())?;
        }
        let out = self.output()?;
        if self.conn.is_handshaking() {
            if out.is_empty() {
                return Err("the TLS handshake stalled".into());
            }
            return Ok(TlsStep::Continue(out));
        }
        Ok(TlsStep::Finished {
            out,
            accepted: self.accepted()?,
        })
    }
}

/// The SIP address (`user@domain`, lower case) from the subject CN and the certificate's start
/// and end of validity (Unix seconds). The chain was verified by rustls; this only reads it.
pub fn identity(der: &[u8]) -> Result<(String, u64, u64), String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).map_err(|e| e.to_string())?;
    let mut cns = cert.subject().iter_common_name();
    let cn = cns
        .next()
        .and_then(|a| a.as_str().ok())
        .ok_or("no subject CN")?;
    if cns.next().is_some() {
        return Err("more than one subject CN".into());
    }
    let entity = cn.to_ascii_lowercase();
    let ok = entity.len() <= 256
        && entity
            .split_once('@')
            .is_some_and(|(u, d)| !u.is_empty() && d.contains('.') && !d.contains('@'))
        && entity
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._-+".contains(&b));
    if !ok {
        return Err("the CN is not a SIP address".into());
    }
    let not_before = u64::try_from(cert.validity().not_before.timestamp()).unwrap_or(0);
    let not_after = u64::try_from(cert.validity().not_after.timestamp()).unwrap_or(0);
    Ok((entity, not_before, not_after))
}

/// HMAC-SHA256 with the TLS-DSK keys: the server signs with the server key and checks the
/// client's signatures with the client key (§3.3.4.1, §3.3.5.3).
pub struct ServerMic {
    client: Zeroizing<[u8; 32]>,
    server: Zeroizing<[u8; 32]>,
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, SipaeError> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).map_err(|_| SipaeError::WrongState)?;
    m.update(data);
    Ok(m.finalize().into_bytes().to_vec())
}

impl Mic for ServerMic {
    fn get_mic(&mut self, buffer: &[u8]) -> Result<Vec<u8>, SipaeError> {
        hmac_sha256(&self.server[..], buffer)
    }

    fn verify_mic(&mut self, buffer: &[u8], token: &[u8]) -> bool {
        hmac_sha256(&self.client[..], buffer)
            .is_ok_and(|e| e.len() == token.len() && bool::from(e.ct_eq(token)))
    }
}

#[cfg(test)]
mod tests;
