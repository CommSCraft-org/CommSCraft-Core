//! TLS server configuration in the BSI profile (docs/bsi/krypto-abgleich.md K1–K4):
//! TLS 1.3 and TLS 1.2 only; TLS 1.3 with AES-GCM; TLS 1.2 with ECDHE and AES-GCM; key exchange
//! with the hybrid post-quantum group SecP384r1MLKEM1024 first, then secp384r1 ([BSI TR-02102-2]
//! 2026-01 Tables 3 and 13, pp. 7 and 14, groups and the announced hybrids p. 13); no group under
//! 384 bits (NIST Crypto Transitions timelines: deprecated now, disallowed after 2027-12-31).
//! ChaCha20-Poly1305 and X25519 are not listed in TR-02102-2 and are therefore not offered. The
//! profile itself is `commscraft_core_store::tls_provider`.

use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use std::path::Path;
use std::sync::Arc;

/// The server's TLS profile.
pub fn provider() -> CryptoProvider {
    commscraft_core_store::tls_provider()
}

type Identity = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

pub(crate) fn identity(cert: &Path, key: &Path) -> Result<Identity, String> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{}: {e}", cert.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    if chain.is_empty() {
        return Err(format!("{}: no certificate", cert.display()));
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    Ok((chain, key))
}

/// A client with a certificate of its own, trusting only `ca` (edge tunnels, the SIEM): the
/// server profile, TLS 1.3 and 1.2, no session resumption: every connection is a full
/// handshake in which the peer checks the client certificate again (and a collector of
/// rsyslog 8.2504 with OpenSSL failed resumption attempts as a handshake error).
pub(crate) fn mutual_client_config(
    ca: &Path,
    cert: &Path,
    key: &Path,
    what: &str,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(ca).map_err(|e| format!("{}: {e}", ca.display()))? {
        let c = c.map_err(|e| format!("{}: {e}", ca.display()))?;
        roots.add(c).map_err(|e| format!("{}: {e}", ca.display()))?;
    }
    if roots.is_empty() {
        return Err(format!("{}: no certificate", ca.display()));
    }
    let (chain, key) = identity(cert, key)?;
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .map_err(|e| format!("{what}: {e}"))?;
    let mut cfg = cfg;
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(cfg))
}

/// Loads certificate chain and key and builds the server configuration (no client
/// certificates on the SIP port; TLS-DSK runs inside SIP). `alpn`: offered protocols.
pub fn server_config(cert: &Path, key: &Path) -> Result<Arc<ServerConfig>, String> {
    let (chain, key) = identity(cert, key)?;
    let cfg = ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(cfg))
}

/// HTTPS with HTTP/1.1 only (ALPN), optionally requiring a client certificate from `client_ca`
/// (admin API, SRV-SR-11).
pub fn https_config(
    cert: &Path,
    key: &Path,
    client_ca: Option<&Path>,
) -> Result<Arc<ServerConfig>, String> {
    let (chain, key) = identity(cert, key)?;
    let builder = ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| e.to_string())?;
    let builder = match client_ca {
        None => builder.with_no_client_auth(),
        Some(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            for c in
                CertificateDer::pem_file_iter(ca).map_err(|e| format!("{}: {e}", ca.display()))?
            {
                let c = c.map_err(|e| format!("{}: {e}", ca.display()))?;
                roots.add(c).map_err(|e| format!("{}: {e}", ca.display()))?;
            }
            if roots.is_empty() {
                return Err(format!("{}: no certificate", ca.display()));
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::new(provider()),
            )
            .build()
            .map_err(|e| format!("{}: {e}", ca.display()))?;
            builder.with_client_cert_verifier(verifier)
        }
    };
    let mut cfg = builder
        .with_single_cert(chain, key)
        .map_err(|e| e.to_string())?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// TCP to `host:port` and TLS for the server name `host`: each of the name's addresses in turn,
/// each within the handshake timeout (a pair of peers behind one name: one that drops packets
/// does not hide the other).
pub(crate) async fn connect(
    host: &str,
    port: u16,
    tls: &tokio_rustls::TlsConnector,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, String> {
    let name =
        rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let addresses = tokio::time::timeout(
        crate::server::HANDSHAKE_TIMEOUT,
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| "name lookup timed out".to_string())?
    .map_err(|e| e.to_string())?;
    let mut last = "no address".to_string();
    // At most 8 addresses: a name with more costs no more than 80 s per round.
    for a in addresses.take(8) {
        let go = async {
            let tcp = tokio::net::TcpStream::connect(a)
                .await
                .map_err(|e| e.to_string())?;
            let _ = tcp.set_nodelay(true);
            tls.connect(name.clone(), tcp)
                .await
                .map_err(|e| e.to_string())
        };
        match tokio::time::timeout(crate::server::HANDSHAKE_TIMEOUT, go).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = format!("{a}: {e}"),
            Err(_) => last = format!("{a}: timed out"),
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_tr_02102_suites_and_groups_are_offered() {
        let p = provider();
        let suites: Vec<String> = p
            .cipher_suites
            .iter()
            .map(|s| format!("{:?}", s.suite()))
            .collect();
        assert_eq!(suites.len(), 6);
        assert!(suites
            .iter()
            .all(|s| s.contains("AES") && s.contains("GCM")));
        assert!(!suites.iter().any(|s| s.contains("CHACHA")));
        let groups: Vec<String> = p
            .kx_groups
            .iter()
            .map(|g| format!("{:?}", g.name()))
            .collect();
        assert_eq!(groups, ["secp384r1MLKEM1024", "secp384r1"]);
    }

    /// In-memory handshake between the server profile and a client offering `groups`; returns
    /// the negotiated group, or `None` when the handshake fails.
    fn handshake(groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>) -> Option<String> {
        use rustls::pki_types::ServerName;
        const CERT: &[u8] = include_bytes!("testdata/test-cert.pem");
        const KEY: &[u8] = include_bytes!("testdata/test-key.pem");
        const CA: &[u8] = include_bytes!("testdata/test-ca.pem");
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(CERT)
            .collect::<Result<_, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(KEY).unwrap();
        let server = ServerConfig::builder_with_provider(Arc::new(provider()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(CA) {
            roots.add(c.unwrap()).unwrap();
        }
        let client_provider = CryptoProvider {
            kx_groups: groups,
            ..rustls::crypto::aws_lc_rs::default_provider()
        };
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(client_provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut c = rustls::ClientConnection::new(
            Arc::new(client),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut s = rustls::ServerConnection::new(Arc::new(server)).unwrap();
        for _ in 0..10 {
            let mut buf = Vec::new();
            c.write_tls(&mut buf).unwrap();
            s.read_tls(&mut buf.as_slice()).unwrap();
            if s.process_new_packets().is_err() {
                return None;
            }
            let mut buf = Vec::new();
            s.write_tls(&mut buf).unwrap();
            c.read_tls(&mut buf.as_slice()).unwrap();
            if c.process_new_packets().is_err() {
                return None;
            }
            if !c.is_handshaking() && !s.is_handshaking() {
                break;
            }
        }
        assert!(!c.is_handshaking());
        Some(format!(
            "{:?}",
            c.negotiated_key_exchange_group().unwrap().name()
        ))
    }

    /// The CommSCraft client (SecP384r1MLKEM1024 first) gets the hybrid group; a classical
    /// client that offers secp384r1 still connects with it (after a HelloRetryRequest where its
    /// first key share is another group); a client with only groups under 384 bits, or only
    /// the smaller hybrids, does not connect.
    #[test]
    fn only_the_p384_groups_are_agreed() {
        use rustls::crypto::aws_lc_rs::kx_group as g;
        assert_eq!(
            handshake(vec![
                g::X25519MLKEM768,
                g::SECP384R1MLKEM1024,
                g::SECP256R1MLKEM768
            ])
            .as_deref(),
            Some("secp384r1MLKEM1024")
        );
        assert_eq!(
            handshake(vec![g::X25519, g::SECP256R1, g::SECP384R1]).as_deref(),
            Some("secp384r1")
        );
        assert_eq!(handshake(vec![g::SECP256R1, g::SECP256R1MLKEM768]), None);
        assert_eq!(
            handshake(vec![g::X25519MLKEM768, g::X25519, g::SECP256R1]),
            None
        );
    }
}
