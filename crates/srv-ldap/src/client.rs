//! LDAP connection for the import: LDAPS (RFC 4513 §3.1.3) or StartTLS (RFC 4511 §4.14), always
//! with a verified server certificate; then a SASL GSSAPI bind (RFC 4752) with Kerberos from the
//! server's keytab. No simple bind: no password is ever sent or stored (SRV-SR-02).
//!
//! The security layer is "none" (RFC 4752 §3.3) because TLS protects the connection; Microsoft
//! AD refuses integrity/confidentiality layers on top of TLS, Samba accepts either. Channel
//! binding uses `tls-server-end-point` (RFC 5929 §4) so a DC that enforces LDAP channel binding
//! accepts the bind.

use crate::ber;
use crate::proto::{self, Entry, Filter, Response, Scope};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest accepted LDAPMessage (one entry with many group members fits easily).
pub const MAX_MESSAGE: usize = 16 * 1024 * 1024;
/// SASL round trips before the bind is given up.
const MAX_SASL_STEPS: usize = 8;

/// Errors of the import connection; the text never contains tokens or keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Io(String),
    Tls(String),
    Protocol(&'static str),
    /// The server answered with a non-success resultCode.
    Ldap {
        op: &'static str,
        code: i64,
        diagnostic: String,
    },
    Sasl(String),
    Timeout,
    Limit(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "ldap i/o: {e}"),
            Error::Tls(e) => write!(f, "ldap tls: {e}"),
            Error::Protocol(w) => write!(f, "ldap protocol: {w}"),
            Error::Ldap {
                op,
                code,
                diagnostic,
            } => write!(f, "ldap {op}: result {code} ({diagnostic})"),
            Error::Sasl(e) => write!(f, "ldap sasl gssapi: {e}"),
            Error::Timeout => f.write_str("ldap: timeout"),
            Error::Limit(w) => write!(f, "ldap: limit exceeded: {w}"),
        }
    }
}

/// The GSSAPI initiator the bind needs (implemented over the system GSSAPI in srv-gssapi).
pub trait Gssapi: Send {
    /// One context step: the server's token (none at first) in, the next token out.
    fn step(
        &mut self,
        token: Option<&[u8]>,
        channel_binding: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, String>;
    fn is_complete(&self) -> bool;
    /// GSS_Wrap without confidentiality.
    fn wrap(&mut self, msg: &[u8]) -> Result<Vec<u8>, String>;
    fn unwrap(&mut self, msg: &[u8]) -> Result<Vec<u8>, String>;
}

/// Byte stream of a connection.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// An open LDAP connection.
pub struct Connection {
    stream: Box<dyn Stream>,
    buf: Vec<u8>,
    next_id: i32,
    timeout: Duration,
    /// `tls-server-end-point:` followed by the certificate hash, once TLS is up.
    channel_binding: Option<Vec<u8>>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ldap::Connection")
    }
}

/// How to reach the directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    /// `true`: LDAP on the port, then StartTLS; `false`: LDAPS.
    pub start_tls: bool,
}

impl Target {
    /// `ldaps://host[:port]` or `ldap://host[:port]` (the latter always with StartTLS).
    pub fn parse(url: &str) -> Option<Self> {
        let (start_tls, rest) = match url.strip_prefix("ldaps://") {
            Some(r) => (false, r),
            None => (true, url.strip_prefix("ldap://")?),
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let (host, port) = match rest.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (rest, if start_tls { 389 } else { 636 }),
        };
        let host_ok = !host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            // Kerberos needs the DC's name, not an address.
            && !host.bytes().all(|b| b.is_ascii_digit() || b == b'.');
        (host_ok && port != 0).then(|| Self {
            host: host.to_ascii_lowercase(),
            port,
            start_tls,
        })
    }
}

/// The tls-server-end-point channel binding (RFC 5929 §4.1): hash of the server certificate
/// with the hash of its signature algorithm, SHA-256 for MD5/SHA-1. `None` if the algorithm
/// has no single hash (e.g. Ed25519); the bind then goes without channel binding.
pub fn tls_server_end_point(cert_der: &[u8]) -> Option<Vec<u8>> {
    use sha2::Digest;
    let mut outer = ber::Reader::new(cert_der);
    let mut cert = ber::Reader::new(outer.expect(ber::SEQUENCE)?);
    let _tbs = cert.expect(ber::SEQUENCE)?;
    let mut alg = ber::Reader::new(cert.expect(ber::SEQUENCE)?);
    let oid = ber::oid_text(alg.expect(ber::OID)?)?;
    let hash = match oid.as_str() {
        // md5/sha1/sha256 with RSA, ecdsa-with-SHA1/SHA256, dsa-with-sha1/sha256
        "1.2.840.113549.1.1.4"
        | "1.2.840.113549.1.1.5"
        | "1.2.840.113549.1.1.11"
        | "1.2.840.10045.4.1"
        | "1.2.840.10045.4.3.2"
        | "1.2.840.10040.4.3"
        | "2.16.840.1.101.3.4.3.2" => 256,
        "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => 384,
        "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => 512,
        // RSASSA-PSS: the hash is in the parameters (RFC 4055 §3.1), SHA-1 by default.
        "1.2.840.113549.1.1.10" => {
            let params = ber::Reader::new(alg.expect(ber::SEQUENCE).unwrap_or(&[])).optional(0xa0);
            let h = params
                .and_then(|p| ber::Reader::new(p).expect(ber::SEQUENCE))
                .and_then(|h| ber::Reader::new(h).expect(ber::OID))
                .and_then(ber::oid_text);
            match h.as_deref() {
                None | Some("1.3.14.3.2.26" | "2.16.840.1.101.3.4.2.1") => 256,
                Some("2.16.840.1.101.3.4.2.2") => 384,
                Some("2.16.840.1.101.3.4.2.3") => 512,
                Some(_) => return None,
            }
        }
        _ => return None,
    };
    let digest = match hash {
        256 => sha2::Sha256::digest(cert_der).to_vec(),
        384 => sha2::Sha384::digest(cert_der).to_vec(),
        _ => sha2::Sha512::digest(cert_der).to_vec(),
    };
    let mut cb = b"tls-server-end-point:".to_vec();
    cb.extend_from_slice(&digest);
    Some(cb)
}

async fn timed<T>(
    t: Duration,
    f: impl std::future::Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    tokio::time::timeout(t, f)
        .await
        .map_err(|_| Error::Timeout)?
}

async fn tls_wrap<S: Stream + 'static>(
    stream: S,
    host: &str,
    tls: Arc<rustls::ClientConfig>,
) -> Result<(Box<dyn Stream>, Option<Vec<u8>>), Error> {
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| Error::Tls(e.to_string()))?;
    let s = tokio_rustls::TlsConnector::from(tls)
        .connect(name, stream)
        .await
        .map_err(|e| Error::Tls(e.to_string()))?;
    let cb = s
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(|c| tls_server_end_point(c.as_ref()));
    Ok((Box::new(s), cb))
}

impl Connection {
    /// Connects and brings up TLS (verified against `tls`'s roots for `target.host`).
    pub async fn open(
        target: &Target,
        tls: Arc<rustls::ClientConfig>,
        timeout: Duration,
    ) -> Result<Self, Error> {
        let tcp = timed(timeout, async {
            tokio::net::TcpStream::connect((target.host.as_str(), target.port))
                .await
                .map_err(|e| Error::Io(e.to_string()))
        })
        .await?;
        let _ = tcp.set_nodelay(true);
        if target.start_tls {
            Self::over_start_tls(tcp, &target.host, tls, timeout).await
        } else {
            let (stream, channel_binding) =
                timed(timeout, tls_wrap(tcp, &target.host, tls)).await?;
            Ok(Self::new(stream, channel_binding, timeout))
        }
    }

    fn new(stream: Box<dyn Stream>, channel_binding: Option<Vec<u8>>, timeout: Duration) -> Self {
        Self {
            stream,
            buf: Vec::new(),
            next_id: 1,
            timeout,
            channel_binding,
        }
    }

    /// StartTLS on a plain stream, then TLS on the same stream.
    pub async fn over_start_tls<S: Stream + 'static>(
        stream: S,
        host: &str,
        tls: Arc<rustls::ClientConfig>,
        timeout: Duration,
    ) -> Result<Self, Error> {
        let mut plain = Connection::new(Box::new(stream), None, timeout);
        let id = plain.id();
        plain.send(&proto::start_tls(id)).await?;
        match plain.recv(id).await? {
            Response::Extended { result, .. } if result.code == proto::SUCCESS => {}
            Response::Extended { result, .. } => {
                return Err(Error::Ldap {
                    op: "starttls",
                    code: result.code,
                    diagnostic: result.diagnostic,
                })
            }
            _ => return Err(Error::Protocol("unexpected answer to starttls")),
        }
        // Nothing may follow the response before the TLS handshake.
        if !plain.buf.is_empty() {
            return Err(Error::Protocol("data after the starttls response"));
        }
        let (stream, cb) = timed(timeout, tls_wrap(plain.stream, host, tls)).await?;
        let mut c = Connection::new(stream, cb, timeout);
        c.next_id = plain.next_id;
        Ok(c)
    }

    /// A connection on an already secured stream (tests).
    pub fn on_stream(
        stream: Box<dyn Stream>,
        channel_binding: Option<Vec<u8>>,
        timeout: Duration,
    ) -> Self {
        Self::new(stream, channel_binding, timeout)
    }

    fn id(&mut self) -> i32 {
        let id = self.next_id;
        self.next_id = if id >= i32::MAX - 1 { 1 } else { id + 1 };
        id
    }

    async fn send(&mut self, msg: &[u8]) -> Result<(), Error> {
        let (stream, t) = (&mut self.stream, self.timeout);
        timed(t, async {
            stream
                .write_all(msg)
                .await
                .map_err(|e| Error::Io(e.to_string()))?;
            stream.flush().await.map_err(|e| Error::Io(e.to_string()))
        })
        .await
    }

    /// The next message for `id`; unsolicited notices end the connection.
    async fn recv(&mut self, id: i32) -> Result<Response, Error> {
        loop {
            match ber::frame_len(&self.buf).map_err(|_| Error::Protocol("bad ber"))? {
                Some(n) if n > MAX_MESSAGE => return Err(Error::Limit("message size")),
                Some(n) if self.buf.len() >= n => {
                    let frame: Vec<u8> = self.buf.drain(..n).collect();
                    let msg = proto::decode(&frame).ok_or(Error::Protocol("bad message"))?;
                    if msg.id == 0 {
                        return Err(Error::Protocol("notice of disconnection"));
                    }
                    if msg.id != i64::from(id) {
                        return Err(Error::Protocol("unexpected message id"));
                    }
                    return Ok(msg.op);
                }
                _ => {}
            }
            if self.buf.len() > MAX_MESSAGE {
                return Err(Error::Limit("message size"));
            }
            let mut chunk = [0u8; 16 * 1024];
            let (stream, t) = (&mut self.stream, self.timeout);
            let n = timed(t, async {
                stream
                    .read(&mut chunk)
                    .await
                    .map_err(|e| Error::Io(e.to_string()))
            })
            .await?;
            if n == 0 {
                return Err(Error::Io("connection closed".into()));
            }
            self.buf.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
        }
    }

    /// SASL GSSAPI bind (RFC 4752 §3.1) with security layer "none".
    pub async fn bind_gssapi(&mut self, gss: &mut dyn Gssapi) -> Result<(), Error> {
        let cb = self.channel_binding.clone();
        let mut server_token: Option<Vec<u8>> = None;
        let mut layer_sent = false;
        for _ in 0..MAX_SASL_STEPS {
            let creds = if !gss.is_complete() {
                gss.step(server_token.as_deref(), cb.as_deref())
                    .map_err(Error::Sasl)?
                    .unwrap_or_default()
            } else if let Some(offer) = server_token.as_deref().filter(|t| !t.is_empty()) {
                // RFC 4752 §3.1: the server offers layers and a maximum size, wrapped.
                let offer = gss.unwrap(offer).map_err(Error::Sasl)?;
                let layers = *offer.first().ok_or(Error::Protocol("short layer offer"))?;
                if offer.len() != 4 || layers & 0x01 == 0 {
                    return Err(Error::Sasl("server offers no 'none' security layer".into()));
                }
                layer_sent = true;
                // Layer none, max size 0, no authorization identity.
                gss.wrap(&[0x01, 0, 0, 0]).map_err(Error::Sasl)?
            } else {
                Vec::new()
            };
            let id = self.id();
            self.send(&proto::bind_sasl(id, "GSSAPI", Some(&creds)))
                .await?;
            match self.recv(id).await? {
                Response::Bind { result, sasl_creds } => match result.code {
                    proto::SUCCESS if layer_sent && gss.is_complete() => return Ok(()),
                    proto::SUCCESS => return Err(Error::Protocol("bind ended early")),
                    proto::SASL_BIND_IN_PROGRESS if !layer_sent => server_token = sasl_creds,
                    code => {
                        return Err(Error::Ldap {
                            op: "bind",
                            code,
                            diagnostic: result.diagnostic,
                        })
                    }
                },
                _ => return Err(Error::Protocol("unexpected answer to bind")),
            }
        }
        Err(Error::Limit("sasl steps"))
    }

    /// A paged subtree search; `each` sees every entry. Stops after `max_entries`.
    pub async fn search_paged(
        &mut self,
        base: &str,
        filter: &Filter,
        attrs: &[&str],
        page_size: i32,
        max_entries: usize,
        mut each: impl FnMut(Entry) -> Result<(), Error>,
    ) -> Result<usize, Error> {
        let mut cookie: Vec<u8> = Vec::new();
        let mut count = 0usize;
        loop {
            let id = self.id();
            let msg = proto::search(
                id,
                base,
                Scope::Subtree,
                filter,
                attrs,
                Some((page_size, &cookie)),
            );
            self.send(&msg).await?;
            loop {
                match self.recv(id).await? {
                    Response::Entry(e) => {
                        count += 1;
                        if count > max_entries {
                            return Err(Error::Limit("entries"));
                        }
                        each(e)?;
                    }
                    Response::Reference => {}
                    Response::Done { result, cookie: c } => {
                        if result.code != proto::SUCCESS {
                            return Err(Error::Ldap {
                                op: "search",
                                code: result.code,
                                diagnostic: result.diagnostic,
                            });
                        }
                        match c {
                            Some(c) if !c.is_empty() => {
                                cookie = c;
                                break;
                            }
                            _ => return Ok(count),
                        }
                    }
                    _ => return Err(Error::Protocol("unexpected answer to search")),
                }
            }
        }
    }

    /// A base-object search (e.g. the next range of a large attribute).
    pub async fn read(&mut self, dn: &str, attrs: &[&str]) -> Result<Option<Entry>, Error> {
        let id = self.id();
        let filter = Filter::Present("objectClass".into());
        self.send(&proto::search(id, dn, Scope::Base, &filter, attrs, None))
            .await?;
        let mut found = None;
        loop {
            match self.recv(id).await? {
                Response::Entry(e) => found = Some(e),
                Response::Reference => {}
                Response::Done { result, .. } if result.code == proto::SUCCESS => return Ok(found),
                Response::Done { result, .. } => {
                    return Err(Error::Ldap {
                        op: "read",
                        code: result.code,
                        diagnostic: result.diagnostic,
                    })
                }
                _ => return Err(Error::Protocol("unexpected answer to read")),
            }
        }
    }

    /// Ends the session politely (RFC 4511 §4.3); errors are irrelevant here.
    pub async fn close(mut self) {
        let id = self.id();
        let _ = self.send(&proto::unbind(id)).await;
        let _ = self.stream.shutdown().await;
    }
}

/// rustls client configuration for the directory: only the CA in `ca_pem` is trusted; TLS 1.3
/// and 1.2 with the provider of the SIP listener (TR-02102-2 suites).
pub fn tls_config(ca_pem: &[u8]) -> Result<Arc<rustls::ClientConfig>, Error> {
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(ca_pem) {
        let cert = cert.map_err(|e| Error::Tls(format!("{e:?}")))?;
        roots.add(cert).map_err(|e| Error::Tls(e.to_string()))?;
    }
    if roots.is_empty() {
        return Err(Error::Tls("no CA certificate".into()));
    }
    // Same provider choice as the SIP listener and the store (TR-02102-2 suites).
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| Error::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod id_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn message_ids_count_up_and_wrap_before_the_maximum() {
        let (a, _b) = tokio::io::duplex(16);
        let mut c = Connection::on_stream(Box::new(a), None, Duration::from_secs(1));
        assert_eq!((c.id(), c.id(), c.id()), (1, 2, 3));
        c.next_id = i32::MAX - 2;
        assert_eq!((c.id(), c.id(), c.id()), (i32::MAX - 2, i32::MAX - 1, 1));
    }
}
