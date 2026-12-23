//! SIP over secure WebSocket ([RFC 7118]): the CommSCraft client's way to this server on port
//! 443, through HTTP proxies, ingress controllers and load balancers. Same core, same connection
//! timers and queue bounds as SIP over TLS; only the framing differs.
//!
//! - Handshake (RFC 7118 §4.1): the request names the configured path and offers the `sip`
//!   subprotocol; the 101 reply carries `Sec-WebSocket-Protocol: sip`. Anything else: 404/400.
//! - One SIP message per WebSocket message and no more (§5); text and binary messages are both
//!   accepted (§4.2); we send text when the message is UTF-8, binary otherwise.
//! - Only secure WebSocket (§9: TLS from our rustls configuration). No `received` parameter is
//!   added to the top Via (§5.3 allows that), so the topology behind proxies stays hidden.
//! - Bounds: a WebSocket message or frame is at most the SIP message limit; handshake 10 s.
//! - With `[oidc]`, an access token and DPoP proof in the handshake authenticate the connection
//!   (SRV-SR-31, [`crate::oidc`]); it closes when the token expires.
//!
//! [RFC 7118]: https://www.rfc-editor.org/rfc/rfc7118

use crate::audit;
use crate::oidc::{Identity, Verifier};
use crate::server::{ToConn, ToCore, CONNECTION_TIMER, HANDSHAKE_TIMEOUT, IDLE_TIMER, QUEUE};
use commscraft_core_auth::ConnId;
use commscraft_sip_msg::Limits;
use futures_util::{SinkExt, StreamExt};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::{HeaderValue, StatusCode};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message as Ws;

/// The WebSocket subprotocol for SIP (RFC 7118 §4.1).
pub const SUBPROTOCOL: &str = "sip";

/// Checks the handshake request (RFC 7118 §4.1): `Ok` or the HTTP status to refuse with.
pub fn check_handshake(path: &str, offered: &[&str], want_path: &str) -> Result<(), u16> {
    if path != want_path {
        return Err(404);
    }
    let sip = offered
        .iter()
        .flat_map(|h| h.split(','))
        .any(|p| p.trim() == SUBPROTOCOL);
    if sip {
        Ok(())
    } else {
        Err(400)
    }
}

/// One SIP message as one WebSocket message: text when UTF-8, binary otherwise (§4.2).
pub fn frame(data: Vec<u8>) -> Ws {
    match String::from_utf8(data) {
        Ok(text) => Ws::Text(text.into()),
        Err(e) => Ws::Binary(e.into_bytes().into()),
    }
}

/// The payload of a received WebSocket message, if it carries one (text or binary, §4.2).
pub fn payload(m: &Ws) -> Option<&[u8]> {
    match m {
        Ws::Text(t) => Some(t.as_bytes()),
        Ws::Binary(b) => Some(b),
        _ => None,
    }
}

pub fn config(limits: &Limits) -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(limits.max_message_len))
        .max_frame_size(Some(limits.max_message_len))
}

/// The secure WebSocket of a client, once TLS and the handshake (§4.1) are done.
pub type Socket = tokio_tungstenite::WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>>;

/// The handshake's credentials (SRV-SR-31): `Ok` with the identity, if any, or the 401 to send.
fn authenticate(
    req: &Request,
    oidc: Option<&Verifier>,
    peer: SocketAddr,
) -> Result<Option<Identity>, ErrorResponse> {
    let Some(v) = oidc else {
        return Ok(None);
    };
    let values = |name: &str| -> Vec<&str> {
        req.headers()
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect()
    };
    match v.check(
        &values("authorization"),
        &values("dpop"),
        crate::server::now(),
    ) {
        Ok(identity) => Ok(identity),
        Err(r) => {
            audit::warn(&format!(
                "WebSocket handshake from {peer}: token refused ({})",
                r.reason
            ));
            let mut e = ErrorResponse::new(None);
            *e.status_mut() = StatusCode::UNAUTHORIZED;
            if let Ok(h) = HeaderValue::from_str(&v.challenge(r.error)) {
                e.headers_mut().insert("www-authenticate", h);
            }
            e.headers_mut()
                .insert("cache-control", HeaderValue::from_static("no-store"));
            Err(e)
        }
    }
}

/// TLS and the WebSocket handshake of one client within [`HANDSHAKE_TIMEOUT`]; failures are
/// audited and give `None`. With `oidc`, the identity of a token in the handshake comes along.
pub async fn accept(
    peer: SocketAddr,
    tcp: TcpStream,
    tls: TlsAcceptor,
    path: Arc<str>,
    limits: &Limits,
    oidc: Option<Arc<Verifier>>,
) -> Option<(Socket, Option<Identity>)> {
    let _ = tcp.set_nodelay(true);
    let identity: Arc<Mutex<Option<Identity>>> = Arc::default();
    let found = identity.clone();
    let accept = async {
        let stream = tls.accept(tcp).await.map_err(|e| e.to_string())?;
        let want = path.clone();
        let check = move |req: &Request, mut resp: Response| -> Result<Response, ErrorResponse> {
            let offered: Vec<&str> = req
                .headers()
                .get_all("sec-websocket-protocol")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();
            match check_handshake(req.uri().path(), &offered, &want) {
                Ok(()) => {
                    let id = authenticate(req, oidc.as_deref(), peer)?;
                    if let Ok(mut f) = found.lock() {
                        *f = id;
                    }
                    resp.headers_mut().insert(
                        "sec-websocket-protocol",
                        HeaderValue::from_static(SUBPROTOCOL),
                    );
                    Ok(resp)
                }
                Err(status) => {
                    let mut e = ErrorResponse::new(None);
                    *e.status_mut() =
                        StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
                    Err(e)
                }
            }
        };
        tokio_tungstenite::accept_hdr_async_with_config(stream, check, Some(config(limits)))
            .await
            .map_err(|e| e.to_string())
    };
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, accept).await {
        Ok(Ok(ws)) => {
            let id = identity.lock().ok().and_then(|mut i| i.take());
            Some((ws, id))
        }
        Ok(Err(e)) => {
            audit::warn(&format!("WebSocket handshake with {peer} failed: {e}"));
            None
        }
        Err(_) => {
            audit::warn(&format!("WebSocket handshake with {peer} timed out"));
            None
        }
    }
}

/// One client connection over secure WebSocket, from TLS handshake to close.
pub async fn connection(
    id: ConnId,
    peer: SocketAddr,
    tcp: TcpStream,
    tls: TlsAcceptor,
    core: mpsc::Sender<ToCore>,
    // The SIP path and the access token verifier of the listener.
    (path, oidc): (Arc<str>, Option<Arc<Verifier>>),
    mut pending: crate::admission::Pending,
) {
    let limits = Limits::default();
    let Some((mut ws, identity)) = accept(peer, tcp, tls, path, &limits, oidc.clone()).await else {
        return;
    };
    // SRV-SR-43: the proof is taken once by the pool. The check needs the store, so it comes
    // after the handshake: a refused proof ends the connection before the core hears of it.
    if let (Some(i), Some(v)) = (&identity, &oidc) {
        if let Err(r) = v.claim(i, crate::server::now()).await {
            audit::warn(&format!(
                "WebSocket handshake from {peer}: token refused ({})",
                r.reason
            ));
            let frame = tokio_tungstenite::tungstenite::protocol::CloseFrame {
                code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Policy,
                reason: "invalid_dpop_proof".into(),
            };
            // The closing handshake (RFC 6455 §7.1.1): read on until the peer's Close – frames
            // it sent meanwhile are dropped unread – so the TCP connection ends without a reset.
            let _ = tokio::time::timeout(crate::server::CLOSE_DEADLINE, async {
                if ws.close(Some(frame)).await.is_ok() {
                    while let Some(Ok(_)) = ws.next().await {}
                }
            })
            .await;
            return;
        }
    }
    let (tx, mut rx) = mpsc::channel::<ToConn>(QUEUE);
    let queued = Arc::new(AtomicUsize::new(0));
    if core
        .send(ToCore::Opened(id, peer, tx, queued.clone()))
        .await
        .is_err()
    {
        return;
    }
    // The token's end is the connection's end (SRV-SR-31).
    let token_end = identity.as_ref().map(|i| {
        tokio::time::Instant::now()
            + std::time::Duration::from_secs(i.until.saturating_sub(crate::server::now()))
    });
    if let Some(i) = identity {
        // Signed in with the handshake's access token (SRV-SR-41).
        pending.signed_in();
        if core.send(ToCore::Bound(id, i.aor, i.until)).await.is_err() {
            return;
        }
    }
    let (mut sink, mut stream) = ws.split();
    let mut succeeded = false;
    let connection_deadline = tokio::time::Instant::now() + CONNECTION_TIMER;
    let idle = tokio::time::sleep(IDLE_TIMER);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            m = stream.next() => {
                let m = match m { Some(Ok(m)) => m, _ => break };
                if matches!(m, Ws::Close(_)) { break; }
                // Ping and pong are answered by the WebSocket layer; they keep the connection
                // alive but are no SIP traffic.
                let Some(data) = payload(&m) else { continue };
                idle.as_mut().reset(tokio::time::Instant::now() + IDLE_TIMER);
                match commscraft_sip_msg::parse(data, &limits) {
                    Ok(msg) => {
                        if core.send(ToCore::Message(id, msg)).await.is_err() { break; }
                    }
                    Err(e) => {
                        audit::warn(&format!("malformed SIP over WebSocket from {peer}: {e:?}; closing"));
                        break;
                    }
                }
            }
            m = rx.recv() => {
                match m {
                    // Cluster frames never go to a client.
                    Some(ToConn::Frame(_)) => {}
                    Some(ToConn::SignedIn) => pending.signed_in(),
                    Some(ToConn::Bytes { data, success }) => {
                        idle.as_mut().reset(tokio::time::Instant::now() + IDLE_TIMER);
                        succeeded |= success;
                        let n = data.len();
                        let write = async { sink.send(frame(data)).await.map_err(std::io::Error::other) };
                        let written = crate::server::send_within(peer, write).await;
                        queued.fetch_sub(n, Ordering::AcqRel);
                        if !written { break; }
                    }
                    None => break,
                }
            }
            _ = tokio::time::sleep_until(connection_deadline), if !succeeded => {
                audit::warn(&format!("{peer}: no successful transaction within 32 s; closing"));
                break;
            }
            _ = &mut idle => {
                audit::info(&format!("{peer}: idle; closing"));
                break;
            }
            _ = async {
                match token_end {
                    Some(t) => tokio::time::sleep_until(t).await,
                    None => std::future::pending().await,
                }
            } => {
                audit::info(&format!("{peer}: access token expired; closing"));
                break;
            }
        }
    }
    let _ = tokio::time::timeout(crate::server::CLOSE_DEADLINE, sink.close()).await;
    let _ = core.send(ToCore::Closed(id)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7118 §4.1: the path and the `sip` subprotocol, also inside a list.
    #[test]
    fn the_handshake_needs_the_path_and_the_sip_subprotocol() {
        assert_eq!(check_handshake("/sip", &["sip"], "/sip"), Ok(()));
        assert_eq!(check_handshake("/sip", &["chat, sip"], "/sip"), Ok(()));
        assert_eq!(check_handshake("/sip", &["chat", " sip "], "/sip"), Ok(()));
        assert_eq!(check_handshake("/other", &["sip"], "/sip"), Err(404));
        assert_eq!(check_handshake("/sip", &[], "/sip"), Err(400));
        assert_eq!(check_handshake("/sip", &["SIP"], "/sip"), Err(400));
        assert_eq!(check_handshake("/sip", &["sips"], "/sip"), Err(400));
    }

    /// RFC 7118 §4.2: UTF-8 goes as text, anything else as binary; both are read back.
    #[test]
    fn text_when_utf8_binary_otherwise() {
        let text = b"OPTIONS sip:example.test SIP/2.0\r\n\r\n".to_vec();
        let m = frame(text.clone());
        assert!(matches!(m, Ws::Text(_)));
        assert_eq!(payload(&m), Some(text.as_slice()));
        let binary = vec![b'M', 0xff, 0xfe];
        let m = frame(binary.clone());
        assert!(matches!(m, Ws::Binary(_)));
        assert_eq!(payload(&m), Some(binary.as_slice()));
        assert_eq!(payload(&Ws::Ping(Vec::new().into())), None);
    }

    /// End to end: TLS, handshake with and without `sip`, a SIP message to the core and the
    /// answer back as one text message; two SIP messages in one WebSocket message close it (§5).
    mod adapter {
        #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
        use super::super::*;
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
        use std::time::Duration;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        const CERT: &[u8] = include_bytes!("testdata/test-cert.pem");
        const KEY: &[u8] = include_bytes!("testdata/test-key.pem");
        const CA: &[u8] = include_bytes!("testdata/test-ca.pem");
        const OPTIONS: &str = "OPTIONS sip:example.test SIP/2.0\r\nVia: SIP/2.0/WSS df7jal23ls0d.invalid;branch=z9hG4bK1\r\nFrom: <sip:alice@example.test>;tag=1\r\nTo: <sip:example.test>\r\nCall-ID: ws1\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n";

        async fn server() -> (SocketAddr, mpsc::Receiver<ToCore>) {
            server_with(None).await
        }

        async fn server_with(oidc: Option<Arc<Verifier>>) -> (SocketAddr, mpsc::Receiver<ToCore>) {
            let provider = Arc::new(crate::tls::provider());
            let cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from_pem_slice(CERT).unwrap()],
                    PrivateKeyDer::from_pem_slice(KEY).unwrap(),
                )
                .unwrap();
            let tls = TlsAcceptor::from(Arc::new(cfg));
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let (core_tx, core_rx) = mpsc::channel(16);
            let admission = crate::admission::Admission::new(64, 64);
            tokio::spawn(async move {
                let mut id = 1;
                while let Ok((tcp, peer)) = l.accept().await {
                    let (tls, core) = (tls.clone(), core_tx.clone());
                    let pending = admission.admit(peer.ip()).unwrap();
                    tokio::spawn(connection(
                        id,
                        peer,
                        tcp,
                        tls,
                        core,
                        (Arc::from("/sip"), oidc.clone()),
                        pending,
                    ));
                    id += 1;
                }
            });
            (addr, core_rx)
        }

        async fn client(
            addr: SocketAddr,
            protocol: &str,
        ) -> Result<
            (
                tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>,
                tokio_tungstenite::tungstenite::handshake::client::Response,
            ),
            tokio_tungstenite::tungstenite::Error,
        > {
            client_with(addr, protocol, &[]).await
        }

        async fn client_with(
            addr: SocketAddr,
            protocol: &str,
            extra: &[(&'static str, String)],
        ) -> Result<
            (
                tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>,
                tokio_tungstenite::tungstenite::handshake::client::Response,
            ),
            tokio_tungstenite::tungstenite::Error,
        > {
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(CertificateDer::from_pem_slice(CA).unwrap())
                .unwrap();
            let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(crate::tls::provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let tcp = TcpStream::connect(addr).await.unwrap();
            let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let mut req = "wss://localhost/sip".into_client_request().unwrap();
            req.headers_mut().insert(
                "sec-websocket-protocol",
                HeaderValue::from_str(protocol).unwrap(),
            );
            for (name, value) in extra {
                req.headers_mut()
                    .append(*name, HeaderValue::from_str(value).unwrap());
            }
            tokio_tungstenite::client_async(req, tls).await
        }

        async fn next(rx: &mut mpsc::Receiver<ToCore>) -> ToCore {
            tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("core got nothing")
                .expect("core channel closed")
        }

        #[tokio::test]
        async fn sip_over_websocket_end_to_end() {
            let (addr, mut core) = server().await;
            // Without the sip subprotocol: refused, the core never hears of it.
            assert!(client(addr, "chat").await.is_err());
            let (mut ws, resp) = client(addr, "sip").await.unwrap();
            assert_eq!(
                resp.headers().get("sec-websocket-protocol").unwrap(),
                SUBPROTOCOL
            );
            let ToCore::Opened(id, _, to_conn, _) = next(&mut core).await else {
                panic!("expected Opened")
            };
            ws.send(Ws::Text(OPTIONS.into())).await.unwrap();
            match next(&mut core).await {
                ToCore::Message(i, m) => {
                    assert_eq!(i, id);
                    assert_eq!(m.header_values("Call-ID").next(), Some("ws1"));
                }
                _ => panic!("expected the SIP message"),
            }
            let answer = b"SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec();
            to_conn
                .send(ToConn::Bytes {
                    data: answer.clone(),
                    success: true,
                })
                .await
                .unwrap();
            let got = tokio::time::timeout(Duration::from_secs(5), ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(matches!(got, Ws::Text(_)));
            assert_eq!(payload(&got), Some(answer.as_slice()));
            // Two SIP messages in one WebSocket message: not SIP over WebSocket; closed.
            let two = format!("{OPTIONS}{OPTIONS}");
            ws.send(Ws::Text(two.into())).await.unwrap();
            assert!(matches!(next(&mut core).await, ToCore::Closed(i) if i == id));
        }

        /// SRV-SR-31: a token in the handshake binds the connection to the user's SIP address;
        /// a bad one gets 401 with `WWW-Authenticate: DPoP` and never reaches the core; without
        /// a token the connection works as before (MS-SIPAE).
        #[tokio::test]
        async fn a_token_in_the_handshake_binds_the_connection() {
            use crate::oidc::tests::{setup, Key};
            let s = setup(false);
            let (addr, mut core) = server_with(Some(s.v.clone())).await;
            let now = crate::server::now();
            let htu = "https://localhost/sip";
            let at = s.token_at(&s.device, now);
            let good = [
                ("authorization", format!("DPoP {at}")),
                ("dpop", s.proof_at(&at, "e2e-1", htu, now)),
            ];
            let (_ws, _) = client_with(addr, "sip", &good).await.unwrap();
            let ToCore::Opened(id, _, _keep, _) = next(&mut core).await else {
                panic!("expected Opened")
            };
            match next(&mut core).await {
                ToCore::Bound(i, aor, until) => {
                    assert_eq!(
                        (i, aor.as_str(), until),
                        (id, "sip:alice@example.test", now + 600)
                    );
                }
                _ => panic!("expected Bound"),
            }
            // A token bound to another key: 401 with the challenge.
            let foreign = s.token_at(&Key::new(), now);
            let bad = [
                ("authorization", format!("DPoP {foreign}")),
                ("dpop", s.proof_at(&foreign, "e2e-2", htu, now)),
            ];
            match client_with(addr, "sip", &bad).await {
                Err(tokio_tungstenite::tungstenite::Error::Http(r)) => {
                    assert_eq!(r.status(), 401);
                    let h = r
                        .headers()
                        .get("www-authenticate")
                        .unwrap()
                        .to_str()
                        .unwrap();
                    assert!(
                        h.starts_with("DPoP algs=") && h.contains("error=\"invalid_token\""),
                        "{h}"
                    );
                }
                other => panic!("expected 401, got {other:?}"),
            }
            // Without a token: an ordinary connection, not bound.
            let (_plain, _) = client(addr, "sip").await.unwrap();
            let ToCore::Opened(_, _, _keep2, _) = next(&mut core).await else {
                panic!("expected Opened")
            };
            assert!(
                tokio::time::timeout(Duration::from_millis(200), core.recv())
                    .await
                    .is_err()
            );
        }
    }
}
