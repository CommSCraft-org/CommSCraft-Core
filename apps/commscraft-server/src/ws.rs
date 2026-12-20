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
//!
//! [RFC 7118]: https://www.rfc-editor.org/rfc/rfc7118

use crate::audit;
use crate::server::{ToConn, ToCore, CONNECTION_TIMER, HANDSHAKE_TIMEOUT, IDLE_TIMER, QUEUE};
use commscraft_sip_msg::Limits;
use commscraft_srv_auth::ConnId;
use futures_util::{SinkExt, StreamExt};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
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

/// TLS and the WebSocket handshake of one client within [`HANDSHAKE_TIMEOUT`]; failures are
/// audited and give `None`.
pub async fn accept(
    peer: SocketAddr,
    tcp: TcpStream,
    tls: TlsAcceptor,
    path: Arc<str>,
    limits: &Limits,
) -> Option<Socket> {
    let _ = tcp.set_nodelay(true);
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
        Ok(Ok(ws)) => Some(ws),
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
    path: Arc<str>,
) {
    let limits = Limits::default();
    let Some(ws) = accept(peer, tcp, tls, path, &limits).await else {
        return;
    };
    let (tx, mut rx) = mpsc::channel::<ToConn>(QUEUE);
    let queued = Arc::new(AtomicUsize::new(0));
    if core
        .send(ToCore::Opened(id, peer, tx, queued.clone()))
        .await
        .is_err()
    {
        return;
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
                    Some(ToConn::Bytes { data, success }) => {
                        idle.as_mut().reset(tokio::time::Instant::now() + IDLE_TIMER);
                        succeeded |= success;
                        let n = data.len();
                        let written = sink.send(frame(data)).await;
                        queued.fetch_sub(n, Ordering::AcqRel);
                        if written.is_err() { break; }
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
        }
    }
    let _ = sink.close().await;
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
            tokio::spawn(async move {
                let mut id = 1;
                while let Ok((tcp, peer)) = l.accept().await {
                    let (tls, core) = (tls.clone(), core_tx.clone());
                    tokio::spawn(connection(id, peer, tcp, tls, core, Arc::from("/sip")));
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
    }
}
