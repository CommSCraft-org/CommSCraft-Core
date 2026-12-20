#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::*;

const OPTIONS: &[u8] = b"OPTIONS sip:example.test SIP/2.0\r\nVia: SIP/2.0/WSS a.invalid;branch=z9hG4bK1\r\nMax-Forwards: 70\r\nFrom: <sip:alice@example.test>;tag=1\r\nTo: <sip:example.test>\r\nCall-ID: edge-1\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n";

/// A front end's link against a scripted edge on an in-memory stream.
struct Harness {
    edge: tokio::io::DuplexStream,
    dec: Decoder,
    core: mpsc::Receiver<ToCore>,
    link: tokio::task::JoinHandle<String>,
}

impl Harness {
    fn start(blocked: IpAddr) -> Self {
        let (front, edge) = tokio::io::duplex(64 * 1024);
        let (core_tx, core) = mpsc::channel(64);
        let ctx = LinkContext {
            core: core_tx,
            slots: Arc::new(Semaphore::new(2)),
            ids: Arc::new(AtomicU64::new(100)),
            blocked: Arc::new(move |ip| ip == blocked),
            status: Arc::new(Mutex::new(Status::default())),
        };
        let link = tokio::spawn(async move { link(front, &ctx).await });
        Self {
            edge,
            dec: Decoder::new(Limits::default().max_message_len),
            core,
            link,
        }
    }

    async fn send(&mut self, f: Frame) {
        self.edge.write_all(&encode(&f)).await.unwrap();
    }

    async fn recv(&mut self) -> Frame {
        tokio::time::timeout(
            Duration::from_secs(5),
            read_frame(&mut self.edge, &mut self.dec),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    }

    async fn core(&mut self) -> ToCore {
        tokio::time::timeout(Duration::from_secs(5), self.core.recv())
            .await
            .unwrap()
            .unwrap()
    }
}

/// SRV-SR-30: a tunnelled connection enters the core like any other – opened with the client's
/// address, its SIP messages in, the core's answers out, closed from either side.
#[tokio::test]
async fn a_tunnelled_connection_reaches_the_core_and_back() {
    let mut h = Harness::start("198.51.100.66".parse().unwrap());
    assert_eq!(h.recv().await, Frame::Hello { version: VERSION });
    let peer: SocketAddr = "192.0.2.10:50000".parse().unwrap();
    h.send(Frame::Open { conn: 1, peer }).await;
    let (conn, tx) = match h.core().await {
        ToCore::Opened(conn, p, tx, _) => {
            assert_eq!(p, peer);
            (conn, tx)
        }
        _ => panic!("not opened"),
    };
    assert_eq!(conn, 100);
    h.send(Frame::Data {
        conn: 1,
        data: OPTIONS.to_vec(),
    })
    .await;
    match h.core().await {
        ToCore::Message(c, m) => {
            assert_eq!(c, conn);
            assert_eq!(m.call_id().unwrap(), Some("edge-1"));
        }
        _ => panic!("no message"),
    }
    tx.send(ToConn::Bytes {
        data: b"SIP/2.0 200 OK\r\n\r\n".to_vec(),
        success: true,
    })
    .await
    .unwrap();
    assert_eq!(
        h.recv().await,
        Frame::Data {
            conn: 1,
            data: b"SIP/2.0 200 OK\r\n\r\n".to_vec()
        }
    );
    // The edge closes: the core hears it.
    h.send(Frame::Close { conn: 1 }).await;
    assert!(matches!(h.core().await, ToCore::Closed(c) if c == conn));
    // The core closes another one: the edge hears it.
    h.send(Frame::Open { conn: 2, peer }).await;
    let ToCore::Opened(_, _, tx, _) = h.core().await else {
        panic!()
    };
    drop(tx);
    assert_eq!(h.recv().await, Frame::Close { conn: 2 });
    // Pings are answered.
    h.send(Frame::Ping).await;
    assert_eq!(h.recv().await, Frame::Pong);
}

/// Blocked sources, a full connection limit and malformed SIP are refused at the front end; a
/// connection number used twice or an edge sending a Hello ends the tunnel.
#[tokio::test]
async fn the_front_end_refuses_what_it_would_refuse_directly() {
    let blocked: SocketAddr = "198.51.100.66:4000".parse().unwrap();
    let mut h = Harness::start(blocked.ip());
    h.recv().await;
    h.send(Frame::Open {
        conn: 1,
        peer: blocked,
    })
    .await;
    assert_eq!(h.recv().await, Frame::Close { conn: 1 });
    // Two slots: the third connection is refused.
    let peer: SocketAddr = "192.0.2.10:50000".parse().unwrap();
    h.send(Frame::Open { conn: 2, peer }).await;
    let ToCore::Opened(c2, _, _tx2, _) = h.core().await else {
        panic!()
    };
    h.send(Frame::Open { conn: 3, peer }).await;
    let ToCore::Opened(_, _, _tx3, _) = h.core().await else {
        panic!()
    };
    h.send(Frame::Open { conn: 4, peer }).await;
    assert_eq!(h.recv().await, Frame::Close { conn: 4 });
    // Malformed SIP closes that connection only.
    h.send(Frame::Data {
        conn: 2,
        data: b"\x00garbage".to_vec(),
    })
    .await;
    assert!(matches!(h.core().await, ToCore::Closed(c) if c == c2));
    assert_eq!(h.recv().await, Frame::Close { conn: 2 });
    // A number used twice ends the tunnel.
    h.send(Frame::Open { conn: 3, peer }).await;
    let why = tokio::time::timeout(Duration::from_secs(5), &mut h.link)
        .await
        .unwrap()
        .unwrap();
    assert!(why.contains("opened twice"), "{why}");
}

#[tokio::test]
async fn an_edge_hello_ends_the_tunnel() {
    let mut h = Harness::start("198.51.100.66".parse().unwrap());
    h.recv().await;
    h.send(Frame::Hello { version: VERSION }).await;
    let why = tokio::time::timeout(Duration::from_secs(5), &mut h.link)
        .await
        .unwrap()
        .unwrap();
    assert!(why.contains("Hello"), "{why}");
}

/// The edge's own bounds: connections per source, round-robin over the tunnels.
#[test]
fn per_source_limit_and_round_robin() {
    let s = Arc::new(Sources::default());
    let ip: IpAddr = "192.0.2.10".parse().unwrap();
    let a = s.take(ip, 2).unwrap();
    let b = s.take(ip, 2).unwrap();
    assert!(s.take(ip, 2).is_none());
    assert!(s.take("192.0.2.11".parse().unwrap(), 2).is_some());
    drop(a);
    assert!(s.take(ip, 2).is_some());
    drop(b);
    let t = Tunnels::default();
    assert!(t.pick().is_none());
    let mk = || {
        let (out, _rx) = mpsc::channel(1);
        Arc::new(Tunnel {
            out,
            clients: Mutex::new(HashMap::new()),
        })
    };
    let (x, y) = (mk(), mk());
    t.add(x.clone());
    t.add(y.clone());
    let picks: Vec<bool> = (0..4)
        .map(|_| Arc::ptr_eq(&t.pick().unwrap(), &x))
        .collect();
    assert_eq!(picks, [true, false, true, false]);
    t.remove(&x);
    assert!(Arc::ptr_eq(&t.pick().unwrap(), &y));
}

fn upgrade(f: impl FnOnce(&mut Upgrade)) -> Upgrade {
    let mut u = Upgrade {
        method: "GET".into(),
        path: "/sip".into(),
        connection: vec!["keep-alive, Upgrade".into()],
        version: Some("13".into()),
        key: Some("dGhlIHNhbXBsZSBub25jZQ==".into()),
        protocols: vec!["sip".into()],
    };
    f(&mut u);
    u
}

/// RFC 6455 §4.2.1/§4.2.2 and RFC 7118 §4.1 on the edge's external listener; the accept value
/// is the example of RFC 6455 §1.3.
#[test]
fn the_edge_checks_the_websocket_opening_handshake() {
    assert_eq!(
        check_upgrade(&upgrade(|_| {}), "/sip").as_deref(),
        Ok("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
    );
    assert_eq!(
        check_upgrade(&upgrade(|u| u.method = "POST".into()), "/sip"),
        Err(405)
    );
    assert_eq!(
        check_upgrade(&upgrade(|u| u.connection = vec!["close".into()]), "/sip"),
        Err(400)
    );
    assert_eq!(
        check_upgrade(&upgrade(|u| u.version = Some("8".into())), "/sip"),
        Err(400)
    );
    assert_eq!(
        check_upgrade(&upgrade(|u| u.version = None), "/sip"),
        Err(400)
    );
    assert_eq!(check_upgrade(&upgrade(|u| u.key = None), "/sip"), Err(400));
    assert_eq!(
        check_upgrade(&upgrade(|u| u.key = Some("short==".into())), "/sip"),
        Err(400)
    );
    assert_eq!(
        check_upgrade(
            &upgrade(|u| u.key = Some("dGhlIHNhbXBsZSBub25j!Q==".into())),
            "/sip"
        ),
        Err(400)
    );
    assert_eq!(
        check_upgrade(&upgrade(|u| u.path = "/other".into()), "/sip"),
        Err(404)
    );
    assert_eq!(
        check_upgrade(&upgrade(|u| u.protocols.clear()), "/sip"),
        Err(400)
    );
}
