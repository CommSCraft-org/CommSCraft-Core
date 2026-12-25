#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::*;
use crate::oidc::tests::{setup, Setup};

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
        Self::start_with(blocked, None)
    }

    fn start_with(blocked: IpAddr, oidc: Option<Arc<crate::oidc::Verifier>>) -> Self {
        Self::start_full(blocked, oidc, None)
    }

    fn start_full(
        blocked: IpAddr,
        oidc: Option<Arc<crate::oidc::Verifier>>,
        revocations: Option<Arc<crate::directory::Recent>>,
    ) -> Self {
        Self::start_web(blocked, oidc, revocations, None)
    }

    fn start_web(
        blocked: IpAddr,
        oidc: Option<Arc<crate::oidc::Verifier>>,
        revocations: Option<Arc<crate::directory::Recent>>,
        web: Option<WebHandler>,
    ) -> Self {
        Self::start_origin(blocked, oidc, revocations, web, None)
    }

    fn start_origin(
        blocked: IpAddr,
        oidc: Option<Arc<crate::oidc::Verifier>>,
        revocations: Option<Arc<crate::directory::Recent>>,
        web: Option<WebHandler>,
        web_origin: Option<String>,
    ) -> Self {
        let (front, edge) = tokio::io::duplex(64 * 1024);
        let (core_tx, core) = mpsc::channel(64);
        let idp = oidc.as_ref().map(|_| Idp {
            issuer: "https://idp.example.test/realms/cs".into(),
            client_id: "commscraft-client".into(),
            scope: "openid".into(),
        });
        let ctx = LinkContext {
            core: core_tx,
            slots: Arc::new(Semaphore::new(2)),
            ids: Arc::new(AtomicU64::new(100)),
            blocked: Arc::new(move |ip| ip == blocked),
            status: Arc::new(Mutex::new(Status::default())),
            oidc,
            idp,
            core_keys: vec![[7; 48]],
            revocations,
            web,
            web_origin,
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

    /// The next frame from the front end, its pings left out (the first comes at once).
    async fn recv(&mut self) -> Frame {
        loop {
            let f = tokio::time::timeout(
                Duration::from_secs(5),
                read_frame(&mut self.edge, &mut self.dec),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            if f != Frame::Ping {
                return f;
            }
        }
    }

    /// The front end's first frames: Hello, the identity provider, the Core keys.
    async fn hello(&mut self) -> Option<Idp> {
        assert_eq!(self.recv().await, Frame::Hello { version: VERSION });
        let idp = match self.recv().await {
            Frame::Announce { idp } => idp,
            f => panic!("no Announce: {f:?}"),
        };
        // SRV-SR-53: then the Core keys of end-to-end meetings.
        assert_eq!(
            self.recv().await,
            Frame::CoreKeys {
                fingerprints: vec![[7; 48]]
            }
        );
        idp
    }

    /// Open and credentials of a connection.
    async fn open_with(
        &mut self,
        conn: u64,
        peer: SocketAddr,
        authorization: Vec<String>,
        dpop: Vec<String>,
    ) {
        self.send(Frame::Open { conn, peer }).await;
        self.send(Frame::Auth {
            conn,
            authorization,
            dpop,
        })
        .await;
    }

    async fn open(&mut self, conn: u64, peer: SocketAddr) {
        self.open_with(conn, peer, Vec::new(), Vec::new()).await;
    }

    /// A connection the front end takes: the core's side of it.
    async fn open_ok(&mut self, conn: u64, peer: SocketAddr) -> (ConnId, mpsc::Sender<ToConn>) {
        self.open(conn, peer).await;
        let ToCore::Opened(c, p, tx, _) = self.core().await else {
            panic!("not opened")
        };
        assert_eq!(p, peer);
        assert_eq!(self.recv().await, Frame::Accept { conn, until: 0 });
        (c, tx)
    }

    /// The length of the next Data frame of web request `conn`.
    async fn web_chunk(&mut self, conn: u64) -> usize {
        match self.recv().await {
            Frame::Data { conn: c, data } if c == conn => data.len(),
            f => panic!("{f:?}"),
        }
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
    assert_eq!(h.hello().await, None);
    let peer: SocketAddr = "192.0.2.10:50000".parse().unwrap();
    let (conn, tx) = h.open_ok(1, peer).await;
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
    let (_, tx) = h.open_ok(2, peer).await;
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
    h.hello().await;
    h.open(1, blocked).await;
    assert_eq!(h.recv().await, Frame::Close { conn: 1 });
    // Two slots: the third connection is refused.
    let peer: SocketAddr = "192.0.2.10:50000".parse().unwrap();
    let (c2, _tx2) = h.open_ok(2, peer).await;
    let (_, _tx3) = h.open_ok(3, peer).await;
    h.open(4, peer).await;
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
    h.open(3, peer).await;
    let why = tokio::time::timeout(Duration::from_secs(5), &mut h.link)
        .await
        .unwrap()
        .unwrap();
    assert!(why.contains("opened twice"), "{why}");
}

#[tokio::test]
async fn an_edge_hello_ends_the_tunnel() {
    let mut h = Harness::start("198.51.100.66".parse().unwrap());
    h.hello().await;
    h.send(Frame::Hello { version: VERSION }).await;
    let why = tokio::time::timeout(Duration::from_secs(5), &mut h.link)
        .await
        .unwrap()
        .unwrap();
    assert!(why.contains("only a front end sends"), "{why}");
}

/// The tunnel's order: credentials only after Open, the edge's URL only once.
#[tokio::test]
async fn credentials_without_open_or_a_second_url_end_the_tunnel() {
    let mut h = Harness::start("198.51.100.66".parse().unwrap());
    h.hello().await;
    h.send(Frame::Auth {
        conn: 9,
        authorization: Vec::new(),
        dpop: Vec::new(),
    })
    .await;
    let why = tokio::time::timeout(Duration::from_secs(5), &mut h.link)
        .await
        .unwrap()
        .unwrap();
    assert!(why.contains("without Open"), "{why}");
    let mut h = Harness::start("198.51.100.66".parse().unwrap());
    h.hello().await;
    let site = Frame::Site {
        url: "wss://edge.example.test/sip".into(),
    };
    h.send(site.clone()).await;
    h.send(site).await;
    let why = tokio::time::timeout(Duration::from_secs(5), &mut h.link)
        .await
        .unwrap()
        .unwrap();
    assert!(why.contains("twice"), "{why}");
}

const EDGE_WSS: &str = "wss://edge.example.test/sip";
const EDGE_HTU: &str = "https://edge.example.test/sip";

/// SRV-SR-31 at the edge: the front end checks the handshake's token for the edge's URL, binds
/// the connection to the user and lets the edge complete the handshake with the token's end;
/// a bad token or proof is refused with its error and never reaches the core.
#[tokio::test]
async fn the_front_end_checks_tokens_that_come_through_the_edge() {
    let s: Setup = setup(false);
    let now = crate::server::now();
    let mut h = Harness::start_with("198.51.100.66".parse().unwrap(), Some(s.v.clone()));
    let idp = h.hello().await.unwrap();
    assert_eq!(idp.issuer, "https://idp.example.test/realms/cs");
    h.send(Frame::Site {
        url: EDGE_WSS.into(),
    })
    .await;
    let peer: SocketAddr = "192.0.2.10:50000".parse().unwrap();
    let at = s.token_at(&s.device, now);
    let auth = vec![format!("DPoP {at}")];
    // A good token and proof for the edge's URL.
    h.open_with(
        1,
        peer,
        auth.clone(),
        vec![s.proof_at(&at, "e1", EDGE_HTU, now)],
    )
    .await;
    let ToCore::Opened(conn, _, _tx, _) = h.core().await else {
        panic!("not opened")
    };
    match h.core().await {
        ToCore::Bound(c, aor, until) => {
            assert_eq!(
                (c, aor.as_str(), until),
                (conn, "sip:alice@example.test", now + 600)
            );
        }
        _ => panic!("not bound"),
    }
    assert_eq!(
        h.recv().await,
        Frame::Accept {
            conn: 1,
            until: now + 600
        }
    );
    // A proof for the front end's own URL is no proof for the edge's.
    h.open_with(
        2,
        peer,
        auth.clone(),
        vec![s.proof_at(&at, "e2", "https://localhost/sip", now)],
    )
    .await;
    assert_eq!(
        h.recv().await,
        Frame::Refuse {
            conn: 2,
            error: Some(AuthError::InvalidDpopProof)
        }
    );
    // The same proof again: a replay.
    h.open_with(
        3,
        peer,
        auth.clone(),
        vec![s.proof_at(&at, "e1", EDGE_HTU, now)],
    )
    .await;
    assert_eq!(
        h.recv().await,
        Frame::Refuse {
            conn: 3,
            error: Some(AuthError::InvalidDpopProof)
        }
    );
    // A token of another signer.
    let other = setup(false);
    let forged = other.token_at(&s.device, now);
    h.open_with(
        4,
        peer,
        vec![format!("DPoP {forged}")],
        vec![s.proof_at(&forged, "e4", EDGE_HTU, now)],
    )
    .await;
    assert_eq!(
        h.recv().await,
        Frame::Refuse {
            conn: 4,
            error: Some(AuthError::InvalidToken)
        }
    );
    // Without credentials: MS-SIPAE as before (the second slot).
    let (_, _tx5) = h.open_ok(5, peer).await;
    // Nothing of the refused ones reached the core.
    assert!(h.core.try_recv().is_err());
}

/// With `require`, a handshake without a token is refused (no error code, RFC 6750 §3.1); a
/// front end without `[oidc]` ignores credentials; without the edge's URL no token passes.
#[tokio::test]
async fn required_tokens_and_unknown_urls_at_the_edge() {
    let s = setup(true);
    let now = crate::server::now();
    let peer: SocketAddr = "192.0.2.10:50000".parse().unwrap();
    let mut h = Harness::start_with("198.51.100.66".parse().unwrap(), Some(s.v.clone()));
    h.hello().await;
    // No Site yet: a token cannot be checked.
    let at = s.token_at(&s.device, now);
    h.open_with(
        1,
        peer,
        vec![format!("DPoP {at}")],
        vec![s.proof_at(&at, "r1", EDGE_HTU, now)],
    )
    .await;
    assert_eq!(
        h.recv().await,
        Frame::Refuse {
            conn: 1,
            error: Some(AuthError::InvalidToken)
        }
    );
    h.send(Frame::Site {
        url: EDGE_WSS.into(),
    })
    .await;
    h.open(2, peer).await;
    assert_eq!(
        h.recv().await,
        Frame::Refuse {
            conn: 2,
            error: None
        }
    );
    // Without [oidc] the headers are not looked at.
    let mut h = Harness::start("198.51.100.66".parse().unwrap());
    h.hello().await;
    h.open_with(1, peer, vec!["DPoP x".into()], vec!["y".into()])
        .await;
    assert!(matches!(h.core().await, ToCore::Opened(..)));
    assert_eq!(h.recv().await, Frame::Accept { conn: 1, until: 0 });
}

/// The edge passes the credentials on bounded: at most four values per header, each a token's
/// size, of visible characters; beyond, it names the error the front end would name.
#[test]
fn the_edge_bounds_the_credentials_it_passes_on() {
    let req = |auth: &[&str], dpop: &[&str]| {
        let mut b = hyper::Request::builder().uri("/sip");
        for a in auth {
            b = b.header("authorization", *a);
        }
        for d in dpop {
            b = b.header("dpop", *d);
        }
        Credentials::from_request(&b.body(()).unwrap())
    };
    assert_eq!(req(&[], &[]), Ok(Credentials::default()));
    assert_eq!(
        req(&[" DPoP abc "], &["p"]),
        Ok(Credentials {
            authorization: vec!["DPoP abc".into()],
            dpop: vec!["p".into()]
        })
    );
    // A token of 8 KiB passes on; the front end decides.
    let at = format!("DPoP {}", "a".repeat(commscraft_core_token::MAX_TOKEN));
    assert!(req(&[&at], &[]).is_ok());
    // Beyond: the errors the front end gives for the same faults.
    assert_eq!(req(&["a"; 5], &[]), Err(AuthError::InvalidRequest));
    assert_eq!(
        req(&[&"a".repeat(MAX_VALUE + 1)], &[]),
        Err(AuthError::InvalidToken)
    );
    assert_eq!(req(&["DPoP a\tb"], &[]), Err(AuthError::InvalidToken));
    assert_eq!(req(&[], &[""]), Err(AuthError::InvalidDpopProof));
    assert_eq!(req(&[], &["p"; 5]), Err(AuthError::InvalidDpopProof));
    assert_eq!(
        req(&[], &[&"p".repeat(MAX_VALUE + 1)]),
        Err(AuthError::InvalidDpopProof)
    );
}

/// The edge's side of an answer: Accept and Refuse reach the waiting handshake; a Close or a
/// tunnel that goes away refuses it.
#[tokio::test]
async fn the_edge_waits_for_the_front_ends_answer() {
    let (out, mut wire) = mpsc::channel(16);
    let t = Arc::new(Tunnel {
        out,
        clients: Mutex::new(HashMap::new()),
        pending: Mutex::new(HashMap::new()),
        replies: Mutex::new(HashMap::new()),
    });
    let peer: SocketAddr = "192.0.2.10:50000".parse().unwrap();
    let c = Credentials {
        authorization: vec!["DPoP a".into()],
        dpop: vec!["p".into()],
    };
    for (id, v) in [
        (1, Verdict::Accept(1_800_000_600)),
        (2, Verdict::Refuse(Some(AuthError::InvalidToken))),
    ] {
        let (tx, _rx) = mpsc::channel(1);
        let w = tokio::spawn({
            let (t, c) = (
                t.clone(),
                Credentials {
                    authorization: c.authorization.clone(),
                    dpop: c.dpop.clone(),
                },
            );
            async move { open(&t, id, peer, c, tx).await }
        });
        assert_eq!(wire.recv().await, Some(Frame::Open { conn: id, peer }));
        assert!(matches!(wire.recv().await, Some(Frame::Auth { conn, .. }) if conn == id));
        answer(&t, id, v);
        assert_eq!(w.await.unwrap(), v);
    }
    // The refused one was forgotten, and the front end told.
    assert_eq!(wire.recv().await, Some(Frame::Close { conn: 2 }));
    assert!(t.clients.lock().unwrap().contains_key(&1));
    // A Close from the front end (the pending sender dropped): refused.
    let (tx, _rx) = mpsc::channel(1);
    let w = tokio::spawn({
        let t = t.clone();
        async move { open(&t, 3, peer, Credentials::default(), tx).await }
    });
    wire.recv().await;
    wire.recv().await;
    t.pending.lock().unwrap().remove(&3);
    t.clients.lock().unwrap().remove(&3);
    assert_eq!(w.await.unwrap(), Verdict::Gone);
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
            pending: Mutex::new(HashMap::new()),
            replies: Mutex::new(HashMap::new()),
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

/// SRV-SR-43 through edges: two front ends with their own caches and one store. A proof that
/// came through one front end is refused at the other; a fresh proof passes there.
#[tokio::test]
async fn a_proof_through_one_front_end_is_refused_at_the_other() {
    let s: Setup = setup(false);
    let now = crate::server::now();
    let dir = std::env::temp_dir().join(format!("cc-edge-pool-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("store.db");
    let _ = std::fs::remove_file(&path);
    let other = s.other_node();
    for v in [&s.v, &other] {
        v.set_store(commscraft_core_store::Store::open_sqlite(&path).unwrap());
    }
    let peer: SocketAddr = "192.0.2.10:50000".parse().unwrap();
    let at = s.token_at(&s.device, now);
    let auth = vec![format!("DPoP {at}")];
    let proof = s.proof_at(&at, "pool-e1", EDGE_HTU, now);
    let mut a = Harness::start_with("198.51.100.66".parse().unwrap(), Some(s.v.clone()));
    let mut b = Harness::start_with("198.51.100.67".parse().unwrap(), Some(other));
    for h in [&mut a, &mut b] {
        h.hello().await;
        h.send(Frame::Site {
            url: EDGE_WSS.into(),
        })
        .await;
    }
    a.open_with(1, peer, auth.clone(), vec![proof.clone()])
        .await;
    assert!(matches!(a.core().await, ToCore::Opened(..)));
    assert!(matches!(a.core().await, ToCore::Bound(..)));
    assert!(matches!(a.recv().await, Frame::Accept { conn: 1, .. }));
    b.open_with(1, peer, auth.clone(), vec![proof]).await;
    assert_eq!(
        b.recv().await,
        Frame::Refuse {
            conn: 1,
            error: Some(AuthError::InvalidDpopProof)
        }
    );
    b.open_with(
        2,
        peer,
        auth,
        vec![s.proof_at(&at, "pool-e2", EDGE_HTU, now)],
    )
    .await;
    assert!(matches!(b.core().await, ToCore::Opened(..)));
    assert!(matches!(b.core().await, ToCore::Bound(..)));
    assert!(matches!(b.recv().await, Frame::Accept { conn: 2, .. }));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir(&dir);
}

/// TURN and HTTP on one port: a STUN message starts with two zero bits (RFC 8489 §5), an HTTP
/// request with its method; the bytes read to tell them apart come first again.
#[tokio::test(flavor = "current_thread")]
async fn the_edge_tells_turn_from_http_and_keeps_the_first_bytes() {
    assert!(is_stun(&[0x00, 0x03, 0x00, 0x00]));
    assert!(is_stun(&[0x01, 0x01]));
    for http in [
        &b"GET / HTTP/1.1"[..],
        b"POST",
        b"\x40channel",
        b"\x80rtp",
        b"",
    ] {
        assert!(!is_stun(http));
    }
    let (a, mut b) = tokio::io::duplex(64);
    let mut p = crate::relay::Prefixed {
        first: b"GET ".to_vec(),
        inner: a,
    };
    b.write_all(b"/ HTTP/1.1").await.unwrap();
    drop(b);
    let mut got = Vec::new();
    p.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"GET / HTTP/1.1");
}

/// SRV-SR-59: the edge's relay learns the revocations without a store: the ones still within a
/// token lifetime when the tunnel comes up (made while it was down), then each change.
#[tokio::test]
async fn revocations_reach_the_edge_whole_and_as_they_happen() {
    let now = crate::server::now();
    let recent = Arc::new(crate::directory::Recent::new(600));
    recent.note(
        &["sip:old@example.test".into()],
        &[],
        now.saturating_sub(700),
    );
    recent.note(&["sip:alice@example.test".into()], &[], now);
    let mut h = Harness::start_full("198.51.100.66".parse().unwrap(), None, Some(recent.clone()));
    h.hello().await;
    // The expired one is not sent again.
    assert_eq!(
        h.recv().await,
        Frame::Revoke {
            revoked: vec!["sip:alice@example.test".into()],
            restored: vec![]
        }
    );
    recent.note(
        &["sip:bob@example.test".into()],
        &["sip:alice@example.test".into()],
        now,
    );
    assert_eq!(
        h.recv().await,
        Frame::Revoke {
            revoked: vec!["sip:bob@example.test".into()],
            restored: vec!["sip:alice@example.test".into()]
        }
    );
    assert_eq!(
        recent.snapshot(now),
        (
            vec!["sip:bob@example.test".to_string()],
            vec!["sip:alice@example.test".to_string()]
        )
    );
    // The edge never sends one.
    h.send(Frame::Revoke {
        revoked: vec![],
        restored: vec![],
    })
    .await;
    assert!(h.link.await.unwrap().contains("only a front end sends"));
}

/// What a fake address book service saw: path, query, headers, the edge's origin, the client.
type Seen = (String, String, Vec<(String, String)>, String, SocketAddr);

/// SRV-SR-60 at the front end: a web request from the edge reaches the service with the
/// client's address and the edge's origin (the `htu` base); the answer's head passes only the
/// allowed headers, its body comes in chunks only as far as the edge's credit goes. Without a
/// service, without the edge's URL or for a blocked client: answered at once, nothing served.
#[tokio::test]
async fn web_requests_from_the_edge_flow_with_credit() {
    let blocked: IpAddr = "192.0.2.66".parse().unwrap();
    let size = 20 * WEB_CHUNK + 1;
    let (seen_tx, mut seen) = mpsc::channel::<Seen>(4);
    let handler: WebHandler = Arc::new(move |r, base, peer| {
        let seen = seen_tx.clone();
        Box::pin(async move {
            let _ = seen.send((r.path, r.query, r.headers, base, peer)).await;
            let mut a = commscraft_core_web::Response::new(
                200,
                "application/octet-stream",
                vec![7u8; size],
            );
            a.headers
                .push(("cache-control", "private, max-age=3600".into()));
            a.headers
                .push(("x-internal-host", "pool.example.test".into()));
            a
        })
    });
    let mut h = Harness::start_web(blocked, None, None, Some(handler));
    h.hello().await;
    let req = |peer: &str| WebRequest {
        peer: peer.parse().unwrap(),
        method: "GET".into(),
        path: "/abs/handler/F-0001.lsabs".into(),
        query: "v=1".into(),
        headers: vec![("authorization".into(), "DPoP t".into())],
        body: vec![],
    };
    let refused = |status| Frame::Reply {
        conn: 0,
        reply: WebReply {
            status,
            headers: vec![],
            length: 0,
        },
    };
    let with = |f: Frame, c: u64| match f {
        Frame::Reply { reply, .. } => Frame::Reply { conn: c, reply },
        f => f,
    };
    // Before the edge named its URL there is no origin to check proofs for.
    h.send(Frame::Request {
        conn: 1,
        request: req("198.51.100.7:4000"),
    })
    .await;
    assert_eq!(h.recv().await, with(refused(503), 1));
    h.send(Frame::Site {
        url: "wss://edge.example.test:8443/sip".into(),
    })
    .await;
    h.send(Frame::Request {
        conn: 2,
        request: req("192.0.2.66:4000"),
    })
    .await;
    assert_eq!(h.recv().await, with(refused(403), 2));
    h.send(Frame::Request {
        conn: 3,
        request: req("198.51.100.7:4000"),
    })
    .await;
    let (path, query, headers, base, peer) = seen.recv().await.unwrap();
    assert_eq!(
        (path.as_str(), query.as_str()),
        ("/abs/handler/F-0001.lsabs", "v=1")
    );
    assert_eq!(
        headers,
        [("authorization".to_string(), "DPoP t".to_string())]
    );
    assert_eq!(base, "https://edge.example.test:8443");
    assert_eq!(peer, "198.51.100.7:4000".parse::<SocketAddr>().unwrap());
    let Frame::Reply { conn: 3, reply } = h.recv().await else {
        panic!("no reply")
    };
    assert_eq!(reply.status, 200);
    assert_eq!(reply.length, size as u64);
    assert_eq!(
        reply.headers,
        [
            (
                "content-type".to_string(),
                "application/octet-stream".to_string()
            ),
            (
                "cache-control".to_string(),
                "private, max-age=3600".to_string()
            )
        ]
    );
    let mut got = 0usize;
    // The first window, then nothing more until the edge gives credit.
    for _ in 0..WEB_WINDOW {
        got += h.web_chunk(3).await;
    }
    let more = tokio::time::timeout(
        Duration::from_millis(300),
        read_frame(&mut h.edge, &mut h.dec),
    )
    .await;
    assert!(
        matches!(more, Err(_) | Ok(Ok(Some(Frame::Ping)))),
        "no data without credit: {more:?}"
    );
    h.send(Frame::Credit { conn: 3, chunks: 2 }).await;
    got += h.web_chunk(3).await;
    got += h.web_chunk(3).await;
    h.send(Frame::Credit { conn: 3, chunks: 8 }).await;
    while got < size {
        got += h.web_chunk(3).await;
    }
    assert_eq!(got, size);
    // Credit for an answer that just ended: nothing happens, the tunnel stays.
    h.send(Frame::Credit { conn: 3, chunks: 1 }).await;
    h.send(Frame::Ping).await;
    assert_eq!(h.recv().await, Frame::Pong);
    // A front end without the services answers 404.
    let mut h = Harness::start(blocked);
    h.hello().await;
    h.send(Frame::Site {
        url: EDGE_WSS.into(),
    })
    .await;
    h.send(Frame::Request {
        conn: 9,
        request: req("198.51.100.7:4000"),
    })
    .await;
    assert_eq!(h.recv().await, with(refused(404), 9));
    // Only an edge sends Request and Credit: a front end that sends Reply ends the tunnel.
    h.send(Frame::Reply {
        conn: 9,
        reply: WebReply {
            status: 200,
            headers: vec![],
            length: 0,
        },
    })
    .await;
    let why = tokio::time::timeout(Duration::from_secs(5), &mut h.link)
        .await
        .unwrap()
        .unwrap();
    assert!(why.contains("only a front end"), "{why}");
}

/// SRV-SR-60 at the edge: only with a DPoP token and an identity provider; only the allowed
/// headers go in and come out; the answer is taken with credit, and an answer that ends early
/// is told to the front end.
#[tokio::test]
async fn the_edge_carries_web_requests_and_gives_credit() {
    use http_body_util::BodyExt;
    let (out, mut wire) = mpsc::channel(64);
    let t = Arc::new(Tunnel {
        out,
        clients: Mutex::new(HashMap::new()),
        pending: Mutex::new(HashMap::new()),
        replies: Mutex::new(HashMap::new()),
    });
    let tunnels = Tunnels::default();
    tunnels.add(t.clone());
    let site = Site {
        path: "/sip".into(),
        websocket_url: EDGE_WSS.into(),
        meet: commscraft_core_web::meet::Config {
            base: "https://edge.example.test".into(),
            domains: vec!["example.test".into()],
        },
        idp: RwLock::new(None),
        core_keys: RwLock::new(Vec::new()),
        dtls_srtp: false,
        srtp_gcm: false,
        turn_rfc8656: false,
        sfu: false,
    };
    let ids = AtomicU64::new(1);
    let peer: SocketAddr = "198.51.100.7:4000".parse().unwrap();
    let get = |headers: &[(&str, &str)]| commscraft_core_web::Request {
        method: "GET".into(),
        path: "/abs/handler/F-0001.lsabs".into(),
        query: String::new(),
        headers: headers
            .iter()
            .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
            .collect(),
        body: vec![],
    };
    let token = [
        ("authorization", "DPoP t"),
        ("dpop", "p"),
        ("cookie", "s=1"),
    ];
    // No identity provider named: nothing to sign in with from outside.
    assert_eq!(
        web(get(&token), peer, &site, &tunnels, &ids)
            .await
            .response
            .status(),
        404
    );
    *site.idp.write().unwrap() = Some(commscraft_core_web::wellknown::Oidc {
        issuer: "https://idp.example.test".into(),
        client_id: "c".into(),
        scope: "openid".into(),
    });
    // Without DPoP (Kerberos does not reach inside from here): the DPoP challenge.
    let r = web(
        get(&[("authorization", "Negotiate YII")]),
        peer,
        &site,
        &tunnels,
        &ids,
    )
    .await;
    assert!(!r.carried);
    let r = r.response;
    assert_eq!(r.status(), 401);
    assert!(r.headers()["www-authenticate"]
        .to_str()
        .unwrap()
        .starts_with("DPoP"));
    // Only the services' methods: anything else is not carried (nor could it be).
    let mut put = get(&token);
    put.method = "get".into();
    let a = web(put, peer, &site, &tunnels, &ids).await;
    assert!(!a.carried);
    assert_eq!(a.response.status(), 405);
    // A target longer than the tunnel carries.
    let mut long = get(&token);
    long.path = format!("/abs/handler/{}", "a".repeat(MAX_TEXT));
    assert_eq!(
        web(long, peer, &site, &tunnels, &ids)
            .await
            .response
            .status(),
        414
    );
    assert!(wire.try_recv().is_err(), "nothing went inside");
    // A good one: in with the allowed headers only, out with the answer's.
    let size = 3 * WEB_CHUNK;
    let fe = tokio::spawn(async move {
        let Some(Frame::Request { conn, request }) = wire.recv().await else {
            panic!("no request")
        };
        assert_eq!(request.peer, peer);
        assert_eq!(
            request.headers,
            [
                ("authorization".to_string(), "DPoP t".to_string()),
                ("dpop".to_string(), "p".to_string())
            ]
        );
        (conn, wire)
    });
    let edge = {
        let (site, tunnels, ids) = (&site, &tunnels, &ids);
        async move { web(get(&token), peer, site, tunnels, ids).await.response }
    };
    let answer = async {
        let (conn, wire) = fe.await.unwrap();
        // Wait until the edge waits for the reply.
        while !t.replies.lock().unwrap().contains_key(&conn) {
            tokio::task::yield_now().await;
        }
        let w = t.replies.lock().unwrap().remove(&conn).unwrap();
        w.send(WebReply {
            status: 200,
            headers: vec![
                ("content-type".into(), "application/octet-stream".into()),
                ("set-cookie".into(), "inside=1".into()),
            ],
            length: size as u64,
        })
        .unwrap();
        (conn, wire)
    };
    let (r, (conn, mut wire)) = tokio::join!(edge, answer);
    assert_eq!(r.status(), 200);
    assert!(r.headers().get("set-cookie").is_none());
    assert_eq!(r.headers()["content-length"], size.to_string().as_str());
    let data = t.clients.lock().unwrap().get(&conn).cloned().unwrap();
    for _ in 0..3 {
        data.send(vec![1u8; WEB_CHUNK]).await.unwrap();
    }
    let body = r.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.len(), size);
    // Credit for each chunk but the last; the whole answer leaves nothing behind.
    for _ in 0..2 {
        assert_eq!(wire.recv().await, Some(Frame::Credit { conn, chunks: 1 }));
    }
    assert!(t.clients.lock().unwrap().is_empty());
    assert!(wire.try_recv().is_err(), "no Close after a whole answer");
    // An answer whose client goes away early: the front end is told.
    let fe = tokio::spawn(async move {
        let Some(Frame::Request { conn, .. }) = wire.recv().await else {
            panic!("no request")
        };
        (conn, wire)
    });
    let edge = {
        let (site, tunnels, ids) = (&site, &tunnels, &ids);
        async move { web(get(&token), peer, site, tunnels, ids).await.response }
    };
    let answer = async {
        let (conn, wire) = fe.await.unwrap();
        while !t.replies.lock().unwrap().contains_key(&conn) {
            tokio::task::yield_now().await;
        }
        let w = t.replies.lock().unwrap().remove(&conn).unwrap();
        w.send(WebReply {
            status: 200,
            headers: vec![],
            length: 10,
        })
        .unwrap();
        (conn, wire)
    };
    let (r, (conn, mut wire)) = tokio::join!(edge, answer);
    drop(r);
    assert_eq!(wire.recv().await, Some(Frame::Close { conn }));
    assert!(t.clients.lock().unwrap().is_empty());
}

/// SRV-SR-60, review: the origin the proofs are checked for is `[edge_link] web_url` where set;
/// a Close aborts the request's work; credit beyond the window ends the tunnel.
#[tokio::test]
async fn web_requests_are_aborted_bounded_and_checked_for_the_announced_origin() {
    let blocked: IpAddr = "192.0.2.66".parse().unwrap();
    let (base_tx, mut bases) = mpsc::channel::<String>(4);
    let (dropped_tx, mut dropped) = mpsc::channel::<()>(4);
    struct Guard(mpsc::Sender<()>);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = self.0.try_send(());
        }
    }
    let handler: WebHandler = Arc::new(move |_r, base, _peer| {
        let (bases, dropped) = (base_tx.clone(), dropped_tx.clone());
        Box::pin(async move {
            let _g = Guard(dropped);
            let _ = bases.send(base).await;
            std::future::pending::<()>().await;
            commscraft_core_web::Response::new(200, "text/plain", Vec::new())
        })
    });
    let mut h = Harness::start_origin(
        blocked,
        None,
        None,
        Some(handler),
        Some("https://books.example.test".into()),
    );
    h.hello().await;
    h.send(Frame::Site {
        url: EDGE_WSS.into(),
    })
    .await;
    let req = WebRequest {
        peer: "198.51.100.7:4000".parse().unwrap(),
        method: "GET".into(),
        path: "/abs/handler/F-0001.lsabs".into(),
        query: String::new(),
        headers: vec![],
        body: vec![],
    };
    h.send(Frame::Request {
        conn: 4,
        request: req.clone(),
    })
    .await;
    assert_eq!(bases.recv().await.unwrap(), "https://books.example.test");
    // The client went: the work stops.
    h.send(Frame::Close { conn: 4 }).await;
    tokio::time::timeout(Duration::from_secs(5), dropped.recv())
        .await
        .unwrap();
    // Credit beyond the window, also in one frame.
    h.send(Frame::Request {
        conn: 5,
        request: req,
    })
    .await;
    bases.recv().await.unwrap();
    h.send(Frame::Credit {
        conn: 5,
        chunks: WEB_WINDOW + 1,
    })
    .await;
    let why = tokio::time::timeout(Duration::from_secs(5), &mut h.link)
        .await
        .unwrap()
        .unwrap();
    assert!(why.contains("credit beyond the window"), "{why}");
}

/// An IPv6 client counts by its /64 (it may pick any address in it), an IPv4 one by its address.
#[test]
fn sources_count_ipv6_by_the_prefix() {
    let s = Arc::new(Sources::default());
    let a = |t: &str| t.parse::<IpAddr>().unwrap();
    let one = s.take(a("2001:db8:1:2::10"), 2).unwrap();
    let _two = s.take(a("2001:db8:1:2:ffff::1"), 2).unwrap();
    assert!(s.take(a("2001:db8:1:2::99"), 2).is_none());
    // Another /64, and IPv4, are other sources.
    assert!(s.take(a("2001:db8:1:3::10"), 2).is_some());
    assert!(s.take(a("192.0.2.1"), 2).is_some());
    let _v4 = s.take(a("192.0.2.2"), 1).unwrap();
    assert!(s.take(a("192.0.2.2"), 1).is_none());
    drop(one);
    assert!(s.take(a("2001:db8:1:2::99"), 2).is_some());
    // A mapped IPv4 address counts as that IPv4 address.
    assert!(s.take(a("::ffff:192.0.2.2"), 1).is_none());
}
