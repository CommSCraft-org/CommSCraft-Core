//! SRV-SR-64: the collector gets every line over mutual TLS, a lost connection loses nothing the
//! queue holds, a full queue never blocks.

use super::*;
use commscraft_core_audit::syslog::Facility;
use std::path::PathBuf;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn data(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src/testdata")
        .join(name)
}

fn header() -> Header {
    Header::new(
        Facility::from_name("audit").unwrap(),
        "fe02.example.test",
        "commscraft-core",
        7,
    )
    .unwrap()
}

/// Splits received bytes into the messages of their octet-counting frames (RFC 5425 §4.3).
fn messages(mut b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let sp = b.iter().position(|c| *c == b' ').unwrap();
        let len: usize = std::str::from_utf8(&b[..sp]).unwrap().parse().unwrap();
        out.push(String::from_utf8(b[sp + 1..sp + 1 + len].to_vec()).unwrap());
        b = &b[sp + 1 + len..];
    }
    out
}

/// A collector with the certificate `cert`, requiring a client certificate of the cluster CA;
/// returns its port and what it received per connection.
async fn collector(cert: &str, key: &str) -> (u16, mpsc::UnboundedReceiver<(bool, Vec<u8>)>) {
    let tls =
        crate::tls::https_config(&data(cert), &data(key), Some(&data("cluster-ca.pem"))).unwrap();
    let acceptor = TlsAcceptor::from(tls);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            let (acceptor, tx) = (acceptor.clone(), tx.clone());
            tokio::spawn(async move {
                let Ok(mut s) = acceptor.accept(tcp).await else {
                    return;
                };
                let client_cert = s.get_ref().1.peer_certificates().is_some();
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                // Until the sender's batch is in: at most 2 s of silence.
                while let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await
                {
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                let _ = tx.send((client_cert, got));
            });
        }
    });
    (port, rx)
}

fn client() -> TlsConnector {
    TlsConnector::from(
        crate::tls::mutual_client_config(
            &data("cluster-ca.pem"),
            &data("cluster-fe02.pem"),
            &data("cluster-fe02-key.pem"),
            "syslog",
        )
        .unwrap(),
    )
}

async fn dial(
    port: u16,
    name: &'static str,
    tls: TlsConnector,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    tls.connect(rustls::pki_types::ServerName::try_from(name).unwrap(), tcp)
        .await
        .map_err(|e| e.to_string())
}

#[tokio::test]
async fn lines_reach_the_collector_over_mutual_tls() {
    let (port, mut got) = collector("cluster-fe02.pem", "cluster-fe02-key.pem").await;
    let (tx, rx) = mpsc::channel(100);
    let q = tx;
    let lines: Vec<String> = (0..50)
        .map(|i| format!(r#"{{"ts":1,"type":"audit","event":"sign-in","seq":{i},"chain":"ab"}}"#))
        .collect();
    for l in &lines {
        send(&q, ("audit".into(), 1_798_477_200_123, l.clone()));
    }
    let tls = client();
    let sent = SENT.load(Ordering::Relaxed);
    let task = tokio::spawn(async move {
        run(
            "fe02",
            port,
            || dial(port, "fe02", tls.clone()),
            header(),
            rx,
        )
        .await;
    });
    let (client_cert, bytes) = got.recv().await.unwrap();
    assert!(client_cert, "the collector authenticated the sender");
    let msgs = messages(&bytes);
    assert_eq!(msgs.len(), 50);
    for (m, l) in msgs.iter().zip(&lines) {
        assert_eq!(
            m,
            &format!(
                "<109>1 2026-12-28T17:00:00.123Z fe02.example.test commscraft-core 7 audit - {l}"
            )
        );
    }
    assert!(SENT.load(Ordering::Relaxed) >= sent + 50);
    drop(q);
    task.abort();
}

#[test]
fn every_connection_is_a_full_handshake() {
    // No session resumption: the collector checks the client certificate every time.
    let c = crate::tls::mutual_client_config(
        &data("cluster-ca.pem"),
        &data("cluster-fe02.pem"),
        &data("cluster-fe02-key.pem"),
        "syslog",
    )
    .unwrap();
    assert!(
        format!("{:?}", c.resumption).contains("Disabled"),
        "{:?}",
        c.resumption
    );
}

#[tokio::test]
async fn a_collector_of_another_ca_gets_nothing() {
    // The collector shows a certificate the configured CA did not issue: no handshake, nothing
    // written, the line stays queued.
    let (port, mut got) = collector("renew-fe02.pem", "renew-fe02-key.pem").await;
    let tls = client();
    let r = dial(port, "fe02", tls.clone()).await;
    assert!(r.is_err(), "{:?}", r.map(|_| ()));
    let (tx, rx) = mpsc::channel(10);
    send(&tx, ("audit".into(), 0, "{}".into()));
    let task = tokio::spawn(async move {
        run(
            "fe02",
            port,
            || dial(port, "fe02", tls.clone()),
            header(),
            rx,
        )
        .await;
    });
    let r = tokio::time::timeout(Duration::from_secs(3), got.recv()).await;
    assert!(
        r.is_err() || r.unwrap().is_none_or(|(_, b)| b.is_empty()),
        "nothing reached the collector"
    );
    task.abort();
}

/// The bodies of the next `n` messages on `c`.
async fn read_bodies(c: &mut tokio::io::DuplexStream, n: usize) -> Vec<String> {
    let mut got = Vec::new();
    let mut buf = vec![0u8; 4096];
    while messages_complete(&got) < n {
        let k = c.read(&mut buf).await.unwrap();
        assert!(k > 0, "closed");
        got.extend_from_slice(&buf[..k]);
    }
    messages(&got)
        .iter()
        .map(|m| m.rsplit(' ').next().unwrap().to_string())
        .collect()
}

#[tokio::test(start_paused = true)]
async fn a_lost_connection_sends_again_what_was_not_confirmed() {
    let (q, rx) = mpsc::channel(4);
    let (conns_tx, mut conns) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        run(
            "collector.example.test",
            6514,
            || {
                let (a, b) = tokio::io::duplex(1 << 16);
                let _ = conns_tx.send(b);
                async move { Ok::<_, String>(a) }
            },
            header(),
            rx,
        )
        .await;
    });
    // The first connection fails right after the write (as when the collector refuses the
    // client certificate after the TLS 1.3 handshake): "one" goes again.
    send(&q, ("info".into(), 0, "one".into()));
    let mut first = conns.recv().await.unwrap();
    assert_eq!(read_bodies(&mut first, 1).await, ["one"]);
    drop(first);
    send(&q, ("info".into(), 0, "two".into()));
    send(&q, ("warn".into(), 0, "three".into()));
    let mut second = conns.recv().await.unwrap();
    assert_eq!(read_bodies(&mut second, 3).await, ["one", "two", "three"]);
    // Held for the confirmation time: sent, not again on the next connection.
    let sent = SENT.load(Ordering::Relaxed);
    tokio::time::sleep(CONFIRM * 2).await;
    assert!(SENT.load(Ordering::Relaxed) >= sent + 3);
    assert!(CONNECTED.load(Ordering::Relaxed));
    drop(second);
    send(&q, ("info".into(), 0, "four".into()));
    let mut third = conns.recv().await.unwrap();
    assert_eq!(read_bodies(&mut third, 1).await, ["four"]);
    // A collector that takes nothing: the queue fills, then every line is dropped at once.
    let dropped = DROPPED.load(Ordering::Relaxed);
    for _ in 0..20 {
        send(&q, ("info".into(), 0, "x".repeat(1 << 15)));
    }
    assert!(DROPPED.load(Ordering::Relaxed) > dropped);
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn the_end_of_the_run_sends_the_queue_and_closes() {
    let (q, rx) = mpsc::channel(10);
    let (conns_tx, mut conns) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        run(
            "collector.example.test",
            6514,
            || {
                let (a, b) = tokio::io::duplex(1 << 16);
                let _ = conns_tx.send(b);
                async move { Ok::<_, String>(a) }
            },
            header(),
            rx,
        )
        .await;
    });
    send(&q, ("info".into(), 0, "shutting down".into()));
    send(&q, ("fatal".into(), 0, "the-end".into()));
    drop(q);
    let mut c = conns.recv().await.unwrap();
    assert_eq!(read_bodies(&mut c, 2).await, ["down", "the-end"]);
    // The sender closes (EOF here) and the task ends.
    let mut rest = Vec::new();
    c.read_to_end(&mut rest).await.unwrap();
    drop(c);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
}

/// How many whole frames `b` holds.
fn messages_complete(b: &[u8]) -> usize {
    let mut n = 0;
    let mut b = b;
    while let Some(sp) = b.iter().position(|c| *c == b' ') {
        let Ok(len) = std::str::from_utf8(&b[..sp])
            .unwrap_or("x")
            .parse::<usize>()
        else {
            break;
        };
        if b.len() < sp + 1 + len {
            break;
        }
        n += 1;
        b = &b[sp + 1 + len..];
    }
    n
}
