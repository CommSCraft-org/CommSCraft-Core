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
    let q = Queue {
        tx,
        header: header(),
    };
    let lines: Vec<String> = (0..50)
        .map(|i| format!(r#"{{"ts":1,"type":"audit","event":"sign-in","seq":{i},"chain":"ab"}}"#))
        .collect();
    for l in &lines {
        q.push("audit", 1_798_477_200_123, l);
    }
    let tls = client();
    let sent = SENT.load(Ordering::Relaxed);
    let task = tokio::spawn(async move {
        run("fe02", port, || dial(port, "fe02", tls.clone()), rx).await;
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

#[tokio::test]
async fn a_collector_of_another_ca_gets_nothing() {
    // The collector shows a certificate the configured CA did not issue: no handshake, nothing
    // written, the line stays queued.
    let (port, mut got) = collector("renew-fe02.pem", "renew-fe02-key.pem").await;
    let tls = client();
    let r = dial(port, "fe02", tls.clone()).await;
    assert!(r.is_err(), "{:?}", r.map(|_| ()));
    let (tx, rx) = mpsc::channel(10);
    Queue {
        tx,
        header: header(),
    }
    .push("audit", 0, "{}");
    let task = tokio::spawn(async move {
        run("fe02", port, || dial(port, "fe02", tls.clone()), rx).await;
    });
    let r = tokio::time::timeout(Duration::from_secs(3), got.recv()).await;
    assert!(
        r.is_err() || r.unwrap().is_none_or(|(_, b)| b.is_empty()),
        "nothing reached the collector"
    );
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn a_lost_connection_loses_nothing_and_a_full_queue_never_waits() {
    // First connection: the collector reads one batch and closes; the next lines go over the
    // second connection, nothing lost.
    let (tx, rx) = mpsc::channel(4);
    let q = Queue {
        tx,
        header: header(),
    };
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
            rx,
        )
        .await;
    });
    q.push("info", 0, "one");
    let mut first = conns.recv().await.unwrap();
    let mut buf = vec![0u8; 4096];
    let n = first.read(&mut buf).await.unwrap();
    assert_eq!(messages(&buf[..n]).len(), 1);
    drop(first);
    // Queued while the sender notices the close and waits to reconnect.
    q.push("info", 0, "two");
    q.push("warn", 0, "three");
    let mut second = conns.recv().await.unwrap();
    let mut got = Vec::new();
    while messages_complete(&got) < 2 {
        let n = second.read(&mut buf).await.unwrap();
        got.extend_from_slice(&buf[..n]);
    }
    let all = messages(&got);
    let bodies: Vec<&str> = all.iter().map(|m| m.rsplit(' ').next().unwrap()).collect();
    // The warning about the lost connection is a line too; "two" and "three" in order.
    let i = bodies.iter().position(|b| *b == "two").unwrap();
    assert_eq!(bodies.get(i + 1), Some(&"three"), "{bodies:?}");
    // A collector that takes nothing: the queue fills, then every push is dropped at once.
    let dropped = DROPPED.load(Ordering::Relaxed);
    for _ in 0..20 {
        q.push("info", 0, &"x".repeat(1 << 15));
    }
    assert!(DROPPED.load(Ordering::Relaxed) > dropped);
    task.abort();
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
