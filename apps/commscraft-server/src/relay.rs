//! The TURN relay of this node (SRV-SR-25): the UDP listener and the relay ports around the
//! sans-I/O state machine `commscraft_srv_relay::turn`. One task owns the state; socket readers
//! feed it through a bounded queue (full: packets are dropped, media tolerates loss).

use crate::audit;
use commscraft_srv_relay::turn::{Client, Event, Out, Ports, Random, Turn};
use commscraft_srv_web::admin::Status;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Largest datagram read (MS-TURN messages are at most 1500 bytes; media fits).
const MAX_DATAGRAM: usize = 2048;
const QUEUE: usize = 8192;

enum In {
    Client(SocketAddr, Vec<u8>),
    Peer(SocketAddr, SocketAddr, Vec<u8>),
}

struct OsRandom;

impl Random for OsRandom {
    fn fill(&mut self, out: &mut [u8]) {
        // getrandom fails only without an entropy source; the process checked one at start.
        if getrandom::fill(out).is_err() {
            out.fill(0);
        }
    }
}

/// Where the relay listens: sockets on `bind`, addresses announced on `announce` (the same
/// ports; NAT or a Kubernetes NodePort in between keeps the port).
pub struct At {
    pub bind: IpAddr,
    pub announce: IpAddr,
    /// The IPv6 relay address (bound as is).
    pub announce6: Option<IpAddr>,
    pub udp_port: u16,
    pub ports: (u16, u16),
}

struct UdpPorts {
    bind: IpAddr,
    ip: IpAddr,
    ip6: Option<IpAddr>,
    range: (u16, u16),
    sockets: HashMap<SocketAddr, (Arc<UdpSocket>, JoinHandle<()>)>,
    tx: mpsc::Sender<In>,
}

impl Ports for UdpPorts {
    fn open(&mut self, v6: bool) -> Option<SocketAddr> {
        // IPv6 binds its own address (no NAT); IPv4 the configured bind address.
        let (ip, bind) = if v6 {
            let a = self.ip6?;
            (a, a)
        } else {
            (self.ip, self.bind)
        };
        // A random port of the range (not predictable), a few tries.
        let span = u32::from(self.range.1.checked_sub(self.range.0)?) + 1;
        for _ in 0..64 {
            let mut r = [0u8; 4];
            getrandom::fill(&mut r).ok()?;
            let offset = u16::try_from(u32::from_be_bytes(r) % span).ok()?;
            let addr = SocketAddr::new(ip, self.range.0.checked_add(offset)?);
            if self.sockets.contains_key(&addr) {
                continue;
            }
            let Ok(s) = std::net::UdpSocket::bind(SocketAddr::new(bind, addr.port())) else {
                continue;
            };
            if s.set_nonblocking(true).is_err() {
                continue;
            }
            let Ok(s) = UdpSocket::from_std(s) else {
                continue;
            };
            let s = Arc::new(s);
            let (reader, tx) = (s.clone(), self.tx.clone());
            let h = tokio::spawn(async move {
                let mut buf = vec![0u8; MAX_DATAGRAM];
                while let Ok((n, peer)) = reader.recv_from(&mut buf).await {
                    let data = buf.get(..n).unwrap_or_default().to_vec();
                    if tx.try_send(In::Peer(addr, peer, data)).is_err() && tx.is_closed() {
                        break;
                    }
                }
            });
            self.sockets.insert(addr, (s, h));
            return Some(addr);
        }
        None
    }

    fn close(&mut self, relay: SocketAddr) {
        if let Some((_, h)) = self.sockets.remove(&relay) {
            h.abort();
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// SRV-SR-25: allocations, frees and refusals; the user only as the token's identity hash.
fn log(e: &Event) {
    match e {
        Event::Allocated {
            identity,
            client,
            relay,
            relay6,
            lifetime,
        } => audit::line(
            "audit",
            &[
                ("event", "relay-allocated".into()),
                ("identity", hex(identity)),
                ("peer", client.to_string()),
                ("relay", relay.to_string()),
                (
                    "relay6",
                    relay6.map_or_else(|| "-".to_string(), |r| r.to_string()),
                ),
                ("lifetime", lifetime.to_string()),
            ],
        ),
        Event::Freed {
            identity,
            relay,
            why,
            up,
            down,
        } => audit::line(
            "audit",
            &[
                ("event", "relay-freed".into()),
                ("identity", hex(identity)),
                ("relay", relay.to_string()),
                ("why", (*why).to_string()),
                ("bytes_up", up.to_string()),
                ("bytes_down", down.to_string()),
            ],
        ),
        Event::Refused { client, code } => audit::line(
            "audit",
            &[
                ("event", "relay-auth-refused".into()),
                ("peer", client.to_string()),
                ("code", code.to_string()),
            ],
        ),
        Event::PeerDenied { identity, peer } => audit::line(
            "audit",
            &[
                ("event", "relay-peer-denied".into()),
                ("identity", hex(identity)),
                ("target", peer.to_string()),
            ],
        ),
    }
}

/// Serves the relay at `listen` with relay ports of `range` on `listen`'s address.
pub async fn run(mut turn: Turn, at: At, status: Arc<Mutex<Status>>) -> Result<(), String> {
    let local = SocketAddr::new(at.bind, at.udp_port);
    let listen = SocketAddr::new(at.announce, at.udp_port);
    let sock = Arc::new(
        UdpSocket::bind(local)
            .await
            .map_err(|e| format!("relay: UDP {local}: {e}"))?,
    );
    let (tx, mut rx) = mpsc::channel(QUEUE);
    let (reader, rtx) = (sock.clone(), tx.clone());
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        while let Ok((n, from)) = reader.recv_from(&mut buf).await {
            let data = buf.get(..n).unwrap_or_default().to_vec();
            if rtx.try_send(In::Client(from, data)).is_err() && rtx.is_closed() {
                break;
            }
        }
    });
    let mut ports = UdpPorts {
        bind: at.bind,
        ip: at.announce,
        ip6: at.announce6,
        range: at.ports,
        sockets: HashMap::new(),
        tx,
    };
    let mut rng = OsRandom;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        let outs = tokio::select! {
            i = rx.recv() => match i {
                Some(In::Client(from, data)) => turn.on_client(
                    Client::Udp { remote: from, local: listen },
                    &data,
                    now_ms(),
                    &mut ports,
                    &mut rng,
                ),
                Some(In::Peer(relay, peer, data)) => turn.on_peer(relay, peer, &data, now_ms()),
                None => return Err("relay: queue closed".into()),
            },
            _ = tick.tick() => {
                let outs = turn.tick(now_ms(), &mut ports);
                if let Ok(mut s) = status.lock() {
                    let st = turn.stats();
                    s.relay_allocations = turn.allocations() as u64;
                    s.relay_refused = st.refused;
                    s.relay_peers_denied = st.peers_denied;
                    s.relay_dropped = st.dropped.saturating_add(st.over_bandwidth);
                }
                outs
            }
        };
        for o in outs {
            match o {
                // UDP sends do not wait: a full socket buffer drops the packet.
                Out::ToClient(Client::Udp { remote, .. }, b) => {
                    let _ = sock.try_send_to(&b, remote);
                }
                Out::ToPeer { relay, peer, data } => {
                    if let Some((s, _)) = ports.sockets.get(&relay) {
                        let _ = s.try_send_to(&data, peer);
                    }
                }
                Out::Audit(e) => log(&e),
            }
        }
    }
}

/// One test client of the self-check: the CommSCraft client's TURN state machine on a socket.
struct Probe {
    sock: UdpSocket,
    turn: commscraft_turn::Client,
    server: SocketAddr,
    relay: Option<SocketAddr>,
    got: Vec<commscraft_turn::Event>,
}

impl Probe {
    async fn new(
        keys: &commscraft_srv_relay::token::Keys,
        server: SocketAddr,
        who: &str,
    ) -> Result<Self, String> {
        let expires = now_ms() / 1000 + 600;
        let t = keys.issue(who, expires).ok_or("relay check: no token")?;
        let creds = commscraft_turn::Credentials {
            username: t.username.into_bytes(),
            password: zeroize::Zeroizing::new(t.password.as_bytes().to_vec()),
        };
        let turn = commscraft_turn::Client::new(
            creds,
            commscraft_turn::Transport::Udp,
            commscraft_turn::Stream::Audio,
            Box::new(|b: &mut [u8]| {
                if getrandom::fill(b).is_err() {
                    b.fill(0);
                }
            }),
        );
        // Any local address: the announced one may not be on this host (NodePort, NAT).
        let sock = UdpSocket::bind(SocketAddr::new(
            IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            0,
        ))
        .await
        .map_err(|e| format!("relay check: bind: {e}"))?;
        Ok(Self {
            sock,
            turn,
            server,
            relay: None,
            got: Vec::new(),
        })
    }

    async fn send(&self, wire: Option<Vec<u8>>) -> Result<(), String> {
        let w = wire.ok_or("relay check: the client made no message")?;
        self.sock
            .send_to(&w, self.server)
            .await
            .map(|_| ())
            .map_err(|e| format!("relay check: send: {e}"))
    }

    /// Reads for up to `ms`, feeding the client; stops early when `done` holds for an event.
    async fn pump(
        &mut self,
        ms: u64,
        done: impl Fn(&commscraft_turn::Event) -> bool,
    ) -> Result<bool, String> {
        let start = std::time::Instant::now();
        let mut buf = vec![0u8; MAX_DATAGRAM];
        loop {
            let left = Duration::from_millis(ms).saturating_sub(start.elapsed());
            if left.is_zero() {
                return Ok(false);
            }
            let tick = left.min(Duration::from_millis(100));
            let got = tokio::time::timeout(tick, self.sock.recv_from(&mut buf)).await;
            let t = start.elapsed().as_millis() as u64 + 1_000_000;
            let (wires, events) = match got {
                Ok(Ok((n, from))) if from == self.server => {
                    self.turn.on_packet(buf.get(..n).unwrap_or_default(), t)
                }
                Ok(Ok(_)) => continue,
                Ok(Err(e)) => return Err(format!("relay check: receive: {e}")),
                Err(_) => self.turn.on_tick(t),
            };
            for w in wires {
                self.send(Some(w)).await?;
            }
            let mut hit = false;
            for e in events {
                if let commscraft_turn::Event::Allocated { relayed, .. } = &e {
                    self.relay = Some(*relayed);
                }
                if let commscraft_turn::Event::Failed(code) = &e {
                    return Err(format!("relay check: allocation failed ({code})"));
                }
                hit |= done(&e);
                self.got.push(e);
            }
            if hit {
                return Ok(true);
            }
        }
    }
}

/// `--check-relay`: two allocations on this node's relay with tokens of its own secret, data
/// both ways as Send/Data Indication and as raw data after Set Active Destination, then
/// teardown (IEC 62443-3-3 SR 3.3: verification of the security functions; SRV-SR-25).
pub async fn check(r: &crate::config::Relay) -> Result<String, String> {
    use commscraft_turn::Event as E;
    r.check()?;
    let keys = r.keys()?;
    let server = SocketAddr::new(r.ip(), r.udp_port);
    let mut a = Probe::new(&keys, server, "sip:relay-check-a@invalid").await?;
    let mut b = Probe::new(&keys, server, "sip:relay-check-b@invalid").await?;
    for p in [&mut a, &mut b] {
        let w = p.turn.start(1_000_000);
        p.send(w).await?;
        if !p.pump(5000, |e| matches!(e, E::Allocated { .. })).await? {
            return Err(format!("relay check: no allocation from {server}"));
        }
    }
    let (ra, rb) = (
        a.relay.ok_or("relay check: no relay a")?,
        b.relay.ok_or("relay check: no relay b")?,
    );
    // Permissions: each sends to the other's relay first; then data must arrive as Data
    // Indication.
    let w = b.turn.send(ra, b"open");
    b.send(w).await?;
    let w = a.turn.send(rb, b"hello b");
    a.send(w).await?;
    let to_b = b
        .pump(
            2000,
            |e| matches!(e, E::Data { from: Some(f), data } if *f == ra && data == b"hello b"),
        )
        .await?;
    let w = b.turn.send(ra, b"hello a");
    b.send(w).await?;
    let to_a = a
        .pump(
            2000,
            |e| matches!(e, E::Data { from: Some(f), data } if *f == rb && data == b"hello a"),
        )
        .await?;
    if !(to_b && to_a) {
        return Err(format!(
            "relay check: Data Indication a→b {to_b}, b→a {to_a}"
        ));
    }
    // Active destinations, then raw packets a → b → a.
    let w = a.turn.set_active(rb, 1_000_000);
    a.send(w).await?;
    let w = b.turn.set_active(ra, 1_000_000);
    b.send(w).await?;
    let ok_a = a
        .pump(3000, |e| matches!(e, E::ActiveDestination(_)))
        .await?;
    let ok_b = b
        .pump(3000, |e| matches!(e, E::ActiveDestination(_)))
        .await?;
    if !(ok_a && ok_b) {
        return Err("relay check: Set Active Destination failed".into());
    }
    let (mut echoed, mut rtt) = (0u32, Duration::ZERO);
    const N: u32 = 50;
    for i in 0..N {
        let payload = format!("raw {i}").into_bytes();
        let sent = std::time::Instant::now();
        a.send(a.turn.send_raw(&payload)).await?;
        let p2 = payload.clone();
        if b.pump(500, |e| matches!(e, E::Data { data, .. } if *data == p2))
            .await?
        {
            b.send(b.turn.send_raw(&payload)).await?;
            let p3 = payload.clone();
            if a.pump(500, |e| matches!(e, E::Data { data, .. } if *data == p3))
                .await?
            {
                echoed += 1;
                rtt += sent.elapsed();
            }
        }
    }
    for p in [&mut a, &mut b] {
        let w = p.turn.close(2_000_000);
        p.send(w).await?;
        let _ = p.pump(1000, |_| false).await;
    }
    if echoed < N * 9 / 10 {
        return Err(format!(
            "relay check: only {echoed}/{N} raw packets came back"
        ));
    }
    let avg = rtt.as_micros() / u128::from(echoed.max(1));
    Ok(format!(
        "relay ok: allocations {ra} and {rb} at {server}, Data Indication both ways, active destinations, {echoed}/{N} raw packets echoed, round trip {}.{:03} ms",
        avg / 1000,
        avg % 1000
    ))
}
