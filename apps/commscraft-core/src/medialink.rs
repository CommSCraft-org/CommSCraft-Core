//! Media nodes (plan §19, SRV-SR-56): the A/V MCU on nodes of its own, reached by the front
//! ends over the cluster link (mutual TLS with the cluster CA, protocol version 5).
//!
//! - A front end dials every media node of `[[cluster.media]]`; the TLS server name is the
//!   media node's id. [`RemoteAv`] stands for the MCU in the front end's core: a conference's
//!   legs all go to one media node (mixing and forwarding are per conference); its first leg
//!   picks the connected node with the fewest legs. Answers come later
//!   ([`commscraft_core_conf::Answer::Later`]).
//! - A media node accepts only the front ends of `[cluster].nodes`, each by the id its client
//!   certificate names. Legs belong to the link they came on: a front end can neither see nor
//!   end another's legs, and conferences of different front ends never meet.
//! - When the link goes (closed, silent for `down_after`), the front end ends the legs there
//!   with 503 (the client dials in again, to another node), the media node releases them.

use crate::audit;
use crate::avmcu::{Av, Report};
use crate::cluster::{certificate_names, read_msg, send, tls_with, HANDSHAKE, MAX_BACKOFF};
use crate::config::{Cluster, Config};
use crate::server::ToCore;
use commscraft_core_cluster::proto::{self, Decoder, Msg, Sdp, MAX_SDP};
use commscraft_core_conf::{Answer, AvMedia};
use rustls::pki_types::ServerName;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// The protocol version that brought the A/V messages: a link below it is refused.
const AV_VERSION: u16 = 5;
/// Frames queued for one link at most (a full queue refuses the offer with 503).
const LINK_QUEUE: usize = 4096;
/// Work queued for a media node's MCU at most.
const WORK_QUEUE: usize = 16_384;

// ---------------------------------------------------------------------------------------
// The front end's side.

struct NodeLink {
    /// Frames to the media node while the link is up.
    tx: Option<mpsc::Sender<Msg>>,
    /// Legs the node reports in its heartbeat (all front ends).
    reported: u32,
}

/// Where the front end's legs are.
#[derive(Default)]
struct Placement {
    nodes: Vec<NodeLink>,
    /// Conference → media node.
    conferences: HashMap<String, usize>,
    /// Leg → (media node, conference).
    legs: HashMap<u64, (usize, String)>,
    /// Legs whose dial-in is not answered yet.
    joining: HashSet<u64>,
}

impl Placement {
    fn placed(&self, node: usize) -> usize {
        self.legs.values().filter(|(n, _)| *n == node).count()
    }

    /// The media node for a leg of `conference`: where the conference is, else the connected
    /// node with the fewest legs (ours or as it reports them).
    fn pick(&self, conference: &str) -> Option<usize> {
        if let Some(&n) = self.conferences.get(conference) {
            return self.nodes.get(n).and_then(|l| l.tx.as_ref()).map(|_| n);
        }
        (0..self.nodes.len())
            .filter(|&n| self.nodes.get(n).is_some_and(|l| l.tx.is_some()))
            .min_by_key(|&n| {
                let reported = self
                    .nodes
                    .get(n)
                    .map_or(0, |l| usize::try_from(l.reported).unwrap_or(usize::MAX));
                (self.placed(n).max(reported), n)
            })
    }

    /// Leg `leg` is gone: its conference leaves the node with its last leg.
    fn forget(&mut self, leg: u64) -> Option<usize> {
        self.joining.remove(&leg);
        let (node, conference) = self.legs.remove(&leg)?;
        if !self.legs.values().any(|(_, c)| *c == conference) {
            self.conferences.remove(&conference);
        }
        Some(node)
    }

    /// The link to `node` went: its legs, which the core ends.
    fn lost(&mut self, node: usize) -> Vec<u64> {
        if let Some(l) = self.nodes.get_mut(node) {
            l.tx = None;
            l.reported = 0;
        }
        let legs: Vec<u64> = self
            .legs
            .iter()
            .filter(|(_, (n, _))| *n == node)
            .map(|(l, _)| *l)
            .collect();
        for l in &legs {
            self.forget(*l);
        }
        legs
    }

    fn tx_of_leg(&self, leg: u64) -> Option<mpsc::Sender<Msg>> {
        let (n, _) = self.legs.get(&leg)?;
        self.nodes.get(*n)?.tx.clone()
    }
}

/// The A/V MCU of a front end on the media nodes.
pub struct RemoteAv {
    placement: Arc<Mutex<Placement>>,
}

impl AvMedia for RemoteAv {
    fn join(&mut self, leg: u64, conference: &str, offer: &[u8]) -> Result<Answer, u16> {
        if offer.len() > MAX_SDP {
            return Err(488);
        }
        let mut p = self.placement.lock().map_err(|_| 503u16)?;
        let node = p.pick(conference).ok_or(503u16)?;
        let tx = p.nodes.get(node).and_then(|l| l.tx.clone()).ok_or(503u16)?;
        tx.try_send(Msg::AvJoin {
            leg,
            conference: conference.to_string(),
            offer: Sdp(offer.to_vec()),
        })
        .map_err(|_| 503u16)?;
        p.conferences.insert(conference.to_string(), node);
        p.legs.insert(leg, (node, conference.to_string()));
        p.joining.insert(leg);
        Ok(Answer::Later)
    }

    fn reoffer(&mut self, leg: u64, offer: &[u8]) -> Result<Answer, u16> {
        if offer.len() > MAX_SDP {
            return Err(488);
        }
        let p = self.placement.lock().map_err(|_| 503u16)?;
        let tx = p.tx_of_leg(leg).ok_or(481u16)?;
        tx.try_send(Msg::AvReoffer {
            leg,
            offer: Sdp(offer.to_vec()),
        })
        .map_err(|_| 503u16)?;
        Ok(Answer::Later)
    }

    fn leave(&mut self, leg: u64) {
        let Ok(mut p) = self.placement.lock() else {
            return;
        };
        if let Some(tx) = p.tx_of_leg(leg) {
            // A full queue loses the message: the media node then ends the leg itself when
            // its media stops (consent).
            let _ = tx.try_send(Msg::AvLeave { leg });
        }
        p.forget(leg);
    }

    fn set_heard(&mut self, leg: u64, heard: bool) {
        if let Some(tx) = self.placement.lock().ok().and_then(|p| p.tx_of_leg(leg)) {
            let _ = tx.try_send(Msg::AvHeard { leg, heard });
        }
    }
}

fn jitter_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::from(d.subsec_millis()))
        .unwrap_or(0)
}

/// Dials every media node of `cfg` and keeps the links up; answers and reports go to `core`.
pub fn start_front_end(cfg: Arc<Cluster>, core: mpsc::Sender<ToCore>) -> Result<RemoteAv, String> {
    let (_, client, _) = tls_with(&cfg)?;
    let placement = Arc::new(Mutex::new(Placement {
        nodes: cfg
            .media
            .iter()
            .map(|_| NodeLink {
                tx: None,
                reported: 0,
            })
            .collect(),
        ..Placement::default()
    }));
    for (node, m) in cfg.media.iter().enumerate() {
        let (cfg, client, core, placement) =
            (cfg.clone(), client.clone(), core.clone(), placement.clone());
        let (id, address) = (m.id.clone(), m.address.clone());
        tokio::spawn(async move {
            let connector = tokio_rustls::TlsConnector::from(client);
            let mut backoff = 1u64;
            loop {
                if let Ok(name) = ServerName::try_from(id.clone()) {
                    let attempt = async {
                        let tcp = TcpStream::connect(address.as_str()).await.ok()?;
                        let _ = tcp.set_nodelay(true);
                        connector.connect(name, tcp).await.ok()
                    };
                    if let Ok(Some(tls)) = tokio::time::timeout(HANDSHAKE, attempt).await {
                        backoff = 1;
                        // The TLS server name already proved the id.
                        let reason = to_media_node(tls, node, &id, &cfg, &core, &placement).await;
                        if let Some(reason) = reason {
                            let legs = placement
                                .lock()
                                .map(|mut p| p.lost(node))
                                .unwrap_or_default();
                            audit::warn(&format!(
                                "media node {id} lost ({reason}), {} leg(s) ended",
                                legs.len()
                            ));
                            for leg in legs {
                                if core.send(ToCore::AvLost(leg)).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(backoff * 1000 + jitter_ms())).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
        });
    }
    Ok(RemoteAv { placement })
}

/// One link to media node `node` after TLS: `Hello`, then frames until it ends. `None`: the
/// link never came up (nothing to end), else why it ended.
async fn to_media_node<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: S,
    node: usize,
    id: &str,
    cfg: &Cluster,
    core: &mpsc::Sender<ToCore>,
    placement: &Mutex<Placement>,
) -> Option<String> {
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut dec = Decoder::default();
    let mut buf = vec![0u8; 16 * 1024];
    let hello = Msg::Hello {
        node: cfg.node.clone(),
        min: AV_VERSION,
        max: proto::VERSION_MAX,
    };
    let greeting = async {
        send(&mut wr, &hello).await?;
        read_msg(&mut rd, &mut dec, &mut buf).await
    };
    let version = match tokio::time::timeout(HANDSHAKE, greeting).await {
        Ok(Ok(Msg::Hello { node: n, min, max })) if n == id => {
            match proto::negotiate(min.max(AV_VERSION), max) {
                Some(v) => v,
                None => {
                    audit::warn(&format!("media node {id}: no common protocol version"));
                    let _ = send(&mut wr, &Msg::Bye).await;
                    return None;
                }
            }
        }
        _ => {
            audit::warn(&format!("media node {id}: no hello"));
            return None;
        }
    };
    let (tx, mut rx) = mpsc::channel::<Msg>(LINK_QUEUE);
    if let Ok(mut p) = placement.lock() {
        if let Some(l) = p.nodes.get_mut(node) {
            l.tx = Some(tx);
        }
    }
    audit::info(&format!("media node {id} connected (protocol {version})"));
    let silence = Duration::from_secs(cfg.down_after);
    let mut tick = tokio::time::interval(Duration::from_secs(cfg.heartbeat));
    let writer = async {
        let mut seq = 0u64;
        loop {
            let m = tokio::select! {
                _ = tick.tick() => {
                    seq = seq.wrapping_add(1);
                    Msg::Heartbeat { seq, draining: false, endpoints: 0 }
                }
                m = rx.recv() => match m {
                    Some(m) => m,
                    None => return "queue closed".to_string(),
                },
            };
            match tokio::time::timeout(silence, wr.write_all(&proto::encode(&m))).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return e.to_string(),
                Err(_) => return "write timed out".to_string(),
            }
            let _ = wr.flush().await;
        }
    };
    let reader = async {
        loop {
            let m = match tokio::time::timeout(silence, read_msg(&mut rd, &mut dec, &mut buf)).await
            {
                Ok(Ok(m)) => m,
                Ok(Err(e)) => return e,
                Err(_) => return "silent".to_string(),
            };
            if proto::version_of(&m) > version {
                return "frame above the negotiated version".to_string();
            }
            // Only legs this front end placed on this node count (a media node cannot touch
            // another node's legs).
            let ours = |leg: u64| {
                placement
                    .lock()
                    .is_ok_and(|p| p.legs.get(&leg).is_some_and(|(n, _)| *n == node))
            };
            let to_core = match m {
                Msg::Heartbeat { endpoints, .. } => {
                    if let Ok(mut p) = placement.lock() {
                        if let Some(l) = p.nodes.get_mut(node) {
                            l.reported = endpoints;
                        }
                    }
                    None
                }
                Msg::AvAnswer { leg, status, sdp } if ours(leg) => {
                    let answer = if status == 200 {
                        String::from_utf8(sdp.0).map_err(|_| 488u16)
                    } else {
                        Err(status)
                    };
                    if let Ok(mut p) = placement.lock() {
                        // A refused dial-in holds no leg on the node.
                        if p.joining.remove(&leg) && answer.is_err() {
                            p.forget(leg);
                        }
                    }
                    Some(ToCore::AvAnswered(leg, answer))
                }
                Msg::AvFailed { leg } if ours(leg) => Some(ToCore::AvFailed(leg)),
                Msg::AvSource { leg, ssrc } if ours(leg) => Some(ToCore::AvSource(leg, ssrc)),
                // A leg no longer here (left meanwhile): nothing to do.
                Msg::AvAnswer { .. } | Msg::AvFailed { .. } | Msg::AvSource { .. } => None,
                Msg::Bye => return "bye".to_string(),
                _ => return "unexpected frame from a media node".to_string(),
            };
            if let Some(c) = to_core {
                if core.send(c).await.is_err() {
                    return "core gone".to_string();
                }
            }
        }
    };
    let reason = tokio::select! {
        r = writer => r,
        r = reader => r,
    };
    Some(reason)
}

// ---------------------------------------------------------------------------------------
// The media node's side.

enum Work {
    Open(u64, String, mpsc::Sender<Msg>),
    Frame(u64, Msg),
    Closed(u64),
    Report(Report),
}

/// The MCU of a media node with the legs of every front end.
struct Worker<M: Media> {
    av: M,
    max_legs: usize,
    /// Link → (front end, its frames).
    links: HashMap<u64, (String, mpsc::Sender<Msg>)>,
    /// (link, the front end's leg) → our leg, and back.
    ours: HashMap<(u64, u64), u64>,
    theirs: HashMap<u64, (u64, u64)>,
    next: u64,
    legs: Arc<AtomicU64>,
}

/// What the worker needs of the MCU (the real one, or a recording one in tests).
trait Media {
    fn join_now(&mut self, leg: u64, conference: &str, offer: &[u8]) -> Result<String, u16>;
    fn reoffer_now(&mut self, leg: u64, offer: &[u8]) -> Result<String, u16>;
    fn leave(&mut self, leg: u64);
    fn set_heard(&mut self, leg: u64, heard: bool);
}

impl Media for Av {
    fn join_now(&mut self, leg: u64, conference: &str, offer: &[u8]) -> Result<String, u16> {
        Av::join_now(self, leg, conference, offer)
    }
    fn reoffer_now(&mut self, leg: u64, offer: &[u8]) -> Result<String, u16> {
        Av::reoffer_now(self, leg, offer)
    }
    fn leave(&mut self, leg: u64) {
        AvMedia::leave(self, leg);
    }
    fn set_heard(&mut self, leg: u64, heard: bool) {
        AvMedia::set_heard(self, leg, heard);
    }
}

fn answer(leg: u64, r: Result<String, u16>) -> Msg {
    match r {
        Ok(sdp) if !sdp.is_empty() && sdp.len() <= MAX_SDP => Msg::AvAnswer {
            leg,
            status: 200,
            sdp: Sdp(sdp.into_bytes()),
        },
        Ok(_) => Msg::AvAnswer {
            leg,
            status: 500,
            sdp: Sdp::default(),
        },
        Err(code) => Msg::AvAnswer {
            leg,
            status: if (300..700).contains(&code) {
                code
            } else {
                500
            },
            sdp: Sdp::default(),
        },
    }
}

impl<M: Media> Worker<M> {
    fn new(av: M, max_legs: usize, legs: Arc<AtomicU64>) -> Self {
        Self {
            av,
            max_legs,
            links: HashMap::new(),
            ours: HashMap::new(),
            theirs: HashMap::new(),
            next: 1,
            legs,
        }
    }

    fn to_link(&self, link: u64, m: Msg) {
        if let Some((_, tx)) = self.links.get(&link) {
            // A full queue: the front end times the offer out (503) or its leg fails.
            let _ = tx.try_send(m);
        }
    }

    fn release(&mut self, link: u64, leg: u64) {
        if let Some(local) = self.ours.remove(&(link, leg)) {
            self.theirs.remove(&local);
            self.av.leave(local);
        }
    }

    fn count(&self) {
        self.legs.store(
            u64::try_from(self.theirs.len()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    fn on(&mut self, w: Work) {
        match w {
            Work::Open(link, front_end, tx) => {
                self.links.insert(link, (front_end, tx));
            }
            Work::Closed(link) => {
                let legs: Vec<u64> = self
                    .ours
                    .keys()
                    .filter(|(l, _)| *l == link)
                    .map(|(_, g)| *g)
                    .collect();
                for leg in legs {
                    self.release(link, leg);
                }
                self.links.remove(&link);
            }
            Work::Frame(link, m) => self.frame(link, m),
            Work::Report(Report::Failed(local)) => {
                if let Some((link, leg)) = self.theirs.get(&local).copied() {
                    self.release(link, leg);
                    self.to_link(link, Msg::AvFailed { leg });
                }
            }
            Work::Report(Report::Source(local, ssrc)) => {
                if let Some((link, leg)) = self.theirs.get(&local).copied() {
                    self.to_link(link, Msg::AvSource { leg, ssrc });
                }
            }
        }
        self.count();
    }

    fn frame(&mut self, link: u64, m: Msg) {
        let Some(front_end) = self.links.get(&link).map(|(f, _)| f.clone()) else {
            return;
        };
        match m {
            Msg::AvJoin {
                leg,
                conference,
                offer,
            } => {
                // The same leg again replaces the old one.
                self.release(link, leg);
                if self.theirs.len() >= self.max_legs {
                    self.to_link(link, answer(leg, Err(503)));
                    return;
                }
                let local = self.next;
                self.next = self.next.wrapping_add(1).max(1);
                // Conferences of different front ends never meet.
                let key = format!("{front_end}/{conference}");
                let r = self.av.join_now(local, &key, &offer.0);
                if r.is_ok() {
                    self.ours.insert((link, leg), local);
                    self.theirs.insert(local, (link, leg));
                }
                self.to_link(link, answer(leg, r));
            }
            Msg::AvReoffer { leg, offer } => {
                let r = match self.ours.get(&(link, leg)).copied() {
                    Some(local) => self.av.reoffer_now(local, &offer.0),
                    None => Err(481),
                };
                self.to_link(link, answer(leg, r));
            }
            Msg::AvLeave { leg } => self.release(link, leg),
            Msg::AvHeard { leg, heard } => {
                if let Some(local) = self.ours.get(&(link, leg)).copied() {
                    self.av.set_heard(local, heard);
                }
            }
            // The session lets only the four above through.
            _ => {}
        }
    }
}

/// Runs a media node: the A/V MCU of `[av]`, the front ends of `[cluster].nodes` over mutual
/// TLS. Never returns while it runs.
pub async fn serve(cfg: Arc<Config>) -> Result<(), String> {
    let cluster = Arc::new(cfg.cluster.clone().ok_or("media node: no [cluster]")?);
    let (work_tx, work_rx) = mpsc::channel::<Work>(WORK_QUEUE);
    let reports = work_tx.clone();
    let (av, max_legs) = crate::server::start_av(&cfg, move |r| {
        // The media thread never waits; a full queue drops the report (see the front end).
        let _ = reports.try_send(Work::Report(r));
    })?;
    let legs = Arc::new(AtomicU64::new(0));
    let worker = Worker::new(av, max_legs, legs.clone());
    listen(cluster, worker, work_tx, work_rx).await
}

/// The listener of a media node with its MCU `worker`.
async fn listen<M: Media + Send + 'static>(
    cluster: Arc<Cluster>,
    mut worker: Worker<M>,
    work_tx: mpsc::Sender<Work>,
    mut work_rx: mpsc::Receiver<Work>,
) -> Result<(), String> {
    let legs = worker.legs.clone();
    // The MCU and the links end with the listener (as with the process).
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move {
        while let Some(w) = work_rx.recv().await {
            worker.on(w);
        }
    });
    let (server, _, _) = tls_with(&cluster)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(server);
    let listener = TcpListener::bind(cluster.listen)
        .await
        .map_err(|e| format!("media node {}: {e}", cluster.listen))?;
    audit::info(&format!(
        "media node {} listening on {} for {} front end(s)",
        cluster.node,
        cluster.listen,
        cluster.nodes.len()
    ));
    let next_link = Arc::new(AtomicU64::new(1));
    loop {
        let Ok((tcp, peer)) = listener.accept().await else {
            continue;
        };
        let (acceptor, cluster, work_tx, legs) = (
            acceptor.clone(),
            cluster.clone(),
            work_tx.clone(),
            legs.clone(),
        );
        let link = next_link.fetch_add(1, Ordering::Relaxed);
        while tasks.try_join_next().is_some() {}
        tasks.spawn(async move {
            let _ = tcp.set_nodelay(true);
            let Ok(Ok(tls)) = tokio::time::timeout(HANDSHAKE, acceptor.accept(tcp)).await else {
                audit::warn(&format!("media node: TLS with {peer} failed"));
                return;
            };
            let cert = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .cloned();
            let names =
                move |claimed: &str| cert.as_ref().is_some_and(|c| certificate_names(c, claimed));
            from_front_end(tls, link, &names, &cluster, &work_tx, &legs).await;
            let _ = work_tx.send(Work::Closed(link)).await;
        });
    }
}

/// One link from a front end after TLS: its `Hello` (an id of `[cluster].nodes` that its
/// certificate names), then the A/V frames to the MCU until it ends.
async fn from_front_end<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: S,
    link: u64,
    names: &(dyn Fn(&str) -> bool + Sync),
    cfg: &Cluster,
    work: &mpsc::Sender<Work>,
    legs: &AtomicU64,
) {
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut dec = Decoder::default();
    let mut buf = vec![0u8; 16 * 1024];
    let greeting = tokio::time::timeout(HANDSHAKE, read_msg(&mut rd, &mut dec, &mut buf)).await;
    let (front_end, version) = match greeting {
        Ok(Ok(Msg::Hello { node, min, max })) => {
            let known = cfg.nodes.iter().any(|n| n.id == node);
            match proto::negotiate(min.max(AV_VERSION), max) {
                Some(v) if known && names(&node) => (node, v),
                _ => {
                    audit::warn(&format!(
                        "media node: refused a front end claiming {:?} (unknown, wrong certificate or no common version)",
                        node.chars().take(32).collect::<String>()
                    ));
                    let _ = send(&mut wr, &Msg::Bye).await;
                    return;
                }
            }
        }
        _ => {
            audit::warn("media node: no hello from a front end");
            return;
        }
    };
    let hello = Msg::Hello {
        node: cfg.node.clone(),
        min: AV_VERSION,
        max: proto::VERSION_MAX,
    };
    if send(&mut wr, &hello).await.is_err() {
        return;
    }
    let (tx, mut rx) = mpsc::channel::<Msg>(LINK_QUEUE);
    if work
        .send(Work::Open(link, front_end.clone(), tx))
        .await
        .is_err()
    {
        return;
    }
    audit::info(&format!(
        "media node: front end {front_end} connected (protocol {version})"
    ));
    let silence = Duration::from_secs(cfg.down_after);
    let mut tick = tokio::time::interval(Duration::from_secs(cfg.heartbeat));
    let writer = async {
        let mut seq = 0u64;
        loop {
            let m = tokio::select! {
                _ = tick.tick() => {
                    seq = seq.wrapping_add(1);
                    Msg::Heartbeat {
                        seq,
                        draining: false,
                        endpoints: u32::try_from(legs.load(Ordering::Relaxed)).unwrap_or(u32::MAX),
                    }
                }
                m = rx.recv() => match m {
                    Some(m) => m,
                    None => return "queue closed".to_string(),
                },
            };
            match tokio::time::timeout(silence, wr.write_all(&proto::encode(&m))).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return e.to_string(),
                Err(_) => return "write timed out".to_string(),
            }
            let _ = wr.flush().await;
        }
    };
    let reader = async {
        loop {
            let m = match tokio::time::timeout(silence, read_msg(&mut rd, &mut dec, &mut buf)).await
            {
                Ok(Ok(m)) => m,
                Ok(Err(e)) => return e,
                Err(_) => return "silent".to_string(),
            };
            if proto::version_of(&m) > version {
                return "frame above the negotiated version".to_string();
            }
            match m {
                Msg::Heartbeat { .. } => {}
                m @ (Msg::AvJoin { .. }
                | Msg::AvReoffer { .. }
                | Msg::AvLeave { .. }
                | Msg::AvHeard { .. }) => {
                    if work.send(Work::Frame(link, m)).await.is_err() {
                        return "MCU gone".to_string();
                    }
                }
                Msg::Bye => return "bye".to_string(),
                // A front end sends nothing else here (fail closed).
                _ => return "unexpected frame from a front end".to_string(),
            }
        }
    };
    let reason = tokio::select! {
        r = writer => r,
        r = reader => r,
    };
    audit::info(&format!(
        "media node: front end {front_end} disconnected ({reason})"
    ));
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::config::{ClusterNode, MediaNode};
    use std::path::PathBuf;

    /// Records what it is asked; answers with the leg and the conference.
    #[derive(Default, Clone)]
    struct Fake(Arc<Mutex<Vec<String>>>);

    impl Media for Fake {
        fn join_now(&mut self, leg: u64, conference: &str, offer: &[u8]) -> Result<String, u16> {
            self.0
                .lock()
                .unwrap()
                .push(format!("join {leg} {conference}"));
            if offer.starts_with(b"bad") {
                return Err(488);
            }
            Ok(format!("v=0\r\na=x-leg:{leg}\r\n"))
        }
        fn reoffer_now(&mut self, leg: u64, _: &[u8]) -> Result<String, u16> {
            self.0.lock().unwrap().push(format!("reoffer {leg}"));
            Ok("v=0\r\na=x-again\r\n".into())
        }
        fn leave(&mut self, leg: u64) {
            self.0.lock().unwrap().push(format!("leave {leg}"));
        }
        fn set_heard(&mut self, leg: u64, heard: bool) {
            self.0.lock().unwrap().push(format!("heard {leg} {heard}"));
        }
    }

    fn join(leg: u64, conference: &str, offer: &[u8]) -> Msg {
        Msg::AvJoin {
            leg,
            conference: conference.into(),
            offer: Sdp(offer.to_vec()),
        }
    }

    fn status(m: Msg) -> (u64, u16) {
        match m {
            Msg::AvAnswer { leg, status, .. } => (leg, status),
            m => panic!("{m:?}"),
        }
    }

    #[test]
    fn a_media_node_keeps_the_front_ends_apart() {
        let fake = Fake::default();
        let legs = Arc::new(AtomicU64::new(0));
        let mut w = Worker::new(fake.clone(), 3, legs.clone());
        let (a_tx, mut a) = mpsc::channel(16);
        let (b_tx, mut b) = mpsc::channel(16);
        w.on(Work::Open(1, "fe01".into(), a_tx));
        w.on(Work::Open(2, "fe02".into(), b_tx));
        // The same leg number and conference ID from two front ends: two legs, two
        // conferences.
        w.on(Work::Frame(1, join(7, "c", b"v=0")));
        w.on(Work::Frame(2, join(7, "c", b"v=0")));
        assert_eq!(status(a.try_recv().unwrap()), (7, 200));
        assert_eq!(status(b.try_recv().unwrap()), (7, 200));
        assert_eq!(
            *fake.0.lock().unwrap(),
            vec!["join 1 fe01/c", "join 2 fe02/c"]
        );
        assert_eq!(legs.load(Ordering::Relaxed), 2);
        // A refused offer holds no leg; the bound of legs answers 503.
        w.on(Work::Frame(1, join(8, "c", b"bad")));
        assert_eq!(status(a.try_recv().unwrap()), (8, 488));
        w.on(Work::Frame(1, join(9, "c", b"v=0")));
        w.on(Work::Frame(1, join(10, "c", b"v=0")));
        assert_eq!(status(a.try_recv().unwrap()), (9, 200));
        assert_eq!(status(a.try_recv().unwrap()), (10, 503));
        // A re-offer only for one's own leg (481 else); leave and mute only one's own.
        w.on(Work::Frame(
            2,
            Msg::AvReoffer {
                leg: 9,
                offer: Sdp(b"v=0".to_vec()),
            },
        ));
        assert_eq!(status(b.try_recv().unwrap()), (9, 481));
        w.on(Work::Frame(2, Msg::AvLeave { leg: 9 }));
        w.on(Work::Frame(
            2,
            Msg::AvHeard {
                leg: 9,
                heard: false,
            },
        ));
        w.on(Work::Frame(
            1,
            Msg::AvHeard {
                leg: 9,
                heard: false,
            },
        ));
        assert!(fake
            .0
            .lock()
            .unwrap()
            .ends_with(&["heard 4 false".to_string()]));
        // The MCU's reports go to the leg's front end under its number.
        w.on(Work::Report(Report::Source(2, 0xabc)));
        assert_eq!(
            b.try_recv().unwrap(),
            Msg::AvSource {
                leg: 7,
                ssrc: 0xabc
            }
        );
        w.on(Work::Report(Report::Failed(2)));
        assert_eq!(b.try_recv().unwrap(), Msg::AvFailed { leg: 7 });
        assert!(a.try_recv().is_err());
        // A front end that goes takes only its legs along.
        w.on(Work::Closed(1));
        let log = fake.0.lock().unwrap().clone();
        assert!(log.contains(&"leave 1".to_string()) && log.contains(&"leave 4".to_string()));
        assert_eq!(legs.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_conference_stays_on_its_media_node() {
        let (tx, _rx) = mpsc::channel(16);
        let mut p = Placement {
            nodes: (0..2)
                .map(|_| NodeLink {
                    tx: Some(tx.clone()),
                    reported: 0,
                })
                .collect(),
            ..Placement::default()
        };
        let place = |p: &mut Placement, leg: u64, conference: &str| {
            let n = p.pick(conference).unwrap();
            p.conferences.insert(conference.into(), n);
            p.legs.insert(leg, (n, conference.into()));
            n
        };
        // The least loaded node, then the conference's node.
        assert_eq!(place(&mut p, 1, "a"), 0);
        assert_eq!(place(&mut p, 2, "b"), 1);
        assert_eq!(place(&mut p, 3, "a"), 0);
        // What a node reports counts too (legs of other front ends).
        p.nodes[1].reported = 9;
        assert_eq!(place(&mut p, 4, "c"), 0);
        // Its last leg takes the conference off the node.
        p.forget(2);
        assert!(!p.conferences.contains_key("b"));
        // A lost node: its legs, and its conferences go elsewhere next time.
        let mut lost = p.lost(0);
        lost.sort_unstable();
        assert_eq!(lost, vec![1, 3, 4]);
        assert_eq!(p.pick("a"), Some(1));
        p.nodes[1].tx = None;
        assert_eq!(p.pick("a"), None);
    }

    fn data(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("src/testdata")
            .join(name)
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    /// `node` in a cluster with front end fe01 and media node fe02 (the test CA's
    /// certificates).
    fn cluster(node: &str, port: u16) -> Cluster {
        Cluster {
            node: node.into(),
            listen: format!("127.0.0.1:{port}").parse().unwrap(),
            ca: data("cluster-ca.pem"),
            certificate: data(&format!("cluster-{node}.pem")),
            private_key: data(&format!("cluster-{node}-key.pem")),
            heartbeat: 1,
            down_after: 3,
            hand_over_per_second: 20,
            drain_seconds: 60,
            nodes: vec![ClusterNode {
                id: "fe01".into(),
                address: "127.0.0.1:1".into(),
                sip: "fe01.example.test:5061".into(),
            }],
            media: vec![MediaNode {
                id: "fe02".into(),
                address: format!("127.0.0.1:{port}"),
            }],
            media_legs: 10,
        }
    }

    async fn next(rx: &mut mpsc::Receiver<ToCore>) -> ToCore {
        tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("in time")
            .expect("open")
    }

    #[tokio::test]
    async fn a_front_end_places_legs_on_a_media_node_and_ends_them_when_it_is_lost() {
        let port = free_port();
        let fake = Fake::default();
        let legs = Arc::new(AtomicU64::new(0));
        let (work_tx, work_rx) = mpsc::channel(64);
        let node = tokio::spawn(listen(
            Arc::new(cluster("fe02", port)),
            Worker::new(fake.clone(), 10, legs),
            work_tx,
            work_rx,
        ));
        let (core_tx, mut core) = mpsc::channel(64);
        let mut av = start_front_end(Arc::new(cluster("fe01", port)), core_tx).unwrap();
        // No media node connected yet: 503, then the link comes up.
        let mut tries = 0;
        while av.join(1, "c", b"v=0").is_err() {
            tries += 1;
            assert!(tries < 100, "no link");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let ToCore::AvAnswered(1, Ok(sdp)) = next(&mut core).await else {
            panic!("no answer")
        };
        assert!(sdp.contains("a=x-leg:1"));
        assert_eq!(*fake.0.lock().unwrap(), vec!["join 1 fe01/c"]);
        assert_eq!(av.reoffer(1, b"v=0"), Ok(Answer::Later));
        assert!(matches!(
            next(&mut core).await,
            ToCore::AvAnswered(1, Ok(_))
        ));
        assert_eq!(av.reoffer(5, b"v=0"), Err(481));
        // A refused dial-in holds nothing.
        assert_eq!(av.join(2, "c", b"bad"), Ok(Answer::Later));
        assert!(matches!(
            next(&mut core).await,
            ToCore::AvAnswered(2, Err(488))
        ));
        // The media node goes: the front end ends its legs (503 to the clients).
        node.abort();
        let _ = node.await;
        // The accepted connection lives in its own task: it ends when the peer goes silent.
        match next(&mut core).await {
            ToCore::AvLost(1) => {}
            _ => panic!("leg 1 not ended"),
        }
        assert_eq!(av.join(3, "c", b"v=0"), Err(503));
    }

    #[tokio::test]
    async fn a_media_node_refuses_who_is_not_a_front_end() {
        // fe02 as the media node that names no front end: fe01's link is refused.
        let port = free_port();
        let mut node_cfg = cluster("fe02", port);
        node_cfg.nodes.clear();
        let (work_tx, work_rx) = mpsc::channel(64);
        let fake = Fake::default();
        let _node = tokio::spawn(listen(
            Arc::new(node_cfg),
            Worker::new(fake.clone(), 10, Arc::new(AtomicU64::new(0))),
            work_tx,
            work_rx,
        ));
        let (core_tx, _core) = mpsc::channel(64);
        let mut av = start_front_end(Arc::new(cluster("fe01", port)), core_tx).unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(av.join(1, "c", b"v=0"), Err(503));
        assert!(fake.0.lock().unwrap().is_empty());
    }
}
