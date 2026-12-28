//! Media nodes (plan §19, SRV-SR-56): the A/V MCU on nodes of its own, reached by the front
//! ends over the cluster link (mutual TLS with the cluster CA, protocol version 5; the application
//! sharing MCU's legs from version 6).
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
use crate::avmcu::Report;
use crate::cluster::{
    accept, back_off, dial, hello, keep_identity, next_frame, read_msg, send, tls_with,
    write_frame, HANDSHAKE,
};
use crate::config::{Cluster, Config};
use crate::server::ToCore;
use commscraft_core_cluster::proto::{self, Decoder, Msg, Sdp, MAX_SDP};
use commscraft_core_conf::{Answer, AvMedia};
use rustls::pki_types::ServerName;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// The protocol version that brought the A/V messages: a link below it is refused.
const AV_VERSION: u16 = 5;
/// The protocol version that brought the application sharing MCU's legs: a link below it
/// gets none (503, fail closed).
const AS_VERSION: u16 = 6;
/// Frames queued for one link at most (a full queue refuses the offer with 503).
const LINK_QUEUE: usize = 4096;
/// Work queued for a media node's MCU at most.
const WORK_QUEUE: usize = 16_384;

// ---------------------------------------------------------------------------------------
// The front end's side.

#[derive(Default)]
struct NodeLink {
    /// Frames to the media node while the link is up.
    tx: Option<mpsc::Sender<Msg>>,
    /// Legs the node reports in its heartbeat (all front ends).
    reported: u32,
    /// The link's protocol version.
    version: u16,
}

/// A leg on a media node.
struct Placed {
    node: usize,
    conference: String,
    /// Its dial-in is not answered yet.
    joining: bool,
}

/// Where the front end's legs are (a conference is where its legs are).
#[derive(Default)]
struct Placement {
    nodes: Vec<NodeLink>,
    legs: HashMap<u64, Placed>,
}

impl Placement {
    /// The media node for a leg of `conference` and its link: where the conference is, else
    /// the connected node with the fewest legs (ours or as it reports them).
    fn pick(&self, conference: &str) -> Option<(usize, mpsc::Sender<Msg>)> {
        let link = |n: usize| Some((n, self.nodes.get(n)?.tx.clone()?));
        if let Some(p) = self.legs.values().find(|p| p.conference == conference) {
            return link(p.node);
        }
        let n = self
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, l)| l.tx.is_some())
            .min_by_key(|(n, l)| {
                let placed = self.legs.values().filter(|p| p.node == *n).count();
                let reported = usize::try_from(l.reported).unwrap_or(usize::MAX);
                (placed.max(reported), *n)
            })?
            .0;
        link(n)
    }

    /// The link to `node` went: its legs, which the core ends.
    fn lost(&mut self, node: usize) -> Vec<u64> {
        if let Some(l) = self.nodes.get_mut(node) {
            *l = NodeLink::default();
        }
        let legs: Vec<u64> = self
            .legs
            .iter()
            .filter(|(_, p)| p.node == node)
            .map(|(l, _)| *l)
            .collect();
        self.legs.retain(|_, p| p.node != node);
        legs
    }

    fn tx_of_leg(&self, leg: u64) -> Option<mpsc::Sender<Msg>> {
        self.nodes.get(self.legs.get(&leg)?.node)?.tx.clone()
    }
}

/// The A/V MCU of a front end on the media nodes.
pub struct RemoteAv {
    placement: Arc<Mutex<Placement>>,
}

impl RemoteAv {
    /// A dial-in to the media node of `conference`: `screen` to its application sharing MCU
    /// (only over a link of [`AS_VERSION`]).
    fn place(
        &mut self,
        leg: u64,
        conference: &str,
        offer: &[u8],
        screen: bool,
    ) -> Result<Answer, u16> {
        if offer.len() > MAX_SDP {
            return Err(488);
        }
        let mut p = self.placement.lock().map_err(|_| 503u16)?;
        let (node, tx) = p.pick(conference).ok_or(503u16)?;
        // A node before version 6 has no sharing MCU.
        if screen && p.nodes.get(node).is_none_or(|l| l.version < AS_VERSION) {
            return Err(503);
        }
        let (conference_s, offer) = (conference.to_string(), Sdp(offer.to_vec()));
        let m = if screen {
            Msg::AsJoin {
                leg,
                conference: conference_s,
                offer,
            }
        } else {
            Msg::AvJoin {
                leg,
                conference: conference_s,
                offer,
            }
        };
        tx.try_send(m).map_err(|_| 503u16)?;
        p.legs.insert(
            leg,
            Placed {
                node,
                conference: conference.to_string(),
                joining: true,
            },
        );
        Ok(Answer::Later)
    }
}

impl AvMedia for RemoteAv {
    fn join(&mut self, leg: u64, conference: &str, offer: &[u8]) -> Result<Answer, u16> {
        self.place(leg, conference, offer, false)
    }

    fn join_screen(&mut self, leg: u64, conference: &str, offer: &[u8]) -> Result<Answer, u16> {
        self.place(leg, conference, offer, true)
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
        p.legs.remove(&leg);
    }

    fn set_heard(&mut self, leg: u64, heard: bool) {
        if let Some(tx) = self.placement.lock().ok().and_then(|p| p.tx_of_leg(leg)) {
            let _ = tx.try_send(Msg::AvHeard { leg, heard });
        }
    }
}

/// Dials every media node of `cfg` and keeps the links up; answers and reports go to `core`.
pub fn start_front_end(cfg: Arc<Cluster>, core: mpsc::Sender<ToCore>) -> Result<RemoteAv, String> {
    let (_, client, id) = tls_with(&cfg)?;
    keep_identity(cfg.clone(), id);
    let placement = Arc::new(Mutex::new(Placement {
        nodes: cfg.media.iter().map(|_| NodeLink::default()).collect(),
        ..Placement::default()
    }));
    for (node, m) in cfg.media.iter().enumerate() {
        let Ok(name) = ServerName::try_from(m.id.clone()) else {
            return Err(format!("media node id {} is no TLS server name", m.id));
        };
        let (cfg, client, core, placement) =
            (cfg.clone(), client.clone(), core.clone(), placement.clone());
        let (id, address) = (m.id.clone(), m.address.clone());
        tokio::spawn(async move {
            let connector = tokio_rustls::TlsConnector::from(client);
            let mut backoff = 1u64;
            loop {
                if let Some((tls, _)) = dial(&connector, &name, &address).await {
                    backoff = 1;
                    // The TLS server name already proved the id.
                    if let Some(reason) =
                        to_media_node(tls, node, &id, &cfg, &core, &placement).await
                    {
                        if !lost(node, &id, &reason, &core, &placement).await {
                            return;
                        }
                    }
                }
                back_off(&mut backoff, crate::cluster::MAX_BACKOFF).await;
            }
        });
    }
    Ok(RemoteAv { placement })
}

/// The link to media node `node` went: the core ends its legs. `false`: the core is gone.
async fn lost(
    node: usize,
    id: &str,
    reason: &str,
    core: &mpsc::Sender<ToCore>,
    placement: &Mutex<Placement>,
) -> bool {
    let legs = placement
        .lock()
        .map(|mut p| p.lost(node))
        .unwrap_or_default();
    audit::warn(&format!(
        "media node {id} lost ({reason}), {} leg(s) ended",
        legs.len()
    ));
    // All at once: the core sends one roster per conference, not one per leg.
    legs.is_empty() || core.send(ToCore::AvLost(legs)).await.is_ok()
}

/// Writes the link's frames and a heartbeat every `cfg.heartbeat` (`endpoints`: the legs it
/// reports) until the link ends; why.
async fn pump<W: AsyncWrite + Unpin>(
    wr: &mut W,
    rx: &mut mpsc::Receiver<Msg>,
    cfg: &Cluster,
    endpoints: impl Fn() -> u32,
) -> String {
    let silence = Duration::from_secs(cfg.down_after);
    let mut tick = tokio::time::interval(Duration::from_secs(cfg.heartbeat));
    let mut seq = 0u64;
    loop {
        let m = tokio::select! {
            _ = tick.tick() => {
                seq = seq.wrapping_add(1);
                Msg::Heartbeat { seq, draining: false, endpoints: endpoints() }
            }
            m = rx.recv() => match m {
                Some(m) => m,
                None => return "queue closed".to_string(),
            },
        };
        if let Err(e) = write_frame(wr, &proto::encode(&m), silence).await {
            return e;
        }
    }
}

/// One link to media node `node` after TLS: `Hello`, then frames until it ends. `None`: the
/// link never came up (nothing to end), else why it ended.
async fn to_media_node<S: AsyncRead + AsyncWrite + Unpin>(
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
    let greeting = async {
        send(&mut wr, &hello(cfg, AV_VERSION)).await?;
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
            l.version = version;
        }
    }
    audit::info(&format!("media node {id} connected (protocol {version})"));
    let silence = Duration::from_secs(cfg.down_after);
    let writer = pump(&mut wr, &mut rx, cfg, || 0);
    let reader = async {
        loop {
            let m = match next_frame(&mut rd, &mut dec, &mut buf, silence, version).await {
                Ok(m) => m,
                Err(e) => return e,
            };
            // Only legs this front end placed on this node count (a media node cannot touch
            // another node's legs).
            let ours = |leg: u64| {
                placement
                    .lock()
                    .is_ok_and(|p| p.legs.get(&leg).is_some_and(|l| l.node == node))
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
                        let joining = p
                            .legs
                            .get_mut(&leg)
                            .is_some_and(|l| std::mem::replace(&mut l.joining, false));
                        // A refused dial-in holds no leg on the node.
                        if joining && answer.is_err() {
                            p.legs.remove(&leg);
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
    /// A join answered later has its answer ready (the gather thread).
    Gathered(u64),
}

/// The MCU of a media node with the legs of every front end.
struct Worker<M: AvMedia> {
    av: M,
    max_legs: usize,
    /// Link → (front end, its frames).
    links: HashMap<u64, (String, mpsc::Sender<Msg>)>,
    /// (link, the front end's leg) → our leg.
    ours: HashMap<(u64, u64), u64>,
    next: u64,
    legs: Arc<AtomicU64>,
}

/// The answer frame: 200 with the SDP, else the MCU's status (500 for what a status cannot
/// be).
fn answer(leg: u64, r: Result<String, u16>) -> Msg {
    let (status, sdp) = match r {
        Ok(sdp) if !sdp.is_empty() && sdp.len() <= MAX_SDP => (200, sdp.into_bytes()),
        Err(code) if (300..700).contains(&code) => (code, Vec::new()),
        _ => (500, Vec::new()),
    };
    Msg::AvAnswer {
        leg,
        status,
        sdp: Sdp(sdp),
    }
}

impl<M: AvMedia> Worker<M> {
    fn new(av: M, max_legs: usize, legs: Arc<AtomicU64>) -> Self {
        Self {
            av,
            max_legs,
            links: HashMap::new(),
            ours: HashMap::new(),
            next: 1,
            legs,
        }
    }

    /// The front end's link and leg of our leg `local`.
    fn theirs(&self, local: u64) -> Option<(u64, u64)> {
        self.ours
            .iter()
            .find(|(_, l)| **l == local)
            .map(|(k, _)| *k)
    }

    fn to_link(&self, link: u64, m: Msg) {
        if let Some((_, tx)) = self.links.get(&link) {
            // A full queue: the front end times the offer out (503) or its leg fails.
            let _ = tx.try_send(m);
        }
    }

    fn release(&mut self, link: u64, leg: u64) {
        if let Some(local) = self.ours.remove(&(link, leg)) {
            self.av.leave(local);
        }
    }

    fn count(&self) {
        self.legs.store(
            u64::try_from(self.ours.len()).unwrap_or(u64::MAX),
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
                if let Some((link, leg)) = self.theirs(local) {
                    self.release(link, leg);
                    self.to_link(link, Msg::AvFailed { leg });
                }
            }
            Work::Report(Report::Source(local, ssrc)) => {
                if let Some((link, leg)) = self.theirs(local) {
                    self.to_link(link, Msg::AvSource { leg, ssrc });
                }
            }
            // A join's relayed candidates are in: its answer goes to the front end now.
            Work::Gathered(local) => {
                if let (Some((link, leg)), Some(r)) = (self.theirs(local), self.av.complete(local))
                {
                    if r.is_err() {
                        self.release(link, leg);
                    }
                    self.to_link(link, answer(leg, r));
                }
            }
        }
        self.count();
    }

    /// A dial-in from the front end on `link` (`screen`: to the application sharing MCU).
    fn join(&mut self, link: u64, leg: u64, conference: &str, offer: &[u8], screen: bool) {
        // The same leg again replaces the old one.
        self.release(link, leg);
        if self.ours.len() >= self.max_legs {
            self.to_link(link, answer(leg, Err(503)));
            return;
        }
        let local = self.next;
        self.next = self.next.wrapping_add(1).max(1);
        // Conferences of different front ends never meet.
        let front_end = self.links.get(&link).map_or("", |(f, _)| f.as_str());
        let key = format!("{front_end}/{conference}");
        let joined = if screen {
            self.av.join_screen(local, &key, offer)
        } else {
            self.av.join(local, &key, offer)
        };
        match joined {
            Err(code) => self.to_link(link, answer(leg, Err(code))),
            // A later answer follows with Work::Gathered; the leg counts already.
            Ok(a) => {
                self.ours.insert((link, leg), local);
                if let Answer::Now(sdp) = a {
                    self.to_link(link, answer(leg, Ok(sdp)));
                }
            }
        }
    }

    fn frame(&mut self, link: u64, m: Msg) {
        if !self.links.contains_key(&link) {
            return;
        }
        match m {
            Msg::AvJoin {
                leg,
                conference,
                offer,
            } => self.join(link, leg, &conference, &offer.0, false),
            Msg::AsJoin {
                leg,
                conference,
                offer,
            } => self.join(link, leg, &conference, &offer.0, true),
            Msg::AvReoffer { leg, offer } => {
                let r = match self.ours.get(&(link, leg)).copied() {
                    // This MCU answers re-offers at once (same key, same candidates).
                    Some(local) => match self.av.reoffer(local, &offer.0) {
                        Ok(Answer::Now(sdp)) => Ok(sdp),
                        Ok(Answer::Later) => Err(500),
                        Err(code) => Err(code),
                    },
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
            // The session lets only the five above through.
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
    let ready = work_tx.clone();
    let (av, max_legs) = crate::server::start_av(
        &cfg,
        move |r| {
            // The media thread never waits; a full queue drops the report (see the front end).
            let _ = reports.try_send(Work::Report(r));
        },
        move |leg| crate::avmcu::delivered(ready.try_send(Work::Gathered(leg))),
    )?;
    let legs = Arc::new(AtomicU64::new(0));
    let worker = Worker::new(av, max_legs, legs.clone());
    listen(cluster, worker, work_tx, work_rx).await
}

/// The listener of a media node with its MCU `worker`.
async fn listen<M: AvMedia + Send + 'static>(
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
    let (server, _, id) = tls_with(&cluster)?;
    keep_identity(cluster.clone(), id);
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
            let Some((tls, names)) = accept(&acceptor, tcp, peer, "media node").await else {
                return;
            };
            from_front_end(tls, link, &names, &cluster, &work_tx, &legs).await;
            let _ = work_tx.send(Work::Closed(link)).await;
        });
    }
}

/// One link from a front end after TLS: its `Hello` (an id of `[cluster].nodes` that its
/// certificate names), then the A/V frames to the MCU until it ends.
async fn from_front_end<S: AsyncRead + AsyncWrite + Unpin>(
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
    if send(&mut wr, &hello(cfg, AV_VERSION)).await.is_err() {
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
    let writer = pump(&mut wr, &mut rx, cfg, || {
        u32::try_from(legs.load(Ordering::Relaxed)).unwrap_or(u32::MAX)
    });
    let reader = async {
        loop {
            let m = match next_frame(&mut rd, &mut dec, &mut buf, silence, version).await {
                Ok(m) => m,
                Err(e) => return e,
            };
            match m {
                Msg::Heartbeat { .. } => {}
                m @ (Msg::AvJoin { .. }
                | Msg::AsJoin { .. }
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

    impl AvMedia for Fake {
        fn join(&mut self, leg: u64, conference: &str, offer: &[u8]) -> Result<Answer, u16> {
            self.0
                .lock()
                .unwrap()
                .push(format!("join {leg} {conference}"));
            if offer.starts_with(b"bad") {
                return Err(488);
            }
            // As the MCU with its own relay: the answer once the candidates are in.
            if offer.starts_with(b"later") {
                return Ok(Answer::Later);
            }
            Ok(Answer::Now(format!("v=0\r\na=x-leg:{leg}\r\n")))
        }
        fn join_screen(&mut self, leg: u64, conference: &str, _: &[u8]) -> Result<Answer, u16> {
            self.0
                .lock()
                .unwrap()
                .push(format!("screen {leg} {conference}"));
            Ok(Answer::Now(format!("v=0\r\na=x-screen:{leg}\r\n")))
        }
        fn complete(&mut self, leg: u64) -> Option<Result<String, u16>> {
            self.0.lock().unwrap().push(format!("complete {leg}"));
            // Even legs fail at the end (their offer could not be answered after all).
            Some(if leg.is_multiple_of(2) {
                Err(488)
            } else {
                Ok("v=0\r\na=x-late\r\n".into())
            })
        }
        fn reoffer(&mut self, leg: u64, _: &[u8]) -> Result<Answer, u16> {
            self.0.lock().unwrap().push(format!("reoffer {leg}"));
            Ok(Answer::Now("v=0\r\na=x-again\r\n".into()))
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

    /// A sharing leg goes to the media node's application sharing MCU, apart per front end
    /// like an A/V leg; the front end sends it only over a link of protocol version 6.
    #[test]
    fn sharing_legs_go_to_the_sharing_mcu_of_a_new_enough_node() {
        let fake = Fake::default();
        let mut w = Worker::new(fake.clone(), 3, Arc::new(AtomicU64::new(0)));
        let (a_tx, mut a) = mpsc::channel(16);
        w.on(Work::Open(1, "fe01".into(), a_tx));
        w.on(Work::Frame(
            1,
            Msg::AsJoin {
                leg: 5,
                conference: "c".into(),
                offer: Sdp(b"v=0".to_vec()),
            },
        ));
        assert_eq!(status(a.try_recv().unwrap()), (5, 200));
        assert_eq!(*fake.0.lock().unwrap(), vec!["screen 1 fe01/c"]);
        // The front end's side: a v5 node gets no sharing leg (503), a v6 node does.
        let (tx, mut rx) = mpsc::channel(16);
        let placement = Arc::new(Mutex::new(Placement {
            nodes: vec![NodeLink {
                tx: Some(tx),
                reported: 0,
                version: AV_VERSION,
            }],
            ..Placement::default()
        }));
        let mut remote = RemoteAv {
            placement: placement.clone(),
        };
        assert_eq!(remote.join_screen(1, "c", b"v=0").err(), Some(503));
        assert!(rx.try_recv().is_err());
        assert_eq!(remote.join(2, "c", b"v=0"), Ok(Answer::Later));
        assert!(matches!(rx.try_recv().unwrap(), Msg::AvJoin { leg: 2, .. }));
        placement.lock().unwrap().nodes[0].version = AS_VERSION;
        assert_eq!(remote.join_screen(3, "c", b"v=0"), Ok(Answer::Later));
        assert!(matches!(rx.try_recv().unwrap(), Msg::AsJoin { leg: 3, .. }));
    }

    /// A join the MCU answers later (its relayed candidates): the leg counts at once, the
    /// answer goes to the front end with the report; a failed one releases the leg.
    #[test]
    fn a_later_answer_follows_the_gathered_report() {
        let fake = Fake::default();
        let legs = Arc::new(AtomicU64::new(0));
        let mut w = Worker::new(fake.clone(), 3, legs.clone());
        let (a_tx, mut a) = mpsc::channel(16);
        w.on(Work::Open(1, "fe01".into(), a_tx));
        w.on(Work::Frame(1, join(7, "c", b"later")));
        assert!(a.try_recv().is_err(), "no answer before the report");
        assert_eq!(legs.load(Ordering::Relaxed), 1);
        w.on(Work::Gathered(1));
        let Msg::AvAnswer {
            leg,
            status: code,
            sdp,
        } = a.try_recv().unwrap()
        else {
            panic!()
        };
        assert_eq!((leg, code), (7, 200));
        assert!(sdp.0.ends_with(b"a=x-late\r\n"));
        assert_eq!(legs.load(Ordering::Relaxed), 1);
        // The second leg (MCU leg 2) fails at the end: 488, released.
        w.on(Work::Frame(1, join(8, "c", b"later")));
        w.on(Work::Gathered(2));
        assert_eq!(status(a.try_recv().unwrap()), (8, 488));
        assert_eq!(legs.load(Ordering::Relaxed), 1);
        assert!(fake.0.lock().unwrap().contains(&"leave 2".to_string()));
        // A report for a leg that left meanwhile answers nobody.
        w.on(Work::Frame(1, join(9, "c", b"later")));
        w.on(Work::Frame(1, Msg::AvLeave { leg: 9 }));
        w.on(Work::Gathered(3));
        assert!(a.try_recv().is_err());
        assert_eq!(legs.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_conference_stays_on_its_media_node() {
        let (tx, _rx) = mpsc::channel(16);
        let mut p = Placement {
            nodes: (0..2)
                .map(|_| NodeLink {
                    tx: Some(tx.clone()),
                    reported: 0,
                    version: proto::VERSION_MAX,
                })
                .collect(),
            ..Placement::default()
        };
        let place = |p: &mut Placement, leg: u64, conference: &str| {
            let (node, _) = p.pick(conference).unwrap();
            let conference = conference.into();
            p.legs.insert(
                leg,
                Placed {
                    node,
                    conference,
                    joining: false,
                },
            );
            node
        };
        let node_of = |p: &Placement, c: &str| p.pick(c).map(|(n, _)| n);
        // The least loaded node, then the conference's node.
        assert_eq!(place(&mut p, 1, "a"), 0);
        assert_eq!(place(&mut p, 2, "b"), 1);
        assert_eq!(place(&mut p, 3, "a"), 0);
        // What a node reports counts too (legs of other front ends).
        p.nodes[1].reported = 9;
        assert_eq!(place(&mut p, 4, "c"), 0);
        // Its last leg takes the conference off the node: "b" may go elsewhere now.
        p.legs.remove(&2);
        p.nodes[1].reported = 0;
        p.legs.insert(
            5,
            Placed {
                node: 0,
                conference: "d".into(),
                joining: false,
            },
        );
        assert_eq!(node_of(&p, "b"), Some(1));
        // A lost node: its legs, and its conferences go elsewhere next time.
        let mut lost = p.lost(0);
        lost.sort_unstable();
        assert_eq!(lost, vec![1, 3, 4, 5]);
        assert_eq!(node_of(&p, "a"), Some(1));
        p.nodes[1].tx = None;
        assert_eq!(node_of(&p, "a"), None);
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
            ToCore::AvLost(legs) if legs == [1] => {}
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
        let fake = Fake::default();
        // The listener's work goes through a tap: a refused link never opens.
        let (work_tx, mut tap) = mpsc::channel(64);
        let (seen_tx, work_rx) = mpsc::channel(64);
        let opened = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (o, closed) = (opened.clone(), Arc::new(tokio::sync::Notify::new()));
        let c = closed.clone();
        tokio::spawn(async move {
            while let Some(w) = tap.recv().await {
                match &w {
                    Work::Open(..) => o.store(true, Ordering::SeqCst),
                    Work::Closed(_) => c.notify_one(),
                    _ => {}
                }
                let _ = seen_tx.send(w).await;
            }
        });
        let _node = tokio::spawn(listen(
            Arc::new(node_cfg),
            Worker::new(fake.clone(), 10, Arc::new(AtomicU64::new(0))),
            work_tx,
            work_rx,
        ));
        let (core_tx, _core) = mpsc::channel(64);
        let mut av = start_front_end(Arc::new(cluster("fe01", port)), core_tx).unwrap();
        // The front end's first link ends on the media node without opening.
        tokio::time::timeout(Duration::from_secs(10), closed.notified())
            .await
            .expect("a link came and went");
        assert!(!opened.load(Ordering::SeqCst));
        assert_eq!(av.join(1, "c", b"v=0"), Err(503));
        assert!(fake.0.lock().unwrap().is_empty());
    }
}
