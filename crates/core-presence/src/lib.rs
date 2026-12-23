//! Enhanced presence server (sans-I/O): publications into containers, container membership,
//! self subscriptions, category subscriptions (single and batched) and the aggregation of the
//! `state` and `services` categories.
//!
//! Sources ([MS-PRES] 20250520 unless noted): §3.2.1 data model (p. 88), §3.2.5.1.2 processing
//! publications (pp. 89–91), §3.2.5.2/3.2.5.3 NOTIFY to self and category subscribers
//! (pp. 91–92), §3.2.5.4 errors (pp. 92–93), §3.2.5.5 endpoint/user deregistration (pp. 93–94),
//! §3.2.6.1 time-bounded instances (p. 94), §3.3.5 self SUBSCRIBE (pp. 96–98), §3.4.5 category
//! SUBSCRIBE (pp. 98–104), §3.5 container management, §3.8.5.1 state aggregation (pp. 116–125),
//! §3.8.5.2 services aggregation (pp. 125–129); formats §2.2.2.1–2.2.2.6 and the examples §4.2.1
//! (pp. 136–138), §4.4 (pp. 165–175), §4.5 (pp. 175–179).
//!
//! Observed on the wire (Skype for Business lab, what a client sees): a user's containers start
//! as 0 = `everyone`, 100 = `federated`, 200 = `sameEnterprise`; the others empty. This server
//! uses the same defaults so colleagues see each other's aggregated state (inference: SfB's
//! default privacy mode).
//!
//! Not implemented (documented gaps): BENOTIFY (NOTIFY is always used), PIDF/msrtc.pidf for
//! federated subscribers and the `legacyInterop` category (no federation), `workingHours`
//! extraction, calendar-driven aggregation details (meeting subject/location, time zone),
//! server publications of `contactCard`/`userProperties` from a directory, delegation beyond
//! storing the list.
//!
//! Security: a publisher can only publish, change containers and acknowledge subscribers for
//! itself (From = To = authenticated AOR, SRV-SR-03); category subscribers get only what the
//! publisher's containers grant them, never private categories (SRV-SR-08); every document is
//! parsed by the bounded reader; sizes, counts and dialogs are limited (SRV-SR-05, SRV-SR-07).

mod contacts;
mod dialogs;
pub mod sync;
mod xml;

use commscraft_core_auth::{normalise_aor, response, Random};
use commscraft_sip_msg::Message;
use commscraft_xml::{escape, xs_datetime, Element, Limits};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const NS_PUBLISH: &str = "http://schemas.microsoft.com/2006/09/sip/rich-presence";
pub const NS_CATEGORIES: &str = "http://schemas.microsoft.com/2006/09/sip/categories";
pub const NS_CONTAINERS: &str = "http://schemas.microsoft.com/2006/09/sip/containers";
pub const NS_ROAMING_SELF: &str = "http://schemas.microsoft.com/2006/09/sip/roaming-self";
pub const NS_SUBSCRIBERS: &str = "http://schemas.microsoft.com/2006/09/sip/presence-subscribers";
pub const NS_DELEGATES: &str = "http://schemas.microsoft.com/2007/09/sip/delegates";
pub const NS_BATCH: &str = "http://schemas.microsoft.com/2006/01/sip/batch-subscribe";
pub const NS_CONTAINER_MGMT: &str = "http://schemas.microsoft.com/2006/09/sip/container-management";
pub const NS_SET_SUBSCRIBERS: &str =
    "http://schemas.microsoft.com/2006/09/sip/presence-setsubscriber";
pub const NS_STATE: &str = "http://schemas.microsoft.com/2006/09/sip/state";
pub const NS_SERVICE: &str = "http://schemas.microsoft.com/2006/09/sip/service";

pub const EVENT_SELF: &str = "vnd-microsoft-roaming-self";
pub const EVENT_PRESENCE: &str = "presence";
pub const CT_PUBLISH: &str = "application/msrtc-category-publish+xml";
pub const CT_ROAMING_SELF: &str = "application/vnd-microsoft-roaming-self+xml";
pub const CT_CATEGORIES: &str = "application/msrtc-event-categories+xml";
pub const CT_BATCH: &str = "application/msrtc-adrl-categorylist+xml";
pub const CT_SET_CONTAINERS: &str = "application/msrtc-setcontainermembers+xml";
pub const CT_SET_SUBSCRIBERS: &str = "application/msrtc-presence-setsubscriber+xml";
pub const CT_FAULT: &str = "application/msrtc-fault+xml";
pub use contacts::{CT_CONTACTS, CT_SOAP, EVENT_CONTACTS};

/// Categories a client may publish (§2.2.2.7; `note` §2.2.2.1). Everything else is refused
/// (§3.2.5.1.2: the server SHOULD limit publications to registered category names).
const CLIENT_CATEGORIES: &[&str] = &[
    "state",
    "device",
    "note",
    "contactCard",
    "routing",
    "calendarData",
    "dndState",
    "linkedPICContacts",
    "roomSetting",
    "roomUpdate",
    "roomInvitation",
    "gcFilterSetting",
];
/// Categories only the owner sees (§1.3.1.2, p. 19; PR-04; persistent chat roaming data).
const PRIVATE: &[&str] = &[
    "routing",
    "mwi",
    "legacyInterop",
    "workingHours",
    "dndState",
    "linkedPICContacts",
    "roomSetting",
    "roomUpdate",
    "roomInvitation",
    "gcFilterSetting",
];
/// Containers whose state publications are aggregation input (§3.8.5.1.1).
const AGG_INPUT: [u32; 2] = [2, 3];
/// aggregateMachineState instance in container 2 (§3.8.5.1.2.7 table).
const AGG_MACHINE_INSTANCE: u32 = 0x1000_0000;
const OFFLINE: u32 = 18500;

#[derive(Debug, Clone)]
pub struct Config {
    pub domains: Vec<String>,
    pub fqdn: String,
    pub port: u16,
    /// Bytes of one publication's data (§3.2.5.1.2: SHOULD limit; 413).
    pub max_publication: usize,
    /// Bytes of all instances of one publisher (413).
    pub max_publisher: usize,
    /// Resources per category subscription (§3.4.5.1.3: SHOULD be bounded).
    pub max_resources: usize,
    /// Members per container.
    pub max_members: usize,
    /// Subscription duration granted at most (seconds).
    pub max_expires: u64,
    /// Subscribers kept per publisher.
    pub max_subscribers: usize,
    /// Contacts per user ([MS-SIP] 20170601 §3.7.1 `MaxNumberOfContacts`, p. 42).
    pub max_contacts: usize,
    /// Category subscription dialogs per endpoint (one per 100 contacts plus extra watches).
    pub max_category_dialogs: usize,
    /// Instances of one publisher, whatever their size (SRV-SR-40; 413 beyond).
    pub max_instances: usize,
    /// Subscription dialogs of one user over all its endpoints (SRV-SR-40; the oldest dialog
    /// ends). The registrar bounds the endpoints of a user as well; this bound holds on its
    /// own, whatever the registrar's setting.
    pub max_dialogs_per_user: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            domains: Vec::new(),
            fqdn: String::new(),
            port: 5061,
            max_publication: 16 * 1024,
            max_publisher: 256 * 1024,
            max_resources: 1000,
            max_members: 1000,
            max_expires: 43_200,
            max_subscribers: 5000,
            max_contacts: 1000,
            max_category_dialogs: 32,
            max_instances: 512,
            // 8 endpoints (the registrar's default) with a self, a contact list and 32
            // category dialogs each.
            max_dialogs_per_user: 8 * 34,
        }
    }
}

/// The authenticated endpoint a request comes from.
#[derive(Debug, Clone)]
pub struct Endpoint<'a> {
    pub aor: &'a str,
    pub epid: &'a str,
    /// `+sip.instance` UUID of the registration (the publications' `endpointId`), if registered.
    pub instance: Option<&'a str>,
}

/// A NOTIFY for the core to sign and send to the endpoint (`aor`, `epid`).
#[derive(Debug, Clone)]
pub struct Notify {
    pub aor: String,
    pub epid: String,
    pub msg: Message,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expire {
    Static,
    Endpoint(String),
    User,
    Time(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Instance {
    version: u32,
    expire: Expire,
    publish_time: u64,
    data: String,
}

type Key = (u32, String, u32);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Container {
    version: u32,
    /// (type, value)
    members: BTreeSet<(String, String)>,
}

#[derive(Debug, Clone, Default)]
struct Subscriber {
    acknowledged: bool,
    display: String,
}

#[derive(Debug, Clone)]
struct Publisher {
    containers: BTreeMap<u32, Container>,
    instances: BTreeMap<Key, Instance>,
    subscribers: BTreeMap<String, Subscriber>,
    subscribers_version: u32,
    delegates_version: u32,
}

impl Default for Publisher {
    /// A new publisher with the default containers (observed defaults, module docs).
    fn default() -> Self {
        Self::new()
    }
}

impl Publisher {
    fn new() -> Self {
        let mut containers = BTreeMap::new();
        for id in [0u32, 1, 2, 3, 100, 200, 300, 400, 32000] {
            containers.insert(id, Container::default());
        }
        for (id, kind) in [
            (0u32, "everyone"),
            (100, "federated"),
            (200, "sameEnterprise"),
        ] {
            if let Some(c) = containers.get_mut(&id) {
                c.members.insert((kind.to_string(), String::new()));
            }
        }
        Self {
            containers,
            instances: BTreeMap::new(),
            subscribers: BTreeMap::new(),
            subscribers_version: 0,
            delegates_version: 0,
        }
    }

    fn size(&self) -> usize {
        self.instances.values().map(|i| i.data.len()).sum()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Scope {
    Categories,
    Containers,
    Subscribers,
    Delegates,
}

#[derive(Debug, Clone)]
enum Kind {
    SelfSub(BTreeSet<Scope>),
    /// publisher AOR → category → resolved container (None: null entry).
    Category(BTreeMap<String, BTreeMap<String, Option<u32>>>),
    /// The roaming contact list ([MS-SIP] §3.7).
    Contacts,
}

#[derive(Debug, Clone)]
struct Dialog {
    aor: String,
    epid: String,
    call_id: String,
    /// Our tag (To of the SUBSCRIBE, From of the NOTIFY).
    local_tag: String,
    remote_tag: String,
    /// The subscriber's Contact (GRUU) and the From/To URIs.
    target: String,
    cseq: u32,
    expires_at: u64,
    kind: Kind,
}

/// Why a presence request was refused (for audit and tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    NotSelf,
    BadDocument,
    Forbidden,
    Conflict,
    TooLarge,
    NotRegistered,
    NoDialog,
}

pub struct Presence {
    cfg: Config,
    publishers: HashMap<String, Publisher>,
    books: HashMap<String, contacts::Book>,
    dialogs: dialogs::Dialogs,
    /// Publishers whose subscriber list grew since the last tick: their self subscriptions get
    /// one NOTIFY per tick, not one per new watcher ([RFC 6665] §4.2.2, p. 21: sending is
    /// "subject to … throttling considerations"; the document is the full list, so the last
    /// one carries every change).
    subscribers_changed: BTreeSet<String>,
    /// Cluster (plan §5): which users are at home here; others are replicas kept current by
    /// their home node ([`sync`]).
    local: Option<sync::IsLocal>,
    sync: sync::State,
    next: u64,
    /// The time of the request or tick being processed.
    now: u64,
    /// SRV-SR-40: subscriber list entries each user caused (at most `max_contacts`).
    listed: HashMap<String, usize>,
    /// SRV-SR-40: requests refused or cut back by a budget, per budget.
    refused: BTreeMap<&'static str, u64>,
}

/// SRV-SR-40: what presence holds, and how often a budget refused something.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Usage {
    pub publishers: usize,
    pub instances: usize,
    pub dialogs: usize,
    pub subscriber_entries: usize,
    pub contact_books: usize,
    /// Budget → requests refused or cut back.
    pub refused: BTreeMap<&'static str, u64>,
}

/// Most containers of one publisher (the defaults are 9; more are rare).
pub const MAX_CONTAINERS: usize = 64;
/// Most subscriber list additions waiting for other nodes.
const MAX_SUBSCRIBER_ADDS: usize = 10_000;

fn limits() -> Limits {
    Limits {
        max_input: 128 * 1024,
        max_depth: 24,
        max_attributes: 32,
        max_name_len: 128,
        max_nodes: 20_000,
    }
}

fn media_type(req: &Message) -> String {
    req.header_values("Content-Type")
        .next()
        .and_then(|v| v.split(';').next())
        .map(|v| v.trim().to_ascii_lowercase())
        .unwrap_or_default()
}

fn event(req: &Message) -> String {
    req.header_values("Event")
        .next()
        .and_then(|v| v.split(';').next())
        .map(|v| v.trim().to_ascii_lowercase())
        .unwrap_or_default()
}

/// A SUBSCRIBE this server answers itself.
pub fn is_subscribe(req: &Message) -> bool {
    let e = event(req);
    e == EVENT_SELF || e == EVENT_PRESENCE || e == EVENT_CONTACTS
}

/// A SERVICE this server answers itself.
pub fn is_service(req: &Message) -> bool {
    matches!(
        media_type(req).as_str(),
        CT_PUBLISH | CT_SET_CONTAINERS | CT_SET_SUBSCRIBERS | CT_SOAP
    )
}

fn token_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn norm_endpoint(id: &str) -> String {
    id.trim_matches(|c| c == '{' || c == '}')
        .to_ascii_lowercase()
        .replace('-', "")
}

fn expire_text(e: &Expire) -> &'static str {
    match e {
        Expire::Static => "static",
        Expire::Endpoint(_) => "endpoint",
        Expire::User => "user",
        Expire::Time(_) => "time",
    }
}

fn time(t: u64) -> String {
    xs_datetime(t).unwrap_or_default()
}

fn domain_of(aor: &str) -> &str {
    aor.rsplit_once('@').map_or("", |(_, d)| d)
}

/// Availability of a state document and whether it is a machineState etc.
struct StateDoc {
    kind: String,
    availability: Option<u32>,
    manual: bool,
    start: Option<u64>,
    /// `endpointLocation` text (§2.2.2.7.1).
    location: Option<String>,
    activities: Vec<(String, Option<u32>, Option<u32>)>,
}

fn parse_state(data: &str) -> Option<StateDoc> {
    let e = commscraft_xml::parse(data, &limits()).ok()?;
    if e.name != "state" {
        return None;
    }
    let kind = e
        .attributes
        .iter()
        .find(|a| a.name.ends_with(":type") || a.name == "type")
        .map(|a| a.value.clone())
        .unwrap_or_default();
    let availability = e
        .child("availability")
        .and_then(|a| a.text().trim().parse().ok());
    let mut activities = Vec::new();
    for a in e.children_named("activity") {
        let token = a
            .attr("token")
            .map(str::to_string)
            .or_else(|| a.child("custom").map(|c| c.text()));
        if let Some(t) = token.filter(|t| !t.is_empty()) {
            let n = |k: &str| a.attr(k).and_then(|v| v.parse().ok());
            activities.push((t, n("minAvailability"), n("maxAvailability")));
        }
    }
    Some(StateDoc {
        kind,
        availability,
        manual: e.attr("manual") == Some("true"),
        start: e
            .attr("startTime")
            .and_then(commscraft_xml::parse_xs_datetime),
        location: e.child("endpointLocation").map(|l| l.text()),
        activities,
    })
}

impl Presence {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            publishers: HashMap::new(),
            books: HashMap::new(),
            dialogs: dialogs::Dialogs::default(),
            subscribers_changed: BTreeSet::new(),
            local: None,
            sync: sync::State::default(),
            next: 1,
            now: 0,
            listed: HashMap::new(),
            refused: BTreeMap::new(),
        }
    }

    pub fn dialogs(&self) -> usize {
        self.dialogs.len()
    }

    /// SRV-SR-40: the state held and the budget refusals so far.
    pub fn usage(&self) -> Usage {
        Usage {
            publishers: self.publishers.len(),
            instances: self.publishers.values().map(|p| p.instances.len()).sum(),
            dialogs: self.dialogs.len(),
            subscriber_entries: self.publishers.values().map(|p| p.subscribers.len()).sum(),
            contact_books: self.books.len(),
            refused: self.refused.clone(),
        }
    }

    fn over_budget(&mut self, budget: &'static str) {
        let n = self.refused.entry(budget).or_insert(0);
        *n = n.saturating_add(1);
    }

    /// Adds `subscriber` to the subscriber list of `publisher` (at home here) within the
    /// budgets: `max_subscribers` per list, `max_contacts` lists per subscriber (SRV-SR-40).
    pub(crate) fn list_subscriber(&mut self, publisher: &str, subscriber: &str) {
        let max = self.cfg.max_subscribers;
        let max_lists = self.cfg.max_contacts;
        let listed = self.listed.get(subscriber).copied().unwrap_or(0);
        if self
            .publishers
            .get(publisher)
            .is_some_and(|p| p.subscribers.contains_key(subscriber))
        {
            return;
        }
        let full = self
            .publishers
            .get(publisher)
            .is_some_and(|p| p.subscribers.len() >= max);
        if full || listed >= max_lists {
            self.over_budget(if full { "subscribers" } else { "listed" });
            return;
        }
        let p = self.publisher(publisher);
        p.subscribers
            .insert(subscriber.to_string(), Subscriber::default());
        p.subscribers_version = p.subscribers_version.saturating_add(1);
        self.subscribers_changed.insert(publisher.to_string());
        self.listed
            .insert(subscriber.to_string(), listed.saturating_add(1));
    }

    fn ours(&self, aor: &str) -> bool {
        let d = domain_of(aor);
        self.cfg.domains.iter().any(|x| x.eq_ignore_ascii_case(d))
    }

    fn publisher(&mut self, aor: &str) -> &mut Publisher {
        self.publishers.entry(aor.to_string()).or_default()
    }

    fn reply(req: &Message, code: u16, reason: &str, rng: &mut dyn Random) -> Message {
        let tag = format!("{:08X}{:08X}", rng.next_u32(), rng.next_u32());
        let mut m = response(req, code, reason, Some(&tag));
        m.push_header("Server", "RTC/4.0");
        m
    }

    // ----- publication ----------------------------------------------------------------------

    /// SERVICE: publish, setContainerMembers or setSubscribers.
    pub fn service(
        &mut self,
        req: &Message,
        ep: &Endpoint<'_>,
        now: u64,
        rng: &mut dyn Random,
    ) -> (Message, Vec<Notify>, Option<Refusal>) {
        self.now = now;
        let to = req.to().ok().flatten().and_then(|t| normalise_aor(&t.uri));
        // §3.2.5.4: From and To identical (the core already bound From to the SA).
        if to.as_deref() != Some(ep.aor) {
            return (
                Self::reply(req, 403, "Forbidden", rng),
                Vec::new(),
                Some(Refusal::NotSelf),
            );
        }
        let body = std::str::from_utf8(&req.body).unwrap_or("");
        if body.trim().is_empty() {
            return (
                Self::reply(req, 400, "Bad Request", rng),
                Vec::new(),
                Some(Refusal::BadDocument),
            );
        }
        let Ok(doc) = commscraft_xml::parse(body, &limits()) else {
            return (
                Self::reply(req, 400, "Bad Request", rng),
                Vec::new(),
                Some(Refusal::BadDocument),
            );
        };
        let result = match media_type(req).as_str() {
            CT_PUBLISH => self.publish(&doc, ep, now).map(roaming),
            CT_SET_CONTAINERS => self.set_containers(&doc, ep, now).map(roaming),
            CT_SET_SUBSCRIBERS => self.set_subscribers(&doc, ep).map(roaming),
            CT_SOAP => self.edit_contacts(&doc, ep),
            _ => Err((415, Refusal::BadDocument, None)),
        };
        match result {
            Ok((body, notifies)) => {
                let mut m = Self::reply(req, 200, "OK", rng);
                if let Some((ct, b)) = body {
                    m.push_header("Content-Type", ct);
                    m.body = b.into_bytes();
                }
                (m, notifies, None)
            }
            Err((code, why, fault)) => {
                let reason = match code {
                    403 => "Forbidden",
                    404 => "Not Found",
                    409 => "Conflict",
                    413 => "Request Entity Too Large",
                    488 => "Not Acceptable Here",
                    _ => "Bad Request",
                };
                let mut m = Self::reply(req, code, reason, rng);
                if let Some(f) = fault {
                    m.push_header("Content-Type", CT_FAULT);
                    m.body = f.into_bytes();
                }
                (m, Vec::new(), Some(why))
            }
        }
    }

    #[allow(clippy::type_complexity)]
    fn publish(
        &mut self,
        doc: &Element,
        ep: &Endpoint<'_>,
        now: u64,
    ) -> Result<(Option<String>, Vec<Notify>), (u16, Refusal, Option<String>)> {
        let bad = || (400, Refusal::BadDocument, None);
        if doc.name != "publish" || doc.namespace.as_deref() != Some(NS_PUBLISH) {
            return Err(bad());
        }
        let pubs = doc.child("publications").ok_or_else(bad)?;
        if pubs.attr("uri").and_then(normalise_aor).as_deref() != Some(ep.aor) {
            return Err(bad());
        }
        let mut publisher = self
            .publishers
            .get(ep.aor)
            .cloned()
            .unwrap_or_else(Publisher::new);
        let mut seen = BTreeSet::new();
        let mut conflicts = Vec::new();
        let mut changed: BTreeSet<(u32, String)> = BTreeSet::new();
        for (index, p) in pubs.children_named("publication").enumerate() {
            let category = p.attr("categoryName").ok_or_else(bad)?.to_string();
            let num = |k: &str| p.attr(k).and_then(|v| v.parse::<u32>().ok());
            let (Some(instance), Some(container), Some(version)) =
                (num("instance"), num("container"), num("version"))
            else {
                return Err(bad());
            };
            if !token_ok(&category, 64) {
                return Err(bad());
            }
            if !CLIENT_CATEGORIES.contains(&category.as_str()) {
                return Err((403, Refusal::Forbidden, None));
            }
            if !seen.insert((container, category.clone(), instance)) {
                return Err(bad());
            }
            let expires = p
                .attr("expires")
                .map(|v| v.parse::<u64>().map_err(|_| bad()))
                .transpose()?;
            let expire = match p.attr("expireType").unwrap_or("static") {
                "static" => Expire::Static,
                "user" => Expire::User,
                "endpoint" => {
                    let id = p
                        .attr("endpointId")
                        .map(norm_endpoint)
                        .or_else(|| ep.instance.map(norm_endpoint));
                    match (id, ep.instance) {
                        (Some(id), Some(own)) if id == norm_endpoint(own) => Expire::Endpoint(id),
                        (_, None) => return Err((488, Refusal::NotRegistered, None)),
                        _ => return Err((403, Refusal::Forbidden, None)),
                    }
                }
                "time" => match expires {
                    Some(e) => Expire::Time(now.saturating_add(e)),
                    None => return Err(bad()),
                },
                _ => return Err(bad()),
            };
            let key = (container, category.clone(), instance);
            let current = publisher.instances.get(&key).map_or(0, |i| i.version);
            if current != version {
                conflicts.push((index + 1, version, current, p));
                continue;
            }
            if expires == Some(0) {
                if publisher.instances.remove(&key).is_some() {
                    changed.insert((container, category));
                }
                continue;
            }
            let data = match p.elements().next() {
                Some(e) => xml::write(e).ok_or_else(bad)?,
                None => String::new(),
            };
            if data.len() > self.cfg.max_publication {
                return Err((413, Refusal::TooLarge, None));
            }
            publisher.containers.entry(container).or_default();
            publisher.instances.insert(
                key,
                Instance {
                    version: version.saturating_add(1),
                    expire,
                    publish_time: now,
                    data,
                },
            );
            changed.insert((container, category));
        }
        if !conflicts.is_empty() {
            // §3.2.5.4, §2.2.2.2.3: all publications fail; WrongDelta with curVersion.
            let mut f =
                String::from("<Fault><Faultcode>Client.BadCall.WrongDelta</Faultcode><details>");
            for (index, version, cur, p) in conflicts {
                let data = p.elements().next().and_then(xml::write).unwrap_or_default();
                f.push_str(&format!(
                    "<operation index=\"{index}\" version=\"{version}\" curVersion=\"{cur}\">{data}</operation>"
                ));
            }
            f.push_str("</details></Fault>");
            return Err((409, Refusal::Conflict, Some(f)));
        }
        if publisher.size() > self.cfg.max_publisher {
            return Err((413, Refusal::TooLarge, None));
        }
        // SRV-SR-40: the number of instances and containers counts as well, not only bytes.
        if publisher.instances.len() > self.cfg.max_instances
            || publisher.containers.len() > MAX_CONTAINERS
        {
            self.over_budget("instances");
            return Err((413, Refusal::TooLarge, None));
        }
        let aggregate = changed.iter().any(|(c, cat)| {
            (cat == "state" && AGG_INPUT.contains(c)) || (*c == 2 && cat == "device")
        });
        self.publishers.insert(ep.aor.to_string(), publisher);
        if aggregate {
            changed.extend(self.aggregate(ep.aor, now));
        }
        // The 200 carries every instance of each modified (container, category) (§3.2.5.1.2).
        let reply = self.categories_self(ep.aor, Some(&changed));
        let mut notifies = self.notify_self(ep.aor, Some(&changed), Scope::Categories);
        notifies.extend(self.notify_watchers(ep.aor, &changed));
        Ok((Some(reply), notifies))
    }

    /// The roaming-self document with the instances of `only` (all if `None`).
    fn categories_self(&self, aor: &str, only: Option<&BTreeSet<(u32, String)>>) -> String {
        let mut b = format!(
            "<roamingData xmlns=\"{NS_ROAMING_SELF}\"><categories xmlns=\"{NS_CATEGORIES}\" uri=\"{}\">",
            escape(aor)
        );
        b.push_str(&self.category_elements(aor, only));
        b.push_str("</categories></roamingData>");
        b
    }

    fn category_elements(&self, aor: &str, only: Option<&BTreeSet<(u32, String)>>) -> String {
        let mut b = String::new();
        let Some(p) = self.publishers.get(aor) else {
            return b;
        };
        for ((container, category, instance), i) in &p.instances {
            if only.is_some_and(|o| !o.contains(&(*container, category.clone()))) {
                continue;
            }
            let expiry = match &i.expire {
                Expire::Time(t) => format!(" expires=\"{}\"", t.saturating_sub(i.publish_time)),
                Expire::Endpoint(id) => format!(" endpointId=\"{}\"", escape(id)),
                _ => String::new(),
            };
            b.push_str(&format!(
                "<category name=\"{}\" instance=\"{instance}\" publishTime=\"{}\" container=\"{container}\" version=\"{}\" expireType=\"{}\"{expiry}>{}</category>",
                escape(category),
                time(i.publish_time),
                i.version,
                expire_text(&i.expire),
                i.data
            ));
        }
        // Deleted instances of a modified (container, category): an empty element tells the
        // self subscriber the set is now empty (inference from "complete set").
        if let Some(only) = only {
            for (container, category) in only {
                let any = p
                    .instances
                    .keys()
                    .any(|(c, n, _)| c == container && n == category);
                if !any {
                    b.push_str(&format!(
                        "<category name=\"{}\" container=\"{container}\"/>",
                        escape(category)
                    ));
                }
            }
        }
        b
    }

    // ----- aggregation (§3.8.5) ----------------------------------------------------------------

    /// Recomputes `state` and `services`; returns the changed (container, category) pairs.
    fn aggregate(&mut self, aor: &str, now: u64) -> BTreeSet<(u32, String)> {
        let mut changed = BTreeSet::new();
        let Some(p) = self.publishers.get_mut(aor) else {
            return changed;
        };
        // machineState instances of container 2 (endpoint-bound only, §3.8.5.1.2.1).
        let machines: Vec<(u32, u64, String, Option<String>)> = p
            .instances
            .iter()
            .filter(|((c, n, _), i)| {
                *c == 2 && n == "state" && matches!(i.expire, Expire::Endpoint(_))
            })
            .filter_map(|(_, i)| {
                let s = parse_state(&i.data)?;
                (s.kind == "machineState").then_some(())?;
                let id = match &i.expire {
                    Expire::Endpoint(id) => id.clone(),
                    _ => String::new(),
                };
                Some((
                    s.availability.unwrap_or(OFFLINE),
                    i.publish_time,
                    id,
                    s.location,
                ))
            })
            .collect();
        let most_active = machines
            .iter()
            .min_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)))
            .cloned();
        let machine_avail = most_active.as_ref().map_or(OFFLINE, |m| m.0);
        // §3.8.5.1.2.6: the location of the aggregateMachineState (the most active machine).
        let location = most_active
            .as_ref()
            .and_then(|m| m.3.as_deref())
            .filter(|l| !l.trim().is_empty())
            .map(|l| format!("<endpointLocation>{}</endpointLocation>", escape(l)))
            .unwrap_or_default();
        let any_machine = !machines.is_empty();
        let (instance, expire) = if any_machine {
            (1u32, Expire::User)
        } else {
            (0u32, Expire::Static)
        };
        for input in AGG_INPUT {
            // §3.8.5.1.2.2: states of the container without machine/aggregate types.
            let mut states: Vec<(StateDoc, u64)> = p
                .instances
                .iter()
                .filter(|((c, n, _), _)| *c == input && n == "state")
                .filter_map(|(_, i)| Some((parse_state(&i.data)?, i.publish_time)))
                .filter(|(s, _)| {
                    !matches!(
                        s.kind.as_str(),
                        "machineState" | "aggregateMachineState" | "aggregateState"
                    )
                })
                .collect();
            let age = |s: &StateDoc, t: u64| s.start.unwrap_or(t);
            if let Some(newest_manual) = states
                .iter()
                .filter(|(s, _)| s.manual)
                .map(|(s, t)| age(s, *t))
                .max()
            {
                states.retain(|(s, t)| age(s, *t) >= newest_manual);
            }
            let mut availability = states
                .iter()
                .filter_map(|(s, _)| s.availability)
                .chain(std::iter::once(machine_avail))
                .max()
                .unwrap_or(OFFLINE);
            if (4500..6000).contains(&machine_avail) && (6000..7500).contains(&availability) {
                availability += 1500;
            }
            // §3.8.5.1.2.3: the activity with the highest minAvailability that fits.
            let activity = states
                .iter()
                .flat_map(|(s, t)| s.activities.iter().map(move |a| (a, age(s, *t))))
                .filter(|((_, min, max), _)| {
                    min.is_none_or(|m| availability >= m) && max.is_none_or(|m| availability <= m)
                })
                .max_by(|((_, a, _), ta), ((_, b, _), tb)| a.cmp(b).then(ta.cmp(tb)))
                .map(|((t, _, _), _)| t.clone());
            let outputs: &[u32] = if input == 2 {
                &[2, 100, 200, 400]
            } else {
                &[3, 300]
            };
            for out in outputs {
                let token = match (*out, &activity) {
                    (100, _) | (_, None) => String::new(),
                    (_, Some(t)) => format!("<activity token=\"{}\"/>", escape(t)),
                };
                // Container 100 gets the availability only (§3.8.5.1.2.7 table); the location
                // only below 12000 (§3.8.5.1.2.6).
                let place = if *out == 100 || availability >= 12000 {
                    ""
                } else {
                    location.as_str()
                };
                let data = format!(
                    "<state xmlns=\"{NS_STATE}\" xmlns:xsi=\"{}\" manual=\"false\" xsi:type=\"aggregateState\"><availability>{availability}</availability>{token}{place}</state>",
                    xml::NS_XSI
                );
                let other = if instance == 1 { 0 } else { 1 };
                if p.instances.remove(&(*out, "state".into(), other)).is_some() {
                    changed.insert((*out, "state".to_string()));
                }
                if put(
                    p,
                    (*out, "state".into(), instance),
                    expire.clone(),
                    data,
                    now,
                ) {
                    changed.insert((*out, "state".to_string()));
                }
            }
        }
        // aggregateMachineState in container 2.
        let key = (2u32, "state".to_string(), AGG_MACHINE_INSTANCE);
        let data = format!(
            "<state xmlns=\"{NS_STATE}\" xmlns:xsi=\"{}\" manual=\"false\" xsi:type=\"aggregateMachineState\"><availability>{machine_avail}</availability>{location}</state>",
            xml::NS_XSI
        );
        if put(p, key, Expire::User, data, now) {
            changed.insert((2, "state".to_string()));
        }
        // §3.8.5.2: services from the device instances of container 2.
        let machine_of: HashMap<String, (u32, u64)> = machines
            .iter()
            .map(|(a, t, id, _)| (id.clone(), (*a, *t)))
            .collect();
        let (own, others) = services(p, &machine_of);
        for (out, doc) in [
            (2u32, own.clone()),
            (100, others.clone()),
            (200, others.clone()),
            (300, others.clone()),
            (400, others),
        ] {
            let key = (out, "services".to_string(), 0);
            match doc {
                Some(d) => {
                    if put(p, key, Expire::User, d, now) {
                        changed.insert((out, "services".to_string()));
                    }
                }
                None => {
                    if p.instances.remove(&key).is_some() {
                        changed.insert((out, "services".to_string()));
                    }
                }
            }
        }
        changed
    }

    // ----- containers (§3.5) -------------------------------------------------------------------

    #[allow(clippy::type_complexity)]
    fn set_containers(
        &mut self,
        doc: &Element,
        ep: &Endpoint<'_>,
        now: u64,
    ) -> Result<(Option<String>, Vec<Notify>), (u16, Refusal, Option<String>)> {
        let bad = || (400, Refusal::BadDocument, None);
        if doc.name != "setContainerMembers" || doc.namespace.as_deref() != Some(NS_CONTAINER_MGMT)
        {
            return Err(bad());
        }
        let max_members = self.cfg.max_members;
        let mut p = self
            .publishers
            .get(ep.aor)
            .cloned()
            .unwrap_or_else(Publisher::new);
        let mut touched = Vec::new();
        for c in doc.children_named("container") {
            let id: u32 = c.attr("id").and_then(|v| v.parse().ok()).ok_or_else(bad)?;
            let version: u32 = c
                .attr("version")
                .and_then(|v| v.parse().ok())
                .ok_or_else(bad)?;
            // Container 0 cannot be changed (PR-20, §2.2.2.5.2).
            if id == 0 {
                return Err((403, Refusal::Forbidden, None));
            }
            let entry = p.containers.entry(id).or_default();
            if entry.version != version {
                let f = format!(
                    "<Fault><Faultcode>Client.BadCall.WrongDelta</Faultcode><details><operation index=\"1\" version=\"{version}\" curVersion=\"{}\"/></details></Fault>",
                    entry.version
                );
                return Err((409, Refusal::Conflict, Some(f)));
            }
            for m in c.children_named("member") {
                let kind = m.attr("type").ok_or_else(bad)?;
                let value = m.attr("value").unwrap_or("");
                let value = match kind {
                    // Example §4.3: `value="user@domain"` without scheme; stored as the AOR.
                    "user" => normalise_aor(&format!("sip:{}", value.trim_start_matches("sip:")))
                        .ok_or_else(bad)?,
                    "domain" if !value.is_empty() && value.len() <= 255 => {
                        value.to_ascii_lowercase()
                    }
                    "everyone" | "sameEnterprise" | "federated" | "publicCloud"
                        if value.is_empty() =>
                    {
                        String::new()
                    }
                    _ => return Err(bad()),
                };
                match m.attr("action") {
                    Some("add") => {
                        entry.members.insert((kind.to_string(), value));
                    }
                    // The prose says "delete", the schema and example "remove" (K-PR, file 07).
                    Some("remove" | "delete") => {
                        entry.members.remove(&(kind.to_string(), value));
                    }
                    _ => return Err(bad()),
                }
            }
            if entry.members.len() > max_members {
                return Err((413, Refusal::TooLarge, None));
            }
            entry.version = entry.version.saturating_add(1);
            touched.push(id);
        }
        if p.containers.len() > MAX_CONTAINERS {
            self.over_budget("containers");
            return Err((413, Refusal::TooLarge, None));
        }
        self.publishers.insert(ep.aor.to_string(), p);
        self.mark_changed(ep.aor);
        let _ = now;
        let mut notifies = self.notify_self(ep.aor, None, Scope::Containers);
        // Membership changes move category subscribers between containers (§3.2.5.3).
        let all: BTreeSet<(u32, String)> = self
            .publishers
            .get(ep.aor)
            .map(|p| {
                p.instances
                    .keys()
                    .map(|(c, n, _)| (*c, n.clone()))
                    .collect()
            })
            .unwrap_or_default();
        notifies.extend(self.notify_watchers(ep.aor, &all));
        Ok((None, notifies))
    }

    #[allow(clippy::type_complexity)]
    fn set_subscribers(
        &mut self,
        doc: &Element,
        ep: &Endpoint<'_>,
    ) -> Result<(Option<String>, Vec<Notify>), (u16, Refusal, Option<String>)> {
        let bad = || (400, Refusal::BadDocument, None);
        if doc.name != "setSubscribers" || doc.namespace.as_deref() != Some(NS_SET_SUBSCRIBERS) {
            return Err(bad());
        }
        let p = self.publisher(ep.aor);
        for s in doc.children_named("subscriber") {
            let uri = s
                .attr("user")
                .and_then(|u| normalise_aor(&format!("sip:{}", u.trim_start_matches("sip:"))))
                .ok_or_else(bad)?;
            if s.attr("acknowledged") == Some("true") {
                if let Some(e) = p.subscribers.get_mut(&uri) {
                    e.acknowledged = true;
                }
            }
        }
        p.subscribers_version = p.subscribers_version.saturating_add(1);
        Ok((None, self.notify_self(ep.aor, None, Scope::Subscribers)))
    }

    // ----- subscriptions ---------------------------------------------------------------------

    /// SUBSCRIBE for `vnd-microsoft-roaming-self` or `presence`.
    pub fn subscribe(
        &mut self,
        req: &Message,
        ep: &Endpoint<'_>,
        now: u64,
        rng: &mut dyn Random,
    ) -> (Message, Vec<Notify>, Option<Refusal>) {
        self.now = now;
        let expires = req
            .expires()
            .ok()
            .flatten()
            .and_then(|e| e.trim().parse::<u64>().ok())
            .unwrap_or(self.cfg.max_expires)
            .min(self.cfg.max_expires);
        let to = req.to().ok().flatten();
        let to_tag = to.as_ref().and_then(|t| t.param("tag")).map(str::to_string);
        let call_id = req.call_id().ok().flatten().unwrap_or("").to_string();
        // An existing dialog: refresh, change or end it.
        let existing = to_tag.as_ref().and_then(|tag| {
            self.dialogs
                .of_user(ep.aor)
                .find(|(_, d)| d.call_id == call_id && d.local_tag == *tag && d.epid == ep.epid)
                .map(|(id, _)| id)
        });
        if to_tag.is_some() && existing.is_none() {
            return (
                Self::reply(req, 481, "Call/Transaction Does Not Exist", rng),
                Vec::new(),
                Some(Refusal::NoDialog),
            );
        }
        if ep.instance.is_none() {
            // §3.3.5.3, §3.4.5.3: SHOULD 401 when the endpoint is not registered.
            return (
                Self::reply(req, 401, "Unauthorized", rng),
                Vec::new(),
                Some(Refusal::NotRegistered),
            );
        }
        let body = std::str::from_utf8(&req.body).unwrap_or("");
        let doc = if body.trim().is_empty() {
            None
        } else {
            match commscraft_xml::parse(body, &limits()) {
                Ok(d) => Some(d),
                Err(_) => {
                    return (
                        Self::reply(req, 400, "Bad Request", rng),
                        Vec::new(),
                        Some(Refusal::BadDocument),
                    )
                }
            }
        };
        let e = event(req);
        if e == EVENT_CONTACTS {
            self.contacts_subscribe(req, ep, existing, expires, now, rng)
        } else if e == EVENT_SELF {
            self.self_subscribe(req, ep, doc.as_ref(), existing, expires, now, rng)
        } else {
            self.category_subscribe(req, ep, doc.as_ref(), existing, expires, now, rng)
        }
    }

    fn new_dialog(
        &mut self,
        req: &Message,
        ep: &Endpoint<'_>,
        kind: Kind,
        expires: u64,
        now: u64,
        rng: &mut dyn Random,
    ) -> Option<u64> {
        let from = req.from().ok().flatten()?;
        let remote_tag = from.param("tag")?.to_string();
        let target = req
            .name_addrs("Contact")
            .ok()
            .and_then(|c| c.into_iter().next())
            .map(|c| c.uri)?;
        // One self and one contact list dialog per endpoint (§3.3.5.1: the older one ends);
        // category dialogs (one per batch) are bounded per endpoint, the oldest ends.
        let call_id = req.call_id().ok().flatten().unwrap_or("").to_string();
        let single = |k: &Kind| {
            matches!(
                (k, &kind),
                (Kind::SelfSub(_), Kind::SelfSub(_)) | (Kind::Contacts, Kind::Contacts)
            )
        };
        let older: Vec<u64> = self
            .dialogs
            .of_user(ep.aor)
            .filter(|(_, d)| d.epid == ep.epid && single(&d.kind) && d.call_id != call_id)
            .map(|(id, _)| id)
            .collect();
        for id in older {
            self.dialogs.remove(&id);
        }
        if matches!(kind, Kind::Category(_)) {
            let mut mine: Vec<u64> = self
                .dialogs
                .of_user(ep.aor)
                .filter(|(_, d)| d.epid == ep.epid && matches!(d.kind, Kind::Category(_)))
                .map(|(id, _)| id)
                .collect();
            mine.sort_unstable();
            let excess = (mine.len() + 1).saturating_sub(self.cfg.max_category_dialogs.max(1));
            for id in mine.into_iter().take(excess) {
                self.dialogs.remove(&id);
            }
        }
        // SRV-SR-40: the user's dialogs over all endpoints; the oldest end.
        let mut all: Vec<u64> = self.dialogs.of_user(ep.aor).map(|(id, _)| id).collect();
        let excess = (all.len() + 1).saturating_sub(self.cfg.max_dialogs_per_user.max(1));
        if excess > 0 {
            self.over_budget("dialogs per user");
            all.sort_unstable();
            for id in all.into_iter().take(excess) {
                self.dialogs.remove(&id);
            }
        }
        let id = self.next;
        self.next = self.next.wrapping_add(1).max(1);
        self.dialogs.insert(
            id,
            Dialog {
                aor: ep.aor.to_string(),
                epid: ep.epid.to_string(),
                call_id: req.call_id().ok().flatten()?.to_string(),
                local_tag: format!("{:08X}{:08X}", rng.next_u32(), rng.next_u32()),
                remote_tag,
                target,
                cseq: 1,
                expires_at: now.saturating_add(expires),
                kind,
            },
        );
        Some(id)
    }

    fn ok(&self, req: &Message, dialog: Option<&Dialog>, event: &str, expires: u64) -> Message {
        let tag = dialog.map_or("", |d| d.local_tag.as_str());
        self.ok_with_tag(req, tag, event, expires)
    }

    fn ok_with_tag(&self, req: &Message, tag: &str, event: &str, expires: u64) -> Message {
        let tag = (!tag.is_empty()).then_some(tag);
        let mut m = response(req, 200, "OK", tag);
        m.push_header("Server", "RTC/4.0");
        m.push_header(
            "Contact",
            &format!("<sip:{}:{};transport=tls>", self.cfg.fqdn, self.cfg.port),
        );
        m.push_header("Expires", &expires.to_string());
        m.push_header("Event", event);
        let state = if expires == 0 {
            "terminated;reason=timeout".to_string()
        } else {
            format!("active;expires={expires}")
        };
        m.push_header("subscription-state", &state);
        m.push_header(
            "ms-piggyback-cseq",
            &req.cseq()
                .ok()
                .flatten()
                .map_or(1, |c| c.number)
                .to_string(),
        );
        m.push_header("Supported", "ms-piggyback-first-notify");
        m
    }

    #[allow(clippy::too_many_arguments)]
    fn self_subscribe(
        &mut self,
        req: &Message,
        ep: &Endpoint<'_>,
        doc: Option<&Element>,
        existing: Option<u64>,
        expires: u64,
        now: u64,
        rng: &mut dyn Random,
    ) -> (Message, Vec<Notify>, Option<Refusal>) {
        // §3.3.5.3: From = To; a body is a roamingList.
        let to = req.to().ok().flatten().and_then(|t| normalise_aor(&t.uri));
        if to.as_deref() != Some(ep.aor) {
            let code = if to
                .as_deref()
                .is_some_and(|t| self.publishers.contains_key(t))
            {
                400
            } else {
                404
            };
            return (
                Self::reply(
                    req,
                    code,
                    if code == 400 {
                        "Bad Request"
                    } else {
                        "Not Found"
                    },
                    rng,
                ),
                Vec::new(),
                Some(Refusal::NotSelf),
            );
        }
        let mut scope = BTreeSet::new();
        match doc {
            Some(d)
                if d.name == "roamingList" && d.namespace.as_deref() == Some(NS_ROAMING_SELF) =>
            {
                for r in d
                    .elements()
                    .filter(|e| e.name == "roaming" || e.name == "roamingEx")
                {
                    match r.attr("type") {
                        Some("categories") => scope.insert(Scope::Categories),
                        Some("containers") => scope.insert(Scope::Containers),
                        Some("subscribers") => scope.insert(Scope::Subscribers),
                        Some("delegates") => scope.insert(Scope::Delegates),
                        _ => {
                            return (
                                Self::reply(req, 400, "Bad Request", rng),
                                Vec::new(),
                                Some(Refusal::BadDocument),
                            )
                        }
                    };
                }
            }
            Some(_) => {
                return (
                    Self::reply(req, 400, "Bad Request", rng),
                    Vec::new(),
                    Some(Refusal::BadDocument),
                )
            }
            None => {
                scope.insert(Scope::Categories);
            }
        }
        self.publisher(ep.aor);
        let dialog_id = if expires == 0 {
            if let Some(id) = existing {
                self.dialogs.remove(&id);
            }
            None
        } else if let Some(id) = existing {
            self.dialogs.update(&id, |d| {
                d.kind = Kind::SelfSub(scope.clone());
                d.expires_at = now.saturating_add(expires);
            });
            Some(id)
        } else {
            self.new_dialog(req, ep, Kind::SelfSub(scope.clone()), expires, now, rng)
        };
        let dialog = dialog_id.and_then(|id| self.dialogs.get(&id)).cloned();
        let tag_holder;
        let dlg = match &dialog {
            Some(d) => Some(d),
            None => {
                // Polling or ending: the 200 still needs a To tag.
                tag_holder = Dialog {
                    aor: String::new(),
                    epid: String::new(),
                    call_id: String::new(),
                    local_tag: req
                        .to()
                        .ok()
                        .flatten()
                        .and_then(|t| t.param("tag").map(str::to_string))
                        .unwrap_or_else(|| format!("{:08X}", rng.next_u32())),
                    remote_tag: String::new(),
                    target: String::new(),
                    cseq: 0,
                    expires_at: 0,
                    kind: Kind::SelfSub(BTreeSet::new()),
                };
                Some(&tag_holder)
            }
        };
        let mut m = self.ok(req, dlg, EVENT_SELF, expires);
        m.push_header("Content-Type", CT_ROAMING_SELF);
        m.body = self.roaming_self(ep.aor, &scope).into_bytes();
        (m, Vec::new(), None)
    }

    /// The full roaming-self document for `scope` (§2.2.2.3; example §4.4.2).
    fn roaming_self(&self, aor: &str, scope: &BTreeSet<Scope>) -> String {
        let mut b = format!("<roamingData xmlns=\"{NS_ROAMING_SELF}\">");
        let p = self.publishers.get(aor);
        if scope.contains(&Scope::Categories) {
            b.push_str(&format!(
                "<categories xmlns=\"{NS_CATEGORIES}\" uri=\"{}\">",
                escape(aor)
            ));
            b.push_str(&self.category_elements(aor, None));
            b.push_str("</categories>");
        }
        if scope.contains(&Scope::Containers) {
            b.push_str(&format!("<containers xmlns=\"{NS_CONTAINERS}\">"));
            if let Some(p) = p {
                for (id, c) in p.containers.iter().rev() {
                    if c.members.is_empty() {
                        b.push_str(&format!(
                            "<container id=\"{id}\" version=\"{}\"/>",
                            c.version
                        ));
                        continue;
                    }
                    b.push_str(&format!(
                        "<container id=\"{id}\" version=\"{}\">",
                        c.version
                    ));
                    for (kind, value) in &c.members {
                        if value.is_empty() {
                            b.push_str(&format!("<member type=\"{}\"/>", escape(kind)));
                        } else {
                            b.push_str(&format!(
                                "<member type=\"{}\" value=\"{}\"/>",
                                escape(kind),
                                escape(value.trim_start_matches("sip:"))
                            ));
                        }
                    }
                    b.push_str("</container>");
                }
            }
            b.push_str("</containers>");
        }
        if scope.contains(&Scope::Subscribers) {
            b.push_str(&format!(
                "<subscribers xmlns=\"{NS_SUBSCRIBERS}\" version=\"{}\">",
                p.map_or(0, |p| p.subscribers_version)
            ));
            if let Some(p) = p {
                for (uri, s) in &p.subscribers {
                    b.push_str(&format!(
                        "<subscriber user=\"{}\" displayName=\"{}\" acknowledged=\"{}\" type=\"sameEnterprise\"/>",
                        escape(uri.trim_start_matches("sip:")),
                        escape(&s.display),
                        s.acknowledged
                    ));
                }
            }
            b.push_str("</subscribers>");
        }
        if scope.contains(&Scope::Delegates) {
            b.push_str(&format!(
                "<delegates xmlns=\"{NS_DELEGATES}\" version=\"{}\"/>",
                p.map_or(0, |p| p.delegates_version)
            ));
        }
        b.push_str("</roamingData>");
        b
    }

    #[allow(clippy::too_many_arguments)]
    fn category_subscribe(
        &mut self,
        req: &Message,
        ep: &Endpoint<'_>,
        doc: Option<&Element>,
        existing: Option<u64>,
        expires: u64,
        now: u64,
        rng: &mut dyn Random,
    ) -> (Message, Vec<Notify>, Option<Refusal>) {
        let bad = |rng: &mut dyn Random| {
            (
                Self::reply(req, 400, "Bad Request", rng),
                Vec::new(),
                Some(Refusal::BadDocument),
            )
        };
        let batch = req
            .header_values("Require")
            .flat_map(|v| v.split(','))
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| t == "adhoclist" || t == "categorylist")
            .count()
            >= 2;
        let to = req.to().ok().flatten().and_then(|t| normalise_aor(&t.uri));
        if batch && to.as_deref() != Some(ep.aor) {
            return (
                Self::reply(req, 403, "Forbidden", rng),
                Vec::new(),
                Some(Refusal::NotSelf),
            );
        }
        let Some(doc) = doc else { return bad(rng) };
        if doc.name != "batchSub" || doc.namespace.as_deref() != Some(NS_BATCH) {
            return bad(rng);
        }
        let actions: Vec<&Element> = doc.children_named("action").collect();
        if !batch && actions.len() != 1 {
            return bad(rng);
        }
        let mut subscribe: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut unsubscribe: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut contexts = Vec::new();
        let mut rejected = Vec::new();
        for a in actions {
            let name = a.attr("name").unwrap_or("");
            let resources: Vec<(String, bool)> = match a.child("adhocList") {
                Some(l) => l
                    .children_named("resource")
                    .filter_map(|r| {
                        Some((normalise_aor(r.attr("uri")?)?, r.child("context").is_some()))
                    })
                    .collect(),
                None => return bad(rng),
            };
            let categories: BTreeSet<String> = a
                .child("categoryList")
                .map(|c| {
                    c.children_named("category")
                        .filter_map(|x| x.attr("name"))
                        .filter(|n| token_ok(n, 64) && !PRIVATE.contains(n))
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            if !batch
                && (resources.len() != 1
                    || name != "subscribe"
                    || resources.first().map(|r| &r.0) != to.as_ref())
            {
                return bad(rng);
            }
            for (uri, ctx) in resources {
                // Users of our domains are answered (one who never published looks offline, so
                // existence is not revealed); others go back for a single subscription.
                if !self.ours(&uri) {
                    if !batch {
                        return (
                            Self::reply(req, 404, "Not Found", rng),
                            Vec::new(),
                            Some(Refusal::Forbidden),
                        );
                    }
                    rejected.push(uri);
                    continue;
                }
                let target = match name {
                    "subscribe" => &mut subscribe,
                    "unsubscribe" => &mut unsubscribe,
                    _ => return bad(rng),
                };
                target
                    .entry(uri.clone())
                    .or_default()
                    .extend(categories.iter().cloned());
                if ctx && name == "subscribe" {
                    contexts.push(uri);
                }
            }
        }
        if subscribe.len() > self.cfg.max_resources {
            return (
                Self::reply(req, 413, "Request Entity Too Large", rng),
                Vec::new(),
                Some(Refusal::TooLarge),
            );
        }
        // Resolve containers and build the categories parts.
        let polling = expires == 0 && existing.is_none();
        let mut resolved: BTreeMap<String, BTreeMap<String, Option<u32>>> = BTreeMap::new();
        for (uri, cats) in &subscribe {
            let entry = resolved.entry(uri.clone()).or_default();
            for c in cats {
                entry.insert(c.clone(), self.resolve(uri, ep.aor, c));
            }
        }
        let parts: Vec<String> = resolved
            .iter()
            .map(|(uri, cats)| self.categories_for(uri, cats))
            .collect();
        let dialog_id = if polling {
            None
        } else if let Some(id) = existing {
            if expires == 0 {
                self.dialogs.remove(&id);
                None
            } else {
                self.dialogs.update(&id, |d| {
                    let Dialog {
                        kind: Kind::Category(map),
                        expires_at,
                        ..
                    } = d
                    else {
                        return;
                    };
                    for (uri, cats) in &resolved {
                        map.entry(uri.clone())
                            .or_default()
                            .extend(cats.iter().map(|(k, v)| (k.clone(), *v)));
                    }
                    for (uri, cats) in &unsubscribe {
                        if let Some(m) = map.get_mut(uri) {
                            if cats.is_empty() {
                                map.remove(uri);
                            } else {
                                m.retain(|k, _| !cats.contains(k));
                            }
                        }
                    }
                    *expires_at = now.saturating_add(expires);
                });
                Some(id)
            }
        } else {
            self.new_dialog(req, ep, Kind::Category(resolved.clone()), expires, now, rng)
        };
        // Subscriber list entries (§3.4.5.1.3: a context element adds the subscriber).
        for uri in contexts {
            // A publisher at home on another node keeps its list there.
            if !self.is_local(&uri) {
                if self.sync.subscriber_adds.len() < MAX_SUBSCRIBER_ADDS {
                    self.sync.subscriber_adds.push((uri, ep.aor.to_string()));
                } else {
                    self.over_budget("subscriber adds");
                }
                continue;
            }
            self.list_subscriber(&uri, ep.aor);
        }
        let fallback;
        let dlg = match dialog_id.and_then(|id| self.dialogs.get(&id)) {
            Some(d) => d.clone(),
            None => {
                fallback = Dialog {
                    aor: String::new(),
                    epid: String::new(),
                    call_id: String::new(),
                    local_tag: req
                        .to()
                        .ok()
                        .flatten()
                        .and_then(|t| t.param("tag").map(str::to_string))
                        .unwrap_or_else(|| format!("{:08X}", rng.next_u32())),
                    remote_tag: String::new(),
                    target: String::new(),
                    cseq: 0,
                    expires_at: 0,
                    kind: Kind::SelfSub(BTreeSet::new()),
                };
                fallback
            }
        };
        let mut m = self.ok(req, Some(&dlg), EVENT_PRESENCE, expires);
        if batch {
            let (ct, body) = multipart(ep.aor, &rejected, &parts, rng);
            m.push_header("Content-Type", &ct);
            m.push_header("Require", "eventlist");
            m.body = body.into_bytes();
        } else {
            m.push_header("Content-Type", CT_CATEGORIES);
            m.body = parts.concat().into_bytes();
        }
        (m, Vec::new(), None)
    }

    /// §3.2.5.3 rules 1–6: the container `subscriber` sees `category` of `publisher` in.
    fn resolve(&self, publisher: &str, subscriber: &str, category: &str) -> Option<u32> {
        if PRIVATE.contains(&category) {
            return None;
        }
        let default = Publisher::new();
        let p = self.publishers.get(publisher).unwrap_or(&default);
        let with_category: Vec<u32> = p
            .containers
            .keys()
            .copied()
            .filter(|c| {
                p.instances
                    .keys()
                    .any(|(cc, n, _)| cc == c && n == category)
            })
            .collect();
        let has = |c: u32, kind: &str, value: &str| {
            p.containers
                .get(&c)
                .is_some_and(|x| x.members.contains(&(kind.to_string(), value.to_string())))
        };
        let pick = |kind: &str, value: &str| {
            with_category
                .iter()
                .rev()
                .find(|c| has(**c, kind, value))
                .copied()
        };
        if publisher == subscriber {
            // The owner reads its own data through the self subscription; here the highest.
            return with_category.last().copied();
        }
        pick("user", subscriber)
            .or_else(|| pick("domain", domain_of(subscriber)))
            .or_else(|| {
                self.ours(subscriber)
                    .then(|| pick("sameEnterprise", ""))
                    .flatten()
            })
            .or_else(|| with_category.contains(&0).then_some(0))
    }

    /// A categories document of `publisher` with the instances of the resolved containers.
    fn categories_for(&self, publisher: &str, cats: &BTreeMap<String, Option<u32>>) -> String {
        let mut b = format!(
            "<categories xmlns=\"{NS_CATEGORIES}\" uri=\"{}\">",
            escape(publisher)
        );
        let p = self.publishers.get(publisher);
        for (cat, container) in cats {
            let instances: Vec<(&u32, &Instance)> = match (p, container) {
                (Some(p), Some(c)) => p
                    .instances
                    .iter()
                    .filter(|((cc, n, _), _)| cc == c && n == cat)
                    .map(|((_, _, i), inst)| (i, inst))
                    .collect(),
                _ => Vec::new(),
            };
            if instances.is_empty() {
                b.push_str(&format!("<category name=\"{}\"/>", escape(cat)));
            }
            // §3.2.5.3: name, instance and publishTime only – no container, version, expiry.
            for (i, inst) in instances {
                b.push_str(&format!(
                    "<category name=\"{}\" instance=\"{i}\" publishTime=\"{}\">{}</category>",
                    escape(cat),
                    time(inst.publish_time),
                    inst.data
                ));
            }
        }
        b.push_str("</categories>");
        b
    }

    // ----- notifications ---------------------------------------------------------------------

    fn notify_msg(
        &self,
        d: &mut Dialog,
        event: &str,
        ctype: &str,
        body: String,
        now: u64,
        rng: &mut dyn Random,
    ) -> Notify {
        d.cseq = d.cseq.saturating_add(1);
        let mut m = Message::request("NOTIFY", &d.target);
        m.push_header(
            "Via",
            &format!(
                "SIP/2.0/TLS {}:{};branch={}{:08x}{:08x}",
                self.cfg.fqdn,
                self.cfg.port,
                commscraft_core_auth::branch::PRESENCE,
                rng.next_u32(),
                rng.next_u32()
            ),
        );
        m.push_header("Max-Forwards", "70");
        m.push_header("From", &format!("<{}>;tag={}", d.aor, d.local_tag));
        m.push_header(
            "To",
            &format!("<{}>;tag={};epid={}", d.aor, d.remote_tag, d.epid),
        );
        m.push_header("Call-ID", &d.call_id);
        m.push_header("CSeq", &format!("{} NOTIFY", d.cseq));
        m.push_header(
            "Contact",
            &format!("<sip:{}:{};transport=tls>", self.cfg.fqdn, self.cfg.port),
        );
        m.push_header("Event", event);
        m.push_header(
            "subscription-state",
            &format!("active;expires={}", d.expires_at.saturating_sub(now)),
        );
        m.push_header("Content-Type", ctype);
        m.body = body.into_bytes();
        Notify {
            aor: d.aor.clone(),
            epid: d.epid.clone(),
            msg: m,
        }
    }

    /// NOTIFY on every self subscription of `aor` whose scope holds `scope`.
    fn notify_self(
        &mut self,
        aor: &str,
        only: Option<&BTreeSet<(u32, String)>>,
        scope: Scope,
    ) -> Vec<Notify> {
        let ids: Vec<u64> = self
            .dialogs
            .of_user(aor)
            .filter(|(_, d)| matches!(&d.kind, Kind::SelfSub(s) if s.contains(&scope)))
            .map(|(id, _)| id)
            .collect();
        if ids.is_empty() {
            return Vec::new();
        }
        let body = match scope {
            Scope::Categories => self.categories_self(aor, only),
            s => self.roaming_self(aor, &BTreeSet::from([s])),
        };
        self.send_all(&ids, EVENT_SELF, CT_ROAMING_SELF, &body)
    }

    fn send_all(&mut self, ids: &[u64], event: &str, ctype: &str, body: &str) -> Vec<Notify> {
        let mut out = Vec::new();
        let mut rng = TagRng(self.next.wrapping_mul(0x9E37_79B9));
        for id in ids {
            if let Some(mut d) = self.dialogs.remove(id) {
                let n = self.notify_msg(&mut d, event, ctype, body.to_string(), self.now, &mut rng);
                out.push(n);
                self.dialogs.insert(*id, d);
            }
        }
        self.next = self.next.wrapping_add(1).max(1);
        out
    }

    /// Re-evaluates category subscribers of `publisher` for the changed pairs (§3.2.5.3).
    fn notify_watchers(
        &mut self,
        publisher: &str,
        changed: &BTreeSet<(u32, String)>,
    ) -> Vec<Notify> {
        // Every change watchers can see reaches the nodes with replicas as well.
        if !changed.is_empty() {
            self.mark_changed(publisher);
        }
        let mut work = Vec::new();
        for (id, d) in self.dialogs.watching(publisher) {
            let Kind::Category(map) = &d.kind else {
                continue;
            };
            let Some(cats) = map.get(publisher) else {
                continue;
            };
            let mut update = BTreeMap::new();
            for (cat, old) in cats {
                let now = self.resolve(publisher, &d.aor, cat);
                let touched = now.is_some_and(|c| changed.contains(&(c, cat.clone())));
                if now != *old || touched {
                    update.insert(cat.clone(), now);
                }
            }
            if !update.is_empty() {
                work.push((id, update));
            }
        }
        let mut out = Vec::new();
        for (id, update) in work {
            self.dialogs.update(&id, |d| {
                if let Kind::Category(map) = &mut d.kind {
                    if let Some(c) = map.get_mut(publisher) {
                        c.extend(update.iter().map(|(k, v)| (k.clone(), *v)));
                    }
                }
            });
            let body = self.categories_for(publisher, &update);
            out.extend(self.send_all(&[id], EVENT_PRESENCE, CT_CATEGORIES, &body));
        }
        out
    }

    /// An endpoint's registration ended (§3.2.5.5); `last`: the user has no endpoint left
    /// (§3.2.5.5.1). Its dialogs end as well (§3.4.5.1.3: cleaned up with the endpoint).
    pub fn endpoint_gone(
        &mut self,
        aor: &str,
        epid: &str,
        instance: &str,
        last: bool,
        now: u64,
    ) -> Vec<Notify> {
        self.now = now;
        let gone: Vec<u64> = self
            .dialogs
            .of_user(aor)
            .filter(|(_, d)| d.epid == epid)
            .map(|(id, _)| id)
            .collect();
        for id in gone {
            self.dialogs.remove(&id);
        }
        let id = norm_endpoint(instance);
        let mut changed = BTreeSet::new();
        if let Some(p) = self.publishers.get_mut(aor) {
            p.instances.retain(|(c, n, _), i| {
                let gone = matches!(&i.expire, Expire::Endpoint(e) if *e == id)
                    || (last && i.expire == Expire::User);
                if gone {
                    changed.insert((*c, n.clone()));
                }
                !gone
            });
        }
        self.after_change(aor, changed, now)
    }

    fn after_change(
        &mut self,
        aor: &str,
        mut changed: BTreeSet<(u32, String)>,
        now: u64,
    ) -> Vec<Notify> {
        if changed.is_empty() {
            return Vec::new();
        }
        self.mark_changed(aor);
        changed.extend(self.aggregate(aor, now));
        let mut out = self.notify_self(aor, Some(&changed), Scope::Categories);
        out.extend(self.notify_watchers(aor, &changed));
        out
    }

    /// Timers: time-bounded instances (§3.2.6.1) and expired subscriptions.
    pub fn tick(&mut self, now: u64) -> Vec<Notify> {
        self.now = now;
        self.dialogs.retain(|d| d.expires_at > now);
        // SRV-SR-40: without a cluster nobody takes the node's messages for other nodes.
        if self.local.is_none() {
            let _ = self.take_sync();
        }
        self.forget_orphans();
        let mut out = Vec::new();
        for aor in std::mem::take(&mut self.subscribers_changed) {
            out.extend(self.notify_self(&aor, None, Scope::Subscribers));
        }
        // Replicas expire with their home node's state, not here.
        let aors: Vec<String> = self
            .publishers
            .keys()
            .filter(|a| self.is_local(a))
            .cloned()
            .collect();
        for aor in aors {
            let mut changed = BTreeSet::new();
            if let Some(p) = self.publishers.get_mut(&aor) {
                p.instances.retain(|(c, n, _), i| {
                    let gone = matches!(i.expire, Expire::Time(t) if t <= now);
                    if gone {
                        changed.insert((*c, n.clone()));
                    }
                    !gone
                });
            }
            out.extend(self.after_change(&aor, changed, now));
        }
        out
    }
}

impl Presence {
    /// SRV-SR-40: publishers nobody needs any more – no instance, no subscriber list, the
    /// default containers, nobody watching and no dialog of the user – are forgotten.
    fn forget_orphans(&mut self) {
        let fresh = Publisher::new();
        let dialogs = &self.dialogs;
        self.publishers.retain(|aor, p| {
            !(p.instances.is_empty()
                && p.subscribers.is_empty()
                && p.containers == fresh.containers
                && p.subscribers_version == 0
                && p.delegates_version == 0
                && !dialogs.watched(aor)
                && dialogs.of_user(aor).next().is_none())
        });
    }
}

/// A presence SERVICE result with its roaming-self body.
#[allow(clippy::type_complexity)]
fn roaming(r: (Option<String>, Vec<Notify>)) -> (Option<(&'static str, String)>, Vec<Notify>) {
    (r.0.map(|b| (CT_ROAMING_SELF, b)), r.1)
}

/// Inserts or updates an instance; true if the data changed (a new version then).
fn put(p: &mut Publisher, key: Key, expire: Expire, data: String, now: u64) -> bool {
    match p.instances.get_mut(&key) {
        Some(i) if i.data == data && i.expire == expire => false,
        Some(i) => {
            i.version = i.version.saturating_add(1);
            i.expire = expire;
            i.data = data;
            i.publish_time = now;
            true
        }
        None => {
            p.containers.entry(key.0).or_default();
            p.instances.insert(
                key,
                Instance {
                    version: 1,
                    expire,
                    publish_time: now,
                    data,
                },
            );
            true
        }
    }
}

/// §3.8.5.2.2: services for self (all capabilities) and for subscribers (render/capture).
fn services(
    p: &Publisher,
    machine_of: &HashMap<String, (u32, u64)>,
) -> (Option<String>, Option<String>) {
    // uri → capability name → (attributes, availability, time, endpointId)
    type Win = (Vec<(String, String)>, u32, u64, String);
    let mut by_uri: BTreeMap<String, BTreeMap<String, Win>> = BTreeMap::new();
    for ((c, n, _), i) in &p.instances {
        if *c != 2 || n != "device" {
            continue;
        }
        let Expire::Endpoint(endpoint) = &i.expire else {
            continue;
        };
        let Ok(dev) = commscraft_xml::parse(&i.data, &limits()) else {
            continue;
        };
        let (avail, t) = machine_of.get(endpoint).copied().unwrap_or((OFFLINE, 0));
        for caps in dev.children_named("capabilities") {
            let Some(uri) = caps.attr("uri").and_then(normalise_aor) else {
                continue;
            };
            let slot = by_uri.entry(uri).or_default();
            for cap in caps.elements() {
                let attrs: Vec<(String, String)> = cap
                    .attributes
                    .iter()
                    .filter(|a| !a.name.contains(':'))
                    .map(|a| (a.name.clone(), a.value.clone()))
                    .collect();
                let flag = |k: &str| attrs.iter().any(|(n, v)| n == k && v == "true");
                let better = match slot.get(&cap.name) {
                    None => true,
                    Some((w, wa, wt, _)) => {
                        let wflag = |k: &str| w.iter().any(|(n, v)| n == k && v == "true");
                        if flag("publish") {
                            let ver = |a: &[(String, String)]| {
                                a.iter()
                                    .find(|(n, _)| n == "version")
                                    .and_then(|(_, v)| v.parse::<u32>().ok())
                                    .unwrap_or(0)
                            };
                            ver(&attrs) > ver(w)
                        } else {
                            (!wflag("render") && !wflag("capture"))
                                || avail < *wa
                                || (avail == *wa && t > *wt)
                        }
                    }
                };
                if better {
                    slot.insert(cap.name.clone(), (attrs, avail, t, endpoint.clone()));
                }
            }
        }
    }
    if by_uri.is_empty() {
        return (None, None);
    }
    let mut own = format!("<services xmlns=\"{NS_SERVICE}\">");
    let mut others = own.clone();
    for (uri, caps) in &by_uri {
        own.push_str(&format!("<service uri=\"{}\"><capabilities>", escape(uri)));
        others.push_str(&format!("<service uri=\"{}\"><capabilities>", escape(uri)));
        for (name, (attrs, avail, _, endpoint)) in caps {
            let a: String = attrs
                .iter()
                .filter(|(n, _)| n != "deviceAvailability" && n != "preferredEndpointId")
                .map(|(n, v)| format!(" {n}=\"{}\"", escape(v)))
                .collect();
            own.push_str(&format!(
                "<{name}{a} deviceAvailability=\"{avail}\" preferredEndpointId=\"{}\"/>",
                escape(endpoint)
            ));
            let publish = attrs.iter().any(|(n, v)| n == "publish" && v == "true");
            let rc = attrs.iter().any(|(n, _)| n == "render" || n == "capture");
            if !publish && rc {
                let a: String = attrs
                    .iter()
                    .filter(|(n, _)| n == "render" || n == "capture")
                    .map(|(n, v)| format!(" {n}=\"{}\"", escape(v)))
                    .collect();
                others.push_str(&format!("<{name}{a} deviceAvailability=\"{avail}\"/>"));
            }
        }
        own.push_str("</capabilities></service>");
        others.push_str("</capabilities></service>");
    }
    own.push_str("</services>");
    others.push_str("</services>");
    (Some(own), Some(others))
}

/// The batch response body: RLMI rejection list, then one categories part per resource
/// (§2.2.2.4.3; example §4.5).
fn multipart(
    aor: &str,
    rejected: &[String],
    parts: &[String],
    rng: &mut dyn Random,
) -> (String, String) {
    let boundary = format!(
        "{:08x}{:08x}{:08x}{:08x}",
        rng.next_u32(),
        rng.next_u32(),
        rng.next_u32(),
        rng.next_u32()
    );
    let mut list = format!(
        "<list xmlns=\"urn:ietf:params:xml:ns:rlmi\" uri=\"{}\" version=\"0\" fullState=\"false\"",
        escape(aor)
    );
    if rejected.is_empty() {
        list.push_str("/>");
    } else {
        list.push('>');
        for r in rejected {
            list.push_str(&format!(
                "<resource uri=\"{}\"><instance id=\"0\" state=\"resubscribe\" cid=\"{}\"/></resource>",
                escape(r),
                escape(r.trim_start_matches("sip:"))
            ));
        }
        list.push_str("</list>");
    }
    let mut b = format!(
        "--{boundary}\r\nContent-Transfer-Encoding: binary\r\nContent-ID: resourceList\r\nContent-Type: application/rlmi+xml\r\n\r\n{list}\r\n"
    );
    for p in parts {
        b.push_str(&format!(
            "--{boundary}\r\nContent-Transfer-Encoding: binary\r\nContent-Type: {CT_CATEGORIES}\r\n\r\n{p}\r\n"
        ));
    }
    b.push_str(&format!("--{boundary}--\r\n"));
    (
        format!("multipart/related; type=\"application/rlmi+xml\";start=resourceList;boundary={boundary}"),
        b,
    )
}

/// Branch values for notifications (not security relevant: the NOTIFY is signed).
struct TagRng(u64);

impl Random for TagRng {
    fn next_u32(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        u32::try_from(self.0 >> 32).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests;
