//! Configuration file (TOML). Unknown keys are errors, so a typo cannot silently weaken the
//! configuration (GS++ KONF.10.5: the configuration is checked at start).

use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// What this node does (see [`Role`]); default: what the sections configure, as before
    /// roles existed.
    #[serde(default)]
    pub roles: Option<Vec<Role>>,
    pub server: Server,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub provisioning: Provisioning,
    #[serde(default)]
    pub lockout: Lockout,
    #[serde(default)]
    pub store: Option<Store>,
    #[serde(default)]
    pub admin: Option<Admin>,
    #[serde(default)]
    pub autodiscover: Option<Autodiscover>,
    #[serde(default)]
    pub websocket: Option<WebSocket>,
    /// Sign-in with access tokens of an external OpenID Connect provider at the WebSocket
    /// handshake (SRV-SR-31).
    #[serde(default)]
    pub oidc: Option<Oidc>,
    #[serde(default)]
    pub health: Option<Health>,
    #[serde(default)]
    pub tls_dsk: Option<TlsDsk>,
    #[serde(default)]
    pub ntlm_test_mode: Option<NtlmTestMode>,
    #[serde(default)]
    pub ldap: Option<Ldap>,
    #[serde(default)]
    pub cluster: Option<Cluster>,
    #[serde(default)]
    pub persistent_chat: Option<PersistentChat>,
    #[serde(default)]
    pub relay: Option<Relay>,
    #[serde(default)]
    pub av: Option<Av>,
    /// End-to-end meetings (`[e2ee]`, SRV-SR-53 … SRV-SR-55).
    #[serde(default)]
    pub e2ee: Option<E2ee>,
    /// The edge in the DMZ (role `edge`): client connections from outside, carried to the front
    /// ends over tunnels they open.
    #[serde(default)]
    pub edge: Option<Edge>,
    /// The tunnels this front end opens to edges.
    #[serde(default)]
    pub edge_link: Option<EdgeLink>,
    /// Every log line also to a SIEM (`[syslog]`, SRV-SR-64).
    #[serde(default)]
    pub syslog: Option<Syslog>,
    /// Media of calls between clients (`[media]`).
    #[serde(default)]
    pub media: Media,
    /// Who may use which SIP address, in addition to the users in the store.
    #[serde(default)]
    pub users: Vec<User>,
}

/// `[media]`: how calls between CommSCraft clients at this server are keyed.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Media {
    /// Announce DTLS-SRTP in `/.well-known/commscraft` (SRV-SR-32): the clients then key SRTP
    /// end to end with DTLS instead of SDES keys in the SIP signalling. Default on.
    #[serde(default = "yes")]
    pub dtls_srtp: bool,
    /// Announce AEAD_AES_256_GCM over SDES in `/.well-known/commscraft` and offer and take it on
    /// the conferencing unit's legs (SRV-SR-50): the key travels in the SIP signalling over TLS
    /// with a hybrid post-quantum key exchange; clients prefer it to DTLS-SRTP. Default on.
    #[serde(default = "yes")]
    pub srtp_gcm: bool,
    /// Serve TURN after RFC 8656 on the relay next to MS-TURN and announce it in
    /// `/.well-known/commscraft` (SRV-SR-33): CommSCraft clients then use it at this server.
    /// Default on.
    #[serde(default = "yes")]
    pub turn_rfc8656: bool,
    /// Conference audio through a selective forwarding unit for the clients that offer it
    /// (Cryptex, audio level), announced in `/.well-known/commscraft` (SRV-SR-49). Default on.
    #[serde(default = "yes")]
    pub sfu: bool,
}

impl Default for Media {
    fn default() -> Self {
        Self {
            dtls_srtp: true,
            srtp_gcm: true,
            turn_rfc8656: true,
            sfu: true,
        }
    }
}

fn yes() -> bool {
    true
}

/// Persistent chat ([MS-XCCOSIP]; `docs/architecture/persistent-chat.md`). Chats are stored
/// sealed with AES-256-GCM under the key in `key_file` (SRV-SR-16): 32 bytes, or 64 hex digits,
/// mode 0600 or 0640 at most (a Kubernetes secret is root:fsGroup 0440: the pod's user reads it
/// through the group), kept outside the database and its backups. Needs a `[store]`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PersistentChat {
    pub key_file: PathBuf,
    /// Chats older than this many days are deleted (1 … 36500); none: kept.
    pub retention_days: Option<u64>,
    /// The server name the chat client shows.
    pub display_name: Option<String>,
}

/// Longest kept retention (100 years) and display name.
pub const MAX_RETENTION_DAYS: u64 = 36_500;
const MAX_CHAT_DISPLAY_NAME: usize = 64;

impl PersistentChat {
    /// The retention in seconds.
    pub fn retention(&self) -> Option<u64> {
        self.retention_days.map(|d| d.saturating_mul(86_400))
    }

    /// Reads the key; refused if the group may write it, others may use it, or it is not
    /// 256 bits.
    pub fn key(&self) -> Result<commscraft_core_store::ChatKey, String> {
        let what = format!("persistent_chat.key_file {}", self.key_file.display());
        let bytes = read_key(&self.key_file, &what)?;
        commscraft_core_store::ChatKey::from_bytes(&bytes).map_err(|e| format!("{what}: {e}"))
    }
}

/// `[e2ee]`: end-to-end encrypted meetings (SRV-SR-53 … SRV-SR-55). The Core signs member
/// credentials with the composite ML-DSA-87/ECDSA P-384 key derived from the 256-bit root in
/// `key_file` (`commscraft-core-admin e2ee-key` writes one; the same file rules as other keys,
/// the same file on every front end); `previous_key_files` (at most 3) are older roots whose
/// credentials members still take during a key change. On when the section is there, unless
/// `enabled = false`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct E2ee {
    #[serde(default = "yes")]
    pub enabled: bool,
    pub key_file: PathBuf,
    #[serde(default)]
    pub previous_key_files: Vec<PathBuf>,
}

/// Older Core keys kept announced, at most (the client takes four in all).
pub const MAX_PREVIOUS_E2EE_KEYS: usize = 3;

impl E2ee {
    /// The issuer, or `None` when switched off; refused if a key file is unsafe or not a key.
    pub fn issuer(&self) -> Result<Option<commscraft_e2ee::service::Issuer>, String> {
        use commscraft_e2ee::service::{CoreKey, Issuer};
        if !self.enabled {
            return Ok(None);
        }
        if self.previous_key_files.len() > MAX_PREVIOUS_E2EE_KEYS {
            return Err(format!(
                "e2ee.previous_key_files: at most {MAX_PREVIOUS_E2EE_KEYS}"
            ));
        }
        let key = |p: &PathBuf| {
            let what = format!("e2ee key {}", p.display());
            let root = read_key(p, &what)?;
            CoreKey::from_root(&root).map_err(|e| format!("{what}: {e:?}"))
        };
        let current = key(&self.key_file)?;
        let previous = self
            .previous_key_files
            .iter()
            .map(key)
            .collect::<Result<Vec<_>, _>>()?;
        Issuer::new(current, previous)
            .map(Some)
            .map_err(|e| format!("e2ee: {e:?}"))
    }
}

/// Reads a 256-bit key file: 32 bytes, or 64 hex digits; refused if the group may write it or
/// others may use it (a Kubernetes secret is root:fsGroup 0440: the pod reads it via the group).
pub fn read_key(path: &std::path::Path, what: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).map_err(|e| format!("{what}: {e}"))?;
    if meta.permissions().mode() & 0o037 != 0 {
        return Err(format!(
            "{what}: writable by the group or open to others (chmod 600)"
        ));
    }
    if meta.len() > 1024 {
        return Err(format!("{what}: not a key"));
    }
    let raw = zeroize::Zeroizing::new(std::fs::read(path).map_err(|e| format!("{what}: {e}"))?);
    let text = std::str::from_utf8(&raw).map(str::trim).unwrap_or("");
    if raw.len() == 32 {
        Ok(raw)
    } else if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(zeroize::Zeroizing::new(
            (0..32)
                .filter_map(|i| {
                    text.get(i * 2..i * 2 + 2)
                        .and_then(|h| u8::from_str_radix(h, 16).ok())
                })
                .collect(),
        ))
    } else {
        Err(format!("{what}: 32 bytes or 64 hex digits expected"))
    }
}

/// The media relay ([MS-AVEDGEA] and [MS-TURN]; SRV-SR-24): the Media Relay Authentication
/// Service on the front end hands out tokens made with `secret_file` (256 bits, like
/// `persistent_chat.key_file`); the relay checks them with the same secret. A
/// `previous_secret_file` keeps tokens of the former secret valid while they run out.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Relay {
    pub secret_file: PathBuf,
    pub previous_secret_file: Option<PathBuf>,
    /// The relay's address as clients reach it (for `directip` requests and when `host` is
    /// not set); or from the environment variable `address_env` (Kubernetes: the node's IP).
    pub address: Option<std::net::IpAddr>,
    /// Takes `address` from this environment variable at start (e.g. `HOST_IP` filled from
    /// `status.hostIP`).
    pub address_env: Option<String>,
    /// The local address the relay's sockets bind to, when the announced address is not on
    /// this host (NAT, Kubernetes NodePort: `0.0.0.0`); default `address`.
    pub bind: Option<std::net::IpAddr>,
    /// The relay's IPv6 address (global or unique local, on this host): clients of
    /// MS-Version 4 also get IPv6 relayed addresses ([MS-TURN] §3.3.5.1). Clients still reach
    /// the relay over IPv4 (`address`).
    #[serde(default)]
    pub address6: Option<std::net::IpAddr>,
    /// Per-node values (Kubernetes: each pod its own ports), chosen with `--node`.
    #[serde(default)]
    pub nodes: Vec<RelayNode>,
    /// The relay of an edge in the DMZ for clients outside: this front end's media relay
    /// service announces it as the `internet` interface next to this one (`intranet`), as the
    /// TURN server with two interfaces of [MS-AVEDGEA] 20250520 §1.5. The edge's relay checks
    /// the tokens with the same `secret_file`.
    #[serde(default)]
    pub internet: Option<InternetRelay>,
    /// The relay's DNS name for clients.
    pub host: Option<String>,
    #[serde(default = "default_turn_udp")]
    pub udp_port: u16,
    /// The relay's TCP port (announced only when set): with `[media] turn_rfc8656` this relay
    /// serves RFC 8656 over TLS there (§3.1, SRV-SR-33); MS-TURN over TCP is not served.
    pub tcp_port: Option<u16>,
    /// Token lifetime in minutes (1 … 480).
    #[serde(default = "default_relay_minutes")]
    pub lifetime_minutes: u32,
    /// Serve the TURN relay on this node at `address:udp_port` (false: the relay runs on
    /// another node, this one only hands out tokens).
    #[serde(default = "default_true")]
    pub serve: bool,
    /// Ports of the relay addresses (inclusive; at least 2 ports).
    #[serde(default = "default_relay_ports")]
    pub ports: (u16, u16),
    #[serde(default = "default_relay_allocations")]
    pub max_allocations: usize,
    #[serde(default = "default_relay_per_user")]
    pub max_per_user: usize,
    /// Peak bandwidth per allocation and direction in kbit/s.
    #[serde(default = "default_relay_kbps")]
    pub kbps: u32,
    /// Networks the relay must never send to ("10.10.0.0/16"), e.g. management networks.
    #[serde(default)]
    pub deny: Vec<String>,
    /// Accept clients without HMAC-SHA-256 (MS-Version < 3; not in the BSI profile).
    #[serde(default)]
    pub allow_sha1: bool,
}

/// The A/V MCU ([MS-CONFAV], SRV-SR-26): conference audio mixed on this node. Media leave
/// from `address` on ephemeral UDP ports (host candidates); clients that cannot reach it use
/// the relay.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Av {
    /// This node's address for media (IPv4; its host candidates).
    #[serde(default)]
    pub address: Option<std::net::IpAddr>,
    /// The address from this environment variable instead (Kubernetes: the pod's IP).
    #[serde(default)]
    pub address_env: Option<String>,
    /// UDP ports of the host candidates (inclusive; default: ephemeral ports).
    #[serde(default)]
    pub ports: Option<(u16, u16)>,
    /// Also offer relayed candidates on this node's relay (`[relay]` with `serve`): clients
    /// that cannot reach `address` (NAT, Kubernetes) get the media through the relay.
    #[serde(default)]
    pub relay: bool,
    /// A/V legs on this node, at most.
    #[serde(default = "default_av_legs")]
    pub max_legs: usize,
}

fn default_av_legs() -> usize {
    200
}

impl Av {
    pub fn check(&self) -> Result<(), String> {
        let Some(a) = self.address else {
            return Err("av: address or address_env".into());
        };
        if !a.is_ipv4() || a.is_unspecified() || a.is_loopback() {
            return Err("av.address: the IPv4 address clients or the relay reach".into());
        }
        if !(1..=2000).contains(&self.max_legs) {
            return Err("av.max_legs must be 1 … 2000".into());
        }
        if let Some((lo, hi)) = self.ports {
            // Two sockets per leg; unprivileged ports only.
            if lo < 1024 || hi < lo {
                return Err("av.ports: [first, last], unprivileged".into());
            }
            if usize::from(hi - lo) + 1 < self.max_legs.saturating_mul(2) {
                return Err("av.ports: at least two ports per leg (max_legs)".into());
            }
        }
        Ok(())
    }

    /// The address from the environment.
    fn resolve(&mut self, env: &dyn Fn(&str) -> Option<String>) -> Result<(), String> {
        if let Some(var) = &self.address_env {
            if self.address.is_some() {
                return Err("av: address and address_env exclude each other".into());
            }
            let v = env(var).ok_or_else(|| format!("av.address_env: {var} is not set"))?;
            self.address = Some(
                v.trim()
                    .parse()
                    .map_err(|_| format!("av.address_env: {var} is not an IP address"))?,
            );
        }
        Ok(())
    }
}

/// An IPv4 address clients can reach (not unspecified, not loopback).
fn public_v4(a: std::net::IpAddr) -> bool {
    a.is_ipv4() && !a.is_unspecified() && !a.is_loopback()
}

/// A relay as the media relay service names it (the host name in lower case).
fn mras_relay(
    host: Option<&str>,
    address: std::net::IpAddr,
    udp_port: u16,
    tcp_port: Option<u16>,
) -> commscraft_core_relay::mras::Relay {
    commscraft_core_relay::mras::Relay {
        host: host.map(str::to_ascii_lowercase),
        address,
        udp_port,
        tcp_port,
    }
}

/// The edge's relay for clients outside (`[relay.internet]`).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InternetRelay {
    /// Its DNS name for clients (load-balanced requests); the address when not set.
    pub host: Option<String>,
    /// Its public IPv4 address (`directip` requests).
    pub address: std::net::IpAddr,
    #[serde(default = "default_turn_udp")]
    pub udp_port: u16,
    /// Its TCP port (TURN over TLS), when it serves one.
    pub tcp_port: Option<u16>,
}

/// One node's relay ports (`[[relay.nodes]]`).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RelayNode {
    pub id: String,
    pub address: Option<std::net::IpAddr>,
    pub host: Option<String>,
    pub udp_port: Option<u16>,
    pub ports: Option<(u16, u16)>,
}

fn default_true() -> bool {
    true
}
fn default_relay_ports() -> (u16, u16) {
    (49152, 65535)
}
fn default_relay_allocations() -> usize {
    10_000
}
fn default_relay_per_user() -> usize {
    32
}
fn default_relay_kbps() -> u32 {
    20_000
}

/// Parses `a.b.c.d/n` or `x::/n`.
pub fn parse_net(s: &str) -> Option<(std::net::IpAddr, u8)> {
    let (ip, bits) = s.trim().split_once('/')?;
    let ip: std::net::IpAddr = ip.parse().ok()?;
    let bits: u8 = bits.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    (bits <= max).then_some((ip, bits))
}

/// [MS-AVEDGEA] 20250520 §1.5 (p. 9): UDP 3478; §2.2.2.1.3.2 (p. 13): 480 minutes.
fn default_turn_udp() -> u16 {
    3478
}
fn default_relay_minutes() -> u32 {
    480
}

impl Relay {
    /// Checks the values (not the files).
    pub fn check(&self) -> Result<(), String> {
        if !(1..=480).contains(&self.lifetime_minutes) {
            return Err("relay.lifetime_minutes must be 1 … 480".into());
        }
        if self.udp_port == 0 || self.tcp_port == Some(0) {
            return Err("relay: ports must not be 0".into());
        }
        if let Some(i) = &self.internet {
            if i.udp_port == 0 || i.tcp_port == Some(0) {
                return Err("relay.internet: ports must not be 0".into());
            }
            if !public_v4(i.address) {
                return Err(
                    "relay.internet.address: the IPv4 address clients outside reach".into(),
                );
            }
        }
        if self.ports.0 < 1024 || self.ports.1 <= self.ports.0 {
            return Err("relay.ports: 1024 … 65535, the first below the last".into());
        }
        if (self.ports.0..=self.ports.1).contains(&self.udp_port) {
            return Err("relay.ports must not contain udp_port".into());
        }
        if self.max_allocations == 0 || self.max_per_user == 0 || self.kbps < 64 {
            return Err("relay: max_allocations, max_per_user ≥ 1, kbps ≥ 64".into());
        }
        match self.address {
            Some(a) if public_v4(a) => {}
            _ => return Err("relay.address: the IPv4 address clients reach".into()),
        }
        if let Some(b) = self.bind {
            if !b.is_ipv4() || b.is_loopback() {
                return Err("relay.bind: a local IPv4 address or 0.0.0.0".into());
            }
        }
        if let Some(a) = self.address6 {
            let ok = match a {
                std::net::IpAddr::V6(v) => {
                    !v.is_unspecified()
                        && !v.is_loopback()
                        && !v.is_multicast()
                        && v.segments().first().is_some_and(|s| s & 0xffc0 != 0xfe80)
                        && v.to_ipv4_mapped().is_none()
                }
                std::net::IpAddr::V4(_) => false,
            };
            if !ok {
                return Err("relay.address6: a global or unique local IPv6 address".into());
            }
        }
        if let Some(d) = self.deny.iter().find(|d| parse_net(d).is_none()) {
            return Err(format!("relay.deny: {d} is not a network (a.b.c.d/n)"));
        }
        if let Some(h) = &self.host {
            let ok = !h.is_empty()
                && h.len() <= 253
                && h.split('.').all(|l| {
                    !l.is_empty()
                        && l.len() <= 63
                        && !l.starts_with('-')
                        && !l.ends_with('-')
                        && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                });
            if !ok {
                return Err("relay.host must be a DNS name".into());
            }
        }
        Ok(())
    }

    /// The announced address (checked by `check`).
    pub fn ip(&self) -> std::net::IpAddr {
        self.address
            .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    }

    /// The local address to bind.
    pub fn bind_ip(&self) -> std::net::IpAddr {
        self.bind.unwrap_or_else(|| self.ip())
    }

    /// Where the TURN port listens. On a media node only its own A/V MCU allocates there,
    /// so it listens on loopback: clients' relay tokens are never taken where no revocations
    /// arrive (SRV-SR-34, SRV-SR-56). The relay addresses stay on `bind_ip`.
    pub fn turn_ip(&self, media_node: bool) -> std::net::IpAddr {
        if media_node {
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        } else {
            self.bind_ip()
        }
    }

    /// This node's values and the address from the environment.
    fn resolve(
        &mut self,
        node: Option<&str>,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<(), String> {
        if let Some(e) = self.nodes.iter().find(|e| node.is_some_and(|n| e.id == n)) {
            if e.address.is_some() {
                self.address = e.address;
            }
            if e.host.is_some() {
                self.host.clone_from(&e.host);
            }
            if let Some(p) = e.udp_port {
                self.udp_port = p;
            }
            if let Some(p) = e.ports {
                self.ports = p;
            }
        }
        if let Some(var) = &self.address_env {
            if self.address.is_some() {
                return Err("relay: address and address_env exclude each other".into());
            }
            let v = env(var).ok_or_else(|| format!("relay.address_env: {var} is not set"))?;
            self.address = Some(
                v.trim()
                    .parse()
                    .map_err(|_| format!("relay.address_env: {var} is not an IP address"))?,
            );
        }
        Ok(())
    }

    /// The keys from their files.
    pub fn keys(&self) -> Result<commscraft_core_relay::token::Keys, String> {
        let mut secrets = vec![read_key(
            &self.secret_file,
            &format!("relay.secret_file {}", self.secret_file.display()),
        )?];
        if let Some(p) = &self.previous_secret_file {
            secrets.push(read_key(
                p,
                &format!("relay.previous_secret_file {}", p.display()),
            )?);
        }
        let refs: Vec<&[u8]> = secrets.iter().map(|s| s.as_slice()).collect();
        commscraft_core_relay::token::Keys::new(&refs).map_err(|e| format!("relay: secrets {e:?}"))
    }

    /// The relay's configuration; `service_ports`: this node's other listening ports on the
    /// relay address (never peers).
    pub fn turn_config(&self, service_ports: Vec<u16>) -> commscraft_core_relay::turn::Config {
        let mut ports = service_ports;
        ports.push(self.udp_port);
        ports.extend(self.tcp_port);
        commscraft_core_relay::turn::Config {
            realm: self
                .host
                .clone()
                .unwrap_or_else(|| self.ip().to_string())
                .to_ascii_lowercase(),
            max_allocations: self.max_allocations,
            max_per_user: self.max_per_user,
            kbps: self.kbps,
            allow_sha1: self.allow_sha1,
            service_ports: ports,
            deny: self.deny.iter().filter_map(|d| parse_net(d)).collect(),
            ipv6: self.address6.is_some(),
            token_lifetime: u64::from(self.lifetime_minutes).saturating_mul(60),
            ..commscraft_core_relay::turn::Config::default()
        }
    }

    /// The service's configuration with the keys read from their files.
    pub fn mras_config(&self) -> Result<commscraft_core_relay::mras::Config, String> {
        self.check()?;
        let keys = self.keys()?;
        Ok(commscraft_core_relay::mras::Config {
            keys,
            relay: mras_relay(
                self.host.as_deref(),
                self.ip(),
                self.udp_port,
                self.tcp_port,
            ),
            internet: self
                .internet
                .as_ref()
                .map(|i| mras_relay(i.host.as_deref(), i.address, i.udp_port, i.tcp_port)),
            minutes: self.lifetime_minutes,
        })
    }
}

/// Several front-end nodes (plan §5, SRV-SR-21): node-to-node traffic over mutual TLS with
/// a CA of its own; every node certificate carries its node id as DNS name.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Cluster {
    /// This node's id (one of `nodes`, or of `media` on a media node).
    pub node: String,
    /// Address for the other nodes.
    pub listen: SocketAddr,
    /// The cluster CA (only for node certificates).
    pub ca: PathBuf,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    /// Seconds between heartbeats.
    #[serde(default = "default_heartbeat")]
    pub heartbeat: u64,
    /// A node not heard from for this many seconds is down.
    #[serde(default = "default_down_after")]
    pub down_after: u64,
    /// Users registered here whose home moved to another node (a node came back, or this
    /// one drains) are handed over at this rate, so their clients do not all sign in at once.
    #[serde(default = "default_hand_over_per_second")]
    pub hand_over_per_second: usize,
    /// On SIGTERM or SIGINT the node drains: it hands its partitions and users to the other
    /// nodes and stops once none is left here, after at most this many seconds (0: stop at
    /// once).
    #[serde(default = "default_drain_seconds")]
    pub drain_seconds: u64,
    /// The front ends (on a media node: those that may place legs here).
    pub nodes: Vec<ClusterNode>,
    /// Media nodes (role `media` without `frontend`): a front end places the A/V legs of its
    /// conferences there; a media node names itself here.
    #[serde(default)]
    pub media: Vec<MediaNode>,
    /// A/V legs this front end places on the media nodes, at most (all conferences).
    #[serde(default = "default_media_legs")]
    pub media_legs: usize,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MediaNode {
    pub id: String,
    /// `host:port` of the media node's cluster listener.
    pub address: String,
}

fn default_media_legs() -> usize {
    500
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClusterNode {
    pub id: String,
    /// `host:port` of the node's cluster listener.
    pub address: String,
    /// `host:port` where clients reach the node's SIP listener (the redirect target); the host
    /// must be named in the node's SIP certificate and lie in a SIP domain.
    pub sip: String,
}

fn default_heartbeat() -> u64 {
    1
}

fn default_down_after() -> u64 {
    5
}

fn default_hand_over_per_second() -> usize {
    20
}

fn default_drain_seconds() -> u64 {
    60
}

/// Persistent data (plan §5): exactly one of `sqlite` or `postgres`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Store {
    /// Path of the SQLite database (development, small installations).
    pub sqlite: Option<PathBuf>,
    /// libpq-style connection string, e.g. `host=/run/postgresql dbname=commscraft`.
    /// A TCP host needs `ca`: the connection is always TLS with a verified certificate.
    pub postgres: Option<String>,
    pub ca: Option<PathBuf>,
    /// PEM: client certificate (chain) and key for PostgreSQL certificate authentication
    /// (pg_hba `cert`); both or neither. No password is ever put in the connection string.
    pub certificate: Option<PathBuf>,
    pub private_key: Option<PathBuf>,
    /// SRV-SR-34: seconds between reads of the directory's revision (the deadline for a
    /// change to reach this node when no cluster message does), 1 … 300.
    #[serde(default = "default_directory_poll")]
    pub directory_poll_seconds: u64,
    /// SRV-SR-34: the store unanswered for this long, the node fails closed (only the
    /// configuration file's users), 60 … 86 400.
    #[serde(default = "default_directory_stale")]
    pub directory_stale_seconds: u64,
}

fn default_directory_poll() -> u64 {
    10
}

fn default_directory_stale() -> u64 {
    300
}

/// The admin API: HTTPS with mutual TLS (SRV-SR-11).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Admin {
    /// Should be a management address, e.g. `127.0.0.1:8443`.
    pub listen: SocketAddr,
    /// PEM: the CA that issues administrator certificates (only this one is trusted).
    pub client_ca: PathBuf,
    pub admins: Vec<AdminEntry>,
    /// SRV-SR-44: changes that take effect only once a second administrator with the same role
    /// approves them (`users`, `rooms`, `oidc`); `[]` turns the four-eyes principle off (a
    /// documented deviation). Each listed kind needs none or at least two administrators with
    /// its role.
    #[serde(default = "default_dual_control")]
    pub dual_control: Vec<commscraft_core_web::admin::Area>,
    /// How long a change waits for approval (seconds, 300..=86400).
    #[serde(default = "default_approval_ttl")]
    pub approval_ttl_seconds: u64,
}

fn default_dual_control() -> Vec<commscraft_core_web::admin::Area> {
    vec![
        commscraft_core_web::admin::Area::Users,
        commscraft_core_web::admin::Area::Rooms,
    ]
}

fn default_approval_ttl() -> u64 {
    3600
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminEntry {
    pub name: String,
    /// SHA-256 of the administrator certificate (DER), hex; `:` separators allowed.
    pub fingerprint: String,
    pub roles: Vec<commscraft_core_web::admin::Role>,
}

/// Lync Autodiscover ([MS-OCDISCWS]); the certificate must also name
/// Liveness and readiness probes (`/livez`, `/readyz`) over HTTPS with the SIP certificate,
/// without authentication; they tell nothing but live/ready.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Health {
    pub listen: SocketAddr,
    /// How long an edge or relay serves on after SIGTERM while `/readyz` says 503, so that load
    /// balancers take it out first: at least their check interval times the failures they
    /// count, plus a margin, and below the grace period (Kubernetes 30 s by default). 1 … 60 s.
    #[serde(default = "default_stop_linger")]
    pub stop_linger_seconds: u64,
}

/// The linger with `[health]` but without `stop_linger_seconds`: above common checks of load
/// balancers (e.g. every 2 s, 3 failures; or every 5 s, 2 failures) and within the grace period.
pub const DEFAULT_STOP_LINGER: u64 = 15;

fn default_stop_linger() -> u64 {
    DEFAULT_STOP_LINGER
}

/// SIP over secure WebSocket (RFC 7118) for the CommSCraft client, e.g. behind an ingress on 443.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WebSocket {
    /// e.g. `0.0.0.0:443` or a port behind a reverse proxy.
    pub listen: SocketAddr,
    /// Request path of the WebSocket handshake.
    #[serde(default = "default_ws_path")]
    pub path: String,
    /// Certificate and key for this listener; default: the SIP listener's.
    pub certificate: Option<PathBuf>,
    pub private_key: Option<PathBuf>,
    /// The `wss://` URL clients use, named in `/.well-known/commscraft` (e.g. behind a reverse
    /// proxy); default: `wss://<server.fqdn>:<listen port><path>`.
    pub public_url: Option<String>,
}

/// The external identity provider whose access tokens open a WebSocket connection
/// (SRV-SR-31). The server is a resource server only: clients get their tokens from the provider
/// themselves (named to them in `/.well-known/commscraft`).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Oidc {
    /// The issuer identifier (`https://…`, compared exactly with `iss` and the metadata).
    pub issuer: String,
    /// The audience this server expects in `aud`.
    pub audience: String,
    /// The public client the CommSCraft client uses at the provider.
    pub client_id: String,
    /// The scopes the client asks for.
    #[serde(default = "default_oidc_scope")]
    pub scope: String,
    /// Scopes the access token must carry.
    #[serde(default)]
    pub required_scopes: Vec<String>,
    /// The claim holding the user's SIP address (`sip:` may be left out).
    #[serde(default = "default_identity_claim")]
    pub identity_claim: String,
    /// Further `typ` values accepted besides `at+jwt` (a documented deviation for providers
    /// that issue `JWT`).
    #[serde(default)]
    pub accept_types: Vec<String>,
    /// RS256 (PKCS#1 v1.5) signatures: a documented deviation (TR-02102-1 §1.5).
    #[serde(default)]
    pub allow_rs256: bool,
    /// Without a token a WebSocket connection is refused (otherwise MS-SIPAE still works on it).
    #[serde(default)]
    pub require: bool,
    /// Trust anchors (PEM) for the provider's metadata and key set.
    pub ca: PathBuf,
    /// SRV-SR-42: how often the key set is fetched (seconds, 60..=86400), and how old the
    /// last fetched key set may get while the provider does not answer before every token is
    /// refused (seconds, more than the refresh interval, at most 7 days).
    #[serde(default = "default_jwks_refresh")]
    pub jwks_refresh_seconds: u64,
    #[serde(default = "default_jwks_max_age")]
    pub jwks_max_age_seconds: u64,
    /// SRV-SR-42: key IDs never used, whatever the provider publishes (a compromised key that
    /// should stay refused after a restart).
    #[serde(default)]
    pub denied_key_ids: Vec<String>,
}

fn default_jwks_refresh() -> u64 {
    900
}

fn default_jwks_max_age() -> u64 {
    21_600
}

fn default_oidc_scope() -> String {
    "openid".to_string()
}

fn default_identity_claim() -> String {
    "sip".to_string()
}

/// A scope token ([RFC 6749] §3.3: `%x21 / %x23-5B / %x5D-7E`).
fn scope_token_ok(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 128
        && t.bytes()
            .all(|b| b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b))
}

impl Oidc {
    pub fn check(&self) -> Result<(), String> {
        if !(60..=86_400).contains(&self.jwks_refresh_seconds)
            || self.jwks_max_age_seconds <= self.jwks_refresh_seconds
            || self.jwks_max_age_seconds > 7 * 86_400
        {
            return Err("[oidc] jwks_refresh_seconds must be 60..=86400 and \
                 jwks_max_age_seconds more than it, at most 604800"
                .into());
        }
        if self.denied_key_ids.len() > 256
            || self
                .denied_key_ids
                .iter()
                .any(|k| k.is_empty() || k.len() > 256 || k.chars().any(char::is_control))
        {
            return Err("[oidc] denied_key_ids: at most 256 key IDs of 1..=256 characters".into());
        }
        let plain = |v: &str| {
            !v.is_empty()
                && v.len() <= 256
                && v.chars()
                    .all(|c| c.is_ascii_graphic() && !"\"\\".contains(c))
        };
        let rest = self
            .issuer
            .strip_prefix("https://")
            .ok_or("oidc.issuer must be an https URL")?;
        let host = rest.split(['/', ':']).next().unwrap_or("");
        if host.is_empty() || !plain(&self.issuer) || self.issuer.contains(['?', '#', '@']) {
            return Err("oidc.issuer must be https://host[:port][/path] (RFC 8414 §2)".into());
        }
        if !plain(&self.audience) || !plain(&self.client_id) {
            return Err("oidc.audience and oidc.client_id: 1 … 256 printable characters".into());
        }
        if !self.scope.split(' ').all(scope_token_ok)
            || !self.required_scopes.iter().all(|s| scope_token_ok(s))
        {
            return Err("oidc.scope / required_scopes: scope tokens of RFC 6749 §3.3".into());
        }
        let name_ok = |v: &str, extra: &str| {
            !v.is_empty()
                && v.len() <= 64
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
        };
        if !name_ok(&self.identity_claim, "_-.:") {
            return Err("oidc.identity_claim: 1 … 64 of a-z A-Z 0-9 _ - . :".into());
        }
        if !self.accept_types.iter().all(|t| name_ok(t, "+/-._")) {
            return Err("oidc.accept_types: media types".into());
        }
        Ok(())
    }
}

fn default_ws_path() -> String {
    "/sip".to_string()
}

/// `lyncdiscoverinternal.<domain>` (and `lyncdiscover.<domain>`) of every served domain.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Autodiscover {
    /// Usually `0.0.0.0:443` (needs CAP_NET_BIND_SERVICE).
    pub listen: SocketAddr,
    /// Certificate and key for this listener; default: the SIP listener's.
    pub certificate: Option<PathBuf>,
    pub private_key: Option<PathBuf>,
    /// Host and port in the links; default: `server.fqdn` and the listen port.
    pub web_host: Option<String>,
    pub web_port: Option<u16>,
    /// `internal` (default) or `external`.
    #[serde(default = "internal")]
    pub access_location: String,
    /// SIP access point for clients outside, e.g. an Access Edge: `"sip.example.org:443"`.
    pub external_access: Option<String>,
    /// SRV-SR-47: HTTP Negotiate on this listener and its TLS channel (`tls-server-end-point`):
    /// `verify` (default) refuses a token bound to another channel and takes one without
    /// binding; `require` refuses that too.
    #[serde(default)]
    pub kerberos_channel_binding: ChannelBinding,
}

/// SRV-SR-47: how HTTP Negotiate treats the TLS channel binding.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ChannelBinding {
    #[default]
    Verify,
    Require,
}

/// TLS-DSK ([MS-SIPAE] §3.3.5.2): the server's own certificate service issues user certificates
/// from this CA (SRV-SR-18); the TLS-DSK handshake trusts only it. Needs `[autodiscover]`: the
/// service runs on that HTTPS listener, and the keytab needs `HTTP/<web_host>`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TlsDsk {
    /// PEM: the user CA certificate.
    pub user_ca_certificate: PathBuf,
    /// PEM: its PKCS#8 key (mode 0600; ECDSA P-384 recommended).
    pub user_ca_key: PathBuf,
    /// Validity of issued certificates, 1 … 365 days.
    #[serde(default = "default_validity")]
    pub validity_days: u64,
}

/// Address book import from Microsoft AD or Samba AD: LDAPS or StartTLS with a
/// verified certificate, Kerberos bind (SASL GSSAPI) with the server's own principal from the
/// keytab (`KRB5_CLIENT_KTNAME`). Needs a `[store]`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Ldap {
    /// `ldaps://dc.example.org` or `ldap://dc.example.org` (StartTLS); a name, not an address.
    pub url: String,
    /// PEM: the CA(s) of the directory's TLS certificate (only these are trusted).
    pub ca: PathBuf,
    /// The server's account in the directory, e.g. `sip/cs01.example.org@EXAMPLE.ORG`.
    pub principal: String,
    /// Search base, e.g. `DC=example,DC=org`.
    pub base: String,
    #[serde(default = "default_user_filter")]
    pub user_filter: String,
    #[serde(default = "default_group_filter")]
    pub group_filter: String,
    /// Attribute with the SIP address: `msRTCSIP-PrimaryUserAddress` (SfB schema), `mail`,
    /// `userPrincipalName`, or `sAMAccountName` together with `sip_domain`.
    #[serde(default = "default_sip_attribute")]
    pub sip_attribute: String,
    pub sip_domain: Option<String>,
    /// Kerberos realm of the accounts; default: the realm of `principal`.
    pub realm: Option<String>,
    /// Seconds between imports, 300 … 86400.
    #[serde(default = "default_ldap_interval")]
    pub interval: u64,
    /// 10 … 1000 (Active Directory's default MaxPageSize is 1000).
    #[serde(default = "default_page_size")]
    pub page_size: i32,
}

fn default_user_filter() -> String {
    "(&(objectCategory=person)(objectClass=user))".into()
}

fn default_group_filter() -> String {
    // Distribution lists are found by their mail address ([MS-DLX] §3.1.4.1).
    "(&(objectClass=group)(mail=*))".into()
}

fn default_sip_attribute() -> String {
    "msRTCSIP-PrimaryUserAddress".into()
}

fn default_ldap_interval() -> u64 {
    3600
}

fn default_page_size() -> i32 {
    500
}

/// NTLM as an insecure test mode (SRV-SR-02: not in the BSI profile; MD4/MD5/RC4,
/// password-equivalent secrets). Only with `insecure = true`; warned about at every start.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NtlmTestMode {
    /// Must be `true`: the operator acknowledges that this is not for production.
    pub insecure: bool,
    /// NetBIOS domain announced in the CHALLENGE, e.g. `EXAMPLE`.
    pub netbios_domain: String,
    pub users: Vec<NtlmTestUser>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NtlmTestUser {
    pub user: String,
    /// File with the password (one line; mode 0600, owned by the service user).
    pub password_file: PathBuf,
    /// Principal for the directory, e.g. `ntlmtest@EXAMPLE.TEST`.
    pub principal: String,
}

fn default_validity() -> u64 {
    180
}

fn internal() -> String {
    "internal".into()
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Server {
    /// The server's FQDN: TLS certificate name and Kerberos `sip/<fqdn>`.
    pub fqdn: String,
    /// SIP over TLS, e.g. `0.0.0.0:5061`.
    pub listen: SocketAddr,
    /// PEM: server certificate followed by the intermediate CAs.
    pub certificate: PathBuf,
    /// PEM: PKCS#8 or SEC1 private key (mode 0600).
    pub private_key: PathBuf,
    /// SIP domains served, e.g. `["example.test"]`.
    pub domains: Vec<String>,
    #[serde(default = "default_realm")]
    pub realm: String,
}

fn default_realm() -> String {
    commscraft_core_auth::DEFAULT_REALM.to_string()
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_connections: usize,
    pub max_endpoints_per_user: usize,
    pub registration_expires: u64,
    pub keepalive_timeout: u64,
    /// SRV-SR-41: client connections that have not signed in yet, in all and per source
    /// (IPv4 address, IPv6 /64). The rest of `max_connections` stays for signed-in users.
    #[serde(default = "default_max_unauthenticated")]
    pub max_unauthenticated: usize,
    #[serde(default = "default_max_unauthenticated_per_source")]
    pub max_unauthenticated_per_source: usize,
}

fn default_max_unauthenticated() -> usize {
    10_000
}

fn default_max_unauthenticated_per_source() -> usize {
    64
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 40_000,
            max_endpoints_per_user: 8,
            registration_expires: 7200,
            keepalive_timeout: 300,
            max_unauthenticated: default_max_unauthenticated(),
            max_unauthenticated_per_source: default_max_unauthenticated_per_source(),
        }
    }
}

/// Attempt limits (GS++ BER.3.11): failed sign-in attempts per source (IPv4 address, IPv6 /64)
/// and per proven principal before a temporary block; the block doubles per repetition.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Lockout {
    pub source_failures: u32,
    pub source_window: u64,
    pub principal_failures: u32,
    pub principal_window: u64,
    pub block: u64,
    pub max_block: u64,
}

impl Default for Lockout {
    fn default() -> Self {
        let s = commscraft_core_frontend::SOURCE_POLICY;
        let p = commscraft_core_frontend::PRINCIPAL_POLICY;
        Self {
            source_failures: s.threshold,
            source_window: s.window,
            principal_failures: p.threshold,
            principal_window: p.window,
            block: s.block,
            max_block: s.max_block,
        }
    }
}

impl Lockout {
    pub fn source_policy(&self) -> commscraft_core_frontend::LockoutPolicy {
        commscraft_core_frontend::LockoutPolicy {
            threshold: self.source_failures,
            window: self.source_window,
            block: self.block,
            max_block: self.max_block,
        }
    }

    pub fn principal_policy(&self) -> commscraft_core_frontend::LockoutPolicy {
        commscraft_core_frontend::LockoutPolicy {
            threshold: self.principal_failures,
            window: self.principal_window,
            block: self.block,
            max_block: self.max_block,
        }
    }
}

/// What the in-band provisioning tells the clients ([MS-SIPREGE] 20250819 §2.2.2.5).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Provisioning {
    /// Name of the organisation shown by the client.
    pub organization: Option<String>,
    /// Presence privacy mode (`EnablePrivacyMode`).
    pub privacy_mode: bool,
    /// `hd720p`, `vga` or `cif`.
    pub max_video: String,
    /// SRV-SR-58: announce the QoE service (`qosUri`) and take the clients' quality reports and
    /// ratings; only counted figures are kept (`/metrics`). Off unless chosen (least
    /// functionality, NIST CM-7).
    pub quality_reports: bool,
}

impl Default for Provisioning {
    fn default() -> Self {
        Self {
            organization: None,
            privacy_mode: false,
            max_video: "hd720p".into(),
            quality_reports: false,
        }
    }
}

impl Provisioning {
    pub fn core_config(&self) -> Result<commscraft_core_frontend::ProvisioningConfig, String> {
        use commscraft_core_frontend::VideoRate;
        let max_video_rate = match self.max_video.as_str() {
            "hd720p" => VideoRate::Hd720p,
            "vga" => VideoRate::Vga,
            "cif" => VideoRate::Cif,
            _ => return Err("provisioning.max_video must be hd720p, vga or cif".into()),
        };
        Ok(commscraft_core_frontend::ProvisioningConfig {
            organization: self.organization.clone(),
            privacy_mode: self.privacy_mode,
            max_video_rate,
            ..commscraft_core_frontend::ProvisioningConfig::default()
        })
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct User {
    /// Kerberos principal, e.g. `alice@CONTOSO.TEST`.
    pub principal: String,
    /// SIP address, e.g. `sip:alice@example.test`.
    pub sip: String,
}

/// A node's role. A node opens only the listeners of its roles and holds only the keys they need,
/// so roles can be put into different network zones (deny by default between them).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// SIP over TLS and WebSocket, registrar, presence, conferences; needs the Kerberos keytab.
    Frontend,
    /// The media relay (TURN, `[relay]` with `serve`).
    Relay,
    /// The A/V MCU (`[av]`); for now on a front end.
    Media,
    /// The web services (`[autodiscover]`: Autodiscover, `/.well-known/commscraft`, meeting
    /// links, address book, certificate service).
    Web,
    /// The edge in the DMZ (`[edge]`): SIP over secure WebSocket from outside, carried to the
    /// front ends over tunnels they open; no keytab, no store, no directory.
    Edge,
}

/// `[edge]`: the edge's two listeners.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    /// SIP over secure WebSocket from outside, e.g. `0.0.0.0:443`.
    pub listen: SocketAddr,
    /// Request path of the WebSocket handshake.
    #[serde(default = "default_ws_path")]
    pub path: String,
    /// Certificate and key for clients (a publicly trusted one); default: `[server]`'s.
    pub certificate: Option<PathBuf>,
    pub private_key: Option<PathBuf>,
    /// The tunnels from the front ends, e.g. `0.0.0.0:5072` (open only towards them).
    pub tunnel_listen: SocketAddr,
    /// PEM: the CA of the front ends' client certificates (only these may open a tunnel).
    pub tunnel_ca: PathBuf,
    /// Certificate and key the tunnel listener shows the front ends; default: `[server]`'s.
    pub tunnel_certificate: Option<PathBuf>,
    pub tunnel_private_key: Option<PathBuf>,
    /// The URL `/.well-known/commscraft` on the edge names; default
    /// `wss://<server.fqdn>[:port]<path>`.
    pub public_url: Option<String>,
    /// Client connections from one source address at most.
    #[serde(default = "default_edge_per_source")]
    pub max_per_source: usize,
}

fn default_edge_per_source() -> usize {
    32
}

/// `[edge_link]`: the edges this front end serves.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EdgeLink {
    /// `host:port` of each edge's tunnel listener; the host is checked against its certificate.
    pub edges: Vec<String>,
    /// PEM: the CA of the edges' tunnel certificates.
    pub ca: PathBuf,
    /// The front end's client certificate and key for the tunnels.
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    /// The edges' public origin (`https://host[:port]`, no path): clients outside reach the
    /// address book services there (SRV-SR-60); without, the provisioning names ours.
    #[serde(default)]
    pub web_url: Option<String>,
}

impl EdgeLink {
    /// The edges as (host, port), checked.
    pub fn targets(&self) -> Result<Vec<(String, u16)>, String> {
        if self.edges.is_empty() {
            return Err("edge_link.edges: name at least one edge".into());
        }
        self.edges
            .iter()
            .map(|e| dns_target(e, "edge_link.edges"))
            .collect()
    }
}

/// A `host:port` with a DNS name (checked against the peer's certificate) and a port above 0.
fn dns_target(e: &str, what: &str) -> Result<(String, u16), String> {
    let (h, p) = e
        .rsplit_once(':')
        .ok_or_else(|| format!("{what}: {e}: host:port expected"))?;
    let port: u16 = p
        .parse()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(|| format!("{what}: {e}: bad port"))?;
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if !ok {
        return Err(format!("{what}: {e}: a DNS name is needed"));
    }
    Ok((h.to_ascii_lowercase(), port))
}

/// `[syslog]`: every log line also to a SIEM, as syslog over TLS with mutual authentication
/// (RFC 5424, RFC 5425; SRV-SR-64). The journal stays the complete copy.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Syslog {
    /// `host:port` of the collector (RFC 5425: 6514); the host is checked against its certificate.
    pub server: String,
    /// PEM: the CA of the collector's certificate.
    pub ca: PathBuf,
    /// This node's client certificate and key (the collector authenticates the sender).
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    /// `daemon`, `auth`, `authpriv`, `audit`, `local0` … `local7`.
    #[serde(default = "default_syslog_facility")]
    pub facility: String,
    /// HOSTNAME of the messages; default `server.fqdn`.
    #[serde(default)]
    pub hostname: Option<String>,
    /// Lines waiting for the collector at most (100 … 1 000 000); beyond, lines are counted
    /// as dropped and stay in the journal only.
    #[serde(default = "default_syslog_queue")]
    pub queue: usize,
}

fn default_syslog_facility() -> String {
    "local0".into()
}

fn default_syslog_queue() -> usize {
    10_000
}

impl Syslog {
    /// The collector as (host, port), checked.
    pub fn target(&self) -> Result<(String, u16), String> {
        dns_target(&self.server, "syslog.server")
    }

    /// The message header for this node, checked.
    pub fn header(&self, fqdn: &str) -> Result<commscraft_core_audit::syslog::Header, String> {
        let facility = commscraft_core_audit::syslog::Facility::from_name(&self.facility)
            .ok_or_else(|| format!("syslog.facility: {}: unknown", self.facility))?;
        let host = self.hostname.as_deref().unwrap_or(fqdn);
        commscraft_core_audit::syslog::Header::new(
            facility,
            host,
            "commscraft-core",
            std::process::id(),
        )
        .ok_or_else(|| format!("syslog.hostname: {host}: printable ASCII, at most 255"))
    }
}

/// The effective roles of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Roles {
    pub frontend: bool,
    pub relay: bool,
    pub media: bool,
    pub web: bool,
    pub edge: bool,
}

impl Roles {
    /// The names of the roles that are on, in a fixed order (for the log and `--check-config`).
    pub fn names(&self) -> Vec<&'static str> {
        [
            ("frontend", self.frontend),
            ("relay", self.relay),
            ("media", self.media),
            ("web", self.web),
            ("edge", self.edge),
        ]
        .into_iter()
        .filter_map(|(n, on)| on.then_some(n))
        .collect()
    }
}

impl Config {
    /// This node's id: the cluster node id, else the server's name (audit lines and anchors).
    pub fn node_id(&self) -> String {
        self.cluster
            .as_ref()
            .map_or_else(|| self.server.fqdn.clone(), |c| c.node.clone())
    }

    /// The node's roles: as configured, else derived from the sections (the behaviour before
    /// roles existed: a front end with whatever else is configured).
    pub fn roles(&self) -> Roles {
        match &self.roles {
            Some(list) => Roles {
                frontend: list.contains(&Role::Frontend),
                relay: list.contains(&Role::Relay),
                media: list.contains(&Role::Media),
                web: list.contains(&Role::Web),
                edge: list.contains(&Role::Edge),
            },
            None => Roles {
                frontend: true,
                relay: self.relay.as_ref().is_some_and(|r| r.serve),
                media: self.av.is_some(),
                web: self.autodiscover.is_some(),
                edge: false,
            },
        }
    }

    /// The node's own listening ports, which the relay never treats as a peer (SRV-SR-25):
    /// SIP over TLS only on a front end, every other listener as configured.
    pub fn service_ports(&self) -> Vec<u16> {
        let mut ports = Vec::new();
        if self.roles().frontend {
            ports.push(self.server.listen.port());
        }
        ports.extend(self.websocket.as_ref().map(|w| w.listen.port()));
        ports.extend(self.admin.as_ref().map(|a| a.listen.port()));
        ports.extend(self.health.as_ref().map(|a| a.listen.port()));
        ports.extend(self.autodiscover.as_ref().map(|a| a.listen.port()));
        ports.extend(self.cluster.as_ref().map(|a| a.listen.port()));
        if let Some(e) = &self.edge {
            ports.push(e.listen.port());
            ports.push(e.tunnel_listen.port());
        }
        ports
    }

    /// The sections must match the roles (SRV-SR-29): a role without its section, or a section
    /// whose listener or key the node's roles do not need, stops the start.
    fn check_roles(&self) -> Result<(), String> {
        if let Some(list) = &self.roles {
            if list.is_empty() {
                return Err("roles: name at least one role".into());
            }
            let mut seen = list.clone();
            seen.dedup();
            if seen.len() != list.len() {
                return Err("roles: a role is named twice".into());
            }
        }
        let r = self.roles();
        let serves = self.relay.as_ref().is_some_and(|x| x.serve);
        if r.relay != serves {
            return Err(if r.relay {
                "roles: relay needs [relay] with serve = true".into()
            } else {
                "roles: [relay] serve = true needs the relay role".into()
            });
        }
        if r.media != self.av.is_some() {
            return Err(if r.media {
                "roles: media needs [av]".into()
            } else {
                "roles: [av] needs the media role".into()
            });
        }
        let media_node = self.cluster.as_ref().is_some_and(Cluster::is_media_node);
        let remote_media = self.cluster.as_ref().is_some_and(|c| !c.media.is_empty());
        if r.media && !r.frontend && !media_node {
            // A media node of its own is named in [[cluster.media]], where the front ends
            // find it.
            return Err("roles: media without frontend needs [cluster] naming this node in [[cluster.media]]".into());
        }
        if media_node && (r.frontend || r.web || r.edge || !r.media) {
            return Err("roles: a node in [[cluster.media]] runs media (and relay) only".into());
        }
        if r.frontend && r.media && remote_media {
            // One place for the legs: the A/V MCU here or on the media nodes.
            return Err("roles: a front end with [[cluster.media]] runs no media itself".into());
        }
        if r.web != self.autodiscover.is_some() {
            return Err(if r.web {
                "roles: web needs [autodiscover]".into()
            } else {
                "roles: [autodiscover] needs the web role".into()
            });
        }
        if r.edge != self.edge.is_some() {
            return Err(if r.edge {
                "roles: edge needs [edge]".into()
            } else {
                "roles: [edge] needs the edge role".into()
            });
        }
        if r.edge && (r.frontend || r.media || r.web) {
            // The edge sits in the DMZ: nothing there may hold the keytab, the store or the
            // user CA key.
            return Err("roles: edge goes only with relay (the DMZ holds no keys)".into());
        }
        if let Some(e) = &self.edge {
            if !e.path.starts_with('/') {
                return Err(format!("edge.path must start with '/': {}", e.path));
            }
            if e.max_per_source == 0 {
                return Err("edge.max_per_source must be at least 1".into());
            }
            self.edge_url()?;
            if self.store.is_some() || !self.users.is_empty() {
                return Err("roles: an edge has no [store] or [[users]]".into());
            }
        }
        if let Some(l) = &self.syslog {
            l.target()?;
            l.header(&self.server.fqdn)?;
            if !(100..=1_000_000).contains(&l.queue) {
                return Err("syslog.queue: 100 … 1000000".into());
            }
        }
        if let Some(l) = &self.edge_link {
            l.targets()?;
            if let Some(u) = &l.web_url {
                let authority = u
                    .strip_prefix("https://")
                    .filter(|a| !a.contains(['/', '?', '#']))
                    .ok_or("edge_link.web_url: https://host[:port] without a path expected")?;
                commscraft_core_web::wellknown::check_url(&format!("wss://{authority}/"))
                    .map_err(|e| format!("edge_link.web_url: {e}"))?;
            }
        }
        if !r.frontend {
            for (name, set) in [
                ("websocket", self.websocket.is_some()),
                // A media node's [cluster] names the front ends it serves.
                ("cluster", self.cluster.is_some() && !media_node),
                ("ldap", self.ldap.is_some()),
                ("ntlm_test_mode", self.ntlm_test_mode.is_some()),
                ("persistent_chat", self.persistent_chat.is_some()),
                ("edge_link", self.edge_link.is_some()),
            ] {
                if set {
                    return Err(format!("roles: [{name}] needs the frontend role"));
                }
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn parse(text: &str) -> Result<Self, String> {
        Self::parse_for(text, None)
    }

    /// Like [`Config::parse`], for cluster node `node` when given (`--node`, e.g. the pod name
    /// of a StatefulSet, so that all nodes share one file): it replaces `cluster.node`, and
    /// `{node}` in the paths of the node certificate and key.
    pub fn parse_for(text: &str, node: Option<&str>) -> Result<Self, String> {
        Self::parse_with(text, node, &|v| std::env::var(v).ok())
    }

    /// `parse_for` with the environment as a function (tests).
    pub fn parse_with(
        text: &str,
        node: Option<&str>,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, String> {
        let mut cfg: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        if let Some(a) = cfg.av.as_mut() {
            a.resolve(env)?;
        }
        if let Some(r) = cfg.relay.as_mut() {
            r.resolve(node, env)?;
        }
        if let Some(n) = node {
            let c = cfg
                .cluster
                .as_mut()
                .ok_or("--node needs a [cluster] section")?;
            let fill =
                |p: &std::path::Path| PathBuf::from(p.to_string_lossy().replace("{node}", n));
            c.node = n.to_string();
            c.certificate = fill(&c.certificate);
            c.private_key = fill(&c.private_key);
            // SRV-SR-64: each node with its own client certificate and HOSTNAME.
            if let Some(l) = cfg.syslog.as_mut() {
                l.certificate = fill(&l.certificate);
                l.private_key = fill(&l.private_key);
                l.hostname = l.hostname.as_ref().map(|h| h.replace("{node}", n));
            }
        }
        cfg.check()?;
        Ok(cfg)
    }

    /// Plausibility checks beyond the syntax.
    fn check(&self) -> Result<(), String> {
        let s = &self.server;
        let host_ok = |h: &str| {
            !h.is_empty()
                && h.len() <= 253
                && h.split('.').all(|l| {
                    !l.is_empty()
                        && l.len() <= 63
                        && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                })
        };
        if !host_ok(&s.fqdn) {
            return Err("server.fqdn is not a host name".into());
        }
        self.websocket_url()?;
        if self
            .health
            .as_ref()
            .is_some_and(|h| !(1..=60).contains(&h.stop_linger_seconds))
        {
            return Err("health.stop_linger_seconds must be 1 … 60".into());
        }
        if let Some(o) = &self.oidc {
            o.check()?;
            if self.websocket.is_none() && self.edge_link.is_none() {
                return Err(
                    "[oidc] needs [websocket] or [edge_link]: tokens come with the WebSocket handshake".into(),
                );
            }
        }
        self.check_roles()?;
        if s.domains.is_empty() || !s.domains.iter().all(|d| host_ok(d)) {
            return Err("server.domains must list SIP domains".into());
        }
        if s.realm.is_empty() || s.realm.contains(['"', '\\', '<', '>']) {
            return Err("server.realm contains unusable characters".into());
        }
        let l = &self.limits;
        // Larger values than max_connections count as max_connections (SRV-SR-41).
        if l.max_unauthenticated == 0 || l.max_unauthenticated_per_source == 0 {
            return Err(
                "[limits] max_unauthenticated and max_unauthenticated_per_source must be > 0"
                    .into(),
            );
        }
        if l.max_connections == 0 || l.max_endpoints_per_user == 0 {
            return Err("limits must be positive".into());
        }
        if !(commscraft_srv_registrar_min()..=86_400).contains(&l.registration_expires) {
            return Err("limits.registration_expires must be 30 … 86400".into());
        }
        if !(30..=3600).contains(&l.keepalive_timeout) {
            return Err("limits.keepalive_timeout must be 30 … 3600".into());
        }
        self.provisioning.core_config()?;
        let k = &self.lockout;
        if !(3..=1000).contains(&k.source_failures) || !(3..=100).contains(&k.principal_failures) {
            return Err("lockout: source_failures 3 … 1000, principal_failures 3 … 100".into());
        }
        if !(60..=86_400).contains(&k.source_window) || !(60..=86_400).contains(&k.principal_window)
        {
            return Err("lockout: windows must be 60 … 86400 s".into());
        }
        if !(10..=86_400).contains(&k.block) || !(k.block..=86_400).contains(&k.max_block) {
            return Err("lockout: block 10 … 86400 s, max_block block … 86400 s".into());
        }
        if let Some(o) = &self.provisioning.organization {
            if o.is_empty() || o.chars().count() > 128 || o.chars().any(char::is_control) {
                return Err(
                    "provisioning.organization must be 1 … 128 printable characters".into(),
                );
            }
        }
        if let Some(st) = &self.store {
            if !(1..=300).contains(&st.directory_poll_seconds) {
                return Err("store.directory_poll_seconds must be 1 … 300".into());
            }
            if !(60..=86_400).contains(&st.directory_stale_seconds) {
                return Err("store.directory_stale_seconds must be 60 … 86400".into());
            }
            if st.sqlite.is_some() == st.postgres.is_some() {
                return Err("store: set exactly one of sqlite or postgres".into());
            }
            if st.certificate.is_some() != st.private_key.is_some() {
                return Err("store: set both certificate and private_key, or neither".into());
            }
            if st.certificate.is_some() && (st.postgres.is_none() || st.ca.is_none()) {
                return Err("store: a client certificate needs postgres and ca".into());
            }
        }
        if let Some(a) = &self.admin {
            if a.admins.is_empty() {
                return Err("admin.admins must name at least one administrator".into());
            }
            for e in &a.admins {
                if normalise_fingerprint(&e.fingerprint).is_none() {
                    return Err(format!(
                        "admin: fingerprint of {:?} is not SHA-256 hex",
                        e.name
                    ));
                }
                if e.name.is_empty()
                    || e.name.len() > 64
                    || !e
                        .name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "-_.@".contains(c))
                {
                    return Err("admin: names are 1 … 64 of A-Z a-z 0-9 - _ . @".into());
                }
            }
            // SRV-SR-44: separate identities, and a second administrator for each kind of
            // change that needs one.
            let mut names = std::collections::HashSet::new();
            let mut prints = std::collections::HashSet::new();
            for e in &a.admins {
                if !names.insert(e.name.as_str())
                    || !prints.insert(normalise_fingerprint(&e.fingerprint))
                {
                    return Err(format!(
                        "admin: {:?} – every administrator needs a name and a certificate of their own",
                        e.name
                    ));
                }
            }
            for area in &a.dual_control {
                let n = a
                    .admins
                    .iter()
                    .filter(|e| e.roles.contains(&area.role()))
                    .count();
                if n == 1 {
                    return Err(format!(
                        "admin.dual_control: changes of {:?} need a second administrator with the role {:?} (or leave them out of dual_control)",
                        area.name(),
                        area.role()
                    ));
                }
            }
            if !(300..=86_400).contains(&a.approval_ttl_seconds) {
                return Err("admin.approval_ttl_seconds must be 300..=86400".into());
            }
            // Without the front end (edge, relay) the API shows status and metrics only.
            if self.store.is_none() && self.roles().frontend {
                return Err("admin needs a [store]".into());
            }
        }
        if let Some(p) = &self.persistent_chat {
            if self.store.is_none() {
                return Err("persistent_chat needs a [store]".into());
            }
            if p.retention_days
                .is_some_and(|d| !(1..=MAX_RETENTION_DAYS).contains(&d))
            {
                return Err(format!(
                    "persistent_chat.retention_days must be 1 … {MAX_RETENTION_DAYS}"
                ));
            }
            if p.display_name.as_ref().is_some_and(|n| {
                n.trim().is_empty()
                    || n.len() > MAX_CHAT_DISPLAY_NAME
                    || n.chars().any(char::is_control)
            }) {
                return Err("persistent_chat.display_name: 1 … 64 characters".into());
            }
        }
        if let Some(r) = &self.relay {
            r.check()?;
        }
        if let Some(a) = &self.av {
            a.check()?;
            if a.relay && !self.relay.as_ref().is_some_and(|r| r.serve) {
                return Err("av.relay needs [relay] with serve = true on this node".into());
            }
            // Every relayed leg takes two relay ports of this node's relay.
            if let Some(r) = self.relay.as_ref().filter(|_| a.relay) {
                let (lo, hi) = r.ports;
                if usize::from(hi.saturating_sub(lo)) + 1 < a.max_legs.saturating_mul(2) {
                    return Err(
                        "av.relay: relay.ports needs two ports per leg (av.max_legs)".into(),
                    );
                }
            }
            if let (Some((lo, hi)), Some(r)) = (a.ports, &self.relay) {
                if lo <= r.ports.1 && r.ports.0 <= hi {
                    return Err("av.ports must not overlap relay.ports".into());
                }
            }
        }
        if self.autodiscover.is_some() {
            self.autodiscover_config()?;
        }
        if let Some(t) = &self.tls_dsk {
            if self.autodiscover.is_none() {
                return Err(
                    "tls_dsk needs [autodiscover] (the certificate service runs there)".into(),
                );
            }
            if !(1..=commscraft_core_certprov::MAX_VALIDITY_DAYS).contains(&t.validity_days) {
                return Err("tls_dsk.validity_days must be 1 … 365".into());
            }
        }
        if let Some(c) = &self.cluster {
            c.check()?;
        }
        if let Some(n) = &self.ntlm_test_mode {
            if !n.insecure {
                return Err("ntlm_test_mode needs insecure = true (not for production)".into());
            }
            let nb_ok = |x: &str| {
                !x.is_empty()
                    && x.len() <= 15
                    && x.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            };
            if !nb_ok(&n.netbios_domain) || n.users.is_empty() {
                return Err(
                    "ntlm_test_mode: netbios_domain (1 … 15 of A-Z 0-9 -) and users".into(),
                );
            }
            for u in &n.users {
                let p = u.principal.to_ascii_lowercase();
                if u.user.is_empty()
                    || u.user.len() > 64
                    || u.user.contains(['@', '\\', ' '])
                    || !u.principal.contains('@')
                    || p.starts_with("sip:")
                {
                    return Err(format!(
                        "ntlm_test_mode: user {:?} or principal unusable",
                        u.user
                    ));
                }
            }
        }
        if self.ldap.is_some() {
            self.ldap_settings()?;
            if self.store.is_none() {
                return Err("ldap needs a [store]".into());
            }
        }
        for u in &self.users {
            let aor = commscraft_core_auth::normalise_aor(&u.sip)
                .ok_or_else(|| format!("users: {:?} is not a SIP address", u.sip))?;
            let domain = aor.rsplit('@').next().unwrap_or("");
            if !s.domains.iter().any(|d| d.eq_ignore_ascii_case(domain)) {
                return Err(format!("users: {aor} is not in server.domains"));
            }
            if !u.principal.contains('@')
                || u.principal.contains(char::is_whitespace)
                || u.principal.to_ascii_lowercase().starts_with("sip:")
            {
                return Err(format!("users: {:?} is not a principal", u.principal));
            }
        }
        Ok(())
    }

    /// The checked import settings and target of `[ldap]`.
    pub fn ldap_settings(
        &self,
    ) -> Result<(commscraft_core_ldap::Target, commscraft_core_ldap::Settings), String> {
        use commscraft_core_ldap::proto::parse_filter;
        let l = self.ldap.as_ref().ok_or("no [ldap]")?;
        let target = commscraft_core_ldap::Target::parse(&l.url)
            .ok_or("ldap.url must be ldaps://host[:port] or ldap://host[:port] with a DNS name")?;
        let user_filter = parse_filter(&l.user_filter).ok_or("ldap.user_filter is not a filter")?;
        let group_filter =
            parse_filter(&l.group_filter).ok_or("ldap.group_filter is not a filter")?;
        let attr_ok = !l.sip_attribute.is_empty()
            && l.sip_attribute.len() <= 64
            && l.sip_attribute
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !attr_ok {
            return Err("ldap.sip_attribute is not an attribute name".into());
        }
        let domains: Vec<String> = self
            .server
            .domains
            .iter()
            .map(|d| d.to_ascii_lowercase())
            .collect();
        if let Some(d) = &l.sip_domain {
            if !domains.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                return Err("ldap.sip_domain must be one of server.domains".into());
            }
        }
        let p = &l.principal;
        if p.matches('@').count() != 1 || p.starts_with('@') || p.ends_with('@') || p.len() > 256 {
            return Err("ldap.principal must be name@REALM".into());
        }
        if l.base.is_empty() || l.base.len() > 1024 || l.base.chars().any(char::is_control) {
            return Err("ldap.base is not a DN".into());
        }
        if !(300..=86_400).contains(&l.interval) {
            return Err("ldap.interval must be 300 … 86400 s".into());
        }
        if !(10..=1000).contains(&l.page_size) {
            return Err("ldap.page_size must be 10 … 1000".into());
        }
        let realm = match &l.realm {
            Some(r) => r.clone(),
            None => p
                .rsplit_once('@')
                .map(|(_, r)| r.to_string())
                .unwrap_or_default(),
        };
        if realm.is_empty() || !realm.bytes().all(|b| b.is_ascii_graphic() && b != b'@') {
            return Err("ldap.realm is not a realm".into());
        }
        Ok((
            target,
            commscraft_core_ldap::Settings {
                base: l.base.clone(),
                user_filter,
                group_filter,
                sip_attribute: l.sip_attribute.clone(),
                sip_domain: l.sip_domain.as_ref().map(|d| d.to_ascii_lowercase()),
                domains,
                realm,
                page_size: l.page_size,
                max_people: commscraft_core_store::address_book::MAX_PEOPLE,
                max_groups: commscraft_core_store::address_book::MAX_GROUPS,
            },
        ))
    }

    /// Principal → allowed AORs (normalised): the file's users plus the enabled users of the
    /// store whose domain is served.
    pub fn directory(&self, stored: &[commscraft_core_store::User]) -> Directory {
        let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for u in &self.users {
            if let Some(aor) = commscraft_core_auth::normalise_aor(&u.sip) {
                map.entry(u.principal.clone()).or_default().push(aor);
            }
        }
        for u in stored.iter().filter(|u| u.enabled) {
            if self
                .domains()
                .iter()
                .any(|d| u.sip.ends_with(&format!("@{d}")))
            {
                map.entry(u.principal.clone())
                    .or_default()
                    .push(u.sip.clone());
            }
        }
        let aors = map.values().flatten().cloned().collect();
        Directory {
            map,
            aors,
            certificates_revoked: BTreeMap::new(),
        }
    }

    /// The certificate service's URL for the TLS-DSK challenge (`sts-uri`), if TLS-DSK is on.
    pub fn sts_uri(&self) -> Option<String> {
        self.tls_dsk.as_ref()?;
        let a = self.autodiscover.as_ref()?;
        let host = a
            .web_host
            .clone()
            .unwrap_or_else(|| self.server.fqdn.clone())
            .to_ascii_lowercase();
        let port = a.web_port.unwrap_or(a.listen.port());
        Some(format!(
            "https://{host}:{port}{}",
            commscraft_core_certprov::PATH
        ))
    }

    /// The host of the certificate service (Kerberos `HTTP/<host>`).
    /// URL of the group expansion service ([MS-DLX]): on the [autodiscover] listener, only with
    /// the directory import.
    pub fn dlx_url(&self) -> Option<String> {
        self.ldap.as_ref()?;
        let a = self.autodiscover.as_ref()?;
        let host = self.web_host()?;
        let port = a.web_port.unwrap_or(a.listen.port());
        Some(format!(
            "https://{host}:{port}{}",
            commscraft_core_web::dlx::PATH
        ))
    }

    /// The address book services as clients outside reach them through the edges.
    pub fn external_books(&self) -> (Option<String>, Option<String>) {
        let base = self.edge_link.as_ref().and_then(|l| l.web_url.as_ref());
        let at = |path: &str| base.map(|b| format!("{b}{path}"));
        (
            self.dlx_url().and(at(commscraft_core_web::dlx::PATH)),
            self.abs_url().and(at(commscraft_core_web::abs::PATH)),
        )
    }

    /// The origin of our address book services (`https://host:port`).
    pub fn books_origin(&self) -> Option<String> {
        self.dlx_url().map(|d| {
            d.trim_end_matches(commscraft_core_web::dlx::PATH)
                .to_string()
        })
    }

    pub fn abs_url(&self) -> Option<String> {
        self.books_origin()
            .map(|o| o + commscraft_core_web::abs::PATH)
    }

    pub fn web_host(&self) -> Option<String> {
        let a = self.autodiscover.as_ref()?;
        Some(
            a.web_host
                .clone()
                .unwrap_or_else(|| self.server.fqdn.clone())
                .to_ascii_lowercase(),
        )
    }

    /// The served SIP domains in lower case.
    pub fn domains(&self) -> Vec<String> {
        self.server
            .domains
            .iter()
            .map(|d| d.to_ascii_lowercase())
            .collect()
    }

    pub fn admins(&self) -> Vec<commscraft_core_web::admin::Admin> {
        self.admin
            .iter()
            .flat_map(|a| &a.admins)
            .filter_map(|e| {
                Some(commscraft_core_web::admin::Admin {
                    name: e.name.clone(),
                    fingerprint: normalise_fingerprint(&e.fingerprint)?,
                    roles: e.roles.clone(),
                })
            })
            .collect()
    }

    /// How long an edge or relay serves on after SIGTERM (`[health] stop_linger_seconds`):
    /// nothing without `[health]`, where no probe could report it not ready.
    pub fn stop_linger(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.health.as_ref().map_or(0, |h| h.stop_linger_seconds))
    }

    /// The `wss://` URL named in `/.well-known/commscraft` (SRV-SR-28 checked); `None` when SIP
    /// over WebSocket is off.
    pub fn websocket_url(&self) -> Result<Option<String>, String> {
        let Some(w) = &self.websocket else {
            return Ok(None);
        };
        if !w.path.starts_with('/') {
            return Err(format!("websocket.path must start with '/': {}", w.path));
        }
        let url = match &w.public_url {
            Some(u) => u.clone(),
            None if w.listen.port() == 443 => format!("wss://{}{}", self.server.fqdn, w.path),
            None => format!("wss://{}:{}{}", self.server.fqdn, w.listen.port(), w.path),
        };
        commscraft_core_web::wellknown::check_url(&url)
            .map_err(|e| format!("websocket.public_url: {e}: {url}"))?;
        Ok(Some(url))
    }

    /// The URL the edge's `/.well-known/commscraft` names (SRV-SR-28, SRV-SR-30).
    pub fn edge_url(&self) -> Result<String, String> {
        let e = self.edge.as_ref().ok_or("no [edge]")?;
        let url = match &e.public_url {
            Some(u) => u.clone(),
            None if e.listen.port() == 443 => format!("wss://{}{}", self.server.fqdn, e.path),
            None => format!("wss://{}:{}{}", self.server.fqdn, e.listen.port(), e.path),
        };
        commscraft_core_web::wellknown::check_url(&url)
            .map_err(|x| format!("edge.public_url: {x}: {url}"))?;
        Ok(url)
    }

    /// The Autodiscover service configuration (SRV-SR-17 checked).
    pub fn autodiscover_config(&self) -> Result<commscraft_core_web::autodiscover::Config, String> {
        use commscraft_core_web::autodiscover::{AccessLocation, Config as Ad, SipAccess};
        let Some(a) = &self.autodiscover else {
            return Err("no [autodiscover]".into());
        };
        let access_location = match a.access_location.as_str() {
            "internal" => AccessLocation::Internal,
            "external" => AccessLocation::External,
            _ => return Err("autodiscover.access_location must be internal or external".into()),
        };
        let external = match &a.external_access {
            None => None,
            Some(e) => {
                let (h, p) = e
                    .rsplit_once(':')
                    .ok_or("autodiscover.external_access must be host:port")?;
                Some(SipAccess {
                    fqdn: h.to_ascii_lowercase(),
                    port: p
                        .parse()
                        .map_err(|_| "autodiscover.external_access: bad port")?,
                })
            }
        };
        let cfg = Ad {
            domains: self.domains(),
            web_host: a
                .web_host
                .clone()
                .unwrap_or_else(|| self.server.fqdn.clone())
                .to_ascii_lowercase(),
            web_port: a.web_port.unwrap_or(a.listen.port()),
            access_location,
            internal: Some(SipAccess {
                fqdn: self.server.fqdn.to_ascii_lowercase(),
                port: self.server.listen.port(),
            }),
            external,
        };
        cfg.check()
            .map_err(|e| format!("autodiscover: {e} (SRV-SR-17)"))?;
        Ok(cfg)
    }
}

/// Lower-case hex without separators, if it is a SHA-256 value.
pub fn normalise_fingerprint(f: &str) -> Option<String> {
    let h: String = f
        .chars()
        .filter(|c| *c != ':')
        .collect::<String>()
        .to_ascii_lowercase();
    (h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())).then_some(h)
}

fn commscraft_srv_registrar_min() -> u64 {
    30
}

/// Who may use which SIP address: the configuration's and the store's enabled users.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Directory {
    /// Kerberos principal → AORs.
    map: BTreeMap<String, Vec<String>>,
    /// Every AOR of an enabled user.
    aors: std::collections::BTreeSet<String>,
    /// SRV-SR-67: address → its user certificates issued until then (Unix seconds) are revoked.
    certificates_revoked: BTreeMap<String, u64>,
}

impl Directory {
    /// Every address an enabled user may use (SRV-SR-34: compared before and after a load).
    pub fn aors(&self) -> &std::collections::BTreeSet<String> {
        &self.aors
    }

    /// SRV-SR-67: the certificate revocations in place (address, revoked until).
    pub fn certificate_revocations(&self) -> Vec<(String, u64)> {
        self.certificates_revoked
            .iter()
            .map(|(a, t)| (a.clone(), *t))
            .collect()
    }

    /// SRV-SR-67: the store's certificate revocations (address, revoked until).
    pub fn with_certificate_revocations(mut self, revoked: Vec<(String, u64)>) -> Self {
        self.certificates_revoked = revoked.into_iter().collect();
        self
    }
}

impl commscraft_core_auth::Directory for Directory {
    /// SRV-SR-67: our certificate service back-dates notBefore by its clock skew, so a
    /// certificate was issued at notBefore + skew; those issued until the revocation are out.
    fn certificate_valid(&self, principal: &str, valid_from: u64) -> bool {
        self.certificates_revoked
            .get(principal)
            .is_none_or(|until| valid_from.saturating_add(commscraft_core_certprov::SKEW) > *until)
    }

    fn may_use(&self, principal: &str, aor: &str) -> bool {
        // TLS-DSK: the user certificate names the SIP address itself (`sip:user@domain`, from our
        // own user CA); it may sign in as exactly that address while the user is enabled.
        if principal.starts_with("sip:") {
            return principal == aor && self.aors.contains(aor);
        }
        // The realm part of a Kerberos principal is case-sensitive; compare exactly.
        self.map
            .get(principal)
            .is_some_and(|aors| aors.iter().any(|a| a == aor))
    }

    fn knows(&self, aor: &str) -> bool {
        self.aors.contains(aor)
    }
}

impl Directory {
    /// The principal may use at least one SIP address (Kerberos principals only).
    pub fn has_principal(&self, principal: &str) -> bool {
        !principal.starts_with("sip:") && self.map.get(principal).is_some_and(|a| !a.is_empty())
    }
}

impl Cluster {
    /// Whether this node is one of the media nodes.
    pub fn is_media_node(&self) -> bool {
        self.media.iter().any(|m| m.id == self.node)
    }

    fn check(&self) -> Result<(), String> {
        let ids: Vec<&str> = self
            .nodes
            .iter()
            .map(|n| n.id.as_str())
            .chain(self.media.iter().map(|m| m.id.as_str()))
            .collect();
        if let Some(bad) = ids
            .iter()
            .find(|i| !commscraft_core_cluster::valid_node_id(i))
        {
            return Err(format!(
                "cluster: node id {bad:?} must be 1 … 32 of a-z 0-9 -"
            ));
        }
        if ids.len() > crate::cluster::MAX_NODES {
            return Err(format!(
                "cluster: at most {} nodes",
                crate::cluster::MAX_NODES
            ));
        }
        let unique: std::collections::BTreeSet<&str> = ids.iter().copied().collect();
        if unique.len() != ids.len() {
            return Err("cluster: node ids must be unique".into());
        }
        if !unique.contains(self.node.as_str()) {
            return Err("cluster.node must be one of cluster.nodes or cluster.media".into());
        }
        if !(1..=100_000).contains(&self.media_legs) {
            return Err("cluster: media_legs 1 … 100000".into());
        }
        if !(1..=10_000).contains(&self.hand_over_per_second) {
            return Err("cluster: hand_over_per_second 1 … 10000".into());
        }
        if self.drain_seconds > 3600 {
            return Err("cluster: drain_seconds at most 3600".into());
        }
        if !(1..=60).contains(&self.heartbeat)
            || !(self.heartbeat.saturating_add(1)..=600).contains(&self.down_after)
        {
            return Err(
                "cluster: heartbeat 1 … 60 s, down_after above heartbeat, at most 600 s".into(),
            );
        }
        let host_port = |v: &str| {
            v.rsplit_once(':')
                .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p > 0))
        };
        for m in &self.media {
            if !host_port(&m.address) {
                return Err(format!("cluster: address of {:?} must be host:port", m.id));
            }
        }
        for n in &self.nodes {
            if !host_port(&n.address) {
                return Err(format!("cluster: address of {:?} must be host:port", n.id));
            }
            let dns = n.sip.rsplit_once(':').is_some_and(|(h, _)| {
                h.split('.').count() >= 2
                    && !h
                        .rsplit('.')
                        .next()
                        .is_some_and(|t| t.chars().all(|c| c.is_ascii_digit()))
                    && h.split('.').all(|l| {
                        !l.is_empty()
                            && l.len() <= 63
                            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                    })
            });
            if !host_port(&n.sip) || !dns {
                return Err(format!(
                    "cluster: sip of {:?} must be a DNS host name with port",
                    n.id
                ));
            }
        }
        Ok(())
    }

    /// SIP URI of each node for redirects.
    pub fn sip_uris(&self) -> std::collections::BTreeMap<String, String> {
        self.nodes
            .iter()
            .map(|n| {
                (
                    n.id.clone(),
                    format!("sip:{};transport=tls", n.sip.to_ascii_lowercase()),
                )
            })
            .collect()
    }

    /// The membership configuration (front ends only: media nodes hold no partitions).
    pub fn membership(&self) -> commscraft_core_cluster::membership::Config {
        commscraft_core_cluster::membership::Config {
            node: self.node.clone(),
            nodes: self.nodes.iter().map(|n| n.id.clone()).collect(),
            heartbeat: self.heartbeat,
            down_after: self.down_after,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use commscraft_core_auth::Directory as _;

    const GOOD: &str = r#"
[server]
fqdn = "cs01.example.test"
listen = "0.0.0.0:5061"
certificate = "/etc/commscraft-core/tls/server.pem"
private_key = "/etc/commscraft-core/tls/server.key"
domains = ["example.test"]

[[users]]
principal = "alice@CONTOSO.TEST"
sip = "sip:Alice@example.test"
"#;

    /// SRV-SR-32: DTLS-SRTP is announced unless switched off; unknown keys are refused.
    #[test]
    fn the_media_section_defaults_to_dtls_srtp() {
        assert!(Config::parse(GOOD).unwrap().media.dtls_srtp);
        let off = Config::parse(&format!(
            "{GOOD}
[media]
dtls_srtp = false
"
        ))
        .unwrap();
        assert!(!off.media.dtls_srtp);
        // SRV-SR-33: RFC 8656 TURN is on by default and can be switched off on its own.
        assert!(off.media.turn_rfc8656);
        assert!(Config::parse(GOOD).unwrap().media.turn_rfc8656);
        let no_turn = Config::parse(&format!(
            "{GOOD}
[media]
turn_rfc8656 = false
"
        ))
        .unwrap();
        assert!(!no_turn.media.turn_rfc8656 && no_turn.media.dtls_srtp);
        // SRV-SR-50: AES-256-GCM over SDES is on by default and can be switched off on its own.
        assert!(Config::parse(GOOD).unwrap().media.srtp_gcm);
        let no_gcm = Config::parse(&format!(
            "{GOOD}
[media]
srtp_gcm = false
"
        ))
        .unwrap();
        assert!(!no_gcm.media.srtp_gcm && no_gcm.media.dtls_srtp);
        assert!(
            Config::parse(&format!(
                "{GOOD}
[media]
"
            ))
            .unwrap()
            .media
            .dtls_srtp
        );
        assert!(Config::parse(&format!(
            "{GOOD}
[media]
sdes = false
"
        ))
        .is_err());
    }

    /// SRV-SR-31: the provider settings are checked at start-up; tokens need a WebSocket (ours
    /// or an edge's).
    #[test]
    fn the_oidc_section_is_checked() {
        let ws = "[websocket]\nlisten = \"0.0.0.0:8445\"\n";
        let oidc = |extra: &str| {
            format!("[oidc]\nissuer = \"https://idp.example.test/realms/cs\"\naudience = \"commscraft\"\nclient_id = \"commscraft-client\"\nca = \"/etc/ssl/certs/ca-certificates.crt\"\n{extra}\n")
        };
        let c = Config::parse(&format!("{GOOD}\n{ws}{}", oidc(""))).unwrap();
        let o = c.oidc.unwrap();
        assert_eq!(
            (
                o.scope.as_str(),
                o.identity_claim.as_str(),
                o.allow_rs256,
                o.require
            ),
            ("openid", "sip", false, false)
        );
        // SRV-SR-42: defaults of the key set's refresh and maximum age.
        assert_eq!(
            (o.jwks_refresh_seconds, o.jwks_max_age_seconds),
            (900, 21_600)
        );
        assert!(o.denied_key_ids.is_empty());
        let c =
            Config::parse(&format!(
            "{GOOD}\n{ws}{}",
            oidc("jwks_refresh_seconds = 60\njwks_max_age_seconds = 600\ndenied_key_ids = [\"k9\"]")
        ))
            .unwrap();
        assert_eq!(c.oidc.unwrap().denied_key_ids, vec!["k9".to_string()]);
        assert!(
            Config::parse(&format!("{GOOD}\n{}", oidc(""))).is_err(),
            "needs [websocket] or [edge_link]"
        );
        let link = "[edge_link]\nedges = [\"edge.example.test:5072\"]\nca = \"/e.pem\"\ncertificate = \"/f.pem\"\nprivate_key = \"/f.key\"\n";
        assert!(Config::parse(&format!("{GOOD}\n{link}{}", oidc(""))).is_ok());
        for bad in [
            "issuer = \"http://idp.example.test\"",
            "issuer = \"https://idp.example.test/?x\"",
            "issuer = \"https://\"",
            "audience = \"\"",
            "scope = \"openid \\\"x\"",
            "identity_claim = \"a b\"",
            "accept_types = [\"JWT;x\"]",
            "jwks_refresh_seconds = 59",
            "jwks_max_age_seconds = 900",
            "jwks_max_age_seconds = 604801",
            "denied_key_ids = [\"\"]",
        ] {
            let key = bad.split(' ').next().unwrap();
            let text = oidc("")
                .lines()
                .filter(|l| !l.starts_with(key))
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                Config::parse(&format!("{GOOD}\n{ws}{text}\n{bad}\n")).is_err(),
                "{bad}"
            );
        }
    }

    /// SRV-SR-44: the four-eyes catalogue needs a second administrator per role; identities
    /// are separate; the waiting time is bounded.
    #[test]
    fn dual_control_needs_two_administrators() {
        let admin = |extra: &str, admins: &[(&str, &str, &str)]| {
            let mut t =
                format!("[store]\nsqlite = \"/var/lib/x.db\"\n[admin]\nlisten = \"127.0.0.1:8443\"\nclient_ca = \"/a.pem\"\n{extra}\n");
            for (name, fp, roles) in admins {
                t += &format!(
                    "[[admin.admins]]\nname = \"{name}\"\nfingerprint = \"{}\"\nroles = [{roles}]\n",
                    fp.repeat(32)
                );
            }
            Config::parse(&format!("{GOOD}\n{t}"))
        };
        let users = "\"read\", \"users\"";
        let one = [("ops", "ab", users)];
        let two = [("ops", "ab", users), ("ops2", "cd", users)];
        let e = admin("", &one).unwrap_err();
        assert!(e.contains("second administrator"), "{e}");
        let c = admin("", &two).unwrap();
        let a = c.admin.unwrap();
        assert_eq!(
            (a.dual_control.len(), a.approval_ttl_seconds),
            (2, 3600),
            "users and rooms by default"
        );
        assert!(
            admin("dual_control = []", &one).is_ok(),
            "a documented deviation"
        );
        assert!(
            admin("", &[("ops", "ab", "\"read\"")]).is_ok(),
            "nobody changes users"
        );
        assert!(admin("dual_control = [\"oidc\"]", &[("s", "ab", "\"system\"")]).is_err());
        assert!(
            admin("", &[("ops", "ab", users), ("ops2", "ab", users)]).is_err(),
            "one certificate"
        );
        assert!(
            admin("", &[("ops", "ab", users), ("ops", "cd", users)]).is_err(),
            "one name"
        );
        assert!(admin("approval_ttl_seconds = 299", &two).is_err());
        assert!(admin("approval_ttl_seconds = 86401", &two).is_err());
        assert!(admin("dual_control = [\"other\"]", &two).is_err());
    }

    /// SRV-SR-56: the stop linger of an edge or relay: none without `[health]`, else 1 … 60 s.
    #[test]
    fn the_stop_linger_is_bounded() {
        let c = Config::parse(GOOD).unwrap();
        assert_eq!(c.stop_linger().as_secs(), 0, "no probe, no linger");
        let with = |h: &str| {
            Config::parse(&format!(
                "{GOOD}\n[health]\nlisten = \"127.0.0.1:8444\"\n{h}\n"
            ))
        };
        assert_eq!(
            with("").unwrap().stop_linger().as_secs(),
            DEFAULT_STOP_LINGER
        );
        assert_eq!(
            with("stop_linger_seconds = 30")
                .unwrap()
                .stop_linger()
                .as_secs(),
            30
        );
        for bad in ["stop_linger_seconds = 0", "stop_linger_seconds = 61"] {
            assert!(
                with(bad).unwrap_err().contains("stop_linger_seconds"),
                "{bad}"
            );
        }
    }

    /// SRV-SR-28: the URL of `/.well-known/commscraft` is checked when the file is read.
    #[test]
    fn the_websocket_url_is_checked_at_start_up() {
        assert_eq!(Config::parse(GOOD).unwrap().websocket_url(), Ok(None));
        let with = |ws: &str| Config::parse(&format!("{GOOD}\n[websocket]\n{ws}\n"));
        let c = with("listen = \"0.0.0.0:8445\"").unwrap();
        assert_eq!(
            c.websocket_url().unwrap().as_deref(),
            Some("wss://cs01.example.test:8445/sip")
        );
        let c = with("listen = \"0.0.0.0:443\"\npath = \"/ws\"").unwrap();
        assert_eq!(
            c.websocket_url().unwrap().as_deref(),
            Some("wss://cs01.example.test/ws")
        );
        let c =
            with("listen = \"0.0.0.0:8445\"\npublic_url = \"wss://sip.example.test/sip\"").unwrap();
        assert_eq!(
            c.websocket_url().unwrap().as_deref(),
            Some("wss://sip.example.test/sip")
        );
        for bad in [
            "listen = \"0.0.0.0:8445\"\npath = \"sip\"",
            "listen = \"0.0.0.0:8445\"\npublic_url = \"ws://sip.example.test/sip\"",
            "listen = \"0.0.0.0:8445\"\npublic_url = \"wss://192.0.2.1/sip\"",
            "listen = \"0.0.0.0:8445\"\npath = \"/sip?x\"",
        ] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }

    /// SRV-SR-29: roles decide the listeners; the sections must match them.
    #[test]
    fn roles_must_match_the_sections() {
        let relay = "[relay]\nsecret_file = \"/r\"\naddress = \"192.0.2.50\"\n";
        let token_only = format!("{relay}serve = false\n");
        let av = "[av]\naddress = \"192.0.2.51\"\n";
        let web = "[autodiscover]\nlisten = \"0.0.0.0:443\"\n";
        let ws = "[websocket]\nlisten = \"0.0.0.0:8445\"\n";
        let with = |roles: &str, rest: &str| Config::parse(&format!("{roles}\n{GOOD}\n{rest}"));
        // Without roles: a front end with what the sections configure (as before).
        let c = with("", &format!("{relay}{web}")).unwrap();
        assert_eq!(
            c.roles(),
            Roles {
                frontend: true,
                relay: true,
                media: false,
                web: true,
                edge: false
            }
        );
        let c = with("", &token_only).unwrap();
        assert!(!c.roles().relay && c.roles().frontend);
        // A relay-only and a web-only node.
        let c = with("roles = [\"relay\"]", relay).unwrap();
        assert_eq!(
            c.roles(),
            Roles {
                relay: true,
                ..Roles::default()
            }
        );
        let c = with("roles = [\"web\"]", web).unwrap();
        assert_eq!(
            c.roles(),
            Roles {
                web: true,
                ..Roles::default()
            }
        );
        assert!(with("roles = [\"frontend\", \"media\"]", av).is_ok());
        // Mismatches stop the start.
        for (roles, rest) in [
            ("roles = []", String::new()),
            ("roles = [\"frontend\", \"frontend\"]", String::new()),
            ("roles = [\"relay\"]", String::new()),
            ("roles = [\"relay\"]", token_only.clone()),
            ("roles = [\"frontend\"]", relay.to_string()),
            ("roles = [\"media\"]", av.to_string()),
            ("roles = [\"frontend\"]", av.to_string()),
            ("roles = [\"web\"]", String::new()),
            ("roles = [\"frontend\"]", web.to_string()),
            ("roles = [\"relay\"]", format!("{relay}{ws}")),
            ("roles = [\"web\"]", format!("{web}{ws}")),
        ] {
            assert!(with(roles, &rest).is_err(), "{roles} {rest}");
        }
    }

    /// SRV-SR-56: a media node runs media (and relay) only, is named in [[cluster.media]],
    /// and a front end with media nodes runs no MCU itself.
    #[test]
    fn media_nodes_stand_apart() {
        let av = "[av]\naddress = \"192.0.2.51\"\n";
        let cluster = |node: &str, extra: &str| {
            format!(
                "[cluster]\nnode = \"{node}\"\nlisten = \"0.0.0.0:5070\"\nca = \"/c\"\ncertificate = \"/n\"\nprivate_key = \"/k\"\n{extra}[[cluster.nodes]]\nid = \"fe-0\"\naddress = \"fe-0.fe:5070\"\nsip = \"fe-0.example.org:5061\"\n[[cluster.media]]\nid = \"media-0\"\naddress = \"media-0.media:5070\"\n"
            )
        };
        let with = |roles: &str, rest: &str| Config::parse(&format!("{roles}\n{GOOD}\n{rest}"));
        // The media node and the front end that places its legs there.
        let m = with(
            "roles = [\"media\"]",
            &format!("{av}{}", cluster("media-0", "")),
        )
        .unwrap();
        let c = m.cluster.as_ref().unwrap();
        assert!(m.roles().media && !m.roles().frontend && c.is_media_node());
        let f = with("roles = [\"frontend\"]", &cluster("fe-0", "")).unwrap();
        let c = f.cluster.as_ref().unwrap();
        assert!(!c.is_media_node());
        assert_eq!((c.media.len(), c.media_legs), (1, 500));
        assert!(with("", &cluster("fe-0", "media_legs = 20\n")).is_ok());
        for (roles, rest) in [
            // A media node without [cluster], or not named as one.
            ("roles = [\"media\"]", av.to_string()),
            (
                "roles = [\"media\"]",
                format!("{av}{}", cluster("fe-0", "")),
            ),
            // A media node is nothing else.
            (
                "roles = [\"frontend\", \"media\"]",
                format!("{av}{}", cluster("media-0", "")),
            ),
            // One place for the legs.
            (
                "roles = [\"frontend\", \"media\"]",
                format!("{av}{}", cluster("fe-0", "")),
            ),
            // Bounds and unique ids.
            ("", cluster("fe-0", "media_legs = 0\n")),
            ("", cluster("fe-0", "").replace("media-0", "fe-0")),
            (
                "",
                cluster("fe-0", "").replace("media-0.media:5070", "media-0"),
            ),
        ] {
            assert!(with(roles, &rest).is_err(), "{roles} {rest}");
        }
    }

    /// SRV-SR-25: the relay never relays to the node's own listeners, the WebSocket one included.
    #[test]
    fn the_relay_keeps_off_every_own_listener() {
        let relay = "[relay]\nsecret_file = \"/r\"\naddress = \"192.0.2.50\"\n";
        let ws = "[websocket]\nlisten = \"0.0.0.0:8445\"\n";
        let c = Config::parse(&format!("{GOOD}\n{relay}{ws}")).unwrap();
        let ports = c.service_ports();
        assert!(ports.contains(&5061) && ports.contains(&8445), "{ports:?}");
        let c = Config::parse(&format!("roles = [\"relay\"]\n{GOOD}\n{relay}")).unwrap();
        assert!(!c.service_ports().contains(&5061));
    }

    /// SRV-SR-30: an edge goes only with the relay, holds no users, store or admin API, and
    /// front ends name their edges by DNS name.
    #[test]
    fn the_syslog_section_is_checked() {
        // SRV-SR-64: a collector by DNS name, a client certificate, a known facility, a
        // printable host name and a bounded queue.
        let base = "[syslog]\nserver = \"siem.example.test:6514\"\nca = \"/s.pem\"\ncertificate = \"/c.pem\"\nprivate_key = \"/c.key\"\n";
        let c = Config::parse(&format!("{GOOD}\n{base}")).unwrap();
        let l = c.syslog.as_ref().unwrap();
        assert_eq!(l.target().unwrap(), ("siem.example.test".into(), 6514));
        assert_eq!((l.facility.as_str(), l.queue), ("local0", 10_000));
        assert!(l.header(&c.server.fqdn).is_ok());
        for ok in [
            "facility = \"audit\"",
            "hostname = \"pool01.example.test\"",
            "queue = 100",
        ] {
            assert!(
                Config::parse(&format!("{GOOD}\n{base}{ok}\n")).is_ok(),
                "{ok}"
            );
        }
        for bad in [
            "facility = \"kern\"",
            "hostname = \"fe 01\"",
            "queue = 99",
            "queue = 1000001",
            "insecure = true",
        ] {
            assert!(
                Config::parse(&format!("{GOOD}\n{base}{bad}\n")).is_err(),
                "{bad}"
            );
        }
        for server in [
            "siem_1.example.test:6514",
            "siem.example.test",
            "siem.example.test:0",
            ":6514",
        ] {
            let t = base.replace("siem.example.test:6514", server);
            assert!(Config::parse(&format!("{GOOD}\n{t}")).is_err(), "{server}");
        }
        // Mutual authentication is not optional.
        let t = base.replace("certificate = \"/c.pem\"\n", "");
        assert!(Config::parse(&format!("{GOOD}\n{t}")).is_err());
        // One file for the cluster: each node its own client certificate and HOSTNAME.
        let cluster = "[cluster]\nnode = \"x\"\nlisten = \"0.0.0.0:5070\"\nca = \"/c\"\ncertificate = \"/n\"\nprivate_key = \"/k\"\n[[cluster.nodes]]\nid = \"fe-0\"\naddress = \"fe-0.fe:5070\"\nsip = \"fe-0.example.org:5061\"\n[[cluster.nodes]]\nid = \"fe-1\"\naddress = \"fe-1.fe:5070\"\nsip = \"fe-1.example.org:5061\"\n";
        let per_node = base
            .replace("/c.pem", "/siem/{node}.pem")
            .replace("/c.key", "/siem/{node}.key");
        let c = Config::parse_for(
            &format!("{GOOD}\n{cluster}{per_node}hostname = \"{{node}}.pool.example.test\"\n"),
            Some("fe-1"),
        )
        .unwrap();
        let l = c.syslog.as_ref().unwrap();
        assert_eq!(l.certificate, PathBuf::from("/siem/fe-1.pem"));
        assert_eq!(l.private_key, PathBuf::from("/siem/fe-1.key"));
        assert_eq!(l.hostname.as_deref(), Some("fe-1.pool.example.test"));
    }

    #[test]
    fn the_edge_stays_apart_from_everything_that_holds_keys() {
        let server = "[server]\nfqdn = \"edge.example.test\"\nlisten = \"0.0.0.0:5061\"\ncertificate = \"/c\"\nprivate_key = \"/k\"\ndomains = [\"example.test\"]\n";
        let edge = "[edge]\nlisten = \"0.0.0.0:443\"\ntunnel_listen = \"0.0.0.0:5072\"\ntunnel_ca = \"/fe-ca.pem\"\n";
        let c = Config::parse(&format!("roles = [\"edge\"]\n{server}{edge}")).unwrap();
        let r = c.roles();
        assert!(r.edge && !r.frontend && !r.web);
        let e = c.edge.as_ref().unwrap();
        assert_eq!((e.path.as_str(), e.max_per_source), ("/sip", 32));
        assert_eq!(c.edge_url().unwrap(), "wss://edge.example.test/sip");
        let announced = edge.replace(
            "tunnel_ca",
            "public_url = \"wss://sip.example.test/sip\"\ntunnel_ca",
        );
        let c = Config::parse(&format!("roles = [\"edge\"]\n{server}{announced}")).unwrap();
        assert_eq!(c.edge_url().unwrap(), "wss://sip.example.test/sip");
        for bad_url in [
            "https://sip.example.test/sip",
            "wss://192.0.2.1/sip",
            "wss://u@sip.example.test/sip",
        ] {
            let t = edge.replace(
                "tunnel_ca",
                &format!("public_url = \"{bad_url}\"\ntunnel_ca"),
            );
            assert!(
                Config::parse(&format!("roles = [\"edge\"]\n{server}{t}")).is_err(),
                "{bad_url}"
            );
        }
        let ports = c.service_ports();
        assert!(ports.contains(&443) && ports.contains(&5072) && !ports.contains(&5061));
        let relay = "[relay]\nsecret_file = \"/r\"\naddress = \"192.0.2.50\"\n";
        assert!(Config::parse(&format!(
            "roles = [\"edge\", \"relay\"]\n{server}{edge}{relay}"
        ))
        .is_ok());
        // Status and metrics through [admin] without a store, on nodes without the front end.
        let admin = format!(
            "[admin]\nlisten = \"127.0.0.1:8443\"\nclient_ca = \"/a.pem\"\n[[admin.admins]]\nname = \"ops\"\nfingerprint = \"{}\"\nroles = [\"read\"]\n",
            "ab".repeat(32)
        );
        assert!(Config::parse(&format!("roles = [\"edge\"]\n{server}{edge}{admin}")).is_ok());
        assert!(Config::parse(&format!("{GOOD}\n{admin}")).is_err());
        let bad =
            |head: &str, tail: &str| Config::parse(&format!("{head}\n{server}{tail}")).is_err();
        // Role and section go together.
        assert!(bad("roles = [\"edge\"]", ""));
        assert!(bad("roles = [\"relay\"]", &format!("{edge}{relay}")));
        // Nothing that holds keys or users in the DMZ.
        assert!(bad("roles = [\"edge\", \"frontend\"]", edge));
        assert!(bad(
            "roles = [\"edge\"]",
            &format!(
                "{edge}[[users]]\nprincipal = \"a@CONTOSO.TEST\"\nsip = \"sip:a@example.test\"\n"
            )
        ));
        assert!(bad(
            "roles = [\"edge\"]",
            &format!("{edge}[websocket]\nlisten = \"0.0.0.0:8445\"\n")
        ));
        assert!(bad(
            "roles = [\"edge\"]",
            &edge.replace("tunnel_ca", "path = \"sip\"\ntunnel_ca")
        ));
        assert!(bad(
            "roles = [\"edge\"]",
            &format!("{edge}max_per_source = 0\n")
        ));
        // The front end's links: DNS names with ports, never on a node without the front end.
        let link = |edges: &str| {
            format!("[edge_link]\nedges = [{edges}]\nca = \"/e.pem\"\ncertificate = \"/f.pem\"\nprivate_key = \"/f.key\"\n")
        };
        let c = Config::parse(&format!(
            "{GOOD}\n{}",
            link("\"Edge1.example.test:5072\", \"edge2.example.test:5072\"")
        ))
        .unwrap();
        assert_eq!(
            c.edge_link.unwrap().targets().unwrap(),
            [
                ("edge1.example.test".to_string(), 5072),
                ("edge2.example.test".to_string(), 5072)
            ]
        );
        // The edges' public origin: https, a DNS name, no path.
        assert!(Config::parse(&format!(
            "{GOOD}\n{}web_url = \"https://edge.example.test:8443\"\n",
            link("\"edge.example.test:5072\"")
        ))
        .is_ok());
        for u in [
            "http://edge.example.test",
            "https://edge.example.test/abs",
            "https://192.0.2.1",
            "https://edge.example.test?x",
            "https://edge.example.test:0",
        ] {
            assert!(
                Config::parse(&format!(
                    "{GOOD}\n{}web_url = \"{u}\"\n",
                    link("\"edge.example.test:5072\"")
                ))
                .is_err(),
                "{u}"
            );
        }
        for edges in [
            "",
            "\"edge.example.test\"",
            "\"edge.example.test:0\"",
            "\"192.0.2.1:5072\"".replace("192.0.2.1", "a b").as_str(),
            "\":5072\"",
        ] {
            assert!(
                Config::parse(&format!("{GOOD}\n{}", link(edges))).is_err(),
                "{edges}"
            );
        }
        assert!(bad(
            "roles = [\"relay\"]",
            &format!("{relay}{}", link("\"edge.example.test:5072\""))
        ));
    }

    #[test]
    fn a_good_file_parses_with_defaults() {
        let c = Config::parse(GOOD).unwrap();
        assert_eq!(c.server.realm, "SIP Communications Service");
        assert_eq!(c.limits, Limits::default());
        assert_eq!(c.provisioning, Provisioning::default());
        assert_eq!(c.lockout, Lockout::default());
        assert_eq!(
            c.lockout.source_policy(),
            commscraft_core_frontend::SOURCE_POLICY
        );
        assert!(c.provisioning.core_config().is_ok());
        let d = c.directory(&[]);
        assert!(d.may_use("alice@CONTOSO.TEST", "sip:alice@example.test"));
        assert!(!d.may_use("alice@contoso.test", "sip:alice@example.test"));
        assert!(!d.may_use("alice@CONTOSO.TEST", "sip:bob@example.test"));
    }

    #[test]
    fn one_file_serves_every_node_with_node() {
        let text = format!(
            "{GOOD}\n[cluster]\nnode = \"x\"\nlisten = \"0.0.0.0:5070\"\nca = \"/c\"\ncertificate = \"/cluster/{{node}}.pem\"\nprivate_key = \"/cluster/{{node}}.key\"\n[[cluster.nodes]]\nid = \"fe-0\"\naddress = \"fe-0.fe:5070\"\nsip = \"fe-0.example.org:5061\"\n[[cluster.nodes]]\nid = \"fe-1\"\naddress = \"fe-1.fe:5070\"\nsip = \"fe-1.example.org:5061\"\n"
        );
        // Without --node the placeholder id is not a node of the list.
        assert!(Config::parse(&text).is_err());
        let c = Config::parse_for(&text, Some("fe-1")).unwrap();
        let k = c.cluster.unwrap();
        assert_eq!(k.node, "fe-1");
        assert_eq!(k.certificate, PathBuf::from("/cluster/fe-1.pem"));
        assert_eq!(k.private_key, PathBuf::from("/cluster/fe-1.key"));
        assert!(Config::parse_for(&text, Some("fe-2")).is_err());
        assert!(Config::parse_for(GOOD, Some("fe-1")).is_err());
        // Each node its own relay ports (Kubernetes NodePorts are unique in the cluster).
        let relay = "[relay]\nsecret_file = \"/r\"\naddress_env = \"HOST_IP\"\nbind = \"0.0.0.0\"\nudp_port = 30000\nports = [30001, 30099]\n[[relay.nodes]]\nid = \"fe-1\"\nudp_port = 30100\nports = [30101, 30199]\n";
        let env = |_: &str| Some("10.0.0.7".to_string());
        let with = format!("{text}{relay}");
        let r = |n| {
            Config::parse_with(&with, Some(n), &env)
                .unwrap()
                .relay
                .unwrap()
        };
        assert_eq!(
            (r("fe-1").udp_port, r("fe-1").ports),
            (30100, (30101, 30199))
        );
        assert_eq!(
            (r("fe-0").udp_port, r("fe-0").ports),
            (30000, (30001, 30099))
        );
    }

    #[test]
    fn cluster_settings_are_checked() {
        let cluster = |node: &str, nodes: &str, timers: &str| {
            format!(
                "{GOOD}\n[cluster]\nnode = \"{node}\"\nlisten = \"0.0.0.0:5070\"\nca = \"/c\"\ncertificate = \"/n\"\nprivate_key = \"/k\"\n{timers}\n{nodes}"
            )
        };
        let two = "[[cluster.nodes]]\nid = \"fe01\"\naddress = \"fe01.example.org:5070\"\nsip = \"fe01.example.org:5061\"\n[[cluster.nodes]]\nid = \"fe02\"\naddress = \"10.0.0.2:5070\"\nsip = \"fe02.example.org:5061\"\n";
        let c = Config::parse(&cluster("fe01", two, "")).unwrap();
        let m = c.cluster.as_ref().unwrap().membership();
        assert_eq!((m.heartbeat, m.down_after, m.nodes.len()), (1, 5, 2));
        assert_eq!(
            c.cluster
                .as_ref()
                .unwrap()
                .sip_uris()
                .get("fe02")
                .map(String::as_str),
            Some("sip:fe02.example.org:5061;transport=tls")
        );
        // The SIP address must be a DNS name with port (it ends up in the client's Contact).
        assert!(Config::parse(&cluster(
            "fe01",
            &two.replace("fe02.example.org:5061", "10.0.0.2:5061"),
            ""
        ))
        .is_err());
        assert!(Config::parse(&cluster(
            "fe01",
            &two.replace("fe02.example.org:5061", "fe02.example.org"),
            ""
        ))
        .is_err());
        // This node not in the list, duplicate or bad ids, bad timers, bad addresses.
        assert!(Config::parse(&cluster("fe03", two, "")).is_err());
        assert!(Config::parse(&cluster("fe01", &two.replace("fe02", "fe01"), "")).is_err());
        assert!(
            Config::parse(&cluster("fe01", &two.replace("\"fe02\"", "\"FE_02\""), "")).is_err()
        );
        assert!(Config::parse(&cluster("fe01", two, "heartbeat = 5\ndown_after = 5")).is_err());
        assert!(Config::parse(&cluster("fe01", two, "heartbeat = 0")).is_err());
        assert!(Config::parse(&cluster("fe01", two, "hand_over_per_second = 0")).is_err());
        assert!(Config::parse(&cluster("fe01", two, "hand_over_per_second = 10001")).is_err());
        assert!(Config::parse(&cluster("fe01", two, "drain_seconds = 3601")).is_err());
        assert!(Config::parse(&cluster("fe01", two, "drain_seconds = 0")).is_ok());
        assert!(Config::parse(&cluster(
            "fe01",
            &two.replace("fe01.example.org:5070", "fe01.example.org"),
            ""
        ))
        .is_err());
        assert!(Config::parse(&cluster(
            "fe01",
            &two.replace("10.0.0.2:5070", "10.0.0.2:0"),
            ""
        ))
        .is_err());
        assert!(Config::parse(&cluster("fe01", &format!("{two}secret = 1\n"), "")).is_err());
    }

    #[test]
    fn unknown_keys_and_bad_values_are_errors() {
        assert!(Config::parse(&GOOD.replace("domains", "domain")).is_err());
        assert!(Config::parse(&format!("{GOOD}\n[lockout]\nsource_failures = 1\n")).is_err());
        assert!(
            Config::parse(&format!("{GOOD}\n[lockout]\nblock = 600\nmax_block = 60\n")).is_err()
        );
        assert!(Config::parse(&format!("{GOOD}\n[provisioning]\nmax_video = \"4k\"\n")).is_err());
        assert!(Config::parse(&format!(
            "{GOOD}\n[provisioning]\norganization = \"a\\nb\"\n"
        ))
        .is_err());
        assert!(Config::parse(&format!("{GOOD}\n[provisioning]\nprivacy = true\n")).is_err());
        assert!(Config::parse(&format!("{GOOD}\n[limits]\nmax_connections = 0\nmax_endpoints_per_user = 1\nregistration_expires = 600\nkeepalive_timeout = 300\n")).is_err());
        // SRV-SR-41: budgets for connections not signed in yet must leave room for some.
        let base = "max_connections = 100\nmax_endpoints_per_user = 1\nregistration_expires = 600\nkeepalive_timeout = 300";
        for z in [
            "max_unauthenticated = 0",
            "max_unauthenticated_per_source = 0",
        ] {
            assert!(
                Config::parse(&format!("{GOOD}\n[limits]\n{base}\n{z}\n")).is_err(),
                "{z}"
            );
        }
        // Without the new keys a [limits] table still loads (defaults).
        let c = Config::parse(&format!("{GOOD}\n[limits]\n{base}\n")).unwrap();
        assert_eq!(c.limits.max_unauthenticated_per_source, 64);
        let c = Config::parse(&format!(
            "{GOOD}\n[limits]\n{base}\nmax_unauthenticated = 50\nmax_unauthenticated_per_source = 5\n"
        ))
        .unwrap();
        assert_eq!(
            (
                c.limits.max_unauthenticated,
                c.limits.max_unauthenticated_per_source
            ),
            (50, 5)
        );
        assert!(
            Config::parse(&GOOD.replace("sip:Alice@example.test", "sip:alice@other.test")).is_err()
        );
        assert!(Config::parse(&GOOD.replace("cs01.example.test", "cs01 example")).is_err());
        assert!(Config::parse(&format!("{GOOD}\nplaintext = true\n")).is_err());
        // Admin without store, bad fingerprints, both stores.
        let admin = "[admin]\nlisten = \"127.0.0.1:8443\"\nclient_ca = \"/x\"\n[[admin.admins]]\nname = \"ops\"\nroles = [\"read\"]\n";
        let fp = format!("fingerprint = \"{}\"\n", "ab".repeat(32));
        assert!(Config::parse(&format!("{GOOD}\n{admin}{fp}")).is_err());
        let store = "[store]\nsqlite = \"/var/lib/x.db\"\n";
        assert!(Config::parse(&format!("{GOOD}\n{store}{admin}{fp}")).is_ok());
        assert!(Config::parse(&format!("{GOOD}\n{store}{admin}fingerprint = \"ab\"\n")).is_err());
        assert!(Config::parse(
            &format!("{GOOD}\n{store}{admin}{fp}").replace("\"read\"", "\"root\"")
        )
        .is_err());
        assert!(Config::parse(&format!(
            "{GOOD}\n[store]\nsqlite = \"/a\"\npostgres = \"host=/run\"\n"
        ))
        .is_err());
        // PostgreSQL client certificate: both files, and only with postgres and its CA.
        let pg = "[store]\npostgres = \"host=db1,db2 dbname=c user=c\"\nca = \"/ca.pem\"\n";
        let pair = "certificate = \"/c.pem\"\nprivate_key = \"/c.key\"\n";
        assert!(Config::parse(&format!("{GOOD}\n{pg}{pair}")).is_ok());
        assert!(Config::parse(&format!("{GOOD}\n{pg}certificate = \"/c.pem\"\n")).is_err());
        assert!(Config::parse(&format!("{GOOD}\n{store}{pair}")).is_err());
        assert!(Config::parse(&format!(
            "{GOOD}\n[store]\npostgres = \"host=db1 dbname=c user=c\"\n{pair}"
        ))
        .is_err());
    }

    #[test]
    fn autodiscover_urls_stay_inside_the_domains() {
        let ad = "[autodiscover]\nlisten = \"0.0.0.0:443\"\n";
        let c = Config::parse(&format!("{GOOD}\n{ad}")).unwrap();
        let a = c.autodiscover_config().unwrap();
        assert_eq!(a.web_host, "cs01.example.test");
        assert_eq!(a.internal.unwrap().port, 5061);
        assert!(Config::parse(&format!("{GOOD}\n{ad}web_host = \"evil.example\"\n")).is_err());
        assert!(Config::parse(&format!(
            "{GOOD}\n{ad}external_access = \"edge.evil.example:443\"\n"
        ))
        .is_err());
        assert!(Config::parse(&format!(
            "{GOOD}\n{ad}external_access = \"edge.example.test:443\"\n"
        ))
        .is_ok());
        assert!(Config::parse(&format!("{GOOD}\n{ad}access_location = \"dmz\"\n")).is_err());
    }

    /// SRV-SR-47: the channel binding of HTTP Negotiate is verified by default, required on
    /// request, and nothing else is taken.
    #[test]
    fn the_kerberos_channel_binding_is_verify_or_require() {
        let ad = "[autodiscover]\nlisten = \"0.0.0.0:443\"\n";
        let mode = |extra: &str| {
            Config::parse(&format!("{GOOD}\n{ad}{extra}"))
                .map(|c| c.autodiscover.unwrap().kerberos_channel_binding)
        };
        assert_eq!(mode("").unwrap(), ChannelBinding::Verify);
        assert_eq!(
            mode("kerberos_channel_binding = \"require\"\n").unwrap(),
            ChannelBinding::Require
        );
        for bad in ["\"off\"", "\"Require\"", "true", "\"\""] {
            assert!(
                mode(&format!("kerberos_channel_binding = {bad}\n")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn tls_dsk_needs_autodiscover_and_names_the_certificate_service() {
        let t = "[tls_dsk]\nuser_ca_certificate = \"/etc/c/user-ca.pem\"\nuser_ca_key = \"/etc/c/user-ca.key\"\n";
        let ad = "[autodiscover]\nlisten = \"0.0.0.0:443\"\n";
        assert!(Config::parse(&format!("{GOOD}\n{t}")).is_err());
        let c = Config::parse(&format!("{GOOD}\n{t}{ad}")).unwrap();
        assert_eq!(c.tls_dsk.as_ref().unwrap().validity_days, 180);
        assert_eq!(
            c.sts_uri().unwrap(),
            "https://cs01.example.test:443/CertProv/CertProvisioningService.svc"
        );
        assert_eq!(c.web_host().unwrap(), "cs01.example.test");
        assert!(Config::parse(&format!("{GOOD}\n{t}validity_days = 0\n{ad}")).is_err());
        assert!(Config::parse(&format!("{GOOD}\n{t}validity_days = 366\n{ad}")).is_err());
        assert!(Config::parse(&format!("{GOOD}\n{ad}"))
            .unwrap()
            .sts_uri()
            .is_none());
        // A principal in the sip: namespace would collide with TLS-DSK principals.
        assert!(
            Config::parse(&GOOD.replace("alice@CONTOSO.TEST", "sip:alice@example.test")).is_err()
        );
    }

    /// SRV-SR-67: certificates issued until the revocation (notBefore + the issuer's
    /// back-dating) are out, later ones and other addresses' are not.
    #[test]
    fn revoked_certificates_are_those_issued_until_the_revocation() {
        use commscraft_core_auth::Directory as _;
        let skew = commscraft_core_certprov::SKEW;
        let d = Config::parse(GOOD)
            .unwrap()
            .directory(&[])
            .with_certificate_revocations(vec![("sip:alice@example.test".into(), 10_000)]);
        let a = "sip:alice@example.test";
        assert!(!d.certificate_valid(a, 10_000 - skew));
        assert!(!d.certificate_valid(a, 0));
        assert!(d.certificate_valid(a, 10_001 - skew));
        assert!(d.certificate_valid("sip:bob@example.test", 0));
        assert!(Config::parse(GOOD)
            .unwrap()
            .directory(&[])
            .certificate_valid(a, 0));
    }

    #[test]
    fn a_tls_dsk_principal_may_use_exactly_its_enabled_address() {
        let c = Config::parse(GOOD).unwrap();
        let bob = |enabled| commscraft_core_store::User {
            sip: "sip:bob@example.test".into(),
            principal: "bob@CONTOSO.TEST".into(),
            enabled,
            updated: 0,
        };
        let d = c.directory(&[bob(true)]);
        assert!(d.may_use("sip:alice@example.test", "sip:alice@example.test"));
        assert!(d.may_use("sip:bob@example.test", "sip:bob@example.test"));
        assert!(!d.may_use("sip:bob@example.test", "sip:alice@example.test"));
        assert!(!d.may_use("sip:carol@example.test", "sip:carol@example.test"));
        let d = c.directory(&[bob(false)]);
        assert!(!d.may_use("sip:bob@example.test", "sip:bob@example.test"));
    }

    #[test]
    fn the_ldap_import_is_checked_at_start() {
        let store = "[store]\nsqlite = \"/var/lib/c/db\"\n";
        let l = "[ldap]\nurl = \"ldaps://dc01.contoso.test\"\nca = \"/etc/c/ad-ca.pem\"\nprincipal = \"sip/cs01.example.test@CONTOSO.TEST\"\nbase = \"DC=contoso,DC=test\"\nsip_attribute = \"sAMAccountName\"\nsip_domain = \"example.test\"\n";
        let c = Config::parse(&format!("{GOOD}\n{store}{l}")).unwrap();
        let (t, s) = c.ldap_settings().unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.start_tls),
            ("dc01.contoso.test", 636, false)
        );
        assert_eq!(s.realm, "CONTOSO.TEST");
        assert_eq!(s.domains, vec!["example.test".to_string()]);
        // Defaults: the SfB attribute, people, mail-enabled groups, hourly, 500 per page.
        let d = Config::parse(&format!(
            "{GOOD}\n{store}{}",
            l.replace(
                "sip_attribute = \"sAMAccountName\"\nsip_domain = \"example.test\"\n",
                ""
            )
        ))
        .unwrap();
        let dl = d.ldap.as_ref().unwrap();
        assert_eq!(dl.sip_attribute, "msRTCSIP-PrimaryUserAddress");
        assert_eq!((dl.interval, dl.page_size), (3600, 500));
        assert!(dl.group_filter.contains("mail=*"));
        // Without a store, with an address, a foreign SIP domain, a bad filter or bad bounds.
        assert!(Config::parse(&format!("{GOOD}\n{l}")).is_err());
        for (from, to) in [
            ("ldaps://dc01.contoso.test", "ldaps://192.0.2.10"),
            ("ldaps://dc01.contoso.test", "https://dc01.contoso.test"),
            (
                "sip_domain = \"example.test\"",
                "sip_domain = \"other.test\"",
            ),
            ("sAMAccountName", "a b"),
            (
                "principal = \"sip/cs01.example.test@CONTOSO.TEST\"",
                "principal = \"svc\"",
            ),
            ("base = \"DC=contoso,DC=test\"", "base = \"\""),
            ("base = ", "user_filter = \"(cn=x\"\nbase = "),
            ("base = ", "interval = 60\nbase = "),
            ("base = ", "page_size = 5000\nbase = "),
            ("base = ", "bind_password = \"x\"\nbase = "),
        ] {
            assert!(
                Config::parse(&format!("{GOOD}\n{store}{}", l.replace(from, to))).is_err(),
                "{to}"
            );
        }
    }

    #[test]
    fn av_values_are_checked() {
        let c = Config::parse(&format!("{GOOD}\n[av]\naddress = \"192.0.2.50\"\n")).unwrap();
        let av = c.av.unwrap();
        assert_eq!(av.max_legs, 200);
        assert_eq!(av.address.unwrap().to_string(), "192.0.2.50");
        let k = Config::parse_with(
            &format!("{GOOD}\n[av]\naddress_env = \"POD_IP\"\nports = [40000, 40999]\n"),
            None,
            &|v: &str| (v == "POD_IP").then(|| "10.42.1.7".to_string()),
        )
        .unwrap()
        .av
        .unwrap();
        assert_eq!(k.address.unwrap().to_string(), "10.42.1.7");
        assert_eq!(k.ports, Some((40000, 40999)));
        assert!(Config::parse_with(
            &format!("{GOOD}\n[av]\naddress_env = \"POD_IP\"\n"),
            None,
            &|_: &str| None
        )
        .is_err());
        // The relay option needs a relay served here; ranges must not overlap.
        assert!(Config::parse(&format!(
            "{GOOD}\n[av]\naddress = \"192.0.2.50\"\nrelay = true\n"
        ))
        .is_err());
        let r = "[relay]\nsecret_file = \"/etc/c/relay.key\"\naddress = \"192.0.2.50\"\nports = [50000, 50999]\n";
        assert!(Config::parse(&format!(
            "{GOOD}\n{r}[av]\naddress = \"192.0.2.50\"\nrelay = true\n"
        ))
        .is_ok());
        // Relayed legs take two relay ports each: 10 ports carry 5 legs, not 6.
        let small = "[relay]\nsecret_file = \"/etc/c/relay.key\"\naddress = \"192.0.2.50\"\nports = [50000, 50009]\n";
        let legs = |n: usize| {
            Config::parse(&format!(
                "{GOOD}\n{small}[av]\naddress = \"192.0.2.50\"\nrelay = true\nmax_legs = {n}\n"
            ))
        };
        assert!(legs(5).is_ok());
        assert!(legs(6).is_err());
        // On a media node the TURN port listens on loopback only (its MCU allocates there),
        // the relay addresses stay where they were; elsewhere TURN and relay addresses agree.
        let relay = Config::parse(&format!("{GOOD}\n{r}"))
            .unwrap()
            .relay
            .unwrap();
        assert_eq!(relay.turn_ip(false), relay.bind_ip());
        assert_eq!(
            relay.turn_ip(true),
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
        );
        assert!(Config::parse(&format!(
            "{GOOD}\n{r}[av]\naddress = \"192.0.2.50\"\nports = [50500, 51500]\n"
        ))
        .is_err());
        for bad in [
            "address = \"0.0.0.0\"",
            "max_legs = 3",
            "address = \"192.0.2.50\"\naddress_env = \"X\"",
            "address = \"192.0.2.50\"\nports = [80, 2000]",
            "address = \"192.0.2.50\"\nports = [40000, 40010]",
            "address = \"127.0.0.1\"",
            "address = \"2001:db8::5\"",
            "address = \"192.0.2.50\"\nmax_legs = 0",
            "address = \"192.0.2.50\"\nmax_legs = 5000",
            "address = \"192.0.2.50\"\nports = 1",
        ] {
            assert!(
                Config::parse(&format!("{GOOD}\n[av]\n{bad}\n")).is_err(),
                "{bad}"
            );
        }
        assert!(Config::parse(GOOD).unwrap().av.is_none());
    }

    /// SRV-SR-34: the directory watch's settings have defaults and bounds.
    #[test]
    fn store_directory_settings_are_checked() {
        let st = "[store]\nsqlite = \"/var/lib/c/store.db\"\n";
        let c = Config::parse(&format!("{GOOD}\n{st}")).unwrap();
        let s = c.store.unwrap();
        assert_eq!(
            (s.directory_poll_seconds, s.directory_stale_seconds),
            (10, 300)
        );
        let with = |extra: &str| Config::parse(&format!("{GOOD}\n{st}{extra}\n"));
        assert!(with("directory_poll_seconds = 1\ndirectory_stale_seconds = 60").is_ok());
        assert!(with("directory_poll_seconds = 300\ndirectory_stale_seconds = 86400").is_ok());
        for bad in [
            "directory_poll_seconds = 0",
            "directory_poll_seconds = 301",
            "directory_stale_seconds = 59",
            "directory_stale_seconds = 86401",
        ] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn relay_values_and_secrets_are_checked() {
        let r = "[relay]\nsecret_file = \"/etc/c/relay.key\"\naddress = \"192.0.2.50\"\nhost = \"relay.example.test\"\n";
        let c = Config::parse(&format!("{GOOD}\n{r}")).unwrap();
        let relay = c.relay.unwrap();
        assert_eq!(
            (relay.udp_port, relay.tcp_port, relay.lifetime_minutes),
            (3478, None, 480)
        );
        assert_eq!(
            (relay.serve, relay.ports, relay.allow_sha1),
            (true, (49152, 65535), false)
        );
        let with_deny = format!("{r}deny = [\"10.10.0.0/16\", \"fd00::/8\"]\n");
        let t = Config::parse(&format!("{GOOD}\n{with_deny}"))
            .unwrap()
            .relay
            .unwrap()
            .turn_config(vec![5061]);
        assert_eq!(t.deny.len(), 2);
        assert_eq!(t.realm, "relay.example.test");
        assert!(t.service_ports.contains(&5061) && t.service_ports.contains(&3478));
        assert!(!t.ipv6);
        // IPv6 relay addresses: global or unique local only.
        let v6 = |a: &str| Config::parse(&format!("{GOOD}\n{r}address6 = \"{a}\"\n"));
        assert!(
            v6("2001:db8::50")
                .unwrap()
                .relay
                .unwrap()
                .turn_config(vec![])
                .ipv6
        );
        assert!(v6("2001:db8::50").is_ok());
        for bad in [
            "::",
            "::1",
            "fe80::1",
            "ff02::1",
            "::ffff:10.0.0.1",
            "192.0.2.50",
        ] {
            assert!(v6(bad).is_err(), "{bad}");
        }
        // Kubernetes: the address from the node's IP, ports per pod, sockets on 0.0.0.0.
        let k = "[relay]\nsecret_file = \"/etc/c/relay.key\"\naddress_env = \"HOST_IP\"\nbind = \"0.0.0.0\"\n[[relay.nodes]]\nid = \"cc-1\"\nudp_port = 30101\nports = [30102, 30200]\n";
        let env = |v: &str| (v == "HOST_IP").then(|| "192.0.2.62".to_string());
        let r1 = Config::parse_with(&format!("{GOOD}\n{k}"), None, &env)
            .unwrap()
            .relay
            .unwrap();
        assert_eq!(
            (r1.ip().to_string(), r1.udp_port),
            ("192.0.2.62".into(), 3478)
        );
        assert_eq!(r1.bind_ip().to_string(), "0.0.0.0");
        let no_env = |_: &str| None;
        assert!(Config::parse_with(&format!("{GOOD}\n{k}"), None, &no_env).is_err());
        let bad_env = |_: &str| Some("cs01".to_string());
        assert!(Config::parse_with(&format!("{GOOD}\n{k}"), None, &bad_env).is_err());
        let both = format!(
            "{GOOD}\n{}",
            k.replace("bind", "address = \"10.0.0.1\"\nbind")
        );
        assert!(Config::parse_with(&both, None, &env).is_err());
        let loop_bind = format!("{GOOD}\n{}", k.replace("0.0.0.0", "127.0.0.1"));
        assert!(Config::parse_with(&loop_bind, None, &env).is_err());
        assert_eq!(relay.bind_ip(), relay.ip());
        for bad in [
            format!("{r}lifetime_minutes = 0\n"),
            format!("{r}lifetime_minutes = 481\n"),
            format!("{r}udp_port = 0\n"),
            r.replace("relay.example.test", "relay..test"),
            r.replace("relay.example.test", "relay test"),
            r.replace("192.0.2.50", "relay.example.test"),
            format!("{r}secret = \"inline\"\n"),
            format!("{r}ports = [3000, 4000]\n"),
            format!("{r}ports = [800, 60000]\n"),
            format!("{r}ports = [50000, 50000]\n"),
            format!("{r}kbps = 10\n"),
            format!("{r}deny = [\"10.0.0.0/33\"]\n"),
            format!("{r}deny = [\"10.0.0.0\"]\n"),
            r.replace("192.0.2.50", "127.0.0.1"),
            r.replace("192.0.2.50", "0.0.0.0"),
            r.replace("192.0.2.50", "2001:db8::1"),
        ] {
            assert!(Config::parse(&format!("{GOOD}\n{bad}")).is_err(), "{bad}");
        }
        // The secrets: like the chat key (256 bits, not open to others), two must differ.
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("cc-relay-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b) = (dir.join("a.key"), dir.join("b.key"));
        for (f, content) in [(&a, "ab".repeat(32)), (&b, "cd".repeat(32))] {
            std::fs::write(f, content).unwrap();
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut relay = relay;
        relay.secret_file = a.clone();
        assert!(relay.mras_config().is_ok());
        relay.previous_secret_file = Some(b.clone());
        assert!(relay.mras_config().is_ok());
        relay.previous_secret_file = Some(a.clone());
        assert!(relay.mras_config().is_err());
        relay.previous_secret_file = None;
        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(relay.mras_config().is_err());
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(relay.mras_config().is_err());
    }

    /// SRV-SR-53: the Core keys of end-to-end meetings open only from private 256-bit roots,
    /// at most three older ones; `enabled = false` turns them off.
    #[test]
    fn e2ee_keys_are_private_roots() {
        use std::os::unix::fs::PermissionsExt;
        let c =
            Config::parse(&format!("{GOOD}\n[e2ee]\nkey_file = \"/etc/c/e2ee.key\"\n")).unwrap();
        assert!(c.e2ee.as_ref().unwrap().enabled);
        assert!(Config::parse(&format!("{GOOD}\n[e2ee]\nkey = \"x\"\n")).is_err());
        let dir = std::env::temp_dir().join(format!("cc-e2ee-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b) = (dir.join("a.key"), dir.join("b.key"));
        std::fs::write(&a, "ab".repeat(32)).unwrap();
        std::fs::write(&b, "cd".repeat(32)).unwrap();
        for f in [&a, &b] {
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut e = E2ee {
            enabled: true,
            key_file: a.clone(),
            previous_key_files: vec![b.clone()],
        };
        let issuer = e.issuer().unwrap().unwrap();
        let fp = issuer.fingerprints();
        assert_eq!(fp.len(), 2);
        assert_ne!(fp[0], fp[1]);
        // The same root gives the same key on every front end.
        assert_eq!(e.issuer().unwrap().unwrap().fingerprints(), fp);
        e.previous_key_files = vec![b.clone(); 4];
        assert!(e.issuer().is_err());
        e.previous_key_files.clear();
        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(e.issuer().is_err());
        e.enabled = false;
        assert!(e.issuer().unwrap().is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn persistent_chat_needs_a_store_and_a_private_key() {
        let store = "[store]\nsqlite = \"/var/lib/c/db\"\n";
        let p = "[persistent_chat]\nkey_file = \"/etc/c/chat.key\"\nretention_days = 365\n";
        let c = Config::parse(&format!("{GOOD}\n{store}{p}")).unwrap();
        let pc = c.persistent_chat.unwrap();
        assert_eq!(pc.retention(), Some(365 * 86_400));
        assert!(Config::parse(&format!("{GOOD}\n{p}")).is_err());
        for (from, to) in [
            ("365", "0"),
            ("365", "36501"),
            ("365\n", "365\ndisplay_name = \"\"\n"),
            ("365\n", "365\nstore_plain = true\n"),
        ] {
            assert!(
                Config::parse(&format!("{GOOD}\n{store}{}", p.replace(from, to))).is_err(),
                "{to}"
            );
        }
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("cc-chat-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("chat.key");
        let pc = PersistentChat {
            key_file: file.clone(),
            retention_days: None,
            display_name: None,
        };
        for (content, mode, ok) in [
            ("ab".repeat(32) + "\n", 0o600, true),
            ("x".repeat(32), 0o400, true),
            ("ab".repeat(32), 0o640, true),
            ("x".repeat(32), 0o440, true),
            ("ab".repeat(32), 0o660, false),
            ("ab".repeat(32), 0o604, false),
            ("ab".repeat(32), 0o644, false),
            ("ab".repeat(31), 0o600, false),
            ("zz".repeat(32), 0o600, false),
        ] {
            let _ = std::fs::remove_file(&file);
            std::fs::write(&file, &content).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(pc.key().is_ok(), ok, "{content} {mode:o}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(pc.key().is_err());
    }

    #[test]
    fn the_ntlm_test_mode_must_be_acknowledged() {
        let n = "[ntlm_test_mode]\ninsecure = true\nnetbios_domain = \"EXAMPLE\"\n[[ntlm_test_mode.users]]\nuser = \"ntlmtest\"\npassword_file = \"/etc/c/ntlm.pw\"\nprincipal = \"ntlmtest@EXAMPLE.TEST\"\n";
        assert!(Config::parse(&format!("{GOOD}\n{n}")).is_ok());
        assert!(Config::parse(&format!(
            "{GOOD}\n{}",
            n.replace("insecure = true", "insecure = false")
        ))
        .is_err());
        assert!(Config::parse(&format!("{GOOD}\n{}", n.replace("insecure = true\n", ""))).is_err());
        assert!(Config::parse(&format!("{GOOD}\n{}", n.replace("EXAMPLE\"", "CS LAB\""))).is_err());
        assert!(Config::parse(&format!(
            "{GOOD}\n{}",
            n.replace("ntlmtest@EXAMPLE.TEST", "sip:x@example.test")
        ))
        .is_err());
        assert!(Config::parse(&format!(
            "{GOOD}\n{}",
            n.replace("user = \"ntlmtest\"", "user = \"a@b\"")
        ))
        .is_err());
        assert!(Config::parse(GOOD).unwrap().ntlm_test_mode.is_none());
    }

    #[test]
    fn stored_users_join_the_directory() {
        let c = Config::parse(GOOD).unwrap();
        let u = |sip: &str, enabled| commscraft_core_store::User {
            sip: sip.into(),
            principal: "bob@CONTOSO.TEST".into(),
            enabled,
            updated: 0,
        };
        let d = c.directory(&[
            u("sip:bob@example.test", true),
            u("sip:carol@example.test", false),
            u("sip:bob@other.test", true),
        ]);
        assert!(d.may_use("bob@CONTOSO.TEST", "sip:bob@example.test"));
        assert!(!d.may_use("bob@CONTOSO.TEST", "sip:carol@example.test"));
        assert!(!d.may_use("bob@CONTOSO.TEST", "sip:bob@other.test"));
        assert!(d.may_use("alice@CONTOSO.TEST", "sip:alice@example.test"));
        assert!(normalise_fingerprint(&"AB:".repeat(31)).is_none());
        assert!(normalise_fingerprint(&"zz".repeat(32)).is_none());
        assert_eq!(
            normalise_fingerprint(&format!("{}AB", "AB:".repeat(31))),
            Some("ab".repeat(32))
        );
    }
}
