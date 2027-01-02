# Deployment (single node, phase P1)

Files in this folder:

| File | Purpose |
|---|---|
| `commscraft-core.service` | systemd unit: unprivileged user `commscraft`, read-only system, only `CAP_NET_BIND_SERVICE` (Autodiscover on 443), syscall filter |
| `config.example.toml` | configuration; check it with `commscraft-core --check-config FILE` |
| `krb5.conf.example` | Kerberos with AES enctypes only (`docs/bsi/krypto-abgleich.md`) |
| `check-tls.sh` | live check of the TLS profile (SRV-SR-01) |

## Packages

DEB and RPM packages for Debian 12/13, Ubuntu 24.04/26.04, RHEL 9/10 and compatible (Rocky,
Alma) and SLES 15 SP6/16 are built per distribution by the `packages` workflow
(`packaging/linux/`). A package installs the two programs to `/usr/bin`, both units to
`/usr/lib/systemd/system` (`commscraft-core@.service` for a further node on the same host – media,
relay or edge – with `/etc/commscraft-core/INSTANCE.toml`, state in
`/var/lib/commscraft-core/INSTANCE` and the same hardening), creates the system user `commscraft` (sysusers.d) and
`/etc/commscraft-core` 0750 root:commscraft (tmpfiles.d), and puts this README and the
examples in `/usr/share/doc/commscraft-core`. It writes no configuration, key or keytab and
neither enables nor starts the service: follow steps 2–5 and 7 below, then
`systemctl enable --now commscraft-core`. An update restarts a running service (the program
migrates the database at its start); removal stops it and keeps `/etc/commscraft-core` and
`/var/lib/commscraft-core`. Releases carry the packages with Sigstore signatures and build
provenance; verify a package before installing it (`SECURITY.md`). The node template has no
capability; an edge on port 443 adds `CAP_NET_BIND_SERVICE` in a drop-in
(`systemctl edit commscraft-core@NAME`: `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` and
`AmbientCapabilities=CAP_NET_BIND_SERVICE`).

### Mandatory access control (SELinux, AppArmor)

The packages confine the server (SRV-SR-63; BSI SYS.1.3.A10). On RHEL 9/10 and compatible and on
SLES 16 the package installs the SELinux policy module `commscraft_core` (domain
`commscraft_core_t`; sources in `packaging/linux/selinux/`, built against the distribution's
policy, installed at priority 200); on Debian, Ubuntu and SLES 15 it loads the AppArmor
profile `/etc/apparmor.d/commscraft-core` (a configuration file: changes stay on updates).
Both enforce: the server reads `/etc/commscraft-core`, writes `/var/lib/commscraft-core` and
the Kerberos replay cache in its private `/var/tmp`, listens and connects on the network, and
may do nothing else – no other files, no programs, no ptrace. `commscraft-core-admin` stays
unconfined (an administrator runs it).

- Check: `ps -eZ | grep commscraft-core` shows `commscraft_core_t` (SELinux) or
  `commscraft-core (enforce)` (AppArmor).
- Keys, certificates or trust anchors outside `/etc/commscraft-core` and the system's
  certificate folders: SELinux – label them `commscraft_core_etc_t`
  (`semanage fcontext -a -t commscraft_core_etc_t '/srv/keys(/.*)?'`, then `restorecon -R`);
  AppArmor – add read rules in `/etc/apparmor.d/local/commscraft-core` and reload
  (`apparmor_parser -r /etc/apparmor.d/commscraft-core`).
- Ports: SIP (5061), HTTPS (443, 8443), TURN (3478, 5349) and the unreserved and ephemeral
  ranges need nothing; another port the SELinux policy assigns to another service gets the
  type `commscraft_core_port_t` (`semanage port -m -t commscraft_core_port_t -p tcp PORT`;
  `-a` for a port without a type).
- Denials: `ausearch -m AVC -c commscraft-core` or `journalctl -k | grep 'apparmor="DENIED"'`.
  Never switch the framework off for the server; send what it denied as a bug report.
- The `packages` workflow tests both enforcing (Rocky Linux 9 and 10, Ubuntu 24.04;
  `packaging/linux/confined-test.sh`, `docs/security-tests.md` SRV-SR-63).

## Steps (manual installation)

1. User and folders: system user and group `commscraft`; `/etc/commscraft-core` (0750 root:commscraft).
2. Certificate: ECDSA P-384 (or RSA 3072+) key, `serverAuth`, SAN = `fqdn`; key 0600 owned by
   `commscraft`, chain (server first) 0640.
3. Kerberos: a service account in the directory with the SPN `sip/<fqdn>`, AES only
   (Active Directory: `msDS-SupportedEncryptionTypes` = 24). Export a keytab with AES keys only to
   `/etc/commscraft-core/server.keytab` (0600, `commscraft`); never copy it anywhere else.
4. DNS: `_sipinternaltls._tcp.<domain>` SRV → `<fqdn>:5061` (the client's discovery); with
   `[autodiscover]` also `lyncdiscoverinternal.<domain>` (and `lyncdiscover.<domain>`) → the
   server; the certificate then names these hosts too (SAN).
5. Store: SQLite (built into the program, 3.55; the distributions' own are older than the 3.54
   the store needs, CVE-2026-119375) in `/var/lib/commscraft-core` (the unit's state directory) or PostgreSQL
   (a Unix socket, or TCP with TLS and `ca`). The schema is created and migrated at start.
   Over TCP the server signs in with a client certificate (`certificate`, `private_key`;
   pg_hba `hostssl commscraft commscraft <net> cert`, certificate CN = database user); on a
   Unix socket with `peer`. A password in the connection string is refused. The server agrees
   only P-384 key exchange: PostgreSQL 17 and older name one curve, so set
   `ssl_ecdh_curve = 'secp384r1'` (the default `prime256v1` no longer connects; PostgreSQL 18
   takes a list: `ssl_groups = 'SecP384r1MLKEM1024:secp384r1'` where its OpenSSL has ML-KEM).
   For high availability run PostgreSQL with synchronous replication and automatic failover
   (e.g. Patroni, or CloudNativePG on Kubernetes; `synchronous_mode` so that no confirmed
   write is lost) and name every database host: `host=db1,db2,db3`. The server uses only the
   writable primary (`target_session_attrs=read-write` is always set), notices a dead host
   within seconds (connect timeout 5 s, TCP keep-alive after 10 s, TCP user timeout 15 s),
   and after a failover connects anew and repeats the interrupted operation once (each is
   idempotent or one transaction). A single virtual address or a proxy (HAProxy, PgBouncer
   in session mode) in front of the cluster works as well. `tools/pg-ha.sh` starts a
   throwaway primary and standby for the failover test; `cargo run --example pg-writes -p
   commscraft-core-store -- SECONDS` measures a failover of a real cluster through the store
   (outages, and that no acknowledged write is lost).
   Measured against a three-node Patroni 4.0 cluster (PostgreSQL 17, etcd over TLS,
   synchronous mode, certificate authentication for replication and the server; one write
   every 100 ms): planned switchover 1.7 s without writes, primary killed (Patroni restarted
   it within the leader TTL) 7.0 s, primary cut off the network 30.8 s (the leader TTL of 30 s);
   no acknowledged write lost in any case.
   A primary cut off while it still writes WAL diverges from the new timeline. Let Patroni
   bring it back with pg_rewind (`postgresql.use_pg_rewind: true`; needs `wal_log_hints` or
   data checksums) through a role of its own that signs in with a client certificate, never a
   password or the superuser:
   - the role: `CREATE ROLE rewinder LOGIN;` and `GRANT EXECUTE` on exactly the four functions
     pg_rewind reads the source with – `pg_ls_dir(text, boolean, boolean)`,
     `pg_stat_file(text, boolean)`, `pg_read_binary_file(text)` and
     `pg_read_binary_file(text, bigint, bigint, boolean)` (PostgreSQL 17 documentation,
     pg_rewind, Notes);
   - a client certificate per member (key generated on the member, 0600 `postgres`,
     `extendedKeyUsage=clientAuth`, CN `rewinder`), in Patroni's
     `postgresql.authentication.rewind` with `username: rewinder`, `sslmode: verify-full`,
     `sslcert`, `sslkey`, `sslrootcert`;
   - pg_hba, per member address: `hostssl postgres rewinder <member>/32 cert` (the database
     `postgres` only; the role reaches no other);
   - Patroni checks the local timeline over a replication connection to its own `listen`
     address, verified like any other: with `sslmode: verify-full` that name must be in the
     member's certificate. Listen on the member's address only (`listen: <address>:5432`),
     or give the certificate the name Patroni connects to (`localhost` when the loopback
     address is listed) – otherwise the check fails and the member stays on its old
     timeline without rewinding.
   Measured on the cluster above (primary cut off for 50 s while writing every 100 ms): the
   new leader took over after 28.1 s, the old primary rewound itself within 2.1 s of its
   return and followed as a replica; no acknowledged write lost.
6. Install the binary to `/usr/local/bin`, the unit to `/etc/systemd/system` (packages: done), then
   `systemctl enable --now commscraft-core`.
7. Check: `check-tls.sh <fqdn> <ca.pem>`; sign in with the CommSCraft Connect client using Kerberos.

## TLS-DSK (optional)

TLS-DSK signs in with a user certificate that the server's own certificate service issues
(SRV-SR-18). Needs `[autodiscover]` (the service runs on that HTTPS listener) and `[tls_dsk]`:

1. A user CA used for nothing else, e.g. ECDSA P-384, `cA=true`, `pathlen:0`, key usage
   `keyCertSign` only; key 0600 owned by `commscraft`. Keep it off other hosts.
2. The SPN `HTTP/<web_host>` on the same service account; the keytab holds the AES keys of
   `sip/<fqdn>` and `HTTP/<web_host>`.
3. `[tls_dsk] user_ca_certificate`, `user_ca_key`, `validity_days` (default 180).

The SIP challenge then offers TLS-DSK first (`sts-uri` = `https://<web_host>:<port>/CertProv/CertProvisioningService.svc`)
and Kerberos second. The client authenticates to the service with Kerberos (HTTP Negotiate; NTLM
is refused), sends an RSA 3072 request (CommSCraft 1.7.8 or later; older clients send RSA 2048
and are refused) and signs in with the certificate. A disabled or deleted user can no longer
sign in with an issued certificate; there is no revocation list yet.

## Sign-in with an OpenID Connect provider (optional)

With `[oidc]` the WebSocket accepts access tokens of an external identity provider (SRV-SR-31);
the server is a resource server only and never sees passwords. Needs `[websocket]` or
`[edge_link]`.

1. At the provider: a public client (`client_id`) for the CommSCraft Connect client with the
   authorization code flow and PKCE (and the device grant for the command line), DPoP-bound
   access tokens as JWT with `typ` `at+jwt`, the audience `audience`, and a claim with the user's
   SIP address (`identity_claim`). Signing keys ES384 or PS256/384/512 with RSA ≥ 3000 bits (not
   ES256: curves under 384 bits are disallowed for new signatures after 2027-12-31); the provider
   must list ES384 among `dpop_signing_alg_values_supported` (Keycloak: realm keys
   `ecdsa-generated` with `ecdsaEllipticCurveKey` P-384 or `rsa-generated` with PS256, and the
   client's access token signature algorithm set accordingly).
2. `[oidc]` as in `config.example.toml`; `ca` holds the trust anchors for the provider's HTTPS.
   The server loads `<issuer>/.well-known/openid-configuration` and the key set at start and
   every 15 minutes; until the first load every token fails.
3. `/.well-known/commscraft` then names the provider (`auth.oidc`), so the client knows where
   to get tokens.

A token is checked at the WebSocket handshake (`Authorization: DPoP …` and a `DPoP` proof for
`GET` and the `https` form of the announced WebSocket URL); refusals are 401 with
`WWW-Authenticate: DPoP` and audited without the token. The user must be enabled in the
directory (`[[users]]` or the store) with that SIP address. The connection closes when the token
expires; the client reconnects with a fresh one. Without a token the connection works with
MS-SIPAE as before unless `require = true`. Deviations for providers that cannot do better
(`accept_types = ["JWT"]`, `allow_rs256 = true`) are the operator's documented decision.
Through an edge: the front end checks the tokens its edges pass on, for the edge's own WebSocket
URL, and names the provider to the edge for the edge's `/.well-known/commscraft`; the edge
needs no `[oidc]`, holds no key set and never vouches for a user. The front ends and the edges
must run the same version (tunnel version 5: since then the edges also carry the address book services to the front ends; version 4 brought the revocations for the edges' relays).

## Address book import (optional)

`[ldap]` reads people and mail-enabled groups from Microsoft AD or Samba AD into the store
(SRV-SR-19); DLX and ABS answer from that copy. The server binds with Kerberos as its own
account, so no password is configured:

1. The account must be able to request tickets with the keytab key: on AD the UPN of the
   service account is its principal (e.g. `ktpass … -mapop set` gives
   `sip/<fqdn>@REALM`); on Samba AD `samba-tool domain exportkeytab --principal=<account>@REALM`.
   Read access to users and groups is enough (Authenticated Users by default).
2. The CA of the directory's LDAPS/StartTLS certificate as `ca` (only it is trusted; the
   certificate must name the DC's DNS name in its subjectAltName).
3. `[ldap] url, ca, principal, base`; without the SfB schema set `sip_attribute = "mail"` or
   `sAMAccountName` with `sip_domain`. Only addresses in `server.domains` are taken.
4. `commscraft-core --check-ldap /etc/commscraft-core/config.toml` (as `commscraft`, with
   `KRB5_CLIENT_KTNAME` and `KRB5CCNAME=MEMORY:x` like the unit) prints counts only.

The import runs at start and every `interval` seconds; a failed run keeps the last address book
and is retried after at most 5 minutes. The DC may enforce LDAP channel binding: the bind sends
`tls-server-end-point` (RFC 5929).

### Meeting links

With `[autodiscover]` set, meetings carry a join link
`https://<web host>:<web port>/meet/<domain>/<user>/<id>` and the HTTPS listener answers it
for clients (MS-CONFBAS §2.2.6, SRV-SR-23). Publish that listener under the web host the
Autodiscover answers name; the link needs no further configuration.

### Address book search (DLX) and address book files (ABS)

With `[ldap]` and `[autodiscover]` set, the HTTPS listener serves MS-DLX at
`/groupexpansion/service.svc` and the address book file of the last import at
`/abs/handler/F-XXXX.lsabs`; in-band provisioning announces both (`dlxInternalUrl`,
`dlxExternalUrl`, `dlxEnabled`, `absInternalServerUrl`, `absExternalServerUrl`). The file is
rebuilt with each import and named by the import day; delta files are not written, clients
take the full file. Clients authenticate with HTTP Negotiate and Kerberos only
(SRV-SR-20), so the keytab also needs the key of `HTTP/<web host>` (the host name of the
HTTPS listener) and the KDC must map that SPN to the server's account. CommSCraft Connect uses Kerberos
there when it signs in with `--kerberos` (version 1.7.9 or later); a client that offers only
NTLM is refused.

## NTLM test mode (insecure, not for production)

NTLM is not in the BSI profile (MD4/MD5/RC4; the stored password is password-equivalent). For
testing clients without a directory only, `[ntlm_test_mode]` turns on connectionless NTLMv2 for
SIP (never for the certificate service). It needs `insecure = true`, and the server warns at every
start. Each test user has a password file (one line, mode 0600, owned by `commscraft`; a looser
file stops the start) and a principal that `[[users]]` or the store maps to a SIP address. NTLM
is offered after TLS-DSK and Kerberos. Remove the section when the tests are done.

## Persistent chat (optional)

`[persistent_chat]` (see `config.example.toml`) serves chat rooms ([MS-XCCOSIP]) and announces
the user's pool by provisioning. It needs `[store]` and a 256-bit key file of mode 0600 (32
bytes, or 64 hex digits; 0640/0440 for a Kubernetes secret read through the fsGroup); a looser
or missing file stops the start. In a cluster every node needs the same key. The key seals every chat
(AES-256-GCM, SRV-SR-16) and is never stored in the database: keep it, apart from the
database backups, for as long as chats are kept. Rooms are made by an administrator with the
`chat` role:

```
commscraft-core-admin room-put $(uuidgen) example.org "Team" \
    --managers sip:alice@example.org --members sip:bob@example.org,sip:carol@example.org
commscraft-core-admin room-put $(uuidgen) example.org "Everybody" --open
commscraft-core-admin rooms
commscraft-core-admin room-delete <guid>                 # with its chats
```

`--auditorium` lets only managers and presenters write; `--disabled` closes a room without
deleting it. Changes reach the running server within two seconds; members who lose access
leave the room. In the client: the chat rooms view (CommSCraft Connect: `/rooms`, `/room …`).

## Media relay (optional)

Clients behind NAT or firewalls send audio and video through the relay
(`docs/architecture/media-relay.md`, SRV-SR-24/25).

1. Make the shared secret on the node (it never leaves the nodes; the same file on every
   front end and relay): `umask 077; openssl rand -hex 32 > /etc/commscraft-core/relay.key;
   chown commscraft: /etc/commscraft-core/relay.key`.
2. Add `[relay]` (see `config.example.toml`): `secret_file`, the relay's `address` (the one
   clients reach) and `host`.
3. Open UDP `udp_port` (3478) and the relay `ports` (default 49152–65535) towards the clients
   in the firewall; keep management networks in `deny`. With `tcp_port` (e.g. 5349) clients
   whose network blocks UDP reach the relay over TLS (RFC 8656): open that TCP port as well,
   and let the server certificate name the relay's `host`.
4. After the restart: `sudo -u commscraft commscraft-core --check-relay
   /etc/commscraft-core/config.toml` must print `relay ok: …`.
5. Egress in the host firewall as a second layer, independent of the program (SRV-SR-25): the
   relay sends to peers only from its relay `ports`, so drop those packets towards networks
   no client media may reach – management, storage, the database, other servers' service
   networks. Example for nftables with the service user `commscraft` and documentation
   networks (replace them with your own; keep the networks clients and edges use):

   ```
   table inet commscraft_relay_egress {
     set internal4 { type ipv4_addr; flags interval; elements = { 10.20.0.0/16, 172.16.0.0/12 } }
     set internal6 { type ipv6_addr; flags interval; elements = { fd00:20::/32 } }
     chain out {
       type filter hook output priority 0; policy accept;
       meta skuid "commscraft" udp sport 49152-65535 ip daddr @internal4 counter drop
       meta skuid "commscraft" udp sport 49152-65535 ip6 daddr @internal6 counter drop
     }
   }
   ```

   Put the same networks into `deny`, so the relay refuses them itself and audits
   `relay-peer-denied`; the firewall's counters show what got past the program (none
   expected).

Kubernetes/OpenShift: `relay.enabled: true` in the Helm values and a secret with `relay.key`
(`kubectl create secret generic commscraft-relay --from-file=relay.key`); each pod gets a
NodePort service with its own UDP ports on the node's IP (`docs/architecture/media-relay.md`).
Put the cluster's pod and service networks into `relay.deny`. Check a pod with
`kubectl exec cc-0 -- commscraft-core --check-relay /etc/commscraft-core/config.toml --node cc-0`.

Rotation: put the old secret into `previous_secret_file`, the new one into `secret_file`,
restart; remove the old one after `lifetime_minutes`.

## Conference audio (optional)

The A/V MCU (SRV-SR-26) mixes the audio of a conference on the organizer's node. `[av]` with
the node's media address turns it on; open the UDP port range of `[av].ports` (two ports per
leg) or set `relay = true` so clients reach it through the node's relay (`[relay]` with
`serve`). In Kubernetes the chart does the latter (`av.enabled`, needs `relay.enabled`):
pod IPs are not reachable from outside, every leg takes two relay ports of its pod. With
media nodes of their own (below, `mediaNodes`) the front ends run no MCU themselves.
Audit `conference-audio`; metrics `commscraft_av_legs`, `commscraft_av_joined`,
`commscraft_av_ended`, `commscraft_av_media_failed`.

**Node prerequisite for relays in Kubernetes.** A relay must send from the relay port it
announced. CNIs that masquerade pod traffic with random source ports (flannel's
`MASQUERADE --random-fully`, the k3s default) break that: a peer's answer goes to a port no
connection belongs to, and media between two relays on different nodes (a client relayed on one
node, the conference relayed on another) fails. On every node, before the CNI's rule, keep the
relay ports' source port and the node's address:

```sh
iptables -t nat -I POSTROUTING 1 -s <pod CIDR> ! -d <pod CIDR> -p udp \
  --sport <nodePortBase>:<last relay NodePort> -j SNAT --to-source <node IP>
```

With media nodes, add the same rule for their range (`mediaNodes.nodePortBase` to its last
relay address).

The relay pods have no host network: this rule is the only node change, the network policy
still applies to them.

(persistent through the node's firewall configuration). Clients relayed on the conference's own
node work without it (the relay hands over internally).

## Roles and network zones

A node runs only the roles named in `roles`, opens only their listeners and holds only their
keys, so the roles can be placed in different network zones with deny-by-default filtering
between them:

| Role | Section | Listens | Keys on the node |
|---|---|---|---|
| `frontend` | `[server]` (always), `[websocket]`, `[cluster]`, `[ldap]`, `[persistent_chat]` | SIP over TLS, WebSocket, cluster | Kerberos keytab, store access |
| `relay` | `[relay]` with `serve = true` | TURN (UDP 3478 and relay ports) | relay secret only |
| `media` | `[av]` | media ports | – (on a front end for now) |
| `web` | `[autodiscover]` (and `[tls_dsk]` for the certificate service) | HTTPS | TLS key; with `[tls_dsk]` the user CA key and the HTTP keytab |
| `edge` | `[edge]` (with `relay` at most) | SIP over secure WebSocket from outside, tunnel listener towards the front ends | TLS keys only |

Without `roles` a node is a front end with whatever its sections configure (as before). A
relay-only node still needs `[server]` for its name and certificate, but opens no SIP
listener. Example of a relay node in its own zone: `roles = ["relay"]` with `[relay]`, plus
`[health]` for the load balancer. A front end that issues relay tokens for relays elsewhere
keeps `[relay]` with `serve = false` and the same secret.

### Edge in a DMZ

```text
 Internet ──443──▶ edge (DMZ) ◀──5072 mTLS── front ends (internal)
                   no keytab, no store         open the tunnels outwards
```

The edge takes SIP over secure WebSocket from outside and hands every client connection to a
front end through a tunnel the front end opens; the firewall between DMZ and internal network
allows only front end → edge on the tunnel port, nothing in the other direction.

- Edge node: `roles = ["edge"]` (or `["edge", "relay"]` for TURN in the same DMZ), `[server]`
  for its name and certificate, `[edge]` with `listen` (e.g. `0.0.0.0:443`), `path`,
  `tunnel_listen` and `tunnel_ca` (the CA of the front ends' client certificates); optionally a
  publicly trusted `certificate`/`private_key` for clients and a separate
  `tunnel_certificate`/`tunnel_private_key`. No `[store]` or `[[users]]`. An `[admin]` section
  serves only `/v1/status` and `/metrics` (role `read`), with the `commscraft_edge_*` metrics.
- Front end: `[edge_link]` with `edges = ["edge1.example.org:5072", …]`, `ca` (the CA of the
  edges' tunnel certificates) and the front end's client `certificate`/`private_key` (extended
  key usage client authentication). Each front end connects to every edge; the edge spreads new
  clients over the connected front ends.
- Clients outside: the edge answers `/.well-known/commscraft` itself with its own
  `wss://<server.fqdn>[:port]<path>` (or `public_url`), and meeting links `/meet/…` with itself
  as web host. Point the SIP domain's apex (and the meeting host) at the edge in external DNS;
  its client certificate must name them.
- Media from outside: `roles = ["edge", "relay"]` with `[relay]` (`serve = true`, the edge's
  public address); the front ends keep `[relay]` with `serve = false`, the same secret and the
  edge's address, so the relay tokens they issue name the edge's TURN service.
- Front end metric `commscraft_edge_links_up`: tunnels to edges that are up.
- Firewall flows (deny everything else, in both directions):

  | From | To | Port | Why |
  |---|---|---|---|
  | Internet | edge (outside) | 443/tcp | SIP over WebSocket, `.well-known`, meeting links |
  | Internet | edge (outside) | 3478/udp, relay ports | TURN (with `relay`) |
  | front ends | edge (inside) | tunnel port (e.g. 5072/tcp) | tunnels, opened from inside only |
  | internal clients | edge | 3478/udp, relay ports | TURN for internal clients (`[relay] bind`) |
  | edge | inside | UDP to internal clients, DNS, NTP | relayed media and name/time only; no new TCP |

  Keep the log rule and the drop rule of a filter apart: a rate limit on a combined rule lets
  packets above the limit fall through to the chain's policy.
- Liveness: front ends ping every 15 s; a tunnel silent for 45 s is dropped and its clients
  reconnect through another one. Without any tunnel the edge refuses clients at once.

## Cluster (several front-end nodes, P3 in progress)

`[cluster]` (see `config.example.toml`) connects the nodes over mutual TLS with a CA of their
own: TLS 1.3, node certificates with the node id as DNS name, valid for server and client
authentication. A node dials every node with a greater id and accepts those with a smaller one;
the id a peer claims must be named in its certificate. Heartbeats every `heartbeat` seconds; a
node silent for `down_after` seconds, or whose connection ends, is down and its partitions move.
`/v1/status` and `/metrics` show `cluster_nodes_up`, `cluster_partitions` (of 4096) and
`cluster_epoch`. A user's new registration at a node other than the home node is answered with a signed
301 naming the home node's `sip` address (like a home pool); `commscraft_redirects_total` counts
them. Every node therefore needs its own SIP address, reachable by clients and named in its SIP
certificate. If the home node is down, the partitions have moved and the user is served where
they arrive. Requests between users at home on different nodes (IM, calls) cross the cluster link once:
the sender's node forwards them to the callee's home node, which forks to the callee's
endpoints; responses and in-dialog requests take the same way. Presence works across nodes
too: a user's home node sends that user's presence data to every node with watchers of the
user, whenever it changes. When a node comes back (or another drains), users registered on a
node that is no longer their home are handed over: their endpoints get a deregister NOTIFY
"deactivated" ([MS-SIPREGE] §2.2.1.13), sign in again and are redirected to the home node,
`hand_over_per_second` users per second per node. On SIGTERM or SIGINT a cluster node drains
first: it hands its partitions to the others, moves its users at that rate and stops once none
is left, no other node is up, or after `drain_seconds` (a second signal stops at once). For a
rolling update stop one node at a time and wait until it has exited; give the service manager
at least `drain_seconds` plus a few seconds before it kills the process (systemd
`TimeoutStopSec`, Kubernetes `terminationGracePeriodSeconds`). Open the cluster port only
between the nodes.

**Node certificates are renewed in place.** Every 30 s a node checks its certificate and key
files. A changed certificate is taken for new connections without a restart, as long as it:
- names the node id;
- chains to the cluster CA for server and client use;
- matches the key.

Otherwise the node refuses it with a warning and keeps the current certificate. Established
connections keep theirs. The CA itself is read once at start: to change the CA, first give
every node a CA file with the old and the new CA, then restart the nodes one by one. After
that, issue the new node certificates and finally drop the old CA (one more rolling restart).

## Containers (Docker, Podman, Kubernetes, OpenShift)

**Image.** `tools/image.sh [tag]` (as root, docker or podman) builds
`deploy/container/Containerfile` from the committed sources of the server and the client
(git archives, never working trees). Base: Red Hat UBI 10 micro, pinned by digest; the
runtime holds the two programs (SQLite built in), CA certificates and `krb5-libs` (Red Hat
packages with their RPM database, so scanners such as Trivy, Grype or Clair see them), no
shell and no package manager. The programs are built with `cargo auditable`: their Rust
dependencies are embedded and found by the same scanners. The image runs as any UID in group
0 (OpenShift `restricted-v2`) with a read-only root file system and no capabilities; the
only writable place is `/var/lib/commscraft-core` (audit chain, Kerberos replay cache,
SQLite). Ports inside are >= 1024: SIP 5061, cluster 5070, web services 8443, admin 9443,
health 8444. Logs and audit events are JSON lines on stdout (hash-chained), ready for the
platform's log collection. Every pod of the chart passes Pod Security "restricted" (SRV-SR-66).

**Scanning.** Save the image (`docker save commscraft-core:0.1.3 -o image.tar`) and scan
the archive, e.g. `grype docker-archive:image.tar` and `trivy image --input image.tar`; both
see the Red Hat packages and the Rust dependencies of the two programs. `syft
docker-archive:image.tar -o cyclonedx-json=sbom.cdx.json -o spdx-json=sbom.spdx.json` writes
the SBOM. Use scanners whose vulnerability database is current (grype needs database schema 6,
grype 0.87 or later).

**Health.** `[health] listen` serves `GET /livez` and `GET /readyz` over HTTPS with the SIP
certificate and without authentication; the answers say only live, ready or not ready (not
ready until the SIP listener is up, and while draining).

**Compose.** `deploy/container/compose.yaml` runs one node with PostgreSQL (Docker Compose or
Podman Compose). Put `config.toml`, the SIP certificate and key, `krb5.conf` and
`server.keytab` into `deploy/container/config/` (readable by group 0) and the database
password into `deploy/container/secrets/db-password`; in `config.toml` use
`[store] postgres = "host=/var/run/postgresql dbname=commscraft user=commscraft"`. The
database has no network listener: only the server container shares its socket volume.

**Helm.** `deploy/helm/commscraft-core` runs the front-end nodes as a StatefulSet: one pod
per entry of `nodes`, the pod name is the node id (`--node $(POD_NAME)` picks it from the one
configuration the chart generates). Each node gets its own SIP service (LoadBalancer or
NodePort) for the address in its redirects; Autodiscover and the web services sit behind one
service (OpenShift: passthrough route).

**Upgrading a release from before the rename to CommSCraft Core.** The pods' selector now
carries `app.kubernetes.io/name: commscraft-core`, and a StatefulSet's selector cannot be
changed: `helm upgrade` from the former chart fails. Uninstall the release and install it
again with the same name. The state volumes (`state-<release>-N`) stay and are taken again,
and the persistent data lives in the database anyway. Mount paths moved from
`/etc/commscraft-server` to `/etc/commscraft-core`: change them in `config`.

**Media nodes in Kubernetes** (`mediaNodes.enabled`, SRV-SR-56). The A/V MCU runs in a
StatefulSet of its own, `<release>-media-0 …` (release name cut to 22 characters), with the
roles `media` and `relay` only. The front ends place their conferences' legs there; a
conference stays on one media node, and its first leg goes to the least loaded one.
- Needs `relay.enabled` and `cluster.identity: csi`; `av.enabled` stays off. Front ends and
  media nodes together: at most 64.
- Each media node has a relay of its own for its legs. Media node j uses
  `mediaNodes.nodePortBase + j × (relay.portsPerNode + 1)` as its TURN port and the next
  `portsPerNode` ports as relay addresses. The range must fit the NodePort range and not
  overlap the front ends' (`relay.nodePortBase …`); it does not move when front ends are added.
  `maxLegs × 2` must fit the relay addresses of one pod.
- A media node's TURN port listens on loopback only (the server does so on every media node,
  not only in Kubernetes) and is not published: only its MCU allocates there. Clients' relay
  tokens are never taken on a media node, which gets no revocations.
- `[server]` (fqdn, domains; for the health probes, with the pod's node certificate) and
  `[media]` are taken from `config`; heartbeat and `downAfter` are the front ends'. No SIP key,
  database, keytab or admin CA reaches these pods.
- Each StatefulSet restarts only when its own configuration changes (`checksum/config`).
- Network policies of their own: in only the cluster port from the front ends, the relay
  ports and the health probes; out only DNS and media.
- When a media node is lost, the front ends end its legs with a BYE carrying
  `Reason: SIP;cause=503`, and the clients join again on another node. Draining a
  Kubernetes node therefore drops the media of its conferences for a moment; keep
  `mediaNodes.podDisruptionBudget.maxUnavailable` at 1.

**Node identities in Kubernetes** (`cluster.identity`):
- **`csi`** (default) gives every pod a private key of its own through the
  [cert-manager CSI driver](https://cert-manager.io/docs/usage/csi-driver/)
  (`csi.cert-manager.io`).
  - The key is made for the pod on its Kubernetes node and kept in memory. It is never stored
    in a Secret, and no other pod can read it.
  - The certificate (ECDSA P-384, valid for server and client use) names the pod, which is the
    node id. It is signed by the issuer in `cluster.csi.issuerName`: a CA issuer of its own for
    the cluster, not a SelfSigned one.
  - It is renewed `renewBefore` ahead of expiry and taken without a restart.
  - Needs cert-manager and its CSI driver in the cluster
    (`helm upgrade --install cert-manager-csi-driver oci://quay.io/jetstack/charts/cert-manager-csi-driver -n cert-manager`).
- **`sharedSecret`** is the former layout: one Secret with every pod's key, mounted in every
  pod. The chart refuses it unless `cluster.allowSharedKeys: true`, which is meant for a
  migration only.

**Migration from `sharedSecret` to `csi`:**
1. Create the issuer from the existing cluster CA (a `CA` issuer with the CA's key in its own
   Secret in the release namespace), so that old and new certificates share the CA.
2. Upgrade the release with `cluster.identity: csi`. The rolling update replaces one pod at a
   time; old and new pods trust each other through the common CA.
3. Delete the old Secret `secrets.clusterTls` and its copies.
4. Check the release with `tools/check-k8s-identity.sh NAMESPACE RELEASE`, a read-only test
   with kubectl and openssl. It fails if a pod mounts the shared Secret or has no key of its
   own.

A new CA instead needs the CA change described under "Cluster" first.

**Secrets created beforehand:**
- the SIP certificate (every node's SIP name in it);
- with `sharedSecret` only, the cluster CA with one certificate and key per pod
  (`<pod name>.pem`, `.key`, the pod name as DNS name);
- the keytab with `krb5.conf`;
- the
CA of the database, and for persistent chat the key (`secrets.chatKey`, file `chat.key`,
mounted at `/etc/commscraft-core/chat`), and for the admin API the CA of the administrators'
client certificates (`secrets.adminCa`, file `ca.pem`, mounted at
`/etc/commscraft-core/admin`; listen on `127.0.0.1` and reach it with `kubectl
port-forward`, no service exposes it). A stopping pod drains (SIGTERM) within
`terminationGracePeriodSeconds` = `drain_seconds` + 30; a rolling update replaces one pod
at a time. The cluster port is open only between the pods (NetworkPolicy); a
PodDisruptionBudget keeps all but one node running, and a topology spread keeps two front ends
off one Kubernetes node (`spread.whenUnsatisfiable`: `DoNotSchedule` needs as many nodes as
front ends). The SIP services use `externalTrafficPolicy: Local` so that the server sees the
client's address (lockout, audit): with NodePort, only the Kubernetes node that runs the pod
answers, so a load balancer in front is the normal case. The state volume keeps the audit
chain; on node-local storage (e.g. local-path) the pod cannot leave its node, so draining
that node leaves it pending: use storage that follows the pod. On Kubernetes set
`podSecurityContext.fsGroup` so that the state volume is writable; OpenShift assigns it.
PostgreSQL comes from outside or from an operator (e.g. CloudNativePG; its `-rw` service as
host).

Outgoing connections are limited too (`networkPolicy.egress`, SRV-SR-48). By default only DNS
and the cluster link to the other pods are open, plus UDP media to clients when the relay or
the A/V MCU runs. List every destination the configuration names under
`networkPolicy.egress.to`: the database, LDAP and the Kerberos KDC, the identity provider (its
key set) and the edge link. Otherwise the pods cannot reach them and the start or the import
fails. For example:

```yaml
networkPolicy:
  egress:
    to:
      - to: [{ipBlock: {cidr: 192.0.2.21/32}}, {ipBlock: {cidr: 192.0.2.22/32}}]
        ports: [{port: 5432, protocol: TCP}]
      - to: [{ipBlock: {cidr: 192.0.2.10/32}}]
        ports: [{port: 636, protocol: TCP}, {port: 88, protocol: TCP}, {port: 88, protocol: UDP}]
```

## Load generator (`commscraft-loadgen`, test labs only)

Runs many endpoints – each the CommSCraft Connect client's session engine on its own TLS connection –
against one server: sign-in wave, presence watching and one change per endpoint, one IM per
endpoint, sign-out; prints p50/p95/p99 latencies, lost notifications and error answers. Load
users `<prefix><00001…>` sign in with NTLM test mode and one shared password file (generate a
random one, mode 0600 on both sides, delete it with the test mode afterwards):

    commscraft-loadgen --server HOST:5061 --ca root.pem --domain SIPDOMAIN --ntlm-domain NETBIOS \
      --password-file load.pw --count 1000 --rate 100 --watch 50 --hold 30 --authorized

Raise the open-files limit (`ulimit -n`) above the endpoint count. Results so far:
`docs/capacity.md`.

- **Acceptance:** the run ends with exit code 1 if an IM was lost, a watcher missed a change
  or an endpoint failed (`lost IMs`, `result` at the end).
- **Debugging:** `LOADGEN_DEBUG=1` names the endpoints that got no IM, with the conversation
  requests and answers they saw.
- **One source:** all endpoints come from one address, so a sign-in wave faster than the
  per-source budget for connections that have not signed in yet
  (`limits.max_unauthenticated_per_source`, SRV-SR-41) is refused in part
  (`commscraft_unauthenticated_refused_total`). Lower `--rate` or raise the budget in the
  lab.

## Tool image: fuzzing and SBOM

`docker build -t commscraft-core-fuzz tools/fuzz-image` (nightly, cargo-fuzz, cargo-cyclonedx).
As root: `tools/fuzz.sh <developer account> [seconds] [targets]` runs every fuzz target
(SRV-SR-05); `tools/sbom.sh <developer account>` writes `dist/commscraft-core.cdx.json`
(SRV-SR-15).

## Admin API and `commscraft-core-admin`

The admin API listens on its own port (`[admin] listen`, management network only) and accepts only
client certificates from `client_ca`; each certificate's SHA-256 fingerprint is mapped to a name
and roles in the configuration. Example:

```
export COMMSCRAFT_ADMIN_URL=https://pool01.example.org:8443 COMMSCRAFT_ADMIN_CA=ca.pem \
       COMMSCRAFT_ADMIN_CERT=admin.pem COMMSCRAFT_ADMIN_KEY=admin.key
commscraft-core-admin status
commscraft-core-admin user-put sip:bob@example.org bob@EXAMPLE.ORG
commscraft-core-admin users
commscraft-core-admin user-delete sip:bob@example.org
commscraft-core-admin user-revoke-certificates sip:bob@example.org  # TLS-DSK certificates issued until now
commscraft-core-admin metrics        # OpenMetrics text
commscraft-core-admin oidc-refresh   # role system: fetch the provider's key set now
commscraft-core-admin oidc-invalidate k1  # role system: never use key k1 (none named: drop all)
# through an SSH tunnel: ssh -L 18443:127.0.0.1:8443 … and add --connect 127.0.0.1:18443
```

Four-eyes principle (SRV-SR-44): changes of users and rooms (`admin.dual_control`, default
`["users", "rooms"]`; `oidc` can be added) take effect only once a second administrator with
the same role approves them. The first administrator's request is answered with 202 and an
approval ID:

```
commscraft-core-admin user-put sip:bob@example.org bob@EXAMPLE.ORG   # 202 {"approval": "…"}
commscraft-core-admin approvals                    # what waits, with the request
commscraft-core-admin approve <id>                 # by another administrator: in effect
commscraft-core-admin reject <id>                  # by another one, or withdrawn by the first
```

Revoking an address's TLS-DSK certificates (SRV-SR-67) takes effect at once, without
approval: it only takes access away.

Approval by the requester and approval without the role are refused, and so is approval after
`approval_ttl_seconds` (default 1 h). Every request, approval, rejection and refusal is in the
audit log. A role named in `dual_control` needs at least two administrators, each with a
certificate of their own (the server does not start otherwise).

A change takes effect at the user's next authentication; existing security associations end
when they expire. Every change and every refused request is in the audit log.

The audit log is written as JSON lines to the journal (`journalctl -u commscraft-core -o cat`).
Its hash chain is anchored in the store every minute (SRV-SR-45). Check a log, also against
the anchors (this finds a removed end or a rewritten log):

```
journalctl -u commscraft-core -o cat | commscraft-core --verify-audit - \
    --anchors /etc/commscraft-core/config.toml
```

With SQLite the anchors are on the same host. Use PostgreSQL on other hosts, and forward the
log to the SIEM, for protection against an attacker on the node.

### SIEM: syslog over TLS (optional)

`[syslog]` sends every log line also to the SIEM's collector (SRV-SR-64): syslog messages
(RFC 5424) over TLS with mutual authentication (RFC 5425, port 6514; TLS 1.3 preferred, 1.2
with ECDHE and AES-GCM, the hybrid post-quantum group SecP384r1MLKEM1024 first, then secp384r1;
nothing under 384 bits). The message is the sealed JSON line itself, so `commscraft-core --verify-audit` checks
the SIEM's copy as it checks the journal (the run's `chain-start` record included; lines sent
again after a reconnect are recognised and counted as repeated, a changed repeat is a problem).

- PRI: the facility of `facility` (default `local0`); severity critical for `fatal`, warning
  for `warn`, notice for `audit`, informational for the rest. MSGID: the line's type
  (`audit`, `info`, …). HOSTNAME: `hostname` or `server.fqdn`; APP-NAME `commscraft-core`;
  PROCID the process ID.
- The collector must name the host of `server` in its certificate, issued by `ca`; it should
  require the node's client certificate (`certificate`, `private_key`) and, ideally, check its
  name. Every connection is a full handshake (no session resumption), so the collector checks
  the certificate each time. A DNS name with several addresses is tried address by address, each with its own 10 s
  (a collector pair). In a cluster from one file, `{node}` in `certificate`, `private_key` and
  `hostname` gives each node its own (e.g. `hostname = "{node}.pool.example.org"`). Under
  SELinux the module allows port 6514 (`syslog_tls_port_t`); another port needs that type
  (`semanage port -a -t syslog_tls_port_t -p tcp PORT`).
- The journal stays the complete copy. The server never waits for the collector: lines queue
  (`queue`, default 10 000, at most 64 MiB) while it is away; a full queue drops lines, counts
  them (`commscraft_syslog_dropped`) and says so once a minute. TLS and RFC 5425 have no
  acknowledgement: a batch counts as sent (`commscraft_syslog_sent`) once the connection held
  2 s after its write, else it goes again after the reconnect (1 s, doubling up to 60 s, plus
  up to 1 s of jitter), so the SIEM may see a line twice (the same `seq` and `chain`); a
  collector that crashes after that can lose lines (the chain shows the gap). At the end of a
  run the queue is sent within 5 s. `/metrics` also has `commscraft_syslog_connected`. The
  negotiated TLS version, cipher suite and group are logged at each connection.
- Example collector, rsyslog 8.2504 with OpenSSL 3.5 (tested). In our test it checked
  `PermittedPeer` on the first connection only and accepted the refused node on its next
  connection: give the collector a CA that issues only the nodes' client certificates, so
  that the certificate check alone admits nobody else.

```
module(load="imtcp" StreamDriver.Name="ossl" StreamDriver.Mode="1"
       StreamDriver.AuthMode="x509/name" PermittedPeer=["pool01.example.org"]
       StreamDriver.CAFile="/etc/rsyslog-tls/ca.pem" StreamDriver.CertFile="/etc/rsyslog-tls/siem.pem"
       StreamDriver.KeyFile="/etc/rsyslog-tls/siem.key"
       gnutlsPriorityString="MinProtocol=TLSv1.3\nGroups=SecP384r1MLKEM1024:secp384r1")
template(name="core" type="string" string="%msg%\n")
ruleset(name="core") { action(type="omfile" file="/var/log/commscraft-core.log" template="core") stop }
input(type="imtcp" port="6514" ruleset="core")
```

Kerberos realm on the client: since CommSCraft 1.7.7 the principal is the user name in UPN form,
else the user in the domain given as DNS name (domain field, `--domain`), else in the SIP domain.
When the SIP domain differs from the Active Directory domain, users enter the AD DNS domain.
