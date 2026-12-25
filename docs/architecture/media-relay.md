# Media relay

Clients that cannot reach each other directly send their media through a relay. They learn
where it is and get credentials for it from the **Media Relay Authentication Service** (MRAS,
[MS-AVEDGEA] 20250520) and then talk to the relay itself (TURN, [MS-TURN] 20250520). This
page describes both as this server implements them. Security rules: SRV-SR-24.

## Media Relay Authentication Service

- **Announced** by in-band provisioning as `mrasUri` in `ServerConfiguration`
  ([MS-SIPREGE] 20250819 §2.2.2.5.1, p. 27) when `[relay]` is configured. The URI is the
  user's address with `;gruu;opaque=srvr:MRAS`, the form of the examples ([MS-AVEDGEA]
  §4.2.2, p. 27) – no extra user exists for it. Any request URI of our domains with that
  `opaque` value (also `srvr:MRAS:<id>`) reaches the service.
- **Where it runs:** on the node the user is signed in to (documented: the service and the
  relay share keys, §1.3, p. 8; inference: no state, so every node can answer).
- **Requests** (§2.2.2, pp. 11–13; §3.1.5, pp. 21–24): SIP SERVICE only (else 501), content
  type `application/msrtc-media-relay-auth+xml` (else 415 with `Accept`), the XML checked
  against the schema – attribute and element lengths, the order identity, location, duration,
  `route` `loadbalanced`/`directip`, versions `1.0`, `2.0`, `3.0` (else 501 `Version
  Mismatch` with the next lower version, §3.1.5.2.2, p. 22). Up to 100 credentials requests
  are schema-valid (more: 413 `Request Too Large`); server policy (§3.1.5.1.2, p. 22) allows
  8.
- **Policy** (§5.1.3, p. 29: the service authenticates the client and checks the request):
  `from` and every `identity` must be the signed-in user (403 `Forbidden`, audited).
- **Answer:** per credentials request a token (`username`, `password` Base64-encoded,
  §3.1.5.4, p. 22; `duration` in minutes = the smaller of the client's wish and the
  configured lifetime) and the relay: `hostName` (configured name or address) for
  load-balanced requests, `directIPAddress` for `directip` (§3.1.5.4, p. 23), the UDP port and
  – only when configured for a relay that serves TCP – the TCP port (`tcpPort` is optional,
  §2.2.4.4, p. 17). `serverVersion="3.0"` except for version 1.0 requests (§3.1.5.3, p. 22).
- **Two interfaces** (§1.5, p. 9): the front end's own relay is the `intranet` interface,
  the relay on the edge (`[relay.internet]`) the `internet` one. Without `location` the answer
  names both, with it only the one asked for (§3.1.5.1, p. 23); one token serves both (the
  same `secret_file`). Without an edge relay only `intranet` is named and a request for
  `internet` is refused (`Forbidden`) instead of naming an address that is not there.
- **TURN over TLS on the edge's port 443** (RFC 8656 §3.1, SRV-SR-59): on an edge node with
  `[relay] tcp_port` equal to the edge's port the edge completes TLS, tells a STUN start (two
  zero bits, RFC 8489 §5) from an HTTP request and hands TURN connections to the relay with
  the bytes already read. Clients behind firewalls that pass only TCP 443 get media this way;
  the edge's `/.well-known/commscraft` tells CommSCraft Connect clients (`sip.access:
  "external"`) to take the internet relay first.

## Tokens

The token format is the server's own (documented: it contains the lifetime and a hash of the
identity and is made with keys the service shares with the relay, §1.3, p. 8; §3.1.5.7,
p. 24; a keyed hash such as HMAC-SHA-256, §5.1.1, p. 29):

| Part | Content |
|---|---|
| user name (40 ASCII characters) | `c1`, key id (2 hex), expiry in Unix seconds (12 hex), first 96 bits of HMAC-SHA-256(identity key, user address) (24 hex) |
| password (64 ASCII characters) | HMAC-SHA-256(password key, user name) in hex |

Both keys are derived from the configured 256-bit secret with distinct labels; the key id is
the first byte of SHA-256 of the secret, so a `previous_secret_file` still verifies the tokens
it issued while the new secret issues. The relay needs no state: it recomputes the password
from the user name, so any relay with the secret serves any user, and the expiry cannot be
changed without changing the password. The identity hash lets the relay limit allocations
per user without knowing the address. The client decodes both Base64 values and uses the
bytes as TURN user name and long-term password (the CommSCraft Connect client's evidence AV-10,
inference from the documented encoding).

## TURN relay

`[relay]` with `serve = true` (the default) runs the relay on the node at `address:udp_port`
(UDP). TCP comes with the edge role (plan P8): a request over TCP gets a TCP allocated
address (glossary, p. 9), so the relay must accept and open TCP connections of peers – needed
for clients outside whose UDP is blocked; inside, UDP is the path. Relay addresses are
ports of `address`, chosen at random from `ports` (default 49152–65535).

- **Messages** (§2.2.1, pp. 20–21; §3.1.8–3.1.10, pp. 38–39): the MS form only – 128-bit
  transaction ID, no padding, the MS magic cookie as first attribute; anything else is
  dropped. A UDP datagram is a TURN message when bytes 21–28 are that attribute (turn-08
  §7.2.3), else data for the active destination.
- **Allocate** (§3.3.5.1, pp. 45–47; turn-08 §7.2): without MESSAGE-INTEGRITY a 401 with
  Realm (the relay's name, quoted), Nonce and MS-Version 3; then Username (the token's user
  name), Realm, Nonce and integrity are checked in that order (432, 434, 435, 436, 438, 431).
  HMAC-SHA-256 when the client announces version ≥ 3 (§2.2.2.3, pp. 23–24); the key takes the
  realm without its quotes (inference, as observed by the CommSCraft Connect client on the wire).
  The answer: MS-Version, Mapped Address (the relay address), XOR Mapped Address (0x8020, the
  client's source), Lifetime, Bandwidth, MS-Sequence Number (20 random bytes, 0) and the
  integrity. Lifetime: the client's wish, at most 3600 s, default 600 s; 0 tears down.
  Unknown comprehension-required attributes get 420. Address families (§3.3.5.1, pp. 45–46;
  §2.2.2.15, p. 31): up to MS-Version 3 IPv4 whatever is asked; from 4 the Requested Address
  Family picks one, without it the relay allocates both families it has and names the IPv6
  relay in MS-Alternate Mapped Address (§2.2.2.23, p. 37). The IPv6 address is
  `[relay].address6` (announced MS-Version 4); a family the relay does not have gets 500, a
  request for both without a free IPv6 port gets IPv4 alone.
  Data to a peer leaves from the relay of the peer's family; no free port or a limit reached gets 500 (no alternate
  server is known, §3.3.5.1, p. 47). No Alternate Server in the 401 (SHOULD, §2.2.2.7,
  p. 26): the client stays at the address it reached.
- **Send** (§3.3.5.2, p. 47; turn-08 §7.3): authenticated with the allocation's key (the
  current or previous nonce: a refresh brings a new nonce, Sends in flight still carry the
  old one), Destination Address and Data; the data leaves from the relay address and the
  peer's IP becomes a permission. Never answered; failures are dropped.
- **Set Active Destination** (§3.3.5.3, pp. 47–48; turn-08 §7.5): the destination must be a
  peer the client sent to (else 440), set before the answer; no transition state machine
  (the SHOULD NOT of §3.3.5.3). Then raw data flows both ways without encapsulation.
- **Two clients on one relay:** data to another allocation of the same relay is handed over
  inside the relay, with the sending relay address as source (as if it had crossed the
  network). Through the network it would return from the host's own address; in Kubernetes
  hairpin NAT turns that into the pod network's gateway, which the permission check and
  `deny` refuse (observed in the lab).
- **Peers** (turn-08 §7.4): only from IPs with a permission (address-restricted); from the
  active destination raw, else as Data Indication (Remote Address, Data).
- **Lifetime** (turn-08 §7.7): an allocation with traffic since the last timer gets another
  lifetime, an idle one ends; every allocation ends when its token expires.
- **Behind NAT and in Kubernetes:** `bind` is the local address of the sockets, `address`
  the one announced (relay addresses keep their port: the NAT must map ports 1:1).
  `address_env` takes the address from the environment at start, `[[relay.nodes]]` gives a
  node its own `udp_port`/`ports` (chosen with `--node`). The Helm chart (`relay.enabled`)
  uses this without extra rights (Pod Security `restricted`, OpenShift `restricted-v2`): one
  NodePort service per pod with `externalTrafficPolicy: Local` and node port = container
  port, the Kubernetes node's IP from `status.hostIP`. The node's source NAT for the pod's
  packets to peers keeps the port where it is free – the same mapping the NodePort uses, so
  peers see one relay address. `deny` must hold the cluster's pod and service networks: the
  relay must not become a way into the cluster. NodePorts are few (30000–32767 for the whole
  cluster), so relays in the cluster serve a limited number of relayed calls; large numbers
  run on own hosts. A LoadBalancer IP is not supported: packets the relay sends first leave
  with the node's address, not the balancer's.
- **Self-check** (IEC 62443-3-3 SR 3.3, verification of security functions):
  `commscraft-core --check-relay <config>` on the relay node (as the service user, it needs
  the secret) makes two allocations with tokens of the configured secret, sends data both
  ways as Send/Data Indication and, after Set Active Destination, 50 raw packets there and
  back, tears down and prints the round trip; exit code 1 on any failure. It uses the
  CommSCraft Connect client's own TURN state machine; the allocations appear in the audit log like
  any other.
- **RFC 8656 over TLS** (§3.1) on `tcp_port` for CommSCraft Connect clients without UDP (SRV-SR-33):
  one task per connection cuts the stream into STUN and ChannelData messages for the same state
  machine; the allocation ends with the connection.
- **Not implemented:** MS-TURN over TCP and pseudo-TLS (§2.1.1, §2.1.4; edge role), multiplexed TURN (5/6, not used by SfB clients), bandwidth management ([MS-TURNBWM]: its
  Allocate is answered as a refresh).
