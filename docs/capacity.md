# Capacity targets (Mengengerüst)

Status: P0, fixed 2026-12-15 (owner); measurements added 2027-01-02. Targets for load tests; measured runs under "Measurements". Derived figures
are **inference** and are replaced by measured values per node from P2 on.

## Input

| Quantity | Target (100,000 users) |
|---|---|
| Registered endpoints | 130,000 (1.3 per user), as many TLS connections |
| Presence | ~100 contacts per user → ~10 million subscription relations, batched |
| Morning login wave | 50 % in 15 min → ~70 sign-ins/s including bootstrap |
| IM | peak 2,000 messages/s |
| Conferences | 5 % concurrently → ~5,000 participants, ~3,000 with audio, ~500 with video |
| Availability | 99.9 %/year; RTO per node < 1 min; RPO = 0 for persistent data |
| Sites | two |

## Derived sizing (inference)

- **Front-end nodes:** 8 (4 per site). After the loss of one site, 4 nodes carry everything →
  each node must hold 32,500 connections and their state. Design target per node: 40,000
  connections.
- **Re-registration after a site failure:** 65,000 endpoints; spread over 10 minutes by
  `Retry-After` with jitter → ~110 sign-ins/s across the remaining nodes (above the morning wave,
  so this is the sizing case for authentication).
- **Presence fan-out:** assume 10 state changes per user per hour → ~280 publications/s; with
  ~100 watchers each and 1.3 endpoints per watcher → up to ~36,000 notifications/s cluster-wide
  before coalescing. Notifications per subscriber dialog are coalesced in a short window
  (target ≤ 500 ms) – to be checked against [MS-PRES] notification rules (**open**).
- **Memory budget per endpoint** (registration, dialogs, subscriptions, own publications):
  ≤ 16 KiB → ~0.65 GiB for 40,000 endpoints per node; subscription index ≤ 1 GiB per node.
- **Database:** persistent writes are rare (contacts, containers, meetings, audit); the login
  wave reads user, policy, contacts and containers → ~110 × 4 reads/s. PostgreSQL 3 nodes,
  synchronous replica at the second site.
- **Media nodes:** sized per measured mixing cost in P5; first assumption 500 audio participants
  per node → 6 + 2 spare (3,000 audio).

## Measurements

Load tests run with `commscraft-loadgen` (every endpoint runs the CommSCraft Connect client's own session
engine on its own TLS connection). Measured values are kept with the test reports; extrapolations
beyond the simulated endpoints are marked as such.

### Soak, 2 hours (2026-12-28)

Kubernetes (k3s 1.37, three nodes with 2 vCPUs each), three front ends and two media nodes
built from the 0.1.3 sources and deployed with the Helm chart in a namespace enforcing Pod Security "restricted", as
UID 1000680000 in group 0 (SRV-SR-66); PostgreSQL 17 with Patroni on three members. 3,000
endpoints of `commscraft-loadgen`, signed in at 20/s, each watching 10 others' presence and
sending one IM, held for 7,200 s.

| Value | Measured |
|---|---|
| Sign-ins | 2,990 of 3,000; the 10 refused (403) are accounts not configured on the server, by intent of the test data |
| Sign-in latency | p50 21 ms, p95 42 ms, p99 464 ms, max 2,078 ms (during the wave of 20/s) |
| Presence notifications | 29,845 of 29,900 expected (inference: the rest were subscriptions to the unconfigured accounts), p50 6 ms, p99 15 ms, max 27 ms |
| IM | 2,989 of 2,990 sent delivered, p50 10 ms, p99 20 ms, max 33 ms; the one left was to an unconfigured account (INVITE 404); the 10 refused endpoints sent none |
| Registrations lost, sessions signed in again | 0, 0 |
| Pod restarts | 0 |
| Memory per front end | 72–76 MiB after the wave, flat over the 2 hours (sampled every 5 min) |
| CPU per front end, holding | 9–14 millicores |

Well below the targets above (about 1,000 endpoints per front end, 20 sign-ins/s); no
extrapolation. A run over 72 hours is still open.

### TLS-DSK handshake on the core task (2027-01-02)

The server's two legs of a TLS-DSK handshake ([MS-SIPAE] 20250520 §3.3.5.2 step 4: ECDHE,
the signature with the SIP certificate's key, the check of the user certificate and its
CertificateVerify) run on the core task. Measured with
`core-tlsdsk` `measure_the_server_side_of_a_handshake` (release build, `--ignored`, one x86-64
core, ECDSA P-384 server key): **0.45 ms per handshake** (mean of 200). An RSA-3072 server key
signs at about the same cost on the same core (`openssl speed`: 0.56 ms RSA-3072 against
0.70 ms P-384 per signature), and the client's RSA-3072 signature is only verified (0.03 ms).

Against the sizing case above (~110 sign-ins/s across the four nodes left after a site failure,
~28/s per node) that is about 1.3 % of the core task, and 5 % if one node took all of them
(inference). The handshake therefore stays on the core task; moving it to a worker becomes
worth its complexity only well beyond the targets (from about 1,000 TLS-DSK sign-ins/s per node,
a 45 % share; inference).
