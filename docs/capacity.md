# Capacity targets (Mengengerüst)

Status: P0, fixed 2026-12-15 (owner). Targets for load tests, not measurements. Derived figures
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
