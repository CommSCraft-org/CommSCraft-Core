# Data and partition model (draft)

Status: P0 draft, 2026-12-15 (**inference**: own design; no Microsoft schema used).

## Persistent data (PostgreSQL; SQLite for development)

| Table | Content | Notes |
|---|---|---|
| `users` | id, canonical SIP URI, AD object GUID, display name, enabled services, policy id, state | provisioned from AD (LDAP over TLS); no passwords stored |
| `ab_people`, `ab_groups`, `ab_members`, `ab_meta` | address book imported from the directory (objectGUID, DN, principal, SIP address, display and contact attributes, enabled; groups with member DNs) | schema 2 (P2); replaced as a whole per import, read by DLX/ABS (SRV-SR-19) |
| `policies` | allowed services, presence visibility, meeting defaults, limits | APP.5.4.A4/A9 switches |
| `contact_groups`, `contacts` | roaming contact list per user | [MS-PRES]/roaming-contacts |
| `containers`, `container_members` | presence access control per user | [MS-PRES] §3.5 |
| `persistent_categories` | categories published with persistent expiry (e.g. notes) | encrypted where content (SRV-SR-16) |
| `delegates` | delegate relations | [MS-PRES] §3.9 |
| `meetings`, `meeting_users`, `meeting_views` | scheduled and static meetings per organizer: Conference-Id (key, case-insensitive), server-chosen 128-bit URI id, static flag, version, created/updated/activated, expiry, subject, admission, autopromote, locked; invitees with presenter flag; conference views with server-written settings; server-written roaming and notification data | schema 3 (P4); own design over the [MS-CONFPRO] §2.2.1 fields; version-guarded writes |
| `chat_rooms`, `chat_room_users`, `chat_messages` | persistent chat rooms (GUID key, domain, name unique per domain case-insensitively, description, behavior, open, disabled, created/updated); their users by role (member, manager, presenter); chats as (room, chat ID, time, nonce, sealed) with author, name, text and alert inside the AES-256-GCM ciphertext | schema 4 (P4); own design; rooms by the administrator only; retention by time (SRV-SR-16, SRV-SR-22) |
| `sip_users`, `directory_revision` | which principal may use which SIP address, enabled; one revision counter raised in the transaction of every change | schema 1 and 5; every node polls the revision (SRV-SR-34) |
| `audit_log` | append-only, hash chain | SRV-SR-14 |
| `nodes`, `partition_map` | cluster members, assignment with epoch | see cluster protocol |
| `keys` | wrapped data keys (key-encryption key outside the database) | SRV-SR-16 |

Not stored: message bodies of IM (unless persistent chat is enabled later), SDP, media,
call detail records beyond the minimal audit (APP.5.4.A4, GS++ KONF.12.12).

## Ephemeral data (memory of the owning node)

Registrations (bindings, EPID, GRUU), dialogs, subscriptions, aggregated presence, active
conferences (focus state, roster), pending transactions.

## Partitions

- 4,096 virtual partitions. `partition(user) = SHA-256(lowercase canonical SIP URI)[0..2] mod 4096`.
  Conferences: same function over the conference URI.
- Partition → node assignment by rendezvous hashing over the healthy nodes, written to
  `partition_map` with a monotonically increasing **epoch**.
- One node is coordinator, chosen by a PostgreSQL advisory lock; it alone writes new epochs.
  Every cluster message carries the epoch; a node rejects work for partitions it does not own
  in the current epoch (fencing).
- Site preference: users carry a home site; rendezvous weights prefer nodes of that site.

## Entry node and owner node

A client's TLS connection ends on an **entry node** (any node, chosen by DNS SRV). The user's
partition lives on the **owner node**. The entry node keeps a compact copy of everything that is
bound to its connections: bindings, subscription dialogs and the endpoint's own publications.
If the owner node fails, the entry nodes replay these copies to the new owner of the partition –
clients do not have to sign in again. If an entry node fails, its connections are gone anyway and
those clients reconnect (normal SfB behaviour). This gives replication factor 2 for ephemeral
state without a consensus protocol (stage 1); Raft (stage 2) only if measurements require it.
