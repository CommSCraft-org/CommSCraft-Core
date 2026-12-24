# Cluster protocol (draft)

Status: P0 draft, 2026-12-15 (**inference**: own protocol, not in any public specification).
The sections after "As built" are the original draft; the code (`crates/core-cluster/src/proto.rs`)
is the reference.

## As built (version 6, 2026-12-24)

Own binary encoding (no Protocol Buffers): `u32` length, one type byte, fields; strings `u16`
length (at most 4096, no control characters), texts `u32` length. An unknown type, a bad
field or trailing bytes close the link.

| Type | Message | Since | Direction | Purpose |
|---|---|---|---|---|
| 1 | `Hello { node, min, max }` | 1 | both | versions; highest common one is used |
| 2 | `Heartbeat { seq, draining, endpoints }` | 1 | both | liveness, drain state, load |
| 3 | `Bye` | 1 | both | closed on purpose |
| 4 | `Sip(bytes)` | 1 | both | a proxied SIP message |
| 5–8 | `Watch`, `Unwatch`, `AddSubscriber`, `State` | 1 | both | presence replicas |
| 9 | `ChatPost(RoomChat)` | 2 | node → room owner | a user's chat for a room owned by the receiver |
| 10 | `Chat(RoomChat)` | 2 | room owner → every node | a chat the owner accepted (ID, time, originatingMessageId) |
| 11 | `RoomsChanged` | 2 | node → every node | an administrator changed the rooms; read them again |
| 12 | `RoomUsers { room, users }` | 3 | node → every node | all users joined to a room on the sender (on every change and when a link opens) |
| 13 | `UsersChanged { revision }` | 4 | node → every node | an administrator changed the users; the store's directory is at `revision`: load it and revoke what it no longer allows (SRV-SR-34; a version 3 node learns it by its poll) |
| 14 | `AvJoin { leg, conference, offer }` | 5 | front end → media node | a new A/V leg with the client's SDP offer (SRV-SR-56) |
| 15 | `AvReoffer { leg, offer }` | 5 | front end → media node | a new offer in the leg's dialog |
| 16 | `AvAnswer { leg, status, sdp }` | 5 | media node → front end | 200 with the SDP answer, or the status to refuse with |
| 17 | `AvLeave { leg }` | 5 | front end → media node | the leg ended |
| 18 | `AvHeard { leg, heard }` | 5 | front end → media node | whether the leg's audio is mixed (mute) |
| 19 | `AvFailed { leg }` | 5 | media node → front end | the leg's media failed |
| 20 | `AvSource { leg, ssrc }` | 5 | media node → front end | the SSRC of the leg's audio (roster `src-id`) |
| 21 | `AsJoin { leg, conference, offer }` | 6 | front end → media node | a new leg of the application sharing MCU (video-based screen sharing, SRV-SR-57); answered, re-offered and ended with the A/V messages |

The A/V messages run only on the link between a front end and a media node, which needs version 5 at least. Front ends do not exchange them: one there closes the link. Legs are numbered by the front end and belong to the link. An SDP is at most 64 KiB of UTF-8 and never logged. A front end sends `AsJoin` only over a link of version 6; a media node of version 5 gets no sharing legs (503 to the client).

Rolling update: a node never sends a frame above the version agreed on the link (a node of
version 1 would close the link on it) and closes a link on which it receives one. Until every
node speaks version 2, chats for a room owned by a version 1 node and the chats of such a node
do not cross; the store keeps every chat of the owner, so the history is complete again after
the update.

## Transport and security
- TCP with TLS 1.3, mutual authentication with node certificates from the own cluster CA
  (TR-02102-2 profile, krypto-abgleich K12). Node id = certificate subject; checked against
  `nodes` (SRV-SR-13).
- Frames: 4-byte length + payload; maximum 1 MiB; one long-lived connection per node pair,
  multiplexed by stream id.
- Encoding: Protocol Buffers (`prost`), schema in the repository; unknown fields ignored,
  unknown message types answered with `Unsupported`.

### Object authorization (SRV-SR-39)

The node certificate says which node sent a message. It does not say what that node may speak
for. The receiving core also checks responsibility for every message about a user or a room:

| Message | The sender must be |
|---|---|
| proxied SIP request (`P-Asserted-Identity`) | the home node of the asserted user; otherwise `403` back over the link |
| answer to a request of the conferencing or a chat room | the home node of the user the request went to |
| conference request (focus, roster, factory) | the asserted user's home node (SRV-SR-36) |
| `State` (presence) | the home node of the user whose presence it carries |
| `AddSubscriber` | the home node of the watcher |
| `RoomUsers` | the home node of each user it lists (other users are left out) |
| `ChatPost` / `Chat` | the author's home node / the room owner's node (SRV-SR-36) |
| `Watch`, `Unwatch` | any node (only the sender's own watch changes; the user must be at home here) |
| `RoomsChanged`, `UsersChanged` | any node (only a hint: the receiver reads the store) |
| `AvJoin`, `AsJoin`, `AvReoffer`, `AvLeave`, `AvHeard` | a front end of the media node's `[cluster].nodes`, by its certificate; only its own legs |
| `AvAnswer`, `AvFailed`, `AvSource` | the media node the front end placed the leg on |

- Responsibility comes from the receiver's own partition map at the time the message arrives.
- After a partition moves, the new home speaks for its users. Messages still in flight from
  the old home are dropped. Fail closed: the next state from the new home replaces them.
- Every refusal is audited (`peer-refused`, with the kind of message and the user) and counted
  (`commscraft_peer_refusals`).
- A node that is not responsible cannot do the following, even with a valid node certificate:
  - change a local user's presence;
  - speak for a user of a third node;
  - make a conference drop a participant.

## Versioning
- `Hello { node_id, min_version, max_version, epoch }`; both sides use the highest common
  version. A rolling update runs nodes with version n and n+1 side by side; a release may drop
  version n−1 only.

## Messages
| Message | Direction | Purpose |
|---|---|---|
| `Hello` / `HelloAck` | both | version, epoch |
| `Heartbeat` | both | liveness (1 s), load figures for placement |
| `AssignmentChanged { epoch }` | coordinator → all | reload `partition_map` |
| `Forward { epoch, partition, conn_ref, sip }` | entry → owner | request from a client |
| `Deliver { conn_ref, sip }` | owner → entry | response or server-initiated request to a client |
| `ConnClosed { conn_ref }` | entry → owner | client connection gone |
| `Replay { epoch, partition, bindings, dialogs, publications }` | entry → new owner | restore after owner failure |
| `PresenceFanout { epoch, publisher, categories, watchers }` | owner → owner | cross-partition notifications |
| `Drain { deadline }` | admin → node | stop accepting, deregister clients, hand over |
| `MediaAlloc` / `MediaRelease` | focus → media node | MCU selection (P5) |
| `Unsupported` | both | unknown message type |

## Failure handling
- A node missing 3 heartbeats is suspect; the coordinator confirms with a direct probe and the
  database view, then writes a new epoch. Messages with an old epoch are rejected (fencing).
- After `AssignmentChanged`, entry nodes send `Replay` for their connections of the moved
  partitions. Target: owner failure handled without client sign-in in < 10 s (**to be measured**).
- Coordinator failure: the advisory lock is released with its database session; another node
  takes it.

## Tests (P3)
Node kill during sign-in, call, conference; database primary switch; mixed versions; fuzzing of
every message type; wrong certificate rejected.
