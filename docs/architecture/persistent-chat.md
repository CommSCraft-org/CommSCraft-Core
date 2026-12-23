# Persistent chat (P4)

Chat rooms that keep their messages, for the CommSCraft Connect client's function 20 and every client
that speaks [MS-XCCOSIP]. Code: `crates/core-conf/src/pchat.rs` (sans-I/O),
`crates/core-store/src/chat.rs` (rooms, sealed chats), `apps/commscraft-core/src/meetings.rs`
(writer, loader, retention), admin API `crates/core-web/src/admin.rs`.

## Sources

| Statement | Source | Label |
|---|---|---|
| The pool URI, `EnablePersistentChat`, `DefaultPersistentChatPoolUri`, `PersistentChatPoolUris` | [MS-SIPREGE] 20250819 §2.2.2.5.11, p. 71; example §4.2.2 | documented |
| XCCOS travels in SIP INFO inside an INVITE dialog; the 200 to an INFO is only the delivery status, replies come in INFOs of the server | [MS-XCCOSIP] 20240820 §1.4, pp. 12–13 | documented |
| No room management over the protocol | [MS-XCCOSIP] §1.3, p. 12 | documented |
| Pool → cmd:requri → channel server dialog | [MS-XCCOSIP] §3.1.3.5, p. 46 | documented |
| Namespace, envelope, primitives (cmd, rpl, ntc, err, grpchat) | [MS-XCCOSIP] §2.2.1, p. 14; §2.2.2.2.1–2.2.2.2.9, pp. 35–42 | documented |
| `chperms` bits (manage 2, join 7, chat 8, history 10, view 11, auditorium chat 12) | [MS-XCCOSIP] §2.2.2.1.4, pp. 15–16 | documented |
| Room attributes (behavior NORMAL/AUDITORIUM, visibility, properties), name unique per domain | [MS-XCCOSIP] §2.2.2.1.7, pp. 18–20 | documented |
| Room URI `ma-chan://<domain>/<guid>` | [MS-XCCOSIP] §2.2.2.1.9, p. 23; §4.2, p. 74 | documented |
| Server processing: unknown command or schema failure → err; getserverinfo; bjoin (key = number of history chats); join; bccontext; grpchat (new chatId, server time, sent to every joined endpoint); getroomperms | [MS-XCCOSIP] §3.2.1.5–§3.2.7.5, pp. 64–71 | documented |
| Every chat the server sends carries `originatingMessageId` (envid and seqid of the client's grpchat), to the sender and to everybody else; a client tells its own chats by matching it against the chats it has pending, not by its presence | [MS-XCCOSIP] §3.2.6.5 step 6, pp. 69–70; §4.6, p. 77; §3.1.14.5, p. 56 | documented |
| messageSizeLimit 8000 | [MS-XCCOSIP] §4.1, p. 73 (example value) | documented (example) |
| aib key = permission bitmap of the role (3456 = join + chat + history + view) | [MS-XCCOSIP] §4.2, p. 74 | recomputed |
| SDP of the INVITE (IM, `text/plain`) and Content-Type of the INFO (`text/plain`) | not defined; the CommSCraft Connect client's choice | inference |

## Design decisions (inference / own)

- **Addresses.** Pool `<aor>;gruu;opaque=app:pchat:pool`, channel server
  `<aor>;gruu;opaque=app:pchat:server`. Both are routed like conference URIs, to the user's
  home node. Only the user reaches its own (403 otherwise, audited).
- **Rooms** are created by the administrator (`PUT /v1/rooms/<guid>`, role `chat`) and kept
  in the store. A room has members, managers and presenters, can be open to everyone of its
  domain, and can be disabled. The program loads the rooms into the core at start and after
  every change.
- **Permissions.** Disabled: nothing. Member (listed, manager, presenter, or same domain of an
  open room): join, history, view. NORMAL adds chat. AUDITORIUM adds chat and auditorium chat
  for managers and presenters only. Managers also get manage.
- **Chats** get the next chat ID of the room and the server time. The core keeps a bounded
  tail for the history (200 per room) and hands each chat to the store. The store seals it
  with AES-256-GCM. The key comes from `persistent_chat.key_file` (0600, or 0440 as a Kubernetes secret; outside the database
  and its backups). Each chat gets a random 96-bit nonce. The associated data binds the chat
  to its room, chat ID and time. Author, author name, text and alert are inside the
  ciphertext. Readable stay only room, chat ID and time, for order and retention.
- **Retention.** `retention_days` deletes older chats from the store once an hour and from the
  history in memory every tick.
- **Rooms across nodes.** The channel server dialog of a user lives on the user's home node;
  the room itself is owned by one node: the home of its URI `ma-chan://<domain>/<guid>` in the
  partition map (placed like a SIP address). Only the owner gives chat IDs and times and
  writes chats to the store, so a room has one chat ID sequence. A node with a user's chat for
  a room owned elsewhere checks it (joined, permission, author, size) and sends it to the owner
  (`ChatPost`, cluster protocol version 2). The owner checks the room's rules again, accepts it,
  sends it to its own joined endpoints and to every other node (`Chat`); each node keeps it in
  its history and sends it to the endpoints joined there, the author's endpoint included (with
  its originatingMessageId). Every node knows every room (permissions and listing are local);
  joins, history and parts are answered by the user's home node from its copy.
- **Changes and moves.** A node whose administrator changed the rooms reads them from the store
  and tells the other nodes (`RoomsChanged`); they read them too. After the partition map moved,
  every node reads rooms and recent chats from the store again: a new owner continues the chat
  IDs of the store, a node that missed chats while a link was down has them again. A chat sent
  while its owner is not reachable is lost like an unanswered INFO (the client shows it as not
  delivered). Two owners at once (a split partition map) would give a chat ID twice; the store
  refuses the second (primary key), counts it as a store error and the nodes read the rooms
  again.
- **Participants.** A room's participants are the users joined to it on any node: each node
  tells the others who is joined there (`RoomUsers`, cluster protocol version 3, the whole list
  on every change and when a link opens); a node whose link closes takes its users along.
  bjoin and join list all participants (aib, uib, `ucnt`). The endpoints joined to a room learn
  who comes (`ntc:join`, the user block with an aib naming the room, as in the example of
  [MS-XCCOSIP] 20240820 §2.2.2.2.5, pp. 40–41) and who leaves (`ntc:part`, a chanib with the
  room's URI holding the user block, as the client reads it in §3.1.15.5, pp. 57–58;
  inference: the specification gives no server rule for notices). At most 50 notices per
  endpoint and change.
- **Room changes by managers.** cmd:updatenode (§3.2.8.5, pp. 71–72; the client's side
  §3.1.17, pp. 60–61) takes name, description, behavior, disabled, the visibility info (OPEN:
  every user of the domain may join; SCOPED or PRIVATE: only the role lists) and the role lists
  (`prins` with verb A, R or X, §2.2.2.1.12–14, p. 25; user principals of our domains only,
  groups answered with 501). Ours (inference): the name stays unique per domain (409), a room
  keeps at least one manager (409), and a disabled room grants nothing, so only an
  administrator enables it again. The change is in force on the node at once (joined users
  who lost the room leave), then stored; every node reads the rooms again (`RoomsChanged`).
- **Search.** cmd:chansrch (`qtype` BYNAME; §3.1.9, pp. 51–52; example §4.4, p. 76) finds the
  rooms the user may join whose name, with `extended` also description, contains the criteria
  (case ignored). cmd:bcbydate (§3.1.8, pp. 50–51; example §4.5, pp. 76–77) searches one room's
  history as the node keeps it in memory (200 chats per room; older chats are not searched),
  needs the history right, matches words (case ignored unless `matchcase`) and authors, OR'd
  or AND'd by `cmp`, within the date range, newest first, at most `limit` (100) hits. The
  specification gives client rules and examples only; the matching rules are ours
  (inference).
- **Not implemented (answered with err 501):** room creation over XCCOS, file posting (the
  file store web service, `filestoreuri`, has no public specification), invitations, group
  principals in role lists, search by message ID (bcbymsg).

## Bounds (defaults)

| What | Bound |
|---|---|
| XCCOS document | 64 KiB, 16 primitives |
| Chat text | 8000 bytes |
| History per request | 100 chats; kept in memory: 200 per room |
| Rooms per bjoin / association reply | 100 / 100 |
| Chat dialogs per node | 20 000 |
| Rooms | 10 000 |
| Endpoints per room / rooms per endpoint | 5 000 / 500 |
| Our INFOs unanswered | forgotten after 64 s; a 404/408/410/480/481 ends the dialog |
| Room name / description / users per role | 256 / 1024 / 1000 |
| Search hits / words and authors | 100 / 16 each |

## Next steps

1. Search over the whole stored history (needs a search over encrypted chats; open).
2. File posting, once a specification of the file store is public (open).
