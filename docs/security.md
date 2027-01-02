# Security model – CommSCraft Core

Status: P0 draft, 2026-12-15; last updated 2027-01-02 (SRV-SR-01 key exchange only on P-384 – SecP384r1MLKEM1024, then secp384r1 – and SRV-SR-31 tokens and DPoP proofs without ES256, after the NIST transition timelines; SRV-SR-37 a node certificate from an issuer whose clock is a little ahead is taken at the start and at the next check, not refused; SRV-SR-14 every audit line names its node; SRV-SR-02 failed sign-ins at the web services counted per source and blocked with 429; SRV-SR-67 user certificates of TLS-DSK revoked per address by their issue time; image findings without a fix listed in every scan; review dates for ignored advisories; SRV-SR-66 every pod under Pod Security restricted and OpenShift restricted-v2, checked through admission in CI and run with an OpenShift UID in the lab; SRV-SR-65 backup and restore practised and measured, the keys apart, a restore visible in the audit chain; SRV-SR-64 every log line also to the SIEM, syslog over mutually authenticated TLS; SRV-SR-63 the packages confine the server with SELinux or AppArmor, enforcing; SRV-SR-62 delivery-service messages in parts, groups of up to 100; SRV-SR-55 the client pads frames and content since 2.1.0, mixed versions; SRV-SR-61 burst for padded snapshots; SRV-SR-07 send queue 4 MiB; SRV-SR-61 the content of end-to-end meetings through the delivery service, unread, with an allowance per member; SRV-SR-60 the address book services from outside through the edge, with credit-based flow control; SRV-SR-59 the edge's media relay for clients outside: both relay interfaces in the media relay service, TURN over TLS on the edge's port 443; SRV-SR-58 quality reports and ratings, counted figures only; SRV-SR-57 the application sharing MCU for video-based screen sharing, SFrame screens in end-to-end meetings; SRV-SR-56 media nodes of their own, gathering off the core task, one roster per conference for a lost node, in the Helm chart with policies of their own; focus answers later; SRV-SR-55 end-to-end video with Video Frame Marking; SRV-SR-53 … SRV-SR-55 end-to-end meetings: member credentials, delivery at the focus, SFrame forwarding; SRV-SR-52 simulcast streams per receiver on the forwarding unit; SRV-SR-51 DTLS-SRTP with a hybrid post-quantum key exchange on the MCU legs; SRV-SR-50 AES-256-GCM over post-quantum TLS, post-quantum table, media rules against the frameworks; SRV-SR-49, src-id, video slots). Target: BSI IT-Grundschutz high protection needs
([bsi/README.md](bsi/README.md)), 10,000–100,000 users, high availability.
Every rule has an ID `SRV-SR-nn` and regression tests in [security-tests.md](security-tests.md).

## Assets
1. Credentials and keys: TLS private keys, CA key, Kerberos service keytab, TLS-DSK and SRTP
   session keys, data-at-rest keys.
2. Content: instant messages, conference content, persistent chat history (if enabled).
3. Metadata: presence, contact lists, who talks to whom and when.
4. Availability of sign-in, presence, IM and conferences.
5. Integrity of configuration, software and audit log.

## Trust boundaries
- B1 client ↔ front end (SIP/TLS, HTTPS web services) – untrusted network.
- B2 front end ↔ front end (cluster mTLS) – internal, still authenticated per node.
- B3 front end ↔ PostgreSQL (TLS with the configured CA only; the server signs in with its
  client certificate, pg_hba `cert`, or on a Unix socket as its system user – a password in the
  connection string is refused, so none sits in the configuration).
- B4 front end ↔ AD/KDC and DNS.
- B5 client ↔ media/MCU (SRTP, ICE/TURN).
- B6 administrator ↔ admin API (mTLS, separate port and role).
- B7 later: edge (P8) towards the internet.
- B8 file scanner via ICAP (optional, off by default).

## Attackers
- A1 external without account (scanning, DoS, protocol fuzzing).
- A2 authenticated user exceeding their rights (impersonation, reading others' data, conference
  takeover, resource exhaustion).
- A3 compromised client device.
- A4 network attacker on B1/B5 (downgrade, replay, injection).
- A5 malicious or careless administrator (content access, silent recording).
- A6 compromised cluster node (lateral movement to other partitions).
- A7 supply chain (dependencies, build).

## Threats (STRIDE, short)
| ID | Threat | Boundary | Rules |
|---|---|---|---|
| T1 | Spoofed sender in SIP (From differs from authenticated identity) | B1 | SR-03 |
| T2 | Downgrade to plaintext, weak TLS, NTLM | B1/B3/B4 | SR-01, SR-02 |
| T3 | Replay of signed SIP messages | B1 | SR-04 |
| T4 | Parser crash or memory exhaustion by hostile input | B1/B2/B5 | SR-05, SR-06 |
| T5 | DoS: registration/subscribe storms, slow clients | B1 | SR-07 |
| T6 | Reading another user's contacts/presence/IM | B1 | SR-08 |
| T7 | Joining a meeting uninvited, guessing meeting IDs | B1 | SR-09 |
| T8 | Secrets in logs or error messages | all | SR-10 |
| T9 | Admin reads content or records silently | B6 | SR-11, SR-12 |
| T10 | Compromised node impersonates others | B2 | SR-13 |
| T11 | Tampered audit log or configuration | B6 | SR-14 |
| T12 | Malicious dependency | build | SR-15 |
| T13 | Data at rest disclosed (backup, disk) | B3 | SR-16, SR-65 |
| T14 | Credentials sent to wrong host via Autodiscover redirect | B1 | SR-17 |
| T15 | User certificate for somebody else, weak or foreign keys, foreign CA in TLS-DSK | B1 | SR-02, SR-18 |

## Rules
- **SRV-SR-01** TLS everywhere, no plaintext listener; BSI profile per
  [bsi/krypto-abgleich.md](bsi/krypto-abgleich.md) K1–K4; certificates always validated. Key
  exchange only on P-384: the hybrid post-quantum group SecP384r1MLKEM1024 first, then secp384r1
  for peers without it (rustls on aws-lc-rs, `core-store::tls_provider`, used by every listener
  and by the connections to PostgreSQL, LDAP and the SIEM, and by `commscraft-core-admin`),
  against recorded traffic being decrypted later by a quantum computer. No group under 384 bits
  (neither SecP256r1MLKEM768 nor secp256r1): NIST deprecates them for key establishment now and
  disallows them after 2027-12-31 (see "Cryptographic transition timelines" below); a peer that
  offers only those does not connect. TLS-DSK (TLS 1.2 inside MS-SIPAE, no hybrid group
  exists there) agrees secp384r1 only.
- **SRV-SR-02** Authentication: Kerberos (AES) and TLS-DSK; NTLM and Digest are not offered in
  the BSI profile. NTLMv2 exists only as an explicit test mode (`[ntlm_test_mode]` with
  `insecure = true`, a warning at every start; never at the certificate service): connectionless
  with key exchange, 128-bit keys and signing required, the response bound to the timestamp and
  challenge of its exchange, MIC checked when announced, one AUTHENTICATE per exchange
  ([MS-NLMP] 20261110 §3.2.5.1.2, pp. 53–56; §3.2.5.2, pp. 56–57); failure is neutral (GS++ BER.3.8) and rate-limited (BER.3.11): failed
  attempts are counted per source (IPv4 address, IPv6 /64) and, once the Kerberos ticket proved
  the identity, per principal; reaching the threshold blocks temporarily, doubling per
  repetition. Nothing is counted per claimed SIP address, so nobody can lock out another user;
  password guessing against Kerberos happens at the KDC, whose lockout is the operator's. The web
  services count the same way: a Negotiate token or an access token (with its DPoP proof) refused
  at the certificate service or the address book services (also those the edge carries in, by the
  client's address outside) is a failure of its source under the same source policy, in a
  counter of their own (the SIP core's is in its task); a blocked source gets 429 with
  Retry-After (RFC 6585 §4) for every further request with credentials until the block ends, and
  the block is audited (`blocked`, subject `web source …`). Nothing is counted per principal
  there (the identity is not proven when they fail). A stricter
  profile accepts only TLS-DSK with client certificates (no SHA-1 MAC, see
  [bsi/zielkonflikte.md](bsi/zielkonflikte.md) Z2).
- **SRV-SR-03** The identity of every request comes from the security association of the
  connection, never from SIP headers; mismatches are rejected and logged. The proxy forwards a
  request only if its From is the sender's authenticated AOR, removes the sender's credentials
  and identity headers and asserts the authenticated identity (P-Asserted-Identity, RFC 3325
  §9.1); it routes only to registered endpoints of its own domains (no relaying, a Route beyond
  the server is refused) and signs every forwarded message with the receiving endpoint's SA.
  Responses from endpoints are accepted only with a valid signature of an SA on that connection
  and only for a branch sent to that connection.
- **SRV-SR-04** MS-SIPAE signatures are checked with sequence numbers; replays are rejected.
- **SRV-SR-05** All parsers are bounded (size, count, depth), use checked arithmetic, fail closed;
  XML never resolves external entities; every parser is fuzzed (`fuzz/`, `tools/fuzz.sh`).
  Presence bounds: 16 KiB per publication, 256 KiB per publisher, 1000 resources per
  subscription, 1000 members per container, 5000 subscribers, 12 h subscription lifetime,
  32 category dialogs per endpoint; contact list: 1000 contacts, groups 1–63, names 256 bytes,
  external URIs and extensions 1024 bytes ([MS-SIP] §9.1);
  stored XML is written back by an own serializer that refuses unbound attribute prefixes.
- **SRV-SR-06** No panics in non-test code; `unsafe` forbidden.
- **SRV-SR-07** Per-connection, per-account and per-source limits; global load shedding with
  `503` and `Retry-After`; idle and handshake timeouts (GS++ KONF.14.5, KONF.15.3). Each
  connection's send queue is bounded in bytes (4 MiB: four of the largest content messages of an
  end-to-end meeting with their headers) and messages; a client that does not read
  in time is closed and audited, never left open with messages silently dropped; every write
  is flushed, so no answer waits in a TLS buffer for the next message.
- **SRV-SR-08** Every read of user data checks the requester's rights (contact list, presence
  ACL, conversation membership). Presence (P2): a user publishes, changes containers and
  acknowledges subscribers only for itself (To = authenticated AOR, an `endpoint` instance only
  with its own registration's instance ID); clients cannot publish server-computed categories
  (`state` aggregates are computed, `services` is refused); a category subscriber gets only the
  instances of the container it resolves to ([MS-PRES] 20250520 §3.2.5.3 rules 1–6), stripped of
  container, version and expiry; private categories (routing, persistent chat, …) are never
  served to others; the roaming-self data only to the owner; only users of the own domains are
  answered and a user who never published looks offline (no existence oracle). The contact list
  ([MS-SIP] 20170601 §3.7) is read and changed only by its owner (Request-URI, To and From the
  authenticated AOR), each change at the current `deltaNum`.
- **SRV-SR-09** Meeting URIs carry ≥ 128 bits of randomness; lobby and organiser/presenter roles
  are enforced by the focus; anonymous join off. Since P4: the server chooses the ID in every
  conference URI (128 bits from the OS random source, whatever conference-id the client sent)
  and never replaces a running conference; only the organizer creates a conference in his own
  name (no delegation); `anonymous` is refused; joining follows the admission policy
  (`closedAuthenticated` admits only the preset users; a locked conference puts every new user
  but the organizer in the lobby, a client that cannot wait there is refused) and the addUser
  must name the sender itself; a user in the lobby sees only itself in the roster (no other
  users, no MCU URIs, no lock state), may not join the IM MCU and may not send control
  commands; the granted role is
  never more than asked for and presenter only for the organizer, preset presenters or by
  `autopromote`; control commands (lock and meeting options, roles, removal, lobby admission
  and denial, ending) need the presenter role, except that a user may demote or remove itself;
  nobody raises its own role and only the organizer demotes or removes the organizer; the
  meeting options never allow anonymous admission, promotion beyond company and everyone, or a
  lobby bypass; every control command that takes effect is audited with who did it; the IM MCU and the roster are open only to users who joined the focus; every
  request inside a conference dialog must match that dialog (Call-ID, both tags) and come from
  its user, else 481; a MESSAGE goes to the other chat endpoints only, never back; documents
  are read with the bounded reader (C3P 64 KiB, no DTD), multipart bodies are cut only at
  bounded binary parts and never decoded; conferences (node and organizer), users, endpoints
  per user, forwarded message size, open deliveries and the 40-second history are bounded;
  sessions not refreshed end with a BYE, idle conferences end; the audit log records created,
  ended and refused conferences, never message content. In a cluster a conference lives on its
  organizer's home node; participants of other nodes reach it through their node's proxy
  (identity checked there, asserted on the link, SRV-SR-21), and an endpoint whose node answers
  404, 410, 480 or 481 leaves the conference. Scheduled and static meetings (focus factory,
  [MS-CONFPRO]): only the organizer schedules, lists, reads, changes and deletes his own
  meetings; a meeting URI is chosen by the server like any other; the Conference-Id is unique
  per organizer (case-insensitive); the expiry time lies ahead and within
  `max_meeting_lifetime`; one static meeting per organizer, which is never modified and is
  deleted only with `static="true"`; meetings per organizer and per node are bounded; a change
  needs the current version (no lost updates); subject, invitees, conference views and the
  organizer's XML (roaming data, notification data, entity settings) are bounded and are
  rewritten by the server from the parsed tree (only unprefixed attributes, no control
  characters, never copied as text); a meeting nobody is in keeps its provisioning and is deleted
  after its expiry plus `expiry_grace`; each run starts again from the provisioning (lock and
  options of a run do not stick). Stored meetings are written in the order the core made the
  changes, with version-guarded updates in one transaction each, and are loaded only for the
  organizers at home on the node; a deletion is not undone by a load that read the store
  earlier. Scheduling, changes, deletion and expiry are audited, never subjects or invitees.
- **SRV-SR-10** Logs never contain passwords, tickets, keys, message bodies or SDP crypto lines;
  error responses carry no internal details.
- **SRV-SR-11** No admin function returns message content; admin access only via mTLS with a
  separate role, two-person approval for listed changes (ORP.4.A24). Since P1: the admin API
  listens on its own port, trusts only the configured admin CA, maps each certificate
  (SHA-256 fingerprint) to a name and roles (`read`, `users`, `system`), and writes every
  change and every refused request to the audit log with the administrator's name. The
  optional health listener (`/livez`, `/readyz` for container platforms) needs no
  authentication and therefore answers only live, ready or not ready – no version, counts or
  names; HTTPS with the SIP certificate, at most 8 connections, GET only.
- **SRV-SR-12** Recording, if ever added, is announced to every participant (KONF.12.9).
- **SRV-SR-13** Cluster traffic uses mTLS with node certificates from the own CA; a node only
  serves the partitions assigned to it.
- **SRV-SR-14** The audit log is append-only with a hash chain; configuration is checked at start.
  External anchors and failure handling: SRV-SR-45. Every line names when (`ts`), what (`type`,
  `event`) and where: the `node` field carries the node's id (the cluster node id, else the
  server's name; the same id its anchors are kept under), so that the lines of many nodes stay
  apart in one SIEM and each node's chain can be checked on its own (GS++ DET.3.1.1; NIST AU-3
  "where the event occurred"); the configuration is read before the chain starts, so its
  `chain-start` record names the node too, and only the line of a configuration error names none.
- **SRV-SR-15** Dependencies pinned in `Cargo.lock`, checked with `cargo deny`; a CycloneDX SBOM
  per release (`tools/sbom.sh`, and in CI with signatures: SRV-SR-48); reproducible builds.
- **SRV-SR-16** Secrets and persistent conversation data are encrypted at rest (AES-256-GCM),
  keys kept outside the database. Persistent chats: sealed one by one with a random 96-bit
  nonce, the room, chat ID and time as associated data (a row moved or changed does not open);
  author, name and text only inside the ciphertext. The 256-bit key is read from a file of
  mode 0600 or stricter at start (0640 at most: a Kubernetes secret is root:fsGroup 0440 and
  read through the group; group write and any right for others stop the start) (the start fails without it), never logged, never in the
  database or its backups. Chats that do not open are counted and reported, never served.
- **SRV-SR-17** Autodiscover only returns URLs inside the configured SIP domains. The start
  refuses a configuration whose web host or SIP access points lie outside them; answers are
  built from the configuration only (nothing from the Host header or the sipuri except a
  configured domain name); a foreign domain gets 404, never a `Redirect`.
- **SRV-SR-18** The certificate service for TLS-DSK ([MS-OCAUTHWS] GetAndPublishCert) issues
  only after HTTP Negotiate with Kerberos (`HTTP/<host>`; no NTLM, no anonymous access), only for
  an Entity the proven principal may use (same directory as the SIP sign-in), only for RSA keys
  of 3000 to 8192 bits (BSI TR-02102-1) with a valid CSR signature whose CN is the Entity and
  whose extended key usage, if any, is client authentication only. Issued certificates carry
  our own parameters (CN = Entity, client authentication only, `cA=false`, 1–365 days, 128-bit
  random serial), never attributes copied from the CSR. The TLS-DSK handshake is TLS 1.2 with
  ECDHE and AES-128-GCM only, requires a client certificate of exactly this user CA and takes
  the principal `sip:<CN>` from it; such a principal may sign in only as that address while the
  user is enabled (the `sip:` namespace is refused for Kerberos principals). Pending handshakes
  count against the SA limit and expire after 32 s. Every issue and refusal is audited.
- **SRV-SR-19** The directory import only reads: TLS (LDAPS or StartTLS) with a
  certificate verified against the configured CA only, then a SASL GSSAPI bind as the server's
  own Kerberos principal with security layer "none" inside TLS and `tls-server-end-point`
  channel binding; no simple bind, no password in the configuration, a server that offers no
  "none" layer is refused. Every answer is bounded (16 MiB per message, entries, attributes,
  values, ranged retrieval steps, 30 s per operation) and decoded without panics; filters from
  the configuration are parsed and checked at start. Imported values are validated before they
  are stored (lengths, no control characters, objectGUID, SIP addresses only inside the served
  domains); the store is replaced in one transaction, a failed import keeps the last book.
  Logs carry counts and errors only, never names or attribute values.
- **SRV-SR-20** The address book services – search and expansion (MS-DLX) and the address
  book files (MS-ABS) – share one authentication. DLX answers only POST requests with a known
  SOAPAction, ABS only GET requests for the current full file by its exact name (no paths, no
  other files; 404 otherwise), both over the TLS listener, authenticated with HTTP Negotiate and a Kerberos token for
  `HTTP/<host>` (one leg, RFC 4559; NTLM is not offered); the principal must belong to a user
  with a SIP address, else 403. Where an OpenID Connect provider is configured they also take
  its DPoP-bound access tokens (`Authorization: DPoP` and one `DPoP` proof, SRV-SR-31) with the
  verifier and replay cache of the WebSocket; the proof must name the request's method and the
  announced `https` URL with the request's path, the token's SIP address must be an enabled
  user, else 403. A 401 names every scheme offered (`Negotiate`, `DPoP` with the error). Documents are bounded and parsed without external entities;
  malformed ones get a SOAP fault. Searches see enabled people and groups only; results are
  capped (100 entries, 100 members per expansion, MemberCountLimitExceeded beyond), nested
  groups are only named, never expanded on the server (no loops; the client asks for them), and
  every directory value is XML-escaped on output.
  The address book file holds enabled people with a SIP or mail address only, built from the
  checked import; its blocks carry CRC-32 and are stored, not compressed (no decompression
  work on the server). Refusals are audited with the peer only, never the query or the results.
- **SRV-SR-21** Cluster traffic between nodes runs only over mutual TLS with a CA of its own
  (not the client-facing CA); a node's id is taken from its certificate and must be in the
  configured node list – a node never trusts an id it is told. Frames are length-prefixed and
  bounded (1 MiB), strings bounded and free of control characters, unknown types and trailing
  bytes close the connection; versions are negotiated (highest common one), so mixed versions
  run side by side only within the agreed version. Partition homes are computed with fixed,
  pinned hashes, so every node of every version agrees on them. A new registration of a user
  at home on another node gets a signed 301 naming only a configured node's SIP address (a DNS
  name with port, TLS); the SA it came with is dropped, nothing of the user stays behind.
  Users registered on a node that is no longer their home (a node came back, or this one
  drains on SIGTERM) are handed over at a configured, bounded rate: each endpoint gets a
  deregister NOTIFY "deactivated" signed with its own SA inside its REGISTER dialog, and its
  binding ends. The dialog identifiers kept for this (Call-ID, From tag) are bounded and of
  plain characters; a REGISTER without them is refused. Draining ends when no endpoint is
  left, no other node is up, or after a bounded time.
  A link reads while it writes (a burst in both directions cannot stall both nodes), and a
  write that does not complete within the silence limit ends the link, which then reconnects.
  Requests for a user at home on another node cross the cluster link once: the nodes form one
  trust domain (RFC 3325), so the sending node's P-Asserted-Identity – set from the
  authenticated sender, From checked – is the identity the home node asserts again; messages on
  the link carry no MS-SIPAE signature (mutual TLS protects them), and every message to an
  endpoint is signed by the node that endpoint is connected to. From the link only proxied
  requests and responses are taken: no registrations, subscriptions or server services, nothing
  without an asserted identity – except requests to a conference URI, which go to the
  conferencing of the organizer's home node (roster subscription and focus factory included)
  only if the asserted identity is the From user; such requests are resolved locally only (never sent on to a
  third node or back), and the SIP parser's limits apply as for clients.
  Presence of a user lives on the user's home node; a node with watchers of that user holds a
  replica (containers and instances) that only the home node updates, and computes each
  watcher's view with the same container rules as for local users. A node accepts a replica
  only for a user it watches and not for its own users; replicas are bounded like a
  publication (instance and total size, members, containers) and the frame decoder bounds
  counts and lengths; queued link data is bounded (64 MiB, then the link restarts).
  Frames newer than the version agreed on a link are never sent on it and close it when
  received (rolling update). Persistent chat across nodes (version 2) carries a user's chat to
  the room's owner and the owner's accepted chats to every node; chat texts on the link are
  bounded (64 KiB, then the 8000-byte protocol limit), never logged (the frame's debug form
  shows only their length), and accepted only from a node connection. Room participants
  (version 3) are taken only for known rooms and SIP addresses, at most one room's endpoint
  bound per node, and leave with the node's link.
- **SRV-SR-22** Persistent chat ([MS-XCCOSIP]) is off unless configured, and then needs the
  store and its key (SRV-SR-16). A user reaches only its own pool and channel server (403,
  audited); requests in a dialog must match it (481). Rooms are made only by an administrator
  with the `chat` role (audited). Every command is checked against the user's permissions of
  the room (join, history, chat, auditorium chat; disabled rooms grant nothing); a refusal is
  audited with user, room and reason, never content. A chat carries the authenticated user as
  author (another user's name: refused and audited), gets its chat ID and time from the server,
  and goes only to the endpoints joined to its room. XCCOS documents are bounded (64 KiB,
  16 primitives, 8000-byte chats, no DTD or entities); rooms, dialogs, joins per room and per
  endpoint, histories and our unanswered requests are bounded; an endpoint that answers
  404/408/410/480/481 or whose registration ends leaves its rooms. Retention deletes old chats.
  In a cluster one node owns each room and alone gives chat IDs; it checks a chat posted by
  another node again against the room's rules (author a user of our domains with the chat or
  auditorium chat right; refusal audited) and drops posts for rooms it does not own. Chats from
  the owner are taken only with a chat ID, an author address and the size limit, and once per
  chat ID. A change of the rooms by an administrator reaches the other nodes at once
  (`RoomsChanged`), so a removed member loses the right on every node. A manager may change
  a room over XCCOS (cmd:updatenode; others: 403, audited); the change is audited (user and
  room), takes only user addresses of our domains, keeps a manager and a unique name, and is
  in force at once. Search answers only rooms the user may join and the history of rooms whose
  history the user may read (refusal audited), bounded in hits and terms.
- **SRV-SR-23** The Join Manager of meeting links ([MS-CONFBAS] §2.2.6) answers from the path
  alone: no lookup, so no answer tells whether a meeting exists (an unparsable link gets the
  empty `conf-uri` the specification names); only our domains, user parts of at most 64
  letters, digits, `.`, `-`, `_` and exactly 32 hex digits parse; nothing of the request is
  echoed (the incoming URL is rebuilt from the configured base and the parsed parts). Links
  carry the 128 random bits of the conference URI (SRV-SR-09), so they cannot be guessed; a
  link grants nothing by itself, the focus admits or holds in the lobby as for any join. GET
  and HEAD only; answers are `no-store`, `nosniff` (set by the adapter for every answer), with a CSP of `default-src 'none'` and no
  referrer; the browser page has no script.
- **SRV-SR-24** Relay tokens ([MS-AVEDGEA]; `docs/architecture/media-relay.md`) go only to
  the signed-in user, over the signed and TLS-protected SIP connection ([MS-AVEDGEA] §5.1.2–
  5.1.3, p. 29): `from` and every `identity` must be the authenticated address, at most 8
  tokens per request (`Forbidden`, audited as `relay-refused` with the reason, counted as
  `commscraft_relay_refusals`). Every issue is audited as `relay-token` (user, count,
  lifetime; never the token) and counted as `commscraft_relay_tokens`. Requests are bounded (16 KiB, depth 4, 2000 nodes, no DTD,
  the schema's lengths and order) and answered with the documented reason phrases. Tokens
  are HMAC-SHA-256 under keys derived from a 256-bit secret file (0600/0440, read before
  anything is served, never logged, kept in zeroized memory); they live at most the
  configured lifetime (1 … 480 minutes, a shorter wish of the client wins) and cannot be
  extended (the expiry is inside the user name the password is computed from); the relay
  checks them without state. A second secret may verify old tokens during a rotation; two
  equal secrets are refused. No relay towards the internet is announced before the edge role.
- **SRV-SR-25** The TURN relay ([MS-TURN]; `docs/architecture/media-relay.md`) opens
  allocations only for tokens of our service (SRV-SR-24) whose password proves the request's
  MESSAGE-INTEGRITY, with HMAC-SHA-256 (MS-Version ≥ 3); clients that offer only HMAC-SHA-1 are
  refused unless `allow_sha1` is set (not in the BSI profile). Nonces are bound to the
  client's address by HMAC under a per-process key and expire after an hour; the
  MS-Sequence Number stops replays (window of 64); a retransmitted request gets its stored
  answer, not a second allocation. Unauthenticated challenges are limited to 20 a second per
  source (no amplification at scale); loopback sources (the node's own A/V MCU) are exempt. The relay never sends to loopback, unspecified,
  multicast, broadcast, link-local or IPv4-mapped addresses, to the node's own service ports
  or to configured `deny` networks (in Kubernetes the chart puts the pod and service networks
  there), nor to IPv6 forms that carry an IPv4 address a translator would reach
  (IPv4-compatible `::/96`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, 6to4 `2002::/16`). The
  policy is checked once more for every packet at the one place that sends to peers, whichever
  method chose the peer (MS-TURN Send and active destination, RFC 8656 Send indication and
  ChannelData, hand-over inside the relay): RFC 8656 permissions are per IP, so a port is
  checked per packet. A host firewall rule on the relay ports is the documented second layer
  (`deploy/README.md`). It sends only from the relay address of the peer's family (IPv6 relay addresses only
  with `address6`, global or unique local, for MS-Version 4 clients); a peer's packets
  reach the client only after the client sent to its IP (address-restricted). Limits:
  allocations in all and per user (the token's identity hash), permissions per allocation,
  a bandwidth cap per allocation and direction (BANDWIDTH), relay ports at random from a
  configured range of unprivileged ports; idle allocations end after their lifetime, all end
  with their token. Send failures are dropped silently (MS-TURN §3.3.5.2); everything
  malformed is dropped. Audited: `relay-allocated` (with the IPv6 relay address, if any), `relay-freed` (bytes, reason),
  `relay-auth-refused` and `relay-peer-denied` (each at most once a minute per source or
  allocation), with the identity hash instead of the address; metrics
  `commscraft_relay_allocations`, `…_auth_refused`, `…_peers_denied`, `…_dropped`.
- **SRV-SR-26** The A/V MCU ([MS-CONFAV]; `docs/architecture/conferencing.md`, *A/V MCU*)
  runs only where `[av]` is configured and is offered only then (getAvailableMcuTypes,
  conference views). Audio is given only to a user who joined the focus and was admitted
  (not in the lobby: 403), from an endpoint the focus knows (404), with an audio offer (488);
  every refusal is audited. Media are encrypted only: an offer without an SRTP key, or a
  re-INVITE that drops it, gets 488 – never plain RTP. The MCU is the controlled ICE agent
  of the CommSCraft Connect client's call media: media go only to a candidate pair that passed
  connectivity checks and keeps consent; SRTP authentication drops everything else. A leg
  whose media fail (no pair, consent lost, RTCP BYE) ends with a BYE; legs also end with
  the endpoint, the user's leaving, ejection, the conference's end and an unrefreshed
  session timer. Limits: A/V endpoints per user (486), legs per node (`max_legs`, 503);
  frames have a fixed length, sums are clamped (no overflow), the media thread never
  blocks the core. Host candidates use the configured UDP port range only (`[av].ports`,
  never overlapping the relay's ports, two per leg); with `[av].relay` the MCU's relayed
  candidates come from this node's relay with a token issued per leg (the relay's limits
  and peer rules apply to them as to any client), waiting at most one second for them.
  Nobody hears himself (mix minus). Muting ([MS-CONFAV] §3.2.5.4, §3.2.5.6.1): a user's
  audio is blocked or unblocked by the user or a presenter only; unblocking needs the
  originator's role to be allowed (mayModifyOwnFilters), so a muted audience cannot unmute
  itself; filter rules change only by presenters, and a newcomer starts with the rule of
  his role; a blocked leg is never mixed. Unknown keys get the documented reasons, refusals
  are audited. Video ([MS-CONFAV] §2.2.1.1.2): taken only together with audio from the same
  offer, encrypted like it (an offered video line without SRTP gets 488); the dominant
  speaker's access units – or those of the participant a receiver names by its media source
  ID – are forwarded unchanged to the others of the same conference only (never back to the
  sender, never across conferences: a named source elsewhere is ignored), from a key frame on; a video that
  fails ends alone and the leg keeps its audio; the MCU sends at most what it receives (no
  transcoding). No audio or video is stored or logged. Audited: `conference-audio` (joined, hung up,
  media failed, muted, unmuted, audience muted, audience rules changed); metrics
  `commscraft_av_legs`, `commscraft_av_joined`, `…_ended`, `…_media_failed`,
  `…_mute_changes`.
- **SRV-SR-27** SIP over WebSocket ([RFC 7118]; `[websocket]`, adapter `ws.rs`) is secure
  WebSocket only (TLS 1.3/1.2 from the server's rustls configuration). The handshake must name
  the configured path (else 404) and offer the `sip` subprotocol (else 400); the 101 reply
  carries `sip` (§4.1). Handshake within 10 s. A WebSocket message or frame is at most the SIP
  message limit; each WebSocket message must be exactly one SIP message (§5) – anything that
  does not parse as one closes the connection and is audited. Connections over WebSocket count
  against the same connection limit, block list, 32 s first-success timer, idle timer and
  per-connection queue bound (SRV-SR-07) as SIP over TLS. No `received` parameter is added
  to the top Via (§5.3), so addresses of proxies in front of the server are not disclosed.
- **SRV-SR-28** The discovery document `GET /.well-known/commscraft` ([RFC 8615] §3; on the
  Autodiscover listener, `core-web::wellknown`) is public by nature (read before sign-in): it
  names only the configured `wss://` endpoint (and, with `[oidc]`, the provider's issuer,
  public client id and scope: public data of the provider; with `[media] dtls_srtp` the flag of
  SRV-SR-32), no version, no user or deployment data, and is
  404 while SIP over WebSocket is off. The URL (`websocket.public_url`, default from
  `server.fqdn`, the listen port and the path) is checked at start-up: `wss://`, a DNS host
  name (no IP literal, no user info), a valid port and a plain path without query, fragment or
  characters that could break JSON or a header; anything else stops the start. GET and HEAD
  only. The client accepts the endpoint only inside the user's SIP domain.
- **SRV-SR-29** Roles and network zones: a node runs only the roles named in `roles`
  (`frontend`, `relay`, `media`, `web`; without `roles` a front end with what its sections
  configure, as before). It opens only the listeners of its roles and holds only their keys: a
  node without `frontend` opens no SIP listener, loads no Kerberos keytab for SIP and runs no
  SIP core, so a relay or web node can sit in another zone (deny by default between zones;
  NIST SP 800-53 SC-7, IEC 62443-3-3 SR 5.1/5.2, ISO/IEC 27001:2022 A.8.22, CIS 12.2, ENS
  mp.com.4). The sections must match the roles – a role without its section, or a section
  another role needs (`[websocket]`, `[cluster]`, `[ldap]`, `[persistent_chat]`,
  `[ntlm_test_mode]` need `frontend`; `[relay]` with `serve`, `[av]` and `[autodiscover]` need
  their roles), an empty or repeated role stop the start. The relay never relays to any
  listener of its own node, the WebSocket listener included (SRV-SR-25).
- **SRV-SR-30** Edge in a DMZ: a node with the role `edge` (alone or with `relay`; never with
  `frontend`, `media` or `web`, and without `[store]`, `[[users]]` or `[websocket]`)
  holds no keytab, store, directory or user CA key. Its `[admin]` API (if any) shows only
  `/v1/status` and `/metrics`, to admins with the `read` role; every other request is 404. The
  same holds for every node without a store. It takes SIP over secure WebSocket from
  outside (RFC 7118 §4.1 handshake, one bounded SIP message per WebSocket message, §5) and
  carries each client connection to a front end over a tunnel that the **front end** opens
  (`[edge_link]`), so no connection is ever opened from the DMZ into the internal network (NIST
  SP 800-53 SC-7 and SC-32, IEC 62443-3-3 SR 5.1/5.2, ISO/IEC 27001:2022 A.8.22, CIS Controls
  v8.1 12.2 and 13.4, ENS mp.com.1 and mp.com.4). Tunnels use mutual TLS from the server profile
  (SRV-SR-01): the edge accepts only client certificates from `tunnel_ca`, the front end checks
  the edge's certificate against its name. The tunnel format (`commscraft-core-edge`) bounds
  every frame by the SIP message limit before it is buffered; a malformed frame, an unknown
  kind, a connection number used twice or a frame only the other side may send closes the
  tunnel. The edge refuses a client when no front end is connected, beyond `max_per_source`
  connections per source (an IPv4 address, or an IPv6 /64: a client may pick any address of
  its prefix, RFC 6177 §3; mapped, NAT64 and Teredo addresses count by the IPv4 address they
  carry – the rule of the front end's limits) or beyond `limits.max_connections`, closes a client that
  sends anything but well-formed SIP or does not read its messages, and audits every refusal.
  On `[::]` the listener takes IPv4 and IPv6 (`IPV6_V6ONLY` off, set explicitly, whatever
  the system's default); an IPv4 client's mapped address `::ffff:a.b.c.d` counts, is checked and logged as the IPv4
  address it is.
  The external listener speaks HTTP/1.1 first: a WebSocket upgrade must meet RFC 6455 §4.2.1
  (GET, `Connection: Upgrade`, version 13, a key of 16 octets) and RFC 7118 §4.1; other
  requests get only `/.well-known/commscraft` (SRV-SR-28, naming the edge's own `wss://` URL) and
  meeting links (SRV-SR-23, computed from the path alone), so the DMZ needs nothing from inside
  for them; anything else is 404. Headers within 10 s, a connection is upgraded or closed
  within 30 s.
  On the front end a tunnelled connection gets the same block list, connection limit, 32 s
  first-success timer and queue bound as a direct one (SRV-SR-07). The edge never vouches for a
  user (IEC 62443-3-3 SR 5.2, NIST SP 800-207 §2.1): it passes the handshake's `Authorization`
  and `DPoP` values on (at most four of each, a token of 8 KiB each, visible characters; beyond,
  the 401 the front end would give – `invalid_request` for too many `Authorization` values,
  `invalid_token` for a bad one, `invalid_dpop_proof` for a bad `DPoP` header – or, where no
  identity provider is named, the values are not passed on) and
  completes the handshake only after the front end has accepted them – a refusal becomes the
  401 of SRV-SR-31, no answer within 10 s or a closed connection becomes 503. Frames other than
  Data are bounded by 32 KiB, identity provider and URL texts by 512 visible characters; a tunnel
  of another version is closed. The front end pings every
  15 s; a tunnel silent for 45 s is dropped together with its client connections.
- **SRV-SR-31** Access tokens of an external identity provider (OAuth 2.0 / OpenID Connect; the
  server is a resource server only, `commscraft-core-token`): a JWT access token passes only with
  `typ` `at+jwt` (RFC 9068 §4; other values only if the operator lists them), `iss` equal to the
  configured issuer, the configured audience in `aud`, `exp` not passed and `nbf` reached (60 s
  leeway), the identity claim and the required scopes present, and a signature from a key of the
  provider's JWK set with an algorithm of the profile – ES384 (TR-02102-1 2026-01 Table 5.5,
  p. 58) or PS256/PS384/PS512 with a modulus of at least 3000 bits (§5.3.1 Table 5.4, p. 57); not
  ES256 and no P-256 key (curves under 384 bits: deprecated for signatures, disallowed after
  2027-12-31, see below). DPoP proofs likewise (the CommSCraft Connect client signs them with
  ES384 from the release after 2.2.6 on; earlier releases sign ES256 and are refused). Never `none` or a MAC; RS256 only where the operator allows it as a documented deviation
  (PKCS#1 v1.5 is a legacy method, §1.5, p. 24). Tokens must be bound to a DPoP key (`cnf.jkt`,
  RFC 9449 §6.1), and a DPoP proof passes only after all twelve checks of RFC 9449 §4.3 (type
  `dpop+jwt`, signature with the header key, no private key members, method, normalized target
  URI, age within 60 s and at most 5 s ahead, `ath` of the token); its `jti` goes into a bounded
  replay cache that fails closed when full, and across the pool into the shared store
  (SRV-SR-43). Compact forms are at most 8 KiB, base64url must be
  canonical without padding, a `crit` header fails, a JWK set is at most 64 KiB and 32 keys and
  may carry no private key.
  The token comes with the WebSocket handshake (`Authorization: DPoP`, RFC 9449 §7.1), never
  inside SIP; the proof is for `GET` and the `https` form of the announced WebSocket URL. A
  refusal is 401 with `WWW-Authenticate: DPoP` (`invalid_token`, `invalid_dpop_proof`,
  `invalid_request`; none without credentials, RFC 6750 §3.1), audited with the reason, never
  the token. The user is the SIP address in the configured claim and must be an enabled user of
  the directory (SRV-SR-03); the connection is then authenticated by its transport: requests on
  it need no MS-SIPAE credentials and nothing is signed (TLS protects it), but only on that
  connection, and the binding, its SAs and the connection end when the token expires. Before
  that the client may open a new connection with a fresh token and register the same endpoint
  there (make-before-break): when the old connection was authenticated the same way for the same
  principal, its bindings move to the new one (no unregistration, dialogs and presence go on) and
  the old connection is closed; any other connection of the endpoint is replaced as before. The
  provider's metadata and key set are fetched over HTTPS with configured trust anchors only (no
  redirects, 64 KiB, 10 s), the metadata's `issuer` must be identical (RFC 8414 §3.3); until a
  key set is loaded every token fails.
  Through an edge (SRV-SR-30) the front end checks the token with the same verifier (one replay
  cache) for the `https` form of the URL the edge names when the tunnel comes up; before that,
  every token fails. The edge holds no key set and answers only as the front end decides; both
  close the connection when the token expires.
- **SRV-SR-41** Connection deadlines and fair capacity on every transport.
  - Client connections that have not signed in yet (SIP over TLS and over WebSocket) have
    their own budgets:
    - at most `limits.max_unauthenticated` (default 10 000, at most `max_connections`) in all;
    - at most `limits.max_unauthenticated_per_source` (default 64) per source (IPv4 address
      or IPv6 /64).
  - Signing in, or a WebSocket bound to an access token, frees the place. A flood of
    connections that never sign in therefore cannot take the capacity of signed-in users.
  - Refusals are counted (`commscraft_unauthenticated_refused`, one log line per 1000), and
    the gauge `commscraft_unauthenticated_connections` shows the current number.
  - Deadlines:
    - TLS handshake: 10 s.
    - First successful transaction: 32 s, an absolute deadline before sign-in.
    - Idle: 15 min 32 s.
    - Write: 30 s for every write on SIP/TLS, SIP/WebSocket and TURN/TLS. A peer that does not
      take our data is closed (`commscraft_write_stalls`), and the reader of a TURN/TLS
      connection stops with its writer.
    - Close (TLS `close_notify`): 5 s.
    - Store reads of the directory: 10 s (SRV-SR-34).
    - Cluster frames: within the link's silence deadline (SRV-SR-21).
    - HTTP: headers within 10 s, a connection within 60 s.
  - Messages are bounded in size before they are buffered (SRV-SR-07). A partial message is
    bounded in time by the 32 s deadline until sign-in, and by the idle timer after it.
- **SRV-SR-42** Freshness and emergency invalidation of the identity provider's keys
  (SRV-SR-31).
  - Fetching: every `oidc.jwks_refresh_seconds` (default 15 min), every minute after a
    failure, and at once when a token names a key the set does not have (at most every 10 s;
    OpenID Connect Core 1.0 §10.1). A key the provider starts to use therefore takes effect
    within 10 s. The token that named it is refused, and the client takes a new one at its next
    attempt. Providers that publish new keys before they use them cause no refusal.
  - Maximum age: a key set older than `oidc.jwks_max_age_seconds` (default 6 h, at most 7 days)
    is not used, and every token is refused until the next successful fetch (fail closed).
    - Trade-off: a provider outage shorter than the maximum age does not stop sign-ins with
      tokens. A key the provider withdraws during the outage stays usable for at most that
      long.
    - Signed-in connections are not affected: they end with their token (SRV-SR-31).
    - MS-SIPAE sign-in, where configured, keeps working.
  - Emergency: an administrator with the role `system` invalidates keys with
    `POST /v1/oidc/keys/invalidate` (`{"kids": [...]}`; none named: the whole set) and fetches
    at once with `POST /v1/oidc/keys/refresh`.
    - Named keys stay refused even when the provider still publishes them, until a restart;
      `oidc.denied_key_ids` keeps them refused across restarts.
    - Both actions are audited (`admin-oidc-keys`); the request is answered with 202.
  - Telemetry:
    - `commscraft_oidc_keys`, `commscraft_oidc_keys_age_seconds` and
      `commscraft_oidc_keys_expired` show the key set;
    - `commscraft_oidc_fetch_failures` and `commscraft_oidc_invalidations` count failures and
      invalidations;
    - a failed fetch logs the age of the set in use, with a warning once it is older than
      twice the refresh interval.
- **SRV-SR-43** A DPoP proof is accepted once by the whole pool, not once per front end
  (RFC 9449 §11.1).
  - Each front end first checks its own replay cache (SRV-SR-31). Then the proof's digest
    (SHA-256 of the key thumbprint and `jti`, 32 bytes; no proof or token is stored) is
    recorded in the shared store until the proof expires (`iat` + 65 s).
    - One `INSERT … ON CONFLICT … WHERE expired` statement does this, so the decision is atomic
      across nodes: of two nodes that get the same proof at the same time, exactly one takes it.
    - A proof another node took is refused (`invalid_dpop_proof`).
  - Where:
    - at the WebSocket after the handshake, before the core hears of the connection; a refused
      proof closes it with code 1008;
    - for connections through an edge, in a task of its own, so the tunnel is not held up;
    - at the address book services.
  - Budgets: at most 256 claims under way per node; the store must answer within 5 s.
    Expired records are removed every 15 s. More than 1 000 000 live records count as full.
  - Failure: a store that does not answer, is busy or full refuses every token sign-in (fail
    closed). Signed-in connections and MS-SIPAE sign-ins are not affected.
    - Trade-off: token sign-ins depend on the store, like every other change of state. The
      store is the highly available PostgreSQL the pool already needs.
    - A lost answer to the claim is not retried (a retry would look like a replay). The user's
      client signs in again with a fresh proof.
  - Without a store (a single node) the node's own cache is the check.
  - Telemetry: `commscraft_dpop_proofs_stored`, `commscraft_dpop_pool_replays` and
    `commscraft_dpop_claim_failures`.
- **SRV-SR-48** Deployment network boundaries and the supply chain.
  - **Egress** (Helm chart, `networkPolicy.egress`, on by default): the pods may connect only to:
    - DNS (CoreDNS);
    - the cluster port of the other pods and of the media nodes (SRV-SR-56);
    - with the relay or the A/V MCU: UDP to clients, never into `relay.deny`,
      `networkPolicy.egress.mediaDeny` (link-local and cloud metadata addresses by default);
    - what the operator lists: the database, LDAP and the Kerberos KDC, the identity
      provider, the edge link.

    Anything else is refused.
    - Answers to incoming connections are not affected.
    - Ingress, as before: the cluster port only from the pods.
    - Media nodes (`mediaNodes`) get policies of their own, narrower than the front ends':
      in only the cluster port from the front ends, their relay addresses (UDP) and the health
      probes, never SIP or the web services; out only DNS and media (UDP) under the same
      denied networks. A media node opens no cluster link of its own.
    - `tools/check-chart.sh` checks the rendered chart in CI. It finds a missing egress
      policy, a default rule that names networks, media into denied networks, a lost operator
      rule, and a policy that is still there when switched off; for media nodes see
      `security-tests.md` (SRV-SR-48).
  - **Scans** (`supply-chain` workflow: pull requests that touch the lock files, the
    deployment or the image build, every push to `main`, and weekly):
    - the image is built from the committed sources (`tools/image.sh`, vendored, offline,
      `--locked`);
    - Trivy scans its operating system packages and the Rust programs (`cargo auditable`
      dependency lists), the lock files and the deployment files;
    - known HIGH or CRITICAL vulnerabilities with a fix, and HIGH or CRITICAL
      misconfigurations, fail the run;
    - HIGH or CRITICAL vulnerabilities without a fixed version cannot fail the run (there is
      nothing to update to), but each run lists them with their count in its summary, so a green
      run does not hide them; each is weighed when it appears and removed with the base image's
      next fix;
    - RustSec advisories, licences and sources also stay checked by `cargo deny` on every
      change.
  - **SBOMs:** CycloneDX 1.6 for the program's crates (`cargo cyclonedx`) and for the image
    (Trivy), with SHA256SUMS.
  - **Signatures** (tags and manual runs):
    - every file is signed with Sigstore keyless signing under the workflow's GitHub identity
      and verified in the same run;
    - a GitHub build provenance attestation covers all files;
    - a tag publishes them as a GitHub release.
    - Verification steps: `SECURITY.md`.
  - **Native packages** (`packages` workflow: pull requests that touch the lock file, the
    units or the packaging, and tags):
    - DEB for Debian 12/13 and Ubuntu 24.04/26.04, RPM for RHEL 9/10 and compatible and for
      SLES 15 SP6/16, each built in its own distribution's container (glibc, Kerberos of that
      distribution; SQLite built in, 3.55, as the distributions' own are older than the
      store needs), the Rust dependencies embedded with `cargo auditable` so that scanners
      of installed systems see them;
    - each package installed, updated (every maintainer script run again) and removed on a
      fresh system of its target (also Red Hat UBI and SUSE BCI): the programs run and every
      library they link resolves there, the system user has no login shell,
      `/etc/commscraft-core` is 0750 root:commscraft, the units pass `systemd-analyze
      verify`, an update keeps the operator's configuration and removal leaves it, and
      removal disables enabled further nodes as well;
    - the package never writes a configuration, a key or a keytab, neither enables nor
      starts the service, and migrates no database (the program does at its start);
    - the unit template for further nodes holds no capability (an edge on port 443 adds it in
      a drop-in, which outlives updates);
    - on tags every package and `SHA256SUMS-packages` are signed with Sigstore keyless
      signing and verified in the same run, covered by a build provenance attestation and
      added to the tag's release;
    - open: OpenPGP signatures that rpm, dnf, zypper and apt check themselves (a repository
      key of the owner); until then the Sigstore signature is checked before installing
      (`SECURITY.md`), and a host that requires signed local packages
      (`localpkg_gpgcheck=1`) has to accept the verified file explicitly.
  - **Fuzzing** (`fuzz` workflow):
    - every target nightly for 5 minutes, with the corpus kept;
    - 30 seconds each on pull requests that touch the crates;
    - a crash or a build failure fails the run and keeps the input as an artifact;
    - `tools/fuzz.sh` runs the same targets locally.
  - **Reporting:** a confidential way through GitHub private vulnerability reporting
    (`SECURITY.md`), with response times.
  - **Pinning:** tools and actions are pinned by version and checksum or commit. Only standard
    GitHub-hosted runners are used.
  - Frameworks:
    - documented:
      - BSI Grundschutz++ (catalogue of 2026-12-18): ARCH.2.3 (Mikrosegmentierung), KONF.7.15
        (ein- und ausgehende Verbindungen einschränken), DEV.4.3 (SBOM), DEV.5.3
        (Integritätsprüfung), DET.5.3 (Schwachstellenscans), TEST.3.1.3 (Integritätstest),
        TEST.3.1.8 (Analyse der Zusammensetzung), TEST.3.1.9 (Fuzzing), BES.5.10.3.1
        (Schwachstellenmeldeprozess);
      - NIST SP 800-53 SC-7 (boundary protection), SR-3/SR-4 (supply chain controls,
        provenance), SA-11 (developer testing), RA-5 (vulnerability scanning), CM-14 (signed
        components), SI-7 (software integrity), CM-7 (least functionality: the node template
        without capability);
      - NIST SP 800-218 (SSDF) PS.2, PS.3, PW.8, RV.1.
    - inference: IEC 62443-4-1 (SM, SVV and DM practices; the text is not at hand); CIS
      Controls v8.1 IG3 2, 7, 13, 16; NIS2 Art. 21 (2)(d)(e); EU Cyber Resilience Act Annex I
      part II (SBOM, vulnerability handling); DORA Art. 28.
- **SRV-SR-49** Conference audio through the selective forwarding unit.
  - Only for a client that offers our capability attribute, `a=cryptex` (RFC 9335) and the
    RFC 6464 audio level together over SRTP; `[media] sfu` (default on) answers them and
    announces `media.sfu` in `/.well-known/commscraft`. Other clients are mixed as before.
  - SRTP is hop by hop: the unit decrypts a leg's packets, chooses the speakers by their
    audio level and re-protects each chosen packet with every other leg's own keys, Cryptex
    included, so levels and CSRCs are never in the clear on the path (RFC 6464 §5). Payload,
    SSRC, sequence and timestamp stay; the payload type must be the receiving leg's, and a
    packet is never sent under the receiving leg's own SSRC.
  - At most three speakers per conference at once (`core-avmcu::sfu`); a muted leg
    (media-ingress-filter) is never forwarded; a chosen speaker keeps its place until another
    is clearly louder. A leg keeps at most 16 packets between two passes of the media thread.
  - A leg on the terms takes one source from its client; its mix holds only the legs without
    the terms, so no voice reaches it twice.
  - The roster names a leg's audio SSRC in `src-id` (RFC 4575 §5.8.4) once the MCU has
    authenticated a packet under it; a new SSRC is reported once with its first packet,
    a full queue to the core drops the report (the next change reports again). It names a
    source for the listener's own volume and grants nothing.
  - Video: on the client's `a=x-commscraft-sfu` on the main video line a receiver names a
    further source per slot (at most 3, the client's SR-95 slots) by its MSI; only a sending leg
    of its own conference other than itself, its main source and its other slots is taken, each
    slot from a key frame on, and a source asks for a key frame only when it is new to the slot.
    A gone source and a source that becomes the main video leave their slots.
  - Trade-off (open): the unit sees the audio and video (no end-to-end encryption yet); SFrame
    with MLS follows. Its legs take AES-256-GCM where the client offers it (SRV-SR-50).
- **SRV-SR-50** AES-256-GCM media keys over post-quantum TLS.
  - `[media] srtp_gcm` (default on) announces `media.srtp_gcm` in `/.well-known/commscraft`
    and makes every A/V MCU leg offer and take `AEAD_AES_256_GCM` SDES keys (RFC 7714 §14.1:
    32-octet key, 12-octet salt, no MKI) beside AES_CM.
  - A leg whose client offers a GCM key is answered with one GCM key alone; a client without
    it (Skype for Business clients among them) keeps `AES_CM_128_HMAC_SHA1_80`. Both keys of a
    stream are of one suite; keys come from the OS random source, are never logged and are
    wiped on drop (the client's `commscraft-sdp` and `commscraft-call-media`, its SR-96).
  - The SDES key travels in SIP over TLS with SecP384r1MLKEM1024 first (SRV-SR-01), a hybrid
    key exchange. Since the client's version 1.9.7 DTLS-SRTP is hybrid post-quantum too
    (SRV-SR-51); where both are announced, a CommSCraft Connect client offers both and a peer with
    DTLS answers with DTLS, so the keys of a call between two clients no longer pass the
    server's signalling. GCM over SDES stays the fallback for a peer without DTLS.
  - Meetings stay hop by hop (SRV-SR-49); the client shows it.
- **SRV-SR-51** DTLS-SRTP with a hybrid post-quantum key exchange, also on the MCU legs.
  - The DTLS library is the client's `commscraft-dimpl` (dimpl 0.9.0 carried in the client's
    `vendor/dimpl`, reached through the client's `call-media` from git): DTLS 1.3 with
    SecP384r1MLKEM1024 first, then SecP256r1MLKEM768, X25519MLKEM768, then classical groups;
    the FIPS 203 §7.2 key check; P-384 certificates; SRTP AEAD_AES_256_GCM first (the client's
    SR-97).
  - `[media] dtls_srtp` (default on) announces it (SRV-SR-32) and now also gives every A/V MCU
    leg a DTLS identity: a leg whose client offers a fingerprint is answered with DTLS alone,
    so its keys are agreed on the media path, fresh per leg, and never travel in the
    signalling. A client without DTLS keeps SDES (GCM where offered, SRV-SR-50; Skype for
    Business clients AES_CM). A leg is accepted only with an SDES key or a DTLS association
    for each stream; a re-INVITE keeps the association.
  - The unit still decrypts (hop by hop, SRV-SR-49): DTLS makes the leg's keys post-quantum
    and keeps them out of SIP, it does not make the meeting end to end.
- **SRV-SR-52** Simulcast streams chosen per receiver on the forwarding unit.
  - A sending leg whose video line took the unit's terms is asked in one video source request
    for two sizes ([MS-RTP] §2.2.12.2: an MCU's request may have several entries): 640x480 and
    320x240. A CommSCraft Connect client then sends two H.264 UC streams (MS-H264PF §3.1.5.3), the
    small one under its SSRC `range start + 1`.
  - The leg takes at most two further streams (priority IDs 1 and 2), each with its own replay
    window and depacketizer, no FEC, never in place of the main stream (the client's SR-95);
    other SSRCs of the range keep the rules of the main stream.
  - The main video gets the large stream; a further slot gets the small one while it arrived
    within one second, else the large one, so a sender without simulcast (VP9/AV1, Skype for
    Business, simulcast off) is forwarded as before. A slot changes stream only at a key
    frame of the new stream, asked for once; priority IDs above 1 are not forwarded.
  - Why: three small slots cost a receiver about a quarter of the bandwidth and decoding of
    three large ones (inference from the pixel count), which bounds what one receiver takes in
    (NIST SC-5, ENS mp.s.4).
- **SRV-SR-53** Member credentials of end-to-end meetings.
  - `[e2ee] key_file` holds a 256-bit root (`commscraft-core-admin e2ee-key`: from the OS
    random source, mode 0600, never written over a file; the same root on every front end).
    The Core key is the composite ML-DSA-87/ECDSA P-384 key derived from it with HKDF-SHA384
    (the client's `hybrid_sig::from_seed`); at most three `previous_key_files` stay announced
    during a key change. A key file the group may write or others may use, or that is not a
    key, stops the node at start.
  - A signed-in endpoint sends SERVICE to its own address with content type
    `application/vnd.commscraft.e2ee-credential-request`. The credential names the
    **authenticated** address in lower case, never one from the request; the proof of
    possession (the member's composite signature over address and key) must hold for it.
    Valid seven days, five minutes of clock skew. The answer is signed: 200 with the
    credential and the Core keys, or 403. Audited (who, issued or refused; never key or
    credential) and counted (`commscraft_e2ee_credentials`, `commscraft_e2ee_refusals`).
  - `/.well-known/commscraft` names the keys' SHA-384 fingerprints (`e2ee.core_keys`), on the
    front ends and on the edges (tunnel version 3, frame CoreKeys); clients take credentials
    only under these.
  - Off without `[e2ee]` or with `enabled = false`: nothing announced, SERVICE gets 501, the
    focus refuses delivery-service messages (488). A node without a key logs that end-to-end
    meetings are off.
  - Trust (**inference**): the Core can issue a credential for anybody it authenticates.
    Members therefore pin each other's keys and show safety numbers (the client's SR-100), so a
    credential the operator made for someone else shows as a changed key.
- **SRV-SR-54** The delivery service of end-to-end meetings at the focus (`core-conf::e2ee`;
  the service itself is the client's `commscraft-e2ee::ds`, sans I/O).
  - Members send MLS messages by INFO in their focus dialog (`application/vnd.commscraft.mls`,
    at most 960 KiB) once admitted (the lobby gets 403); the focus feeds them to the
    conference's service under the authenticated address and sends what comes out by INFO in
    the receivers' focus dialogs. It never reads keys: KeyPackages, commits and welcomes pass
    through unread.
  - One commit per epoch, the first wins; only members commit; welcomes only to participants
    that asked to join and were offered; at most 100 members (the client's SR-101, SR-108).
  - One endpoint per user is the member; a join of another endpoint of the same user replaces
    the first (removed from the group); the other endpoint's further messages get 403.
  - Whoever leaves the focus (BYE, expiry, connection gone, ejection) or is moved to the
    lobby is removed from the group with the next roster change, so it gets no key of a later
    epoch; the group ends with the conference.
- **SRV-SR-55** SFrame audio and video at the A/V MCU.
  - `a=sframe` (draft-ietf-avtcore-rtp-sframe-03 §6) is answered only with the forwarding
    unit's terms (`[media] sfu`): a mixing MCU cannot mix what it cannot decrypt, so without
    the unit the client's stream does not start (no plaintext fallback).
  - An SFrame leg's packets are forwarded unchanged only to the conference's other SFrame
    legs; the MCU never decodes, mixes or plays them and sends such a leg no mix; a plain
    leg's packets never reach an SFrame leg. A re-offer without `a=sframe` is refused (488).
  - So an end-to-end meeting is end to end among its members only: participants without it
    hear none of them, and they hear none of those.
  - Video: an SFrame leg's video line is SFrame too, with Video Frame Marking (RFC 9626 §3.2)
    under Cryptex. A leg with SFrame audio and plain video, or the other way round, is refused
    (488). The unit reassembles each SFrame frame without keys and sends it on, under its own
    SSRC and sequence numbers, with the sender's I bit for the switch's key frames. SFrame video
    goes only to SFrame legs, in the main video and in slots. Such a sender is asked for one
    stream, with no further simulcast stream.
  - The video switch hears an SFrame leg by the RFC 6464 audio level of its packets, on the
    scale of the mixed legs' energy; such legs are switched only among themselves.
  - Shared screens of such meetings are SFrame too, at the application sharing MCU
    (SRV-SR-57).
  - SRTP with Cryptex stays on every leg (SRV-SR-49): SFrame protects the payload only
    (rtp-sframe §9.1); the unit sees headers, sizes and audio levels (§9.4). Since the client's
    2.1.0 the sizes tell little: audio is Opus at a constant rate, video and screen frames are
    padded inside SFrame to Padmé sizes, and the content of the meeting (SRV-SR-61) is padded
    inside MLS to the same kind of sizes; the unit forwards them unchanged. This holds when
    every member runs 2.1.0 or later: the core admits members of older versions to the same
    group, their frames and content stay unpadded (sizes visible) and the two versions cannot
    read each other's video, screens or content (audio works); the client tells its user so.
- **SRV-SR-56** Media nodes: the A/V MCU on nodes of its own (role `media` without
  `frontend`, named in `[[cluster.media]]`).
  - The link is the cluster's (SRV-SR-21): mutual TLS 1.3 with the cluster CA. A front end
    dials the media node by its id as TLS server name. A media node accepts only the front ends
    of `[cluster].nodes`, each by the id its client certificate names. Protocol version 5 at
    least; frames bounded, an SDP at most 64 KiB of UTF-8. Only a final status carries an
    answer and only 200 carries SDP. A frame the side does not send closes the link
    (fail closed), and so do frames between front ends.
  - SDP carries SDES keys and ICE passwords. It crosses only this encrypted link and never
    shows in logs or panics: its `Debug` names its length.
  - Legs belong to the link they came on. A front end can neither see, change nor end
    another's legs. Conferences of different front ends never meet, so their media never
    mixes or crosses. A media node's reports go only to the leg's front end.
  - Bounds: legs per front end (`media_legs`) and per media node (`[av] max_legs`, 503),
    frames queued per link. An answer the front end waits for longer than 10 s gives 503
    (inference: well below the client's INVITE timeout, RFC 3261 §17.1.1.2). A CANCEL of a
    waiting dial-in gives 200 and 487 (RFC 3261 §9.2). One offer per endpoint at a time: a
    second re-INVITE (§14.2) or a second dial-in from the same endpoint meanwhile gives 491,
    and waiting dial-ins count against the legs and endpoints allowed. A late answer
    finds nobody and is released. A re-offer that gets no answer in time ends its leg: the
    media node may already have taken the offer that the client drops after the 503.
  - A waiting dial-in is mapped to the focus endpoint the same way as when it came (by GRUU,
    else EPID; [MS-CONFAV] §3.2.7.1.2). A leg it replaces goes from the roster at once,
    whatever the answer.
  - A conference's legs stay on one media node: mixing and forwarding are per conference,
    and so are the end-to-end meetings' SFrame legs (SRV-SR-55). The node never holds a
    meeting key. Its first leg goes to the connected node with the fewest legs.
  - Availability: a link that closes or is silent for `down_after` ends its legs on the front
    end. The dialog gets a BYE with `Reason: SIP;cause=503` (RFC 3326 §2), so the client dials
    in again and lands on another node. A dial-in still waiting gets 503; a waiting
    re-INVITE gets 503 and its dialog the BYE. The media node
    releases the legs of a front end whose link went. All legs of a lost node end at once:
    each subscriber gets one partial roster per conference with every user whose legs
    ended (RFC 4575 §3.7 lets a partial notification carry several `user` elements), not
    one per leg. A node with many legs thus cannot flood the front end and the clients
    with notifications. Answers that come too late end the same way, all of one pass at
    once.
  - Kubernetes (Helm `mediaNodes`): a StatefulSet of its own with roles `media` and `relay`
    only – no SIP listener and no SIP key (the health probes use the pod's node certificate),
    no store, no keytab, nothing kept across restarts. Each pod has its own node key
    (`cluster.identity csi`, SRV-SR-37; shared keys are refused) and its own relay for its
    legs, on a NodePort range of its own that does not overlap the front ends'. The front
    ends then run no MCU themselves; heartbeat and `down_after` are theirs. Network policies
    as in SRV-SR-48.
  - On every media node the relay's TURN port listens on loopback only: just its MCU
    allocates there, so no client token is taken where no revocations arrive (SRV-SR-34).
    The relay addresses stay reachable. A relayed MCU needs two relay ports per leg
    (`av.max_legs`), checked at start.
  - A join that allocates on the own relay never blocks a thread the relay needs: its
    allocations run on a gather thread of the MCU, bounded to 1 s, and the answer follows
    (`Answer::Later`, the same path as a media node's answer, with its 10 s bound). The
    note that the answer is ready has a path of its own: unlike the media thread's reports
    it is never dropped; a full core queue gets it again on the next pass, without holding
    up the other joins. Each pass of the gather thread takes every
    join that came meanwhile, so a burst of rejoins keeps the 1 s bound. A leg that leaves
    meanwhile (CANCEL) is dropped at once with its sockets and allocations, so INVITE and
    CANCEL in a loop hold no ports; a report that finds no waiting join changes nothing.
- **SRV-SR-57** The application sharing MCU ([MS-CONFAS] 20250520): video-based screen
  sharing only, beside the A/V MCU and on its media (this node's or a media node's).
  - Technique: the sharer's screen goes as H.264 UC video over SRTP, like a camera, and is
    forwarded to the viewers unchanged (no decoding, no transcoding). RDP is not served: its
    `m=applicationsharing` line is answered with port 0 (§3.3.5.2.1, p. 19). Reason:
    forwarding video needs no RDP state machine on the server, uses the forwarding unit
    that already exists (SRV-SR-49), and works with SFrame. RDP carries drawing orders that a
    middlebox would have to parse and could not keep end to end. The CommSCraft Connect client
    keeps RDP for Skype for Business Server.
  - Who: only an admitted member (not in the lobby) from its own focus endpoint, as for audio
    (SRV-SR-26: else 404 or 403). The role is the offer's `a=x-applicationsharing-role` on
    exactly one `m=applicationsharing` line (§3.3.1.1, p. 18). Several such lines, none, or
    no known role give 488 (§3.3.5.2.1). The offer's screen video must go in the role's
    direction (sharer `a=sendonly`, viewer `a=recvonly`), else 488: the media takes the role
    from that direction, so a "viewer" that sends cannot become the sharer there. The
    media's answer must take the screen video in the reverse direction, else the leg is
    released with 488. One dial-in per endpoint and MCU waits at a time (491); audio and
    sharing wait apart.
  - Least privilege: our server mode is 14, so attendees do not share (§3.3.5.7.2, p. 26):
    an attendee's sharer offer gets 403 with `ms-diagnostics-public: 21002`. A sharer made
    attendee loses its sharing leg (BYE, the same code); a sharer's dial-in still waiting for
    a media node's answer is checked again when the answer comes (403, 21002, leg released).
    Viewing is open to every member.
  - One sharer per conference: a new sharer's join ejects the previous one with a BYE and
    `ms-diagnostics-public: 21000` (§3.3.5.6, p. 24). The media thread forwards only the
    latest sharer even while two overlap. Viewers get pictures from the sharer's next key
    frame on, also when the latest sharer leaves and an older one is shown again (it is asked
    for one). Their key frame requests go to the sharer only, merged per pass.
  - Encrypted only: SRTP (SDES or DTLS-SRTP with the hybrid post-quantum group, SRV-SR-26,
    SRV-SR-50, SRV-SR-51); a re-offer keeps the role, the encryption and SFrame, or it is
    refused (488), and so is a re-offer with another key, other ICE credentials, another DTLS
    association or (without ICE) another address, which the media would not take (the client
    dials in again rather than its screen stopping). Switching roles in the dialog
    (§3.3.5.2.3) is refused, so the client
    dials in again in the new role. Its old sharing leg is then ended with a BYE, so it
    does not linger until its consent runs out.
  - End-to-end meetings: with the forwarding unit, a screen video line with `a=sframe`, Frame
    Marking and Cryptex is answered with SFrame (as SRV-SR-55). The MCU forwards the
    ciphertext to the viewers with SFrame only, in a forwarding group apart from plain legs:
    a viewer without the meeting's keys gets nothing of an end-to-end sharer, and a plain
    sharer reaches no SFrame viewer. The client keys the screen with its own SFrame stream
    context (the client's SR-104).
  - Legs: they count against the same limits as A/V legs (per endpoint, per node). An A/V leg
    and a sharing leg of one endpoint are two legs; joining the same MCU again replaces only
    that MCU's leg. They end with the conference, the endpoint and failed media like A/V legs;
    the BYE comes from the sharing MCU's URI.
  - Media nodes: the sharing leg's dial-in is a frame of its own (protocol version 6). A
    front end sends it only over a link of version 6; a node of version 5 gets none (503,
    fail closed), and the rest of its legs as before.
  - Roster: the endpoint with session type `applicationsharing`, the medium `applicationsharing`
    in the role's status, media state "connected" and the one sharing session; the sharer's
    screen video with its media source ID (§3.3.5.4, pp. 20–22). The MCU's entity view
    announces video-based screen sharing and desktop sharing (§3.3.5.7.3). The permission
    element `AttendeesCanShare` (§3.3.5.7.2) is not sent: its element syntax lies in
    [MS-CONFBAS] §2.2.2.2 and is not yet checked (open); the refusal itself is enforced.
- **SRV-SR-58** Quality reports and call ratings of the clients ([MS-QoE] 20250520): taken
  checked, kept only as counted figures.
  - Technique: provisioning announces the QoE service as `qosUri` (`<aor>;gruu;opaque=srvr:QoS`,
    [MS-SIPREGE] 20250819 §2.2.2.5.1, p. 27; the form of [MS-QoE] §4.1, p. 82). The front end
    answers a SERVICE to it itself as the UAS of §3.2 (p. 79): 202 for an accepted report or
    rating, another method 405. It runs only with `[provisioning] quality_reports = true`
    (least functionality: off by default; without it neither announced nor answered, 501).
  - Who: only a signed-in user, through the authenticated security association like every
    request. A report must name its sender: `LocalPAI`, or `FromURI` without it, must be the
    authenticated address (§3.2: 401), compared as the authenticator keeps addresses (lower
    case, no parameters); a rating's `ReportingUserURI` likewise (inference from §3.2). So no
    user can count in another's name.
  - Budget: each user may send 30 reports and ratings per ten minutes (inference: a report
    and a rating per call). Beyond that a SERVICE is answered 202 ("accepted, not processed",
    §1.3) but neither counted nor audited, only the excess is counted
    (`commscraft_qoe_over_budget`): a client in a loop skews neither the figures nor the audit
    log. The budget follows at most 100 000 users; beyond that, after dropping ended windows,
    a new user's report is not counted (fail closed). Whether a report belongs to a real call
    is not checked (open: the front end does not keep the user's dialogs); the budget bounds
    what one user can add.
  - Hostile input: the error codes of §3.2 (pp. 79–80) – 415 another or more than one content
    type, 413 above 64 KiB (our limit, below the 300 kilobytes of §3.2), 606 neither report
    nor rating, 400 not well-formed, not UTF-8, a markup declaration, an invalid figure (a
    loss rate outside 0…1, a negative or non-numeric time) or stars outside 1…5. The XML parser
    resolves no entities and is bounded (depth 16, 8192 nodes, 32 attributes); of one report
    at most 16 streams are counted.
  - Data minimisation: of a report only the network figures of its streams (jitter, loss rate,
    round trip), of a rating only its stars are kept, as counts and histograms per node in
    `/metrics`. URIs, addresses, user agents, device names, call IDs and the feedback text
    are read for the checks and dropped: they are personal data the operator does not need to
    watch the service's quality. Our data model is our own (no Microsoft QoE schema).
  - Audit: a refused report is audited with the user and the code (a report in another's name
    is a misuse signal); never its content. Accepted ones are only counted.
- **SRV-SR-59** Media for clients outside: the relay on the edge is the relay's internet
  interface, reached over UDP or over TLS on the edge's port 443.
  - Technique: the front end's media relay service names both interfaces of the TURN server
    ([MS-AVEDGEA] 20250520 §1.5, "TURN server with two interfaces"): its own relay as
    `intranet` and the edge's relay (`[relay.internet]`) as `internet`; a request with a
    `location` gets only that one, a request without both (§3.1.5.1, p. 23); `directip` gives
    the edge's public address (§3.1.5.4). Without `[relay.internet]` a request for `internet`
    is refused as before (403). Both relays check the same tokens (`secret_file`), so one
    credential serves both.
  - Revocations (SRV-SR-34) reach the edge's relay although the edge has no store: each front
    end keeps the users revoked or allowed again within the last token lifetime (at most
    200 000; at start it reads the users disabled within that time from the store) and sends
    both lists in Revoke frames when a tunnel comes up, so changes made while it was down are
    not lost, then every change as it happens (a lagging tunnel gets the whole list again).
    The edge hands them to its relay, which refuses the users' tokens and frees their
    allocations; a list sent again only extends a revocation (fail closed). The edge's tunnel
    never waits for the relay: a full queue (1024 frames) closes the tunnel, and the front end
    sends the whole list again when it reconnects. Only a front end may send Revoke; from an
    edge it closes the tunnel. An address that cannot travel in a frame is reported in the
    audit log. Open: a user deleted (not disabled) shortly before a front end restarts is not
    in the list it starts with; disable accounts before deleting them.
  - The edge's `/.well-known/commscraft` says `sip.access: "external"`, so a CommSCraft
    Connect client that signs in through the edge takes the internet relay first; the front
    end's document does not carry it.
  - TURN over TLS on port 443 (RFC 8656 §3.1, with `[media] turn_rfc8656`): with the edge and
    relay roles on one node and the relay's TCP port the edge's on an overlapping address
    (either on all addresses, or both on the same one), the relay opens no listener of its own;
    on another address it keeps its own listener. The edge also offers the ALPN ID
    `stun.turn` ([RFC 7443] §2) after `http/1.1`: a connection that negotiates it goes to the
    relay at once. The edge completes TLS (server profile, SRV-SR-01) and reads the
    first bytes within the handshake timeout: a STUN message starts with two zero bits (RFC
    8489 §5), an HTTP request with a method name (RFC 9112 §3), so the two cannot be mistaken
    (documented). A STUN start goes to the relay with the bytes already read, everything else
    to the HTTP service with those bytes put back first. The relay then applies its own TLS
    rules (SRV-SR-33: strict framing, idle time, bounded write queue, at most 4096
    connections); the edge's per-source and total limits stay held for the whole connection.
    A full hand-over queue (64) closes the connection and counts it as refused. So a client
    behind a firewall that passes only TCP 443 gets media through the edge, and the DMZ still
    opens nothing towards the inside: the relay sends media to the inside only to peers the
    client has a permission for (SRV-SR-25), never a new TCP connection.
  - Frameworks: see "Edge media relay against the security frameworks".
- **SRV-SR-60** The address book services from outside, through the edge.
  - Technique: the edge serves the address book files (`/abs/handler/…`, GET) and group
    expansion (`/groupexpansion/service.svc`, POST) by carrying each request through the
    tunnel the front end opened (tunnel version 5, frames Request, Reply, Credit): the DMZ
    still opens nothing towards the inside, holds no directory and no keys. Every other path
    stays 404 (allow list). The provisioning names the edges' origin (`[edge_link] web_url`)
    as `dlxExternalUrl` and `absExternalServerUrl` ([MS-SIPREGE] 20250819 §2.2.2.5.1,
    pp. 26–28), its own URLs as the internal ones.
  - Authentication: only a DPoP-bound access token (SRV-SR-31); a request without
    `Authorization: DPoP` and a `DPoP` proof gets the DPoP challenge from the edge without
    going inside, and the front end offers no Negotiate to it (Kerberos needs the KDC
    inside; NTLM is not offered). The front end checks token and proof for the origin the
    provisioning names (`web_url`, the `htu` the client signs, RFC 9449 §4.3; without it, the
    edge's own from its WebSocket URL; an edge that serves another origin is reported in the
    audit log) and that the user is enabled (SRV-SR-03), exactly as on its own listener; a proof is taken once by the
    pool (SRV-SR-43). The edge never vouches for a user. Without an identity provider the
    edge serves none of it (404). A client on the core's block list gets 403 (SRV-SR-07).
  - Bounds: only GET and POST (the services' methods; anything else 405 at the edge, so no
    request can break the tunnel's frame rules); a request whole within 32 KiB, its body
    within 30 s (path and query 512 octets each, at most 16 headers of the
    allow list `authorization`, `dpop`, `content-type`, `soapaction`); the answer passes
    only `content-type`, `cache-control`, `www-authenticate` and `allow`, with its length.
    The answer's body flows in 16 KiB chunks with credit after the model of HTTP/2 flow
    control (RFC 9113 §5.2): the front end sends at most 16 chunks beyond what the edge took,
    so the edge buffers at most 256 KiB per request, however large the address book or slow
    the client; credit beyond the window (also in one frame) closes the tunnel. The front end
    holds each answer whole while it is sent (as on its own listener), for at most 64 running
    requests per tunnel; a Close (the client went) stops a request's work at once. An answer
    or chunk that takes longer than 30 s ends the request on both sides; an external
    connection serves one request and lasts at most an hour.
  - Not carried: the identity provider. The operator publishes it by its own means (its own
    reverse proxy or WAF), so its sign-in pages, MFA and protections stay its own; the
    Core is a resource server only (SRV-SR-31).
  - Frameworks: see "Web services through the edge against the security frameworks".
- **SRV-SR-61** The content of end-to-end meetings (whiteboards, polls) through the delivery
  service (`core-conf::e2ee`).
  - Technique: no content server for such meetings: the members send the content as MLS
    application messages ([RFC 9420] §6: PrivateMessage) by INFO with the delivery-service
    type (SRV-SR-54); the service forwards each, unread, to the other members it names (all
    when none), only on the group's current epoch – a message of another epoch goes back to
    its sender (Later, with the message) to be sent again. A participant that is no member
    forwards nothing and gets nothing back (a Later would only be sent again on the same epoch). Nothing of the content is kept, logged or counted beyond its size.
  - Bounds: a message within 960 KiB (413 beyond; never in parts, SRV-SR-62), at most 100 members (SRV-SR-54); per member
    a token bucket of 1 MiB and 40 messages a second, bursts up to about 18.8 MiB (a full board's
    snapshot, every part padded to a whole message, to two joiners) and 400 messages; beyond it the INFO gets 503 with `Retry-After`, the seconds until it will hold it
    ([RFC 3261] §21.5.4, p. 191) and nothing goes on. The bucket outlives leaving, so leaving
    and coming back does not fill it again; buckets of users gone are forgotten only beyond
    twice the member bound (200 per group).
  - Frameworks: see "Meeting content of end-to-end meetings against the security
    frameworks"; the client's side is its SR-106.
- **SRV-SR-62** Delivery-service messages in parts, groups of up to 100 (`core-conf::e2ee`).
  - Threat: a welcome grows by about 17 KB a member with the post-quantum suite (about
    1.7 MB at 100, recomputed by the client's `e2ee::the_most_members_meet`), more than one
    SIP message (960 KiB); a member could also send parts that never end, or many, to tie up
    memory, or content in parts to pass its allowance (SRV-SR-61).
  - Technique: the client library's framing (its SR-108): a part has a kind no message has,
    an ID, its index and count and at most 960 KiB less its fields of the encoded message.
    Only a commit needs parts (its welcome), so the service takes parts only from the
    group's committer at its own endpoint (403 else), puts them together with the library's
    `Assembler` – at most five parts and 4 MiB, a part of another message drops the one
    begun – and only a whole commit goes on, under the same rules as one in a single INFO;
    anything else in parts (content included, which would pass its allowance) and a broken
    part are refused (400). What the committer began goes after 60 seconds. A welcome above
    one SIP message goes to its receiver in parts, one INFO each, under the group's next ID.
  - Amplification: a welcome goes to every member it adds and a commit to every other member,
    so the service takes them only as large as the group justifies (413 beyond): a
    KeyPackage at most 32 KiB (the client's is about 23 KB), a commit at most 64 KiB and
    32 KiB per member it adds, at most 32 added, a welcome at most 64 KiB and 24 KiB per
    member after it (the client measures about 17 KB).
  - Bounds: at most 4 MiB begun per group for at most 60 seconds, 100 members, 128 URIs a
    message.
  - Frameworks: see "Delivery-service messages in parts against the security frameworks"; the
    client's side is its SR-108.
- **SRV-SR-63** The packages confine the server with the system's mandatory access control.
  - Threat: an exploited flaw in the server (all its network input is hostile) runs with
    everything its user may do: read other services' files and secrets readable by others,
    run programs, write wherever the user may, and spread from there. The systemd hardening
    of the unit narrows this, but not per file and not where the unit is replaced.
  - Technique: the framework of each target, enforcing, installed and loaded by the package
    before the service may start again:
    - RHEL 9/10 and compatible, SLES 16: the SELinux policy module `commscraft_core`
      (`packaging/linux/selinux/`), built against the distribution's own policy when the
      package is built (a missing interface fails the build), installed at priority 200; the
      package requires at least the policy it was built against. Domain
      `commscraft_core_t`, entered only through `/usr/bin/commscraft-core`
      (`commscraft_core_exec_t`).
    - Debian, Ubuntu, SLES 15: the AppArmor profile `commscraft-core`
      (`/etc/apparmor.d/commscraft-core`, a configuration file, with a local include).
    - Both allow: read `/etc/commscraft-core` (configuration, certificates, keys, keytab;
      own type), read and write `/var/lib/commscraft-core` (store, audit chain; own type,
      nothing executable), the Kerberos replay cache in the unit's private `/var/tmp`, the
      system's names, time zone, trust anchors and Kerberos configuration, the processors
      and the cgroup's CPU quota; TCP and UDP sockets, binding SIP, HTTPS, TURN and the
      unreserved and ephemeral ports (other ports: `commscraft_core_port_t`), connecting to LDAP,
      PostgreSQL (also its Unix socket), HTTPS and unreserved ports; the capability to bind
      port 443 only (the unit grants it only where it is needed).
    - Nothing else: no other files, no programs but itself (the configuration check), no
      ptrace, no other capability (no `dac_override`, `setuid`, `sys_admin`). The admin tool
      stays unconfined: an administrator runs it.
    - A system that has the framework but fails to load it is told so by the package; the
      service would run unconfined, as on a system without the framework.
  - Tests (`packages` workflow): every package's installation test finds the module in the
    policy store with its file contexts, or the profile parsing against the system's
    abstractions and registered as a configuration file; the module is gone after removal.
    Enforcing: on Rocky Linux 9 and 10 in a virtual machine (SELinux) and on Ubuntu 24.04
    (AppArmor) the packaged server runs in its domain or profile, gets ready, serves three
    endpoints of the load generator (sign-in, presence, IM), also after a restart, writes its
    store and audit chain, and logs no denial; run in the domain or profile, the program
    is denied a file that the file modes let anyone read (and the denial is logged); the
    media relay listens on its default TURN ports.
  - Frameworks: see "Mandatory access control against the security frameworks".
- **SRV-SR-64** Every log line also to the SIEM: syslog over TLS with mutual authentication.
  - Threat: an attacker on the node removes or rewrites the local log (the hash chain shows it,
    SRV-SR-14/45, but only a copy elsewhere keeps the lines); the log on its way is read or
    changed, or a false collector receives it; a slow or absent collector stalls the server.
  - Technique (`[syslog]`, `core-audit::syslog`, `syslog.rs`):
    - messages after [RFC 5424] §6 (PRI from a configured facility and the line's type,
      RFC 3339 UTC time with milliseconds, HOSTNAME, APP-NAME `commscraft-core`, PROCID, MSGID
      the type, no structured data, every header field checked as printable US-ASCII within
      its length), the MSG the sealed JSON line without a BOM (`MSG-ANY`, §6.4), so the
      SIEM's copy verifies with `--verify-audit` like the journal, from the run's
      `chain-start` record on (lines from before the configuration is read are kept for the
      collector, at most 256);
    - octet-counting frames over TLS after [RFC 5425] §4.3 (port 6514), certificate-based
      authentication of both sides (§4.2.1): the collector's certificate from the configured
      CA and for the configured host, the node's own client certificate always sent (the
      section does not parse without it), no session resumption (every connection a full
      handshake with the client certificate checked again);
    - TLS in the server's profile (TR-02102-2): TLS 1.3 preferred ([RFC 9662] §4: SHOULD
      support and MUST prefer TLS 1.3), TLS 1.2 with ECDHE and AES-GCM only (its
      mandatory-to-implement `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` included, static RSA with
      CBC not offered: a MAY that TR-02102-2 rules out), the hybrid post-quantum groups
      SecP384r1MLKEM1024 first, then secp384r1; version, suite and group logged at
      every connection;
    - never blocking: a bounded queue (`queue`, 100 … 1 000 000 lines, default 10 000, and at
      most 64 MiB) that a line enters without waiting; a full queue drops and counts the line
      (the journal keeps it) and reports the drops once a minute at most; batches of up to
      64 KiB, a write that the collector does not take within 10 s ends the connection;
    - neither TLS nor RFC 5425 acknowledge a message: a batch counts as sent once the
      connection has stayed up 2 s after its write, and goes again on the next connection if
      it fails before (duplicates carry the same `seq` and `chain`; `--verify-audit` skips an
      exact repeat of the last lines in their order and counts it; any other repeat is a
      problem). A collector that refuses
      the client certificate does so after the TLS 1.3 handshake, at once: nothing is lost or
      counted as sent, and the reconnect backs off (1 s, doubling up to 60 s, plus up to 1 s of
      jitter, reset only after a connection held 2 s). Lines a collector loses that crashes
      later are missing on the SIEM only (the journal has them; the chain shows the gap);
    - each address of the collector's name in turn, each with its own 10 s for TCP and TLS
      (a collector pair behind one name); at the end of the run, the queue (with the last
      `shutting down` or fatal line, also before a fatal exit from a task) is sent and the
      connection closed, within 5 s;
    - in a cluster from one file, `{node}` in the client certificate, key and `hostname`: each
      node authenticates and names itself; the SELinux module allows connecting to
      `syslog_tls_port_t` (6514);
    - what the collector sends is read and dropped;
    - only what the journal has: the lines follow SRV-SR-10 (no passwords, tokens, keys or
      message content); the client key and the TLS secrets are never logged.
  - Bounds: the queue in lines, 64 MiB of lines waiting or unconfirmed, 65 536 lines
    unconfirmed (what `--verify-audit` recognises as repeated is twice that), a batch 64 KiB, 10 s per address for the handshake,
    10 s for a write, 2 s unconfirmed, 5 s at the end, at most 8 addresses per name.
  - Frameworks: see "SIEM forwarding against the security frameworks".
- **SRV-SR-65** Backup and restore: practised, measured, the keys apart, a restore visible in
  the audit chain.
  - Threat: data lost by a mistake, a fault or an attack (ransomware, a destroyed cluster); a
    backup that reveals what the server protects (T13); a restore that silently rolls back the
    audit log's state; a backup that has never been restored.
  - Technique (`docs/operations/operations.md` "Backup"):
    - PostgreSQL with its own tools only: continuous WAL archive (`pg_receivewal` over TLS with
      the replication role's client certificate, `sslmode=verify-full`, no password), full and
      incremental base backups (PostgreSQL 17 `summarize_wal`, `pg_combinebackup`), checked
      with `pg_verifybackup`, after a restore `pg_amcheck --heapallindexed`;
    - two procedures, both practised and measured in the lab: point-in-time restore into a
      separate instance while the cluster runs, and the loss of the whole Patroni cluster (a
      custom bootstrap from the backup, the last partial WAL segment included, the other
      members cloned);
    - the node's state (`/etc/commscraft-core`, the state directory) with the service stopped
      (well under a second without service, measured);
    - the persistent chat key in an archive of its own, never with the database or the state
      directory (SRV-SR-16: the stored chats are AES-256-GCM, the key is what protects them);
      backups encrypted with AES-256 or a hybrid post-quantum public-key scheme, never a
      classical-only one (records kept for years); a checksum list with every backup; at least
      one copy the pool and its administrators' daily accounts cannot change or delete
      (write-once storage or a pulling backup host), against ransomware;
    - a restore that puts back an older `audit-chain` shows as exactly one `Gap` at the first
      run after it, in a log that still holds the runs before the restore: the journal if it
      survived, otherwise the SIEM's copy (`--verify-audit`, SRV-SR-14/45/64); on an empty
      journal alone the restore is not visible. Keeping the node's own state file through the
      restore shows nothing.
  - Bounds: the restore time is the copy of the base backup plus the replay of the WAL since
    it; daily incremental base backups bound the replay. Measured: operations handbook,
    "Measured".
  - Frameworks: see "Backup and restore against the security frameworks".
- **SRV-SR-66** Every pod of the chart runs under Pod Security "restricted" and OpenShift's
  `restricted-v2` without extra rights.
  - Threat: a server process taken over through a flaw gains more than its own files: root in
    the container, capabilities, host namespaces or paths, a writable image, new privileges
    through set-user-ID programs, system calls the runtime's profile blocks; a chart that needs
    an exception (a privileged SCC, a namespace without the restricted profile) widens this
    for everything else in the namespace.
  - Technique (Helm chart, `cs.podSecurity`, `cs.containerSecurity`; image
    `deploy/container/Containerfile`):
    - every pod: `runAsNonRoot`, the runtime's seccomp profile, no service account token, no
      host network, PID, IPC, ports or paths; every container: no privilege escalation, a
      read-only root file system, every capability dropped and none added (all ports inside
      are >= 1024);
    - volumes only of the kinds both profiles allow (ConfigMap, Secret 0440, CSI for the node
      identity, PersistentVolumeClaim or emptyDir for the state);
    - no UID, GID or fsGroup in the defaults: OpenShift assigns them from the namespace's
      range (`MustRunAsRange`), elsewhere the operator sets `podSecurityContext`; the image
      runs as any UID in group 0 (its only writable directory group 0, mode 0770);
    - `tools/check-pod-security.sh` (CI job `chart`, a kind cluster pinned by digest): the
      chart's variants statically and as a server-side dry run in a namespace that warns
      "restricted" (admission only warns about workload objects); a warning fails (details in
      `docs/security-tests.md`).
  - Lab: the front ends and media nodes as UID 1000680000, group 0 and that fsGroup in a
    namespace enforcing "restricted": ready, the audit chain continued from the state volume,
    the node identity from the CSI driver read, cluster links up, PostgreSQL over client
    certificates; 300 sign-ins with presence and IM without a failure.
  - Open: a run on OpenShift itself (SELinux MCS labels per namespace, the SCC admission);
    the settings above are what `restricted-v2` checks (OpenShift Container Platform 4
    documentation, "Managing security context constraints"; inference for the volume list).
  - Frameworks: see "Pod security against the security frameworks".
- **SRV-SR-67** User certificates of TLS-DSK are revoked per address by their issue time.
  - Threat: a user certificate taken from a device (or a device lost) signs in as its user for
    up to its validity (180 days by default, at most 365) while the account stays enabled;
    disabling the account (SRV-SR-34) stops it, but also every other way the user signs in.
  - Technique: `POST /v1/users/<sip>/certificates/revoke` (role `users`;
    `commscraft-core-admin user-revoke-certificates <sip>`) stores in the store that every
    certificate of that address issued until now is revoked (`certificate_revocations`, one
    row per address with the latest time, never moved back; a row older than any certificate
    can be is removed) and raises the directory's revision in the same transaction. Every node
    loads the revocations with the users (SRV-SR-34: within `poll_seconds`, at once on the node
    that made the change and on the nodes it announces it to). A certificate counts as issued
    at its notBefore plus the service's back-dating (300 s; the service back-dates less when a
    revocation of the address lies within it, so a certificate issued after a revocation in
    the same second does not count as revoked); one issued until the revocation
    gets the signed 403 at its third round trip (§3.3.5.2 step 9, audited as refused with the
    principal), and the sessions already signed in with one end (audit `session-revoked`, the
    connection closes). A user who keeps the account needs a new certificate from the
    certificate service (Kerberos); certificates issued after the revocation sign in, the
    revoked one stays refused.
  - Fail closed: a node that cannot read the store keeps the revocations it loaded last (none
    is lifted); the directory trait has no default for the check, so no wrapper of it can pass
    a revoked certificate.
  - No four-eyes rule (SRV-SR-44) for it: it only takes access away, and waiting for a second
    administrator would keep a stolen certificate usable. Audited as
    `admin-certificates-revoked` with the administrator, the address and the time.
  - Not offered: revoking a single certificate by its serial number (the service keeps no
    inventory of what it issued; revoking all of an address is what a lost device needs),
    and CRL or OCSP (only this server trusts its user CA; the revocation lives where the
    certificates are checked). Revoking the users of the configuration file works the same way
    when a store is configured; without a store, rotate the user CA.
  - Frameworks: see "Certificate revocation against the security frameworks".
- **SRV-SR-47** Kerberos inside TLS is bound to the TLS channel where the protocol allows it.
  - Threat: a Kerberos token for `HTTP/<host>` taken from one TLS connection (or relayed by
    a party that ends TLS with the client) and replayed in another. Kerberos itself only
    binds the token to the service principal, not to the channel. The replay cache and the
    short authenticator lifetime narrow the window but do not close it for a relaying
    party.
  - Evaluation:
    - **HTTP Negotiate** (certificate service of TLS-DSK, group expansion, address book
      files): GSS channel bindings with `tls-server-end-point` (RFC 5929 §4). The binding is
      the hash of the listener's certificate, with the hash of its signature algorithm and
      SHA-256 for MD5/SHA-1 (§4.1). It works with TLS 1.2 and 1.3. `tls-unique` is
      undefined for TLS 1.3 and unsafe without the extended master secret (RFC 9266 §1).
      `tls-exporter` is not used by HTTP Negotiate clients (inference).
    - **SIP (MS-SIPAE Kerberos):** the protocol defines no channel binding. Each message is
      signed under the security association instead, with GSS_GetMIC and a sequence number
      (SRV-SR-46/14).
    - **TLS-DSK:** it authenticates inside the TLS connection by design.
  - Behaviour:
    - The server passes the binding to `gss_accept_sec_context` for every HTTP Negotiate
      token. A token bound to another channel fails in the mechanism (GSS_S_BAD_BINDINGS)
      and gets 401.
    - `[autodiscover] kerberos_channel_binding`:
      - `verify` (default): a token without bindings is still taken.
      - `require`: such a token is refused too. The context must carry
        GSS_C_CHANNEL_BOUND_FLAG (MIT krb5 1.19 and later).
    - The start fails with `require` when the certificate's algorithm has no defined hash
      (Ed25519, RSASSA-PSS). With `verify` the server warns and runs without binding.
  - Interoperability:
    - The CommSCraft Connect client does not send channel bindings yet, so `require` turns off its
      online address book search and the certificate service for it. Its offline address
      book still works.
    - Whether Microsoft's clients send them to this server is open.
    - Use `require` only where all clients bind.
  - Frameworks:
    - documented: RFC 5929 §4; RFC 2743 §1.1.6; RFC 4121 §4.1.1.2;
    - inference: BSI Grundschutz++ DEV.3.1 (Replay-Angriffe, catalogue of 2026-12-18);
      NIST SP 800-53 IA-2(8) (replay-resistant authentication) and SC-23 (session
      authenticity); IEC 62443-3-3 SR 3.1.
- **SRV-SR-46** A SIP response changes state only if it answers the request it claims to
  answer, from the party that request went to.
  - **Invariant:** a response is matched to one of our client transactions by:
    - the top Via branch (RFC 3261 §17.1.3);
    - the connection the request was sent on;
    - the request's Call-ID and CSeq number and method (§8.2.6.2: a response copies them).

    The answer to our CANCEL of a forwarded INVITE has the same number, with method CANCEL.
    A response that fails any of these is dropped. It changes no transaction, delivery,
    roster or dialog, and the request stays pending until its own answer or timeout.
  - **Where:**
    - the proxy, for forwarded requests on the right connection;
    - the conferencing, for chat forwards with their IMDN and for persistent chat INFOs: the
      transaction key is stored with each pending request.
  - **Owner:** every component that sends requests has its own branch prefix after the magic
    cookie (`z9hG4bK` + `px` proxy, `cf` conferencing, `ps` presence, `rg` registrar, `co`
    core; RFC 3261 §8.1.1.7). A response is handed only to the component its branch names.
    - Before, the proxy's random branches could start like the conferencing's prefix (1 in
      256). The conferencing then took the answer and dropped it, and a first IM was lost
      without a trace.
    - Answers to the server's own NOTIFYs (presence, registrar, core) end at once: nothing
      waits for them.
  - **Visible:** a dropped response is counted by method class (INVITE, other) and reason
    (`commscraft_sip_responses_dropped_total`, labels `method` and `reason`: `not_ours`,
    `no_transaction`, `other_connection`, `other_transaction`, `after_final`, `no_caller`,
    `unauthenticated`).
    - Answers after the caller has gone count as `no_transaction`.
    - A rising INVITE count is worth an alert: it means answers that do not reach their
      callers.
  - **Identity:**
    - From a client connection, the response must verify against that connection's
      security association (signature, replay counter, or for a transport-authenticated
      connection the To address). For the conferencing, the authenticated user must also be
      the request's recipient. That last check is defence in depth: the signature already
      covers Call-ID, CSeq and To, and the client does not learn another participant's
      dialog.
    - From another node, the response must come over the link of the recipient's home node
      (SRV-SR-39).
  - **Failover:** a request that is answered by nobody (node or endpoint gone) still ends by
    its timeout (408 to the sender), as before.
  - **Frameworks:**
    - documented: RFC 3261 §8.2.6.2, §16.7, §17.1.3;
    - inference: IEC 62443-3-3 SR 3.5 (input validation) and SR 3.1 (communication
      integrity); NIST SP 800-53 SC-23 (session authenticity) and SI-10; BSI Grundschutz++
      DEV.2.6.1 (Eingabevalidierung) and DEV.3.1 (Replay-Angriffe), catalogue of 2026-12-18.
- **SRV-SR-45** The audit chain (SRV-SR-14) is anchored outside the log host, and failures of
  the audit output are handled.
  - Threat model:
    - an attacker who can change or delete the log on the node (files, journal) and also the
      state file. They can recompute an unkeyed chain, insert, change, remove lines or cut off
      the end;
    - out of scope: an attacker who also holds the node's database credentials and rewrites
      the anchors. Against that, the copy in the SIEM (OPS.1.1.5.A3) and the database's own
      logging apply.
  - Anchors: every minute in which the chain moved, the node writes its state into the shared
    store, in the table `audit_anchors`:
    - its node ID (cluster node, else `server.fqdn`);
    - the run (the chain value of its `chain-start`);
    - the last sequence number and chain value.
    - Anchors are kept 400 days. With PostgreSQL the anchors live on other hosts. With SQLite
      they are on the same host and only help against changes of the log alone.
  - Verification: `commscraft-core --verify-audit <log|-> --anchors <config> [--node ID]`
    checks the chain and every anchor from the log's first line on. It finds:
    - a line that is not what its anchor says (`AnchorMismatch`; also a log rewritten with a
      consistent chain);
    - a log that ends before an anchored line (`Truncated`: the end was removed);
    - an anchored run that is missing (`MissingRun`);
    - a run that does not continue the previous one (`Gap`, SRV-SR-14).
    - The last minute before a cut (lines after the last anchor) is not covered. That is the
      bound of the method.
  - Failures:
    - Audit lines that cannot be written: counted (`commscraft_audit_write_failures`), noted
      on standard error once per 1000, and `commscraft_audit_failing` is set. `/readyz` then
      answers 503, so the load balancer takes the node out of service; `/livez` stays 200
      (NIST SP 800-53 AU-5).
    - A state file that cannot be written: counted (`commscraft_audit_state_failures`) and
      warned about once per 1000 (the next run would show a gap).
    - Anchors that cannot be stored: counted (`commscraft_audit_anchor_failures`), warned
      about once per outage, with a note when they are stored again.
  - Frameworks:
    - documented: BSI IT-Grundschutz OPS.1.1.5.A12 (protection of log data); NIST SP 800-53
      AU-5, AU-9, AU-10 and AU-11.
    - inference: ISO/IEC 27001:2022 A.8.15; IEC 62443-3-3 SR 2.8–2.10; DORA Art. 12.
- **SRV-SR-44** Four-eyes principle for listed administrator changes (SRV-SR-11).
  - Catalogue: `admin.dual_control`. Default: changes of users (`PUT`/`DELETE /v1/users/…`)
    and rooms (`PUT`/`DELETE /v1/rooms/…`). The emergency actions on the provider's keys
    (`oidc`, SRV-SR-42) can be added; they are left out by default because they must be fast
    and only take access away.
  - Workflow:
    - A change of the catalogue is stored in the shared store and answered with 202, an
      approval ID (128 random bits) and when it expires. It does not take effect.
    - A second administrator with the change's role approves it
      (`POST /v1/approvals/<id>/approve`). Only then is it carried out, as the requester's
      change and with the same checks as a direct one.
    - `GET /v1/approvals` (role `read`) shows what waits, with the full request.
    - `POST /v1/approvals/<id>/reject`: another administrator with the role rejects it, or the
      requester withdraws it.
  - Refused, and recorded with the reason:
    - approval by the requester (`self`);
    - approval by an administrator without the change's role (`role`);
    - approval after `admin.approval_ttl_seconds` (default 1 h, 300 … 86 400 s; `expired`).
  - Identities: every administrator needs a name and a certificate of their own. Each role
    of the catalogue needs none or at least two administrators; otherwise the server does not
    start.
  - Atomicity: a decision takes the stored change with one `DELETE … RETURNING`. Of two
    administrators who decide at once, one gets it (409 for the other), on any node of the pool.
  - Budget: at most 1000 changes wait in the pool (429 beyond), each request at most 64 KiB.
    Expired ones are removed.
  - Audit (SRV-SR-29): `admin-approval-requested`, `-granted`, `-rejected` and `-refused`,
    besides the change's own record.
  - `dual_control = []` turns the principle off. That is a deviation, to be documented by the
    operator.
  - Frameworks (documented):
    - BSI IT-Grundschutz ORP.4.A24 and OPS.1.1.2.A17 (both H);
    - NIST SP 800-53 AC-3(2) and CM-5(4) Dual Authorization, and AC-5 Separation of Duties.
  - Frameworks (inference, still to be checked against the texts): IEC 62443-3-3 SR 2.1 RE 4
    (dual approval), ISO/IEC 27001:2022 A.5.3, ENS op.acc.3.
  - Shutdown and draining end every connection within these deadlines.
  - (BSI IT-Grundschutz APP.3.2/NET.1.1, NIST SP 800-53 SC-5/SC-10/AC-12, IEC 62443-3-3 SR 7.1,
    CIS IG3 Control 13, ISO/IEC 27001 A.8.20.)
- **SRV-SR-40** Presence stays within budgets per user, per dialog and per publisher, also
  for sessions that live for days.
  - Per publisher:
    - at most `max_publication` bytes per publication and `max_publisher` bytes in all;
    - at most 512 instances, however small;
    - at most 64 containers.
    - Beyond that the request gets `413`.
  - Per endpoint: one self and one contact list dialog, and 32 category dialogs.
  - Per user: at most 272 subscription dialogs over all endpoints. The registrar bounds the
    endpoints as well, but this limit holds on its own. The oldest dialog ends.
  - Per subscription: at most 1000 resources.
  - Subscriber lists:
    - at most 5000 entries per list;
    - a user enters at most `max_contacts` (1000) lists;
    - lists are kept in memory and only grow until a restart, so the limit counts the lists
      a user entered since the start.
  - At most 10 000 subscriber-list additions wait for other nodes.
  - Every tick:
    - expired dialogs and publications go;
    - users nobody needs any more go (no publication, no subscriber list, default containers,
      nobody watching and no dialog of their own);
    - on a node without a cluster, the queues for other nodes are emptied.
  - Usage is exported as gauges: `commscraft_presence_publishers`, `_instances`, `_dialogs`,
    `_subscriber_entries`. Refusals are counted in `commscraft_presence_budget_refusals`.
  - (BSI IT-Grundschutz APP.4.3/SYS.1.1, NIST SP 800-53 SC-5/SC-6/SI-10, IEC 62443-3-3 SR 7.1/SR 7.2,
    CIS IG3 Control 13.)
- **SRV-SR-39** Object authorization of cluster messages. A node certificate (SRV-SR-21/37)
  proves which node sent a message. The node may speak only for the users at home on it and
  for its own rooms, as the receiver's partition map has it when the message arrives.
  - Proxied requests asserting another node's user, or a user at home on the receiver, get a
    `403` over the link.
  - Answers to conference or chat requests count only from the recipient's home node.
  - Presence, subscriber additions and room rosters about users at home elsewhere are
    dropped (from a roster, only the foreign users are left out).
  - Every refusal is audited (`peer-refused`) and counted (`commscraft_peer_refusals`).
  - After a partition moves, only the new home is believed.
  - Store hints (`RoomsChanged`, `UsersChanged`) carry no state; the receiver reads the store.
  - The trust boundaries are listed in `docs/architecture/cluster-protocol.md`.
  - (BSI IT-Grundschutz APP.4.3/NET.1.1, NIST SP 800-53 AC-3/AC-4/SC-23/AU-12,
    IEC 62443-3-3 SR 2.1/SR 3.1, ISO/IEC 27001 A.8.3/A.8.20.)
- **SRV-SR-38** Security-relevant changes are confirmed only after the store committed them.
  - Covered: creating, changing or deleting a meeting (admission, presenters, options) and a
    manager's change of a persistent chat room (members, managers, presenters, visibility).
  - Each change gets a ticket. The answer to the user, and what goes to the user's endpoints,
    waits until the store task reports the commit.
  - If the store refuses or fails, or gives no answer within 60 s, or more than 4096 changes
    are waiting:
    - the user gets a `500 Server Internal Error` (no success, no partial body);
    - the state before the change comes back (the conference layer keeps the previous record:
      a new meeting is gone, a changed or deleted one is provisioned as before, a room gets its
      former role lists);
    - it is audited (`change-not-stored`) and counted (`commscraft_changes_not_stored`).
  - Dialogs that already ended still get their BYE.
  - Other nodes learn of a room change only from the store after the commit, so every node
    ends up at the stored state.
  - A confirmed change is committed (on PostgreSQL HA, synchronously replicated), so it
    survives restarts and fail-over.
  - (BSI IT-Grundschutz APP.4.3/CON.1, NIST SP 800-53 SI-10/SC-24/CP-10/AU-12,
    IEC 62443-3-3 SR 3.6/SR 7.4, DORA Art. 9, ISO 27001 A.8.13/A.8.16.)
- **SRV-SR-37** Node identities per workload, renewed in place.
  - In Kubernetes (the default `cluster.identity: csi`), every pod gets a private key of its
    own from the cert-manager CSI driver.
    - The key is made for that pod on its Kubernetes node, kept in memory and never in a
      Secret or the API server, so no other pod can read it.
    - The certificate names only that pod (the node id) and carries server and client
      authentication. A node accepts a peer only if the id it claims is named in its
      certificate (SRV-SR-21).
  - The layout with every node's key in one Secret is refused unless explicitly allowed for a
    migration.
  - A node takes a renewed certificate from its files while it runs (checked every 30 s), and
    only if it:
    - names the node;
    - chains to the cluster CA for both uses;
    - is valid now;
    - matches the key.
  - Anything else is refused with a warning and the current certificate stays. New handshakes
    use the new certificate, existing links keep theirs.
  - The issuer's clock a little ahead is no fault: cert-manager sets `notBefore` to its own
    time, often a second ahead of the node's. A renewal that becomes valid within 300 s is
    looked at again at the next check (the current certificate stays meanwhile) instead of
    being dropped until the files change again; at the start, when there is no other, such a
    certificate is taken with a warning and peers accept it from its `notBefore` on (the
    links are dialled again). Before, a pod whose certificate was a second ahead ended its
    start once and was restarted.
  - (BSI IT-Grundschutz CON.1.A4/APP.4.4.A5/SYS.1.6.A8, NIST SP 800-53 SC-12/SC-17/AC-6,
    IEC 62443-3-3 SR 1.2/SR 1.9, CIS Kubernetes Benchmark 5.4, ISO 27001 A.8.24.)
- **SRV-SR-36** Sender identities in group chat are bound to the authenticated user; routing
  information is a separate trust domain. The URI that stands for a participant's endpoint –
  in `Ms-Sender` of every forwarded conference message ([MS-CONFIM] 20250520 §2.2.2, §3.1.3.5.2)
  and as `msci:endpoint-uri` in the roster – is the server's GRUU of the authenticated user
  (`<aor>;opaque=user:epid:<instance>;gruu`, checked to belong to that user) or else the user's
  address; the client's Contact only routes requests to the endpoint and never names anybody.
  Across nodes: a conference request from another node counts only if that node is the
  asserted user's home node and From names that user; a persistent chat post (`ChatPost`) only
  from the author's home node, an accepted chat (`Chat`) only from the node that owns the room;
  anything else is dropped and audited (`chat-refused`). Locally the persistent chat author must
  be the signed-in user (SRV-SR-22). (BSI IT-Grundschutz APP.5.4/CON.10, NIST SP 800-53
  IA-2/SC-23/AU-10, IEC 62443-3-3 SR 2.12, ISO 27001 A.8.5.)
- **SRV-SR-35** Conference roles are decided once and kept: the initial policy (organizer,
  preset presenters of a meeting, autopromote; [MS-CONFPRO] 20250520 §2.2.1.2, p. 15) only
  applies where nobody decided. An authorized role change (a presenter for anyone but the
  organizer, a user about itself downwards, the organizer about itself either way; [MS-CONFBAS]
  §3.9) is kept for the conference's life – for a scheduled meeting for its current run – and
  wins on every further endpoint of the user and on every re-join, also after the user was
  removed; a further endpoint never raises a decided role, and only another authorized
  decision changes it. Every change is audited with who made it (`conference-control`). At
  most 4096 decisions per conference; a decision about a further user is refused rather than
  one forgotten. The conference lives on its owner node, so requests from other nodes meet
  the same decisions. (BSI IT-Grundschutz APP.5.4/ORP.4.A2, NIST SP 800-53 AC-3/AC-6/AU-12,
  IEC 62443-3-3 SR 2.1.)
- **SRV-SR-34** Account revocation on every node: a user an administrator disables, deletes or
  gives another principal loses every session and media permission on every node within a
  deadline. The store raises one directory revision in the transaction of every change of the
  users; each node reads it every `[store] directory_poll_seconds` (default 10) and at once when
  the change was made on it or another node announces it (cluster `UsersChanged`, protocol
  version 4; a node of version 3 relies on the poll). After each load the node ends the
  sessions the directory no longer allows: their SAs are removed at once (no further request
  is accepted), their registrations, subscriptions, dialogs and conference legs end and the
  connection closes (audit `session-revoked`); a WebSocket connection bound to an access token
  goes the same way. New sign-ins are refused by the directory as before. The node's relay
  frees the allocations of the revoked identities and refuses tokens carrying them for one
  token lifetime (MRAS tokens need no state, so a revocation must outlive them; a re-enabled
  user's tokens count again at once); more than 1 000 000 revoked identities at once refuse
  every token for one lifetime instead of forgetting one. Deadline: the poll interval plus one
  load, whether or not a cluster message arrives; a restart loads the users before the SIP
  listener opens. Store out: every read of the store waits at most 10 s (a connection that no
  longer answers counts as out, and the first failure is logged); the last loaded users stay valid for
  `directory_stale_seconds` (default 300) after the last answer, then the node fails closed –
  only the configuration file's users may sign in, the stored users' sessions are revoked,
  `commscraft_directory_stale` is 1 and the audit log says so – until the store answers again
  (availability trade-off: a longer value keeps users through a database failover, a shorter
  one bounds how long a revocation the node did not see can be outrun). (BSI IT-Grundschutz
  ORP.4.A2/A3, NIST SP 800-53 AC-2(3)/AC-12/IA-4, IEC 62443-3-3 SR 1.3, ISO/IEC 27001 A.5.18.)
- **SRV-SR-33** Standard TURN for CommSCraft Connect clients: the relay also serves TURN after RFC 8656
  (UDP, relayed UDP) on the MS-TURN listener, told apart per 5-tuple (a 5-tuple with an MS-TURN
  allocation keeps its raw data raw; otherwise a message in the RFC 5389 form is an RFC 8656
  request). `/.well-known/commscraft` announces `media.turn_rfc8656` (`[media] turn_rfc8656`,
  default on; off: neither announced nor served). With `[relay] tcp_port` set, the relay also
  serves RFC 8656 over TLS there (§3.1, for clients whose network blocks UDP): the server's
  certificate (it must name the relay's `host`), TLS 1.3/1.2; a TLS connection carries RFC 8656
  only (MS-TURN is not answered on it), cut only into STUN and ChannelData messages (anything
  else, more than one maximal message unframed, or no message within 10 s of the connection
  ends it), ChannelData to it padded to four (§12.5); at most 4096 connections, one write queue
  of 256 messages each (full: dropped), silence longer than the longest allocation lifetime
  plus a minute closes it, and its allocation ends with the connection. The same MRAS tokens are the long-term
  credentials, with SHA-256 only (RFC 8489 §9.2): the challenge offers PASSWORD-ALGORITHMS with
  SHA-256 alone and a nonce with the "obMatJos2" cookie (bid-down prevention), bound to the
  client's address and expiring; requests need MESSAGE-INTEGRITY-SHA256 with that algorithm
  list unchanged (SHA-1 integrity is challenged again, another algorithm is 400), answers are
  signed with it and carry FINGERPRINT. The MS-TURN peer policy (SRV-SR-25), the limits per
  user and in all, the permission cap and the bandwidth buckets apply unchanged; permissions
  last 300 s, channels 600 s (at most 16), and the allocation's lifetime is a hard expiry that
  only a Refresh extends (RFC 8656 §7.5, §9, §12). Send indications and ChannelData without a
  permission or binding, and peer packets without a permission, are dropped. The node's A/V MCU allocates its legs' relayed candidates with RFC 8656 too while it is on. (BSI
  IT-Grundschutz NET.1.1/APP.3.x, NIST SP 800-53 SC-7/SC-8/IA-5, IEC 62443-3-3 SR 1.5/5.2.)
- **SRV-SR-32** End-to-end media keys between CommSCraft Connect clients: `/.well-known/commscraft`
  announces `media.dtls_srtp` (`[media] dtls_srtp`, default on). Clients then offer DTLS-SRTP
  (RFC 5764; SRTP with AEAD_AES_128/256_GCM, RFC 7714) beside the SDES key, and two CommSCraft Connect
  clients key their SRTP with a DTLS handshake on the media path, checked against the SHA-256
  certificate fingerprint in the SDP (RFC 8122). The SRTP keys then never appear in SIP, so
  neither the server, its logs, its store nor anyone who reads signalling sees them (BSI
  IT-Grundschutz CON.1, NIST SP 800-53 SC-8/SC-12, IEC 62443-3-3 SR 4.1). The relay forwards
  DTLS like any other datagram. Off: the member is left out and clients keep SDES. The server
  does not change SDP; the fingerprint's integrity rests on the TLS-protected signalling
  (inference: RFC 8122 §5 / RFC 8842 – an identity assertion is not used).

## Post-quantum cryptography

Owner rule: always the strongest post-quantum protection available, and every choice written
down. Where a mechanism is still classical, the gap and its deadline are named.

| Where | What the server uses | Post-quantum status |
|---|---|---|
| SIP over TLS, HTTPS, WebSocket, edge tunnels, PostgreSQL, LDAP, SIEM (`tls.rs`, `core-store::tls_provider`, SRV-SR-01) | TLS 1.3 group SecP384r1MLKEM1024, then secp384r1; nothing under 384 bits | Hybrid ML-KEM-1024 with the CommSCraft Connect client and with peers that offer it; secp384r1 with peers that do not (PostgreSQL 17 names one curve, `ssl_ecdh_curve`: it must be `secp384r1`) |
| A/V MCU legs of CommSCraft Connect clients (SRV-SR-51) | DTLS 1.3 with SecP384r1MLKEM1024 first, SRTP AEAD_AES_256_GCM | Hybrid ML-KEM-1024 per leg, keys agreed on the media path and not in the signalling; AES-256 (**inference**: 128-bit margin against Grover's search) |
| A/V MCU legs of clients without DTLS (SRV-SR-50) | SDES `AEAD_AES_256_GCM` where the client offers it, keyed over the TLS above | Post-quantum key transport per TLS hop |
| A/V MCU legs of Skype for Business clients | SDES `AES_CM_128_HMAC_SHA1_80` | Classical; the only suite those clients take |
| Calls between CommSCraft Connect clients with DTLS-SRTP (SRV-SR-32, SRV-SR-51) | DTLS 1.3 with SecP384r1MLKEM1024 first (client 1.9.7 and later) | Hybrid ML-KEM-1024 between the two clients; the server relays only the fingerprints. Older clients negotiate a classical group |
| Application sharing MCU legs (SRV-SR-57) | As the A/V MCU legs: DTLS 1.3 with SecP384r1MLKEM1024 first, else SDES over the TLS above; SFrame in end-to-end meetings | Hybrid ML-KEM-1024 per leg with CommSCraft Connect; post-quantum end to end among the members in end-to-end meetings |
| End-to-end meetings (SRV-SR-53 … SRV-SR-55) | MLS with the client's suite: hybrid ML-KEM-1024 + P-384 key exchange, composite ML-DSA-87/ECDSA P-384 signatures, AES-256-GCM; the Core key is composite ML-DSA-87/ECDSA P-384 | Post-quantum end to end among the members; the Core never holds a meeting key |
| Media relay (SRV-SR-33) | TURN with SHA-256 integrity | Integrity only, no secrecy needed; the media inside are SRTP |

**Deadline (documented):** CCN-STIC 807 (November 2026, §6) allows classical asymmetric
mechanisms in ENS category ALTA only until 31 December 2027; from then on only "Recommended"
mechanisms, all of them quantum resistant (§2). Symmetric ciphers and MACs must be
Recommended now; HMAC-SHA-1 is only "Legacy" (§3.7).

## End-to-end meetings against the security frameworks

Checked before the build (SRV-SR-53 … SRV-SR-55); the client's side is its SR-98 … SR-104
with its evidence E2-01 … E2-39.

| Requirement | Measure | How it is secured |
|---|---|---|
| MST VK.2.2.01 footnote 23, VK.2.5.01 b (documented): "end to end" is questionable where the provider can know the keys; users must know which connections are end to end | The Core issues credentials but never holds a meeting key; members pin each other's keys and compare safety numbers; the meeting is end to end only among its members and says so | `core-frontend::the_signed_in_user_gets_a_member_credential_for_itself`, `core-conf::tests::e2ee::*`; the client's SR-100, SR-103 |
| NIST IA-2, IA-5 (control titles). IEC 62443-3-3 SR 1.2 (inference). ENS op.acc.5 (inference) | Credentials only for the authenticated address, with proof of possession, seven days | `core-frontend::the_signed_in_user_gets_a_member_credential_for_itself` |
| NIST SC-12, SC-13 (High, documented). BSI TR-02102-1 §B.1.1 Table B.1 (documented): HKDF. CCN-STIC 807 §2, §6 (documented): Recommended, quantum-resistant mechanisms | Root from the OS random source, composite ML-DSA-87/ECDSA P-384 key by HKDF-SHA384, file mode checked, at most three older keys | `admin::tests::an_e2ee_root_is_new_private_and_random`, `config::tests::e2ee_keys_are_private_roots` |
| NIST AU-2, AU-9 (control titles). ENS op.exp.8 (inference) | Issued and refused credentials audited and counted; never key or credential | `core-frontend::the_signed_in_user_gets_a_member_credential_for_itself` |
| NIST AC-3 (control title). RFC 9420 §16.3 (documented): the delivery service orders and routes | Only admitted focus endpoints, one member endpoint per user, one commit per epoch, removal on leaving | `core-conf::tests::e2ee::the_focus_delivers_the_group_and_removes_who_leaves`, `core-conf::tests::e2ee::a_users_newer_endpoint_replaces_the_older_one` |
| NIST SI-10, SC-5 (High, documented). IEC 62443-3-3 SR 3.5, SR 7.1 (inference) | Messages at most 960 KiB, larger ones in parts (SRV-SR-62), decoded by the bounded wire format, 100 members | `core-conf::tests::e2ee::the_focus_delivers_the_group_and_removes_who_leaves`; fuzz target `conf` |
| draft-ietf-avtcore-rtp-sframe-03 §6 (documented): no plaintext fallback. NIST SC-8(1) (High, documented) | SFrame answered only with the unit; re-offers keep it; SFrame and plain legs never cross | `avmcu::tests::end_to_end_audio_is_forwarded_only_between_members`, `avmcu::tests::sframe_legs_forward_only_among_themselves` |
| draft-ietf-avtcore-rtp-sframe-03 §9.1, §9.4 (documented): headers hop by hop. ENS mp.com.2, mp.com.3 (documented) | SRTP with Cryptex on every leg (SRV-SR-49, SRV-SR-51) | The SRV-SR-49 tests |
| NIST CM-7 (High, documented). MST VK.2.2.08 (documented) | `[e2ee] enabled = false` switches it off | `config::tests::e2ee_keys_are_private_roots` |
| draft-ietf-avtcore-rtp-sframe-03 §6 (documented). NIST SC-8(1) (High, documented) | SFrame video only with SFrame audio and the other way round (else 488); SFrame video forwarded as ciphertext to SFrame legs only | `avmcu::tests::end_to_end_video_reaches_only_members` |
| RFC 9626 §4 (documented): switches are SRTP peers, read the frame marking but not the payload. ENS mp.com.3 (documented) | The unit forwards by the sender's Frame Marking (start, end, I bit), never decrypts; Cryptex hides it on the network | `avmcu::tests::end_to_end_video_reaches_only_members`; the client's SR-104 tests |
| draft-ietf-avtcore-rtp-sframe-03 §9.3, §9.4 (documented): exposed metadata, no trust in it | A forged I bit can only make a member ask for a key frame again: the member judges key frames by the decrypted picture (client SR-104) | The client's `media::e2ee_video_passes_a_unit_without_keys` |
| RFC 6464 §3 (documented) | The switch hears an SFrame leg by its audio level, mapped to mean square energy | `core-avmcu::tests::audio_levels_on_the_energy_scale` |
| draft-ietf-avtcore-rtp-sframe-03 §6 (documented). NIST SC-8(1) (High, documented). MST VK.2.2.01 footnote 23 (documented) | Shared screens of end-to-end meetings are SFrame (SRV-SR-57): forwarded as ciphertext to SFrame viewers only, never to a viewer without the keys | `avmcu::tests::an_end_to_end_shared_screen_reaches_only_members`; the client's SR-104 tests |

## Meeting content of end-to-end meetings against the security frameworks

Checked before the build (SRV-SR-61); the client's side is its SR-106 with its evidence
E2-40 … E2-44.

| Requirement | Measure | How it is secured |
|---|---|---|
| RFC 9420 §6 (documented): application messages as PrivateMessage. MST VK.2.2.01 footnote 23 (documented): no key at the provider. NIST SC-8(1) (High, documented) | The Core runs no content server for end-to-end meetings and never sees the content: it forwards the members' PrivateMessages unread, keeps and logs nothing of them | `core-conf::tests::e2ee::content_goes_to_the_members_within_an_allowance` |
| NIST AC-3 (control title). RFC 9420 §16.3 (documented): the delivery service routes | Only members' content goes on, to members only, on the current epoch; another epoch's goes back to its sender | `core-conf::tests::e2ee::content_goes_to_the_members_within_an_allowance` |
| NIST SC-5 (High, documented). IEC 62443-3-3 SR 7.1 (inference). RFC 3261 §21.5.4, p. 191 (documented) | Messages within 960 KiB; a token bucket per member (1 MiB and 40 messages a second, bursts about 18.8 MiB – a padded snapshot of a full board twice – and 400), beyond it 503 with Retry-After (the seconds until it holds the message) and nothing forwarded, not refilled by leaving and coming back; at most 32 members, so a conference's content stays bounded; nothing back to a non-member | `core-conf::tests::e2ee::content_goes_to_the_members_within_an_allowance`, `core-conf::e2ee::allowance_tests::the_wait_is_what_the_allowance_lacks`; fuzz target `conf` |
| NIST AU-2, AU-9 (control titles) | Never the content in logs or the audit: the service logs no delivery-service message | Named here |

## Delivery-service messages in parts against the security frameworks

Checked before the build (SRV-SR-62); the client's side is its SR-108.

| Requirement | Measure | How it is secured |
|---|---|---|
| NIST SC-5 (High, documented: denial of service). IEC 62443-3-3 SR 7.1 (inference). BSI APP.5.4 (inference) | Parts only from the committer, put together within five parts and 4 MiB, one message a group at a time, dropped after 60 seconds or when a part of another message comes | `core-conf::tests::e2ee::large_messages_go_in_parts_both_ways`; the library's `e2ee::wire::tests::hostile_parts_are_refused` |
| NIST SC-5 (High, documented). CLAUDE.md (bounded size and count of network input) | No amplification beyond an honest member's: a KeyPackage at most 32 KiB, a commit at most 64 KiB plus 32 KiB per member added and at most 32 added, a welcome at most 64 KiB plus 24 KiB per member after it (413 beyond) | `core-conf::tests::e2ee::large_messages_go_in_parts_both_ways`; the library's `e2ee::wire::tests::hostile_parts_are_refused` |
| NIST AC-3 (control title). RFC 9420 §16.3 (documented: the delivery service routes) | Parts only from the committer's own endpoint (403 else); nothing goes on before the message is whole, and then only under the rules of a single message (commit on the current epoch, welcome only with it) | `core-conf::tests::e2ee::large_messages_go_in_parts_both_ways` |
| NIST SC-5 (inference). SRV-SR-61 | Content never in parts (400), so its allowance counts every content message as it came | `core-conf::tests::e2ee::large_messages_go_in_parts_both_ways` |
| NIST SI-10 (High, documented). BSI CON.8.A5 (documented) | A part decodes by the library's bounded framing (count 2 … 5, index below count, data not empty and at most a part's size, nothing after it); a broken one is refused (400) | `core-conf::tests::e2ee::large_messages_go_in_parts_both_ways` |
| NIST AU-2, AU-9 (control titles) | Parts are as unread as single messages: nothing of them is logged | Named here |

## Certificate revocation against the security frameworks

Checked before the build (SRV-SR-67).

| Requirement | Measure | How it is secured |
|---|---|---|
| NIST SP 800-53 Rev. 5 IA-5(2) (High baseline; PKI-based authentication, certificate status checked – control text, mapping inference). IEC 62443-3-3 SR 1.9 (strength of public key authentication, revocation status – inference) | Every TLS-DSK sign-in checks the certificate's issue time against the revocation of its address; signed-in sessions with such a certificate end | `core-frontend` `tls_dsk_sign_in::a_revoked_certificate_gets_403_and_a_new_one_signs_in`, `revoking_the_certificate_ends_the_session`; `commscraft-core` `config::tests::revoked_certificates_are_those_issued_until_the_revocation` |
| BSI IT-Grundschutz ORP.4.A2 (Einrichtung, Änderung und Entzug von Berechtigungen; Kompendium 2023, title documented). CIS Controls v8.1 6.2 (access revoking process). ENS Alta op.acc.5 (authentication mechanism – inference) | An administrator revokes an address's certificates through the admin API at once, on every node within the directory's deadline, without waiting for a second administrator | `core-web` `admin::tests::certificates_are_revoked_by_the_users_role`; `core-store` `tests::certificate_revocations_keep_the_latest_time` |
| NIST AC-3, SC-24 (control titles: access enforcement, fail in known state) | Store out: the last revocations stay; the directory check has no default, so every wrapper passes it on | `core-auth` trait without default (compile-time); SRV-SR-34 tests |
| NIST AU-2, AU-3 (control titles) | The revocation is audited with administrator, address and time; refused sign-ins and ended sessions as before | `core-web` `admin::tests::certificates_are_revoked_by_the_users_role` |

## Pod security against the security frameworks

Checked before the build (SRV-SR-66).

| Requirement | Measure | How it is secured |
|---|---|---|
| Kubernetes Pod Security Standards, profile "restricted" (documented) | Every field the profile checks, in every variant | `tools/check-pod-security.sh` (admission dry run, CI job `chart`); lab namespace enforcing "restricted" |
| OpenShift SCC `restricted-v2` (documented: arbitrary UID from the namespace's range, capabilities dropped, no privilege escalation, runtime seccomp profile) | No UID or group in the defaults; image for any UID in group 0 | Variant with OpenShift's UID and fsGroup in the check; lab pods as UID 1000680000, group 0 |
| NIST SP 800-190 §4.4 (documented: run containers with a read-only root file system, as non-root, with minimal privileges). NIST SP 800-53 AC-6, CM-7 (High, control titles: least privilege, least functionality) | Read-only root, non-root, no capabilities, no shell or package manager in the image | As above; image build (`deploy/container/Containerfile`) |
| BSI SYS.1.6 (containerisation), APP.4.4 (Kubernetes) (inference: Bausteine named, requirements not mapped here). CIS Kubernetes Benchmark §5.2 (inference: policies against privileged and host-sharing pods). IEC 62443-3-3 SR 7.7 (inference: least functionality). ENS op.exp.2 (inference: security configuration) | As above | As above |

## Mandatory access control against the security frameworks

Checked before the build (SRV-SR-63).

| Requirement | Measure | How it is secured |
|---|---|---|
| BSI SYS.1.3.A10 (S, documented: services protected by an individual security architecture, e.g. AppArmor or SELinux) | Own SELinux domain or AppArmor profile, enforcing, installed and loaded by the package | `packages` workflow: `install-test.sh` (module in the store, profile parses), job `confined` (`confined-test.sh`) |
| BSI SYS.1.3.A16 (H, documented: system calls limited for exposed services; profiles reviewed and new ones written where needed) | A profile of its own instead of an unconfined service; the unit's system call filter (`@system-service` without `@privileged @resources`) stays | Job `confined`: no denial while the server works, a world-readable file outside its paths denied |
| NIST AC-6, CM-7 (control titles: least privilege, least functionality); SC-39 (High, documented: process isolation) | Only the server's own files, sockets and ports; no programs, ptrace or capability beyond binding port 443 | Job `confined` |
| NIST AC-3 (control title) | The policy decides independently of the file modes: a file anyone may read under the modes stays closed to the domain | Job `confined`: a world-readable file outside its paths denied in the domain or profile, the denial logged |
| NIST SI-4 (control title) | Denials go to the audit log or the kernel log, which the SIEM collects | Named here; `deploy/README.md` |
| IEC 62443-3-3 SR 5.4, IEC 62443-4-2 CR 7.7 (inference: application partitioning, least functionality). ENS op.exp.2 (inference: security configuration). CIS Controls v8.1 4.1 (inference: secure configuration process) | Confinement shipped enforcing, no step for the operator | Job `confined` |

## SIEM forwarding against the security frameworks

Checked before the build (SRV-SR-64).

| Requirement | Measure | How it is secured |
|---|---|---|
| BSI OPS.1.1.5.A6 (S, documented: security-relevant log data stored centrally), DER.1.A11 (S, title) | Every log line to the operator's collector, the journal stays the complete copy | `syslog::tests::lines_reach_the_collector_over_mutual_tls`; lab test with rsyslog |
| BSI OPS.1.1.5.A12 (H, documented: log data encrypted in transit, stored logs signed). NIST SC-8, SC-8(1) (High, control titles) | TLS 1.3 preferred, TR-02102-2 profile, hybrid post-quantum groups first; the hash chain travels in every line (integrity of the stored copy; a signature of the stored copy is the SIEM's) | `syslog::tests::lines_reach_the_collector_over_mutual_tls`; lab: TLS 1.3, AES-256-GCM, SecP384r1MLKEM1024 |
| NIST IA-3 (High, control title: device identification and authentication). RFC 5425 §4.2.1 (documented) | The collector's certificate from the configured CA and for the configured host; the node's client certificate always (configuration refused without it) | `syslog::tests::a_collector_of_another_ca_gets_nothing`, `config::tests::the_syslog_section_is_checked` |
| NIST AU-9(2) (High, documented: audit records stored on a physically different system) | The copy on the collector; `--verify-audit` checks it there | Lab: the collector's copy verifies, the run linked |
| NIST AU-5, AU-5(1), AU-5(2) (High, control titles: response to audit logging failures, alerts) | The collector away or slow never stops the service; dropped lines counted (`commscraft_syslog_dropped`), `commscraft_syslog_connected`, a warning at every loss and once a minute for drops; the local journal unaffected | `syslog::tests::a_lost_connection_sends_again_what_was_not_confirmed`, `the_end_of_the_run_sends_the_queue_and_closes`; lab: collector restarted, no line lost |
| BSI OPS.1.1.5.A13 (H, documented: highly available logging infrastructure) | A collector name with several addresses is tried address by address, each with its own timeout; the queue bridges an outage | Named here (the infrastructure is the operator's) |
| CLAUDE.md (never log secrets), SRV-SR-10 | Only the journal's lines; no key, token or TLS secret | `syslog::tests::lines_reach_the_collector_over_mutual_tls` (the bytes are the lines) |
| IEC 62443-3-3 SR 6.1, SR 2.8 (inference: audit log accessibility, auditable events). ENS op.exp.8 (inference: activity logging). CIS Controls v8.1 8.9 (inference: centralize audit logs) | As above | As above |

## Backup and restore against the security frameworks

Checked before the drill (SRV-SR-65).

| Requirement | Measure | How it is secured |
|---|---|---|
| BSI CON.3.A2, A5 (B, titles: procedures, regular backup). NIST CP-9 (High, control title: system backup). CIS Controls v8.1 11.2 (inference: automated backups). IEC 62443-3-3 SR 7.3 (inference: control system backup) | WAL archive, full and incremental base backups, the node's state; the procedure in the operations handbook | `docs/operations/operations.md` "Backup"; lab drill 2026-12-28 |
| BSI CON.3.A15 (B, title: regular testing of backups). NIST CP-9(1) (High, control enhancement title: testing for reliability and integrity), CP-4 (High, title: contingency plan testing). CIS 11.5 (inference). ENS op.cont.3 (inference: periodic tests of continuity) | Restore practised for lost data and for a lost cluster; `pg_verifybackup`, `pg_amcheck`, sign-in test, `--verify-audit` | Lab drill with measured times (operations handbook) |
| NIST CP-10, CP-10(2) (High, control titles: system recovery and reconstitution, transaction recovery). IEC 62443-3-3 SR 7.4 (inference: control system recovery and reconstitution) | Point-in-time recovery to a chosen time; every committed transaction back after the loss of the cluster | Lab drill (operations handbook, "Measured") |
| BSI CON.3.A13 (H, title: cryptographic procedures for backups), CON.3.A14 (B, title: protection of backups). NIST CP-9(8) (High, enhancement title: cryptographic protection). CIS 11.3 (inference: protect recovery data), 11.4 (inference: an isolated instance of recovery data). ENS mp.info.6 (inference: backups) | AES-256 or a hybrid post-quantum public-key scheme; the chat key in an archive of its own; keys only with the protection of the keys; one copy the pool cannot change or delete | `core-store` `rooms_and_sealed_chats_are_stored` (another key opens nothing, SRV-SR-16); operations handbook |
| NIST CP-9(3) (High, enhancement title: separate storage for critical information). BSI CON.3.A12 (B, title: secure storage of backup media) | The chat key and the other keys in a backup of their own | Operations handbook (operator's storage) |
| NIST AU-9 (High, title: protection of audit information). BSI OPS.1.1.5.A12 (H) | A restore of an older chain state is visible as one gap in the journal or the SIEM's copy | `commscraft-core-audit` `tests::a_restored_older_state_shows_as_one_gap`; lab: one `Gap` with the backup's state, none with the kept one |

## Application sharing against the security frameworks

Checked before the build (SRV-SR-57).

| Requirement | Measure | How it is secured |
|---|---|---|
| MST VK.2.2.05 (documented): a reliable choice of what is shared (desktop, window …) | The client picks the screen or window in the desktop's own dialog (the screen cast portal); the MCU forwards only that stream | The client's sharing tests; the MCU never reads the picture (`avmcu::tests::a_shared_screen_reaches_the_viewers`) |
| MST VK.2.5.04 (documented): no unauthorised participation. NIST AC-3 (control title). ENS op.acc.2 (inference) | Only admitted members from their own focus endpoint share or view; the lobby gets 403 | `core-conf::av_tests::sharing_offers_are_checked_and_kept_apart_from_audio` |
| NIST AC-6 (High, documented: least privilege). IEC 62443-3-3 SR 2.1 (inference). [MS-CONFAS] §3.3.5.7.2 (documented) | Attendees do not share (403, 21002); a sharer made attendee stops sharing; one sharer per conference | `core-conf::av_tests::one_sharer_shares_its_screen_to_the_viewers` |
| NIST SC-8(1) (High, documented). BSI TR-02102-1 (documented: AEAD, ECDHE). CCN-STIC 807 §2 (documented) | SRTP only, DTLS 1.3 with the hybrid post-quantum group where offered; re-offers keep encryption and role | `avmcu::tests::a_shared_screen_reaches_the_viewers`; the SRV-SR-51 tests |
| draft-ietf-avtcore-rtp-sframe-03 §6, §9.1 (documented). MST VK.2.2.01 footnote 23 (documented) | End-to-end screens as SFrame, forwarded without keys, apart from plain legs | `avmcu::tests::an_end_to_end_shared_screen_reaches_only_members` |
| NIST SI-10, SC-5 (High, documented). IEC 62443-3-3 SR 3.5, SR 7.1 (inference) | Offers bounded as A/V offers (64 KiB on the link), the role parsed from one line, legs bounded | `core-conf::av_tests::sharing_offers_are_checked_and_kept_apart_from_audio`; fuzz target `conf` |
| NIST AU-2 (control title). ENS op.exp.8 (inference) | Sharing, viewing, refusals, replaced sharers and ended sharing audited, never content or keys | `core-conf::av_tests::one_sharer_shares_its_screen_to_the_viewers` |
| NIST SC-7 (High, documented). DORA RTS 2024/1774 (inference: resilience) | Media nodes: sharing legs only to nodes of protocol version 6 (503 else); a lost node ends them like A/V legs | `medialink::tests::sharing_legs_go_to_the_sharing_mcu_of_a_new_enough_node` |

## Quality reports against the security frameworks

Checked before the build (SRV-SR-58).

| Requirement | Measure | How it is secured |
|---|---|---|
| GDPR Art. 5(1)(c) (documented: data minimisation). BSI CON.2 (inference). ENS op.exp.8 (inference) | Only figures and stars are kept, as counts and histograms; no URI, address, device or feedback text | `core-qoe::tests::the_clients_report_gives_its_figures`, `core-qoe::tests::the_totals_count_figures_and_stars`, `admin::tests::status_and_metrics_carry_no_identities` |
| NIST IA-2, AC-3 (control titles). [MS-QoE] §3.2 (documented: 401) | Only signed-in users; a report or rating naming another sender gets 401 | `core-qoe::tests::reports_are_refused_with_the_codes_of_the_specification`, `client_sign_in::the_client_reports_call_quality_to_the_announced_service` |
| NIST SI-10, SC-5 (High, documented). IEC 62443-3-3 SR 3.5, SR 7.1 (inference). [MS-QoE] §3.2 (documented: 400, 413, 415, 606) | 64 KiB, one content type, bounded XML without entities, invalid figures refused, 16 streams counted; 30 per user and ten minutes, the rest answered but not counted or audited | `core-qoe::tests::reports_are_refused_with_the_codes_of_the_specification`, `core-qoe::tests::a_report_counts_a_bounded_number_of_streams`, `core-qoe::tests::each_user_has_a_budget_per_window`, `client_sign_in::the_client_reports_call_quality_to_the_announced_service`; fuzz target `qoe` |
| NIST AU-2 (control title). BSI OPS.1.1.5 (inference: logging) | Refused reports audited with user and code, never their content | `client_sign_in::the_client_reports_call_quality_to_the_announced_service` |
| NIST SI-4 (control title: system monitoring). ISO/IEC 27001:2022 A.8.16 (inference: monitoring activities) | Jitter, loss and round trip of the calls as OpenMetrics histograms for the SIEM and monitoring | `admin::tests::status_and_metrics_carry_no_identities` |
| NIST CM-7 (High, documented) | Off by default; `[provisioning] quality_reports = true` switches the service on | `client_sign_in::the_client_reports_call_quality_to_the_announced_service` (without it: 501) |

## Web services through the edge against the security frameworks

Checked before the build (SRV-SR-60).

| Requirement | Measure | How it is secured |
|---|---|---|
| NIST SC-7, SC-7(5) (High, documented). ISO/IEC 27001:2022 A.8.22 (inference: segregation of networks). IEC 62443-3-3 SR 5.1, SR 5.2 (inference). ENS mp.com.1 (inference). BSI NET.1.1 (inference: DMZ) | Clients outside reach only the edge; the requests go inside only through the tunnel the front end opened; only the two address book paths, everything else 404 | `edge::tests::the_edge_carries_web_requests_and_gives_credit`, `edge::tests::web_requests_from_the_edge_flow_with_credit`; lab test from outside |
| NIST IA-2, IA-2(1), AC-3 (High, documented). RFC 9449 §4.3, §7.1 (documented). BSI ORP.4 (inference) | Only DPoP-bound tokens, checked by the front end for the edge's origin, the user enabled; no Negotiate from outside; the edge never vouches | `web::tests::only_dpop_is_offered_outside`, `oidc::tests::address_book_requests_are_checked`, `edge::tests::the_edge_carries_web_requests_and_gives_credit` |
| NIST SC-5 (High, documented). IEC 62443-3-3 SR 7.1 (inference). DORA RTS 2024/1774 (inference: resilience) | Requests within 32 KiB, answers with credit (at most 256 KiB in flight per request), 64 requests per tunnel, 30 s per answer and chunk | `edge::tests::web_requests_from_the_edge_flow_with_credit`, `commscraft-core-edge::tests::hostile_frames_are_refused_before_they_are_buffered`; fuzz target `edge` |
| NIST SI-10 (documented). BSI APP.3.1 (inference: input validation). RFC 9110 §5.1, §5.5 (documented) | Header names lowercase tokens, values visible ASCII; headers in and out by allow list, so no internal host or cookie leaves | `edge::tests::the_edge_carries_web_requests_and_gives_credit`, `edge::tests::web_requests_from_the_edge_flow_with_credit`, `commscraft-core-edge::tests::hostile_frames_are_refused_before_they_are_buffered` |
| NIST SC-8, SC-8(1) (High, documented). BSI TR-02102-2 (documented) | Client to edge and tunnel both TLS with the post-quantum profile (SRV-SR-01, SRV-SR-30) | the SRV-SR-30 tests |
| NIST CM-7 (High, documented) | External URLs only with `[edge_link] web_url`; without, the provisioning names the internal ones as before | `config::tests` (web_url checks), `core-provisioning::the_address_book_files_are_announced_when_served` |

## Edge media relay against the security frameworks

Checked before the build (SRV-SR-59).

| Requirement | Measure | How it is secured |
|---|---|---|
| NIST SC-7, SC-7(5) (High, documented). ISO/IEC 27001:2022 A.8.22 (inference: segregation of networks). IEC 62443-3-3 SR 5.1, SR 5.2 (inference). ENS mp.com.1 (inference). BSI NET.1.1 (inference: DMZ) | Clients outside reach only the edge in the DMZ: SIP, discovery and TURN all on its port 443, UDP relaying on its relay ports; no listener added inside; the relay sends to the inside only for permissions the client installed | `relay::tests::rfc_8656_over_tls_handed_over_by_the_edge`, `edge::tests::the_edge_tells_turn_from_http_and_keeps_the_first_bytes`; lab test from three outside sites |
| NIST SC-8, SC-8(1) (High, documented). BSI TR-02102-2 (documented: TLS 1.3/1.2 profile) | TURN over TLS with the server's post-quantum TLS profile, the certificate checked by the client against the relay's name | `relay::tests::rfc_8656_over_tls_end_to_end`, `relay::tests::rfc_8656_over_tls_handed_over_by_the_edge` |
| NIST SC-5 (High, documented). IEC 62443-3-3 SR 7.1 (inference) | The edge's per-source and total connection limits stay held while the relay serves the connection; at most 4096 relay TLS connections; a full hand-over queue closes the connection | `relay::tests::rfc_8656_over_tls_handed_over_by_the_edge` |
| NIST SI-10 (documented). BSI APP.3.1 (inference: input validation) | Only a STUN start goes to the relay, which keeps its strict framing (only STUN and ChannelData); anything else is HTTP with the edge's request checks | `edge::tests::the_edge_tells_turn_from_http_and_keeps_the_first_bytes`, `relay::tests::rfc_8656_over_tls_handed_over_by_the_edge` (no TURN: closed) |
| NIST AC-2(3) (High, documented: disable accounts), AC-3. ISO/IEC 27001:2022 A.5.18 (inference: access rights). BSI ORP.4 (inference: identity and access management) | A disabled user's tokens are refused on the edge's relay too and its allocations freed: revocations of the last token lifetime are sent whole when a tunnel comes up, then as they happen | `edge::tests::revocations_reach_the_edge_whole_and_as_they_happen`, `commscraft-core-edge::tests::revocations_are_split_and_bounded`; fuzz target `edge` |
| NIST IA-2, AC-3 (control titles). [MS-AVEDGEA] §3.1.5.1 (documented) | One token for both relay interfaces, only for the signed-in user; only the interface asked for, or both | `mras::tests::both_interfaces_or_the_one_asked_for`, `mras::tests::tokens_only_for_the_signed_in_user` |
| NIST CM-7 (High, documented) | Off until configured: without `[relay.internet]` no internet relay is announced, without `tcp_port` equal to the edge's port no TURN on it | `mras::tests::tokens_only_for_the_signed_in_user` (internet refused without it) |

## Media rules against the security frameworks

Owner rule: every step is checked against all binding frameworks, and each measure says how it
is secured. **documented** = the requirement's text; **inference** = our reading of where a
general control applies. Sources: BSI Mindeststandard Videokonferenzdienste 1.0 (MST VK),
BSI TR-02102-1 2026-01, CCN-STIC 807 (November 2026), RD 311/2022 Annex II (ENS), NIST SP
800-53 Rev. 5 with the 800-53B High baseline, IEC 62443-3-3 (requirement titles), ISO/IEC
27001:2022 Annex A, CIS Controls v8.1, NIS2 (EU 2022/2555), DORA (EU 2022/2554, RTS 2024/1774).

| Requirement | Measure | How it is secured |
|---|---|---|
| MST VK.2.2.01 a (documented): media and signalling encrypted over untrusted paths, per TR-02102, deviations assessed. NIST SC-8, SC-8(1) (High, documented). ENS mp.com.2, mp.com.3 (documented). IEC 62443-3-3 SR 4.1, SR 3.1 (inference). ISO A.8.24 (inference). CIS 3.10 (documented title). NIS2 Art. 21(2)(h) (documented) | MCU legs SRTP only (SRV-SR-26); AES-256-GCM where offered (SRV-SR-50), the suite TR-02102-1 C.1 recommends first; signalling TLS with hybrid ML-KEM (SRV-SR-01) | `avmcu::tests::legs_take_aes_256_gcm_when_offered`, the SRV-SR-26 and SRV-SR-01 tests. Deviation: AES-CM/HMAC-SHA1 for Skype for Business clients (interop), named here |
| CCN-STIC 807 Tables 5-5, 5-6 (documented): ENS ALTA at medium or high threat needs Recommended mechanisms | GCM, hybrid DTLS and hybrid TLS as above | Gap: Skype for Business legs (AES-CM, classical TLS there) |
| MST VK.2.2.01 footnote 23, VK.2.5.01 b (documented): users must know whether media are end to end or hop by hop; "end to end" with keys known to the provider is to be questioned | Meetings are documented as hop by hop (SRV-SR-49); the client's quality panel says so. DTLS-SRTP keys (SRV-SR-32) do not pass the server, but the server relays the fingerprints, so this is end to end only against passive reading (**inference**) | The client's `ui::the_call_window_shows_the_connection_quality` |
| NIST SC-12, SC-13 (High, documented). IEC 62443-3-3 SR 4.3 (inference). ENS op.exp.10 (inference). CIS 16.11 (documented title) | MCU keys from the OS random source, never logged, wiped on drop; AES-GCM from aws-lc-rs | Client crates' key tests (`sdp::tests::gcm_keys_over_sdes`) |
| NIST SC-5 (High, documented). IEC 62443-3-3 SR 7.1, SR 7.2 (documented titles). ENS mp.s.4 (documented) | Forwarding bounded: 3 speakers, 3 video slots per receiver, 16 packets per leg between passes, bounded report queue (SRV-SR-49) | The SRV-SR-49 tests |
| NIST SI-10 (High, documented). IEC 62443-3-3 SR 3.5 (inference) | Offers parsed by the bounded SDP parser; only our two suites with exact key lengths | Client `sdp` tests; server fuzz target |
| CCN-STIC 807 §2, §6 (documented): classical asymmetric mechanisms in ALTA only until 31 December 2027; SecP384r1MLKEM1024, SecP256r1MLKEM768, X25519MLKEM768 are Recommended. TR-02102-2 §3.4.2 (documented): (EC)DHE alone recommended only until the end of 2031. NIST SC-12, SC-13 (High, documented) | MCU legs of CommSCraft Connect clients keyed by hybrid DTLS (SRV-SR-51) | `avmcu::tests::legs_take_post_quantum_dtls_when_offered` (DTLS answer without a key, SecP384r1MLKEM1024 on the leg, voice forwarded and mixed, a client without DTLS on GCM, a re-INVITE keeps DTLS); the client's `dimpl` and `call-media` tests |
| CCN-STIC 807 §4 (documented): classical authentication keeps a protocol Recommended with EC keys of at least 384 bits. TR-02102-2 Table 11 (documented): `ecdsa_secp384r1_sha384` | DTLS certificates P-384 with ECDSA-SHA-384 (the client's library) | The client's `dimpl` signature tests |
| MST VK.2.2.01 footnote 23 (documented): keys known to the provider | With DTLS a leg's keys are not in the signalling; the unit still decrypts and the client calls the meeting hop by hop | As above; the client's `ui::the_call_window_shows_the_connection_quality` |
| NIST SC-5 (High, documented). IEC 62443-3-3 SR 7.1, SR 7.2 (documented titles). ENS mp.s.4 (documented). NIST SI-10 (High, documented) | Simulcast on the forwarding unit (SRV-SR-52): at most 2 further streams per sender, each with a replay window and bounded depacketizer; slots get the small stream; a stream change only at a key frame, asked for once | `video::tests::slots_take_the_small_simulcast_stream`, `avmcu::tests::a_slot_takes_the_small_simulcast_stream`; the client's `media::video_tests::the_unit_takes_simulcast_streams_apart` |
| NIST CM-7 (High, documented). MST VK.2.2.08, VK.2.4.02 (documented): unneeded features can be switched off | `[media] srtp_gcm`, `dtls_srtp`, `sfu`, `turn_rfc8656` each switch off on their own | `config::tests::the_media_section_defaults_to_dtls_srtp` |


## Cryptographic transition timelines against the security frameworks

NIST's transition timelines ("Cryptographic Algorithm Transitions", CSRC, created 2026-12-23,
updated 2026-12-30; statuses from SP 800-131A Rev. 3, tables from NIST IR 8547 Rev. 1 §4.1.1–4.1.3;
documented) set, for new signatures and new key establishment:

| Algorithms | Until 2027-12-31 | 2028 | From 2029 | From 2033 |
|---|---|---|---|---|
| P-256, P-224, Ed25519 (signatures); P-256, P-224 ECDH | deprecated | disallowed (legacy use only) | disallowed | disallowed |
| P-384, P-521, Ed448, RSA ≥ 2048 (signatures); P-384, P-521 ECDH; RSA key transport ≥ 2048 | acceptable | acceptable | deprecated | disallowed (signatures; key establishment as planned for quantum-vulnerable public-key algorithms after 2032-12-31) |
| ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205) | acceptable | acceptable | acceptable | acceptable |

A disallowed classical scheme may still be one input of a hybrid key establishment with ML-KEM
and one component of a dual signature (documented, same page). Where the server chooses the
algorithm it therefore uses nothing under 384 bits today, and hybrids with ML-KEM where the peer
has them:

| Requirement | Measure | How it is secured |
|---|---|---|
| NIST SP 800-131A Rev. 3 / Crypto Transitions (documented): curves under 384 bits deprecated, disallowed after 2027-12-31. BSI TR-02102-2 2026-01 p. 13 (documented): secp256r1 and secp384r1 listed, hybrid ML-KEM groups announced; TR-02102-2 §3.4.2 (documented): (EC)DHE alone recommended only until the end of 2031. CCN-STIC 807 §2, §6 (documented): classical asymmetric mechanisms in ALTA only until 2027-12-31, the hybrid groups Recommended. NIST SC-12, SC-13 (High) | TLS key exchange only SecP384r1MLKEM1024, then secp384r1 — every listener, PostgreSQL, LDAP, SIEM, the admin command; TLS-DSK secp384r1 only | `tls::tests::only_tr_02102_suites_and_groups_are_offered`, `tls::tests::only_the_p384_groups_are_agreed` (a client with only P-256, X25519 or the smaller hybrids does not connect); `core-tlsdsk` handshake tests (the CommSCraft Connect client's identity and groups) |
| As above for signatures; BSI TR-02102-1 2026-01 Table 5.5 (documented): ECDSA with P-256 and P-384; CCN-STIC 807 §4 (documented): EC keys of at least 384 bits | Access tokens and DPoP proofs: ES384 or RSA-PSS (≥ 3000 bits), no ES256, P-256 keys of a JWK set skipped | `core-token` `rfc7515_es256_example_is_refused`, `rfc9449_proofs_pass_the_checks_of_section_4_3` (the published ES256 proofs refused, the §4.3 checks on a P-384 proof), `oidc::tests` |
| NIST IR 8547 (documented): migrate to ML-DSA for signatures | JWS with ML-DSA: **open** until a reviewed JOSE implementation exists (the primitive is there: aws-lc-rs 1.20, already a dependency, verifies ML-DSA-44/65/87 in its stable `signature` module; missing are the final JOSE registration of the `alg` values, which is still an IETF draft, and identity providers that sign access tokens with it – inference from the available releases; the verification can then be added to `core-token` like ES384). Certificates: ECDSA P-384 (own CAs); an RSA certificate of an operator stays acceptable through 2028 | Review at each dependency update |
| Operator duties (inference) | PostgreSQL ≤ 17 names one curve: set `ssl_ecdh_curve = secp384r1` (the default `prime256v1` no longer connects); LDAP (Active Directory) and syslog collectors must offer secp384r1 or SecP384r1MLKEM1024; identity providers must sign access tokens with ES384 or PS256/384/512 | `deploy/README.md`; `deploy/check-tls.sh` refuses P-256 |
