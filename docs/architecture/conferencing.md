# Conferencing (P4: group chat, across nodes, lobby and presenter commands, scheduled meetings)

Crate `crates/core-conf` (sans-I/O): focus factory, focus with roster, IM MCU. The core hands it
every authenticated request whose Request-URI is a conference URI of our domains and signs what
comes back (responses with the requester's SA, requests with the SA of the receiving endpoint).

## Sources

| What | Source |
|---|---|
| Flow (create, join, roster, MCU, leave) | [MS-CONFBAS] 20250520 §1.3.2, pp. 17–19 |
| Focus factory URI in provisioning | [MS-SIPREGE] 20250819 §2.2.2.5.1, p. 28 (`focusFactoryUri`, "MUST be a SIP URI") |
| addConference request and response, failure reasons | [MS-CONFPRO] 20250520 §2.2.2.1, p. 19; §2.2.3.1, pp. 22–24; example §4.1, pp. 41–42 |
| C3P request/response, addUser | [MS-CONFBAS] 20250520 §2.2.3.1–2.2.3.3, pp. 35–38 |
| Focus join, 200 OK, session timer | [MS-CONFBAS] §2.2.1.1–2.2.1.3, pp. 22–23; §3.2.5, pp. 88–89; [MS-CONFIM] 20250520 §4.1.1 steps 1–7, pp. 29–33 |
| Roster (conference-info, partial/full) | [MS-CONFBAS] §2.2.2, pp. 24–34; §3.4.5, pp. 96–97; RFC 4575 §3.7; example [MS-CONFIM] §4.1.1 steps 8–9, pp. 33–36 |
| IM MCU join (SDP, accept-types, Ms-Sender) | [MS-CONFIM] §2.2.5, p. 14; §3.1.3.5, p. 19; example §4.1.1 steps 10–16, pp. 36–40 |
| MESSAGE forwarding, 200/202, Message-Id, multipart, 415 | [MS-CONFIM] §3.3.2.5.1, p. 24 |
| IMDN (BENOTIFY, recipient failures) | [MS-CONFIM] §3.3.2.5.2, pp. 24–25; example §4.2.1 step 7, p. 57 |
| Message history (first 40 s) | [MS-CONFIM] §3.3.2.1–3.3.2.2, p. 23; §3.3.2.6.1, p. 25 |
| Typing INFO (202, forwarded with Ms-Sender, answers ignored) | [MS-CONFIM] §3.4.2.5, p. 27 |
| Control commands, authorization, answer codes | [MS-CONFBAS] §3.5.4.2, pp. 100–102; §3.6–3.9, pp. 103–107; §3.14, pp. 115–116 |
| Command documents | [MS-CONFBAS] §2.2.3.7–2.2.3.14, pp. 38–45; §2.2.3.21–2.2.3.22, pp. 49–50; examples §4.4.1–4.4.4, §4.4.8 |
| Lobby (on-hold, limited roster, admission) | [MS-CONFBAS] §2.2.2.3 (server-mode), p. 28; §2.2.4.2.1, p. 47; §3.2.5, p. 90; §3.4.4, p. 95 |
| Meeting data model (subject, conference-id, expiry, admission, roaming and notification data, entity settings, users, views) | [MS-CONFPRO] 20250520 §2.2.1.1–2.2.1.5, pp. 13–18 |
| Scheduling commands (addConference static/scheduled, modify, delete, getConference(s), capabilities) | [MS-CONFPRO] §2.2.2.1–2.2.2.8, pp. 19–22; responses §2.2.3.2–2.2.3.8, pp. 24–31; failure reasons §2.2.3.1, pp. 23–24 |
| Server processing, version, static meeting, expiry | [MS-CONFPRO] §3.2.5.1–3.2.5.8, pp. 38–40; §3.2.6.1, p. 40 |
| Examples (schedule, get, capabilities) | [MS-CONFPRO] §4.1–4.8, pp. 41–55 |

## Design decisions (inference)

- **Conference URIs** have the form of the examples: `sip:<organizer>;gruu;opaque=app:conf:<type>:id:<ID>`.
  The **ID is chosen by the server**: 128 random bits as 32 hex digits (SRV-SR-09). The client's
  `conference-id` stays the organizer's key (uniqueness, later management). That the two may
  differ is shown by the example of [MS-CONFPRO] §4.1 (p. 41): conference-id `TPDD8VYG`, URI ID
  `SDFBSD12`.
- **Contact of our 200 OKs is the conference URI itself** (`;isfocus`). Every in-dialog request
  (ACK, INFO, UPDATE, MESSAGE, BYE, re-SUBSCRIBE) therefore carries a conference URI again and
  reaches the conference's node without dialog state in the proxy. In a cluster that is the home
  node of the organizer (next step).
- **MCU types:** `chat`, and with the A/V MCU (`[av]`) `audio-video` and `applicationsharing`
  (video-based screen sharing, [MS-CONFAS]; SRV-SR-57). A conference's screen goes in one codec, as
  the unit forwards it unchanged: the first screen leg's. AV1 when that leg offers it (the
  CommSCraft Connect client encodes it with SVT-AV1's screen content tools, measured at about a
  quarter of H.264's bit rate for text), else H.264 UC for every leg. A later leg without the
  conference's AV1 (an older client, or one without SVT-AV1) is refused with 488, as it would
  see or send nothing, and so is a re-offer that changes a leg's codec. Moving a running AV1
  screen to H.264 for such a leg needs re-INVITEs from the server and is not done yet. An addConference asking for others gets `mcuTypeNotAvailable` in a
  200 OK with a C3P failure: the CommSCraft Connect client reads the reason only there and asks again with
  fewer MCU types ([MS-CONFPRO] §3.1.5.1, p. 34, allows a body with other codes; the client's
  behaviour PV-12 decides the code).
- **Roles:** the organizer is presenter; others get at most what they asked for, presenter only as
  preset presenter or through `autopromote` (company or everyone; every user here is an
  authenticated user of the organization). That policy only applies where nobody decided: an
  authorized modifyUserRoles is kept for the conference's life (a scheduled meeting: its current
  run) and wins on every further endpoint and every re-join, also after removal; a further
  endpoint never raises a decided role (SRV-SR-35). The organizer may make itself presenter
  again after demoting itself.
- **Admission:** `openAuthenticated` admits every authenticated user, `closedAuthenticated` only
  the preset users, `anonymous` is refused. A locked conference admits only the organizer until
  the lobby is built.
- **Control commands** come in an INFO of the focus dialog and get their C3P answer in the 200 OK
  ([MS-CONFBAS] §3.5.5.1.2, p. 102; the client takes it there or in an INFO of the focus):
  modifyConferenceLock with or without the meeting options, modifyUserRoles, deleteUser,
  deleteConference, setLobbyAccess. Others (getConference, modifyEndpoint, addUser dial-out …)
  answer `notSupported`. Authorization follows §3.5.4.2.2 (p. 101) with two additions
  (inference, SRV-SR-09): nobody raises its own role, and only the organizer demotes or removes
  the organizer. Every command that takes effect is audited.
- **Lobby:** a locked conference puts every new user but the organizer in the lobby (server-mode
  14, §2.2.2.3, p. 28); its focus endpoint is "on-hold" (§2.2.4.2.1, p. 47) and its roster holds
  only itself with the settings (§3.4.4.2, p. 95). A client without `lobby-capable` is refused
  with 403 instead of being held (it would leave at once, §3.4.4.1). Admitted users get the full
  roster; denied and removed users get NOTIFY and BYE with the Reason of §3.8.5.1 (p. 105).
  Unlocking does not admit the waiting users; a presenter does.
- **Ending** (deleteConference to the focus) ejects everyone but keeps the conference, which can be
  joined again until it ends for being idle (§3.9, p. 107: the provisioning state stays).
- **Settings in the roster:** admission policy, lobby-capable true, anonymous-type-allowed false,
  autopromote (allowed: company and everyone), no PSTN lobby bypass, server-mode 14.
- **Dial-out** (addUser for the MCU to call someone) is not offered: CommSCraft Connect invites with an
  `application/ms-conf-invite+xml` INVITE that the proxy carries like any request (the Windows
  client rejects a dial-out once it has the invitation, observed by the client project).
- **Delivery timeout:** a forwarded MESSAGE without an answer counts as 408 after 8 s, below the
  client's 10 s sendMessageTimer ([MS-CONFIM] §3.3.1.6, p. 22).
- **No 2xx retransmission** of our INVITE responses: TLS is reliable; a lost connection ends the
  endpoint's registration and with it its conference dialogs.
- **Cluster:** a conference lives on the home node of its organizer (the organizer's AOR is in
  every conference URI, so every node finds it without shared state). A node that gets a
  request to a conference of another node sends it there through its proxy, like a request for
  a user at home there (Record-Route, P-Asserted-Identity after the From check; SRV-SR-21). The
  home node's conferencing answers over the link and sends its own requests (roster NOTIFYs,
  forwarded MESSAGEs, BYEs) to a participant's home node with the conference URI asserted; that
  node's proxy delivers them signed. A participant that signs out on another node is not
  reported across the link: the conference learns it from a 404, 410, 480 or 481 to its next
  request to that endpoint (RFC 5057 §5.1 for 481; inference for the others) or from the
  session timer.
- **State:** ad-hoc conferences live in memory (stage 1, like registrations and presence). A
  node failure ends its conferences; the clients start a new one. A conference nobody is in ends
  after 10 minutes, every conference after 7 days.
- **Scheduled and static meetings** (a SERVICE to the focus factory with an `expiry-time`, with
  `static="true"`, or any command other than addConference) live in memory on the organizer's
  home node as a conference with its provisioning, and in the store (schema 3, tables
  `meetings`, `meeting_users`, `meeting_views`). The core hands every change out (`Persist`:
  insert, replace with the expected version, activation, delete); one task of the program writes
  them to the store in their order, each in one version-guarded transaction. At start and
  whenever the partition map changes, the stored meetings are handed to the core, which keeps
  those of its organizers, never replaces a running meeting and drops idle meetings of
  organizers now at home elsewhere; a meeting deleted on the node in the last 10 minutes is not
  brought back by such a load. Without a `[store]` meetings live in memory only (warning at
  start).
- **Meeting life:** an inactive meeting (nobody in it) does not end for being idle or old; the
  first join activates it (`last-activate` stored); when the run ends (idle, age, ended by a
  presenter) the meeting stays and the next run starts from its provisioning. It is deleted
  `expiry_grace` (1 day) after its expiry time ([MS-CONFPRO] §3.2.6.1, p. 40, "plus a buffer";
  the buffer is our choice). Static meetings never expire.
- **MCU types of meetings:** the CommSCraft Connect client schedules every meeting with chat, A/V,
  application sharing and web conferencing and does not retry on `mcuTypeNotAvailable`; a
  scheduled meeting therefore keeps every well-formed view it asks for (the provisioning outlives
  this server version) while only the chat MCU runs; ad-hoc conferences still get
  `mcuTypeNotAvailable`. `getAvailableMcuTypes` and the capabilities name the MCUs that run.
- **Organizer XML** (roaming data, notification data, entity settings) is kept as a fragment
  the server writes again from the parsed tree: namespaces as default declarations, unprefixed
  attributes only, text without control characters; the bounds are the minimum sizes of
  [MS-CONFPRO] §2.2.1 doubled (8 KiB data, 4 KiB settings).
- **Capabilities** (our values): no anonymous scheduling, default admission
  `openAuthenticated`, scheduling locked meetings allowed, autopromote up to company (also
  the value used when a request has no `autopromote`, [MS-CONFPRO] §2.2.3.8, p. 30), no
  recording, no PSTN lobby bypass, static meeting limit 1, no dial-in numbers.
- **Join links:** with `[autodiscover]` set, every conference carries a `join-url`
  ([MS-CONFPRO] 20250520 §2.2.1.2, p. 15; in the full description after the separators,
  [MS-CONFBAS] 20250520 §2.2.2.3, p. 27, and §6) of the form
  `https://<web host>:<port>/meet/<domain>/<user>/<id>`, `id` being the 128 random bits of the
  conference URI, not the organizer's conference-id. The Join Manager on the Autodiscover
  listener answers a client's `GET` with the client Accept header (§2.2.6.1, p. 54) with the
  ocsmeet `conf-info` (§2.2.6.3, p. 55) naming the focus; it parses the path only and never
  looks the conference up (`conf-uri` empty for what does not parse, as §2.2.6.3 says), so it
  tells nobody whether a meeting exists; the focus then admits or holds in the lobby as for any
  join. Browsers get a page without script (no web client). The path form is ours
  (inference: §2.2.6.3's example has `/meet/<user>/<key>` on a host of the domain).
- **Display names** are not taken from the client's From header into the roster (a user could
  claim any name); the clients show their own contact names.

## A/V MCU (P5: conference audio and video)

Signalling in `crates/core-conf` (`av.rs`), the mixer in `crates/core-avmcu` (sans-I/O), the
media in the program (`avmcu.rs`: per leg the CommSCraft Connect client's call media, one thread).

| What | Source |
|---|---|
| MCU type `audio-video`, conf-uris entry, entity-view, capabilities, media entry `main-audio` | [MS-CONFAV] 20250520 §2.2.1–2.2.2, pp. 14–22; §3.2.3.1.1.2.2 (mediaFiltersRules), p. 31 |
| Join by INVITE to the A/V MCU URI (implicit addUser) | [MS-CONFAV] §3.1.5.1, p. 26; §3.2.7.1.2, pp. 44–45 |
| Endpoint mapping (GRUU, else EPID and From, else 404), 488 without usable audio, 200 then the full user state | [MS-CONFAV] §3.2.7.1.2–3.2.7.1.2.2, pp. 44–45 |
| Re-INVITE | [MS-CONFAV] §3.2.7.1.3, p. 45 |
| Muting (modifyEndpointMedia, filter rules, roles) | [MS-CONFAV] §2.2.1.1.5, pp. 17–18; §2.2.3.3, p. 24; §3.2.5.4, pp. 39–41; §3.2.5.6–3.2.5.6.1, pp. 41–43; example §4.3, pp. 54–57 |
| Media description beyond type, label, status is implementation-specific; mixer | [MS-CONFAV] §3.2.5.1.1, p. 35; §1.1, p. 8 |
| Video: `main-video`, "dominant-speaker-switched", multi-view and video presentation mode not capable | [MS-CONFAV] §2.2.1.1.2, pp. 15–16; §2.2.2.2.1.5, p. 21; §3.2.3.1.1.2.5–3.2.3.1.1.2.6, p. 32; example pp. 33–34 |
| Video source requests (VSR), H.264 UC | [MS-RTP] §2.2.12.2; [MS-H264PF] (the client's crates) |
| Media source IDs (MSI): allocated by the MCU, unique in the conference, roster `media-source-id` | [MS-SDPEXT] 20250520 §3.1.5.32, p. 46; [MS-CONFAV] §2.2.2.1.2.3, p. 20 |

Design (inference unless cited):
- **Placement.** The A/V MCU runs on the conference's node (the organizer's home node), next
  to the focus, or on media nodes of its own (SRV-SR-56). The focus–MCU interface is our own
  design, out of the specification's scope: a function call in-process, cluster protocol
  version 5 to a media node (`AvJoin`, `AvReoffer`, `AvLeave`, `AvHeard` from the front end;
  `AvAnswer`, `AvFailed`, `AvSource` from the media node).
  - A front end with `[[cluster.media]]` dials each media node over mutual TLS. A conference's
    first leg picks the connected media node with the fewest legs, and its other legs follow
    it there.
  - The INVITE gets 100 Trying and waits up to 10 s for the node's answer (else 503).
  - When a media node is lost, the dialogs of its legs end with `Reason: SIP;cause=503`, and
    the client dials in again on another node.
- **Media.** The MCU answers the client's offer with host candidates on `[av].address`
  (UDP ports from `[av].ports`, else ephemeral) and, with `[av].relay`, relayed candidates
  on the node's own relay (reached over loopback, a token per leg; in Kubernetes the only
  way in, the pod IP is not reachable) – SRTP only; the client is the controlling ICE agent and may use
  its relay candidates. G.722 and G.711; the mix runs at 16 kHz every 20 ms, each leg gets
  the sum of the others at its own rate (mix minus).
- **Video.** An offer with a video line gets a second stream (H.264 UC, SRTP, its own ICE
  and relay token). The MCU asks each sending client for video (VSR "any source") and
  forwards the access units of the dominant speaker – the loudest unmuted sender, after
  one second as the loudest – to everyone else, packetized anew per leg; the speaker sees
  the speaker before. A receiver gets pictures from the source's next key frame on; on a
  switch or a receiver's picture loss the MCU asks the source for a key frame. Every
  medium has a media source ID in the roster, allocated from the leg number (unique on the
  node, so in the conference; [MS-SDPEXT] §3.1.5.32, p. 46 – not in the SDP, which uses ICE).
  A client that names a source in its video source request sees that participant; "any
  source" brings back the dominant speaker, "no source" stops its video ([MS-CONFAV]
  §2.2.1.1.2, p. 16). No transcoding, no manual (presenter) switching, no panoramic video.
  A failed video stream ends alone.
- **Roster.** Each A/V endpoint is a `ci:endpoint` with `session-type="audio-video"` and one
  media `main-audio` (id 1, sendrecv, media-ingress-filter unblock) and, with video,
  `main-video` (id 2, sendrecv); the conference has the
  A/V entity-view with `entry-exit-announcements` not modifiable (no announcements yet,
  documented deviation from Lync's default).
- **Muting.** modifyEndpointMedia and modifyConference with audio mediaFiltersRules run at
  the focus (the A/V MCU is in-process): a blocked leg is left out of the mix. We do not
  renegotiate SDP on a filter change (§3.2.5.4 step 5 is a SHOULD; the status stays
  sendrecv as in the example of §4.3 before its re-INVITE) – documented deviation. Refusals
  answer `failure` with the reason (`unauthorized`, `OtherFailure`, …): [MS-CONFBAS] has no
  response code "unauthorized" (inference). Roles of the rules: `presenter`, and `default`
  (the client's form) for everyone else.
- **Ending.** BYE from the client, failed media (BYE from us), the endpoint's sign-out, the
  user leaving the focus, ejection and the conference's end release the leg.
- **Selective forwarding unit (SRV-SR-49).** A CommSCraft Connect client at this server offers
  `a=x-commscraft-sfu`, `a=cryptex` and the audio level extension (only where `media.sfu` is
  announced). With `[media] sfu` the MCU answers them, and the leg's audio is then forwarded
  rather than mixed ([RFC 7667] §3.7): the MCU still decodes every leg (for the mix of the
  legs without the terms and for the dominant speaker), but to a leg on the terms it sends
  the packets of the loudest three others unchanged under their SSRCs, re-protected with that
  leg's keys and Cryptex; its own stream carries the mix of the legs without the terms. The
  client decodes each source on its own and mixes locally – the base for volume per
  participant and speaker attribution. Choice of speakers: running loudness from the RFC 6464
  levels, a margin against flapping, muted legs never (inference, `core-avmcu::sfu`). The
  roster's `main-audio` carries the leg's SSRC as `src-id` ([RFC 4575] §5.8.4) once the MCU
  has authenticated a packet under it, so the client can name each source and give it a volume
  of its own. Video: with the terms on the main video line too, a receiver names up to three
  further sources in slots (VSR with the slot's SSRC as media source, the source's MSI); the
  unit forwards each from a key frame on, unchanged, beside the main video.
- **End-to-end meetings** (SRV-SR-53 … SRV-SR-55): with `[e2ee]` the front end issues member
  credentials (SERVICE to the own address, proof of possession, the Core key's fingerprints in
  `/.well-known/commscraft`); the focus is the delivery service of the meeting's MLS group (INFO
  `application/vnd.commscraft.mls` in the focus dialogs, one member endpoint per user, removal
  on leaving); the forwarding unit answers `a=sframe` and forwards SFrame audio and video only
  among the members, never decoding or mixing it. Video frames are reassembled by the SFrame
  payload format and sent on with the sender's Video Frame Marking (start, end, key frame)
  under Cryptex; the video switch hears such legs by their audio level. The Core never holds a
  meeting key. Shared screens in such meetings follow.

| What | Bound |
|---|---|
| Conferences per node / per organizer | 10 000 / 32 |
| Users per conference | 250 (603 beyond) |
| Focus or chat endpoints per user | 8 |
| C3P document | 64 KiB, depth 12, 4096 nodes |
| Forwarded message | 32 KiB (413 beyond); typing INFO 4 KiB |
| Open deliveries | 10 000 (503 beyond) |
| History | first 40 s, 32 messages, 256 KiB |
| Sessions | focus 7200 s, IM MCU 600 s, each + 32 s; roster subscription 60–3600 s; A/V 90–7200 s if the client asks for a timer |
| Forwarded speakers | 3 per conference at once; a leg keeps at most 16 packets per pass |
| A/V legs | 200 per node (`[av].max_legs`, 503 beyond); A/V endpoints per user as focus endpoints (486) |
| Meetings per organizer / per node | 200 (plus 1 static) / 100 000 |
| Meeting lifetime | expiry at most 367 days ahead; deleted 1 day after expiry |
| Meeting subject / invitees / views | 256 bytes / 250 / 16 |
| Roaming and notification data / entity settings | 8 KiB / 4 KiB |
| Store queue | 4096 changes (beyond: dropped, logged, `commscraft_meeting_store_errors`) |

## Next steps in P4

1. Done: scheduled and static meetings with persistence at the focus factory.
2. Done: persistent chat ([MS-XCCOSIP]), see `persistent-chat.md`.
3. Done: a scheduled meeting survives the failure of its node (the new home node loads it when
   the partition map changes); a run in progress and ad-hoc conferences are started again by
   the clients.
4. Lab test of scheduling with the CommSCraft Connect GUI.
5. Done: `join-url` and the Join Manager (see *Join links*).

[RFC 7667]: https://www.rfc-editor.org/rfc/rfc7667
[RFC 4575]: https://www.rfc-editor.org/rfc/rfc4575
