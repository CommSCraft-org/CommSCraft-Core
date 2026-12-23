# CommSCraft Core – instructions for coding agents (same rules as CLAUDE.md)

A server for the CommSCraft Connect client (https://github.com/CommSCraft-org/CommSCraft-Connect) on Linux, Windows
and macOS. It is **not a rebuild of Skype for Business Server**: wherever current best practice or
web technology is more secure and above all faster, the server uses it. The hard limit is the
client: it keeps working with a real Skype for Business Server (its SfB protocols stay; ways to
this server come in addition, chosen by capability discovery). Microsoft's own SfB clients at this
server are no goal. Goal: usable at **high protection needs under BSI IT-Grundschutz** (and the
other frameworks in `docs/security.md`), **highly available** and stable for **10 000 to 100 000
users**; delivered as container images (Docker, Podman, OpenShift, Kubernetes) and as packages for
the enterprise Linux distributions (RHEL and compatible, SLES, Debian, Ubuntu LTS), both open to
vulnerability scanners and monitored through a SIEM.

## Start every session here
1. Read the local plan `plan/Umsetzungsplan.md` (phases, architecture) and `plan/entscheidungen.md`
   (owner decisions). `plan/` is local and never published.
2. Public repository on GitHub: work on branches and pull requests, never push to `main`; signed
   commits, squash merges; merge your own pull request once CI is green and delete the branch.
   Only standard GitHub-hosted runners (no runners or services that cause costs). Nothing about
   the owner's lab (hosts, addresses, domains, captures, results) and no decision numbers or
   texts go into the repository, commit messages, pull requests or issues: tests use
   documentation names and addresses (`example.test`, `contoso.test`, 192.0.2.0/24,
   2001:db8::/32); CI checks this.
3. Answer the owner in German. Code, code comments and repository docs in English.

## Evidence first
- Every protocol behaviour is backed by a citation: document, edition, section, page
  (e.g. `[RFC 9000] §7`, `[MS-SIPAE] 20250520 §3.3.4.1, p. 33`). Where SfB protocols are kept, use
  the client's edition (`docs/protocol/sources-ms.tsv` of the client repository).
- Label statements **documented**, **recomputed**, **inference** or **open**. Never invent protocol details.
- Source ranking: (1) IETF RFCs, W3C/WHATWG, ITU-T, Microsoft Open Specifications where an SfB
  protocol is kept, BSI/NIST publications for the security requirements; (2) official vendor
  documentation; (3) secondary sources – confirm only.
- Choosing a technique: prefer open standards with mature, maintained Rust implementations;
  compare security and measured performance; record the reason in the docs.

## Clean room
- Never read, disassemble or copy Microsoft binaries; never copy GPL/LGPL/AGPL code (SIPE included).
- **Patents are never evidence or template** (moved out of `Dokumentation/`, also the XML examples
  the research quotes from them).
- **No Microsoft database schemas** (CDR, QoE, Persistent Chat, AD, LYSS, RTC): our data model is our own.
- Microsoft's internal interfaces (CMS, Fabric, Backup Service, RTC, Focus↔MCU) are out of scope;
  clustering, storage and the focus–MCU interface are our own design.
- The lab's Skype for Business Server is observed only on the wire (what a client sees).
- `Dokumentation/` (third-party PDFs/HTML/CHM) is never committed.
- The CommSCraft Connect client's code is our own (MIT/Apache-2.0) and may be reused; the server follows
  the specifications it implements, not the client's tolerance.

## Security by design (BSI high protection needs)
- Threat model and rules `SRV-SR-nn` in `docs/security.md`, each with regression tests listed in
  `docs/security-tests.md`, changed in the same commit as the code.
- All network input is hostile: bounded size, depth, count and time; checked arithmetic; XML
  without external entities; fail closed.
- Cryptography per BSI TR-02102: TLS 1.3/1.2 (ECDHE + AEAD only), no plaintext SIP or HTTP,
  NTLM not in the BSI profile, Kerberos with AES only. Deviations forced by a protocol are documented.
- Never log passwords, hashes, Kerberos tickets, session or SRTP keys, or message content.
- No panics in non-test code (`unwrap`, `expect`, `panic!`, `unreachable!`, `todo!`,
  `unimplemented!`, indexing); `unsafe_code = "forbid"`.

## Architecture
Sans-I/O state machines (no sockets, no clock) in library crates; tokio/rustls/hyper only in adapters.
Roles (front end, media, relay) in one program; users partitioned across front-end nodes;
PostgreSQL (HA) for persistent data, SQLite for development. See `plan/Umsetzungsplan.md` §5.

## Quality gates (before every commit)
`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo deny check`
and a short fuzz run (`tools/fuzz.sh`). A local build directory may be set in the untracked
`.cargo/config.toml`.
Commits are signed (global git config) and end with the attribution line given by the harness.
