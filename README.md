# CommSCraft Core

A server for the [CommSCraft Connect](https://github.com/CommSCraft-org/CommSCraft-Connect) client, in Rust. It is not
a rebuild of Skype for Business Server: where current best practice or web technology is more
secure and faster, the server uses it. The client keeps working with a real Skype for Business
Server either way.

| | |
|---|---|
| Status | registrar and authentication (Kerberos, TLS-DSK), presence, IM, address book (LDAP import, DLX; from outside also through the edge, with DPoP tokens), clustering over mutual TLS with PostgreSQL HA, conferences (focus, IM MCU, persistent chat), media relay (MS-TURN and RFC 8656 TURN over UDP and TLS; on the edge for clients outside, also on its port 443) and an A/V MCU (on the front end or on media nodes; audio mixed, or forwarded through a selective forwarding unit to CommSCraft Connect clients that offer it, each source named in the roster; the dominant speaker's video), an application sharing MCU for video-based screen sharing (one sharer forwarded to the viewers, AV1 with screen content tools between CommSCraft Connect clients), quality reports and call ratings of the clients (counted figures only, in `/metrics`), end-to-end encrypted meeting audio, video, shared screens, whiteboards, polls, shared notes and presentations for CommSCraft Connect clients, up to 100 members (member credentials, MLS delivery at the focus with large messages in parts, SFrame and the content forwarded unread); container image and Helm chart, media nodes of their own, a conference's legs on the least loaded one and its clients rejoining another when one is lost. Not yet production-ready (hardening guide, operations and emergency handbooks written; backup and restore practised and measured, every pod under Pod Security restricted, 2-hour soak with 3,000 endpoints: no registration lost, no restart, memory flat; 72-hour load test open) |
| Clients | CommSCraft Connect only (Linux now; Windows and macOS planned); Microsoft's SfB clients are no goal |
| Goal | high protection needs under BSI IT-Grundschutz and the frameworks in `docs/security.md`; highly available; 10 000–100 000 users |
| Delivery | container images (Docker, Podman, OpenShift, Kubernetes); DEB and RPM packages for RHEL 9/10 and compatible, SLES 15 SP6/16, Debian 12/13, Ubuntu 24.04/26.04 (built and install-tested per distribution, signed with Sigstore; the server confined by an SELinux module or AppArmor profile, tested enforcing); open to vulnerability scanners; logs to the SIEM over syslog with mutually authenticated, post-quantum TLS |
| Licence | MIT or Apache-2.0 |

## Building

The minimum Rust is `rust-version` in `Cargo.toml`: the Rust that Red Hat ships in UBI 10, which
builds the container image. CI builds with that compiler and with the current stable.

`cargo build --release` takes the client's crates from GitHub (pinned by tag in `Cargo.toml`, by
commit in `Cargo.lock`). `tools/image.sh` builds the container image from `HEAD` with every Rust
dependency vendored, so compiling runs offline. To build against a local client working tree,
uncomment the `[patch]` section of an untracked `.cargo/config.toml` (do not commit the
`Cargo.lock` it produces).

## Documents

- [docs/security.md](docs/security.md) – threat model and rules `SRV-SR-nn`;
  [docs/security-tests.md](docs/security-tests.md) – rule → tests
- [docs/bsi/](docs/bsi/README.md) – BSI requirement list, TR-02102 check, conflicts and decisions
- [docs/operations/](docs/operations/README.md) – hardening guide, operations and emergency handbooks
- [docs/capacity.md](docs/capacity.md) – capacity targets
- [docs/connect-components.md](docs/connect-components.md) – the CommSCraft Connect crates the core uses, their pinned version and what changed since
- [docs/evidence/roles.md](docs/evidence/roles.md) – server roles → specification sections
- [docs/architecture/data-model.md](docs/architecture/data-model.md),
  [docs/architecture/cluster-protocol.md](docs/architecture/cluster-protocol.md) – own design
