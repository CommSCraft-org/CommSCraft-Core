# CommsCraft Server

A server for the [CommSCraft](https://github.com/NelvinBHV/CommSCraft) client, built clean room from
Microsoft Open Specifications, IETF RFCs and ITU-T Recommendations, in Rust.

| | |
|---|---|
| Status | Phase P0 (foundation) done, awaiting owner review; no network service yet |
| Clients | CommSCraft only |
| Goal | high protection needs under BSI IT-Grundschutz; highly available; 10 000–100 000 users |
| Delivery (planned) | container images (Docker, Podman, OpenShift, Kubernetes); packages for RHEL and compatible, SLES, Debian, Ubuntu LTS; open to vulnerability scanners, SIEM-ready |
| Licence | MIT or Apache-2.0 |

Development is local only for now.

## Documents

- [docs/security.md](docs/security.md) – threat model and rules `SRV-SR-nn`;
  [docs/security-tests.md](docs/security-tests.md) – rule → tests
- [docs/bsi/](docs/bsi/README.md) – BSI requirement list, TR-02102 check, conflicts and decisions
- [docs/capacity.md](docs/capacity.md) – capacity targets
- [docs/evidence/roles.md](docs/evidence/roles.md) – server roles → specification sections
- [docs/architecture/data-model.md](docs/architecture/data-model.md),
  [docs/architecture/cluster-protocol.md](docs/architecture/cluster-protocol.md) – own design
