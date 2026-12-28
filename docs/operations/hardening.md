# Hardening guide

For operators who run CommSCraft Core at high protection needs (BSI IT-Grundschutz "hoch",
NIST SP 800-53 High, ENS Alta). The product's own measures are the rules `SRV-SR-nn` in
[`docs/security.md`](../security.md), each with its tests in
[`docs/security-tests.md`](../security-tests.md); this guide lists what the operator sets so that
they hold. Installation itself: [`deploy/README.md`](../../deploy/README.md).

Each point names the rule it supports and the requirement it serves (Kompendium 2023 IDs; the
full list with owners is [`docs/bsi/kompendium-2023.tsv`](../bsi/kompendium-2023.tsv)).

## 1. Before the installation

- [ ] **Verify the release** before installing: Sigstore signature and build provenance of the
  package or image (`SECURITY.md`, "Verifying release files"). OPS.1.1.3.A10.
- [ ] **Network zones** (SRV-SR-29/30): front ends and media nodes in the internal zone; only an
  `edge` node (alone or with `relay`) in the DMZ; the cluster port open only between the nodes;
  the admin port (`[admin] listen`) and `[health] listen` only on the management network.
  NET.1.1.A4, NET.1.1.A5.
- [ ] **Time**: NTP on every node (the unit starts after `time-sync.target`); Kerberos and the
  audit time stamps need it. OPS.1.1.5.A4.
- [ ] **Service account**: SPN, AES only and the keytab as in `deploy/README.md`, step 3; no RC4,
  no DES; the keytab never leaves `/etc/commscraft-core`. SRV-SR-02,
  [`docs/bsi/krypto-abgleich.md`](../bsi/krypto-abgleich.md).

## 2. Operating system and service

- [ ] On **Kubernetes or OpenShift**: the namespace enforces Pod Security "restricted" (label
  `pod-security.kubernetes.io/enforce=restricted`); on OpenShift the default SCC
  `restricted-v2`, never `anyuid` or a privileged SCC for the chart; on OpenShift leave
  `podSecurityContext` empty (it assigns UID and fsGroup), elsewhere set
  `podSecurityContext.fsGroup`. SRV-SR-66.

- [ ] Install the **distribution package** (DEB/RPM): it creates the system user, the folder
  modes and the hardened unit and confines the server (SRV-SR-63). Never switch SELinux or
  AppArmor off for it; label extra paths and check it as in `deploy/README.md`, "Mandatory
  access control". SYS.1.3.A10, SYS.1.1.A37.
- [ ] Keep the **unit's hardening** (`deploy/commscraft-core.service`): unprivileged user,
  `NoNewPrivileges`, `ProtectSystem=strict`, syscall filter, `MemoryDenyWriteExecute`, only
  `CAP_NET_BIND_SERVICE`. Add settings in drop-ins (`systemctl edit`), never remove ones.
  Check with `systemd-analyze security commscraft-core`. SYS.1.1.A37, SYS.1.3.A10.
- [ ] **File modes**: `/etc/commscraft-core` 0750 root:commscraft; configuration 0640; every key,
  keytab and secret file 0600 owned by `commscraft` (0440 as a Kubernetes secret). The
  confinement keeps other programs' files away from the server (SRV-SR-63). CON.1.A4.
- [ ] **Updates** (OPS.1.1.3.A15): install security updates of the distribution and new releases of the server
  promptly (`SECURITY.md`: only the newest release gets fixes); a package update restarts the
  service and migrates the store at start. OPS.1.1.3.A1, CON.8.A8.

## 3. Cryptography and keys

- [ ] **Server certificate**: ECDSA P-384 (or RSA ≥ 3072), `serverAuth`, every SIP and
  Autodiscover name in the SAN; from the organisation's CA. Check the live profile with
  `deploy/check-tls.sh HOST CA.pem` (TLS 1.3 with the hybrid ML-KEM groups, no ChaCha20,
  no TLS 1.1). SRV-SR-01, CON.1.A1.
- [ ] **No test switches**: `[ntlm_test_mode]` never in production (the server names it
  insecure; NTLM is outside the BSI profile). SRV-SR-02.
- [ ] **Separate CAs** for separate trust: the cluster CA (node certificates, SRV-SR-13/21), the
  admin client CA (`[admin] client_ca`, SRV-SR-11), the edge link CA and the SIEM CA
  (SRV-SR-64) are each a CA of their own that issues only those certificates.
- [ ] **Keys at rest**: persistent chat key, end-to-end meeting root (`[e2ee] key_file`) and
  relay secret are 256-bit random files (`commscraft-core-admin e2ee-key`, `head -c 32
  /dev/urandom`); kept only on the nodes that need them; rotated as in the operations handbook
  (the persistent chat key cannot be rotated yet).
  SRV-SR-16, SRV-SR-24, SRV-SR-53, CON.1.A4.
- [ ] **Database**: PostgreSQL with TLS, client certificate and synchronous replication as in
  `deploy/README.md`, step 5 (a password in the connection string is refused). APP.4.3.A16.

## 4. Access

- [ ] **Administrators**: one client certificate per person (fingerprint mapped to a name and
  roles in `[admin]`); least role (`read` for monitoring); four-eyes principle on user and room
  changes (`admin.dual_control`, default on; add `oidc`). SRV-SR-11, SRV-SR-44, ORP.4.A2.
- [ ] **Sign-in**: Kerberos (and TLS-DSK) for clients; an OpenID Connect provider only with DPoP
  and its keys kept fresh (SRV-SR-31, SRV-SR-42/43). Multi-factor authentication belongs to the
  identity provider (CON.10.A16, ORP.4.A21); a TLS-DSK certificate is issued after one
  sign-in and is no second factor.
- [ ] **Accounts**: users who may sign in are in `[[users]]` or the store (admin API); a user
  set `--disabled` or deleted there is revoked on every node within
  `[store] directory_poll_seconds` (SRV-SR-34). Disabling the account in the directory as well
  stops new Kerberos tickets. The address book import (`[ldap]`) only reads (SRV-SR-19).

## 5. Logging and monitoring

- [ ] **Audit chain**: keep `$STATE_DIRECTORY/audit-chain`; anchors in PostgreSQL on other hosts
  (SRV-SR-45); check regularly as in the operations handbook ("Logs and the audit chain").
  OPS.1.1.5.A3.
- [ ] **SIEM**: `[syslog]` to the organisation's collector over mutual TLS (SRV-SR-64), a
  collector CA that issues only node certificates, `{node}` per cluster node; alert on
  `commscraft_syslog_dropped_total` rising and `commscraft_syslog_connected` = 0.
  OPS.1.1.5.A6, OPS.1.1.5.A12, DER.1.A15.
- [ ] **Monitoring**: scrape `/metrics` (admin port, role `read`) and alert as in the operations
  handbook ("Health and monitoring"). DER.1.A5, DER.1.A6.

## 6. Verification after installation and after every change

- [ ] `commscraft-core --check-config /etc/commscraft-core/config.toml` (also run by the unit
  before every start).
- [ ] `deploy/check-tls.sh` against every listener (SIP 5061, HTTPS, edge).
- [ ] `ps -eZ | grep commscraft-core` shows the confined domain or profile; no denials in
  `ausearch -m AVC -c commscraft-core` / `journalctl -k | grep apparmor`.
- [ ] A sign-in with the client (Kerberos); `--verify-audit` of the journal and the SIEM copy.
