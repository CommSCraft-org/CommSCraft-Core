# Operations handbook

Day-to-day operation of a CommSCraft Core pool. Installation and every configuration section:
[`deploy/README.md`](../../deploy/README.md); hardening checklist:
[`hardening.md`](hardening.md); incidents: [`emergency.md`](emergency.md).

## Programs and commands

| Command | Use |
|---|---|
| `commscraft-core --version` | version of the installed program |
| `commscraft-core --check-config FILE [--node ID]` | checks a configuration without starting (the unit runs it before every start) |
| `commscraft-core --check-relay FILE [--node ID]` | checks the relay section and its addresses |
| `commscraft-core --check-ldap FILE` | one read-only directory query; prints how many people and groups it found |
| `commscraft-core --verify-audit FILE\|- [--anchors CONFIG [--node ID]]` | checks the audit hash chain of a journal or SIEM copy, also against the anchors in the store |
| `commscraft-core-admin …` | the admin API over mutual TLS (`deploy/README.md`, "Admin API") |

## Start, stop, update

- Start and stop through systemd (`systemctl start|stop commscraft-core`, a further node on the
  same host: `commscraft-core@NAME`) or the container platform.
- **Stop drains** a cluster node first (`deploy/README.md`, "Cluster"): give the service manager
  `drain_seconds` plus a few seconds (`TimeoutStopSec`, `terminationGracePeriodSeconds`).
- **Rolling update**: one node at a time – install the new package (the service restarts and
  migrates the store at start), wait for `/readyz` 200 on it, then the next node. Read the
  release notes first; a release that changes the store's schema says so.
- **Configuration change**: edit, `--check-config`, then restart node by node. Node certificates
  of the cluster are taken while running (every 30 s); everything else needs the restart.

## Health and monitoring

- `GET /livez` (process serves) and `GET /readyz` (SIP listener up, not draining, audit log
  writable) on `[health] listen`; 503 while not ready.
- `/metrics` (OpenMetrics) and `/v1/status` on the admin port with role `read`
  (`commscraft-core-admin metrics|status`). Alert at least on:

| Metric | Alert when |
|---|---|
| `commscraft_audit_failing` | 1 (audit lines cannot be written; the node reports not ready) |
| `commscraft_cluster_nodes_up` | below the pool size |
| `commscraft_oidc_keys_expired` | 1 (no fresh keys of the identity provider) |
| `commscraft_syslog_connected` | 0 for more than a few minutes (with `[syslog]`) |
| `commscraft_syslog_dropped_total` | rising (the SIEM misses lines; the journal has them) |
| `commscraft_directory_stale` | 1 (the store is out of reach too long: only `[[users]]` can sign in, stored users are revoked) |
| `commscraft_audit_write_failures_total`, `commscraft_audit_anchor_failures_total` | rising (SRV-SR-45) |

- Capacity and measured limits: [`docs/capacity.md`](../capacity.md).

## Logs and the audit chain

- The journal has every line as JSON (`journalctl -u commscraft-core -o cat`); lines never carry
  passwords, tickets, keys or message content (SRV-SR-10).
- Check the chain regularly and after every incident, against the anchors:
  `journalctl -u commscraft-core -o cat | sudo -u commscraft commscraft-core --verify-audit - --anchors CONFIG`
  (journalctl as root or a journal reader; the verifier as `commscraft`, which opens the store
  with the server's credentials). The SIEM's copy checks the same way; lines sent again after a reconnect show as "repeated".
  With `--anchors` give the whole retained log: every anchored run must be in it, so a
  shortened period (`--since`) reports the older runs as `MissingRun`.
- Keep the journal as long as the organisation's retention requires (`SystemMaxUse`,
  `MaxRetentionSec` in `journald.conf`); the SIEM is the long-term copy.

## Users and administrators

- Users who may sign in are in `[[users]]` or the store, changed through the admin API
  (`user-put [--disabled]`, `user-delete`); the four-eyes principle and approvals are in
  `deploy/README.md`, "Admin API". A disabled or deleted user is revoked on every node within
  `[store] directory_poll_seconds` (SRV-SR-34). The address book import (`[ldap]`) only feeds
  the address book.
- New administrator: issue a client certificate from the admin CA, add its SHA-256
  fingerprint with name and roles to `[admin]`, restart node by node. Remove a leaving
  administrator the same way and revoke the certificate at the CA.

## Certificates and keys

| What | Renewal or rotation |
|---|---|
| Server certificate (SIP, HTTPS, Autodiscover) | new files in place before expiry, restart node by node; check with `deploy/check-tls.sh` |
| Cluster node certificates and CA | as in `deploy/README.md`, "Cluster" (node certificates are taken within 30 s; a CA change takes rolling restarts) |
| Relay secret (`[relay] secret_file`) | on every front end and relay alike: old secret to `previous_secret_file`, new one to `secret_file`, restart them all; remove the old one after `lifetime_minutes` |
| End-to-end meeting root (`[e2ee] key_file`) | new key from `commscraft-core-admin e2ee-key`, the old one to `previous_key_files` (at most 3) for seven days, the same on every front end |
| Kerberos keytab | new key version in the directory; keep the old key version in the keytab next to the new one until issued service tickets expired; restart node by node |
| Identity provider keys | fetched automatically; `commscraft-core-admin oidc-refresh` to fetch now |
| Persistent chat key | cannot be rotated yet: the stored chats stay encrypted with it (a new key makes them unreadable) |
| SIEM client certificate | new files in place, restart (connections are full handshakes) |

## Backup

Back up, encrypted and off the node:

- `/etc/commscraft-core` (configuration, certificates, keys, keytab) – the keys only into a
  backup with the same protection as the keys themselves; the persistent chat key never into the
  same backup as the database (without it the chats cannot be read, with it anyone can);
- the store: PostgreSQL with its own backup (base backup and WAL archive, point-in-time
  recovery), or the SQLite file in `/var/lib/commscraft-core` (stop the node and copy the
  file; the distributions' `sqlite3` is older than the store needs);
- `/var/lib/commscraft-core/audit-chain` (the chain's last value; without it the next run
  starts a fresh chain, which `--verify-audit` reports).

A restore is the reverse with the service stopped; then `--check-config`, start, sign-in test,
`--verify-audit`. Measured restore times will be added once the restore has been practised on
a replicated PostgreSQL cluster.
