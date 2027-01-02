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
  passwords, tickets, keys or message content (SRV-SR-10). Each line names its node (`node`:
  the cluster node id, else the server's name); in a SIEM that collects many nodes, check each
  node's chain on its own lines (filter by `node`, then `--verify-audit - --anchors CONFIG --node ID`).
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
  (`user-put [--disabled]`, `user-delete`, `user-revoke-certificates` for the TLS-DSK
  certificates of an address, SRV-SR-67); the four-eyes principle and approvals are in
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

Back up, encrypted and off the node (SRV-SR-65), in separate archives:

- the persistent chat key (`[persistent_chat] key_file`) in an archive of its own, never with
  the database or the state directory (without it the chats cannot be read, with it anyone
  can); the other keys only into a backup with the same protection as the keys themselves;
- `/etc/commscraft-core` without the chat key (configuration, certificates, keys, keytab);
- the store: PostgreSQL with its own backup (below), or the SQLite file in
  `/var/lib/commscraft-core` (stop the node and copy the file; the distributions' `sqlite3` is
  older than the store needs);
- `/var/lib/commscraft-core/audit-chain` (the chain's last value; without it the next run
  starts a fresh chain, which `--verify-audit` reports).

Encrypt backups with AES-256 or, where the backup tool encrypts to a public key, with a hybrid
post-quantum scheme (ML-KEM with ECDH), never a classical-only one (SRV-SR-65). Keep a checksum
list with every backup and check it before a restore. Keep at least one copy that the pool and
its administrators' daily accounts cannot change or delete (write-once storage, or a backup
host that pulls and is not reachable from the pool), so that an attacker who takes the pool
cannot take the backups with it.

### PostgreSQL

The store needs nothing beyond PostgreSQL's own tools (PostgreSQL 17 documentation, chapter 25
"Backup and Restore"):

- a continuous WAL archive: `pg_receivewal` on the backup host, connected over TLS with the
  replication role's client certificate (`sslmode=verify-full`, no password), or `archive_command`;
- a weekly full base backup: `pg_basebackup -X stream -c fast` from any member;
- daily incremental base backups (PostgreSQL 17: `summarize_wal = on`,
  `pg_basebackup --incremental=PREVIOUS/backup_manifest`), merged for a restore with
  `pg_combinebackup`;
- every backup, and a combined one, checked with `pg_verifybackup`;
- the Patroni dynamic configuration (`patronictl show-config`), saved with every full backup;
- after a restore: `pg_amcheck --heapallindexed` over the databases.

Two cases, both practised:

- **Data lost, cluster intact** (a wrong change, a deleted table): copy the base backup into a
  separate instance; add to its `postgresql.auto.conf` its own port, socket only,
  `archive_mode = off`, `synchronous_standby_names = ''`, a `restore_command` that copies from
  the WAL archive, `recovery_target_time` just before the mistake and
  `recovery_target_action = promote`; create `recovery.signal` (without it the target is
  ignored and the instance stops at the end of the backup); start it and take what was lost
  from there. The cluster keeps running.
- **Cluster lost:**
  1. stop every member and the WAL receiver;
  2. copy the receiver's last `.partial` segment under its name without the suffix (the
     receiver renames it only when it is complete; it holds the last transactions);
  3. remove the cluster from the DCS (`patronictl remove SCOPE`) and put the old data
     directories aside;
  4. start one member with a Patroni custom bootstrap: `bootstrap.method` with a command that
     copies the base backup into the data directory, `recovery_conf` with `restore_command` and
     `recovery_target_timeline: latest`, and the saved dynamic configuration in
     `bootstrap.dcs`;
  5. start the others, which clone from it; then the WAL receiver against the new primary
     (the archive continues on the new timeline) and a new full base backup.

### Measured

Lab, 2026-12-28: three members (Patroni 4.0, PostgreSQL 17, 2 vCPUs, 2 GB each), a test database
of 606 MB (pgbench scale 40) next to the store; the core node with SQLite.

| Step | Data | Time |
|---|---|---|
| Full base backup over TLS from the primary | 654 MB | 14.4 s (45 MB/s) |
| `pg_verifybackup` of it | 654 MB | 1.7 s |
| Incremental base backup after 60 s of writes (11 890 transactions) | 170 MB | 5.4 s |
| `pg_combinebackup` full + incremental | 824 MB in | 9.7 s |
| Point-in-time restore into a separate instance (copy 2.0 s, WAL replay 8.3 s, promotion) | 177 MB of WAL | 14.1 s |
| Restore of the combined backup into a separate instance | – | 11.1 s |
| `pg_amcheck --heapallindexed` of both databases | 615 MB | 5.2 s |
| Cluster lost: start of the restored member until it accepts writes | 48 MB | 3.5 s |
| Cluster lost: until the synchronous standby streams again (two members cloned) | – | about 24 s |
| Core node: backup (stop, two archives: chat key, the rest; start) | 1.1 MB | 0.19 s without service |
| Core node: restore (stop, unpack, `--check-config`, start) | 1.1 MB | 0.30 s without service |

The point-in-time restore stopped before the first commit after the target time: the rows of
before were there, the table dropped after it was back. After the loss of the whole cluster
every transaction committed before it was there (500 of 500 rows written just before, the
`.partial` segment included). The WAL replay ran at about 21 MB/s; a restore takes the copy of the base backup plus the replay of
the WAL since it, so daily incremental backups keep the replay short. Times on the operator's
storage and data size differ; practise the restore regularly (BSI CON.3.A15) and record the
times.

### Restore of a node

With the service stopped:

1. if the node's own `audit-chain` survived, set it aside: the next run then continues the
   chain. With the backup's older value instead, `--verify-audit` over the journal or the SIEM
   copy that still holds the runs before the restore reports exactly one `Gap` at the first
   run after it (measured); record the restore so that this gap can be explained;
2. unpack `/etc/commscraft-core`, the chat key and the state directory, put the surviving
   `audit-chain` back;
3. check owners and modes as in [`hardening.md`](hardening.md) ("File modes"),
   `--check-config`, start, sign-in test, `--verify-audit`.
