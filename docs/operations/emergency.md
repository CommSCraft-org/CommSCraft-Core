# Emergency handbook

What to do when something goes wrong. Each case: how it shows, what to do first, how to
return to normal, what to keep as evidence. The organisation's own incident process (reporting
paths, DER.1.A3) comes first; this handbook covers the product's part.

Always: keep the journal and the SIEM copy of the affected nodes before changing anything, and
check the audit chain (`--verify-audit`) once the situation is stable.

## A node fails

- Shows: `/readyz` fails, `commscraft_cluster_nodes_up` drops, clients of that node sign in
  again.
- The other nodes take its partitions after `down_after` seconds; its users are served where they
  arrive. Nothing to do for the service itself.
- Then: find the cause in the node's journal, repair or replace it, start it; users move back
  at `hand_over_per_second`.

## The database fails over

- Shows: failed writes in the journal (`store:`) for the failover time (measured 1.7 s to
  31 s, `deploy/README.md` step 5), then normal operation.
- The server connects to the new primary by itself (`target_session_attrs=read-write`) and
  repeats the interrupted operation once; nothing to do.
- If no primary is left: security-relevant changes are not confirmed (SRV-SR-38); after
  `directory_stale_seconds` (default 300; `commscraft_directory_stale` = 1) only `[[users]]` can
  sign in and the stored users' sessions are revoked (fail closed); restore the database cluster first (its own runbook), then check the nodes.

## The audit log cannot be written

- Shows: `commscraft_audit_failing` = 1, the node reports not ready and gets no new clients.
- Free the journal's storage or repair the state directory; the node becomes ready again by
  itself. Then `--verify-audit` over the period.

## The audit chain reports a problem

- Shows: `--verify-audit` lists `Malformed`, `Broken`, `Gap`, `AnchorMismatch`, `Truncated` or
  `MissingRun`.
- Treat it as a possible manipulation of the log host (threat A6, SRV-SR-14/45): isolate the node,
  keep the journal, the SIEM copy and the store's anchors, compare the copies. A single `Gap`
  also follows a lost state file (`audit-chain`) or a restore that put back an older one
  (SRV-SR-65); compare it with the record of the restore.

## The SIEM's collector is away

- Shows: `commscraft_syslog_connected` = 0, warnings "syslog: …" in the journal,
  `commscraft_syslog_dropped` rising once the queue is full.
- The service is not affected; the journal keeps every line. Repair the collector; the server
  reconnects (at most 60 s apart) and sends what is queued. Lines dropped meanwhile are in the
  journal: import them from there if the SIEM needs them complete.

## A key or certificate is compromised

| What | First step | Then |
|---|---|---|
| Server certificate key | revoke at the CA, new key and certificate, restart node by node | check clients connect (`check-tls.sh`) |
| Cluster node key | take the node out of the pool; the server checks no revocation lists, so a stolen node certificate stays valid at the peers until it expires: rotate the cluster CA (`deploy/README.md`, "Cluster") or rely on short-lived CSI certificates | revoke at the CA for the record |
| Admin client certificate | remove its fingerprint from `[admin]` and restart node by node (that is what shuts it out; no revocation lists are checked) | revoke at the CA; review the audit log for that administrator's requests |
| Kerberos keytab | new key version in the directory, a new keytab with only the new key version (unlike a routine rotation, no overlap), restart | review sign-ins in the audit log |
| Identity provider signing key | `commscraft-core-admin oidc-invalidate KEY-ID` (none named: all keys; approved by a second administrator when `oidc` is in `dual_control`), then `oidc-refresh` once the provider has new keys (SRV-SR-42) | add the key ID to `oidc.denied_key_ids` so that it stays refused after a restart |
| Relay secret | new `secret_file` without `previous_secret_file` on every front end and relay, restart them all (old tokens are refused) | – |
| End-to-end meeting root | new `key_file` without `previous_key_files`, restart all front ends (the old root is no longer announced) | – |
| Persistent chat key | take persistent chat out of service and keep the stored chats away from the key's holders; the key cannot be rotated yet | – |

## An account is compromised

- `commscraft-core-admin user-put SIP PRINCIPAL --disabled` or `user-delete SIP` (approved by a
  second administrator under the four-eyes principle); disable it in the directory too, so that
  no new Kerberos tickets are issued. An account in `[[users]]` of the configuration: remove the
  entry and restart node by node (these accounts also sign in while the store is stale).
- Every node then ends its sessions, registrations and media permissions within
  `directory_poll_seconds` (SRV-SR-34); new sign-ins are refused. Review its activity in the audit log
  (sign-ins, peers).

## A device with a user certificate is lost

- `commscraft-core-admin user-revoke-certificates SIP` (no second administrator needed): every
  TLS-DSK certificate of that address issued until now is refused on every node within
  `directory_poll_seconds`, the sessions signed in with one end (SRV-SR-67). The user keeps the
  account; on the user's other devices the client needs a new certificate from the certificate
  service (the revoked one stays refused with 403). If the Kerberos password may be known too,
  disable the account as above.

## Attack on availability

- Shows: many refused connections, load shedding (SRV-SR-07, SRV-SR-41), rising latencies.
- The limits per connection, account and source hold by themselves; block abusive sources in
  front of the edge (firewall, DDoS protection). Do not raise limits during an attack.

## Restore after a total loss

Order: database (or SQLite file), `/etc/commscraft-core`, `audit-chain`; then start one node,
check (`--check-config`, `/readyz`, sign-in, `--verify-audit`), then the others. Procedure for
lost data and for a lost database cluster, with measured times: "Backup" in
[`operations.md`](operations.md).
