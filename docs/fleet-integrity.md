# Fleet configuration integrity

**English** | [日本語](fleet-integrity_ja.md)

The [combined deployment guide](guard-deployment.md) connects [live nginx comparison](nginx-parity.md), approval of the exact candidate, Fleet rollout, and [external delivery of sealed audit history](audit-delivery.md).

Fleet verifies that the running generation uses the exact bytes of an approved, self-contained TOML file. This includes comments, whitespace, and line endings. The server derives SHA-256 from the bytes it parsed, and publishes the identifier with the configuration snapshot after startup or reload. Changes to the file alone leave that running identifier unchanged. Rejected reloads retain the old generation and identifier. If a reload publishes a degraded generation, its identifier describes the TOML of the generation that actually went live. Health and readiness checks still apply.

Use `gateaegis run --config` or `ServerBuilder::from_config_file` for startup. Disk reloads through the library, Admin, Unix `SIGHUP`, and Fleet track the same source information. Non-empty `include` lists, programmatically assembled configurations, and in-memory server overrides make the single-file identity unavailable. Expand includes before enrollment. Certificates, CRLs, key and token files, other externally referenced assets, and dynamic upstream state are outside the byte comparison. Manage and verify those inputs separately. Signed Aegis Guard policy verification and rollback rules still apply.

## Observe and recover

Each completed reconciliation writes the result and the watcher heartbeat together, even for an unchanged generation. Both successful and failed observations renew the heartbeat. In `fleet status`, `receipt.observed_at_ms` and `expires_at_ms` are Unix timestamps in milliseconds. The lifetime is `--healthy-seconds` plus the two-second re-observation delay and three seconds of grace, seven seconds by default. The same expiry applies to `--once`. A slow store can cause expiry just as a stopped watcher can.

| `freshness` | Interpretation and action |
| --- | --- |
| `fresh` | Within the observation lifetime. A failed probe can still be fresh, with `receipt.ok: false` and `receipt.reason: readiness_failed`. |
| `stale` | Expired. Check the watcher, server, Admin API and writes to the shared store. |
| `missing` / `unknown` | The receipt is absent or lacks a timestamp. Check the target and watcher version. |
| `clock_skew` | The observation is over one second ahead of the controller. Synchronize all clocks. A slow watcher clock can cause early expiry. |

Issued nodes require `fresh` for `accepted: true`. A historical `receipt.ok: true` or `phase: committed` alone cannot establish current health. Unissued nodes retain `accepted: null`.

`fleet status` shows the last receipt. A receipt includes `integrity` (`match`, `mismatch`, or `unavailable`), `observed_generation`, the opaque `observed_instance` when known, the observed signed policy when configured, and a reason on failure. Status only sets `accepted` for the current desired target with a successful integrity match. The controller polls the store and therefore only knows the observations the watchers have delivered. Already issued targets may be in flight when it detects a stop.

The watcher checks the running bytes before applying a first release, advancing a settled release, or restoring a backup. A running mismatch, an unverifiable identity, or a conflicting generation or disk file can stop rollout. A file restored on disk while different bytes are running does not authorize either a deployment or a rollback. On a stop, inspect the receipt and the node's management audit, then identify the authorized running and on-disk configuration. Apply the approved configuration through the trusted local management path after identifying which bytes should be active. Re-observe the affected nodes and check their new receipts before reissuing `fleet rollback` for an unfinished release. Keep the journal and backup during diagnosis. A reload of the approved bytes can restore an integrity match while leaving the journal's original rollback generation binding in place. If that binding still prevents rollback, reconcile with the operator-approved configuration and restart procedure before resuming.

A confirmed refusal before publication can restore the staged file while the original generation, instance and configuration are still running. For an interrupted switch, the journal records which bytes could be active at the original generation and its immediate successor. Automatic compensation requires the original startup instance and checks the expected running bytes and the staged file. A settled release may be rebound at generation 1 with identical configuration bytes and, when signed, identical verified policy identity. An approved rotation to a higher revision in the same signed policy stream permits re-observation and a later release. It leaves the previous signed rollback binding intact.

On an unsigned node, a settled journal from an older watcher without an instance field can also acquire the generation 1 binding after a byte-exact restart. During rollback, the watcher can resume a backup staged before publication. If the backup already went live and its file still matches, it can confirm completion without publishing another generation. An unexpected disk edit stops this recovery with `configuration_disk_drift`. In that case `integrity: match` can still describe the running TOML, while `accepted: false` shows the requested rollback did not settle.

Keep watchers running after commit. The mailbox check normally repeats every 250 ms. Re-observation of an unchanged target is scheduled two seconds after the preceding reconciliation completes. Readiness and Admin latency add to the interval. With management audit enabled, steady-state Admin reads also generate records. Include their measured volume when sizing journal and delivery retention. [Capacity and delivery timing](guard-deployment.md)

If an interrupted switch cannot be tied to the original instance, pause its watchers and preserve the store, local journals and backups. Reconcile every issued node to an operator-approved configuration and verify its running state. If the unfinished release remains blocked, retain the old store as evidence and enroll the reconciled nodes in a new store with fresh node IDs and a higher release revision. This keeps unresolved rollback bindings available for review.

## Admin and audit

The isolated Admin `GET /config/active` endpoint returns generation, startup instance, and the active digest to an authenticated management client. Treat the digest and the Fleet store's existing candidate digests as private operational data, because a digest is derived from the entire file. The public data plane, Admin `GET /healthz`, and audit records omit the active digest. Where `[server.audit_log]` is configured, correlate `server_startup`, reload records, and `check_configuration` on `/config/active` by audit session and generation. A drift check records a fixed reason and an observed instance when available. A conditional reload compares the instance, generation and current source under the reload lock before it reads and publishes the staged TOML. The authorized operation records omit configuration text, digests, and credentials. Check for audit write failures using the existing [audit log operations](security-logging.md).

`server_startup` records activation when the server has both an identifiable single-file TOML source and an Admin startup instance. An error writing that result after activation increments `gateaegis_audit_log_failures_total`. A managed write or sync failure also latches `gateaegis_audit_unavailable`. Check these metrics, verify the journal and confirm the live generation before accepting a deployment that requires startup evidence.

With management audit enabled, local disk, signal, memory and active-files reloads write an intent against the pre-reload generation and link their result to it. An intent or Aegis Guard audit failure refuses publication and reports `audit_unavailable` with the retained generation. An unavailable completion record reports `reload_audit_completion_failed` with the publication status and generation. Check that state before retrying. An active-files reload refreshes TLS assets from the running configuration and retains its TOML identity even if a different file is on disk.

## Upgrade an existing fleet

1. Pause deployments. Upgrade and restart servers with the approved single-file TOML in place. Preserve node journals and backups. Reconcile interrupted switches from an older version with an operator before continuing, since an old pending journal cannot prove its startup instance.
2. Upgrade watchers and re-observe the current desired targets. Use the new controller CLI to confirm `freshness: fresh`, `integrity: match`, the observed generation and instance, and the expected signed policy where applicable.
3. Use the upgraded controller's default `deploy` and `rollback`. New strict targets require the integrity protocol and a fresh receipt. Upgrade any watcher that still reports a match without an observation timestamp.

Only an explicitly compatible target with `--allow-legacy-receipts` can use an untimed, unverified legacy receipt. This exception provides no heartbeat assurance. A timestamped receipt that expires always stops acceptance.

For a temporary mixed-version rollout, `fleet watch --allow-legacy-server` permits the legacy Admin protocol only when the server does not support the dedicated endpoint and the release and local journal permit legacy operation. `fleet deploy --allow-legacy-receipts` and `fleet rollback --allow-legacy-receipts` accept legacy receipts for compatible releases. These receipts show `unavailable` and cannot prove running bytes. Both migration flags preserve policy and existing generation checks, and a reported mismatch still stops the controller. Remove the flags after the fleet attests its current release. A server that supports the endpoint but reports no file identity still requires operator reconciliation.

Use both opt-ins for a mixed release. A successful legacy receipt remains `integrity: unavailable` with `accepted: false` even when the compatible controller has committed or rolled back the release. A target already issued in strict mode still requires verified integrity.

## Try the loopback example

In a private local directory, copy the [node TOML](../examples/fleet-integrity.node.toml) to `node.toml`, and copy the [candidate](../examples/fleet-integrity.candidate.toml) and [plan](../examples/fleet-integrity.plan.toml) using their original names. Create `store` under that directory. Run the server and watcher in separate terminals with that directory as the working directory, then run the controller commands there. The example uses loopback ports 8080 and 9909. The server creates its own Admin token file. To collect audit evidence, provision an audit key and add identical `[server.audit_log]` settings to both configurations before starting the server.

```sh
gateaegis run --config node.toml
gateaegis fleet watch --store store --node demo --config node.toml --probe 127.0.0.1:8080 --probe-host health.test --probe-body ready
gateaegis fleet deploy --store store --plan fleet-integrity.plan.toml
gateaegis fleet status --store store
gateaegis fleet rollback --store store --revision 1
```

Both configurations expose an explicit `health.test` route on `/healthz` with the exact body `ready` and no newline. The watcher rejects the built-in diagnostic response. The separate `/release` route displays the baseline or candidate. [Readiness probe behavior](fleet-rollout.md)
