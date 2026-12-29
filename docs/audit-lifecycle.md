# Audit journal operations

**English** | [日本語](audit-lifecycle_ja.md)

Enable `server.audit_log.lifecycle` per service instance for rotation, independently stored checkpoints, verified archive retention, and recovery. See the [reference configuration](../examples/gateaegis.audit-lifecycle.toml) and [SEC-012](security/requirements.md).

## Storage and roles

- Give the service a dedicated local log directory and restricted 32-byte random HMAC key files. Use one writer and one active filename per journal. Restrict configuration editors and Fleet publishers from these directories and the service launch definition.
- Have a separate storage administrator provision an independently mounted checkpoint directory and archive. Use disjoint directories. On Unix managed directories must be owner-only, typically mode `0700`, and files must be owner-only, typically `0600`. On Windows use restrictive inherited NTFS ACLs for the service and approved operators. The application rejects reparse-point storage entries and relies on administrators for ACL policy.
- The writer needs access to read and atomically replace its current checkpoint. Use storage-side versioning or immutable snapshots controlled by the storage administrator. Keep exported checkpoint pins under credentials the writer does not have. The server reads archived history during verification. Grant write access to archived segments to the stop-and-archive workflow using separate operator credentials or a controlled maintenance identity. A separately administered read-only mount can expose the verified archive to the service.
- Keep historical keys in a restricted key store and back them up separately from journals and pins. HMAC verification requires the signing keys. A verifier with those keys can also sign, so treat verification credentials as sensitive. Access to both the keys and all trusted checkpoints allows history to be rewritten.
- Mount storage that supports durable file sync, atomic same-directory rename, and exclusive locking for the local journal. Validate these properties, storage-side snapshots, and restoration in the deployment environment. Unix also syncs parent directories. Windows durability of renamed directory entries depends on the filesystem and storage, so verify independent snapshots and exercise recovery on that platform.

## Initialize or migrate

For a new journal, create the restricted storage directories and key outside the application, then initialize while the service is stopped. Starting a configured managed journal requires an initialized checkpoint. Every process serving the same audit stream must use the same journal configuration.

```sh
gateaegis audit --config gateaegis.toml initialize
gateaegis verify-audit --config gateaegis.toml
gateaegis run --config gateaegis.toml
```

For a legacy journal, stop the service, secure a copy of the existing journal and key, and obtain the exact head with `gateaegis verify-audit --log audit.jsonl --key-file audit.key`. Add the lifecycle configuration. Provide the verified `sequence:tag` to `initialize --legacy-checkpoint` and retain that pin independently. Migration preserves the existing records and sequence. A legacy file already larger than the configured limit seals as one segment. The managed directory marker prevents a restart in legacy mode. Journals without lifecycle configuration keep the legacy behavior.

The active segment seals before the next record would exceed `max_segment_bytes` (minimum 8,704 bytes) or when its first record is older than `max_age_seconds`. Idle maintenance runs at the configured age interval, capped at 30 seconds. Allow for that interval and clock errors in wall-clock retention planning. Signed seals name each segment by its terminal sequence. Intents and outcomes can cross segment boundaries. Startup verifies the whole chain and completes an interrupted move of an already sealed file.

## Operate and verify

Stop the service to run lifecycle commands against the writable journal. The journal lock rejects concurrent maintenance. Run `verify-audit --config` for an exact comparison with the mounted head. To require a prior pin anywhere in verified history, add `--checkpoint-file /secure-pins/gateway-01.head` or `--checkpoint SEQUENCE:TAG`.

```sh
gateaegis audit --config gateaegis.toml inspect
gateaegis audit --config gateaegis.toml export-checkpoint --destination /secure-pins/gateway-01.head
gateaegis audit --config gateaegis.toml archive
gateaegis audit --config gateaegis.toml backup --destination /secure-backups/gateway-01/2026-12-29
```

- Exported pins contain only the authenticated sequence and tag. Exports require a separate restricted directory and an unused filename. Export directories, backup directories, and the configured live storage locations must be disjoint.
- Schedule `archive` in a maintenance window to copy sealed segments and verify the copies against the current independent head. Add `--prune` only after setting `retain_seconds`. The command removes a local copy only after the age threshold, matching archive copy, and checkpoint checks pass. The archive keeps historical segments so the chain can still verify from genesis. Apply storage quotas and an approved policy for the complete history.
- `backup` exports sealed segments and the active file without keys. Use a dedicated directory for each snapshot. The command writes its checkpoint after verifying the snapshot. Protect and retain the snapshot and the independently managed checkpoint together under the storage retention policy.
- For key rotation, stage a fresh key file, keep the original in `key_file`, and add the fresh file to `key_history`. With the service stopped, run `audit --config gateaegis.toml rotate-key --next-key-file /var/lib/gateaegis-keys/audit-002.key`. Verify and back up the journal before restarting. The transition is signed by the current key and names the successor fingerprint. Keep all used keys available for verification through the full history. Key rotation is administrative and journal configuration is startup-only.

The writer syncs the local record before advancing the independent checkpoint. It retains the existing bounded write admission and latches storage failures. Watch `gateaegis_audit_log_failures_total`, `gateaegis_audit_unavailable`, `gateaegis_audit_checkpoint_sequence`, and `gateaegis_audit_rotations_total`, and route `gateaegis::audit` errors to your alerting system. An intent persistence failure refuses the management change. A completion failure can occur after publication. Check the live generation or affected resource and the journal before retrying.

`check --syntax-only` rejects overlapping journal, checkpoint and archive directories before their creation. Startup still verifies the live storage and chain. While the service holds the journal lock, configuration preflight leaves checkpoint reads to the writer. `config diff` masks both the current key-file path and historical key paths.

## Investigate and resume

1. Stop the service. Have the storage owner check mounts, permissions, and the most recent independently retained checkpoint. Preserve the original journal and copy any damaged files into restricted incident storage. Keep the active filename and lifecycle lock and marker in place during maintenance.
2. Run `audit inspect` and `verify-audit --config`. The inspector reports the verified head, independent checkpoint, and counts and example sequences of intents without an outcome. Investigate these against the actual operation state. An unmatched intent may reflect an operation that took effect just before interruption.
3. If exactly one complete record reached local durable storage before the checkpoint update stopped, `inspect` reports `unanchored_tail`. After reviewing the independently stored head and the candidate, run `audit --config gateaegis.toml reconcile-checkpoint --previous SEQUENCE:TAG --candidate SEQUENCE:TAG` with the two values. The command verifies the chain, verifies both values and their one-record distance, and re-syncs the active file before anchoring the candidate.
4. For integrity failures, quarantine the affected copies or provision a fresh restricted local directory with the same active filename. Run `audit --config gateaegis.toml restore --source /secure-backups/gateway-01/2026-12-29`. Restore requires a finalized backup matching the current independent checkpoint. It will install missing files into the configured directory and refuse conflicting existing content. Re-running restore resumes an interrupted copy. Missing or inconsistent independent storage must be recovered by the storage owner from independently retained evidence. Older backups cannot authorize discarding acknowledged history.
5. Verify the restored history and any retained checkpoint pin with `verify-audit`, then restart and check the management state and metrics. Capacity and restart time depend on total retained history and storage latency. The journal and external checkpoint each require a sync per append, and historical verification reads the entire retained chain.
