# Audit logs, security events, and log redaction

GateAegis can write two dedicated JSON Lines files alongside the regular access log. Both are opt-in. Existing configurations continue to load, and access log masking applies even when neither file is configured.

```toml
[server.audit_log]
path = "/var/lib/gateaegis/audit/admin.jsonl"
key_file = "/var/lib/gateaegis/audit-key"

[server.security_log]
path = "/var/log/gateaegis/security.jsonl"
queue_records = 4096
queue_bytes = 4194304
drain_timeout_ms = 2000
max_bytes = 67108864
max_backups = 5
```

Use separate paths for each GateAegis instance and for each log, its backups, the audit key, and admin credentials. Relative paths are resolved from the process working directory. Provision the audit directory and a key file containing exactly 32 random bytes from the operating system CSPRNG. On Unix audit and security logs are created with mode `0600`, and existing logs of these types and audit keys must be owner-only. On Windows restrict the NTFS ACL on both directories and files to the service identity and authorized operators. Restrict access to access logs as well because they can contain client IP addresses and operational identifiers. Full `gateaegis check` validates existing destinations and checks journal integrity when the journal has no active writer. Server startup always verifies the journal. Audit and security sink settings require a restart to change.

## Administrative audit

The journal records Admin API authentication and operation results, including health, metrics, upstream inspection and changes, configuration reload, cache purge, and receipt lookup. CLI reload and mutation requests use these endpoints. Fleet reloads use the conditional reload endpoint and record the expected generation. Unix signal reloads requested through the CLI runtime are recorded with the `os_signal` transport.

Each signed record has a UTC Unix timestamp in milliseconds, an audit session ID that changes on process restart, a control-plane transport, authentication outcome, endpoint, operation, target type, result, reason code, and configuration generation. A known cache or upstream contributes its configured ID. Loopback records include the socket peer, and Unix socket records include the kernel UID when available. Shared bearer tokens and Windows named pipes provide no individual identity in the journal. A reload completion records the generation reported by the reload itself, with `published_degraded` for failures after publication.

Every configured Admin API mutation writes and syncs an intent before execution and a result before reporting completion. The completion references the intent sequence. Admitted mutations reserve capacity for both writes separately from the bounded read and authentication-denial queue. Reload intents use the generation observed under the reload lock. An audited signal reload continues through a normal graceful shutdown, subject to the configured shutdown deadline. A failed intent prevents the operation and returns HTTP 503. A failed completion also returns HTTP 503, so inspect the live state before retrying. An unmatched intent indicates an operation with an unknown outcome, such as a process crash, forced shutdown, or storage failure. Read-only and unauthorized responses retain their status if the journal is unavailable. The counter `gateaegis_audit_log_failures_total` and throttled diagnostics report lost writes or audit saturation. A write or sync failure latches the journal unavailable until a restart and integrity check. Admin connections rejected before an HTTP request can be identified are outside the operation journal.

With the default single-file settings, one writer appends to the audit file. Each line carries a sequence number and an HMAC-SHA-256 tag authenticating the record and previous tag. Save verified checkpoints separately in trusted storage. Verify a consistent copy or run the command while the writer is stopped. To enable automatic rotation, independent checkpoints, verified archives, and recovery, configure `[server.audit_log.lifecycle]`. [Audit journal operations](audit-lifecycle.md)

When a reload intent cannot be persisted, HTTP 503 includes `error: audit_unavailable` and the generation still active at rejection, with or without Aegis Guard. Fleet uses this confirmed refusal to restore the staged configuration file. An unavailable completion record can follow publication, so its generic HTTP 503 still requires checking the live state.

```sh
gateaegis verify-audit --log admin.jsonl --key-file audit-key
gateaegis verify-audit --log admin.jsonl --key-file audit-key --checkpoint '<sequence:tag>'
```

Verification prints the current checkpoint and fails if a supplied checkpoint is absent or the chain fails verification. A valid prefix can survive tail deletion, so detecting rollback requires an independently stored checkpoint. Protect the key separately from the journal. Schedule retention before disk space is exhausted. To archive, stop the writer, verify and preserve the complete journal and final checkpoint, then start a new journal with a new key and retain the old verification key securely. On integrity failure, preserve the affected file and compare it with trusted copies and checkpoints before restoring service.

## Security events

Events are emitted where GateAegis makes the decision. Each includes its timestamp, configuration generation, plane and listener, source IP when available, route ID for a matched HTTP route, action, reason code, and HTTP status when applicable. The source is the effective client address after configured proxy trust checks, or the socket peer for checks before that stage. Example reasons include `route_acl`, `jwt_auth_denied`, `api_role_denied`, `secure_link_denied`, `rate_limit`, `stream_acl`, `tls_client_certificate_required`, `tls_sni_host_mismatch`, and `quic_address_validation_required`. An upstream application response with the same status alone does not produce an event.

The security writer uses a bounded background FIFO and drops the newest record if its record or byte budget is exhausted. The default budgets are 4096 records and 4 MiB, and the default shutdown drain wait is 2000 ms. The gateway continues to enforce the policy when events are lost. Monitor `gateaegis_security_log_dropped_total` and `gateaegis_security_log_write_failures_total`. Security events are best effort, including during crashes, and do not have the audit journal's integrity or durability guarantees. Set `max_bytes` to enable size-based rotation, with five backups by default.

## Access and diagnostic log masking

Aegis Guard records its decisions in the configured audit journal with operation `aegis_policy_check` and in security events with plane `aegis_guard`. The policy audit write uses the serialized publication path and stays available when the read-only audit queue is full. A write failure prevents startup or publication of a new generation. Reload denials also use the management completion record when the journal is writable. Records contain fixed decision and reason codes and the active generation at evaluation. [Aegis Guard operations](aegis-guard.md)

JSON, Combined, and custom HTTP access logs emit path-only `request_uri` and `uri`, including early rejections. Referer values appear as `[redacted]` when present. Credential headers, cookies, JWTs, cache purge keys, request bodies, and raw authentication or audit errors are excluded from the structured logs. The custom format has a fixed variable list. Request-header and query variables outside that list do not expand. Logging masks leave the URI and headers used for routing, signature checks, and forwarding intact.

If credentials or personal data can appear in URL path segments, set `redact_path = true` in `[server.access_log]`. This covers early rejections and route overrides. When an individual matched route enables redaction, it stays enabled through internal redirects. Path filters still use the normalized path before masking. Ordinary access fields such as the client IP, host, User-Agent, route ID, and verified SPIFFE identity can contain operational or personal data. Use restricted retention, avoid placing credentials in those fields, and keep operator diagnostics such as explicit configuration inspection output in a trusted terminal.

---

**English** | [日本語](security-logging_ja.md) · [Documentation](README.md) · [Audit journal operations](audit-lifecycle.md)
