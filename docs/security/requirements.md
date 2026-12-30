# Security requirements and verification records

**English** | [???](requirements_ja.md)

[requirements.toml](requirements.toml) maps each requirement to implementation files, checks and their scope. The register describes available controls. The JSON report records the checks observed for one commit. A passing test covers its assertions only.

| ID | Control | Evidence |
| --- | --- | --- |
| SEC-001 | Admin endpoint isolation | Loopback authentication and token preservation on bind failure |
| SEC-002 | HTTP credential handling | Header sensitivity and forwarding through Rust hooks |
| SEC-003 | Cache isolation | Origin scope, response sharing and authenticated forwarding |
| SEC-004 | TLS policy | Identity compatibility and policy changes on reload |
| SEC-005 | Reload safety | Last good configuration and concurrent reloads |
| SEC-006 | Policy B | Resolved dependencies and features on all supported native targets |
| SEC-007 | Release integrity and provenance | [Signed build and SBOM verification](release-verification.md) for a specific tag |
| SEC-008 | Inference admission and stream lifetime | Model authorization, bounded generation, budget settlement, cancellation, first output deadlines, telemetry fallback, worker isolation through reloads and tenant-scoped KV estimates |
| SEC-009 | Aegis Guard configuration gate | Effective route checks including nginx virtual hosts and unknown directory index transitions, ACL bounds, reload generation retention, Fleet rejection, and secret-free policy diagnostics |
| SEC-010 | Signed Aegis Guard policy | Signature and trust refusal, durable revision floor, protected path separation, key recovery, CLI verification, and Fleet restart and rollback behavior |
| SEC-011 | Aegis Guard deployment presets | Five generated pairs, SNI and tenant validation, redacted change counts, encrypted-key preflight, no-clobber output, loopback ACLs, and audit verification |
| SEC-012 | Long-term audit integrity and recovery | Segment continuity, live checkpoint verification, independent checkpoints, verified retention and restore, key-history redaction, and Fleet recovery after a confirmed audit refusal. [Operations](../audit-lifecycle.md) |
| SEC-013 | nginx migration security | Policy decisions on the serialized candidate, source and destination retention, effective protection diff, redacted output, and loopback publication and path-masking parity |
| SEC-014 | Fleet running configuration integrity | Authenticated source and generation checks, signed policy binding, drift holds, late canary failure and rollback, heartbeat expiry and renewal, and a live managed audit handoff. [Fleet integrity](../fleet-integrity.md) |
| SEC-015 | Live nginx migration cutover evidence | Bounded loopback HTTP/1.1 and Policy B HTTPS comparisons, independently declared expectations, and masked cutover findings. [Live comparison](../nginx-parity.md) |
| SEC-016 | Independent managed audit delivery | Verified sealed history, durable retries and incident state, and delivery of Fleet reload and drift evidence to storage and a loopback HTTPS receiver. [External delivery](../audit-delivery.md) |

## Reproduce the CI checks

The combined SEC-010 through SEC-013 checks cover signed nginx migration, default-server routing and slash redirects, and conditional reload refusals under a signed strict preset across audit rotation. [Combined deployment workflow](../guard-deployment.md)

The SEC-014 and SEC-016 integration test follows a Fleet deployment, an out-of-band reload and a disk-only restore through a rollout hold and verified sealed delivery. SEC-015 exercises the actual comparison command against running staging listeners. The nginx binary rehearsal and tests of production assets and storage are separate operational checks. [Combined deployment workflow](../guard-deployment.md)

SEC-014 also covers local reload audit failures, restart rebinding, interrupted rollback and mixed-version opt-ins. SEC-015 tests transfer framing, representation length, unused allowances, empty header values and separate TLS cipher and key exchange findings. SEC-016 tests live checkpoint replacement, backlog drain, oversized legacy journal migration and credential refresh between polls. The daemon's Unix SIGTERM test runs separately from the portable register.

Run from a clean checkout with Rust, Git and Python 3.11 or newer.

```sh
python scripts/security_evidence.py --report target/security-evidence.json
python -m unittest discover -s scripts -p "test_*.py"
```

The first command runs the full locked workspace tests and the all-target Policy B check. The report records UTC times, Git HEAD, runner OS, Rust host and version, command exit codes, test totals and outcomes for each mapped test. Local changes are outside the recorded commit. CI uploads `security-evidence-<OS>` for 30 days, including reports from failing checks when available. A PR run may use a synthetic merge commit. Use the report's commit when comparing results.

For SEC-001 through SEC-005 and SEC-008 through SEC-016, use `source/path.rs::full_test_name` in the register. Copy the full name printed by the Rust test harness, including module prefixes. Missing, ambiguous or unsuccessful mapped tests fail the check, as do missing summaries, ignored or filtered tests and failed commands. Keep implementation and test paths current when moving files. For SEC-006, check the policy command's target list and exit code.

`ci_checks_passed` covers the commands in this report. SEC-007 stays `requires-tag-verification` in CI. The release workflow records signed evidence for tagged releases separately. The [security policy](../../SECURITY.md) describes the limits of internal verification.
