# PQC operations

GateAegis now exposes a secret-free TLS/PQC operations report through the library and CLI. The
report combines configured profiles, downstream listeners, HTTPS upstream trust boundaries,
certificate public-key metadata, and optional bounded live negotiation counters.

```text
gateaegis tls readiness --config gateaegis.toml
gateaegis tls inventory --config gateaegis.toml --json
gateaegis tls migration-plan --config gateaegis.toml --live
gateaegis tls compliance-report --config gateaegis.toml --json > pqc-report.json
```

`--live` reads only the fixed PQC counters exposed by the isolated Admin API, including downstream
offers/negotiation and established upstream PQC mTLS connections. Unknown metrics are reported as
unavailable. The report never includes certificate paths, private keys, passphrases, trust-bundle
contents, bearer tokens, or endpoint socket addresses.

The inventory distinguishes these conditions.

- `ready` means the configured policy and inspected public certificate material satisfy the
  report's PQC posture.
- `partial` means a compatible or classical fallback remains configured and a migration action is
  emitted.
- `not_ready` means a required profile, certificate, trust bundle, or certificate rotation
  preflight is unknown, expired, or invalid. Missing live counters remain an explicit observation
  gap and do not by themselves change the static status. Missing ACME material is intentionally
  unknown until the issued certificate is available for preflight.

`inventory` is an observational command and exits successfully even when the inventory contains
`not_ready` items, so its JSON can be archived before migration. `readiness`, `migration-plan`, and
`compliance-report` return a non-zero exit status for `not_ready` while still emitting the report.

Certificate file entries are loaded through the same Pure-Rust preflight path used by `gateaegis
check`. This performs key/certificate consistency and policy checks, records the public key class,
chain length, expiration timestamp, and existing secret-free diagnostics. No private material is
retained in the report.

The library entry point is `gateaegis_core::pqc_ops::build_pqc_report`. Applications can pass
Prometheus text returned by the existing Admin API to `build_pqc_report` or parse it with
`parse_live_metrics`. The parser has a fixed line bound and accepts only fixed metric names, so
user-controlled labels cannot create unbounded state.

## Rotation procedure

1. Run `tls inventory --json` and archive the output with the configuration revision.
2. Add the replacement certificate and target profile in a staged configuration.
3. Run `tls readiness --json` and `gateaegis check` before changing the live listener.
4. Use `tls migration-plan --live` to compare configured posture with observed negotiation
   counters. A missing live source is an explicit observation gap.
5. Reload only after the report is acceptable, then run `tls compliance-report --live` again.

This report is an operational aid. It does not claim a cryptographic audit or FIPS certification.

## Interpreting the evidence

A deployment without HTTPS listeners or HTTPS upstreams is reported as
`not_applicable`. HTTPS trust bundles and client identities are checked
locally. This cannot establish how a remote peer would negotiate. The
inventory omits migration steps. The migration plan includes preflight and
canary steps. A requested but missing or truncated live snapshot fails the
readiness, migration and compliance commands. The report is still emitted.

Offer counters depend on ClientHello observation (`enable_ja4`). A zero count
may reflect disabled collection. Negotiation counts span all generations
since counter reset. Record two snapshots over a representative window and
compare the deltas before deciding whether to remove fallback.

---

**English** | [日本語](pqc-operations_ja.md) · [Documentation](README.md) · [Production configuration](../examples/gateaegis.production.toml)
