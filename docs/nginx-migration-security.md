# Review nginx migration security

**English** | [日本語](nginx-migration-security_ja.md)

Keep the Aegis Guard policy and the trusted pre-migration baseline under the control of the people who approve security changes. The baseline is a GateAegis TOML configuration that records the protections verified on the current deployment. Use the same HTTP bind addresses and ports to compare corresponding listeners. Record any listener moves explicitly in the cutover review. Protect the source, baseline, candidate, and referenced credentials using restricted directories.

From the repository root, use the synthetic [nginx, baseline and policy examples](../examples/nginx-security/) to exercise the migration workflow.

```sh
gateaegis migrate nginx examples/nginx-security/nginx.conf \
  --aegis-policy examples/nginx-security/policy.toml \
  --baseline examples/nginx-security/baseline.toml --json

gateaegis migrate nginx examples/nginx-security/nginx.conf \
  --aegis-policy examples/nginx-security/policy.toml \
  --baseline examples/nginx-security/baseline.toml -o candidate.toml
```

The first command emits a JSON report without publishing a file. The second writes the candidate and emits a human-readable report on stderr. Without `--json` or `--output`, a successful command writes the candidate to stdout. Treat that TOML as sensitive. Structured reports contain fixed codes and zero-based listener and route indexes in the loaded baseline and the generated configuration. For a baseline with includes, indexes follow the expanded configuration order. Source diagnostics contain one-based line numbers, severity and codes. Inspect the source and candidate in a restricted environment to resolve flagged lines and indexes.

- `--aegis-policy` evaluates the exact generated TOML after parsing and semantic validation. `observe` reports violations and unknowns, `enforce` rejects violations, and `strict` also rejects unknowns. The report's `aegis_guard.allowed` records this decision. Policy rejection exits with code 2.
- `--strict` checks the converter's manual-action diagnostics. A manual action under `--strict`, an unreadable or invalid input, a failed semantic check, or an output error exits with code 1. Rejection and these errors preserve the destination. The regular nginx conversion keeps its existing behavior when the report options are omitted.
- `--baseline` compares configured protections and is advisory. `added` and `removed` mark changes in reachability or control presence. `weakened` and `improved` describe directional changes to specific protections. An ACL replacement can narrow one address range while broadening another. `unknown` identifies indeterminate behavior or a change whose direction needs review. A changed winning matcher identifies a different precedence outcome, even when a fallback still serves the request. `nginx_unknowns` flags source semantics independently of the policy decision.

The comparison uses GateAegis's routing table for exact and wildcard hosts, nginx default servers, longest prefixes, priority prefixes, exact paths, suffixes, and implicit slash redirects. It checks ordered ACLs at CIDR boundaries, configured local authentication and the presence of external authentication, inbound TLS and client verification, TLS on configured upstream connections, and logging and path masking. It compares access log coverage and masking independently and applies inherited global path masking to route loggers. The sample reports weaker path masking because the converter cannot preserve its custom nginx log format.

The report's `nginx_runtime_not_verified` status marks the limit of the comparison. nginx includes, default vhost fallback, wildcard depth, regex matches, internal redirects, rewrites, client IP rewriting, conditional authentication and external auth decisions can change the effective result. Review line-specific warnings, regex and dynamic-routing unknowns, and analysis limits before cutover. Stream listeners, Unix sockets, QUIC-specific behavior, resource contents, log delivery and remote services require deployment evidence. Static checks do not open credential or trust files or connect to the origin. Trusted files at identical paths can change independently of either configuration.

After resolving the findings, verify the final file and provisioned resources with `gateaegis check -c candidate.toml --aegis-policy policy.toml`. Use `gateaegis migrate verify-nginx` with trusted traffic cases for important host, path, client range and authentication outcomes. Stage on an isolated listener and exercise TLS handshakes, upstream verification, denial paths and audit delivery before cutover. Pass the independently managed policy to `gateaegis run` so startup and reload apply the same policy. See the [Aegis Guard operations guide](aegis-guard.md) and the [configuration inspection guide](config-inspection.md).

Use `--require-signed-policy` and its trust, signature and state options to require the approved signature during conversion. [Signed conversion and deployment workflow](guard-deployment.md)
