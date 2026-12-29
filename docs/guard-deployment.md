# Deploy Aegis Guard with signed policy and managed audit

**English** | [日本語](guard-deployment_ja.md)

1. Select a [preset](aegis-presets.md) and generate the policy and server configuration into a staging directory. Review both files. Keep the server configuration in the deployment channel and deliver the approved policy and detached signature through the process in [Signed Aegis Guard policies](signed-aegis-policy.md). Keep the signing key offline and give each server instance its own protected revision state.
2. For a strict preset, provision the required audit journal and security event log. To enable audit rotation, add `[server.audit_log.lifecycle]` to the generated server configuration. Put the audit journal, independently administered checkpoint, and optional archive in disjoint directories. Give the security event log its own destination outside the journal and checkpoint directories. Follow the storage ownership, initialization, and pinning steps in [Audit journal operations](audit-lifecycle.md).
3. Run `gateaegis audit --config candidate.toml initialize` for a new managed journal and verify it with `gateaegis verify-audit --config candidate.toml`. For an existing journal, use the legacy migration procedure. Run `gateaegis check --config candidate.toml` with all five signed-policy arguments below to verify the policy and preflight the provisioned files. `--syntax-only` skips disk resource preflight. Use `preset check` separately for preset-specific checks such as inference admission.
4. Start the service with the same signed-policy arguments and confirm its active policy through authenticated Admin health. Set Fleet `expected_policy` from the approved identity returned by `policy verify`. Fleet checks the generation, policy identity, and observed startup instance before a conditional reload. A change to logging settings or a new signed policy requires a restart. A refused reload retains the active generation. After stopping the service, verify the complete journal against its independent checkpoint and any older retained pin. The journal covers management and Guard decisions, and the bounded security event stream covers runtime security events and can drop entries under pressure.

## Use a signed policy during nginx migration

Keep the managed journal directory, checkpoint directory and archive outside the policy, signature, trust and revision-state locations. Signed preflight and activation reject overlapping destinations. After a settled deployment restarts under the same verified policy, Fleet can roll it back using the fresh instance. A restart during an unresolved switch still requires operator reconciliation. [Fleet rollout](fleet-rollout.md)

Run conversion against an independently trusted baseline. Use a separate output path outside the policy and trust stores.

```sh
gateaegis migrate nginx nginx.conf --baseline before.toml --json --output candidate.toml \
  --require-signed-policy --aegis-policy aegis-policy.toml \
  --aegis-policy-signature aegis-policy.sig \
  --aegis-policy-trust /etc/gateaegis-policy/trust \
  --aegis-policy-state /var/lib/gateaegis-policy/edge
```

Conversion and preflight report the verified policy identity and leave revision state untouched. Service activation commits the revision. A missing or invalid signature, a stale revision, or a Guard refusal prevents publication of the generated TOML. Treat any existing output file as stale when conversion fails. `migrate nginx` gates the serialized converter output. If that output lacks a required control such as an initialized audit setup, prepare and review the full configuration in isolated staging, then require the approved signed policy during preflight and activation.

The comparison uses the GateAegis runtime router on each side, including nginx default-server selection, prioritized locations, server-level returns, and implicit slash redirects. It reports configuration-level evidence. Review unresolved source directives and dynamic request behavior, replay trusted cases with `migrate verify-nginx`, and validate behavior on a staging listener before cutover. [nginx migration security](nginx-migration-security.md)
