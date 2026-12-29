# Signed Aegis Guard policies

**English** | [日本語](signed-aegis-policy_ja.md)

Require a detached Ed25519 signature when the configuration release channel and policy author have different privileges. GateAegis verifies the exact policy TOML bytes, policy ID, revision, and signing-key fingerprint. Signature and revision checks apply to every Guard mode, including `observe`. Routes and restrictions still use the existing [policy TOML format](../examples/aegis-policy.toml).

## Provisioning and migration

1. Give the policy administrator control of the service definition, the policy ID, approved policy paths, and the trust directory. The service account needs read and traverse access to trust, including `keys.jsonl` and `writer.lock`. Give the service read and append access to its own revision directory and permission to acquire its lock. On Unix use an administrator-owned trust directory without group or other write permission, and a service-owned revision directory without group or other write permission. Use equivalent ACLs on Windows. Protect all parent directories, the service identity, and the service's start arguments.
2. Keep trust and revision state outside the Fleet share, the configuration directory, and application log, cache, and asset paths. Deployers may deliver the TOML and detached signature. They must lack write and rename permissions on the protected directories and lack permission to change the launch flags or run commands as the service identity. Use a dedicated local filesystem with reliable file locks and durable file sync. Use one revision directory per running server instance and policy stream.
3. On the isolated signer, create an Ed25519 key and sign the policy. Use a private directory and protect its backups. The new private file contains a raw 32-byte Ed25519 seed and uses Unix mode `0600` or inherits the Windows directory ACL. `sign` also accepts Ed25519 PKCS#8 DER. Pass the key file path and keep the key bytes offline. The commands report a public key fingerprint, and `public-key` can re-export the public key if a public file is lost or key generation stops after creating the private file.

```sh
gateaegis policy keygen --private-key signer/edge.key --public-key edge.pub
gateaegis policy sign --private-key signer/edge.key --policy aegis-policy.toml --id edge --revision 1 --signature aegis-policy.sig
```

4. Transfer the public key to the administrator and compare its SHA-256 fingerprint over an independent channel. Create the two directories with the required ownership first. Initialize trust as the trust administrator and initialize the revision directory with ownership that permits the service account to write both state files. Each initialization reserves its filenames and refuses to overwrite existing files. The signing and verification commands print JSON.

```sh
gateaegis policy trust --trust /etc/gateaegis-policy/trust init
gateaegis policy trust --trust /etc/gateaegis-policy/trust add --public-key edge.pub
gateaegis policy trust --trust /etc/gateaegis-policy/trust list
gateaegis policy init-state --state /var/lib/gateaegis-policy/edge --id edge
gateaegis policy verify --policy aegis-policy.toml --signature aegis-policy.sig --trust /etc/gateaegis-policy/trust --state /var/lib/gateaegis-policy/edge
```

5. Install the policy and signature at the paths in the service definition, run a check, and restart into required mode. Keep all five options in that definition. Verify the active revision with `gateaegis status --config /etc/gateaegis/node.toml` or the authenticated local Admin `GET /healthz` response.

```sh
gateaegis check --config /etc/gateaegis/node.toml --require-signed-policy \
  --aegis-policy /etc/gateaegis-policy/aegis-policy.toml \
  --aegis-policy-signature /etc/gateaegis-policy/aegis-policy.sig \
  --aegis-policy-trust /etc/gateaegis-policy/trust \
  --aegis-policy-state /var/lib/gateaegis-policy/edge

gateaegis run --config /etc/gateaegis/node.toml --require-signed-policy \
  --aegis-policy /etc/gateaegis-policy/aegis-policy.toml \
  --aegis-policy-signature /etc/gateaegis-policy/aegis-policy.sig \
  --aegis-policy-trust /etc/gateaegis-policy/trust \
  --aegis-policy-state /var/lib/gateaegis-policy/edge
```

`config diff OLD NEW` accepts the same flags. `policy verify`, `check`, `config diff`, and library builder preparation only inspect revision state. They can verify a future revision without reserving it. `run` commits its revision after preparation and binding, before handling requests. The library equivalent is `VerifiedPolicy::load` followed by `ServerBuilder::with_signed_aegis_policy` and `Server::start`. An unsigned deployment can continue passing `--aegis-policy` alone. Omitting all policy flags preserves ordinary startup and reload behavior.

Startup, reload, check, and diff reject application destinations that overlap file-backed policy inputs. The check covers log and rotated log files, Admin token and Unix socket paths, the inference ledger, cache and purge storage, ACME storage, and static and FastCGI roots. Protect filesystem permissions and aliases throughout operation. Keep the policy inputs out of application storage and document roots even when the paths use different spellings.

## Rotation, revocation and rollback

- **Planned rotation.** Generate and register a new key, then sign the approved bytes at a strictly higher revision with the same policy ID. Stage and verify the pair on each node, restart, and check active identities across the fleet. Revoke the old key once migration finishes. Retire the old private material under the signer's retention policy.
- **Revocation.** Use `gateaegis policy trust --trust /etc/gateaegis-policy/trust revoke --key-id FINGERPRINT`. Revocations are durable entries. A revoked fingerprint remains listed and cannot be added again. The active policy is fixed at startup, so quiesce or stop affected services and restart them with a newly trusted signature when immediate removal is required. Changing a trust file or staged policy during normal operation takes effect at the next startup.
- **Recovery.** If the active signing key is lost or compromised, register a freshly generated key and sign independently reviewed policy bytes at a revision above the highest deployed revision for the ID. Revoke the compromised key on all nodes. Verify the replacement and restart each node. If earlier policy content is needed, sign the approved archived TOML at a new higher revision with the current approved key. The same revision is reserved for the same content and key. Keep signed releases and the administrator's high-water history separately.
- **Storage failure.** A missing file, malformed journal, torn record, or unavailable lock fails closed. An intact record may conservatively raise the floor if the machine stops after a write and before activation. The server syncs the record before opening the request processing gate. Startup with the identical revision is permitted and syncs without adding another row. A read-only verification concurrent with an append may temporarily fail and can be retried. The local revision journal is bounded to 8 MiB, and the trust journal accepts up to 256 key registrations. Plan maintenance before capacity is reached.
- **State repair.** Stop the service and watcher. Preserve a copy of the damaged files and recover the newest complete protected backup, including the lock files. Review the trust state and reapply any missing revocations from independent records before restarting. Determine the largest revision possibly committed using protected release and node records. Keep policy inputs under exclusive administrative control during repair and sign a recovery revision above that bound before re-enabling distribution. When the bound is uncertain, keep the node offline until the administrator can establish a safe bound. Treat loss or unauthorized replacement of state, trust, or the startup definition as a security incident. Avoid creating a fresh empty store to recover an existing node.

## Fleet verification and audit

Deploy an optional `expected_policy` on each plan node. Copy the four fields returned by `policy verify` after approval. The [sample plan](../examples/fleet-signed-policy.plan.toml) shows where to put them. The Fleet release number and signed policy revision are independent. A watcher also pins the signed policy identity and startup instance it observed at the beginning of a transaction. The server checks the policy and instance preconditions under its reload lock, before parsing and applying the candidate. This works with `observe` policies.

Upgrade the controller, watcher, and server before adding a pin. A pinned candidate uses a distinct Fleet digest field that older watchers refuse.

`fleet status` reports the last receipt, including the verified policy if present, the generation observed at settlement, and any refusal reason. Use the node's authenticated Admin health endpoint for a current observation. Fleet keeps a candidate off disk when the policy pin already disagrees with the running server. If the server confirms a refusal after staging, Fleet restores the file while the original generation and instance remain active and the file matches the candidate or backup. A failed deployment can report a newer observed generation when a compensating reload ran.

A completed release retains its acknowledgment across restart when the managed file is unchanged. A new instance running the identical signed policy at generation 1 can also roll back that completed release. A planned forward policy revision in the same stream preserves the historical acknowledgment and appears in the observed metadata. Use the new identity in the next plan. Automated rollback of the earlier release requires its original policy. For an unresolved switch, a changed instance or unexpected generation stops automatic compensation.

Pause rollouts and reconcile the node's files before restarting a managed server or changing its policy. A server launched while Fleet has staged bytes reads its configured startup file and evaluates it against the locally required signature and Guard rules. The Fleet reload preconditions apply to the authenticated conditional reload, while startup follows the administrator's launch definition. If an interruption leaves an ambiguous switch, stop the watcher, compare the protected policy identity and Admin status with the local Fleet journal and backup, then have the operator restore or explicitly publish the intended config.

When configured, the management audit records the verified identity as target ID `id@revision:key_id` on Guard evaluations and reloads. Signed startup records `startup_preparation` at generation 0 before committing state. The service emits the activation diagnostic when the state is synced and the Admin token is published. Binding can reserve Unix socket paths during preparation, and failed startup releases the sockets it created. If final token publication fails after the journal sync, startup stays closed and the committed revision remains available for retry. DNS SRV background refresh begins after activation. Signature failures before trusted startup appear in structured diagnostics with fixed reason codes and verified public metadata when available. The Admin API and Fleet receipts expose the policy identity and digest. Private keys and policy content stay out of the audit and diagnostics.

## Format and security boundary

The detached UTF-8 JSON envelope is limited to 2 KiB and uses `version: 1`, `policy` (`id`, `revision`, `key_id`, `sha256`) and `signature`. All hex is lowercase. The Ed25519 message concatenates the ASCII domain `gateaegis:aegis-guard:ed25519:v1`, a NUL, the ID, a NUL, the unsigned 64-bit big-endian revision, the 64 ASCII hex bytes of the key fingerprint, and the 64 ASCII hex bytes of the SHA-256 of the raw TOML. Policy IDs are 1 to 64 lowercase ASCII letters, digits, underscores, or hyphens. Revisions start at 1. Line endings and comments in TOML are signed bytes.

This protection assumes a trustworthy signer, host, launch definition, local storage and filesystem access controls. An administrator or service identity with permission to replace its protected files can change the local trust or revision floor. Host snapshot rollback and restore require independent high-water records. Nodes track their own floors, and a new node starts at its first deployed revision. Provision a new node with the currently authorized release. A trusted key can sign a permissive policy, so approval and signer isolation remain necessary.
