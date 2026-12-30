# Rolling configuration deployment

Run a watcher alongside each running server with the same local config path
and working directory as the server. Use distinct node IDs. The last three
commands run on the controller. Rollback is optional. A plan and candidates
are operator-controlled regular files. Candidate paths are relative to the
plan directory. Use one complete TOML file per node with a stable admin
endpoint. Provision certificates and other referenced assets separately.

```toml
revision = 42
canaries = 1
batch = 2
timeout_seconds = 60

[[nodes]]
id = "east-a"
candidate = "east-a.toml"

[[nodes]]
id = "east-b"
candidate = "east-b.toml"
```

```sh
gateaegis fleet watch --store /srv/rollouts --node east-a --config /etc/gateaegis/node.toml --probe 127.0.0.1:8080 --probe-host health.test --probe-body ready
gateaegis fleet deploy --store /srv/rollouts --plan plan.toml
gateaegis fleet status --store /srv/rollouts
gateaegis fleet rollback --store /srv/rollouts --revision 42
```

The first nodes are canaries. Each wave waits for matching receipts before
starting the next. The watcher checks local preflight, atomically replaces
the file, asks the Admin API to verify the running instance, generation and
configuration as well as the candidate bytes under its reload lock, and observes
health for two seconds by default.

Keep all watchers running and synchronize watcher and controller clocks. The
controller checks completed waves while waiting, before issuing later targets
and immediately before commit. A reported probe failure on a confirmed canary
stops the rollout and requests rollback of issued nodes if integrity permits.
An expired or missing confirmation suspends further rollout and automatic
rollback. Restore observation, verify health and reissue `fleet rollback` for
the unfinished revision. A new plan also requires fresh success for previously
issued nodes retained from the last release. The controller can only react
to observations delivered to the store or to their expiry. Already issued
work may still be in flight. See [receipt freshness](fleet-integrity.md#observe-and-recover).

The optional probe sends plaintext HTTP/1.1 `GET /healthz` to a loopback
listener. `--probe-host` names the expected virtual host and defaults to
`localhost`. Configure an explicit `/healthz` route for that host and return
404 for unmatched routes. The probe requires a complete HTTP 200 response
within three seconds and 16 KiB, and rejects the built-in diagnostic JSON.
`--probe-body` optionally requires an exact UTF-8 body, including any newline.
The sample command expects a body of `ready` without a newline. Set the
deployment timeout above the sum of preflight, reload, propagation and observation time.

With `[server.audit_log]` enabled, each node records the Fleet request as a
`conditional_reload` with the expected generation and the result. Keep each
node's audit and security log settings stable in the candidate files. A change
to either requires a server restart. [Audit log configuration](security-logging.md)

Each server evaluates a conditional reload with its locally configured Aegis Guard policy. When the server confirms a policy or audit refusal before publication, the watcher restores the staged configuration file and preserves the active generation. Ship the policy through the service administration channel and use a separate path from the release candidates. [Aegis Guard operations](aegis-guard.md)

For signed policies, specify a node's `expected_policy` to require the approved identity during conditional reload. The node verifies the precondition on the server and publishes its observed signed identity and generation in the Fleet receipt. The signed-policy guide covers rollout, restart, and recovery. [Signed policy operations](signed-aegis-policy.md)

Watchers periodically re-observe completed deployments. Fleet compares the
approved TOML with the running generation and the file on disk. Signed nodes
also check policy continuity, allowing the same verified policy or a higher
verified revision in the same stream. For receipt fields, recovery and upgrade
order, see [Fleet configuration integrity](fleet-integrity.md).

A later observed generation leaves the journal's rollback binding intact.
After restart, Fleet can rebind a completed deployment at generation 1 with
the same configuration bytes and, for signed nodes, the exact same verified
policy identity. An interrupted switch requires the original startup instance
for automatic compensation.

Use a private shared directory with coherent reads, working cross-host
exclusive file locks and atomic same-directory rename. Set restrictive ACLs,
including on the writable local config directory with its backup and journal.
Trust all writers as deployers. Keep the server and watcher on the same host
and under compatible file permissions. Never edit managed files or perform
independent reloads during a rollout. Provision enough space for retained
versions. The store is polled by the watcher only. Standalone serving has no
store dependency.

A normal rejected wave requests rollback for all issued nodes. An integrity
stop suspends later waves and automatic rollback until an operator reconciles
the affected nodes. Offline agents
reconcile on reconnect. Inspect the JSON Lines status, including phase,
issued flag, receipt and generation. Unissued nodes have a null acceptance.
After an interrupted controller or incomplete rollback, restore connectivity,
check node health and reissue rollback for the current revision. A release
cannot supersede one in progress. If a version directory was reserved before
a failed publication, choose a higher revision. Never reuse a revision ID.
Keep the local journal and backup through recovery. An unexpected generation
or edited configuration requires operator reconciliation. Locks release on
process exit. Filesystem stalls can delay polling and shutdown. This is a
single-controller rollout protocol with local compensation and no quorum.

---

**English** | [日本語](fleet-rollout_ja.md) · [Documentation](README.md) · [Watcher health and configuration integrity](fleet-integrity.md)
