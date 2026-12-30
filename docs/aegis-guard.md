# Aegis Guard

**English** | [日本語](aegis-guard_ja.md)

Aegis Guard requires an application configuration to satisfy security requirements owned by a separate administrator. It checks the effective HTTP routes for the specified hosts and paths on startup and before each configuration publication. A refused reload preserves the running configuration and its generation.

## Deployment

Use the paired [policy example](../examples/aegis-policy.toml) and [application example](../examples/gateaegis.aegis-guard.toml) to review the settings. Replace the example networks, hostnames, and file paths before deployment.

```sh
gateaegis check --syntax-only --json --config examples/gateaegis.aegis-guard.toml --aegis-policy examples/aegis-policy.toml
gateaegis check --json --config /etc/gateaegis/gateaegis.toml --aegis-policy /etc/gateaegis-policy/aegis-policy.toml
gateaegis run --config /etc/gateaegis/gateaegis.toml --aegis-policy /etc/gateaegis-policy/aegis-policy.toml
```

Put the policy in a directory owned by the policy administrator. Protect the file, its parent directories, and the launch definition with Unix permissions or Windows ACLs. Grant the service read access. Keep the account that edits ordinary TOML or publishes Fleet candidates from replacing the policy, changing the startup arguments, or writing trust bundles, credentials, and log keys. Take the same precautions with referenced files such as JWKS and password databases.

Configure `--aegis-policy` in the service definition. The policy file is a single TOML document, limited to 64 KiB. A specified file must load and validate in every mode. The server fixes the loaded policy for its process lifetime. Changing it requires an authorized restart. Deployments that omit the option retain their existing behavior. Library callers can pass the validated policy through `ServerBuilder::with_aegis_policy`.

Set `--require-signed-policy` and configure separate verification trust and revision state to require a signed policy at startup. [Signed policy operations](signed-aegis-policy.md)

| Mode | Effect |
| --- | --- |
| `observe` | Reports violations and unknowns. Ordinary validation still applies. |
| `enforce` | Rejects violations. Reports unknowns and allows publication when there are no violations. |
| `strict` | Rejects violations and unknowns. |

Start with `observe` to inventory findings on an existing deployment. Once they are resolved, enable `enforce` or use `strict` when the selected routes can be assessed statically.

## Requirements

The document specifies `version = 1` and a mode. Set `require_audit_log` or `require_security_log` for process-wide log requirements. Each `[[scopes]]` entry must declare at least one requirement. Overlapping scopes all apply.

| Policy scope field | What the gate checks |
| --- | --- |
| `listener` | Optional listener ID. Omission covers every HTTP/HTTPS listener, including listeners that would fall through to the built-in diagnostic response. Specify an HTTPS listener if its plaintext redirect listener is outside the scope. |
| `host`, `path_exact` or `path_prefix` | An exact host, single-label wildcard, or `*`. Select one canonical path matcher. The prefix `/private` covers that path and its descendants. The prefix `/private/` covers paths starting with that literal, including its trailing slash. |
| `required_auth` | `basic`, `jwt`, `auth_request`, or `any`. `any` accepts Basic or JWT as statically established. External authentication is unknown when it supplies the required authentication by itself or is explicitly required. |
| `min_tls_version`, `require_mtls` | Require TLS 1.2 or 1.3 (`"1.2"` or `"1.3"`) and optionally mandatory client certificate verification at the listener. The floor covers TCP even when HTTP/3 is enabled. |
| `require_verified_https` | Require verified HTTPS for HTTP backends, cache origin shields, auth and remote JWKS subrequests, mirrors, and inference tokenizer, quota, and cancellation services. A purely local response has no upstream requirement. Library deployments may supply nonempty in-memory trust roots through the server builder. |
| `require_path_masking` | Require path masking for enabled global and effective per-route access logs. Global `redact_path = true` covers early responses and is inherited by route overrides. |
| `allowed_client_cidrs`, `trusted_proxy_cidrs` | Optional upper bounds on client access and on forwarding proxies. GateAegis checks the IPv4 and IPv6 sets produced by intersecting the two ordered ACLs at server and route level. An unmatched rule defaults to allow. Use a final deny-all when restricting access. An empty client list permits no clients. The proxy ceiling defaults to empty when a client ceiling is set. |

Scopes follow normalized hosts and paths and use the same exact, wildcard, prefix, priority, regex, and suffix precedence as request routing. Adding a more specific route, changing declaration order, or removing a route can change the result. A protected address that falls through to the built-in diagnostic response is a violation.

For migrated nginx virtual hosts, request routing can match `server_name *.example.com` across multiple labels, such as `a.b.example.com`. The Guard selector `host = "*.example.com"` covers one label. Use `host = "*"` for all hosts on the selected listener or add explicit scopes for the hosts and parent domains you need to cover.

The check exercises known route boundaries and tests reachable, case-insensitive suffixes within each prefix cell using canonical paths. It reports an unknown when a regex or an incomplete path partition prevents a static decision. An exact path identifies the initial route. Internal rewrites, `try_files`, and internal error-page routes can make authentication, ACL, masking, or upstream effects unknown. An nginx static directory can select another location through an `index` file found on disk. When one of those controls is required and index selection is possible, Guard reports `internal_route_transition` as unknown, and `strict` refuses publication. Dynamic upstream selection, custom handlers, and WASM can limit upstream or masking checks. Workers selected within one inference upstream share the configured TLS verification. Exceeding the route or ACL analysis budget is a violation.

The requirements cover ingress selectors. Keep separate selectors for aliases or other listener and host combinations that can reach the same backend. The gate checks the presence of declared controls. Review authentication users and JWT claim policies, certificate trust roots and external identity providers separately. Full preflight and the runtime still perform their established file, certificate, and handshake checks. Stream listeners and dedicated control protocols such as ACME challenges are outside the HTTP route scope.

## CI and logs

```sh
gateaegis config diff previous.toml candidate.toml --aegis-policy aegis-policy.toml --replay traffic.jsonl --json
```

`check` and `config diff` return 0 for success, 1 for input, preflight, or requested replay-expectation failures, and 2 for an Aegis Guard refusal. The candidate's policy refusal takes precedence over a replay expectation mismatch. `run` and `reload` also return 2 for a policy refusal and 1 for other failures. `run` and `check` evaluate the policy before disk preflight. An allowed policy decision permits ordinary validation to continue. The `aegis_guard` diff reports both decisions and introduced or resolved findings. Findings carry stable codes, classification, and zero-based scope and listener indexes. [Configuration inspection](config-inspection.md)

Admin reload, SIGHUP, library reload, and Fleet conditional reload all use the startup policy. If a configured management journal cannot persist the policy decision, startup or reload fails before publication in every mode. Admin reload returns HTTP 503 with `audit_unavailable` and the active generation. Fleet restores the staged file when the server confirms a pre-publication policy or audit refusal. The policy result describes evaluation of a candidate. The separate reload completion describes publication. Policy refusals at startup appear in service diagnostics before candidate log sinks are opened. Policy diagnostics contain fixed codes and indexes. Store ordinary inspection and replay output as operator data. [Security logging](security-logging.md) · [Fleet rollout](fleet-rollout.md)
