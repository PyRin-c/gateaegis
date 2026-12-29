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
| `require_verified_https` | Require verified HTTPS for configured HTTP backends, auth and remote JWKS subrequests, and traffic mirrors. A purely local response has no upstream requirement. |
| `require_path_masking` | Require path masking for enabled global and effective per-route access logs. Global `redact_path = true` covers early responses and is inherited by route overrides. |
| `allowed_client_cidrs`, `trusted_proxy_cidrs` | Optional upper bounds on client access and on forwarding proxies. GateAegis checks the IPv4 and IPv6 sets produced by intersecting the two ordered ACLs at server and route level. An unmatched rule defaults to allow. Use a final deny-all when restricting access. An empty client list permits no clients. The proxy ceiling defaults to empty when a client ceiling is set. |

Scopes follow normalized hosts and paths and use the same exact, wildcard, prefix, priority, regex, and suffix precedence as request routing. Adding a more specific route, changing declaration order, or removing a route can change the result. A protected address that falls through to the built-in diagnostic response is a violation.

The check exercises known route boundaries and reports an unknown when a regex or suffix can select a different route within a protected prefix and the selection cannot be proved. An exact path can be resolved directly. Internal rewrites, `try_files`, and internal error-page routes can make authentication, ACL, masking, or upstream effects unknown. Dynamic upstream selection, inference worker selection, custom handlers, and WASM can limit upstream or masking checks. Analysis work is bounded. Exceeding the route or ACL analysis budget is a violation.

The requirements cover ingress selectors. Keep separate selectors for aliases or other listener and host combinations that can reach the same backend. The gate checks the presence of declared controls. Review authentication users and JWT claim policies, certificate trust roots and external identity providers separately. Full preflight and the runtime still perform their established file, certificate, and handshake checks. Stream listeners and dedicated control protocols such as ACME challenges are outside the HTTP route scope.

## CI and logs

```sh
gateaegis config diff previous.toml candidate.toml --aegis-policy aegis-policy.toml --replay traffic.jsonl --json
```

`check` and `config diff` return 0 for success, 1 for input, preflight, or requested replay-expectation failures, and 2 for an Aegis Guard rejection. A reported finding in `observe`, or an unknown in `enforce`, does not fail an otherwise successful invocation. For diff, the candidate controls the policy exit status. The `aegis_guard` report includes both decisions and the introduced and resolved findings. Findings carry stable codes, classification, and zero-based scope and listener indexes. The existing route explanation and replay remain available for diagnosis. [Configuration inspection](config-inspection.md)

Admin reload, SIGHUP, library reload, and Fleet conditional reload all use the startup policy. With an explicit policy rejection response, Fleet restores the staged file and keeps the live generation. Review the running server's audit and security logs after a rollout. The policy result describes evaluation of a candidate. The separate reload completion describes publication. Startup refusals appear in service diagnostics before any candidate log sinks are opened. Policy diagnostics contain fixed codes and indexes. Store ordinary inspection and replay output as operator data. [Security logging](security-logging.md) · [Fleet rollout](fleet-rollout.md)
