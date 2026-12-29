# Aegis Guard deployment presets

**English** | [日本語](aegis-presets_ja.md)

| Preset | Ingress | Application controls |
| --- | --- | --- |
| `public-web` | TLS 1.2+ | Anonymous access to public content |
| `api-gateway` | TLS 1.2+ | Bearer JWT with explicit issuer, audience, asymmetric algorithm and public JWKS |
| `internal` | TLS 1.3, client certificates and explicit client CIDRs | Network and device access to internal services |
| `inference` | TLS 1.3 | Bearer JWT, verified subject-to-tenant binding, model grants, budgets and generation caps on `POST /v1/chat/completions` |
| `strict` | TLS 1.3, client certificates and explicit client CIDRs | Bearer JWT and durable management audit log |

All five generate verified HTTPS upstreams with pinned destination IPs, a dedicated security event log and masked access paths. The listener defaults to `edge` on `127.0.0.1:8443` and uses strict SNI. Choose a public or private bind only when you intend to accept traffic there.

## Generate and check

```sh
gateaegis preset list
gateaegis preset show public-web
gateaegis preset show public-web --spec public.toml --json
```

For a public site, save a deployment specification as `public.toml`. Use exact DNS names accepted by TLS SNI for both the listener and the origin. Provision an HTTPS origin whose certificate matches the configured upstream name. The origin address is configured separately as an IP and port.

```toml
[scope]
host = "www.example.net"

[server]
certificate = "/etc/gateaegis/public.pem"
private_key = "/etc/gateaegis/public.key"
security_log = "/var/log/gateaegis/public-security.jsonl"

[upstream]
address = "192.0.2.20:443"
server_name = "origin.example.net"
trust_bundle = "/etc/gateaegis/origin-ca.pem"
```

Set absolute local paths in the specification. On Windows, use paths such as `'C:\GateAegis\certs\public.pem'`. The documented networks and names are examples. Supply deployment-specific values and create the directories under the service account's permissions.

- To generate `api-gateway`, add a `[jwt]` table containing `issuer`, `audience`, `algorithm` and `jwks_file`. Use one asymmetric algorithm supported by the existing JWT verifier, such as `ES256`. Provision a compatible public JWKS and arrange its rotation with the issuer. Tokens need an expiration, the configured audience and issuer.
- For `internal`, add `client_cidrs = ["192.0.2.0/24"]` under `[scope]` and `client_ca = "/etc/gateaegis/devices-ca.pem"` under `[server]`. Use precisely the networks facing the listener. The configured client CA authenticates devices during the TLS handshake. The access rules end with deny-all. A CIDR ceiling also disallows trusted forwarding proxies. Review such a change against the ingress topology.
- For `strict`, combine the JWT, client CA and client CIDR inputs. Add `audit_log` and `audit_key_file` under `[server]`. Give the service a dedicated existing audit directory and an owner-only key file containing exactly 32 random bytes. Use a separate path for the security log.
- For `inference`, start with the [inference specification](../examples/aegis-preset.inference.toml). Tenant table keys must match the subject (`sub`) of an accepted token and use 1–256 ASCII letters, digits, dots, underscores or hyphens. Each tenant needs 1–256 unique model IDs, positive request, token and concurrency budgets, and a concurrency ceiling of at most 4096. Model IDs have the same length and character limits as tenant IDs and also allow `/`, `:` and `@`. Define both token prices if enabling the daily cost ceiling. Tune token, body, queue and concurrency limits to the engine and allocated capacity. The generated configuration permits one generation choice per request.

For an encrypted listener key, set `server.private_key_password_file`. Put passwords and private keys in separately protected files. The generator copies path references into the server TOML.

```sh
gateaegis preset generate public-web --spec public.toml --output-dir staged-public --preflight
gateaegis preset check public-web --spec public.toml --config staged-public/gateaegis.toml
gateaegis check --config staged-public/gateaegis.toml --aegis-policy staged-public/aegis-policy.toml
gateaegis preset generate inference --spec inference.toml --output-dir staged-chat --preflight
```

Generation writes `gateaegis.toml` and an independent version 1 `aegis-policy.toml` in a new directory. Give the command an unused directory name under a trusted, existing parent on a filesystem that supports hard links. Use the bundle after the command reports success. Generation validates both TOML schemas and evaluates the policy against the generated configuration. Add `--preflight` to verify the staged disk resources before publication. `preset check` performs full disk preflight by default. Use `--syntax-only` for an early check before provisioning TLS identities, trust bundles, JWKS and logging destinations.

## Migrate an existing deployment

1. Set `scope.listener` to the actual listener ID and `scope.host` to an exact DNS name. Optionally set `scope.path_prefix` for one part of a service. The default prefix is `/`. The inference selector is fixed to the Chat Completions path. Inventory alternate listeners, host aliases, overlapping routes, forwarding proxies and backends.
2. Compare the active configuration with a generated candidate. If you have already merged the controls into a candidate, pass `--candidate` with its path. The report includes current and candidate findings, additions, removals and edits grouped by field, including entries with redacted values. Exit 2 means the candidate was refused. The command reports current findings even when the candidate passes. For `inference`, both `preset check` and `preset diff` require `[inference]` alongside `[scope]` to compare tenants and limits. `generate --policy-only` can use `[scope]` alone.
   ```sh
   gateaegis preset diff api-gateway --spec api.toml --current current.toml --json
   gateaegis preset diff api-gateway --spec api.toml --current current.toml --candidate next.toml
   ```
3. Review the proposed controls and carry over unrelated services and routes explicitly. Preflight the resulting candidate and replay representative allowed and denied requests in staging. If starting with policy observation, generate a policy from the scope inputs alone. The preset name `strict` selects controls. The `--mode` option selects the Aegis Guard decision mode for any preset and defaults to `strict`.
   ```sh
   gateaegis preset generate strict --spec strict-scope.toml --policy-only --mode observe --output-dir observed-policy
   gateaegis preset check strict --spec strict-scope.toml --config current.toml --syntax-only --mode observe
   gateaegis run --config current.toml --aegis-policy observed-policy/aegis-policy.toml
   ```
4. Resolve findings in staging, check again with `--mode enforce` or `--mode strict`, and generate the final policy into a fresh directory. Protect the policy and the service command line with independent administrative permissions. Restart with the selected configuration and policy, since Aegis Guard reads the policy at process startup. Keep a tested previous pair and a rollback procedure. Audit and security log changes also require a restart.

Use `--json` on each preset action for automation. Exit 0 indicates success in the selected decision mode, 1 indicates an input, validation, file or output error, and 2 indicates rejection by the preset assessment. CLI usage errors have Clap's standard exit behavior. Observe permits findings after ordinary validation. Enforce rejects violations and allows unknowns. Strict rejects both.

## Threat model and limits

The presets address accidental loss of ingress controls, weaker TLS or client networks, bypasses through effective route order, exposure of credentials in CLI reports, and accidental overwrite of existing output. Use trusted specification files, resource files and output parents. Diff groups come from the existing static configuration diff and omit arbitrary values, including credentials, paths and response bodies. Reports include the supplied listener, host and path selectors and an optional generation bind for operators to identify the assessment target.

Treat the generated files as staging artifacts. The deployment owner reviews and approves their promotion, controls writes to the policy and service definition independently of ordinary configuration editors, and protects both artifacts during storage and distribution. Manage private keys, certificate trust, identity provider access and log directories through the deployment's filesystem, identity and network controls.

The installed policy checks the declared Aegis Guard properties at startup and before configuration publication. Treat names, paths, and CIDR lists as scoped inputs. Inventory traffic on aliases, other listeners and direct origins. The policy checks for an authentication mechanism. Review the JWT claim configuration, issuer key selection, client-CA contents, presented certificate chain, privileges and log retention separately. Disk preflight validates configured file material locally. Verify origin reachability, origin certificate identity and client behavior with real handshakes in staging under the service account.

The inference preset's CLI assessment additionally compares the effective route's admission profile, its verified tenant binding and the configured tenant and resource ceilings. These checks run with `preset check` and `preset diff`. The standalone Aegis Guard policy models ingress controls, while GateAegis enforces the configured inference profile at request time. Put the preset assessment in the rollout pipeline to guard changes to the inference profile and its budgets. The generated quota accounting is process-local. For durable same-host quotas or cross-host quotas, configure and verify the corresponding [inference quota backend](inference.md) before depending on aggregate budgets. Confirm model-specific token counting and cancellation before using the limits for cost or capacity guarantees.
