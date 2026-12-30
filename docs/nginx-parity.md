# Compare live nginx and GateAegis responses

**English** | [日本語](nginx-parity_ja.md)

Use `gateaegis migrate compare-nginx` to rehearse cutover against two isolated listeners you control. Start with equivalent fixture data and upstreams. Keep the listeners on explicit loopback sockets, disable fixture access logs, and use throwaway identities, credentials and bodies. The comparison sends `Host` and HTTPS SNI directly to those sockets. It performs no DNS lookup, proxy discovery, environment proxy use or redirect following.

Run `migrate nginx --strict` and `check` on the candidate. Use `migrate verify-nginx` for declarative expectations and optionally run `nginx -t`. Then compare live requests for the routes and denial paths on which cutover depends. The compatibility and operations rehearsals provide additional case ideas. [Migration security](nginx-migration-security.md) · [Compatibility examples](nginx-compatibility/README_ja.md) · [Operations rehearsal](operations/rehearsal_ja.md)

```sh
gateaegis migrate compare-nginx \
  --nginx 127.0.0.1:38180 --gateaegis 127.0.0.1:38181 \
  --cases cases.json --json
```

Supply distinct sockets using `127.0.0.1` or `[::1]` and explicit nonzero ports. Both listeners use HTTP by default. Add `--ca-bundle roots.pem` for HTTPS with the specified fixture trust roots. Each case then declares `tls.server_name`, `tls.version` (`"1.3"` or `"1.2"`) and `tls.alpn` (`"http11"` or `"none"`). The client offers HTTP/1.1 ALPN, verifies both certificate chains and DNS names, and authenticates every connection. Use `--allow-tls12` for Policy B TLS 1.2 fallback and `--allow-rsa-signing` when the fixture chain needs the compatible RSA option. The negotiated version and ALPN must meet the declared expectations. The cipher suite and key exchange group must be observed and match between peers.

## Define the cases

Use a JSON object with `"version": 1` and a nonempty `"cases"` array. The shipped example exercises Basic authentication and ACL allow and deny, plus a POST forwarded with a rewritten URI. [Example manifest](../examples/nginx-parity/cases.json)

| Field | Contract |
| --- | --- |
| `method`, `host`, `path` | Required. Use `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` or `OPTIONS`, a host with optional port, and an origin-form path starting with one slash. |
| `query`, `body`, `authorization` | Optional strings. Supply the query without its `?` delimiter. Path and query retain their percent escapes. The body is UTF-8 and `authorization` supplies a single synthetic `Authorization` value. |
| `headers` | Optional `{ "name": "name", "values": ["value"] }` entries with unique lowercase names. `Host`, `Authorization`, `Expect`, `Content-Length`, hop-by-hop headers and upstream evidence headers are reserved here. Use the case's `host` and `authorization` fields for those request values. |
| `expect.status`, `expect.access`, `expect.upstream` | Required independently of nginx. `unrestricted` checks the declared final status. `authentication_allowed` requires an authorization value and 2xx. `authentication_required` requires 401, a challenge and no echo markers. `acl_allowed` requires 2xx. `acl_denied` requires 403 and no echo markers. |
| `expect.headers`, `expect.body` | Optional exact expectations on both listeners. List header values in response order. `[]` expects absence and `[""]` expects one empty value. `content-length` can be asserted explicitly on any response. Hop-by-hop headers such as `transfer-encoding` and the upstream evidence headers are reserved. Use a UTF-8 string for the expected body, including `""` for an empty body. |
| `allowances` | Optional list containing `generated_date`, `server_identification` or both. The report records the reason and whether the allowance was applied. |

For a proxied route, set `"upstream": {"mode":"echo", "backend":"blue", "uri":"/item?fixture=one"}`. Each trusted origin returns a distinct fixed `X-GateAegis-Parity-Backend` and the actual received request target as `X-GateAegis-Parity-Uri`. Both markers must appear once and match on each response. `{"mode":"none"}` requires both markers to be absent. This checks the response. Use controlled origin instrumentation to count subrequests or prove zero upstream calls. Use explicit fixture ACL rules or a separately configured trusted fixture identity to test access from loopback.

The command compares the final HTTP status, end-to-end headers and the order within each repeated header, and the complete body byte for byte. It compares `Location`, `Content-Type`, `Cache-Control`, challenges and cookies. For ordinary responses, the automatic comparison treats `Content-Length` as transfer framing, so fixed-length and chunked responses can match after both complete bodies are received. The automatic comparison still checks `Content-Length` on `HEAD`, `204` and `304` responses. An explicit `expect.headers` assertion always checks the received header. Content encoding stays in the body. Align compression settings when testing compressed representations. `generated_date` allows a difference only if each side emitted exactly one valid HTTP date. `server_identification` permits different or absent `Server` values when each side emits at most one. A header cannot have both an explicit expectation and an allowance. Redirect targets and denial bodies follow the regular comparison.

## Run the sample listeners

From the repository root, pass trusted local binaries to the Python 3 harness. It creates temporary configurations and two origins, checks both configurations, starts the listeners on allocated loopback sockets, and stops them on exit. For HTTPS the harness uses local `openssl` to create ephemeral ECDSA fixture credentials. The GateAegis comparison uses the existing Pure Rust TLS provider.

```sh
python3 examples/nginx-parity/rehearse.py \
  --nginx /path/to/nginx --gateaegis /path/to/gateaegis
python3 examples/nginx-parity/rehearse.py \
  --nginx /path/to/nginx --gateaegis /path/to/gateaegis --https
```

The rehearsal first checks equivalent forwarding, including ACL allow, the rewritten request target, and Basic authentication allow. It then expands the suite and expects a cutover refusal because the stock denial pages have different bodies. Both sides must still return the expected denial statuses. The harness succeeds when both runs produce the expected decisions. For HTTPS forwarding the nginx build must negotiate the same cipher suite and key exchange group as GateAegis.

## Read and share the result

| Exit | Meaning |
| --- | --- |
| `0` | All cases completed, matched and met their expectations. `cutover_ready` is `true`. |
| `1` | Listener arguments, manifest or trust bundle are invalid or unreadable, or the report could not be written. |
| `2` | A difference, unmet expectation, incomplete observation, failed probe or deadline prevented cutover. |

JSON version `1` reports one-based case positions and fixed diagnostic codes. Human output uses the same positions and the same `snake_case` labels for diagnostics and sides. Share the masked report and record the fixture and candidate revisions in the handoff. Use the case positions to reproduce findings from the restricted case file.

After the required cases pass, hand the exact approved TOML to [Fleet](fleet-integrity.md). Keep the watchers running after deployment and use [external audit delivery](audit-delivery.md) to retain sealed management evidence. [Combined deployment workflow](guard-deployment.md)

Limits are 64 cases, a 256 KiB manifest, a 2,048-byte request target, 8 KiB of configured request headers, a 32 KiB request body, a 32 KiB response head buffer with up to 64 fields, and a 256 KiB response body. `--timeout-ms` accepts 50–5,000 milliseconds (default 2,000) per listener, covering TCP, TLS and the entire HTTP exchange. The network run has a 60-second deadline. The decision covers the supplied HTTP/1.1 cases. Exercise HTTP/2, HTTP/3, mTLS client identity, stream listeners, trailers, network ACL boundaries and deployment topology in the corresponding rehearsals.
