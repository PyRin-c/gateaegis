# Configuration inspection

GateAegis exposes a side-effect-free configuration review surface.

```text
gateaegis explain request --config gateaegis.toml \
  --host api.example.com --path /v1/users --method GET --json
gateaegis config diff old.toml new.toml --replay traffic.jsonl --json
gateaegis migrate verify-nginx nginx.conf --replay traffic.jsonl \
  --nginx-bin /usr/sbin/nginx --json
```

The `explain` and `config diff` commands parse and validate the declarative configuration and
compile the same `RouteTable` used by the data plane. They never open a static-file root, resolve
or dial an upstream, perform a TLS handshake, invoke authentication services, read cache contents,
or execute a WASM plugin. A missing runtime input is reported as `unknown` or in the `dynamic`
field. Secret-like values, response bodies, redirect targets, private keys, tokens, cookies, and
credentials are redacted in JSON diffs.

Supply one JSON object per line in the replay file. Blank lines are ignored.

```json
{"host":"api.example.com","path":"/v1/users","method":"GET","expect":{"route":"api_v1","forwarded_path":"/users"}}
```

Use at most 32 MiB and 50,000 requests. Supply a listener when more than one
could match. The diff follows declaration order, so a reordering can change
many array indices. `config diff` reports mismatches by default. Add
`--fail-on-expectation` to fail CI on a mismatch in either output format.

`migrate verify-nginx` requires at least one expectation per case. It checks
the reparsed migration output or an explicit `--config`. An unmet expectation
or a migration diagnostic requiring manual action fails verification. The
optional `--nginx-bin` runs the supplied executable with `-t -c` on the
original config. Use trusted binaries and inputs. Replay checks declarative
GateAegis decisions against recorded expectations. Use live requests to compare
status, headers, response bodies, upstream traffic and filesystem-dependent routing.
With `--json`, a completed replay includes a `replay` object even when an
expectation fails. Setup or validation failures report diagnostics on stderr.

## Migrating nginx

`gateaegis migrate nginx --strict nginx.conf -o gateaegis.toml` reparses and
validates the generated TOML before writing. A manual-action diagnostic or a
validation error leaves the destination untouched. Warnings call out settings
that require operator review. Run `gateaegis check --config gateaegis.toml` for
filesystem and certificate preflight. Stream-only configurations are supported.

- Migrated routes select one virtual server per listener before location
  matching. Exact host names take precedence over leading wildcards, which
  can span several labels. Unknown hosts use the configured `default_server`
  or the first server on the listener. A server-level `return` precedes
  locations, and an explicit `root` supplies the fallback for paths without a
  location. Reachable static handling without an explicit root or alias requires
  manual action. Set `root` to the original document directory, preferably with
  an absolute path resolved against nginx's installation prefix. Strict migration
  leaves the destination untouched until that directory is explicit.
  An HTTP name such as `_` is literal. HTTPS certificates use explicit DNS
  names or supported leading wildcards. A site with only placeholder names
  must supply a name covered by its certificate before strict migration.
- Prefix proxy routes and static directories issue trailing-slash redirects
  with the query preserved after route access checks, authentication, and local
  request hooks. The redirect completes locally. Literal single-component index names are tested in
  order. The selected index URI goes through location selection again. GateAegis
  still enforces its path, TLS/SNI, and filesystem security policies.
- Returns, headers, and redirects accept common variables such as `$host`,
  `$request_uri`, `$uri`, `$args`, `$arg_name`, `$http_name`, and `$scheme`.
  The migrated route context enables `$arg_name` and `$is_args`.
  Native templates preserve these names as text unless explicitly defined as custom variables.
  `$request_uri` is the original path and query. `$uri` and `$args` reflect the
  effective request after internal redirects. Empty expanded response headers
  are omitted. Local redirect paths become absolute by default.
- A migrated HTTP proxy uses the authority from `proxy_pass` for its default
  upstream Host. GateAegis applies `server.trusted_proxies` at ingress and
  removes untrusted forwarding headers before template expansion and proxying.
  Trusted forwarding fields can reach the upstream. Native proxy routes
  generate their forwarding headers after the same ingress trust decision. Use
  `proxy_set_header` to set or remove headers explicitly. Migrated WebSocket
  routes use the same upstream Host and expanded header overrides for HTTP/1.1
  Upgrade and HTTP/2 Extended CONNECT. HTTP/2 uses `:authority` for the Host.
  GateAegis manages handshake, framing, and hop-by-hop headers. Strict migration
  still reports unsupported custom variables in `proxy_set_header`, including
  user-defined `map` variables, as `MANUAL` and preserves the output file.
  The default `proxy_redirect` rewrites matching upstream `Location` prefixes.
  Fixed prefixes and `off` are supported. Origin errors pass through by default.
  `proxy_intercept_errors on` enables configured error page substitution.
  An internal `error_page` uses the destination's `add_header` settings and
  query. It checks the destination's literal `index` candidates in order and
  follows supported `try_files` fallbacks. When those steps select a new
  location, the final location supplies the response headers and body filter.
  The original location's body filter is skipped. Internal routing still
  enforces access control, authentication, applicable hooks, and path checks.
  The final response status determines which headers require `always`.
  If the destination issues a `return` redirect, its status and `Location`
  take precedence over the original error and any explicit `error_page`
  status override. Ordinary content uses the error status or the override
  specified with `=NNN`.
  A trailing-slash redirect from the destination uses its own 301 and the
  destination URI's query. `$request_uri` still identifies the original
  request. The source request and the destination must pass their access
  policies and applicable hooks before GateAegis issues this redirect.
- Static files evaluate `If-Match` using strong ETags, then
  `If-Unmodified-Since` only when `If-Match` is absent. A failed precondition
  returns 412 before cache validators and GET ranges. The check uses the
  selected representation and compares HTTP dates at second precision.
- Newly migrated static routes use nginx's built-in MIME table and
  `default_type text/plain`. A literal inline `types` block replaces the
  inherited table, including when the block is empty. A literal
  `default_type` inherits independently. `gzip_static` defaults to off.
  `gzip_static on` negotiates existing `.gz` siblings and sends
  `Vary: Accept-Encoding` on negotiable responses, including identity.
  `types` includes, `gzip_static always`, dynamic `gzip on`, and other
  unsupported gzip controls need manual configuration.
- Migrated HTTP routes inherit `client_max_body_size` from location, server,
  then HTTP scope. The nginx default is 1 MiB. The converter accepts finite
  literal values up to 64 MiB with byte, `k`, `m`, or `g` units. Zero
  disables the nginx limit and requires manual action. The global ceiling
  still applies and internal transfers can tighten the effective limit.
  GateAegis validates lengths and, when the length is unknown, buffers within
  the cap after access control before dispatching the action. The unknown-length
  collection deadline is 60 seconds. The native defaults remain 10 MiB, native
  MIME inference, and native precompressed negotiation.
- Named locations and named error targets, regexp server names, dynamic index
  names, unsupported variables, nginx rate limiting, and approximate
  load-balancer translations require manual action. Native routes use their
  existing behavior. Keep nginx virtual-server routes together on their own
  listener when combining generated and native configurations.

### Configuration that requires an explicit cutover decision

- A server-level rewrite can run before location selection and access control in
  nginx. GateAegis flags this when it cannot preserve the ordering. A location's
  `rewrite ... break` followed by `return` also needs manual migration. Use
  separate locations for the rewritten request and fallback response, then
  validate the access rules for each location.
- The converter supports one literal certificate and key pair per nginx
  `server`. Additional pairs require manual migration before cutover. Use an
  explicit native TLS configuration for stream termination and verify key
  selection with representative clients.
- `stream` handles supported plain TCP and UDP listeners and static upstreams.
  In a supported TCP `stream` server, `proxy_protocol on` configures outbound
  PROXY protocol v1, for both named upstreams and literal upstream addresses.
  Verify that the backend accepts v1 before cutover.
  Unsupported listener, server, and upstream options produce line-numbered
  `MANUAL` diagnostics. Examples include upstream TLS, inbound PROXY trust
  configuration, outbound PROXY protocol for UDP, UDP response counts, shared
  upstream zones and nginx hash keys.
  Approximate load-balancing policies in the draft require an explicit decision.
- `check` validates fixed TCP binds before startup. A wildcard address and a
  specific address of the same IP family and port conflict unless both listeners
  explicitly enable platform-supported `reuseport`. IPv4 and IPv6 are checked
  separately. Review dual-stack socket settings when combining families.
- GateAegis synthesizes CGI parameters for FastCGI. A `fastcgi_param` override
  such as a fixed `SCRIPT_FILENAME`, a fixed `SCRIPT_NAME` or `HTTPS on` requires
  manual migration. Verify the script and the parameters received by the backend.

### HTTP traffic expressions and response substitution

The converter checks HTTP `map` inputs, entry values, and `default` expressions.
Literal text can be combined with `$name` or `${name}`. The checks use the
variables available to the traffic engine, including `$host`, `$uri`, `$args`,
and lowercase `$http_*` headers after request sanitization. Geo tables run
first, then maps in variable-name order, then splits. A map can use a translated
geo variable or an earlier map, even if that earlier map is declared farther
down the nginx file. External module variables, regex captures, and expressions
such as `$arg_name` and `$is_args` are unavailable in these templates.

An nginx `split_clients` table can be translated when it always yields the same
value, for example `split_clients $host $bucket { * stable; }`. Unsupported or
unavailable input variables need manual migration. When outcomes differ by
bucket, nginx's MurmurHash2 partition cannot be preserved by GateAegis's FNV-1a
policy. Keep the nginx assignment or validate the changed bucket assignment
before configuring a native split.

Newly migrated maps compare literal keys without regard to ASCII case. They
try exact keys first, then the longest matching `*.example.com` mask, the
longest matching `mail.*` mask, the first matching regex in configuration
order, and finally `default`. `hostnames` enables masks only for entries that
follow it. For example, `.example.com` matches the apex and subdomains when it
appears after `hostnames`. The same key before it is literal. If `hostnames`
appears anywhere in the map, a single final dot is removed from the lookup
input for every entry, including earlier literal keys. The converter compiles
the keys and masks to ordered matchers. Native maps and previously generated TOML
retain case-sensitive literal keys and first-match order for mixed tables.
`hostnames` combined with regex requires manual migration because the regex
would otherwise receive the untrimmed input. Regex entries in ordinary maps
must compile with GateAegis's bounded Rust regex engine. Before cutover, use
representative requests for overlapping keys, masks, and regexes. [nginx map](https://nginx.org/en/docs/http/ngx_http_map_module.html#map)

An HTTP `geo` table with an implicit input or explicit `$remote_addr` uses
GateAegis's effective client IP and trusted-proxy policy. Review that policy
when an nginx deployment resolves its client IP differently. Other explicit
address variables, including client-controlled headers and query parameters,
need a manual lookup design. nginx resolves `map` and `geo` variables on demand
and their `volatile` options disable the nginx request-variable cache. GateAegis
evaluates both tables in its traffic evaluation pass. The converter reports
`volatile` as `MANUAL`, naming its source line, and strict mode preserves the
destination. Remove `volatile` only after verifying the input stays invariant
at every use within a request. [nginx map](https://nginx.org/en/docs/http/ngx_http_map_module.html#map) · [nginx geo](https://nginx.org/en/docs/http/ngx_http_geo_module.html#geo)

A migrated location's `rewrite ... break` reevaluates traffic variables for
upstream and response templates using the rewritten `$uri` and `$args`. Access
decisions already made still apply, and `$request_uri` keeps its original value.
GateAegis evaluates variables at defined processing steps. Verify nginx
configurations that depend on first-use timing or cached values across rewrites.

A location's `sub_filter` can use a literal search and a replacement with
supported request or translated traffic variables. nginx includes `text/html`
when `sub_filter_types` lists additional media types. New migration output
keeps the explicit `types` list and emits `include_html = true` when HTML must
be added. A native nonempty `types` list without that option is the entire
allowlist, which also preserves older migration outputs. Verify response media
types, encoding, and size. On migrated routes, multiple rules scan the original
body in a single pass, so later rules skip text inserted by an
earlier rule. A HEAD response that qualifies for filtering omits
`Content-Length`, `ETag`, and `Last-Modified` without reading a body. Response
filter size and encoding limits still apply. [nginx sub_filter_types](https://nginx.org/en/docs/http/ngx_http_sub_module.html#sub_filter_types)

Unavailable expressions and dynamic search patterns produce `MANUAL` diagnostics
on their source directives. For a multiline map, the message also identifies the
affected entry or default line. Normal conversion writes a draft. Strict
conversion stops before writing, including when the destination already exists.
Check variable evaluation timing and response filter coverage against the
original service before switching production traffic.

### Reviewing an existing migration

An earlier generated TOML file can run as-is. Static routes without
`routes.nginx.static_representations` use the existing GateAegis MIME fallback,
compression selection, and `Vary` behavior. An absent
`routes.nginx.max_body_bytes` leaves the route subject to the global limit
alone. New migrations explicitly select nginx static representations and set
the effective body limit independently. All static routes use the current HTTP
precondition handling, and a streamed request that exceeds its cap can return
413.

The internal error routing, rewrite evaluation, response filtering, and
WebSocket runtime fixes also apply to older TOML on routes that already carry
nginx migration settings. WebSocket forwarding uses the route's existing
`routes.nginx.proxy_host` and header settings. Native routes keep their
existing behavior for these features. Previously generated stream upstreams that specify
`proxy_protocol = "v2"` continue to send v2. Regenerate the TCP stream
configuration to get the nginx-compatible v1 setting and confirm the version
with the backend.

Keep the existing TOML and generate a candidate from the original nginx
configuration. Compare the candidate and run filesystem and TLS preflight.

```sh
gateaegis migrate nginx --strict nginx.conf -o candidate.toml
gateaegis config diff existing.toml candidate.toml --json
gateaegis check --config candidate.toml
```

Review `routes.nginx.static_representations`, the static action's MIME table,
`default_type` and compression settings, and
`routes.nginx.max_body_bytes`. Replay representative live requests against
both configurations to check plain and unknown file extensions, compressed
and identity responses, and uploads just below and above each limit.

Rust callers using exhaustive `RouteConfig` literals can set `nginx: None`
for native routes or use `..RouteConfig::default()`. The optional field
carries the virtual-server settings for each generated route.
An exhaustive `ServerConfigSection` literal can use
`proxy_buffers: BTreeMap::new()` or `..ServerConfigSection::default()`.
An exhaustive `NginxRouteConfig` literal can use
`static_representations: false` and `max_body_bytes: None`, or
`..NginxRouteConfig::default()`, for the earlier migration settings.

### Buffering and deadlines

An ordinary HTTP proxy with an explicit route ID can opt in per direction.
For a route named `uploads`, a request buffer could be configured as follows.

```toml
[server.proxy_buffers.uploads.request]
max_bytes = 1048576
timeout_ms = 5000
```

An optional `[server.proxy_buffers.uploads.response]` uses the same fields.
The request buffer completes before contacting the origin. The response
buffer completes before releasing the response headers to the client. A policy
requires a finite byte limit from 1 byte to 64 MiB and a total collection
deadline from 1 ms to 1 hour. Up to 32 buffers share 128 MiB process-wide,
including buffers awaiting transmission and unknown-length migrated uploads.
Buffers are in memory. Resource saturation returns 503, which can be retried
under the application's normal retry rules. Oversized or timed-out request
collection returns 413 or 408. An oversized, incomplete, or timed-out upstream
body returns 502 or 504 while the response can still be replaced.

The default proxy streams with backpressure. SSE responses, gRPC, CONNECT
and protocol upgrades bypass the ordinary HTTP buffer policy. Inference
routes use their dedicated policy. Select buffering for routes that need to
receive a complete finite message before sending it to the next peer.

Explicit nginx `proxy_buffering`, `proxy_request_buffering`,
`proxy_connect_timeout`, `proxy_read_timeout`, `proxy_send_timeout`,
`client_body_timeout`, and `send_timeout` require manual migration. Nginx
buffering includes incremental buffers, HTTP-version and framing rules,
temporary files, and origin control via `X-Accel-Buffering`. GateAegis
provides complete-message buffering and streaming as explicit alternatives.
Choose an upstream pool's `connect_timeout_ms` for dialing,
`response_header_timeout_ms` for waiting for response headers, and
`stream_idle_timeout_ms` for gaps in stream progress. A route can override
header wait with `response_header_timeout_ms`. The upstream
`retry.total_timeout_ms` limits elapsed time across attempts. Buffer
collection deadlines apply only to their respective collection phase.
Match the application's upload, header and stream timing needs separately.

`check` and `config diff` flag duplicate matchers and warn that a priority
prefix `^~ /` suppresses regex and suffix matching where it is the longest
prefix. A longer ordinary prefix can still allow regex matching.

Supply `--aegis-policy` to `check` or `config diff` to use the same policy gate as server publication. The JSON diff adds an `aegis_guard` section with both decisions and introduced or resolved findings. The candidate's policy rejection returns exit code 2. Replay expectations still use the ordinary request explanations. [Aegis Guard operations](aegis-guard.md)

---

**English** | [日本語](config-inspection_ja.md) · [Documentation](README.md) · [Compare live nginx responses](nginx-parity.md)
