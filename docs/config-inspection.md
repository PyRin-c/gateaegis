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
the generated configuration or an explicit `--config`. An unmet expectation
or a migration diagnostic requiring manual action fails verification. The
optional `--nginx-bin` runs the supplied executable with `-t -c` on the
original config. Only use trusted binaries and inputs. This validates syntax.
The replay tests GateAegis decisions against your recorded expectations.
It does not exercise a live NGINX server.

`check` and `config diff` flag duplicate matchers and warn that a priority
prefix `^~ /` suppresses regex and suffix matching where it is the longest
prefix. A longer ordinary prefix can still allow regex matching.

Supply `--aegis-policy` to `check` or `config diff` to use the same policy gate as server publication. The JSON diff adds an `aegis_guard` section with both decisions and introduced or resolved findings. The candidate's policy rejection returns exit code 2. Replay expectations still use the ordinary request explanations. [Aegis Guard operations](aegis-guard.md)
