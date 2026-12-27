# PL17: signed WASM plugins

GateAegis loads plugins through `wasmi` with deterministic fuel, linear-memory, table, and
per-plugin concurrency limits. Hooks run only after the HTTP security gates (TLS, path
normalization, ACL, authentication, and rate limiting). A trap or saturated plugin is fail-closed
unless its configuration explicitly sets `fail_open = true`.

## Package, trust, and lifecycle

A package directory contains exactly these operator-controlled files:

```text
manifest.json
module.wasm
```

The manifest contains `id`, `version`, the lowercase SHA-256 digest of `module.wasm`,
`signing_key_id`, and a lowercase hexadecimal Ed25519 `signature`. The signature covers the
domain `gateaegis-plugin-manifest-v1` followed by the id, version, signing key id, and module hash,
one per line. The trust store is a JSON file containing trusted key ids and public keys.

The CLI verifies before publishing a package and writes a complete version directory before
atomically changing the active pointer:

```text
gateaegis plugin trust add --trust-store plugins/trust.json --id release-2026 --public-key <hex>
gateaegis plugin install ./my-plugin --store ./plugins \
  --trust-store ./plugins/trust.json
gateaegis plugin verify auth --store ./plugins --trust-store ./plugins/trust.json
gateaegis plugin version auth --store ./plugins
gateaegis plugin rollback auth 1.2.0 --store ./plugins \
  --trust-store ./plugins/trust.json
```

`id`, version, and key ids are restricted to one safe ASCII path component. Installed versions
are re-hashed and signature-verified on startup and reload when the configuration uses the store
source:

```toml
[wasm_plugins.auth]
plugin_store = "./plugins"
plugin_trust_store = "./plugins/trust.json"
max_fuel = 100000
max_memory_bytes = 4194304
allowed_capabilities = ["read_request"]
```

`module_path` remains available for development or an externally managed deployment. It does not
provide signature verification; use `plugin_store` for production lifecycle management.

Use absolute paths for the store and trust file in production. Relative paths
are resolved against the process working directory. Use a single writer for
installation, rollback and trust changes. Prefer immutable, distinct versions.
Only inactive versions can be replaced. The signature input is UTF-8 with LF
after every field, including the final digest. Write the public key and signature
as hex-encoded raw bytes. Reload GateAegis after changing the active version or
revoking a key. Existing in-flight requests retain their original runtime.

## HTTP hooks and cache safety

The optional exports are `on_request() -> i32` and `on_response(i32) -> i32`. Host capabilities are
empty by default. Request and response header mutation is bounded and framing headers cannot be
changed. Every route containing a plugin bypasses shared cache lookup and storage by default,
because hook decisions can affect the response even when no mutation capability is declared. An
operator may set `cache_pure = true` only for a plugin with no capability other than
`read_request`; configuration validation rejects mutation or short-circuit capabilities with that
flag.

## TCP stream hooks

TCP listeners may reference plugins with `wasm_plugins = ["plugin-id"]`. The optional exports are
`on_stream_open() -> i32` (zero permits the connection, non-zero rejects it) and
`on_stream_close(i32) -> i32` (observational; status `0` is normal, `1` timeout, `2` error).
Stream hooks can read the bounded pseudo-headers `x-gateaegis-stream-sni`,
`x-gateaegis-stream-alpn`, and `x-gateaegis-stream-client-ip` through the SDK. Stream hooks cannot
mutate HTTP headers or synthesize HTTP responses. UDP listeners reject `wasm_plugins` at config
validation time until a datagram lifecycle ABI is defined; they never silently accept an unused
plugin configuration.

The SDK crate is `gateaegis-wasm-sdk` and is `no_std`. It provides bounded request, response, and
stream metadata helpers; guest ABI glue supplies the `Host` implementation.
