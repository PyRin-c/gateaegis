# GateAegis Fuzzing Workspace

Isolated [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) / libFuzzer workspace excluded from the main Cargo workspace so `libfuzzer-sys` never enters the production dependency graph or Policy B supply-chain audit.

## Targets

| Target | Surface |
|---|---|
| `http_sec_input` | RFC 3986 path canonicalization, `Host`/`:authority` validation, `Content-Length`/`Transfer-Encoding` checks, header sanitization, CIDR parsing, W3C `traceparent` |
| `config_toml` | `gateaegis.toml` deserialization (`deny_unknown_fields`) and full semantic validation |
| `migrate_nginx` | `nginx.conf` tokenizer, recursive AST parser, TOML migration, and validation |
| `proxy_protocol` | HAProxy PROXY protocol v1/v2 parsing, TLV validation, and encode/decode round-trip |
| `fastcgi_cgi` | FastCGI CGI response header parser, NV-pair encoder, endpoint parser, and path confinement |
| `cache_headers` | HTTP `Range` parsing, `Accept-Encoding` normalization, and strong/weak `ETag` matching |
| `tls_client_hello` | Raw TLS `ClientHello` record parsing, JA4 + PQC offer fingerprinting, and multi-record `ssl_preread` scanning |
| `pbes2_pkcs8` | PKCS#8 `EncryptedPrivateKeyInfo` (PBES2 / PBKDF2-SHA2 / AES-CBC) DER/PEM parser |
| `wasm_plugin_loader` | Pure-Rust `wasmi` module compilation, validation, and hook ABI verification |
| `auth_parsers` | `auth_basic` password record parser/verifier and `auth_jwt` JWKS JSON parser/validator |
| `gateway_parsers` | uWSGI packet encoder, SCGI 1.0 netstring encoder, HTTP/CGI gateway response parsers, and Memcached key/VALUE line parsers |
| `media_parsers` | ISO BMFF / MP4 working-memory estimator & keyframe trimmer, CTA-5004 CMCD & `nor` path resolver, RFC 9218 `Priority`, HMAC-SHA256 signed streaming cookies, and cache query normalization |

## Running Locally (Linux / macOS / WSL)

Requires a Rust nightly toolchain with `llvm-tools-preview` and `cargo-fuzz`:

```bash
rustup toolchain install nightly --profile minimal --component llvm-tools-preview
cargo install cargo-fuzz --locked

# Build all targets
cargo +nightly fuzz build --fuzz-dir fuzz

# Run a target for 60 seconds
cargo +nightly fuzz run --fuzz-dir fuzz http_sec_input -- -max_total_time=60 -timeout=5
```
