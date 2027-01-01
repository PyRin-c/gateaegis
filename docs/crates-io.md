# Publishing GateAegis on crates.io

**English** | [日本語](crates-io_ja.md)

The first release candidate is `0.1.1`. GitHub Release and PyPI tags have no effect on crates.io. Manual runs of [Rust crates](../.github/workflows/crates.yml) only rehearse the release.

| Crate | Use after publication |
| --- | --- |
| [gateaegis-core](../crates/gateaegis-core/README.md) | Embed a server with `ServerBuilder` and `ProxyHandler` |
| [gateaegis](../crates/gateaegis/README.md) | Install the CLI with `cargo install gateaegis --locked` |
| [gateaegis-tls](../crates/gateaegis-tls/README.md) | Configure TLS and QUIC |
| [gateaegis-platform](../crates/gateaegis-platform/README.md) | Work with sockets, admin IPC and signals |
| [gateaegis-wasm-sdk](../crates/gateaegis-wasm-sdk/README.md) | Develop WASM guests |

## Version and compatibility

This is a [Stage 2 public preview](../SECURITY.md) awaiting independent audits. Keep the public Rust API compatible within `0.1.x`. Ship breaking changes in the next minor version, such as `0.2.0`, with migration notes. [Review compatibility](https://doc.rust-lang.org/cargo/reference/semver.html) when adding fields to public structs such as `Config` or `RouteConfig`, adding enum variants or requiring new methods on `ProxyHandler`.

1. Match the three internal dependency versions to the workspace version in the root `Cargo.toml`. Run `python scripts/python_release.py` to check the extension and `pyproject.toml`. Review lockfiles at the root and in `benches`, `fuzz` and `python`.
2. Review the changelog and examples. Compile downstream examples from the previous release. Keep unit test files in `fixtures/` in sync with the root `examples/`. Run repository-wide integration tests from the checkout.
3. Building GateAegis requires Rust 1.88 or later. Use [Cargo 1.90 or later](https://blog.rust-lang.org/2025/09/18/Rust-1.90.0/) and Python 3.11 or later for publishing.

## Rehearse without uploading

Run these commands from the root of a clean checkout of the reviewed commit.

```sh
python scripts/crates_release.py
cargo test --workspace --locked --all-targets
cargo test --workspace --locked --doc
cargo doc --workspace --locked --no-deps
cargo package --workspace --locked --no-verify
python scripts/crates_release.py --archives target/package
cargo publish --workspace --locked --registry crates-io --dry-run
```

The archive check compares the packaged READMEs, licenses, internal dependencies, example and fixtures. The final dry run builds the packaged sources. If you set `CARGO_TARGET_DIR`, pass its `package` subdirectory to the archive check. On GitHub, run `gh workflow run crates.yml --ref main` for the publishing rehearsal.

## First release from a maintainer checkout

Verify your [crates.io account email](https://crates.io/settings/profile), the five crate names and ownership, version, reviewed commit on `main` and passing CI. For the [first release](https://doc.rust-lang.org/cargo/reference/publishing.html), create a short-lived token with permission to publish new crates. Enter it at the `cargo login` prompt only.

**The publish command below uploads real packages. Published versions cannot be overwritten.** Leave the `crates-v*` tag unused for this initial release.

```sh
cargo login --registry crates-io
cargo publish --workspace --locked --registry crates-io
```

Revoke the temporary token afterwards. Cargo orders uploads by dependency. A failure can leave a partial release. Check published versions and contents, wait for the index to catch up, then rehearse and publish only the missing packages with `-p` from the same commit. Changes to a published package require a new version.

## Subsequent releases with GitHub Actions

Set up [Trusted Publishing](https://crates.io/docs/trusted-publishing) for **each** crate with repository `PyRin-c/gateaegis`, workflow filename `crates.yml` and environment `crates-io`. Limit this [GitHub environment](https://github.com/PyRin-c/gateaegis/settings/environments) to `crates-v*` tags, restrict tag creation and updates, and add reviewers as needed. The workflow uses short-lived OIDC credentials.

Set `VERSION` and `REVIEWED_SHA` only when ready to publish. The workflow checks the exact tag, ancestry on `main`, the five packages and [CI](../.github/workflows/ci.yml) before acquiring credentials.

```sh
git tag "crates-v$VERSION" "$REVIEWED_SHA"
git push origin "refs/tags/crates-v$VERSION"
```

After publication, check each crates.io page and the library docs on docs.rs. Run the [Rust quickstart](../crates/gateaegis-core/README.md) in a new project. Install the CLI with `cargo install gateaegis --version "=$VERSION" --locked` and run the [CLI quickstart](../crates/gateaegis/README.md). After the first release, update both root READMEs to mark the crates as available.
