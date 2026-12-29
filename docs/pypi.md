# Publishing GateAegis to PyPI

**English** | [日本語](pypi_ja.md)

The [Python distributions workflow](../.github/workflows/pypi.yml) packages the standalone CLI and the Python API together. It runs independently of the [GitHub Release workflow](../.github/workflows/release.yml), which handles `v*` tags.

| Event | Result |
| --- | --- |
| A pull request to `main` that changes Python packaging, its tests or its workflow | Build and verify only |
| Manual run with `destination=build` (default) | Build and verify only |
| Manual run on `main` with `destination=testpypi` | Publish to TestPyPI after verification and CI |
| Push a matching `pypi-v<version>` tag on a commit reachable from `main` | Publish to PyPI after verification and CI |

## Set up each index once

Configure GitHub [deployment environments](https://github.com/PyRin-c/gateaegis/settings/environments) with the rules below. Restrict who may create or change production tags. Consider required reviewers for the production environment. Register one GitHub Trusted Publisher on each index. Use a [pending publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/) for the first release or the project's Publishing settings for an existing project.

| Setting | [TestPyPI](https://test.pypi.org/manage/account/publishing/) | [PyPI](https://pypi.org/manage/account/publishing/) |
| --- | --- | --- |
| Project | `gateaegis` | `gateaegis` |
| Owner / repository | `PyRin-c` / `gateaegis` | `PyRin-c` / `gateaegis` |
| Workflow filename | `pypi.yml` | `pypi.yml` |
| Environment | `testpypi` | `pypi` |
| Allowed ref | Branch `main` | Tags `pypi-v*` |

Use the exact environment name in the publisher registration. A pending publisher does not reserve the project name. The publish job uses [OIDC](https://docs.pypi.org/trusted-publishers/using-a-publisher/) and requests PEP 740 attestations. It has no checkout or build steps. No PyPI API token is needed.

## Verify the packages

1. Align `Cargo.toml` and `python/Cargo.toml` with the PEP 440 version in `pyproject.toml`. For example, Rust `0.1.0-alpha.1` maps to Python `0.1.0a1`. The release script also supports beta, rc and stable versions. Run `python scripts/python_release.py` to check the mapping.
2. After the workflow lands on the default branch, run `gh workflow run pypi.yml --ref main -f destination=build`. Check the [workflow runs](https://github.com/PyRin-c/gateaegis/actions/workflows/pypi.yml) and download the `verified-python` artifact within seven days.
3. Verify the checksums and install the matching wheel in a clean virtual environment. Run these commands from the repository root, with the run ID in `RUN_ID` and the Python package version in `VERSION`.

```sh
gh run download "$RUN_ID" --name verified-python --dir verified
(cd verified && sha256sum --check --strict SHA256SUMS)
python -m pip install --no-index --find-links verified --only-binary=:all: "gateaegis==$VERSION"
gateaegis --version
gateaegis check --config examples/gateaegis.python.toml
python -m unittest discover -s python/tests -v
```

There should be one source distribution and seven CPython `cp311-abi3` wheels. Linux has glibc and musl builds for x86-64 and ARM64, macOS has Intel and Apple Silicon builds, and Windows has an x86-64 build. All wheels are built from the same sdist in that run. Each job tests the installed wheel, including a real loopback request through the CLI. The verification job checks names, versions, wheel tags and the artifact set, then runs Twine. The upload job rechecks the manifest and each file before sending them.

## Publish deliberately

For a trial upload, use `gh workflow run pypi.yml --ref main -f destination=testpypi`. This publishes real files to the separate test index. Verify the installation from a fresh virtual environment.

```sh
python -m pip install --index-url https://test.pypi.org/simple/ --only-binary=:all: --no-deps "gateaegis==$VERSION"
gateaegis --version
python -m unittest discover -s python/tests -v
```

For production, confirm the reviewed commit SHA, the version and the index configuration first. Only when ready to publish, create the tag on that commit and push just that tag.

```sh
git tag "pypi-v$VERSION" "$REVIEWED_SHA"
git push origin "refs/tags/pypi-v$VERSION"
```

Each run builds its own artifacts. Check the project page, hashes and attestations on the destination index. Test a fresh installation with the exact version. If an upload fails partway through, inspect the files already published before deciding how to recover. The workflow does not skip existing files or overwrite them.
