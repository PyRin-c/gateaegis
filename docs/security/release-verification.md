# Verify a GateAegis release

**English** | [日本語](release-verification_ja.md)

This procedure applies to tags built with the attestation workflow. The existing `v0.1.0-alpha.1` release predates it. You cannot establish signed provenance for that release with these steps.

## Before extracting the archive

Use Bash, an authenticated [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify), jq and GNU sha256sum in an empty directory. Set `TAG` to the version including `v`, `COMMIT` to the full source commit SHA you reviewed independently and `TARGET` to a [release target](../../.github/release-targets.json), for example `x86_64-unknown-linux-gnu`. For an annotated tag, use its commit SHA. Stop if any command fails.

```bash
set -euo pipefail
repo=PyRin-c/gateaegis
: "${TAG:?Set TAG to the release tag}"
: "${COMMIT:?Set COMMIT to the reviewed full commit SHA}"
: "${TARGET:?Set TARGET to a release target triple}"
extension=tar.gz
if [[ "$TARGET" == x86_64-pc-windows-msvc ]]; then extension=zip; fi
archive="gateaegis-$TAG-$TARGET.$extension"
gh release download "$TAG" --repo "$repo" --pattern "$archive" \
  --pattern "$archive.cdx.json" --pattern SHA256SUMS.txt
policy=(--repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml"
        --source-ref "refs/tags/$TAG" --source-digest "$COMMIT" --deny-self-hosted-runners)
for file in "$archive" "$archive.cdx.json" SHA256SUMS.txt; do
  gh attestation verify "$file" "${policy[@]}"
done
sha256sum --check --strict --ignore-missing SHA256SUMS.txt
gh attestation verify "$archive" "${policy[@]}" \
  --predicate-type https://cyclonedx.org/bom --format json |
  jq -e --slurpfile bom "$archive.cdx.json" \
    'any(.[]; .verificationResult.statement.predicate == $bom[0])'
```

The first verification checks the archive, its SBOM and the checksum manifest against signed SLSA build provenance. The final command checks the signed CycloneDX predicate for the archive and compares it with the downloaded JSON. A successful comparison prints `true`. Only extract the verified archive.

## Scope and operation

For releases that include the inference tools, the SBOM also lists the SHA-256 of each regular archive member as a file component, including the example policies, guides and Python scripts. Deployment-specific tokenizers, templates, pricing tables, model mappings, plugins and policies belong in a [separately verified inventory](../inference-routing.md). The release attestation does not cover files added or edited on site.

- Each `<archive>.cdx.json` inventories the default-feature `gateaegis` Cargo graph for that target, including normal and build dependencies. Versions, Cargo-declared licenses and dependency edges come from the locked graph. Registry hashes cover crate downloads. The application hash covers the complete release archive. The inventory excludes development-only dependencies, the compiler and OS libraries. A build dependency can appear even when it contributes no runtime code.
- A manual release run builds the archive/SBOM pairs, checks their names, targets, versions and digests, and uploads the unsigned `verified-release` workflow artifact for seven days. Only a matching tag push that passes CI can sign and publish. The signing jobs use GitHub OIDC and [artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations). Verify the result before relying on its origin. A valid signature cannot establish the correctness of the software.
- Maintainers can reproduce one inventory using Python 3.11+ in the matching source checkout with the exact artifact. The UUID and generation timestamp vary with each run. To verify published signatures, keep the original SBOM.

```bash
python scripts/release_sbom.py --target "$TARGET" --archive "$archive" --output regenerated.cdx.json
```
