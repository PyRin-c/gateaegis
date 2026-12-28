# GateAegis 配布物の検証

[English](release-verification.md) | **日本語**

署名付き証明を生成するワークフローを導入した後のタグが対象です。既存の `v0.1.0-alpha.1` には、この手順で確認できる署名付き証明はありません。

## 展開前に確認すること

Bash、認証済みの [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify)、jq、GNU sha256sum を使い、空のディレクトリで実行します。`TAG` には先頭の `v` を含むタグ名、`COMMIT` には別途レビューしたソースの完全なコミット SHA、`TARGET` には `x86_64-unknown-linux-gnu` などの[配布ターゲット](../../.github/release-targets.json)を設定してください。注釈付きタグでは参照先のコミット SHA を使います。途中で失敗した場合は作業を中止してください。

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

最初にアーカイブ、SBOM、チェックサム一覧の署名付き SLSA ビルド証明を検証します。最後にアーカイブに対する署名付き CycloneDX 証明を検証し、その内容がダウンロードした JSON と一致すれば `true` を表示します。全項目が成功してからアーカイブを展開してください。

## 対象範囲と運用

推論ツールを同梱する版では、設定例、ガイド、Python スクリプトを含むアーカイブ内の通常ファイルごとに SHA-256 を SBOM のファイル要素へ記録します。配備先で追加・変更するトークナイザー、テンプレート、単価表、モデル対応表、プラグイン、ポリシーは配布証明の対象外です。[配備台帳](../inference-routing_ja.md)を別途検証してください。

- `<アーカイブ名>.cdx.json` は、既定の機能でビルドする `gateaegis` の通常依存とビルド依存をターゲット別に記録します。バージョン、宣言されたライセンス、依存関係は Cargo の解決結果に基づきます。レジストリ依存のハッシュは取得したクレート、アプリケーションのハッシュは配布アーカイブ全体に対応します。開発専用依存、コンパイラ、OS ライブラリは対象外です。ビルド時の依存には実行ファイルに組み込まれないものも含みます。
- 手動実行では各ファイルの名前、ターゲット、バージョン、ダイジェストを照合し、未署名の `verified-release` を Actions の成果物として7日間保存します。バージョンが一致するタグのプッシュで CI が合格した場合に限り署名と公開を行います。署名には GitHub OIDC と[成果物の証明](https://docs.github.com/en/actions/concepts/security/artifact-attestations)を使います。証明からビルドの来歴を確認できますが、ソフトウェア自体の安全性は別途評価が必要です。
- 開発者は配布時と同じコミットで、該当するアーカイブと Python 3.11 以降を使って一覧を再生成できます。UUID と日時は実行ごとに変わるため、公開された証明の照合にはダウンロードした元の SBOM を使用してください。

```bash
python scripts/release_sbom.py --target "$TARGET" --archive "$archive" --output regenerated.cdx.json
```
