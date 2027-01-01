# GateAegis の crates.io 公開手順

[English](crates-io.md) | **日本語**

初回候補は `0.1.1` です。GitHub Releases と PyPI のタグは Rust クレートを公開しません。[Rust crates](../.github/workflows/crates.yml) の手動実行は検証専用です。

| クレート | 公開後の用途 |
| --- | --- |
| [gateaegis-core](../crates/gateaegis-core/README.md) | Rust アプリへの組み込み、`ServerBuilder` と `ProxyHandler` |
| [gateaegis](../crates/gateaegis/README.md) | `cargo install gateaegis --locked` で導入する CLI |
| [gateaegis-tls](../crates/gateaegis-tls/README.md) | TLS と QUIC の設定 |
| [gateaegis-platform](../crates/gateaegis-platform/README.md) | ソケット、管理用 IPC、シグナル |
| [gateaegis-wasm-sdk](../crates/gateaegis-wasm-sdk/README.md) | WASM ゲストの開発 |

## バージョンと互換性

[Stage 2 の公開プレビュー](../SECURITY_ja.md)です。独立した第三者監査は未完了です。`0.1.x` では公開 Rust API の互換性を保ち、破壊的変更は `0.2.0` など次のマイナー版で移行手順とともに提供します。公開フィールドだけを持つ `Config` や `RouteConfig` へのフィールド追加、列挙型の列挙子追加、`ProxyHandler` への必須メソッド追加も[互換性の確認](https://doc.rust-lang.org/cargo/reference/semver.html)の対象です。

1. ルートの `Cargo.toml` でワークスペース版と内部依存 3 件の版を合わせます。Python 拡張と `pyproject.toml` の対応は `python scripts/python_release.py` で確認します。ルートと `benches`、`fuzz`、`python` のロックファイルを確認します。
2. 変更履歴と使用例を確認し、前版の利用コードがコンパイルできるか試します。単体テスト向けの `fixtures/` はルートの `examples/` と同期します。ワークスペース全体に依存する結合テストはリポジトリで実行します。
3. プロジェクトの最小 Rust 版は 1.88 です。公開作業には [Cargo 1.90 以降](https://blog.rust-lang.org/2025/09/18/Rust-1.90.0/)と Python 3.11 以降を使います。

## 送信せずに検証する

レビュー済みのコミットを変更のない作業ツリーで検証します。以下はリポジトリのルートから実行します。

```sh
python scripts/crates_release.py
cargo test --workspace --locked --all-targets
cargo test --workspace --locked --doc
cargo doc --workspace --locked --no-deps
cargo package --workspace --locked --no-verify
python scripts/crates_release.py --archives target/package
cargo publish --workspace --locked --registry crates-io --dry-run
```

`cargo package` で生成した各アーカイブの README、ライセンス、内部依存、実装例、テスト用設定を照合します。最後の予行演習で配布ソースをビルドします。`CARGO_TARGET_DIR` を指定している場合は検査先をその配下の `package` に変更します。GitHub では `gh workflow run crates.yml --ref main` で予行演習ができます。

## 初回のみ手元から公開する

[crates.io のアカウント](https://crates.io/settings/profile)でメールアドレスを確認し、5 件の名前と所有状況、公開する版、`main` 上のコミット、CI の成功を確認します。[初回公開](https://doc.rust-lang.org/cargo/reference/publishing.html)には新規クレートの作成権限を持つ短期トークンを使います。トークンは `cargo login` の入力欄にのみ入力します。

**次の publish は実際に公開します。同じ名前と版の内容は上書きできません。** 初回は `crates-v*` タグをプッシュしません。

```sh
cargo login --registry crates-io
cargo publish --workspace --locked --registry crates-io
```

一時トークンは使用後に失効させます。Cargo は依存順に処理しますが、途中まで公開される場合があります。失敗時は公開済みの版と内容を照合し、インデックス反映後、同じコミットから残りのクレートだけを `-p` で選択して予行演習し、公開します。公開済みの内容を修正する場合は新しい版にします。

## 2 回目以降の自動公開

各クレートの [Trusted Publishing](https://crates.io/docs/trusted-publishing) に GitHub の `PyRin-c/gateaegis`、ワークフロー `crates.yml`、環境 `crates-io` を登録します。[GitHub Environments](https://github.com/PyRin-c/gateaegis/settings/environments) ではこの環境のデプロイ元を `crates-v*` タグに限定し、タグを作成・更新できる人も制限します。必要に応じて承認者を設定します。長期トークンの登録は不要です。

公開時のみ、`VERSION` と `REVIEWED_SHA` を設定して次を実行します。タグと版の完全一致、`main` の履歴、5 クレートの検証と [CI](../.github/workflows/ci.yml) の成功後に OIDC で短期トークンを取得し、公開します。

```sh
git tag "crates-v$VERSION" "$REVIEWED_SHA"
git push origin "refs/tags/crates-v$VERSION"
```

公開後は各 crates.io ページとライブラリの docs.rs を確認します。新規プロジェクトで [Rust の最小例](../crates/gateaegis-core/README.md) を実行し、`cargo install gateaegis --version "=$VERSION" --locked` で [CLI の起動例](../crates/gateaegis/README.md) を試します。初回公開後はルートの英語版と日本語版の README を公開済みの案内に更新します。
