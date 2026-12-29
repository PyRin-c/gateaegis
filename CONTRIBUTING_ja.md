# GateAegis コントリビューションガイド

[English](CONTRIBUTING.md) | **日本語**

GateAegis にご関心をお寄せいただきありがとうございます。本リポジトリは現在 **Stage 2（`v0.1.0-alpha.1` Early Public Preview）** です。

## QuantAegis エコシステムとの整合方針

GateAegis は [`quantaegis`](https://github.com/PyRin-c/quantaegis) および [`quantaegis-rustls`](https://github.com/PyRin-c/quantaegis-rustls) と共通のエンジニアリング・サプライチェーン基準を採用しています：

- **Rust Edition & MSRV**: Edition `2024`、MSRV `1.88`。
- **ライセンス**: Apache-2.0。
- **安全性リント**: データプレーン・プロトコル・TLS・キャッシュ・設定・CLI の全クレートで `#![forbid(unsafe_code)]` を強制し（OS 固有のやむを得ない FFI のみ `gateaegis-platform` に `#![deny(unsafe_code)]` で隔離）、Clippy の `all` / `pedantic` および `unwrap_used` / `expect_used` / `panic` の `deny` を適用しています。
- **サプライチェーン**: 標準ビルドは [`deny.toml`](deny.toml) に対する `cargo deny check` を通過し、禁止されたネイティブ C の TLS／暗号バックエンドや `hazmat` feature を引き込まないことが必須です。

## セキュリティおよび信頼境界の変更

プロトコル解析、TLS ポリシー既定値、キャッシュ隔離、認証、または管理コントロールプレーンの信頼境界に変更を加える場合は、[docs/threat-model/threat_model.md](docs/threat-model/threat_model.md)（および [threat_model_ja.md](docs/threat-model/threat_model_ja.md)）を更新し、正常系・異常系（否定系）双方の回帰テストを追加してください。

## 標準検証コマンド

検証記録と配布用のスクリプトには Python 3.11 以降の標準ライブラリを使用します。対策やテスト名を変更したら[要件台帳](docs/security/requirements_ja.md)も更新してください。検証記録の作成時にワークスペースのテストと全ターゲットの Policy B 検査を実行します。

Python パッケージについては[配布物のビルド・検証と PyPI 公開手順](docs/pypi_ja.md)を参照してください。

```sh
cargo fmt --all -- --check
cargo fmt --manifest-path benches/Cargo.toml -- --check
cargo fmt --manifest-path fuzz/Cargo.toml -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --manifest-path benches/Cargo.toml --all-targets --locked -- -D warnings
python scripts/security_evidence.py --report target/security-evidence.json
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo deny check --locked
python -m unittest discover -s scripts -p "test_*.py"
```

Linux/WSL 上での拡張検証については、[`fuzz/README.md`](fuzz/README.md)（`cargo +nightly fuzz`）、[`scripts/h2spec_conformance.py`](scripts/h2spec_conformance.py)（外部 `h2spec` 厳格適合性）、および [`scripts/soak_test.py`](scripts/soak_test.py)（多プロトコル長期安定性ソーク試験）を参照してください。
