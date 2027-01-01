# <img src="assets/banner.svg" alt="GateAegis — Rust 製の Web サーバー・リバースプロキシ・ロードバランサー" width="100%" />

[English](README.md) | **日本語** · [ドキュメント](docs/README_ja.md) · [機能比較表](docs/feature-map_ja.md) · [リリース](https://github.com/PyRin-c/gateaegis/releases) · [変更履歴](CHANGELOG_ja.md)

**GateAegis** は Rust 製の Web サーバー兼リバースプロキシです。静的配信、HTTP/1.1〜3 と TCP・UDP の中継、負荷分散、HTTP キャッシュ、耐量子暗号を使った TLS に対応します。TOML で設定して単体で起動するほか、Rust や Python のアプリにも組み込めます。

> **v0.1.x · Early Public Preview（Stage 2）**　GateAegis と依存先の暗号ライブラリは、独立した第三者による監査を完了していません。[セキュリティ方針](SECURITY_ja.md)と[脅威モデル](docs/threat-model/threat_model_ja.md)をご確認ください。

## クイックスタート

まずは[ローカル用の設定](examples/gateaegis.quickstart.toml)で固定応答を返します。証明書や接続先のアプリは不要です。HTTP 用の `127.0.0.1:8080` と管理用の `127.0.0.1:19099` を使います。

**配布バイナリを使う場合**は、[リリース一覧](https://github.com/PyRin-c/gateaegis/releases)から Linux・macOS・Windows の[対応環境](.github/release-targets.json)に合うものを選び、[検証手順](docs/security/release-verification_ja.md)を確認してください。展開先で次の2行を実行します。Windows では `./gateaegis.exe` に読み替えてください。

```sh
./gateaegis check --config examples/gateaegis.quickstart.toml
./gateaegis run --config examples/gateaegis.quickstart.toml
```

**[crates.io](https://crates.io/crates/gateaegis) から導入する場合**は、Rust 1.88 以降とリンカーを用意します。CLI をインストールし、設定例を置いたリポジトリのルートで起動します。

```sh
cargo install gateaegis --locked
gateaegis check --config examples/gateaegis.quickstart.toml
gateaegis run --config examples/gateaegis.quickstart.toml
```

**ソースから試す場合**は、Rust 1.88 以降と Cargo を用意し、リポジトリのルートで次の2行を実行します。

```sh
cargo run --locked -p gateaegis -- check --config examples/gateaegis.quickstart.toml
cargo run --locked -p gateaegis -- run --config examples/gateaegis.quickstart.toml
```

**応答の確認**は、サーバーを動かしたまま別の端末で行います。Windows PowerShell では `curl.exe` を使ってください。

```sh
curl -i http://127.0.0.1:8080/healthz
```

`200 OK` と本文 `ok` が返れば成功です。[ブラウザーで開く](http://127.0.0.1:8080/healthz)こともできます。停止は起動した端末で `Ctrl+C` です。

## Rust アプリに組み込む

Tokio アプリに [`gateaegis-core`](https://crates.io/crates/gateaegis-core) を追加すると、リクエストごとの処理を Rust で書けます。

```sh
cargo add gateaegis-core
```

組み込みには[最小構成のサーバー](crates/gateaegis-core/README.md)と [API ドキュメント](https://docs.rs/gateaegis-core/)を参照してください。リポジトリのルートでは次の例を実行できます。

```sh
cargo run --locked -p gateaegis-core --example programmable_proxy
```

表示されたローカル URL を開きます。この[実装例](crates/gateaegis-core/examples/programmable_proxy.rs)では応答に独自のヘッダーを追加し、平文 HTTP で `/pq-only` を開くと `403` を返します。終了は Ctrl+C です。

WASM プラグインの開発には [`cargo add gateaegis-wasm-sdk`](https://crates.io/crates/gateaegis-wasm-sdk) を使えます。

## 次に試すこと

| 目的 | 最初に見る資料 |
| --- | --- |
| 手元のアプリに転送する | [固定応答からリバースプロキシへ](docs/operations/cli_ja.md) · [設定例](examples/gateaegis.python.toml) |
| nginx から移行する | [サイトごとの段階移行](docs/operations/README_ja.md) · [実際の応答を比較](docs/nginx-parity_ja.md) |
| HTTPS とキャッシュを設定する | [本番向けの設定例](examples/gateaegis.production.toml) · [TLS と耐量子暗号の移行計画](docs/pqc-operations_ja.md) |
| 推論 API を公開する | [モデルの許可と予算管理](docs/inference_ja.md) · [vLLM ワーカーの選択](docs/inference-routing_ja.md) |
| 設定変更を複数台に配布する | [Aegis Guard の導入](docs/guard-deployment_ja.md) · [Fleet の段階配布](docs/fleet-rollout_ja.md) · [死活監視と設定の照合](docs/fleet-integrity_ja.md) |
| アプリに組み込む | [Rust の実装例](crates/gateaegis-core/examples/programmable_proxy.rs) · [Python への導入](python/README_ja.md) · [WASM プラグイン（英語）](docs/wasm-plugins.md) |

## 機能と性能を比較する

<details>
<summary>対応プロトコル・連携機能・運用機能を一覧で見る</summary>

| 分野 | 主な機能 |
| --- | --- |
| HTTP と配信 | HTTP/2、HTTP/3 over QUIC、WebSocket、SSE、gRPC トレーラー、範囲取得、MP4 の時刻指定、Media over QUIC |
| TCP と UDP | TLS 終端、SNI・ALPN による透過転送、PROXY protocol v1/v2、Unix ソケット、IP 別の接続制限 |
| Web アプリ | 静的配信、書き換え、FastCGI、uWSGI、SCGI、Memcached、gzip・Brotli・Zstandard 圧縮 |
| 証明書と認証 | ACME、相互 TLS、SPIFFE、Basic 認証、JWKS を使う JWT 検証、外部認可 |
| 上流選択と障害対応 | 重み付きラウンドロビン、P2C、Peak EWMA、一貫ハッシュ、能動・受動ヘルスチェック、回路遮断、外れ値の除外 |
| キャッシュ | W-TinyLFU、ディスク保存と暗号化、同時要求の集約、保存中の配信、分散パージ |
| 運用 | 設定の一括切替、公開経路から分離した管理 API、Prometheus メトリクス、W3C Trace Context、OTLP 出力 |
| 拡張 | Rust フック、負荷分散器とキャッシュストアの差し替え、Python 組み込み、署名付き WASM プラグイン |

</details>

[競合 OSS 7 製品との機能対応表](docs/feature-map_ja.md)では、○から判定根拠を開けます。[検索・差分表示用の HTML](docs/feature-map_ja.html) はダウンロードしてブラウザーで開いてください。

[性能レポート](docs/benchmarks/pure-rust-baseline_ja.md)には、同一マシン上で測定した処理件数と遅延を掲載しています。ほかの OSS と同じ条件で測るには[比較ベンチマーク](benches/oss-comparison/README.md)を参照してください。

[全ガイドと設定例](docs/README_ja.md) · [開発に参加する](CONTRIBUTING_ja.md) · [Apache License 2.0](LICENSE)
