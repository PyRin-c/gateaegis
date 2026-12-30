# セキュリティポリシー

[English](SECURITY.md) | **日本語**

## 成熟度および本番利用ステータス

> **現在の成熟度: Stage 2（`v0.1.0-alpha.1` Early Public Preview）**
>
> GateAegis は、100% Pure-Rust Policy B の TLS/QUIC/ACME スタック（同一ホスト デュアル証明書、OCSP ステープリング、mTLS CRL 失効確認、PBES2 暗号化秘密鍵、SPIFFE/SPIRE ML-DSA-65/87 mTLS、ACME `http-01`/`tls-alpn-01`/`dns-01`、JA4 + PQC フィンガープリント）、HTTP/1.1–3 リバースプロキシ、L4 TCP/UDP ストリームプロキシ（TLS 終端＆`ssl_preread` SNI/ALPN パススルー）、Pure-Rust FastCGI/uWSGI/SCGI/Memcached ゲートウェイ、PROXY protocol v1/v2、クライアント UDS＆低層 TCP ソケットチューニング、`SIGHUP`＋systemd ソケットアクティベーション、ロードバランサー（クラスタサーキットブレーカー・統計的外れ値検出・Admin API 動的変更・DNS SRV 対応）、W-TinyLFU L1＋厳格暗号化 L2 HTTP/FastCGI/uWSGI/SCGI キャッシュ、Pure-Rust 認証（`auth_basic` / `auth_jwt` / `auth_request` / `secure_link`）、Pure-Rust 動的 `zstd`/`br`/`gzip` 圧縮＋`sub_filter`、宣言的 Nginx 互換 Web 運用、Pingora 級プログラマブル Rust フック＋Pure-Rust サンドボックス `wasmi` WASM プラグイン、ロックフリー Prometheus ヒストグラム／ゲージ＋Pure-Rust W3C TraceContext / OTLP JSON トレーシング、Nginx 移行ツール、内部 HTTP スマグリング／H2／H3 適合性テスト、外部 `h2spec` 厳格 RFC 適合性試験、12 ターゲット隔離 `cargo-fuzz` スイート、多プロトコル長期安定性ソークテスト、およびオープンループ Pure-Rust ベンチマークを実装しています。
>
> **重要なお知らせ**: GateAegis 本体および上流の暗号依存クレート（`quantaegis`, `quantaegis-rustls`）はいずれも、独立した第三者による暗号・セキュリティ監査および FIPS 140-3 CMVP 認証を完了していません。`v1.0.0` に向け、マルチホスト Linux 比較ベンチマーク、公開 API 凍結、および独立第三者監査を予定しています。

| Stage | ラベル | 意味 |
| :--- | :--- | :--- |
| **Stage 0** | `design` | アーキテクチャ、脅威モデル、および上流暗号統合の設計 |
| **Stage 1** | `experimental` | TLS 1.3 / 安全な TLS 1.2 / HTTP 1.1–3 / プロキシ / LB / キャッシュ / FastCGI の中核実装と相互運用テスト通過 |
| **Stage 2**（現在） | `preview / hardened` | 内部および外部 `h2spec` 適合性・`cargo-fuzz` スイート・ソークテスト・Policy B サプライチェーンゲートを備えた公開プレビュー（`v0.1.x` Pre-Audit Preview） |
| **Stage 3** | `pre-audit` | 公開ライブラリ・設定 API 凍結、マルチホスト Linux ベンチマーク完了、第三者監査実施中 |
| **Stage 4** | `audited` | 独立第三者セキュリティ・暗号監査を完了し Critical/High 指摘を解消（`>= 1.0.0`） |

## コアセキュリティ不変条件

- **メモリ安全性**: データプレーン・プロトコル・TLS・キャッシュ・設定・CLI の全クレートで `#![forbid(unsafe_code)]` を強制し、Clippy で `unwrap_used`・`expect_used`・`panic` を禁止しています。OS 固有のやむを得ない FFI（Linux FD 引き継ぎや任意の `idle-trim` 等）は `gateaegis-platform`（`#![deny(unsafe_code)]`、安全証明コメント＋専用レビュー必須）へ厳格に隔離しています。
- **Pure-Rust Policy B サプライチェーン**: 標準ビルドは `quantaegis-rustls`（Policy B）および Pure-Rust クレート（`ruzstd`, `brotli`, `flate2/rust_backend`, `p256`, `p384`, `ed25519-dalek`, `rsa`, `regex`）のみを統合し、ネイティブ C の TLS／暗号／圧縮バックエンド（`openssl`, `openssl-sys`, `boring`, `boring-sys`, `ring`, `aws-lc-rs`, `aws-lc-sys`, `aws-lc-fips-sys`, `zstd-sys`, `libz-sys`）、`sha1`、`num-bigint-dig`、および `hazmat` feature 伝播（`quantaegis-sdk` / `quantaegis-hybrid` / `rsa`）を `deny.toml` と CI 依存監査で厳格に禁止しています。HTTP/3 も `quinn` のネイティブ暗号 feature を使わず、Pure-Rust の `quinn-proto` 暗号ブリッジで実装しています。
- **Fail-Closed な TLS と移行境界**:
  - TLS 1.3 が既定かつ推奨プロトコルです。Nginx 移行向けのオプトイン TLS 1.2（`compatible` プロファイル専用）は前方秘匿性のある ECDHE + AEAD 暗号スイートのみに厳格制限されます（CBC・SHA-1・RC4・3DES・静的 RSA 鍵交換は禁止）。
  - オプトインの Pure-Rust RSA サーバー署名（`2048..=4096` bit）は `AllowClassical`（`compatible` / `hybrid_required`）でのみ許可され、`pqc_strict` では厳格に拒否されます。
  - `hybrid_required` と `pqc_strict` は TLS 1.3 専用であり、暗黙のダウングレードを禁止し Fail-Closed 検証を強制します。
- **プロキシおよびキャッシュの隔離**: セキュリティポリシーをまたぐ SNI / `Host` / `:authority` 不一致は `421 Misdirected Request` を返却します。Collapsed Forwarding はキャッシュ不可応答（`private`, `no-store`, `Set-Cookie`）を決して共有しません。上流 DNS 解決は明示許可しない限りプライベート／リンクローカル IP を既定で遮断します。静的ファイル配信は OS ケイパビリティに基づくオープン（`cap-std`）を使用します。
- **機密情報の衛生管理**: 秘密鍵、ACME アカウント鍵、TLS セッション秘密、`Authorization`・`Cookie`・`Set-Cookie` ヘッダーは、通常ログ・デバッグログ・メトリクス・トレース・管理ステータス応答へ一切出力しません。

## 検証記録

[要件台帳](docs/security/requirements_ja.md)に各対策の実装箇所と CI の確認項目を記載しています。署名付きビルド証明の確認方法と、アーカイブの署名付き SBOM と配布ファイルの照合方法は[配布物の検証手順](docs/security/release-verification_ja.md)を参照してください。

## 脆弱性の報告

**セキュリティ上の脆弱性を公開の GitHub Issue・Discussion・Pull Request へ投稿しないでください。**

[GitHub Private Vulnerability Reporting](https://github.com/PyRin-c/gateaegis/security/advisories/new) より非公開でご報告ください。
