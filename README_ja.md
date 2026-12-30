# GateAegis

[English](README.md) | **日本語**

**GateAegis** は、メモリ安全かつ 100% Pure-Rust で実装された高性能 Web サーバー／リバースプロキシ／ロードバランサー／階層型 HTTP キャッシュサーバーです。Nginx のモダンな代替と Cloudflare Pingora 級のプログラマブルな Rust 拡張性の両立を目指し、[QuantAegis](https://github.com/PyRin-c/quantaegis) および [`quantaegis-rustls`](https://github.com/PyRin-c/quantaegis-rustls) の耐量子暗号（PQC）スタックを標準搭載しています。

> **現在のステータス: Early Public Preview（`v0.1.0-alpha.1`, Stage 2）**
>
> GateAegis は、HTTP/1.1・HTTP/2・Pure-Rust HTTP/3（QUIC）、L4 TCP/UDP ストリームプロキシ（TLS 終端・`ssl_preread` SNI/ALPN パススルー）、ハイブリッド／厳格耐量子暗号対応の TLS 1.3、宣言的な Nginx 互換ルーティングおよび設定移行（`stream {}` 含む）、クラスタサーキットブレーカー＆統計的外れ値検出、Pingora 級プログラマブル Rust フック＋カスタム `LoadBalancer`/`CacheStorage` 注入、Pure-Rust 命令燃料制限付きサンドボックス WASM プラグイン（`wasmi`）、W-TinyLFU L1＋任意の暗号化 L2 HTTP/FastCGI キャッシュ、Pure-Rust エッジ認証・動的 `zstd`/`br`/`gzip` 圧縮、トラフィック制御、PROXY protocol v1/v2、クライアント UDS＆低層ソケットチューニング、アトミック再読込＋systemd FD 引き継ぎ、ロックフリー Prometheus ヒストグラム／ゲージ、Pure-Rust W3C TraceContext＋OTLP/HTTP JSON トレーシングを実装しています。**独立した第三者によるセキュリティ・暗号監査は未完了です。** 成熟度定義およびセキュリティ不変条件は [SECURITY_ja.md](SECURITY_ja.md)（[English](SECURITY.md)）と [脅威モデル](docs/threat-model/threat_model_ja.md) を参照してください。

## 3 つの柱

1. **メモリ安全性と Policy B サプライチェーン純度（ネイティブ C 暗号ゼロ）**:
   - データプレーン・プロトコル・TLS・キャッシュ・ACME・設定・CLI の全クレート（`gateaegis-tls`, `gateaegis-core`, `gateaegis`, `benches`）で `#![forbid(unsafe_code)]` を強制し、Clippy で `unwrap_used` / `expect_used` / `panic` を禁止しています。
   - すべてのサポート対象ネイティブサーバー環境（Linux / Windows / macOS）で OpenSSL・AWS-LC・BoringSSL・`ring`・`sha1`・`num-bigint-dig`・`zstd-sys`・`libz-sys` および QuantAegis/RSA の `hazmat` feature 伝播を完全に排除しており、[`deny.toml`](deny.toml) と CI の `cargo tree` 監査で強制しています。（※ `quinn-proto 0.11` は `Cargo.lock` 内の `cfg(wasm32-unknown-unknown)` 専用に `ring` を宣言していますが、ネイティブサーバーターゲットではコンパイルされません。）
2. **耐量子暗号（PQC）レディ**:
   - スムーズな Nginx 移行（`Compatible`: RSA/ECDSA/Ed25519/ML-DSA 証明書、既定 TLS 1.3＋オプトインの安全な ECDHE+AEAD TLS 1.2）を維持しつつ、エッジで RFC 10024 ハイブリッド鍵交換（`X25519MLKEM768` / `SecP256r1MLKEM768`）を自動適用します。
   - ゼロトラストなクラスタ内部 mTLS（`PqcStrict`: `ML-KEM` + `ML-DSA-65/87` のみ、古典暗号へのダウングレード完全禁止）。
   - `quinn-proto` 暗号ブリッジによる Pure-Rust HTTP/3（QUIC）。RFC 9000 Retry アドレス検証とディスパッチ前ポリシー強制を備えています。
3. **高機能な Nginx 代替 ＋ プログラマブルな Rust ライブラリ**:
   - **プロトコル**: HTTP/1.1、HTTP/2（Rapid Reset 防御、`421` SNI コアレッシング、グレースフル `GOAWAY` ドレイン、ワーカー数連動 TLS ハンドシェイクバースト制御、適応フロー制御ウィンドウ）、HTTP/3（QUIC：BBR 輻輳制御・データグラムバッファ調整・ネイティブ Media over QUIC `moq-00` ALPN Pub-Sub リレー）、L4 TCP/UDP ストリームプロキシ（平文 TCP 転送、L4 TLS 終端、非破壊 `ssl_preread` SNI/ALPN パススルー、有界 UDP NAT セッション管理、L4 IP ACL・IP 毎接続上限、構造化ストリーム JSON ログ、ホットリロード）、WebSocket（RFC 6455 & 8441）、SSE、gRPC トレーラー、Pure-Rust アプリケーション／キャッシュゲートウェイ（**FastCGI v1** PHP-FPM、**uWSGI**（カスタム修飾子・変数・チャンク応答対応）、**SCGI 1.0**、および keepalive 接続プール・`gzip_flag`・`404` フォールバック連携対応の **Memcached** ASCII）、HAProxy PROXY protocol v1/v2（L7/L4 双方で信頼ピア制限付き受信＆送信）、クライアント Unix Domain Socket リスナー、低層 TCP ソケットチューニング（`SO_REUSEPORT`, `backlog`, `TCP_KEEPALIVE`, `IPV6_V6ONLY`）。
   - **エッジ TLS/PQC & アイデンティティ**: 同一 SNI ホストでのデュアル／マルチアルゴリズム証明書（例: ML-DSA-65/87 ＋ ECDSA/Ed25519/RSA）、OCSP ステープリング（`ocsp_staple_file`）、受信 mTLS CRL 失効確認（`client_auth_crl_files`）、RFC 8018 PBES2 暗号化秘密鍵（`private_key_password_file`）、SPIFFE/SPIRE ML-DSA-65/87 X.509-SVID mTLS ポリシー強制（送受信）、非破壊 JA4 + PQC ClientHello フィンガープリント、Pure-Rust RFC 8555 ACME（`http-01`、RFC 8737 `tls-alpn-01`、`dns-01` ワイルドカード）。
   - **トラフィック・レジリエンス・キャッシュ・動画配信・運用**: WRR / P2C / Peak EWMA / Consistent Hashing LB（`backup` / `down` / `slow_start`、HMAC-SHA256 Sticky Cookie、UDP DNS SRV 検出、Admin API によるライブ上流変更）、クラスタサーキットブレーカー（`Closed`/`Open`/`HalfOpen`＋クラスタ同時実行上限）、統計的外れ値検出（スライディング窓エラー率＆ピア中央値比レイテンシ外れ値による自動除外・`max_ejection_percent` 上限制御）、Active/Passive ヘルスチェック、SSRF／DNS リバインディング防御、RFC 9111 L1（W-TinyLFU）＋任意のチャンク化 ChaCha20-Poly1305 AEAD L2（`GAP3`/`GAE3` 部分 Range 直接読取、静止ホットリロードリコンサイル、`Always`/`MinUses`/`Never` 書き込みポリシー、VOD バイト範囲スライスキャッシュ、Read-While-Writer ライブチャンクファンアウト、クエリ正規化）HTTP/FastCGI/uWSGI/SCGI キャッシュ、動画ストリーミング機能（プレフィックス HMAC-SHA256 `signed_cookie`、メディア CORS/`Timing-Allow-Origin`、CTA-5004 CMCD 動的ペーシング＆有界 `nor` 先読み、CTA-5006 CMSD、RFC 9218 `Priority`、Pure-Rust ISO BMFF/MP4 キーフレーム疑似ストリーミング、ルート単位 `response_header_timeout_ms`）、宣言的ルーティング（`path_exact`/`^~`/`regex`/`alias`/`try_files`/`rewrite`/`redirect`/`add_header`/`add_trailer`/`proxy_*`/`error_page`/IP ACL/`limit_conn`/`limit_rate`/`access_log`/`include`）、Pure-Rust 認証（`auth_basic`, `auth_jwt` + JWKS, `auth_request`, `secure_link`）、`geo`/`map`/`split_clients`/`valid_referers`/`mirror`/`103 Early Hints`、`cap-std` TOCTOU 耐性静的ファイル配信（HTML/JSON `autoindex`、マルチパート Range）＋Pure-Rust 動的 `zstd`（`ruzstd`）/`br`/`gzip` 圧縮＋`sub_filter`、有界メモリ GCRA レート制限、`ArcSwap` によるアトミック無停止リロード（`POST /reload` & Unix `SIGHUP`）、systemd ソケットアクティベーション（`LISTEN_PID`/`LISTEN_FDS`/`LISTEN_FDNAMES`）、ロックフリー Prometheus ヒストグラム／ゲージ（TTFB・キャッシュバイトヒット率・上流健全性・サーキットブレーカー）／カウンター（3 分類 KX・ストリーム・WASM）＋Pure-Rust W3C TraceContext & OTLP/HTTP JSON スパン送信、分離型クロスプラットフォーム Admin IPC、および `gateaegis migrate nginx [--strict]`（`stream {}`・`uwsgi_pass`・`scgi_pass`・`memcached_pass` 対応）。
   - **Library-First なプログラマブルコア & サンドボックス WASM プラグイン**: プロセスグローバルな副作用を持たない型付き Rust ライフサイクルフック（[`ProxyHandler`](crates/gateaegis-core/src/handler.rs): `new_ctx`, `early_request_filter`, `upstream_peer`, `upstream_request_filter`, `cache_key`, `cache_policy`, `handle_request`, `fail_to_proxy`, `response_filter`, `logging`）およびカスタム `LoadBalancer` / `CacheStorage` 注入（`ServerBuilder::with_load_balancer`, `ServerBuilder::with_cache_storage`）に加え、決定的命令燃料制限・`ResourceLimiter` 線形メモリ上限・同時実行上限・最小権限ケイパビリティ制御を備えた 100% Pure-Rust インタプリタ型サンドボックス WebAssembly プラグイン（[`wasmi`](crates/gateaegis-core/src/wasm_plugin.rs)）を提供します。

### 運用上の注意点（Policy B とリロード）
- **設定サイズ上限とアクセスログ**: 既定ローダーはルート設定および重複 `include` を含め合計 64 MiB・4,096 ファイルを上限とします（ライブラリ利用時は `Config::load_file_with_limits` で変更可能）。Nginx 移行のネスト上限は 128 段です。ファイルアクセスログは既定で同期書き込みです。任意の `async_file` シンクは `overflow = "drop_newest"` の明示指定が必須で、持続的な背圧下ではレコードを破棄する可能性があります。
- **Linux/glibc 向け任意のメモリ回収機能**: `cargo build --release --locked -p gateaegis --features idle-trim` でビルドすると、32 接続以上を受け付けた後に 65 秒間アイドル状態が続いた場合（または 1 MiB 以上の動的 Brotli/gzip 圧縮バースト後に 15 秒間アイドルの場合）にアロケータページの回収を要求します。この実験的機能は既定でオフであり、スタンドアロン GNU/Linux バイナリ専用です。
- **アウトバウンド HTTPS における `trust_bundle` の明示指定**: Pure-Rust Policy B（OS の CA ストアや `webpki-roots` 非依存）のため、すべての `scheme = "https"` 上流および `https://` ACME プロバイダーで `trust_bundle = "/path/to/roots.pem"` の設定が必須です。
- **再起動必須の項目**: `[admin]`、リスナーのバインド構成、`[acme]` の初回有効化、`limits.{max_connections, max_handshakes, handshake_pool_threads}`、`server.graceful_shutdown_timeout_ms` の変更はホットリロード時に明示拒否されます（再起動が必要）。`handshake_pool_threads` は TCP TLS ハンドシェイクをオフロードし、HTTP/3 QUIC ハンドシェイクは Quinn/Tokio ランタイム上で実行されます。
- **暗号化 L2 キャッシュの寿命**: `encrypt_l2_at_rest = true` 有効時は、既定で起動ごとに新しい CSPRNG 256-bit 鍵を生成します（再起動をまたがない一時キャッシュ）。32 バイト生の `l2_key_file` を指定すると再起動後も暗号化 L2 エントリを永続化できます。`encrypt_l2_at_rest = true` では平文 `.cache` ファイルを厳格に拒否します。

## クイックスタート

### ビルド済みバイナリ

主要ターゲット向け（Linux `x86_64`/`aarch64` の `gnu` および静的 `musl`、Apple Silicon／Intel macOS、Windows `x86_64`）のビルド済みアーカイブと `SHA256SUMS.txt` を [GitHub Releases](https://github.com/PyRin-c/gateaegis/releases) ページで配布しています。

`v0.1.0-alpha.1` より後のリリースでは、展開前に[署名付きビルド証明と CycloneDX 形式の SBOM を検証](docs/security/release-verification_ja.md)してください。コミットごとの確認項目は[セキュリティ要件と検証記録](docs/security/requirements_ja.md)を参照してください。

### スタンドアロン CLI（ソースから実行）

```bash
# 1. クローン直後にそのまま検証・起動できるローカルクイックスタート
cargo run -p gateaegis -- check --config examples/gateaegis.quickstart.toml
cargo run --release -p gateaegis -- run --config examples/gateaegis.quickstart.toml

# 2. ディスク上の PEM なしで本番リファレンス設定の構文・意味論を検証
cargo run -p gateaegis -- check --syntax-only --config examples/gateaegis.production.toml

# 3. 既存の nginx.conf を gateaegis.toml へ自動変換（行番号付き診断を出力）
cargo run -p gateaegis -- migrate nginx /etc/nginx/nginx.conf -o gateaegis.toml

# 4. 分離型 Admin IPC 経由での無停止リロード・ステータス確認・上流制御・キャッシュ即時パージ
cargo run -p gateaegis -- reload --config examples/gateaegis.quickstart.toml
cargo run -p gateaegis -- status --config examples/gateaegis.quickstart.toml
cargo run -p gateaegis -- upstream list --config examples/gateaegis.quickstart.toml
cargo run -p gateaegis -- cache purge --config gateaegis.toml --cache edge_cache --mode prefix --key "api.example.com/v1/"
```

### pip で CLI と Python API をインストール

リポジトリのルートで、仮想環境を有効にして実行します。ソースからのビルドには CPython 3.11 以降と Rust 1.88 以降が必要です。

```bash
python -m pip install .
gateaegis check --config examples/gateaegis.python.toml
gateaegis run --config examples/gateaegis.python.toml
```

この設定は `127.0.0.1:8080` から `127.0.0.1:8000` のアプリに転送します。Python プロセス内で起動する場合は、CLI を停止してから `python examples/python_proxy.py` を実行してください。サンプルはアプリも起動し、`/healthz` だけを Python フックで処理します。[組み込み方と再読み込み](python/README_ja.md)も参照してください。

### Library-First プログラマブルプロキシ

[`crates/gateaegis-core/examples/programmable_proxy.rs`](crates/gateaegis-core/examples/programmable_proxy.rs) を参照してください：

```bash
cargo run -p gateaegis-core --example programmable_proxy
```

## Pure-Rust 性能ハイライト（ループバック基準計測）

隔離されたオープンループ／スループット計測ハーネス（[`benches/`](benches/src/main.rs)）による 100% Pure Safe Rust（`quantaegis-rustls` Policy B、全シナリオ エラー 0）での計測結果です：

- **HTTP/1.1 Keep-Alive（100 vhost O(1) ルーター）**: `73,641 RPS`（`p50 = 100 us`, `p99.9 = 276 us`）
- **HTTPS HTTP/2（`Compatible` X25519MLKEM768+Ed25519）**: 最大 `73,687 RPS`（`p50 = 107 us`）／8k RPS オープンループ `p50 = 53 us`
- **HTTPS HTTP/2（`PqcStrict` ML-KEM+ML-DSA-65）**: 最大 `70,649 RPS`（`p50 = 110 us`）／8k RPS オープンループ `p50 = 50 us`
- **HTTP/3 QUIC（`HybridRequired` Pure-Rust）**: `34,646 RPS`（`p50 = 219 us`、ネイティブ環境で `ring`/`aws-lc-rs` ゼロ）
- **RFC 9111 L1 キャッシュヒット（4 KiB、`X-Cache: HIT` 検証済）**: `70,982 RPS`（`p50 = 106 us`, `p99.9 = 272 us`）
- **TLS 1.3 コールドフルハンドシェイク（再開オフ）**: 中央値 `601 us` / `2,125 HS/s`（`Compatible` Hybrid+Ed25519）｜中央値 `870 us` / `1,737 HS/s`（`PqcStrict` ML-KEM+ML-DSA-65）

詳細な計測条件・一覧表は [Pure-Rust ベンチマークレポート](docs/benchmarks/pure-rust-baseline_ja.md)（[English](docs/benchmarks/pure-rust-baseline.md)）を参照してください。Nginx / Pingora / HAProxy / OpenResty / Envoy / Caddy / Varnish / H2O との Docker 隔離再現ベンチマークは [`benches/oss-comparison/`](benches/oss-comparison/README.md) を利用できます。

## QuantAegis スタックにおける位置付け

```text
QuantAegis (Pure-Rust PQC プリミティブ: ML-KEM / ML-DSA / SLH-DSA)
  └── quantaegis-rustls (rustls 用 Pure-Rust Policy B CryptoProvider: TLS 1.3 / 安全な TLS 1.2 / QUIC)
        └── GateAegis (Library-First プログラマブル Rust コア + スタンドアロン `gateaegis` バイナリ)
```

## ドキュメント

- [変更履歴（Changelog）](CHANGELOG_ja.md)（[English](CHANGELOG.md)）
- [自己完結クイックスタート設定](examples/gateaegis.quickstart.toml)
- [本番リファレンス設定](examples/gateaegis.production.toml)
- [プログラマブルプロキシ実装例](crates/gateaegis-core/examples/programmable_proxy.rs)
- [Pure-Rust ベンチマークレポート](docs/benchmarks/pure-rust-baseline_ja.md)（[English](docs/benchmarks/pure-rust-baseline.md)）
- [再現可能な OSS 比較ハーネス](benches/oss-comparison/README.md)
- [脅威モデル（Threat Model）](docs/threat-model/threat_model_ja.md)（[English](docs/threat-model/threat_model.md)）
- [継続ファジングワークスペース（`cargo-fuzz`）](fuzz/README.md)
- [外部 `h2spec` HTTP/2 適合性ハーネス](scripts/h2spec_conformance.py)
- [多プロトコル長期安定性ソークハーネス](scripts/soak_test.py)
- [セキュリティポリシー](SECURITY_ja.md)（[English](SECURITY.md)）
- [コントリビューションガイド](CONTRIBUTING_ja.md)（[English](CONTRIBUTING.md)）

### 運用ガイド

- [nginx からの段階移行・設定辞書・ローカルリハーサル](docs/operations/README_ja.md)
- [推論 API の認可・ストリーミング・予算管理・性能検証](docs/inference_ja.md) ・ [ローカル設定例](examples/gateaegis.inference.toml)
- [vLLM のワーカー選択・比較試験・段階導入](docs/inference-routing_ja.md) ・ [2 台の設定例](examples/gateaegis.inference-routing.toml)
- [推定完了時間と KV 再利用の設定例](examples/gateaegis.inference-estimated.toml) ・ [計数サービスの実装例](examples/inference_kv_adapter.py)
- [接続容量と末尾遅延の計測](docs/benchmarks/connection-capacity.md)
- [リクエストの説明と移行検証](docs/config-inspection_ja.md)
- [Aegis Guard の設定ポリシーと運用](docs/aegis-guard_ja.md)
- [Aegis Guard の導入プリセット](docs/aegis-presets_ja.md)
- [署名付きポリシー、nginx の実応答比較、Fleet、管理監査の配送を使った Aegis Guard の導入](docs/guard-deployment_ja.md)
- [nginx の実応答比較](docs/nginx-parity_ja.md)・[Fleet の稼働設定整合性](docs/fleet-integrity_ja.md)・[監査ジャーナルの外部配送](docs/audit-delivery_ja.md)
- [適応型トラフィック制御](docs/adaptive-traffic.md)
- [TLS インベントリと PQC 移行準備](docs/pqc-operations_ja.md)
- [クラスタへの段階配布とロールバック](docs/fleet-rollout_ja.md)
- [監査ログ・セキュリティイベント・ログのマスキング](docs/security-logging_ja.md)
- [キャッシュ配信と分散パージ](docs/distributed-cache.md)
- [署名付き WASM プラグインと TCP フック](docs/wasm-plugins.md)
- [Gateway API コントローラーと xDS](docs/gateway-api-xds.md)

## ライセンス

[Apache License, Version 2.0](LICENSE) の下でライセンスされています。
