# 変更履歴（Changelog）

[English](CHANGELOG.md) | **日本語**

**GateAegis** における主な変更を本ファイルに記録します。

## [Unreleased]

## [0.1.1] - 2027-01-02

- crates.io に 5 クレートを初公開しました。組み込み向けの [`gateaegis-core`](https://crates.io/crates/gateaegis-core/0.1.1)、CLI の [`gateaegis`](https://crates.io/crates/gateaegis/0.1.1)、ゲスト開発用の [`gateaegis-wasm-sdk`](https://crates.io/crates/gateaegis-wasm-sdk/0.1.1) と、内部依存の `gateaegis-tls`、`gateaegis-platform` を利用できます。引き続き Stage 2 の公開プレビューです。
- README の実装例のテスト、配布内容の検査と[専用の公開ワークフロー](docs/crates-io_ja.md)を追加しました。

## [0.1.0] - 2026-12-30

CLI から Fleet の構成管理、推論先の選択、動画配信の最適化を利用できるようになりました。今回も Stage 2 の公開プレビューで、独立した第三者による監査は完了していません。

**0.1.0-alpha.1 から更新する場合**　Rust では `CachedEntry::body` の型が `bytes::Bytes` に変わりました。再ビルド前に下記の API 移行メモをご確認ください。Fleet の更新前には[監視結果の有効期限と復旧手順](docs/fleet-integrity_ja.md)もご確認ください。

### 追加
- CPython 3.11 以降で `python -m pip install gateaegis==0.1.0` を実行すると、CLI と [Python API](python/README_ja.md) が一緒に入ります。
- [Aegis Guard](docs/guard-deployment_ja.md) で署名付きポリシーを適用し、[Fleet で設定を段階的に配布](docs/fleet-rollout_ja.md)して、ノードごとに監視の稼働状況を確認できます。
- サイト証明書、テナントごとのアクセス権、公開期間を管理できます。[`gateaegis explain request`](docs/operations/cli_ja.md) で実際に通信せずにリクエストの経路を調べられます。
- HTTP/3 による上流への転送、[複数ノードのキャッシュ削除](docs/distributed-cache.md)、[Gateway API と xDS による経路の更新](docs/gateway-api-xds.md)に対応しました。
- [目的別のドキュメント一覧](docs/README_ja.md)と、330 項目を比較できる [OSS 機能対応表](docs/feature-map_ja.md)を追加しました。
- nginx と GateAegis の実応答を、宣言したアクセス・応答・転送先の期待値と照合し、切り替え候補の承認に使えます。[nginx の実応答比較](docs/nginx-parity_ja.md)
- Fleet 配布時に単一 TOML の稼働設定と起動インスタンスを照合し、確定済みの配布も再観測します。不一致を観測した場合は後続配布やロールバックを保留します。[Fleet の稼働設定整合性](docs/fleet-integrity_ja.md)
- 管理対象の監査ジャーナルの封印区間を検証して独立ストレージへ保管し、項目を絞ったイベントを HTTPS の SIEM に、配送異常を webhook に送ります。[外部配送ガイド](docs/audit-delivery_ja.md)・[併用手順](docs/guard-deployment_ja.md)
- 推論先の選択に直近の配分と完了を即時反映し、指標の古さによる配分の偏りを抑えました。現行版と旧版の実行ファイルを指定し、P2C を含む 3 条件を比較できます。
- [vLLM ワーカーの選択](docs/inference-routing_ja.md)を追加しました。候補の比較だけを行うモード、負荷情報の非同期取得、取得障害時の P2C への切り替え、再読み込みをまたぐモデルの分離に対応します。
- [推定完了時間によるワーカー選択](examples/gateaegis.inference-estimated.toml)を任意で有効にできます。入力処理と出力生成の速度を別々に更新し、先行要求の残り時間とテナントごとの KV 再利用見込みを比較します。
- SSE の比較試験で負荷別の SLO と GPU 台数を指定し、要求別の結果やワーカー交代時の挙動を記録できます。配布ファイルごとのハッシュを SBOM に追加し、配備先固有の推論用ファイルを検証するツールも同梱します。
- テキスト版の Chat Completions、Responses、Messages、Embeddings に対応する[推論ゲートウェイ設定](docs/inference_ja.md)を追加しました。テナント別のモデル認可、入力・生成上限、待ち行列の順番制御に加え、外部のトークン計数、生成停止、共有予算サービスを利用できます。
- 推論の完了・遅延指標、模擬 SSE 配信試験、負荷ベンチマークを追加しました。リクエストの説明と NGINX 移行診断でも推論向けの設定を確認できます。
- セキュリティ要件台帳と、コミット・個別テスト結果・Policy B の結果を記録する OS 別の CI レポートを追加しました。
- ターゲットごとに CycloneDX 1.6 の SBOM を生成し、タグのプッシュ時にビルド来歴と SBOM の証明を発行して公開前に検証します。
- **VOD・超低遅延ライブ動画ストリーミング最適化および静止 L2 キャッシュ（`gateaegis-core::cache`, `media`, `mp4`, `moq`, `auth`, `traffic`, `static_files`, `server`, `gateaegis-tls`）**:
  - **トランスポート & HTTP チューニング**: QUIC BBR 輻輳制御・QUIC データグラムバッファ調整および TCP リスナーソケットバッファ調整（`SO_SNDBUF`/`SO_RCVBUF`）、HTTP/2 適応フロー制御ウィンドウおよびフレーム調整（`Http2TuningConfig`）、静的配信・帯域制限の大型チャンク転送、LL-HLS / LL-DASH ブロッキングリロード向けルート単位 `response_header_timeout_ms` 上書き、メディア／字幕既定 MIME、および HLS マニフェスト動的圧縮を追加。
  - **VOD・ライブキャッシュ最適化**: `Bytes` ベースのゼロコピー L1 応答、クエリ正規化（`ignore_query_params` / `keep_query_params`）、ボディ poll 境界基準のキャッシュバイトヒット率（圧縮応答は比率推定配分）＆ヘッダー準備完了までの TTFB ヒストグラム、強 `ETag` / `Content-Range` 一貫性検証＋1スライス先読み付き VOD バイト範囲スライスキャッシュ（`slice_size`）、有界テール背圧付き Read-While-Writer（RWW）ライブチャンクファンアウト、チャンク化平文 `GAP3` および ChaCha20-Poly1305 AEAD 暗号化 `GAE3` L2 による部分 Range 直接読取、および L2 書き込みポリシー（`Always` / `MinUses` / `Never`）を追加。
  - **静止 L2 キャッシュステートマシン**: 起動・ホットリロード・終了処理を通じた単一リコンサイル（`QuiescentIoGate` + `reconcile_l2_blocking`）、公開前耐久性ゲートと Fail-Closed 劣化通知（`reload_config_detailed`）、および `ExternalStorageCoordinator`・`CachePolicyDecision` フックとの統合を実装。
  - **メディアセキュリティ・インテリジェンス・MoQ**: プレフィックス範囲の HMAC-SHA256 署名ストリーミング Cookie（`signed_cookie`、任意 IP バインドおよび `RouteAuthenticated` 付与による RWW/SWR の無条件抑止と `public`/`s-maxage` 以外の共有キャッシュ防止）、メディア向け CORS / `Timing-Allow-Origin` プリセット、CTA-5004 CMCD 解析（動的ビットレートペーシング＆有界 `nor` 先読み）、CTA-5006 CMSD ヘッダー、RFC 9218 `Priority` 導出、Pure Safe Rust ISO BMFF / MP4 キーフレーム疑似ストリーミング（`?start=` / `?end=`）、および名前空間／mTLS／SPIFFE 認可付き Media over QUIC（`moq-00` ALPN）Pub-Sub リレーを追加。
  - **ファジング & ベンチマーク**: MP4・CMCD・RFC 9218・署名 Cookie・クエリ正規化を網羅する 12 番目の `cargo-fuzz` ターゲット（`fuzz/fuzz_targets/media_parsers.rs`）および 8 シナリオのリリースベンチマーク例（`crates/gateaegis-core/examples/video_streaming_bench.rs`）を追加。

### 変更
- `deny.toml` にある全ネイティブターゲットと各配布バイナリについて、Cargo が解決した依存パッケージと有効な機能を検査します。
- 配布アーカイブの一覧を検査し、指定ファイルのアップロード直前に SHA-256 を再照合します。
- **Rust ライブラリ利用者向け API 移行メモ（TOML 設定は `serde` 既定値により後方互換）**:
  - ゼロコピー L1 配信のため `CachedEntry::body` の型を `Vec<u8>` から `bytes::Bytes` へ変更しました（直接生成時は `Bytes::from(vec)` を使用してください）。
  - TOML 省略時の `serde` 既定値: `CacheConfig.read_while_writer` は `true`、`CacheConfig.l2_write_policy` は `CacheL2WritePolicy::Always`、`ListenerConfig.http2` / `UpstreamConfig.http2` は `Http2TuningConfig::default()`、`ListenerConfig.quic` は `QuicTransportTuning::default()` です。
  - Rust の構造体リテラル構築では新規フィールドの指定が必要です（`CacheConfig` は `Default` 未実装のため `read_while_writer: true`, `l2_write_policy: CacheL2WritePolicy::Always` を明示指定、`UpstreamRuntimeSpec` には `http2: Http2TuningConfig::default()` を追加、`HierarchicalCacheSpec` / `ListenerConfig` / `UpstreamConfig` は `..HierarchicalCacheSpec::default()` / `..ListenerConfig::default()` / `..UpstreamConfig::default()` が利用可能です）。

### 修正
- Fleet は配布の最終確定まで先行ノードを再確認し、準備状態の悪化を観測すると整合性を確認できる場合に切り戻しを要求します。監視プロセスは観測時刻付きの受領記録を更新し、期限切れの成功記録では配布を進めず、`accepted` を偽にします。[運用と更新手順](docs/fleet-integrity_ja.md)
- ローカルリロードの監査書き込みに失敗した場合も、反映結果と稼働世代を報告します。[Fleet の稼働設定整合性](docs/fleet-integrity_ja.md)
- nginx と GateAegis の完全な応答を転送フレーミングの違いにかかわらず比較し、テキストと JSON の診断コードを統一しました。[nginx の実応答比較](docs/nginx-parity_ja.md)
- 配送時のチェックポイント更新競合を再試行し、空きが戻ったスプールの警告を解消します。認証情報はポーリング間で更新し、停止時は進行中の受領状態を保存します。[外部配送ガイド](docs/audit-delivery_ja.md)
- 通常のプロキシルートでも、`text/event-stream` の動的圧縮と本文置換を省略し、途中のイベントが終端まで保留される問題を修正しました。
- ループバック管理 API のバインドに失敗した場合に、既存のトークンファイルを維持するようにしました。
- Rust の `Debug` 出力で、認証と Cookie に関わるヘッダーの値を重複分も含めてマスクします。転送時の値と順序は維持します。

## [0.1.0-alpha.1] - 2026-12-28

### 追加機能
- **マルチターゲット向けビルド済み GitHub リリース（`.github/workflows/release.yml`）**:
  - `x86_64`/`aarch64` Linux（`gnu` および静的 `musl`）、`aarch64`/`x86_64` macOS、`x86_64` Windows 向けにスタンドアロン `gateaegis` バイナリをビルド・スモーク検証・Policy B サプライチェーン監査し、`SHA256SUMS.txt` とともに自動公開する SHA 固定リリースワークフローを追加。
- **L4 TCP/UDP ストリームプロキシ（`gateaegis-core::stream`, `gateaegis-tls::parse_client_hello_preread`）**:
  - 宣言的な `[[stream_upstreams]]` / `[[stream_listeners]]` を追加し、平文 TCP 転送、L4 TLS 1.3 終端（`Compatible` / `HybridRequired` / `PqcStrict`＋mTLS/CRL）、非破壊 TLS `ClientHello` SNI（完全一致・ワイルドカード）＆ALPN パススルー（`ssl_preread` による生バイト再送）、および有界 NAT セッションテーブル・アイドル回収を備えた UDP データグラム転送を実装。
  - L4 IP/CIDR ACL、リスナー毎・IP 毎の同時接続上限、信頼ピア制限付き受信＆送信 HAProxy PROXY protocol v1/v2、SSRF 検証、構造化 JSON ストリームログ、Prometheus カウンター、ルート／ACL／TLS のアトミックホットリロード、および `gateaegis migrate nginx` の `stream {}` ブロック変換に対応。
- **高度なレジリエンス機能（`gateaegis-core::lb`, `proxy`, `metrics`）**:
  - クラスタ単位サーキットブレーカー（`Closed` / `Open` / `HalfOpen`、スライディング窓エラー率トリップ、即時 `503` 遮断、クラスタ同時実行上限、Prometheus ゲージおよび Admin `GET /upstreams` 露出）。
  - エンドポイント単位の統計的外れ値検出（スライディング窓エラー率およびピア中央値比レイテンシ外れ値による自動除外、`max_ejection_percent` 上限厳守）。
- **Pingora 級 `ProxyHandler` ライフサイクルフック & カスタム実装注入（`gateaegis-core::handler`, `server`, `lb`, `cache`）**:
  - `ProxyHandler` に既定実装付きで `upstream_peer`, `upstream_request_filter`, `cache_key`, `cache_policy`, `fail_to_proxy` を追加（RFC 9111 の `private`/`Set-Cookie` 非共有不変条件を維持）。
  - ホットリロードをまたいで保持されるカスタム `LoadBalancer` / `CacheStorage` 注入 API（`ServerBuilder::with_load_balancer`＋`SelectedEndpoint::new_external`, `ServerBuilder::with_cache_storage`）を追加。
- **Pure-Rust サンドボックス WASM プラグイン（`gateaegis-core::wasm_plugin`）**:
  - 100% Pure-Rust インタプリタ `wasmi` ベースの `[wasm_plugins.<id>]` リクエスト／レスポンスプラグイン（`#![forbid(unsafe_code)]`、JIT/W^X メモリゼロ、ネイティブ C 依存ゼロ）を実装。決定的命令燃料制限、`ResourceLimiter` 線形メモリ・テーブル上限、同時実行数上限、最小権限ケイパビリティ（`read_request`, `mutate_request_headers`, `mutate_response_headers`, `short_circuit_response`）、フレーミングヘッダー保護、Fail-Closed／Fail-Open 制御、Prometheus メトリクス、およびホットリロードに対応。
- **継続ファジング基盤（`fuzz/`, `.github/workflows/fuzz.yml`）**:
  - HTTP セキュリティ正規化、TOML 設定解析・検証、Nginx 移行、PROXY protocol v1/v2、FastCGI CGI／パス拘束、HTTP キャッシュヘッダー、TLS `ClientHello`/JA4/`ssl_preread`、PKCS#8 PBES2 復号、`wasmi` プラグインロード、認証パーサー、および uWSGI/SCGI/Memcached ゲートウェイパーサーを網羅する 11 ターゲットの隔離 `cargo-fuzz`（libFuzzer + AddressSanitizer）ワークスペースを追加。
- **Pure-Rust uWSGI・SCGI 1.0・Memcached ゲートウェイ（`gateaegis-core::gateway`, `config`, `server`, `migrate_nginx`）**:
  - 宣言的 `[[uwsgi_upstreams]]`・`[[scgi_upstreams]]`・`[[memcached_upstreams]]` および `RouteAction::{Uwsgi, Scgi, Memcached}` を追加。SSRF IP ピン留め、アンダースコア／`HTTP_PROXY`（httpoxy）ヘッダー防御、有界レスポンスヘッダー／ボディ（uWSGI チャンク転送対応）、リロード連動フィンガープリント付き RFC 9111 L1/L2 キャッシュ（uWSGI/SCGI）、Memcached ASCII コマンドインジェクション防御、有界 keepalive 接続プール＆失効ソケット透過再接続、`gzip_flag`（`Content-Encoding: gzip`）、`404` ミス時の `error_page` フォールバック連携、および `gateaegis migrate nginx` 変換（`uwsgi_*`, `scgi_*`, `memcached_pass`, `memcached_gzip_flag`, `set $memcached_key`）を実装。
- **外部 HTTP/2 適合性および多プロトコル長期安定性ソークハーネス（`scripts/h2spec_conformance.py`, `scripts/soak_test.py`, `.github/workflows/ci.yml`）**:
  - Pure-Rust Policy B TLS 1.3 上で `fixed_response` と `reverse_proxy` の両経路を検証する外部 `h2spec`（v2.6.0、通常および `-S` 厳格 RFC モード）自動ハーネスを整備し、GitHub Actions CI へ組み込み。
  - HTTP/1.1・HTTPS TLS 1.3・L1/L2 キャッシュ＆ライブパージ・L4 TCP/UDP ストリーム・ライブホットリロードを同時負荷し、エラー 0 件および RSS／FD 増加上限を検証する多プロトコルソークハーネスを追加。

### 変更
- **暗号スタック更新（`quantaegis-rustls 0.1.0-alpha.3` ＆ QuantAegis `0.3.1`）**:
  - `quantaegis-rustls` を `0.1.0-alpha.2` から `0.1.0-alpha.3` へ、QuantAegis 耐量子暗号プリミティブ群（`quantaegis-core`, `quantaegis-ml-dsa`, `quantaegis-ml-kem`, `quantaegis-sha3`）を `0.3.0` から `0.3.1` へ更新し、バッファコピー・メモリ確保・スタック使用量の削減と FIPS ハッシュ／SHAKE 中間状態のゼロ化強化を取り込み。

### 修正
- **TLS 1.3 耐量子ハンドシェイクバースト時の HTTP/2 テールレイテンシ改善（`gateaegis-core::server`）**:
  - インライン TLS ハンドシェイクを `tokio_rustls::LazyConfigAcceptor` で 3 段階に分離し、非同期 `ClientHello` 受信は `max_handshakes` の上限内で追加の直列化を掛けず、同期インメモリ PQC 暗号演算のみを Tokio ワーカー数上限で協調イールド制御（リスナー accept バーストイールド併用）することで、Docker 1-vCPU 環境の HTTPS HTTP/2 `h2_4k_2000` p99 テールレイテンシを `4.34 ms` から `1.09 ms`（`-74.9%`）へ短縮し、コールドハンドシェイク性能も劣化させない構成を実現。
- **HTTP/2 `FixedResponse` の未読リクエストストリームドレイン（`gateaegis-core::body`, `server`）**:
  - ゼロバッファリングの `RequestBody::drain` を追加し、HTTP/2 `FixedResponse` 経路で応答完了前に未読リクエストストリームをドレインするよう修正。これにより `h2` が RFC 9113 §5.1/§8.1.2 の `Content-Length` 整合・トレーラー擬似ヘッダー禁止・ストリーム状態遷移（`h2spec --strict` で固定応答・リバースプロキシ双方 147/147 全合格）および `max_body_bytes`（`413`）を厳格に強制。
- **クロスプラットフォーム `upstream_pool` テストの決定性向上**:
  - `/too-big-head` 結合テストの送出サイズを 72 KiB から 96 KiB へ引き上げ、Linux / macOS / Windows 全体で Hyper の 64 KiB 読取バッファ上限を確実に超過するよう改善。

## [0.1.0-alpha.0] - 2026-12-27（Early Public Preview）

4 クレート構成の Pure-Rust ワークスペース（`gateaegis-tls`, `gateaegis-platform`, `gateaegis-core`, `gateaegis`）および隔離ベンチマーク群（`benches/`, `benches/oss-comparison/`）による初回公開プレビューです。

### 追加機能
- **Pure-Rust Policy B TLS・PQC・アイデンティティ（`gateaegis-tls`）**:
  - crates.io 公開版の `quantaegis-rustls 0.1.0-alpha.2` を統合し、`Compatible`（エッジでのハイブリッド PQ 鍵交換＋オプトインの安全な ECDHE+AEAD TLS 1.2＋オプトイン Pure-Rust RSA `2048..=4096` 署名）、`HybridRequired`、`PqcStrict`（`ML-KEM` + `ML-DSA-65/87` mTLS）に対応。
  - マルチホスト SNI 証明書テーブル（`SniCertTable`, `GateAegisCertResolver`）、同一ホストのデュアル／マルチアルゴリズム証明書、OCSP ステープリング（`ocsp_staple_file`）、受信 mTLS CRL 失効確認（`client_auth_crl_files`）、RFC 8018 PBES2 暗号化秘密鍵（`private_key_password_file`）、SPIFFE/SPIRE ML-DSA-65/87 X.509-SVID 検証、非破壊 JA4 + PQC ClientHello フィンガープリント、リーフ SPKI ペア署名起動前検証、IW10・QUIC 増幅フライト診断、RFC 8737 `tls-alpn-01` 単独 ALPN 隔離を実装。
  - 100% Pure-Rust QUIC 暗号ブリッジ（`quinn-proto` + `aes-gcm` + HMAC-SHA256 + RFC 9001 Retry Integrity Tag + ディスパッチ前 `verify_quic_connection_policy`）を実装し、ネイティブ Linux/Windows/macOS 環境で `ring` / `aws-lc-rs` 依存ゼロを達成。
- **Library-First プログラマブルコア（`gateaegis-core`）**:
  - プロセスグローバルな変更を行わない Pingora 型の `ProxyHandler` トレイト（`new_ctx`, `early_request_filter`, `handle_request`, `response_filter`, `logging`）と実行可能な埋め込みサンプル（`examples/programmable_proxy.rs`）。
  - HTTP/1.1、HTTP/2（Rapid Reset 制限、ホットリロードをまたぐ `421` SNI/`:authority` コアレッシング、グレースフル `GOAWAY` ドレイン）、Pure-Rust HTTP/3（QUIC）、HAProxy PROXY protocol v1/v2（信頼ピア制限付き受信＆送信）、クライアント Unix Domain Socket リスナー、低層 TCP ソケットチューニング（`SO_REUSEPORT`, `backlog`, `TCP_KEEPALIVE`, `IPV6_V6ONLY`）。
  - 4 種のロードバランサー（`WeightedRr`, `P2cLeastRequests`, `PeakEwma`, `ConsistentHash`）＋`backup`/`down`/`slow_start`、HMAC-SHA256 Sticky Cookie、UDP DNS SRV 検出、Admin API によるライブ上流変更、並行 Active ヘルスチェック、vectored write 委譲付きの世代管理有界 H1/H2 接続プール、絶対試行／gRPC デッドライン、リトライ予算、SSRF／DNS リバインディング防御、WebSocket（RFC 6455 & 8441）、SSE、gRPC トレーラー、適応先読み付き Pure-Rust FastCGI v1（PHP-FPM）。
  - RFC 9111 W-TinyLFU L1（メモリ）＋L2（ディスク、起動毎の一時鍵または永続 `l2_key_file` による明示 AAD 付き ChaCha20-Poly1305 AEAD 暗号化対応）階層型 HTTP＆FastCGI キャッシュ。非共有安全な Collapsed Forwarding、`Vary`/`Accept-Encoding` 正規化、`304` マージ、`GET` 限定 `Range`（`206`）、`cache_rules`、および完全一致／プレフィックス／タグ Purge を実装。
  - 宣言的な Nginx 互換 Web 運用機能: `path_exact`, `^~`, 有界線形時間正規表現ルーティング, `alias`, `try_files`, `rewrite`, `redirect`, `add_header`/`add_trailer`/`expires`, `proxy_*`, カスタム `error_page`, IP ACL, `limit_conn`/`limit_rate`, `geo`/`map`/`split_clients`/`valid_referers`/`mirror`/`103 Early Hints`, Pure-Rust 認証（`auth_basic`, `auth_jwt` + JWKS, `auth_request`, `secure_link`）, 有界キュー付き Pure-Rust 動的圧縮（`ruzstd` による `zstd`, `br`, `gzip`）＋`sub_filter`, `cap-std` による TOCTOU 耐性静的ファイル配信（HTML/JSON `autoindex`, カスタム MIME, マルチパート Range）。
  - 有界メモリ GCRA レート制限（IPv6 `/64`、非リセット溢れバケット、ロックポイズン時 Fail-Closed）および設定読込の累計上限（既定 64 MiB・4,096 ファイル）。
  - Pure-Rust RFC 8555 ACME（`http-01`, `tls-alpn-01`, `dns-01` ワイルドカード）。ES256 JWS、証明書＋鍵ペア整合検証、アトミック保存を実装。
  - 構造化アクセスログ（既定同期出力＋明示選択の有界 `async_file` シンク）、ロックフリー Prometheus ヒストグラム／3 分類 KX／上流健全性ゲージ、Pure-Rust W3C TraceContext＋OTLP/HTTP JSON スパン送信。
  - `ArcSwap` によるアトミック無停止リロード（`POST /reload` & Unix `SIGHUP`）、systemd ソケットアクティベーション（`LISTEN_PID`/`LISTEN_FDS`/`LISTEN_FDNAMES`）、分離型クロスプラットフォーム Admin IPC（`LoopbackToken`, Unix `0600` UDS, Windows ローカル限定 Named Pipe）＋型付き `AdminClient`。
- **スタンドアロン CLI（`gateaegis`）**:
  - サブコマンド: `run`, `check [--syntax-only]`, `migrate nginx [--strict]`, `reload [--force-ticket-rotation]`, `status [--raw-metrics]`, `upstream`, `cache purge`, `version`。
  - Linux/glibc 向け任意のアイドル時ページ回収機能（`--features idle-trim`）。
- **検証・ベンチマーク・サプライチェーン**:
  - 単体・結合・スマグリング／デシンク・H2/H3 パリティ・認証・キャッシュ・FastCGI・ACME・エッジ TLS/PQC・上流接続プールの包括的テストスイート、隔離 Pure-Rust ベンチマーク（`benches/`）および Docker ベースの多スイート OSS 比較ハーネス（`benches/oss-comparison/`）、脅威モデル、Quickstart／Production TOML サンプル、ネイティブターゲット向け `deny.toml`、SHA 固定 GitHub Actions CI、および 4 クレート独立 `cargo package` ビルド検証。
