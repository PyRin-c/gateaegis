# GateAegis 脅威モデル（Threat Model）

[English](threat_model.md) | **日本語**

> **成熟度ステータス**: Stage 2（`v0.1.0-alpha.1` Early Public Preview）。コアプロトコル・TLS/PQC・L4 ストリームプロキシ・uWSGI/SCGI/Memcached ゲートウェイ・VOD／ライブ動画配信最適化＆静止 L2 キャッシュ・サーキットブレーカー・統計的外れ値検出・Pure-Rust サンドボックス WASM プラグイン・キャッシュ・認証・動的圧縮・可観測性・内部適合性・外部 `h2spec` 厳格適合性・12 ターゲット隔離 `cargo-fuzz` スイート・多プロトコル長期安定性ソーク試験を実装しています。マルチホスト Linux 比較ベンチマーク、および `QuantAegis`・`quantaegis-rustls`・`GateAegis` に対する独立した第三者暗号・セキュリティ監査は `v1.0.0` に向けて計画しています。成熟度定義の詳細は [SECURITY_ja.md](../../SECURITY_ja.md)（[English](../../SECURITY.md)）を参照してください。

---

## 1. 対象範囲とセキュリティ目標

GateAegis は `QuantAegis` および `quantaegis-rustls` を基盤とする 100% Pure-Rust のリバースプロキシ／Web サーバー／ロードバランサー／階層型 HTTP キャッシュです。中核となるセキュリティ目標は以下の 3 点です：

1. **メモリ安全性とサプライチェーン純度（Policy B）**:
   - データプレーン・プロトコル・TLS・キャッシュ・ACME・設定・CLI の全クレート（`gateaegis-tls`, `gateaegis-core`, `gateaegis`, `benches`）で `#![forbid(unsafe_code)]` を強制。
   - OS 固有 FFI は `gateaegis-platform`（`#![deny(unsafe_code)]`、局所 `// SAFETY:` 証明付き）に厳格隔離。
   - すべてのサポート対象ネイティブサーバー環境（Linux / Windows / macOS）でネイティブ C/C++/ASM の暗号・圧縮依存（`openssl*`, `aws-lc*`, `ring`, `boring`, `zstd-sys`, `libz-sys`）、`sha1`、`num-bigint-dig`、および QuantAegis/RSA の `hazmat` feature 伝播を完全に禁止（`deny.toml` および `scripts/policy_b_check.py` で強制）。（※ `quinn-proto 0.11` は `Cargo.lock` 内の `cfg(wasm32-unknown-unknown)` 専用に `ring` を宣言していますが、ネイティブ環境ではコンパイルされません。）
2. **耐量子暗号（PQC）の完全性**:
   - `Compatible`（エッジ移行）、`HybridRequired`（PQ ハイブリッド鍵交換必須）、`PqcStrict`（`ML-KEM` + `ML-DSA-65/87` ゼロトラスト mTLS）のポリシーを厳格分離。
   - `HybridRequired` / `PqcStrict` から古典鍵交換・RSA・TLS 1.2 への暗黙ダウングレードを一切禁止。
   - いかなる HTTP リクエスト処理より前に、ネゴシエート済み TLS/QUIC パラメータのポリシー適合性を強制。
3. **Fail-Closed 解析と境界隔離**:
   - すべての外部境界（HTTP/1.1, HTTP/2, HTTP/3, QUIC, FastCGI, ACME, TOML, 静的ファイルシステム, キャッシュストレージ, Admin IPC）で有界バッファ・明示タイムアウト・`#[serde(deny_unknown_fields)]` を適用。
   - 秘密情報（秘密鍵、ACME 鍵、ベアラートークン、`Authorization`、`Cookie`、`Set-Cookie`）をログ・メトリクス・エラー本文・管理応答へ一切露出させない。

---

## 2. 信頼境界と対策

### 設定の反映

Aegis Guard は、通常設定の編集者や Fleet の配布担当者と、サービスの起動定義とポリシーを管理する担当者を別の権限として扱います。設定変更によるルート認証の解除、TLS や上流検証の弱体化、承認した接続元・プロキシの範囲を超える順序付き ACL の拡大、必須の監査・セキュリティイベント・パスマスキングの解除を抑制します。初回起動とリロードは反映前に同じ判定を通ります。ポリシー違反による更新拒否時は直前の有効世代を維持します。

信頼境界には、ポリシーファイルとディレクトリの権限、サービス管理機構、参照先の信頼ルート、認証データ、ログ用ファイルが含まれます。リスナー、正規化ホスト、パスで指定した入口を評価します。上流に至る別名の発見や外部認証サービスの動作、L4 ストリームリスナーの評価は対象外です。リライトなどの動的分岐により静的に判定できない場合、strict モードは拒否します。[Aegis Guard の運用](../aegis-guard_ja.md)

nginx の移行時は、出力前に生成した TOML を再読込して評価します。改変されていたり、一部を変換できなかったり、解釈が曖昧な変換元は、保護の消失や選択されるルートの変更を招きます。独立管理されたポリシーで候補を拒否でき、別途信頼した移行前ベースラインとの差分で保護の変化を確認できます。比較には実行時のルーティングと ACL の判定を使用します。診断には固定コード、行番号、位置だけを出力し、認証情報や参照パス、上流、ログの出力先を漏らさないようにします。候補ファイル自体は機密情報を含み得るため、アクセスを制限して保管します。切り替え前に、nginx 固有の動作、ベースラインの出所、参照先の実ファイルを確認します。[nginx 移行時のセキュリティ確認](../nginx-migration-security_ja.md)


署名必須モードでは、Ed25519 署名でポリシーのバイト列、保護されたポリシー ID、署名鍵、単調に進むローカルのリビジョン下限を照合します。配布担当者が配布物を置換したり再送したりしても、通常設定や Fleet の設定でこの判定を変更できません。サービスはポリシーの保護パスと重複する通常設定の書込先を拒否し、管理者所有の信頼鍵を読み、起動許可前に保護されたリビジョン状態を同期します。Fleet の条件付きリロードは検証済みのポリシーと観測した起動インスタンスに結び付けます。切替の中断が再起動をまたいだ場合は管理者が整合性を確認します。署名鍵の侵害、ホストや管理権限の侵害、古い保護状態の復元には運用上の対処が必要です。[署名付きポリシーの運用](../signed-aegis-policy_ja.md)

管理対象の監査ジャーナルは、セグメントの欠落、順序変更、改変を検知し、検証済みの末尾を独立したチェックポイントと照合します。監査必須の管理変更は、意図を両方の保管先に記録してから反映します。中断や結果の保存失敗で残った未完了の意図は、運用担当者が実際の状態と突き合わせます。チェックポイントの履歴はローカルの書き込み権限から分離します。HMAC 署名鍵と信頼済みチェックポイントが整合性の境界です。保管障害で管理更新や起動が止まった場合は、権限を分けた復旧の担当者が再開前の検証を行います。[監査ジャーナルの運用](../audit-lifecycle_ja.md)

署名必須の移行と事前検証ではリビジョン下限を照合してから候補を評価し、稼働開始時に承認済みリビジョンを記録します。strict プリセットには監査ログとセキュリティイベントログの両方が必要です。永続監査記録と上限付きのセキュリティイベントは出力先を分け、独立チェックポイントはポリシーの配布権限から分離して保管します。[併用手順](../guard-deployment_ja.md)

```text
  [信頼できないインターネット]
          │  (境界 1: リスナー / TLS / QUIC / HTTP パーサー)
          ▼
  ┌───────────────────┐     (境界 2: TLS SNI ↔ ルーティング / 認証 / テレメトリ)
  │ GateAegis データ   │────────────────────────────────────────────────────────┐
  │ プレーン (TCP/UDP) │                                                        │
  └───────┬───────────┘                                                        │
          │                                                                    ▼
          ├── (境界 3: 上流プロキシ / FastCGI / ACME)          ──► [バックエンド / ACME CA]
          ├── (境界 4: 静的ルート & L1/L2 キャッシュストレージ) ──► [cap-std Dir / Disk L2]
          └── (境界 5: 分離型管理コントロールプレーン IPC)      ◄── [ローカル運用 CLI]
              (境界 6: ビルド＆依存サプライチェーン)            ◄── [Cargo.lock / deny.toml]
```

### 境界 1: インターネット → リスナー（TCP / UDP / TLS / HTTP）

| 脅威 | 攻撃ベクトル | GateAegis の対策 |
|---|---|---|
| Slowloris／接続枯渇 | 大量のアイドル接続・低速ヘッダー送信によるソケット占有 | 有界 `max_connections` セマフォ、`header_read_timeout_ms`、`idle_timeout_ms`、`max_header_bytes`、`max_body_bytes`（`Content-Length` とチャンク／ストリーミング双方で強制）。 |
| PQC CPU DoS（ハンドシェイク嵐） | ML-KEM / ML-DSA ハンドシェイクの大量投入による既存通信の枯渇 | 二段階 Admission Control（`max_handshakes` セマフォ＋`tls_handshake_timeout_ms`）および TCP TLS ハンドシェイク CPU をデータプレーンから分離する任意の専用 `handshake_pool_threads` Tokio ランタイム（HTTP/3 QUIC ハンドシェイクは Quinn/Tokio 上で実行）。 |
| HTTP/1.1 Request Smuggling / Desync | 重複 `Content-Length`、`CL`+`TE` 併存、多段／難読化 `TE`、不正フレーミング、`Connection` ヘッダー削除細工 | 厳格な RFC 9110/9112 `validate_content_length`（重複・多段・未知 `Transfer-Encoding` を拒否）、Hyper 厳格 H1 フレーミング、保護対象フレーミング／テレメトリヘッダーを守った生バイト単位の `Connection` hop-by-hop 除去。 |
| HTTP/2 Rapid Reset（CVE-2023-44487） | `HEADERS` + `RST_STREAM` フレームのバースト投入 | 有界 `h2_max_concurrent_streams`、Hyper H2 リセット上限（`.max_pending_accept_reset_streams(20)`）、シャットダウン時のグレースフル `GOAWAY` ドレイン（受付ドレインと強制キャンセル期限を分離）。 |
| QUIC UDP 増幅攻撃（ML-DSA フライト） | 送信元 IP 詐称による大きな PQC ServerHello/Certificate フライトの誘発 | `quic_require_retry = true` により ServerHello/Certificate 送出前に RFC 9000 Retry アドレス検証を強制。`gateaegis check` が IW10 や QUIC 3 倍増幅予算を超過する証明書フライトを警告。 |
| QUIC/TLS ポリシー迂回（0-RTT／ダウングレード） | `HybridRequired` / `PqcStrict` 下での 0-RTT リプレイや古典 KX の試行 | 既定で 0-RTT 無効（`max_early_data_size = 0`）。`verify_quic_connection_policy` がハンドシェイク結果を検査し、ポリシー不一致時は H3 ストリーム処理前に `PROTOCOL_VIOLATION` で切断。 |
| HTTP/3 疑似ヘッダー／フレーミング注入 | H3 上での `Connection`/`Upgrade`/`Keep-Alive` 混入や巨大ボディ | RFC 9114 §4.2 禁止ヘッダーの明示拒否、有界 H3 ヘッダー読取タイムアウト、`max_body_bytes` を強制する有界ストリーミング本文ポンプ（`413`）。 |

### 境界 2: TLS 終端 → ルーティング・認証・テレメトリ

| 脅威 | 攻撃ベクトル | GateAegis の対策 |
|---|---|---|
| 診断出力への認証情報の混入 | Rust フックが HTTP ヘッダーを `Debug` で整形する | リクエストの正規化時と応答フィルターの実行前に、`Authorization`・`Proxy-Authorization`・`Cookie`・`Set-Cookie` の各値に機密フラグを設定する。上流への送信、最終応答ヘッダー、管理 API リクエストにも適用する。フックは生の値にアクセスできるため、その値を直接ログに記録しない。 |
| HTTP/2・HTTP/3 Connection Coalescing 迂回 | `a.example` 向けに認証された TLS 接続で `b.example` を要求 | `check_sni_host_coalescing` がハンドシェイク時と最新リロード後双方のリゾルバを照合（`default_cert` フォールバックなし）し、不一致やリロード後の vhost 失効時は `421 Misdirected Request` を返却。 |
| パス正規化差異／ACL 回避 | `/%61dmin`, `/api/..;/secret`, `/api//v1`, `%2f`, `%5c`, `%00`, `\` | ルーティング・ACL・静的配信・キャッシュキー・上流転送のすべてに先立ち、単一の RFC 3986 §6.2.2.2 正規化（`validate_and_normalize_path`）を 1 回だけ適用。 |
| `Host` / `:authority` 不一致・オープンリダイレクト | `:authority` と `Host` の矛盾、ポート不一致、`evil?.example.com`、括弧なし IPv6 | 厳格な RFC 1123/5952 許可リスト（`extract_and_validate_host`）によりホスト・ポートの完全一致を強制（不一致時は `400 Bad Request`）。 |
| 転送ヘッダー・PQC ヘッダー偽装 | 非信頼クライアントからの `X-Forwarded-For`, `Forwarded`, `Sec-GateAegis-PQC-KX` や `-`/`_` 混在表記の送付 | `sanitize_incoming_headers` が外部からの `Sec-GateAegis-*` ヘッダーを `-`/`_` 全変種含め無条件除去し、`server.trusted_proxies` CIDR（IPv4 射影 IPv6 正規化対応）外からの転送ヘッダーも全変種除去。 |
| レート制限器でのメモリ枯渇 | 偽装ヘッダー／IP の高カーディナリティ投入による状態肥大やロック障害 | 固定 32 バイト SHA-256 キー、IPv6 `/64` プレフィックス正規化、非リセット溢れバケット付き `max_entries` 上限（`>= 64`）、O(1) 償却リング期限切れ、および GCRA `RateLimiter` のロックポイズン時 Fail-Closed 拒否。 |

nginx から移行したルートでも、クライアントの転送ヘッダーを上流に送る前に
同じ信頼済みプロキシ検査を適用します。末尾スラッシュのローカルリダイレクトより先に、
ルートのアクセス制御、認証、リクエストフックを実行します。エラーページへの内部転送では
転送先のアクセス制御を適用します。移行した location にも全体の本文上限を適用し、
内部転送では上限を引き下げられます。有界 HTTP バッファはプロセス全体で 128 MiB と
32 枠を共有し、1 バッファは最大 64 MiB です。

### 境界 3: GateAegis → 上流・アプリケーション／キャッシュゲートウェイ・ACME CA

| 脅威 | 攻撃ベクトル | GateAegis の対策 |
|---|---|---|
| SSRF および DNS リバインディング | ホスト名が `127.0.0.1`, `169.254.169.254`, RFC 1918, `fc00::/7`, IPv4 射影 IPv6 へ解決される攻撃 | `SsrfPolicy` が既定でプライベート／ループバック／リンクローカル／未指定／マルチキャスト IP を拒否（`allow_private_ips = false`）。検証済みの解決 IP を直接 TCP ダイヤラへ固定（TOCTOU DNS リバインディング排除）し、HTTP 上流・FastCGI/uWSGI/SCGI/Memcached `tcp:` ゲートウェイ・ACME クライアントすべてに `allowed_cidrs` 許可リストを強制。 |
| 上流 TLS ダウングレード／MITM | クラスタ内部リンクでの弱い証明書や古典鍵交換の強制 | 明示的な `trust_bundle` + `sni_server_name` + `tls_profile`（`PqcStrict` は `ML-KEM` + `ML-DSA-65/87` + mTLS を強制）。証明書検証スキップ機能は存在しない。 |
| 接続プールの古い信頼状態・枯渇 | 信頼バンドル更新後の古いプール接続残存、低速バックエンドによるソケット枯渇 | 世代タグ付き有界接続プールがリロード時に旧世代アイドル接続を破棄。`max_connections_per_endpoint` + `max_pending_requests` およびリトライ予算（`retry_budget_percent`）によりリトライ増幅嵐を防止。 |
| ゲートウェイ パス／ヘッダー／コマンド注入 | `document_root` 外への脱出、`HTTP_PROXY`（httpoxy）やアンダースコア経由の変数注入、Memcached ASCII `get` への CR/LF・空白コマンド注入 | `document_root` 内への正規化パス拘束（FastCGI）、厳格セグメント検証、アンダースコア／`HTTP_PROXY` 除去および NUL バイト拒否（FastCGI/uWSGI/SCGI）、Memcached キーの厳格な `0x21..=0x7e` 検証（1〜250 バイト、空白・CR/LF・制御文字禁止）＋アイドル返却前の `\r\nEND\r\n` 完全検証、および有界ヘッダー／ボディ／同時実行上限。 |
| ACME TLS-ALPN-01 隔離違反・アカウント鍵漏洩 | 通常 HTTPS 通信でのチャレンジ証明書送出や鍵の不用意なパーミッション保存 | 単独 ALPN（`acme-tls/1`）の厳格隔離（非チャレンジ握手での拒否および mTLS リスナーでの禁止）、アトミックな `0600` 鍵・証明書保存、SSRF 防御付き ACME クライアント、`Zeroizing` 鍵バッファ。 |

### 境界 4: 静的ファイル配信および L1/L2 階層型キャッシュ

| 脅威 | 攻撃ベクトル | GateAegis の対策 |
|---|---|---|
| シンボリックリンク／TOCTOU トラバーサル・Windows NTFS 罠 | オープン途中の symlink 差し替え、`..`、ADS（`file:stream`）、予約デバイス名（`CON`, `NUL`） | `cap-std`（`Dir::open_ambient_dir`）によるディレクトリハンドル基準のケイパビリティ拘束、symlink・`:` 文字・Windows 予約デバイス名の全プラットフォーム共通拒否。 |
| キャッシュ汚染／クロステナント漏洩 | `Set-Cookie`, `Authorization`, `Cache-Control: private` 応答の Collapsed Forwarding 共有、`strip_prefix` やオリジン変更時の衝突、非安全メソッド後の古い読み出し | キャッシュキーに `upstream_id + origin_fingerprint + forwarded_path + host + public_path`（および `scheme`/`port`）を含め、キャッシュ不可応答は保存も Collapsed 共有も決して行わない。RFC 9111 §4.4 非安全メソッド無効化、§4.2.3 初期 `Age`/`Date`、`purge_epoch` フェンシング、有界 `max_vary_variants`（`1..=32`）、`Vary: *` 非保存を強制。 |
| L2 ディスクキャッシュ露出／改ざん | 共有ディスク上の平文キャッシュ読取、ファイルすり替え、クラッシュ時の破損書き込み | 64 KiB チャンク化 L2 形式として平文 `GAP3` と任意の Pure-Rust ChaCha20-Poly1305 AEAD 保存時暗号化（`encrypt_l2_at_rest = true`、`GAE3`、一時または永続 `Zeroizing` 鍵）を提供。`GAE3` はチャンク単位のランダム 96-bit ナンスとファイル名ステム・世代・チャンク番号の明示 AAD バインドで改ざん・切り詰め・すり替えを拒否し、一時ファイル経由のアトミックリネーム、公開前耐久性検証付き静止リコンサイル（`QuiescentIoGate` + `reconcile_l2_blocking`）、有界 `disk_max_bytes` / `max_object_bytes` を強制。 |
| 動画ストリーミング境界の悪用（MP4 異常ボックス、CMCD 増幅、署名 Cookie 迂回、MoQ 無権限配信） | 不正な ISO BMFF サンプル数／オフセットによる OOM、偽装 CMCD `nor` によるトラバーサル／増幅、署名 Cookie 利用時のクロステナント共有、無権限 MoQ パブリッシュ | ゼロアロケーション ISO BMFF 作業メモリ事前見積（`estimate_mp4_working_memory_bytes`）＋有界 Pure-Rust MP4 トリマー、資格情報除去・同一ルート限定の CMCD `nor` 先読みに対するクライアント単位スライディング窓＆全体セマフォ上限、定数時間プレフィックス HMAC-SHA256 `signed_cookie` 検証による `RouteAuthenticated` 付与（RWW/SWR を抑止し、オリジンが RFC 9111 に従い明示的に `public` または `s-maxage` を返さない限り共有キャッシュを禁止）、および名前空間／mTLS／SPIFFE 許可リスト・有界メモリ予算・信頼設定変更時ドレインを備えた Fail-Closed MoQ（`moq-00`）リレー。 |

### 境界 5: 管理コントロールプレーン → データプレーン

| 脅威 | 攻撃ベクトル | GateAegis の対策 |
|---|---|---|
| 管理 API の起動失敗 | 別プロセスが使用中の管理アドレスで起動を試みる | `LoopbackToken` はリスナーのバインドとローカルアドレスの取得後にトークンを書き込む。バインド失敗時は既存のトークンファイルを維持する。 |
| 無権限のリロード／キャッシュパージ | 公開リスナーへの `/reload` や `/cache/purge` 露出、誰でも書ける IPC ソケット | 厳格分離された `AdminTransport`: Unix `0600` UDS（`0700` 専用ディレクトリ内でステージング後にアトミックリネーム、非ソケットの削除拒否）、Windows ローカル限定 Named Pipe（`reject_remote_clients(true)`）、または `LoopbackToken`（ループバック専用 TCP ＋ CSPRNG 256-bit トークンの定数時間検証）。 |
| 不正リロードによる通信断 | ライブ更新時の不正設定・鍵不一致・L2 消失 | アトミックな `ArcSwap` 公開前に完全なプリフライト検証（TOML 解析、意味論、再起動必須ガード、リーフ SPKI＋ダミー署名検証、キャッシュ生成前の上流／静的構築）を完了し、失敗時は稼働世代と L2 ファイルを無傷維持。暗号・トランスポートアイデンティティ不変時は TLS セッション状態と QUIC Retry トークン鍵を維持、変化時または強制時は即時ローテーション。 |

### 境界 6: サンドボックス WASM プラグイン → ホストデータプレーン

| 脅威 | 攻撃ベクトル | GateAegis の対策 |
|---|---|---|
| CPU 枯渇／無限ループ | 悪意またはバグのあるプラグインによる無限ループ | `tokio::task::spawn_blocking` へオフロードした Pure-Rust インタプリタ `wasmi` で呼び出し単位の命令燃料制限（`max_fuel`, `1..=100_000_000`）を強制し、Tokio 非同期ワーカーを枯渇させずに決定的にトラップ。 |
| 線形メモリ／OOM 枯渇 | 無制限な `memory.grow` や大量同時インスタンス生成 | ストア単位の `wasmi::ResourceLimiter` で `max_memory_bytes`（64 KiB〜64 MiB）・単一メモリ・有界テーブルを強制し、プラグイン毎の `max_concurrent_invocations` セマフォで同時実行数を制限。 |
| 権限昇格・HTTP スマグリング | 無権限ヘッダー改ざん・強制応答・TLS/ACL/認証バイパス | 最小権限のケイパビリティ許可リスト（`allowed_capabilities` は既定空＝全拒否）、フレーミング／スマグリングヘッダー（`host`, `content-length`, `transfer-encoding`, `connection`, `upgrade`, `te`）の無条件拒否、TLS/421・パス正規化・ACL・認証・レート制限を通過した要求のみへの `on_request` / `on_response` 適用（事前拒否応答には非適用）、およびロード時のエクスポート ABI 署名検証を強制。 |

### 境界 7: ビルドおよび依存サプライチェーン

| 脅威 | 攻撃ベクトル | GateAegis の対策 |
|---|---|---|
| 来歴が不明な配布物 | ダウンロードしたファイルと想定したビルドが対応しない | [SEC-007](../security/release-verification_ja.md) で各アーカイブと CycloneDX の一覧を対応付ける。OIDC と証明の書き込み権限をタグ起点の署名ジョブに限り、公開前にワークフロー、参照、コミットを照合する。 |
| 意図しないファイルの配布 | 予定した配布物とファイル構成が異なる、またはハッシュ計算後に内容が変化する | 予定した空でない通常ファイルだけが揃っていることを確認し、アップロード前に SHA-256 を再検証する。CLI には対象のアーカイブと検証用一覧だけを渡す。この照合で確認できるのはファイルの整合性であり、ビルドの出所は別途検証が必要。 |
| ネイティブ C 暗号／非安全依存のサイレント混入 | 推移依存による `ring`, `aws-lc-rs`, `openssl-sys`, `sha1`, `hazmat` の有効化 | CI で [Policy B 検査スクリプト](../../scripts/policy_b_check.py) を実行し、`deny.toml` の全ネイティブターゲットについて解決されたパッケージと有効な機能を検査する。各配布ビルドでは既定の機能での通常依存・ビルド依存も検査する。 |

---

## 3. 明示的な非目標と受容済み残存リスク（監査前）

- **独立第三者監査の未完了**: 暗号プリミティブ（`QuantAegis`, `quantaegis-rustls`）および GateAegis のプロトコル実装は内部レビューと適合性試験を経ており、外部の独立第三者暗号監査は**まだ完了していません**。外部認証が必須の規制本番環境では `v1.0.0`（Stage 4 Audited）をお待ちください。
- **データプレーン内の無制限動的スクリプティング非採用**: 無制限な Lua/`njs` 実行やネイティブ JIT エンジンは採用せず、型安全なコンパイル済み Rust（`ProxyHandler`）および燃料・メモリ・ケイパビリティを有界化した Pure-Rust インタプリタ型 WASM プラグイン（`wasmi`）で拡張性を提供します。
- **Rust コンパイラ保証を超えるサイドチャネル対策**: `QuantAegis` / `quantaegis-rustls` は定数時間アルゴリズムを採用し秘密依存分岐を回避していますが、マイクロアーキテクチャレベルのサイドチャネル（Spectre/Meltdown や LLVM コード生成回帰等）には継続的な実機検証と正式監査が必要です。
- **OS カーネル／ボリュメトリック L3/L4 DDoS**: L7 の Slowloris、H2 Rapid Reset、PQC ハンドシェイク嵐、QUIC 増幅攻撃は緩和しますが、大規模な帯域飽和型フラッドには上流のネットワーク／BGP／XDP フィルタリングが必要です。

---

## クラスタの管理

[設定配布領域](../fleet-rollout_ja.md) の書き込み権限は設定管理者だけに付与します。
設定全体を保存するため、通信経路、過去の版、受領記録、ローカルバックアップも
保護してください。世代とダイジェストの照合は古い版や設定の不一致を検出します。
書き込み者の認証と外部参照ファイルの保護は別途必要です。既存の管理 API は
ローカルのまま維持し、プローブは事前に指定したループバック宛てに限ります。

### 分散キャッシュ

HTTP シールドはオリジンと同じ信頼境界に置く。パージ用の共有ディレクトリは
同じ管理下のノードだけに公開する。最新の通知にはクエリ文字列を含み得るキーや
タグが平文で残るため、アクセス制限と一貫したファイルロック、アトミックな置換が
必要になる。L2 ディレクトリはノードごとに分ける。世代が飛んだ場合は全件を
無効化する。通知を初期化する前に全ノードを停止し、永続キャッシュを消去する。

### WASM の運用

[プラグインストア](../wasm-plugins.md) と署名者の信頼設定は管理者だけが
書き込めるようにし、バージョンごとに内容を固定する。署名済みモジュールにも
命令数、メモリ、権限の制限が適用される。HTTP と TCP は同じ同時実行枠を使い、
TCP フックにはメタデータの読み取りのみを許可する。鍵の失効はリロードまたは
再起動の成功時に反映される。

### Gateway API と xDS

[オペレーター](../gateway-api-xds.md) は API サーバー、HTTPRoute・Gateway・Service の
更新権限を持つ管理者、設定した ADS サーバーを信頼する。ConfigMap の書き込み権限は
運用対象の名前空間に限定する。設定反映プロセスはローカルのリロード権限を持つため、
信頼する名前空間の設定だけをマウントする。プライベート IP を許可する場合は、通信先を
ネットワーク側でも制限する。クラスタの状態とマウント内容には反映遅延があるため、
配布や取り下げ後には実際の応答を確認する。

### 推論ルート

[推論用の設定例](../../examples/gateaegis.inference.toml)では、認証サービスや JWT 発行者が
テナントを確定する。固定テナントは認証済みの単一グループにだけ使う。推論サーバーを
非公開にし、同じプールへの無保護な別経路を作らない。許可するモデル名は完全一致で指定する。
上流も同じ要求解釈と生成上限を守る必要がある。ツール実行の認可、信頼境界ごとのモデルメモリ分離、
推論先からの外部通信とファイルアクセスの制限は実行環境でも行う。

外部トークンカウンターには検証済みの本文全体を渡す。推論先と同じ情報管理を適用し、
モデル、トークナイザー、チャットテンプレートの版を合わせる。ローカル推定だけでは
任意のモデルの正確なトークン数を保証できない。キャンセル先はゲートウェイが発行した要求 ID を
対象のワーカーと処理に対応付ける。切断やキャンセル要求の受理後に実際に GPU の処理が止まったかは、
エンジン側で確認する。

予算管理は上流の利用実績と管理者が設定した単価を信頼する。永続台帳と親ディレクトリの書き込み権限を
制限し、各プロセスの時刻と設定を合わせる。台帳はロックを保証するローカルファイルシステムで使う。
独立した複数ホストでは上限を事前配分するか、外部の予算管理を利用する。ゲートウェイ、認証、
トークンカウンター、推論先の各ログでプロンプトの記録を無効にする。

[ワーカー選択](../inference-routing_ja.md)はプールの構成を信頼する。推論先が負荷を誤って報告したり、
同じ名前で別のモデルを提供したりする可能性がある。配備前にモデルの配置と別途承認した配備台帳を照合する。
エンジンの指標は非公開とし、ホスト間の通信相手を認証する。情報が得られない場合は許可済みの候補内で
P2C に戻る。異なるモデルが報告されたワーカーは一致を再確認するまで除外する。アドレスを再利用する前に
旧処理を完了させる。処理能力を推定できる待ち時間やキュー長を含む試験記録は運用者に閲覧を限定する。

KV 再利用の見積もりを有効にすると、信頼した計数サービスに検証済みテナントと配備の版が渡る。
常駐トークン列はプロンプトと同等に保護し、推論エンジンと所在情報の提供元の両方でテナントを分離する。
退避、再起動、同期の喪失時は該当情報を破棄する。ゲートウェイは要求、候補、鮮度、プロセスの一致を
確認して入力の推定処理時間を短縮する。常駐の証明、転送中の退避防止、共有エンジン内のキャッシュ分離は
提供しない。誤った一致は遅延を増やし得る。受付と予算予約には入力全体を使う。

## 4. セキュリティ検証と適合性カバレッジ

- **HTTP/1.1 スマグリング＆デシンクコーパス**: 15 件以上の生ワイヤデシンク、重複 `CL`、`CL+TE`、パストラバーサル、偽装ヘッダー試験（`crates/gateaegis-core/tests/conformance_harness.rs`）。
- **HTTP/2 & HTTP/3 パリティおよび外部 `h2spec` 適合性試験**: 内部の多重化・`:authority`/Host 不一致（`400`）・SNI コアレッシング（`421`）・Rapid Reset 回復・H1==H2==H3 バイト一致・グレースフル `GOAWAY` ドレイン試験に加え、外部 `h2spec`（v2.6.0 `-S` 厳格 RFC モード、Pure-Rust Policy B TLS 1.3 上で `fixed_response` と `reverse_proxy` 両経路を CI 検証、[`scripts/h2spec_conformance.py`](../../scripts/h2spec_conformance.py)）を運用。
- **継続ファジング（`fuzz/`）**: HTTP セキュリティ正規化・TOML 設定・Nginx 移行・PROXY protocol v1/v2・FastCGI CGI/パス拘束・uWSGI/SCGI/Memcached ゲートウェイパーサー・MP4/CMCD/RFC 9218/署名 Cookie メディアパーサー・キャッシュヘッダー・TLS `ClientHello`/JA4/`ssl_preread`・PKCS#8 PBES2・`wasmi` プラグインロード・認証パーサーを網羅する 12 ターゲットの隔離 `cargo-fuzz`（libFuzzer + AddressSanitizer）スイート（[`fuzz/README.md`](../../fuzz/README.md)、`.github/workflows/fuzz.yml` で定期実行）。
- **多プロトコル長期安定性ソーク試験**: HTTP/1.1・HTTPS TLS 1.3・L1/L2 キャッシュ＆パージ・L4 TCP/UDP ストリーム・ライブホットリロードを同時負荷し、エラー 0 件と RSS／FD の有界性を検証（[`scripts/soak_test.py`](../../scripts/soak_test.py)、CI でスモーク実行）。
- **TLS & PQC 否定マトリクス**: `PqcStrict` 下での `ML-DSA-44` 拒否、RSA/TLS 1.2 オプトイン隔離、ポリシー不一致時の QUIC `PROTOCOL_VIOLATION`、ACME `tls-alpn-01` 隔離。
- **脆弱性の報告**: [SECURITY_ja.md](../../SECURITY_ja.md)（[English](../../SECURITY.md)）を参照してください。
