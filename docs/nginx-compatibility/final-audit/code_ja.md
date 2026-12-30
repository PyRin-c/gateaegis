# GateAegis nginx 代替性 最終コード監査・実機照合および初回指摘消し込み報告

- **監査対象**: PR #21 HEAD `b16a8766921dc6ee4eb9c5fdbe040150003728de`
  - **実機照合バイナリ（WSL Ubuntu 読取専用）**:
    - GateAegis `0.1.0-alpha.1`（`b16a876` 固定ビルド、SHA-256 `9739e960b2158b57b6bd783b3c095d23e40db371948c825a3b214c7d5fcaf9bf`）
    - nginx OSS `1.30.9`（SHA-256 `e531d16d9633f0fe7c8915d490a9c7cebc3521227d407d4eb1580ff39a4a3ae0`）
- **比較基準**: 初回監査 `docs/nginx-compatibility/README_ja.md`（`4e58451a2769145b2e9f03eaa967aa78419332be`、対照 nginx OSS 1.30.9）、後続の受入記録（`P0_slash_acceptance_ja.md`、`P1_final_ja.md`、`P2_final_ja.md`）、および `b16a876` 実コード・テスト・本監査の実機再現結果
- **監査手法と証跡の区別**:
  1. **`b16a876` 実機実証**: 本報告で特定した `CODE-01`〜`CODE-08` について、ループバック（`127.0.0.1`）と専用一時ディレクトリに限定した再現スクリプト [`code-verify.py`](code-verify.py) を実行し、`nginx -t`、`gateaegis migrate nginx --strict`（`INFO` / `WARN` / `MANUAL` 件数・内容を区別）、`gateaegis check`（`--syntax-only` および通常 `check`）、実 HTTP 応答・FastCGI 受信パラメーターを集約証跡 [`code-evidence.json`](code-evidence.json) に記録した。
  2. **構文実測と起動時推定の分離**: 全インターフェース（`0.0.0.0`）バインドを伴う `CODE-06` は安全制約に従いソケット起動（`nginx -t` を含む）を行わず、`migrate --strict`・`check`・生成 TOML の**実測事実**と、コード（`Server::start` の `bind_tcp_listener_with_options`）に基づく**起動時 `EADDRINUSE` 推定**を明確に区別した。
  3. **先行証跡と未実測の区別**: 既存資料（P0/P1/P2 受入記録）は `b16a876` 以前のスナップショットで採取された過去証跡である。第 2 節の初回指摘消し込み項目は `b16a876` 実コードでの実装維持を確認したものであり、本担当で未再実測の項目について「全件実機通過」とは断定しない（実機全体の回帰実行は実行担当の証跡と突き合わせる）。また、`migrate nginx --strict` が行番号付き `MANUAL` 診断を出して出力を抑止する動作は「安全な移行拒否（手動移行）」であり、**実応答一致には数えない**。
- **追跡台帳**: 全項目の構造化一覧は同ディレクトリの [`findings.csv`](findings.csv) を参照。すべてのソース根拠行番号・関数名は `b16a876` 実コードに対して照合済みである。

---

## エグゼクティブサマリー（マージ・移行切替の総合判断）

1. **PR #21（`b16a876`）のマージ判断 — 条件付き妥当（既知の残存互換境界を移行制限として明示することが前提）**
   初回監査（`4e58451`）で最大の懸念だった「`migrate nginx --strict` と `check` が成功し HTTP 200 まで返るのに、診断 JSON や別コンテンツが返る誤成功」の主要経路（仮想ホスト選択、`default_server`、多段ワイルドカード、`server` 直下 `return`/`root`、複数 `index` 再照合、プロキシ既定 `Host`/転送ヘッダー/`proxy_redirect`/`proxy_intercept_errors`、変数展開、静的前提条件 `412`、MIME/`gzip_static`、`client_max_body_size` 1 MiB 継承、`map`/`geo`/`sub_filter` の照合優先度と後置 `hostnames`）は、ネイティブ設定および旧生成 TOML の後方互換を保った形で実装されている。`b16a876` の追加修正（`normalize_route_host` 統一と、移行静的ディレクトリの `index` 内部遷移に対する Aegis Guard `internal_route_transition` 判定）もコード上妥当である。
2. **既存 nginx 環境からの切替判断 — `--strict` 合格のみを根拠とした一括自動置換は不可、構成選別と実応答照合を伴う段階切替のみ可**
   `b16a876` 実バイナリと nginx 1.30.9 の実機対照により、**`nginx -t`・`migrate nginx --strict`（`MANUAL` 0 件）・`gateaegis check` をすべて通過する通常のアプリ設定でありながら、実応答または FastCGI パラメーターが nginx と一致しない残存互換課題（`CODE-01`〜`CODE-05`、`CODE-07`）**、**`--strict`・`check` 通過後に起動時バインド競合が見込まれる構成（`CODE-06`）**、および **`map` 変数の `proxy_set_header` 参照が `--strict` で拒否され、さらに下書き実行時も WebSocket アップグレード経路で `proxy_set_header` と `NginxProxyHost` が適用されない課題（`CODE-08`）** を実証した。該当構文を含むサイトは自動切替対象から除外するか、切替前に設定の手動書き換えと実応答検証を行う必要がある。

---

## 1. `b16a876` の追加変更と先行証跡との境界

リポジトリ内の既存実測ログは、P0（`P0_slash_acceptance_ja.md`）・P1（`P1_final_ja.md`）が `12e4a3c`〜`4431972` 相当、P2 最終受入（`P2_final_ja.md`、`p2-migration-hostnames-acceptance.json`）が `608667e`／`16f6475` 時点のスナップショット（SHA-256 `d355f809...`）に対する記録である。`b16a876` は `16f6475` の後に以下の変更を含む。

| `b16a876` の変更箇所（照合済み行番号・関数） | コード検証で確認した内容と妥当性 |
| --- | --- |
| `crates/gateaegis-core/src/config.rs:2797, 3699-3701`（`validate_routes`, `normalize_route_host`）<br>`router.rs:589`（`RouteTable::compile`）<br>`config_inspect.rs:567`（`inspect_config_validated`）<br>`aegis_guard.rs:89`（`Host`） | `normalize_route_host`（前後空白除去・末尾 `.` 除去・ASCII 小文字化）を共通化。従来 `config.rs` の重複 `nginx` コンテキスト検査のみ小文字化だけで末尾 `.` や空白を除去しておらず、`"App.Test."` と `"app.test"` の重複登録が検証をすり抜ける隙間があった点を解消（事実：`b16a876` ソースおよび単体テスト定義 `crates/gateaegis-core/tests/aegis_guard.rs:599-629` で確認）。 |
| `crates/gateaegis-core/src/aegis_guard.rs:762-789`（`Evaluation::routes`）<br>`docs/aegis-guard_ja.md:45-47` | 移行した nginx 静的ルート（`route.nginx.is_some()` かつ `RouteAction::StaticFiles`）では、ディスク上の `index` 発見時に `DirectoryResolution::Index`（`server.rs:6867`）から別 location（例: `location ~ \.php$`）へ再照合が起きる。保護スコープが制御を要求し、かつ対象がディレクトリになり得る場合（末尾 `/` を許容するスコープ、または `alias` / `strip_prefix` / `rewrites` あり）に `(Unknown, "internal_route_transition")` を報告して Guard `strict` での誤承認を防ぐ修正。非スラッシュ単一ファイルの `path_exact` を不要に拒否しない分岐も妥当（事実：`b16a876` ソース確認）。 |
| `crates/gateaegis-core/tests/p1_http_policy.rs:531-565, 614-616` | 上限超過チャンク送信時にサーバーが超過バイト時点で即座に `413` を返して接続を閉じる挙動に対し、テストクライアント側が終端チャンク送信完了や TCP EOF を待たず `413` 応答を読み取るよう修正。製品ランタイムの挙動変更はない（事実：`b16a876` ソース確認）。 |

---

## 2. 初回監査（第1〜4節・第7節）の P0 / P1 / P2 別消し込み

分類基準は以下の 5 区分とする。
- **解消**: `b16a876` コード実装により nginx OSS 1.30.9 と同等の意味を保持（本担当では静的コード照合＋過去の先行証跡の位置付けとし、未実測の項目に実機通過断定は行わない）。
- **意図差**: セキュリティ不変条件、RFC 9110 / 9111 準拠、または既存ネイティブ・旧 TOML 後方互換のため意図して維持・文書化された差。
- **手動移行**: 自動変換せず、`migrate nginx --strict` が行番号付き `MANUAL` 診断を出してファイル生成・上書きを停止する項目（**実応答一致には含めない**）。
- **残る互換課題**: `nginx -t`・`migrate nginx --strict`・`check` が通過する通常の構成で意味が保たれない箇所、または変換器・ランタイム間の不整合（`CODE-01`〜`CODE-08` は今回 `b16a876` 実機で実証／構文実測済み）。
- **未検証**: 本監査の静的確認および単発ループバック検証では確定できない高負荷・長時間・実アプリ領域。

### 2.1 P0 領域（誤成功の抑止・仮想ホスト選択・内部転送・基本変数とプロキシ契約）

| 初回監査の指摘（節・ケース） | 判定 | `b16a876` における実装根拠（照合済み）と検証状況 |
| --- | --- | --- |
| `--strict` の成功条件強化・出力保全（第2節・第7節 P0） | **解消** | `migrate_nginx_conf`（`migrate_nginx.rs:105-186`）が生成 TOML を `Config::from_toml_str` で再解析・往復比較し、検証失敗時は元行番号付き `ManualActionRequired` に変換。CLI `run_migrate_nginx`（`crates/gateaegis/src/main.rs:931-969`）はファイル書き込み前に `has_manual_actions()`（`962`）を検査し出力を抑止（`CODE-08` 実機でも出力未生成を確認）。 |
| `return https://...` 単独指定の消失（第2節 `return-url`） | **解消** | `parse_return`（`migrate_nginx.rs:2126-2160`）が `http://`・`https://`・`$scheme` で始まる単独引数に `302` を補完し `RouteAction::Redirect` / `RedirectHttps` を生成。`444` や不正コードは `MANUAL` 診断。 |
| 名前付き location `@app` の不正 prefix 出力（第2節 `named`） | **手動移行** | `convert_location_block`（`migrate_nginx.rs:2168-2175`）、`try_files`（`2720-2728`）、`check_error_page`（`870-891`）がいずれも `@name` を行番号付き `MANUAL` で拒否（実応答一致ではない）。 |
| 正規表現 `server_name ~^...` の未検出（第2節 `regexp-host`） | **手動移行** | `add_server_name`（`migrate_nginx.rs:530-556`）が先頭 `~` を検出し `server_name` 行で `MANUAL` 拒否。 |
| レート制限と LB の無断近似（第2節 `rate`） | **手動移行** | `convert_limit_req_zone`（`migrate_nginx.rs:1481-1490`）、`limit_req`（`2796-2805`）、`least_conn` / `ip_hash` / `hash`（`1140-1179`）がすべて `MANUAL` 診断を出して `--strict` で停止（通常変換の下書きのみ近似値を出力）。 |
| 未知ホストと `default_server`・診断 JSON 200 露出（第1節 `unknown-host`） | **解消** | `NginxListenerIndex`（`router.rs:63-122`）がリスナーごとに明示 `default_server`（未指定時は最初の `server`）を保持し、ホスト未一致時に診断 JSON ではなく該当仮想サーバーを選択。同一リスナーの複数 `default_server` は `migrate_nginx.rs:1977-1995` と `config.rs:2799-2806` で拒否。 |
| `server` 直下 `root` フォールバック欠落（第1節 `server-root`） | **解消** | `convert_server_block`（`migrate_nginx.rs:2055-2098`）が `/` location 不在時に `fallback = true` のサーバールートを生成。静的到達可能で `root` 未指定の構成は `require_document_root`（`820-831`）が暗黙 root を `MANUAL` 拒否。 |
| 多段ワイルドカード `*.wild.test`（第1節 `multi-wildcard`） | **解消** | 移行ルート専用 `NginxListenerIndex::select`（`router.rs:106-122`）が左からドット位置を走査し、多段ラベルへの最長先頭ワイルドカード一致を実装。先頭 `.example.test` も `add_server_name`（`migrate_nginx.rs:543-548`）で展開。ネイティブ側の 1 ラベル仕様も維持。 |
| `server` 直下 `return` の優先順位（第1節 `server-return`） | **解消** | `NginxRouteConfig.server_return`（`config.rs:995`）と `HostRouteBucket::match_path`（`router.rs:209-212`）により、同一仮想サーバー内の全 location より先に `server` 直下 `return` を評価。 |
| HTTP `_` ホスト名と HTTPS 証明書名の分離（P0 設計確認） | **解消** | HTTP では `_` 等を文字通りのホスト名として保持し、HTTPS 証明書（`certificate_server_name`、`migrate_nginx.rs:1810-1832, 4658-4675`）には有効な DNS 名／先頭ワイルドカードのみ登録。有効 TLS 名が 0 件の HTTPS `server` は `MANUAL` 拒否。 |
| ディレクトリ末尾スラッシュ 301・空フォルダ 403・複数 `index` と location 再照合（第1節 `folder`, `empty-folder`, `multiple-index`, `index-routing`） | **解消** | `resolve_nginx_directory`（`static_files.rs:205-245`）と `server.rs:6842-6890`（`DirectoryResolution::Index` `6867`）により、末尾 `/` 補完 `301`、`index_fallbacks` 順次探索と発見 URI での `'dispatch` 再照合、`autoindex off` 時の `403` を実装。 |
| proxy prefix の末尾スラッシュ補完（第1節 `proxy-no-slash`） | **解消 / 意図差** | `CompiledRoute::nginx_slash_redirect_path`（`router.rs:322-340`）が `Proxy`/`FastCgi`/`Uwsgi`/`Scgi`/`Memcached` の末尾 `/` prefix に対しスラッシュなし要求を `301` 補完。ACL・認証をリダイレクトより先に実行する点は非公開パス露出防止の**意図差**（`server.rs:5978-6105`）。 |
| 上流既定 `Host` と転送ヘッダー信頼境界（第1節 `proxy-default-headers`） | **解消 / 意図差** | 移行通常 HTTP プロキシは `NginxProxyHost`（`proxy.rs:102`、`build_upstream_request` `3888-4000`）により既定 `Host` に `proxy_pass` の authority を使い自動 `X-Forwarded-*` 付与を抑止（ただし WebSocket アップグレード時の例外は **`CODE-08`** 参照）。入口 `sanitize_route_headers`（`http_sec.rs:629-685`）が `trusted_proxies` 外の未信頼 `X-Forwarded-*` 等を除去する点は**意図差**。 |
| `proxy_redirect` 既定・明示・`off`（第1節 `proxy-redirect`） | **解消 / 手動移行** | `migrate_nginx.rs:792-818, 2948, 3204` で既定の origin→公開 prefix 置換、明示 prefix 置換、`off` を実装（正規表現 `proxy_redirect ~...` は `MANUAL` 手動移行）。 |
| `proxy_intercept_errors` 既定 `off`（第1節 `proxy-intercept`） | **解消** | `NginxRouteConfig.proxy_intercept_errors`（既定 `false`）と `server.rs:7697-7703` により、既定では上流 4xx/5xx 応答をそのまま透過し、`on` 指定時のみ `error_page` を適用。 |
| リクエスト変数展開と相対リダイレクト絶対化（第1節 `return-vars`, `variable-header`, `relative-redirect`, `rewrite`） | **解消** | `expand_route_vars`（`acl.rs:447-545`）が移行ルート限定で `$arg_*`・`$is_args` を展開し、`server.rs:6745, 7105, 8815, 8958` で本文・ヘッダー・リダイレクトへ適用。`absolutize_nginx_location`（`server.rs:8697, 9115`）がリダイレクト URI の絶対化を制御。未対応変数は `check_template`（`migrate_nginx.rs:558-600`）が `MANUAL` 拒否。 |
| `error_page` 内部転送の 302 優先・クエリ切替・末尾スラッシュ 301（P0 受入・`P0_slash_acceptance_ja.md`） | **一部解消 / 残る互換課題** | `maybe_apply_error_page`（`server.rs:10410-11300`）により直接の `return 302`、`=NNN` 上書き、転送先 `add_header`、proxy `/public/` への末尾スラッシュ `301` 補完は実装済み。一方、転送先の複数 `index`・`try_files`・`sub_filter` と発生元 `sub_filter` 漏出の不整合を実機実証した（後述 **`CODE-03`**）。 |
| `server` 直下 `rewrite` と `location` 内 `rewrite ... break`（第1節・第3節） | **残る互換課題** | `server` 直下 `rewrite` の全 `location` 複製による 500 ループ・`break` 404・先行 ACL 403（**`CODE-01`**）および同一 `location` 内 `rewrite ... break` 後の `return` 優先 403（**`CODE-05`**）を実機実証した。 |

### 2.2 P1 領域（静的配信条件・MIME/圧縮・ボディ上限とバッファ・旧 TOML 互換・運用資料と保守性）

| 初回監査の指摘（節・ケース） | 判定 | `b16a876` における実装根拠（照合済み）と検証状況 |
| --- | --- | --- |
| 静的前提条件 `If-Match` / `If-Unmodified-Since` の `412`（第1節 `if-match`, `if-unmodified-since`） | **解消 / 意図差** | `strong_if_match`・`failed_precondition`（`static_files.rs:780-825, 1252-1314`）により強い ETag と秒単位日時で `304`/Range より前に `412` を返却。無効日付無視・`If-Match` 成立時の `If-Unmodified-Since` 非評価・未来 `If-Modified-Since` の `304` は RFC 9110 §13.1–13.2 準拠の**意図差**。 |
| `HEAD` + `Range` の `200` と `POST` 静的配信の `Allow`（第1節 `head-range`, `static-post`） | **意図差** | `static_files.rs:388-402, 960` にて、RFC 9110 §14.2（Range は GET のみ）および §15.5.6（`405` での `Allow: GET, HEAD` 付与）に準拠した意図差として維持。 |
| 重複スラッシュ `//` とパス正規化（第1節 `merge_slashes` 指摘） | **意図差（要切替確認）** | `validate_and_normalize_path`（`http_sec.rs:481-549`）は移行ルートでも `//`・`%2f`・`..` を一律 `400 Bad Request` で拒否（nginx 既定 `merge_slashes on` は `/` に畳み込む）。経路横断・ACL 迂回防止の意図差だが、クライアントが `//` を送る既存アプリは切替前確認が必須（**`INT-01`**）。 |
| MIME・`default_type`・`gzip_static`・`Vary`（第1節 `mime`, `unknown-extension`, `precompressed`） | **解消 / 意図差 / 手動移行** | 新規移行は `static_representations = true`、`default_type = "text/plain"`、nginx 最小既定 MIME（html/gif/jpg）、`precompressed = false` を出力（`migrate_nginx.rs:2086, 4150-4169`）。`gzip_static on` 時は `open_file_or_precompressed`（`static_files.rs:420-435, 1323-1366`）が `.gz` のみ交渉。共有キャッシュ保護で `gzip_vary off` 時も `Vary: Accept-Encoding` を維持し `WARN` を出す点は**意図差**。`types` 内 `include`・動的 `gzip on`・`gzip_static always` は `MANUAL`（**手動移行**）。 |
| `client_max_body_size` 既定 1 MiB・階層継承・超過チャンク 413（第1節 `proxy-large-post`、第2節 `body-size`） | **解消 / 意図差 / 手動移行** | 移行 HTTP ルート既定 `1 MiB`、`http`→`server`→`location` 継承（`migrate_nginx.rs:697-706, 4168`）、内部転送時の上限引き締め（`RequestBody::tighten`、`body.rs:248-268`、`server.rs:5870-5880`）、超過時の `413` 変換（`proxy.rs:47, 61`）を実装。未知長本文を `buffer_http_body`（`server.rs:6598`）で事前検証するため、即時 `return 200` ルートへの上限超過チャンク POST が `413` になる点は保護上の**意図差**。`0` や 64 MiB 超は `MANUAL`（**手動移行**）。 |
| プロキシバッファリングと各種転送タイムアウト（第2節 `timeout`、第3節 バッファ） | **手動移行 / 限定代替** | `diag_proxy_buffering`・`diag_http_transfer_timeout`（`migrate_nginx.rs:473-528`）により、`proxy_buffering`・`proxy_request_buffering`・`proxy_*_timeout`・`client_body_timeout`・`send_timeout` は行番号付き `MANUAL` で停止。代替として `[server.proxy_buffers.<id>]`（最大 64 MiB、プロセス共通 32 枠・128 MiB、`body.rs:21-112`、`proxy.rs:1171-1215`）を提供。 |
| P0 生成済み旧 TOML・ネイティブ TOML の後方互換（`P1_final_ja.md`） | **解消** | `NginxRouteConfig`（`config.rs:1001-1005`）で `static_representations` 省略時 `false`、`max_body_bytes` 省略時 `None` にフォールバックし、従来の MIME・`.zst`/`.br`/`.gz` 選択・全体 10 MiB 上限を維持（`static_files.rs:187-202, 769-773, 934-938`）。 |
| 運用手順・設定辞書・systemd 監督・段階移行リハーサル（第3節・第4節・第7節 P1） | **解消（一部実環境未検証）** | `docs/operations/README_ja.md`、`configuration_ja.md`、`rehearsal_ja.md`、`examples/operations/*` を整備済み。実 PHP-FPM プロセスや systemd サンドボックス実稼働は未検証。 |
| 保守性・巨大ファイル・ドキュメント整合（第4節） | **一部解消 / 軽微残件** | `migrate_nginx.rs:1-9` 冒頭コメント等は更新済みだが、`server.rs`（12,375 行）の通常 `'dispatch`（`5808`）と `maybe_apply_error_page`（`10410`）の二重経路が `CODE-03` の直接要因となっている。また初回監査第4節で指摘された `SECURITY_ja.md:9`（「11 ターゲット」）と `fuzz/Cargo.toml:19-101`（`[[bin]]` 12 定義）の表記不一致が残存（**`DOC-01`**）。 |
| `listen` ワイルドカードと個別 IP 混在、および標準名 `fastcgi_param` の値破棄（第3節関連の新規特定） | **残る互換課題** | `listen 38080` と `listen 127.0.0.1:38080` 混在の構文通過・2 リスナー出力（**`CODE-06`**）、および `fastcgi_param SCRIPT_FILENAME` / `HTTPS on` 明示値が `INFO` のみで破棄される問題（**`CODE-07`**）を実機確認。 |

### 2.3 P2 領域（`map` / `geo` / `sub_filter` と特殊モジュール・外部拡張境界）

| 初回監査・P2 の指摘（節・ケース） | 判定 | `b16a876` における実装根拠（照合済み）と検証状況 |
| --- | --- | --- |
| HTTP `map` の変数検査・ASCII 大小無視・優先順位・後置 `hostnames`・末尾ドット除去（第3節・`P2_final_ja.md`） | **一部解消 / 残る互換課題** | `convert_map_block`・`migrate_map_matcher`（`migrate_nginx.rs:1239-1334, 4241-4320`）と `TrafficEngine::evaluate`（`traffic.rs:286-345`）が完全一致（大小無視）→先頭マスク最長→末尾マスク最長→記述順正規表現→`default`、および後置 `hostnames` と末尾 `.` 除去を実装。一方で、(1) `rewrite ... break` より前の先行評価固定（**`CODE-02`** 実機実証）、(2) `proxy_set_header` 等での `map` 変数 `--strict` 拒否と WebSocket 時のヘッダー未適用（**`CODE-08`** 実機実証）が残る。 |
| HTTP `geo` の入力検証と CIDR 最長一致・`volatile` 拒否（第3節・`P2_final_ja.md`） | **解消 / 手動移行** | `convert_geo_block`（`migrate_nginx.rs:1341-1405`）が省略入力と `$remote_addr` のみ変換し（`traffic.rs:297-305`）、任意入力や `ranges`/`delete`/`proxy`/`include`、および `map`/`geo` の `volatile`（`diag_volatile_table`、`migrate_nginx.rs:1336-1339`）を行番号付き `MANUAL` で拒否。 |
| `sub_filter` の動的検索拒否・`sub_filter_types` の `text/html` 自動補完（第3節・`P2_final_ja.md`） | **一部解消 / 残る互換課題** | `migrate_nginx.rs:161-183, 2630-2661` と `SubFilterConfig`（`compression.rs:126-171`）が検索語 `$` 含有や上位階層 `sub_filter` を `MANUAL` 拒否し、`include_html = true` で `text/html` を補完。一方、同一 `location` 内の複数 `sub_filter` ルール直列再置換（**`CODE-04`**）を実機実証した。 |
| `split_clients` のハッシュ関数差（第3節 LB・DNS） | **意図差（要確認）** | `fnv1a_hash64`（`traffic.rs:348-385`）は FNV-1a 64-bit を使用（nginx 1.30.9 は MurmurHash2）。配分比率は維持されるが個別キーのバケット割当は一致しない。 |
| 特殊 28 用途（mail, WebDAV, SSI, GeoIP DB, charset, gunzip, 画像, XSLT, Perl/njs/Lua, 動的モジュール ABI 等）（第3節・第7節 P2） | **手動移行（提供範囲確定）** | `docs/nginx-compatibility/P2_scope_ja.md`・`p2-scope.csv`・`docs/operations/nginx-p2_ja.md` にて標準 1・限定代替 7・外部委譲 17・非対応 3 に整理し、未対応指令・変数は行番号付き `MANUAL` で `--strict` 停止。 |

---

## 3. 重点領域別のコード・実機整合検証

### 3.1 移行の `--strict` と通常変換・設定検査の保証範囲
- **二段階の安全弁**: `migrate_nginx_conf`（`crates/gateaegis-core/src/migrate_nginx.rs:105-186`）は AST 変換後に TOML シリアライズと `Config::from_toml_str` の再解析・構造体比較を実行する。`run_migrate_nginx`（`crates/gateaegis/src/main.rs:931-969`）は `--strict` 指定時に `MANUAL` が 1 件でもあれば書き込み前に終了コード `1` で停止し、出力ファイルを生成・上書きしない（`CODE-08` で実測確認）。
- **診断レベル（`INFO` / `WARN` / `MANUAL`）の実機挙動**:
  - `MANUAL`: `--strict` を終了コード `1` で停止させる。通常変換（非 `--strict`）では標準エラーへ出力しつつ下書き TOML を書き出す。
  - `WARN`: SSRF 防御の `allowed_cidrs` 自動限定（`127.0.0.1/32`）や `proxy_pass` の末尾 `/` による `strip_prefix` 変換など、注意喚起を出しつつ `--strict` は終了コード `0` で通過する（`CODE-07`・`CODE-08` で実測確認）。
  - `INFO`: 標準名 `fastcgi_param` の自動合成通知など、`--strict` を終了コード `0` で通過する。**ただし `CODE-07` で実証したとおり、`INFO` のみでユーザーの明示設定値が破棄されるケースがあるため、`INFO`/`WARN` も切替前に必ず精査すべきである。**
- **宣言的検査コマンドの限界**: `explain_request`・`verify_expectations`（`crates/gateaegis-core/src/config_inspect.rs:272, 644`）および `gateaegis check` はディスク上の `index` 探索・上流通信・OS ソケット `bind` を行わない。そのため `CODE-06`（同一ポートの `0.0.0.0` と `127.0.0.1` 共存）は `--strict` も `check` も終了コード `0` で通過する。

### 3.2 仮想ホスト・ルート選択・内部転送
- **仮想サーバー選択の分離**: `RouteTable::compile`（`crates/gateaegis-core/src/router.rs:485, 588-615`）は `route.nginx.is_some()` のルートを `NginxListenerIndex` に格納し、選択された 1 つの仮想サーバー内でのみ `server_return` → `=` → 最長 prefix（`^~` またはプロキシ末尾 `/` 補完）→ 宣言順 regex → suffix → 通常最長 prefix → `fallback` の順で解決する（`router.rs:185-265`）。
- **内部転送の二重経路問題**: `'dispatch` ループ（`server.rs:5808`）は `MAX_INTERNAL_REDIRECTS = 10`（`acl.rs:28`）で有界化され、`rewrite ... last`（`6477`）、`try_files`（`6782`）、静的ディレクトリの `index` 解決（`6867`）を再周回させる。一方、`error_page` の内部転送のみ `'dispatch` 終了後の `maybe_apply_error_page`（`server.rs:8636, 10410`）で別処理されるため、`CODE-03a/b/c` の実応答不一致が発生している。

### 3.3 ネイティブ互換・直近ログ（Access / Security / Audit）・Aegis Guard との整合
- **ネイティブルートとの混在防止**: `Config::validate_routes`（`crates/gateaegis-core/src/config.rs:2726-2785`）が同一リスナー上での移行ルートとネイティブルートの混在を拒否する。
- **アクセスログ・セキュリティログとの整合**:
  - **アクセスログのクエリ・Referer マスキング（意図差 `INT-02`）**: `log_path`・`log_referer`（`crates/gateaegis-core/src/access_log.rs:880-895`）および `server.rs:5833, 8937, 11441-11451` により、全ログ形式で `?query` 以降が除去され、非空 `Referer` は `[redacted]` に置換される（`docs/security-logging_ja.md:48`）。
  - **セキュリティログと保存先分離**: `server.rs:5566-5575` で有効 `client_ip` が `SecurityContext` に設定され、`security_log::validate_destinations`（`crates/gateaegis-core/src/security_log.rs:13-102`）が各種ログ・監査鍵・管理ソケットのパス衝突を防止する。
- **Aegis Guard との整合**: `Evaluation::routes`（`crates/gateaegis-core/src/aegis_guard.rs:632-789`）は移行リスナーの `NginxListenerIndex`・`default_server`・末尾 `/` 補完境界・`b16a876` の `internal_route_transition` を評価する。なお Guard 側の `host = "*.example.com"`（`aegis_guard.rs:87-107`）は 1 ラベル限定のため、多段ラベルに一致する移行 `server_name *.example.com` を保護する際は `docs/aegis-guard_ja.md:45` のとおり `host = "*"` 等のスコープ設計が必要である。

---

## 4. 実機検証した主要所見（`CODE-01`〜`CODE-08` および重要意図差）

再現スクリプト [`code-verify.py`](code-verify.py) による `b16a876` 対 nginx 1.30.9 の照合結果一覧は以下のとおりである（生データは [`code-evidence.json`](code-evidence.json) 参照）。

| ケース ID | `nginx -t` | `migrate --strict` (`INFO`/`WARN`/`MANUAL`) | `gateaegis check` (`--syntax-only` / 通常) | nginx 1.30.9 実測応答 | GateAegis `b16a876` 実測応答（または観測値） | 検証区分 |
| --- | --- | --- | --- | --- | --- | --- |
| `CODE-01a` (`server` 直下 `rewrite ... last`) | `0` | `0` (`0` / `0` / `0`) | `0` / `0` | `200` `v2-ok` | **`500`** `internal rewrite redirect cycle detected` | **実機実証** |
| `CODE-01b` (`server` 直下 `rewrite ... break`) | `0` | `0` (`0` / `0` / `0`) | `0` / `0` | `200` `new-route` | **`404`** `not found` | **実機実証** |
| `CODE-01c` (`server` 直下 `rewrite` と元 location `deny all`) | `0` | `0` (`0` / `0` / `0`) | `0` / `0` | `200` `v2-ok` | **`403`** `access denied` | **実機実証** |
| `CODE-02` (`map $uri` と `rewrite ... break`) | `0` | `0` (`0` / `0` / `0`) | `0` / `0` | `200` `rewritten` | **`200` `original`** | **実機実証** |
| `CODE-03a` (`error_page` 先の第 2 `index` 候補) | `0` | `0` (`0` / `0` / `0`) | `0` / `0` | `404` `app.test` (`text/html`) | **`404` `not found`** (`text/plain`) | **実機実証** |
| `CODE-03b` (`error_page` 先/元の `sub_filter`) | `0` | `0` (`0` / `0` / `0`) | `0` / `0` | 先:`TARGET=app.test` / 元:`PLAIN=SRC_TOKEN` | 先:**`TARGET=ERR_HOST`** / 元:**`PLAIN=LEAKED_FROM_SOURCE_ROUTE`** | **実機実証** |
| `CODE-03c` (`error_page 404 =200` 先の `try_files`) | `0` | `0` (`0` / `0` / `0`) | `0` / `0` | `200` `SPA_FALLBACK_OK` | **`404` `not found`** | **実機実証** |
| `CODE-04` (同一 location 内の複数 `sub_filter`) | `0` | `0` (`0` / `0` / `0`) | `0` / `0` | `200` `.../v2/home` + `.../legacy/doc` | `200` **`.../legacy/home`** + `.../legacy/doc` | **実機実証** |
| `CODE-05` (`rewrite ... break;` + `return 403;`) | `0` | `0` (`0` / `0` / `0`) | `0` / `0` | 一致時 `200` `public-doc` / 非一致 `403` | 一致時も **`403`**（空本文） | **実機実証** |
| `CODE-06` (`listen 38080` + `listen 127.0.0.1:38080`) | スキップ（全IF回避） | `0` (`0` / `0` / `0`) | `0` / `0` | （起動未実施） | `0.0.0.0:38080` と `127.0.0.1:38080` の 2 リスナー出力を確認（起動時 `EADDRINUSE` はコード推定） | **構文実測＋起動推定** |
| `CODE-07` (標準名 `fastcgi_param` の明示値上書き) | `0` | `0` (`3` / `1` / `0`) | `0` / `0` | `SCRIPT_FILENAME=<case>/html/index.php`, `SCRIPT_NAME=/index.php`, `HTTPS=on` | **`SCRIPT_FILENAME=html/api/users`, `SCRIPT_NAME=/api/users`, `HTTPS=""`** | **実機実証（ダミーFCGI）** |
| `CODE-08` (`proxy_set_header` での `map` 変数と WS) | `0` | **`1`** (`0` / `2` / **`3`**) 出力抑止 | （strict未生成 / 下書き `0`） | 通常HTTP:`x_conn=close, x_tier=enterprise` / WS:`host=127.0.0.1:PORT, x_conn=upgrade, x_tier=enterprise` | `--strict` 拒否。下書き実行時は通常HTTP一致、**WS時は `host=ws.test, x_conn="", x_tier=""`** | **実機実証（静的想定を一部訂正）** |

---

### `CODE-01` [残る互換課題 / P0 相当] `server` 直下の `rewrite` が全 `location` に複製され、location 選択・ACL の後に実行される
- **区分・確度**: 残る互換課題 · **実証（`b16a876` 実機＋コード照合）**
- **根拠箇所**: `crates/gateaegis-core/src/migrate_nginx.rs:1546, 1691-1696, 2016, 2064, 2240, 2740-2742, 3185`（`convert_server_block` → `convert_location_block` の `server_rewrites` 複製）、`crates/gateaegis-core/src/server.rs:5978-6105, 6465-6545`（ACL/認証後の `m.rewrites` 評価）
- **再現条件（3 パターンすべて `nginx -t` 0、`migrate --strict` 0［`INFO:0, WARN:0, MANUAL:0`］、`check` 0）**:
  - `CODE-01a`: `server` 直下 `rewrite ^/app/(.*)$ /app/v2/$1 last;` + `location /app/v2/ { return 200 v2-ok; }` に `GET /app/items`
  - `CODE-01b`: `server` 直下 `rewrite ^/old/(.*)$ /new/$1 break;` + `location /new/ { return 200 new-route; }` に `GET /old/page`
  - `CODE-01c`: `server` 直下 `rewrite ^/legacy/(.*)$ /v2/$1 last;` + `location /legacy/ { deny all; return 200 legacy; }` + `location /v2/ { return 200 v2-ok; }` に `GET /legacy/item`
- **期待（nginx 1.30.9 実測）と観測（GateAegis `b16a876` 実測）**:
  - **期待**: nginx は location 選択前に `NGX_HTTP_SERVER_REWRITE_PHASE` を実行するため、`01a` は `200 v2-ok`、`01b` は `200 new-route`、`01c` は `200 v2-ok` を返した。
  - **観測**: GateAegis は `server_rewrites` を全 `location` の先頭へ複製し、location 選択および location ACL の後に評価する。結果として `01a` は `location /app/v2/` でも `^/app/(.*)$` が再一致し **`500`（`internal rewrite redirect cycle detected`）**、`01b` はフォールバック静的ルート `/` に留まり **`404`（`not found`）**、`01c` は rewrite 前に `/legacy/` の `deny all` が発火し **`403`（`access denied`）** となった。
- **影響とマージ・切替判断**: URL 正規化や旧 API 転送で `server` 直下 `rewrite` を使うサイトは自動切替時に 500/404/403 障害を起こすため、無修正切替は不可。
- **現実的な対応**: 短期的には `server` 直下 `rewrite` と `location` が共存する構成を `migrate_nginx.rs` で `ManualActionRequired` 化する。中期的には `HostRouteBucket` で `match_path` より前に `server` スコープの rewrite を 1 回だけ評価する。

### `CODE-02` [残る互換課題 / P2 相当] `map` が `rewrite ... break` より前に評価・固定され、書換後 `$uri` が反映されない
- **区分・確度**: 残る互換課題 · **実証（`b16a876` 実機＋コード照合）**
- **根拠箇所**: `crates/gateaegis-core/src/server.rs:6276`（Step 5b `snap.traffic_engine.evaluate`）、`6516-6545`（Step 5e `RewriteOutcome::Break`）、`10410-10960`（`maybe_apply_error_page`）
- **最小入力・再現条件（`nginx -t` 0、`migrate --strict` 0［`INFO:0, WARN:0, MANUAL:0`］、`check` 0）**:
  `map $uri $page_tag { /actual.html rewritten; default original; }` と `location /entry { rewrite ^/entry$ /actual.html break; sub_filter 'MARKER' '$page_tag'; }`（`html/actual.html` の内容は `MARKER`、`volatile` なし）に対し `GET /entry` を送信。
- **期待（nginx 1.30.9 実測）と観測（GateAegis `b16a876` 実測）**:
  - **期待**: nginx の `map` は `volatile` なしでも初回参照時点（応答フィルター時、`$uri` は `/actual.html`）で遅延評価されるため、HTTP `200` 本文 **`rewritten`** を返した。
  - **観測**: GateAegis は Step 5b で `/entry` に対して `map` を先行評価し、`RewriteOutcome::Break` 後に再評価しないため、HTTP `200` のまま本文 **`original`** を返した（なお `error_page` 内部転送時も `maybe_apply_error_page` が `traffic_engine.evaluate` を再実行しないことをコードで確認済み）。
- **影響とマージ・切替判断**: `$uri`・`$args` 等を入力とする `map` と `rewrite ... break` を組み合わせるサイトでステータス 200 のまま本文が変わるため、切替前の実応答照合が必須。
- **現実的な対応**: `RewriteOutcome::Break` でパスまたはクエリが変化した際、および `maybe_apply_error_page` 遷移時に `snap.traffic_engine.evaluate` を再実行する。

### `CODE-03` [残る互換課題 / P0・P1・P2 横断] `error_page` 内部転送先での複数 `index`・`try_files`・`sub_filter` 未適用と、発生元ルート `sub_filter` の漏出
- **区分・確度**: 残る互換課題 · **実証（`b16a876` 実機＋コード照合）**
- **根拠箇所**: `crates/gateaegis-core/src/server.rs:8568-8940`（`response_route` 束縛と後段 `route_sub_filter` / `compression` / `add_trailers` / ルート `access_log`）、`8636, 10410-11300`（`maybe_apply_error_page`、特に静的ルート直接配信 `10878-10912`）
- **再現条件（3 パターンすべて `nginx -t` 0、`migrate --strict` 0［`INFO:0, WARN:0, MANUAL:0`］、`check` 0）**:
  - `CODE-03a`: `index index.html fallback.html; error_page 404 /err/; location /err/ { sub_filter 'ERR_HOST' '$host'; }`（`err/fallback.html` のみ存在）で `GET /missing`
  - `CODE-03b`: (1) `location /from-plain/ { error_page 404 /err.html; }` + `location = /err.html { sub_filter 'ERR_HOST' '$host'; }` で `GET /from-plain/missing`、(2) `location /from-filtered/ { sub_filter 'SRC_TOKEN' 'LEAKED_FROM_SOURCE_ROUTE'; error_page 404 /plain.html; }` で `GET /from-filtered/missing`
  - `CODE-03c`: `error_page 404 =200 /spa/missing; location /spa/ { try_files $uri /spa/index.html; }` で `GET /unknown-route`
- **期待（nginx 1.30.9 実測）と観測（GateAegis `b16a876` 実測）**:
  - **`CODE-03a`**: 直接 `GET /err/` は両方 `200 app.test` で一致したが、`GET /missing` は nginx の `404 app.test`（`text/html`）に対し GateAegis は第 2 `index` を解決できず **`404 not found`（`text/plain; charset=utf-8`）** を返した。
  - **`CODE-03b`**: `GET /from-plain/missing` は nginx の `404 TARGET=app.test` に対し GateAegis は転送先 `sub_filter` が効かず **`404 TARGET=ERR_HOST`**、さらに `GET /from-filtered/missing` は nginx の `404 PLAIN=SRC_TOKEN` に対し GateAegis は発生元ルートの `sub_filter` がエラーページへ漏出して **`404 PLAIN=LEAKED_FROM_SOURCE_ROUTE`** を返した。
  - **`CODE-03c`**: 直接 `GET /spa/missing` は両方 `200 SPA_FALLBACK_OK` で一致したが、`GET /unknown-route` は nginx の `200 SPA_FALLBACK_OK` に対し GateAegis は転送先 `try_files` を評価せず **`404 not found`** を返した。
- **影響とマージ・切替判断**: `error_page 404 =200` による SPA フォールバック、複数 `index`、または `sub_filter` を伴うサイトでエラーページ・フォールバック応答が崩れる。
- **現実的な対応**: `maybe_apply_error_page` で確定した転送先 `&CompiledRoute` を最終 `response_route` として呼び出し元へ返して後段フィルター・ログ参照先を更新し、静的転送先でも `resolve_try_files_for_route` / `resolve_nginx_directory` を通す。

### `CODE-04` [残る互換課題 / P2 相当] 同一 `location` 内の複数 `sub_filter` が単一パスではなく直列連鎖で再置換される
- **区分・確度**: 残る互換課題 · **実証（`b16a876` 実機＋コード照合）**
- **根拠箇所**: `crates/gateaegis-core/src/migrate_nginx.rs:2630-2658`、`crates/gateaegis-core/src/compression.rs:731-765`（`apply_substitutions`、および `96, 701, 737` の 4 MiB・UTF-8 制約）
- **最小入力・再現条件（`nginx -t` 0、`migrate --strict` 0［`INFO:0, WARN:0, MANUAL:0`］、`check` 0）**:
  `sub_filter_once off; sub_filter 'http://app.test' 'https://app.test/v2'; sub_filter '/v2' '/legacy';` を設定し、`<a href="http://app.test/home"> <a href="/v2/doc">` を配信。
- **期待（nginx 1.30.9 実測）と観測（GateAegis `b16a876` 実測）**:
  - **期待**: nginx は元ストリームに対する単一パス照合のため `<a href="https://app.test/v2/home"> <a href="/legacy/doc">` を返した。
  - **観測**: GateAegis はルール 1 の置換結果文字列にルール 2 を再適用し、`<a href="https://app.test/legacy/home"> <a href="/legacy/doc">` と二重書換した。
- **影響とマージ・切替判断**: 単一 `sub_filter` には影響しないが、複数 `sub_filter` を使うサイトでは意図しない URL・本文書換が発生する。
- **現実的な対応**: 複数 `sub_filter` 指定時に `migrate_nginx.rs` で `WARN`/`MANUAL` を出すか、`apply_substitutions` を単一パス最左一致へ変更する。

### `CODE-05` [残る互換課題 / P0 相当] `location` 内の `rewrite ... break;` と後続 `return` の併用が無診断で固定 `return` 応答に潰れる
- **区分・確度**: 残る互換課題 · **実証（`b16a876` 実機＋コード照合）**
- **根拠箇所**: `crates/gateaegis-core/src/migrate_nginx.rs:893-905`（`check_rewrite_order`）、`2272, 2740-2742, 2850-2851, 2906`（`loc_return` 優先による `FixedResponse` 化）
- **最小入力・再現条件（`nginx -t` 0、`migrate --strict` 0［`INFO:0, WARN:0, MANUAL:0`］、`check` 0）**:
  `location /files/ { rewrite ^/files/allow/(.*)$ /public/$1 break; return 403; }`（`html/public/readme.txt` 内容 `public-doc`）に対し `GET /files/allow/readme.txt` と `GET /files/secret.txt` を送信。
- **期待（nginx 1.30.9 実測）と観測（GateAegis `b16a876` 実測）**:
  - **期待**: nginx は `/files/allow/readme.txt` で `break` により `return 403` をスキップして **`200 public-doc`** を返し、不一致の `/files/secret.txt` のみ `403` を返した。
  - **観測**: `check_rewrite_order` は 2 引数のフラグなし `rewrite` のみ検査して `break` 付き 3 引数を見逃し、かつ `loc_return` によりルートアクションが `FixedResponse(403)` に固定されるため、`/files/allow/readme.txt` でも **`403`（空本文）** を返した。
- **影響とマージ・切替判断**: ホワイトリスト型 `rewrite ... break;`＋末尾 `return 403/404;` 構成のサイトで正常要求がすべて拒否される。
- **現実的な対応**: `check_rewrite_order` を拡張し、`rewrite ... break` の後に `return` 等が続く同一スコープ構成を `ManualActionRequired` で拒否する。

### `CODE-06` [残る互換課題 / P1 相当] 同一ポートのワイルドカード `listen` と個別 IP `listen` 混在が `--strict`・`check` を通過する
- **区分・確度**: 残る互換課題 · **構文実測（`b16a876` CLI）＋起動時挙動はコード推定（全 IF バインド回避のため実起動スキップ）**
- **根拠箇所**: `crates/gateaegis-core/src/migrate_nginx.rs:1945-1960, 4550-4631`（`parse_nginx_listen` とリスナー追加）、`crates/gateaegis-core/src/config.rs:2142-2165`（`validate_listeners`）、`crates/gateaegis-core/src/server.rs:4212-4230`（`Server::start` の `bind_tcp_listener_with_options`）
- **最小入力・再現条件**:
  `server { listen 38080; server_name public.test; return 200 public; }` と `server { listen 127.0.0.1:38080; server_name local.test; return 200 local; }` の共存設定（安全ルールに従い `0.0.0.0` ソケットを開く `nginx -t` および `gateaegis run` は実行せず、ユーザー空間の `migrate --strict` と `check` のみ実行）。
- **実測した事実とコードからの推定**:
  - **実測事実**: `gateaegis migrate nginx --strict` は終了コード `0`（`INFO:0, WARN:0, MANUAL:0`）で `strict.toml` を生成し、`gateaegis check --syntax-only` および `gateaegis check` もともに終了コード `0` で成功した。生成 TOML には `http_38080`（`bind = "0.0.0.0:38080"`）と `http_38080_2`（`bind = "127.0.0.1:38080"`）の 2 つの独立 `[[listeners]]` が出力されていることを確認した。
  - **コード根拠の推定**: nginx はワイルドカード `0.0.0.0:PORT` のみを `bind` してユーザー空間で振り分ける設計であるのに対し、GateAegis の `Server::start`（`server.rs:4212-4230`）は `self.listeners` の各要素に対して順次 `bind_tcp_listener_with_options` を呼ぶため、実起動時に同一ポート上の `0.0.0.0` と `127.0.0.1` が競合して `EADDRINUSE` で起動失敗すると推定される。
- **影響とマージ・切替判断**: 事前 `check` 合格後に本番起動で失敗するリスクがあるため、混在 `listen` を持つ設定は単一バインドへ統合してから切り替える必要がある。
- **現実的な対応**: `validate_listeners` で同一ポート・同一プロトコル上の `UNSPECIFIED`（`0.0.0.0` / `[::]`）と個別 IP の重複を検証エラーとし、`--strict` と `check` の双方で事前拒否する。

### `CODE-07` [残る互換課題 / P1 相当] 標準 CGI パラメーター名の `fastcgi_param` 明示値が `INFO` のみで破棄される
- **区分・確度**: 残る互換課題 · **実証（`b16a876` 実機＋ループバック FastCGI パラメーター観測）**
- **根拠箇所**: `crates/gateaegis-core/src/migrate_nginx.rs:2662-2684, 4633-4656`（`is_standard_fastcgi_param`）、`crates/gateaegis-core/src/fastcgi.rs:730, 922, 936`
- **最小入力・再現条件（実 PHP-FPM 不使用、インプロセス FastCGI 応答器で受信 `FCGI_PARAMS` を観測）**:
  `location /api/ { fastcgi_param SCRIPT_FILENAME "<case>/html/index.php"; fastcgi_param SCRIPT_NAME /index.php; fastcgi_param HTTPS on; fastcgi_pass 127.0.0.1:FCGI_PORT; }` に対し `GET /api/users` を送信。
- **診断出力と実測観測値**:
  - **移行・検査結果**: `nginx -t` は `0`。`migrate nginx --strict` は **`INFO` 3 件**（`SCRIPT_FILENAME`, `SCRIPT_NAME`, `HTTPS` を安全合成する旨）と **`WARN` 1 件**（ループバック上流 `127.0.0.1/32` の `allowed_cidrs` 限定）、**`MANUAL` 0 件**で終了コード `0` となり、`gateaegis check` も `0` で通過した。
  - **FastCGI 受信値（実測）**: nginx は `{"HTTPS": "on", "SCRIPT_FILENAME": "<case>/html/index.php", "SCRIPT_NAME": "/index.php"}` を送信したのに対し、GateAegis は明示値をすべて破棄し **`{"HTTPS": "", "SCRIPT_FILENAME": "html/api/users", "SCRIPT_NAME": "/api/users"}`** を送信した。
- **影響とマージ・切替判断**: 単一フロントコントローラへ固定 `SCRIPT_FILENAME` を渡す構成や、前段 ALB/LB 終端下で `fastcgi_param HTTPS on;` を渡す構成が無警告（`MANUAL` 0 件）で破綻する。
- **現実的な対応**: `fastcgi_param` の第 2 引数が標準合成式（`$document_root$fastcgi_script_name` 等）と異なる場合は `ManualActionRequired`（または少なくとも `Warning`）へ引き上げる。

### `CODE-08` [手動移行＋WS ヘッダー適用差 / P2 相当] `map` 変数の `proxy_set_header` 参照が `--strict` で拒否され、さらに WebSocket 経路では `proxy_set_header` と `NginxProxyHost` がバイパスされる
- **区分・確度**: 手動移行（`--strict` 過剰拒否）＋WebSocket 実行経路の残存互換課題 · **実証（`b16a876` 実機検証により静的段階の想定を一部訂正）**
- **根拠箇所**: `crates/gateaegis-core/src/migrate_nginx.rs:558-600`（`check_template`）対 `602-648`（`track_traffic_template`）・`crates/gateaegis-core/src/acl.rs:514`（`expand_route_vars`）、および **WebSocket 専用経路 `crates/gateaegis-core/src/proxy.rs:1466-1479, 2881, 4080-4124`（`proxy_h1_websocket` → `build_websocket_h1_request`）**
- **最小入力・再現条件**:
  `map $http_upgrade $connection_upgrade { default upgrade; '' close; }` および `map $http_x_tier_in $tier_label { pro enterprise; default free; }` を定義し、`location /ws/` に `proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection $connection_upgrade; proxy_set_header X-Conn $connection_upgrade; proxy_set_header X-Tier $tier_label; proxy_pass http://127.0.0.1:ORIGIN/;` を設定。
- **実測結果と静的想定からの訂正点**:
  1. **`--strict` の挙動（実測）**: `nginx -t` は `0`。`migrate nginx --strict` は `WARN` 2 件（SSRF `127.0.0.1/32` と `strip_prefix = "/ws"`）に加え、`proxy_set_header` の `$connection_upgrade`（2 箇所）と `$tier_label`（1 箇所）に対する **`MANUAL` 3 件**で終了コード `1` となり、出力ファイルを生成せず安全に停止した。
  2. **通常変換下書き（`draft.toml`, `check` 0）での 2 種類の実応答（実測による重要知見）**:
     - **通常 HTTP 要求（`GET /ws/poll`, `X-Tier-In: pro`）**: nginx と GateAegis の双方が上流へ `connection="close"`, `host="127.0.0.1:PORT"`, `x_conn="close"`, `x_tier="enterprise"` を送信し**完全一致**した（通常 HTTP プロキシ `build_upstream_request` では `expand_route_vars` による `map` 展開が機能する）。
     - **HTTP/1.1 WebSocket アップグレード要求（`GET /ws/chat`, `Upgrade: websocket`, `Connection: Upgrade`, `X-Tier-In: pro`）**: nginx は `connection="upgrade"`, `host="127.0.0.1:PORT"`, `upgrade="websocket"`, `x_conn="upgrade"`, `x_tier="enterprise"` を送信したのに対し、GateAegis は `build_websocket_h1_request`（`proxy.rs:4080-4124`）へ分岐するため `Connection: Upgrade` / `Upgrade: websocket` 自体は固定付与されるものの、**`ProxyHeaderOverrides`（`proxy_set_header`）と `NginxProxyHost` が一切適用されず `host="ws.test"`, `x_conn=""`, `x_tier=""` となった**。
  - *静的報告からの訂正*: 静的監査時点では「ランタイムは展開対応済みのため `check_template` で `map` 変数を許可するだけで WebSocket 定石構成もそのまま一致する」と記載していたが、実機検証により**通常 HTTP では一致する一方、WebSocket アップグレード時は `build_websocket_h1_request` 側のヘッダー／`Host` 処理差が残る**ことを確認・訂正した。
- **影響とマージ・切替判断**: `--strict` では `MANUAL` 停止するため誤応答は起きないが、WebSocket サイトを手動移行する際は上流が `proxy_set_header` のカスタムヘッダーや `NginxProxyHost`（上流 authority の `Host`）に依存していないか確認が必要。
- **現実的な対応**: `check_template` で変換済み `geos`/`maps`/`split_clients` 変数を許可するとともに、`build_websocket_h1_request`（および H2 WebSocket 経路）でも `ProxyHeaderOverrides` と `NginxProxyHost`（および移行ルートでの自動 `X-Forwarded-*` 抑止）を `build_upstream_request` と共通化する。

### 切替時に見落としやすい主要な意図差・資料整合（抜粋）
- **`INT-01`（意図差・要切替確認）: `merge_slashes` 非採用による重複スラッシュ `400` 拒否**（`crates/gateaegis-core/src/http_sec.rs:481-549`, `validate_and_normalize_path`）
  nginx 既定（`merge_slashes on`）は `GET /api//v1/users` を `/api/v1/users` として処理するが、GateAegis は移行ルートを含め `400 Bad Request` で拒否する。
- **`INT-02`（意図差・要運用確認）: アクセスログにおけるクエリ文字列除去と `Referer` マスキング**（`crates/gateaegis-core/src/access_log.rs:880-895`, `log_path` / `log_referer`, `docs/security-logging_ja.md:48`）
  全ログ形式で `?query` を除去し非空 `Referer` を `[redacted]` に置換する。
- **`DOC-01`（軽微な資料不整合）: `SECURITY_ja.md` の fuzz ターゲット数表記**（`SECURITY_ja.md:9` vs `fuzz/Cargo.toml:19-101`）
  `SECURITY_ja.md:9` は「11 ターゲット」のまま残っており、`fuzz/Cargo.toml` の実定義 12 ターゲットと 1 件ずれている（製品動作への影響なし）。

---

## 5. 未検証事項・残存境界

1. **`CODE-06` の実ソケット起動時エラー観測（全 IF バインド回避のため未実施）**
   本検証では安全制約により `0.0.0.0:38080` の実バインドを行っていないため、`EADDRINUSE` 失敗は `Server::start`（`server.rs:4212-4230`）のコード構造に基づく推定として区別している。
2. **本担当範囲外の既存回帰スイート全体の `b16a876` 実測照合**
   本担当の追加比較は `CODE-01`〜`CODE-08` の 12 構成。strict で生成した 10 構成で対照を含む 16 要求を比較した。`CODE-06` は設定検査まで、`CODE-08` は strict が拒否し、通常変換の下書きで別途 2 要求を比較した。既存の P0〜P2 比較結果は [実機監査](runtime_ja.md)、Rust テストは [対象コミットの CI](https://github.com/PyRin-c/gateaegis/actions/runs/52496840705) を参照。
3. **プロキシ共有バッファ予算（32 枠・128 MiB）飽和時の縮退挙動・H2/H3/L4・実アプリ連携**
   `body.rs:21-112` のプロセス共通バッファ予算（32 枠・128 MiB）が高並列チャンク POST で飽和した際の `503` 縮退・回復閾値、HTTP/2・HTTP/3 マルチストリームや長時間 WebSocket/gRPC ドレイン、実 PHP-FPM（`PATH_INFO` や Unix ドメインソケット権限）、systemd サンドボックス内実運用、および P2 外部委譲機能との前後段連携は、各サイトの本番切替前に個別環境での検証が必須である。
