# GateAegis 最終監査報告：機能台帳・運用移行・ドキュメント監査

対象コミット: PR #21 `b16a8766921dc6ee4eb9c5fdbe040150003728de` · 比較基準: 初回監査 `4e58451a2769145b2e9f03eaa967aa78419332be`（[README_ja.md](../README_ja.md)）、[P0 受入](../P0_slash_acceptance_ja.md)、[P1 最終受入](../P1_final_ja.md)、[P2 最終受入](../P2_final_ja.md)、[P2 提供範囲案](../P2_scope_ja.md)、運用資料一式、および `b16a876` 時点の製品ソース・テスト・保存済み検証記録 · 再集計データ: [coverage.csv](coverage.csv)

---

## 1. 監査の範囲・証拠世代の区別・総合判定

本監査は GateAegis の機能台帳・運用移行手順・ドキュメント整合性を対象とし、対象コミット `b16a876` のソースコードおよびリポジトリ内資料を独立に照合した。本監査では以下の 3 水準を明確に区別して記述する。

1. **実行観測済み**: 今回の固定版 `b16a876` Linux debug CLI（`SHA-256: 9739e960...`）と nginx OSS 1.30.9（`SHA-256: e531d16d...`）で直接確認した **OP-05（移行静的サイトの Aegis Guard 検査・対照比較・ローカル再読込世代維持）** および **OP-06(1)（同一 `server` 内の複数証明書変換：ダミー参照構成＋`nginx -t` と通常 `check` を通る使い捨て 2 種証明書構成）**、ならびに先行版スナップショットで保存された実行記録（採取世代を明記し、`b16a876` の実測には流用しない）。
2. **静的所見（コード・設定・資料照合）**: `b16a876` の Rust 実装・テスト定義・TOML 設定例・Markdown 資料の直接照合から確認した構造的事実。実機バイナリでの挙動検証は別担当の範囲とする。
3. **未確認**: コード照合のみでは確定しない実機・外部連携・負荷条件、および `b16a876` バイナリでの未再実行範囲。

### 保存済み証拠のスナップショットと Git コミットの対応

`docs/nginx-compatibility/` 内の CSV・JSON は単一コミットの実測ではなく、未コミット作業ツリーのスナップショットを含む複数世代の記録が混在している。特に **P2 の実測 JSON 群は、コミット `16f6475` でリポジトリへ追加されたものの、バイナリ自体はすべて `4431972` ベースの作業ツリー（Aegis Guard を統合したマージコミット `3d99a01` より前）で採取された記録** である。

| 段階 | 採取ベースとスナップショット／バイナリ SHA-256 | 主な保存ファイル | Git コミット履歴との対応と注意点 |
| --- | --- | --- | --- |
| 初回監査 | コミット `4e58451` | [directives.csv](../directives.csv)、[variables.csv](../variables.csv)、[migration.csv](../migration.csv)、[http.csv](../http.csv) | `c23f878` で記録ファイルとしてコミットされて以降 **未更新**。行番号・変換分岐・変数展開・移行合否とも `b16a876` と異なる |
| P0 受入 | 未コミット作業ツリー `bdeb4167...` → 末尾スラッシュ修正後 `ac02889d...` | [http-p0-accepted.csv](../http-p0-accepted.csv)、[http-p0-slash.csv](../http-p0-slash.csv)、`p0-*slash*.json` | P1 修正前（凍結 48 件中 8 差が残存）。当時の Linux CLI は P1 の旧 TOML 比較用に別アーカイブで保全 |
| P1 受入・運用リハーサル | 統合版 `173c5abe...` → P1 最終 `cf45063b...`（Linux CLI `e4f27c05...`、運用リハーサルは同一製品ツリーの `1acd1b23...`） | [http-p1-final.csv](../http-p1-final.csv)、[p1-final.json](../p1-final.json)、[p1-buffers-final.json](../p1-buffers-final.json)、[p1-old-toml-final.json](../p1-old-toml-final.json)、[rehearsal_ja.md](../../operations/rehearsal_ja.md) | 製品変更は `12e4a3c`、運用資料は `461cf94`、記録は `c23f878` でコミット。セキュリティログ統合（`13b57c1`）、Aegis Guard（`6a52682`〜`3d99a01`）、P2 変更より前の記録 |
| P2 基準・途中版 1 | コミット `4431972`（Windows CLI `c0c87a2a...`）→ 作業ツリー `e63b7c40...`（Windows CLI `9263ab4d...`、Linux CLI `8e576bc1...`） | `p2-migration-4431972.json`、`p2-migration-final-56.json`、`p2-migration-final-20.json`、`p2-migration-final-related.json`、**[p2-migration-final-semantics.json](../p2-migration-final-semantics.json)**、`p2-migration-final-p1*.json` | **`p2-migration-final-semantics.json` は `final` という名前だが意味修正前の失敗（`failures: 8`、本文差 5 要求＋`volatile` 無診断 4 構成）を保持した途中記録** |
| P2 途中版 2 | `4431972` 派生作業ツリー `21dcf8d2...`（Windows CLI `3bd16b12...`、Linux CLI `35a9de50...`） | [p2-migration-acceptance.json](../p2-migration-acceptance.json) | 既存 100 構成（28 受理・72 拒否、単独 19 要求一致）を確認した一方、後置 `hostnames` の回帰が残っていた段階 |
| P2 最終スナップショット | `4431972` 派生作業ツリー `d355f809...`（Windows CLI `878edafa...`、Linux CLI `be6628f0...`） | [p2-migration-hostnames-acceptance.json](../p2-migration-hostnames-acceptance.json) | JSON 内の検証ハッシュ照合により、`compression.rs`（CRLF `21ca2407...`）と `migrate_nginx.rs`（LF `8e490448...`）は `608667e` と一致する一方、`inspection_cli.rs`（`ef1a2870...`、7 試験）は **`3d99a01`（PR #19 Aegis Guard・PR #20 統合）および `967689e` より前の状態**。その後 `608667e`・`3469d47`・`16f6475` でコミットされたため、`16f6475` ツリー全体や `b16a876` の実測値ではない |
| **今回監査対象** | **コミット `b16a876`**（OP-05・OP-06(1) を Linux debug CLI `9739e960...`＋nginx `e531d16d...` で実測） | コード・テスト定義・`docs/aegis-guard*.md`・`docs/security/requirements*` 更新 | `aegis_guard.rs`・`config.rs`・`config_inspect.rs`・`router.rs`（ホスト正規化共通化、移行静的ディレクトリの `internal_route_transition` `Unknown` 判定追加）と `p1_http_policy.rs` を変更 |

### 総合判定（運用移行・ドキュメント観点）

- **用途・経路を限定した段階移行は候補として妥当だが、既存 nginx 環境の一括自動置換は不可。**
- P0〜P2 により HTTP 仮想ホスト選択、`default_server`、複数 `index` 再照合、静的 MIME／`gzip_static`／`client_max_body_size` 継承、旧生成 TOML の後方互換、HTTP `map`／`geo`／`sub_filter` の照合と `--strict` 出力保護は整理されている。
- 一方で、静的コード照合および今回のローカル CLI 実測から、**① L4 `stream` 変換で未知指令が `WARN` 扱いとなり `--strict` が停止しない構造と TLS 設定ギャップ（OP-01、静的所見）**、**② `[[listeners]].unix_bind`／`unix_mode` にホットリロード変更拒否がない構造と再起動必須一覧の記載漏れ（OP-02、静的所見）**、**③ 設定辞書のアクセスログ記述と全形式クエリ除去・Referer マスキング実装の矛盾（OP-03、静的所見）**、**④ `fleet watch --probe` の固定 `Host: localhost` 仕様の未記載と設定例・未一致 200 診断応答の噛み合わせ注意（OP-04、静的所見）**、**⑤ `b16a876` の Aegis Guard 内部遷移 `Unknown` 判定および同一 `server` 複数証明書の 1 組化（OP-05・OP-06(1) ともに `b16a876` CLI＋nginx で実行観測済み）** が運用・移行上の主要な確認事項となる。

---

## 2. 機能台帳・変数台帳・移行／比較ケースの再集計

機械可読な一覧は [coverage.csv](coverage.csv) に収録した。**未測定の実測欄はすべて空欄** とし、静的コード分類と実行スイート観測値、ならびに重複・単位の異なるスイート同士を合算しない設計としている。

### 2.1 ディレクティブ台帳（754 定義）の静的分類と `b16a876` コード照合

[README_ja.md 第 5 節](../README_ja.md#5-設定台帳の読み方) のとおり、[directives.csv](../directives.csv) は nginx OSS 1.30.9 配布ソースの `ngx_command_t` 105 表から抽出した **754 定義（固有指令名 629）** の静的分類であり、**754 件の CLI 実行試験ではない**。`directives.csv` 自体は `4e58451` 時点から未更新のため、同ファイル記載の初回分類と、`b16a876` の [migrate_nginx.rs](../../../crates/gateaegis-core/src/migrate_nginx.rs)（本番コード L1〜L4715）を同じ基準で静的に突き合わせた結果を分けて示す。

| コマンド表領域 | 定義数 | 初回 `GateAegis判定`（部分 / 別方式 / 未確認 / 基盤差 / 旧仕様） | 初回 `migrate_nginx.rs` 静的分岐（変換・近似 / 専用手動・案内のみ / 専用変換なし） | `b16a876` `migrate_nginx.rs` 静的分岐（無条件 `MANUAL` なしの変換・近似 / 専用手動・案内のみ / 専用変換なし） | `4e58451` → `b16a876` の主な静的分岐差分（コード照合） |
| --- | ---: | --- | --- | --- | --- |
| HTTP（`http`・`http_*`） | 554 | 111 / 103 / 316 / 16 / 8 | 77（変換 71・近似 6）/ 27 / 450 | **81**（変換 80・近似 1）/ **32** / **441** | 変換追加 **+9**（専用変換なしから `client_max_body_size`・`gzip_static`・`gzip_vary`・`proxy_intercept_errors`・`absolute_redirect`・`port_in_redirect`・`server_name_in_redirect` の 7 件、専用手動から `types`・`default_type` の 2 件）。旧近似から無条件 `MANUAL` 化 **-5**（`limit_req_zone`・`limit_req`・`http_upstream` の `least_conn`／`ip_hash`／`hash`、非 strict 下書き出力は維持）。専用変換なしから専用 `MANUAL` 診断追加 **+2**（`client_body_timeout`・`send_timeout`）。`gzip` は `off` のみ無条件 `MANUAL` なし |
| stream（`stream`・`stream_*`） | 108 | 21 / 13 / 74 / 0 / 0 | 16（変換 14・近似 2）/ 0 / 92 | **16**（変換 14・近似 2）/ **0** / **92** | 台帳上の分岐数は不変（他に OSS 台帳外の `least_time` 近似分岐が L3743 に存在）。`stream.server`／`stream.upstream` 内の専用変換なし指令は汎用 `WARN` に入る（OP-01） |
| mail（`mail`・`mail_*`） | 51 | 0 / 0 / 51 / 0 / 0 | 0 / 0 / 51 | **0** / **0** / **51** | トップレベル `mail` ブロック単位で汎用 `MANUAL` 分岐に入る |
| core・events・errlog・conf | 41 | 2 / 4 / 0 / 35 / 0 | 0 / 6（手動 1・案内 5）/ 35 | **0** / **6**（手動 1・案内 5）/ **35** | `include` は `MANUAL`、`events`・`pid`・`user`・`worker_processes`・`error_log` は `INFO` 案内、他（`load_module` 等）はトップレベル汎用 `MANUAL` |
| **合計** | **754** | **134 / 120 / 441 / 51 / 8** | **93 / 33 / 628** | **97 / 38 / 619** | 行番号は全行で変化（`migrate_nginx.rs` 5,279 行、`server.rs` 12,375 行、全 99 ファイル 128,435 行） |

- **台帳数値の解釈上の厳守事項**:
  1. **静的分岐数（97）を `--strict` 受理実測数とみなしたり、差引（`754 - 97 = 657`）を `--strict` 拒否数とみなしてはならない。** 変換分岐を持つ 97 定義でも未対応の引数・文脈（例: `client_max_body_size 0`、`gzip_static always`、`types` 内の非リテラル、`return 444`、名前付き `@location`、正規表現 `server_name`、`map`/`geo` の `volatile`）では `MANUAL` を出して停止する。逆に、残る 657 定義の側にも `INFO`・`WARN` のみを出して `--strict` を止めない指令（`events`、`worker_processes`、`sendfile`、`ssl_ciphers`、`http2`、`keepalive`、標準 `fastcgi_param` 等、および `stream.server`／`stream.upstream` 内の未知指令全般）や親ブロックに従属する指令が含まれる。
  2. **初回 `GateAegis判定` の「未確認 441」は機能不在の個別証明ではなく、また「部分 134 + 別方式 120」も製品全体の互換率ではない。** P0/P1 で `[server.proxy_buffers]`（`proxy_buffering`／`proxy_request_buffering` のネイティブ別方式）やリダイレクト制御等が追加されているが、全 754 定義に対する再採点台帳は作成されていないため、根拠のない全体サポート率への換算や推計は行わない。

### 2.2 変数台帳（232 定義）の文脈別静的照合

[variables.csv](../variables.csv)（22 変数表・**232 定義**: HTTP 157、stream 75、固有変数名 165）も `4e58451` 当時の `acl.rs`（L480）と `access_log.rs`（L879）の 2 箇所だけを静的に対照した表である。`b16a876` のコードでは利用文脈ごとに展開器と許可リストが分かれているため、文脈別に参照する必要がある（合算不可、すべて静的コード照合）。

| 利用文脈 | 実装根拠（`b16a876`） | 台帳定義との対応（HTTP 157 / stream 75） | 文脈固有の制約 |
| --- | --- | --- | --- |
| 移行 HTTP ルート（`[routes.nginx]` あり）の文字列展開 | [acl.rs](../../../crates/gateaegis-core/src/acl.rs#L468-L545)（`visit_route_vars(..., true)`）、[server.rs](../../../crates/gateaegis-core/src/server.rs#L6282-L6298) | HTTP **24 / 157** | 初回台帳の 17 定義（専用 11 + `http_*` 6）に加え、`$arg_*`・`$is_args`（`acl.rs`）および `custom_vars` 注入の `$server_name`・`$server_port`・`$request_method`・`$server_protocol`・`$proxy_host`（`server.rs`）を展開。`rewrite` 置換のみ `$1`..`$9` も展開 |
| ネイティブ HTTP ルート（`[routes.nginx]` なし）の文字列展開 | [acl.rs](../../../crates/gateaegis-core/src/acl.rs#L443-L445)（`expand_request_vars`） | HTTP **17 / 157** | 上記のうち移行専用 7 定義は組込み展開されない（`maps`/`geos`/`split_clients` で同名定義しない限りリテラル文字列のまま残る）。他に GateAegis 独自の `$tls_kx`・`$ja4`・`$spiffe_id` 等を展開 |
| HTTP `map`・`split_clients`・`sub_filter` 置換式 | [migrate_nginx.rs](../../../crates/gateaegis-core/src/migrate_nginx.rs#L619-L676)、[L4336-L4356](../../../crates/gateaegis-core/src/migrate_nginx.rs#L4336-L4356)（`is_traffic_builtin`） | HTTP **17 / 157** | 組込み 11 変数と小文字 `$http_*`（台帳該当 6）、および先行 `geo`・変数名順で先行する `map` のみ許可。`$arg_*`・`$is_args`・キャプチャ等は変換時に `MANUAL` 診断 |
| HTTP `try_files` 候補 | [migrate_nginx.rs](../../../crates/gateaegis-core/src/migrate_nginx.rs#L2718-L2735) | HTTP **2 / 157** | 波括弧なしの `$uri` と `$args` のみ許可（他は `MANUAL`） |
| HTTP アクセスログ `custom` 形式 | [access_log.rs](../../../crates/gateaegis-core/src/access_log.rs#L881-L893)、[L1026-L1071](../../../crates/gateaegis-core/src/access_log.rs#L1026-L1071) | HTTP **13 / 157** | 変数名は初回と同じ 13 定義（＋独自 `$route_id` 等）だが、`log_path`／`log_referer` により **`$request_uri`・`$uri` はクエリ除去後のパスのみ、`$http_referer` は空または `[redacted]`** となる（OP-03） |
| L4 `stream` 設定・ログ | [stream.rs](../../../crates/gateaegis-core/src/stream.rs#L146-L185)、[L302-L333](../../../crates/gateaegis-core/src/stream.rs#L302-L333) | stream **0 / 75** | `$` 変数展開自体を持たず、`[[stream_listeners.routes]]` の `sni`／`alpn` 設定と固定 JSON ログ項目で扱う |

### 2.3 移行・応答比較スイートと P2 範囲の再集計（重複・単位の分離）

**原則: ① `MANUAL` 診断を伴う `--strict` 拒否は安全停止の検証であり、実応答一致数には一切含めない。② 単位（構成数・要求数・契約アサーション数）や対象集合が重複するスイート同士は合算しない。③ 下記 1〜4 はすべて先行版スナップショットの記録であり、`b16a876` 実機での再実行結果ではない。**

1. **初回移行 24 構成と P0 構成群（単位: 構成数）**:
   - 初回 [migration.csv](../migration.csv)（`4e58451`、24 構成）: `--strict` 受理 11・拒否 13（ただし受理 11 のうち 2 件は `check --syntax-only` 失敗、4 件にルート消失・近似・未展開変数あり）。
   - P0 主スイート 31 構成（[p0-p1-final.json](../p0-p1-final.json)、**上記 24 構成をすべて包含するため合算不可**）: `--strict` 受理 **16**・拒否 **15**（旧誤受理から拒否に是正された `named`・`regexp-host`・`rate` の 3 件を含む）。受理 16 構成の内訳は、主ハーネス内での実応答一致 **11**、意図した未信頼 `X-Forwarded-For` 除去の差 **1**（`proxy-headers-location-errors`）、主ハーネス内で構文検査のみ **4**（うち `proxy-root`・`spa`・`cache-path` の 3 件は補足 11 構成側で実応答一致、`body-size` は P1 本文上限試験で実測）。
   - P0 補足 11 構成（`p0-followup-p1-final.json`、上記と 3 構成重複のため非合算）: `--strict` 受理 **8**（実応答一致 8）・拒否 **3**。
   - P0 重点 6 構成（`p0-targets-p1-final.json`、別スイートのため非合算）: `--strict` 受理 **4**（実応答一致 4）・暗黙 `root` の拒否 **2**。
2. **P0・P1 の HTTP 要求／契約スイート（単位: 要求数またはアサーション数、相互に非合算）**:
   - 凍結 HTTP 48 要求: 初回 `4e58451` **24/48 一致** → P0 `ac02889d` **40/48 一致** → P1 `cf45063b`／P2 再確認 **46/48 一致・RFC 9110 許容差 2 件**（`head-range`・`static-post`）。
   - P0 リダイレクト行列: **66/66 要求一致**。P0 `error_page` 末尾スラッシュ内部転送: **7/7 要求一致**（[P0 受入報告](../P0_slash_acceptance_ja.md#L40) に従い両者は合算しない）。
   - P1 静的配信 66 要求: 既定・明示 `types`・`gzip_static` の各構成で同一 66 要求を実行し、いずれも **58/66 一致・RFC 9110 前提条件等の意図した差 8 件**（重複要求のため 3 倍に合算しない）。
   - P1 本文上限: **30/30 要求一致**（既定 12・全体明示 6・階層継承 12。なお `return 200` ルートへの上限超過チャンク POST で nginx 200 に対し GateAegis が 413 とする設計差 1 件は `p1-buffers-final.json` の `p0-body-size` に別記録）。別集計の明示 5 構成は `--strict` 受理 **4**・期限／バッファ指定 `transport` の `--strict` 拒否 **1**。
   - P1 独立契約アサーション: **91/91 成立**（別途 P0 信頼境界ガード **8/8 成立**）。P1 双方向バッファ・期限・SSE アサーション: **52/52 成立**（ネイティブ 24 + 手動バッファ追記 28）。旧 P0 生成 TOML 後方互換: 対 P0 で **11/12 要求一致＋過大チャンク 502→413 変更 1 件**（再変換 TOML は対 nginx **12/12 一致**）。
3. **P2 特殊機能台帳（[p2-scope.csv](../p2-scope.csv)）と P2 実行記録の分離**:
   - **静的設計台帳（28 用途・標準台帳 127 指令定義）**: 標準実装 **1**（`GZIP`）・限定した既存代替 **7**（`MAIL-TCP`・`GEO-H`・`MAP-H`・`GEO-S`・`MP4`・`SUB`・`SLICE`）・外部委譲 **17**・非対応 **3**（`FLV`・`ABI`・`DEGRADE`）。対象標準指令 127 定義の内訳は mail 51、HTTP 71（`http_map` 3 定義のうち `map` 1 定義のみ計上し `map_hash_*` 2 定義を除外）、stream 4、core `load_module` 1（`GEOIP2`・`NJS`・`LUA` は 1.30.9 標準台帳外）。なお「標準実装 1 + 限定した既存代替 7」のうち `migrate nginx --strict` に一部構文の自動変換分岐があるのは `GZIP`（`gzip off`／`gzip_static` のみ）・`MAIL-TCP`（静的 `stream` 記述時のみ）・`GEO-H`・`MAP-H`・`SUB` の **5 用途** であり、動的 `gzip on`・`GEO-S`・`MP4`・`SLICE` はネイティブ TOML での手動設定を要する。
   - **既存 100 構成（`4431972` 派生スナップショット `21dcf8d2`／`d355f809` 記録）**:
     - 構成単位（100 構成 = 当初 56 + 補足 20 + 評価順 12 + 意味/`volatile` 12）: **`--strict` 受理 28 構成、診断付き `--strict` 拒否・出力保護 72 構成**（当初 56 構成はテキスト変換検査のみで `nginx -t` および HTTP 応答比較は 0 件。残り 44 構成は `nginx -t` 44/44 合格）。
     - 要求単位（単独受理構成のみ実行）: 補足 7 + 評価順 3 + 意味 9 = **19 要求で対 nginx 実応答一致**（拒否構成で nginx のみ実行した 17 応答は除外。通常 HTTP 併用 `mixed` 構成での実応答は未実行）。
   - **後置 `hostnames` 追加回帰確認（`d355f809` 記録、[P2_final_ja.md](../P2_final_ja.md#L117) に従い既存 100 構成とは別集計）**:
     - 構成単位: 単独・併用の **2 構成**（`nginx -t` 2/2 合格、`--strict` 2/2 受理）。
     - 要求単位: 単独構成に対する **8 要求**（`example.test`・`.example.test`・`a.nested.example.test` と末尾ドット 1〜2 個の組合せ）で Windows・WSL・nginx 1.30.9 のステータス・Content-Type・本文が一致（併用構成の HTTP 実応答は未実行）。

---

## 3. 運用移行・設定変換・ドキュメントの主要所見

既存の安全要件（Policy B、未信頼転送ヘッダー除去、ACL／認証先行評価）や RFC 9110 準拠の意図した差は不具合と区別し、仕様を弱める製品変更は提案しない。また各所見について **静的所見** と **実行観測済み**、および実機検証担当との分担境界を明記する。

### OP-01: L4 `stream` 変換における未知指令 `WARN` 扱い（`--strict` 非停止）・無診断近似・TLS 初期値ギャップ

- **証拠区分**: **静的所見（コード照合）**。`b16a876` 実機バイナリでの変換・起動検証は別担当の範囲（本担当では未実行）。
- **ソースパスと行・関数**:
  - [crates/gateaegis-core/src/migrate_nginx.rs](../../../crates/gateaegis-core/src/migrate_nginx.rs#L3742-L3784)（`convert_stream_upstream`）
  - [crates/gateaegis-core/src/migrate_nginx.rs](../../../crates/gateaegis-core/src/migrate_nginx.rs#L3915-L3924)、[L4031-L4056](../../../crates/gateaegis-core/src/migrate_nginx.rs#L4031-L4056)（`convert_stream_server_block`）
  - [crates/gateaegis/src/main.rs](../../../crates/gateaegis/src/main.rs#L945-L949)（`run_migrate_nginx`: `report.has_manual_actions()` のみで `--strict` を中断）
  - [crates/gateaegis-core/src/stream.rs](../../../crates/gateaegis-core/src/stream.rs#L111-L143)（`StreamUpstreamConfig`）、[crates/gateaegis-core/src/config.rs](../../../crates/gateaegis-core/src/config.rs#L3445-L3460)、[crates/gateaegis-tls/src/lib.rs](../../../crates/gateaegis-tls/src/lib.rs#L924-L934)
- **入力・適用条件**:
  1. `stream { server { ... } }` または `stream { upstream ... { ... } }` 内に専用変換分岐のない指令（例: L4 上流 TLS の `proxy_ssl on;`、クライアント認証の `ssl_verify_client on;`、UDP の `proxy_responses 1;` 等）を含む設定に `migrate nginx --strict` を実行する場合（注: `stream {}` 直下の未知指令は L3712 で `ManualActionRequired` となるが、`server`／`upstream` ブロック内は対象外）。
  2. `stream` の `upstream` で `least_conn`・`least_time`・`hash <key>` を使用する場合。
  3. `stream` の `listen ... ssl` で RSA 証明書を使う場合、または `stream` TLS 証明書（`server_names = ["localhost"]` 固定出力）と HTTP 側の HTTPS リスナー（`certificates = []` のため全 `[[certificates]]` を読込む）が同一設定内に同居し、同一鍵アルゴリズムの `"localhost"` 証明書が重複する場合。
- **期待と観測（コード上の構造）**:
  - HTTP 側は未対応指令や LB 近似に `ManualActionRequired` を出して `--strict` で出力を止めるが、`convert_stream_server_block`（L3917）と `convert_stream_upstream`（L3777）のフォールバックは `MigrationSeverity::Warning` を返すため、`has_manual_actions()` が偽となり `--strict` でも未対応指令を落とした TOML が出力され得る構造になっている（特に `StreamUpstreamConfig` には上流 TLS 再暗号化のフィールド自体が存在しない）。
  - `stream` の `least_conn`／`least_time`／`hash`（L3742–L3744）は診断なしで `P2cLeastRequests`／`PeakEwma`／`ConsistentHash`（クライアント IP 固定）へ置換される。
  - `default_stream_tls`（L4035）は `TlsPolicySpec::default()` を使うため `allow_rsa_signing` が `false` となり（HTTP 側 `nginx_compat` の `true` と非対称）、また `stream_cert_<N>` に `server_names = ["localhost"]` を付与するため（L4044）、HTTP HTTPS リスナー併用時に同一鍵種別の `"localhost"` エントリが複数生じると `SniCertTable::insert`（`gateaegis-tls/src/lib.rs:928`）の重複検査に抵触する条件がある。
- **影響する利用者・マージや切替の判断**:
  - `stream` ブロックを含む設定を `migrate nginx --strict` の終了コードだけで自動選別しようとする運用者。L4 上流 TLS（`proxy_ssl`）や L4 mTLS を含む経路をそのまま切り替えると保護が欠落するため、当該経路の自動切替は **不可（保留）**。
- **現実的な対応**:
  - `stream` を含む移行では `--strict` 終了 0 を切替可否の根拠とせず、出力された `[WARN]` をすべて手動停止項目として精査する。`proxy_ssl` 依存経路は元系に残し、受信 TLS／mTLS／SNI パススルーはネイティブ `[[stream_listeners]]`・`[[certificates]]`・`[tls_profiles]` で明示構成して `gateaegis check` と実接続で確認する。

### OP-02: `[[listeners]].unix_bind`／`unix_mode` のリロード検査非対象とドキュメントの再起動必須一覧の記載漏れ

- **証拠区分**: **静的所見（コード・資料照合）**。ホットリロード実機挙動の検証は別担当の範囲（本担当では未実行）。
- **ソースパスと行・関数**:
  - [crates/gateaegis-core/src/server.rs](../../../crates/gateaegis-core/src/server.rs#L410-L437)（`ServerBuilder::build`）、[L2860-L2976](../../../crates/gateaegis-core/src/server.rs#L2860-L2976)（`reload_checked`）、[L4325-L4341](../../../crates/gateaegis-core/src/server.rs#L4325-L4341)（`run`）
  - [監査時点の README_ja.md](https://github.com/PyRin-c/gateaegis/blob/b16a8766921dc6ee4eb9c5fdbe040150003728de/README_ja.md#L26-L31)、[docs/operations/configuration_ja.md](../../operations/configuration_ja.md#L9-L20)
- **入力・適用条件**:
  1. Unix 環境で既存 `[[listeners]]` の `unix_bind` または `unix_mode` のみを変更してホットリロード（`gateaegis reload`／`SIGHUP`／`fleet`）を行う場合。
  2. `README_ja.md:28` または `docs/operations/configuration_ja.md` の一覧のみを参照してリロード可否を判断する場合。
- **期待と観測（コード・資料上の構造）**:
  - `reload_checked`（`server.rs:2860-2976`）は `[admin]`、`[server.audit_log]`、`[server.security_log]`、`[server.inference]` 起動時項目、起動時 `limits`／`graceful_shutdown_timeout_ms`、`[acme]` の初回導入、`[[listeners]]` の増減・`bind`・`protocol`・`enable_http3`・`socket_options`、`[[stream_listeners]]` の増減・`bind`・`protocol`・`socket_options` を明示拒否する。一方、`unix_bind` と `unix_mode` は `listener_topology` にも `reload_checked` の比較対象にも含まれておらず、`run`（L4326）での初回バインド後に再バインドする処理もない（`configuration_ja.md:16` には「起動時のソケット。変更は再起動で反映を確認」と記載されているが、他のソケット設定と異なりリロード拒否エラーにならない構造）。
  - また `README_ja.md:28` の「再起動必須の項目」には `[server.audit_log]`・`[server.security_log]`・`[server.inference]` 起動時項目・`socket_options`・`[[stream_listeners]]`・`--aegis-policy`・`unix_bind`/`unix_mode` が列挙されておらず、`docs/operations/configuration_ja.md` にも `[server.audit_log]`・`[server.security_log]`・`--aegis-policy`（いずれも個別文書 `security-logging_ja.md:18`・`aegis-guard_ja.md:16` では再起動必須と明記）への参照がない。
- **影響する利用者・マージや切替の判断**:
  - クライアント受信用 Unix ドメインソケット（`unix_bind`）や監査／セキュリティログ・Aegis Guard を利用し、ホットリロードで運用変更を行う管理者。
- **現実的な対応**:
  - `unix_bind`／`unix_mode` の変更時はホットリロードではなくプロセス再起動を行い、実ソケットのパスとパーミッションを確認する。また `README_ja.md` と `configuration_ja.md` の再起動必須項目一覧を `server.rs:2860-2976` および個別機能文書と揃える。

### OP-03: アクセスログのクエリ除去・Referer マスキングに関する設定辞書の旧記述とログ解析互換性

- **証拠区分**: **静的所見（コード・単体テスト定義・資料照合）**。
- **ソースパスと行・関数**:
  - [crates/gateaegis-core/src/access_log.rs](../../../crates/gateaegis-core/src/access_log.rs#L881-L893)（`log_path`・`log_referer`）、[L975-L1014](../../../crates/gateaegis-core/src/access_log.rs#L975-L1014)、[L1038-L1057](../../../crates/gateaegis-core/src/access_log.rs#L1038-L1057)
  - [docs/operations/configuration_ja.md](../../operations/configuration_ja.md#L90) 対 [docs/security-logging_ja.md](../../security-logging_ja.md#L46)
- **入力・適用条件**:
  - HTTP アクセスログ（`json`・`combined`・`custom` いずれかの形式）を有効にし、クエリ付き URI または `Referer` ヘッダー付き要求を記録する場合。
- **期待と観測（コード・資料上の構造）**:
  - 機密情報保護のため、`access_log.rs` は全形式で `request_uri`・`uri` から `?`／`#` 以降を除去し、非空の `Referer` を `[redacted]` に置換する。これは [docs/security-logging_ja.md](../../security-logging_ja.md#L46) に明記された **意図したセキュリティ仕様** である。
  - しかし [docs/operations/configuration_ja.md](../../operations/configuration_ja.md#L90) には「JSON/combined は元の URI（クエリを含む）を記録し得る。出力を限定する場合は `custom`」というセキュリティログ導入前の記述が残っており、実装および `security-logging_ja.md` と矛盾している。
- **影響する利用者・マージや切替の判断**:
  - `configuration_ja.md` を参照してログ設計を行う運用者、および nginx のアクセスログからクエリ引数や `Referer` を抽出している既存のログ解析・SIEM 基盤。
- **現実的な対応**:
  - `docs/operations/configuration_ja.md:90` の記載を「全形式でパスのみ（クエリ除去）・Referer は `[redacted]`」へ修正する。切替前に下流のログパーサー・監視ルールがクエリなし URI と `[redacted]` を正常処理できることを確認する。

### OP-04: `fleet watch --probe` の固定 `Host: localhost` 仕様の未記載と設定例・未一致 200 診断応答の注意点

- **証拠区分**: **静的所見（コード・設定例・資料照合）**。
- **ソースパスと行・関数**:
  - [crates/gateaegis/src/fleet.rs](../../../crates/gateaegis/src/fleet.rs#L473-L490)（`check_probe`）
  - [crates/gateaegis-core/src/handler.rs](../../../crates/gateaegis-core/src/handler.rs#L447-L470)（`DefaultHandler::render_direct`）
  - [docs/fleet-rollout_ja.md](../../fleet-rollout_ja.md#L25-L35)、[examples/operations/gateaegis.service.toml](../../../examples/operations/gateaegis.service.toml#L25-L37)、[examples/gateaegis.production.toml](../../../examples/gateaegis.production.toml#L224-L273)
- **入力・適用条件**:
  1. `gateaegis fleet watch` に任意の `--probe <IP:PORT>` オプションを指定してロールアウト後のローカル生存確認を行う場合。
  2. ネイティブ TOML（`examples/gateaegis.production.toml` 等の派生構成）で、特定ホストの一部のパスだけを定義し、ホスト別最終ルートや `host = "*"` フォールバックルートを定義しない場合。
- **期待と観測（コード・資料上の構造）**:
  - `fleet.rs:475-485` の `check_probe` は平文 TCP で接続し、`GET /healthz HTTP/1.1\r\nHost: localhost\r\n...` を固定送信してステータス `200`（16 KiB 以内）のみを判定するが、`docs/fleet-rollout_ja.md:34` には平文 HTTP 専用であることと `Host: localhost` が固定送信されることが書かれていない。そのため、`examples/operations/gateaegis.service.toml`（`host = "health.test"` のみ `/healthz` 200、`host = "*"` は 404）のような仮想ホスト限定ヘルス構成にそのまま `--probe 127.0.0.1:8080` を組み合わせると 404 となって配布失敗・ロールバックになる。
  - 逆に、ネイティブリスナーで `host = "*"` や各ホスト末尾の 404 ルートを省略すると（例: `examples/gateaegis.production.toml` の `https_edge` では `api.example.com` に `/healthz` と `/v1/` しかなく、同ホストの他パスや未知 Host の最終ルートがない）、未一致要求が `DefaultHandler` の **HTTP 200 診断 JSON** にフォールスルーする。ステータス 200 のみを見る監視や `--probe` ではルート未一致を検出できない。
  - なお `examples/gateaegis.production.toml:175, 250-273` の FastCGI 例はリモート TCP エンドポイント（`10.20.2.10:9000`）を想定しているため `verify_local_root` が既定 `false` になっているが、同ファイル内の `app_static` と同じローカル `root = "/srv/www/app"` を記載しているため、同一ホスト共有 root で PHP-FPM を使う場合は [docs/operations/README_ja.md](../../operations/README_ja.md#L20) のとおり `verify_local_root = true` と実行パスの限定を設定する必要がある。
- **影響する利用者・マージや切替の判断**:
  - `fleet watch --probe` を利用するクラスタ運用者、およびリファレンス設定例を基に本番 TOML を作成する利用者。
- **現実的な対応**:
  - `docs/fleet-rollout_ja.md` に「`--probe` は平文 HTTP リスナーへ `Host: localhost` で `GET /healthz` を送る」旨を追記し、プローブ対象リスナーには明示的な `host = "localhost"`（かつ `path_exact = "/healthz"`）の 200 ルートと `host = "*"` の 404 最終ルートを併用する。公開リスナーでも各ホストおよび未知ホストの最終 404 ルートを必須化し、監視は本文まで照合する。

### OP-05: `b16a876` で強化された Aegis Guard の内部遷移 `Unknown` 発生条件・`strict` 拒否条件・CLI 終了コードと再読込（CLI 実測済み）

- **証拠区分**: **実行観測済み（`b16a876` Linux debug CLI `9739e960...`＋nginx 1.30.9 `e531d16d...`）＋コード照合**。なお `aegis_guard.rs` と `docs/aegis-guard_ja.md` は整合しており、**製品不具合ではなく意図した Fail-Closed 仕様強化の運用条件** である（ワイルドカード `host = "*.example.com"` の 1 ラベル範囲はコード・資料の静的確認）。
- **ソースパスと行・関数**:
  - [crates/gateaegis-core/src/aegis_guard.rs](../../../crates/gateaegis-core/src/aegis_guard.rs#L86-L95)（`Host::new`）、[L760-L788](../../../crates/gateaegis-core/src/aegis_guard.rs#L760-L788)（`internal_route_transition` 判定）
  - [crates/gateaegis/src/main.rs](../../../crates/gateaegis/src/main.rs#L755-L772)（`run_reload`）、[L1101-L1122](../../../crates/gateaegis/src/main.rs#L1101-L1122)（`run_config_diff`）、[L1475-L1508](../../../crates/gateaegis/src/main.rs#L1475-L1508)（`run_check`）、[L1563-L1577](../../../crates/gateaegis/src/main.rs#L1563-L1577)（`run_server`）、[crates/gateaegis/src/fleet.rs](../../../crates/gateaegis/src/fleet.rs#L845-L851)
  - [docs/aegis-guard_ja.md](../../aegis-guard_ja.md#L20-L57)
- **① `Unknown`（`internal_route_transition`）の発生条件と、② `strict` 拒否条件の分離**:
  1. **`Unknown`（`internal_route_transition`）が発生する条件**:
     - スコープ要件側に、内部ルート遷移で効果が変わり得る制御（`required_auth`・`allowed_client_cidrs`・`require_verified_https`・`require_path_masking` のいずれか）が含まれ（`min_tls_version` や `require_mtls` のみでは発生しない）、**かつ**
     - ルート側に内部遷移経路があること。内部遷移経路は **ネイティブ／移行ルート共通の `error_pages`・`rewrite ... last`・`try_files`** に加え、`b16a876` で追加された **移行静的ルート（`route.nginx.is_some()` かつ `StaticFiles`）でディレクトリ `index` 再選択が起こり得る場合**（スコープが `path_prefix` または末尾 `/` 付き `path_exact`、あるいはルートに `alias`・`strip_prefix`・`rewrites` がある場合。これらがない単一ファイル `path_exact` では発生しない）である。
  2. **設定反映が拒否される条件と、CLI 終了コード／再読込挙動の区別**:
     - `mode = "observe"` および `mode = "enforce"` では `Unknown` が指摘（`findings`）に記録されるのみで、`allowed = true` として反映・起動・再読込は成功する（`Violation` がない場合）。**拒否されるのは `mode = "strict"` のときのみ** である。
     - **CLI 終了コードと稼働プロセスの再読込は別物**: オフライン検査の `check`・`config diff`、および初回起動 `run` がポリシー拒否で失敗した場合はプロセスが **終了コード `2`** で終了する。一方、稼働中のサーバーに対する再読込では **サーバープロセス自体は終了せず直前の有効世代（`generation`）を維持して稼働を継続** し、管理 IPC を呼んだ `gateaegis reload` クライアント側だけが **終了コード `2`** を返す（`SIGHUP` は非同期シグナルのためクライアント終了コードはなくサーバー側で世代を維持、`gateaegis fleet` はディスク設定を復元して **終了コード `1`** を返す）。
  3. **ワイルドカードの差（静的確認）**: 移行済み nginx ルートの `host = "*.example.com"` は多段ラベル（`a.b.example.com`）にも一致するが、Guard スコープの `host = "*.example.com"` は 1 ラベルのみ対象となる。
- **再現手順と実測結果（対照比較およびローカル再読込）**:
  - 専用一時領域 `$work` に `html/index.html`・`html/private/index.html`・`html/private/doc.txt` を置き、`server_name app.example.test; root html;` と `location /private/`・`location /` の双方に `allow 192.0.2.0/24; deny all;` を持つ `static.conf` を作成した。一時パス外枠付き `nginx -t`（終了 `0`）、`migrate nginx --strict static.conf -o migrated.toml`（終了 `0`）、ポリシーなしの `gateaegis check --config migrated.toml`（終了 `0`）を確認したうえで、`allowed_client_cidrs = ["192.0.2.0/24"]`・`trusted_proxy_cidrs = []` を要求するポリシーで対照測定を行った。

    ```sh
    "$ga" migrate nginx --strict "$work/static.conf" -o "$work/migrated.toml"
    "$ga" check --json --config "$work/migrated.toml" --aegis-policy "$work/pol-observe.toml"
    "$ga" check --json --config "$work/migrated.toml" --aegis-policy "$work/pol-enforce.toml"
    "$ga" check --json --config "$work/migrated.toml" --aegis-policy "$work/pol-strict-dir.toml"
    "$ga" check --json --config "$work/migrated.toml" --aegis-policy "$work/pol-strict-file.toml"
    ```

  - **観測結果一覧**:
    | 対象構成とスコープ | Guard モード | `check --json` 結果と終了コード | 観測された指摘（`findings`） |
    | --- | --- | --- | --- |
    | `migrated.toml` + `path_prefix = "/private/"` | `observe` | `allowed: true`、終了 **`0`** | `unknown`: `internal_route_transition` |
    | `migrated.toml` + `path_prefix = "/private/"` | `enforce` | `allowed: true`、終了 **`0`** | `unknown`: `internal_route_transition` |
    | `migrated.toml` + `path_prefix = "/private/"` | `strict` | `allowed: false`、終了 **`2`** | `unknown`: `internal_route_transition` |
    | 対照 1: 同じ `migrated.toml` + 単一ファイル `path_exact = "/private/doc.txt"` | `strict` | `allowed: true`、終了 **`0`** | なし（`[]`） |
    | 対照 2: ネイティブ静的ルート（`[routes.nginx]`・内部遷移なし）+ `path_prefix = "/private/"` | `strict` | `allowed: true`、終了 **`0`** | なし（`[]`） |
    | 対照 3: ネイティブ静的ルートに `try_files = ["$uri", "/index.html"]` を追加 + `path_prefix = "/private/"` | `strict` | `allowed: false`、終了 **`2`** | `unknown`: `internal_route_transition` |

  - さらに `config diff`（対照 2 → 移行設定、`pol-strict-dir.toml`）は終了 **`2`** で `introduced: [internal_route_transition]` を返し、`migrated.toml` での直接 `run` も終了 **`2`** で起動前に停止した。一方、対照 2（ローカル Unix 管理ソケット付き、`generation=1`）で起動中のサーバーに対しディスク上を移行設定へ差し替えて `gateaegis reload` を実行すると、**`reload` コマンドは終了 `2`（`configuration rejected by Aegis Guard`）を返しつつサーバーは停止せず `status: ok (generation=1)` を維持** し、続けて `SIGHUP` を送っても `generation=1` が維持され、正常なネイティブ設定へ戻して `reload`（終了 **`0`**）すると `generation=2` へ進んだ。
- **現実的な対応**:
  - 移行済み `[routes.nginx]` 静的ディレクトリに認証・ACL・パスマスキング等の Guard 要件を課す場合は、`observe`／`enforce` を使うか、内部再遷移を持たないネイティブ `static_files` ルートへ整理してから `strict` を適用する。また再読込拒否後にディスク上の設定を放置すると次回再起動で `run` が終了 `2` となるため、拒否時は直ちに正常設定ファイルを復元する。

### OP-06: HTTP 同一 `server` 内の複数証明書上書き（ダミー構成＋`nginx -t`・通常 `check` 合格の実証明書 2 組で実測済み）・リスナー単位 mTLS 境界・旧記録の混在

- **証拠区分**: **① 同一 `server` 複数証明書は `b16a876` CLI＋nginx 1.30.9 で実行観測済み（ダミー参照および使い捨て 2 種証明書の双方）**、**② リスナー単位 mTLS は設計仕様の静的確認**、**③ 旧台帳・JSON・fuzz 件数は資料静的照合**。
- **ソースパスと行・関数**:
  - [crates/gateaegis-core/src/migrate_nginx.rs](../../../crates/gateaegis-core/src/migrate_nginx.rs#L1576-L1584)、[L1791-L1827](../../../crates/gateaegis-core/src/migrate_nginx.rs#L1791-L1827)、[L1907-L1918](../../../crates/gateaegis-core/src/migrate_nginx.rs#L1907-L1918)
  - [crates/gateaegis-tls/src/lib.rs](../../../crates/gateaegis-tls/src/lib.rs#L897-L946)（`SniCertTable::insert`：異なる鍵アルゴリズムの同一ホスト複数証明書をサポート）
  - [SECURITY_ja.md](../../../SECURITY_ja.md#L9)、[SECURITY.md](../../../SECURITY.md#L9)、[fuzz/Cargo.toml](../../../fuzz/Cargo.toml#L19-L82)
- **① 同一 HTTP `server` 内の複数 `ssl_certificate` 上書き（再現手順・観測事実・限界）**:
  - **適用条件**: **同一の `server {}` ブロック内** に複数の `ssl_certificate`／`ssl_certificate_key` 組を記述した場合（別々の `server {}` ブロックなら各々 `nginx_cert_<N>` が出力される）。
  - **観測 A（ダミー参照による変換・構文確認）**: `b16a876` Linux debug CLI（`9739e960...`）で、同一 `server`（`server_name dual.example.test;`）に存在しないダミーパス 2 組（前半 `/nonexistent/first-ecdsa.{pem,key}`、後半 `/nonexistent/second-rsa.{pem,key}`）を書いた仮設定に `migrate nginx --strict` を実行すると、**終了 `0`**（標準エラーは `INFO` 2 件のみで `WARN`・`MANUAL` は 0 件）で `[[certificates]]` が後半 `second-rsa.*` の 1 組だけの TOML を生成した。`check --syntax-only` は終了 `0`、通常の `check` はダミーファイルの読込失敗（`os error 2`）で終了 `1` となった。
  - **観測 B（使い捨て実証明書 2 組による `nginx -t`・`migrate nginx --strict`・通常 `check` 全通過の確認）**: 専用一時領域 `$work`（`0700`）内で同一 SAN `DNS:dual.example.test` を持つ使い捨て自己署名証明書を 2 種類（ECDSA P-256 `certs/ecdsa.{pem,key}` と RSA 2048 `certs/rsa.{pem,key}`）と実在する `html/index.html` を生成し、ECDSA→RSA 順および RSA→ECDSA 順の 2 通りの `dual.conf` で検証した（検証直後に秘密鍵・証明書を含む `$work` 全体を削除済み）。

    ```sh
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout "$work/certs/ecdsa.key" -out "$work/certs/ecdsa.pem" -days 1 \
      -subj "/CN=dual.example.test" -addext "subjectAltName=DNS:dual.example.test"
    openssl req -x509 -newkey rsa:2048 -nodes \
      -keyout "$work/certs/rsa.key" -out "$work/certs/rsa.pem" -days 1 \
      -subj "/CN=dual.example.test" -addext "subjectAltName=DNS:dual.example.test"
    # dual.conf 同一 server 内に上記 2 組を記載し、一時パス外枠付きコピーで nginx -t を確認後:
    "$ga" migrate nginx --strict "$work/dual.conf" -o "$work/dual.toml"
    "$ga" check --config "$work/dual.toml"
    "$ga" tls inventory --config "$work/dual.toml" --json
    ```

  - **観測 B の結果**:
    1. ECDSA→RSA 順・RSA→ECDSA 順の **両方とも nginx 1.30.9 の `nginx -t`（終了 `0`）、`gateaegis migrate nginx --strict`（終了 `0`、`INFO` 2 件・`WARN` 0 件・`MANUAL` 0 件）、およびディスク上の証明書検証・署名検査を含む通常の `gateaegis check`（終了 `0`、`1 certificate(s)`）をすべて通過** した。
    2. 生成された `dual.toml` の `[[certificates]]` および `tls inventory --json` の登録数はどちらも **1 組のみ** で、ECDSA→RSA 順では後半の `certs/rsa.pem` のみ（`check` 時に `[WARN] [RSA_MIGRATION_KEY]` 出力）、RSA→ECDSA 順では後半の `certs/ecdsa.pem` のみが残った。すなわち **実在するデュアル証明書構成では `--strict` 変換から通常の事前検査（`check`）までエラーなく通過したまま片方の鍵種別が脱落する**。
  - **観測の限界**: 外部接続および実クライアントとの TLS ハンドシェイク通信は実施していない。
- **② リスナー単位 mTLS の設計境界（不具合ではなく移行設計上の制約）**:
  - `ssl_verify_client` 自体は未知の `server` 指令として `MANUAL` 診断が出るため（L1738）、`migrate nginx --strict` が mTLS 設定を無断で外して通過することはない（`ssl_client_certificate` のみを単独記述した非標準入力や非 strict 下書き出力でのみ L1907 で共有リスナーへ集約される）。
  - 一方、ネイティブ設定へ手動移植する際、GateAegis の `client_auth_trust_bundle` は **リスナー（ポート）全体の必須 mTLS** 仕様であるため、nginx で同一 443 ポート上に「公開サイト（mTLS なし）」と「管理・API サイト（mTLS 必須または `optional`）」を同居させている構成は単一リスナーへそのまま移植できない（また必須 mTLS リスナーでは ACME `tls-alpn-01` も併用不可、`config.rs:3549`）。
- **③ 資料・記録ファイルの保守上の注意**:
  - 初回台帳 4 ファイル（`directives.csv` 等）が `4e58451` 固定である点、同ディレクトリ内の `p2-migration-final-semantics.json` が修正前失敗の途中記録である点、および `SECURITY_ja.md:9`／`SECURITY.md:9` の fuzz ターゲット数表記が `11`（`fuzz/Cargo.toml` の実定義は `12`）である点は、いずれもランタイム動作には影響しないが、監査・運用参照時の誤読要因となる。
- **現実的な対応**:
  - 同一 `server` に複数証明書を持つ nginx 設定は、変換後に `[[certificates]]` へ不足する鍵種別のエントリを手動追記し、実証明書を配置した環境で通常の `gateaegis check` を通す。公開ホストと mTLS ホストが同一ポートを共有している場合はリスナー（IP またはポート）を分離し、`ssl_verify_client optional` 依存経路は元系に残す。

---

## 4. 運用ライフサイクルと機能領域別の利用条件点検（静的確認）

CLI 定義（[crates/gateaegis/src/main.rs](../../../crates/gateaegis/src/main.rs#L65-L450)）、設定検証（[config.rs](../../../crates/gateaegis-core/src/config.rs)）、ランタイム実装（[server.rs](../../../crates/gateaegis-core/src/server.rs)）と運用ドキュメント一式の照合結果は以下のとおりである。

### 4.1 問題なく整合している項目

- CLI の全サブコマンド・主要フラグ・終了コード契約（通常エラー `1`、Aegis Guard 拒否 `2`）は、`docs/config-inspection_ja.md`・`docs/aegis-guard_ja.md`・`docs/pqc-operations_ja.md`・`docs/security-logging_ja.md`・`docs/wasm-plugins.md`・`docs/fleet-rollout_ja.md` の記載と一致している。
- `explain request`・`config diff`・`migrate verify-nginx` がファイルシステム・TLS・上流接続を伴わない宣言的検査であること、および実リクエスト比較が別途必須であることも各ガイドに明記されている。
- リポジトリ直下および `docs/` 配下の既存 Markdown 59 ファイル内のローカル相対リンク 783 件にリンク切れは存在しない（0 件）。

### 4.2 ログ・プロセス監督・再読込・切戻しの利用条件

| 運用項目 | コードで確認した仕様（`b16a876`） | 日常運用・切替手順での必須条件 |
| --- | --- | --- |
| プロセス監督とシグナル | 単一プロセスの Tokio フォアグラウンド実行（systemd `Type=exec`）。Unix シグナルは `SIGHUP`（再読込）、`SIGTERM`／`SIGINT`（期限付きドレイン停止）。**nginx の `SIGUSR1`（ログ reopen）・`SIGUSR2`（バイナリ無停止更新）・`SIGQUIT` は非対応** | `kill -USR1` を送る既存の `logrotate` 設定を流用しない。バイナリ更新は LB 切り離しまたは別 bind の新プロセス並行起動で行う |
| ホットリロードと再起動必須の境界 | `server.rs:2860-2976` がリロード拒否する項目: ① `[admin]`、② `[server.audit_log]`・`[server.security_log]`、③ `[server.inference]` 起動時項目（有無・`max_in_flight`・`max_pending`・`ledger_path`・`quota_service`）、④ `[limits].{max_connections,max_handshakes,handshake_pool_threads}` と `[server].graceful_shutdown_timeout_ms`、⑤ 起動時未設定の `[acme]` 追加、⑥ `[[listeners]]` の増減・ID・`bind`・`protocol`・`enable_http3`・`socket_options`、⑦ `[[stream_listeners]]` の増減・ID・`bind`・`protocol`・`socket_options`。加えて ⑧ `--aegis-policy` と ⑨ `[[listeners]].unix_bind`／`unix_mode`（OP-02）も起動時固定 | `SIGHUP` 送達だけでは成否が判定できないため、原則 `gateaegis reload`（Admin IPC）と `gateaegis status` の世代番号＋実プローブ応答で確認する。リロード拒否で旧世代が維持された場合も、次回再起動時の起動失敗を防ぐためディスク上の設定ファイルを直ちに正常版へ戻す |
| ログ出力・回転・監査 Fail-Closed | ① HTTP アクセスログ: `stdout`（journald 推奨）、同期 `file`（`max_bytes`／`max_backups` 内部サイズ回転、外部 rename 併用不可）、`async_file`（`overflow = "drop_newest"` 必須、満杯時破棄）。全形式でクエリ除去・Referer `[redacted]`（OP-03）。② 管理監査ログ（`audit_log`）: HMAC-SHA-256 連鎖、**自動回転なし**、書込み不能時は管理変更操作と Guard 付きリロードを HTTP 503 `audit_unavailable` で中止。③ セキュリティイベント（`security_log`）: 有界 FIFO（満杯時破棄）＋サイズ回転。④ L4 `stream` ファイルログ: レコード毎の open+append（内部サイズ回転なし） | `audit_log` 利用時は容量枯渇前に停止・`verify-audit --checkpoint`・アーカイブを計画する（書込み失敗時はリロード自体が 503 で停止する）。`async_file` と `security_log` はドロップメトリクスを監視する |
| 旧生成 TOML の後方互換と切戻し | P1（`routes.nginx.static_representations`・`max_body_bytes`）および P2（`routes.sub_filter.include_html`・`maps` 生成順）はフィールド省略時に旧挙動を維持。同一リスナーでのネイティブルートと `routes.nginx` ルートの混在は `config.rs:2777` で検証拒否 | 再変換時は既存 TOML を切戻し用に別名保存し、`config diff` と通常 `check` を通す。長時間接続（SSE・WebSocket・gRPC・L4）は入口切戻し後も残るためドレインまたは再接続を監視する |

### 4.3 TLS・上流・キャッシュ・stream・特殊モジュールの利用条件

- **TLS・証明書・ACME**: Policy B により OS CA ストアを使わないため、**すべての HTTPS 上流（オリジンシールド・外部認証・リモート JWKS・推論補助サービス含む）・`https://` ACME・HTTPS OTLP で `trust_bundle` 明示が必須**。ネイティブ既定は TLS 1.3・`allow_rsa_signing = false`・`strict_sni = true`（未知 SNI 拒否、SNI/`Host` ポリシー跨ぎ不一致は `421`）。OCSP は静的 `ocsp_staple_file` 方式。
- **上流・転送ヘッダー・バッファ・LB**: 既定でプライベート／ループバック IP 宛上流を遮断するため内部網では `allowed_cidrs` 等が必須。入口で `server.trusted_proxies` 外の `Forwarded`／`X-Forwarded-*` を除去。`[server.proxy_buffers.<route-id>.{request,response}]` は明示 ID の通常 HTTP プロキシ専用（1 B〜64 MiB、プロセス全体 32 枠・128 MiB 共有、枠不足時 503、SSE／gRPC／Upgrade／推論ルート対象外）。HTTP/3 上流は送信 PROXY protocol・能動ヘルスチェック・Upgrade 非対応（`main.rs:84`）。`split_clients`（FNV-1a）や LB 方式は nginx とハッシュ・割当単位が異なる。
- **キャッシュ**: nginx の既存ディスクキャッシュは流用不可。`encrypt_l2_at_rest = true`（`examples/gateaegis.production.toml:201` 等）は **`l2_key_file`（32 バイト鍵）未指定だと再起動ごとに鍵が変わり L2 キャッシュが失効** する。分散パージ（`distributed_purge_dir`）は排他ロック対応の共有領域を要し、管理パージ JSON 上限 64 KiB、キャッシュ ID 変更や非標準ポートの旧版混在更新時は全ノードドレインとキャッシュ消去が必要。
- **L4 `stream`**: TCP／UDP、受信 TLS 終端と `ssl_preread`（1 ラベル SNI/ALPN）は排他。**L4 上流 TLS 再暗号化（`stream proxy_ssl`）・UDP `proxy_responses` 応答数制御・stream 変数展開は未提供**。WASM ストリームフックは TCP のみ対応。
- **CGI・メディア・WASM・Gateway API**: FastCGI は標準 CGI 変数を合成し、任意 `fastcgi_param` や配布 `include` は手動確認。MP4 疑似ストリーミング（`routes.media.mp4_pseudo_streaming`）は秒指定・単一ファイル約 42.67 MiB 上限で手動設定。WASM は本番で署名検証付き `plugin_store` を使い既定で共有キャッシュをバイパス（`read_request` のみ `cache_pure = true` 可）。Gateway API／xDS（`operator/`）は限定サブセットの別 Python コンポーネントであり、`Programmed=True` はデータプレーンのリロード完了を保証しない。

---

## 5. サイト類型別の移行判定と未確認事項

### 5.1 サイト類型別の移行可否・条件一覧

| サイト類型 | 移行判定 | 判断根拠と切替前の必須確認事項 |
| --- | --- | --- |
| ① 公開静的サイト・SPA・固定ヘルス応答（GET/HEAD、標準 MIME、`gzip_static`） | **移行候補**（事前確認付き） | 先行版実測で複数 `index` 再照合、末尾スラッシュ 301、MIME／`default_type`、条件付き GET（412/304）、本文上限の一致を確認済み。未知 Host・未一致パスの 404 ルート明示（200 診断 JSON 防止、OP-04）、`HEAD`+`Range`（200）や `405 Allow` 等の RFC 許容差、および認証・ACL・パスマスキング等を伴う Aegis Guard `strict` 適用時のみ内部再遷移条件（OP-05）を確認する |
| ② 単純な HTTP/HTTPS リバースプロキシ・REST API・SSE・WebSocket（固定上流・標準ヘッダー） | **移行候補**（事前確認付き） | 先行版実測でストリーミング転送、SSE 先頭バイト到達、リダイレクト置換、エラー透過／`proxy_intercept_errors` を確認済み。内部上流の `allowed_cidrs`、HTTPS 上流の `trust_bundle`、入口 `server.trusted_proxies`、上流期限（接続・ヘッダー・無通信・再試行総期限）、アクセスログのクエリ／Referer マスキング（OP-03）を事前確認する |
| ③ 複数仮想ホスト・限定的な `map`／CIDR `geo`／定数 `sub_filter`・明示バッファ付き有限アップロード | **事前確認必須**（個別検証後のみ候補） | P2 で `map` 優先順・後置 `hostnames`・`sub_filter_types` HTML 補完を確認済みだが、`volatile`・未対応変数・`hostnames`+正規表現併用は手動対象。同一 `server` 内の複数証明書の手動補完と同一ポート部分 mTLS 非対応（OP-06）、`proxy_buffers` 32 枠／128 MiB 共有上限、既存 TOML と再生成候補の `config diff`＋実応答比較が必須 |
| ④ PHP-FPM（FastCGI）・uWSGI・SCGI・Memcached・公開キャッシュ／動画配信（Range・MP4・`slice_size`）・gRPC | **事前確認必須**（ネイティブ設定での個別移植） | `fastcgi_params` include、`grpc_pass`、`mp4`、`slice`、動的 `gzip on` 等は自動変換されずネイティブ TOML 設計が必要。実アプリでの `PATH_INFO`・カスタム変数・共有 root 時の `verify_local_root`、キャッシュ再温めと `l2_key_file` 永続化、`Vary`・認証バイパス、MP4 42.67 MiB 上限、gRPC トレーラーと H2/H3 経路を実機確認する |
| ⑤ L4 TCP/UDP 単純中継・受信 TLS 終端・SNI/ALPN 事前読取パススルー | **事前確認必須**（`--strict` 自動判定への依存禁止） | ランタイム機能はあるが、`stream` 変換で未知指令が `WARN` となり `--strict` が停止しない構造（OP-01）があるため、元設定に `proxy_ssl`・`ssl_verify_client`・`proxy_responses` 等がないことを人手で棚卸しし、ネイティブ `[[stream_listeners]]`・証明書設定の `check` と長時間接続・UDP の切戻しを確認する |
| ⑥ L4 `stream proxy_ssl`（上流 TLS 再暗号化）、同一ポートでの公開＋mTLS 同居や `ssl_verify_client optional`、`map`/`geo` のリクエスト内動的再評価（`volatile` 必須）、一時ファイル退避前提の巨大バッファや `X-Accel-*` 制御 | **委譲・保留** | 等価なランタイム契約がないか、リスナー単位 TLS・トラフィック評価時点・メモリ上限の設計が異なるため、設定を削って移行せず元系（nginx）または専用構成に保持する |
| ⑦ メールプロキシ（`mail`）、WebDAV 書込み、SSI／`addition`、GeoIP/GeoIP2 DB、文字コード変換、`gunzip`、FLV、画像変換、XSLT、Perl／njs／OpenResty Lua、`load_module`（nginx 動的モジュール ABI）、`degradation` | **委譲・保留**（部分切替時は外部委譲） | [P2_scope_ja.md](../P2_scope_ja.md)・[nginx-p2_ja.md](../../operations/nginx-p2_ja.md) で外部委譲または非対応と整理された領域。対象ホスト／経路は既存 nginx または専用サービスに残し、分離可能な静的・標準 API 経路のみを段階切替候補とする |

### 5.2 未確認事項（本監査で実測していない範囲）

1. **`b16a876` バイナリでの全体テスト・比較ハーネス再実行**: 本担当では OP-05（Aegis Guard ポリシー検査・対照比較・ローカル再読込世代維持）と OP-06(1)（同一 `server` 複数証明書の `nginx -t`・`migrate nginx --strict`・通常 `check`）のみをローカル実測した。OP-01・OP-02 の実機挙動、および `3d99a01`（Aegis Guard 統合）〜`b16a876` 反映後の Rust テスト群・P0/P1/P2 比較ハーネス全体の再実行結果は、実行検証担当の結果と照合する必要がある。
2. **P2 通常 HTTP 併用（`mixed`）構成および外部依存構成の実機応答**: 保存済み P2 実応答比較（既存 19 要求＋後置 `hostnames` 8 要求）は単独構成のみであり、併用構成での HTTP 実応答、および外部 DB・スクリプト・動的モジュールを伴う nginx 実行比較は未実施。
3. **実バックエンド・本番監督環境での統合検証**: 実 PHP-FPM（WordPress 等）や uWSGI/SCGI 実アプリ、systemd `ProtectSystem=strict` 下での実サービス起動・ソケット運用、実ディスクでのログ回転と外部収集連携、実認証局での ACME 更新、実証明書 2 組を用いたデュアル証明書 TLS ネゴシエーションは未実施。
4. **高負荷・境界値・多プロトコル実機差分**: HTTP/2・HTTP/3・L4 `stream`（UDP セッション・長時間 TCP）の対 nginx 網羅比較、共有プロキシバッファ（32 枠・128 MiB）飽和時および 64 MiB 境界の実負荷挙動、24 時間以上のマルチホスト連続稼働は未確認である。
