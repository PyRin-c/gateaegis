# P2 の設定移行検証（修正前）

以下は修正前の記録。修正後の拒否・出力保護、残る照合・フィルターの差は [P2 最終独立受入](P2_final_ja.md) に記録した。HTTP `geo` の明示入力や変数用法の修正前の実応答は [補足の修正前実測](p2-migration-supplement_ja.md) を参照。

**特殊機能の代表 20 組は行番号付きで strict が拒否した。変数を使う 4 組は診断なしで誤受理した。** Windows の作業ベース `4431972f959ed4afc38db6607f5049a10db17c05` から独立ビルドした CLI に、単独と通常 HTTP を併用する版をそれぞれ入力した。P0/P1 の実機受入は前の報告に保持している。 [P2 の受入条件](README_ja.md#7-推奨する修正順と受入条件) · [P1 最終受入](P1_final_ja.md) · [全入力・出力の JSON](p2-migration-4431972.json)

## 判定と出力の保護

| 構成 | strict | 件数 |
| --- | --- | ---: |
| 通常静的配信、CIDR `geo`、静的上流の TCP `stream`、定数 `sub_filter` | 行番号付きの案内や通信上の警告があっても受理。通常変換と出力が一致 | 8 |
| 対応付けできない特殊機能 | 該当行を `MANUAL` として終了 1。新規出力なし。既存出力をバイト単位で保持 | 40 |
| `map` と `sub_filter` で未対応の変数の使い方 | 誤受理。終了 0 で新規作成し、既存出力も上書き | 8 |

全 56 構成で通常変換は終了 0 で下書きを書き、52 構成が GateAegis の `check` を通った。無警告や `check` 成功だけで元の処理が保持されたとは判定できない。リスナーを生成できない mail 単独と `load_module` 単独の 2 件、および変数で stream 上流を選ぶ GeoIP の 2 件では、通常変換も生成物の無効を `MANUAL` で通知し `check` は失敗した。通常 HTTP と併用した 28 構成では、正常系の `/control` の固定応答設定が下書きに残った。ループバック上流を持つ 6 構成では `WARN` で `127.0.0.1/32` のみに許可を絞った旨が出た。これは特殊機能の診断に含めていない。 [CLI の出力判定](../../crates/gateaegis/src/main.rs#L901)

## 機能別の結果と切替条件

括弧内は単独構成の主な診断行。併用構成の行番号と通常変換の TOML 抜粋も JSON に記録した。

| 機能 | 通常変換と strict の観測 | 代替または確認事項 |
| --- | --- | --- |
| SMTP・IMAP・POP3 | `auth_http` と各プロトコルを含む `mail` ブロック全体を手動対応として拒否（2 行）。内部ディレクティブごとの診断は出ない | メール認証とプロトコル処理は既存サービスに残す。TCP の透過転送は対照で設定変換を確認 |
| WebDAV 書込み | `dav_methods`、`create_full_put_path` を拒否（8–9 行） | 書込みと権限を扱う既存サービスへ委譲。静的配信の変換では置き換えられない |
| SSI | `ssi`、`ssi_types`、および `add_header` 中の `$date_local` を拒否（8–9 行）。`map` の参照は下記の誤受理 | SSI の組み立てが必要な経路は元系またはアプリ側で扱う |
| GeoIP DB HTTP / stream | HTTP の `geoip_country`、`geoip_city`、stream の `geoip_country`、変数で決める `map` と `proxy_pass`、HTTP ヘッダー内の `$geoip_country_code` を拒否。HTTP `map` 内の参照は下記の誤受理 | ネイティブの `geo` 対照で CIDR と値の変換を確認。DB 検索や更新を保持する場合は別の処理が必要 |
| charset 変換・gunzip | `charset`、`source_charset`、`charset_map`（3–5 行）、`gunzip` と `gunzip_buffers`（9–10 行）を拒否 | オリジンで必要な文字コードまたは圧縮表現を返す構成を検討。P1 の静的 gzip 選択や動的圧縮は別機能 |
| FLV・MP4 | `flv`（8 行）、`mp4` と `mp4_buffer_size`（8–9 行）を拒否 | ネイティブの `routes.media.mp4_pseudo_streaming = true` は `check` 成功。MP4 の動作や FLV の代替は今回未検証 |
| 画像・XSLT | `image_filter` とバッファ、`xml_entities` と `xslt_stylesheet` を拒否（各 8–9 行） | 変換済みコンテンツか変換サービスが必要 |
| Perl・njs・Lua・動的モジュール | `perl_modules`・`perl_require`・`perl_set`・`perl`、`js_import`・`js_set`・`js_content`、Lua のファイル指定、`load_module` をいずれも行番号付きで拒否 | 外部委譲か、必要な処理を Rust フックや GateAegis の WASM SDK に合わせて個別実装。nginx の ABI・スクリプト API の互換性は確認できない |
| 特殊フィルター | `add_before_body`・`addition_types`（8–9 行）と `sub_filter_last_modified`（9 行）を拒否。定数 `sub_filter` の検索、置換、`once`、対象型は出力に残る | 定数の設定移行までを対照にした。動的な検索パターンと未対応の置換変数は下記の誤受理 |

ネイティブ代替の確認は設定とコードの確認に限定した。リポジトリには TCP 中継、CIDR・map、MP4 シークの既存動作試験がある。 [TCP 中継試験](../../crates/gateaegis-core/tests/stream_proxy.rs) · [CIDR・map 試験](../../crates/gateaegis-core/tests/traffic_sticky_admin_srv.rs) · [MP4 シーク試験](../../crates/gateaegis-core/tests/video_streaming_cmcd_mp4_and_moq.rs#L586) · [本文置換](../../crates/gateaegis-core/src/compression.rs#L551) · [Rust フック](../../crates/gateaegis-core/src/handler.rs#L102) · [WASM の実行モデル](../wasm-plugins.md)

## strict が誤受理する再現例

次の 4 組はそれぞれ単独・通常 HTTP 併用で再現した。すべて構成検査を通った下書きと同じ内容が strict でも書き出された。

| `--case` | 入力の要点 | 生成物と実装上の差 |
| --- | --- | --- |
| `ssi-map-variable` | `map $date_local $p2_date { default $date_local; }` | `source` と既定値に `$date_local` がそのまま入る。SSI の時刻変数を得る処理はない |
| `geoip-map-variable` | `map $geoip_country_code $p2_country { default unknown; JP asia; }` | `source` に `$geoip_country_code` が入るが国コードを解決できない。GeoIP モジュールが変数を登録する前提の入力で、DB ファイル自体の拒否とは別の検査 |
| `sub-filter-dynamic-pattern` | `sub_filter '$host' 'replacement';` | `pattern = "$host"` が生成され、GateAegis は `$host` の文字列を検索する。nginx は検索値をリクエストごとに評価する |
| `sub-filter-unsupported-replacement` | `sub_filter 'before' '$date_gmt';` | `replacement = "$date_gmt"` が生成される。置換側は変数展開に進むものの、未定義の SSI 変数はリテラルのまま残る |

`add_header` には既存の変数チェックがあり、同じ SSI・GeoIP 変数の直接参照を正しく拒否した。`map` の入力・値と `sub_filter` の引数には等価性の検査が届いていない。nginx 側は `ngx_http_map_module.c:120,137` と `ngx_http_sub_filter_module.c:218,456` で値を実行時評価する。今回の実測は診断と出力ファイルまでで、リクエスト本文やヘッダーへの現れ方はコードで照合した。専用 DB や追加モジュールに依存するサイトと、この 4 組に該当する設定は切替判定を保留する根拠がある。 [ヘッダーの検査](../../crates/gateaegis-core/src/migrate_nginx.rs#L633) · [`map` 変換](../../crates/gateaegis-core/src/migrate_nginx.rs#L1122) · [`map` の評価](../../crates/gateaegis-core/src/traffic.rs#L305) · [`sub_filter` 変換](../../crates/gateaegis-core/src/migrate_nginx.rs#L2431) · [検索と置換の評価](../../crates/gateaegis-core/src/compression.rs#L1069) · [未定義変数](../../crates/gateaegis-core/src/acl.rs#L519)

## nginx で未検証の範囲

nginx ソースは `.cache/nginx-review/nginx-1.30.9` の配布版を使用した。`src/core/nginx.h:13` で版を確認し、ディレクティブと変数は当初の台帳から該当するコマンド表・変数表へ照合した。SSI と charset は `auto/options:60,65` の既定構成。mail、DAV、HTTP / stream GeoIP、gunzip、FLV・MP4、画像、XSLT、Perl、addition、sub は `auto/options` のオプションに依存する。njs と Lua は配布ソース外。`load_module` の参照先は仮の名前で、モジュールの構築・ロードや外部スクリプトの実行をしていない。**nginx の構文検証は 0 件**。外部ファイルを必要とする入力の受理、CLI の受理後の HTTP・メール・stream 動作、実サイトでの代替の同等性は未確認。 [ディレクティブ台帳](directives.csv) · [変数台帳](variables.csv)

## 再実行

E: の専用領域に `CARGO_TARGET_DIR`、`TMP`、`TEMP` を置き、`CARGO_INCREMENTAL=0`、`CARGO_PROFILE_DEV_DEBUG=0` で `cargo build -p gateaegis --locked -j 2` を実行した。Windows 用 CLI の SHA-256 は `c0c87a2a48fac10bc93607c7ad3ad68e114c9f57e77a484044a7d7317cea3d97`。ターゲットの論理ファイル合計は 1,126,460,083 バイトで、そのうち検証に使った exe は 55,563,776 バイト。既存のターゲットや WSL/Docker は使用していない。

Python 3.11 以降を使用する。次の `$cli` と `$tmpDir` には独立ビルドの exe と専用一時領域を指定する。全件は現版で終了 1 を返し、JSON には誤受理 8 件が残る。比較を再実行して同一バイト列になり、`mail` と既存機能の対照だけに絞った実行は終了 0 を確認した。

```powershell
$harness = 'docs/nginx-compatibility/compare_p2.py'
python -B $harness $cli --work-dir $tmpDir --output (Join-Path $tmpDir 'p2-migration-replay.json')
python -B $harness $cli --work-dir $tmpDir --case ssi-map-variable --case geoip-map-variable --case sub-filter-dynamic-pattern --case sub-filter-unsupported-replacement --output (Join-Path $tmpDir 'p2-migration-repro.json')
python -B $harness $cli --work-dir $tmpDir --case mail --case cidr-geo-control --case stream-control --case sub-filter-literal-control
```

出力の `expected_manual_sites` と `observed_manual_sites` は対象設定の行番号とディレクティブ名。`strict_new` と `strict_existing` に診断と終了コード、`strict_created_new` と `strict_retained_existing` にファイル検査の結果がある。 [比較ハーネス](compare_p2.py) · [最終 JSON](p2-migration-4431972.json)
