# GateAegis nginx 代替性 最終実機比較・動的監査報告

- **監査対象**: PR #21 HEAD `b16a8766921dc6ee4eb9c5fdbe040150003728de`
- **比較基準**: 初回監査 `4e58451a2769145b2e9f03eaa967aa78419332be`（[README_ja.md](../README_ja.md)）、[P0 受入](../P0_slash_acceptance_ja.md)、[P1 最終受入](../P1_final_ja.md)、[P2 最終受入](../P2_final_ja.md)、および同ディレクトリの静的コード監査（[code_ja.md](code_ja.md)）・運用台帳監査（[operations_ja.md](operations_ja.md)）
- **軽量証拠・再現スクリプト**: [runtime-summary.json](runtime-summary.json) · [runtime-repro.py](runtime-repro.py)

---

## エグゼクティブサマリー（実機比較に基づく総合判断）

1. **過去証跡との世代峻別と `b16a876` 既存回帰スイートの完全通過（実証）**
   リポジトリ内の既存 CSV・JSON はすべて `b16a876` より前の複数世代スナップショットで採取された記録である（[operations_ja.md 第 1 節](operations_ja.md#保存済み証拠のスナップショットと-git-コミットの対応) と同一基準）。特に **P2 の先行実測 JSON 群はコミット `16f6475` で収録されたものの、計測バイナリ自体はすべて `4431972` ベースの作業ツリースナップショット（`21dcf8d2...`、最終版 `p2-migration-hostnames-acceptance.json` も `d355f809...` で、Aegis Guard 等を統合した `3d99a01` や `967689e` より前）** で採取された記録である。今回、Windows Git の `b16a876` から `git archive` で固定ソースを WSL Ubuntu 24.04 の新規専用一時領域へ展開して単回ビルドし、ループバック限定で nginx OSS 1.30.9 と独立に再比較した。結果として、**凍結 48 件（46 一致＋RFC 意図差 2 件、LF SHA-256 完全一致）・SIGHUP 更新/拒否/復元・P0 ガード 8/8・P1 契約 91/91・双方向バッファ 52/52・P0 主要 5 スイート・旧 P0/P2 TOML 後方互換・P2 計 102 構成（30 受理・72 strict 拒否＆出力保護・単独正例 27/27 実応答一致）のすべてで後退 0 件** を実測確認した。`b16a876` の追加変更（移行静的ディレクトリの Aegis Guard `internal_route_transition` `Unknown`／`strict` 終了コード `2`、および末尾ドット・大小文字混在 `server_name` 正規化）も期待どおり動作した。
2. **運用切り戻し・追加プローブで実証した重要所見（`RT-01`〜`RT-05`）**
   既存の機能回帰ハーネス外の実運用・境界プローブにおいて、以下の **5 件の実機所見（すべて実証）** を確認した。
   - **`RT-01`（`OP-01` 変換・出力ファイル実証）**: `stream` の `server`／`upstream` 内未対応指令（`ssl_verify_client`、`proxy_ssl`、`proxy_responses`、`zone` 等）および `hash` キー指定が、`nginx -t` 合格構成に対して `[WARN]` のみ（`[MANUAL]` 0 件）で `migrate nginx --strict`（終了 `0`）と `gateaegis check`（終了 `0`）を通過し、**既存の出力先 TOML を上書きしたうえで生成 TOML から L4 mTLS・上流 TLS・UDP 応答数制限・ハッシュキー設定を欠落させる**（`stream` 直下の未知指令のみ `[MANUAL]` で停止。なお当該生成 TOML での OS 上の L4 TLS/UDP 実通信は未実施）。
   - **`RT-02`（`OP-02` 実証）**: `[[listeners]].unix_bind`／`unix_mode` の変更・削除・後から追加に対し、`gateaegis reload`（Admin IPC）も `SIGHUP` も終了 `0` で世代番号（`1 → 2 → 3`）を進めるが、**実際の待受ソケットは一切更新されない**（新ソケット未作成・旧ソケットが旧パーミッション `0660` のまま新世代の応答を返し続ける）。
   - **`RT-03`（`OP-04` 実証）**: `gateaegis fleet watch --probe` が平文 `GET /healthz`・`Host: localhost` を固定送信するため、`examples/operations/gateaegis.service.toml` 相当（`host = "health.test"`＋`*` 404）では **正常ノードでも 404 となって配布失敗・自動ロールバック** が発生し、逆に `*` 404 ルートを欠く設定では未一致フォールスルーの **HTTP 200 診断 JSON を正常ヘルスと誤認して配布コミット** する。
   - **`RT-04`（運用リハーサル実測で新規特定）**: 未変更の `scripts/operations_rehearsal.py` が HTTP・HTTPS ともに `b16a876` で失敗終了する。原因はサーバー本体の世代維持・競合耐性の破綻ではなく、① `AdminClient::reload_with_preconditions`（`admin.rs:1289-1312`）が管理ソケット `/reload` の HTTP 422 応答本文を破棄して `admin API returned HTTP 422` のみ出力すること、② `run_server`（`main.rs:1671-1676`）が起動時ポート競合を `reason="io"` のみに丸めることにより、**元の 2 つの失敗原因（再起動必須設定変更／ポート bind 競合）を CLI 出力から特定する能力が低下し、ハーネス期待値と乖離したこと** である。隔離コピーで当該 2 箇所の文字列判定のみ緩和すると、**HTTP・HTTPS（TLS 1.3 + mTLS + 厳格 SNI）各モードで両製品合計 2,880 要求（GateAegis 1,080＋nginx 1,800）・両モード合算 5,760 要求（GateAegis 2,160＋nginx 3,600）・6 段階の切替／切戻し・SSE 継続・FD 回収が失敗 0 で完走** した。
   - **`RT-05`（独立プローブで新規特定）**: ① `split_clients "${arg_uid}"` 等の未対応変数入力が `--strict` と `check` を **診断 0 件で通過し、実行時にリテラル `"${arg_uid}"` をハッシュして全要求（12/12）を単一バケットへ縮退** させる（nginx は 6:6 分散）。② `sub_filter` で本文長が変わるルートへの `HEAD` 要求がフィルター判定を短絡（`compression.rs:599-602`）し、`GET`（52 B・`ETag` なし）と異なる **変換前の `Content-Length: 18` と強い `ETag`** を返す。
3. **マージ・切替判断**: PR #21（`b16a876`）は P0〜P2 の対象範囲で安定した実測結果を示しておりマージ候補として妥当であるが、既存 nginx の一括自動置換は不可である。L4 `stream`、`unix_bind`、`fleet watch --probe`、`split_clients`、`sub_filter`（`HEAD` 検証子を伴う経路）、および [code_ja.md](code_ja.md) の該当構文を使うサイトは、後述の運用ガードまたは修正を適用したうえで段階切替する必要がある。

---

## 1. 実測環境・単回ビルド証明とバイナリハッシュ

Windows Git で対象コミットを照合し、`git archive` の生ストリームを WSL Ubuntu 24.04 の新規専用一時領域へ展開して SHA-256 を双方で一致確認した。指定条件で `gateaegis` を **1 回のみビルド** し、全試験で同一の専用 `target` バイナリを再利用した。通信はすべて `127.0.0.1` ループバックおよび一時ディレクトリ内の Unix ドメインソケット（`AF_UNIX`）に限定した。

| 項目 | 実測値・ハッシュ |
| --- | --- |
| 対象コミット（Windows Git `HEAD`） | `b16a8766921dc6ee4eb9c5fdbe040150003728de` |
| `git archive --format=tar b16a876...` | SHA-256 `f83caa36693fb3352060bf64d3c753885ddd707ae9cd630de7ec30b64e5508aa`（18,104,320 B） |
| OS / カーネル / ツールチェーン | Ubuntu 24.04 x86_64（WSL2 Linux 6.18.58.1） · `rustc 1.100.1 (20ddd0171 2026-11-25)` · Python 3.12.3 · OpenSSL 3.0.13 |
| 単回ビルドコマンド | `CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 cargo build --locked -p gateaegis -j 2` |
| ビルド済み `gateaegis`（Linux x86_64） | `gateaegis 0.1.0-alpha.1` · SHA-256 `9739e960b2158b57b6bd783b3c095d23e40db371948c825a3b214c7d5fcaf9bf` |
| 対照 `nginx`（参照のみ・読取専用） | `nginx/1.30.9`（`.cache/nginx-review/nginx/usr/sbin/nginx`） · SHA-256 `e531d16d9633f0fe7c8915d490a9c7cebc3521227d407d4eb1580ff39a4a3ae0` |
| `nginx -V` 主要組込みモジュール | `--with-http_ssl_module` `--with-http_v2_module` `--with-http_v3_module` `--with-http_sub_module` `--with-http_gzip_static_module` `--with-http_auth_request_module` `--with-http_realip_module` `--with-http_mp4_module` `--with-http_flv_module` `--with-http_dav_module` `--with-http_addition_module` `--with-http_gunzip_module` `--with-http_slice_module` `--with-mail` `--with-mail_ssl_module` `--with-stream` `--with-stream_realip_module` `--with-stream_ssl_module` `--with-stream_ssl_preread_module`（GeoIP / image_filter / xslt / perl / degradation / njs / Lua は非組込み） |

---

## 2. P0・P1・旧 TOML 後方互換・`b16a876` 追加変更の再実測

**集計原則**: `migrate nginx --strict` が `[MANUAL]` 診断を出して出力を抑止したケースは「安全な移行拒否（出力保護）」として分離し、**実応答一致には一切算入しない**。またセキュリティ境界や RFC 9110 準拠のための意図した応答差も一致数とは区別する。

| 比較スイート（ハーネス） | 設定受理 / strict 拒否（出力保護） | 実応答の一致・意図差・拒否除外の内訳（`b16a876` 実測） | 先行記録（`4e58451` / P0 / P1 最終スナップショット `cf45063b`）との差 |
| --- | --- | --- | --- |
| 凍結 48 件 + SIGHUP 試験（[compare_p1.py](../compare_p1.py) / [compare.py](../compare.py)） | 1 構成受理 / 0 拒否 | **46 要求一致、RFC 意図差 2 要求**（`head-range`: nginx `206` 対 GateAegis `200`、`static-post`: GateAegis が `Allow: GET, HEAD` 付与）、不一致 0。SIGHUP 更新・破損 TOML 拒否・bind 変更拒否・原設定復元すべて成功 | 初回 `4e58451`（24 一致）→ P0 `ac02889d`（40 一致）→ P1 最終 `cf45063b`（46 一致）。出力 CSV の LF SHA-256 `6bfccbc6...` は P1/P2 先行記録と **バイト単位で完全一致** |
| P0 信頼境界・TLS・スラッシュガード（[compare_p0_design.py](../compare_p0_design.py)） | 4 構成受理 / 3 構成 strict 拒否（HTTPS 有効 DNS 名欠落 3 件で出力保護） | **ガード 8/8 成立**。未信頼 `X-Forwarded-*`/`X-Real-IP` 除去、信頼済みプロキシでの nginx `real_ip` 一致、HTTP `_` と HTTPS `cert.test` SNI 分離、ACL 403 / Basic 401 先行、`error_page 404 /public` → `301 /public/`（上流到達 0）を確認 | P0 最終・P1 最終から **後退 0** |
| P1 移行 7 構成・ネイティブ 4 構成・91 契約（[compare_p1.py](../compare_p1.py)） | 6 構成受理 / 1 構成 strict 拒否（`transport` のバッファ・期限 7 指令を行番号付き拒否・既存出力保持） | **契約 91/91 成立**。静的 66 要求×3 構成（既定・明示 `types`・`gzip_static`）は各 **58 一致・RFC 9110 前提条件等の意図差 8**（非合算）。本文上限は既定 **12/12**・全体明示 **6/6**・階層継承 **12/12** 一致。拒否された `transport` は移行後応答未測定（一致に不算入） | `--compare-reference p1-final.json` による自動回帰判定 **0 件** |
| P1 ルート別双方向バッファ + `p0-body-size`（[compare_p1_buffers.py](../compare_p1_buffers.py)） | ネイティブ 1 + 移行後手動追記 1 + `body-size` 1 受理 | **52/52 判定成立**（ネイティブ 24/24、移行 28/28: 16 KiB 境界、超過 413/502、期限 408/504、未設定経路と SSE の即時先頭バイト到達、切断後復旧と `origin_active_after = 0`）。`p0-body-size` の 2 MiB+1 チャンク POST は nginx 即時 `return 200` に対し GateAegis `413`（未知長本文の上限内事前読取による意図差、一致に不算入） | P1 最終から **後退 0** |
| P0 追加 31 構成（[compare_p0.py](../compare_p0.py)） | 16 構成受理 / 15 構成 strict 拒否（全拒否で新規出力なし・既存出力保持） | **11 構成で実応答一致**（TCP `stream` エコー 1 件を含む）、**意図差 1 構成**（未信頼 XFF 除去）、構文確認のみ 4 構成（`proxy-root`・`spa`・`cache-path` は下記補足で実応答一致、`body-size` は上記バッファ試験で実測） | `p0-p1-final.json` と全 31 ケースの判定・比較結果が **完全一致（差分 0）** |
| P0 補足 11 構成（[compare_p0_followup.py](../compare_p0_followup.py)） | 8 構成受理 / 3 構成 strict 拒否（出力保護） | **8 構成すべて実応答一致**（内部転送時の変数、継承・空文字 `proxy_set_header` クリア、クエリ・定数ヘッダー付き `error_page`、`_` と既定サーバー、`proxy-root`、`spa`、`cache-path`） | `p0-followup-p1-final.json` と **差分 0** |
| P0 重点 6 構成（[compare_p0_final.py](../compare_p0_final.py)） | 4 構成受理 / 2 構成 strict 拒否（暗黙 `root` を行番号付き `MANUAL` 拒否・出力保護） | **4 構成すべて実応答一致**（明示 `root`、`error_page` 定数/クエリ `always` ヘッダー、転送先 `return 302` 優先） | `p0-targets-p1-final.json` と **差分 0** |
| P0 リダイレクト 66 要求 / 末尾スラッシュ 7 要求（[compare_p0_redirect_matrix.py](../compare_p0_redirect_matrix.py) / [compare_p0_slash_error.py](../compare_p0_slash_error.py)） | 各 1 構成受理 | **66/66 要求一致** および **7/7 要求一致**（両製品とも全 7 件で上流 TCP 接続数 0・上流 HTTP 要求数 0） | P0 受入・P1 最終から **後退 0** |
| 保全済み旧 P0 TOML / P2 ネイティブ TOML 後方互換（独立検証） | 既存 TOML 2 種を無編集で読込・`check` 合格 | [p1-old-toml-final.json](../p1-old-toml-final.json) 保存の P0 生成 TOML を `b16a876` で起動し、静的 4 要求（`text/plain; charset=utf-8`・`.gz` 選択・`Vary`・`application/octet-stream`）と本文上限 8 要求（10 MiB 維持・超過チャンク 413）が P1 最終記録と **12/12 完全一致**、TOML バイト列不変。P2 ネイティブ TOML（`include_html` なし・記述順 regex・大小区別リテラル）も **3/3 要求で従来動作維持** | 後方互換の **後退 0** |
| `b16a876` 追加変更の動的確認（[runtime-repro.py](runtime-repro.py)） | 2 構成とも `migrate nginx --strict` 受理 | ① 末尾ドット付き `server_name app.test.;`＋認証付き静的ディレクトリ `/protected/` に対し、`gateaegis check --aegis-policy` が `enforce` で `(Unknown, "internal_route_transition")` を報告し、`strict` で **終了コード `2` で拒否**。② 同一 `server` 内の `server_name special.test special.test. SPECIAL.TEST;` が重複コンテキスト誤エラーを起こさず `check` 合格し、ドット有無の両 `Host` で nginx と同じ `200` 本文を返却 | `b16a876` の修正意図を **実機で実証** |

---

## 3. P2 計 102 構成（当初 56・補足 20・related 12・semantics 12・後置 `hostnames` 2）の再実測

[compare_p2.py](../compare_p2.py) および [p2-migration-supplement.py](../p2-migration-supplement.py) の全 5 スイート（単独 `single` 51 構成＋通常 HTTP 併用 `mixed` 51 構成＝**計 102 構成**）を `b16a876` と nginx 1.30.9 の双方で再実行した。比較対象の先行記録（[p2-migration-acceptance.json](../p2-migration-acceptance.json)・[p2-migration-hostnames-acceptance.json](../p2-migration-hostnames-acceptance.json)）はコミット `16f6475` に収録されているが、実行されたバイナリ自体は `4431972` 派生作業ツリースナップショット（既存 100 構成が `21dcf8d2...`、後置 `hostnames` 修正版が `d355f809...`）である（なお `p2-migration-final-semantics.json` は意味修正前の失敗 8 件を残した途中スナップショット `e63b7c40...` のため最新基準には用いない）。

| P2 スイート | 構成数 | `nginx -t` 合格 | GateAegis `--strict` 受理 | `--strict` 拒否・出力保護 | 実応答一致（単独正例） | 拒否構成の nginx 単独応答（一致不算入） | 先行記録（`16f6475` 収録・`4431972` 派生 `21dcf8d2` / `d355f809`）との差分 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 当初 56 構成（`compare_p2.py`） | 56 | 未実施（外部 DB/モジュール例を含むテキスト移行検査） | **8** | **48**（新規作成 0・既存バイト保持 48/48） | 未測定（ネイティブ MP4 `check` 終了 0 を確認） | 0 | **差分 0**（通常変換で無効下書きとなる 4 件も従来どおり `check` で拒否） |
| 補足 20 構成（既定 `FIXTURES`） | 20 | **20 / 20** | **8** | **12**（出力保護 12/12） | **7 / 7 要求一致**（status・Content-Type・body） | 10 要求（除外） | **差分 0** |
| 評価順・変数 12 構成（`--related`） | 12 | **12 / 12** | **4** | **8**（出力保護 8/8） | **3 / 3 要求一致** | 4 要求（除外） | **差分 0** |
| MIME・`map` 優先順・`volatile` 12 構成（`--semantics`） | 12 | **12 / 12** | **8** | **4**（`volatile` 4 件を行番号付き拒否・出力保護 4/4） | **9 / 9 要求一致**（`sub_filter_types` HTML 補完、ASCII 大小無視、完全一致優先、最長マスク一致） | 3 要求（除外） | **差分 0** |
| 後置 `hostnames` 2 構成（`--case map-hostnames-after-entry`） | 2 | **2 / 2** | **2** | **0** | **8 / 8 要求一致**（`example.test` / `example.test.` が `other`、`.example.test` / `.example.test.` が `early`、`a.nested.example.test` / 同末尾 `.` が `later`、末尾 `..` 2 件が `other`） | 0 | **差分 0**（`d355f809` の回帰解消を維持） |
| **合計** | **102** | **46 / 46** | **30** | **72（出力保護 72/72）** | **27 / 27 要求一致** | **17 要求（一致に不算入）** | **全 102 構成で後退・診断変化 0** |

- **追加の `map` `hostnames` 境界プローブ（問題なし・実証）**: 変換器の正規表現生成（[migrate_nginx.rs](../../../crates/gateaegis-core/src/migrate_nginx.rs#L4241-L4298)）に対し、① `hostnames;` 後のエスケープ付き `\.example.test`（4 要求）、② `hostnames;` 前の末尾ドット付きキー `example.test.`（`example.test` / `example.test.` / `example.test..` の 3 要求）、③ 末尾ワイルドカード `mail.*` に対する末尾ドット入力（`mail.example` / `mail.example.` / `mail.example..` / `mail.` / `mail..` の 5 要求）を追加で実機対照した結果、**計 12/12 要求すべてで nginx 1.30.9 と GateAegis `b16a876` の応答本文が完全一致** した（問題なし）。

---

## 4. 段階移行リハーサル（HTTP / HTTPS 切り戻し）の実測結果

[scripts/operations_rehearsal.py](../../../scripts/operations_rehearsal.py)（`--cycles 40 --p1-examples`、平文 HTTP および `--https` TLS 1.3 + クライアント証明書 mTLS）を実行した結果、**未変更のスクリプトは HTTP・HTTPS ともに段階 3（`candidate_b`、両製品合計 1,440 要求完了直後）の起動時限定項目リロード検査（L749）で終了コード 1 となった**。さらにそこを通過させてもポート競合起動検査（L782-L784）で終了コード 1 となる（原因詳細は後述 **`RT-04`**）。

リポジトリ内の元スクリプトには一切触れず、専用一時領域内のコピー（`$STAGE/work/ops_rehearsal_adapted.py`）に以下の差分のみを適用して後続フェーズの動作を確認した。

```diff
--- a/scripts/operations_rehearsal.py
+++ b/ops_rehearsal_adapted.py
@@ -29,7 +29,7 @@
 LOCAL = "127.0.0.1"
-EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "operations"
+EXAMPLES = Path("$STAGE/src") / "examples" / "operations"
 EVENTS = b"data: one\n\ndata: two\n\n"
@@ -746,7 +746,7 @@
         rejection = command([args.gateaegis, "reload", "--config", config.name], cwd,
                             expected_success=False)
-        require("restart required" in rejection and generation(args.gateaegis, cwd)[0] == candidate_generation,
+        require(("restart required" in rejection or "HTTP 422" in rejection) and generation(args.gateaegis, cwd)[0] == candidate_generation,
                 "startup-only setting did not preserve the active generation")
         report["startup_only_reload"] = "rejected by Admin IPC"
@@ -779,9 +779,8 @@
         collision = original.replace('path = "./admin.sock"', 'path = "./collision.sock"')
         (cwd / "collision.toml").write_text(collision, encoding="utf-8")
         command([*check, "collision.toml"], cwd)
-        report["bind_collision"] = "rejected" if "Address already in use" in command(
-            [args.gateaegis, "run", "--config", "collision.toml"], cwd, expected_success=False
-        ) else "unexpected failure"
+        col_out = command([args.gateaegis, "run", "--config", "collision.toml"], cwd, expected_success=False)
+        report["bind_collision"] = "rejected" if ("Address already in use" in col_out or "failed to start GateAegis listeners" in col_out) else "unexpected failure"
         require(report["bind_collision"] == "rejected", "missing bind-conflict diagnostic")
```

> **注意（一時調整によるエラー原因特定能力の低下）**: 上記の一時調整は非ゼロ終了・稼働世代維持（`generation=2`）・既存リスナー継続は検証するが、CLI 側の出力文字列が汎用化されたため、**① リロード拒否がまさに再起動必須項目変更（`restart required`）によるものか他の設定検証エラーか、② 起動拒否がまさにポート競合（`Address already in use`）によるものかソケットパス長超過・権限不足等の別 I/O 失敗かという、元の 2 つのエラー原因を CLI 出力だけで特定する能力は低下している**（このため `RT-04` では管理 Unix ソケットの生 HTTP 422 JSON 応答を別途採取して原因を特定した）。

一時調整コピーでは、**HTTP・HTTPS ともに全 6 段階・各モード両製品合計 2,880 要求（GateAegis 1,080 要求＋nginx 1,800 要求）、HTTP・HTTPS 両モード合算 5,760 要求（GateAegis 2,160 要求＋nginx 3,600 要求の合計）および付帯検査がすべて失敗 0 で完走** した。

| 段階（配分: GateAegis / nginx） | GateAegis 世代 | HTTP p95 / p99 ms（GateAegis） | HTTP p95 / p99 ms（nginx） | HTTPS p95 / p99 ms（GateAegis） | HTTPS p95 / p99 ms（nginx） | 契約不一致 / 5xx |
| --- | :---: | ---: | ---: | ---: | ---: | :---: |
| 1. 元系 `baseline`（0 / 480） | 1 | — | 60.595 / 61.240 | — | 62.341 / 64.023 | 0 / 0 |
| 2. カナリア `canary_a`（120 / 360） | 1 | 60.881 / 61.137 | 60.504 / 61.171 | 70.750 / 78.189 | 63.909 / 65.464 | 0 / 0 |
| 3. 候補全面 `candidate_b`（480 / 0） | 2 | 60.626 / 60.897 | — | 71.747 / 79.628 | — | 0 / 0 |
| 4. 不良設定拒否後 `rejected`（240 / 240） | 2（維持） | 60.631 / 61.313 | 60.511 / 61.412 | 72.530 / 79.740 | 63.844 / 68.966 | 0 / 0 |
| 5. トラフィック切戻し `traffic_rollback`（0 / 480） | 2 | — | 60.545 / 61.452 | — | 62.523 / 64.227 | 0 / 0 |
| 6. 設定復元後 `restored_a`（240 / 240） | 3 | 60.702 / 61.130 | 60.466 / 60.889 | 72.012 / 77.484 | 65.063 / 70.663 | 0 / 0 |

- **共通で確認できた運用契約（実証）**:
  - `examples/operations/{gateaegis.toml,buffered-upload.toml,gateaegis.service.toml}` の通常 `check` 合格。
  - SIGHUP による世代 `1 → 2` 切替中も保持中の SSE ストリーム（`/events?hold=1`）が切断されず最終フレームまで完走。
  - `max_connections` 変更リロード拒否と破損 TOML の SIGHUP 拒否で世代 `2` と応答 `revision-b` を維持し、その後の Admin IPC リロードで世代 `3`（`revision-a`）へ正常復元。ポート競合プロセスの起動失敗時も既存リスナーが無影響で継続。
  - 公開キャッシュ（2 回連続 GET でオリジン到達 1 回＋Cookie 付きバイパス 1 回）、外部認証 503 時の両エッジ 500 フェイルクローズ（オリジン到達 0）、FastCGI パラメーター検証（240/240 適合、なりすましヘッダー到達 0）、Prometheus 7 系列出力、12 keep-alive 接続解放後の FD 回収（GateAegis: HTTP `22 → 34 → 22`・HTTPS `20 → 32 → 20`、nginx: 両方 `8 → 20 → 8`）、`SIGTERM`／`SIGQUIT` 正常終了を確認。
  - HTTPS では開始時・候補反映後・原設定復元後の 3 時点で「未信頼 CA 拒否」「クライアント証明書欠落拒否」「未知 SNI の厳格拒否（GateAegis）／証明書ホスト名不一致拒否（nginx）」およびアクセスログの TLS 表記（`TLSv1_3` / `TLSv1.3`）を確認。`--p1-examples` の明示バッファ（4 KiB 200 / 4,097 B 413 / 応答 8,193 B 502）と静的移行例も通過した。

---

## 5. 実機比較・隔離プローブで実証した主要な指摘事項

各指摘はすべて `b16a876` 実バイナリと nginx 1.30.9 で再現確認済みの **実証** 事項であり、[runtime-repro.py](runtime-repro.py) で一括再実行できる（[code_ja.md](code_ja.md) の `CODE-01`〜`CODE-08` は別担当領域のため重複掲載しない）。

### `RT-01`（`OP-01` 変換・出力検証）: L4 `stream` の `server`／`upstream` 未対応指令が `WARN` のみで `--strict` を通過し、既存 TOML を上書きして mTLS・上流 TLS 等の設定を欠落させる

- **区分**: 残る互換課題 · **実証（CLI 変換・構文検査・生成 TOML 観測）** ／ **未確認（当該生成 TOML での OS 上の TLS/UDP 実通信）**
- **ソースパスと行・関数**:
  - [crates/gateaegis-core/src/migrate_nginx.rs](../../../crates/gateaegis-core/src/migrate_nginx.rs#L3695-L3723)（`convert_stream_block`: `stream` 直下のみ `ManualActionRequired`）
  - [crates/gateaegis-core/src/migrate_nginx.rs](../../../crates/gateaegis-core/src/migrate_nginx.rs#L3725-L3783)（`convert_stream_upstream`: `L3742-L3744` で `least_conn`/`least_time`/`hash` を無診断近似、`L3772-L3781` で未知指令 `Warning`）
  - [crates/gateaegis-core/src/migrate_nginx.rs](../../../crates/gateaegis-core/src/migrate_nginx.rs#L3919-L3928)（`convert_stream_server_block`: 未知指令 `Warning`）
  - [crates/gateaegis/src/main.rs](../../../crates/gateaegis/src/main.rs#L960-L965)（`run_migrate_nginx`: `report.has_manual_actions()` のみで `--strict` 停止）
- **入力と再現条件**:
  - `nginx 1.30.9`（`--with-stream --with-stream_ssl_module --with-stream_ssl_preread_module` 組込み済み）で `-t` に合格する以下 3 構成を、保護対象の既存ファイル `existing.toml` がある状態で `gateaegis migrate nginx --strict source.conf -o existing.toml` に渡す。
    1. `stream { server { listen ... ssl; ssl_certificate ...; ssl_certificate_key ...; ssl_verify_client on; ssl_client_certificate ca.pem; proxy_ssl on; proxy_pass ...; } server { listen ... udp; proxy_responses 1; proxy_pass ...; } }`
    2. `stream { upstream backend { zone stream_backend 64k; hash $ssl_preread_server_name consistent; server ...; } server { listen ...; ssl_preread on; proxy_pass backend; } }`
    3. 対照用: `stream { proxy_timeout 5s; server { listen ...; proxy_pass ...; } }`（`stream` 直下の未対応指令）
- **期待と観測（変換・出力ファイル観測と OS 実通信の区別）**:
  - **期待**: `--strict` は意味やセキュリティ制御（mTLS・上流 TLS 再暗号化・UDP 応答数制限・ハッシュキー）を保持できない構成を行番号付き `MANUAL` で拒否し、既存の `existing.toml` を保護する。
  - **実証（CLI 実行と生成ファイルで確認した事実）**: 構成 3（`stream` 直下の `proxy_timeout`）は `[MANUAL] line 3: proxy_timeout` で終了 `1` となり `existing.toml` をバイト単位で保持した。しかし **構成 1・構成 2 はいずれも `nginx -t` 終了 `0`、`migrate nginx --strict` 終了 `0`、`gateaegis check` 終了 `0` となり、`existing.toml` を上書きした**。生成された `new.toml` の内容を確認したところ、構成 1 では `ssl_verify_client`・`ssl_client_certificate`・`proxy_ssl`・`proxy_responses` が `[WARN]` のみで出力 TOML から消え（`[[stream_listeners]]` にクライアント認証設定がなく、`[[stream_upstreams]]` に TLS 設定フィールドがなく、UDP リスナーに応答数制限設定がない）、構成 2 では `zone` が `[WARN]`、`hash $ssl_preread_server_name consistent` は **無診断のまま** キー指定のない `lb_policy = "consistent_hash"` として出力され、`upstream = "backend"` と `ssl_preread = true` が同一 `[[stream_listeners]]` に共存した状態で `gateaegis check` を通過した。
  - **未確認（OS ソケット上の実通信境界）**: 当該生成 TOML でサーバーを起動しての OS 上の L4 TLS/mTLS ハンドシェイク、上流への実接続時の平文／TLS 通信挙動、`ssl_preread = true` と固定 `upstream` 共存時の実ルーティング挙動、および UDP データグラム送受信は今回のプローブでは実行していない（L4 実通信は P0 31 構成の平文 TCP `stream` エコーのみ実測）。
- **影響する利用者・マージや切替の判断**: `stream` ブロックで L4 mTLS、バックエンド TLS（`proxy_ssl`）、UDP セッション制御、SNI ハッシュ分散を行う利用者。`--strict` 合格と `check` 合格を根拠に自動切替すると設定ファイル上からクライアント認証・上流 TLS 指定が失われるため、該当経路の自動切替は **不可（保留）**。
- **現実的な対応**: 変換器の `convert_stream_server_block`／`convert_stream_upstream` の未知指令と近似 LB 指定を HTTP 側と同様に `ManualActionRequired` へ引き上げる。それまでは運用上 `stream` 変換時の `[WARN]` をすべて停止条件とし、`proxy_ssl` 利用経路は元系に残す。

### `RT-02`（`OP-02` 実機実証）: `[[listeners]].unix_bind`／`unix_mode` の変更・削除・追加でリロードが成功し世代が進むが、実際の待受ソケットが変わらない

- **区分**: 残る運用課題 · **実証（実機検証）**
- **ソースパスと行・関数**:
  - [crates/gateaegis-core/src/server.rs](../../../crates/gateaegis-core/src/server.rs#L406-L437)（`listener_topology` に `(bind, protocol, enable_http3)` のみ記録し `unix_bind`/`unix_mode` 未含有）
  - [crates/gateaegis-core/src/server.rs](../../../crates/gateaegis-core/src/server.rs#L2907-L2937)（`reload_checked`: `socket_options` 等は拒否するが `unix_bind`/`unix_mode` の比較なし）
  - [crates/gateaegis-core/src/server.rs](../../../crates/gateaegis-core/src/server.rs#L4324-L4334)（初回起動時のみ `bind_client_unix_listener` 実行）
- **入力と再現条件**:
  1. `unix_bind = "./sock-a.sock"`、`unix_mode = 432`（`0660`）、固定応答 `"rev-1"` で起動する。
  2. `unix_bind = "./sock-b.sock"`、`unix_mode = 384`（`0600`）、応答 `"rev-2"` に書き換えて `gateaegis reload` を実行する。
  3. `unix_bind`／`unix_mode` を削除し応答 `"rev-3"` に書き換えて `SIGHUP` を送る。別プロセスで `unix_bind` なし起動後に `unix_bind = "./sock-added.sock"` を追記して `gateaegis reload` を実行する。
- **期待と観測**:
  - **期待**: 再バインドしない起動時固定項目であれば、TCP `bind` や `socket_options` と同様にホットリロードを拒否（終了 `1`／世代維持）して再起動を促す。
  - **観測**: 段階 2 の `gateaegis reload` は **`reload OK: generation=2`（終了 `0`）** を返したが、**`./sock-b.sock` は作成されず（`FileNotFoundError`）、旧 `./sock-a.sock` が旧権限 `0o660` のまま残存して新世代の `"rev-2"` を返した**。段階 3 で設定から `unix_bind` を削除した SIGHUP 後も `generation=3` に進みながら **`./sock-a.sock` が閉じられず `"rev-3"` を応答し続けた**。後から `unix_bind` を追加したリロードも `generation=2`（終了 `0`）になりながら `./sock-added.sock` は作成されなかった。
- **影響する利用者・マージや切替の判断**: 前段プロキシやローカルプロセス連携に `unix_bind` を使う利用者。リロード成功でソケット移動・権限絞込み・ソケット閉鎖が完了したと誤認する恐れがある。
- **現実的な対応**: `reload_checked` のリスナー比較条件に `(l.unix_bind.as_ref(), l.unix_mode)` を追加して再起動必須として拒否し、`README_ja.md` 等の再起動必須一覧へ追記する。現行版では `unix_bind`／`unix_mode` 変更時は必ずプロセス再起動を行う。

### `RT-03`（`OP-04` 実機実証）: `fleet watch --probe` の固定 `Host: localhost` 送信による運用設定例でのロールバックと、未一致 200 診断 JSON での誤合格

- **区分**: 残る運用・設定例不整合 · **実証（実機検証）**
- **ソースパスと行・関数**:
  - [crates/gateaegis/src/fleet.rs](../../../crates/gateaegis/src/fleet.rs#L473-L491)（`check_probe`）
  - [crates/gateaegis-core/src/handler.rs](../../../crates/gateaegis-core/src/handler.rs#L454-L490)（`DefaultHandler::render_direct`）
  - [examples/operations/gateaegis.service.toml](../../../examples/operations/gateaegis.service.toml#L26-L38)、[docs/fleet-rollout_ja.md](../../fleet-rollout_ja.md#L25-L36)
- **入力と再現条件**:
  - ループバック TCP キャプチャおよび実サーバー上で `gateaegis fleet watch --probe 127.0.0.1:<port> --healthy-seconds 1` と `gateaegis fleet deploy` を以下 3 構成で実行する。
    1. `gateaegis.service.toml` と同一のルート構成（`host = "health.test"` `/healthz` → `200 "ready\n"`、`host = "*"` `/` → `404 "not found"`）
    2. `host = "*"` 404 フォールバックを持たない構成（`host = "api.example.com"` `/v1/` のみ）
    3. `host = "localhost"` `/healthz` → `200` と `host = "*"` `/` → `404` を対で定義した構成
- **期待と観測**:
  - **観測（実電文）**: `fleet watch --probe` が送信する生リクエストは `GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n` 固定であった。
  - **観測（構成 1）**: サーバー自体は `Host: health.test` で `200` を返す正常状態にもかかわらず、`Host: localhost` が `404` ルートに一致するため **`fleet deploy` が終了コード `1`（`node rejected deployment`、`ack.ok = false`）で失敗し自動ロールバック** した。
  - **観測（構成 2）**: `/healthz` ルートが存在しないにもかかわらず、未一致要求が `DefaultHandler` の **`HTTP/1.1 200 OK` 診断 JSON（`{"server":"GateAegis","host":"localhost","path":"/healthz",...}`）** に落ち、`check_probe` がステータス 200 と 16 KiB 以内のみを検査するため **`fleet deploy` が終了コード `0`（`phase = "committed"`、`ack.ok = true`）で誤合格** した。
  - **観測（構成 3）**: `host = "localhost"` の `/healthz` 200 と `host = "*"` 404 の併用で正常コミットし、未定義パスも 404 で保護された。
- **影響する利用者・マージや切替の判断**: `gateaegis fleet` と `gateaegis.service.toml`／`gateaegis.production.toml` を組み合わせる運用者。
- **現実的な対応**: `docs/fleet-rollout_ja.md` と `examples/operations/gateaegis.service.toml` に `host = "localhost"` の `/healthz` ルートと最終 `*` 404 ルートを明記し、将来的に `--probe-host` または期待本文照合の追加を検討する。

### `RT-04`: `gateaegis reload` CLI の HTTP 422 理由非表示・起動時競合の `reason="io"` 丸めによる原因特定能力低下と `scripts/operations_rehearsal.py` の失敗

- **区分**: 運用 CLI 診断粒度およびリハーサルハーネス不整合 · **実証（実機検証）**
- **ソースパスと行・関数**:
  - [crates/gateaegis-core/src/admin.rs](../../../crates/gateaegis-core/src/admin.rs#L900-L914)（`handle_admin_reload`: HTTP 422 JSON 応答の生成）対 [L1289-L1312](../../../crates/gateaegis-core/src/admin.rs#L1289-L1312)（`AdminClient::reload_with_preconditions`: ポリシー拒否以外の 422 本文を参照せず `admin API returned HTTP 422` のみ返却）
  - [crates/gateaegis/src/main.rs](../../../crates/gateaegis/src/main.rs#L1671-L1676)（`run_server`: リスナー起動失敗を `reason = err.log_code()`＝`"io"` のみで出力）
  - [scripts/operations_rehearsal.py](../../../scripts/operations_rehearsal.py#L743-L751)（L749 `"restart required" in rejection`）、[L779-L787](../../../scripts/operations_rehearsal.py#L779-L787)（L782-L784 `"Address already in use"`）
- **入力と再現条件**:
  1. `python3 scripts/operations_rehearsal.py --gateaegis <ga> --nginx <ng> --cycles 40 --p1-examples`（および `--https`）を未編集で実行する。
  2. 稼働中サーバーの `max_connections = 128 → 129` を変更し、Admin Unix ソケットへの生 `POST /reload` 応答と `gateaegis reload` の標準エラーを比較する。同一 bind ポートで別プロセスの `gateaegis run` を実行する。
- **期待と観測**:
  - **観測**: Admin Unix ソケット自体は `HTTP/1.1 422 Unprocessable Entity`（JSON 本文に再起動必須エラーを格納）を返しており、有効世代も維持されている。しかし PR #19（`6a52682`）で変更された `AdminClient::reload_with_preconditions` が `aegis_policy_rejected` 以外の 422 で理由を伝搬せず `reload FAILED: admin error: admin API returned HTTP 422` のみを出力する。またポート競合時の `gateaegis run` は PR #18 のログ秘匿化により `failed to start GateAegis listeners reason="io"` のみを出力する。結果として、**CLI 出力だけでは「再起動必須項目変更 vs 構文・検証エラー」「ポート競合 vs Unix ソケットパス長超過・権限エラー」を判別する能力が失われており**、元の具体的診断文字列を期待する `operations_rehearsal.py`（`461cf94` で作成）が HTTP・HTTPS ともに終了コード `1` で停止する。
- **影響する利用者・マージや切替の判断**: データプレーンの切替・世代保護自体は健全（第 4 節の一時調整コピーで両製品合計 5,760 要求完走）だが、[docs/operations/rehearsal_ja.md](../../operations/rehearsal_ja.md) の手順どおり未編集スクリプトを実行した運用者が必ず失敗に遭遇し、障害切り分け時にも CLI から拒否理由種別を特定しにくい。
- **現実的な対応（機密非露出の安定理由コードの推奨）**: 機密情報や内部ファイルパスを含み得る生のエラー文字列（`Error::to_string()`）を公開・再露出させるべきではない。代わりに、管理 API `/reload` 応答および `gateaegis reload`／`gateaegis run` の診断出力に **機密を含まない固定の安定理由コード（例: リロード拒否理由として `restart_required`・`config_validation`・`aegis_policy_rejected`・`audit_unavailable`、起動時 I/O 失敗の分類として `io_address_in_use`・`io_permission_denied`・`io_not_found`・`io_invalid_input` 等）** を採用し、`scripts/operations_rehearsal.py` もその安定理由コードと世代維持を検査する形に更新して CI スモークへ組み込むことを推奨する。

### `RT-05`: `split_clients` 未対応変数の `--strict` 無診断通過による単一バケット縮退と、`sub_filter` 適用ルートの `HEAD` メタデータ不一致

- **区分**: 残る互換課題（P2 相当） · **実証（実機比較）**
- **ソースパスと行・関数**:
  - **RT-05a（`split_clients`）**: [crates/gateaegis-core/src/migrate_nginx.rs](../../../crates/gateaegis-core/src/migrate_nginx.rs#L1402-L1440)（`convert_split_clients_block`: `track_traffic_template` 未呼出し）、[crates/gateaegis-core/src/traffic.rs](../../../crates/gateaegis-core/src/traffic.rs#L328-L345)・[L375-L388](../../../crates/gateaegis-core/src/traffic.rs#L375-L388)（`fnv1a_hash64` → `visit_request_vars` で `nginx = false`）
  - **RT-05b（`sub_filter` `HEAD`）**: [crates/gateaegis-core/src/compression.rs](../../../crates/gateaegis-core/src/compression.rs#L599-L602)（`sub_filter_eligible`: `*method == Method::HEAD` で無条件スキップ）対 [L679-L682](../../../crates/gateaegis-core/src/compression.rs#L679-L682)（`GET` 時は `ETag`/`Last-Modified` 削除・変換後 `Content-Length` 設定）
- **入力と再現条件**:
  - **RT-05a**: `split_clients "${arg_uid}" $variant { 50% canary; * stable; }` を `sub_filter` で出力する構成を `--strict` 変換し、`GET /probe.txt?uid=user1`〜`user12` の 12 要求を両製品で比較する。
  - **RT-05b**: 18 B のファイル（`before and before\n`）に `sub_filter 'before' 'much-longer-replacement'; sub_filter_once off; sub_filter_types text/plain;` を設定して `--strict` 変換し、`GET /probe.txt` と `HEAD /probe.txt` の応答ヘッダーを比較する。
- **期待と観測**:
  - **RT-05a 観測**: `nginx -t`（終了 `0`）、`migrate nginx --strict`（終了 `0`、`[MANUAL]` も `[WARN]` も **0 件**）、`gateaegis check`（終了 `0`）のすべてが成功した。実応答では nginx 1.30.9 が 12 ユーザーを **`canary` 6 件 / `stable` 6 件** に分散したのに対し、GateAegis `b16a876` は `$arg_uid` を展開せず定数文字列 `"${arg_uid}"` をハッシュしたため、**12/12 要求すべてが `canary`（100% 単一バケット）に固定** された（`$cookie_*` や `$remote_port` 等でも同様）。
  - **RT-05b 観測**: nginx 1.30.9 は `GET`・`HEAD` ともに `Content-Length`・`ETag`・`Last-Modified` を除去して整合させた。GateAegis `b16a876` は `GET` で `Content-Length: 52`・`ETag: なし`・`Last-Modified: なし` を返した一方、**`HEAD` ではフィルター処理をスキップして元ファイルの `Content-Length: 18`・強い `ETag`・`Last-Modified` をそのまま返した**（RFC 9110 §9.3.2 の `HEAD`/`GET` メタデータ整合からの乖離）。
- **影響する利用者・マージや切替の判断**: クエリ・Cookie 等の変数で `split_clients` A/B 分割を行うサイト（カナリア配分が 0% または 100% に壊れる）、および `sub_filter` 適用経路の前段に CDN／キャッシュ検証や事前 `HEAD` サイズ確認を置くサイト。該当構成の無修正切替は **保留**。
- **現実的な対応**: `convert_split_clients_block` で `source` とバケット値に `self.track_traffic_template(...)` を適用して未対応変数を `--strict` で `MANUAL` 拒否（併せて MurmurHash2 とのハッシュ差を `WARN` 通知）する。`sub_filter` 対象となり得る `HEAD` 応答では、本文置換を実行しない場合でも `ETag`・`Last-Modified`・固定 `Content-Length` を無変換ファイルのまま返さないようヘッダー処理を揃える。

---

## 6. 再現コマンドと試験の限界・未確認事項

### 6.1 隔離環境での完全再現手順

`$REPO_ROOT` を対象リポジトリ、`$STAGE` を WSL Linux ファイルシステム上の空の作業領域（例: `/var/tmp/ga-final-audit-runtime`、WSL の自動休止で消去される `/tmp` ではなく `/var/tmp` を推奨）、`$NG` を `$REPO_ROOT/.cache/nginx-review/nginx/usr/sbin/nginx`（または同等の nginx OSS 1.30.9 実行ファイル）、`$NG_SAMPLE` を `$REPO_ROOT/.cache/nginx-review/nginx-1.30.9/conf/nginx.conf`（nginx 1.30.9 配布 `conf/nginx.conf`）とする。

```sh
# 1. 固定コミット b16a876 の展開と単回ビルド
mkdir -p "$STAGE/src" "$STAGE/target" "$STAGE/work" "$STAGE/out" "$STAGE/tmp"
git -C "$REPO_ROOT" archive --format=tar b16a8766921dc6ee4eb9c5fdbe040150003728de \
  | tar -xf - -C "$STAGE/src"
(
  cd "$STAGE/src"
  export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
  export CARGO_TARGET_DIR="$STAGE/target" TMPDIR="$STAGE/tmp"
  cargo build --locked -p gateaegis -j 2
)
GA="$STAGE/target/debug/gateaegis"
AUDIT="$STAGE/src/docs/nginx-compatibility"
INFER="$STAGE/src/docs/benchmarks/inference-p1/nginx-loopback.conf"
export RUST_LOG=info PYTHONDONTWRITEBYTECODE=1 TMPDIR="$STAGE/tmp"

# 2. P1（凍結 48・P0 ガード・91 契約・双方向バッファ）と P0 主要回帰（31・11・6・66・7・設計契約）
python3 -B "$AUDIT/compare_p1.py" "$NG" "$GA" \
  --compare-reference "$AUDIT/p1-final.json" \
  --frozen-output "$STAGE/out/http48.csv" > "$STAGE/out/p1.json"
python3 -B "$AUDIT/compare_p1_buffers.py" "$GA" --nginx "$NG" > "$STAGE/out/p1-buffers.json"
python3 -B "$AUDIT/compare_p0.py" "$NG" "$GA" \
  --audit "$AUDIT" --nginx-sample "$NG_SAMPLE" --inference "$INFER" > "$STAGE/out/p0-31.json"
python3 -B "$AUDIT/compare_p0_followup.py" "$NG" "$GA" > "$STAGE/out/p0-followup.json"
python3 -B "$AUDIT/compare_p0_final.py" "$NG" "$GA" > "$STAGE/out/p0-final.json"
python3 -B "$AUDIT/compare_p0_redirect_matrix.py" "$NG" "$GA" > "$STAGE/out/p0-redirect.json"
python3 -B "$AUDIT/compare_p0_slash_error.py" "$NG" "$GA" > "$STAGE/out/p0-slash.json"
python3 -B "$AUDIT/compare_p0_design.py" "$NG" "$GA" > "$STAGE/out/p0-design.json"

# 3. P2 計 102 構成（56 + 補足 20 + related 12 + semantics 12 + 後置 hostnames 2）
python3 -B "$AUDIT/compare_p2.py" "$GA" --work-dir "$STAGE/work" --output "$STAGE/out/p2-56.json"
python3 -B "$AUDIT/p2-migration-supplement.py" --nginx "$NG" \
  --work-dir "$STAGE/work" --output "$STAGE/out/p2-20-nginx.json"
python3 -B "$AUDIT/p2-migration-supplement.py" --gateaegis "$GA" \
  --work-dir "$STAGE/work" --output "$STAGE/out/p2-20-ga.json"
python3 -B "$AUDIT/p2-migration-supplement.py" --nginx "$NG" --related \
  --work-dir "$STAGE/work" --output "$STAGE/out/p2-related-nginx.json"
python3 -B "$AUDIT/p2-migration-supplement.py" --gateaegis "$GA" --related \
  --work-dir "$STAGE/work" --output "$STAGE/out/p2-related-ga.json"
python3 -B "$AUDIT/p2-migration-supplement.py" --nginx "$NG" --semantics \
  --work-dir "$STAGE/work" --output "$STAGE/out/p2-semantics-nginx.json"
python3 -B "$AUDIT/p2-migration-supplement.py" --gateaegis "$GA" --semantics \
  --work-dir "$STAGE/work" --output "$STAGE/out/p2-semantics-ga.json"
python3 -B "$AUDIT/p2-migration-supplement.py" --nginx "$NG" --case map-hostnames-after-entry \
  --work-dir "$STAGE/work" --output "$STAGE/out/p2-edge-nginx.json"
python3 -B "$AUDIT/p2-migration-supplement.py" --gateaegis "$GA" --case map-hostnames-after-entry \
  --work-dir "$STAGE/work" --output "$STAGE/out/p2-edge-ga.json"

# 4. 段階移行リハーサル（未変更スクリプトの失敗再現と、一時調整コピーでの HTTP/HTTPS 完走再現）
(
  cd "$STAGE/src/examples/operations"
  for cfg in gateaegis.toml buffered-upload.toml gateaegis.service.toml; do
    "$GA" check --config "$cfg"
  done
)
# 4a. 未変更の scripts/operations_rehearsal.py（RT-04 により終了コード 1 で停止）
python3 -B "$STAGE/src/scripts/operations_rehearsal.py" \
  --gateaegis "$GA" --nginx "$NG" --cycles 40 --p1-examples \
  > "$STAGE/out/ops-rehearsal-http-unmodified.json" || true
python3 -B "$STAGE/src/scripts/operations_rehearsal.py" \
  --gateaegis "$GA" --nginx "$NG" --cycles 40 --p1-examples --https \
  > "$STAGE/out/ops-rehearsal-https-unmodified.json" || true

# 4b. 第 4 節記載の 2 箇所のみを一時調整したコピー（各モード両製品合計 2,880 要求・合算 5,760 要求が終了 0）
STAGE="$STAGE" python3 -B -c '
import os
from pathlib import Path
stage = Path(os.environ["STAGE"])
text = (stage / "src/scripts/operations_rehearsal.py").read_text(encoding="utf-8")
text = text.replace(
    "Path(__file__).resolve().parents[1]",
    f"Path({str(stage / \"src\")!r})",
    1,
)
t1 = "\"restart required\" in rejection"
old2 = (
    "report[\"bind_collision\"] = \"rejected\" if \"Address already in use\" in command(\n"
    "            [args.gateaegis, \"run\", \"--config\", \"collision.toml\"], cwd, expected_success=False\n"
    "        ) else \"unexpected failure\""
)
new2 = (
    "col_out = command([args.gateaegis, \"run\", \"--config\", \"collision.toml\"], cwd, expected_success=False)\n"
    "        report[\"bind_collision\"] = \"rejected\" if (\"Address already in use\" in col_out or \"failed to start GateAegis listeners\" in col_out) else \"unexpected failure\""
)
assert t1 in text and old2 in text
text = text.replace(t1, "(\"restart required\" in rejection or \"HTTP 422\" in rejection)", 1).replace(old2, new2, 1)
(stage / "work/ops_rehearsal_adapted.py").write_text(text, encoding="utf-8")
'
python3 -B "$STAGE/work/ops_rehearsal_adapted.py" \
  --gateaegis "$GA" --nginx "$NG" --cycles 40 --p1-examples > "$STAGE/out/ops-rehearsal-http-adapted.json"
python3 -B "$STAGE/work/ops_rehearsal_adapted.py" \
  --gateaegis "$GA" --nginx "$NG" --cycles 40 --p1-examples --https > "$STAGE/out/ops-rehearsal-https-adapted.json"

# 5. 本報告の追加実証プローブ（RT-01〜RT-05・b16a876 Aegis Guard）一括再現
python3 -B "$REPO_ROOT/docs/nginx-compatibility/final-audit/runtime-repro.py" \
  --gateaegis "$GA" --nginx "$NG" --work-dir "$STAGE/work" \
  --output "$STAGE/out/runtime-repro-out.json"
```

### 6.2 試験の限界と未確認事項

1. **通信経路とプロトコルの範囲**: 実測はすべて同一ホスト内の IPv4 ループバック（`127.0.0.1`）および一時 `AF_UNIX` ソケット上の HTTP/1.1、単一テスト CA による TLS 1.3（mTLS・SNI 検証を含む）、および単純 TCP エコーで実施した。HTTP/2・HTTP/3 マルチストリーム下での nginx との網羅的応答差分、L4 TLS/mTLS や UDP の実ソケット通信、長時間 WebSocket/gRPC ストリームの世代交代ドレインは今回の実測範囲外（未確認）である。
2. **P2 の併用構成・外部依存モジュール**: P2 の 102 構成のうち実 HTTP 応答を比較した 27 要求は単独構成（`single`）の代表入力であり、通常 HTTP 併用構成（`mixed`）は変換・`check`・出力保護までの確認である。また参照用 `nginx 1.30.9` に組み込まれていない GeoIP / 画像変換 / XSLT / Perl / degradation / njs / Lua や外部 DB・メール認証サーバーを伴う実通信は未実施（未確認）である。
3. **実バックエンド・OS サービス監督・高負荷飽和**: 運用リハーサルの HTTP 上流・外部認証・FastCGI は Python のローカル検証用 fixture であり、実 PHP-FPM（WordPress 等）のプロセス実行、systemd `ProtectSystem=strict` サンドボックス内での実サービス起動・権限分離、実ディスク満杯時の `audit_log` 停止復旧、プロキシ共有バッファ（32 枠・128 MiB）飽和時の `503` 縮退閾値および 24 時間以上の連続負荷は未確認であり、サイト別の本番切替前リハーサルで確認する必要がある。
