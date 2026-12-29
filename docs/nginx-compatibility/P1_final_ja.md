# P1 最終独立受入

**合意済みの実測範囲で、前回残っていた旧 TOML の後方互換は解消した。** 同じファイルから配信した MIME、未知拡張子、圧縮、`Vary` と 10 MiB の実効上限は P0 と同じだった。過大チャンクのみ予定どおり 502 から 413 に変わった。元の nginx 設定を P1 で再変換した 12 要求は、指定した観測項目がすべて nginx 1.30.9 と一致した。 [旧 TOML と再変換の JSON](p1-old-toml-final.json)

## 既存の TOML と新規移行

同じ nginx 入力から P0 が生成した TOML を保存し、P0 と最新版 P1 が順に起動した。ファイルのバイト列は検査・起動の前後で同じだった。新規移行の静的ルートにだけ `routes.nginx.static_representations = true` が生成される。旧ファイルでは同フィールドの省略が `false` になり、従来の表現選択を使う。`routes.nginx.max_body_bytes` がない旧ルートには従来どおり全体上限が適用された。 [フラグ定義](../../crates/gateaegis-core/src/config.rs#L993) · [変換器](../../crates/gateaegis-core/src/migrate_nginx.rs#L1888) · [静的マウント](../../crates/gateaegis-core/src/server.rs#L1288) · [使用ガイド](../config-inspection_ja.md#既存の移行設定を見直す)

| 観測 | P0 生成済み TOML を最新版で使用 | nginx 設定を最新版で再変換 |
| --- | --- | --- |
| `note.txt` | `text/plain; charset=utf-8` を維持。`.gz` があれば gzip を選択し、`Vary: Accept-Encoding` を維持 | `text/plain`。この nginx 入力の既定では identity、`Vary` なし |
| 未知拡張子 | `application/octet-stream`、`Vary: Accept-Encoding` を維持 | nginx と同じ `text/plain`、`Vary` なし |
| 本文上限 | 10 MiB を維持。10 MiB + 1 の固定長は従来どおり 413、過大チャンクだけ 502 → 413 | nginx の既定 1 MiB を適用。固定長とチャンクで実測一致 |

旧 TOML の 12 要求は、指定フィールドで 11 件が P0 と一致し、残る 1 件は上記の許容差。前回確認した `note.txt` の MIME と未知拡張子の `Vary` の差は解消した。 [修正前](p1-old-toml-candidate.json) · [修正後](p1-old-toml-final.json)

## HTTP 比較と設計上の差

| 試験 | 最終結果 |
| --- | --- |
| 凍結 48 件 | **46 件一致、許容差 2 件、新規不一致 0 件**。直前の CSV および同じバイナリで再実行した CSV とバイト単位で一致。SIGHUP の設定更新、拒否、復元も成功 |
| 既定の静的 66 要求 | **58 件一致、許容差 8 件**。明示 MIME と静的 gzip の各構成も、同じ比較項目で 58 件一致・許容差 8 件。重複する要求は合算していない |
| 既定・明示の本文上限 | 既定 **12/12**、HTTP 全体の明示 **6/6**、server / location の継承 **12/12** で一致 |
| 明示 5 構成 | 4 構成で strict が受理。バッファ・期限を含む 1 構成は該当行を診断し strict 拒否。新規出力なし、既存出力をバイト単位で保持。GateAegis の移行後応答は未測定 |
| 独立契約と追加バッファ | **91/91 判定成立、ベースラインからの回帰 0**。両方向のバッファ、既定ストリーミング、SSE、切断と復旧の追加 **52/52 判定成立** |

[48 件の CSV](http-p1-final.csv) · [P1 の生データと strict 診断](p1-final.json) · [バッファの詳細](p1-buffers-final.json)

凍結版の 2 差は HEAD での Range 無視と 405 の `Allow`。静的 66 要求では、それらに加えて、無効な `If-Unmodified-Since`、`If-Match` と `If-Unmodified-Since` の優先順位、更新日時より後の `If-Modified-Since` が GET と HEAD で各 2 件ずつに分かれる。生のステータス・ヘッダーを加工して一致扱いしていない。 [RFC 9110 前提条件](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.2.2) · [Range](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.2) · [405](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.6)

バッファは 16 KiB 前後の固定長とチャンク、リクエスト期限の 408、応答超過・上流途中切断の 502、上流の本文期限の 504 を確認した。バッファなしの経路と SSE は上流の完了前に先頭バイトを受信でき、途中切断後に GET と POST が成功した。元の nginx の期限指定は自動変換されないため、別途設定したネイティブの 503 と nginx の 504 は生データに分けて残した。 [手動移行と期限の仕様](../config-inspection_ja.md#バッファリングと期限)

P0 の信頼境界ガード 8 項目は全成立。P0 の 31 構成、補足 11、重点 6 で直前版から観測フィールドや判定の変化は 0。31 構成の主試験は実応答一致 11、設計上の差 1、strict 拒否 15、構文検査まで 4。補足・重点試験は重複する構成があるため合算していない。リダイレクト 66 要求と末尾スラッシュ 7 要求は、各ハーネスの観測項目が全一致だった。 [31 構成](p0-p1-final.json) · [補足 11](p0-followup-p1-final.json) · [重点 6](p0-targets-p1-final.json) · [リダイレクト 66](p0-redirect-p1-final.json) · [末尾スラッシュ 7](p0-slash-p1-final.json)

未信頼 XFF の除去、ACL・認証を先に適用すること、`return` 経路でも移行上限を超えた未知長本文を 413 にする挙動は、引き続き設計上の差として扱った。 [前段の差の記録](P1_acceptance_ja.md#p0-の再確認と追加で見つかった設計差)

## キャッシュ試験の同期確認

同じテストバイナリを通常の CPU 許可リスト `0-3` と `taskset -c 0` で順に実行した。同期修正の対象 4 件、共通同期ヘルパーを使う追加 1 件とも両条件で成功した。

| 対象 | 残っている検証条件 |
| --- | --- |
| `server_reload_durability_and_vary_regressions` | L2 永続化前に次世代が公開されず、永続化後に公開され、再起動後に purge が反映された `MISS` と新しい本文になる |
| `server_reload_reject_refill_regressions` | コミット拒否後に旧世代が維持され、稼働側の `.cache` と再取得後の `HIT`・本文が残る |
| `cache_l2_hot_vary_refresh_regressions` | 新しい Vary 世代への置換をファイル集合で待ち、退役した世代で別オブジェクトが追い出されず `HIT` と同じ本文が返る |
| `quiescent_l2_shutdown_reconcile_preflight_and_reload_regressions` | ディレクトリ作成を妨げた再読込が公開前に失敗し、健全な稼働側ディレクトリを維持する |
| `server_reload_same_dir_refill_regressions` | 共通の事前検査同期を使用するため追試。通常・1 CPU とも成功 |

固定 sleep を、ブロッキングワーカーの保持、処理段階の完了待ち、実際の `.cache` ファイル集合と索引公開の確認に置き換えている。同期段階の `Pending` は引き続き確認し、期限を超えれば試験が失敗する。公開順序・世代・`HIT`/`MISS`・本文の主要な期待条件は保持されている。確認した並べ方は、スナップショット作成後・公開前など試験が設定した段階に限る。上記同期差分のレビューと両条件での実行結果から、期待条件の緩和は確認しなかった。P1 HTTP、P0 の移行とネイティブ契約、CLI の対象 Rust 試験も別に **16 件成功**した。 [キャッシュ同期コード](../../crates/gateaegis-core/tests/video_streaming_audit_regressions.rs#L48) · [通常・1 CPU ログ](p1-final-cache-tests.txt) · [その他の対象ログ](p1-final-rust-tests.txt)

## 再実行と未確認範囲

WSL の `$HOME/gateaegis-p0-weakfish/p1-final.tar` は Windows Git の追跡済みファイルと非無視の追跡外ファイルを含む。追跡済みの未コミット変更 24 ファイルと新規テストを取り込み、別ディレクトリへ展開して `-j 2` で独立ビルドした。アーカイブの SHA-256 は `cf45063b43af659009b21f910355ff17367694adb02b5351d63cc70addc5859c`。nginx は前回と同じローカル OSS 1.30.9。P0 比較の個別ログは WSL の `out/p0-*-p1-final.json` と `out/p0-p1-final.json` に保持した。

```sh
cd "$HOME/gateaegis-p0-weakfish"
stage=$PWD
(cd p1-final && CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -p gateaegis -j 2 \
  --target-dir "$stage/target-p1-final")
ng="$stage/tools/nginx"
ga="$stage/target-p1-final/debug/gateaegis"
export RUST_LOG=info PYTHONDONTWRITEBYTECODE=1
python3 audit/compare_p1.py "$ng" "$ga" \
  --compare-reference out/p1-baseline.json --frozen-output out/http-p1-final.csv > out/p1-final.json
python3 audit/compare_p1_buffers.py "$ga" --nginx "$ng" > out/p1-buffers-final.json
python3 audit/compare_p1_old_toml.py "$ng" "$stage/target-slash/debug/gateaegis" "$ga" \
  > out/p1-old-toml-final.json
python3 audit/compare_p0.py "$ng" "$ga" --audit audit --nginx-sample tools/nginx-sample.conf \
  --inference p1-final/docs/benchmarks/inference-p1/nginx-loopback.conf > out/p0-p1-final.json
python3 audit/compare_p0_followup.py "$ng" "$ga" > out/p0-followup-p1-final.json
python3 audit/compare_p0_final.py "$ng" "$ga" > out/p0-targets-p1-final.json
python3 audit/compare_p0_redirect_matrix.py "$ng" "$ga" > out/p0-redirect-p1-final.json
python3 audit/compare_p0_slash_error.py "$ng" "$ga" > out/p0-slash-p1-final.json
bash audit/run_p1_cache_regressions.sh "$stage/p1-final" "$stage/target-p1-final" "$stage/out"

cd p1-final
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR="$stage/target-p1-final"
cargo test --locked -j 1 -p gateaegis-core --test p1_http_policy
cargo test --locked -j 1 -p gateaegis-core --test conformance_harness migrated_nginx
cargo test --locked -j 1 -p gateaegis-core --test conformance_harness native_routes_keep_query_template_and_internal_error_page_contracts
cargo test --locked -j 1 -p gateaegis --test inspection_cli
```

ステージングを作り直す場合は、比較スクリプトと [キャッシュ実行スクリプト](run_p1_cache_regressions.sh) をこのディレクトリから `audit/` にコピーする。実測はループバック HTTP、検証用証明書の HTTPS/SNI、stream TCP エコーに限定。共有バッファの 32 枠・128 MiB の飽和、64 MiB の極値、gRPC・CONNECT・Upgrade、HTTP/2・3、本番相当の長時間負荷は未測定。キャッシュの CPU 制限試験は全スケジューリングの網羅ではない。 [運用ガイド](../operations/README_ja.md)
