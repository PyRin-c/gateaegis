# P0 末尾スラッシュ再修正後の独立受入

**前回の P0 残件は解消した。** `error_page 404 /public` から `location /public/` への内部転送は、設計修正時の GateAegis では 404、最新版では nginx 1.30.9 と同じ **301 と `Location: http://app.test:PORT/public/`**。上流への HTTP 要求は両製品とも 0 件だった。対象の P0 受入範囲で新しい残件は確認しなかった。 [前回の記録](P0_design_review_ja.md) · [再測定](p0-slash-contracts.json)

## 再現例とアクセス判定

実ファイルのない `/missing?q=one` を次の構成で要求した。元のクエリは転送先に引き継がれない。

```nginx
root html;
location /missing { error_page 404 /public; }
location /public/ { proxy_pass http://127.0.0.1:ORIGIN/; }
```

| 要求 | nginx 1.30.9 | GateAegis 最新版 |
| --- | --- | --- |
| `/missing?q=one` | 301 `/public/` | 301 `/public/` |
| `/public?q=one` | 301 `/public/?q=one` | 301 `/public/?q=one` |
| ACL が拒否する `/blocked?q=one` | 301 | 403、Location なし |
| 認証情報なしの `/protected?q=one` | 301 | 401、`WWW-Authenticate` あり、Location なし |
| 認証が通る `/protected?q=one` | 301 `/protected/?q=one` | 301 `/protected/?q=one` |

表では共通の `http://app.test:PORT` を省略した。401 と 403 は前回確認した GateAegis のアクセス判定を維持した結果。[設計確認の生データ](p0-slash-contracts.json)

回帰試験では、転送元の ACL 拒否が 403、認証要求が 401、Rust フックの終了応答が 404 のまま保持されることを確認した。転送先では ACL 拒否と Rust/WASM フックの拒否が 403、認証要求が 401。認証が通ると 301 になり、許可された転送でローカルフックの応答ヘッダーは 1 回付いた。いずれも対象の上流リスナーは接続を受けていない。通常の内部エラーページの 404 と本文も維持した。 [回帰試験](../../crates/gateaegis-core/tests/conformance_harness.rs#L1185) · [対象テストのログ](p0-slash-rust-tests.txt)

## 追加の 7 要求

同じ 7 要求が **修正前の 1/7 一致から 7/7 一致**になった。status、Location、`X-Vars`、`X-Status` を比較し、両製品とも上流の TCP 接続と HTTP 要求は全 7 件で 0。転送先クエリの `%2F` と `&`、空クエリ、`=200` と `=418` より優先する 301、`absolute_redirect off` の相対 Location、直接アクセス時のクエリ保持を確認した。内部転送時の `$uri` と `$args` は転送先、`$request_uri` は元の要求を示した。 [修正前の 7 要求](p0-slash-seven-pre-fix.json) · [修正後の 7 要求](p0-slash-seven.json) · [ハーネス](compare_p0_slash_error.py)

## 既存の比較と契約

| 試験 | 結果 |
| --- | --- |
| 凍結 48 件 | **40 件一致、P1 の既知差 8 件**。前回 CSV とバイト単位で一致し、後退は 0 件。SIGHUP の更新、破損設定と bind 変更の拒否、設定復元も成功 |
| 追加 31 構成 | **14 件一致、意図した XFF 差 1 件、strict 拒否 16 件**。拒否は nginx の構文検査合格 11 件、受理未確認 5 件。全拒否で新規出力なし・既存出力を保持 |
| 補足 11 構成 | **8 件一致、strict 拒否 3 件**。`proxy-root`、`spa`、`cache-path` の 3 件は上の 14 件に反映済み |
| 重点 6 構成 | **4 件一致、暗黙 root の strict 拒否 2 件**。定数・変数の `always`、明示的な 302、実ファイルの配信を維持 |
| リダイレクト 66 要求 | **66 件一致**。今回の 7 要求と合算していない |

P1 の差は `mime`、`unknown-extension`、`head-range`、`if-match`、`if-unmodified-since`、`precompressed`、`static-post`、`proxy-large-post`。31 構成と補足・重点試験では、前回一致した比較フィールドの後退は 0 件だった。`proxy-headers-location-errors` の未信頼 XFF は、既定経路で nginx の `192.0.2.50` に対し GateAegis はなし、明示経路で nginx の `192.0.2.50, 127.0.0.1` に対し GateAegis は `127.0.0.1`。この差は一致に含めていない。 [48 件の CSV](http-p0-slash.csv) · [31 構成](p0-slash.json) · [補足 11 構成](p0-followup-slash.json) · [重点 6 構成](p0-targets-slash.json) · [66 要求](p0-redirect-matrix-slash.json)

ネイティブ・移行ルートの信頼済み／未信頼の転送ヘッダー観測は前回と一致した。HTTP の `_`、HTTPS の明示証明書名、TLS 名がない場合の strict 拒否と出力保持、検証用 SNI の応答も維持した。ネイティブのテンプレートと内部エラーページを含め、独立実行した対象 Rust 回帰試験は 16 件すべて成功した。 [信頼境界と TLS の生データ](p0-slash-contracts.json) · [Rust 回帰ログ](p0-slash-rust-tests.txt)

## 再実行

Windows Git で列挙した作業ツリーから、追跡済みの未コミット変更 17 ファイルを含むスナップショットを WSL の `$HOME/gateaegis-p0-weakfish/slash.tar` に保存した。SHA-256 は `ac02889d577fb5b46b6223d81c7c7837bed4f48a1ccd11a4eae9a0b54d462e47`。`slash/` と `target-slash/` に隔離し、前回と同じ nginx OSS 1.30.9 を使用した。

```sh
cd "$HOME/gateaegis-p0-weakfish"
stage=$PWD
(cd slash && CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -p gateaegis \
  --target-dir "$stage/target-slash")
ng="$stage/tools/nginx"
ga="$stage/target-slash/debug/gateaegis"
export RUST_LOG=info PYTHONDONTWRITEBYTECODE=1
python3 audit/compare.py "$ng" "$ga" > out/http-slash.csv 2> out/http-slash.log
python3 audit/compare_p0.py "$ng" "$ga" --audit audit --nginx-sample tools/nginx-sample.conf \
  --inference slash/docs/benchmarks/inference-p1/nginx-loopback.conf > out/p0-slash.json
python3 audit/compare_p0_followup.py "$ng" "$ga" > out/p0-followup-slash.json
python3 audit/compare_p0_final.py "$ng" "$ga" > out/p0-targets-slash.json
python3 audit/compare_p0_redirect_matrix.py "$ng" "$ga" > out/p0-redirect-matrix-slash.json
python3 audit/compare_p0_design.py "$ng" "$ga" > out/p0-slash-contracts.json
python3 audit/compare_p0_slash_error.py "$ng" "$ga" > out/p0-slash-seven.json
```

`audit/` に今回の追加ハーネスがなければ、このディレクトリからコピーする。実測範囲はループバック HTTP、検証用証明書 1 名の HTTPS/SNI、stream TCP エコー。リダイレクトの製品標準本文、HTTP/2・HTTP/3、本番の証明書配備や外部上流は受入範囲外。CSV・JSON の比較フィールドで観測対象を確認できる。
