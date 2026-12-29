# P0 修正後の独立検証

この文書は追加修正前のフェーズ 2 の記録。定数・変数ヘッダーと暗黙 root の再検証、および後から確認した 302 の残件は [最新版の独立検証](P0_final_ja.md) を参照。

凍結した 48 件では **40 件一致、8 件不一致**。修正前の 24 件一致から 16 件改善し、既存の一致から不一致への変化は 0 件だった。追加試験で、`error_page` による内部転送時に転送先の `add_header … always` が消える **P0 の残件**を再現した。暗黙のドキュメントルートでは、警告付きで移行を受理して 404 を返す仕様を確認した。元の暗黙ルートにファイルが存在する構成では、strict 成功後も静的配信を失うため、受入判断が必要になる。

## 凍結した HTTP 比較

同一の nginx OSS 1.30.9 と Ubuntu 24.04.2 WSL を使った。`compare.py` は同じ入力を strict で移行し、通常の設定検査を経て両製品を順に起動した。nginx 側の観測値は [修正前](http-p0-baseline.csv) と [修正後](http-p0-after.csv) で全 48 件一致。修正後の 2 回の CSV もバイト単位で一致した。GateAegis の SIGHUP では設定更新、破損設定の拒否、bind 変更の拒否、設定復元に成功した。

| 分類 | ケース |
| --- | --- |
| 不一致から一致へ移行（16 件） | `folder`, `empty-folder`, `multiple-index`, `index-routing`, `server-root`, `server-return`, `unknown-host`, `multi-wildcard`, `variable-header`, `return-vars`, `relative-redirect`, `rewrite`, `proxy-default-headers`, `proxy-no-slash`, `proxy-redirect`, `proxy-intercept` |
| 一致から不一致へ移行（0 件） | 該当なし |
| 修正前から差が不変（8 件） | `mime`, `unknown-extension`, `head-range`, `if-match`, `if-unmodified-since`, `precompressed`, `static-post`, `proxy-large-post` |

残る 8 件は MIME、HEAD と Range、静的配信の前提条件、圧縮、静的 POST の `Allow`、本文サイズ上限。うちステータス差は `head-range`（206 → 200）、`if-match` と `if-unmodified-since`（412 → 200）、`proxy-large-post`（413 → 200）の 4 件で、いずれも修正前と同じだった。

## P0 向けの 31 構成と補足実測

| 分類 | 結果 |
| --- | --- |
| 選択した実応答が一致（12 件） | `implicit-default`, `explicit-default`, `static-and-redirect`, `proxy-headers-location-errors`, `explicit-proxy-redirect`, `explicit-proxy-intercept`, `unsupported-proxy-variable`, `multi-index`, `return-url`, `var-header`, `variables`, `stream` |
| 元のハーネスでは設定検査まで（3 件） | `proxy-root`, `spa`, `cache-path`。`compare_p0.py` はこれらに実測手順を持たないため、[補足ハーネス](compare_p0_followup.py) で元入力を再使用した。URI と上流ヘッダー、実ファイルと SPA フォールバック、キャッシュ初回と上流に届かない再取得が順に一致した |
| nginx 構文検査が通った構成を、行番号付きの理由で strict 拒否（11 件） | `named`, `regexp-host`, `rate`, `prefix-replace`, `timeout`, `grpc`, `log-format`, `nested`, `body-size`, `proxy-cache-key`, `auth-request`。P0 台帳入力の `named`, `regexp-host`, `rate` は拒否後の一致集計から除外 |
| strict 拒否、元台帳に nginx 構文検査の記録がない構成（5 件） | `nginx-sample`, `inference`, `https`, `fcgi`, `mail`。行番号付き診断を確認した。元台帳の試験条件を踏襲したため、配布 include、TLS 上流の名前解決、FastCGI の include、メール構成等を含む nginx 側の受理は今回未確認 |
| 不正な拒否・無効な生成物・実行失敗 | 31 構成では確認されなかった。strict 拒否の 16 件は全件で新規ファイルを作らず、2 回目の実行でも既存ファイルをバイト単位で保持した |

`unsupported-proxy-variable` は修正前に未対応だった `$server_protocol` を使うケース名。修正後は両製品とも上流に `HTTP/1.1` を渡した。別の未対応変数 `$connection_requests` では nginx が上流に `1` を渡し、修正後の GateAegis は strict で `proxy_set_header` の行を指して拒否し、既存出力を保持した。別名ホストでの `$server_name`、`$host`、内部転送後の `$uri`、元の `$request_uri`、明示ヘッダー継承と空値による削除は補足実測で一致した。`server_name _` のテストでは、未知ホストが先頭のサーバーを選び、Host が `_` の要求だけが `_` を選んだ。

URL 単独の `return` は同一 Linux 環境で両製品とも 302 と `https://app.test/next`。第 2 index 候補へのフォールバック、index の内部転送、未知ホストと完全一致ホストの未定義パス、多段ワイルドカード、末尾スラッシュとクエリも一致した。既定と明示の転送ヘッダーは実上流で、Location の既定・明示置換と `off` は 302 で比較した。404 と 503 の上流応答では、既定の通過、明示した傍受、location での傍受無効化、ローカル `error_page` をステータス・本文・Content-Type で比較した。stream 専用試験では、通常・構文検査、TCP エコーに成功し、生成 TOML の HTTP リスナーとルートは 0 件だった。

## 残件の再現

**`error_page` の内部転送先で設定した応答ヘッダーが落ちる。** `error-page-target-constant-header` は nginx 構文検査、GateAegis の strict と通常・構文検査を通過した。構成の要点は `root html; error_page 404 /custom; location = /custom { add_header X-Query marker always; return 200 custom; }`。直接 `/custom` を要求すると、両製品とも 200 と `X-Query: marker` を返す。`GET /gone` では両製品とも `404`、`text/plain`、本文 `custom`。nginx は `X-Query: marker` を返すが GateAegis は返さない。`error-page-with-query` でも、転送先のクエリを展開した本文は一致し、`add_header X-Query $arg_from always` の `X-Query: error` が同じように消えた。修正前はこの構成でエラーページ自体に到達せず 200 の診断本文だった。応答ヘッダーの欠落は既存問題の修正後に観測された残差で、凍結版での新規不一致はない。

**暗黙 root の警告と配信継続。** `implicit-root-installed-files` は nginx のテスト prefix 配下に `html/page.html` を作り、構成に `root` を書かず `location / { }` を置く。`GET /page.html` は nginx で `200 text/html` と本文 `exact root`、GateAegis で 404 と空本文。存在しない `/missing.html` は両製品で 404、明示した `/health` は両製品で `200 healthy`。GateAegis は `location` の行に暗黙 root の警告を出した上で strict を成功させる。[移行仕様](../config-inspection_ja.md) に記載された動作であり、自動移行で配信を維持する必要がある場合は、元の root を明示するか、確認まで strict を止める必要がある。

## テスト変更の点検と再実行

既存の `nginx` 移行単体テストは `limit_req_zone`、`least_conn`、`limit_req` の診断を明示的に期待するようになり、生成物の TOML 検査は残っている。PROXY protocol 移行テストでは、信頼プロキシが空の draft を受理する期待値が、`listen` の診断と設定検査失敗の期待値に変わった。補足入力 `validate-serialized-proxy-protocol` では nginx の構文検査が成功し、修正前は strict 成功後の設定検査が失敗。修正後は strict が生成 TOML の検証エラーを報告し、既存ファイルを保持した。追加されたデータプレーンの Rust テストは応答本文と Content-Type を検査するが、`error_page` の転送先に `add_header` を置いていない。今回の残件はそのテストでは検出できない。

WSL の同じソースで `cargo test --locked --workspace --no-fail-fast` を実行し、44 集計で 690 件成功、失敗と無視は 0 件だった。ログはステージングの `out/test-after.log` に保存した。

Windows Git で追跡済みと非無視の追跡外ファイルを列挙し、その時点の作業ツリーを WSL の `$HOME/gateaegis-p0-weakfish/after.tar` に収録した。15 ファイルの追跡済みの未コミット変更を含むスナップショットの SHA-256 は `247dd1384e71037010ab0dccc1604934de8184dd394b8e711886a15ca3aad2d3`。隔離した `after/` と `target-after/` を使い、修正前に保存した `head.tar` と `target-baseline/` は保持した。

```sh
cd "$HOME/gateaegis-p0-weakfish"
stage=$PWD
(cd after && CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -p gateaegis \
  --target-dir "$stage/target-after")
ga="$stage/target-after/debug/gateaegis"
ng="$stage/tools/nginx"
export RUST_LOG=info PYTHONDONTWRITEBYTECODE=1
python3 audit/compare.py "$ng" "$ga" > out/http-after.csv 2> out/http-after.log
python3 audit/compare_p0.py "$ng" "$ga" --audit audit \
  --nginx-sample tools/nginx-sample.conf \
  --inference after/docs/benchmarks/inference-p1/nginx-loopback.conf > out/p0-after.json
# compare_p0_followup.py を docs/nginx-compatibility から audit/ へコピーして実行する。
python3 audit/compare_p0_followup.py "$ng" "$ga" > out/p0-followup-after.json
```

各 JSON に実際の診断、両製品の応答、比較フィールドを記録した。[31 構成の実行記録](p0-after.json) · [補足 11 構成の実行記録](p0-followup-after.json)
