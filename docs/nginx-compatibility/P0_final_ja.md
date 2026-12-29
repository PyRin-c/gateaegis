# P0 最終受入の独立検証

この文書は設計再点検前の受入記録です。転送ヘッダー・証明書名・アクセス判定を修正した後の結果と追加で確認した残件は [設計修正後の独立検証](P0_design_review_ja.md) を参照してください。

**今回の受入範囲で P0 の残件は確認されなかった。** `error_page` の内部転送先が `return 302` の再現例で、GateAegis は nginx と同じ 302、Location、`X-Query` を返した。定数とクエリ変数の `add_header … always`、暗黙 root の strict 拒否、明示 root での実ファイル配信も再確認した。以前に一致したケースに後退はなく、凍結比較では P1 の 8 件の差が残る。

## 同じ試験の再実行

凍結した [`compare.py`](compare.py) は **40 件一致、8 件に差**。[最終受入 CSV](http-p0-accepted.csv) は [302 修正前の CSV](http-p0-final.csv) とバイト単位で一致し、2 回の実行で同じ結果だった。[当初の修正前](http-p0-baseline.csv) の 24 件一致から 16 件改善した。一致から不一致への変化は 0 件。SIGHUP の設定更新、破損設定と bind 変更の拒否、設定復元は成功した。

| 分類 | ケース |
| --- | --- |
| 一致に改善（16 件） | `folder`, `empty-folder`, `multiple-index`, `index-routing`, `server-root`, `server-return`, `unknown-host`, `multi-wildcard`, `variable-header`, `return-vars`, `relative-redirect`, `rewrite`, `proxy-default-headers`, `proxy-no-slash`, `proxy-redirect`, `proxy-intercept` |
| 差が不変（8 件） | `mime`, `unknown-extension`, `head-range`, `if-match`, `if-unmodified-since`, `precompressed`, `static-post`, `proxy-large-post` |

凍結版の 8 件は MIME、HEAD と Range、静的配信の前提条件、圧縮、静的 POST の `Allow`、本文サイズ上限の差。既知のケースごとの値は [フェーズ 2 の報告](P0_after_ja.md) を参照。

### 31 構成の内訳

| 分類 | 件数 | ケース |
| --- | --- | --- |
| 実応答が一致 | 15 | `implicit-default`, `explicit-default`, `static-and-redirect`, `proxy-headers-location-errors`, `explicit-proxy-redirect`, `explicit-proxy-intercept`, `unsupported-proxy-variable`, `multi-index`, `return-url`, `var-header`, `variables`, `stream`, `proxy-root`, `spa`, `cache-path`。末尾 3 件の実測は補足試験の結果を使用 |
| nginx の構文検査成功、GateAegis の strict 拒否 | 11 | `named`, `regexp-host`, `rate`, `prefix-replace`, `timeout`, `grpc`, `log-format`, `nested`, `body-size`, `proxy-cache-key`, `auth-request` |
| nginx の受理未確認、GateAegis の strict 拒否 | 5 | `nginx-sample`, `inference`, `https`, `fcgi`, `mail`。配布の include、名前解決や外部依存を含むため、元台帳と同じ範囲で移行を検査 |

拒否 16 件はすべて行番号付きで、新規出力を作らず、2 回目も既存出力をバイト単位で保持した。受理された 15 件は通常・構文検査に成功し、補足試験まで含めて設定検査のみで終了した受理例は 0 件。[31 構成の実行記録](p0-accepted.json) · [補足 11 構成の実行記録](p0-followup-accepted.json)

同じ補足 11 構成のうち、上の表と重なる `proxy-root`, `spa`, `cache-path` を除いた 8 構成は、実測一致 5 件と strict 拒否 3 件だった。一致は `request-variables-on-internal-routing`, `http-scope-and-empty-proxy-header`, `error-page-with-query`, `error-page-target-constant-header`, `underscore-name-and-default`。拒否は `implicit-root-installed-files`, `unsupported-connection-variable`, `validate-serialized-proxy-protocol`。いずれも nginx の構文検査が成功し、GateAegis は該当行を診断して既存出力を保持した。フェーズ 2 で一致していた補足ケースに後退はなかった。

### 追加修正の重点確認

| ケース | 観測 |
| --- | --- |
| 暗黙 root、`location / { }` あり | nginx は `/page.html` を `200 text/html` で配信。GateAegis は `line 6: location` に implicit document root の `MANUAL`、終了 1。新規出力なし、既存出力保持 |
| 暗黙 root、server のフォールバック | nginx は同じファイルを配信。GateAegis は `line 3: server` に同じ `MANUAL`、終了 1。新規出力なし、既存出力保持 |
| 同等サイトで `root html` を明示 | strict と通常・構文検査を通過し、両製品とも `/page.html` は `200 text/html`、本文 `exact root`。存在しないファイルのステータスは 404、明示した `/health` は `200 healthy` |
| 定数の `add_header X-Query marker always` | 直接 `/custom` は 200、内部エラーページは 404。両経路で両製品の `X-Query: marker`、`text/plain`、本文 `custom` が一致 |
| `add_header X-Query $arg_from always` | 直接 `/custom?from=direct` は `200` と `X-Query: direct`。`/gone?from=client` を `/custom?from=error` に内部転送すると `404` と `X-Query: error`。両製品で Content-Type と、元の `$request_uri` を含む本文も一致 |
| `error_page` の転送先が 302 | 直接アクセスと内部転送の両方で `302`、`Location: http://app.test:PORT/help?from=404`、`X-Query: routed` が一致 |

重点確認の 6 構成は実測一致 4 件、行番号付き strict 拒否 2 件。上の 31 構成や補足 11 構成の件数とは別に記録した。[重点 6 構成の実行記録](p0-targets-accepted.json)

## 302 の再現例と追加比較

`error-page-target-return-302` は静的ファイルの 404 に対し、同一サーバー内の `/help-redirect` へ内部転送する。転送先はメンテナンス案内への 302 を返す。

```nginx
root html;
error_page 404 /help-redirect;
location = /help-redirect {
    add_header X-Query routed always;
    return 302 /help?from=404;
}
```

| リクエスト | nginx 1.30.9 | 302 修正前の GateAegis | 最終受入ビルド |
| --- | --- | --- | --- |
| `GET /help-redirect` | `302`、`Location: http://app.test:PORT/help?from=404`、`X-Query: routed` | nginx と同じ | nginx と同じ |
| `GET /gone` | `302`、`Location: http://app.test:PORT/help?from=404`、`X-Query: routed` | `404`、Location と `X-Query` なし、本文 `not found` | nginx と同じ 302 とヘッダー |

nginx の `-t`、GateAegis の strict と通常・構文検査は成功した。302 修正前の [重点 6 構成の記録](p0-final-targets.json) を保持した。

実装担当のリダイレクトマトリクスを、任意の 2 バイナリで実行できる形にした。301・302・303・307・308・200・410 と `error_page` の既定・`=200`・`=307`・`=418`、相対と絶対の転送先、URL 単独 return、内部転送時の POST から GET への変更を含む。33 構成の直接アクセスと内部転送を比較し、最終受入ビルドは **66 要求中 66 件一致**。302 修正前の独立ビルドで同じハーネスを実行すると 41 件一致、25 件に差だった。この 66 件は上の構成集計に含めていない。[追加マトリクスの実行記録](p0-redirect-matrix-accepted.json)

## 実行環境と再現コマンド

Windows Git で列挙した追跡済み・非無視の追跡外ファイルから、追跡済みファイル 16 件の未コミット変更を含むスナップショットを作成した。WSL の `$HOME/gateaegis-p0-weakfish/accepted.tar` の SHA-256 は `bdeb4167ee9d8e58cde7dec5e8e1fe7bdd324458d8cb2d7a1381053d81583faf`。`accepted/` と `target-accepted/` に隔離し、Rust の既定 feature でビルドした。nginx は [修正前](P0_baseline_ja.md) に確認した同じ OSS 1.30.9 のバイナリ。HTML や上流はテスト用で、空きループバックポートを使った。

```sh
cd "$HOME/gateaegis-p0-weakfish"
stage=$PWD
(cd accepted && CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -p gateaegis \
  --target-dir "$stage/target-accepted")
ng="$stage/tools/nginx"
ga="$stage/target-accepted/debug/gateaegis"
export RUST_LOG=info PYTHONDONTWRITEBYTECODE=1
python3 audit/compare.py "$ng" "$ga" > out/http-accepted.csv 2> out/http-accepted.log
python3 audit/compare_p0.py "$ng" "$ga" --audit audit \
  --nginx-sample tools/nginx-sample.conf \
  --inference accepted/docs/benchmarks/inference-p1/nginx-loopback.conf > out/p0-accepted.json
python3 audit/compare_p0_followup.py "$ng" "$ga" > out/p0-followup-accepted.json
python3 audit/compare_p0_final.py "$ng" "$ga" > out/p0-targets-accepted.json
python3 audit/compare_p0_redirect_matrix.py "$ng" "$ga" > out/p0-redirect-matrix-accepted.json
```

ステージングを作り直す場合は、[重点確認ハーネス](compare_p0_final.py) と [追加マトリクスのハーネス](compare_p0_redirect_matrix.py) も `audit/` へコピーする。追加マトリクスは status、Location、`X-Query`、`X-Normal`、`X-Origin` を比較し、Location がない応答では本文も比較した。Location を持つ応答の製品標準本文と、一部のステータスのみを比較する要求は、各実行記録の比較フィールドを参照。P0 実測の範囲はローカル HTTP と stream の TCP エコー。外部 DNS、TLS、HTTP/2・3、本番の上流運用は未確認。
