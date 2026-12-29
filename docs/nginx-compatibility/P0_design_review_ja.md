# P0 設計修正後の独立検証

この文書は `error_page` の末尾スラッシュ補完を再修正する前の記録です。ここで確認した 404 の差は解消しました。[最新の P0 受入結果](P0_slash_acceptance_ja.md) に再測定と根拠を載せています。

転送ヘッダーの信頼境界、HTTP 名と TLS 証明書名の分離、末尾スラッシュへの転送前のアクセス判定は、設計修正後の挙動を確認できた。凍結版は **48 件中 40 件一致、P1 の既知差 8 件、後退 0 件**。追加実測では、明示した前提に基づく nginx との差と、strict が受理する `error_page` の末尾スラッシュ補完の残件を区別した。

## 同一条件での再比較

| 試験 | 設計修正後の結果 |
| --- | --- |
| 凍結 48 件 | 40 件一致、8 件に差。[設計修正後 CSV](http-p0-design.csv) は [直前の受入 CSV](http-p0-accepted.csv) とバイト単位で一致。SIGHUP の更新・破損設定と bind 変更の拒否・復元も成功 |
| 追加 31 構成 | 実測一致 14 件、意図した差 1 件、strict 拒否 16 件。拒否のうち nginx の構文検査合格は 11 件、受理未確認は 5 件。全拒否で新規出力なし・既存出力保持。設定検査で終わる 3 件は補足試験で実測した |
| 補足 11 構成 | 実測一致 8 件、strict 拒否 3 件。一致のうち `proxy-root`、`spa`、`cache-path` は追加 31 構成に含まれる。同じ結果を別集計に加算していない |
| 重点 6 構成 | 実測一致 4 件、暗黙 root の行番号付き strict 拒否 2 件。`error_page` の定数・クエリ変数ヘッダーと 302、明示 root の配信を維持 |
| リダイレクト 66 要求 | 選択した status、Location、応答ヘッダー、Location のない応答の本文がすべて一致。構成数とは別計上 |

修正前の 24 件一致から改善した 16 件をすべて保持した。P1 の差は `mime`、`unknown-extension`、`head-range`、`if-match`、`if-unmodified-since`、`precompressed`、`static-post`、`proxy-large-post`。追加 31 構成で直前の判定から動いたのは `proxy-headers-location-errors` の 1 構成で、その中の 2 要求で上流の XFF が異なった。残る比較項目の後退は確認しなかった。

実データ。[追加 31 構成](p0-design.json) · [補足 11 構成](p0-followup-design.json) · [重点 6 構成](p0-targets-design.json) · [リダイレクト 66 要求](p0-redirect-matrix-design.json)

## 設計上の境界の確認

### 転送ヘッダー

追加 31 構成の `default-passed-xff` は nginx が上流に `192.0.2.50` を渡す一方、GateAegis ではヘッダーなし。`explicit-headers` は nginx の `192.0.2.50, 127.0.0.1` に対し GateAegis は `127.0.0.1`。URI、その他の比較対象の明示ヘッダー、Location、エラー応答は一致した。生の値を JSON に保持し、構成全体を実測一致には数えていない。

独立したローカル試験でも、未信頼の移行ルートでは `X-Forwarded-For`・`X-Forwarded-Host`・`X-Forwarded-Proto`・`X-Real-IP` が上流から消えた。明示テンプレートは、除去後のヘッダーと接続元から値を生成した。ループバックを信頼済みにすると、移行ルートの入力値と `$proxy_add_x_forwarded_for` の値は `set_real_ip_from` と `real_ip_header` を設定した nginx と一致した。ネイティブルートでは従来どおり信頼判定の後に転送ヘッダーを生成し、未信頼時は XFF が `127.0.0.1`、信頼時は `192.0.2.50, 127.0.0.1` だった。ネイティブの上流 Host は `app.test`、移行ルートは `proxy_pass` の authority を使用した。 [入口の判定](../../crates/gateaegis-core/src/http_sec.rs#L629) · [上流への組み立て](../../crates/gateaegis-core/src/proxy.rs#L3916) · [実測の全ヘッダー](p0-design-contracts.json)

### HTTP 名と証明書名

同じ構成に `_`、`bad_label.test`、`cert.test` を並べ、別の既定 vhost と比較した。両製品で HTTP の `_` と `bad_label.test` は対象の vhost を選び、未知ホストは既定側に入った。出力された証明書名は `cert.test` のみで、テスト証明書を信頼したクライアントからの SNI `cert.test` で両製品とも `200 named`。`_` のみ、`bad_label.test` のみ、または名前省略の HTTPS 構成は、nginx の `-t` が通る状態で GateAegis strict が拒否した。診断は明示名の行 5 または名前省略時の server の行 3。全件で新規出力なし、既存出力保持を確認した。 [証明書の回帰試験](../../crates/gateaegis-core/src/migrate_nginx.rs#L4306) · [実測](p0-design-contracts.json)

### 末尾スラッシュとルート判定

プロキシの `/blocked?q=one` と認証情報なしの `/protected?q=one` は、nginx ではどちらも 301。GateAegis はそれぞれ 403、`WWW-Authenticate` 付き 401 だった。認証が通る `/protected?q=one` と公開の `/public?q=one` は両製品でクエリを保持した 301。静的ディレクトリの ACL 拒否は両方 403。これらのケースでは上流への HTTP 要求は観測されなかった。Rust 回帰試験では、ACL と認証を優先し、許可されたルートのローカルフックを 1 回実行し、フックによる拒否や応答変更を反映することも確認した。 [処理順](../../crates/gateaegis-core/src/server.rs#L6253) · [フックの試験](../../crates/gateaegis-core/tests/conformance_harness.rs#L1185) · [実測](p0-design-contracts.json)

## 残件と再現条件

**`error_page` の内部転送先が末尾スラッシュで補完される構成。** 実ファイルのない `/missing?q=one` を次の構成で要求した。nginx の構文検査、GateAegis の strict と通常設定検査はいずれも成功する。

```nginx
root html;
location /missing { error_page 404 /public; }
location /public/ { proxy_pass http://127.0.0.1:ORIGIN/; }
```

nginx は `301` と `Location: http://app.test:PORT/public/` を返し、GateAegis は Location のない元の `404` を返す。直接 `/public?q=one` への要求は両方 301。直前の `target-accepted` でも内部転送は 404 で、当時は上流に到達していた。設計修正後は、内部エラー処理が末尾スラッシュだけの一致で元のエラーを返すため、上流へ到達しない。安全上のガードは維持しつつ、公開ルートでもリダイレクトを保持できない場合は、strict で元の設定行を診断する余地がある。このケースを 302 明示 return の再発や、意図した未信頼 XFF の差には数えていない。 [分岐](../../crates/gateaegis-core/src/server.rs#L10058) · [再現ハーネス](compare_p0_design.py) · [実測](p0-design-contracts.json)

## ネイティブ契約と利用者向け案内

- `$arg_*` と `$is_args` は移行ルートに限定された。公開 `expand_request_vars` とネイティブのテンプレートは従来どおり。ネイティブの内部エラーページとクエリの既存結果は実機の Rust 回帰試験で確認した。不正な rewrite 後の URI を 400 にする今回の追加分は移行ルートでのみ有効だとコードを確認した。 [acl.rs](../../crates/gateaegis-core/src/acl.rs#L436) · [rewrite](../../crates/gateaegis-core/src/server.rs#L6130) · [ネイティブ回帰試験](../../crates/gateaegis-core/tests/conformance_harness.rs#L1516)
- `MatchedRoute` の公開フィールドは HEAD と同じ。旧 TOML は `nginx` を省略できる。Rust の公開 `RouteConfig` を全フィールド列挙で構築する呼び出し元には `nginx: None` 等の変更が残る。同一リスナーにネイティブと移行ルートを混用できない点も含め、現行ガイドの案内は変更内容と整合する。 [MatchedRoute](../../crates/gateaegis-core/src/router.rs#L366) · [RouteConfig](../../crates/gateaegis-core/src/config.rs#L987) · [移行ガイド](../config-inspection_ja.md#L77)
- `verify-nginx --json` は再生準備失敗時に stdout が空、診断が stderr で、終了コードは非ゼロ。再生できた場合の `replay` はオブジェクトのまま。回帰試験とガイドがこの区別を明示する。 [CLI 回帰試験](../../crates/gateaegis/tests/inspection_cli.rs#L175) · [移行ガイド](../config-inspection_ja.md#L37)

独立実行した Rust の対象回帰試験は 16 件すべて成功した。対象は移行データプレーン 5 件、ネイティブのテンプレートと内部転送 1 件、変数・vhost・証明書等の単体 5 件、CLI 5 件。 [回帰ログ](p0-design-rust-tests.txt)

## 再実行

Windows Git で列挙した作業ツリーファイルを、未コミットの追跡済み 16 ファイルを含めて WSL の `$HOME/gateaegis-p0-weakfish/design.tar` に保存した。SHA-256 は `b0799e1c6fe801c3df17f3084708c05378f29f080ea6afa9abe938b7a6666921`。`design/` と `target-design/` に隔離し、従来の nginx OSS 1.30.9 を使用した。以下はすべて同じ WSL ステージングで、Python ハーネスを `audit/` にコピーして実行する。最後のハーネスは一時的な検証用証明書の生成にローカルの `openssl` コマンドを使う。

```sh
cd "$HOME/gateaegis-p0-weakfish"
stage=$PWD
(cd design && CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -p gateaegis \
  --target-dir "$stage/target-design")
ng="$stage/tools/nginx"
ga="$stage/target-design/debug/gateaegis"
export RUST_LOG=info PYTHONDONTWRITEBYTECODE=1
python3 audit/compare.py "$ng" "$ga" > out/http-design.csv 2> out/http-design.log
python3 audit/compare_p0.py "$ng" "$ga" --audit audit --nginx-sample tools/nginx-sample.conf \
  --inference design/docs/benchmarks/inference-p1/nginx-loopback.conf > out/p0-design.json
python3 audit/compare_p0_followup.py "$ng" "$ga" > out/p0-followup-design.json
python3 audit/compare_p0_final.py "$ng" "$ga" > out/p0-targets-design.json
python3 audit/compare_p0_redirect_matrix.py "$ng" "$ga" > out/p0-redirect-matrix-design.json
python3 audit/compare_p0_design.py "$ng" "$ga" > out/p0-design-contracts.json
```

実測はループバック HTTP、検証用証明書の HTTPS/SNI 1 名、stream TCP エコーに限った。HTTP/2・HTTP/3、本番の証明書配備、外部上流やプロキシの信頼設定は未検証。生の比較値と、ケースごとの比較フィールドは各 CSV・JSON に記録した。
