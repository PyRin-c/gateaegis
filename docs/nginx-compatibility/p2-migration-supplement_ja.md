# P2 補足の修正前実測

以下は修正前の記録。修正後の再比較、正常対照、残る意味上の差は [P2 最終独立受入](P2_final_ja.md) を参照。

**HTTP `geo` の明示入力が失われることを、出力 TOML と両サーバーの実応答で確認した。** `geo $arg_addr $p2_zone` を strict が無診断で受理し、CIDR と既定値だけを出力した。`?addr=192.0.2.8` に nginx は `example`、GateAegis は接続元の `local` を返した。 [提供範囲案の静的所見](P2_scope_ja.md) · [旧変換分岐](../../crates/gateaegis-core/src/migrate_nginx.rs#L1169) · [CIDR の評価](../../crates/gateaegis-core/src/traffic.rs#L296)

## 通常・strict と実応答

`4431972` の保全済み Windows 独立ビルドで、10 種類の設定を単独と通常 HTTP 併用の計 20 構成として検証した。通常変換は 20 件すべてを書き、GateAegis の `check` も通った。strict は **正例 8 件を受理し、手動診断が必要な 12 件も誤受理**した。後者は通常変換でも対象行に `MANUAL` が出ず、strict は新規出力を作成し、既存出力を上書きした。正例では通常出力と strict の出力が同じで、併用時の `/control` の固定応答設定も 10 件すべての下書きに残った。

nginx OSS 1.30.9 では同じ 20 構成が `nginx -t` を通った。単独 10 構成で同じ 17 要求を両製品に送信し、すべて HTTP 200 と `text/plain` を確認した。本文は nginx が 17/17、GateAegis が 10/17 で期待と一致した。GateAegis の 7 差は下表の 6 種類に分かれ、誤受理 12 構成とは別の集計。日時を返す応答は生データを残し、時刻値の同一性ではなく nginx の GMT 日付形式を検査した。 [Windows の結果](p2-migration-supplement-4431972.json) · [nginx の構文と応答](p2-migration-supplement-nginx-1.30.9.json)

| 再現ケース | 確認した本文または変換結果 |
| --- | --- |
| `geo-peer-control` | 入力変数のない `geo $p2_zone` は 3 要求すべて両方 `local`。クエリ値に左右されず接続元を使う |
| `geo-explicit-arg` | `?addr=192.0.2.8` で nginx は `example`、クエリなしで `unknown`。GateAegis は両方 `local`。`?addr=127.0.0.1` は両方 `local` |
| `map-supported-control` | `$uri` を入力とし、`$host` を含む個別値と既定値が、それぞれ両方で `special.test-hit`、`special.test-default` に展開された |
| `map-ssi-input` | `$date_local` を正規表現で分類。nginx は `input-matched`、GateAegis は `fallback` |
| `map-ssi-entry` | 該当する個別値 `$date_gmt` は nginx で日時に展開され、GateAegis ではリテラル。既定値 `fallback` は一致 |
| `map-ssi-default` | 該当する既定値 `$date_gmt` は nginx で日時に展開され、GateAegis ではリテラル。個別値 `explicit` は一致 |
| `sub-literal-control`、`sub-supported-replacement` | 定数検索と定数置換、定数検索と `${host}/ok` への置換は一致。`sub_filter_once off` で 2 箇所とも置換 |
| `sub-dynamic-search` | `$http_x_marker` を検索語とする構成。`X-Marker: before` に nginx は `found`、GateAegis は元の `before` |
| `sub-ssi-replacement` | 定数検索と `$date_gmt` への置換。nginx は日時、GateAegis はリテラル |

各試験の本文は表の値を 2 箇所で観測した。誤受理の受入条件は、nginx 側で構文が通る同じ入力に対し、`geo` と `map` は元の 3 行目、`sub_filter` は元の 8 行目を通常・strict 両方の `MANUAL` に含め、strict は終了 1 で新規出力を作らず既存出力を保持すること。既存の 56 構成は従来ハーネスで再実行し、前の実測 JSON とバイト単位で一致した。補足の正例だけを選ぶと GateAegis のハーネスも終了 0 になった。 [従来の 56 構成](P2_migration_ja.md)

## 再実行と範囲

補足スクリプトは既存 `compare_p2.py` の通常・strict 比較を再利用する。Windows 側では前回保全した exe（SHA-256 `c0c87a2a48fac10bc93607c7ad3ad68e114c9f57e77a484044a7d7317cea3d97`）を指定した。WSL 側ではキャッシュ済みの `.cache/nginx-review/nginx/usr/sbin/nginx` を直接使った。バイナリの SHA-256 は `e531d16d9633f0fe7c8915d490a9c7cebc3521227d407d4eb1580ff39a4a3ae0`。一時ディレクトリに自作設定と固定本文を置き、`127.0.0.1` の動的ポートだけで起動した。nginx のログ、PID、一時パスもその領域内に指定した。

Python 3.11 以降を使用する。各環境で前回保全した CLI またはキャッシュ済み nginx と、書込み可能な専用一時領域を指定する。

```powershell
$harness = 'docs/nginx-compatibility/p2-migration-supplement.py'
python -B $harness --gateaegis $cli --work-dir $work --output (Join-Path $work 'gateaegis.json')
```

```sh
python3 -B docs/nginx-compatibility/p2-migration-supplement.py \
  --nginx .cache/nginx-review/nginx/usr/sbin/nginx --work-dir "$work" --output "$work/nginx.json"
```

対象を絞る場合は `--case geo-explicit-arg` などを追加する。今回の全件実行は nginx が終了 0、修正前 GateAegis は誤受理を検出して終了 1。併用構成での HTTP 応答、GeoIP DB、外部モジュールやスクリプトを必要とする設定は今回の実機検証の範囲外。 [補足ハーネス](p2-migration-supplement.py)
