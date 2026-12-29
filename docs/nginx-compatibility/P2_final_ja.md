# P2 最終独立受入（後置 `hostnames` 修正後）

**後置の `hostnames` で起きていた分岐の回帰は解消した。** nginx OSS 1.30.9 と同じ設定を Windows・WSL の独立ビルドで比較し、8 要求すべてで HTTP ステータス・Content-Type・本文が一致した。単独と通常 HTTP 併用の 2 構成は nginx の `-t` を通り、GateAegis も通常変換・strict ともに受理した。 [最新版の集約証拠](p2-migration-hostnames-acceptance.json)

| `X-Marker` の値 | nginx・Windows・WSL の分岐 |
| --- | --- |
| `example.test`、`example.test.` | `other`。追加修正直前版はこの 2 要求で `early` を返した |
| `.example.test`、`.example.test.` | `early`。`hostnames` より前の `.example.test` はリテラル |
| `a.nested.example.test`、`a.nested.example.test.` | `later`。`hostnames` より後ろの `*.nested.example.test` はマスク |
| `.example.test..`、`a.nested.example.test..` | `other`。無視する末尾ドットは 1 つだけ |

既存 100 構成は正例 **28 受理**、**72 拒否**。該当設定行の `MANUAL`、新規出力なし、既存出力のバイト保持を前回と同じ基準で再確認した。受理構成の実応答 **19 要求**は nginx と一致。`volatile` の 4 構成は引き続き厳格変換が拒否し、旧 TOML とネイティブ TOML はバイトを変えず各 3 要求が前後で一致した。 [比較結果](p2-migration-hostnames-acceptance.json) · [前回の構成別証拠](p2-migration-acceptance.json)

凍結 48 件は **46 一致・許容差 2**で、CSV は P1 最終版とバイト一致した。P0 のガード 8 件、31 構成、補足 11、重点 6、リダイレクト 66、末尾スラッシュ 7 を再実行し、確定済みの比較結果を維持した。補足 11 の本文に入る接続ポートだけは実行ごとに割り当てられるため、比較時にその部分を正規化した。P1 の契約 **91/91**、バッファ・期限 **52/52**、旧 P0 TOML の保持も再確認した。Windows の Rust 試験 17 件と Rust 1.88.0 のライブラリ検査が成功した。 [P0/P1 の再確認結果](p2-migration-hostnames-acceptance.json) · [P1 最終受入](P1_final_ja.md)

### 再実行と切替範囲

今回の作業ツリーのソースアーカイブは SHA-256 `d355f809fe57124ba9d019e63d6172484ea55721b56221d732f696e5058beead`。前回の専用ターゲットを再利用し、`CARGO_INCREMENTAL=0` と `CARGO_PROFILE_DEV_DEBUG=0` で `cargo build --locked -j 2 -p gateaegis` を実行した。Windows・Linux・nginx の実行ファイルの SHA-256 は集約証拠に記録した。 `$ga` には再ビルドした各環境の GateAegis、`$ng` にはキャッシュ済み `.cache/nginx-review/nginx/usr/sbin/nginx` または同等の nginx OSS 1.30.9、`$work` には専用一時領域を指定する。次の `--gateaegis` コマンドは Windows でも同じ引数で実行できる。 [使用ハーネス](p2-migration-supplement.py) · [清掃後の対照ビルド手順](#清掃後の再実行)

```sh
h=docs/nginx-compatibility/p2-migration-supplement.py
python3 -B "$h" --nginx "$ng" --case map-hostnames-after-entry --work-dir "$work" --output "$work/nginx-edge.json"
python3 -B "$h" --gateaegis "$ga" --case map-hostnames-after-entry --work-dir "$work" --output "$work/gateaegis-edge.json"
```

今回の一致は単独構成の代表的な入力を対象にした。通常 HTTP 併用構成は変換・構文・出力を検査した。DB や外部モジュールを必要とする構成の nginx 受理・実動作、全てのマスクや正規表現の組み合わせ、外部委譲先との同等性は未確認。`volatile` に依存する経路など、手動移行が必要なサイトの切替判定は従来どおり。 [P2 の提供範囲案](P2_scope_ja.md) · [サイト別切替判定](../operations/nginx-p2_ja.md)

### 旧 WSL 領域の証拠保全

旧 P0/P1 の一次出力、実行時の監査スクリプト、nginx とサンプル設定、当時のソースアーカイブ、P1 の旧 TOML 比較に使う `target-slash/debug/gateaegis` を、清掃対象とは別の保持領域の `p0-p1-evidence.tar.gz` に保全した。126 ファイルすべてについて、アーカイブ内のバイト列と元ファイルの SHA-256 を照合済み。マニフェストは同じ領域に置いた。旧 `audit/compare.py` はリポジトリ版と SIGHUP のログ待ちの記述が異なるため、旧実行を再現する場合はアーカイブ内の版を使う。 [アーカイブの検証値](p2-migration-hostnames-acceptance.json)

旧ステージの展開済みソース 8 ディレクトリは、対応するソースアーカイブと追加・欠落・変更がないことを確認した。保全先を除外したうえで、旧ステージ `gateaegis-p0-weakfish` 内の展開ソース、Cargo ターゲット、パッケージ展開物は清掃候補にできる。旧 P0 の CLI が必要な場合は、保持アーカイブから `target-slash/debug/gateaegis` を専用の再実行領域へ展開し、`compare_p1_old_toml.py` の `$p0` に指定する。今回の検証では原本を削除していない。

---

# 後置 `hostnames` 修正前の受入記録

**既存 100 構成の受入基準を満たした。追加で、`hostnames` をマップ項目より後ろに置く構成に回帰を 1 件確認した。** 既知の本文差 5 要求は解消した。`map`・`geo` の `volatile` 4 構成は、strict が元の行を示して拒否し、新規出力を作らず既存出力を保持した。追加回帰の条件に当たるサイトは切替を保留する。 [最新の判定・応答・試験結果](p2-migration-acceptance.json) · [P2 の提供範囲案](P2_scope_ja.md) · [サイト別切替判定](../operations/nginx-p2_ja.md)

## 既存 100 構成と実応答

| 比較 | strict 受理 | strict 拒否・出力保持 | 実応答の確認 |
| --- | ---: | ---: | --- |
| 当初の 56 構成 | 8 | 48 | 特殊機能のテキスト移行を検査。今回の nginx 構文・実応答集計には含めない |
| 補足 20 構成 | 8 | 12 | nginx 構文 20/20。移行した正例の 7 応答が双方一致 |
| 評価順と変数の 12 構成 | 4 | 8 | nginx 構文 12/12。移行した正例の 3 応答が双方一致 |
| MIME・マップ・`volatile` の 12 構成 | 8 | 4 | nginx 構文 12/12。移行した正例の 9 応答が双方一致 |
| 合計 | **28** | **72** | **19 実応答一致**。nginx だけで実行した 17 応答は一致に含めない |

拒否 72 構成では、通常変換・新規出力先での strict・既存出力先での strict が報告する `MANUAL` の行とディレクティブを照合した。新規出力なし・既存出力のバイト保持を全件で確認した。受理 28 構成では通常出力と strict 出力が一致し、併用構成では通常 HTTP の対照ルートも下書きに残った。実応答は単独構成の HTTP ステータス・Content-Type・本文を比較した。mail 単独、動的モジュール単独、変数で上流を選ぶ stream GeoIP の単独・併用の計 4 構成は、通常変換が無効な下書きを報告し、従来どおり `check` に失敗した。 [構成別の診断と測定値](p2-migration-acceptance.json)

| 追加修正前の差 | 追加修正後 |
| --- | --- |
| `sub_filter_types text/plain` で HTML の置換が欠落 | `/probe.html` と `/probe.txt` がともに nginx と同じ `filtered` |
| 文字列キー `before` に対し `BeFoRe` が既定値に落ちる | nginx と同じ `matched` |
| `~^before first; before exact;` が記述順で正規表現に合う | 完全一致を優先し、nginx と同じ `exact` |
| 短いホストマスクが先に一致した 2 要求 | `nested.example.test` と `deep.nested.example.test` がともに `narrow` |
| `map`・`geo` の `volatile` が無診断で消える | 単独・併用の 4 件すべてで親ディレクティブの 3 行目に `MANUAL`。診断に `volatile` と再評価の理由が含まれ、strict が出力を保護 |

## この段階で検出した回帰と再現

nginx 1.30.9 は `hostnames` より前の項目を通常の文字列キーとして登録する。以下の設定は nginx の `-t` に通るが、今回の変換器はブロック全体で `hostnames` の有無を調べ、手前の `.example.test` にもマスクの意味を適用する。`map-hostnames-after-entry` で、Windows・Linux の最新版は通常・strict とも無診断で出力し、strict の既存出力も上書きした。 [変換時の判定](../../crates/gateaegis-core/src/migrate_nginx.rs#L1263) · [回帰の記録](p2-migration-acceptance.json)

```nginx
map $http_x_marker $result {
    .example.test          early;
    hostnames;
    *.nested.example.test  later;
    default                other;
}
```

テキスト本文の `before` を `sub_filter 'before' '$result'` で置換し、`X-Marker: example.test` を送ると、nginx、`4431972`、追加修正直前の CLI は `other`、最新版は `early` を返した。後続の `*.nested.example.test` に対する `X-Marker: a.nested.example.test` は全版で `later` だった。再現は補足ハーネスの `--case map-hostnames-after-entry`。既存 100 構成には追加せず、その結果と分けて記録した。 [正例を含む再現入力と応答](p2-migration-acceptance.json)

## 旧 TOML・ネイティブ・P0/P1

`4431972` が変換した同一 TOML と、手書きのネイティブ TOML を、各構成のバイト列を変えずに旧版と最新版で起動した。各 3 要求で HTTP ステータス・Content-Type・本文は全一致。`types = ["text/plain"]` のまま HTML は置換されず、旧来の大文字小文字を区別するリテラル照合と、先に一致する正規表現の選択も維持された。新規 nginx 変換では `include_html = true` とマップの照合順が生成物に記録される。CLI の対象 Rust 試験 7 件と変換器の単体試験 9 件が成功し、Rust 1.88.0 で `gateaegis-core` のライブラリを検査した。 [旧設定の再実行ハーネス](p2-migration-preservation.py) · [MIME 設定の読込み](../../crates/gateaegis-core/src/compression.rs#L140) · [新規変換の生成処理](../../crates/gateaegis-core/src/migrate_nginx.rs#L155)

WSL の再ビルドでも、凍結 CSV 48 件は P1 最終版とバイト一致した。**46 件一致、許容差 2 件**を維持し、P0 ガード **8/8**、P1 契約 **91/91**、追加バッファ・期限 **52/52** が成立。P1 ハーネスが検出した回帰は 0 件。旧 P0 生成済み TOML を読み直す比較は、既知の上限超過チャンク 502 → 413 だけが差で、再移行の 12 要求は nginx と一致した。 [最新の再確認結果](p2-migration-acceptance.json) · [P1 の生データと許容差](P1_final_ja.md)

## 清掃後の再実行

未コミットの製品と試験ファイルを採取したアーカイブの SHA-256 は `21dcf8d27ab9efa34c9053acc1df7c651494de684c420fd43123a30ab830710d`。Windows の修正後 CLI は `3bd16b1272ee8703aa9ff68291a189a6c33e55320057510a31202568a0cb4884`、Linux の修正後 CLI は `35a9de5022c792001373ec66f914acc181c485d6d105c3bb1b670acf80e8c708`。両環境で専用 `CARGO_TARGET_DIR` と一時領域を指定し、`CARGO_INCREMENTAL=0`、`CARGO_PROFILE_DEV_DEBUG=0` で `cargo build --locked -j 2 -p gateaegis` を実行した。WSL の製品ソースは採取した未コミット版を展開して使用した。

前の一時領域に依存せず対照を作るには、リポジトリから `4431972` を専用領域に展開して同じビルドを行う。Windows の例では `$stage` を書込み可能な専用領域として作成済みとする。現行の CLI は同様に受入対象のソースから別のターゲットに作る。

```powershell
git archive --format=tar --output "$stage/4431972.tar" 4431972
New-Item -ItemType Directory "$stage/source-4431972", "$stage/tmp"
tar -xf "$stage/4431972.tar" -C "$stage/source-4431972"
$env:CARGO_TARGET_DIR = "$stage/target-4431972"
$env:TMP = "$stage/tmp"
$env:TEMP = "$stage/tmp"
$env:CARGO_INCREMENTAL = '0'
$env:CARGO_PROFILE_DEV_DEBUG = '0'
Push-Location "$stage/source-4431972"
try { cargo build --locked -j 2 -p gateaegis } finally { Pop-Location }
```

`$before` を対照 exe、`$ga` を最新版 exe、`$work` を専用一時領域に設定する。既存 100 構成の各実行は終了 0。選択した回帰ケースは最新版で終了 1。

```powershell
$a = 'docs/nginx-compatibility'
python -B "$a/compare_p2.py" $ga --work-dir $work --output "$work/56.json"
python -B "$a/p2-migration-supplement.py" --gateaegis $ga --work-dir $work --output "$work/20.json"
python -B "$a/p2-migration-supplement.py" --gateaegis $ga --related --work-dir $work --output "$work/related.json"
python -B "$a/p2-migration-supplement.py" --gateaegis $ga --semantics --work-dir $work --output "$work/semantics.json"
python -B "$a/p2-migration-preservation.py" --before $before --after $ga --work-dir $work --output "$work/preservation.json"
python -B "$a/p2-migration-supplement.py" --gateaegis $ga --case map-hostnames-after-entry --work-dir $work --output "$work/edge.json"
```

nginx の参照には、キャッシュ済み `.cache/nginx-review/nginx/usr/sbin/nginx` または置換先の nginx OSS 1.30.9 実行ファイルを `$ng` に渡す。置換先は `nginx -v` と `nginx -V` で版・`ngx_http_sub_module` などの組込み条件を確認する。今回の SHA-256 は `e531d16d9633f0fe7c8915d490a9c7cebc3521227d407d4eb1580ff39a4a3ae0`。WSL で `$ga` を最新版の Linux CLI とする。

```sh
a=docs/nginx-compatibility
export PYTHONDONTWRITEBYTECODE=1 TMPDIR="$work"
python3 -B "$a/p2-migration-supplement.py" --nginx "$ng" --semantics --work-dir "$work" --output "$work/nginx-semantics.json"
python3 -B "$a/p2-migration-supplement.py" --nginx "$ng" --case map-hostnames-after-entry --work-dir "$work" --output "$work/nginx-edge.json"
python3 -B "$a/compare_p1.py" "$ng" "$ga" --compare-reference "$a/p1-final.json" --frozen-output "$work/http48.csv" > "$work/p1.json"
python3 -B "$a/compare_p1_buffers.py" "$ga" --nginx "$ng" > "$work/p1-buffers.json"
```

`--semantics` を省けば補足 20 構成、`--related` を指定すれば評価順の 12 構成の nginx 対照を再生成できる。P1 の旧 P0 TOML 比較を再実行する場合は `compare_p1_old_toml.py "$ng" "$p0" "$ga"` の `$p0` に P0 受入当時の独立 Linux CLI を渡す。この旧版が手元にない場合、`4431972` を使った P2 の旧 TOML 比較は再現できるが、旧 P0 TOML の比較は保存済み証拠の参照に留まる。 [旧 P0 TOML の保存済み証拠](p1-old-toml-final.json)

実応答はローカルの代表設定に限定した。併用構成の HTTP 実応答、外部ライブラリ・スクリプト・GeoIP DB を要する入力の nginx 構文と動作、委譲先との同等性、すべてのマスク・MIME・変数条件は未検証。`volatile` は移行拒否として扱ったため、再評価について応答が一致したという判定はない。

---

# 追加修正前の独立受入記録

**修正対象だった既存 76 構成の受入は通過した。追加の意味比較には切替を保留すべき差が残る。** 修正前に無診断で受理した 20 構成は、すべて元の設定行を示して strict が拒否し、新規出力を作らず既存出力を保持した。一方、MIME 付き `sub_filter` と `map` の照合には、strict で受理しても本文が変わる 5 要求を確認した。`map` と `geo` の `volatile` も指令を出力せず無診断で受理した。 [提供範囲案](P2_scope_ja.md) · [サイト別切替判定](../operations/nginx-p2_ja.md)

## 既存 76 構成の再比較

| 比較 | 修正前の strict | 修正後の strict |
| --- | --- | --- |
| 既存 56 構成 | 正例 8、正当な拒否 40、誤受理 8 | **正例 8、正当な拒否 48** |
| 補足 20 構成 | 正例 8、誤受理 12 | **正例 8、正当な拒否 12** |

修正前の誤受理は HTTP `geo` の任意アドレス入力、HTTP `map` の未対応入力・個別値・既定値、`sub_filter` の動的検索と未対応置換変数。新しく拒否した構成は、通常変換と strict の新規・既存ファイル指定すべてで、該当行に `MANUAL` が出た。補足の `geo` と `map` は 3 行目、`sub_filter` は 8 行目。引き続き拒否した 40 構成でも従来の行番号と出力保護を確認した。通常変換の下書きには併用の通常 HTTP ルートが残った。以前から `check` に失敗する 4 下書きは mail 単独、動的モジュール指定単独、上流を変数で選ぶ stream GeoIP の単独と併用で、生成時にも無効の診断を保持した。 [56 構成の修正前](p2-migration-4431972.json) · [修正後](p2-migration-final-56.json) · [20 構成の修正前](p2-migration-supplement-4431972.json) · [修正後](p2-migration-final-20.json)

補足 20 構成はすべて nginx 1.30.9 の `-t` に通った。単独 10 構成で nginx の 17 応答を観測した。移行を受理した正例 4 構成の GateAegis **7 応答はステータス・本文・Content-Type が一致**した。拒否した構成に当たる nginx の残り 10 応答は、修正後の GateAegis では未実行。修正前に本文差が出た 7 要求を、一致への改善には数えていない。 [nginx の応答](p2-migration-final-nginx.json) · [GateAegis の応答と拒否](p2-migration-final-20.json)

## 変数・評価順・型ガードの追加確認

別集計の 12 構成で、nginx の構文検査は全件成功。先に評価される `map` を元設定内では後ろに書き、明示的な `$remote_addr` の `geo`、`split_clients`、`${...}`、`$http_*` と組み合わせた。併用も含め正例 4 構成で strict が受理し、単独の 3 応答は nginx と一致した。後順位の `map`、`map` からの `split_clients`、数値キャプチャ、置換中の `$is_args` は、各単独・併用の 8 構成を元の行で拒否した。全件が修正前は無診断で受理されていた。nginx の 4 応答に対する GateAegis 実行は省き、拒否として集計した。 [追加の修正前](p2-migration-final-related-before.json) · [修正後](p2-migration-final-related.json) · [nginx](p2-migration-final-related-nginx.json)

Windows の `inspection_cli` と `migrate_nginx::tests` は各 7 件成功した。Rust 1.88.0 の `cargo check --locked -j 2 -p gateaegis-core --lib` も実行して成功した。`types` のガード変更後も HTTP・location の型テーブルを含む P1 の比較が通った。 [Rust の結果](p2-migration-final-rust.txt) · [型テーブルの分岐](../../crates/gateaegis-core/src/migrate_nginx.rs#L674)

## 追加の意味比較で残った差

以下は既存 76 構成および上の評価順の追加 12 構成と別集計。nginx は 12 構成で `-t` に通り、単独の 12 要求が期待どおりだった。GateAegis は 12 構成すべてを strict で受理し、同じ 12 要求のうち **本文一致 7、本文差 5**。本文差の全件で HTTP 200 と Content-Type は一致した。以下の照合差と `volatile` の無診断は、保全済みの修正前 CLI と同じ結果だった。 [GateAegis の修正前](p2-migration-final-semantics-before.json) · [修正後](p2-migration-final-semantics.json) · [nginx](p2-migration-final-semantics-nginx.json)

| 再現ケース | 入力と結果 |
| --- | --- |
| `sub-explicit-types` | `sub_filter_types text/plain` で `/probe.html` を取得。nginx は `text/html` にも置換を適用し `filtered`、GateAegis は元の `before`。`/probe.txt` は両方とも `filtered` |
| `map-literal-case` | 文字列キー `before` に `X-Marker: BeFoRe`。nginx は個別値 `matched`、GateAegis は既定値 `other`。小文字の `before` は一致 |
| `map-match-priority` | `~^before first; before exact; ~before later;` の順で、入力 `before` に nginx は完全一致の `exact`、GateAegis は先に一致した正規表現の `first`。`before-and-after` は両方 `first` |
| `map-hostnames` | `hostnames; *.example.test wide; .nested.example.test narrow;` で `nested.example.test` と `deep.nested.example.test` を入力。nginx はいずれも `narrow`、GateAegis は `wide`。`other.example.test` は一致 |
| `map-volatile-diagnostic`、`geo-volatile-diagnostic` | nginx が構文受理する `volatile;` を変換器は出力せず、単独・併用とも該当行に診断がない。今回の固定条件で本文は一致した。内部転送や処理中に入力が変わった場合の再評価契約は未確認 |

これらの照合・適用条件に依存する設定には、元の本文と分岐を保持する実装、または該当行を示した手動移行が必要。`volatile` の本文サンプルの一致は再評価の保証に含めない。 [移行器の `map` と `geo`](../../crates/gateaegis-core/src/migrate_nginx.rs#L1206) · [照合順と比較](../../crates/gateaegis-core/src/traffic.rs#L305) · [本文フィルターの型条件](../../crates/gateaegis-core/src/compression.rs#L565)

## P0/P1 の独立 Linux 再確認

WSL で CLI を独立ビルドし、キャッシュ済み nginx 1.30.9 と比較した。凍結 48 件は **46 一致・許容差 2**。CSV は P1 最終版とバイト一致した。P0 ガード **8/8**、P1 契約 **91/91**、バッファ・期限制約 **52/52** で不成立なし。比較スクリプトが検知した P1 最終版からの回帰は 0。既定と明示 MIME・静的圧縮の各 66 要求は 58 一致・許容差 8、既定の本文上限は 12/12、明示上限は 6/6 と 12/12。移行不能な transport の期限・バッファ指令は行番号付きで strict 拒否と出力保護を維持した。 [凍結 CSV](p2-migration-final-http48.csv) · [P1・P0 ガード](p2-migration-final-p1.json) · [両方向バッファ](p2-migration-final-p1-buffers.json)

旧 P0 生成済み TOML はバイトを変えずに読み込み、MIME、未知拡張子、圧縮、`Vary`、本文上限を維持した。従来からの許容差は上限超過チャンクの 502 → 413 のみ。元設定を再変換した 12 要求も nginx と一致した。今回の P0/P1 再確認は上記ハーネスに限定し、過去の全実機試験は再実行していない。 [旧 TOML と再移行の生データ](p2-migration-final-p1-old-toml.json) · [P1 の許容差](P1_final_ja.md)

## 再実行

`4431972` 上の追跡済み・非無視の追跡外ファイルを取り込んだスナップショットから WSL でビルドした。アーカイブの SHA-256 は `e63b7c4083ce255e5a178ac33f197f4eed099884ba59f210ae96788cb3cd3f49`。Windows は前回の専用ターゲットを使用し、変換器・CLI 試験の作業ツリー上のバイト列が WSL 用スナップショットと等しいことを確認した。旧 exe は SHA-256 `c0c87a2a48fac10bc93607c7ad3ad68e114c9f57e77a484044a7d7317cea3d97` のまま保全した。修正後の Windows CLI は `9263ab4d4f4049714d4cf56f902719624cd74c5cdd8e97c89de05ca68118eb75`、Linux CLI は `8e576bc18504dd711c0575d5266051bd1a333eb558466c98c45f75e9d02d76cb`。両方で `CARGO_INCREMENTAL=0` と `CARGO_PROFILE_DEV_DEBUG=0` を指定し、`cargo build --locked -j 2 -p gateaegis` を専用ターゲットに実行した。

Windows では `$ga` を修正後 exe、`$work` を既存の専用一時領域に設定する。`--semantics` は上記の未達を検出するため修正後も終了 1。既存 56・20 構成と `--related` は終了 0。

```powershell
$audit = 'docs/nginx-compatibility'
python -B "$audit/compare_p2.py" $ga --work-dir $work --output "$work/56.json"
python -B "$audit/p2-migration-supplement.py" --gateaegis $ga --work-dir $work --output "$work/20.json"
python -B "$audit/p2-migration-supplement.py" --gateaegis $ga --related --work-dir $work --output "$work/related.json"
python -B "$audit/p2-migration-supplement.py" --gateaegis $ga --semantics --work-dir $work --output "$work/semantics.json"
```

WSL では `$audit` を採取したワークツリーの `docs/nginx-compatibility`、`$ng` をキャッシュ済み `.cache/nginx-review/nginx/usr/sbin/nginx`、`$ga` を修正後の Linux CLI、`$p0` を保全済みの旧 P0 Linux CLI とする。補足ハーネスではローカルの仮ポートを使い、`--related` と `--semantics` それぞれで nginx の構文・応答も再実行できる。

```sh
export PYTHONDONTWRITEBYTECODE=1 TMPDIR="$work"
python3 -B "$audit/p2-migration-supplement.py" --nginx "$ng" --work-dir "$work" --output "$work/nginx-20.json"
python3 -B "$audit/compare_p1.py" "$ng" "$ga" --compare-reference "$audit/p1-final.json" \
  --frozen-output "$work/http48.csv" > "$work/p1.json"
python3 -B "$audit/compare_p1_buffers.py" "$ga" --nginx "$ng" > "$work/p1-buffers.json"
python3 -B "$audit/compare_p1_old_toml.py" "$ng" "$p0" "$ga" > "$work/p1-old-toml.json"
```

外部ライブラリ、実データベース、スクリプトのロードを必要とする P2 の構成は CLI のテキスト移行だけを確認した。併用構成の HTTP 実応答、外部委譲の同等性、`volatile` の再評価、今回の 5 差以外の照合・MIME 条件全体は未確認。
