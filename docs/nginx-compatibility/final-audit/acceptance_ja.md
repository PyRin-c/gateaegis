# GateAegis PR #21 独立受入

2026-12-30、GPT-6.2-sol（high）。`b16a8766921dc6ee4eb9c5fdbe040150003728de` と共有の未コミット修正を対象に、既存の P0〜P2 の正例に後退は見つからなかった。HTTPS の FD 総数による誤判定をローカルで再現し、台本を12本の接続と解放を直接検査する方式に更新した。更新後の台本は HTTP・HTTPS ともに40周完走した。[集計と観測値](acceptance-summary.json)

## 切替判断

修正前に差が出た 10 構成のうち、`map` の再評価、`error_page` の転送先処理、複数の `sub_filter` に関する 5 構成では、対照を含む 10 要求が nginx と一致した。残りの 5 構成は処理順の異なる `rewrite` と FastCGI 変数の明示上書きで、strict が書き込み前に停止した。これらは手動移行が必要である。ほかにも `stream` の未対応指令や同一サーバーの複数証明書などに制限があり、一括切替は引き続き保留する。[設定ごとの判断基準](../../config-inspection_ja.md)

## 対象と再現手順

- Windows Git の追跡ファイルと非無視の新規ファイルの実バイトを WSL Ubuntu に採取した。最終の480ファイルに、`fleet.rs`（Git blob `b9d8322c`）、`migrate_nginx.rs`（`81dc5503`）、テスト修正済みの `operations_cli.rs` と `stream_proxy.rs`、受入報告へのリンクを追加した監査 README、FD 計測の修正を含む。報告前に Windows と WSL の対応ファイルを再照合した。Carbon の既存検証スクリプト・記録を保全した。[最終マニフェスト](acceptance-manifest.json) · [採取と照合](acceptance-snapshot.py)
- P0〜P2 と追加監査の初回受入は CLI SHA-256 `4148a256…` で実施。`fleet.rs` の Clippy 修正を反映した CLI `4655f336…` で RT-03 を再検証し、FD の追試と HTTP・HTTPS 各40周の最終運用試験も完了した。`proxy.rs` はその後 `8b81dbd1` から `221ef9a3` に変わり、差分は WebSocket テストの分割のみ。再ビルドした CLI は `4655f336…` とバイト一致した。参照は `.cache/nginx-review/nginx/usr/sbin/nginx` の nginx 1.30.9 `e531d16d…` を読み取り専用で使用した。[バイナリとマニフェストのハッシュ](acceptance-summary.json)
- 専用マウント・ネットワーク名前空間でループバックと Unix ソケットを使用した。`CODE-06` は待受の起動を伴わない変換と通常 `check` を実測した。再現にはユーザー名前空間を使える Linux または WSL、Python 3.11 以降、`ip`、`setpriv`、OpenSSL を使う。Rust ビルドは Rust 1.100.1 で下記コマンドを使用した。[実行スクリプト](acceptance-run.sh) · [補足プローブ](acceptance-probes.py)

```bash
# Linux または WSL で対象の作業ツリーから実行する。
repo=$PWD
audit="$repo/docs/nginx-compatibility/final-audit"
stage=$(mktemp -d /var/tmp/ga-accept-XXXXXX)
python3 -B "$audit/acceptance-snapshot.py" "$repo" "$stage/manifest.json" --copy "$stage/src"
(cd "$stage/src" && CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
  CARGO_TARGET_DIR="$stage/target" cargo build --locked -p gateaegis -j 2)
ga="$stage/target/debug/gateaegis"
ng="${NGINX_BIN:-$repo/.cache/nginx-review/nginx/usr/sbin/nginx}"
sample="${NGINX_SAMPLE:-$repo/.cache/nginx-review/nginx-1.30.9/conf/nginx.conf}"
for suite in p0 p1 p2 code runtime examples http https fd-observe fd-overlap fd-focused fd-focused-recovery rt03; do
  bash "$audit/acceptance-run.sh" "$stage/src" "$ga" "$ng" "$sample" "$stage/final-$suite" "$suite"
done
ACCEPTANCE_CODE_OUTPUT="$stage/final-code" bash "$audit/acceptance-run.sh" \
  "$stage/src" "$ga" "$ng" "$sample" "$stage/final-proof" extras
python3 -B "$audit/acceptance-snapshot.py" "$repo" "$stage/manifest.json" --check --verify-copy "$stage/src"
python3 -B "$audit/acceptance-summary.py" "$stage" "$stage/src" "$stage/manifest.json" \
  --final-binary "$ga" > "$stage/summary.json"
```

旧 `code-verify.py` の `target_commit` は固定値。出力の対象は CLI の SHA-256 と採取マニフェストで特定した。旧 `runtime-repro.py` は RT-05a で strict 成功を前提とするため、拒否後に未生成の TOML を起動しようとして終了1となった。専用コピーで同じ入力の拒否・診断・出力保護を測り、後続の HEAD と Guard 検査を実行した。[元のコード監査](code_ja.md) · [元の実機監査](runtime_ja.md) · [元の運用監査](operations_ja.md)

## 主要回帰

| 対象 | 最終版での観測 |
| --- | --- |
| 凍結48要求・P0 ガード | 46一致、既報の意図差2。`head-range` は nginx 206／GateAegis 200、`static-post` は GateAegis が `Allow: GET, HEAD` を付与。CSV ハッシュは先行記録と一致し、SIGHUP と既定ACL・認証を含むガードは8/8成立。HTTPS 名が無効または未指定の3構成は strict 拒否し、出力を保護。 |
| P0 追加31・補足11・重点6構成 | 追加は実応答11一致・未信頼転送ヘッダー除去による意図差1・構成検査のみ4・strict拒否15。補足は8一致・拒否3、重点は4一致・拒否2。構成の判定・比較結果は先行記録との差0。リダイレクト66/66、末尾スラッシュ7/7も一致し、後者は上流未到達を確認。 |
| P1 91契約・52バッファ | 91/91成立、`p1-final.json` 自動回帰判定0。静的3構成は各58一致・意図差8、本文上限は12/12・6/6・12/12一致。`transport` は6件の行番号付き `MANUAL` と `proxy_pass` の `WARN` で strict 拒否し既存出力を保持。バッファはネイティブ24/24・手動移行後28/28成立、上流の処理中要求は双方0に復帰。2 MiB+1のチャンク POST と即時応答では nginx 200／GateAegis 413の既報差を再確認。 |
| 旧 TOML | 保存済み P0 生成 TOML で静的4・本文上限8が P1 最終観測と一致。10 MiB+1のチャンク POST は P1 と同じ413。P2 ネイティブ構成も3/3成立。両設定のバイトを保持。 |
| P2 102構成 | strict 受理30・拒否72、拒否時の新規作成0・既存バイト保持72/72。56構成はテキスト移行検査。残る46構成の `nginx -t` は46/46で、双方を起動した正例27/27要求のステータス・Content-Type・本文が一致。拒否構成の nginx 単独17要求は比較一致数から除外。最終の先行記録から判定・診断箇所・出力保護の差0。 |

## 追加監査の再照合

| 対象 | 最終版での観測 |
| --- | --- |
| CODE-01a〜c・05・06・07 | strict 終了1。順に、サーバー段階の `rewrite`、`break` と後続 `return`、重複待受、明示 FastCGI パラメーターを行番号付きの `MANUAL` で説明。新規出力なし、再試行で既存バイト保持。CODE-06 の通常変換下書きも通常 `check` が終了1でワイルドカードと個別 IP のポート重複を拒否。ネイティブ最小例の同一アドレス・ポートも終了1、異なるポートの対照は終了0。 |
| CODE-02・03a〜c・04 | strict と通常 `check` は成功。書換え後の `$uri`、内部転送先の `index`・`try_files`・`sub_filter` と転送元、複数 `sub_filter` の計10要求でステータス・対象ヘッダー・本文が一致。 |
| CODE-08 | strict は `proxy_set_header` の変数参照3件を行番号付き `MANUAL` で拒否（終了1）。新規出力なし、既存バイト保持。通常変換下書きは `check` 成功。ポーリング／Upgrade の2要求とも、上流 Host・パス・Connection・Upgrade・X-Conn・X-Tier が一致。別の有効な HTTP/1.1 WebSocket 試験で、両製品とも101、`Sec-WebSocket-Accept` と最初のテキストフレームを確認。 |
| RT-01 | stream 3構成は nginx の構文検査成功。GateAegis strict はすべて終了1。TLS・mTLS、上流 TLS、UDP `proxy_responses`、`zone`・`hash`、`ssl_preread`、stream 直下の指令について対象行の診断を確認。新規出力なし、既存バイト保持。 |
| RT-02 | Unix bind の変更、mode だけの変更、削除（SIGHUP）、稼働後の追加を拒否し世代1を維持。旧ソケットの権限 `0660` と元の応答を保ち、新ソケットを作成しなかった。 |
| RT-03 | 既定の `Host: localhost` 送信を確認。`health.test` 専用構成の既定プローブは404で拒否し、未一致ルートの診断JSONは200でも拒否。`--probe-host health.test` と期待本文の組合せで成功し、誤った期待本文では拒否。最終バイナリの再検証も前回の全6ケースと一致。 |
| RT-04 | Admin IPC と CLI は `restart_required` と有効世代1を報告。bind 競合は `address_in_use` を報告し、元プロセスの世代を維持。 |
| RT-05 | `$arg_uid` の `split_clients` は変数非対応とハッシュ方式差を診断して strict 拒否。新規出力なし、既存バイト保持。nginx 単独は12要求が6/6に分散。`sub_filter` の HEAD は両製品で本文なし、`Content-Length`・`ETag`・`Last-Modified` なし。GET の本文は一致し、GateAegis の GET だけが `Content-Length: 52` を返す従来の差は残る。 |
| OP-05 | 移行静的ディレクトリの Guard は observe/enforce が0、strict が2で `internal_route_transition`。単一ファイルとネイティブ静的ルートは strict 合格、`try_files` の対照は拒否。`config diff`・初回 `run`・管理再読込は拒否2。再読込と SIGHUP で世代1を維持し、正常構成復元で世代2へ進んだ。 |
| OP-06 | 同じ SAN の有効な一時 ECDSA・RSA 証明書を使い、記述順を入れ替えた2構成とも nginx の構文検査成功。GateAegis strict は2組目の証明書・鍵の行で拒否し、新規出力なし・既存バイト保持。通常変換の下書きは各順序で先頭の1組のみを登録し、通常 `check` は成功。 |
| stream PROXY ヘッダー（独立追加） | 同一の `proxy_protocol on`、ループバック TCP 上流の1構成を対照した。GateAegis は strict 変換・`check` が成功。両製品とも上流でテキストの v1 `PROXY TCP4` を受信し、宛先ポートと後続ペイロードのエコーが一致。 |

## 運用リハーサルと残件

FD 検査を更新した `scripts/operations_rehearsal.py` を `--cycles 40 --p1-examples` で再実行した。HTTP と HTTPS（TLS 1.3・mTLS）はそれぞれ6段階で2,880要求（GateAegis 1,080、nginx 1,800）、契約失敗0。再読込拒否時は世代を維持し、SSE は世代切替をまたいで完了した。FD は GateAegis で HTTP が22→34→22、HTTPS が20→32→20。nginx は両方8→20→8。各検査でサーバーが所有する12本の TCP 接続がすべて `ESTABLISHED` で、切断後は接続が消失して基準値へ戻った。運用例の3設定も通常 `check` に合格した。

途中版の HTTPS は要求をすべて処理した後、GateAegis の FD 増加が20→31となり、旧台本の12増加判定で1回停止した。その回にはソケット単位の記録がない。独立追試では、直前に単発 HTTPS 要求を完了した40回のうち18回で、サーバー側の古いソケットが基準採取後に解放され、総FD数は11→22→10だった。うち15回は直前の単発接続を `CLOSE_WAIT` で特定できた。旧判定なら止まる18回を含む全40回で、サーバー側の12接続の生存と同じ接続での再要求、解放後の復帰を確認した。別の重複対照では、計測中に先行接続1本を閉じ、12本を保持した状態で20→31→19となった。台本は先行接続の解放を確認して基準を採り、保持中は12本をクライアントポートとサーバー所有ソケットで突き合わせ、最後に接続消失とFD総数の復帰を確認する。修正後の単発要求追試は40/40回で10→22→10だった。[FD 観測用プローブ](acceptance-fd-observe.py)

HTTP/2 Extended CONNECT の移行設定を使った実接続と、OP-06 の 2 鍵種によるハンドシェイクは未測定。

## 統合版の Rust 検査

実機比較とは別に、最終版の `proxy.rs`（`221ef9a3`）、`fleet.rs`（`b9d8322c`）および新規テスト `operations_cli.rs` を含む作業ツリーで次を確認した。

| 環境 | 結果 |
| --- | --- |
| WSL Ubuntu | ワークスペースの単体・統合 44 ターゲットで 763 件成功。失敗・無視・フィルター除外はいずれも 0 件。整形、全ターゲットの Clippy（警告をエラー扱い）、Rust 1.88.0 の全機能・全ターゲット検査も成功 |
| Windows | HTTP ポリシー 4 件、設定検査 CLI 15 件、Fleet 6 件が成功。Clippy 修正後に Fleet 6 件を再実行し、最終版でワークスペース全ターゲットの Clippy も警告なし |

各 OS で重複する試験と Fleet の再実行は合算していない。CI の対象は修正前のコミットで、この表はローカルでの検証結果である。
