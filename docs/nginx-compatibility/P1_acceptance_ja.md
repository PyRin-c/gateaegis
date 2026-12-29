# P1 統合ビルドの独立受入

この文書は旧 TOML の後方互換修正前の記録です。修正後の旧 TOML、nginx からの再変換、キャッシュ試験の結果は [P1 最終受入報告](P1_final_ja.md) を参照してください。

**元の nginx 設定の再変換は改善した。P0 生成済み TOML をそのまま読む経路には後方互換の未達がある。** nginx OSS 1.30.9 との凍結比較は 48 件中 **46 件一致、意図した差 2 件**。実装前の 6 件の未合意差が一致に改善した。既存契約 91 判定、ルート別バッファの追加 52 判定は全件成立した。別に行った旧 TOML の追加試験で `.txt` の MIME と未知拡張子の `Vary` が変わることを確認した。後方互換の追加修正は今回のスナップショットに含まれていない。

## 基準との比較

| 試験 | P1 前 → 統合後 |
| --- | --- |
| 凍結 48 件 | 一致 40 → **46**、意図した差 2 → **2**、その他 6 → **0**。`mime`、`unknown-extension`、`if-match`、`if-unmodified-since`、`precompressed`、`proxy-large-post` が一致に改善。`head-range` と `static-post` は RFC に沿う既知差 |
| 既定の静的 66 要求 | 一致 36 → **58**、意図した差 6 → **8**、その他 24 → **0** |
| 既定の本文上限 12 要求 | 一致 5 → **12**。1 MiB と 10 MiB 近傍の固定長・チャンクを同じ入力で送信し、移行ルートの実測はすべて nginx と一致 |
| 明示された 5 構成 | strict 拒否 5 → **1**。`types` / `default_type`、静的 gzip、HTTP 全体の本文上限、server / location 継承を受理して実測。残るストリーミング・期限の構成は strict 拒否 |
| 契約判定 | **91 件中 91 件成立**。基準では静的前提条件 16 判定とネイティブの上限超過チャンク 2 判定が未達だった。`--compare-reference` の回帰は 0 件 |

[統合版 48 件の CSV](http-p1-candidate.csv) · [実測・契約・strict 記録](p1-candidate.json) · [比較前の証拠](P1_baseline_ja.md)

既定静的の 8 差は GET/HEAD の無効な `If-Unmodified-Since`、`If-Match` 優先、`If-Modified-Since` のファイル更新後の日付、HEAD Range、405 の `Allow`。たとえば `If-Match` が成立した場合に `If-Unmodified-Since` は評価されず、GateAegis は 200。試験の nginx は 412。生のステータス・ヘッダーを保持し、これらを一致には数えていない。明示 MIME と静的 gzip 構成はそれぞれ同じ 66 要求で 58 一致・8 許容差。重複する要求を足し上げていない。 [RFC 9110 の前提条件の優先順位](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.2.2) · [Range](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.2) · [405](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.6)

明示本文上限は HTTP の 64 KiB で 6/6、継承する server の 48 KiB と上書きする location の 32 KiB で 12/12 一致。ネイティブは 10 MiB の既定、UTF-8 の MIME と未知拡張子フォールバック、事前圧縮を維持した。ネイティブの既定 10 MiB と明示 256 KiB を 1 バイト超えたチャンク送信は、どちらも 502 から 413 に改善した。

### 残る strict 拒否と低速・切断

明示バッファとタイムアウトを含む `transport` は、`client_body_timeout`、`send_timeout`、`proxy_read_timeout`、`proxy_send_timeout`、`proxy_request_buffering`、`proxy_buffering` を行番号付きで診断し、strict を終了 1 で停止した。新規出力はなく、既存出力はバイト単位で保持された。この入力で GateAegis の移行後 HTTP 応答は測れない。nginx の生データと、別に設定したネイティブ GateAegis の低速アップロード、大容量ダウンロード、途中切断、遅い上流ヘッダーと本文、停止したアップロード、後続の復旧を記録した。GET と POST が回復し、両方で活動中の上流ハンドラは 0 に戻った。ネイティブの上流ヘッダー期限の 503 と nginx の 504 は別設定での観測値として保持した。 [実測と診断](p1-candidate.json) · [手動移行の仕様](../config-inspection_ja.md#バッファリングと期限)

## ルート別バッファの独立確認

通常 HTTP の `/buffered/` に両方向 16 KiB・500 ms を設定し、`/stream/` はバッファ設定なし。ネイティブ TOML と、strict で生成した TOML に文書どおり手動でルートポリシーを足した移行構成で、**24 + 28 判定がすべて成立**した。実測では次を確認した。

- リクエストは 16 KiB の前・境界で固定長とチャンクとも上流が全バイトを受信。1 バイト超過で 413、送信を止めると約 500 ms で 408。超過・期限切れ・途中切断のケースは上流 HTTP リクエストを開始しなかった。小分け送信ではバッファありのリクエストだけ、全文受信まで上流に到達しなかった。
- 応答は固定長・チャンクとも 16 KiB の前・境界で完全受信。1 バイト超過と上流途中切断は 502、期限切れは約 500 ms で 504。バッファありでは上流の最終バイトを解放するまでクライアントにヘッダーが届かず、バッファなしでは先行バイトを受信できた。
- `/stream/` は両方向でストリーミングし、24 KiB の全体上限を適用。移行構成では 8 KiB の `/lower/` から制限が大きいルートへ内部転送しても、固定長・チャンクとも 8 KiB + 1 を 413 で拒否した。
- バッファ設定済みルートの SSE は無圧縮で、上流の最終フレームを解放する前に最初のイベントを受信。nginx の明示ストリーミング構成でも同じ順序を観測した。ダウンロード途中にクライアントを閉じた後、POST 4 KiB と GET がともに成功し、上流の稼働数は 0 に戻った。

[52 判定、設定、wire 応答、FD/RSS の観測](p1-buffers-candidate.json) · [再実行ハーネス](compare_p1_buffers.py) · [バッファ仕様](../config-inspection_ja.md#バッファリングと期限)

## P0 の再確認と、追加で見つかった設計差

P0 ガード 8 判定、補足 11 構成、重点 6 構成、リダイレクト 66 要求と末尾スラッシュ 7 要求を再実行した。未信頼 XFF を除去する差と ACL・認証をリダイレクトより優先する挙動を保持した。66 要求と 7 要求は全件一致。P0 の 31 構成では、前回 strict 拒否だった `body-size` の `location / { client_max_body_size 2m; return 200 ok; }` が受理され、通常・構文検査に成功した。

この元の `body-size` 入力にも実際に POST を送った。2 MiB の固定長・チャンクと 2 MiB + 1 バイトの固定長はステータスが一致。**2 MiB + 1 バイトのチャンクだけ、nginx の即時 `return` が 200、GateAegis は 413** だった。移行ルートでも未知長の本文をアクセス制御後に上限内で読み取るという文書化された方針の差で、実応答一致には含めない。 [元入力の実測 `p0-body-size`](p1-buffers-candidate.json) · [入力上限の仕様](../config-inspection_ja.md#nginx-からの移行)

独立に実行した Rust 回帰試験は、P1 の設定継承・上限・バッファ 3 件、P0 移行データプレーン 5 件、ネイティブ動作 1 件で計 9 件成功。 [Rust 回帰ログ](p1-candidate-rust-tests.txt)

## 既存の P0 生成済み TOML と再変換を分けた試験

同じ nginx ソースから P0 と P1 がそれぞれ生成した TOML を採取した。P0 が生成したファイルは、**同じファイルを一切編集せず** P0 と今回の P1 バイナリで順に起動した。通常・構文検査はどちらも通り、ファイルがバイト単位で保持されたことも確認した。

| 項目 | P0 で古い TOML | P1 で同じ古い TOML | 元の nginx 設定を P1 で再変換 |
| --- | --- | --- | --- |
| `/note.txt` の Content-Type | `text/plain; charset=utf-8` | **`application/octet-stream`** | `text/plain`、nginx と一致 |
| 未知拡張子の型と `Vary` | `application/octet-stream`、`Vary: Accept-Encoding` あり | 型は同じ、**`Vary` なし** | `text/plain`、`Vary` なしで nginx と一致 |
| `.gz` が存在する `.txt` の圧縮 | gzip 選択、`Vary` あり | gzip 選択と `Vary` を維持 | この nginx ソースでは静的 gzip 無効。identity、`Vary` なしで nginx と一致 |
| 本文上限 | 10 MiB。超過チャンクは 502 | 10 MiB を維持し、超過チャンクは 413 | 1 MiB。固定長・チャンクとも nginx と一致 |

旧 TOML のまま起動する手順では `.txt` の MIME と未知拡張子の `Vary` を維持する修正が必要。元の nginx 設定を再変換する手順では、MIME・圧縮の 4 要求と本文上限の 8 要求が選択した全フィールドで一致した。この追加結果は凍結 48 件や 91 判定に合算していない。 [旧 TOML と再変換の生データ](p1-old-toml-candidate.json) · [比較ハーネス](compare_p1_old_toml.py)

## 再実行と限界

Windows Git で列挙したツリーから、追跡済み 23 ファイルの未コミット変更と新規テストを含むスナップショットを WSL の `$HOME/gateaegis-p0-weakfish/p1-current.tar` に作成した。SHA-256 は `173c5abeca635ea6742163878d3ef53bf5a34a07e4f89074f36c19d0c0e79d0c`。`p1-current/` に展開し、`target-p1-current/` に既定 feature で独立ビルドした。nginx は基準試験と同じ。統合版の再測定でも凍結 CSV はバイト単位で一致した。

```sh
cd "$HOME/gateaegis-p0-weakfish"
stage=$PWD
(cd p1-current && CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -p gateaegis -j 2 \
  --target-dir "$stage/target-p1-current")
ng="$stage/tools/nginx"
ga="$stage/target-p1-current/debug/gateaegis"
export RUST_LOG=info PYTHONDONTWRITEBYTECODE=1
python3 audit/compare_p1.py "$ng" "$ga" \
  --compare-reference out/p1-baseline.json --frozen-output out/http-p1-candidate.csv \
  > out/p1-candidate.json
python3 audit/compare_p1_buffers.py "$ga" --nginx "$ng" > out/p1-buffers-candidate.json
python3 audit/compare_p1_old_toml.py "$ng" "$stage/target-slash/debug/gateaegis" "$ga" \
  > out/p1-old-toml-candidate.json
```

`audit/` に `compare_p1_buffers.py` または `compare_p1_old_toml.py` がなければ、このディレクトリからコピーする。P0 の追加再実行には既存の `compare_p0.py`、`compare_p0_followup.py`、`compare_p0_final.py`、`compare_p0_redirect_matrix.py`、`compare_p0_slash_error.py` を使用し、生データを同 WSL の `out/p0-p1-candidate.json` と `out/p0-*-p1-candidate.json` に保持した。

実測は隔離したループバックの通常 HTTP と既存 P0 の検証用 TLS・TCP エコーに限定した。FD/RSS の事前事後と活動中の上流ハンドラを記録したが、接続プールの残存とアロケータの保持があるため単発の差に閾値を置かない。共有バッファの 32 枠・128 MiB の飽和、64 MiB の極値、gRPC・CONNECT・Upgrade、HTTP/2・3、本番相当の長時間負荷はこの独立検証では未測定。運用ガイドと実アプリの切替リハーサルは別の検証範囲。
