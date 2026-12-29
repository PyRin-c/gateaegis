# P1 受入試験と修正前のベースライン

この文書は P1 実装前の記録。旧 TOML の後方互換修正後の実測、許容差、未検証範囲は [P1 最終受入報告](P1_final_ja.md) を参照。途中の結果は [P1 統合時の報告](P1_acceptance_ja.md) に保存している。

承認済み P0 の GateAegis と nginx OSS 1.30.9 を、同じ Ubuntu 24.04.2 WSL 上のループバックで比較した。P1 の製品変更は取り込んでいない。凍結した 48 件は **40 件一致、意図した差 2 件、その他の差 6 件**。CSV は [P0 の最終受入時](http-p0-slash.csv) とバイト単位で一致した。P1 の追加試験は、元の nginx 入力、GateAegis の strict、ネイティブ TOML の観測を分けて記録した。 [凍結 48 件の再実行](http-p1-baseline.csv) · [P1 の生データ](p1-baseline.json)

## 比較基準

| 記録 | 判定の意味 |
| --- | --- |
| 実応答一致 | 指定した観測フィールドが両製品で一致し、公表した契約条件を満たす。ETag の文字列自体は製品間で一致させず、それぞれが発行した値を条件付き要求に使う |
| 意図した差 | ヘッダーやステータスが異なるが、明示した独立の契約を満たす。HEAD の Range 無視、405 の `Allow`、条件の優先順位、無効な日付の無視が対象。一致数には含めない |
| 意図しない差 | 観測値または期待した条件に差がある。GateAegis ネイティブの既定 MIME・圧縮・10 MiB は別に確認する。nginx を移行した場合に同じ既定値を採用すべきかは別の比較 |
| strict 拒否 | nginx の構文検査成功、対象ディレクティブの行番号付き `MANUAL`、出力新規作成なし、既存出力のバイト保持を確認。nginx の実応答を記録し、GateAegis の実測一致には数えない |

RFC 9110 の前提条件の順序、GET の Range、405 の `Allow` を基準にした。`If-Modified-Since` の将来日付相当の例では、RFC が記述する完全一致時のみの扱いと 304 を返す扱いの両方を記録する。`Vary` は圧縮表現を選択する経路で維持する。 [前提条件](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.2.2) · [If-Modified-Since](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.3) · [Range](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.2) · [405](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.6)

P0 ガードも毎回実行する。未信頼の転送ヘッダー除去、信頼済み `real_ip` 相当の転送、ネイティブの上流 Host と XFF、認証・ACL を優先する末尾スラッシュ 301、`error_page` の内部転送を確認する。基準ビルドでは 8 項目すべて成立した。生の XFF 差や 401/403 を nginx との一致に置き換えていない。 [P0 で確認した境界](P0_design_review_ja.md#設計上の境界の確認)

## ベースラインの観測

| 試験 | 主な観測 |
| --- | --- |
| 既存の凍結試験 | 意図した差は `head-range`、`static-post`。その他は `mime`、`unknown-extension`、`if-match`、`if-unmodified-since`、`precompressed`、`proxy-large-post`。`mime` の charset と `Vary` は新しい試験で別フィールドとして記録 |
| 静的配信の既定の 66 要求 | 実測一致 36、意図した差 6、その他 24。弱い ETag・不一致の `If-Match`、更新前の `If-Unmodified-Since` は GateAegis が 412 を返さず、組合せでは 200、304、206 に進む。第 2 index 候補と内部 location の再選択は一致 |
| 明示 `types` / `default_type` と gzip | 2 構成で strict が行番号付き停止。nginx は未知拡張子のフォールバック、location での上書き、gzip・identity・`gzip;q=0` を実測した。事前圧縮と `Vary` は別のフィールドで比較 |
| 本文上限 | 既定値の境界 12 要求中 5 件一致、7 件差。既定設定の nginx は 1 MiB、承認済み GateAegis は 10 MiB。`Content-Length` では上限を 1 バイト超えたときに 413。GateAegis のチャンク送信は 10 MiB + 1 と明示したネイティブ 256 KiB + 1 で 502 だった。ネイティブの上限を移行側の期待値に転用していない |
| 明示・継承された本文上限 | 2 構成を strict が拒否し既存出力を保持。nginx で `http` の 64 KiB、`server` の 48 KiB、`location` の 32 KiB を確認。各実効値について前・境界・直後を固定長とチャンク送信で試した |
| タイムアウト・バッファ | 明示 `proxy_read_timeout` 等を含む移行入力は strict 拒否。独立に設定した nginx とネイティブ GateAegis では、遅いアップロードと 256 KiB のペース付きダウンロード、途中切断、上流先頭遅延・本文遅延、アップロード停止を試した。上流の本文停止では 200 の送出後に 6 バイトのうち 3 バイトで終了。異常系の後で GET・POST が 200 に回復し、計測した上流ハンドラの稼働数は 0 に戻った |

上流ヘッダーの遅延には nginx が 504、ネイティブは 503 を返した。両者とも上流待機の期限付近で終わった。ネイティブの期限テストは 503 または 504 と所定の時間帯を許容し、移行入力が受理された場合の status 比較では生の差を残す。アップロード停止は nginx で応答ステータス行なし、ネイティブは 504 だった。期限値やタイムアウト種別の等価性と、失敗後に後続要求を処理できることは別々に記録した。

独立契約の 91 判定のうち基準ビルドで未達だったのは 18 件。静的前提条件の 16 判定と、ネイティブ既定・明示上限を 1 バイト超えたチャンク送信 2 判定だった。この件数は製品間の比較件数と合算しない。

資源解放の観測は `/proc` のサーバープロセスと子プロセスの FD・RSS 事前事後、上流の完了・未完了・稼働数。プールのアイドル接続やメモリアロケータのため、1 回の FD・RSS の差には合否しきい値を置かない。クライアントの途中切断と後続成功は再現できるが、恒常的なリークの不存在、末尾遅延、本番アプリの切替・切戻し、日単位の運用を保証する試験ではない。

## 再実行と統合検証

WSL の `$HOME/gateaegis-p0-weakfish/target-slash/debug/gateaegis` をそのまま使った。SHA-256 は `ea1d551d6075b6a91614ce922826de2dfb0cbe397149ddd7beefb24e89d5b5da`。HEAD は P0 前のため使用していない。nginx の SHA-256 は `e531d16d9633f0fe7c8915d490a9c7cebc3521227d407d4eb1580ff39a4a3ae0`。Python 3.11 以上とローカル検証用証明書を生成する `openssl` が必要。

次の例ではこのディレクトリの `compare_p1.py` と `compare_p1_transport.py` を既存ハーネスのある `audit/` にコピー済みとする。各実行は空きポートと一時ディレクトリを使用する。 [実行スクリプト](compare_p1.py) · [転送・切断フィクスチャ](compare_p1_transport.py)

```sh
cd "$HOME/gateaegis-p0-weakfish"
ng="$PWD/tools/nginx"
base="$PWD/target-slash/debug/gateaegis"
export RUST_LOG=info PYTHONDONTWRITEBYTECODE=1
python3 audit/compare_p1.py "$ng" "$base" \
  --frozen-output out/http-p1-baseline.csv > out/p1-baseline.json
cmp out/http-slash.csv out/http-p1-baseline.csv

# 統合ビルドは P0 と P1 の全変更を含む独立したスナップショットから作る。
# candidate には、その Linux バイナリの絶対パスを指定する。
python3 audit/compare_p1.py "$ng" "$candidate" \
  --compare-reference out/p1-baseline.json \
  --frozen-output out/http-p1-candidate.csv > out/p1-candidate.json
```

同じバイナリの再実行で回帰判定が空になり、CSV がバイト単位で一致することを確認した。`--compare-reference` は前回までの成立条件の後退、strict 停止から受理に変わった構成の実測差、P0 ガードの失敗を検出する。終了 0 でもベースラインから残る差は `counts`、各 `rows` の `verdict`、`contract_checks` に残る。凍結版が移行に失敗した場合は全体を `blocked` として記録し、欠けたケースを一致に数えない。

第 2 段階では確定した移行ディレクティブとネイティブ設定の適用範囲を照合し、必要なら新構成を追加する。MIME・圧縮・本文上限・タイムアウトを再比較し、実測できる構成は実機で確認する。strict を維持する組合せには、どの意味を保持できないかを個別に記録する。運用手順・監視と実アプリの切替リハーサルは別の検証範囲。
