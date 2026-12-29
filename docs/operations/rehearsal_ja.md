# 段階移行リハーサル

[運用ガイド](README_ja.md) · [P1 最終修正後の再検証](#p1-最終修正後の再検証) · [スクリプト](../../scripts/operations_rehearsal.py)

Linux の非 root ユーザー、Python 3.8 以上の標準ライブラリ、読み取り可能な `/proc`、GateAegis、HTTP auth request モジュール付き nginx が必要です。実サイトの提供はなく、静的／SPA、HTTP API・認証・SSE、FastCGI のローカル fixture を使います。FastCGI fixture はリクエストのパラメーターを照合して CGI 応答を返します。実 PHP-FPM や PHP インタープリターの起動は含めていません。

リポジトリルートから実行します。以下は WSL Ubuntu で使ったパスです。別の機械では手元の実行ファイルを指定してください。

```sh
ga="$HOME/gateaegis-p0-weakfish/target-slash/debug/gateaegis"
ng="$PWD/.cache/nginx-review/nginx/usr/sbin/nginx"
(cd examples/operations && "$ga" check --config gateaegis.toml)
"$ga" check --config examples/operations/gateaegis.service.toml
python3 scripts/operations_rehearsal.py --gateaegis "$ga" --nginx "$ng" --cycles 40
```

実行ごとの 0700 の一時ディレクトリに設定、ログ、nginx キャッシュを作り、すべての通信を IPv4 ループバックへ限定します。終了時に子プロセスを停止して一時データを破棄します。サービス登録、システムのパッケージ導入、本番入口の操作は不要です。標準出力は JSON です。契約の不一致、リロード・ログ・FD 等の検査に失敗した場合は非ゼロで終了します。失敗時は fixture のログ末尾も JSON に含みます。

## 試験で照合する内容

- 通常の `check` をアプリ別、統合設定、変更候補に実行。nginx にも `-t` を実行。起動後、各ホストで 200/404、SPA の index 本文と欠落アセット、認証成功と失敗、上流で受信した Host・URI・認証済みヘッダー、FastCGI パラメーターと PHP ルートのリダイレクトを確認します。
- nginx と GateAegis を別ポートで並行稼働させ、クライアント自身が行先を割り当てます。各ラウンドで同じ 12 種の要求を送るため、段階内で両系に同じアプリ構成が入ります。候補設定は HTTP ヘルスの本文と各成功応答の設定版ヘッダーを変更します。SIGHUP の再読込中は開いた SSE 応答を保持します。初回イベントを受け取り、候補有効化後に同じ SSE 応答が最後まで届くことを確認します。
- 起動時限定項目は通常の check を通過後、Admin IPC のリロードで拒否されることを確認。壊れた TOML はテスト内でだけ構文検査を迂回し、SIGHUP 後も同じ世代・本文が維持されることを確認します。入口相当の行先を nginx へ戻した後、元の GateAegis 設定を Admin IPC で復元して再検証。起動時の bind 競合では候補だけが停止することを確認します。
- 公開キャッシュは各エッジの連続 2 GET が上流に 1 回だけ届き、Cookie 付き要求は上流へ届くことを確認。認証サービスの 503 は両エッジで 500 となり、アプリには届きません。期待した 401/404、意図的な認証障害プローブ、ヘルス確認、FD プローブを段階の予期しない 5xx と混同しないようにします。
- アクセスログのメソッド、パス、ステータス、ルートまたはホストを確認します。上流の観測はエンドポイントと判定の件数だけです。段階ごとの失敗率は契約の不一致・通信エラーの割合。p95/p99/max は各クライアントの接続開始から本文受信までの経過時間で、SSE のイベント間隔 60 ms を含みます。計測は最大 8 スレッドの閉ループです。
- Linux の `/proc/<pid>/fd` で 12 本のクライアント keepalive 保持前、保持中、解放後を測定し、解放後に FD 数が基準まで戻ることを要求。最後に GateAegis と nginx の正常終了を確認します。nginx の比較構成は単一プロセスです。

## 初回の記録

Ubuntu 24.04.2 / WSL2、Python 3.12.3、nginx OSS 1.30.9、GateAegis の P0 末尾スラッシュ受入バイナリ（`0.1.0-alpha.1`）。実行ファイルの SHA-256 は GateAegis が `ea1d551d6075b6a91614ce922826de2dfb0cbe397149ddd7beefb24e89d5b5da`、nginx が `e531d16d9633f0fe7c8915d490a9c7cebc3521227d407d4eb1580ff39a4a3ae0`。

| 段階 | GateAegis の配分と世代 | GateAegis 要求数 / p99 ms | nginx 要求数 / p99 ms |
| --- | --- | ---: | ---: |
| 元系 | 0%・世代 1 | — | 480 / 61.086 |
| カナリア | 25%・世代 1 | 120 / 60.985 | 360 / 61.431 |
| 候補 | 100%・世代 2 | 480 / 60.889 | — |
| 不良設定拒否の後 | 50%・世代 2 | 240 / 61.064 | 240 / 61.053 |
| トラフィック切戻し | 0%・世代 2 | — | 480 / 61.259 |
| 設定復元後の再検証 | 50%・世代 3 | 240 / 61.110 | 240 / 61.236 |

合計 2,880 要求。段階の契約不一致、通信失敗、HTTP 5xx は 0 件。照合したアクセスログの組は各エッジ 14 種。fixture は認証許可 240、拒否 240、意図的な認証障害 2、許可された API 転送 240、SSE 241、FastCGI パラメーター適合 240 を記録しました。FD は GateAegis が 22 → 34 → 22、nginx が 8 → 20 → 8。Admin IPC の Prometheus 出力で、HTTP・上流・FastCGI の要求カウンター、およびキャッシュ結果カウンターを確認しました。

systemd 用設定には通常の `check`、unit には Ubuntu の systemd-analyze 255 の `verify` を実施しました。unit の実行ファイルパスのみ、検査用の一時コピー内で既存の P0 バイナリへ差し替えました。サービス登録と sandbox 内の動作確認は未実施です。

## HTTPS の段階切替と切戻し

通常試験と同じアプリ構成と配分で、クライアントから各エッジまでの経路を HTTPS に変更できます。上流の HTTP と FastCGI は引き続きループバックの fixture です。 `--https` は鍵と証明書の発行に PATH 上の OpenSSL 3 の CLI を使います。

```sh
ga="$HOME/gateaegis-p0-weakfish/target-slash/debug/gateaegis"
ng="$PWD/.cache/nginx-review/nginx/usr/sbin/nginx"
python3 scripts/operations_rehearsal.py --gateaegis "$ga" --nginx "$ng" --https --cycles 40
```

実行ごとに ECDSA のテスト CA を作り、合成ホスト名を SAN に持つサーバー証明書と、クライアント認証用の別証明書を発行します。CA 秘密鍵は発行直後に削除します。残りの鍵と証明書は 0700 の一時領域で使い、終了時に除去します。クライアントは実行専用の TLS コンテキストに一時 CA を読み込み、TLS 1.3 の証明書チェーンと接続名を検証します。SNI と HTTP Host に合成ドメインを指定し、ソケットは 127.0.0.1 に接続します。OS の信頼ストアや名前解決設定の変更は不要です。

開始時、候補への再読込後、元設定の復元後に以下を確認します。

- 両エッジに対して一時 CA を信頼しないクライアントは、サーバー証明書の検証で失敗。
- nginx の既定 TLS リスナーに証明書の SAN にない名前を指定すると、クライアントがホスト名不一致として拒否。GateAegis では厳格 SNI によって、未知の SNI の接続を拒否。
- 両エッジがクライアント証明書の提示なしでのアクセスを拒否。正しいクライアント証明書を用いたアプリ要求は、切替前・候補・不良設定拒否後・復元後で期待した応答を取得。
- TLS を使用したアクセスログで、API の 200 と 401、SPA と FastCGI の 200 を照合。各ログに現れた TLS バージョン表記も検査。

### HTTPS の実測

上記初回記録と同じ P0 受入バイナリと nginx 1.30.9 を使い、WSL の OpenSSL 3.0.13 と Python 3.12.3 で実行しました。アプリ段階試験の 2,880 件は契約不一致・通信失敗・予期しない 5xx が 0 件。通常の `check` と `nginx -t` が成功し、世代は 1 → 2 → 2 → 3 でした。SSE の途中で再読込した後も最後のイベントを受信しました。

| 段階 | GateAegis 要求数 / p99 ms | nginx 要求数 / p99 ms |
| --- | ---: | ---: |
| 元系 | — | 480 / 64.141 |
| カナリア | 120 / 77.163 | 360 / 65.112 |
| 候補 | 480 / 79.237 | — |
| 不良設定拒否の後 | 240 / 84.407 | 240 / 68.347 |
| トラフィック切戻し | — | 480 / 63.725 |
| 設定復元後の再検証 | 240 / 80.402 | 240 / 68.608 |

ソケット接続から本文受信までの計測には、TLS ハンドシェイクと fixture の待ち時間を含みます。ログで確認した TLS 表記は GateAegis が `TLSv1_3`、nginx が `TLSv1.3`。照合したログの組は GateAegis 14 種、nginx 15 種（クライアント証明書の欠落に対する拒否を含む）。FD は GateAegis が 20 → 32 → 20、nginx が 8 → 20 → 8。HTTPS 追加後に平文 HTTP の `--cycles 40` も再実行し、独立した 2,880 件で同じく不一致・通信失敗・予期しない 5xx は 0 件でした。

WSL の PATH、標準の実行ファイル配置とパッケージ情報で実 PHP-FPM と PHP CLI を確認できなかったため、サンプル PHP の実行とクエリ処理は未確認です。実サイト、公開 TLS、HTTP/2・HTTP/3、証明書更新、本番の入口切替とスループット、長時間・容量逼迫時の安定性、ログ収集先と実ディスク回転も未確認です。

## P1 統合後の最終確認

この節は、P0 生成済み TOML の静的表現を維持する最終修正が入る前の記録です。

P1 製品担当が検証した `~/gateaegis-p0-impl/source/target/debug/gateaegis` を運用確認専用のディレクトリへコピーし、元と `cmp` で一致を確認しました。Windows 側の現在の作業ツリーとビルド元の `crates/`、`benches/`、`fuzz/`、`operator/`、Cargo 設定・ロックを比較し、未コミットの製品変更を含む 212 ファイルがバイト単位で一致しました。コピーの SHA-256 は `c40bd5c75b4a34f58747c31b18a1aba716c6d7a8bdb4ee0d8a4429ea6172a221`。nginx は P0 と同じ 1.30.9 を使用しました。

```sh
# 自分の領域へコピーし、ビルド元と作業ツリーの製品入力も照合する
build="$HOME/gateaegis-p0-impl/source"
ops_stage="$(mktemp -d "$HOME/gateaegis-ops-p1.XXXXXX")"
cp "$build/target/debug/gateaegis" "$ops_stage/gateaegis"
ga="$ops_stage/gateaegis"
ng="$PWD/.cache/nginx-review/nginx/usr/sbin/nginx"
cmp "$build/target/debug/gateaegis" "$ga"
sha256sum "$ga" "$ng"
for dir in crates benches fuzz operator; do
  diff -qr -x target "$dir" "$build/$dir"
done
for file in Cargo.toml Cargo.lock; do
  cmp "$file" "$build/$file"
done

(cd examples/operations &&
  for config in gateaegis.toml buffered-upload.toml gateaegis.service.toml; do
    "$ga" check --config "$config" || exit
  done)
sed "s|/usr/local/bin/gateaegis|$ga|g" examples/operations/gateaegis.service > "$ops_stage/gateaegis.service"
systemd-analyze verify "$ops_stage/gateaegis.service"
python3 scripts/operations_rehearsal.py --gateaegis "$ga" --nginx "$ng" --cycles 40 --p1-examples > "$ops_stage/http.json"
python3 scripts/operations_rehearsal.py --gateaegis "$ga" --nginx "$ng" --cycles 40 --p1-examples --https > "$ops_stage/https.json"
```

通常の `check` は統合、アプリ別、変更候補、バッファ例、生成された移行例、systemd 用設定で通過。nginx は比較設定と静的移行元の両方で `-t` を通過しました。静的移行元の構文検査では、検査用コピーにだけ一時ファイル用のパスとログ・PID 設定を補いました。unit は実行ファイルパスだけを変更した一時コピーに `systemd-analyze verify` を実行しました。

`--p1-examples` はアプリ切替計測の後、別プロセスを使って二つの例を平文ループバックで検証します。明示バッファ例は 4 KiB の POST をそのまま返し、4097 B の要求は上流に届かず 413、8193 B の上流応答は 502 でした。静的例は `migrate nginx --strict` の生成物で二番目の index と `Content-Type: text/html` を確認し、4 KiB の location への 4097 B 要求は 413 でした。意図的に発生させたこれらの拒否は、段階試験の失敗率に含めていません。

共有 WSL2 Ubuntu 24.04.2、4 vCPU、開発ビルドで HTTP と HTTPS を順に各 40 周実行しました。計測前後の 1 分負荷平均は 1.09 と 2.08。各モード **2,880 件で契約不一致・通信失敗・予期しない 5xx はいずれも 0 件**です。p99 は本文受信完了までで、SSE の 60 ms 待ちと HTTPS の TLS ハンドシェイクを含みます。共有環境での確認値です。

| 段階（GateAegis / nginx の件数） | HTTP p99 ms（GateAegis / nginx） | HTTPS p99 ms（GateAegis / nginx） |
| --- | ---: | ---: |
| 元系（0 / 480） | — / 61.456 | — / 66.137 |
| カナリア（120 / 360） | 61.370 / 60.926 | 84.206 / 67.355 |
| 候補（480 / 0） | 61.075 / — | 85.737 / — |
| 不良設定拒否の後（240 / 240） | 61.047 / 61.141 | 93.716 / 71.434 |
| トラフィック切戻し（0 / 480） | — / 63.712 | — / 67.277 |
| 設定復元後の再検証（240 / 240） | 61.134 / 61.018 | 85.707 / 71.187 |

- どちらも世代は 1 → 2 → 2 → 3。起動時限定設定と破損 TOML は稼働世代を保ち、SSE は再読込をまたいで完了しました。bind 競合では先に動いていたサービスが継続。HTTPS は開始時・候補反映後・復元後に証明書と名前の拒否条件も満たしました。
- ログで照合した組は HTTP が GateAegis 14、nginx 14、HTTPS が 14 と 15。HTTPS の追加の組はクライアント証明書なしに対する nginx の拒否です。各モードで、上流 fixture は API の許可 240、拒否 240、意図的な認証障害 2、API 転送 240、SSE 241、正しい FastCGI パラメーター 240 を観測しました。公開キャッシュの連続 GET と Cookie 付きのバイパスは上流件数でも確認しました。
- FD は HTTP の GateAegis が 22 → 34 → 22、HTTPS が 20 → 32 → 20。nginx は両方 8 → 20 → 8。両モードで子プロセスの正常終了を確認しました。

同じ実行ファイルの GateAegis と nginx を動かし、依存するアプリ・認証・FastCGI・入口の配分にはローカル fixture を用いました。実 PHP-FPM、実サイト、本番の TLS・入口・負荷、systemd sandbox 内の起動、実ログローテーションと転送は未確認です。バッファ例ではサイズ境界を確認し、遅い送受信・総期限・予算飽和の挙動はこの運用リハーサルの計測に含めていません。

## P1 最終修正後の再検証

製品担当の WSL ビルド元について、作業ツリーの `crates/`、`benches/`、`fuzz/`、`operator/` とルートの Cargo マニフェスト・ロックを最終修正後に再照合し、内容が一致しました。バイナリを作業専用領域にコピーし、元ファイルと `cmp` で一致を確認しました。このコピーの SHA-256 は `1acd1b231cfba64d0c322569557da9a9ab07fa5b87d8e0f78b59cd3b3dfd6505` です。照合・コピー・例の通常 `check`・unit 検査には [前節のコマンド](#p1-統合後の最終確認) を使い、40 周の実行を次に置き換えます。元の P0 受入バイナリは TOML の生成に使います。

```sh
p0="$HOME/gateaegis-p0-weakfish/target-slash/debug/gateaegis"
python3 scripts/operations_rehearsal.py --gateaegis "$ga" --nginx "$ng" --cycles 40 \
  --p1-examples --p0-gateaegis "$p0" > "$ops_stage/http.json"
python3 scripts/operations_rehearsal.py --gateaegis "$ga" --nginx "$ng" --cycles 40 \
  --p1-examples --p0-gateaegis "$p0" --https > "$ops_stage/https.json"
```

アプリ別・統合・バッファ例・生成済みと再変換後の TOML・systemd 用設定の通常 `check`、比較用と移行例の `nginx -t`、一時コピーの `systemd-analyze verify` が成功しました。有限アップロードと静的移行例は前節と同じ結果でした。 [切替前に使う設定の選び方](README_ja.md#p0-で生成した-toml-を引き継ぐ)

追加プローブは [同一の nginx 入力例](../../examples/operations/migrate-upgrade.nginx.conf) を P0 と最終 P1 の変換器で strict 変換し、両 TOML を最終 P1 で実行します。静的ルートの `static_representations`、本文上限、MIME の変更を `config diff --json` で確認しました。生成された候補の変更は運用側が採用を決めるまで本来の設定に反映しません。

| 検査項目 | P0 で生成した TOML | 最終 P1 で再変換した TOML |
| --- | --- | --- |
| `note.txt` の identity 応答 | `text/plain; charset=utf-8`、`Vary: Accept-Encoding` | `text/plain`、`Vary` なし |
| 未定義拡張子の応答 | `application/octet-stream` | `text/plain` |
| gzip を要求し `.gz` が存在するファイル | gzip | identity（元設定の `gzip_static` は省略） |
| 1 MiB + 1 B の Content-Length 付き POST | 200（全体上限 10 MiB） | 413（ルート上限 1 MiB） |
| 各実効上限 + 1 B のチャンク化 POST | 413（10 MiB + 1 B） | 413（1 MiB + 1 B） |

共有 WSL2 Ubuntu 24.04.2、4 vCPU、開発ビルドと nginx 1.30.9 で HTTP と HTTPS を順に実行。計測前後の 1 分負荷平均は 1.42 と 1.98。各モード **2,880 件で契約不一致・通信失敗・予期しない 5xx は 0 件**でした。上の追加プローブと意図的な 5xx はこの集計には含みません。p99 は TLS ハンドシェイクと SSE の 60 ms 待ちを含む共有環境での測定値です。

| 段階（GateAegis / nginx の件数） | HTTP p99 ms（GateAegis / nginx） | HTTPS p99 ms（GateAegis / nginx） |
| --- | ---: | ---: |
| 元系（0 / 480） | — / 62.247 | — / 66.147 |
| カナリア（120 / 360） | 61.615 / 61.230 | 81.881 / 67.541 |
| 候補（480 / 0） | 61.049 / — | 91.504 / — |
| 不良設定拒否の後（240 / 240） | 61.179 / 60.961 | 86.295 / 70.694 |
| トラフィック切戻し（0 / 480） | — / 61.436 | — / 65.889 |
| 設定復元後の再検証（240 / 240） | 61.239 / 61.066 | 89.664 / 72.716 |

世代は両モードとも 1 → 2 → 2 → 3 で、再読込をまたいで SSE が完了しました。アクセスログで照合した組は GateAegis・nginx の順に HTTP が 14・14、HTTPS が 14・15。上流 fixture は各モードで API 許可 240、拒否 240、認証障害 2、API 転送 240、SSE 241、正しい FastCGI パラメーター 240 を観測。HTTPS の証明書拒否条件と FD の回収も確認しました。GateAegis の FD は HTTP が 22 → 34 → 22、HTTPS が 20 → 32 → 20。nginx は両方 8 → 20 → 8 でした。

実行したエッジは GateAegis と nginx の実バイナリです。アプリ、認証、入口配分、PHP 用の上流はローカル fixture です。実 PHP-FPM と実サイト、本番の入口・TLS・負荷、systemd sandbox 内での起動、実ログローテーション、バッファ期限と飽和は未確認です。
