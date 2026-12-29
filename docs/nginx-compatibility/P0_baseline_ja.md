# P0 修正前の独立検証

GateAegis `4e58451a2769145b2e9f03eaa967aa78419332be` と nginx OSS 1.30.9 を同じ Ubuntu 24.04.2 x86_64 / WSL 上で順に起動した。凍結した [`compare.py`](compare.py) の [再実行結果](http-p0-baseline.csv) は元の [`http.csv`](http.csv) とバイト単位で一致した。48 件中 24 件が一致し、24 件が不一致だった。ステータス差は 9 件、同一ステータスで観測内容に差があったのは 15 件。SIGHUP による更新、破損設定と bind 変更の拒否、設定復元も成功した。

## 追加検証の結果

[`compare_p0.py`](compare_p0.py) は元の [`migration.csv`](migration.csv) 24 入力と追加 7 構成を実行した。元の 24 入力はすべて監査時と同じ strict 終了コードだった。うち 13 件が拒否され、受理された 11 件中、名前付き location と正規表現ホストの 2 件は生成物の通常・構文検査ともに失敗した。追加構成を含めて受理 17 件の内訳は実測差あり 10 件、選択した観測項目が一致 2 件、設定検査のみ 3 件、無効な生成物 2 件。拒否 14 件は全件で新規出力が作られず、既存ファイルがバイト単位で保持された。実測可否と拒否理由は JSON に別々に記録した。

| 論点 | nginx → GateAegis の観測 |
| --- | --- |
| `return` の URL 単独指定 | 同一 Linux 環境で `GET /a` は 302 と `https://app.test/next` → 200 の診断 JSON、Location なし |
| 既定サーバーとホスト選択 | 暗黙と明示の既定サーバーとも、未知ホストの `/default` は `chosen` → 診断 JSON。完全一致ホストの `/wild-only` は 404 → `200 wildcard-only`。完全一致とワイルドカードの root 配信、および多段ワイルドカードでも本文に差 |
| サーバー直下の `return` と末尾スラッシュ | `/specific` は 301 → `200 ignored`。`/dir?q=one` と `/api?q=one` はクエリを保つ 301 → 404。`/dir/` は `200 rerouted` → `200 on disk` |
| 上流の URI、Host、転送ヘッダー | `/check?q=a%20b` は一致。既定 Host は `127.0.0.1:ORIGIN1` → `app.test`。入力 XFF `192.0.2.50` はそのまま → `127.0.0.1`。明示した `$proxy_add_x_forwarded_for` は `192.0.2.50, 127.0.0.1` → `127.0.0.1`。GateAegis は X-Forwarded-Host も付与 |
| 上流の 302 Location | 既定は公開 URL `http://app.test:PORT/default/next?from=origin` → 上流 URL `http://127.0.0.1:ORIGIN1/next?from=origin`。明示置換と `off` の 2 ケースは一致 |
| エラー応答 | 上流 404 と 503 を通す例はステータス・JSON 本文・Content-Type が一致。ローカルの指定ページは `404 text/html custom error` → `404 text/plain; charset=utf-8` と `not found`。未定義パスでは同じ指定ページ → 200 の診断 JSON。明示 `proxy_intercept_errors` は nginx で実測し、GateAegis は該当行の診断付きで strict 拒否 |
| 変数 | 上流の `$server_protocol` は `HTTP/1.1` → 文字列 `$server_protocol`。応答ヘッダーの `$arg_q` は `one` またはヘッダーなし → 両方とも文字列 `$arg_q`。固定応答の `$host$request_uri` も文字列のまま |
| 複数 index、named、regexp-host | 第 2 候補のみ存在する `/` は `200 second index` → 404。named と regexp-host は nginx が受理し実測できた。GateAegis は strict 成功後、各々 `/` から始まらない prefix と無効な DNS ラベルで検査に失敗 |
| `rate` | nginx は同じ Host の連続 13 件で 200 が 11 件、その後 503 が 2 件。GateAegis は 200 が 2 件、429 が 11 件。別 Host の 200 では nginx のみ上流に到達。生成値は `$host` / `6r/m` / `burst=10 nodelay` に対し `client_ip` / `1r/s` / `burst=2`、`least_conn` に対し `p2c_least_requests` |
| `stream` 専用 | strict、通常・構文検査、TCP エコーに成功。生成 TOML の HTTP リスナーとルートは 0 件 |

## 再実行

Windows の `git archive` で上記コミットを `$HOME/gateaegis-p0-weakfish/head.tar` に保存し、`baseline/` に展開した。追跡外の監査ファイルは `audit/` に別途コピーした。フェーズ 2 のビルドには別のソースとターゲットディレクトリを使う。`tools/nginx` は既存の `.cache/nginx-review/nginx/usr/sbin/nginx` からコピーし、同キャッシュの `nginx.deb` をローカル展開したバイナリとのバイト一致を確認した。パッケージは `1.30.9-1~noble` amd64、SHA-256 は `bb2ec24df989d0023df0120c94749ffc9369a29e42c591015a7233050f78a7b2`。システムインストールは行っていない。

```sh
cd "$HOME/gateaegis-p0-weakfish"
stage=$PWD
(cd baseline && CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked -p gateaegis \
  --target-dir "$stage/target-baseline")
ga="$stage/target-baseline/debug/gateaegis"
ng="$stage/tools/nginx"
export RUST_LOG=info PYTHONDONTWRITEBYTECODE=1
python3 audit/compare.py "$ng" "$ga" > out/http-baseline.csv 2> out/http-baseline.log
cmp audit/http.csv out/http-baseline.csv
python3 audit/compare_p0.py "$ng" "$ga" --audit audit \
  --nginx-sample tools/nginx-sample.conf \
  --inference baseline/docs/benchmarks/inference-p1/nginx-loopback.conf \
  > out/p0-baseline.json
```

`p0-baseline.json` には入力、両製品の終了コードと診断、生成 TOML、観測値、比較フィールドが入る。nginx にだけテスト用の PID、ログ、一時パスを指定し、元台帳の固定ループバックポートを空きポートに割り当て直した。実測比較には同じリスナーポートと上流を使用した。JSON では一時パスとポートを置換している。台帳で nginx 構文検査の記録が空の入力は移行のみを再検査した。`compared` が空または `null` の入力は実測一致の集計外。設定検査のみの入力、実測を阻んだ拒否、生成物エラーを区別した。

`rate` は即時の連続要求で、毎分の補充時間、長時間の接続分布、keepalive の再利用は未検証。404 の本文比較は指定したケースで行い、製品標準エラーページは記録してもステータスのみ比較するケースがある。本文、URI、ヘッダーの比較範囲は各リクエストの `fields` を参照。HTTP/2、HTTP/3、TLS、外部 DNS、実バックエンドは今回の追加検証の範囲外。
