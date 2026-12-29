# 設定検査

`check` と `config diff` に `--aegis-policy` を指定すると、設定反映時と同じポリシー判定を使えます。JSON 差分には旧設定と候補の判定、追加・解消した指摘が `aegis_guard` として含まれます。候補のポリシー拒否は終了コード 2 です。リプレイの期待値は従来どおりリクエスト説明で検証します。[Aegis Guard の運用](aegis-guard_ja.md)

GateAegis は、副作用を発生させない設定レビュー機能を提供します。

```text
gateaegis explain request --config gateaegis.toml \
  --host api.example.com --path /v1/users --method GET --json
gateaegis config diff old.toml new.toml --replay traffic.jsonl --json
gateaegis migrate verify-nginx nginx.conf --replay traffic.jsonl \
  --nginx-bin /usr/sbin/nginx --json
```

`explain` と `config diff` は宣言的設定を検証し、データプレーンと同じ `RouteTable` を
コンパイルします。静的ファイルの root、上流、認証サービス、キャッシュ内容にはアクセス
せず、TLS ハンドシェイク、WASM プラグイン、上流接続も実行しません。実行時情報が必要な
項目は `unknown` または `dynamic` として報告します。JSON の差分には秘密鍵、トークン、
Cookie、認証情報、レスポンス本文、リダイレクト先などを出力しません。

Replay ファイルは 1 行 1 JSON オブジェクトです。空行は無視されます。

```json
{"host":"api.example.com","path":"/v1/users","method":"GET","expect":{"route":"api_v1","forwarded_path":"/users"}}
```

上限は 32 MiB、50,000 件です。複数のリスナーに一致し得る場合は listener を指定します。
配列の比較には宣言順を使うため、並べ替えで複数の差分が出ます。`config diff` は
既定で期待値の不一致を報告し、`--fail-on-expectation` を付けると通常出力・JSON
出力の両方で不一致時に失敗終了します。

`migrate verify-nginx` にはケースごとに少なくとも 1 つの期待値が必要です。
移行結果または `--config` で指定した設定に照らして判定し、期待値の不一致や
手動対応を要する移行診断があれば失敗します。`--nginx-bin` を指定すると、
元の設定を対象に指定した実行ファイルで `-t -c` による構文確認を追加します。
信頼できる設定と実行ファイルを使用してください。実際の NGINX サーバーとの
応答比較は行わず、記録した期待値を使って GateAegis の判定を検証します。

`check` と `config diff` は重複する条件を検出します。また、優先 prefix の
`^~ /` が最長一致のときには正規表現や suffix の判定が省略されることを警告します。
より長い通常の prefix に一致すれば正規表現が評価される場合もあります。
