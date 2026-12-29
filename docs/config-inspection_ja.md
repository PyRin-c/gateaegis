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
再解析した移行結果または `--config` で指定した設定に照らして判定し、期待値の不一致や
手動対応を要する移行診断があれば失敗します。`--nginx-bin` を指定すると、
元の設定を対象に指定した実行ファイルで `-t -c` による構文確認を追加します。
信頼できる設定と実行ファイルを使用してください。記録した期待値を使って
GateAegis の宣言的な判定を検証します。ステータス、ヘッダー、本文、上流通信、
ファイルの有無に依存するルーティングの比較には実際の HTTP リクエストを使ってください。
`--json` では、再生が完了すると期待値の不一致がある場合も `replay` オブジェクトを出力します。
設定や検証の準備段階で失敗した場合、診断は標準エラー出力に出ます。

## nginx からの移行

`gateaegis migrate nginx --strict nginx.conf -o gateaegis.toml` は、生成した TOML を
書き込み前に再解析して検証します。手動対応が必要な設定や検証エラーがあれば、出力先の
ファイルを保持します。警告は運用時に確認する項目です。ファイルや証明書の事前点検には
`gateaegis check --config gateaegis.toml` を実行してください。`stream` 専用構成にも対応します。

- 移行ルートでは、リスナーごとに仮想サーバーを決めてから location を選びます。
  完全一致が先頭ワイルドカードに優先し、ワイルドカードは複数のラベルに一致します。
  未知のホストには `default_server` を、指定がなければリスナーの最初のサーバーを使います。
  server 直下の `return` は location より先に適用されます。パスに一致する location がない
  場合は明示した `root` を使います。静的配信に到達しうる構成で `root` や `alias` が
  未指定の場合、strict は書き込み前に停止します。元の nginx のインストール prefix を
  確認し、元の文書ディレクトリを `root` で明示してください。絶対パスなら起動ディレクトリに依存しません。
  HTTP では `_` も文字どおりの名前です。HTTPS の証明書には明示した DNS 名または
  対応する先頭ワイルドカードを使います。代用名しかない場合、証明書に含まれる有効な名前を明示してください。
- プロキシの prefix と静的ディレクトリでは、ルートのアクセス制御、認証、
  ローカルのリクエストフックを経て末尾スラッシュへリダイレクトし、クエリを保持します。
  ディレクトリでは単一ファイル名の index 候補を順に調べ、選んだ URI で location を再選択します。
  GateAegis のパス、TLS/SNI、ファイルシステムに関する安全性検査が適用されます。
- `return`、ヘッダー、リダイレクトでは `$host`、`$request_uri`、`$uri`、`$args`、
  `$arg_name`、`$http_name`、`$scheme` などを展開します。`$request_uri` は元のパスと
  クエリを示し、`$uri` と `$args` は内部転送後の値を示します。展開結果が空の応答ヘッダーは
  付与しません。ローカルのリダイレクト先は既定で絶対 URL に変換します。
  `$arg_name` と `$is_args` は移行ルートで展開します。ネイティブ設定ではカスタム変数を定義しない限り、文字列として扱います。
- 移行した HTTP プロキシは既定で `proxy_pass` の接続先を上流の Host に使います。
  GateAegis は入口で `server.trusted_proxies` を適用し、未信頼の転送ヘッダーを変数展開や
  上流への転送の前に除去します。信頼済みプロキシからの転送ヘッダーは上流に渡せます。
  ネイティブのプロキシルートでは、この信頼判定の後に転送ヘッダーを生成します。`proxy_set_header` でヘッダーを
  明示的に設定・削除できます。既定の `proxy_redirect` は上流の `Location` の一致する先頭部分を
  置換します。明示的な先頭一致置換と `off` にも対応します。上流エラーは既定でそのまま返し、
  `proxy_intercept_errors on` を指定すると設定済みのエラーページを適用します。
  `error_page` の内部転送では、転送先の `add_header` とクエリを使います。
  `always` が必要かどうかは最終応答のステータスで決まります。
  転送先の `return` がリダイレクトを返す場合、そのステータスと `Location` が
  元のエラーや `error_page` の明示的なステータス指定に優先します。
  通常のコンテンツ応答には、元のエラーか `=NNN` で指定したステータスを使います。
  転送先で末尾スラッシュを補う場合は、転送先 URI のクエリを使って 301 を返します。
  `$request_uri` は元のリクエストを示します。このリダイレクトは、元のリクエストと
  転送先がそれぞれのアクセス制御と該当するフックを通過した後に実行します。
- 静的ファイルでは強い ETag で `If-Match` を評価し、省略時は
  `If-Unmodified-Since` を評価します。不成立ならキャッシュ検証や GET の範囲要求に
  進む前に 412 を返します。選択された表現の ETag と HTTP 日付を使い、日時は秒単位で比較します。
- 移行した静的ルートでは nginx の組み込み MIME テーブルと `default_type text/plain` を
  既定にします。インラインの `types` ブロックは空の場合も継承したテーブル全体を置き換えます。
  リテラルの `default_type` は個別に継承します。`gzip_static` は既定で無効です。
  `gzip_static on` は既存の `.gz` を選択し、圧縮表現を選択できる応答には identity であっても
  `Vary: Accept-Encoding` を付けます。`types` 内の include、`gzip_static always`、動的な
  `gzip on`、その他の未対応の gzip 設定は手動移行が必要です。
- 移行した HTTP ルートの `client_max_body_size` は location、server、http の順で継承し、
  既定は 1 MiB です。バイト、`k`、`m`、`g` で指定した 64 MiB 以下の正のリテラルを変換します。
  nginx で上限を解除する `0` は手動移行が必要です。全体上限も適用し、内部転送によって
  実効上限が緩和されることはありません。長さを検証し、長さが未確定の本文はアクセス制御を
  通過してから上限内で読み取り、処理先に渡します。未確定本文の読み取り全体の期限は 60 秒です。
  ネイティブルートの既定は 10 MiB、ネイティブの MIME 解決と事前圧縮選択です。
- 名前付き location とエラー転送先、正規表現の server_name、動的 index、未対応変数、
  nginx のレート制限、近似になるロードバランサー設定は手動移行が必要です。ネイティブ設定を
  ファイルに統合する場合は、移行した仮想サーバーとネイティブルートのリスナーを分けてください。

### 既存の移行設定を見直す

以前に生成した TOML は無編集で使用できます。`routes.nginx.static_representations` が
省略された静的ルートでは、従来の GateAegis の MIME 補完、圧縮表現の選択、`Vary` を使います。
`routes.nginx.max_body_bytes` が省略されたルートには全体上限が適用されます。
新規移行では nginx の静的配信設定と実効本文上限を個別に出力します。
HTTP の事前条件の改善は既存の静的ルートにも適用します。ストリーミング中に本文上限を超えた場合は 413 を返せます。

既存の TOML を保持したまま、元の nginx 設定から候補を生成してください。
設定差分を確認し、ファイルシステムと TLS の事前検査を実行します。

```sh
gateaegis migrate nginx --strict nginx.conf -o candidate.toml
gateaegis config diff existing.toml candidate.toml --json
gateaegis check --config candidate.toml
```

`routes.nginx.static_representations`、静的配信の MIME テーブル、`default_type` と圧縮設定、
`routes.nginx.max_body_bytes` を確認してください。両設定に実際のリクエストを送り、
既知・未知の拡張子、圧縮と identity の応答、本文上限の直前と超過を比較できます。

Rust で `RouteConfig` を構造体リテラルから作る場合、ネイティブルートには
`nginx: None` または `..RouteConfig::default()` を指定できます。このオプションフィールドには
変換で生成したルートの仮想サーバー設定が入ります。
`ServerConfigSection` の構造体リテラルでは `proxy_buffers: BTreeMap::new()` または
`..ServerConfigSection::default()` を使えます。
`NginxRouteConfig` の構造体リテラルでは、従来の移行設定に
`static_representations: false` と `max_body_bytes: None`、または
`..NginxRouteConfig::default()` を指定できます。

### バッファリングと期限

明示したルート ID を持つ通常の HTTP プロキシに、方向別のバッファリングを設定できます。
ルート ID が `uploads` のリクエスト設定例です。

```toml
[server.proxy_buffers.uploads.request]
max_bytes = 1048576
timeout_ms = 5000
```

応答には `[server.proxy_buffers.uploads.response]` を使います。リクエストは上流接続前に、
応答はクライアントへのヘッダー送信前に本文全体を読み取ります。上限は 1 バイトから 64 MiB、
読み取り全体の期限は 1 ミリ秒から 1 時間です。長さ未確定の移行リクエストや送信待ちを含め、
プロセス全体で最大 32 バッファが 128 MiB を共有します。バッファはメモリ上に確保します。
枠の不足時は 503、リクエストの超過と期限切れはそれぞれ 413 と 408 を返します。
上流からの本文が上限超過・途中切断の場合は 502、期限切れの場合は 504 を返します。

既定では背圧付きでストリーミングします。SSE の応答、gRPC、CONNECT、プロトコルの
アップグレードは通常の HTTP バッファ設定を迂回します。推論ルートには専用のポリシーを適用します。
有限の本文を次の通信相手に送る前に読み終える必要があるルートでバッファを選択してください。

明示された nginx の `proxy_buffering`、`proxy_request_buffering`、
`proxy_connect_timeout`、`proxy_read_timeout`、`proxy_send_timeout`、
`client_body_timeout`、`send_timeout` は手動移行が必要です。nginx の設定には逐次
バッファ、一時ファイル、HTTP バージョンやフレーミングによる分岐、上流の
`X-Accel-Buffering` による制御が含まれます。GateAegis ではストリーミングか本文全体の
バッファを選べます。上流接続の `connect_timeout_ms`、応答ヘッダーを待つ
`response_header_timeout_ms`、ストリーム進行の間隔を制限する `stream_idle_timeout_ms` は
個別に設定してください。ヘッダー待ちはルート単位で上書きでき、
`retry.total_timeout_ms` は上流の試行全体に適用されます。バッファの期限は各方向の読み取りに適用されます。

`check` と `config diff` は重複する条件を検出します。また、優先 prefix の
`^~ /` が最長一致のときには正規表現や suffix の判定が省略されることを警告します。
より長い通常の prefix に一致すれば正規表現が評価される場合もあります。
