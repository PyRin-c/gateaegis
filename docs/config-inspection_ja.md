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
  明示的に設定・削除できます。移行した WebSocket でも、HTTP/1.1 Upgrade と HTTP/2 Extended CONNECT に
  同じ上流 Host と展開済みのヘッダー設定・削除を適用します。HTTP/2 では Host を `:authority` に反映します。
  ハンドシェイク、フレーミング、ホップ単位のヘッダーは GateAegis が管理します。`proxy_set_header` 内の
  ユーザー定義 `map` 変数など、未対応のカスタム変数には引き続き `MANUAL` が出て、strict は出力を保全します。
  既定の `proxy_redirect` は上流の `Location` の一致する先頭部分を
  置換します。明示的な先頭一致置換と `off` にも対応します。上流エラーは既定でそのまま返し、
  `proxy_intercept_errors on` を指定すると設定済みのエラーページを適用します。
  `error_page` の内部転送では、転送先の `add_header` とクエリを使います。転送先のリテラル
  `index` 候補を順に調べ、対応する `try_files` のフォールバックをたどります。location を再選択した場合は、
  最終 location の応答ヘッダーと本文フィルターを使い、転送元の本文フィルターは適用しません。
  内部転送でも、アクセス制御、認証、該当するフック、パス検査が適用されます。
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

### 切替前に個別の判断が必要な設定

- nginx の `server` 直下の `rewrite` は、location 選択やアクセス制御に先行します。移行でその順序を保てない
  場合と、location で `rewrite ... break` の後に `return` がある場合は、手動移行が必要です。書換後の処理先と
  既定の応答を別の location に分け、各経路のアクセス制御を検証してください。
- nginx の同一 `server` から自動移行できるのは、リテラルで指定した証明書と鍵の1組です。複数組を使う構成は
  手動移行し、クライアントごとの証明書選択を確認してください。stream の TLS 終端はネイティブ設定で明示してください。
- `stream` の単純な TCP・UDP 待受けや静的上流は変換できます。対応する TCP の `server` で
  `proxy_protocol on` を指定すると、名前付き上流とアドレス直指定の上流に PROXY protocol v1 を送信します。
  切替前に上流が v1 を受け付けることを確認してください。未対応の待受け・サーバー・上流の設定には
  元行の `MANUAL` が出ます。上流 TLS、受信 PROXY protocol の信頼設定、UDP 上流への PROXY protocol 送信、
  UDP 応答数、共有上流ゾーン、nginx のハッシュキーなどが該当します。
  下書きの近似ロードバランサー設定は切替前に分配を確認してください。
- `check` は起動前に固定 TCP ポートの待受けを検証します。同じ IP ファミリとポートで、全 IP と個別 IP の指定が
  重なる場合は、対応 OS 上で両方が `reuseport` を明示した場合を除き拒否します。IPv4 と IPv6 は別々に検証するため、
  混在構成ではデュアルスタックのソケット設定も確認してください。
- FastCGI の CGI パラメーターは GateAegis が合成します。固定の `SCRIPT_FILENAME`、`SCRIPT_NAME`、`HTTPS on`
  などを `fastcgi_param` で上書きする構成は手動移行し、実際のスクリプトとバックエンドが受信する値を確認してください。

### HTTP の変数式と応答本文の置換

HTTP の `map` では入力、個別値、`default` の式を検査します。リテラルと `$name`、
`${name}` を組み合わせられます。使用できるのは、`$host`、`$uri`、`$args` や、
サニタイズ後のヘッダーを参照する小文字の `$http_*` など、実行時に解決できる変数です。
評価順は `geo`、変数名順の `map`、`split_clients` です。`map` から変換済みの `geo` や
変数名順で先に評価する `map` を参照できます。nginx ファイル内の宣言順には依存しません。
外部モジュール変数、正規表現のキャプチャ、`$arg_name`、`$is_args` などは、この文脈では展開できません。

nginx の `split_clients` は、`split_clients $host $bucket { * stable; }` のように常に同じ値になる構成を
移行できます。未対応の入力変数や、その評価時点で使えない変数には手動対応が必要です。バケットによって結果が
異なる場合、nginx の MurmurHash2 による分配先を GateAegis の FNV-1a で保持できません。元の分配を残すか、
利用者ごとの割当ての変化を検証してからネイティブの分配を設定してください。

新規に移行した `map` はリテラルキーの ASCII 大小文字を区別しません。完全一致、先頭に `*` がある
マスクの最長一致、末尾に `*` があるマスク（`mail.*` など）の最長一致、設定順で最初に一致する正規表現、`default` の順で
照合します。`hostnames` は後続の項目だけでマスクを有効にします。例えば `.example.com` は、`hostnames` より
後にあれば親名とサブドメインの両方に一致し、前にあればリテラルです。`hostnames` がブロック内にあれば、照合時に
入力末尾のドットを1つ取り除きます。この処理は先行するリテラルにも適用します。変換器はキーとマスクから
照合順を保つルールを生成します。ネイティブの `map` と以前の移行 TOML は、完全一致で大小文字を
区別し、混在表では記述順の最初の一致を使う従来の挙動を保ちます。`hostnames` と正規表現を併用する構成では
末尾ドットを取り除いた入力を正規表現に渡す契約を維持できないため、手動移行が必要です。通常の `map` の
正規表現は GateAegis の上限付き Rust 正規表現エンジンでコンパイルできるものに限ります。切替前に複数の
キー・マスク・正規表現が当たる入力を確認してください。[nginx map](https://nginx.org/en/docs/http/ngx_http_map_module.html#map)

入力の省略または `$remote_addr` を明示した HTTP `geo` は、GateAegis の信頼済みプロキシ設定に
従って確定した有効クライアント IP を使います。nginx とクライアント IP の確定方法が異なる構成は、
信頼境界を確認してください。ヘッダーやクエリパラメーターなどを入力にする `geo` は手動移行が必要です。
nginx は `map` と `geo` の変数を参照時に解決し、`volatile` を指定するとリクエスト内の変数キャッシュを
無効にします。GateAegis はトラフィック評価時に両方の表を評価します。変換器は `volatile` の元行付きで
`MANUAL` を出し、strict では出力を保全します。削除できるのは、同じリクエスト内のすべての参照箇所で
入力が変わらないと確認した場合です。[nginx map](https://nginx.org/en/docs/http/ngx_http_map_module.html#map) · [nginx geo](https://nginx.org/en/docs/http/ngx_http_geo_module.html#geo)

移行した location の `rewrite ... break` の後は、書換後の `$uri` と `$args` で上流・応答テンプレート用の
トラフィック変数を再評価します。確定済みのアクセス判定は引き続き適用し、`$request_uri` は元の値を保ちます。
GateAegis は処理段階ごとに変数を評価するため、nginx での初回参照の時点や、書換えをまたぐキャッシュ値に
依存する構成は実際の要求で確認してください。

location の `sub_filter` は検索語がリテラルのとき、置換側で対応するリクエスト変数と変換済みの
トラフィック変数を使えます。nginx の `sub_filter_types` で明示する型は `text/html` に追加されます。
新規移行では `types` に元の明示リストを残し、HTML の補完が必要な場合に `include_html = true` を出力します。
この項目のない既存設定では、空でない `types` が許可リスト全体を示す従来の挙動を保ちます。実際の応答の型、
内容符号化、サイズを確認してください。移行ルートで複数の規則がある場合、元の本文を一度走査し、
先に挿入した文字列は後続の置換対象から外します。フィルター対象の HEAD は本文を読み取らず、
`Content-Length`、`ETag`、`Last-Modified` を省略します。応答サイズと内容符号化の制限は引き続き適用します。
[nginx sub_filter_types](https://nginx.org/en/docs/http/ngx_http_sub_module.html#sub_filter_types)

未対応の変数式や動的な検索語には元のディレクティブ行で `MANUAL` が出ます。複数行の `map` は
該当する個別値や既定値の行も示します。通常移行は下書きを書き出し、strict は既存出力がある場合も
書き込む前に停止します。切替前に、変数評価の時点と本文置換の対象を元のサービスと照合してください。

### 既存の移行設定を見直す

以前に生成した TOML は無編集で使用できます。`routes.nginx.static_representations` が
省略された静的ルートでは、従来の GateAegis の MIME 補完、圧縮表現の選択、`Vary` を使います。
`routes.nginx.max_body_bytes` が省略されたルートには全体上限が適用されます。
新規移行では nginx の静的配信設定と実効本文上限を個別に出力します。
HTTP の事前条件の改善は既存の静的ルートにも適用します。ストリーミング中に本文上限を超えた場合は 413 を返せます。

エラーの内部転送、書換後の変数評価、本文フィルター、WebSocket 転送の実行時の修正は、
既存 TOML でもすでに nginx の移行設定を持つルートに適用します。WebSocket の転送には、そのルートの
`routes.nginx.proxy_host` とヘッダー設定を使います。これらの機能はネイティブルートでは従来どおりです。
旧生成 TOML の stream 上流に `proxy_protocol = "v2"` がある場合は、引き続き v2 を送信します。
nginx と同じ v1 を使うには TCP stream の設定を再変換して、上流が受け付ける版を確認してください。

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

---

[English](config-inspection.md) | **日本語** · [ドキュメント一覧](README_ja.md) · [実応答比較](nginx-parity_ja.md)
