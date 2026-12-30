# GateAegis 運用設定辞書

[運用と移行手順](README_ja.md) · [設定検査と nginx 移行](../config-inspection_ja.md) · [動作例](../../examples/operations/gateaegis.toml)

表はネイティブ TOML の省略時の値です。整数の容量はバイト、`_ms` はミリ秒、`_secs` は秒です。たとえば 1 MiB は `1048576` と記述します。設定位置が違えば同名の上限でも適用する方向や段階が異なります。変更時は候補ファイルに対して通常の `check` を実行し、再読込後の世代と実トラフィック相当の応答を確認してください。

## 構成・アドレス・監督

| 設定位置とキー | 型と既定値 | スコープと再読込 | nginx から移す際の確認 |
| --- | --- | --- | --- |
| ルートの `include` | 文字列配列、空。元ファイルを含め 64 MiB、4096 ファイル。入れ子上限 16 | パターンは記述した TOML のあるディレクトリ基準。名前付きテーブルと配列の断片を読み直す。 `[server]`、`[admin]`、`[limits]`、`[telemetry]` はルートファイルに置く | include のテキスト展開やコンテキスト継承とは異なる。静的 root 等の相対ファイルパスはサービスの作業ディレクトリで確認 |
| `[admin]` | 省略時無効。タグ付きテーブル `unix_socket`、`windows_named_pipe`、`loopback_token` | プロセス全体、再起動。Linux の Unix ソケットは 0600。 `loopback_token` では bind と token_file を指定 | データプレーンの location と分離。リロード権限を含むので公開・一般ユーザーへの共有を避ける |
| `[server].graceful_shutdown_timeout_ms` | u64、30000 ms | 停止時のドレイン。再起動 | nginx の master/worker 世代管理やバイナリ切替と異なる。監督側の停止期限にドレイン時間と後処理の余裕を含める |
| `[server].trusted_proxies` | CIDR 文字列配列、空 | プロセス共通。入口プロキシの実際の送信元だけを指定し、再読込時は新規接続で確認 | クライアント提供の転送ヘッダーをそのまま渡す設定を移さない |
| `[[listeners]].id, bind, protocol` | 文字列 ID、IP:port、列挙 `http` / `https`。必須 | リスナー単位。ID・アドレス・プロトコル・HTTP/3 用 UDP ソケットの追加、削除、変更は再起動 | `http` は平文 HTTP/1.1。公開 TLS のプロファイルは明示。同一ポートを既存 nginx と共用せず別の bind で試す |
| `[[listeners]].enable_http3, quic_require_retry, strict_sni, proxy_protocol` | bool、順に false、false、true、false | 各リスナー。HTTP/3 有効化は再起動。TLS と接続メタデータの変更は既存接続と新規接続を分けて確認 | QUIC は別 UDP ソケット。PROXY は信頼 CIDR に限定し、非対応の送信元を混在させない |
| `[[listeners]].unix_bind, unix_mode` | 任意パス、任意 u32（モードは `0o660` 等）。省略時は Unix バインドなし | 起動時のソケット。追加・削除・変更を含むリロードは拒否され、反映には再起動が必要 | Windows ではクライアント側 Unix リスナーは無視される。管理 IPC とは別 |
| `[[listeners]].socket_options` | `reuseport` bool = false、`backlog` u32 = 実効 1024、`tcp_nodelay` bool = true。TCP keepalive の秒数、送受信バッファのバイト数は省略可 | ソケット作成時。再起動。systemd から渡されたソケットには監督側の設定が残る | TCP の SO_SNDBUF/SO_RCVBUF はカーネルへの指定。HTTP の本文バッファとは別。予約項目 `tcp_notsent_lowat`、`tcp_congestion` の指定は検査で拒否される |
| `[[listeners]].tls_profile, certificates`、`[[certificates]].source` | 名前文字列、ID 配列（空なら全証明書）、タグ付きテーブル（`files` 等） | HTTPS につなぐ明示的な参照。証明書とプロファイルは再読込対象。既存接続での切替は別途検証 | `[tls_profiles.<id>]` の `policy` を明示。 `min_version` は既定 1.3、`allow_rsa_signing` は既定 false。対応できない証明書や TLS 設定は移行を止める |
| `[acme.<id>]`、`[[stream_listeners]]` | 名前付きプロバイダー、リスナー配列。既定では空 | ACME の初回有効化と L4 バインド構成の変更は再起動 | ACME の保存領域とチャレンジ経路、TCP と UDP の停止・切替を別々に検証 |

参照元は [ローダーと既定値](../../crates/gateaegis-core/src/config.rs)、[ソケットと管理種別](../../crates/gateaegis-platform/src/lib.rs)、[管理制御面](../../crates/gateaegis-core/src/admin.rs)、[TLS 制約](../../crates/gateaegis-tls/src/lib.rs)、[起動・再読込時のチェック](../../crates/gateaegis-core/src/server.rs)です。特殊用途の起動時設定（例として推論の同時実行、待ち行列、台帳と quota service）も再読込時に変更を拒否します。

## ルート、静的ファイル、認証、キャッシュ

以下は再読込対象です。各ルートは独立です。nginx の server/location から同名設定が暗黙に引き継がれると仮定せず、共有が必要な箇所を明示します。

| 設定位置とキー | 型と既定値 | 適用、継承、nginx との差 |
| --- | --- | --- |
| `[[routes]].listener, host, path_*` | リスナー ID、ホスト文字列、パスセレクタ。少なくとも対象パスを明示 | ネイティブではホストごとに照合し、パス未一致時は他の候補ホストへ進む。 `*.example.org` は一ラベル。既知ホストの最終ルートと未知ホストの応答を作る。ネイティブと `routes.nginx` を持つ移行ルートは別リスナーに分ける。同じリスナーへの混在は `check` で拒否 |
| `[[routes]].strip_prefix, alias, try_files` | 文字列は省略可、bool false、文字列配列は空 | 上流パス操作、静的 root のパス割当、存在順の候補。ネイティブで `/api/` を置いたら `/api` に必要な動作も別途指定 |
| `[routes.action]` | タグ付きテーブル。省略時は `default` | `fixed_response`、`redirect`、`proxy`、`static_files`、`fast_cgi` 等を明示。CLI の診断用既定応答をヘルス確認の成功と混同しない |
| `[routes.action]`（静的）`root, index, autoindex` | パス必須、文字列 `index.html`、列挙 `off`（ほかに `html`、`json`） | root は権限で範囲を制限。ネイティブの `index` は一つ。移行ではリテラルの `index` 候補を順に探索し、選択した URI で location を再照合。 `routes.nginx.index_fallbacks` は変換結果の追加候補 |
| `[routes.nginx].static_representations` | bool、false が既定。P1 の変換器は静的配信ルートに true を出力 | 再読込。false または省略時は従来の GateAegis の MIME 補完・圧縮選択・`Vary`。true では nginx の静的表現規則を使用。本文上限の指定とは独立 |
| `[server].mime_types, default_type` と静的 `[routes.action]` の同名キー | 拡張子→MIME 表は空、任意文字列は未設定。ネイティブの最終フォールバックは `application/octet-stream` | ルートの拡張子定義が全体設定に優先。ネイティブと以前に生成した TOML は GateAegis 組込みも参照。P1 新規変換は nginx 組込みの HTML・GIF・JPEG と `text/plain` が既定で、GateAegis 組込みの補完はしない。空を含むインライン `types` は継承マップ全体を置換し、`default_type` は個別に継承 |
| `[routes.action]`（静的）`precompressed, dynamic_compression` | bool、ネイティブでどちらも true | ネイティブと以前の移行 TOML ではアクション値に従って、事前圧縮と動的圧縮を別々に選べる。動的静的圧縮は 256 B〜4 MiB が対象。P1 新規変換は両方 off が既定で、`gzip_static on` は既存の `.gz` のみ。選択可能なら identity にも `Vary: Accept-Encoding` を維持 |
| `[server.compression]`、`[routes.compression]` | テーブル。 `enabled` bool = false、`min_length` usize = 256、`max_length` usize = 4194304、`algorithms` = `["zstd", "br", "gzip"]`。 `mime_types` 配列は空で標準対象 | プロキシ、FastCGI、生成応答用。ルートにテーブルがあればグローバルの代わりに使用。圧縮の入力用プロセス共通予算は 32 MiB。SSE は応答の完了前に受け取れることを実測 |
| `[routes.auth_request]` | 任意テーブル。 `upstream`、`uri` は文字列必須、`method` = `"GET"`、`copy_headers` は空 | ルート単位。本文なしの内部 HTTP 呼出し。2xx で許可、401/403 で拒否、通信失敗や他のステータスで失敗。 `copy_headers` に含めたクライアント入力は先に除去。nginx の任意 location への内部転送と区別 |
| `[routes.auth_basic]` | 任意テーブル。realm 文字列 `"Restricted"`、`users` 表は空、`htpasswd_file` と `user_header` は未設定 | ルート単位。ハッシュ形式とファイル権限を検証。資格情報は TOML、URL、環境変数、アクセスログに置かない |
| `[caches.<id>]` | 名前付きテーブル。 `memory_max_bytes` usize = 67108864、`max_object_bytes` usize = 10485760、`disk_dir` は未設定、`disk_max_bytes` u64 = 1073741824 | `action.cache` 参照で使用。ディスクは明示した場合のみ。既存 nginx キャッシュを流用せず新規に温め、サイズを見積もる |
| `[routes.cache_rules]` | `valid_statuses` はステータス文字列→u64 秒の空表。 `bypass_headers, no_cache_headers` は空配列、`key_template` は未設定、`streaming_fill` false | ルート単位。bypass は読取り回避、no_cache は保存回避。例は公開 GET に限定し Cookie/Authorization を両方の条件に指定。Vary、認証あり応答、stale、キーとパージの挙動を個別に確認 |

参照元は [構文と既定値](../../crates/gateaegis-core/src/config.rs)、[ルーター](../../crates/gateaegis-core/src/router.rs)、[静的ファイル](../../crates/gateaegis-core/src/static_files.rs)、[圧縮](../../crates/gateaegis-core/src/compression.rs)、[認証](../../crates/gateaegis-core/src/auth.rs)、[キャッシュ](../../crates/gateaegis-core/src/cache.rs)です。埋め込まれた変数、エラー応答、転送ヘッダーの詳細は [設定検査の移行契約](../config-inspection_ja.md) を参照してください。

既存の静的表現には `If-Match` を強い ETag で評価し、そのヘッダーがなければ `If-Unmodified-Since` を秒単位で評価します。不成立なら `If-None-Match` や Range より先に 412 です。この判断は以前に生成した TOML にも適用されます。Range は GET が対象で、HEAD は全文の応答ヘッダーを返します。 `static_representations = true` では HTTP/1.0 以下や `Via` 付きの要求に事前 gzip を選択しません。圧縮形式ごとの ETag、HEAD のステータス、`Vary` と `Content-Type` を照合してください。移行で `types` 内の include、`gzip_static always`、`gzip on` や動的 gzip の調整が必要なら手動で扱います。 [静的配信の判断](../../crates/gateaegis-core/src/static_files.rs) · [変換処理](../../crates/gateaegis-core/src/migrate_nginx.rs)

## 上限・期限・バッファ

| 設定位置とキー | 型と既定値 | 適用範囲、再読込、nginx との差 |
| --- | --- | --- |
| `[limits].max_connections, max_handshakes, handshake_pool_threads` | usize、順に 10000 接続、256 ハンドシェイク、0 スレッド | サーバー全体。再起動。0 は専用ハンドシェイクスレッドなし。nginx の worker 毎接続数と区別 |
| `[limits].tls_handshake_timeout_ms, header_read_timeout_ms, idle_timeout_ms` | u64、順に 5000、10000、60000 ms | グローバル。TLS・接続 I/O の値は既存接続と新規接続を分けて確認。ヘッダーの時間は HTTP/1 ヘッダー読取り。アイドルはデータが進まない接続の保護で、keepalive の待機だけを指す値ではない |
| `[limits].max_header_bytes, max_body_bytes` | usize、順に 16384 B、10485760 B | プロセス全体。再読込後の新規要求で検証。本文上限は既知長の `Content-Length` とストリームの両方に適用。ネイティブでは 10 MiB が既定で、移行ルートには下記の追加上限が入る |
| `[routes.nginx].max_body_bytes` | 任意 usize、1〜67108864 B。省略時は全体上限のみ。P1 の新規変換は 1048576 B が既定 | `client_max_body_size` を location、server、http の順で決定。有限リテラル（バイト、`k`、`m`、`g`）のみ。変換器は最大ルート値が全体既定より大きければ全体値も引き上げる。実効値は全体・該当ルート・それまでの内部転送段階の最小値。上限なしを表す nginx の `0` は手動移行。ネイティブのルートにこの欄を流用しない |
| `[server.proxy_buffers.<route-id>.request]` または `.response` | 方向別の任意テーブル。設定時は `max_bytes` usize = 1〜67108864 B、`timeout_ms` u64 = 1〜3600000 ms が必須 | フィールドの継承なし。既定は空。明示された ID の通常の HTTP プロキシ専用で、片方向だけでも指定可。候補の再読込時に反映。include 断片ではなくルートファイルの `[server]` に置く |
| `[limits].h2_max_concurrent_streams` | u32、128 ストリーム/接続 | H2 と H3 受信に関係するグローバル上限。再読込後は新規接続で確認。H2/QUIC フロー制御とは別 |
| `[[upstreams]].scheme, sni_server_name, tls_profile, trust_bundle` | 列挙 `http` が既定。HTTPS では名前と TLS ポリシーを指定。PEM パスは任意 | クラスター単位、再読込。HTTPS 移行は接続先の検証と信頼ストアを照合 |
| `[[upstreams]].allow_private_ips, allowed_cidrs` と FastCGI の同名キー | bool false、CIDR 文字列配列は空 | 上流単位、再読込。プライベート網への接続は必要な宛先だけを許可 |
| `[[upstreams]].endpoints, lb_policy, http_version` | エンドポイント配列、列挙 `p2c_least_requests`、列挙 `auto`。静的エンドポイントの `weight` は u32 = 1 | 上流単位、再読込。平文 auto は H1。P2C は要求数を使う。nginx の既定ラウンドロビンや `least_conn` と等価と仮定しない |
| `[[upstreams]].connect_timeout_ms, response_header_timeout_ms, stream_idle_timeout_ms` | u64、順に 2000、15000、60000 ms | 上流単位、再読込。接続、応答ヘッダー、本文等の無通信にそれぞれ適用。nginx の `proxy_read_timeout` や `proxy_send_timeout` と一対一に対応しない |
| `[[routes]].response_header_timeout_ms` | 任意 u64、1〜600000 ms | HTTP Proxy ルートで上流のヘッダー期限を上書き。通常経路では上流の試行総期限も上書き値まで延び得る。gRPC や適応制御の期限、WebSocket のアップグレード、FastCGI の応答期限は別途確認 |
| `[upstreams.retry]` | `max_retries` u32 = 1、`retry_budget_percent` u32 = 20、`backoff_base_ms` u64 = 25、`total_timeout_ms` u64 = 15000 | 上流単位、再読込。最初の試行と再試行を含む既定期限。明示の本文バッファを埋める時間や、クライアントへの本文送信完了までの時間とは別。バッファを有効にしても、任意のメソッドや本文の再送が許可されるわけではない |
| `[[upstreams]].max_connections_per_endpoint, max_pending_requests` | usize、順に 128 スロット、256 待機要求 | クラスター内の上流待機枠。再読込。nginx の idle keepalive キャッシュ個数とは別 |
| `[upstreams.health_check]` | 任意テーブル。 `path` 文字列、`interval_ms` u64 = 5000、`timeout_ms` u64 = 1000、成功/失敗閾値 u32 = 2/3 回 | クラスター単位、再読込。未設定なら能動プローブなし。別の受動除外と復帰、全台不調時の応答も確認 |
| `[[fastcgi_upstreams]].endpoint, max_connections, keep_conn` | 接続先文字列必須、usize 64、bool true | FastCGI 名ごとに再読込。TCP、Unix、Windows の名前付きパイプは対象 OS と FPM 側を確認。FPM pool の `pm.max_children` と合わせる |
| `[[fastcgi_upstreams]].connect_timeout_ms, response_timeout_ms, max_response_header_bytes, max_response_body_bytes` | u64、2000 ms、30000 ms。usize、16384 B、67108864 B | FastCGI 名ごとに再読込。接続期限と、ヘッダー・レコード読取り等の応答期限。後者は要求全体の単一 hard deadline ではない。CGI 応答サイズ上限はクライアントの要求本文上限と別 |
| `[routes.action]`（FastCGI）`root, index, split_path_info, verify_local_root` | root 必須、index 任意、bool true、bool false | ルート単位。実例は共有ローカル root でファイル検査を有効にし、実行パスを限定。nginx の `fastcgi_param` の任意テンプレートや配布用 include をそのまま持ち込めない |

### バッファを選ぶ場面

通常の HTTP プロキシは背圧付きでストリーミングします。有限の本文全体を次の通信相手に送る前に読む要件がある場合は、[アップロード例](../../examples/operations/buffered-upload.toml)のように必要な方向だけ選びます。要求バッファは上流への送信前に本文を読み終え、実効上限は要求の本文上限とバッファ上限のうち小さい方です。応答バッファは上流応答を下流へのヘッダー送信前に読み終えます。各 `timeout_ms` は方向ごとの読取り全体の期限です。

- ストリーミング中に上限を超え、上流へ送る要求本文のエラーとして検出した場合も 413 を返します。旧生成物にルート上限がなければ全体の値で判定します。ストリーミングでは 413 の前に一部の本文が上流へ届き得るため、上流への到達前にサイズを判定する要件には明示の要求バッファを選びます。
- 要求上限超過は 413、収集期限は 408、途中の読取りエラーは 400。応答上限超過・途中切断は 502、期限は 504。枠を確保できなければいずれの方向も 503。ストリーム応答ではヘッダー送信後の切断も別に計測します。
- プロセス全体で 32 枠・128 MiB を共有し、設定した実効上限分を確保します。送信への引渡し後もデータが解放されるまで枠を使います。移行ルートの未確定長の要求はアクセス制御通過後に同じ予算で先に読み切り、全体読取り期限は 60 秒です。後段に明示の要求バッファを加えると、先に集めた本文も再度バッファの対象になり得ます。
- gRPC 要求、CONNECT、Upgrade は明示バッファを迂回します。SSE、gRPC、101 応答と空の応答も応答バッファの対象外です。推論ルートとの併用は `check` で拒否されます。キャッシュのヒットは上流の応答収集を経ず、圧縮やキャッシュのバッファには別の上限があります。低速クライアント、上流切断、枠の飽和、最初の SSE イベントに対する影響を経路別に測定します。
- FastCGI の不定長本文は、別経路で `CONTENT_LENGTH` を作るために本文上限内で集約される場合があります。

### nginx のバッファと期限から選び直す

明示した `proxy_buffering` と `proxy_request_buffering` は、on/off とも strict 変換で手動対応となります。nginx の部分バッファ、一時ファイルへの退避、`X-Accel-Buffering`、フレーミング依存の動作はそのまま移りません。`proxy_connect_timeout` は上流接続と DNS・試行総期限を点検し、`proxy_read_timeout` は応答ヘッダー待ちと上流無通信に分けて再設計します。`proxy_send_timeout`、`client_body_timeout`、`send_timeout` はバッファの総期限とは別の読書き間隔の制御です。これらの明示期限も strict では手動対応になります。 [変換診断](../../crates/gateaegis-core/src/migrate_nginx.rs) · [設定検査](../config-inspection_ja.md#バッファリングと期限)

参照元は [HTTP 本文](../../crates/gateaegis-core/src/body.rs)、[接続制御とフロー](../../crates/gateaegis-core/src/server.rs)、[上流期限・ヘルス・再試行](../../crates/gateaegis-core/src/proxy.rs)、[FastCGI の stdin と応答](../../crates/gateaegis-core/src/fastcgi.rs)です。

## アクセスログ

| 設定位置とキー | 型と既定値 | 継承、再読込と差 |
| --- | --- | --- |
| `[server.access_log]`、`[routes.access_log]` | テーブル省略時は無効。指定時 `enabled` bool = true、`min_status` u16 未設定、`exclude_paths` 空配列 | ルート設定があれば全体設定を置き換え。再読込。完全一致の除外パスを利用 |
| `*.access_log.format`、`*.access_log.sink` | タグ付きテーブル。既定はそれぞれ `json` と `tracing` | 全形式で URI の `?` または `#` 以降を除去し、非空の `Referer` は `[redacted]` に置換。`redact_path` はパスもマスクする。`custom` は出力項目を選択できる。`stdout` は tracing のレベル制御と独立 |
| ファイル sink の `path, max_bytes, max_backups` | パス必須、任意 u64 バイト、usize = 5 | `file` は同期。 `max_bytes` を指定すると世代付きのサイズ回転。プロセス間でファイルを共有しない |
| `async_file` の `queue_records, queue_bytes, drain_timeout_ms, overflow` | usize 1〜65536、usize 1〜67108864、u64 1〜60000 ms、`"drop_newest"`。すべて必須 | ベストエフォートの FIFO。満杯時は新規行を破棄。CLI の nginx 式 USR1 reopen とは別 |

参照元は [ログ形式、出力、回転](../../crates/gateaegis-core/src/access_log.rs) と [監視指標](../../crates/gateaegis-core/src/metrics.rs) です。
