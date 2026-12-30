# GateAegis は nginx をどこまで置き換えられるか

**この記事は初回監査の記録です。** 現在の移行作業は[段階移行ガイド](../operations/README_ja.md)から始めてください。修正前後の差は[検証記録の一覧](#検証記録の一覧)と[最終監査後の受入結果](final-audit/acceptance_ja.md)で確認できます。

P2 の特殊機能を使うサイトは、[提供範囲案](P2_scope_ja.md)、[修正後の実測と残る差](P2_final_ja.md)、[運用上の切替判定](../operations/nginx-p2_ja.md) を参照してください。

2026-12-29 評価 · GateAegis `4e58451a2769145b2e9f03eaa967aa78419332be` · nginx OSS 1.30.9

**結論は「用途を限定した移行は候補。既存環境の一括置換は不可」。** 静的配信、Web アプリの入口、負荷分散、キャッシュ、TCP/UDP 中継には実装と試験がある。一方、一般的な設定だけでも、元のサイトと異なる応答や転送先の選択が生じる。最も重要なのは **移行も設定検査も成功し、HTTP 200 まで返るのに、要求されたコンテンツが届かない** 場合があること。

| 判断したいこと | 今回の根拠 |
|---|---|
| サーバーの基本機能は動くか | Rust 686 件、HTTP/2 外部試験 147 件 × 2 経路が成功。30 秒の複合試験で 143,952 操作、エラー 0。長期稼働の保証は別途必要 |
| nginx.conf を自動で移せるか | [24 入力の記録](migration.csv)で `--strict` が 13 件を停止。出力した 11 件のうち 2 件は後続の構文・意味検査で失敗。残る 9 件の中にも設定の欠落や近似がある |
| 移行後の HTTP 応答は一致するか | [48 ケースの実測](http.csv)で観測項目が 24 件一致、24 件不一致。**異なるステータスは 9 件。同じステータスで内容が異なるものは 15 件**。3 回の実行で同じ結果 |
| 設定面をどこまで調べたか | [ディレクティブ台帳](directives.csv)は 105 個のコマンド表から 754 定義。[変数台帳](variables.csv)は 22 個の変数表から 232 定義。設定位置と変換処理を区別した |
| 何から直すべきか | まず誤った成功を止める。次に別コンテンツの返却、転送ヘッダー、配信条件、運用手順を詰める。詳細は末尾の受入条件を参照 |

試験は互換性の差を見つけやすい例を選んだ。個々の観測値を製品全体の互換率に換算できない。ステータスだけを比較した行と、本文・ヘッダーまで比較した行もある。対象組織の本番設定や実トラフィックの提供は受けていない。

## 利用形態ごとの採否

| 利用形態 | 現時点の判断 | 切り替え前の条件 |
|---|---|---|
| 固定応答、ヘルスチェック、限定的な静的サイト、SPA | 試験導入候補 | 未一致ホストとパスを明示。ディレクトリ、MIME、条件付き GET、エラー画面を実測 |
| 単純な HTTP API、SSE、WebSocket、gRPC | 試験導入候補 | 上流が受け取る Host・URI・各転送ヘッダー、トレーラー、切断・期限・再試行の契約を確認。gRPC の設定は手動 |
| 複数ドメイン、正規表現、複雑なリダイレクト、認証付きダウンロード | 自動切替を保留 | 既定サーバー、内部転送、変数と処理順を再設計。HTTP 200 の中身も照合 |
| PHP-FPM、WordPress、uWSGI、SCGI、Memcached | 個別移植 | 実際のアプリで index、PATH_INFO、パラメーター、ソケット、404 フォールバック、本文上限を照合 |
| キャッシュ、動画配信、重み付き LB | 個別移植 | キー、TTL、ヒット/失効、Range、再試行、障害時と復旧時の割当を比較。既存キャッシュは再構築前提 |
| TCP/UDP の単純中継、TLS 終端、SNI/ALPN 振り分け | 試験導入候補 | 長時間接続、UDP セッション、PROXY protocol、切替中の既存通信を実環境で確認 |
| メールプロキシ、WebDAV 書込み、SSI、画像変換、XSLT、独自 nginx モジュール | そのままの置換は対象外 | 既存サービスを残すか、機能を別途提供する構成が必要 |

## 1. 互換性の差を実際の応答から追う

[比較スクリプト](compare.py) は、同一のローカルファイルとテスト上流を用い、同じポートで nginx と GateAegis を順に起動する。nginx 側は `-t`、GateAegis 側は元設定の `migrate nginx --strict` と生成物の **通常の** `check` を通した。nginx の PID・ログ・一時ファイルのみテスト用に分離した。取り込んだのは単純な HTTP 設定で、外部の `mime.types` は読み込んでいない。

### 間違ったページでも監視が成功する

| CSV のケース | nginx | GateAegis | 根拠と影響 |
|---|---|---|---|
| `unknown-host` | 既定サーバーが a.txt を返す | 200 の診断 JSON | `listen ... default_server` の意味を移していない。ホスト名未一致時の契約が変わる |
| `server-root` | `server` 直下の root から a.txt | 200 の診断 JSON | 別の location が一つでも生成されると root の補完ルートを作らない |
| `multi-wildcard` | `*.wild.test` が `a.b.wild.test` にも一致 | 200 の診断 JSON | GateAegis のワイルドカードは 1 ラベル。`a.wild.test` は両者で一致 |
| `server-return` | `/special` も 301 | location の 200 | nginx は server の return が先。変換器は `/` のフォールバックに置く |
| `index-routing` | index に対する location の本文 `routed` | ファイル本文 `disk` | index 解決後に別ルートへ再照合するかで結果が変わる |

nginx の[サーバー選択](https://nginx.org/en/docs/http/request_processing.html)、[ワイルドカード](https://nginx.org/en/docs/http/server_names.html)、[rewrite の実行順](https://nginx.org/en/docs/http/ngx_http_rewrite_module.html)、[index の内部転送](https://nginx.org/en/docs/http/ngx_http_index_module.html)が基準。GateAegis の [変換器](../../crates/gateaegis-core/src/migrate_nginx.rs#L1384) と [listen の解析](../../crates/gateaegis-core/src/migrate_nginx.rs#L3503) では、サーバー単位の選択とパス選択が平坦なルートへ変換される。`server_name _` を [`*` に変換](../../crates/gateaegis-core/src/migrate_nginx.rs#L945)する処理も `default_server` と区別が必要。

[ルーター](../../crates/gateaegis-core/src/router.rs#L509)は完全一致ホストでパスが見つからなければワイルドカード、全体の `*` と探索を続ける。独自ハンドラーのない CLI では、最終的な[未一致処理](../../crates/gateaegis-core/src/server.rs#L7919)から[診断 JSON](../../crates/gateaegis-core/src/handler.rs#L438)が返る。**全体の `*` を足すだけでは、既知ホストのパス未一致もそこへ流れる。** ホスト別の最終ルートと未知ホスト用ルートの両方を設計し、各々の本文とステータスを検査する。

### 静的配信で見落としやすい挙動

| CSV のケース | nginx → GateAegis | 移行時に決めること |
|---|---|---|
| `folder` | `/dir?q=1` が末尾スラッシュ・引数付き 301 → 404 | 相対リンクの基準 URL、既存ブックマークを維持するか |
| `empty-folder`、`multiple-index` | 空ディレクトリ 403 → 404。第 2 候補だけ存在すると 200 → 404 | index は[単一の文字列](../../crates/gateaegis-core/src/config.rs#L579)。変換は[先頭だけ](../../crates/gateaegis-core/src/migrate_nginx.rs#L1040) |
| `if-match`、`if-unmodified-since` | 不一致の条件でそれぞれ 412 → 200 | [静的ファイルの前提条件判定](../../crates/gateaegis-core/src/static_files.rs#L663)を補う。キャッシュ経路に結果を一般化しない |
| `head-range` | HEAD と Range の組合せが 206・長さ 3 → 200・長さ 10 | [GET のみ Range を処理](../../crates/gateaegis-core/src/static_files.rs#L303)。差の存在と規格違反の判定は分ける |
| `mime`、`unknown-extension` | txt に charset と Vary が追加。未知拡張子は text/plain → application/octet-stream | [nginx 既定値](https://nginx.org/en/docs/http/ngx_http_core_module.html#default_type)と既存 mime.types を照合。ダウンロード表示に影響 |
| `precompressed` | 同一内容が identity → gzip | 生成設定の precompressed が有効。[兄弟ファイル選択](../../crates/gateaegis-core/src/static_files.rs#L1122)と Vary、配布物を確認 |
| `static-post` | どちらも 405。GateAegis は `Allow: GET, HEAD` も返す | 追加情報を許容するか。すべての差が修正対象ではない |

通常 GET・HEAD、単一/末尾/範囲外 Range、If-Range、If-None-Match、If-Modified-Since、単純 alias、SPA フォールバックとローカル 404 ページは選択した項目で一致した。静的配信の[マルチレンジ上限は 16](../../crates/gateaegis-core/src/static_files.rs#L57)。重複スラッシュも nginx の [merge_slashes](https://nginx.org/en/docs/http/ngx_http_core_module.html#merge_slashes) と GateAegis の[パス処理](../../crates/gateaegis-core/src/http_sec.rs#L481)では扱いが異なる。後二者はコード確認のみ。

### 上流 API に渡る内容と失敗時の応答

| CSV のケース | nginx → GateAegis | 実務上の影響 |
|---|---|---|
| `proxy-default-headers` | Host は上流のホストとポート → `app.test`。X-Forwarded-Proto と X-Forwarded-For は未付与 → `http` と `127.0.0.1` | 仮想ホスト、URL 生成、アプリの記録が変わる。明示指定した例では一致 |
| `proxy-redirect` | 上流の絶対 Location が公開側 URL → 上流 URL のまま | テスト上流は 200 に Location を付けた。公開名への変換を検査。Cookie の Path 置換は一致 |
| `proxy-no-slash` | `/api/` に対する `/api` は 301 → 404 | `/api/hello?q=1` は両方で `/hello?q=1`。境界の URI を別に試験 |
| `proxy-intercept` | 上流 503 の本文 `busy` → 独自ページ `error` | nginx の `proxy_intercept_errors` は既定 off。JSON API ではステータスが同じでも解析結果が変わる |
| `proxy-large-post` | 1,100,000 バイトの POST は 413 → 200 | nginx 既定 1 MiB、GateAegis 既定 10 MiB。1 KiB は両方で転送。ルート別の要求量を見直す |
| `return-vars`、`variable-header` | 展開値 → 本文の `$host$request_uri` とヘッダーの `$arg_q` が文字通り残る | 同じ変数が別の欄でも使えるとは限らない。ヘッダーの `$args` は展開された |
| `relative-redirect`、`rewrite` | 公開側絶対 URL → 相対パス | リダイレクト先を文字列比較するクライアント、ポート、クエリ保持を確認 |

根拠は nginx の [proxy_set_header](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_set_header)、[proxy_redirect](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_redirect)、[proxy_intercept_errors](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_intercept_errors)、[client_max_body_size](https://nginx.org/en/docs/http/ngx_http_core_module.html#client_max_body_size) と、GateAegis の[転送処理](../../crates/gateaegis-core/src/proxy.rs#L4475)、[error_page 適用](../../crates/gateaegis-core/src/server.rs#L8052)、[各種上限](../../crates/gateaegis-core/src/config.rs#L1122)にある。単純な 503、キャッシュの初回取得・2 回目の同一本文、明示したヘッダー、正規表現と優先 prefix の試験は一致した。

## 2. 移行ツールが何を保証するか

[`migrate nginx`](../../crates/gateaegis-core/src/migrate_nginx.rs#L104) は字句解析、構文木への変換、設定の組み立て、TOML 出力までを行う。[`--strict`](../../crates/gateaegis/src/main.rs#L904) は `ManualActionRequired` があればファイルを書かずに停止する。警告や情報は許容し、生成物の意味検査や応答比較を成功基準には含めていない。

| 段階 | 実際に判定できる範囲 | 見逃す例 |
|---|---|---|
| `nginx -t` | 元設定を対象の nginx ビルドが受理するか | 移行先の表現力、応答差 |
| `migrate nginx --strict` | 変換器が手作業必須と認識したか | 取りこぼした引数、近似、未展開変数、出力の無効なホスト |
| `check --syntax-only` | TOML と設定間の整合性 | ディスク上の証明書、上流への実通信、ルートが意図どおり生成されたか |
| `check` | 構文・意味検査とディスク上の依存物等の事前検査 | 本番と同じ起動・権限・アプリ応答までは保証しない |
| `explain`、`config diff`、`migrate verify-nginx` | 宣言的な選択結果。期待値は [route、forwarded_path、action](../../crates/gateaegis-core/src/config_inspect.rs#L46) | `--nginx-bin` は [nginx -t を追加](../../crates/gateaegis/src/main.rs#L1209)。転送後の本文、認証結果、キャッシュ、遅延の対照実験は含まない |

### 実際に移行を止めるべき入力

[migration.csv](migration.csv) には最小入力、終了コード、警告・手動判定の対象、抜粋を収録した。次の 4 例は nginx 自身の `-t` にすべて合格した。

1. **URL だけの return が消える。** `server { listen 127.0.0.1:38080; server_name app.test; return https://app.test/next; }` で [数値の解析](../../crates/gateaegis-core/src/migrate_nginx.rs#L1048)が成立せず、出力はルート 0 件。`--strict` と `check --syntax-only` は成功。別途 `GET /a` を発行し、Linux の nginx は 302 と指定先、Windows の GateAegis は 200 の診断 JSON、Location なし。これは 48 ケースの集計外。nginx の [return 構文](https://nginx.org/en/docs/http/ngx_http_rewrite_module.html#return)も参照。
2. **名前付き location が無効な prefix になる。** `try_files $uri @app` と `location @app` が [通常 prefix](../../crates/gateaegis-core/src/migrate_nginx.rs#L1522) に入り、変換成功後に先頭 `/` の要件で失敗。
3. **正規表現 server_name を検出できない。** `~^api[0-9]+[.]test$` をそのまま渡し、後続の[ホスト検査](../../crates/gateaegis-core/src/config.rs#L2642)で失敗。パス用の regex 機能とは別。
4. **レートと負荷分散が変わる。** `$host`、`6r/m`、`burst=10 nodelay` が `client_ip`、`1r/s`、`burst=2` になった。[ゾーン変換](../../crates/gateaegis-core/src/migrate_nginx.rs#L874)がキーを固定し、毎分指定の切捨て・最低 1 と burst の再計算を行う。[location 側](../../crates/gateaegis-core/src/migrate_nginx.rs#L2091)はゾーン名のみを採用。同じ入力の `least_conn` は [P2C の処理中リクエスト数](../../crates/gateaegis-core/src/migrate_nginx.rs#L618) に近似され、`keepalive 7` は情報表示だけ。元の [毎分指定](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html#limit_req_zone)と[接続数による選択](https://nginx.org/en/docs/http/ngx_http_upstream_module.html#least_conn)の意図を維持できない。

**手作業を正しく要求した例**もある。配布ソースの `conf/nginx.conf` は `include`、`default_type`、`keepalive_timeout` の 3 件で停止。[リポジトリ内の推論用 nginx 設定](../benchmarks/inference-p1/nginx-loopback.conf)は `internal`、`auth_request`、バッファ、本文上限、上流再試行など 11 件で停止した。明示的な `proxy_cache_key`、`grpc_pass`、非ルート URI への `proxy_pass`、外部 FastCGI パラメーターの include もそのまま通らない。手動判定自体は妥当であり、ランタイムの機能不足と同一視しない。

## 3. コードと日常運用の確認

### 通信経路と既定値

| 領域 | 実装を確認した内容 | 切替時の注意 |
|---|---|---|
| HTTP 受信 | [HTTP/1.1 と ALPN h2](../../crates/gateaegis-core/src/server.rs#L4902)、[HTTP/3](../../crates/gateaegis-core/src/h3_server.rs)、WebSocket、SSE、gRPC trailers | 平文の受信はこの分岐では HTTP/1。上流の h2c 対応と分ける。HTTP/3 の双方向ストリーム上限にも [h2_max_concurrent_streams](../../crates/gateaegis-core/src/server.rs#L637) が入る |
| 上流接続 | [H1/H2/H3/PreferH3/Auto](../../crates/gateaegis-core/src/proxy.rs#L100)、接続再利用、期限、[再試行予算](../../crates/gateaegis-core/src/proxy.rs#L1449) | 初期値は接続 2 秒、応答ヘッダー 15 秒、ストリーム無通信 60 秒。再試行の総期限も確認。nginx の読み書き間隔と単純に置き換えられない |
| バッファと低速クライアント | [ストリーミング本文](../../crates/gateaegis-core/src/body.rs)、個別のキャッシュ・圧縮・推論用上限 | nginx の[リクエスト](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_request_buffering)・[レスポンス](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_buffering)のバッファ、一時ファイル退避、送信元 bind、`X-Accel-*` の一括互換を確認できず。大容量アップロード、遅い受信者、初回イベント到着、途中切断を実測する |
| ルーティング | [exact、優先 prefix、regex、suffix、通常 prefix](../../crates/gateaegis-core/src/router.rs#L111)、rewrite、try_files、map、geo | nginx の PCRE 式と Rust regex の対応範囲、ネスト、if/set、internal、名前付き location、変数評価は別。一般の `set` に見える[変換分岐](../../crates/gateaegis-core/src/migrate_nginx.rs#L1893)は memcached_key 用 |
| LB・DNS | [WRR、P2C、Peak EWMA、一貫ハッシュ](../../crates/gateaegis-core/src/lb.rs#L25)、backup/down、能動・受動ヘルス、SRV、回路遮断、外れ値除外 | `ip_hash`、ハッシュキー、重み、DNS 更新、全台不調時の動作を照合。`split_clients` は [FNV-1a](../../crates/gateaegis-core/src/traffic.rs#L331) と nginx 配布ソース `src/http/modules/ngx_http_split_clients_module.c:91` の MurmurHash2 で割当が変わり得る |
| キャッシュ | [L1/L2、再検証・stale、同時取得集約](../../crates/gateaegis-core/src/cache.rs)、[キー、スライス、除外条件](../../crates/gateaegis-core/src/cache.rs#L1724)、[パージ](../distributed-cache.md) | 既存ディスク形式を再利用する手順は見当たらない。Vary、認証済み応答、Cookie、HEAD、stale、purge 競合を実アプリで照合。暗号化 L2 で永続鍵を指定しない場合は再起動で鍵が変わる |
| CGI 系 | [FastCGI](../../crates/gateaegis-core/src/fastcgi.rs)、[uWSGI、SCGI、Memcached](../../crates/gateaegis-core/src/gateway.rs) | FastCGI は[標準パラメーターを合成](../../crates/gateaegis-core/src/migrate_nginx.rs#L1973)。任意の値・正規表現・一時保存・再試行は要再設計。変換は [split_path_info を有効](../../crates/gateaegis-core/src/migrate_nginx.rs#L2285)にする |
| TLS とクライアント認証 | [ポリシーと証明書](../../crates/gateaegis-tls/src/lib.rs)、ACME、OCSP ファイル、CRL、SPIFFE、[移行前の棚卸し](../pqc-operations_ja.md) | リスナー単位の設定。HTTPS 上流に明示的な [trust_bundle](../../crates/gateaegis-core/src/config.rs#L3385) が必要。変換器は HTTP server の[証明書と鍵を単一変数に代入](../../crates/gateaegis-core/src/migrate_nginx.rs#L954)するため複数組を照合。OpenSSL 固有設定、任意 mTLS、OCSP 自動取得まで同等とはいえない |
| アクセス制御 | [ACL、接続制限](../../crates/gateaegis-core/src/acl.rs)、[Basic、外部認証、JWT、署名付き URL](../../crates/gateaegis-core/src/auth.rs)、[GCRA](../../crates/gateaegis-core/src/rate_limit.rs) | [nginx の Basic 保存形式](https://nginx.org/en/docs/http/ngx_http_auth_basic_module.html#auth_basic_user_file)と受理形式を照合。[secure_link](https://nginx.org/en/docs/http/ngx_http_secure_link_module.html) は署名形式が違う。外部認証は専用上流と URI を設計し、許可・拒否・サービス停止を試験 |
| L4 | [TCP、UDP、TLS 終端、SNI/ALPN 事前読取、セッション管理](../../crates/gateaegis-core/src/stream.rs#L111)、PROXY v1/v2 | TLS の透過中継・受信終端・上流再暗号化を区別。`stream proxy_ssl` 一式、UDP の応答数制御、半閉鎖の切替、stream 変数の同等設定は未確認 |
| 特殊用途 | MP4、動的 gzip/br/zstd、sub_filter、[Rust フック](../../crates/gateaegis-core/src/handler.rs#L107)、[WASM](../wasm-plugins.md) | [mail](https://nginx.org/en/docs/mail/ngx_mail_core_module.html)、DAV、SSI、GeoIP DB、charset 変換、gunzip、FLV、画像・XSLT、Perl、nginx 動的モジュール ABI は標準の互換実装を確認できず。IP CIDR の geo と GeoIP DB は別用途 |

### 停止・再読込・監視・復旧

- **プロセスと権限。** [CLI](../../crates/gateaegis/src/main.rs#L440)はフォアグラウンドの Tokio ランタイム。nginx master/worker の常駐化、worker 単位の再起動、PID、権限変更、CPU 固定、ファイル記述子上限はプロセス監督側も含めて設計する。[systemd のソケット継承](../../crates/gateaegis-platform/src/lib.rs#L319)はある。[nginx の USR2 による実行ファイル更新](https://nginx.org/en/docs/control.html)と同じ運用は確認できない。
- **リロード境界。** [設定を要求ごとに参照](../../crates/gateaegis-core/src/server.rs#L5077)する一方、接続時に確定する項目もある。[再起動条件](../../crates/gateaegis-core/src/server.rs#L2709)は admin、接続・ハンドシェイク枠とプール、終了期限、ACME 初回導入、推論の起動時設定、リスナー追加削除・bind・プロトコル・HTTP/3 切替・socket_options 等。段階配布では[設定を戻す手順](../fleet-rollout_ja.md)とバイナリを戻す手順を分ける。
- **実測した失敗復旧。** Unix SIGHUP で本文を更新し、壊れた TOML と変更した bind を順に拒否して直前の本文を維持し、原設定に戻ることを確認した。試験は毎回新しい接続。既存のストリーム全種や長時間の WebSocket の世代交代までは保証しない。[シグナル](../../crates/gateaegis-platform/src/lib.rs#L298)は Unix で HUP、TERM、Ctrl-C。停止時は[期限付きドレイン](../../crates/gateaegis-core/src/server.rs#L3879)を行う。
- **ログ。** [JSON、Combined、Custom とサイズローテーション](../../crates/gateaegis-core/src/access_log.rs#L22)がある。同期ファイルと破棄許容の非同期キューを区別。ログライターに reopen があっても、[nginx の USR1](https://nginx.org/en/docs/control.html) と同じ CLI 連携は未確認。[複数出力・syslog](https://nginx.org/en/docs/http/ngx_http_log_module.html#access_log)、既存のパーサー、ローテート後の収集を再検証する。
- **監視。** [Admin](../../crates/gateaegis-core/src/admin.rs)、Prometheus、[OTLP](../../crates/gateaegis-core/src/telemetry.rs)を利用できる。stub_status の直接互換は未確認。接続数、上流待ち、5xx、キャッシュ、ログ破棄、証明書期限、世代番号に加え、代表 URL の本文と転送結果を監視する。
- **配布。** [リリース検証](../security/release-verification_ja.md)、[Gateway API/xDS](../gateway-api-xds.md)の資料はある。後者は別の Python コンパニオンで、対応する HTTPRoute の範囲は限定的。設定配布の成功と実際の反映を分けて確認する。標準サービス定義、ログローテート設定、容量不足・ポート競合・再起動ループ時の一連の復旧手順は、このツリーで一式揃っていない。

## 4. 実装の保守性とドキュメント

対象コミットの `crates/*/src/**/*.rs` は 96 ファイル、121,376 行（コメントと同居テストを含む）。一覧・設定型・公開 CLI から実行経路と変換処理をたどり、関連するテストを突き合わせた。全行の精読や独立したセキュリティ監査は行っていない。

- [cache.rs](../../crates/gateaegis-core/src/cache.rs) は 24,958 行、[server.rs](../../crates/gateaegis-core/src/server.rs) は 11,314 行、[proxy.rs](../../crates/gateaegis-core/src/proxy.rs) は 5,622 行。通常要求、内部転送、キャッシュ、エラー時の処理にまたがって契約を変更する際は、経路ごとに同じ観測点を試験する。特に `server.rs` の通常処理と [error_page 処理](../../crates/gateaegis-core/src/server.rs#L9620)は別に追跡する必要がある。
- [既存 CI](../../.github/workflows/ci.yml) は複数 OS、最小 Rust バージョン、依存関係、HTTP/2、複合試験、接続容量を対象とする。[宣言的ルーティング](../../crates/gateaegis-core/tests/declarative_web_ops.rs)、[上流プール](../../crates/gateaegis-core/tests/upstream_pool.rs)、[ストリーム](../../crates/gateaegis-core/tests/stream_proxy.rs)、[上流 H3](../../crates/gateaegis/tests/upstream_h3.rs)のテストもある。nginx 実機の応答を基準にした継続的な差分判定は CI に見当たらない。
- [日本語 README](../../README_ja.md) と [英語 README](../../README.md) は機能紹介と導入に使える。[設定検査ガイド](../config-inspection_ja.md)は実応答比較をしない点を明記している。入口にも「移行可能な設定位置・引数」「既定動作の差」「変換後の検査」を近接して載せたい。サーバーの互換モードと TLS プロファイル名 `Compatible` を混同しない説明も必要。
- [変換器の冒頭](../../crates/gateaegis-core/src/migrate_nginx.rs#L4)と [関数説明](../../crates/gateaegis-core/src/migrate_nginx.rs#L104)が述べる診断・検証範囲は、URL のみの return、名前付き location、複数 index の結果と一致しない。メッセージごとに変換済み・近似・省略・手動を区別し、出力された TOML の行き先まで表示したい。
- [README の再起動条件](../../README_ja.md)に推論設定の一部と socket_options の制限を追加したい。HTTPS 上流や ACME の trust_bundle 必須と、CLI の [QR 用 HTTPS 検証](../../crates/gateaegis/src/site/qr/https.rs#L119)が使う `webpki-roots` は範囲が異なる。[SECURITY_ja.md](../../SECURITY_ja.md#L9) は fuzz 11 ターゲットと記載し、[実際の定義](../../fuzz/Cargo.toml)は 12。これらは資料の整合性の指摘。
- 本番向けには、全設定の型・単位・既定値・適用範囲・リロード可否の一覧、最小構成からの増分例、移行に失敗したときの診断表が不足している。特に PHP-FPM、複数サイト、認証サブリクエスト、キャッシュ停止、logrotate、systemd 常駐、更新と切戻しを連続手順にすると検証しやすい。
- 対象コミットの Markdown 39 ファイルから、通常のインライン形式のローカル参照 318 件を簡易検査し、存在しないパスは 0 件。アンカー、外部リンク、説明内容まで自動検証した数ではない。[成熟度の自己申告](../../SECURITY_ja.md#L5)は Stage 2 / Early Public Preview。既存の[ベンチマーク](../benchmarks/pure-rust-baseline_ja.md)は当該条件の性能資料であり、任意の実負荷での優位性や運用の同等性を示すものではない。

## 5. 設定台帳の読み方

[公式配布ページ](https://nginx.org/en/download.html)の [nginx-1.30.9.tar.gz](https://nginx.org/download/nginx-1.30.9.tar.gz) を固定して調査した。公開の[ディレクティブ索引](https://nginx.org/en/docs/dirindex.html)は異なる版や商用機能も含むため、集計は配布ソースの `src/**/*.c` にある `ngx_command_t ...[]` 内の `ngx_string` 定義を使用した。105 表、754 定義、重複を除いた名前は 629。OS 別、オプションモジュール、条件コンパイル、旧指定を含む。試験バイナリで全定義を有効化した数ではない。Plus 固有機能、別配布の njs、OpenResty、外部モジュールの網羅比較は範囲外。

| コマンド表 | 定義 | 部分 | 別方式 | 未確認 | 基盤差 | 旧仕様 |
|---|---:|---:|---:|---:|---:|---:|
| HTTP | 554 | 111 | 103 | 316 | 16 | 8 |
| stream | 108 | 21 | 13 | 74 | 0 | 0 |
| mail | 51 | 0 | 0 | 51 | 0 | 0 |
| core、events、その他 | 41 | 2 | 4 | 0 | 35 | 0 |
| 合計 | **754** | **134** | **120** | **441** | **51** | **8** |

- **部分** は同じ目的の設定・処理あり。引数、継承、既定値、出力までの同等性は保証しない。**別方式** は目的の一部を別の仕組みで実現、または組込みで自動処理。**未確認** は該当する標準設定をコードと資料で特定できなかった項目。実装の不存在を個別に証明した数ではない。**基盤差** はイベント、プロセス、I/O 等の設計差。**旧仕様** は nginx 自体が obsolete と扱う HTTP/2 の 8 定義。
- [directives.csv](directives.csv) の `nginx_contexts` は元の有効な設定位置。`migrate_nginx.rsの分岐` は確認できた位置と行を記載した。**変換** は一部の構文で出力を作る分岐、**近似** は明示的に書き換える主な例、**案内** は情報・警告中心、**手動** は明示的な手動対応、**専用変換なし** は専用分岐を見いだせないもの。通常の変換にも情報欠落や条件付き停止はある。少なくとも一つの位置で変換または近似の分岐を記録したのは 93 定義。残りの多くは汎用診断に入るか、親ブロック単位で扱われる。これはコードを静的に分類した結果。
- [variables.csv](variables.csv) は `ngx_http_variable_t` と `ngx_stream_variable_t` の配列から得た 232 定義（HTTP 157、stream 75、重複を除くと 165 名）。末尾の `*` は接頭辞。動的登録、キャプチャー、利用者が作る map 変数等をすべて数えたものではない。[リクエストの文字列展開](../../crates/gateaegis-core/src/acl.rs#L480)と[アクセスログの Custom 展開](../../crates/gateaegis-core/src/access_log.rs#L879)だけを対照。HTTP の前者は専用分岐 11 と `http_` 経由 6、後者は 13。未認識名が文字列のまま残る場合がある。`return` の固定本文や CGI 専用処理は別経路。
- CSV の GateAegis 側のファイル名は原則 [crates/gateaegis-core/src/](../../crates/gateaegis-core/src/) 起点。他クレートは [crates/](../../crates/) 起点。nginx 側は配布ソース起点。行番号は上記の固定版に対するもの。

## 6. 検証記録と再現方法

主環境は Ubuntu 24.04 x86_64 / WSL、Rust 1.100.1、既定 feature の開発ビルド。nginx は nginx.org の Ubuntu noble 向け `1.30.9-1~noble` amd64 パッケージを一時展開し、パッケージ索引の SHA-256 と照合した。システムへのインストールはしていない。

| 対照に使ったファイル | SHA-256 |
|---|---|
| [nginx-1.30.9.tar.gz](https://nginx.org/download/nginx-1.30.9.tar.gz) | `ac9d2bdee6da1f98e12eedf25775048dab2ca2253a4979f54f0402eaaf414039` |
| [nginx_1.30.9-1~noble_amd64.deb](https://nginx.org/packages/ubuntu/pool/nginx/n/nginx/nginx_1.30.9-1~noble_amd64.deb) | `bb2ec24df989d0023df0120c94749ffc9369a29e42c591015a7233050f78a7b2` |

| 実行した項目 | 結果 |
|---|---|
| `cargo test --workspace --locked --no-fail-fast` | 44 集計、686 passed、0 failed、0 ignored。ワークスペース外の benches、fuzz、operator は含まない |
| `cargo doc --workspace --no-deps --locked` | 警告をエラーにして成功。全 5 クレート |
| 同梱 TOML | quickstart と推論 3 例の通常 check が成功。production は syntax-only のみ。実在する本番鍵での起動は未検証 |
| Python・Windows | scripts の unittest 54 件成功。Windows でもビルド、Node のサイト生成試験 11 件成功。quickstart のポートだけ変え、healthz 200、status、upstream list、reload による世代 1 → 2 を確認 |
| [h2spec ハーネス](../../scripts/h2spec_conformance.py) | ローカル版が表示したバージョンは 2.0.0 (Unknown)。strict、固定応答とリバースプロキシの各経路で 147/147。CI の固定版 v2.6.0 との同一性は未確認 |
| [複合スモーク](../../scripts/soak_test.py) | HTTP、HTTPS、キャッシュ、TCP、UDP を 30 秒。再読込を 5 回試行。エラーと停止ワーカーは 0、終了コード 0。RSS はウォームアップ比 +1,616 KiB。長期の傾向は不明 |
| [接続容量](../../scripts/capacity_test.py) | 1 worker、256 接続、8 active、2,000 要求。プロセス FD は 10 → 266 → 10。容量の上限測定はしていない |
| [移行 24 入力](migration.csv) | Windows で各入力を `migrate nginx --strict` に渡し、成功時だけ `check --syntax-only` を実行。うち 19 例は Linux で必要な外枠と一時パスを足して `nginx -t` 成功。空欄は未実施。`-` は出力なし |
| [HTTP 実機比較](http.csv) | Linux の両サーバーに同一ケースを順次送信。各 48 件 × 3 回。結果 CSV は 3 回同一。回ごとに成功・拒否・復旧の SIGHUP 試験を実施 |

### HTTP 対照試験を再実行する

Linux、Python 3.11 以上、テスト用 nginx のパスを用意し、リポジトリ直下で実行する。既存サービスの設定・ログは使用しない。ループバックの空きポートと一時ディレクトリを使う。

```sh
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
cargo build --locked -p gateaegis
RUST_LOG=info python3 docs/nginx-compatibility/compare.py \
  /path/to/nginx target/debug/gateaegis > /tmp/gateaegis-comparison.csv
diff -u docs/nginx-compatibility/http.csv /tmp/gateaegis-comparison.csv
```

`match` は `fields` に列挙した値の一致を 1 で示す。テストポートは PORT と ORIGIN に統一。診断 JSON は識別名に置換し、本文は先頭 100 文字まで。条件付き要求ではサーバー自身が発行した ETag と Last-Modified を使用。上流ヘッダーの本文は Host、X-Forwarded-Proto、X-Test、X-Forwarded-For の順で、欠落は `-`。同じ 200 でも異なる結果を残すため、差分の存在だけでスクリプトは失敗終了しない。生成・起動・再読込の失敗時は停止する。

```sh
python3 scripts/h2spec_conformance.py --gateaegis-bin target/debug/gateaegis \
  --h2spec-bin /path/to/h2spec --strict
python3 scripts/soak_test.py --gateaegis-bin target/debug/gateaegis --duration 30 --reload-interval 5
python3 scripts/capacity_test.py --gateaegis-bin target/debug/gateaegis \
  --workers 1 --connections 256 --active 8 --samples 2000 --rps 1000
```

**残る検証範囲** は実サイトの include 展開済み設定とアクセス分布、PHP-FPM 等の本物のアプリ、DNS と証明書の実更新、双方向通信の長時間ドレイン、HTTP/2・HTTP/3・L4 での nginx 実機差分、ディスク満杯・権限変更・プロセス再起動、複数ホストの負荷と 24 時間以上の安定性。既存テストの合格と、その条件での切替可否は分けて判断する。

## 7. 推奨する修正順と受入条件

以下は今回の評価に基づく提案。製品コードや既存の既定動作には変更を加えていない。

| 優先度 | 作業 | 完了の判断 |
|---|---|---|
| P0 | `--strict` の成功条件を強化。生成物を再解析し、[設定検証](../../crates/gateaegis-core/src/config.rs#L1544)と元の server/location ごとの生成結果を検査。意味を維持できない指定は行番号付きで止める | named、regexp-host、return-url、multi-index、rate が正確に移るか、書込み前に明確に停止。意図した stream 専用構成は許容 |
| P0 | 仮想ホストの選択とパス照合を分ける。default_server、server の return と root、未一致時の方針を明示する | 未知ホスト、既知ホストの未定義パス、多段ワイルドカード、末尾スラッシュ、index 内部転送で意図した本文・転送先に一致。診断用の 200 は明示した箇所だけ |
| P0 | 変数、Host、転送ヘッダー、Location、エラー応答の仕様を明文化し、移行で保持できない場合は診断 | アプリが受けた URI・Host・ヘッダー、3xx の行先、4xx/5xx の本文と Content-Type を自動照合。未対応変数が文字列で残るケースを検出 |
| P1 | 静的条件付き要求、複数 index、MIME、圧縮、ボディ上限とバッファ戦略、タイムアウトを整理 | 48 ケースを継続実行。各差を修正・文書化した許容差・移行拒否のいずれかに分類。低速・大容量・切断・復旧試験を追加 |
| P1 | アプリ別の移植例、設定辞書、プロセス監督、ログ、切替・切戻し手順を整備 | 実サイトの代表例を並行稼働させ、アクセスログ、上流観測、失敗率、末尾遅延、資源回収と切戻しを本番相当の条件で確認 |
| P2 | mail、DAV、SSI、特殊フィルター、外部モジュールの提供範囲を決める | 必要な依存機能ごとに標準実装・外部委譲・非対応を公開。非対応機能を利用中のサイトは切替対象から除外 |

**切替の最低条件** は、利用中の設定がすべて説明できること、未合意の応答差が残らないこと、障害時に元の系へ戻せること。サイトごとに判定し、結果を段階配布に反映する。

## 検証記録の一覧

以下の記録はそれぞれ対象コミットと検証範囲が異なります。修正の経緯を調べるときは左から順に、残る差を調べるときは右端の報告から読んでください。

| 段階 | 修正前・調査範囲 | 修正途中の記録 | 追加修正後の確認 |
| --- | --- | --- | --- |
| P0 転送先と応答 | [初期実測](P0_baseline_ja.md) | [初回修正](P0_after_ja.md) · [受入](P0_final_ja.md) · [設計再点検](P0_design_review_ja.md) | [末尾スラッシュの再検証](P0_slash_acceptance_ja.md) |
| P1 バッファと旧設定 | [初期実測](P1_baseline_ja.md) | [統合時の受入](P1_acceptance_ja.md) | [旧 TOML の互換性と再変換](P1_final_ja.md) |
| P2 個別機能 | [対象範囲](P2_scope_ja.md) · [移行検証](P2_migration_ja.md) | [補足実測](p2-migration-supplement_ja.md) | [最終受入と未検証範囲](P2_final_ja.md) |
| 最終監査 | [監査概要](final-audit/README_ja.md) | [コード](final-audit/code_ja.md) · [実行時の挙動](final-audit/runtime_ja.md) · [運用と文書](final-audit/operations_ja.md) | [追加ケースの受入](final-audit/acceptance_ja.md) |

[ドキュメント一覧](../README_ja.md) · [サイト別の切替判定](../operations/nginx-p2_ja.md) · [実応答の比較](../nginx-parity_ja.md)
