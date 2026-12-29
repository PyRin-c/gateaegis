# nginx からのサイト別切替判定

[運用ガイド](README_ja.md) · [記入用チェックリスト](nginx-p2-checklist.csv) · [P2 提供範囲案](../nginx-compatibility/P2_scope_ja.md) · [機能別台帳](../nginx-compatibility/p2-scope.csv) · [P1 最終受入](../nginx-compatibility/P1_final_ja.md)

サイトの判定単位を **ホスト名とリスナー、パスとメソッド、そこで守る契約** で定義します。静的な既知ページが 200 を返しても、共有フィルター、認証、内部転送、書込み、別プロトコルの依存が残ることがあります。以下は nginx OSS 1.30.9 の配布ソース、公式リファレンスと GateAegis のコード・既存試験を基にした手順です。アドオンの実装や実サイトでの同等性は、対象の製品版と構成で別途確認してください。

| 判定 | 判定できる条件 |
| --- | --- |
| 標準機能で切替候補 | 候補に含める全経路の依存が判明し、GateAegis の標準機能で契約を満たす。差の扱い、事前照合、切戻しに承認がある |
| 外部委譲で部分切替候補 | 特殊機能を担うサービスと対象経路を固定し、そのサービスを経由する場合も成功・拒否・障害の契約を満たす。切替と切戻しで認証・データの所有者が明確 |
| 保留 | 有効な依存の挙動、依存の有無、代替の責任者、状態の切戻しのいずれかが未確定。または合意できない差がある。対象経路は元系に残す |

CSV は UTF-8 です。サイトと経路で行を複製し、依存欄は「有」「無」「未確認」、結果欄は「合格」「差を承認」「保留」「対象外」を使います。「対象外」はその経路で使用していない根拠と確認担当を添えます。未記入や未確認の行が重要経路にあれば切替を保留し、D01 に切替可能な範囲または保留理由を記録します。

## 依存を棚卸しする

1. **稼働版を特定する。** 入口の LB・DNS、リスナー、設定の版、対象の nginx 実行ファイルとパッケージ、起動時の設定・prefix 等を照合します。 `nginx -V` の configure 引数から組込み、`--with-…`、`--without-…`、`--add-module`、`--add-dynamic-module` を確認します。承認済みの同一構成を隔離した環境で `nginx -T` を使い、`include` の glob と多段展開、`load_module` の実体、パッケージやコンテナに入るファイルを確認します。 `-T` は検査時のディスク上の構成を読むため、反映済みの版は配布・再読込記録と照合します。 [nginx CLI](https://nginx.org/en/docs/switches.html) · [include / load_module](https://nginx.org/en/docs/ngx_core_module.html#include) · [ビルド設定](https://nginx.org/en/docs/configure.html)
2. **提供・有効・利用を別々に記録する。** 配布ソースの `auto/options`、`auto/modules`、ディレクティブ・変数台帳は候補を拾うために使います。構成で利用可能なモジュール、`http`／`server`／`location` の継承やマッチ後に有効な処理、アプリの契約から依存する処理を照合します。組み込まれていて利用がない機能は、利用なしの根拠と確認者を記録します。モジュール名がログや特定の location に出てこないだけの場合は未確認です。 [nginx 1.30.9 配布ソース](https://nginx.org/download/nginx-1.30.9.tar.gz) · [ディレクティブ台帳](../nginx-compatibility/directives.csv) · [変数台帳](../nginx-compatibility/variables.csv)
3. **利用箇所をたどる。** 未知 Host の既定ルート、`error_page`、名前付き location、認証・SSI のサブリクエスト、上流からの `X-Accel-*`、カスタム変数の生成元と消費先を対象にします。検索先は設定に加えて公開物、テンプレート、上流の設定、スクリプト・モジュールの配布定義です。変数がレスポンスだけでなく認証、転送先、ヘッダー、キャッシュキー、アクセスログに入る場合は、消費箇所ごとに動作を確認します。配布するスクリプトや DB の版、更新者、障害時の扱いも記録します。 [設定検査ガイド](../config-inspection_ja.md)
4. **共有する証跡を絞る。** チェックリストにはサイト・経路の仮 ID、機能名、版の参照 ID、担当ロール、合成ケース ID、集計と判定だけを記入します。 `-T` や `-V` の生出力、実アクセスログ・トレース、本文、実 IP・アカウント、鍵、認証ヘッダー、Cookie、署名 URL、社内パスは提出しません。調査は権限管理された作業領域内で行い、比較は合成入力と承認済みの非機密データを使います。 [セキュリティ不変条件](../../SECURITY_ja.md#コアセキュリティ不変条件)

## 機能ごとに残す契約

下表は依存を見つけたときの確認項目です。単にディレクティブを削除した候補や `migrate nginx --strict` に成功した候補も、表の契約を満たすまでは保留します。知らないアドオンや独自のディレクティブは配布元の仕様と実装を確認し、用途を特定できなければ対象経路を残します。

| 依存 | 見つけ方と代替の限界 | 残す経路と照合項目 |
| --- | --- | --- |
| mail | `mail {}`、`protocol`、`auth_http`、STARTTLS、IMAP・POP3・SMTP の設定。GateAegis の TCP 転送や HTTP 認証から、メールの会話・認証による転送先決定は引き継がれない | 専用のメールプロキシ・認証サービスとリスナーを保持。合成アカウントで TLS／STARTTLS、能力通知、認証許可・拒否、転送先、上流停止時の挙動、既存接続と MX を含む入口への影響を確認。 [mail](https://nginx.org/en/docs/mail/ngx_mail_core_module.html) · [mail auth_http](https://nginx.org/en/docs/mail/ngx_mail_auth_http_module.html) |
| WebDAV | `dav_methods`、`dav_access`、`create_full_put_path`、クライアントのメソッド。nginx OSS の標準 DAV は PUT／DELETE／MKCOL／COPY／MOVE の範囲。PROPFIND や LOCK を使うサイトは追加モジュールや上流も確認。GateAegis の静的配信は読み取り用 | nginx の DAV 経路または専用の DAV サービスを単一の書込み先として残す。合成データで一覧・メタデータ・書込み・削除・権限・ロックを利用分だけ照合し、`Destination` のホスト・パスと異常時に保存された状態を確認。 [DAV](https://nginx.org/en/docs/http/ngx_http_dav_module.html) |
| SSI | `ssi`、`ssi_types`、公開物中の `<!--#`、`include virtual`、条件分岐や Perl 呼出し。GateAegis の `sub_filter` は文字列置換で、サブリクエストやテンプレートの評価を引き継がない | 固定断片はビルド時に展開する候補。利用者別や認証付きの断片、内部 URI を使う場合は nginx またはアプリをレンダラーとして保持。断片の認可、エラー時の出力、未展開の指示の露出、キャッシュの分離を確認。 [SSI](https://nginx.org/en/docs/http/ngx_http_ssi_module.html) |
| GeoIP DB | HTTP・stream の `geoip_country`／`geoip_city`／`geoip_org`、`$geoip_*`、外部 GeoIP2 モジュールの `geoip2` とそこで定義した変数。1.30.9 標準モジュールと外部モジュールの DB 形式を区別する。GateAegis の `geos` は CIDR→値の表。国・都市 DB の検索や更新を担当しない | 既知ネットワークの分類なら CIDR 表を検討。位置検索は既存の DB 更新・検索主体を残し、信頼済みピアに限定して判定を渡す。IPv4/IPv6、未登録・DB/検索サービス停止、元 IP の解決、認可やキャッシュキーへの影響を照合。 [HTTP GeoIP](https://nginx.org/en/docs/http/ngx_http_geoip_module.html) · [stream GeoIP](https://nginx.org/en/docs/stream/ngx_stream_geoip_module.html) |
| charset 変換 | `charset`、`source_charset`、`charset_map`、`override_charset`、`X-Accel-Charset` の利用。Content-Type への charset 指定と本文バイトの再符号化を別々に確認 | 静的資産は実バイトを事前変換し、動的出力はアプリまたは既存の変換経路で処理。対象 MIME、変換不能文字、元バイト・最終バイト、charset、ETag、変換後の圧縮を照合。ヘッダーだけ変えて切り替えない。 [charset](https://nginx.org/en/docs/http/ngx_http_charset_module.html) |
| gunzip | `gunzip`、上流の `Content-Encoding` とクライアントの `Accept-Encoding`。GateAegis の動的圧縮・事前圧縮選択と、gzip を扱えないクライアント向けの上流本文解凍は別の機能 | 上流が identity を返せる契約へ変更するか、既存解凍経路を残す。identity／gzip の本文、`Content-Encoding`・`Vary`・ETag、Range、失敗時の応答を検証。圧縮ヘッダーの削除だけで本文を扱わない。 [gunzip](https://nginx.org/en/docs/http/ngx_http_gunzip_module.html) |
| FLV | `flv`、プレイヤーが使う `?start=`。FLV はバイトオフセットに形式固有のヘッダーを付ける。GateAegis の MP4 シークと HTTP Range でその契約は維持できない | 既存メディア経路を残すか、配布形式とプレイヤー双方を更新。対応プレイヤー、開始オフセット、途中再生、範囲外・欠落、Content-Type、キャッシュへの影響を確認。 [FLV](https://nginx.org/en/docs/http/ngx_http_flv_module.html) |
| 画像・XSLT | `image_filter` と寸法等の変数、`xslt_stylesheet`／`xslt_*param`／DTD。静的配信や文字列置換でデコード、画像再生成、XML 変換は代替できない | 固定バリエーションの事前生成、既存 nginx、または専用変換サービスを選ぶ。出力画像の寸法・形式・エラー、XML のパラメーターと出力型、入力と処理の上限、外部参照の方針、キャッシュの分離を確認。 [画像](https://nginx.org/en/docs/http/ngx_http_image_filter_module.html) · [XSLT](https://nginx.org/en/docs/http/ngx_http_xslt_module.html) |
| Perl・njs・Lua・一般アドオン | `perl_set`／`perl_require`／`perl`、SSI からの呼出し、`js_import`／`js_set`／`js_content`、`*_by_lua*`、ロード／ビルド情報、コードが生成する変数とフック。nginx の ABI や実行フェーズを GateAegis の Rust/WASM に持ち込めない | データを持つ処理と実行環境を保持し、単独で切り出せる計算・認証等だけをアプリや許可されたプラグインへ再実装する候補。実行順、短絡応答、権限、状態と更新順、副作用、上流・キャッシュ・障害時の契約を照合。 [Perl](https://nginx.org/en/docs/http/ngx_http_perl_module.html) · [njs](https://nginx.org/en/docs/http/ngx_http_js_module.html) · [OpenResty Lua](https://github.com/openresty/lua-nginx-module) |

標準機能の判断には、宣言できる [ルートアクション](../../crates/gateaegis-core/src/config.rs#L571) に加え、既存の [TCP・TLS 中継試験](../../crates/gateaegis-core/tests/stream_proxy.rs)、[CIDR・map の試験](../../crates/gateaegis-core/tests/traffic_sticky_admin_srv.rs)、[圧縮・sub_filter の試験](../../crates/gateaegis-core/tests/auth_compression_content_hints.rs#L725)、[MP4 シーク試験](../../crates/gateaegis-core/tests/video_streaming_cmcd_mp4_and_moq.rs#L586)、[WASM の設計](../wasm-plugins.md) と [制限の試験](../../crates/gateaegis-core/tests/wasm_plugins.rs) を参照できます。ここで確認できる範囲は各機能の契約です。外部処理を移す場合は、認証・キャッシュの手前と後のどこで実行するか、障害時に許可へ転じないかを別に確認します。

### map・geo・sub_filter の切替条件

バイナリを更新しても、既存 TOML の照合規則は維持されます。旧変換器が失った入力式や指令は、既存 TOML の `check` では検出できません。既存 TOML を切戻し用に保持し、元の nginx 設定から修正版の strict で別ファイルへ再生成します。 `MANUAL` が出た経路は手動移行か委譲を決めるまで保留し、通常変換の下書きは配布しません。 [修正前の移行検証](../nginx-compatibility/P2_migration_ja.md) · [修正前の実応答](../nginx-compatibility/p2-migration-supplement_ja.md) · [修正版の式の契約](../config-inspection_ja.md#http-の変数式と応答本文の置換)

| 対象 | strict の境界 | サイトでの代替と受入条件 |
| --- | --- | --- |
| HTTP `map` | 入力・個別値・`default` を検査。対応する `$host`、`$uri`、`$args`、サニタイズ後の小文字 `$http_*`、変換済み `geo` と変数名順で先行する `map` は参照可能。外部変数、キャプチャ、`$arg_name`・`$is_args`、自己参照・後続の `map`・`split_clients` への依存、`include`、`volatile`、`hostnames` と正規表現の併用、Rust でコンパイルできない正規表現は手動 | 再生成時は ASCII 大小文字を区別しない完全一致、先頭マスクの最長一致、末尾マスクの最長一致、記述順で最初の正規表現、`default` の順。 `hostnames` は個別項目より前に置くことを推奨。既存設定で後置されていれば、先行キーはリテラルとし、後続のキーにだけマスクを適用する。 `hostnames` がブロック内にあれば、先行キーも含めた表全体の照合で入力末尾のドットを 1 つ取り除く。ネイティブと旧 TOML は完全一致で大小文字を区別し、混在表で最初の一致を使う従来の挙動を維持する。 [nginx map](https://nginx.org/en/docs/http/ngx_http_map_module.html#map) · [後置の場合のテスト](../../crates/gateaegis-core/src/migrate_nginx.rs#L4744) |
| HTTP CIDR の `geo` | 入力省略または明示の `$remote_addr` を変換。他の明示入力（例 `$arg_addr` やヘッダー変数）と `ranges`、`delete`、`include`、geo 内の `proxy`／`proxy_recursive`、`volatile` は手動 | `[geos]` は信頼済みプロキシ設定を適用した有効クライアント IP の最長 CIDR 一致を使う。固定表の境界、IPv4/IPv6、重複、既定値と IP の確定方法を照合する。任意アドレスの検索が必要なら既存の検索主体を保持する。入力の出所を変えたり未信頼ヘッダーを認可の根拠にしたりしない。stream の CIDR ACL は許可・拒否の候補で、地域別上流選択や任意の分類変数は引き継がない。 [nginx geo](https://nginx.org/en/docs/http/ngx_http_geo_module.html) · [変換](../../crates/gateaegis-core/src/migrate_nginx.rs#L1337) · [CIDR 評価](../../crates/gateaegis-core/src/traffic.rs#L294) |
| `sub_filter` | location のリテラル検索と対応する置換式を部分変換。変換器は `$` を含む検索、未対応の置換式、上位階層の `sub_filter` や `sub_filter_last_modified` を手動とする。置換側は対応するリクエスト変数と評価済みのトラフィック変数を使える | 再生成時は元の明示 `types` を残し、HTML の補完が必要なら `include_html = true` を出力する。指定がない既存 TOML では空でない型一覧が従来どおり許可リスト全体になる。HTML・追加型・対象外の型、置換回数・上限、UTF-8、圧縮済み・206・`no-transform`、ETag と Last-Modified を照合する。本文収集が不要な SSE 等のストリームへ適用型を広げず、対象外の表現にも置換が必須なら上流で本文を完成させる。 [nginx sub_filter](https://nginx.org/en/docs/http/ngx_http_sub_module.html) · [HTML 補完と適用条件](../../crates/gateaegis-core/src/compression.rs) |

たとえば `.example.com` が `hostnames` の前にあればリテラルで、後なら親名とサブドメインに一致するマスクです。既存設定を先頭配置に直す場合は、先行キーの意味が変わり得ます。元の順序のまま再生成して比較し、配置を見直す候補では親名・サブドメイン・入力末尾のドットと、認可・上流・キャッシュへの影響を再確認します。

`map` と `geo` の `volatile` は、nginx で参照時に解決する変数のリクエスト内キャッシュを無効にします。GateAegis はトラフィック評価時に算出するため、変換器は指令の行を示して `MANUAL` とし、strict では出力を保全します。削除を候補にできるのは、内部転送の前後を含む同一リクエスト内のすべての利用箇所で入力が変わらないと確認した場合です。確認できなければ元系か委譲先に処理を残します。 [変換診断](../../crates/gateaegis-core/src/migrate_nginx.rs#L1332) · [トラフィック評価](../../crates/gateaegis-core/src/traffic.rs#L284)

再生成の前後は `config diff` と通常の `check` に加え、`maps.<id>.entries` の生成ルールと順序、`[routes.sub_filter]` の `types`／`include_html` を候補ファイルで確認します。設定差分には読み込み後の実効 MIME 一覧が現れます。元の nginx、既存 TOML を使う GateAegis、再生成した候補それぞれで代表要求を比較し、既存配信から変わる分岐・応答を切戻し判定に含めます。 [既存の移行設定を見直す](../config-inspection_ja.md#既存の移行設定を見直す)

本文の前後にサブリクエストの応答を連結する `add_before_body`／`add_after_body` は、SSI と同様に認可・失敗時のテンプレート契約を組立て元で維持します。 `slice`／`$slice_range` を使うキャッシュは Range キャッシュを候補にできますが、キー、認証時の除外、上流取得と失効、整合しない切片の扱いまで照合します。 `degradation`／`degrade` を利用するサイトはトリガーとステータス・接続終了の契約を棚卸しし、転送路の通常の負荷制御だけで復元できると判断しません。MP4 の時刻シークと gzip の利用も、ネイティブの実行機能と自動変換が受け付ける指定を分けて確認します。 [提供範囲と確認項目](../nginx-compatibility/P2_scope_ja.md)

## 委譲の境界と責任を決める

- **入口担当**がホスト・リスナー・パスの割当、TLS/SNI、信頼済み転送ヘッダー、既定ルートを決めます。可能なら独立したホストやリスナーで元系を保持し、共通の入口が必要なら正規化後の境界パスと未知 Host、内部転送も照合します。上流は固定の信頼先に限定し、認証済みの ID・位置情報などのヘッダーが外部入力で上書きされないことを確認します。 [セキュリティポリシー](../../SECURITY_ja.md)
- **サービス担当**が認証・認可の最終判定、データ書込み、スクリプト・DB・変換器の更新、障害応答を担当します。認証拒否や上流障害を静的応答や別サービスの許可経路に流さないよう決め、本人別応答を共有キャッシュに入れない構成を確認します。書込みは同じ要求を二重送信せず、保存先・ロック・副作用の所有者を一つに定めます。
- **切替責任者**が許容差、試験結果と負荷の上限、元系の必要容量、停止条件、復帰期限、データの整合確認を承認します。外部委譲先の版やデータの後方互換が確かめられず、入口だけを戻しても復旧できない場合は保留します。切替作業の一般手順は既存ガイドを参照してください。 [切替と切戻し](README_ja.md#切替再読込切戻し)

## 事前照合と切替判断

1. [チェックリスト](nginx-p2-checklist.csv) を判定単位ごとに複製し、対象機能ごとに依存の有無と根拠を記録します。互換要求の比較には、元系と候補の同一条件で、既知／未知ホスト、境界パス、成功、未認証・権限不足、ファイル欠落、上流故障を含めます。本文または合成出力のダイジェスト、ステータス、必要なヘッダー、転送先と副作用を照合します。書込みやメールは隔離したデータと合成アカウントで試します。
2. 元系と候補を並行で保持し、標準または委譲で合意された範囲だけを段階的に配分します。事前に通常エラーと期待された拒否の区別、許容するエラー率・p99・資源量、観察時間を決めます。HTTP の P1 の受入結果は比較の出発点に使い、特殊機能の試験結果は各サイトで別に得ます。 [P1 最終受入](../nginx-compatibility/P1_final_ja.md) · [ローカルリハーサル](rehearsal_ja.md)
3. 認可・データ整合・転送先が契約を外れたら配分拡大を止め、事前に指定した入口の経路を元系へ戻します。劣化した委譲先への送信、書込みの再送や重複、キャッシュの状態も確認します。既存接続は入口の配分変更だけでは移らないため、メールや長時間ストリームを含めて合意した手順でドレインまたは再接続します。復元後は元系での代表契約、旧経路の容量、データ・上流件数を確認します。

### サイト例

- **標準機能で切替候補。** 公開マニュアルと SPA の GET/HEAD を提供するサイト。モジュール一覧に SSI があっても、対象の継承設定と資産を点検して SSI への依存がないと確認。代表ページ、404、アセット、MIME、条件付き応答、圧縮、旧系復元の照合がそろったら切替候補です。
- **委譲で部分切替候補。** 静的製品カタログと画像リサイズを提供するサイト。カタログは GateAegis、画像用ホストは既存 nginx のフィルターを保持。正しい寸法・エラー、認可、キャッシュ、画像サービス停止時の応答を比較し、合格したカタログ側を段階切替します。
- **保留。** 書込み用 DAV の MOVE・ロックが外部モジュールと Lua の認可変数に依存するサイト。単一書込み先と再接続時のロックの扱い、認可変数の生成箇所を確認できないため、元系に残します。GET が通ることだけを条件に同じホストを移さないでください。
