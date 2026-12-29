# P2 nginx 互換の提供範囲案

対象は GateAegis の `4431972` を基準とした P2 修正と nginx OSS 1.30.9。P0/P1 の到達点を基準に、P2 で提供する範囲を提案する。CLI の合否や運用検証は別の記録で扱う。この文書では、現行コードと試験、修正前の差、今後の提供案を区別する。[元調査の第3節・第7節](README_ja.md) · [P1 最終受入報告](P1_final_ja.md) · [P2 台帳](p2-scope.csv) · [nginx 1.30.9 配布ソース](https://nginx.org/download/nginx-1.30.9.tar.gz)

## 提案と切替条件

**標準実装**は、確認済みの製品機能の範囲で提供する。**限定した既存代替**は、構成や結果を照合したうえで利用する。**外部委譲**は、採用した外部サービスに機能と運用責任を持たせる。**非対応**は今回の提供範囲を示す。実装を見直す条件と優先度は CSV に記載した。移行ツールが TOML を生成することと、必要なプロトコルや応答を実行時に再現できることは、それぞれ判定する。

| ID | 用途 | 分類（P2提供案） | 構文移行の現状 | 製品の実行能力 | 提案理由 |
| --- | --- | --- | --- | --- | --- |
| MAIL | メール共通処理 | 外部委譲 | 専用変換なし。トップレベル mail は汎用 MANUAL | メールの認証・接続先決定・STARTTLS 処理の標準実装なし | メール専用境界で認証と中継判断を維持できる |
| SMTP | SMTP セッション | 外部委譲 | mail ブロック単位で MANUAL | TCP リレー以外の SMTP コマンド処理なし | 送信・中継ポリシーを既存メールプロキシまたは MTA に維持 |
| IMAP | IMAP セッション | 外部委譲 | mail ブロック単位で MANUAL | TCP リレー以外の IMAP コマンド処理なし | 認証方式とセッション状態をメール側に維持 |
| POP3 | POP3 セッション | 外部委譲 | mail ブロック単位で MANUAL | TCP リレー以外の POP3 コマンド処理なし | 認証方式とメールボックス接続をメール側に維持 |
| MAIL-TCP | メール用 TCP の透過中継 | 限定した既存代替 | 対応する構成を明示した stream のみ部分変換。mail の自動置換なし | TCP、固定上流/LB、ACL、構成済みPROXY、TLS透過・終端、ClientHello SNI/ALPN | メールの認証・暗号化を上流が担う経路で再利用できる |
| DAV | WebDAV 書き込み | 外部委譲 | 専用変換なし。未知 location 指令は MANUAL | 静的ファイル配信は GET/HEAD。HTTP プロキシで上流アプリへ委譲可能 | 書き込み権限、公開範囲、更新の原子性をストレージの所有者に持たせる |
| SSI | SSI テンプレートと内部取得 | 外部委譲 | 専用変換なし。未知 HTTP/サーバー/location 指令は MANUAL | 既存 sub_filter はリテラル置換。SSI 解釈・include の等価機能なし | 上流かビルド時に展開し、サブリクエストの認可と上限を所有させる |
| GEOIP-H | HTTP GeoIP DB | 外部委譲 | 専用変換なし。DB指令・HTTPの geoip_proxy 等は汎用 MANUAL | HTTP の geos は有効クライアントIPの CIDR 判定。DB・$geoip_* なし | DB版・更新・利用条件と信頼するIPの決定を分離 |
| GEOIP-S | stream GeoIP DB | 外部委譲 | 専用変換なし。stream の DB 指令も汎用 MANUAL | stream のソケットIP/信頼したPROXYメタデータを使うACL。地域DB・$geoip_* なし | TCP/UDP と HTTP の送信元の取り方と接続時の決定を分ける |
| GEO-H | HTTP CIDR の geo | 限定した既存代替 | 4431972は明示入力を無診断で脱落。修正後は暗黙入力と明示 $remote_addr を部分変換し、それ以外の明示入力と volatile は元行付きMANUAL | 有効クライアントIPを最長CIDR一致で分類。信頼済みプロキシ設定の適用後に評価し、トラフィック評価時に値を決める | 管理された固定ネットワーク分類なら既存実装を利用 |
| MAP-H | HTTP map の変数式 | 限定した既存代替 | 4431972は未対応の入力・個別値・既定値を誤受理。修正後は対応する式を部分変換し、新規出力に大小文字を区別しない完全一致・優先順位・hostnames 以降のマスクと全キーの照合時に行う末尾ドット除去を反映。volatile と保持できない式・照合形式は元行付きMANUAL | 既存エンジンはgeoの後に変数名順でmapを評価。新規移行は順序付きルールで完全一致とマスクを表現。ネイティブと既存TOMLの照合は従来どおり | 固定表と対応するリクエスト変数の組合せを、既存のトラフィックエンジンで評価できる |
| GEO-S | stream CIDR の geo | 限定した既存代替 | 専用変換なし。stream geo は汎用 MANUAL | リスナー単位のCIDR許可拒否はある。任意の分類値・変数は提供しない | 許可・拒否だけが必要な経路は ACL で明示可能 |
| GEOIP2 | 外部 GeoIP2/MMDB | 外部委譲 | 1.30.9標準台帳外。geoip2/load_module に専用変換なし | MMDB 読取や外部モジュール ABI なし | 外部プラグインの属性・自動更新仕様を独立に維持 |
| CHARSET | 文字コード変換 | 外部委譲 | 専用変換なし。types/default_type の MIME指定とは別 | Content-Type の設定と UTF-8 を前提にした置換。汎用トランスコードなし | 生成元でUTF-8に統一するか専用変換レイヤーで本文・メタデータを一緒に管理できる |
| GUNZIP | 上流 gzip の条件付き復号 | 外部委譲 | 専用変換なし。gunzip/gunzip_buffers は汎用 MANUAL | 生成時圧縮・事前圧縮選択はある。応答を条件付き復号する汎用フィルターは確認できない | 上流で identity を用意して復号・表現分離の責任を明確にする |
| FLV | FLV 擬似ストリーミング | 非対応 | 専用変換なし。flv は汎用 MANUAL | 通常静的配信とGET Range。FLV用start処理なし | 旧プレーヤー依存は外部に残し、新規採用の優先度を下げる |
| IMAGE | 画像変換フィルター | 外部委譲 | 専用変換なし。指令一式は汎用 MANUAL | 画像は静的配信・上流委譲可能。画像処理フィルターなし | 各コーデックを有限資源の画像サービスに隔離できる |
| XSLT | XSLT 応答フィルター | 外部委譲 | 専用変換なし。xml_entities/xslt_* は汎用 MANUAL | XMLは静的配信可能。XMLパース・XSLTフィルターなし | libxml2/libxslt と XML 入出力の境界を別サービスで管理 |
| PERL | 埋込み Perl | 外部委譲 | 専用変換なし。perl*/perl_set は汎用 MANUAL | Perl インタープリタなし。Rust フックと限定WASM APIあり | 既存スクリプトはアプリ側で保ち、必要なら処理単位で再設計する |
| ABI | load_module と nginx モジュール ABI | 非対応 | トップレベル load_module は汎用 MANUAL。外部指令も個別確認 | nginxモジュール用ローダー/ABIなし。Rustフック、GateAegis WASM プラグインあり | ロードするバイナリを信頼境界内のNGINX側に残すか機能単位で移植 |
| NJS | njs HTTP／stream | 外部委譲 | 別配布で標準台帳外。js_* は専用変換なし | njs 実行環境なし。Rust/WASMの限定した拡張点 | JSの機能とフェーズを棚卸ししてアプリ・拡張へ個別移植できる |
| LUA | OpenResty Lua HTTP／stream | 外部委譲 | 別配布で標準台帳外。*_by_lua*／lua_* は専用変換なし | Lua/LuaJIT 実行環境なし。Rust/WASMの限定した拡張点 | 既存Luaは分離し、必要なフェーズと状態を明示したうえで再実装する |
| MP4 | MP4 時刻指定の擬似ストリーミング | 限定した既存代替 | mp4 と buffer/keyframe 指令の専用変換なし。location の汎用 MANUAL | 静的 media.mp4_pseudo_streaming。start/end は秒で指定し、先行キーフレームから有界でトリミング | オンデマンド再生の同目的機能はある。既存プレーヤーと実ファイルで契約を絞れる |
| GZIP | 動的圧縮／事前圧縮 | 標準実装 | gzip off と gzip_static on/off は対応。gzip_vary はキャッシュ保護上の差あり。動的 gzip on と詳細調整は手動 | Pure-Rust gzip/br/zstd の動的圧縮。ネイティブの事前圧縮候補に .gz/.br/.zst、新規移行 gzip_static は .gz | 一般的な表現ネゴシエーションは既に提供。P1で確認した部分集合を維持 |
| SUB | 本文のリテラル置換 | 限定した既存代替 | 4431972は動的検索と未対応の置換式を誤受理。修正後はlocationの定数検索と対応する置換式を部分変換し、明示型に必要な text/html を補完。未対応式は元行付きMANUAL | ASCII大小無視のリテラル検索と対応する変数への置換。新規移行は include_html を選択可能。サイズ・MIME・内容符号化・no-transform等で適用を制限 | 固定文字列の置換が必要な用途を既存設定で扱える |
| SLICE | 切片キャッシュ | 限定した既存代替 | slice と $slice_range の専用変換なし。自動でキャッシュ方式を差し替えない | routes.cache_rules.slice_size の HTTP Range キャッシュ。64 KiB〜16 MiB | 大オブジェクトのキャッシュという目的は満たせる。キー等の再設計が必要 |
| ADDITION | 応答の前後への追加 | 外部委譲 | 専用変換なし。追加対象の指令は汎用 MANUAL | 上流が完成した本文を返せる。固定リテラル置換はあるが自動本文サブリクエスト連結はなし | 上流に本文組立てを移すと認証・失敗・収集上限の管理点が明確になる |
| DEGRADE | nginx の degradation フィルター | 非対応 | 専用変換なし。degradation/degrade は汎用 MANUAL | 独立した接続/本文上限や負荷制御はある。nginxのプロセスメモリ指標・応答切替なし | sbrk の閾値で応答や切断を切り替える契約は、GateAegis の負荷制御で再現できない |

利用中の指令だけでなく、読み込む設定、変数の定義・参照、動的モジュール、上流が担う処理まで棚卸しする。厳格変換で手動項目が出た場合は、元設定の停止すべき理由と代替経路を決める。厳格変換が通った場合でも、下記の変数式の制約と各行の切替除外条件をチェックする。必要機能の供給先が決まらない、代表的な応答や失敗時の契約に未合意の差がある、切戻しを検証できないサイトは切替対象から外す。[移行と設定検査](../config-inspection_ja.md)

## 台帳の範囲

CSV は MAP-H を含む28用途で、標準実装1、限定した既存代替7、外部委譲17、非対応3。元の [指令台帳](directives.csv) から、該当コマンド表全体、`core/load_module`、HTTP core の `gzip_disable`・`gzip_http_version`・`gzip_proxied`・`gzip_vary` を採取した。対象の127定義は、mail 51、HTTP 71、stream 4、core 1。今回の変数式の診断に関係する HTTP の `map` を含め、同モジュールのハッシュ調整指令は集計外とした。HTTP の集計は CIDR の `geo`、動的・静的 gzip と関連指令、MP4・置換・追加・slice・degradation を含む。MAIL-TCP は代替経路の行なので、stream 全体の指令は加算しない。先頭のモジュール名と併記した有効位置は、同名指令の取り違えを避けるため残した。[指令台帳](directives.csv) · [nginx 1.30.9 配布ソースの `auto/options` と `src/`](https://nginx.org/download/nginx-1.30.9.tar.gz)

元の [変数台帳](variables.csv) では、HTTP/stream の GeoIP 16定義ずつと SSI の `$date_gmt`・`$date_local` が該当する。配布ソースで個別登録される `$gzip_ratio` と `$slice_range`、SSI 本文で作る変数、mail の認証用 HTTP ヘッダー、外部モジュールが作る変数も利用箇所を確認する。認証用 HTTP ヘッダーは nginx の設定変数の集計対象外。GeoIP2、njs、OpenResty Lua、その他の独自モジュールは配布ソースの定義数に含めず、P2 では用途と境界を調べる。Plus 専用機能や外部モジュール全体の網羅、HTTP 全般のヘッダー・認証・キャッシュ・Range 処理の再採点は範囲外とした。[変数台帳](variables.csv) · [gzip](https://nginx.org/en/docs/http/ngx_http_gzip_module.html#variables) · [slice](https://nginx.org/en/docs/http/ngx_http_slice_module.html#slice_range) · [mail の認証プロトコル](https://nginx.org/en/docs/mail/ngx_mail_auth_http_module.html#protocol)

## 設計と提供範囲の根拠

### メール

nginx の mail は SMTP・IMAP・POP3 を解釈し、能力広告、認証、必要な場合の TLS アップグレードを処理する。認証サービスへメール固有の属性を渡し、応答で接続先やバックエンド認証を決める。SMTP では挨拶遅延や XCLIENT、IMAP ではタグ付き応答とログイン、POP3 では CAPA や APOP/STLS を含めて確認する。GateAegis の HTTP `auth_request` はこの認証交換の代替として扱わない。mail ブロック自体は変換器のトップレベル汎用 MANUAL に入る。[mail core](https://nginx.org/en/docs/mail/ngx_mail_core_module.html) · [mail proxy](https://nginx.org/en/docs/mail/ngx_mail_proxy_module.html) · [mail TLS](https://nginx.org/en/docs/mail/ngx_mail_ssl_module.html) · [変換器](../../crates/gateaegis-core/src/migrate_nginx.rs#L873)

TCP をそのまま通す用途では、固定上流・ロードバランサー、IP ACL、信頼済み PROXY protocol の構成を候補にできる。上流側が STARTTLS と認証を行う構成を実際のクライアントで確認する。TLS を最初の通信から透過させる構成、入口で終端する構成、バックエンドへの再暗号化は別々の試験とする。初回 ClientHello の SNI/ALPN 事前読取で、プロトコル中の STARTTLS や認証後のユーザー別上流選択ができるとは判断しない。[stream 設定と処理](../../crates/gateaegis-core/src/stream.rs) · [TCP/TLS/PROXY の既存試験](../../crates/gateaegis-core/tests/stream_proxy.rs) · [nginx stream proxy](https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html)

### DAV・SSI・本文追加

配布の DAV は PUT・DELETE・MKCOL・COPY・MOVE を扱う。既存クライアントが PROPFIND や LOCK を要求する場合は、拡張の出所と上流の実装を別に確認する。GateAegis の静的配信は GET/HEAD のため、ファイルを書き換える契約は上流の DAV サービスに置く。権限、Destination/Depth、条件付き更新、ファイル置換時の原子性、中断からの復旧、更新後のキャッシュを切替条件とする。[nginx DAV](https://nginx.org/en/docs/http/ngx_http_dav_module.html) · [静的配信](../../crates/gateaegis-core/src/static_files.rs)

SSI の include、変数、条件分岐と、addition のサブリクエストによる前後連結は、上流またはビルド時に完成した本文を作る形を提案する。内部 URI の認可、再帰・同時取得、失敗時の出力、キャッシュ識別子を委譲先で検証する。先に固定文字列を置換する sub_filter やエラーページの内部転送だけでは、本文組立ての契約を満たせない。[nginx SSI](https://nginx.org/en/docs/http/ngx_http_ssi_module.html) · [nginx addition](https://nginx.org/en/docs/http/ngx_http_addition_module.html) · [GateAegis sub_filter](../../crates/gateaegis-core/src/compression.rs#L551)

### 地域データと CIDR

1.30.9 の GeoIP モジュールは配布ソースで GeoIP ライブラリの `GeoIP_open` を使う。公式ページに記載された後続版の MMDB 対応や、外部 GeoIP2 モジュールとは版を分ける。HTTP での地域付与を外部化する場合、信頼する送信元 IP と地域ヘッダーの作成元を明示し、外部から届いた同名ヘッダーを属性の証明に使わない。stream の地域判定は接続時の経路選択として別に検証し、HTTP ヘッダーの付加で済ませない。DB の版・更新・欠損時の値も契約に含める。[HTTP GeoIP](https://nginx.org/en/docs/http/ngx_http_geoip_module.html) · [stream GeoIP](https://nginx.org/en/docs/stream/ngx_stream_geoip_module.html) · [外部 GeoIP2](https://github.com/leev/ngx_http_geoip2_module) · [信頼済みプロキシとヘッダー](../../crates/gateaegis-core/src/http_sec.rs)

HTTP `[geos]` は有効クライアント IP を最長一致で分類する。固定 CIDR 表と既定値を持つ用途に限定して提案する。stream の CIDR ACL は接続の許可・拒否に使う。任意の地域変数、同一ポートでの地域別上流選択やログ契約まで適用範囲に含めない。[HTTP geo](https://nginx.org/en/docs/http/ngx_http_geo_module.html) · [stream geo](https://nginx.org/en/docs/stream/ngx_stream_geo_module.html) · [有効クライアント IP の評価](../../crates/gateaegis-core/src/traffic.rs#L296) · [map/geo の既存試験](../../crates/gateaegis-core/tests/traffic_sticky_admin_srv.rs)

### 表現変換とメディア

MIME に charset パラメーターを付ける処理、charset フィルターのバイト変換、gunzip の復号を個別に扱う。charset の変換表・変数入力・`X-Accel-Charset` と、gunzip が必要な上流の gzip 応答は、生成元か専用サービスで処理する。文字化けや展開超過時に応答をどう扱うかを決め、ヘッダーと本文を一緒に比較する。gzip/br/zstd 圧縮と事前圧縮は既存機能を使える。P1 で確定した新規移行と旧生成 TOML の既定差、符号化・Vary・範囲要求を守る。[nginx charset](https://nginx.org/en/docs/http/ngx_http_charset_module.html) · [nginx gunzip](https://nginx.org/en/docs/http/ngx_http_gunzip_module.html) · [GateAegis 圧縮](../../crates/gateaegis-core/src/compression.rs) · [P1 最終受入報告](P1_final_ja.md)

MP4 擬似ストリーミングは `media.mp4_pseudo_streaming` と秒単位の start/end を既存機能の候補とする。約42.67 MiB の単一ファイル上限とプロセス全体のライブメモリ予算があり、クライアントが要求するキーフレームや時刻の精度は実ファイルで照合する。nginx の `mp4_start_key_frame` の edit list やバッファ値を同じ設定として扱わない。FLV のバイトオフセットとヘッダー付加は今回は非対応とし、置換できない旧プレーヤーは既存経路を残す。[nginx MP4](https://nginx.org/en/docs/http/ngx_http_mp4_module.html) · [nginx FLV](https://nginx.org/en/docs/http/ngx_http_flv_module.html) · [GateAegis の上限](../../crates/gateaegis-core/src/static_files.rs#L51) · [MP4 の既存試験](../../crates/gateaegis-core/tests/video_streaming_cmcd_mp4_and_moq.rs#L586)

画像と XSLT は外部委譲を先に検討する。画像ではコーデック、画素数、展開メモリ、品質、エラー表現を照合する。XML/XSLT では参照可能なファイルや外部取得先、処理時間・メモリ、失敗時の公開範囲を固定する。配布の依存先は画像が libgd、XSLT が libxml2/libxslt。GateAegis 標準への追加を検討する場合は、先に依存ポリシーと入力の上限を設計する。[nginx 画像フィルター](https://nginx.org/en/docs/http/ngx_http_image_filter_module.html) · [nginx XSLT](https://nginx.org/en/docs/http/ngx_http_xslt_module.html) · [セキュリティ不変条件](../../SECURITY_ja.md#コアセキュリティ不変条件)

slice は、nginx の `$slice_range` と subrequest キーをそのまま移すのでなく、GateAegis の `routes.cache_rules.slice_size` の範囲・強い検証子・世代管理で再構成できる用途に限定する。degradation の sbrk に基づく制御は、接続・本文上限や応答上限とは別の運用指標なので今回の提供外とする。[nginx slice](https://nginx.org/en/docs/http/ngx_http_slice_module.html) · [GateAegis キャッシュ](../../crates/gateaegis-core/src/cache.rs#L1759) · [nginx 配布ソースの `src/http/modules/ngx_http_degradation_module.c`](https://nginx.org/download/nginx-1.30.9.tar.gz)

### 外部モジュール・スクリプト

nginx の `load_module` はネイティブモジュールを読み込み、1.30.9 の `ngx_module.c` はモジュールの版とシグネチャを照合する。GateAegis のコンパイル済み Rust フックと、`wasmi` 上の GateAegis WASM ABI は別の契約で、nginx バイナリ ABI は提供しない。WASM の HTTP フックは許可した API に限定される。TCP には接続開始・終了フックと限定したメタデータがあり、UDP には同じフックを適用しない。Perl、njs、Lua を移す際は、認可、変数、I/O、本文処理、共有状態の利用を列挙し、既存アプリへ委譲するか機能単位で作り直す。[nginx load_module](https://nginx.org/en/docs/ngx_core_module.html#load_module) · [nginx モジュール開発](https://nginx.org/en/docs/dev/development_guide.html#adding_module) · [nginx Perl](https://nginx.org/en/docs/http/ngx_http_perl_module.html) · [njs HTTP](https://nginx.org/en/docs/http/ngx_http_js_module.html) · [njs stream](https://nginx.org/en/docs/stream/ngx_stream_js_module.html) · [OpenResty Lua](https://github.com/openresty/lua-nginx-module) · [GateAegis WASM](../wasm-plugins.md)

明文化済みの制約は、Policy B の標準依存、データプレーンの無制限な Lua/njs やネイティブ JIT を採用しない方針、プラグインの燃料・メモリ・同時実行・ケイパビリティ制限。今回の提案では、これらの制約下で標準機能の追加、外部委譲、個別移植を比較した。外部プロセスにも依存、隔離、監視、障害時の境界を設定する。将来の実装判断は CSV の検証条件と実利用に基づく。[SECURITY](../../SECURITY_ja.md#コアセキュリティ不変条件) · [脅威モデル](../threat-model/threat_model_ja.md) · [Rust フック](../../crates/gateaegis-core/src/handler.rs)

## 変数式の誤受理と修正

`4431972` では、未対応の変数を用いる HTTP `map` と `sub_filter` の4組8構成を strict が無診断で受理した。補足20構成でも、HTTP `geo` の明示入力、`map` の入力・個別値・既定値、`sub_filter` の検索・置換で12構成が誤受理された。補足実測では nginx OSS 1.30.9 が全20構成の構文を受理し、単独構成の17要求中7件で GateAegis の本文が異なった。件数はそれぞれ独立した比較の結果。[修正前の56構成](P2_migration_ja.md) · [補足の修正前実測](p2-migration-supplement_ja.md)

修正後の GateAegis で両ハーネスを再実行した。元の56構成は正例8件が通過し、48件で strict の拒否と出力保全を確認した。補足20構成は正例8件が通過し、12件で元行の診断と strict の拒否・出力保全を確認した。補足の受理された単独構成では、起動した GateAegis の7応答すべてで、本文・ステータス・Content-Type が nginx 1.30.9 の記録と一致した。[元のハーネス](compare_p2.py) · [補足ハーネス](p2-migration-supplement.py)

- **HTTP `geo`。** 旧出力は `geo $arg_addr $zone { ... }` の入力を落とし、接続元を分類した。修正後は省略と明示 `$remote_addr` のみを変換する。結果は GateAegis の信頼済みプロキシ設定を適用した有効クライアント IP に基づく。そのほかの入力は `geo` の元行で MANUAL にする。IP の確定方法が異なるサイトでは、固定 CIDR 表が同じでも分類を照合する。[nginx の geo](https://nginx.org/en/docs/http/ngx_http_geo_module.html#geo) · [CIDR 評価](../../crates/gateaegis-core/src/traffic.rs)
- **HTTP `map`。** 旧出力には外部変数が展開されずに残り、入力が既定分岐に偏る例や、応答へそのまま出る例があった。修正後は入力・個別値・既定値で実行時に解決できる変数を検査し、未対応の式には `map` の元行と、別行にある該当値の行を示す。複合値・波括弧と対応する変数は利用できる。先に評価する `geo` と変数名順で先行する `map` を参照できる。nginx と同じ表の照合順や変数評価のタイミングが必要な用途は、代表入力で別途照合する。[nginx の map](https://nginx.org/en/docs/http/ngx_http_map_module.html#map) · [トラフィック評価](../../crates/gateaegis-core/src/traffic.rs)
- **`sub_filter`。** 旧出力は動的検索をリテラル検索へ変え、未対応の置換変数を応答に残し得た。修正後は location の定数検索と対応する置換式を変換する。動的検索と未対応の置換式は元行で MANUAL にする。本文処理の既存の制約は表と台帳を参照。[nginx の sub_filter](https://nginx.org/en/docs/http/ngx_http_sub_module.html#sub_filter) · [本文置換](../../crates/gateaegis-core/src/compression.rs)

MANUAL がある通常移行は下書きを書く。strict は出力の新規作成も上書きも行わない。外部モジュール変数を利用する構成は、モジュールの設定と変数の消費先を一緒に棚卸しする。[移行ガイド](../config-inspection_ja.md) · [移行実装と回帰試験](../../crates/gateaegis-core/src/migrate_nginx.rs) · [出力保全試験](../../crates/gateaegis/tests/inspection_cli.rs)

### 追加比較で確認した差と修正範囲

独立担当の追加12構成は nginx 1.30.9 の構文検査と、追加修正前の GateAegis の strict をすべて通過した。単独構成の12要求では HTML 対象型、`map` の大小文字、照合順、`hostnames` で本文差が計5件あり、`volatile` の4構成では手動診断が出なかった。単独構成の `volatile` の正例本文は一致しており、再評価の契約は検証していない。この比較は前述の56構成・20構成と別に集計した。[nginx の独立実測](p2-migration-final-semantics-nginx.json) · [追加修正前の独立実測](p2-migration-final-semantics.json)

- **`sub_filter_types` の HTML。** nginx は明示リストに `text/html` を加える。追加修正前は、変換で `sub_filter_types text/plain;` を写しても HTML は置換されなかった。新規移行では元の `types` を残し、必要な場合は `include_html = true` を出力する。読み込み時に HTML を補完し、既存の TOML の型指定は従来どおりに評価する。切替前に HTML・明示型・対象外の型で本文を比較し、階層継承と内容符号化・サイズ制限も元設定と照合する。[nginx sub_filter_types](https://nginx.org/en/docs/http/ngx_http_sub_module.html#sub_filter_types) · [変換器](../../crates/gateaegis-core/src/migrate_nginx.rs) · [読み込みと適用判定](../../crates/gateaegis-core/src/compression.rs)
- **`map` の照合。** 新規移行では ASCII 大小文字を区別しない完全一致、`hostnames` の先頭マスクの最長一致と末尾マスクの最長一致、記述順の正規表現、`default` の順に照合するルールを生成する。`hostnames` 以降の項目だけをマスクとして登録する。例えば手前の `.example.test` はリテラル、後続の `*.nested.example.test` はマスクになる。ブロック内に `hostnames` があれば照合時に入力末尾のドットを1つ取り除き、その処理は手前で登録したリテラルにも適用する。以前の移行 TOML とネイティブ設定は既存の照合規則を保つ。`hostnames` と正規表現の併用や Rust でコンパイルできない正規表現は元行付き MANUAL とする。切替判定では、大小文字、親名とサブドメイン、末尾ドット、重複マスク、複数の規則が当たる入力で、認可・上流選択・応答を比較する。[nginx map](https://nginx.org/en/docs/http/ngx_http_map_module.html#map) · [移行時の優先順位](../../crates/gateaegis-core/src/migrate_nginx.rs) · [GateAegis の評価](../../crates/gateaegis-core/src/traffic.rs#L305)
- **`map` と `geo` の `volatile`。** nginx の両オプションは、必要時に解決する変数をリクエスト内でキャッシュしない。GateAegis はトラフィック評価時に値を作るため、変換器はテーブルと `volatile` の元行を示して MANUAL とし、strict は出力を保全する。`geo` の暗黙入力や `$remote_addr` で有効クライアント IP が一定なら、フラグの有無だけで値の差が出るとは限らない。同じリクエスト内で入力が変わり得る経路は、利用箇所ごとの値が確認できるまで切替対象から外す。再評価を実装する場合も、有効 IP の信頼境界を維持する。[nginx map](https://nginx.org/en/docs/http/ngx_http_map_module.html#map) · [nginx geo](https://nginx.org/en/docs/http/ngx_http_geo_module.html#geo) · [GateAegis のトラフィック評価](../../crates/gateaegis-core/src/traffic.rs#L286)
- **`degrade` の入力例。** 1.30.9 の列挙値は `204` と `444`。`degradation sbrk=512m;` は `http` に置き、台帳例では `degrade 204;` を `location` に置いた。`degrade` は `http` と `server` でも指定できる。例は `--with-http_degradation_module` を指定したビルドが前提。負荷に対する応答や切断の契約は個別に検証する。[nginx 1.30.9 の配布ソース](https://nginx.org/download/nginx-1.30.9.tar.gz)

追加修正後の GateAegis で `--semantics` を再実行し、正例8構成の受理、単独正例9要求の本文一致、`volatile` の4構成の元行診断と strict 出力保全を確認した。既存の56構成・20構成と `--related` の12構成も通過した。変更は新規移行の照合ルール生成、HTML 補完の明示、移行診断に絞った。nginx 全般との正規表現・評価時点の同等性は個別に確認する。

後置された `hostnames` の修正後も、これら100構成の受理・拒否と取得済み応答は変わらなかった。`map-hostnames-after-entry` の2要求では nginx 1.30.9 と同じく `example.test` が `other`、`a.nested.example.test` が `later` になった。先行リテラル、後続マスク、入力末尾のドットを組み合わせた追加18要求も、両製品でステータス・Content-Type・本文が一致した。[独立担当の回帰記録](p2-migration-acceptance.json) · [追加のRust回帰試験](../../crates/gateaegis-core/src/migrate_nginx.rs)

## 受入条件と実装判断

- 元設定を全体で検査し、指令・引数・文脈・継承・変数の消費先を分類する。移せない構文は行番号を伴う手動項目として扱い、strict の既存出力保持も確認する。既存P1の比較件数と、合意済みの RFC 差を維持する。[P1 最終受入報告](P1_final_ja.md)
- 提案した代替や外部委譲は、CSV の行ごとの検証条件を満たしてから切り替える。通常・異常・過負荷・再読込・切戻しを対象に、HTTP は本文とヘッダー、メールはプロトコル応答と認証先、GeoIP は入力IPと結果を観測する。CLI 構文検査だけで実行時の契約を判定しない。
- 今後の実装は、既存機能で代替できない頻出の用途のうち、供給元・依存・運用の責任が説明できるものから検討する。メール実装、全外部モジュール ABI、Perl/Lua/njs ランタイムの追加は今の提案に含めない。現行方針と今回の提供案を切り分け、将来の判断は実利用と検証条件に基づく。
