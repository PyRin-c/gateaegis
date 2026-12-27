# GateAegis と OSS の比較対象

調査日 2026-12-26。HTTP の入口で GateAegis と役割が重なる OSS を対象にした。製品ごとにリバースプロキシ、静的配信、HTTP キャッシュ、TLS 終端、API ゲートウェイのうち重なる機能を比べる。プロトコル、キャッシュ方式、依存サービス、運用目的が異なる製品の結果は、該当するワークロードと合わせて読む。

## リバースプロキシと Web サーバー

| OSS | 比較する処理 | 注意点と一次資料 |
|---|---|---|
| Nginx OSS | プロキシ、静的配信、キャッシュ、TLS | オリジンの HTTP バージョン、接続プール、proxy buffering、worker 数を明記する。[Nginx upstream](https://nginx.org/en/docs/http/ngx_http_upstream_module.html) |
| Pingora | Rust のプログラマブルプロキシ、接続再利用、キャッシュ | 比較用の小さな ProxyHttp アダプターを公開する。キャッシュは実装したバックエンドと容量を明記する。[Cloudflare Pingora](https://github.com/cloudflare/pingora/tree/0.9.1) |
| HAProxy | LB、リバースプロキシ、TLS | HTTP モードと TCP パススルーでは処理が違う。スレッドと upstream 接続再利用の設定を固定する。[HAProxy HTTP](https://www.haproxy.com/documentation/haproxy-configuration-tutorials/protocol-support/http/) |
| Envoy | HTTP/L7 プロキシ、TLS、HTTP キャッシュ | 静的構成にして、使ったフィルターを記録する。キャッシュ用フィルターは別ケース。[Envoy HTTP キャッシュ](https://github.com/envoyproxy/envoy/blob/main/docs/root/configuration/http/http_filters/cache_filter.rst) |
| Caddy | リバースプロキシ、静的ファイル、TLS/HTTP/3 | HTTP ベースラインは明示的に平文で起動する。HTTPS 比較では共通の証明書を使う。[Caddy reverse_proxy](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy) |
| Traefik Proxy | 入口ルーティング、ロードバランス、HTTP/3 | ファイルプロバイダーを使えばオーケストレーターを介さず同じデータパスを比較できる。[Traefik EntryPoints](https://doc.traefik.io/traefik/reference/install-configuration/entrypoints/) |
| Apache httpd | 静的配信、mod_proxy_http、キャッシュ | MPM の選択が影響する。比較では event MPM を使用する。[Apache mod_proxy](https://httpd.apache.org/docs/2.4/mod/mod_proxy.html) |
| OpenResty | Nginx 系のプロキシおよび Lua 処理 | Lua を通さない基本ケースと、同じ機能を持つ Lua/フィルターのケースを区別する。[OpenResty](https://github.com/openresty/openresty) |
| Lighttpd | 静的配信、mod_proxy | 配布版の upstream HTTP と接続再利用を確認する。[Lighttpd mod_proxy](https://github.com/lighttpd/lighttpd1.4/blob/master/src/mod_proxy.c) |
| H2O | HTTP サーバー、リバースプロキシ、HTTP/2・HTTP/3 実装 | Ubuntu のパッケージ版と上流の開発版の機能差を記録する。[H2O](https://github.com/h2o/h2o) |
| Apache Traffic Server | リバースプロキシ、HTTP キャッシュ | reverse remap を使う。プロキシ通過とキャッシュヒットは別の条件。[ATS Reverse Proxy](https://docs.trafficserver.apache.org/en/9.1.x/admin-guide/configuration/redirecting-http-requests.en.html) |
| Varnish | キャッシュヒット、キャッシュ通過 | 通過測定は VCL で pass を指定する。TLS 終端を比較するときは同じ役割を持つ TLS プロセスも測定対象に含める。[Varnish](https://github.com/varnishcache/varnish-cache)、[Hitch](https://github.com/varnish/hitch) |
| Angie、Tengine | Nginx 系の代替実装 | 素の HTTP に加え、各派生の運用・ルーティング機能を使うケースに意味がある。[Angie](https://en.angie.software/)、[Tengine](https://github.com/alibaba/tengine) |
| OpenLiteSpeed | 静的配信、プロキシ、HTTP/3 | キャッシュ機能を使う試験ではヒット率と永続化を合わせる。[OpenLiteSpeed](https://github.com/litespeedtech/openlitespeed) |
| nghttpx | HTTP/2 / HTTP/3 プロキシ | nghttp2 の配布バイナリ。測定するバージョンのビルドオプションを確認する。[nghttp2](https://github.com/nghttp2/nghttp2) |
| Squid | HTTP キャッシュ、アクセラレータ | reverse/accelerator 構成を使用する。[Squid](https://github.com/squid-cache/squid) |
| YARP、Skipper | プログラマブルプロキシ、ルーティング | YARP はライブラリ用アダプターを明示する。Skipper は一層のルートから始める。[YARP](https://github.com/dotnet/yarp)、[Skipper](https://github.com/zalando/skipper) |

## API ゲートウェイとアプリケーションエンジン

| 候補 | 同じ基準で比べる処理 |
|---|---|
| Kong、Apache APISIX、Tyk、KrakenD CE | 同じ JWT 認証、レート制限、変換、集約のうち対応する操作。依存するストアも含む CPU・メモリを測る。通過プロキシ試験には追加機能を有効にして入れない。[Kong](https://github.com/Kong/kong)、[APISIX](https://github.com/apache/apisix)、[Tyk](https://github.com/TykTechnologies/tyk)、[KrakenD CE](https://github.com/krakend/krakend-ce) |
| Hyper、Actix Web、Go net/http、fasthttp、Kestrel、Node.js、Uvicorn | 同じ静的応答か同じ JSON エンドポイントを持つアプリケーションサーバーとして比較する。プロキシ比較に使う場合は同じ転送処理を持つアダプターを公開する。[Hyper](https://github.com/hyperium/hyper)、[Actix Web](https://github.com/actix/actix-web)、[Go ReverseProxy](https://pkg.go.dev/net/http/httputil#ReverseProxy)、[fasthttp](https://github.com/valyala/fasthttp)、[Kestrel](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/servers/kestrel)、[Node.js](https://github.com/nodejs/node)、[Uvicorn](https://github.com/encode/uvicorn) |
| Envoy Gateway、Contour、Istio の ingress | データプレーンが Envoy の場合、素のプロキシ速度と設定配布・再ルーティングなどの運用性能を切り分ける。[Envoy Gateway](https://github.com/envoyproxy/gateway)、[Contour](https://github.com/projectcontour/contour)、[Istio](https://github.com/istio/istio) |

## 次の比較条件

| 処理 | 同一にするもの | 測るもの |
|---|---|---|
| TLS と HTTP/2・HTTP/3 | 署名証明書、鍵交換グループ、暗号スイート、実際に選択された ALPN、再開、同時ストリーム | 既存接続と新規／再開ハンドシェイクそれぞれの p50 / p99 と CPU |
| HTTP キャッシュ | オブジェクトサイズと分布、容量、TTL、Vary、ヒット／ミス比率、RAM／ディスク、オリジンの遅延 | ヒットとミスのレイテンシ、実測ヒット率、オリジン増幅、メモリ |
| 動的プロキシ | GET とアップロード、応答サイズの分布、複数ルート／オリジン、オリジンのレイテンシ・エラー分布 | p99、成功率、切り替え時間、CPU/成功リクエスト、プロセスツリーのメモリ |
| 静的ファイル | ファイル内容、ファイル数・サイズ分布、curl で観測する圧縮と Range の応答、OS のページキャッシュ温度 | 非キャッシュとキャッシュ済みを分けた応答時間と転送量 |
| API ゲートウェイ | 同じ認証、ヘッダー変換、分散またはローカルのレート制限、同じオリジンとリクエスト | 機能オンとオフの増分コストと失敗時の結果 |

テスト結果は機能ごとに示す。未対応・構成失敗・負荷生成の上限を区別して記録する。GateAegis は公開済みのコミットを先に固定し、すべての製品で同じ SLO を使う。集計後の個別チューニングは別計測として公開する。

## TLS・QUIC エンジン

| 層 | 対象 | 比較方法 |
|---|---|---|
| TLS ライブラリ | quantaegis-rustls、標準 rustls、OpenSSL、BoringSSL、AWS-LC、s2n-tls、Go crypto/tls | プロキシ実装を評価する場合は同じ暗号パラメータと共通クライアントを使う。TLS エンジン単体を評価する場合は同一 I/O アダプターと同じ証明書を使い、アプリケーションの HTTP 処理と分ける。[quantaegis-rustls](https://github.com/PyRin-c/quantaegis-rustls)、[rustls](https://github.com/rustls/rustls)、[OpenSSL](https://github.com/openssl/openssl)、[BoringSSL](https://boringssl.googlesource.com/boringssl/)、[AWS-LC](https://github.com/aws/aws-lc)、[s2n-tls](https://github.com/aws/s2n-tls)、[Go crypto/tls](https://pkg.go.dev/crypto/tls) |
| QUIC / HTTP/3 | Quinn、quic-go、quiche、ngtcp2、LSQUIC | 同じクライアント、ネットワーク条件、UDP ソケット設定、暗号方式と証明書で照合する。再開有無、RTT、パケット損失、輻輳制御を明示する。[Quinn](https://github.com/quinn-rs/quinn)、[quic-go](https://github.com/quic-go/quic-go)、[quiche](https://github.com/cloudflare/quiche)、[ngtcp2](https://github.com/ngtcp2/ngtcp2)、[LSQUIC](https://github.com/litespeedtech/lsquic) |

同一指標で比較するひと組の候補は、古典 TLS 1.3 と、双方がサポートする同じハイブリッド鍵交換を使う TLS 1.3。暗号スイート、実際の鍵交換グループ、認証署名方式を通信から検証する。セッション再開ありとフルハンドシェイクは条件を分ける。
