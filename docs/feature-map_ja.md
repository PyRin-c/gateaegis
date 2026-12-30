# <img src="../assets/gateaegis.png" alt="" width="36" height="36" align="absmiddle"> GateAegis と競合 OSS の機能対応表

[ドキュメント一覧](README_ja.md) · [分野別の目次](#分野別の目次) · [ローカルで試す](../README_ja.md#クイックスタート)

2026-12-30 時点の [GateAegis main・661518c](https://github.com/PyRin-c/gateaegis/commit/661518c10086f70ef62337bd8a87215838f80765) と 7 製品を、**21 分野・330 項目**で比較します。各行は利用者が設定・運用・確認できる機能です。個々の設定キー、内部関数やバグ修正は対応する機能にまとめました。

**[検索・差分表示ができる HTML 版](feature-map_ja.html)** をブラウザーで開くと、比較相手を 1 製品に絞れます。GitHub ではファイルをダウンロードして開いてください。表の閲覧にネット接続は不要です。

| 記号 | 判断のしかた |
|:---:|---|
| **○** | 指定した OSS の実装・公式資料で、行の条件を満たす方法を確認。記号から根拠を開けます。明示的な設定、公式モジュール、実験機能も含みます。 |
| **×** | 比較範囲で対応を確認できませんでした。リンク付きは対象外の条件や実装範囲を参照できます。リンクなしは資料で未確認です。未確認を理由に導入候補から外す前に、対象の版・ビルドで再確認してください。 |

同じ○でも対象・制限・成熟度は違います。専用機能を求める行では、任意コードの自作、外部製品に任せた処理、単純な透過転送は含めません。外部サービスと連携する行では、その連携機能を評価します。Kubernetes では公式の別プロセスも含めます。全製品での動作試験、性能や安全性の評価、第三者監査は実施していません。GateAegis 固有の運用も細分化しているため、○の合計を製品順位として使わないでください。

## 目的から探す

- **nginx から移行したい**　[変換と実応答の比較](#mig)・[経路と応答](#route)・[静的配信とアプリ連携](#web)。変換できても既存サイトと応答が一致するとは限りません。
- **障害時の挙動を確認したい**　[上流の障害検出](#lb)・[負荷制御](#flow)・[Fleet](#fleet)。上流の稼働確認と配布ノードの確認を区別しています。
- **API や推論を公開したい**　[認証](#auth)・[推論 API と予算](#ai)・[ワーカー選択](#work)。同じ API を解釈できることと、異なる形式を変換できることは別の行です。
- **運用の違いを知りたい**　[ローカル HTTPS](#site)・[ポリシー](#pol)・[管理監査](#audit)・[Kubernetes](#k8s)。

## 比較した範囲

| 製品 | 参照版 | 含めた機能と除外条件 |
|---|---|---|
| [GateAegis][gr] | main · 661518c | Early Public Preview。Rust 本体・CLI・同梱の SDK・Python・operator・試験ツールまで。 |
| [NGINX OSS][n] | 1.31 系 | 公式の OSS モジュールを含む。NGINX Plus と OpenResty は除外。 |
| [HAProxy Community][h] | 3.4 | Community の設定・管理マニュアルと公式 OSS 連携。Enterprise 専用機能は除外。 |
| [Envoy Proxy][ear] | 1.40.2 | 公式の拡張を含む。Envoy Gateway は Kubernetes 欄のみ。別の AI ゲートウェイは除外。 |
| [Caddy][cdi] | 2 系 | 標準モジュールと公式連携。非標準の L4・キャッシュ・レート制限モジュールは除外。 |
| [Traefik Proxy][tmi] | 3.8 | Proxy の標準機能。Traefik Hub 専用の認証機能やプラグインカタログの実装は除外。 |
| [Apache APISIX][agt] | 3.21 | 同梱の OSS プラグインを含む。商用ゲートウェイは除外。 |
| [Pingora][p-overview] | 0.9.1 | Rust フレームワーク。公式クレートの機能と専用 API を含む。汎用フックやサンプルで処理を自作する部分、Cloudflare のサービスは除外。プロキシキャッシュ統合は実験段階。 |

[比較ベンチマークの指定](../benches/oss-comparison/run.py)を参照し、HAProxy・Envoy・Traefik は同じ版または同じ系列の資料を使用しました。NGINX と Caddy は版が固定されない公式リファレンスも含みます。連携コンポーネントには別のリリース周期があります。

Pingora は[比較ベンチマークの依存指定](../benches/oss-comparison/pingora/Cargo.toml)と同じ 0.9.1 を参照し、ベンチマークで無効なオプションも含めて評価しました。HTTP/2 の設定は [H2Options][p-h2] が公開する [h2 0.4.21](../benches/oss-comparison/pingora/Cargo.lock#L638-L639) の API も対象です。

## 分野別の目次

| 分野 | 項目 | 掲載例 |
|---|---:|---|
| [HTTP とリアルタイム通信](#net) | 19 | HTTP/1.1 リバースプロキシ ／ 上流 HTTP/3 の優先と TCP へのフォールバック |
| [L4・接続元・ソケット](#l4) | 15 | TCP ストリーム転送 ／ PROXY protocol の受信 |
| [ルーティング・HTTP 応答制御](#route) | 25 | Host とパスによる仮想ホスト ／ エラー時の応答差し替え |
| [静的配信・アプリ連携・圧縮](#web) | 16 | ディレクトリを静的サイトとして配信 ／ Memcached ASCII で応答を取得 |
| [TLS・証明書・接続先の認証](#tls) | 23 | TLS 1.3 の終端 ／ SPIFFE ID を接続先・接続元の制限に利用 |
| [上流選択・ヘルスチェック](#lb) | 18 | 重み付きラウンドロビン ／ 名前・サービスの動的な宛先解決 |
| [負荷制御・再試行・期限](#flow) | 21 | 上流接続数または同時処理数の上限 ／ 再試行のバックオフ |
| [HTTP・アプリキャッシュ](#cache) | 29 | プロキシ応答のキャッシュ ／ 上流エラー時に古い応答を返す |
| [動画配信・メディア制御](#media) | 8 | MP4 の時刻指定による疑似ストリーミング ／ HTTP Priority の優先度と増分指定を解釈 |
| [認証・認可・アクセス制御](#auth) | 16 | IP・CIDR の許可と拒否 ／ CORS の制御 |
| [推論 API・テナント・予算](#ai) | 27 | OpenAI Chat Completions の本文を解釈 ／ 入力・出力単価に基づく費用の事前予約と精算 |
| [推論ワーカーの選択・比較試験](#work) | 10 | 複数のモデル提供先から選択する推論専用ルーティング ／ 入力処理と生成速度から終了時刻を推定して選択 |
| [ローカル HTTPS・端末・テナント運用](#site) | 11 | ローカル CA で HTTPS サイトを作成 ／ 短時間有効な QR で端末に CA と ID を配布 |
| [設定ポリシーと署名](#pol) | 8 | 通常設定とは別の要件で実効ルートを事前検査 ／ プリセット適合性検査と機密を伏せた差分 |
| [複数ノードへの段階配布](#fleet) | 10 | 設定をカナリアと後続バッチに分けて配布 ／ 先行ノードが後から異常になったら後続配布を停止 |
| [単体運用・管理 API・設定検査](#ops) | 18 | TOML による宣言的な設定 ／ ループバック管理用トークンの自動発行 |
| [NGINX からの移行](#mig) | 8 | nginx.conf の HTTP 設定を別形式に変換 ／ 移行前の保護設定・ポリシーと候補を比較 |
| [ログ・メトリクス・トレース](#obs) | 11 | アクセスログ形式を選択 ／ 稼働中の状態・統計・設定のいずれかを照会 |
| [管理監査・保管・外部配送](#audit) | 9 | 管理操作の実行前と完了を関連付けて監査 ／ 封印区間の検証付き保管とバックアップ |
| [Kubernetes・動的構成](#k8s) | 8 | Gateway API の HTTPRoute を反映する公式連携 ／ xDS v3 の SotW ADS を購読し ACK・NACK |
| [拡張・組み込み・配布](#ext) | 20 | Rust のライブラリとしてプロキシを組み込む ／ JavaScript による要求処理の拡張 |

<a id="net"></a>

## NET　HTTP とリアルタイム通信

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| NET-01 | HTTP/1.1 リバースプロキシ | [○][gr] | [○][npr-proxy-pass] | [○][h-mode] | [○][eproto] | [○][cpr] | [○][tsv] | [○][aadm] | [○][p-overview] | 固定応答・静的配信と併用 |
| NET-02 | HTTP/2 クライアント接続 | [○][gr-L7] | [○][nv2] | [○][h-alpn] | [○][eproto] | [○][copt] | [○][tent] | [○][aconfig] | [○][p-overview] | 同時ストリーム数とウィンドウを調整可能 |
| NET-03 | HTTP/2 の同時ストリーム上限 | [○][gconf] | [○][nv2] | [○][h-tune-h2-max-concurrent-streams] | [○][etune] | × | [○][tent] | × | [○][p-h2] | リスナーや接続の上限を設定 |
| NET-04 | HTTP/2 のフレーム・チャンクサイズ調整 | [○][gconf] | [○][nv2] | [○][h-tune-h2-max-frame-size] | × | × | × | × | [○][p-frame] | GateAegis は適応フロー制御にも対応。NGINX は http2_chunk_size で出力の分割単位を指定。Pingora は H2Options で受信フレーム上限を指定 |
| NET-05 | HTTP/3・QUIC クライアント接続 | [○][gr-L7] | [○][n3] | [○][hdoc] | [○][e3] | [○][copt] | [○][tent] | [○][aapp] | [×][p-overview] | ビルド・TLS・UDP 待受の条件あり |
| NET-06 | QUIC Retry によるアドレス検証の設定 | [○][gconf] | [○][n3] | × | × | × | × | × | × | quic_require_retry |
| NET-07 | QUIC の輻輳制御に BBR を選択 | [○][gh3] | × | [○][h-quic-cc-algo] | × | × | × | × | × | QUIC と TCP を区別 |
| NET-08 | 一般の HTTP/2 上流接続 | [○][gr-L7] | [○][npr-proxy-http-version] | [○][h-alpn] | [○][epool] | [○][cpr] | [○][ttrn] | [×][aapp] | [○][p-overview] | NGINX は 1.29.4 以降。APISIX の通常の上流は HTTP/1.1。gRPC 専用は除外 |
| NET-09 | HTTP/3 上流接続 | [○][gup] | × | [○][h34] | [○][e3] | [○][cpr] | × | × | [×][p-overview] | HAProxy と Caddy は実験的。受信側とは別に設定 |
| NET-10 | 上流 HTTP/3 の優先と TCP へのフォールバック | [○][gup] | × | × | [○][e3] | × | × | × | × | GateAegis は H3 必須モードも選択可 |
| NET-11 | WebSocket の中継 | [○][gr-L7] | [○][nws] | [○][hws] | [○][ews] | [○][cpr] | [○][tws] | [○][aadm] | [○][p-overview] | HTTP/1.1 Upgrade |
| NET-12 | HTTP/2 WebSocket 拡張 CONNECT | [○][gr-L7] | × | [○][h] | [○][ews] | [○][c3] | × | × | × | RFC 8441。Caddy は拡張 CONNECT を有効にした場合 |
| NET-13 | SSE・逐次応答の転送 | [○][gops] | [○][npr-proxy-buffering] | [○][h-timeout-client] | [○][eproto] | [○][cpr] | [○][tsv] | [○][aai] | [○][p-chunks] | バッファリングや圧縮の設定に注意。専用のイベント解釈は要求しない |
| NET-14 | gRPC の中継 | [○][gr-L7] | [○][ngrpc] | [○][hgrpc] | [○][egrpc] | [○][cpr] | [○][tgrpc] | [○][aadm] | [○][p-overview] | HTTP/2 とトレーラーを利用 |
| NET-15 | gRPC-Web から gRPC への変換 | [×][gct] | × | × | [○][eweb] | × | [○][tmi] | [○][agw] | [○][p-grpc] | 失敗応答の認識とプロトコル変換を区別。Pingora は公式の GrpcWeb モジュールでバイナリ形式を変換 |
| NET-16 | JSON と gRPC のトランスコード | [×][gconf] | × | × | [○][etrans] | × | × | [○][ag] | × | HTTP の透過転送は含めない |
| NET-17 | SMTP・IMAP・POP3 のメールプロキシ | [×][gconf] | [○][nmail] | × | × | × | × | × | × | 汎用 TCP トンネルを除外 |
| NET-18 | HTTP のアイドル・接続時間の制限 | [○][gconf] | [○][ncore] | [○][h] | [○][etune] | [○][copt] | [○][tent] | [○][aapp] | [○][p-idle] | ヘッダー読み取り期限や上流への接続期限と区別 |
| NET-19 | HTTP/2 の短時間のストリーム生成・リセットへの対策 | [○][gr] | [○][nrr] | [○][hrr] | × | × | × | × | [○][p-resets] | Rapid Reset。実装で説明される対策を比較。× は安全上の欠陥を意味しない。Pingora は h2 の受理待ちリセット数を制限 |

[目次に戻る](#分野別の目次)

<a id="l4"></a>

## L4　L4・接続元・ソケット

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| L4-01 | TCP ストリーム転送 | [○][gst] | [○][nstr] | [○][h-mode] | [○][etcp] | [×][cl4] | [○][ttcp] | [○][astream] | [×][p-tcp] | HTTP を解釈しない経路。Pingora の公式例では双方向の転送処理をアプリ側で実装 |
| L4-02 | 汎用 UDP データグラム転送 | [○][gst] | [○][nstr] | × | [○][eudp] | [×][cl4] | [○][tudp] | [○][astream] | × | DNS 専用・QUIC 終端は除外 |
| L4-03 | UDP セッションのアイドル失効 | [○][gst] | [○][nstr] | × | [○][eudp] | × | [○][tent] | × | × | GateAegis は NAT セッション数も制限 |
| L4-04 | L4 で TLS を終端 | [○][gst] | [○][nstls] | [○][h-crt] | [○][essl] | × | [○][ttcp2] | [○][astream] | [○][p-tls-tcp] | 復号後の TCP データを転送。Pingora は TLS リスナーで終端。TCP 転送は L4-01 を参照 |
| L4-05 | 復号せずに SNI で振り分け | [○][gst] | [○][npre] | [○][h-req-ssl-sni] | [○][elist] | × | [○][ttcp2] | × | × | ClientHello を調べてそのまま転送 |
| L4-06 | 復号せずに ALPN で振り分け | [○][gst] | [○][npre] | [○][h-req-ssl-alpn] | [○][elist] | × | [○][ttrule] | × | × | TCP ルーターで照合 |
| L4-07 | TCP の接続数制限 | [○][gst] | [○][nsp] | [○][h-maxconn] | [○][eng] | × | [○][ttcping] | × | × | GateAegis は IP 別にも設定 |
| L4-08 | PROXY protocol の受信 | [○][gpp] | [○][nstream] | [○][h-accept-proxy] | [○][epp2] | [○][copt] | [○][tent] | [○][aapp] | × | GateAegis は信頼ピアを指定し v1・v2 を処理 |
| L4-09 | 上流へ PROXY protocol を送信 | [○][gpp] | [○][nstr] | [○][h-send-proxy-v2] | [○][epp] | [○][cpr] | [○][ttsend] | [○][aapp] | × | TCP 経路を含む。版・経路は製品別 |
| L4-10 | 信頼プロキシ経由の接続元 IP 復元 | [○][gcfg] | [○][nreal] | [○][h-option-forwardfor] | [○][eheaders] | [○][copt] | [○][tent] | [○][areal] | × | 転送ヘッダーの信頼元を指定 |
| L4-11 | Unix ドメインソケットで待受 | [○][gconf-L453] | [○][ncore-listen] | [○][h-bind] | [○][ebind] | [○][clst] | × | × | [○][p-listeners] | 管理ソケットのみの場合を除外 |
| L4-12 | 待受ソケットの reuseport 指定 | [○][gcfg] | [○][ncore-listen] | [○][h-bind] | [○][etlisten] | × | [○][tent] | [○][aconfig] | [○][p-tcp-options] | 対応 OS に依存 |
| L4-13 | TCP キープアライブの設定 | [○][gcfg] | [○][ncore-listen] | [○][h-option-tcpka] | [○][ecl] | × | × | × | [○][p-tcp-options] | 接続プールの再利用と別 |
| L4-14 | ソケットの送受信バッファ指定 | [○][gcfg] | [○][ncore] | [○][h] | [○][esock] | × | × | × | [○][p-tcp-options] | OS 依存の低層オプション。HTTP 本文バッファとは別 |
| L4-15 | TCP 接続元の IP 制限 | [○][gst] | [○][nl4acl] | [○][h] | [○][enet] | × | [○][ttmi] | [○][astream] | [×][p-conn-filter] | リスナーまたはルールで判定。Pingora は ConnectionFilter で判定ロジックを実装 |

[目次に戻る](#分野別の目次)

<a id="route"></a>

## ROUTE　ルーティング・HTTP 応答制御

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| ROUTE-01 | Host とパスによる仮想ホスト | [○][gr-L7] | [○][ncore-server-name] | [○][h-acl] | [○][er] | [○][cmt] | [○][trt] | [○][aadm] | × | 複数リスナー・複数サイト |
| ROUTE-02 | パスの完全一致・前方一致 | [○][gconf-L1027] | [○][ncore-location] | [○][h-path] | [○][er] | [○][cmt] | [○][trt] | [○][aadm] | [×][p-multi] | GateAegis は後方一致にも対応。Pingora の例では Rust でパスを比較 |
| ROUTE-03 | パスの正規表現マッチ | [○][gconf-L1027] | [○][ncore-location] | [○][h-path] | [○][er] | [○][cmt] | [○][trt] | [○][aadm] | × | 正規表現の構文は製品別 |
| ROUTE-04 | 優先前方一致で正規表現を抑止 | [○][gconf-L1027] | [○][ncore-location] | × | × | × | × | × | × | NGINX の ^~ に対応する動作 |
| ROUTE-05 | 上流へ送る URI の書き換え | [○][gconf-L1027] | [○][nrewrite] | [○][h-set-path] | [○][er] | [○][cdi] | [○][tmi] | [○][areqr] | [○][p-uri] | プレフィックス除去を含む |
| ROUTE-06 | リダイレクト・HTTPS へ誘導 | [○][gconf-L1027] | [○][nrewrite] | [○][h-redirect] | [○][er] | [○][cdi] | [○][tmi] | [○][ared] | × | ステータスと転送先を選択 |
| ROUTE-07 | 上流を呼ばずに固定応答 | [○][gconf-L1027] | [○][nrewrite] | [○][h-return] | [○][er] | [○][ctry] | × | [○][amocking] | [○][p-respond] | テスト用の固定本文など |
| ROUTE-08 | 上流へ送るヘッダーの変更 | [○][gconf-L1027] | [○][npr-proxy-set-header] | [○][h-set-header] | [○][er] | [○][cpr] | [○][thd] | [○][areqr] | [○][p-headers] | proxy_set_headers など |
| ROUTE-09 | 応答ヘッダーの追加・変更 | [○][gconf-L1027] | [○][nheaders] | [○][h-add-header] | [○][er] | [○][cheaders] | [○][thd] | [○][arsp] | [○][p-headers] | 付加と上流ヘッダーの非表示 |
| ROUTE-10 | 応答にトレーラーを追加 | [○][gconf] | [○][nheaders] | × | × | × | × | × | [○][p-trailers] | 既存トレーラーの中継を除く。Pingora の write_response_trailers は HTTP/2 に対応。HTTP/1 では送信しない |
| ROUTE-11 | 上流 Location の書き換え | [○][gconf-L1027] | [○][npr-proxy-redirect] | [○][h-replace-header] | × | [○][cpr] | × | [○][arsp] | [○][p-headers] | proxy_redirect 相当。ヘッダー置換も含む |
| ROUTE-12 | Set-Cookie の属性書き換え | [○][gconf-L1027] | [○][npr-proxy-cookie-flags] | [○][h-replace-header] | × | [○][cpr] | × | × | [○][p-headers] | Domain・Path など。ヘッダー置換も含む |
| ROUTE-13 | エラー時の応答差し替え | [○][gconf-L1027] | [○][ncore-error-page] | [○][h-errorfile] | [○][ecrt] | [○][cdi] | [○][tmi] | [○][arsp] | [○][p-failure] | ステータスに応じて応答を変更 |
| ROUTE-14 | HTTP メソッド別の許可・制限 | [○][gconf-L1027] | [○][ncore] | [○][h-method] | [○][er] | [○][cmt] | [○][trt] | [○][aadm] | × | 特定ルートで許可メソッドを限定 |
| ROUTE-15 | 変数を表で変換する map | [○][gtrack] | [○][nmap] | [○][h-map] | × | [○][cmap] | × | × | × | 上流名やヘッダー値の選択に利用 |
| ROUTE-16 | CIDR による分類・判定 | [○][gtrack] | [○][ngeo] | [○][h-src] | [○][eacl] | [○][cmt] | [○][treal] | [○][aacl] | × | IP 地理情報データベースは不要 |
| ROUTE-17 | 比率を指定したトラフィック分割 | [○][gtrack] | [○][nsplit_clients] | [○][h-balance] | [○][er] | [○][cpr] | [○][tsv] | [○][asplit] | × | 重み付きサービス経路を含む。利用者単位での割り当て固定は別 |
| ROUTE-18 | Referer ヘッダーによるアクセス制御 | [○][gtrack] | [○][nreferer] | [○][h-req-hdr] | [○][er] | [○][cmt] | [○][trt] | [○][aadm] | × | 一般のヘッダー条件も含む |
| ROUTE-19 | リクエストを別の上流にも複製 | [○][gtrack] | [○][nmirror] | × | [○][er] | × | [○][tsv] | [○][am] | × | ミラー先の応答は利用者に返さない |
| ROUTE-20 | 103 Early Hints を送信・転送 | [○][gconf] | [○][ncore-early-hints] | [○][h-early-hint] | × | [○][ctry] | × | × | [○][p-early] | 明示送信または上流からの中継 |
| ROUTE-21 | メソッド別の公開開始・終了・廃止日時 | [○][gpub] | × | × | × | × | × | × | × | publication。認証済みのプレビュー権限も指定 |
| ROUTE-22 | 更新結果が不明な場合の専用応答 | [○][gct] | × | × | × | × | × | × | × | continuity。単一試行で HTTP 問題詳細または gRPC UNKNOWN |
| ROUTE-23 | 利用者の問い合わせ番号を期限付きで照会 | [○][grc] | × | × | × | × | × | × | × | receipt。対象ルート限定でメモリに保持 |
| ROUTE-24 | Expires・Cache-Control の設定 | [○][gconf] | [○][nheaders] | [○][h] | [○][er] | [○][cheaders] | [○][thd] | [○][arsp] | [○][p-headers] | クライアントに返す有効期限やキャッシュ方針を設定 |
| ROUTE-25 | 変数や条件から転送先のプールを切り替え | [○][gconf] | [○][nmap] | [○][h] | [○][er] | [○][cpr] | [○][trt] | [○][aadm] | [×][p-multi] | GateAegis は upstream_var と map を組み合わせる。Pingora の例ではプールの選択条件を Rust で実装 |

[目次に戻る](#分野別の目次)

<a id="web"></a>

## WEB　静的配信・アプリ連携・圧縮

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| WEB-01 | ディレクトリを静的サイトとして配信 | [○][gstatic] | [○][ncore-root] | × | × | [○][cfs] | × | × | × | 単一の固定ファイル応答は除外 |
| WEB-02 | try_files による SPA フォールバック | [○][gconf-L1027] | [○][ncore-try-files] | × | × | [○][cdi] | × | × | × | ファイル存在確認後に別のパスへ |
| WEB-03 | ディレクトリ一覧の HTML・JSON 表示 | [○][gstatic] | [○][nautoindex] | × | × | [○][cfs] | × | × | × | autoindex |
| WEB-04 | 静的ファイルの範囲取得・条件付き応答 | [○][gstatic] | [○][ncore-max-ranges] | × | × | [○][cset2] | × | × | × | Range、ETag 等。GateAegis は複数範囲に対応 |
| WEB-05 | 圧縮済みの静的ファイルを選択 | [○][gstatic] | [○][ngzip_static] | × | × | [○][cfs] | × | × | × | 利用できる形式は製品別 |
| WEB-06 | FastCGI・PHP-FPM への接続 | [○][gconf-L573] | [○][nfastcgi] | [○][hfast] | × | [○][cpr] | × | × | × | スクリプトの実行は外部 |
| WEB-07 | uWSGI バイナリプロトコル | [○][gapp] | [○][nuwsgi] | × | × | × | × | × | × | 修飾子・変数を指定 |
| WEB-08 | SCGI 1.0 | [○][gapp] | [○][nscgi] | × | × | × | × | × | × | SCGI 上流を直接指定 |
| WEB-09 | Memcached ASCII で応答を取得 | [○][gapp] | [○][nmemcached] | × | × | × | × | × | × | gzip フラグ・ミス時のフォールバック |
| WEB-10 | 動的 gzip 圧縮 | [○][gzip] | [○][ngzip] | [○][h-compression-algo] | [○][ecomp] | [○][cenc] | [○][tzip] | [○][azip] | [○][p-compress] | 応答本文 |
| WEB-11 | 動的 Brotli 圧縮 | [○][gzip] | × | × | [○][ecomp] | × | [○][tzip] | × | [○][p-compress] | 事前圧縮済みファイル配信は除外 |
| WEB-12 | 動的 Zstandard 圧縮 | [○][gzip] | × | × | [○][ecomp] | [○][cenc] | [○][tzip] | × | [○][p-compress] | zstd |
| WEB-13 | 応答本文の文字列置換 | [○][gconf-L1027] | [○][nsub] | × | × | × | × | [○][arsp] | × | sub_filter。GateAegis では SSE を除外 |
| WEB-14 | WebDAV のファイル変更操作 | [×][gconf] | [○][ndav] | × | × | × | × | × | × | NGINX は PUT・DELETE・MKCOL・COPY・MOVE 等の部分実装 |
| WEB-15 | URL の接頭辞を別のディレクトリに対応付け | [○][gconf] | [○][ncore] | × | × | [○][cstat] | × | × | × | alias。Caddy では経路と root の組み合わせ |
| WEB-16 | MIME タイプと既定の応答形式の設定 | [○][gconf] | [○][ncore] | × | × | × | × | × | × | 静的サイトの拡張子や Content-Type を指定 |

[目次に戻る](#分野別の目次)

<a id="tls"></a>

## TLS　TLS・証明書・接続先の認証

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| TLS-01 | TLS 1.3 の終端 | [○][gr-L7] | [○][nssl-ssl-protocols] | [○][h-ssl-min-ver] | [○][ecert] | [○][ctls] | [○][ttls] | [○][aconfig] | [○][p-tls] | GateAegis の既定 |
| TLS-02 | TLS 1.2 の終端 | [○][gr-L7] | [○][nssl-ssl-protocols] | [○][h-ssl-min-ver] | [○][ecert] | [○][ctls] | [○][ttls] | [○][aconfig] | [○][p-tls] | GateAegis は Compatible の明示設定時のみ |
| TLS-03 | SNI で証明書を選択 | [○][gr-L7] | [○][nssl-ssl-certificate] | [○][h-crt-list] | [○][etls] | [○][ctls] | [○][tcert] | [○][aadm] | [○][p-sni] | 複数ホストの証明書を管理。Pingora は rustls の証明書リゾルバーを指定可能 |
| TLS-04 | 同一ホストで複数鍵種の証明書を選択 | [○][gr-L7] | [○][nssl-ssl-certificate] | [○][h-crt] | [○][etls] | × | × | [○][aadm] | × | NGINX では RSA と ECDSA など |
| TLS-05 | SNI または SNI と Host の一致を厳格に確認 | [○][gconf-L453] | [○][nssl-ssl-reject-handshake] | [○][h-strict-sni] | [○][elst] | [○][copt] | [○][ttls] | × | × | 未知の SNI の拒否と、Caddy の strict_sni_host 等の照合は条件が異なる |
| TLS-06 | クライアント証明書認証・受信 mTLS | [○][gr-L7] | [○][nssl-ssl-verify-client] | [○][h-ca-file] | [○][etls] | [○][ctls] | [○][ttls] | [○][atls] | [○][p-mtls] | クライアント CA を指定 |
| TLS-07 | 上流へクライアント証明書を提示 | [○][gr-L7] | [○][npr-proxy-ssl-certificate] | [○][h-crt] | [○][etls] | [○][cpr] | [○][ttrn] | [○][aadm] | [○][p-peer] | 送信 mTLS |
| TLS-08 | 上流の CA・証明書を検証 | [○][gr] | [○][npr-proxy-ssl-verify] | [○][h-verifyhost] | [○][ecert] | [○][cpr] | [○][ttrn] | [○][aadm] | [○][p-peer] | GateAegis の HTTPS 上流は trust_bundle 必須 |
| TLS-09 | 受信 mTLS で CRL を照合 | [○][gr-L7] | [○][nssl-ssl-crl] | [○][h-crl-file] | [○][ecert] | × | × | × | × | 証明書失効リストを指定 |
| TLS-10 | OCSP ステープリング | [○][gr-L7] | [○][nssl-ssl-stapling] | [○][h-ocsp-update] | [○][ecert] | [○][copt] | [○][toc] | × | × | GateAegis は応答ファイルを読み込む |
| TLS-11 | パスワード付き秘密鍵を読み込む | [○][gr-L7] | [○][nssl-ssl-password-file] | × | [○][ecert] | × | × | × | × | GateAegis は PBES2 形式 |
| TLS-12 | SPIFFE ID を接続先・接続元の制限に利用 | [○][gr-L7] | × | × | [○][ecert] | × | [○][ttrn] | × | × | Envoy は URI SAN の照合、Traefik は上流側 |
| TLS-13 | SPIFFE Workload API から ID を取得 | [×][gconf] | × | × | × | × | [○][tid] | × | × | ファイルの SVID 検証とは別 |
| TLS-14 | ClientHello の JA4 指紋 | [○][gr-L7] | × | × | [○][eja] | × | × | × | × | GateAegis では PQC 情報も記録 |
| TLS-15 | ACME HTTP-01 で発行・更新 | [○][gac] | [○][nac] | [○][h-acme] | × | [○][cauto] | [○][tac] | × | × | NGINX は公式 ACME モジュール |
| TLS-16 | ACME TLS-ALPN-01 | [○][gac] | [○][nac] | [×][h] | × | [○][cauto] | [○][tac] | × | × | 通常の HTTPS とは別に認証 |
| TLS-17 | ACME DNS-01 チャレンジの実行 | [○][gac] | [×][nac] | [○][h-acme] | × | [○][cauto] | [○][tac] | × | × | DNS 連携が必要。Caddy は環境に合うプロバイダー拡張、HAProxy は外部 DNS ツールを使用 |
| TLS-18 | X25519MLKEM768 を明示選択 | [○][gr-L7] | [○][nssl-ssl-ecdh-curve] | [○][hpq] | × | [○][ctls] | [○][tpq] | × | × | 暗号ライブラリ・ビルド依存。HAProxy は公式 Community Performance Packages の例 |
| TLS-19 | ハイブリッド鍵交換必須の名前付きポリシー | [○][gr-L7] | × | × | × | × | × | × | × | HybridRequired。曲線の個別設定は除外 |
| TLS-20 | ML-KEM と ML-DSA の両方を必須にする mTLS | [○][gr] | × | × | × | × | × | × | × | PqcStrict。単なるハイブリッド対応は除外 |
| TLS-21 | PQC 対応状況と証明書の棚卸し | [○][gpqc] | × | × | × | × | × | × | × | tls readiness・inventory。未発行は未確認 |
| TLS-22 | TLS 移行計画と適合性レポート | [○][gpqc] | × | × | × | × | × | × | × | tls migration-plan・compliance-report。秘密やパスを出力しない |
| TLS-23 | 外部で用意した証明書と秘密鍵の読み込み | [○][gr] | [○][nssl] | [○][h] | [○][etls] | [○][ctls] | [○][tcert] | [○][aadm] | [○][p-listeners] | ACME に依存せず手動で構成 |

[目次に戻る](#分野別の目次)

<a id="lb"></a>

## LB　上流選択・ヘルスチェック

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| LB-01 | 重み付きラウンドロビン | [○][glb-L1] | [○][nup-weight] | [○][h-balance] | [○][elbp] | [○][cpr] | [○][tsv] | [○][aadm] | [○][p-selection] | WRR |
| LB-02 | 2 候補から負荷の軽い方を選択 | [○][glb-L1] | [○][nup-random] | [○][h-balance] | [○][elbp] | [○][cpr] | [○][tsv] | × | × | P2C。接続数または処理中の要求数を比較。2 台を指定する方式も含む |
| LB-03 | 一貫ハッシュによる振り分け | [○][glb-L1] | [○][nup-hash] | [○][h-hash-type] | [○][elbp] | [○][cpr] | [○][tsv] | [○][aadm] | [○][p-ketama] | Rendezvous Hashing も含む |
| LB-04 | 遅延を使った上流選択 | [○][glb-L1] | [○][nup-least-time] | × | × | × | [○][tsv] | [○][aadm] | × | Peak EWMA、least_time、LeastTime、EWMA 等。NGINX は 1.31.0 以降 |
| LB-05 | 全候補を比較する最少接続方式 | [×][glb] | [○][nup-least-conn] | [○][h-balance] | × | [○][cpr] | × | [○][aadm] | × | P2C や最少リクエストは含めない |
| LB-06 | 主系障害時の予備上流・優先順位 | [○][glb-L1] | [○][nup-server] | [○][h-backup] | [○][epref] | [○][cpr] | [○][tsv] | [○][aadm] | [×][p-retry] | backup・優先度・順序付き選択。必要に応じてヘルスチェックを設定。Pingora は再試行先の選択をアプリ側で実装 |
| LB-07 | 復帰時に重みを段階的に増やす | [○][glb-L1] | [×][nup] | [○][h-slowstart] | [○][esrv] | × | × | × | × | slow_start。NGINX の同名パラメーターは商用 |
| LB-08 | Cookie を発行して送り先を固定 | [○][gtrack] | [○][nup-sticky] | [○][h-cookie] | [○][esession] | [○][cpr] | [○][tsv] | × | × | NGINX の sticky は 1.29.6 以降。既存 Cookie のハッシュのみは除外 |
| LB-09 | HMAC 署名付きの上流固定 Cookie | [○][gtrack] | × | × | × | [○][cpr] | × | × | × | 視聴認可の Cookie とは別 |
| LB-10 | 名前・サービスの動的な宛先解決 | [○][gtrack] | [○][nup-server] | [○][h-server-template] | [○][edns] | [○][cpr] | [○][tpv] | [○][adns] | [×][p-discovery] | DNS やプロバイダーから宛先を更新。Pingora では動的な取得元を ServiceDiscovery で実装 |
| LB-11 | DNS SRV から上流を検出 | [○][gtrack] | [○][nup-server] | [○][h-server-template] | × | [○][cpr] | × | [○][adns] | × | NGINX は 1.27.3 以降 |
| LB-12 | 稼働中の上流追加・削除・変更 | [○][glb] | [×][nad] | [○][hmg] | [○][exds] | [○][capi] | [○][tfile] | [○][aadm] | [○][p-refresh] | upstream list・add・remove・update。API・動的設定を含む。NGINX の API は商用。Pingora は LoadBalancer の update で取得済みの構成を反映 |
| LB-13 | 能動的な HTTP ヘルスチェック | [○][glb] | [×][nhc] | [○][h-option-httpchk] | [○][ehc] | [○][cpr] | [○][tsv] | [○][ahealth] | [○][p-health] | 定期プローブ。Fleet とは別。NGINX の health_check は商用 |
| LB-14 | 実トラフィックによる受動的な障害検出 | [○][glb] | [○][nup-server] | [○][h-observe] | [○][eout] | [○][cpr] | [○][tsv] | [○][ahealth] | × | 連続失敗や失敗窓を利用 |
| LB-15 | エラー率による外れ値の除外 | [○][glb] | × | × | [○][eout] | × | × | × | × | 上流プールの個別エンドポイントを判定 |
| LB-16 | 他の上流の遅延中央値に対する外れ値除外 | [○][glb] | × | × | × | × | × | × | × | 遅延に基づく選択とは別 |
| LB-17 | 障害で除外できる割合の上限 | [○][glb] | × | × | [○][eout] | × | × | × | × | max_ejection_percent |
| LB-18 | 異常率・連続失敗で開き回復を試す回路遮断 | [○][glb] | × | × | × | × | [○][tcb] | [○][acb] | × | Envoy のリソース上限方式は次の区分 |

[目次に戻る](#分野別の目次)

<a id="flow"></a>

## FLOW　負荷制御・再試行・期限

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| FLOW-01 | 上流接続数または同時処理数の上限 | [○][gconf-L786] | [○][nup-server] | [○][h-maxconn] | [○][ecb] | [○][cpr] | [○][tmi] | [○][aconn] | [×][p-streams] | 対象は接続・処理中リクエストなどで異なる。Pingora の max_h2_streams は接続単位。上流全体の上限は未確認 |
| FLOW-02 | 上流・受付待ちの最大件数 | [○][gconf-L786] | [×][nup] | [○][h-maxqueue] | [○][equeue] | × | × | [○][alim] | × | GateAegis は max_pending_requests。APISIX は limit-req の burst 待機枠 |
| FLOW-03 | 上流接続プールの再利用 | [○][gconf-L786] | [○][nup-keepalive] | [○][h-http-reuse] | [○][epool] | [○][cpr] | [○][ttrn] | [○][aapp] | [○][p-pool] | keepalive |
| FLOW-04 | 接続と応答のタイムアウト | [○][gconf-L786] | [○][npr-proxy-connect-timeout] | [○][h-timeout-server] | [○][er] | [○][cpr] | [○][ttrn] | [○][aadm] | [○][p-peer] | GateAegis は先頭ヘッダー待ちとストリーム無通信を分離 |
| FLOW-05 | 上流の先頭応答ヘッダー専用期限 | [○][gconf-L786] | × | × | × | [○][cpr] | [○][ttrn] | × | × | response_header_timeout_ms。全体期限や無通信期限のみの場合は除外 |
| FLOW-06 | 要求のバッファリング | [○][gcfg] | [○][npr-proxy-request-buffering] | [○][h-wait-for-body] | [○][etb] | [○][cpr] | [○][tbuf] | × | [○][p-retry-buffer] | GateAegis は任意のバイト数・時間制限。Pingora は再試行用に転送中の本文を保持。全量受信を待つ方式とは異なる |
| FLOW-07 | 応答のバッファリング | [○][gcfg] | [○][npr-proxy-buffering] | × | [○][ebuf] | [○][cpr] | [○][tbuf] | × | × | 要求側と個別に設定 |
| FLOW-08 | 要求本文のサイズ上限 | [○][gconf-L239] | [○][ncore-client-max-body-size] | [○][h-wait-for-body] | [○][etb] | [○][cbody] | [○][tbuf] | [○][aacl2] | × | 制限単位は全体または経路別 |
| FLOW-09 | 要求ヘッダーのサイズ・読み込み期限の制御 | [○][gconf-L239] | [○][ncore-client-header-timeout] | [○][h-timeout-http-request] | [○][econn] | [○][copt] | [○][tent] | [○][aapp] | [○][p-h2] | 少なくとも一方を設定可能。Pingora は HTTP/2 のヘッダーリスト上限を設定可能 |
| FLOW-10 | 上流接続・転送の再試行 | [○][gproxy] | [○][npr-proxy-next-upstream] | [○][h-retry-on] | [○][er] | [○][cpr] | [○][tretry] | [○][aadm] | [○][p-retry] | 再試行条件と回数を設定 |
| FLOW-11 | 再試行のバックオフ | [○][gproxy] | × | × | [○][er] | × | [○][tretry] | × | [×][p-backoff] | GateAegis はジッター付き。Pingora の例は待機時間をアプリ側で計算 |
| FLOW-12 | 再試行量を割合で制限 | [○][gproxy] | × | × | [○][equeue] | × | × | × | × | retry budget。基準となる母数は異なる |
| FLOW-13 | 要求の遅延時に別の上流へ並行試行 | [○][gadapt] | × | × | [○][er] | × | × | × | × | ヘッジ。GateAegis は空本文・冪等・追加 1 回まで |
| FLOW-14 | gRPC の期限を全体の処理時間に反映 | [○][gadapt] | × | × | [○][er] | × | × | × | × | grpc-timeout |
| FLOW-15 | 優先度付きの受付待ち行列 | [○][gadapt] | × | [○][h-set-priority-class] | × | × | × | × | × | GateAegis は同一優先度で FIFO |
| FLOW-16 | 観測遅延で同時実行の上限を自動調整 | [○][gadapt] | × | × | [○][eadapt] | × | × | × | × | GateAegis は p99 と成功率を利用 |
| FLOW-17 | 適応制御で推奨上限だけを観測 | [○][gadapt] | × | × | × | × | × | × | × | observe。受付制限・期限・ヘッジを変更しない |
| FLOW-18 | キー別の HTTP レート制限 | [○][glimit] | [○][nlimit_req] | [○][h-stick-table] | [○][elocal] | [×][crate] | [○][trl] | [○][alim] | [○][p-rate] | GateAegis はメモリ上限付き GCRA。Pingora は pingora-limits で計測し、超過時の応答はアプリ側で指定 |
| FLOW-19 | 接続・セッション数を送信元別に制限 | [○][gst] | [○][nsp] | [○][h-stick-table] | × | × | × | [○][aconn] | × | IP 単位の上限を比較。リスナー全体だけを対象とする制限は含めない |
| FLOW-20 | 応答の転送速度制限 | [○][gconf-L1027] | [○][ncore-limit-rate] | [○][h-filter] | [○][elimit] | × | × | × | × | GateAegis は指定量を送信後に制限可 |
| FLOW-21 | 複数プロキシ間で HTTP レート制限の状態を共有 | [×][gconf] | × | [○][h-peers] | [○][erl] | × | [○][trl] | [○][acount] | × | HAProxy peers・Envoy 外部サービス・Traefik と APISIX の Redis 連携など。推論予算は別 |

[目次に戻る](#分野別の目次)

<a id="cache"></a>

## CACHE　HTTP・アプリキャッシュ

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| CACHE-01 | プロキシ応答のキャッシュ | [○][gcache] | [○][npr-proxy-cache] | [○][htr] | [○][ecache] | [×][ccache] | × | [○][acache] | [○][p-cache] | Web ブラウザー向けヘッダー設定だけでは対象外。Pingora のプロキシキャッシュ統合は実験段階。既定では無効 |
| CACHE-02 | 本文をメモリに保存 | [○][gcache] | × | [○][htr] | [○][ecache] | [×][ccache] | × | [○][acache] | [○][p-memory] | NGINX の共有メモリによるキー管理は除外。Pingora の MemCache はテスト専用で本番利用不可 |
| CACHE-03 | 本文をディスクに保存 | [○][gcache] | [○][npr-proxy-cache-path] | × | [○][efc] | [×][ccache] | × | [○][acache] | [×][p-storage] | Envoy の FileSystemHttpCache は開発中で本番非推奨。APISIX は保存方式を選択。Pingora は Storage の実装が必要 |
| CACHE-04 | 同じキャッシュでメモリ L1 とディスク L2 を併用 | [○][gcache] | × | × | × | × | × | × | × | GateAegis は W-TinyLFU と任意の L2 |
| CACHE-05 | キャッシュ自体で L2 をチャンク単位に暗号化 | [○][gcache] | × | × | × | × | × | × | × | 暗号化ファイルシステムは除外 |
| CACHE-06 | 利用回数によるディスク書き込み制御 | [○][gcache] | [○][npr-proxy-cache-min-uses] | × | × | × | × | × | × | GateAegis は Always・MinUses・Never |
| CACHE-07 | L2 の入出力を止めて再読み込み時に整合性確認 | [○][gcache] | × | × | × | × | × | × | × | 起動・再読み込み・終了時の処理 |
| CACHE-08 | Cache-Control に応じた保存判断 | [○][gcache] | [○][npr-proxy-cache-valid] | [○][htr] | [○][ecache] | × | × | [○][acache] | [○][p-fresh] | RFC 9111 全項目への適合判定は含めない |
| CACHE-09 | Vary による表現の分離 | [○][gcache] | [○][npr-proxy-cache-key] | [○][htr] | [○][ecache] | × | × | × | [○][p-vary] | 許可するヘッダーや上限に差。Pingora は cache_vary_filter で分離キーを指定。既定は分離なし |
| CACHE-10 | キャッシュキーの指定 | [○][gcache] | [○][npr-proxy-cache-key] | × | × | × | × | [○][acache] | [○][p-key] | GateAegis はテンプレート指定 |
| CACHE-11 | 保存を避ける条件と読み取りを避ける条件 | [○][gcache] | [○][npr-proxy-cache-key] | × | × | × | × | [○][acache] | [○][p-bypass] | Cookie や Authorization の扱いに注意 |
| CACHE-12 | ステータス別の保存対象や期限 | [○][gcache] | [○][npr-proxy-cache-bypass] | × | × | × | × | [○][acache] | [○][p-fresh] | GateAegis は valid_statuses |
| CACHE-13 | 期限切れエントリを条件付きで再検証 | [○][gcache] | [○][npr-proxy-cache-valid] | × | × | × | × | × | [○][p-revalidate] | ETag・Last-Modified |
| CACHE-14 | 再検証中に古い応答を返す | [○][gcache] | [○][npr-proxy-cache-revalidate] | × | × | × | × | × | [○][p-swr] | stale-while-revalidate |
| CACHE-15 | 上流エラー時に古い応答を返す | [○][gcache] | [○][npr-proxy-cache-background-update] | × | × | × | × | × | [○][p-stale] | stale-if-error |
| CACHE-16 | 同一ミス時に上流への要求を集約 | [○][gcache] | [○][npr-proxy-cache-use-stale] | × | × | × | × | × | [○][p-lock] | collapsed forwarding。NGINX は proxy_cache_lock |
| CACHE-17 | 保存完了前に後続リクエストにも本文を配信 | [○][gdist] | × | × | × | × | × | × | [○][p-stream] | streaming_fill。条件付きの小さな公開 GET。Pingora は部分書き込み中の読み取りに対応するストアが必要 |
| CACHE-18 | クエリの除外・採用リストでキーを正規化 | [○][gcache] | × | × | × | × | × | × | × | ignore_query_params・keep_query_params |
| CACHE-19 | Range の分割キャッシュ | [○][gcache] | [○][nslice] | × | × | × | × | × | × | slice_size。VOD の一定サイズの範囲 |
| CACHE-20 | 暗号化済み L2 の必要な Range だけを直接読む | [○][gcache] | × | × | × | × | × | × | × | オブジェクト全体の復号を避ける |
| CACHE-21 | 専用の中継キャッシュにミスと再検証を送る | [○][gdist] | × | × | × | × | × | × | × | origin_shield_upstream。中継用の上流を明示する専用機能を比較 |
| CACHE-22 | 稼働中にキー指定でキャッシュを削除 | [○][gcache] | [×][npr] | × | × | × | × | [○][ahc] | [○][p-purge] | cache purge。NGINX の proxy_cache_purge は商用 |
| CACHE-23 | プレフィックス単位の一括パージ | [○][gcache] | [×][npr] | × | × | × | × | × | × | prefix |
| CACHE-24 | タグ単位のパージ | [○][gcache] | × | × | × | × | × | × | × | Cache-Tag・Surrogate-Key |
| CACHE-25 | 複数ノード間で失効情報を共有 | [○][gdist] | × | × | × | × | × | × | × | distributed_purge_dir。共有ディレクトリが必要 |
| CACHE-26 | FastCGI の応答をキャッシュ | [○][gr-L7] | [○][nfastcgi] | × | × | × | × | × | × | PHP-FPM 等 |
| CACHE-27 | uWSGI の応答をキャッシュ | [○][gr-L7] | [○][nuwsgi] | × | × | × | × | × | × | HTTP プロキシを介さない |
| CACHE-28 | SCGI の応答をキャッシュ | [○][gr-L7] | [○][nscgi] | × | × | × | × | × | × | HTTP プロキシを介さない |
| CACHE-29 | キャッシュに保存するデータ量を制限 | [○][gconf] | [○][npr] | [○][htr] | [○][efc] | × | × | [○][acache] | [○][p-max-size] | 総容量・オブジェクト単位など。対象レイヤーは製品別。Pingora はオブジェクト単位の上限を指定可能 |

[目次に戻る](#分野別の目次)

<a id="media"></a>

## MEDIA　動画配信・メディア制御

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| MEDIA-01 | MP4 の時刻指定による疑似ストリーミング | [○][gmp4] | [○][nmp4] | × | × | × | × | × | × | start・end とキーフレーム |
| MEDIA-02 | CMCD の解析・転送速度の動的調整 | [○][gmed] | × | × | × | × | × | × | × | CTA-5004。ヘッダーとクエリを解析 |
| MEDIA-03 | CMCD の次オブジェクト指定で先読み | [○][gmed] | × | × | × | × | × | × | × | nor の参照範囲を制限 |
| MEDIA-04 | CMSD の応答ヘッダー生成 | [○][gmed] | × | × | × | × | × | × | × | CTA-5006 |
| MEDIA-05 | HTTP Priority の優先度と増分指定を解釈 | [○][gmed] | × | × | × | × | × | × | × | RFC 9218。完全な送信スケジューラーを意味しない |
| MEDIA-06 | QUIC で動画オブジェクトを Pub/Sub 中継 | [○][gmoq] | × | × | × | × | × | × | × | moq-00 の独自フレーム。IETF MoQ 互換の保証なし |
| MEDIA-07 | 配信パスの範囲・期限を署名 Cookie で制限 | [○][gauth] | × | × | × | × | × | × | × | 任意でクライアント IP へ紐付け |
| MEDIA-08 | Timing-Allow-Origin ヘッダーの設定 | [○][gconf-L1027] | [○][nheaders] | [○][h-set-header] | [○][er] | [○][cheaders] | [○][thd] | [○][arsp] | [○][p-headers] | 汎用応答ヘッダー設定でも可 |

[目次に戻る](#分野別の目次)

<a id="auth"></a>

## AUTH　認証・認可・アクセス制御

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| AUTH-01 | IP・CIDR の許可と拒否 | [○][gconf-L1027] | [○][naccess] | [○][h-acl] | [○][eacl] | [○][cmt] | [○][tmi] | [○][aacl] | × | 信頼する接続元の判定 |
| AUTH-02 | HTTP Basic 認証 | [○][gauth] | [○][nauth_basic] | [○][hauth] | [○][ebasic] | [○][caa] | [○][tmi] | [○][abasic] | × | パスワード形式は製品別 |
| AUTH-03 | JWT 署名の検証 | [○][gauth] | [×][njwt] | [○][h-jwt-verify] | [○][ejwt] | [×][cjwt] | [×][tjw] | [○][aauth] | × | HAProxy は jwt_verify で署名を照合。NGINX と Traefik の該当機能は商用 |
| AUTH-04 | リモート JWKS から検証鍵を取得 | [○][gauth] | [×][njwt] | × | [○][ejwt] | [×][cjwt] | [×][tjw] | [○][aoid] | × | キャッシュの期限と取得先を指定 |
| AUTH-05 | 検証済み JWT の情報を上流ヘッダーに反映 | [○][gauth] | [×][njwt] | [○][hrole] | [○][ejwt] | × | [×][tjw] | [○][aoid] | × | 検証済みのクレームやユーザー情報を転送。形式は製品別 |
| AUTH-06 | 外部 HTTP 認証サービスに判断を委譲 | [○][gauth] | [○][nauth_request] | × | [○][echo] | [○][cfa] | [○][tfr] | [○][areq] | × | auth_request・ForwardAuth・ext_authz 等 |
| AUTH-07 | 経路とメソッド別に認証済みのロールを照合 | [○][gapi] | × | [○][h-acl] | [○][eacl] | × | × | [○][aad] | × | GateAegis は検証済みの認証出力を参照 |
| AUTH-08 | 期限付き署名 URL を検査 | [○][gauth] | [○][nsecure_link] | × | × | × | × | × | × | 署名方式は製品別。相互互換ではない |
| AUTH-09 | CORS の制御 | [○][gconf-L1027] | [○][nheaders] | [○][h-set-header] | [○][ecors] | [○][cheaders] | [○][thd] | [○][acors] | × | ヘッダーと OPTIONS の設定による構成も含む |
| AUTH-10 | 名前解決した上流 IP に接続前の CIDR 制限を適用 | [○][gssrf] | × | × | × | × | × | × | × | 許可した宛先への接続を固定。受信 ACL とは別 |
| AUTH-11 | 専用機能による API キー認証 | [×][gauth] | × | × | [○][eapi] | × | [×][tapi] | [○][akey] | × | 固定文字列に一致するルートだけでは対象外 |
| AUTH-12 | ブラウザーの OAuth 2.0 認可コードフロー | [×][gauth] | × | × | [○][eoauth] | × | × | [○][aoid] | × | JWT 検証のみや外部認証委譲は除外 |
| AUTH-13 | HTTP Digest 認証 | [×][gauth] | × | × | × | × | [○][tmi] | × | × | Basic と別の認証方式 |
| AUTH-14 | リクエスト本文を指定した JSON Schema で検証 | [×][gconf] | × | × | × | × | × | [○][ajs] | × | GateAegis の推論向け JSON 検査は汎用スキーマ検証の対象外 |
| AUTH-15 | 専用の Open Policy Agent 連携 | [×][gconf] | × | × | × | × | × | [○][aout] | × | 独自コードや汎用認証委譲は除外 |
| AUTH-16 | 認証サービスの成功時に指定ヘッダーだけを上流へ渡す | [○][gauth] | [○][nauth_request] | × | [○][echo] | [○][cfa] | [○][tfr] | [○][areq] | × | 認証応答を利用した主体・テナント情報の連携 |

[目次に戻る](#分野別の目次)

<a id="ai"></a>

## AI　推論 API・テナント・予算

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| AI-01 | OpenAI Chat Completions の本文を解釈 | [○][ginf] | × | × | [○][eai] | × | × | [○][aai] | × | GateAegis はテキスト中心。Envoy の AI Protocol Manager はアルファ |
| AI-02 | OpenAI Responses の本文を解釈 | [○][ginf] | × | × | [○][eai] | × | × | [○][aai] | × | OpenAI Responses の API 固有の入力を認識 |
| AI-03 | Anthropic Messages の本文を解釈 | [○][ginf] | × | × | [○][eai] | × | × | [○][aai] | × | 単純なバイト転送は対象外 |
| AI-04 | Embeddings の入力を解釈 | [○][ginf] | × | × | × | × | × | [○][aai] | × | GateAegis は文字列・文字列配列。ストリーム不可 |
| AI-05 | 異なる推論 API 形式の相互変換 | [×][ginf] | × | × | [○][eai] | × | × | [○][aai] | × | Chat Completions と Messages 等。全形式の相互互換は不要 |
| AI-06 | Gemini 固有の API 形式を解釈 | [×][ginf] | × | × | [○][eai] | × | × | [○][aai] | × | Envoy はアルファの AI フィルター。汎用 HTTP 転送は除外 |
| AI-07 | MCP の JSON-RPC 呼び出しを解釈 | [×][ginf] | × | × | [○][emcp] | × | × | × | × | 汎用 HTTP や SSE だけの中継を除く |
| AI-08 | 認証結果に基づくテナント別モデル許可リスト | [○][ginf] | × | × | × | × | × | × | × | ルートとテナントの両方で許可 |
| AI-09 | 入力トークン数を推定して上限判定 | [○][ginf] | × | × | × | × | × | × | × | 既定は概算。実モデルの分割結果とは差が出る |
| AI-10 | 外部トークナイザーへ計数を委譲 | [○][ginf] | × | × | × | × | × | × | × | 計数サービスは別途用意 |
| AI-11 | クライアント指定の最大出力量を制限 | [○][ginf] | × | × | × | × | × | [○][aai] | × | GateAegis は超過を拒否、APISIX は値の強制上書き可 |
| AI-12 | 複数の生成候補を合算して出力枠を予約 | [○][ginf] | × | × | × | × | × | × | × | 候補数 n と最大出力の積も検査 |
| AI-13 | トークン消費量の期間上限 | [○][ginf] | × | × | × | × | × | [○][aair] | × | GateAegis は日次予算。APISIX は時間窓の制限 |
| AI-14 | 入力・出力単価に基づく費用の事前予約と精算 | [○][ginf] | × | × | × | × | × | × | × | 実績不明・未送信・実測を区別 |
| AI-15 | 複数プロセスで予約・精算台帳を共有 | [○][ginf] | × | × | × | × | × | × | × | 共有ファイルまたは外部 quota_service |
| AI-16 | テナント間で受付順を調整する推論専用キュー | [○][ginf] | × | × | × | × | × | × | × | 同時実行数・待機数・待機期限を設定 |
| AI-17 | 初回出力・生成中の進捗・総時間を個別に制限 | [○][ginf] | × | × | × | × | × | × | × | 一般の HTTP アイドル期限と区別 |
| AI-18 | 切断時に要求 ID で外部へ生成停止を依頼 | [○][ginf] | × | × | × | × | × | × | × | 対応するエンジンとキャンセルサービスが必要 |
| AI-19 | 推論の usage から入出力トークンを抽出 | [○][ginf] | × | × | [○][eai] | × | × | [○][aai] | × | 抽出可否はプロバイダーと応答形式に依存 |
| AI-20 | 生成の最初の出力までの時間を観測 | [○][ginf] | × | × | × | × | × | [○][aai] | × | TTFT。何を出力と数えるかは製品別 |
| AI-21 | 初回テキストと初回ツール出力を別々に計測 | [○][ginf] | × | × | × | × | × | × | × | SSE の空イベントを除外 |
| AI-22 | 生成中の出力間隔とトークン単位の推定時間 | [○][ginf] | × | × | × | × | × | × | × | TPOT・ITL。途中の累計値がなければ ITL 標本なし |
| AI-23 | プロンプト完全一致で推論応答をキャッシュ | [×][ginf] | × | × | × | × | × | [○][aaic] | × | 通常の GET キャッシュとは別 |
| AI-24 | 意味の近いプロンプトで応答を再利用 | [×][ginf] | × | × | × | × | × | [○][aaic] | × | 埋め込み・ベクトル検索を利用 |
| AI-25 | プロンプト専用の許可・拒否パターン | [×][ginf] | × | × | × | × | × | [○][aaip] | × | Aegis Guard は設定の検査 |
| AI-26 | プロンプトのテンプレート展開 | [×][ginf] | × | × | × | × | × | [○][aagg] | × | 上流アプリの機能は除外 |
| AI-27 | 検索結果を入力に足す RAG 連携 | [×][ginf] | × | × | × | × | × | [○][aairag] | × | APISIX では検索インデックスを別途用意 |

[目次に戻る](#分野別の目次)

<a id="work"></a>

## WORK　推論ワーカーの選択・比較試験

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| WORK-01 | 複数のモデル提供先から選択する推論専用ルーティング | [○][gir] | × | × | × | × | × | [○][aaim] | × | GateAegis は同一モデル、APISIX はプロバイダー選択も可 |
| WORK-02 | vLLM の処理中・待機中・KV 使用率を収集 | [○][gir] | × | × | × | × | × | × | × | モデルとワーカーを区別して非同期取得 |
| WORK-03 | 送信先を変えずに推論候補の差を観測 | [○][gir] | × | × | × | × | × | × | × | observe。P2C と候補を比較 |
| WORK-04 | 指標の欠測・期限切れ時に P2C へ切り替え | [○][gir] | × | × | × | × | × | × | × | ワーカー交代とモデル変更も考慮 |
| WORK-05 | 指標更新前の直近の割り当て・解放を反映 | [○][gir] | × | × | × | × | × | × | × | 要求の集中時に同じワーカーへの偏りを低減 |
| WORK-06 | 入力処理と生成速度から終了時刻を推定して選択 | [○][gir] | × | × | × | × | × | × | × | estimated_time。prefill と decode を別々に更新 |
| WORK-07 | テナント別の KV 再利用見込みを選択に反映 | [○][gir] | × | × | × | × | × | × | × | 任意の KV 所在情報。入力予算は全量で計算 |
| WORK-08 | 負荷制御方式と旧・新版を模擬 SSE で比較 | [○][gir] | × | × | × | × | × | × | × | inference_bench・inference_compare。模擬負荷と実 GPU 計測を区別 |
| WORK-09 | 推論配備ファイルのハッシュ照合 | [○][gins] | × | × | × | × | × | × | × | inference_manifest。配備先のモデル関連ファイルを照合 |
| WORK-10 | ワーカー交代と指標の停止・復旧を模擬試験 | [○][gir] | × | × | × | × | × | × | × | inference_recovery_smoke。試験用ワーカーを利用 |

[目次に戻る](#分野別の目次)

<a id="site"></a>

## SITE　ローカル HTTPS・端末・テナント運用

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| SITE-01 | ローカル CA で HTTPS サイトを作成 | [○][gsite] | × | × | × | [○][cauto] | × | × | × | site init・create。独自の CA を使う内部サイト向け |
| SITE-02 | オフラインの設定フォームと JSON 取り込み | [○][gsite] | × | × | × | × | × | × | × | site wizard・import。静的・上流・SPA と API を構成 |
| SITE-03 | 既存 CA 鍵の暗号化と発行 CA の更新 | [○][gsite] | × | × | × | × | × | × | × | site protect・renew-issuer。発行 CA の更新は元のオフラインルートを使用 |
| SITE-04 | 内部 CA でサイト証明書を自動更新 | [○][gsite] | × | × | × | [○][cauto] | × | × | × | site serve。手動の renew と status も利用可 |
| SITE-05 | 端末ごとに PKCS#12 を発行・失効 | [○][gsite] | × | × | × | × | × | × | × | site client・revoke。管理下の serve が反映 |
| SITE-06 | 短時間有効な QR で端末に CA と ID を配布 | [○][gsite] | × | × | × | × | × | × | × | site qr・receive・receiver。信頼済み HTTPS が前提 |
| SITE-07 | 管理サイトを停止して設定を保管 | [○][gsite] | × | × | × | × | × | × | × | site retire。サイトデータは保持 |
| SITE-08 | 顧客とサイトごとに CA・世代を分離 | [○][gten] | × | × | × | × | × | × | × | site tenant init・register・owners・create・list・status |
| SITE-09 | 顧客サイトへの閲覧・運用権を発行して失効 | [○][gten] | × | × | × | × | × | × | × | tenant grant・revoke-grant。OS 管理者がストアを保護 |
| SITE-10 | 顧客単位でファイル公開・起動・廃止 | [○][gten] | × | × | × | × | × | × | × | tenant publish・serve・retire。renew・client・revoke も顧客単位で実行 |
| SITE-11 | OpenAPI 操作とルートのメソッド認可を照合 | [○][ginspect] | × | × | × | × | × | × | × | site inspect-api。ローカルの仕様書を使用 |

[目次に戻る](#分野別の目次)

<a id="pol"></a>

## POL　設定ポリシーと署名

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| POL-01 | 通常設定とは別の要件で実効ルートを事前検査 | [○][gguard] | × | × | × | × | × | × | × | Aegis Guard。ホストとパスを指定し認証・暗号・ACL 等を判定 |
| POL-02 | 保護要件違反の報告だけを行うモード | [○][gguard] | × | × | × | × | × | × | × | observe。違反・判定不能を記録 |
| POL-03 | 保護要件を満たさない更新を拒否し直前の世代を維持 | [○][gguard] | × | × | × | × | × | × | × | enforce。実行時のリクエスト遮断とは別 |
| POL-04 | 用途別の設定と独立ポリシーを一緒に生成 | [○][gpreset] | × | × | × | × | × | × | × | preset list・show・generate。Web、API、社内、推論、厳格の 5 種 |
| POL-05 | プリセット適合性検査と機密を伏せた差分 | [○][gpreset] | × | × | × | × | × | × | × | preset check・diff |
| POL-06 | 保護ポリシーを署名し反映前に検証 | [○][gpol] | × | × | × | × | × | × | × | policy keygen・public-key・sign・verify |
| POL-07 | 署名ポリシーの巻き戻しを永続状態で拒否 | [○][gpol] | × | × | × | × | × | × | × | policy init-state。リビジョン下限を維持 |
| POL-08 | ポリシー署名者の信頼鍵追加・失効・一覧 | [○][gpol] | × | × | × | × | × | × | × | policy trust init・add・revoke・list |

[目次に戻る](#分野別の目次)

<a id="fleet"></a>

## FLEET　複数ノードへの段階配布

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| FLEET-01 | 設定をカナリアと後続バッチに分けて配布 | [○][gfl] | × | × | × | × | × | × | × | fleet deploy。共有ストアと常駐 watcher が必要 |
| FLEET-02 | ノード単位に正常期間とプローブ応答を検証 | [○][gfl] | × | × | × | × | × | × | × | fleet watch。ループバックの /healthz・Host・本文指定 |
| FLEET-03 | 配布設定・実行中の世代・起動インスタンスの照合 | [○][gfi] | × | × | × | × | × | × | × | 単一 TOML が対象。ディスク上のファイルだけでは判定しない |
| FLEET-04 | 確定後もノードの稼働設定を再観測 | [○][gfi] | × | × | × | × | × | × | × | 変化がなくても観測終了後に時刻付き記録を更新 |
| FLEET-05 | 監視停止や時計ずれを配布の判断に反映 | [○][gfi] | × | × | × | × | × | × | × | fleet status。正常観察秒数＋5 秒（既定 7 秒）で失効。管理側より 1 秒超進んだ時刻も受理しない |
| FLEET-06 | 先行ノードが後から異常になったら後続配布を停止 | [○][gfl] | × | × | × | × | × | × | × | 次の指示前・待機中・最終確定前にも再確認 |
| FLEET-07 | 整合性を確認できる場合に発行済みの版を自動切り戻し | [○][gfl] | × | × | × | × | × | × | × | 準備状態の悪化を観測した場合。確定後の常時自動復旧は含まない |
| FLEET-08 | 確認不能時は後続配布と自動切り戻しの両方を保留 | [○][gfi] | × | × | × | × | × | × | × | 監視復旧後に状態を確認し未完了の版は fleet rollback |
| FLEET-09 | 次版開始前に継続ノードの受領期限を照合 | [○][gfi] | × | × | × | × | × | × | × | 時計同期と watcher の更新が必要。旧形式の例外では生存を証明できない |
| FLEET-10 | 署名ポリシーの期待値を配布計画に固定 | [○][gfl] | × | × | × | × | × | × | × | 世代とポリシーを確認して反映・切り戻し |

[目次に戻る](#分野別の目次)

<a id="ops"></a>

## OPS　単体運用・管理 API・設定検査

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| OPS-01 | TOML による宣言的な設定 | [○][gconf-L58] | × | × | × | × | [○][tguide] | × | [×][p-config] | 構成ファイルの形式。Traefik は YAML 等も利用可。Pingora のサーバー設定は YAML |
| OPS-02 | 設定の分割読み込み | [○][gconf-L58] | [○][ncore] | × | × | [○][caddr] | × | × | × | include や import。GateAegis にはファイル数・合計サイズの上限 |
| OPS-03 | 起動前の設定検査コマンド | [○][gcli] | [○][ncmd] | [○][hmg] | [○][ecli] | [○][ccmd] | × | [○][apcli] | [○][p-check] | check。構文のみと事前検査を区別。Pingora は --test で起動前検査。公式ガイドでは開発中 |
| OPS-04 | コマンドラインでプロセスを起動 | [○][gcli] | [○][ncmd] | [○][hmg] | [○][ecli] | [○][ccmd] | [○][tguide] | [○][apcli] | [○][p-start] | run。CLI から指定した設定を使って起動。Pingora は組み込んだアプリの実行ファイルに --conf を渡す |
| OPS-05 | サービスを止めずに設定を反映 | [○][gr-L7] | [○][nctl] | [○][hmg] | [○][ere] | [○][capi] | [○][tdyn] | [○][apcli] | [○][p-upgrade] | reload。プロセス交代・動的設定も含む。リスナーのバインド構成などは再起動が必要 |
| OPS-06 | Unix SIGHUP で設定を再読み込み | [○][gr-L7] | [○][nctl] | × | × | [×][ccmd] | × | × | [×][p-start] | GateAegis は管理 API も可。Caddy の再読み込みシグナルは SIGUSR1。Pingora は SIGQUIT と --upgrade を使うプロセス交代 |
| OPS-07 | 公開経路と分離できる管理インターフェース | [○][gadm] | × | [○][hmg] | [○][eadmin] | [○][capi] | [○][tdash] | [○][aadm] | × | 読み取り専用の API も含む。操作範囲は異なる |
| OPS-08 | Unix ソケットで管理 API または管理コマンドを提供 | [○][gadm] | × | [○][hmg] | [○][ebind] | [○][capi] | × | × | × | ローカル IPC |
| OPS-09 | Windows 名前付きパイプによる管理 | [○][gadm] | × | × | × | × | × | × | × | ローカル専用 |
| OPS-10 | ループバック管理用トークンの自動発行 | [○][gadm] | × | × | × | × | × | × | × | トークンファイルと管理 API の組み合わせ |
| OPS-11 | 稼働インスタンス・世代・設定を条件に再読み込み | [○][gfi] | × | × | × | × | × | × | × | 期待値と異なれば拒否。配布時も利用 |
| OPS-12 | systemd の待受 FD 引き継ぎ | [○][gr] | × | × | × | × | × | × | [×][p-systemd] | LISTEN_PID・LISTEN_FDS・LISTEN_FDNAMES。サービスとしての起動のみは除外 |
| OPS-13 | アイドル後のアロケータページ回収を要求 | [○][gidle] | × | × | × | × | × | × | × | idle-trim は実験的で Linux glibc のスタンドアロンのみ |
| OPS-14 | 仮想リクエストのルート・設定をオフラインで説明 | [○][gci] | × | × | × | × | × | × | × | explain request。上流・実ファイル・プラグインへのアクセスなし |
| OPS-15 | 新旧設定の静的差分と JSONL リプレイ | [○][gci] | × | × | × | × | × | × | × | config diff。経路・保護設定と期待値を比較 |
| OPS-16 | プロキシを観測・管理する付属 Web 画面 | [×][gadm] | × | [○][h-stats-enable] | [○][eadmin] | × | [○][tdash] | [○][aadmin] | × | HAProxy 統計・Envoy Admin HTML・Traefik と APISIX の Dashboard。初期設定フォームは除外 |
| OPS-17 | 実行中の接続を待って終了・交代 | [○][gr] | [○][nctl] | [○][hmg] | [○][erestart] | [○][copt] | [○][tent] | × | [○][p-upgrade] | グレースフル終了。待てる時間は設定・プロトコル次第 |
| OPS-18 | バージョン・ビルドの照会 | [○][gcli] | [○][ncmd] | [○][hmg] | [○][ecli] | [○][ccmd] | [○][tver] | [○][apcli] | × | GateAegis は version で使用プロバイダーも確認 |

[目次に戻る](#分野別の目次)

<a id="mig"></a>

## MIG　NGINX からの移行

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| MIG-01 | nginx.conf の HTTP 設定を別形式に変換 | [○][gmig] | × | × | × | × | × | × | × | migrate nginx。未対応箇所は行番号付き診断。全設定の互換性は保証しない |
| MIG-02 | stream ブロックの TCP・UDP 設定を変換 | [○][gmig] | × | × | × | × | × | × | × | 対応範囲の指示だけを変換 |
| MIG-03 | FastCGI・uWSGI・SCGI・Memcached 設定の移行 | [○][gr] | × | × | × | × | × | × | × | 個別の指示と暗黙の既定値に差 |
| MIG-04 | 移行時に厳格モードで出力を抑止 | [○][gci] | × | × | × | × | × | × | × | migrate nginx --strict。意味を保存できない変換の出力を抑止 |
| MIG-05 | 移行前の保護設定・ポリシーと候補を比較 | [○][gmsec] | × | × | × | × | × | × | × | 信頼できる移行前ベースラインを別途指定 |
| MIG-06 | 変換先の再検査とリプレイによる動作確認 | [○][gci] | × | × | × | × | × | × | × | migrate verify-nginx。実応答の比較は compare-nginx |
| MIG-07 | nginx と候補の実応答・転送先を照合 | [○][gpar] | × | × | × | × | × | × | × | migrate compare-nginx。宣言した期待値で判定 |
| MIG-08 | 静的・API・PHP の移行リハーサル | [○][greh] | × | × | × | × | × | × | × | サンプルと operations_rehearsal。切替・切り戻しを検証 |

[目次に戻る](#分野別の目次)

<a id="obs"></a>

## OBS　ログ・メトリクス・トレース

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| OBS-01 | アクセスログ形式を選択 | [○][gaccess] | [○][nlog] | [○][h-log] | [○][elog] | [○][clog] | [○][tlog] | [○][aapp] | [×][p-logs] | GateAegis はルート別・出力フィルターにも対応。Pingora のアクセスログは logging フックで実装 |
| OBS-02 | ファイルまたは非同期経路へアクセスログを出力 | [○][gaccess] | [○][nlog] | [○][h-log] | [○][elog] | [○][clog] | [○][tlog] | [○][alogf] | [×][p-logs] | GateAegis の async_file は過負荷時の破棄を明示 |
| OBS-03 | TCP ストリームのアクセスログ | [○][gst] | [○][nstreamlog] | [○][h-log] | [○][etcp] | × | × | [○][aapp] | × | GateAegis は構造化 JSON |
| OBS-04 | ログの機密項目を伏せる・記録対象から外す | [○][gslog] | [○][nlog] | [○][h-log] | [○][elog] | [○][clog] | [○][tlog] | [○][aapp] | × | 形式の明示指定も含む。GateAegis はパスのマスクを設定可能 |
| OBS-05 | セキュリティイベント専用の JSON Lines ログ | [○][gslog] | × | × | × | × | × | × | × | アクセスログ・管理監査と保存先を分離 |
| OBS-06 | 稼働中の状態・統計・設定のいずれかを照会 | [○][gcli] | [○][nstub_status] | [○][hmg] | [○][eadmin] | [○][capi] | [○][tdash] | [○][astat] | [○][p-metrics] | status。取得できる項目は製品別 |
| OBS-07 | Prometheus 形式のメトリクスを直接公開 | [○][gmetrics] | [×][ngexp] | [○][hprom] | [○][eadmin] | [○][cm] | [○][tmet] | [○][apro] | [○][p-metrics] | NGINX OSS の公式 exporter は別プロセス |
| OBS-08 | キャッシュのバイトヒット率とヘッダー準備時間を計測 | [○][gmetrics] | × | × | × | × | × | × | × | 圧縮時のバイトヒット率は推計 |
| OBS-09 | 鍵交換を古典・ハイブリッド・耐量子に分類して集計 | [○][gmetrics] | × | × | × | × | × | × | × | PQC 運用メトリクス |
| OBS-10 | OpenTelemetry にトレースを送信 | [○][gtel] | [○][notel] | [○][httpoor] | [○][etrace] | [○][ctrace] | [○][ttr] | [○][atr] | [×][p-trace] | GateAegis は OTLP/HTTP JSON。HAProxy は公式 OTel フィルターのビルドが必要。Pingora の公式連携で確認した送信先は Jaeger |
| OBS-11 | トレースコンテキストを伝播 | [○][gtel] | [○][notel] | [○][httpoor] | [○][etrace] | [○][ctrace] | [○][ttr] | [○][atr] | × | GateAegis は W3C TraceContext |

[目次に戻る](#分野別の目次)

<a id="audit"></a>

## AUDIT　管理監査・保管・外部配送

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| AUDIT-01 | 管理操作の実行前と完了を関連付けて監査 | [○][gslog] | × | × | × | × | × | × | × | 記録できない場合の変更拒否を含む |
| AUDIT-02 | 監査履歴の連続性と署名付きチェックポイントを検証 | [○][gaud] | × | × | × | × | × | × | × | verify-audit。独立チェックポイントを併用 |
| AUDIT-03 | 監査ジャーナルの初期化・検査・ローテーション | [○][gaud] | × | × | × | × | × | × | × | audit initialize・inspect。サイズ・経過時間で区間を封印 |
| AUDIT-04 | 監査鍵の切り替えと独立チェックポイントの出力 | [○][gaud] | × | × | × | × | × | × | × | audit rotate-key・export-checkpoint |
| AUDIT-05 | 封印区間の検証付き保管とバックアップ | [○][gaud] | × | × | × | × | × | × | × | audit archive・backup |
| AUDIT-06 | 監査履歴の復元とチェックポイントの復旧 | [○][gaud] | × | × | × | × | × | × | × | audit restore・reconcile-checkpoint |
| AUDIT-07 | 封印を検証し独立ストレージへ監査履歴を配送 | [○][gdel] | × | × | × | × | × | × | × | audit deliver。別プロセスで定期実行 |
| AUDIT-08 | 管理監査を項目限定で HTTPS の SIEM へ配送 | [○][gdel] | × | × | × | × | × | × | × | 汎用アクセスログの転送は除外 |
| AUDIT-09 | 監査配送の進捗を永続化し異常を webhook に通知 | [○][gdel] | × | × | × | × | × | × | × | audit delivery-status。再試行と復旧状態を確認 |

[目次に戻る](#分野別の目次)

<a id="k8s"></a>

## K8S　Kubernetes・動的構成

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| K8S-01 | Gateway API の HTTPRoute を反映する公式連携 | [○][gk] | [○][ngw] | [○][hroute] | [○][egwi] | [○][cgw] | [○][trg] | [○][akg] | × | GateAegis は別途 Python operator。ほかに NGINX Gateway Fabric・HAProxy Unified Gateway・Envoy Gateway 等を含む |
| K8S-02 | HTTPRoute の生成物を検証してローカル設定へ反映 | [○][gpubk] | × | × | × | × | × | × | × | ConfigMap を基に publisher が再読み込み。状態表示だけでは反映を証明しない |
| K8S-03 | 従来の Kubernetes Ingress リソースを監視 | [×][gk] | [○][ninc] | [○][hing] | × | [○][ck] | [○][ting] | [○][aing] | × | Caddy は開発中。独立した別プロジェクトの Contour は除外 |
| K8S-04 | Docker ラベルを直接監視して経路を更新 | [×][gk] | × | × | × | × | [○][tdock] | × | × | 外部ツールで設定ファイルを生成する方式は除外 |
| K8S-05 | xDS v3 の SotW ADS を購読し ACK・NACK | [○][gk] | × | × | [○][exds] | × | × | × | × | GateAegis は LDS・RDS・CDS・EDS の限定的な購読 |
| K8S-06 | EDS の上流エンドポイントを反映 | [○][gpubk] | × | × | [○][exds] | × | × | × | × | 適用は TLS 必須。ほかのリソースは限定的な購読に留まる |
| K8S-07 | Delta xDS・Delta ADS | [×][gk] | × | × | [○][exds] | × | × | × | × | GateAegis operator は SotW のみ |
| K8S-08 | Gateway API の TLSRoute で TLS を振り分け | [×][gk] | [○][ngw] | [○][htlsr] | [○][epass] | [○][cgw] | [○][trg] | [○][akg] | × | 実験的 CRD を含む。GateAegis operator は限定された HTTPRoute のみ |

[目次に戻る](#分野別の目次)

<a id="ext"></a>

## EXT　拡張・組み込み・配布

| ID | 機能・条件 | GateAegis | NGINX | HAProxy | Envoy | Caddy | Traefik | APISIX | Pingora | 補足・設定例 |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---|
| EXT-01 | Rust のライブラリとしてプロキシを組み込む | [○][gr] | × | × | × | × | × | × | [○][p-overview] | ServerBuilder。CLI を子プロセスにせず利用。Pingora は Rust のプロキシフレームワーク |
| EXT-02 | 要求・応答処理のプログラム拡張 | [○][ghand] | [○][nl7] | [○][h-lua-load] | [○][eext] | [○][cext] | [○][tplug] | [○][asls] | [○][p-hooks] | GateAegis は型付き Rust フック。言語、実行位置、API は異なる |
| EXT-03 | Rust から負荷分散器とキャッシュストアを差し替える | [○][gr-L7] | × | × | × | × | × | × | [○][p-selection] | LoadBalancer・CacheStorage を注入。Pingora は BackendSelection と Storage を実装して差し替え |
| EXT-04 | HTTP の WebAssembly プラグイン実行 | [○][gwasm] | × | × | [○][esessionw] | × | [○][tplug] | [○][awasm] | × | GateAegis は wasmi。Traefik は実験的。ABI は製品別 |
| EXT-05 | TCP ストリームの WASM フック | [○][gwasm] | × | × | [○][ewasm2] | × | × | × | × | GateAegis は接続開始・終了に対応し UDP では拒否 |
| EXT-06 | WASM の命令燃料・線形メモリ・並列数をまとめて制限 | [○][gwasm] | × | × | × | × | × | × | × | 権限と失敗時の扱いも設定 |
| EXT-07 | 署名済み WASM の導入・再検証・版の切り戻し | [○][gwasm] | × | × | × | × | × | × | × | plugin install・verify・version・rollback |
| EXT-08 | プラグイン署名の信頼鍵を管理 | [○][gwasm] | × | × | × | × | × | × | × | plugin trust add・remove・list。ポリシー鍵とは別 |
| EXT-09 | 付属 Rust SDK で WASM ゲストを実装 | [○][gwasm] | × | × | × | × | × | × | × | gateaegis-wasm-sdk。no_std |
| EXT-10 | Lua コードをプロキシ内で実行 | [×][gwasm] | × | [○][h-lua-load] | [○][elui] | × | × | [○][asls] | × | OpenResty は NGINX 本体と別製品 |
| EXT-11 | JavaScript による要求処理の拡張 | [×][gwasm] | [○][nasi] | × | × | × | × | × | × | NGINX の公式 njs モジュール |
| EXT-12 | pip で CLI と Python 組み込み API を一緒に導入 | [○][gpy] | × | × | × | × | × | × | × | 既存 wheel またはソースビルド |
| EXT-13 | Python プロセス内でプロキシを起動しフックを実行 | [○][gpy] | × | × | × | × | × | × | × | 本文転送は Rust コア |
| EXT-14 | ネイティブ暗号の依存除外を CI で検査 | [○][gsec] | × | × | × | × | × | × | × | Policy B。対応ネイティブターゲット限定 |
| EXT-15 | セキュリティ要件と個別テストを対応付けた OS 別レポート | [○][gsec] | × | × | × | × | × | × | × | SEC 要件台帳・security_evidence。第三者認証を意味しない |
| EXT-16 | ターゲット別 CycloneDX 1.6 SBOM と配布ファイルのハッシュ | [○][grel] | × | × | × | × | × | × | × | SEC 要件台帳と security_evidence。第三者による認証は含まない |
| EXT-17 | 公開前のビルド来歴と SBOM 証明の照合 | [○][grel] | × | × | × | × | × | × | × | タグから配布するリリースの手順 |
| EXT-18 | 厳格 h2spec と複数プロトコルの混合負荷を同じ CI で実施 | [○][gciy] | × | × | × | × | × | × | × | リポジトリ内の検証手順。h2spec strict と soak_test を実行 |
| EXT-19 | 複数 OSS の共通負荷試験と HTML レポート生成 | [○][gbench] | × | × | × | × | × | × | × | benches/oss-comparison。速度やメモリの優劣は評価対象外 |
| EXT-20 | Python フックでリクエストのメタデータを参照 | [○][gpy] | × | × | × | × | × | × | × | メソッド・ホスト・正規化パス・クエリ・ルート ID・ヘッダー |

[目次に戻る](#分野別の目次)

## 更新方法

機能を変更したときは該当する行の条件・判定・根拠を一緒に更新します。ID は参照用に固定し、新しい機能には分野内で未使用の番号を付けます。リポジトリのルートで `python scripts/build_feature_map.py` を実行すると、表のデータと[アイコン](../assets/gateaegis.png)が HTML 版に埋め込まれます。`--check` で同期漏れを検出できます。

[aacl]: https://apisix.apache.org/docs/apisix/3.21/plugins/ip-restriction/
[aacl2]: https://apisix.apache.org/docs/apisix/3.21/plugins/client-control/
[aad]: https://apisix.apache.org/docs/apisix/3.21/plugins/authz-casbin/
[aadm]: https://apisix.apache.org/docs/apisix/3.21/admin-api/
[aadmin]: https://apisix.apache.org/docs/apisix/3.21/dashboard/
[aagg]: https://apisix.apache.org/docs/apisix/3.21/plugins/ai-prompt-template/
[aai]: https://apisix.apache.org/docs/apisix/3.21/plugins/ai-proxy/
[aaic]: https://apisix.apache.org/docs/apisix/3.21/plugins/ai-cache/
[aaim]: https://apisix.apache.org/docs/apisix/3.21/plugins/ai-proxy-multi/
[aaip]: https://apisix.apache.org/docs/apisix/3.21/plugins/ai-prompt-guard/
[aair]: https://apisix.apache.org/docs/apisix/3.21/plugins/ai-rate-limiting/
[aairag]: https://apisix.apache.org/docs/apisix/3.21/plugins/ai-rag/
[aapp]: https://github.com/apache/apisix/blob/3.21.0/apisix/cli/ngx_tpl.lua
[aauth]: https://apisix.apache.org/docs/apisix/3.21/plugins/jwt-auth/
[abasic]: https://apisix.apache.org/docs/apisix/3.21/plugins/basic-auth/
[acache]: https://apisix.apache.org/docs/apisix/3.21/plugins/proxy-cache/
[acb]: https://apisix.apache.org/docs/apisix/3.21/plugins/api-breaker/
[aconfig]: https://github.com/apache/apisix/blob/3.21.0/apisix/cli/config.lua
[aconn]: https://apisix.apache.org/docs/apisix/3.21/plugins/limit-conn/
[acors]: https://apisix.apache.org/docs/apisix/3.21/plugins/cors/
[acount]: https://apisix.apache.org/docs/apisix/3.21/plugins/limit-count/
[adns]: https://apisix.apache.org/docs/apisix/3.21/discovery/dns/
[ag]: https://apisix.apache.org/docs/apisix/3.21/plugins/grpc-transcode/
[agt]: https://apisix.apache.org/docs/apisix/3.21/getting-started/README/
[agw]: https://apisix.apache.org/docs/apisix/3.21/plugins/grpc-web/
[ahc]: https://apisix.apache.org/docs/apisix/3.21/tutorials/cache-api-responses/
[ahealth]: https://apisix.apache.org/docs/apisix/3.21/tutorials/health-check/
[aing]: https://apisix.apache.org/docs/ingress-controller/overview/
[ajs]: https://apisix.apache.org/docs/apisix/3.21/plugins/request-validation/
[akey]: https://apisix.apache.org/docs/apisix/3.21/plugins/key-auth/
[akg]: https://apisix.apache.org/docs/ingress-controller/concepts/gateway-api/
[alim]: https://apisix.apache.org/docs/apisix/3.21/plugins/limit-req/
[alogf]: https://apisix.apache.org/docs/apisix/3.21/plugins/file-logger/
[am]: https://apisix.apache.org/docs/apisix/3.21/plugins/proxy-mirror/
[amocking]: https://apisix.apache.org/docs/apisix/3.21/plugins/mocking/
[aoid]: https://apisix.apache.org/docs/apisix/3.21/plugins/openid-connect/
[aout]: https://apisix.apache.org/docs/apisix/3.21/plugins/opa/
[apcli]: https://github.com/apache/apisix/blob/3.21.0/apisix/cli/ops.lua
[apro]: https://apisix.apache.org/docs/apisix/3.21/plugins/prometheus/
[areal]: https://apisix.apache.org/docs/apisix/3.21/plugins/real-ip/
[ared]: https://apisix.apache.org/docs/apisix/3.21/plugins/redirect/
[areq]: https://apisix.apache.org/docs/apisix/3.21/plugins/forward-auth/
[areqr]: https://apisix.apache.org/docs/apisix/3.21/plugins/proxy-rewrite/
[arsp]: https://apisix.apache.org/docs/apisix/3.21/plugins/response-rewrite/
[asls]: https://apisix.apache.org/docs/apisix/3.21/plugins/serverless/
[asplit]: https://apisix.apache.org/docs/apisix/3.21/plugins/traffic-split/
[astat]: https://apisix.apache.org/docs/apisix/3.21/plugins/server-info/
[astream]: https://apisix.apache.org/docs/apisix/3.21/stream-proxy/
[atls]: https://apisix.apache.org/docs/apisix/3.21/tutorials/client-to-apisix-mtls/
[atr]: https://apisix.apache.org/docs/apisix/3.21/plugins/opentelemetry/
[awasm]: https://apisix.apache.org/docs/apisix/3.21/wasm/
[azip]: https://apisix.apache.org/docs/apisix/3.21/plugins/gzip/
[c3]: https://github.com/caddyserver/caddy/blob/v2.11.9/modules/caddyhttp/reverseproxy/reverseproxy.go
[caa]: https://caddyserver.com/docs/caddyfile/directives/basic_auth
[caddr]: https://caddyserver.com/docs/caddyfile/concepts
[capi]: https://caddyserver.com/docs/api
[cauto]: https://caddyserver.com/docs/automatic-https
[cbody]: https://caddyserver.com/docs/caddyfile/directives/request_body
[ccache]: https://caddyserver.com/docs/modules/http.handlers.cache
[ccmd]: https://caddyserver.com/docs/command-line
[cdi]: https://caddyserver.com/docs/caddyfile/directives
[cenc]: https://caddyserver.com/docs/caddyfile/directives/encode
[cext]: https://caddyserver.com/docs/extending-caddy
[cfa]: https://caddyserver.com/docs/caddyfile/directives/forward_auth
[cfs]: https://caddyserver.com/docs/caddyfile/directives/file_server
[cgw]: https://github.com/caddyserver/gateway
[cheaders]: https://caddyserver.com/docs/caddyfile/directives/header
[cjwt]: https://caddyserver.com/docs/modules/http.authentication.providers.jwt
[ck]: https://github.com/caddyserver/ingress
[cl4]: https://caddyserver.com/docs/modules/layer4
[clog]: https://caddyserver.com/docs/caddyfile/directives/log
[clst]: https://github.com/caddyserver/caddy/blob/v2.11.9/listeners.go
[cm]: https://caddyserver.com/docs/caddyfile/directives/metrics
[cmap]: https://caddyserver.com/docs/caddyfile/directives/map
[cmt]: https://caddyserver.com/docs/caddyfile/matchers
[copt]: https://caddyserver.com/docs/caddyfile/options
[cpr]: https://caddyserver.com/docs/caddyfile/directives/reverse_proxy
[crate]: https://caddyserver.com/docs/modules/http.handlers.rate_limit
[cset2]: https://github.com/caddyserver/caddy/blob/v2.11.9/modules/caddyhttp/fileserver/staticfiles.go
[cstat]: https://caddyserver.com/docs/caddyfile/directives/handle_path
[ctls]: https://caddyserver.com/docs/caddyfile/directives/tls
[ctrace]: https://caddyserver.com/docs/caddyfile/directives/tracing
[ctry]: https://caddyserver.com/docs/caddyfile/directives/respond
[e3]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/http/http3
[eacl]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/security/rbac_filter
[eadapt]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/adaptive_concurrency_filter
[eadmin]: https://www.envoyproxy.io/docs/envoy/v1.40.2/operations/admin
[eai]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/ai_protocol_manager_filter
[eapi]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/api_key_auth_filter
[ear]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/arch_overview
[ebasic]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/basic_auth_filter
[ebind]: https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/config/core/v3/address.proto
[ebuf]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/file_system_buffer_filter
[ecache]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/cache_filter
[ecb]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/upstream/circuit_breaking
[ecert]: https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/extensions/transport_sockets/tls/v3/common.proto
[echo]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/ext_authz_filter
[ecl]: https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/config/cluster/v3/cluster.proto
[ecli]: https://www.envoyproxy.io/docs/envoy/v1.40.2/operations/cli
[ecomp]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/compressor_filter
[econn]: https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/extensions/filters/network/http_connection_manager/v3/http_connection_manager.proto
[ecors]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/cors_filter
[ecrt]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/custom_response_filter
[edns]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/upstream/service_discovery
[eext]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/advanced/dynamic_modules
[efc]: https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/extensions/http/cache/file_system_http_cache/v3/file_system_http_cache.proto
[egrpc]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/other_protocols/grpc
[egwi]: https://gateway.envoyproxy.io/docs/tasks/traffic/http-routing/
[ehc]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/upstream/health_checking
[eheaders]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_conn_man/headers
[eja]: https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/extensions/filters/listener/tls_inspector/v3/tls_inspector.proto
[ejwt]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/jwt_authn_filter
[elbp]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/upstream/load_balancing/load_balancers
[elimit]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/bandwidth_limit_filter
[elist]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/listeners/listener_filters/tls_inspector
[elocal]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/local_rate_limit_filter
[elog]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/observability/access_logging
[elst]: https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/config/listener/v3/listener_components.proto
[elui]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/lua_filter
[emcp]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/mcp_filter
[enet]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/listeners/network_filters/network_filters
[eng]: https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/extensions/filters/network/connection_limit/v3/connection_limit.proto
[eoauth]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/oauth2_filter
[eout]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/upstream/outlier
[epass]: https://gateway.envoyproxy.io/docs/tasks/security/tls-passthrough/
[epool]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/upstream/connection_pooling
[epp]: https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/extensions/transport_sockets/proxy_protocol/v3/upstream_proxy_protocol.proto
[epp2]: https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/extensions/filters/listener/proxy_protocol/v3/proxy_protocol.proto
[epref]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/upstream/load_balancing/priority
[eproto]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/http/http_connection_management
[equeue]: https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/config/cluster/v3/circuit_breaker.proto
[er]: https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/config/route/v3/route_components.proto
[ere]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/operations/dynamic_configuration
[erestart]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/operations/hot_restart
[erl]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/rate_limit_filter
[esession]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/stateful_session_filter
[esessionw]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/wasm_filter
[esock]: https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/config/core/v3/socket_option.proto
[esrv]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/upstream/load_balancing/slow_start
[essl]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/security/ssl
[etb]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/buffer_filter
[etcp]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/listeners/network_filters/tcp_proxy_filter
[etlisten]: https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/config/listener/v3/listener.proto
[etls]: https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/extensions/transport_sockets/tls/v3/tls.proto
[etrace]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/observability/tracing
[etrans]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/grpc_json_transcoder_filter
[etune]: https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/config/core/v3/protocol.proto
[eudp]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/listeners/udp_filters/udp_proxy
[ewasm2]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/listeners/network_filters/wasm_filter
[eweb]: https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/grpc_web_filter
[ews]: https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/http/upgrades
[exds]: https://www.envoyproxy.io/docs/envoy/v1.40.2/api-docs/xds_protocol
[gac]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/acme.rs
[gaccess]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/access_log.rs
[gadapt]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/adaptive-traffic.md
[gadm]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/admin.rs
[gapi]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/api_access.rs
[gapp]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/gateway.rs
[gaud]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/audit-lifecycle_ja.md
[gauth]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/auth.rs
[gbench]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/benches/oss-comparison/README.md
[gcache]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/cache.rs
[gcfg]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/operations/configuration_ja.md
[gci]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/config-inspection_ja.md
[gciy]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/.github/workflows/ci.yml
[gcli]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis/src/main.rs
[gconf]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/config.rs
[gconf-L1027]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/config.rs#L1027
[gconf-L239]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/config.rs#L239
[gconf-L453]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/config.rs#L453
[gconf-L573]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/config.rs#L573
[gconf-L58]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/config.rs#L58
[gconf-L786]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/config.rs#L786
[gct]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/continuity.rs
[gdel]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/audit-delivery_ja.md
[gdist]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/distributed-cache.md
[gfi]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/fleet-integrity_ja.md
[gfl]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/fleet-rollout_ja.md
[gguard]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/aegis-guard_ja.md
[gh3]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-tls/src/quic_bridge.rs
[ghand]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/handler.rs
[gidle]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis/src/idle_trim.rs
[ginf]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/inference_ja.md
[gins]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/scripts/inference_manifest.py
[ginspect]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis/src/site/inspect_api.rs
[gir]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/inference-routing_ja.md
[gk]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/gateway-api-xds.md
[glb]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/lb.rs
[glb-L1]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/lb.rs#L1
[glimit]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/rate_limit.rs
[gmed]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/media.rs
[gmetrics]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/metrics.rs
[gmig]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/migrate_nginx.rs
[gmoq]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/moq.rs
[gmp4]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/mp4.rs
[gmsec]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/nginx-migration-security_ja.md
[gops]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/operations/README_ja.md
[gpar]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/nginx-parity_ja.md
[gpol]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/signed-aegis-policy_ja.md
[gpp]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/proxy_protocol.rs
[gpqc]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/pqc-operations_ja.md
[gpreset]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/aegis-presets_ja.md
[gproxy]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/proxy.rs
[gpub]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/publication.rs
[gpubk]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/gateway-publishing.md
[gpy]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/python/README_ja.md
[gr]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/README_ja.md
[gr-L7]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/README_ja.md#L7
[grc]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/receipts.rs
[greh]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/operations/rehearsal_ja.md
[grel]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/security/release-verification_ja.md
[gsec]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/security/requirements_ja.md
[gsite]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis/src/site.rs
[gslog]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/security-logging_ja.md
[gssrf]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/ssrf.rs
[gst]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/stream.rs
[gstatic]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/static_files.rs
[gtel]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/telemetry.rs
[gten]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis/src/site/tenant.rs
[gtrack]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/traffic.rs
[gup]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis/tests/upstream_h3.rs
[gwasm]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/docs/wasm-plugins.md
[gzip]: https://github.com/PyRin-c/gateaegis/blob/661518c10086f70ef62337bd8a87215838f80765/crates/gateaegis-core/src/compression.rs
[h]: https://docs.haproxy.org/3.4/configuration.html
[h-accept-proxy]: https://docs.haproxy.org/3.4/configuration.html#accept-proxy
[h-acl]: https://docs.haproxy.org/3.4/configuration.html#acl
[h-acme]: https://docs.haproxy.org/3.4/configuration.html#acme
[h-add-header]: https://docs.haproxy.org/3.4/configuration.html#add-header
[h-alpn]: https://docs.haproxy.org/3.4/configuration.html#alpn
[h-backup]: https://docs.haproxy.org/3.4/configuration.html#backup
[h-balance]: https://docs.haproxy.org/3.4/configuration.html#balance
[h-bind]: https://docs.haproxy.org/3.4/configuration.html#bind
[h-ca-file]: https://docs.haproxy.org/3.4/configuration.html#ca-file
[h-compression-algo]: https://docs.haproxy.org/3.4/configuration.html#compression%20algo
[h-cookie]: https://docs.haproxy.org/3.4/configuration.html#cookie
[h-crl-file]: https://docs.haproxy.org/3.4/configuration.html#crl-file
[h-crt]: https://docs.haproxy.org/3.4/configuration.html#crt
[h-crt-list]: https://docs.haproxy.org/3.4/configuration.html#crt-list
[h-early-hint]: https://docs.haproxy.org/3.4/configuration.html#early-hint
[h-errorfile]: https://docs.haproxy.org/3.4/configuration.html#errorfile
[h-filter]: https://docs.haproxy.org/3.4/configuration.html#filter
[h-hash-type]: https://docs.haproxy.org/3.4/configuration.html#hash-type
[h-http-reuse]: https://docs.haproxy.org/3.4/configuration.html#http-reuse
[h-jwt-verify]: https://docs.haproxy.org/3.4/configuration.html#jwt_verify
[h-log]: https://docs.haproxy.org/3.4/configuration.html#log
[h-lua-load]: https://docs.haproxy.org/3.4/configuration.html#lua-load
[h-map]: https://docs.haproxy.org/3.4/configuration.html#map
[h-maxconn]: https://docs.haproxy.org/3.4/configuration.html#maxconn
[h-maxqueue]: https://docs.haproxy.org/3.4/configuration.html#maxqueue
[h-method]: https://docs.haproxy.org/3.4/configuration.html#method
[h-mode]: https://docs.haproxy.org/3.4/configuration.html#mode
[h-observe]: https://docs.haproxy.org/3.4/configuration.html#observe
[h-ocsp-update]: https://docs.haproxy.org/3.4/configuration.html#ocsp-update
[h-option-forwardfor]: https://docs.haproxy.org/3.4/configuration.html#option%20forwardfor
[h-option-httpchk]: https://docs.haproxy.org/3.4/configuration.html#option%20httpchk
[h-option-tcpka]: https://docs.haproxy.org/3.4/configuration.html#option%20tcpka
[h-path]: https://docs.haproxy.org/3.4/configuration.html#path
[h-peers]: https://docs.haproxy.org/3.4/configuration.html#peers
[h-quic-cc-algo]: https://docs.haproxy.org/3.4/configuration.html#quic-cc-algo
[h-redirect]: https://docs.haproxy.org/3.4/configuration.html#redirect
[h-replace-header]: https://docs.haproxy.org/3.4/configuration.html#replace-header
[h-req-hdr]: https://docs.haproxy.org/3.4/configuration.html#req.hdr
[h-req-ssl-alpn]: https://docs.haproxy.org/3.4/configuration.html#req.ssl_alpn
[h-req-ssl-sni]: https://docs.haproxy.org/3.4/configuration.html#req.ssl_sni
[h-retry-on]: https://docs.haproxy.org/3.4/configuration.html#retry-on
[h-return]: https://docs.haproxy.org/3.4/configuration.html#return
[h-send-proxy-v2]: https://docs.haproxy.org/3.4/configuration.html#send-proxy-v2
[h-server-template]: https://docs.haproxy.org/3.4/configuration.html#server-template
[h-set-header]: https://docs.haproxy.org/3.4/configuration.html#set-header
[h-set-path]: https://docs.haproxy.org/3.4/configuration.html#set-path
[h-set-priority-class]: https://docs.haproxy.org/3.4/configuration.html#set-priority-class
[h-slowstart]: https://docs.haproxy.org/3.4/configuration.html#slowstart
[h-src]: https://docs.haproxy.org/3.4/configuration.html#src
[h-ssl-min-ver]: https://docs.haproxy.org/3.4/configuration.html#ssl-min-ver
[h-stats-enable]: https://docs.haproxy.org/3.4/configuration.html#stats%20enable
[h-stick-table]: https://docs.haproxy.org/3.4/configuration.html#stick-table
[h-strict-sni]: https://docs.haproxy.org/3.4/configuration.html#strict-sni
[h-timeout-client]: https://docs.haproxy.org/3.4/configuration.html#timeout%20client
[h-timeout-http-request]: https://docs.haproxy.org/3.4/configuration.html#timeout%20http-request
[h-timeout-server]: https://docs.haproxy.org/3.4/configuration.html#timeout%20server
[h-tune-h2-max-concurrent-streams]: https://docs.haproxy.org/3.4/configuration.html#tune.h2.max-concurrent-streams
[h-tune-h2-max-frame-size]: https://docs.haproxy.org/3.4/configuration.html#tune.h2.max-frame-size
[h-verifyhost]: https://docs.haproxy.org/3.4/configuration.html#verifyhost
[h-wait-for-body]: https://docs.haproxy.org/3.4/configuration.html#wait-for-body
[h34]: https://www.haproxy.com/blog/announcing-haproxy-3-3
[hauth]: https://www.haproxy.com/documentation/haproxy-configuration-tutorials/security/authentication/basic-authentication/
[hdoc]: https://www.haproxy.com/documentation/haproxy-configuration-tutorials/protocol-support/http/
[hfast]: https://www.haproxy.com/documentation/haproxy-configuration-tutorials/protocol-support/fastcgi/
[hgrpc]: https://www.haproxy.com/documentation/haproxy-configuration-tutorials/protocol-support/grpc/
[hing]: https://www.haproxy.com/documentation/kubernetes-ingress/
[hmg]: https://docs.haproxy.org/3.4/management.html
[hpq]: https://www.haproxy.com/blog/how-to-enable-post-quantum-cryptography-and-tls-termination-with-haproxy
[hprom]: https://www.haproxy.com/documentation/haproxy-configuration-tutorials/alerts-and-monitoring/prometheus/
[hrole]: https://www.haproxy.com/documentation/haproxy-configuration-tutorials/security/authentication/oauth-authorization/
[hroute]: https://www.haproxy.com/documentation/haproxy-unified-gateway/usage/routes/httproute/
[hrr]: https://www.haproxy.com/blog/haproxy-is-not-affected-by-the-http-2-rapid-reset-attack-cve-2023-44487
[htlsr]: https://www.haproxy.com/documentation/haproxy-unified-gateway/usage/routes/tlsroute/
[htr]: https://www.haproxy.com/documentation/haproxy-configuration-tutorials/performance/caching/
[httpoor]: https://github.com/haproxytech/haproxy-opentelemetry
[hws]: https://www.haproxy.com/documentation/haproxy-configuration-tutorials/protocol-support/websocket/
[n]: https://nginx.org/en/docs/
[n3]: https://nginx.org/en/docs/http/ngx_http_v3_module.html
[nac]: https://nginx.org/en/docs/http/ngx_http_acme_module.html
[naccess]: https://nginx.org/en/docs/http/ngx_http_access_module.html
[nad]: https://nginx.org/en/docs/http/ngx_http_api_module.html
[nasi]: https://nginx.org/en/docs/http/ngx_http_js_module.html
[nauth_basic]: https://nginx.org/en/docs/http/ngx_http_auth_basic_module.html
[nauth_request]: https://nginx.org/en/docs/http/ngx_http_auth_request_module.html
[nautoindex]: https://nginx.org/en/docs/http/ngx_http_autoindex_module.html
[ncmd]: https://nginx.org/en/docs/switches.html
[ncore]: https://nginx.org/en/docs/http/ngx_http_core_module.html
[ncore-client-header-timeout]: https://nginx.org/en/docs/http/ngx_http_core_module.html#client_header_timeout
[ncore-client-max-body-size]: https://nginx.org/en/docs/http/ngx_http_core_module.html#client_max_body_size
[ncore-early-hints]: https://nginx.org/en/docs/http/ngx_http_core_module.html#early_hints
[ncore-error-page]: https://nginx.org/en/docs/http/ngx_http_core_module.html#error_page
[ncore-limit-rate]: https://nginx.org/en/docs/http/ngx_http_core_module.html#limit_rate
[ncore-listen]: https://nginx.org/en/docs/http/ngx_http_core_module.html#listen
[ncore-location]: https://nginx.org/en/docs/http/ngx_http_core_module.html#location
[ncore-max-ranges]: https://nginx.org/en/docs/http/ngx_http_core_module.html#max_ranges
[ncore-root]: https://nginx.org/en/docs/http/ngx_http_core_module.html#root
[ncore-server-name]: https://nginx.org/en/docs/http/ngx_http_core_module.html#server_name
[ncore-try-files]: https://nginx.org/en/docs/http/ngx_http_core_module.html#try_files
[nctl]: https://nginx.org/en/docs/control.html
[ndav]: https://nginx.org/en/docs/http/ngx_http_dav_module.html
[nfastcgi]: https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html
[ngeo]: https://nginx.org/en/docs/http/ngx_http_geo_module.html
[ngexp]: https://github.com/nginx/nginx-prometheus-exporter
[ngrpc]: https://nginx.org/en/docs/http/ngx_http_grpc_module.html
[ngw]: https://docs.f5.com/nginx-gateway-fabric/2/overview/gateway-api-compatibility/
[ngzip]: https://nginx.org/en/docs/http/ngx_http_gzip_module.html
[ngzip_static]: https://nginx.org/en/docs/http/ngx_http_gzip_static_module.html
[nhc]: https://nginx.org/en/docs/http/ngx_http_upstream_hc_module.html
[nheaders]: https://nginx.org/en/docs/http/ngx_http_headers_module.html
[ninc]: https://docs.nginx.com/nginx-ingress-controller/
[njwt]: https://nginx.org/en/docs/http/ngx_http_auth_jwt_module.html
[nl4acl]: https://nginx.org/en/docs/stream/ngx_stream_access_module.html
[nl7]: https://nginx.org/en/docs/dev/development_guide.html
[nlimit_req]: https://nginx.org/en/docs/http/ngx_http_limit_req_module.html
[nlog]: https://nginx.org/en/docs/http/ngx_http_log_module.html
[nmail]: https://nginx.org/en/docs/mail/ngx_mail_core_module.html
[nmap]: https://nginx.org/en/docs/http/ngx_http_map_module.html
[nmemcached]: https://nginx.org/en/docs/http/ngx_http_memcached_module.html
[nmirror]: https://nginx.org/en/docs/http/ngx_http_mirror_module.html
[nmp4]: https://nginx.org/en/docs/http/ngx_http_mp4_module.html
[notel]: https://nginx.org/en/docs/ngx_otel_module.html
[npr]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html
[npr-proxy-buffering]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_buffering
[npr-proxy-cache]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache
[npr-proxy-cache-background-update]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_background_update
[npr-proxy-cache-bypass]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_bypass
[npr-proxy-cache-key]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_key
[npr-proxy-cache-min-uses]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_min_uses
[npr-proxy-cache-path]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_path
[npr-proxy-cache-revalidate]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_revalidate
[npr-proxy-cache-use-stale]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_use_stale
[npr-proxy-cache-valid]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_valid
[npr-proxy-connect-timeout]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_connect_timeout
[npr-proxy-cookie-flags]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cookie_flags
[npr-proxy-http-version]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_http_version
[npr-proxy-next-upstream]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_next_upstream
[npr-proxy-pass]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_pass
[npr-proxy-redirect]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_redirect
[npr-proxy-request-buffering]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_request_buffering
[npr-proxy-set-header]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_set_header
[npr-proxy-ssl-certificate]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ssl_certificate
[npr-proxy-ssl-verify]: https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ssl_verify
[npre]: https://nginx.org/en/docs/stream/ngx_stream_ssl_preread_module.html
[nreal]: https://nginx.org/en/docs/http/ngx_http_realip_module.html
[nreferer]: https://nginx.org/en/docs/http/ngx_http_referer_module.html
[nrewrite]: https://nginx.org/en/docs/http/ngx_http_rewrite_module.html
[nrr]: https://mailman.nginx.org/pipermail/nginx-devel/2023-October/KI6AWV7XDNXXINETZY4E2RF42L6PICRK.html
[nscgi]: https://nginx.org/en/docs/http/ngx_http_scgi_module.html
[nsecure_link]: https://nginx.org/en/docs/http/ngx_http_secure_link_module.html
[nslice]: https://nginx.org/en/docs/http/ngx_http_slice_module.html
[nsp]: https://nginx.org/en/docs/stream/ngx_stream_limit_conn_module.html
[nsplit_clients]: https://nginx.org/en/docs/http/ngx_http_split_clients_module.html
[nssl]: https://nginx.org/en/docs/http/ngx_http_ssl_module.html
[nssl-ssl-certificate]: https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_certificate
[nssl-ssl-crl]: https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_crl
[nssl-ssl-ecdh-curve]: https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve
[nssl-ssl-password-file]: https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_password_file
[nssl-ssl-protocols]: https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_protocols
[nssl-ssl-reject-handshake]: https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_reject_handshake
[nssl-ssl-stapling]: https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_stapling
[nssl-ssl-verify-client]: https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_verify_client
[nstls]: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html
[nstr]: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html
[nstream]: https://nginx.org/en/docs/stream/ngx_stream_core_module.html
[nstreamlog]: https://nginx.org/en/docs/stream/ngx_stream_log_module.html
[nstub_status]: https://nginx.org/en/docs/http/ngx_http_stub_status_module.html
[nsub]: https://nginx.org/en/docs/http/ngx_http_sub_module.html
[nup]: https://nginx.org/en/docs/http/ngx_http_upstream_module.html
[nup-hash]: https://nginx.org/en/docs/http/ngx_http_upstream_module.html#hash
[nup-keepalive]: https://nginx.org/en/docs/http/ngx_http_upstream_module.html#keepalive
[nup-least-conn]: https://nginx.org/en/docs/http/ngx_http_upstream_module.html#least_conn
[nup-least-time]: https://nginx.org/en/docs/http/ngx_http_upstream_module.html#least_time
[nup-random]: https://nginx.org/en/docs/http/ngx_http_upstream_module.html#random
[nup-server]: https://nginx.org/en/docs/http/ngx_http_upstream_module.html#server
[nup-sticky]: https://nginx.org/en/docs/http/ngx_http_upstream_module.html#sticky
[nup-weight]: https://nginx.org/en/docs/http/ngx_http_upstream_module.html#weight
[nuwsgi]: https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html
[nv2]: https://nginx.org/en/docs/http/ngx_http_v2_module.html
[nws]: https://nginx.org/en/docs/http/websocket.html
[p-backoff]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-proxy/examples/backoff_retry.rs#L57-L76
[p-bypass]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-proxy/src/proxy_trait.rs#L162-L251
[p-cache]: https://github.com/cloudflare/pingora/blob/0.9.1/README.md#L33-L48
[p-check]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-core/src/server/configuration/mod.rs#L288-L303
[p-chunks]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-proxy/src/proxy_trait.rs#L447-L482
[p-compress]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-core/src/protocols/http/compression/mod.rs#L445-L480
[p-config]: https://github.com/cloudflare/pingora/blob/0.9.1/docs/user_guide/conf.md
[p-conn-filter]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-proxy/examples/connection_filter.rs#L47-L61
[p-discovery]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-load-balancing/src/discovery.rs#L21-L82
[p-early]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-core/src/protocols/http/v1/server.rs#L815-L868
[p-failure]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-proxy/src/proxy_trait.rs#L619-L670
[p-frame]: https://docs.rs/h2/0.4.21/h2/server/struct.Builder.html#method.max_frame_size
[p-fresh]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-cache/src/filters.rs#L33-L118
[p-grpc]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-core/src/protocols/http/bridge/grpc_web.rs#L37-L158
[p-h2]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-core/src/protocols/http/v2/server.rs#L53-L83
[p-headers]: https://github.com/cloudflare/pingora/blob/0.9.1/docs/user_guide/modify_filter.md
[p-health]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-load-balancing/src/health_check.rs#L152-L212
[p-hooks]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-proxy/src/proxy_trait.rs
[p-idle]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-core/src/apps/mod.rs#L63-L92
[p-ketama]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-load-balancing/src/selection/consistent.rs#L17-L47
[p-key]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-proxy/src/proxy_trait.rs#L164-L202
[p-listeners]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-core/src/services/listening.rs#L148-L172
[p-lock]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-proxy/tests/test_upstream.rs#L3512-L3579
[p-logs]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-proxy/src/proxy_trait.rs#L501-L520
[p-max-size]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-cache/src/lib.rs#L754-L795
[p-memory]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-cache/src/memory.rs#L63-L86
[p-metrics]: https://github.com/cloudflare/pingora/blob/0.9.1/docs/user_guide/prom.md
[p-mtls]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-core/examples/client_cert.rs#L193-L213
[p-multi]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-proxy/examples/multi_lb.rs#L33-L52
[p-overview]: https://github.com/cloudflare/pingora/blob/0.9.1/README.md
[p-peer]: https://github.com/cloudflare/pingora/blob/0.9.1/docs/user_guide/peer.md
[p-pool]: https://github.com/cloudflare/pingora/blob/0.9.1/docs/user_guide/pooling.md
[p-purge]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-proxy/tests/test_upstream.rs#L2164-L2216
[p-rate]: https://github.com/cloudflare/pingora/blob/0.9.1/docs/user_guide/rate_limiter.md
[p-refresh]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-load-balancing/src/lib.rs#L1008-L1036
[p-resets]: https://docs.rs/h2/0.4.21/h2/server/struct.Builder.html#method.max_pending_accept_reset_streams
[p-respond]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-proxy/src/lib.rs#L712-L765
[p-retry]: https://github.com/cloudflare/pingora/blob/0.9.1/docs/user_guide/failover.md
[p-retry-buffer]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-core/src/protocols/http/server.rs#L655-L686
[p-revalidate]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-proxy/tests/test_upstream.rs#L2692-L2727
[p-selection]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-load-balancing/src/selection/mod.rs#L23-L81
[p-sni]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-core/src/listeners/tls/rustls/mod.rs#L118-L131
[p-stale]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-proxy/tests/test_upstream.rs#L4004-L4033
[p-start]: https://github.com/cloudflare/pingora/blob/0.9.1/docs/user_guide/start_stop.md
[p-storage]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-cache/src/storage.rs#L142-L185
[p-stream]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-proxy/tests/test_upstream.rs#L4204-L4252
[p-streams]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-core/src/upstreams/peer.rs#L500-L530
[p-swr]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-proxy/tests/test_upstream.rs#L4100-L4156
[p-systemd]: https://github.com/cloudflare/pingora/blob/0.9.1/docs/user_guide/systemd.md
[p-tcp]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora/examples/app/proxy.rs#L28-L87
[p-tcp-options]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-core/src/listeners/l4.rs#L102-L121
[p-tls]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-core/src/listeners/tls/rustls/mod.rs#L50-L78
[p-tls-tcp]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora/examples/service/proxy.rs
[p-trace]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-foundations/src/lib.rs#L17-L45
[p-trailers]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-core/src/protocols/http/server.rs#L248-L259
[p-upgrade]: https://github.com/cloudflare/pingora/blob/0.9.1/docs/user_guide/graceful.md
[p-uri]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-http/src/lib.rs#L294-L330
[p-vary]: https://github.com/cloudflare/pingora/blob/0.9.1/pingora-proxy/src/proxy_trait.rs#L253-L265
[tac]: https://doc.traefik.io/traefik/v3.8/reference/install-configuration/tls/certificate-resolvers/acme/
[tapi]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/http/middlewares/apikey/
[tbuf]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/http/middlewares/buffering/
[tcb]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/http/middlewares/circuitbreaker/
[tcert]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/http/tls/tls-certificates/
[tdash]: https://doc.traefik.io/traefik/v3.8/reference/install-configuration/api-dashboard/
[tdock]: https://doc.traefik.io/traefik/v3.8/reference/install-configuration/providers/docker/
[tdyn]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/dynamic-configuration-methods/
[tent]: https://doc.traefik.io/traefik/v3.8/reference/install-configuration/entrypoints/
[tfile]: https://doc.traefik.io/traefik/v3.8/reference/install-configuration/providers/others/file/
[tfr]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/http/middlewares/forwardauth/
[tgrpc]: https://doc.traefik.io/traefik/v3.8/expose/overview/#exposing-grpc-services
[tguide]: https://doc.traefik.io/traefik/v3.8/reference/install-configuration/boot-environment/
[thd]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/http/middlewares/headers/
[tid]: https://doc.traefik.io/traefik/v3.8/reference/install-configuration/tls/spiffe/
[ting]: https://doc.traefik.io/traefik/v3.8/reference/install-configuration/providers/kubernetes/kubernetes-ingress/
[tjw]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/http/middlewares/jwt/
[tlog]: https://doc.traefik.io/traefik/v3.8/reference/install-configuration/observability/logs-and-accesslogs/
[tmet]: https://doc.traefik.io/traefik/v3.8/reference/install-configuration/observability/metrics/
[tmi]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/http/middlewares/overview/
[toc]: https://doc.traefik.io/traefik/v3.8/reference/install-configuration/tls/ocsp/
[tplug]: https://doc.traefik.io/traefik/v3.8/reference/install-configuration/experimental/plugins/
[tpq]: https://doc.traefik.io/traefik/v3.8/security/tls-algorithms/
[tpv]: https://doc.traefik.io/traefik/v3.8/reference/install-configuration/providers/overview/
[treal]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/http/middlewares/ipallowlist/
[tretry]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/http/middlewares/retry/
[trg]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/kubernetes/gateway-api/
[trl]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/http/middlewares/ratelimit/
[trt]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/http/routing/rules-and-priority/
[tsv]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/http/load-balancing/service/
[ttcp]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/tcp/routing/router/
[ttcp2]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/tcp/tls/
[ttcping]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/tcp/middlewares/inflightconn/
[ttls]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/http/tls/tls-options/
[ttmi]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/tcp/middlewares/overview/
[ttr]: https://doc.traefik.io/traefik/v3.8/reference/install-configuration/observability/tracing/
[ttrn]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/http/load-balancing/serverstransport/
[ttrule]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/tcp/routing/rules-and-priority/
[ttsend]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/tcp/serverstransport/
[tudp]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/udp/routing/router/
[tver]: https://github.com/traefik/traefik/blob/v3.8.3/cmd/version/version.go
[tws]: https://doc.traefik.io/traefik/v3.8/expose/overview/#exposing-websocket-services
[tzip]: https://doc.traefik.io/traefik/v3.8/reference/routing-configuration/http/middlewares/compress/
