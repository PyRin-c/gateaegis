# GateAegis を AI 推論 API の前段に置くための実装評価と検証計画

2026-12-28 調査。対象は GateAegis `f9cf27a35f4e89fcdcac652523cf1e7cfa14e0ea`、`0.1.0-alpha.1`。本文のソース位置はこのコミットを基準にする。

> この調査は推論機能の追加前の記録です。現在の設定、対応する API、測定方法は[推論ゲートウェイの運用](inference_ja.md)と[vLLM の経路選択・比較試験](inference-routing_ja.md)を参照してください。

## 判断の要約

**最初に狙う用途は、自社運用の vLLM / SGLang で対話型の生成 API を公開する環境がよい。** GateAegis は認証、長時間接続、HTTP 転送、同時実行制御をすでに持つ。単一 GPU でも効果があるのは、最初の出力を遅らせず、ユーザーが停止した仕事を終わらせ、過大な要求を GPU の手前で制限すること。複数 GPU では、同じモデルを扱えるワーカー間でキューとキャッシュを考慮する価値が加わる。

| 判断したいこと | 今の判断 | 判断を変えるための証拠 |
|---|---|---|
| 管理下の推論サービスの前に置けるか | 隔離した検証環境で、許可経路限定の透過転送を始められる | 実 SDK の互換試験、実エンジンでの停止時間、長時間負荷、障害時の継続性 |
| 不特定多数が GPU を共用できるか | 標準機能だけでは利用量の上限とモデル別権限を保証できない | 認証主体ごとの入力・出力制限、分散予約・精算、モデルとデータの分離、独立監査 |
| NGINX より速いか | 判定保留。短い SSE で設定により体感が大きく変わることは実測した | 同じ上流、TLS、認証、到着列、出力条件での直結・調整済み NGINX・GateAegis 比較 |
| AI 専用ゲートウェイを代替できるか | HTTP の共通部分を担える。利用量管理と推論先の選択は専用品に先行例がある | 同じ機能範囲での SLO 達成率、GPU あたり処理量、必要な CPU・メモリ、運用負荷の比較 |

主指標は **許可されたモデルで、正しく完了し、初回出力・生成間隔・完了時間の目標を同時に満たした要求数 / 秒 / GPU** とする。これを本稿では SLO 達成処理量（goodput）と呼ぶ。機密性・認可・請求整合性は別の必須条件とし、速度による相殺を認めない。総出力 tokens/s、汎用 HTTP の RPS、キャッシュヒット率は原因を分析する補助指標にする。

対象環境や SLO の指定がなかったため、対話型ストリーミングを中心に据えた。外部の従量課金 API、埋め込み・再ランキング、音声、画像、Triton も後述する。外部サービスでは GPU 台数を観測できないので、達成件数 / 秒と達成 1,000 件あたり費用を使う。

| 読みたい内容 | 該当箇所 |
|---|---|
| 手元の設定を確認する | [1. SSE の実測](#1-最初に再現できた問題) ／ [2. 実装と制約](#2-現在の機能をどこまで使えるか) ／ [8. 再現手順と設定例](#8-手元で再確認する方法) |
| 製品の対応範囲を決める | [3. 推論 API の課題](#3-推論-api-が抱える課題と対策) ／ [4. セキュリティ](#4-セキュリティの優先順位) ／ [5. 競合](#5-競合と役割分担) |
| 開発と評価を計画する | [6. 実装順](#6-実装の順序と受け入れ基準) ／ [7. 比較試験](#7-最高性能を判定する比較試験) |

## 1. 最初に再現できた問題

### SSE の最初の回答が届く時刻は圧縮設定に依存する

Windows x86-64、Rust 1.100.1 の release、Python 3.13.5、HTTP/1.1 のループバックで測った。模擬上流は `POST /v1/chat/completions` に対し、すぐにヘッダーとコメント、約 100 ms で role、300 ms で最初の本文、500 ms で続き、600 ms で終了理由・usage・`[DONE]` を送る。クライアントは `Accept-Encoding: gzip`、上流は非圧縮、`Cache-Control: no-cache`、長さ未知のチャンク転送。各条件 7 回、直列、接続確立を含む。値は各列の中央値、単位は ms。

| 設定 | 応答符号化 | ヘッダー受信 | 復号後の最初の本文（コメント） | 最初の回答テキスト | 最終 EOF | 内部 HTTP TTFB | 内部上流時間 |
|---|---|---:|---:|---:|---:|---:|---:|
| 圧縮オフ（既定） | identity | 14.37 | 14.40 | **315.66** | 616.24 | 1.192 | 1.013 |
| 全体で圧縮オン | gzip | 603.92 | 603.95 | **603.95** | 603.95 | 603.082 | 0.879 |
| 全体でオン、推論ルートだけオフ | identity | 2.26 | 2.28 | **303.00** | 605.60 | 1.065 | 1.017 |

[全 21 件の実測値](benchmarks/inference-sse-f9cf27a.csv) と [再現スクリプト](../scripts/inference_sse_probe.py)。全件で復号後のバイト列は一致した。**全体圧縮オンでは 7 件すべてで最初の回答と EOF が計測の表示精度（0.01 ms）で同時だった。** 他の 14 件では回答の後にも約 301 ms にわたって受信が続いた。2 種類の圧縮オフ条件の小さな差は試行順や OS のスケジューリングの影響を含み、優劣を判断できない。

- **再現した条件**　全体圧縮をオンにすると、既定の MIME 判定は `text/` を対象とし、小さな応答は変換前にまとめて読む。[圧縮の既定値](../crates/gateaegis-core/src/compression.rs#L60)、[MIME 判定](../crates/gateaegis-core/src/compression.rs#L479)、[変換対象の選択](../crates/gateaegis-core/src/compression/queue.rs#L382)、[本文の収集](../crates/gateaegis-core/src/compression.rs#L786) を参照。圧縮は既定で無効。既に符号化された応答、`no-transform`、対象外 MIME、大きな応答などでは別の挙動を取り得る。
- **今できること**　推論ルートに `compression = { enabled = false }` を明示し、上流にも `Accept-Encoding: identity` を依頼する。上流が独自にバッファリング・圧縮する場合は上流側でも確認する。本文置換、意図しない帯域制限、生成 API への共有キャッシュ指定を避ける。[ルート設定の優先箇所](../crates/gateaegis-core/src/server.rs#L7436)
- **製品で直すこと**　SSE の MIME をパラメーターや大文字小文字に依存せず識別し、推論用の設定では本文収集を伴うフィルターを既定で除外する。短い応答も検証対象にする。テストでは「最初のイベントをクライアントが受信するまで上流が続きを送らない」同期方式を使い、時間閾値だけに依存しない。
- **測定の限界**　これは転送順序と計測位置の検証。実モデルの TTFT、GPU の処理能力、最大同時接続数、他製品との差は測っていない。計測時刻の起点もクライアントとプロキシ内部で異なる。

### 計測箇所によって「リクエスト時間」が異なる

| 観測点 | 現在の実装 | 推論で必要な補足 |
|---|---|---|
| HTTP とトレース | 通常の経路では [server.rs](../crates/gateaegis-core/src/server.rs#L7539) が `http_request_duration` と `http_ttfb` に同じ `elapsed_to_headers` を渡し、そこで HTTP スパンも終了 | ヘッダー準備、最初の本文、最初の意味のある出力、終了を区別する。既存系列の意味は互換性を保つ |
| 上流の状態 | [proxy.rs](../crates/gateaegis-core/src/proxy.rs#L2149) が上流ヘッダーまでの時間と 5xx 判定を記録。[回路遮断器](../crates/gateaegis-core/src/proxy.rs#L1251) もその時点で成否を記録するが、枠は本文まで保持 | 早い HTTP 200 の後の生成失敗や、上流の 429 を別に集計する。クライアント都合の中断で健全な GPU を除外しない |
| 適応制御 | [受付前](../crates/gateaegis-core/src/proxy.rs#L1169) から [本文の最終フレーム等](../crates/gateaegis-core/src/proxy.rs#L3679) までを標本にする。未記録のまま [枠を破棄](../crates/gateaegis-core/src/adaptive.rs#L758) すると失敗扱い | 出力が長い正常応答も遅い標本になり得る。受付待ち、最初の出力、生成速度、下流の遅さ、利用者キャンセルを分ける |
| アクセスログ | [本文終了・破棄コールバック](../crates/gateaegis-core/src/body.rs#L420) で [経過時間とバイト数](../crates/gateaegis-core/src/server.rs#L9678) を記録できる | 呼び出し側が最後まで受信した保証はない。プロトコル上の終了理由とアプリケーションの受信時刻を足す |

たとえば、正常な 1,000 トークンの応答を 50 tokens/s で出すと、生成だけで約 20 秒かかる。適応制御を有効にしたときの [既定目標 250 ms](../crates/gateaegis-core/src/adaptive.rs#L44) では、十分な数が集まると [同時実行枠を減らす方向](../crates/gateaegis-core/src/adaptive.rs#L631) に働き得る。これは説明用の計算で、GPU 実測ではない。まず [observe モード](adaptive-traffic.md) で観測し、業務別に制御信号を選ぶ。


## 2. 現在の機能をどこまで使えるか

「不足」はこのコミットの標準設定・組み込み実装・付属テストで確認できない機能を指す。独自の Rust ハンドラーや別サービスで補える部分はある。設計資料だけで実運用の安全性や SLA を認定していない。

| 分野 | 再利用する実装 | 追加するもの・判断 |
|---|---|---|
| 転送 | H1/H2、H3 フロント、SSE、WebSocket、gRPC。上流 HTTP の選択肢は [Auto/H1/H2](../crates/gateaegis-core/src/proxy.rs#L98) | プロトコル別に初回出力の即時性・途中切断・遅い下流・終了通知を保証。H3 受け付けと上流 H3 を区別 |
| 経路・認証 | [パス、メソッド、ACL](../crates/gateaegis-core/src/config.rs#L927)、[JWT/JWKS とクレーム転送](../crates/gateaegis-core/src/auth.rs#L132)、外部認証、mTLS、SPIFFE | テナント × モデル × 版 × 操作 × ツール × 送信先の認可。外部認証の[副リクエストは空の本文](../crates/gateaegis-core/src/auth.rs#L678)なので JSON 中の model 認可は別途必要 |
| 受付 | [GCRA](../crates/gateaegis-core/src/rate_limit.rs#L21) は IP、ヘッダー、全体のリクエスト数。[認証後の GCRA と同時実行制限](../crates/gateaegis-core/src/server.rs#L5490)、エンドポイント枠、適応キューがある | 高価な認証・本文処理の前段に軽量な総量制限も置く。認証後に入出力トークン、画像・音声、並列生成数、費用を予約。複数ノードで共有 |
| 負荷分散 | [重み付き RR、P2C、Peak EWMA、一貫性ハッシュ](../crates/gateaegis-core/src/lb.rs#L21)、ヘルスチェック、外れ値、slow start | 接続数と応答ヘッダー時間に加え、モデル準備、キュー、未処理トークン、KV 空き、LoRA を考慮。通常の HTTP ヘルスと推論受付可能性を分離 |
| タイムアウト | [上流ヘッダー 15 秒、ストリーム無通信 60 秒](../crates/gateaegis-core/src/config.rs#L1149)、[試行予算 15 秒](../crates/gateaegis-core/src/proxy.rs#L122)、[gRPC 期限と本文待機](../crates/gateaegis-core/src/proxy.rs#L3785) | [通常の SSE には gRPC の本文期限が付かない](../crates/gateaegis-core/src/proxy.rs#L1853)。キュー、初回有効出力、進捗停止、下流送信停止、全体上限を独立させる。ping で生成の進捗を更新しない |
| 障害処理 | [空の本文かつ冪等なメソッド](../crates/gateaegis-core/src/proxy.rs#L1398) が再試行対象。[対象に POST は含まない](../crates/gateaegis-core/src/proxy.rs#L4029)。中断時は [H1 の未完了リースを返さない](../crates/gateaegis-core/src/proxy.rs#L3760) | この既定を維持。通常の生成 POST は送信後の成否不明時も自動再送しない。上流キューから消えるまでの時間、消費済み費用、ユーザー再送を追う |
| キャッシュ | [HTTP キャッシュの対象は GET/HEAD](../crates/gateaegis-core/src/cache.rs#L7586)。階層化・分散パージは既存資産 | 生成 POST の答え、完全一致するモデル入力の KV、近似検索で再利用する回答は独立に設計。まず KV 局所性を測る。個別回答の共有は既定オフ |
| 可観測性 | [固定ヒストグラム](../crates/gateaegis-core/src/metrics.rs#L17)、[適応制御ゲージ](../crates/gateaegis-core/src/metrics.rs#L993)、OTLP、アクセスログ | 通常のヒストグラムは最後の有限境界が 10 秒。長い生成・キューの分布、要求単位の usage、停止理由、モデル版、選択理由を追加 |
| 構成と運用 | [Gateway API / xDS](gateway-api-xds.md) は HTTPRoute と Service の部分対応、EDS 公開。アトミックリロード、[段階配布](fleet-rollout_ja.md) | InferencePool、Endpoint Picker、モデルのウォームアップとドレイン、処理中リクエストを含む世代別の枠管理。コントローラーが設定を出した後、実際の反映も確認 |
| 移行 | [NGINX 変換](../crates/gateaegis-core/src/migrate_nginx.rs#L1702) は `proxy_buffering`、`proxy_read_timeout`、`proxy_send_timeout`、`proxy_http_version` 等を手動確認にする | 推論ルートに特化した診断と、実際にイベントを途中受信できるかの移行試験を追加。NGINX の [read timeout は読み取り間隔](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_read_timeout) |

**設定の落とし穴**　TOML で `lb_policy` を省略すると [serde の項目既定](../crates/gateaegis-core/src/config.rs#L758) と [列挙型の既定](../crates/gateaegis-core/src/lb.rs#L27) により P2C が選ばれる一方、Rust の [UpstreamConfig::default()](../crates/gateaegis-core/src/config.rs#L847) は重み付き RR を指定する。一貫性ハッシュのキーも Path と ClientIp で異なる。比較試験では方式とキーを明示し、両経路の設定差を回帰テストにする。同一 URL に集中する生成 API ではパスだけをキーにしない。

**既存の検証範囲**　[HTTP 基準測定](benchmarks/pure-rust-baseline_ja.md)、[OSS 比較 5 系統](../benches/oss-comparison/README.md)、[接続容量](benchmarks/connection-capacity.md) は重要な土台。10 万接続の記録はアクティブ送信者 8、固定 2 バイト応答。10 万の生成ストリームが動く証拠には使えない。[既存 SSE テスト](../crates/gateaegis-core/tests/proxy_mtls_ws_fastcgi.rs#L1057) は 2 チャンクを collect して最終バイト列を確認する。配信時刻の退行は別の試験で捕捉する。


## 3. 推論 API が抱える課題と対策

### 3.1 生成処理は要求ごとに仕事量が極端に違う

入力を処理する prefill と、出力を順次作る decode は異なる資源を使う。長い文書の読み込みが短い会話に割り込み、KV キャッシュの空きが少なくなると再計算が発生し得る。エンジン内のバッチ設定でも初回応答と生成間隔のバランスが変わる。[vLLM のチューニング資料](https://docs.vllm.ai/en/stable/configuration/optimization/) と [DistServe 論文](https://www.usenix.org/conference/osdi24/presentation/zhong-yinmin) がこの関係を扱う。

- 短い対話、長文・RAG、長い推論、バックグラウンド処理を分け、それぞれの遅延目標と最低割当を持たせる。長文が永久に待たないように経過時間も考慮。優先度を設定できるのは認証済みポリシーに限る。
- 入口、[エンドポイントの枠待ち](../crates/gateaegis-core/src/proxy.rs#L1782)、エンジン内部の各待ち時間を別に観測する。待ち行列を何層も長くしない。残り期限に収まらない場合は早期に返す。契約上限なら 429、全体の一時的な容量不足なら 503、待ち期限切れなら 504 を基本とし、再開時刻が分かる場合に Retry-After を付ける。
- エンジンの continuous batching はエンジンに任せる。prefill/decode 分離は、混在時のテール遅延、KV 転送量、GPU 間帯域と待機コストを含めて効果がある系だけで採る。[vLLM の分離方式](https://docs.vllm.ai/en/latest/features/disagg_prefill/)

### 3.2 ストリームの成否と費用は HTTP だけでは確定しない

| API | 取り扱うべき事象 | 必要な試験 |
|---|---|---|
| [OpenAI Chat Completions](https://developers.openai.com/api/reference/resources/chat/subresources/completions/streaming-events/) | role のみ、空 delta、複数 choice、tool 引数の断片、finish_reason、終端、任意の usage。中断時に最終 usage が来ない場合がある | role と初出力を分離。空 choices の usage、途中 EOF、正常な長さ上限終了を区別 |
| [Responses](https://developers.openai.com/api/reference/resources/responses/streaming-events) | created、テキスト・ツールの delta、completed / incomplete / failed。状態を持つ操作もある | 応答 ID とテナント・上流の対応を保持し、後続操作でも認可。非完了理由を区別 |
| [Claude Messages](https://platform.claude.com/docs/en/build-with-claude/streaming) | ping、複数の content block、途中 error、message_stop、累積 usage | ping を進捗から除外。累積値の二重加算を防止し、未知イベントは互換性を維持 |
| [リアルタイム音声](https://developers.openai.com/api/docs/guides/realtime-conversations) | WebSocket セッション内に複数ターン。割り込み、音声とテキスト、キャンセル | 接続時間、初回音声、ターン別の費用、割り込みから再生停止までを測定 |
| [Triton](https://docs.nvidia.com/deeplearning/triton-inference-server/user-guide/docs/user_guide/decoupled_models.html) | decoupled モデルは双方向 gRPC ストリームを使い、一つの要求から複数応答を返せる | 要求 ID、final フラグ、trailers、半閉鎖、複数要求の分離、送信中断を検証 |

[SSE 仕様](https://html.spec.whatwg.org/multipage/server-sent-events.html) に従い、フレーム境界をまたぐ UTF-8、CR/LF/CRLF、複数 data 行、コメント、空行を扱う。**HTTP チャンク数、SSE イベント数、トークン数はそれぞれ異なる。** 通常転送ではデータをそのまま流し、別途、有界な状態だけで観測する。解析上限を超えた場合、任意の観測なら不明として記録し、必須の認可や出力検査なら未検査部分を渡さない。後から取り消せない出力を検査するルートには、遅延と保留する単位を明示する。

### 3.3 ユーザーの停止操作から GPU 解放までを測る

クライアントが切断しても、上流がキューや GPU で処理を継続すれば、他の利用者の待ち時間と課金が増える。サーバー側の枠解放、上流の通信終了、エンジンが処理を取り下げた時刻を区別する。[Triton のキャンセル仕様](https://docs.nvidia.com/deeplearning/triton-inference-server/user-guide/docs/user_guide/request_cancellation.html) のように、伝わる範囲は API とバックエンドで変わる。

受付待ち、上流ヘッダー待ち、最初の出力前、生成中の各時点で通常のユーザー停止を再現する。H1 の接続終了、H2/H3 の個別ストリーム終了、gRPC のキャンセルを対応付け、同じ接続の別リクエストが完了することも確認する。エンジン側の終了通知・要求別記録が取れなければ「上流停止未確認」と扱う。低速受信ではストリーム別と全体の保留バイト数、書き込み待ち、RSS の上限を設ける。

### 3.4 公平性と課金には別の台帳が必要

1. **認可後に見積もる。** 許可されたモデル版の tokenizer と chat template、最大出力、並列生成数、画像・音声の単位を使う。チャットの [max_completion_tokens](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create/) には推論トークンも含まれ得る。上限省略時の扱いはエンジン別に定義する。
2. **送る前に予約する。** 契約上の RPM、入力・出力 TPM、同時実行数、金額上限を確認する。例として、入力 2,000、候補 2、本数ごとの出力上限 500 なら、単純な出力量の予約は 1,000。入力の扱いと実際の課金は各契約に従う。GPU の負荷推定には未キャッシュ入力、decode 残量、メモリを使う。公平性は[入出力の仕事量に基づく研究](https://www.usenix.org/conference/osdi24/presentation/sheng)も参考になる。
3. **完了・中断を一度だけ精算する。** テナント、内部要求 ID、試行 ID、価格表版、予約量、実測値、推定値、保留理由を保存。途中切断で usage が欠けたらゼロ扱いせず、保留期限と照合方法を定義する。予約期限切れ後も実行中の仕事を二重に割り当てない。
4. **複数ノードで守る。** 厳格な予算は原子的な予約先または総和が上限内の事前割当を使う。通信断では既に割り当てた範囲だけ許可し、未割当は拒否する。単なるローカル制限は台数分の余地がある。外部 API では [残量・復帰ヘッダー](https://developers.openai.com/api/docs/guides/rate-limits) を取り込み、上流の枯渇と顧客自身の制限を区別する。

### 3.5 用途によって最適化対象を変える

| 用途 | 主指標 | まず制限・計測するもの |
|---|---|---|
| 短い会話・補完 | 初回可視出力、イベント間の長い停止、完了率 | 待ち時間、途中停止、コンテキストの再利用。単一 GPU では経路最適化の優先度は低い |
| 長文 RAG・コード・推論 | 入力長別 TTFT、出力長別速度、達成件数/GPU | 入力処理の滞留、KV 圧迫、推論トークン。キャッシュ済み入力も区別 |
| [埋め込み・再ランキング](https://huggingface.co/docs/text-embeddings-inference/index) | 文書数/秒、入力 tokens/s、バッチ別 p99 | 配列件数、文書対数、入力総量、応答サイズ。エンジンの動的バッチと二重に待たせない |
| 画像・動画・音声・テンソル | 画像/秒、音声秒/秒、ジョブ完了時間 | 解像度、フレーム数、長さ、展開後のサイズ、テンソル形状・型。大きなバイナリを JSON 用バッファに載せない。[Triton バッチ制御](https://docs.nvidia.com/deeplearning/triton-inference-server/user-guide/docs/user_guide/batcher.html) |
| 外部 API・エージェント | 達成件数あたり費用、タスク成功率、総ターン時間 | 組織・モデル別残量、送信可能な地域、ツール実行回数、ループの締切、プロバイダーごとのリクエスト ID |


## 4. セキュリティの優先順位

本稿の P0 は該当する用途の提供前に必要な対策、P1 は本番規模の展開・優位性の公表までに必要な対策、P2 は実測で効果を確認してから選択する機能を表す。

[プロジェクトのセキュリティ方針](../SECURITY_ja.md) は Stage 2。Rust の安全性、TLS/mTLS、管理面の分離、[リリースの検証](security/release-verification_ja.md)、[内部の検証項目](security/requirements_ja.md) は有用な土台だが、本体と暗号依存先の独立監査は未完了。FIPS 140-3 検証も未完了で、これは調達条件で求められる場合に個別に扱う。以下は防御要件の整理であり、第三者監査や侵入試験の結果ではない。

| 優先度 | 境界 | 必要な制御と受け入れ条件 |
|---|---|---|
| P0 | 公開 API と管理系 | モデル API ごとに path・method・認証を明示し、その他は拒否。エンジンと管理・計測ポートへは専用ネットワークからのみ到達。管理 API とモデル公開 API は別の権限と経路にする。[vLLM の推奨配置](https://docs.vllm.ai/en/stable/usage/security/) |
| P0 | 認証とモデル認可 | 署名検証済みの主体からテナントを決定。公開モデル名を許可済みの実体・版・アダプターへ変換し、別名、フォールバック、取得・削除など全操作で同じ制約を適用。与えられた任意の優先度や宛先を信用しない |
| P0 | 入力と GPU 消費 | [既定 10 MiB の全体制限](../crates/gateaegis-core/src/config.rs#L1122) に加え、ルート別の展開後バイト、深さ、配列個数、入力総量、出力上限、同時生成数、構造化出力・ツール定義の規模を制限。曖昧な重複キーや解釈できない必須項目は転送前に入力エラー。制限と上流が同じ本文を解釈することを確認。[OWASP の過大な資源消費](https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/) |
| P0 | 記録と資格情報 | 依頼本文、生成結果、ツール引数、画像、顧客の鍵を通常ログ・トレース・エラーへ残さない。[アクセスログ](../crates/gateaegis-core/src/access_log.rs#L170) は形式によりクエリ、Referer を含む。認証副要求へのメタデータも最小限に。プロバイダー鍵は顧客鍵と分離し、宛先別に保管・交換・失効を管理 |
| P0 | 画像・音声 URL | [GateAegis の接続先制限](../crates/gateaegis-core/src/config.rs#L752) は、モデルサーバーが本文内の URL に接続するときには及ばない。信頼済み媒体保管先の参照を優先し、エンジンにもドメイン許可とネットワーク出口制限を設定。ローカルファイル参照を必要な範囲に限定。[vLLM セキュリティ設定](https://docs.vllm.ai/en/stable/usage/security/) |
| P0・共有時 | テナント間の分離 | HTTP 応答、会話状態、ファイル、KV、索引、ログ、ツール権限を別々に区切る。対応環境では認証済みの信頼グループ単位で `cache_salt` を管理する。vLLM は同一プロセス内の強いテナント分離を保証しない。機密度の高い業務はプールや実行環境も分離する。[vLLM のマルチテナント制約](https://docs.vllm.ai/en/stable/usage/security/) |
| P0・ツール利用時 | モデル出力と実行権限 | プロンプト検査は補助機能。検索文書・出力・ツール引数を信頼せず、ツール実行側で利用者の権限、対象資源、引数の型、回数、重要操作の承認を強制する。プロキシ単体でプロンプトインジェクションの完全防止を約束しない。[OWASP の権限管理](https://genai.owasp.org/llm2026/llm032026-excessive-agency/) |
| P1 | 拡張と配布 | tokenizer、テンプレート、モデル対応表、単価表、ポリシー、プラグインを版管理し、取得元と完全性を検証。署名・SBOM・依存関係検査の対象を追加コンポーネントにも拡張。[WASM 運用](wasm-plugins.md) に合わせ、外部処理へ送る情報と保持期限も明文化 |

**本番判定に必要な証跡**　匿名の合成データで、許可外操作の上流到達ゼロ、他テナントの状態の誤配信ゼロ、記録禁止データの通常出力ゼロ、二重精算ゼロをリリースごとに確認する。対象 API と組合せ、件数、バージョン、検査範囲を記録する。独立監査、インシデント時の鍵失効・停止・ロールバック訓練、修正の再確認を別枠で行う。

## 5. 競合と役割分担

各リンクは公開仕様・機能の根拠であり、製品間で速度を比較した数値ではない。

| 比較先 | この領域での基準 | GateAegis の判断 |
|---|---|---|
| [NGINX](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_buffering) | 透過転送の基準。`proxy_buffering` は既定 on で、off なら受信しながら転送 | SSE 向け設定で公平に比較。CPU/イベント、メモリ/ストリーム、p99、切断処理、移行時の設定差を公開 |
| [NGINX Gateway Fabric](https://blog.nginx.org/blog/ngf-supports-gateway-api-inference-extension) | Kubernetes では InferencePool と EPP を利用できる | 単体の NGINX と区別。Kubernetes を狙うなら Inference Extension との相互運用が必要 |
| [Agent Router（旧 Envoy AI Gateway）](https://theagentrouter.ai/blog/envoy-ai-gateway-is-now-agent-router/) | [InferencePool 連携](https://theagentrouter.ai/docs/capabilities/inference/inferencepool-support/)、[プロバイダー・資格情報・トークン制御](https://theagentrouter.ai/) | API 変換が必要な利用者には連携または限定した変換を提供。全形式の変換を汎用転送経路へ強制しない |
| [LiteLLM](https://docs.litellm.ai/docs/proxy/rate_limits)、[Kong](https://developer.konghq.com/ai-gateway/policies/ai-rate-limiting-advanced/) | RPM/TPM、並列数、利用実績に応じた制限。[仮想鍵の予算](https://docs.litellm.ai/docs/proxy/key_budgets) | 従量 API なら鍵の管理、利用集計、予約、監査、価格表更新を先行。既存の台帳があるユーザーには接続口を提供 |
| [SGLang sgl-router](https://github.com/sgl-project/sglang/blob/main/sgl-router/README.md)、[NVIDIA Dynamo](https://docs.nvidia.com/dynamo/knowledge-base/modular-components/router/router-design) | prefix の再利用と未処理負荷を組み合わせ、モデルの実行環境に近い位置で選択 | 導入済みならそのルーターを上流として使う。GateAegis と上流で異なるワーカーを二重に選ばない |
| [llm-d](https://llm-d.ai/docs/well-lit-paths/foundations/precise-prefix-cache-routing)、[Kubernetes InferencePool](https://gateway-api-inference-extension.sigs.k8s.io/api-types/inferencepool/) | 正確なトークン化、KV 所在情報、キューや LoRA に基づく選択 | 自前の分散 KV 索引を始める前に、互換 EPP に委譲した場合とローカル P2C の差を測る |

**差別化の仮説**　汎用 HTTP の軽さを保ちつつ、推論ルートだけで初回出力の遅れ、キャンセル後の無駄な計算、テナント間の待ち時間差を減らす。これを小規模な単一バイナリ構成と、外部スケジューラーを使うクラスタ構成の両方で証明する。Rust 製、PQC 対応、HTTP/3 対応だけで性能順位や運用上の安全性は決まらない。


## 6. 実装の順序と受け入れ基準

| 順序 | 実装の単位 | 完了条件 |
|---|---|---|
| 1・P0 | SSE 透過性の保証、移行診断、計測の分離 | 圧縮や共通フィルターを使うサイトでも、推論ルートで終端前にイベントを受信。HTTP 200 後の正常・不完全・失敗・利用者停止を区別 |
| 2・P0 | キャンセル伝播、段階別期限、下流の背圧 | 受付待ち・上流待ち・生成中の停止で枠が回収され、実エンジンの残存処理時間を提示。低速受信時もメモリ上限を維持 |
| 3・P0 | モデル認可と資源上限 | 認証主体と許可先が一致し、未許可要求が上流へ行かない。入力上限を読む処理自身が有界。既存の汎用 HTTP ルートは本文解析を行わない |
| 4・共有サービスでは P0 | 分散予約、精算、公平なキュー | 同時受付・切断・再起動・設定更新でも契約上限を維持し、未精算件数と期限を追跡できる。長文混在時の短文 p99 と長文の最低処理量を両方守る |
| 5・P1 | vLLM 用の状態取得と選択、または EPP 連携 | メトリクスの欠落・遅れ、エンジン交替、急な偏りから回復し、同一の品質条件で P2C より達成件数/GPU を改善。改善しない負荷では使用しない |
| 6・P1 | 複数ノードでの比較、アップグレード、監査 | 同一条件の結果と生データ、長時間安定性、リロード時の残存処理、独立監査の範囲と修正確認を公開 |
| 7・P2 | 複数プロバイダー変換、意味類似キャッシュ、独自の分離スケジューリング | ユースケースがあり、互換性・出力品質・機密性・費用の改善を検証できる機能だけを採用 |

外部 API 中心なら 4 と資格情報管理を優先する。Kubernetes 基盤中心なら 5 の EPP 連携を前倒しする。単一 GPU の場合、5 は状態観測だけでよい。

### 実装の接続点

1. **認可に必要な情報を先に確定する。** [ProxyHandler の実行順](../crates/gateaegis-core/src/handler.rs#L343) では early_request_filter の後に upstream_peer が来る。推論ルートだけで有界な入力を解釈し、検証済みテナント、モデル、操作、ストリーム指定、入力見積もり、出力上限、期限を型で共有する。`model` が JSON の末尾にあっても安全に判断できるよう、必須の認可が終わるまで上流に送らない。小さな JSON は上限付きで保持し、大きなメディアは別経路の参照にする。全要求の同時保持量も制限する。
2. **選択と認可を別にする。** [LoadBalancer::select](../crates/gateaegis-core/src/lb.rs#L630) は同期関数で、渡されるのは IP・パス・ヘッダー。リクエストごとのメトリクス取得や外部 RPC はここに入れない。[優先エンドポイントが選べないと通常選択に戻る](../crates/gateaegis-core/src/proxy.rs#L1139)ため、許可された同一プール内だけで代替する。厳格な指定なら失敗時に別経路へ送らない。
3. **応答を一度だけ通す。** [GateBody::from_body](../crates/gateaegis-core/src/body.rs#L376) にフレームを転送しながら観測する薄い層を載せ、trailers、背圧、キャンセルを保持する。1 イベントごとのタスク生成、共有ロック、同期ログ、毎回の JSON 再シリアライズを避ける。[logging フック](../crates/gateaegis-core/src/handler.rs#L420) は本文送出前なので、確定処理には正常終了・エラー・破棄を区別する完了通知を追加する。現在の [WASM 権限](../crates/gateaegis-core/src/wasm_plugin.rs#L70) は主にメソッド・パス・ヘッダー等。本文をすべてのプラグインに開示しない。
4. **受付と実行先の責任を決める。** 認証・テナント上限は入口、ワーカー選択はローカルまたは外部の一方、バッチ編成と GPU メモリ管理は推論エンジンが担う。スケジューラーや利用量サービスの異常が推論以外の経路へ広がらないよう、タイムアウト・同時実行枠を独立させる。

### 複数 GPU での選択手順

- **候補の絞り込み**　実モデル、版、アダプター、コンテキスト長、対応モダリティ、データ所在、テナント、準備状態、ドレイン状態で絞る。許可された候補が空なら拒否する。
- **負荷の観測**　[vLLM の公開指標](https://docs.vllm.ai/en/stable/usage/metrics/) から running、waiting、KV 使用率、prefix の照会・ヒット、TTFT、キュー時間を別タスクで取得。上流単位で時刻つきのスナップショットを保持し、自分が選択した直後の未反映分を加味する。指標の名称と単位は運用バージョンに固定する。
- **候補の比較**　まず同じモデルで「推定待ち時間 ＋ 未再利用入力の処理時間 ＋ 追加の選択・転送時間」を ms で較正する。decode の空きと KV 圧迫を制約にし、再利用で短縮できる時間より混雑の追加時間が長ければ他へ回す。平均ヒット率だけから特定のプロンプトがどこにあるかは分からない。正確な照合には同じテンプレート、tokenizer、モデル版、分離単位と、対応するブロックの所在情報が必要。
- **古い情報の扱い**　観測が古いときはキャッシュ優遇を停止し、許可済みで健全な同一プール内の P2C に戻す。プロセスの交替で古い索引を失効させる。認可・予算・地域制約を省略する縮退はしない。プールごとに新方式の選択結果だけを記録し、その後一部の実トラフィックを切り替える。[既存 mirror](../crates/gateaegis-core/src/server.rs#L8544) は空本文であり、同じ推論を再実行する用途には使えない。
- **Kubernetes 対応**　[実装ガイド](https://gateway-api-inference-extension.sigs.k8s.io/guides/implementers/) の双方向 gRPC ext_proc と選択メタデータに合わせる。EPP が選んだ先を現在の許可プールに照合する。xDS のエンドポイント配布と要求単位の選択は別機能。本文を EPP に渡す場合は委託先として権限・保存・遅延を管理する。

## 7. 「最高性能」を判定する比較試験

### 計測の定義

- **初回出力**　利用者側の送信開始から最初の非空の回答テキストまで。最初のツール引数、思考イベント、音声は別系列。ヘッダー、コメント、role は回答に数えない。エンジンが出した最初のトークン（TTFT）とクライアントの初回可視出力の両方を取る。
- **継続性**　イベント間隔の p50/p95/p99 と最大無進捗時間。トークンごとの時刻が得られるときは ITL、初回が 1 トークンと確認できる場合は `TPOT = (最終トークン時刻 − 初回トークン時刻) / (出力トークン数 − 1)`。出力 1 以下は対象外。初回が複数ならその分を除き、分からなければ代理指標と記す。[NVIDIA AIPerf の計測定義](https://docs.nvidia.com/aiperf/reference/ai-perf-metrics-reference)
- **完了と費用**　終端イベント・EOF・ユーザー停止・失敗を別に取る。到着した有効な要求を分母とする達成率も併記し、拒否・タイムアウト・不完全な終了を成功に入れない。計画的なキャンセル負荷は別集計する。費用は失敗や中断で発生した分も含める。
- **資源・運用**　CPU 秒/1,000 件、CPU/イベント、RSS/同時ストリーム、FD、上流接続再利用率、キューの深さと年齢、エンジンの中断後残存時間、無駄な生成トークン、KV 使用率、再計算、GPU 消費電力を取得可能な範囲で記録。CPU 制約と GPU 制約を切り分ける。
- **出力先**　[OpenTelemetry GenAI 規約](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/client-inference.md) と版を合わせる。最初の chunk と最初の可視出力は異なる。Prometheus ラベルは登録済みモデル群・経路・結果分類など有限集合に絞る。任意のモデル文字列、個人 ID、要求 ID、プロンプトをラベルにしない。

### 比較条件

| 段階 | 比べるもの | 失敗を見落とさないための条件 |
|---|---|---|
| A・模擬上流 | 直結、NGINX、GateAegis 透過、GateAegis 計測あり | 同じイベント送出予定で遅延とメモリを分離。H1/H2、対応時のみ H3、上流 H1/H2、TLS と接続再利用を揃える |
| B・単一エンジン | 同じ GPU・モデル・量子化・エンジン版で上記を再比較 | 入出力長、tokenizer、chat template、sampling、同時数と実出力長を揃え、最短応答だけが有利にならないようにする |
| C・同一モデル複数台 | 明示した P2C、Peak EWMA、負荷連携、KV 連携、対応 EPP または専用ルーター | 冷間・温間、共通 prefix なし/あり、偏り、混在。追加 CPU、RPC、特定ワーカーへの集中を計上。比較先の手前に二重のルーターを置かない |
| D・運用 | 本番相当の認証・ログ・予算・TLS を有効化。単一および複数ゲートウェイ | 低速受信、途中停止、上流の計画停止、モデル交替、テレメトリ遅延、設定更新、24 時間の連続運転。旧世代と新世代の合計枠も確認 |

試験の初期案は、短文 256→128、長文 8,192→256、長い出力 1,024→2,048 トークン。日本語・英語・コード・ツール呼び出しを含む合成データを用い、モデルが対応する範囲で長さを揃える。別途、同じ長い prefix を持つ要求の割合を 0/50/90% に変え、再利用の損益分岐を測る。NGINX は SSE 経路で `proxy_buffering off` と `gzip off` を基準にし、上流の圧縮、要求本文の保持、タイムアウト、認証、ログ、バッファ上限も明記する。

[vLLM bench serve の goodput 指定](https://docs.vllm.ai/en/stable/cli/bench/serve/) や [AIPerf の負荷モード](https://docs.nvidia.com/aiperf/benchmark-modes/load-generator-options-reference) を使う。負荷生成機を分離し、同時実行数の掃引と、到着時刻を固定したオープンループ試験を併用する。低負荷から飽和点を超えるまで段階的に投入し、同じ到着列で再実行。ウォームアップを除き、試験順を入れ替えて最低 5 回、標本数・信頼区間・失敗内訳も出す。各段階の p99 同士の差を個々の要求の追加遅延と解釈しない。

**合否の例**　短文チャットだけに「初回可視出力 1 秒以内、平均生成間隔 50 ms/token 以内、完了 10 秒以内」の 3 条件を仮置きし、同時達成率が 99% を維持できる最大負荷を比較する。これは試験設計例で、業界標準や達成実績ではない。過負荷での回復、長文クラスの最低処理量も確認する。GPU 数と出力品質を維持した状態で、達成処理量の改善が再現し、セキュリティ条件がすべて通って初めて、その条件で優位と表現する。


## 8. 手元で再確認する方法

### 今回実行した試験

リポジトリのルートで次のコマンドを使う。手元では依存キャッシュを使い Cargo に `--offline` を追加し、テストでは `CARGO_PROFILE_DEV_DEBUG=0` を設定した。Windows 以外は実行ファイルの `.exe` を外す。

```sh
cargo test --locked -p gateaegis-core --test adaptive_traffic --test resilience --test cache_lb_grpc_reload --test proxy_mtls_ws_fastcgi
cargo build --release --locked -p gateaegis
python scripts/inference_sse_probe.py --gateaegis-bin target/release/gateaegis.exe --repeat 7
```

対象は [適応制御 2 件](../crates/gateaegis-core/tests/adaptive_traffic.rs)、[回路遮断等 7 件](../crates/gateaegis-core/tests/resilience.rs)、[キャッシュ・LB・gRPC 等 5 件](../crates/gateaegis-core/tests/cache_lb_grpc_reload.rs)、[プロキシ等 5 件](../crates/gateaegis-core/tests/proxy_mtls_ws_fastcgi.rs)。計 19 件が成功した。ワークスペース全テスト、実 GPU 負荷、実 SDK 全種の相互運用、NGINX との実測比較、第三者監査はこの結果に含まない。

追加した再現スクリプトは標準ライブラリだけでローカルの模擬上流と一時設定の GateAegis を起動し、各要求の JSON を 1 行ずつ出力する。`off`、`global`、`route_off` が第 1 節の表の順に対応する。内部時刻は隔離プロセスの各 Prometheus ヒストグラムの `_sum` の差分であり、`_count` の増分が 1 であることを確認している。本文の一致と処理順序を調べる固定データ用で、汎用の SSE 実装や負荷生成器としては使わない。

### 現行の設定だけで試す例

この TOML は単一ホストの検証用。ループバックの 9001 に信頼できる認証サービス、8000 に隔離されたエンジンがある想定。数値は動作確認用の例であり、コンテキスト長や GPU の容量から導いた推奨値ではない。顧客の資格情報を認証サービスへ渡し、推論先への要求からは指定した認証ヘッダーと Cookie を除く構成。外部公開には別途 TLS、上流の認証、ログ方針、送信可能ヘッダーの精査、モデル別認可と資源制限が必要になる。

```toml
[server]
graceful_shutdown_timeout_ms = 30000

[limits]
max_body_bytes = 1048576

[[listeners]]
id = "local"
bind = "127.0.0.1:8181"
protocol = "http"

[conn_limits.chat]
max_concurrent = 16
key = { type = "global" }

[[upstreams]]
id = "identity"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{ addr = "127.0.0.1:9001" }]
retry = { max_retries = 0, total_timeout_ms = 1000 }

[[upstreams]]
id = "engine"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{ addr = "127.0.0.1:8000" }]
lb_policy = "p2c_least_requests"
response_header_timeout_ms = 30000
stream_idle_timeout_ms = 60000
retry = { max_retries = 0, total_timeout_ms = 30000 }
adaptive = { enabled = true, mode = "observe" }

[[routes]]
id = "chat"
listener = "local"
host = "*"
path_exact = "/v1/chat/completions"
allowed_methods = ["POST"]
auth_request = { upstream = "identity", uri = "/verify" }
conn_limit = "chat"
compression = { enabled = false }
proxy_set_headers = { "Accept-Encoding" = "identity", "Authorization" = "", "Cookie" = "", "X-API-Key" = "" }
action = { type = "proxy", upstream = "engine" }

[[routes]]
id = "deny"
listener = "local"
host = "*"
path_prefix = "/"
action = { type = "fixed_response", status = 404, body = "" }
```

`gateaegis check --config <ファイル>` で検証成功。`gateaegis explain request --config <ファイル> --host localhost --path /v1/chat/completions --method POST` で chat 経路、同じパスの GET でメソッド拒否、`/other` では 404 の経路を確認した。これは設定とルート判定だけの検証で、外部認証や実エンジンは呼び出していない。第 1 節の模擬試験は条件を独立させるため、この例とは別の一時設定を使う。

---

**最初のリリース候補で示すべき結果** は、同じ合成入力・出力を使ったときの最初の回答の到着時刻、停止後のエンジン残存時間、短文と長文を混在させたときの達成処理量、許可外の処理を発生させないことの 4 点。ここが測れれば、次に必要なのがプロキシの CPU 削減、受付制御、KV 連携、エンジン自体の設定のどれかを判断できる。
