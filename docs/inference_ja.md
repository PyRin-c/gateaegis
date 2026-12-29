# 推論ゲートウェイの運用

[English](inference.md) | **日本語** ・ [ローカル用の設定例](../examples/gateaegis.inference.toml)

同じモデルを複数台で提供する場合は、[vLLM の負荷指標を使う経路選択と比較試験](inference-routing_ja.md)も参照する。推定完了時間で選択する場合は、計数サービスが返す要求ごとの KV 所在情報も任意で使える。入力上限と予算予約には入力全体を使う。

GateAegis の推論機能は明示的に有効化する。`[server.inference.routes.chat]` は `id = "chat"` の HTTP ルートに適用される。一般のプロキシルートでは推論用の JSON 検証や予算予約を行わない。`text/event-stream` への本文置換とゲートウェイでの動的圧縮は、通常のプロキシルートでも省略する。上流の圧縮や他のプロキシのバッファリングは各段でも確認する。

## 1. 認証とモデルの許可範囲を決める

```sh
cargo run --locked -p gateaegis -- check --config examples/gateaegis.inference.toml
cargo run --locked -p gateaegis -- explain request --config examples/gateaegis.inference.toml --host localhost --path /v1/chat/completions --method POST
```

設定例はループバックでの検証用。`check` と `explain` は外部認証や推論サービスを呼ばずに実行できる。実際の転送には以下を用意する。

1. ポート 9001 の認証サービスで利用者を認証し、`GET /verify` に対して許可時のみ 2xx と `X-Verified-Tenant: team_a` または `team_b` を返す。許可しない場合は 401 または 403 を返す。実運用では JWT の検証後に `forward_claims` で設定するヘッダーも選べる。クライアントが任意に申告したテナント名は認可に使わない。
2. ポート 8000 に互換 API を提供する信頼済みの推論サーバーを用意し、設定例のモデル名を実際の名前に合わせる。`team_a` は両方、`team_b` は小さいモデルだけを使用できる。認証サービス、推論プロセス、管理ポートを直接インターネットへ公開しない。
3. `cargo run --release --locked -p gateaegis -- run --config examples/gateaegis.inference.toml` で起動する。認証サービスが受け付ける資格情報を持つクライアントから、ポート 8181 の `/v1/chat/completions` へ `Content-Type: application/json` で POST する。

```json
{
  "model": "chat-small",
  "messages": [{"role": "user", "content": "一文で自己紹介してください"}],
  "max_tokens": 128,
  "stream": true,
  "stream_options": {"include_usage": true}
}
```

推論用ルートには明示的な ID、完全一致のパス、POST だけを許可する設定、固定の上流を指定する。テナントの決定方法は `tenant_header` または `fixed_tenant` のいずれかとする。前者はそのルートの `auth_request.copy_headers` または検証済み `auth_jwt.forward_claims` の出力に限定する。後者は認証済みの単一グループにだけ使う。一つのテナント名で全推論ルートの予算を共有する。ルート側の `models` も指定した場合は、テナントとルート双方の一覧にあるモデルだけを許可する。別のテナントへ名称を再割り当てする際は過去の利用実績に注意する。

`mirror`、共有キャッシュ、リクエストの書き換え、動的な転送先、WASM、本文置換、カスタム `ProxyHandler` との併用には制約がある。推論用の上流 ID は専用にする。同じ宛先を別の上流 ID や別のゲートウェイから公開しても推論ポリシーは引き継がれない。公開対象だけを明示的に許可し、残りは 404 にする。

推論用の URL にクエリを付けない。推論先へのリクエストは検証した本文と必要なヘッダーから作り直し、利用者の資格情報を引き渡さない。上流の資格情報が必要なら管理者が別に用意し、機密情報を含む構成ファイルとバックアップの権限を制限する。推論応答は `Cache-Control: no-store` とし、共通の `add_headers`、`expires`、エラーページによる置換を省略する。通常の Web 用ヘッダーを前提とする場合はクライアントから実際の応答を確認する。

JWT でテナントを指定する場合は文字列を使用する。JWT のヘッダーまたはペイロードの最上位に同名のキーが複数ある場合は拒否する。

推論ルートに対する POST の `continuity` 併用は設定検証時にエラーになる。`publication` は併用できる。上流 HTTP/2 リクエストの送信前に公開期限が切れた場合は公開設定に従った応答を返し、クォータの予約を解放する。サポートレシートでは、未送信と送信後の応答ヘッダー未受信を区別する。

## 2. 入力と生成の上限

この機能はテキスト推論の限定プロファイル。マルチモーダル、外部状態への参照、未対応の拡張フィールドは転送前に拒否する。対応するツール定義や履歴があっても、ゲートウェイはツールを実行しない。各 API の形式でそのまま転送する。

| `api` | 入力例 | 生成上限 |
|---|---|---|
| `chat` | OpenAI 互換の `messages` | `max_tokens` か `max_completion_tokens` の一方。`n` は `max_choices` 以下 |
| `responses` | `input` と明示的な `store: false` | `max_output_tokens` |
| `messages` | Claude 互換の `messages` | `max_tokens` |
| `embeddings` | 文字列または文字列の配列 | 生成用トークンは 0。ストリーム指定は受け付けない |

UTF-8、非圧縮の JSON を使用する。宣言サイズに加えて受信中の実バイト数を検査する。重複キーはネスト内も拒否する。最大 1 MiB、深さ 24、合計 4,096 ノード、各コンテナ 256 要素、ツール 32 件まで。`limits.max_body_bytes` とルートの `max_body_bytes` の小さい方を守る。`max_input_tokens` と `max_output_tokens` をモデルの実際のコンテキスト長と生成上限に合わせる。複数候補があるときは要求の出力上限に候補数を掛けた合計に対し、`max_output_tokens` を適用し予約する。

既定の入力見積もりは UTF-8 本文のバイト数に、非 ASCII バイト数の 2 倍、JSON ノードごとに 16、固定分 64 を加える。日本語や大きな構造では実際の入力より多く見積もることがある。テンプレートの展開やエンジンが自動で付加する入力にはモデル固有の差がある。厳密な制限には次のカウンターを設定し、上流でも上限を強制する。

## 3. 外部カウンターとキャンセルの接続

必要に応じて管理用の `[[upstreams]]` を定義し、次の項目を対象の `[server.inference.routes.chat]` に追加する。パスはサービスに合わせて変更する。別ホストでの運用では、信頼する CA とサービス識別子を明示した HTTPS または mTLS と、ネットワークの到達制御を使う。

```toml
tokenizer = { upstream = "control", path = "/count", timeout_ms = 1000 }
cancel = { upstream = "control", path = "/cancel", timeout_ms = 1000 }
```

- **トークン計数**　カウンターは検証済みリクエストの JSON 全体を POST で受け取り、成功時に `{"input_tokens":123}` を返す。実際のモデルと同じトークナイザー、チャットテンプレート、追加のシステム文、ツール定義を含める。利用できないときにローカル見積もりへ自動で切り替えない。カウンターにも推論先と同等の機密管理を適用する。
- **生成の停止**　上流に渡す要求 ID（`X-Request-Id`）をエンジンの処理 ID に対応付けておく。送信後の切断・期限切れで上流の読み取りを中止し、設定時はキャンセルサービスへ `{"request_id":"…"}` を POST する。サービスは同一 ID に対して安全に繰り返せるようにし、該当する生成だけを止める。2xx は要求の受理を示す。GPU 解放の確認にはエンジン側の記録も必要になる。
- **互換性**　いずれも GateAegis との連携用の契約。推論エンジン固有の管理 API と形式が異なる場合はアダプターを使う。個々のエンジンの管理 API をクライアントへ公開しない。

## 4. 受付制御と精算

`max_in_flight` はプロセス全体で同時に扱う推論要求数を制限する。`max_pending` は空きを待てる件数。待ち時間を `queue_timeout_ms` で抑える。認証後、待ち行列に入った要求はテナント間で順番に、同一テナント内で到着順に処理する。待ち行列が満杯のときは 503、テナント予算超過時は 429 を返す。キューの公平性はプロセス単位で、GPU の実行時間や処理量を保証するものではない。

`first_output_timeout_ms` は受付・本文の検証・上流待ちを含む最初の出力の期限、`progress_timeout_ms` はストリームの生成が進まない時間の上限、`total_timeout_ms` は要求全体の期限。SSE のコメント、ping、role だけの通知は有効な出力に数えない。非ストリーム応答では最初の本文を初回出力とする。通常の上流接続やヘッダー、無通信のタイムアウトも有効なため、早い方が先に発動する。

| 設定 | 意味 |
|---|---|
| `requests_per_minute` / `tokens_per_minute` | 直近 1 分間の受付回数と入出力トークン合計。秒単位の集計で境界に最大約 1 秒の余裕を持たせる |
| `max_concurrent` | テナント単位で予約を保持できる並列数 |
| `daily_cost_limit` | 受付時点の UTC 日付に属する合計上限。管理者が定義した整数の費用単位 |
| `input_cost_per_token` / `output_cost_per_token` | 予約時点のテナント別単価。価格表の自動取得や通貨換算は行わない |

各上限の 0 はその項目の制限を外す。テナントごとに少なくとも 1 種類の上限を有効にする。日次費用を制限するときは片方以上の単価を正にする。同一テナントで単価が異なるモデルを扱う場合は、安全側の単価で予約するか、価格体系ごとにテナントを分ける。

たとえば入力 100、最大出力 200、単価が入力 1・出力 3 のとき、700 単位を予約する。入力実績 90、出力実績 40 なら 210 単位で精算する。送信前の失敗は予約を解放する。送信後に確定した利用実績が取れないときは予約量を未確認の消費として残す。上流が申告と異なる量を消費する場合に備え、外部の請求書やエンジンの記録と照合する。

既定の台帳はメモリ内で、設定再読み込み後も保持される。再起動をまたぐ場合や同一ホストの複数プロセスで共有する場合は、`ledger_path` に管理者だけが書き込めるディレクトリ内の絶対パスを指定する。全プロセスで単価・上限・時刻を合わせる。ファイル、隣接するロック、作業ファイルを実行中に書き換えない。ファイル版では記録を確定してから転送し、実績の反映は非同期に行う。保存失敗や競合で安全に予約できなければ処理を受け付けない。記録の更新にはディスク I/O が伴う。複数ホストでは予算を事前に分けるか、別途集中管理する。`ledger_path`、`max_in_flight`、`max_pending`、推論機能自体の有無を変えるときは再起動する。

### 複数ホストで共通の予算を使う場合

`[server.inference]` に `quota_service = { upstream = "quota", path = "/transactions", timeout_ms = 1000 }` を指定する。`ledger_path` との併用はできない。設定の変更には再起動が必要。複数のゲートウェイから同じ残高を更新できる、独立したサービスを運用者が用意する。全レプリカで同一の権限・価格設定を使い、通信先を固定し、相互認証でゲートウェイだけに書き込みを許す。

サービスには同一パスへの JSON POST が届く。本文や顧客鍵は含まない。次の 2 件はそれぞれ予約と精算の例。

```json
{"operation":"reserve","request_id":"example-1","tenant":"team_a","predicted":{"input_tokens":100,"output_tokens":200},"ttl_ms":180000,"budget":{"requests_per_minute":120,"tokens_per_minute":120000,"max_concurrent":12,"daily_cost_limit":2000000,"input_cost_per_token":1,"output_cost_per_token":3}}
```

```json
{"operation":"settle","request_id":"example-1","tenant":"team_a","status":"measured","usage":{"input_tokens":90,"output_tokens":40}}
```

1. 予約時にテナントと要求 ID をキーにして、上限の検査と予約を単一のトランザクションで行う。承認または精算の確定後にだけ 2xx、`Content-Type: application/json`、`{"ok":true}` を返す。予算超過は 429。承認を確認できない場合は上流に転送しない。
2. `measured` は実績に置き換え、`not_sent` は解放、`unconfirmed` は予約量を未確認の消費として記録する。後二者には `usage` が付かない。精算は非同期で最大 3 回送る。同じ操作の再送で二重計上せず、異なる内容での ID 再利用は拒否する。
3. `ttl_ms` は要求全体の期限に 60 秒を足した値。精算が失われた場合はサービス側で期限を監視し、並列枠を解放して予算は未確認として残す。残高と期限はサービス側で確認し、ゲートウェイでは `gateaegis_inference_quota_remote_operations_total` の操作別の結果を監視する。

## 5. 観測する指標

管理用の `/metrics` で `gateaegis_inference_` を接頭辞とする系列を確認する。HTTP 側の TTFB と、以下の推論側の時計は区別する。プロキシの観測時刻にはエンジンの処理、ネットワーク、下流の背圧が影響する。利用者の画面に描画された時刻を測るにはクライアント側も計測する。

| 接頭辞以降 | 意味 |
|---|---|
| `requests_total{outcome}` | `completed`、`incomplete`、`upstream_error`、`cancelled`、`timeout`、`rejected`。通常のルート認証など推論処理に入る前の拒否は HTTP 側で確認 |
| `first_body_seconds` | 最初の非空本文フレーム。コメントを含み得る |
| `ttft_seconds` | SSE の最初の有効なテキストまたはツール出力。role、ping、空の delta を除外 |
| `first_visible_output_seconds` / `first_tool_output_seconds` | テキストとツール出力を分けた初回時刻 |
| `event_interval_seconds` / `content_interval_seconds` | 有効イベント間隔とテキストイベント間隔。複数トークンがまとまる場合がある |
| `estimated_tpot_seconds` | 先頭から最後の有効出力までを報告出力トークン数から 1 を引いた数で割った推定。終端イベントだけの遅れを分離 |
| `estimated_itl_seconds` | 連続する有効イベントで累積出力トークン数の増加が分かる場合に、経過時間を増分で割った区間推定。最終 usage だけの場合は標本なし |
| `generation_duration_seconds` / `request_duration_seconds` | 初回出力からプロトコル上の終了までと、要求開始から最終処理結果まで |
| `input_tokens_total` / `output_tokens_total` / `usage_observed_total` | 上流から確認したトークン数と実績の取得件数。推定だけの値を含めない |
| `quota_cost_units_today` / `quota_tokens_today` | 当日の予約・実績・未確認を集計。共有台帳を読む複数プロセスの同じ残高を合算しない |
| `quota_active` / `quota_unconfirmed_today` / `quota_snapshot_timestamp_seconds` | ローカルまたは共有ファイルの未精算枠数、当日未確認件数、観測時刻。ファイルの計測値は非同期更新のため時刻を併せて確認 |
| `quota_storage_failures_total` | ファイル台帳を安全に更新できなかった回数。保存先の権限・空き容量・ロック競合を確認 |
| `observation_limited_total` | 観測用の大きさ上限を超えた応答。SSE の転送用バイト列は解析上限で切り捨てない |
| `active_admissions` / `pending_admissions` / `queue_duration_seconds` | 受付中・待機中の件数と待ち時間の集計 |
| `request_buffer_reserved_bytes` | 検証・転送のために予約したリクエスト本文の容量。プロセス全体で 32 MiB まで。転送中の応答や JSON の解析用メモリは別 |
| `cancellation_total{result}` | 停止通知の試行、受理、失敗、未確認。失敗は未確認にも含まれる。停止先が未設定なら未確認のみ増える |

SSE の解析は 1 イベントあたり 64 KiB、非ストリーム JSON の観測は 256 KiB まで。HTTP 200 の後にストリーム内で失敗した場合、HTTP ステータスは送り直せない。HTTP 成功率だけで判断せず、終了理由、未確認分、上流の待機数を併せて確認する。下流が停止しても期限が作動するよう、応答は 1 フレーム分の待機枠で受け渡す。

## 6. 受け入れ試験

```sh
cargo test --locked -p gateaegis-core --lib inference::
cargo test --locked -p gateaegis-core --test inference_gateway
cargo build --release --locked -p gateaegis
python scripts/inference_sse_probe.py --gateaegis-bin target/release/gateaegis --repeat 7
python scripts/inference_bench.py --gateaegis-bin target/release/gateaegis --mode open --rate 16 --requests 16 --concurrency 6 --workload short:32:8:3 --workload long:128:16:1 --repetitions 2 --slo-ttft-ms 500 --slo-completion-ms 1500 --output target/mock.json
```

Windows の場合は実行ファイルに `.exe` を付ける。`inference_sse_probe.py` は短い模擬 SSE で、全体圧縮をオンにしても最初の回答が終端より先に届くことを調べる。推論ルートの認可や精算は Rust の統合試験で別途確認する。

Windows のループバックで、通常のプロキシルートとリリースビルドを使って各条件を 7 回ずつ測定した。模擬上流は約 300 ms で最初のテキストを送信し、その約 300 ms 後に終了する。次の表は**最初のテキストを受信してから終端を受信するまでの時間**の中央値。0 に近い場合は終端まで待たされている。これはストリーミングの回帰試験であり、GPU の推論性能を測るものではない。

| 圧縮設定 | [変更前](benchmarks/inference-sse-f9cf27a.csv) | [変更後](benchmarks/inference-sse-p0.csv) |
|---|---:|---:|
| 全体で無効 | 301.22 ms | 301.18 ms |
| 全体で有効 | 0.00 ms | 301.31 ms |
| 全体で有効、ルートで無効 | 301.20 ms | 301.11 ms |

`inference_bench.py` は Python 3.11 以降で動作する。上記の `--gateaegis-bin` を指定すると合成データを返す認証・推論サービスと、推論ルートを持つ一時的な GateAegis をループバックで起動し、直結とゲートウェイ経由を同一の負荷で比較する。このモードでは API キーや外部接続先の指定を受け付けない。`--gateaegis-bin` と `--endpoint` を両方省略すれば内蔵モックだけを使う。

実際の Chat Completions 互換 API と比較するには、検証専用の環境で上記の設定例を起動し、認証サービスが受け付けるトークンを環境変数 `GATEWAY_BENCH_KEY` に設定する。次の例はローカルの GPU 1 枚を複数の経路から順に利用する想定。要求は実際に処理され、費用と予算を消費する。

```sh
python scripts/inference_bench.py --endpoint direct=http://127.0.0.1:8000/v1/chat/completions --endpoint gateway=http://127.0.0.1:8181/v1/chat/completions --endpoint-key-env gateway=GATEWAY_BENCH_KEY --model chat-small --gpus direct=1 --gpus gateway=1 --requests 16 --rate 4 --repetitions 2 --workload short:32:16:3 --workload long:128:64:1 --output target/comparison.json
```

- `--workload` は「名前・入力の単語数・出力上限・重み」の順。短文と長文それぞれの p99、成功数、SLO 達成件数/秒を確認する。実際の入力トークン数はモデルで異なる。
- `open` は予定到着時刻を基準にし、負荷生成側で並列枠が足りないときも `client_shed` として分母に含める。`closed` は完了後に次を送る。比較時はモデル、テンプレート、GPU、SLO、シード、負荷の条件をそろえる。
- `--cancel-fraction 0.1 --cancel-after 0.05` で計画切断を混ぜられる。計画切断は SLO の分母から除く。`--slo-tpot-ms` で TPOT も条件にできる。GPU 数は指定値で、GPU 使用率や解放時刻は別途取得する。

## 7. 本番環境での判定

| 確認項目 | 手順と合格条件 |
|---|---|
| 経路と認可 | 公開するホスト・パス・メソッドを `explain request` で確認し、認証済みテストユーザーで許可モデルと不許可モデルを試す。不許可要求はトークンカウンターにも推論サーバーにも到達しない |
| トークン上限 | 利用するモデル版・テンプレートごとに、日本語、会話履歴、ツール定義を含む代表入力で計数結果とエンジンの usage を照合する。出力制御と合計コンテキスト長をエンジン側でも検証する |
| キャンセル | 受付待ち、上流応答待ち、生成途中の各段階でテスト要求を停止し、対象要求だけが消えることを確認する。切断時刻、ゲートウェイの検知時刻、エンジン側の生成停止・枠解放時刻を照合し、残存処理時間の p95、p99 を求める |
| 通信経路 | 実際に使用する HTTP/1.1、HTTP/2、HTTP/3 と各中継機器の組み合わせで初回出力と切断を測る。切断を上流に伝えるまでの時間は下流の実装や接続状態にも依存する |
| 利用量と障害 | 途中切断、プロセス再起動、台帳への接続失敗を試し、未確認分が消えず、再送で二重計上されず、予算を確認できないときに新規の推論が始まらないことを確認する。再起動試験には永続台帳か外部サービスが必要 |
| 混在負荷 | 実際の比率と到着率で短文・長文を同時に流す。短文の p99、長文の SLO 達成件数/秒、テナント別の待ち時間を測り、契約値と比較する。テナントをラベルに持たない集計指標はクライアント側の計測で補う |
| 秘密情報 | 専用の合成データでテストし、認証・計数・推論・ゲートウェイ各段のログ、トレース、エラー、ベンチマーク結果に資格情報や本文が含まれないことを確認する |
