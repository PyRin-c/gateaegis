# vLLM ワーカーの選択と段階的な導入

[English](inference-routing.md) ・ [推論 API の基本設定](inference_ja.md) ・ [2 台の設定例](../examples/gateaegis.inference-routing.toml)

## どこで使うか

同じモデルを提供する複数のワーカーに要求を振り分ける。最初は `observe` で、通常の重み付き P2C と負荷指標を使った候補の違いを記録する。P2C は候補から 2 台を選び、処理中の要求数と重みで比較する方式。1 台しかない場合は主に状態観測に使える。設定を省略したルートでは指標を取得しない。

複数のモデル、異なる版や LoRA、異なるテナント分離要件、地域ごとの処理要件にはプールを分ける。同じモデル名で異なる重み・トークナイザー・テンプレートを提供しない。エンジンの設定、アクセス制御、モデルの完全性は別途確認する。ゲートウェイが確認するのは許可されたプールとモデル識別子で、メトリクスだけではワーカーの実体を証明できない。

## 1. 監視から始める

```sh
cargo build --release --locked -p gateaegis
target/release/gateaegis check --config examples/gateaegis.inference-routing.toml
target/release/gateaegis run --config examples/gateaegis.inference-routing.toml
```

Windows では実行ファイルに `.exe` を付ける。例は `127.0.0.1:8181` だけで待ち受ける。9001 の認証サービスで検証したテナント名 `team_a` を返し、8000 と 8001 に同じ `chat-small` を配置する。認証サービスとエンジン、特に `/metrics` は非公開にする。ホストをまたぐ場合は、上流を TLS で検証し必要に応じて相互認証を使う。ルートの顧客鍵を指標取得に流用しない。

```toml
[server.inference.routes.chat.routing]
model = "chat-small"
mode = "observe"
metrics_path = "/metrics"
poll_interval_ms = 1000
scrape_timeout_ms = 500
stale_after_ms = 3000
```

| 設定 | 挙動 |
|---|---|
| `model` | 完全一致の 1 モデル。ルート側にも `models` があれば同じ 1 件を指定する。テナントの許可範囲も適用する |
| `mode` | `observe` が既定。実際に負荷を考慮して選択するときだけ `enforce` を指定する |
| `metrics_path` | エンジンの同じアドレスへ送る GET の固定パス。既定は `/metrics` |
| `poll_interval_ms` | 100〜60,000 ms。収集はバックグラウンドで行い、同時取得はサーバー全体で最大 8 件 |
| `scrape_timeout_ms` | 接続から読み取りまで 1 ms 以上、収集間隔以下。非圧縮の応答を 1 MiB まで受け付ける |
| `stale_after_ms` | 収集間隔と取得期限の合計以上、300,000 ms 以下。大規模な構成では収集枠の待ち時間も見込む |

上流は `lb_policy = "p2c_least_requests"`、1〜32 個の重複しない IP とポートの組で構成する。対象は全プール合計 1,024 個まで。同じ上流を共有する推論ルートは同じ設定にする。SRV や固定セッション用 Cookie は使用しない。

## 2. 観測値と判断の境界

[vLLM の公開指標](https://docs.vllm.ai/en/stable/usage/metrics/)のうち、次の 3 系列を同一の `model_name` とエンジンごとにそろえる。実機のバージョンを固定し、ロールアウト前に実際の出力を照合する。

```text
vllm:num_requests_running{model_name="chat-small",engine="0"} 4
vllm:num_requests_waiting{model_name="chat-small",engine="0"} 1
vllm:kv_cache_usage_perc{model_name="chat-small",engine="0"} 0.65
```

複数エンジンが同じワーカーに属する場合、実行中・待機中の件数は合計し、KV 使用率は最大値を使う。KV 使用率の 1 は 100% を表す。任意の追加指標には `vllm:prefix_cache_queries_total`、`vllm:prefix_cache_hits_total`、`vllm:time_to_first_token_seconds` と `vllm:request_queue_time_seconds` の各 `_sum`・`_count` がある。差分から区間の比率と平均を求める。集計されたヒット率から個々の要求のキャッシュ位置を推定しない。プロンプトやテナントのハッシュ索引は作らない。

### 指標の取得間隔より短い時間で要求が集中したとき

モデルの認可と利用量の予約後、利用可能な同一優先度の候補を比較する。同じワーカーへの割り当てを決めた時点で、そのワーカーの処理中件数に 1 件を加える。完了、切断、転送前の中止ではすぐに解放する。たとえば、直前の観測で空いていたワーカーに 3 件を続けて割り当てると、次の観測を待たずに 4 件目の選択に反映される。

```text
観測件数 = 実行件数 + 待機件数
外部負荷の推定件数 = max(0, 観測件数 − 取得開始時に送信済みで未完了だった自分の要求数)
スコア = (1 + 現在の自分の処理中件数 + 外部負荷の推定件数 + 補正) / 実効重み
```

スコアが小さい方を優先する。同点の候補に P2C の選択先があればそれを使う。先頭の 1 は今回の要求。観測と転送は同期していないため、外部負荷は近似値となる。取得開始と同時刻の転送は開始後として扱う。取得中に自分の要求が完了しても、取得開始時の件数は変えない。複数ゲートウェイでは他のゲートウェイの新しい配分が次の観測まで見えない。

補正の合計は最大 0.875 件相当。同じ重みなら、処理中の推定件数が 1 件以上少ない側を優先する。[計算の実装](../crates/gateaegis-core/src/inference/routing.rs)では次の要素を使う。

| 補正 | 最大値 | 扱い |
|---|---:|---|
| 外部負荷と待機 | 0.25 | 外部負荷は 1 件、外部負荷の範囲で考慮する待機数は 2 件でそれぞれ頭打ち |
| KV 使用率 | 0.25 | 使用率の二乗。観測時の処理が終わるにつれて係数を最大時の 1/4 まで下げる |
| キュー時間・初回出力時間 | 各 0.125 | 各系列が全候補でそろったときだけ区間平均を 1 秒で打ち切り、観測時の負荷の残存割合を掛ける |
| 予約トークン | 0.125 | 処理中と今回の見積もり合計を 32,768 トークンで打ち切る。受付時の上限・精算には影響しない |

### 縮退と除外

- `h3` は指標の取得ごとに専用の QUIC 接続を使う。`prefer_h3` の QUIC 接続待ちは取得期限の半分と上流接続タイムアウトの短い方を上限とする。ハンドシェイクがタイムアウトした場合に限り、残り時間で TLS の ALPN が h2 の接続に切り替える。
- 両モードとも、受動監視の一時除外で全候補がなくなった場合、既定では認可済みで能動監視に合格し `down` でない候補から通常の P2C で選ぶ。この場合に 503 を返すには `ejection_fail_closed = true` を設定する。ワーカーの復帰は次回の選択から反映する。選択済みの予備系や一時除外中に選んだ送信先が送信時の検証に合格すれば、そのまま転送する。
- 必須系列が欠ける、取得に失敗する、値が古い、カウンターが巻き戻る、プロセスやエンジンの交替を検出した場合は、健全な許可プール内で P2C に戻る。状態の取り直しを待つために要求を保留しない。
- 別のモデルが明示されたワーカーは候補から除外する。その後に取得が途絶えても、適合が再確認できるまで除外を維持する。適合する候補がないときはエンジンに転送しない。新規追加やアドレスの再利用は設定の再検証を伴う手順で行う。
- 導入直後や取得障害時は設定したプールそのものを信頼する。依存するモデルの配置が変わる場合は、先に流入を止めてから更新する。

### 完了までの推定時間で振り分ける

上記の件数ベースの選択は `estimated_time` を省略した場合の動作。入力処理と出力生成の速度が異なるワーカーを比較する場合は、[設定例](../examples/gateaegis.inference-estimated.toml)のように次の表を追加する。まず `routing.mode = "observe"` で評価し、転送先を変更するときに `"enforce"` に切り替える。時間推定だけなら末尾の KV 関連 3 行は不要。

```toml
[server.inference.routes.chat.routing.estimated_time]
prefill_us_per_token = 500
decode_us_per_token = 4000
parallelism = 2
kv_revision = "chat-small-r1"
kv_block_tokens = 16
kv_max_age_ms = 500
```

1. 入力と出力の 1 トークン当たりの時間をそれぞれ 1〜60,000,000 µs で指定する。`parallelism` は同時に進行できる実効要求数で、各ワーカー共通の 1〜4,096。実際の並列度と入力長で計測して設定する。推論受付の同時実行上限は変わらない。
2. [vLLM の公開指標](https://docs.vllm.ai/en/stable/usage/metrics/)がそろえば、連続する 2 回の取得結果から、下表の分子と分母の差分をエンジンごとに求めて合算し、その比を使う。最初の測定値から設定値の ⅛〜8 倍に制限し、次回から新しい値を 25% ずつ反映する。両方の増分がゼロなら元の有効期限まで前の値を使う。欠測や不整合のある工程、期限切れの工程は設定値で見積もる。必須の負荷指標が利用できない場合は P2C に戻る。
3. **処理時間**は、再利用できない入力と予約した出力上限のトークン数に、それぞれの 1 トークン当たりの時間を掛けて合計する。1 件を最大 24 時間として扱う。出力が短く終わる要求では過大に見積もることがある。
4. **待ち時間**は、実効枠が埋まれば先行要求の残り処理時間の合計を枠数で割って見積もる。転送前の予約は全量、転送中は並列度に応じて経過分を差し引く。推定を超過した要求にも終了まで少量の負荷を残す。外部要求は今回の要求を全量処理する時間で近似し、外部で待ちが観測された分は空き枠があっても考慮する。終了、失敗、切断で予約を解放する。
5. 処理時間と待ち時間に、全候補で取得できたキュー時間と KV 占有率による補正を加え、実効重みで割る。キューの補正は全量を処理する時間、KV の補正は全入力の処理時間の ¼ を上限とする。最小の候補を選び、同点なら P2C の選択を優先する。ワーカーの順位付けにだけ使い、テナント間の順番や同一テナントの FIFO は維持する。

| 工程 | 分子の系列 | 分母の系列 |
|---|---|---|
| 入力処理 | `vllm:request_prefill_time_seconds_sum` | `vllm:request_prefill_kv_computed_tokens_sum` |
| 出力生成 | `vllm:inter_token_latency_seconds_sum` | `vllm:inter_token_latency_seconds_count` |

### 今回の入力で再利用できる KV を伝える

`kv_revision` を指定すると、[信頼する計数サービス](inference_ja.md)への既存の POST に、検証済みテナントを示す `X-GateAegis-KV-Tenant` と配備の版を示す `X-GateAegis-KV-Revision` を追加する。`X-Request-Id` はゲートウェイが生成する。クライアントからの自己申告は採用しない。例では `127.0.0.1:9002/count` が次のように応答する。ID は実際の要求の値を返す。

```json
{
  "input_tokens": 257,
  "kv": {
    "request_id": "4b71825d118ce7fd92854a392531bc26-1",
    "tenant": "team_a",
    "revision": "chat-small-r1",
    "workers": [{
      "endpoint": "127.0.0.1:8000",
      "process_start_time_seconds": 1730000000.25,
      "cached_tokens": 224,
      "age_ms": 5
    }]
  }
}
```

- 配備の版は英数字と `._-` の 1〜128 文字で指定し、モデルの重み、トークナイザー、テンプレート、アダプター、KV 形式が変わるたびに更新する。`cached_tokens` は同じテナントの入力先頭から連続してワーカーに残っている、再利用可能な完全ブロックの長さ。例では 257 トークンのうち 33 トークンを処理する。設定値で計算すると入力処理は 128.5 ms から 16.5 ms に減る。他の条件が同じでも、待ち時間の差が 112 ms を超えればキャッシュのない側を選ぶ。
- [計数サービス用の関数例](../examples/inference_kv_adapter.py)の `tokenizer_response` に、テンプレート適用後の全トークン ID とエンジンが確認した `ResidentPrefix` を渡す。例は最終トークンを除外してブロック単位に切り下げる。常駐情報を取得するエンジン連携は配備側で用意する。退避や同期断を反映できないときは `{"input_tokens":257}` だけを返す。トークン列をログに残さない。
- `kv_block_tokens` は 1〜4,096（既定 16）、`kv_max_age_ms` は 1〜300,000（既定 1,000）。確認時点からの `age_ms` に計数呼び出し開始からの時間を加え、期限以上になった候補、最新の `process_start_time_seconds` が欠落または一致しない候補には短縮を適用しない。転送時にも再確認して残り仕事量を更新する。
- 応答は最大 16 KiB、候補は最大 32 件。要求 ID・テナント・版の不一致、候補外アドレス、重複、ブロック境界違反、入力超過などがあれば KV 情報を一括で無視する。正常な入力数は維持する。計数失敗、サイズ超過、入力数の欠落やゼロでは転送しない。予算予約と上限判定には常に全入力を使う。
- ゲートウェイは KV 本体、応答、プロンプトの索引を保存しない。エンジンの[プレフィックスキャッシュ分離](https://docs.vllm.ai/en/stable/design/prefix_caching/)は配備側で行う。ゲートウェイは `cache_salt` を自動付与しない。ワーカーごとのプロセス識別やテナント隔離を確保できない構成では `kv_revision` を省略する。

## 3. 運用メトリクス

非公開の管理用 `/metrics` に出力される `gateaegis_inference_routing_` 以下の系列を参照する。モデル名やアドレス、要求 ID はラベルに含めない。

| 系列 | 見方 |
|---|---|
| `decisions_total{mode,result}` | `agreement` は候補一致、`different` は候補の相違。実際の転送先が変わるのは `enforce` の場合。`p2c_fallback` と `unavailable` は縮退と転送不可 |
| `scrapes_total{result}` | 正常、接続・取得失敗、形式不正、カウンター初期化、モデル不一致を区別する |
| `workers{state}` | 利用できる標本がある台数と、鮮度切れ・欠測を区別する |
| `running_requests` / `waiting_requests` / `maximum_kv_usage_ratio` | 新鮮な観測値から集約した実行数、待ち数、最大 KV 使用率 |
| `outstanding_tokens` | ルーティング対象の要求で保持中の入力見積もりと出力上限。実際の消費量は推論側の usage で確認する |
| `mean_worker_prefill_seconds_per_token` / `mean_worker_decode_seconds_per_token` | 観測できたワーカーの区間値の平均。平滑化する前の 1 トークン当たりの秒数 |
| `estimates_total{mode,stage,kind}` | 時間推定を使った推薦と実際に採用した転送の件数。`kv_reuse` は `estimated_time` の内数。実際の再利用量は推論先で確認する |
| `mean_worker_prefix_hit_ratio` / `mean_worker_ttft_seconds` / `mean_worker_queue_seconds` | 区間値があるワーカーの平均。標本がないときは出力しない |

複数のゲートウェイで同じワーカー群を監視するとき、同じエンジンの実行件数を合算しない。再読み込みをまたぐ評価では推論受付の集計とエンジン側の残存要求も照合する。

## 4. 本番投入前の比較

[推定時間と KV 再利用の比較](benchmarks/inference-estimated_ja.md)、[経路選択の変更前後の比較](benchmarks/inference-routing_ja.md)、[初回の単一 GPU・模擬ワーカー試験](benchmarks/inference-p1_ja.md)に条件と生データを記載した。

Python 3.11 以降で実行する。以下はリポジトリのルートで実行する Bash の例。配布版では `--gateaegis-bin` に展開した実行ファイルを指定する。試験ごとに出力先を変える。`--raw` と `--windows` は新しいファイルに限る。

```sh
python scripts/inference_bench.py compare \
  --gateaegis-bin target/release/gateaegis --scenario recovery \
  --workers 2 --worker-slots 2 --mode open --rate 22 --concurrency 10 \
  --duration 5 --repetitions 5 --warmup 4 --window-seconds 1 \
  --workload short:32:8:3 --workload long:256:16:1 \
  --slo-ttft-ms 150 --slo-completion-ms 500 --slo-tpot-ms 40 \
  --raw recovery.jsonl --windows windows.jsonl --output summary.json
```

- 通常は P2C、observe、enforce を比較する。手元にある信頼済みの旧版で比較する場合は `--reference-gateaegis-bin ./previous/gateaegis --baseline reference` を追加する。現行 P2C、旧版 enforce、現行 enforce の 3 条件に切り替わる。実行ファイルの SHA-256 と各方式の対応は `settings.mock.release_comparison` で確認する。
- `steady` は均一、`skew` は片方の実行枠を 1 つ占有する。`recovery` では測定時間の 15%、35%、55%、75% の順に、占有開始、全台の指標停止、指標復旧と占有先変更、管理 API でのワーカー交代を実行する。ループバック専用の模擬試験で GPU は使わない。
- `heterogeneous` では入力と出力の処理速度が異なる 2 台、`locality` ではそれぞれ直近の入力先頭を 1 つ保持する 2 台を使う。同じバイナリと計数呼び出しで `pressure`、`estimated`、`kv` を比較する。ワークロード名ごとに別の入力先頭を作る。各回の `loopback_observations.measured_work` はウォームアップ分を除いた値。`kv_reuse_dispatches` とワーカー側の `cache_hits`、`reused_input_tokens` を比較する。ワーカー側の数値には従来方式で偶然一致した分も含まれる。
- `targets[].runs[].loopback_observations` で `control_succeeded`、更新世代、旧ワーカーの完了、更新確認後の旧宛て件数、予約解放を確認する。切り替えをまたいだ処理がなければ、長い出力で再度試す。計測窓は完了・失敗などの結果を観測した時間で集計する。
- 実機では同一のモデル・版・GPU 構成、認証、予算、TLS、ログ、接続設定、キャッシュの温度をそろえる。以下の環境変数に検証先の Chat Completions の完全な HTTPS URL と試験専用の鍵を設定する。複数のゲートウェイを比較する場合、同じ上流プールに別の要求を同時投入しない。

```sh
python scripts/inference_bench.py compare --baseline p2c \
  --endpoint "p2c=$P2C_CHAT_URL" --endpoint "enforce=$ENFORCE_CHAT_URL" \
  --gpus p2c=2 --gpus enforce=2 --api-key-env BENCH_API_KEY \
  --model chat-small --prompt-style exact_reply \
  --workload short:32:64:3 --workload long:256:64:1 \
  --mode open --rate 12 --concurrency 16 --duration 120 --repetitions 5 \
  --slo-ttft-ms 1000 --slo-tpot-ms 50 --slo-completion-ms 10000 \
  --raw site.jsonl --windows site-windows.jsonl --output site.json
```

`--workload` は名前、入力に繰り返す単語数、出力トークン上限、相対頻度の順。`--prompt-style exact_reply` は短い固定回答の一致を検査する。長文の生成性能は別に測る。プロンプト・出力本文・認証値を保存しない。ラベルは試験記号に限定する。記録は管理者専用の場所に置き、検証が済んだら保存規程に従って削除する。

**判定**　予定到着から最初の非空テキスト、終端と EOF、推定 TPOT の全条件を満たした件数を、投入期間と最後の結果までの経過時間の長い方で割る。TPOT は有用なイベント間の時間と上流の出力数を使う近似値。計画的なキャンセル以外は拒否や送信待ち超過も達成率の分母に残す。既定で負荷ごとに達成率 99% 以上、平均出力長が基準の 95% 以上を求める。固定回答の短い課題だけでは実用上の回答品質を判定できない。

GPU 数を明示した実機の比較で、5 組以上の試行の対応差の 95% 信頼区間が正で、各負荷の品質条件も満たす場合だけ `enforce` を一部に導入する。入力や負荷帯を変えて結果が再現することを確認する。差が不明な範囲では `observe` を維持する。時系列の相関や小標本の影響を考慮し、別日の試行も残す。

## 5. 配備ファイルの照合

配布物は先に[来歴と SBOM を検証](security/release-verification_ja.md)する。現場で使うファイルは読み取り専用の配備ツリーにまとめる。次の `inventory.json` の出所と版は例なので、承認した値に置き換える。

```json
{
  "version": 1,
  "artifacts": [{
    "role": "policy",
    "path": "examples/gateaegis.inference-routing.toml",
    "source": "platform/gateway-policies",
    "revision": "git:0123456789abcdef0123456789abcdef01234567"
  }]
}
```

```sh
python scripts/inference_manifest.py create --root . --inventory inventory.json --output deployment.json
# On the deployment host
python scripts/inference_manifest.py verify --root . --manifest deployment.json --expected-sha256 "$APPROVED_SHA256"
```

作成時の標準出力は台帳の SHA-256。承認者が照合し、署名付き配備設定など、対象ホストとは独立した経路で `APPROVED_SHA256` を渡す。検証に失敗したら起動・再読み込みを中止する。CLI は署名発行、版の真正性の確認、未記載ファイルの検出や起動時の自動検証を行わない。検証から読み込みまで変更できない領域で使う。

- 役割は `tokenizer`、`template`、`model_mapping`、`pricing`、`policy`、`plugin`。出所は論理名だけを使う。鍵・顧客識別子・認証情報付き URL を含めない。
- `revision` は出所の Git コミット全長または `sha256:` と小文字 64 桁。配備ファイルそのものの SHA-256 はツールで別に計算する。台帳は最大 1 MiB、256 ファイル、各 1 GiB、合計 4 GiB。モデル本体は別途検証する。

### 外部処理のデータと保存期限

以下は合成データで試験する環境の運用例。ゲートウェイは外部サービスのデータ削除を実行できない。実運用前に委託先の責任者、保管場所、削除方針、バックアップを含む期限と削除確認手段を決める。各種ログやトレースでも同じ条件を守る。

| 送信先 | 送信内容 | 保存の上限例 |
|---|---|---|
| 推論エンジン・外部トークナイザー | 検証した要求本文と要求 ID。KV 連携時は計数サービスに検証済みテナントと配備の版も送信 | メモリ上で処理し本文をログに記録しない。エンジンの共有キャッシュと常駐情報の保管方針を別途確認する |
| キャンセルサービス | ゲートウェイ発行の要求 ID | 処理停止または要求期限まで |
| 外部予算管理 | テナント、要求 ID、見積もり、期限、上限・単価、精算結果と利用数 | 二重精算防止・照合に必要な期間を含め、試験終了後 7 日以内に削除 |
| ワーカーの指標取得先 | 固定パスの GET。利用者の認証情報や推論本文は含まない | 個別の取得ログは残さず、運用集計のみ 30 日 |
| 比較試験の集計先 | 所要時間、ステータス、出力数、合否、模擬ワーカー名 | 要求別データ 7 日、匿名集計 30 日。公開用の合成試験記録は別に内容を確認する |

追加の [WASM プラグイン](wasm-plugins.md)は版と権限、参照可能なヘッダー、出力先と保持期間を個別に審査する。推論本文へのアクセスが必要な拡張はこの設定例の範囲外。

## 6. 更新、復旧と監査

1. 旧構成を保存し、新版で設定と台帳を検証する。管理 API は非公開にする。別プロセスへ更新する場合は先に同じ予算管理を使えることを確かめる。準備済みの新プールへ段階的に切り替える。
2. 旧プールへの新規配分を止める。旧ストリーム、予約、実エンジンの待ち件数と実行件数が解消するまで旧ワーカーを残す。負荷や失敗率が悪化したら `observe` に戻す。モデル不一致ではプールを止め、配置と台帳を再確認する。
3. 長時間試験は実機の比較例を `--duration 86400 --repetitions 1 --window-seconds 60` に変えて行う。各経路に 24 時間ずつかかる。生データ用の空き容量を確保するか `--raw` を外す。CPU、RSS、FD、KV、GPU 電力、切断後の残存生成をホスト側でも追跡する。外部 URL モードではワーカー交代や指標停止は運用側で行い、時刻を記録する。
4. 独立レビューにはソース版、バイナリのハッシュ、台帳、比較条件と結果、[SEC-008](security/requirements_ja.md)、[脅威モデル](threat-model/threat_model_ja.md)を渡す。認可・経路分離、入力と指標の上限、予約精算、ログ、移行と復旧を範囲に含め、指摘ごとに担当、修正差分と再確認結果を残す。自動試験と独立監査の結果は別々に報告する。
