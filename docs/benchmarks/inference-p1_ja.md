# 推論ゲートウェイの比較と更新試験

2026 年 12 月 28 日にローカルで測定した。**実運用への推奨は `observe` のまま**。1 台の実 GPU では 5 経路とも予定した負荷を処理できた。複数ワーカー試験は選択と復旧を確認するための模擬試験で、実 GPU 当たりの改善には別の測定が必要になる。[導入条件と実機での再試験手順](../inference-routing_ja.md)

## 測定条件とデータ

- Windows 11 Pro 26300、Core Ultra 9 285K、Python 3.13.5、Rust 1.100.1。GateAegis は `f9cf27a` に推論機能を追加した作業ツリーで `cargo build --release --locked -p gateaegis` を実行した。実行ファイルの SHA-256 は `c7455b731777fff9e31e5d2607ef1ff6f05d3b457cfa7882d76a88bdb2e59d81`。署名済みの配布版とは区別して扱う。
- 各経路の試行ごとに 4 件をウォームアップし、計測から除外。乱数シード 1、同じ到着予定と入力列で順番を巡回して 5 回測った。HTTP/1.1、ループバック、TLS なし、クライアントは要求ごとに新規接続。負荷生成器も同じホストで動作する。
- 合格条件は SSE の正常終了、初回可視テキスト、EOF までの完了、推定 TPOT の同時達成。実 GPU 試験は固定回答の一致も必要。達成件数を投入期間と最後の結果までの期間の長い方で割った値を「達成件/秒」と記す。完了までの時間には負荷生成器の送信遅延も含む。
- 表の時間は ms。要求単位の生データを全 5 回分まとめ、完了した要求の各値を昇順に並べて `ceil(n × p / 100)` 番目を使用した。JSON 集計は長時間のメモリ消費を抑えるため幅 2% のヒストグラムで近似する。各経路の p99 同士の差からゲートウェイ単体の追加時間を算出することはできない。
- 信頼区間は対応する各回の達成件/秒の差に対して、4,000 回の復元抽出で平均差の中央 95% を算出した。5 組は小標本であり、同じマシンで連続実行した試行には相関があり得る。

| 試験 | 条件・集計・運用状態 | 要求単位 | 時系列 |
|---|---|---|---|
| 単一 GPU | [JSON](inference-p1/gpu.json.gz) | [JSONL](inference-p1/gpu.jsonl.gz) | [JSONL](inference-p1/gpu-windows.jsonl.gz) |
| 模擬ワーカーの偏り | [JSON](inference-p1/skew.json.gz) | [JSONL](inference-p1/skew.jsonl.gz) | [JSONL](inference-p1/skew-windows.jsonl.gz) |
| 指標停止とワーカー交代 | [JSON](inference-p1/recovery.json.gz) | [JSONL](inference-p1/recovery.jsonl.gz) | [JSONL](inference-p1/recovery-windows.jsonl.gz) |

ファイルは gzip 圧縮。要求の記録は `target`、`repetition`、`index` で識別する。圧縮前の JSON の空白を除いて内容を保持した。試験用の入力を使用し、プロンプトや応答本文、URL、認証値は記録に含めていない。

## 単一の実 GPU での確認

RTX 5080 1 台、ドライバー 610.88、llama.cpp `59b7165`、CUDA 13、LFM3-VL-2B-Abliter8-Q8_0.gguf、テキストのみ。全 25 層を GPU に配置。4 スロット、総コンテキスト 8,192、推論フラグ `--reasoning off --seed 7`。各経路に対して最初に短文と長文を 1 件ずつ通して応答を照合し、同じサーバーを維持した。繰り返しプロンプトのためキャッシュが効きやすい。

| 経路 | 達成件数 | 達成件/秒 | 初回 p50 | 初回 p95 | 完了 p99 |
|---|---:|---:|---:|---:|---:|
| 直結 | 100/100 | 12.00 | 24.39 | 35.67 | 56.61 |
| NGINX | 100/100 | 12.00 | 24.72 | 35.18 | 57.53 |
| GateAegis 通常ルート | 100/100 | 12.00 | 22.55 | 35.19 | 58.20 |
| GateAegis 推論 P2C | 100/100 | 12.00 | 23.83 | 35.26 | 58.74 |
| GateAegis 推論 observe | 100/100 | 12.00 | 24.23 | 37.73 | 57.60 |

各経路に短文 78 件・長文 22 件。生成上限は 64、全応答で実績は 4 トークン。指定した短い回答の一致と SSE 終端を 500/500 件で確認した。投入レートが低く、直結に対する達成件/秒の差の区間は全て [0, 0]。長文生成、最大負荷、実際の vLLM の選択性能はこの試験の対象外。

**経路の違い**　直結に認証はない。残りは同じローカル認証スタブで成功応答と検証済みテナントを返した。認証処理の呼び出しコストは含むが、実際の資格情報検証は含まない。推論ルートはモデル許可、受付、予算、ストリーム計測を有効化。llama.cpp は vLLM の必須系列を出さないので、`observe` は取得を試みて P2C で処理する。ここでワーカーの選択肢は 1 台だけ。

**再現**　[NGINX 1.30.9 Windows 版](https://nginx.org/en/download.html) は [公式鍵](https://nginx.org/en/pgp_keys.html)で ZIP の署名を確認した。ZIP の SHA-256 は `db2abd0f1a9fcee92a07ecaeb929a721fe40efe1171ea8cecb3317297791559a`。[ループバック比較設定](inference-p1/nginx-loopback.conf)は上流 keepalive 32、応答バッファリング・圧縮・再試行を無効化している。

[推論設定例](../../examples/gateaegis.inference.toml)のモデル名 `chat-small` を `benchmark` に置換。試験用 team_a の分間要求 10,000、分間トークンと日次上限 100,000,000、同時数 32。通常ルートでは `server.inference` 以下を省き、observe では chat の routing に `model = "benchmark"` と `mode = "observe"` を追加する。認証スタブは `/verify` に HTTP 200、`X-Verified-Tenant: team_a` と空本文を返す。各プロセスのポートは試行時に自動割り当てした。以下は固定ポートでの例。

```sh
python scripts/inference_bench.py compare --baseline direct --model benchmark \
  --endpoint direct=http://127.0.0.1:8000/v1/chat/completions \
  --endpoint nginx=http://127.0.0.1:8180/v1/chat/completions \
  --endpoint plain=http://127.0.0.1:8181/v1/chat/completions \
  --endpoint p2c=http://127.0.0.1:8182/v1/chat/completions \
  --endpoint observe=http://127.0.0.1:8183/v1/chat/completions \
  --gpus direct=1 --gpus nginx=1 --gpus plain=1 --gpus p2c=1 --gpus observe=1 \
  --prompt-style exact_reply --workload short:32:64:3 --workload long:256:64:1 \
  --mode open --rate 12 --concurrency 6 --requests 20 --warmup 4 --repetitions 5 \
  --slo-ttft-ms 250 --slo-completion-ms 750 --slo-tpot-ms 75 \
  --raw gpu.jsonl --windows gpu-windows.jsonl --output gpu.json
```

## 2 ワーカーの模擬試験

2 台とも同時実行枠は 2、初回出力の待ち時間は 25 ms、出力イベント間隔は 8 ms。入力は 32 語または 256 語、出力は 8 または 16 イベントとした。受付・認証・予算処理は実際のゲートウェイを使用した。負荷の指標は模擬ワーカーが vLLM 互換の形式で応答した。KV 使用率は実行枠から作る代理値。実際の KV ブロック、GPU、バッチ処理、prefix 再利用は再現していない。取得間隔は 100 ms、取得期限は 50 ms、鮮度期限は 500 ms。

各回 5 秒、最大同時数 10、初回可視テキスト 150 ms、完了 500 ms、推定 TPOT 40 ms を上限とした。シナリオごとに別の出力先で実行する。

```sh
for scenario in skew recovery; do
  rate=24
  if [ "$scenario" = recovery ]; then rate=22; fi
  python scripts/inference_bench.py compare --gateaegis-bin target/release/gateaegis.exe \
    --scenario "$scenario" --workers 2 --worker-slots 2 --mode open --rate "$rate" \
    --concurrency 10 --duration 5 --warmup 4 --repetitions 5 --window-seconds 1 \
    --workload short:32:8:3 --workload long:256:16:1 \
    --slo-ttft-ms 150 --slo-completion-ms 500 --slo-tpot-ms 40 \
    --raw "$scenario.jsonl" --windows "$scenario-windows.jsonl" --output "$scenario.json"
done
```

### 片方のワーカーに既存負荷がある場合

worker-0 の実行枠を 1 つ使用中とし、毎秒 24 件を投入した。全 1,800 件が完了し、各経路の出力長は一致した。

| モード | 短文の達成件数 | 長文の達成件数 | 達成件/秒 | 初回 p95 | 完了 p99 | 空き枠の多い worker-1 へ送った件数 |
|---|---:|---:|---:|---:|---:|---:|
| P2C | 429/456 | 138/144 | 22.04 | 152.57 | 283.43 | 346/600 |
| observe | 420/456 | 131/144 | 21.43 | 173.35 | 314.92 | 356/600 |
| enforce | 433/456 | 133/144 | 22.17 | 151.14 | 320.45 | 382/600 |

`enforce` では空き枠の多い側に 36 件多く配分した。短文の達成は 4 件増えたが、長文は 5 件減り、完了 p99 は 320.45 ms だった。P2C に対する試行別の達成件/秒の平均差は +0.126、95% 区間は [−0.657, +0.751]。最終応答までの経過時間が異なるため、達成数が少なくても単位時間当たりの値はわずかに大きくなり得る。どのモードも負荷別の達成率 99% に届かなかった。

### 指標停止とワーカー交代

毎秒 22 件を投入した。各回の開始 0.75 秒後に偏りを作り、1.75 秒後に全ワーカーの指標を止め、2.75 秒後に指標を戻して負荷をもう一方に移した。3.75 秒後に片方を別アドレスに置き換えて管理 API で設定を再読み込みした。全 1,650 件が正常終了した。

| モード | 短文の達成件数 | 長文の達成件数 | 達成件/秒 | 初回 p95 | 完了 p99 | 更新確認をまたいだ旧ワーカーの完了件数 |
|---|---:|---:|---:|---:|---:|---:|
| P2C | 407/420 | 127/130 | 20.95 | 125.29 | 246.61 | 9 |
| observe | 406/420 | 126/130 | 20.88 | 116.56 | 271.84 | 6 |
| enforce | 407/420 | 130/130 | 21.06 | 118.31 | 250.62 | 8 |

全 15 回で設定世代は 1 から 2 に進んだ。更新確認をまたいだ 23 件は旧ワーカーで完了し、確認後の旧ワーカーでの新規開始は 0 件、新ワーカーでは 203 件だった。最終観測で受付中、保留中、予算の有効予約、入力バッファ予約はすべて 0。指標を使う 2 モードの計 10 回では、最新値がある台数が 2 → 0 → 2 と推移し、指標停止中に P2C への切り替えを確認した。

`enforce` の平均差は +0.111 件/秒、95% 区間は [−0.112, +0.334]。短文の達成率が 99% に届いていない。現状の重み付けを本番に適用する根拠は得られなかった。

## 確認できた範囲

- ローカルで Rust 540 件、Python 41 件、8 ターゲットの依存関係の検査、書式、Clippy と rustdoc を確認した。別途、[CI の復旧試験](../../scripts/inference_recovery_smoke.py)で 3 モード合計 150 件の完了と予約解放を確認した。これらは上記の処理量に含めていない。
- ローカルで組み立てた Windows 用 ZIP の全体と 18 ファイルの SHA-256 を SBOM に照合した。うち 11 ファイルは推論用の設定例、ガイド、ツール。配布タグへの署名と公開は行っていない。
- 今回の更新は同じバイナリでの設定再読み込み。プロセスの版をまたぐローリング更新、複数ホストでの vLLM と GPU の比較、TLS・HTTP/2・HTTP/3 を含む飽和試験、24 時間の連続運転、第三者監査と修正再確認は未実施。Windows 試験では Linux の `/proc` に依存する CPU・RSS・FD の系列を取得していない。
