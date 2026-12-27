# GateAegis Pure-Rust 性能ベンチマークレポート

[English](pure-rust-baseline.md) | **日本語**

本レポートは、100% Pure Safe Rust（`quantaegis-rustls` Policy B、`#![forbid(unsafe_code)]`、ネイティブ C 暗号・圧縮依存ゼロ）で動作する **GateAegis** の再現可能なリリースビルド・ループバック基準ベンチマークを記録したものです。

## 計測手法

- **ハーネス**: 隔離されたベンチマーククレート [`benches/`](../../benches/src/main.rs)（本番ビルドの依存グラフを汚染しないようメインワークスペースから除外）。
- **Coordinated Omission 対策**: 非制限の並行最大スループット試験に加え、真のオープンループ定率到着 HTTP/2 負荷（目標 8,000 RPS、サービス完了とは独立に予定到着時刻から計測し、OS タイマー量子化を避けるため yield 補助のサブミリ秒ペーシングを使用）を含みます。
- **暗号スタック**: `quantaegis-rustls` Policy B（Pure-Rust ML-KEM-768/1024, ML-DSA-65, X25519, Ed25519, AES-GCM/ChaCha20-Poly1305）— OpenSSL・AWS-LC・BoringSSL・`ring` ゼロ。
- **環境**: Windows（x86_64）、`rustc 1.100.1`、`--release` プロファイル、同一マシン上のループバック（`127.0.0.1`）。

### 再現手順

```bash
cd benches
cargo run --release
```

---

## Pure-Rust ホットパス最適化

1. **O(1) リスナー＆ホストルーティング索引（`RouteTable`）**: 線形スキャンをリスナー別の完全一致ホストおよび単一ラベルワイルドカード `HashMap` 索引へ置換し、100 以上の仮想ホストでも O(N) 劣化を排除。
2. **事前コンパイル済み `FixedResponse` ペイロード**: ルート構築時に検証済み `StatusCode`、O(1) 共有 `Bytes`、事前解析済み `HeaderValue` を生成。
3. **ゼロアロケーション高速ディスパッチ経路（`server.rs`, `http_sec.rs`, `proxy.rs`）**:
   - 借用ベースの `MatchedRoute<'a>`（`Cow<'a, str>` `forwarded_path`）により、`RequestMeta` の確保や `RouteAction` の複製前にレート制限・`FixedResponse`・`RedirectHttps` を実行。
   - `parts.uri.path() == normalized_path` の場合は `rewrite_uri_path` をスキップ。
   - `!path.contains('%')` の場合はパーセントデコードループをスキップ。
   - `Connection` や偽装 `Sec-GateAegis-*` ヘッダーが存在しない場合の `sanitize_incoming_headers` / `copy_end_to_end_headers` ゼロアロケーション高速パス。

---

## 計測結果（Release ビルド・全本文検証＆完全コールド握手・エラー 0）

> すべてのシナリオで HTTP ステータス・応答本文全バイト・正常ストリーム終端を検証し、L1 キャッシュ試験では実 4,096 バイト応答に対する `X-Cache: HIT` および `origin_hits == 1` を検証しています。※ クライアントとサーバーが同一ループバックホストを共有する基準値です。

| シナリオ | リクエスト数 | スループット (RPS / HS/s) | p50 (us) | p95 (us) | p99 (us) | p99.9 (us) | エラー |
|---|---:|---:|---:|---:|---:|---:|---:|
| **HTTP/1.1 Keep-Alive（100 vhost ルーター）** | 20,000 | **73,641 RPS** | 100 | 171 | 212 | 276 | 0 |
| **HTTPS H2 オープンループ 8k/s（`Compatible` X25519MLKEM768+Ed25519）** | 4,000 | **7,988 RPS** | 53 | 110 | 170 | 434 | 0 |
| **HTTPS H2 最大スループット（`Compatible` X25519MLKEM768+Ed25519）** | 16,000 | **73,687 RPS** | 107 | 150 | 172 | 301 | 0 |
| **HTTPS H2 オープンループ 8k/s（`PqcStrict` ML-KEM+ML-DSA-65）** | 4,000 | **7,987 RPS** | 50 | 87 | 158 | 501 | 0 |
| **HTTPS H2 最大スループット（`PqcStrict` ML-KEM+ML-DSA-65）** | 16,000 | **70,649 RPS** | 110 | 161 | 189 | 323 | 0 |
| **HTTP/3 QUIC（`HybridRequired` Pure-Rust）** | 2,000 | **34,646 RPS** | 219 | 370 | 483 | 625 | 0 |
| **RFC 9111 L1 キャッシュヒット（4 KiB・検証済）** | 12,000 | **70,982 RPS** | 106 | 168 | 206 | 272 | 0 |
| **TLS 1.3 コールドフル握手（`Compatible` Hybrid+Ed25519・再開オフ）** | 200 | **2,125 HS/s** | 601 | 1,931 | 14,562 | 21,089 | 0 |
| **TLS 1.3 コールドフル握手（`PqcStrict` ML-KEM+ML-DSA-65・再開オフ）** | 120 | **1,737 HS/s** | 870 | 1,561 | 22,536 | 24,626 | 0 |

### ホットパス最適化前後のハイライト

| 指標 | 最適化前 | 最適化後（検証済） | 変化 |
|---|---:|---:|---:|
| **HTTP/1.1 100 vhost ルーター** | 70,087 RPS (p99.9 379 us) | **73,641 RPS** (p99.9 276 us) | **+5.1% RPS**, **−27.2% p99.9** |
| **RFC 9111 L1 キャッシュヒット（4 KiB）** | 69,398 RPS (p99.9 381 us) | **70,982 RPS** (p99.9 272 us) | **+2.3% RPS**, **−28.6% p99.9** |
| **HTTPS H2 オープンループ 8k/s（`PqcStrict` vs `Compatible`）** | — | **50 us vs 53 us p50** | **定常 PQC オーバーヘッドほぼ 0%** |

## 主な技術的知見

1. **定常状態での PQC ペナルティはほぼゼロ**: TLS 1.3 セッション確立後、`PqcStrict`（`ML-KEM` + `ML-DSA-65`）は最大 **70,649 RPS**・オープンループ p50 **50 us** を維持し、`Compatible`（**73,687 RPS**、p50 **53 us**）と遜色ありません。
2. **Pure-Rust でのサブミリ秒コールド PQC ハンドシェイク**: セッション再開を明示無効化（`Resumption::disabled()`）した完全コールド TLS 1.3 握手でも、100% 安全な Pure-Rust で中央値 **601 us**（`Compatible` Hybrid+Ed25519, **2,125 HS/s**）および **870 us**（`PqcStrict` ML-KEM+ML-DSA-65, **1,737 HS/s**）を達成しています。ハンドシェイク比率が高いエッジ環境では `limits.handshake_pool_threads > 0` を設定することで、TCP TLS 握手 CPU をデータプレーンワーカーから分離できます。
3. **`ring` / `aws-lc-rs` なしの Pure-Rust HTTP/3**: `quinn-proto` の Pure-Rust 暗号ブリッジにより、ハイブリッド耐量子 QUIC 上で **34,646 RPS**（p50 **219 us**）を維持します。
4. **今後のマルチホスト Linux 比較**: 10GbE 以上のネットワークを介した独立 Linux ホスト間での Nginx（OpenSSL 3.5+、`keepalive` 有効）および Pingora との比較、ならびに生レイテンシヒストグラムと RSS/CPU プロファイルの公開を予定しています。Docker ベースの再現可能な比較ハーネスは [`benches/oss-comparison/`](../../benches/oss-comparison/README.md) に同梱しています。

## 長期安定性ソークおよび外部適合性検証スナップショット（Linux / WSL2 Release ビルド）

- **多プロトコル 60 秒ソーク試験（[`scripts/soak_test.py`](../../scripts/soak_test.py)）**: HTTP/1.1 リバースプロキシ（`2,694`）、RFC 9111 L1/L2 キャッシュ（`578,913`）、HTTPS TLS 1.3（`1,346`）、L4 TCP ストリーム（`10,707`）、L4 UDP NAT ストリーム（`5,830`）、および検証済み管理操作 `10` 件（応答世代ヘッダー切替を確認した 5 回の無停止ホットリロード＋専用キーの `MISS → HIT → purge（計 5 件削除）→ MISS` を確認した 5 回のキャッシュパージ）の合計 **599,500 操作でエラー 0 件・全ワーカー正常終了**。ピーク RSS **17,632 KiB**（ウォームアップ後〜安定化後の増加 +844 KiB）、安定化後 FD 数 **23 → 18**、グレースフル終了コード `0`（60 秒試行での観測値）。
- **外部 `h2spec` v2.6.0（TLS 1.3 上の `-S` 厳格 RFC モード、[`scripts/h2spec_conformance.py`](../../scripts/h2spec_conformance.py)）**: 固定応答（`/`）・リバースプロキシ（`/proxy`）双方で **147 / 147 全合格（0 失敗）**。
- **継続 `cargo-fuzz` + ASan（[`fuzz/`](../../fuzz/README.md)）**: 10 ターゲット合計 **15,911,209 回** 実行で **クラッシュ 0・パニック 0・不変条件違反 0**。
