# GateAegis OSS 比較ベンチマーク（再利用可能な永続テスト環境）

本ディレクトリは、GateAegis と主要 OSS（Nginx / Pingora / HAProxy / OpenResty / Envoy / Caddy / Varnish / H2O 等）を同条件で繰り返し比較・回帰検証するための**永続ベンチマークハーネス**です。`target/` ではなく Git 管理下に配置されているため、`cargo clean` でも消えません。

## ディレクトリ構成

| ファイル | 役割 |
|---|---|
| `run_all.py` | **統合エントリーポイント**: WSL での GateAegis/Pingora ビルド、Docker イメージ確認、Suite 1〜5 実行、アーカイブ生成、HTML レポート出力、任意基準との差分比較を 1 コマンドで実行 |
| `run.py` / `summarize.py` | **Suite 1**: HTTP/1.1 リバースプロキシ（4 KiB 2k/6k/12k rps, 64 KiB 1k rps × 3 巡、全 14 OSS 対応） |
| `run_extended.py` / `summarize_extended.py` | **Suite 2〜5**: HTTPS（TLS 1.3 + H2 定常＆新規接続）、L1 キャッシュヒット（オリジン実ヒット数検証付き）、静的ファイル配信（Linux ネイティブ `--tmpfs`）、30 秒連続負荷＋64 KiB バースト＋15 秒アイドルメモリ時系列 |
| `export_archive.py` | 計測結果を任意の出力先（既定: `target/oss-comparison/archive/<name>/`）へエクスポート（`manifest.json`, `all_trials.jsonl`, `trials_flat.csv`, `summary.json`） |
| `build_html_report.py` | 永続アーカイブからオフライン閲覧可能な `report.html` を生成 |
| `compare_runs.py` | 2 つの `summary.json` を比較し、改善率・回帰を Markdown / JSON で出力 |
| `verify_tls_groups.py` | 全 HTTPS 対象サーバーが実際にネゴシエートする TLS 1.3 グループ（`X25519MLKEM768` 等）・ALPN・暗号スイートを検証 |
| `origin.go` / `Dockerfile.origin` | Suite 1 用 HTTP/1.1 オリジン（`Cache-Control: no-store`） |
| `origin_extended.go` / `Dockerfile.origin_extended` | Suite 2〜5 用拡張オリジン（`/cache/4k`, `/cache/64k`, `/_stats`, `/_reset` 付き） |
| `Dockerfile.additional` | H2O / Lighttpd / Apache Traffic Server コンテナイメージ定義 |
| `load.js` / `load_{https,cache,static,sustained}.js` | 各スイートの k6 負荷スクリプト（全応答バイト・ステータス・プロトコル一致検証） |
| `pingora/` | Pingora 0.9.1 の最小 HTTP/1.1 プロキシアダプター（ソース＆ロックファイル固定） |

## 実行前に固定した公平性条件

- **厳密な CPU 隔離**: ローカル Linux コンテナ（Docker `--internal` 隔離ネットワーク）で、オリジン 1 vCPU（CPU 0）、被測定プロキシ 1 vCPU（CPU 1・単一ワーカー/スレッド）、負荷生成 k6 2 vCPU（CPU 2,3）に分離し、プロキシは常に 1 製品ずつ起動する。
- **共通プロトコル検証**: 全応答でステータス 200・プロトコル（`HTTP/1.1` または `HTTP/2.0` + `TLSv1.3`）・本文全バイトの一致を検証。アクセスログは全実装で無効化。
- **ネイティブ Linux FS での静的配信**: Suite 4 では Docker Desktop の Windows バインドマウント（9p/virtiofs）遅延を排除するため、全実装でコンテナ内 `--tmpfs /srv/static` へコピーしてから配信する。
- **キャッシュ実ヒット検証**: Suite 3 では拡張オリジンの `/_stats` で実ヒット数（`4k=1 / 64k=1`）を検証し、Nginx/OpenResty も `--tmpfs /tmp/cache` を使うことでキャッシュメモリを cgroup に公平計上する。
- **ビルドキャッシュの永続化**: WSL Ubuntu 内の `~/.cache/gateaegis-comparison/` に GateAegis / Pingora のビルドキャッシュを保持し、`cargo clean` の影響を受けず高速に再ビルドできる。

## 1 コマンド再現・回帰比較の使い方

前提: Windows 上で Docker Desktop が起動済み、かつ WSL Ubuntu に Rust ツールチェーンが導入済みであること。

```powershell
# 1. 全 5 スイート実行 → アーカイブ出力 → HTML レポート生成
python benches/oss-comparison/run_all.py --name bench-run-1

# 2. 特定のスイート（例: Suite 2 HTTPS/H2）だけ高速に再検証
python benches/oss-comparison/run_all.py --name h2-check --suites suite2 --rounds 3

# 3. 既存の 2 つのアーカイブ結果を比較（基準 vs 新規候補）
python benches/oss-comparison/compare_runs.py `
  <baseline-archive>/summary.json `
  <candidate-archive>/summary.json

# 4. TLS 1.3 ハイブリッド鍵交換グループ（X25519MLKEM768）の実ネゴシエーション検証
python benches/oss-comparison/verify_tls_groups.py `
  --configs target/oss-comparison/<run-name>/suite2-https-h2/configs
```

### 個別スイートの手動実行（事前確認 preflight 含む）

```powershell
# Suite 1 の事前確認のみ
python benches/oss-comparison/run.py `
  --gateaegis <path-to-linux-gateaegis> `
  --pingora <path-to-linux-pingora> `
  --results target/oss-comparison/preflight-check --rounds 1 --preflight-only

# Suite 2〜5 個別実行（--suite https_h2 | cache_hit | static_files | sustained_memory）
python benches/oss-comparison/run_extended.py --suite https_h2 `
  --gateaegis <path-to-linux-gateaegis> `
  --pingora <path-to-linux-pingora> `
  --results target/oss-comparison/manual-https --rounds 3
```

## 関連ドキュメント

- [調査した OSS と同じ役割の比較条件](oss-survey.ja.md)
- [Pure-Rust ベンチマークレポート](../../docs/benchmarks/pure-rust-baseline.md)
