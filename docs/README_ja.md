# GateAegis ドキュメント

[English](README.md) | **日本語** · [プロジェクト概要](../README_ja.md) · [変更履歴](../CHANGELOG_ja.md) · [設定例一覧](../examples/)

**初めて使う方**は、[ローカルで起動](../README_ja.md#クイックスタート) → [リクエストの転送を確認](operations/cli_ja.md) → [設定項目を調べる](operations/configuration_ja.md) の順に進めます。

**導入を検討する方**は、[OSS 機能対応表](feature-map_ja.md)で各機能の根拠と制約を確認できます。[オフライン HTML](feature-map_ja.html) をダウンロードすると、Pingora など1製品との比較や差分の抽出ができます。

[配信と運用](#配信と運用) · [nginx 移行](#nginx-移行) · [推論 API](#推論-api) · [配布と監査](#配布と監査) · [組み込み](#組み込み) · [検証記録](#検証記録)

## 配信と運用

| やりたいこと | ガイド・設定例 |
| --- | --- |
| 待受、転送先、認証、制限を設定する | [設定辞書](operations/configuration_ja.md) · [リクエストの経路と設定差分](config-inspection_ja.md) · [複数サイトの設定](../examples/operations/gateaegis.toml) |
| 静的サイト、SPA、API、PHP を配信する | [サイト別の手順](operations/README_ja.md#サイト別の設定) · [静的サイト](../examples/operations/sites.toml) · [API](../examples/operations/api.toml) · [PHP-FPM](../examples/operations/php.toml) |
| HTTPS、HTTP/3、ACME、mTLS を構成する | [本番向けの TOML](../examples/gateaegis.production.toml) · [TLS・耐量子暗号の棚卸しと移行](pqc-operations_ja.md) |
| 負荷を分散し、キャッシュを共有する | [上流別の適応制御（英語）](adaptive-traffic.md) · [保存中の配信・中継キャッシュ・分散パージ（英語）](distributed-cache.md) |
| 起動、再読込、復旧を行う | [管理 CLI と再起動が必要な設定](operations/cli_ja.md) · [systemd と復旧手順](operations/README_ja.md) · [サービス定義](../examples/operations/gateaegis.service) |
| Kubernetes の経路を反映する | [Gateway API と xDS（英語）](gateway-api-xds.md) · [HTTPRoute の検査と反映（英語）](gateway-publishing.md) · [Python の連携プロセス](../operator/) |

ローカル HTTPS サイトの作成、端末証明書の発行、失効、更新は `gateaegis site --help` から調べられます。複数の顧客サイトを分けて管理する場合は `gateaegis site tenant --help` を参照してください。

## nginx 移行

1. [段階移行の手順](operations/README_ja.md)で、サイトごとに期待する応答、認証、転送先と切戻し条件を決めます。
2. [変換とリプレイ](config-inspection_ja.md#nginx-からの移行)で、`migrate nginx --strict` の診断と手動対応が必要な箇所を確認します。[保護設定の比較](nginx-migration-security_ja.md)には[ポリシーと移行前設定の例](../examples/nginx-security/)があります。
3. [実応答比較](nginx-parity_ja.md)と[比較ケース](../examples/nginx-parity/)で、許可する要求と拒否する要求の両方を試します。変換や `check` の成功だけでは、元のサイトと同じ応答になるかは分かりません。
4. [ローカルリハーサル](operations/rehearsal_ja.md)を行い、[サイト別の切替判定](operations/nginx-p2_ja.md)と[チェックリスト](operations/nginx-p2-checklist.csv)に結果を残します。

<details>
<summary>nginx を起動せずにサンプルの変換診断を試す</summary>

リポジトリのルートから [v0.1.0 の CLI](operations/cli_ja.md) で[静的サイトのサンプル](../examples/operations/migrate-static.nginx.conf)を検査します。出力先を指定していないため、TOML ファイルは書き込みません。

```sh
gateaegis migrate nginx --strict examples/operations/migrate-static.nginx.conf --json
```

この例では `status` が `ok` でも `nginx_semantics` は `nginx_runtime_not_verified` です。実際の nginx がどの仮想サーバーを選ぶかは、別途確認します。

</details>

## 推論 API

| 段階 | ガイド | 試せる例 |
| --- | --- | --- |
| 公開するモデル、認証、予算、ストリームの期限を決める | [推論ゲートウェイ](inference_ja.md) | [ローカル用の設定](../examples/gateaegis.inference.toml) |
| 複数の vLLM ワーカーを観測してから振り分ける | [ワーカー選択と段階導入](inference-routing_ja.md) | [2台の設定](../examples/gateaegis.inference-routing.toml) |
| 完了時刻の推定と KV 再利用を評価する | [推定時間による経路選択](inference-routing_ja.md#完了までの推定時間で振り分ける) | [推定用の設定](../examples/gateaegis.inference-estimated.toml) · [トークン計数アダプター](../examples/inference_kv_adapter.py) |

## 配布と監査

[導入手順の全体像](guard-deployment_ja.md)では、nginx の実応答比較からポリシーの承認、配布、監査記録の配送までを順に追えます。

| 目的 | 手順・設定例 |
| --- | --- |
| アプリの設定に共通の制約を設ける | [Aegis Guard](aegis-guard_ja.md) · [プリセット](aegis-presets_ja.md) · [ポリシーの署名と信頼鍵](signed-aegis-policy_ja.md) |
| 少数のノードから配布し、問題があれば戻す | [Fleet の配布と切戻し](fleet-rollout_ja.md) · [配布計画の例](../examples/fleet-integrity.plan.toml) |
| 配布後の死活と設定のずれを調べる | [監視結果の有効期限と復旧](fleet-integrity_ja.md) · [ノード設定](../examples/fleet-integrity.node.toml) · [変更候補](../examples/fleet-integrity.candidate.toml) |
| 監査記録を残し、検証して外部へ送る | [ログとマスキング](security-logging_ja.md) · [保管・ローテーション](audit-lifecycle_ja.md) · [外部配送](audit-delivery_ja.md) |

`fleet status` では、`freshness` は観測の新しさ、`receipt.ok` は観測の成否を示します。過去に配布が完了していても、現在の稼働状況は両方を確認してください。

## 組み込み

| 用途 | ガイド・実装例 |
| --- | --- |
| Rust で要求や応答を変更する | [最小構成のサーバー](../crates/gateaegis-core/README.md) · [実行例](../crates/gateaegis-core/examples/programmable_proxy.rs) · [ProxyHandler](../crates/gateaegis-core/src/handler.rs) · [負荷分散器とキャッシュストアの差し替え](../crates/gateaegis-core/src/server.rs) |
| Python からプロキシを起動する | [pip と Python API](../python/README_ja.md) · [アプリとプロキシを同一プロセスで起動する例](../examples/python_proxy.py) |
| HTTP と TCP に WASM 処理を加える | [署名・導入・切戻し（英語）](wasm-plugins.md) · [Rust SDK](../crates/gateaegis-wasm-sdk/) · [実行時の制限](../crates/gateaegis-core/src/wasm_plugin.rs) |

Rust の例はリポジトリのルートで `cargo run --locked -p gateaegis-core --example programmable_proxy` を実行します。

## 検証記録

各レポートは記載された版と環境での結果です。現行の操作手順は上のガイドを参照してください。

| 調べる内容 | 資料 |
| --- | --- |
| 配布物とセキュリティ | [リリースの検証](security/release-verification_ja.md) · [セキュリティ方針](../SECURITY_ja.md) · [脅威モデル](threat-model/threat_model_ja.md) · [要件とテストの対応](security/requirements_ja.md) |
| nginx 互換性 | [段階別の検証記録](nginx-compatibility/README_ja.md#検証記録の一覧) · [最終監査](nginx-compatibility/final-audit/README_ja.md) · [修正後の受入結果](nginx-compatibility/final-audit/acceptance_ja.md) |
| 処理性能と接続数 | [ループバック測定](benchmarks/pure-rust-baseline_ja.md) · [測定コード](../benches/src/main.rs) · [接続容量（英語）](benchmarks/connection-capacity.md) · [他の OSS との比較](../benches/oss-comparison/README.md) |
| 推論の性能と復旧 | [初期評価](inference-gateway-assessment_ja.md) · [負荷と更新](benchmarks/inference-p1_ja.md) · [経路選択](benchmarks/inference-routing_ja.md) · [推定時間と KV 再利用](benchmarks/inference-estimated_ja.md) |
| 開発とテスト | [開発手順](../CONTRIBUTING_ja.md) · [依存関係のポリシー](../deny.toml) · [ファジング（英語）](../fuzz/README.md) · [h2spec](../scripts/h2spec_conformance.py) · [長時間試験](../scripts/soak_test.py) |
| パッケージの公開 | [crates.io への公開](crates-io_ja.md) · [PyPI への公開](pypi_ja.md) |

TLS と QUIC では [QuantAegis](https://github.com/PyRin-c/quantaegis) の暗号実装を [quantaegis-rustls](https://github.com/PyRin-c/quantaegis-rustls) の Policy B プロバイダー経由で利用します。
