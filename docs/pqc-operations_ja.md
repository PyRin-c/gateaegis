# TLS と PQC の運用

```sh
gateaegis tls readiness --config gateaegis.toml
gateaegis tls inventory --config gateaegis.toml --json
gateaegis tls migration-plan --config gateaegis.toml --live
gateaegis tls compliance-report --config gateaegis.toml --live --json
```

公開鍵の種類、有効期限、HTTPS リスナー、上流の TLS ポリシー、信頼ストアと
クライアント証明書を確認します。秘密鍵やパスはレポートに保存しません。
未発行の ACME 証明書など、確認できない項目は未確認として扱います。

| 判定 | 意味 |
| --- | --- |
| ready | 検査対象の設定とローカルの証明書が移行条件を満たす |
| partial | 従来方式の署名やフォールバックが残っている |
| not_ready | 期限切れ、読み込み失敗、必要な情報の不足などがある |
| not_applicable | HTTPS リスナーと HTTPS 上流がどちらもない |

inventory は移行前の記録として使えます。他の 3 コマンドは not_ready の場合、
または要求したライブ情報が取得できないか途中で切れている場合に失敗終了します。
判定は設定と観測結果に限ります。外部認証や相手側の暗号設定の適合性は保証しません。

1. inventory の JSON を設定の版と一緒に保存します。
2. 交換候補の証明書と設定で readiness と `gateaegis check` を実行します。
3. migration-plan の推奨事項を確認し、カナリアに反映します。
4. 同じ観測時間で compliance-report を比較し、失敗や従来方式の接続を確認してから段階的に展開します。

`--live` は管理 API の集計値を参照します。リロード前の接続も含むため、
計測期間の前後で差を取ってください。クライアントが提示した方式の計測には
`enable_ja4` が必要です。未計測のゼロを非対応の根拠にしないでください。

---

[English](pqc-operations.md) | **日本語** · [ドキュメント一覧](README_ja.md) · [本番向けの設定例](../examples/gateaegis.production.toml)
