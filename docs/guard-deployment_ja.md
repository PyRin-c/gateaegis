# 署名付きポリシーと管理対象監査で Aegis Guard を導入する

[English](guard-deployment.md) | **日本語**

1. [プリセット](aegis-presets_ja.md)を選び、ポリシーとサーバー設定をステージング用ディレクトリに生成して確認します。サーバー設定は配布経路で管理し、承認済みポリシーと分離署名は[署名付きポリシー](signed-aegis-policy_ja.md)の手順で配布します。署名鍵はオフラインで保管し、サーバーのインスタンスごとに保護されたリビジョン状態を用意します。
2. strict プリセットでは必須の監査ジャーナルとセキュリティイベントログを用意します。生成された監査設定には `path` と `key_file` だけが入り、初期状態はライフサイクル管理が無効な単一ファイル運用です。ローテーションと独立チェックポイントを有効にするには、`[server.audit_log.lifecycle]` を追加します。管理対象にする場合、ジャーナル、独立管理のチェックポイント、任意のアーカイブは互いに重ならないディレクトリに置きます。セキュリティイベントログには専用の出力先を用意し、ライフサイクル管理が有効ならジャーナルとチェックポイントのディレクトリ外に配置します。保管先の権限とチェックポイントの保管は[監査ジャーナルの運用](audit-lifecycle_ja.md)に従います。
3. 単一ファイル運用では初期化は不要です。ライフサイクル管理を有効にして新規導入する場合は、サービス停止中に `gateaegis audit --config candidate.toml initialize` を実行します。既存の単一ファイルから移行する場合は、[移行手順](audit-lifecycle_ja.md#初期化と既存ログの移行)に従い、検証済みの `sequence:tag` を `initialize --legacy-checkpoint` に渡します。下記と同じ5つの署名関連オプションを付けて `gateaegis check --config candidate.toml` を実行し、ポリシーと実ファイルを事前検証します。`--syntax-only` を指定すると実ファイルの事前検証を省略します。推論の受付条件など、プリセット固有の確認には別途 `preset check` を使います。
4. 同じ署名関連オプションでサービスを起動し、認証付き Admin ヘルスエンドポイントで有効なポリシーを確認します。Fleet の `expected_policy` には `policy verify` が返す承認済みの識別情報を設定します。条件付きリロード時に世代、ポリシー、観測済み起動インスタンスが照合されます。ログ設定や署名付きポリシーの変更には再起動が必要です。リロード拒否時は有効な世代を維持します。サービス停止後、管理対象の場合は `gateaegis verify-audit --config candidate.toml` でジャーナルを検証し、末尾を独立保管側の最新チェックポイントと照合します。保管してある過去のチェックポイントも検証済みの履歴に含まれることを確認するには、`--checkpoint-file /secure-pins/gateway-01.head` または `--checkpoint SEQUENCE:TAG` を追加します。単一ファイルの検証例は `gateaegis verify-audit --log audit.jsonl --key-file audit.key` です。実行時は例のパスを実際の設定の `server.audit_log.path` と `server.audit_log.key_file` に置き換えてください。監査ジャーナルは管理操作と Guard の判定を、セキュリティイベントログは実行時のイベントを記録します。後者は負荷により記録を失う場合があります。

## nginx の移行で署名付きポリシーを使う

管理対象のジャーナル、チェックポイント、アーカイブの各ディレクトリは、ポリシー、署名、信頼ストア、リビジョン状態の保管先から分離します。署名必須の事前検証と起動は、書込領域が重複する設定を拒否します。反映完了後に同じ検証済みポリシーで再起動した場合、Fleet は新しい起動インスタンスを照合してロールバックできます。切替の中断をまたいで再起動した場合は管理者が状態を照合します。[Fleet のロールアウト](fleet-rollout_ja.md)

別途信頼した移行前ベースラインと比較します。変換先はポリシーと信頼状態の保管先から分けます。

```sh
gateaegis migrate nginx nginx.conf --baseline before.toml --json --output candidate.toml \
  --require-signed-policy --aegis-policy aegis-policy.toml \
  --aegis-policy-signature aegis-policy.sig \
  --aegis-policy-trust /etc/gateaegis-policy/trust \
  --aegis-policy-state /var/lib/gateaegis-policy/edge
```

変換と事前検証では検証済みのポリシー識別情報を表示し、リビジョン状態を更新しません。サービスが稼働を開始する際にリビジョンを記録します。署名の欠落や不一致、リビジョンの巻き戻り、Guard による拒否があれば変換結果を出力しません。変換に失敗した場合、出力先に残っているファイルは今回の結果として扱わないでください。`migrate nginx` は変換直後の TOML を評価します。監査ログなど必須の保護が不足する場合は、隔離したステージング環境で設定を完成させ、承認済みの署名付きポリシーを必須として事前検証と起動を行います。

差分は各設定を GateAegis の実行時ルーターで評価します。nginx の既定サーバー選択、優先ロケーション、サーバーレベルの `return`、末尾スラッシュの暗黙リダイレクトも含みます。未解決の変換元ディレクティブと動的なリクエスト処理を確認し、`migrate verify-nginx` で信頼したケースを再生してから、切り替え前にステージング環境で実際の動作を検証します。[nginx 移行時のセキュリティ確認](nginx-migration-security_ja.md)
