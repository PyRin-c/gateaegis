# Aegis Guard の署名付きポリシー

[English](signed-aegis-policy.md) | **日本語**

通常設定の配布担当者とポリシーの承認者を分離する場合は、Ed25519 の分離署名を必須にします。GateAegis は TOML のバイト列、ポリシー ID、リビジョン、署名鍵の指紋を検証します。署名とリビジョンの検査は `observe` を含む全モードで適用されます。既存の [ポリシー TOML の形式](../examples/aegis-policy.toml)をそのまま使えます。

## 準備と移行

1. サービスの起動定義、ポリシー ID、適用するポリシーのパス、信頼ディレクトリはポリシー管理者が管理します。サービスには、信頼ディレクトリの探索と `keys.jsonl`、`writer.lock` の読み取りを許可します。ノード専用のリビジョンディレクトリでは、サービスに履歴の読み取りと追記、ロックの取得を許可します。Unix では信頼ディレクトリを管理者所有、リビジョンディレクトリをサービス所有とし、両方ともグループとその他のユーザーによる書き込みを禁止します。Windows では同等の ACL を設定します。親ディレクトリ、実行アカウント、起動引数も保護します。
2. 信頼鍵とリビジョン状態は、Fleet 共有領域と通常設定、アプリケーションのログ、キャッシュ、配布資産とは別の場所に置きます。配布担当者には TOML と署名の搬送だけを許可し、保護領域の書き込みや置換、起動引数の変更、サービスアカウントでのコマンド実行を許可しません。ロックと永続同期が機能するローカルファイルシステムを使い、リビジョンディレクトリは稼働インスタンスとポリシー ID ごとに用意します。
3. 分離した署名環境で鍵を生成し、承認したポリシーを署名します。秘密鍵のディレクトリとバックアップを保護します。生成された秘密鍵は 32 バイトのシードで、Unix では `0600`、Windows では親ディレクトリの ACL が適用されます。`sign` は Ed25519 の PKCS#8 DER も読み取れます。引数に渡すのは秘密鍵ファイルへのパスです。出力には公開鍵の指紋が含まれます。公開鍵の紛失や秘密鍵の作成後に中断した場合は `public-key` で公開鍵を再出力できます。

```sh
gateaegis policy keygen --private-key signer/edge.key --public-key edge.pub
gateaegis policy sign --private-key signer/edge.key --policy aegis-policy.toml --id edge --revision 1 --signature aegis-policy.sig
```

4. 別経路で公開鍵ファイルを渡し、管理者が SHA-256 指紋を照合します。両ディレクトリを適切な所有者で作成してから、信頼ストアとリビジョン状態を初期化します。サービスが両方の状態ファイルにアクセスできるようにします。初期化は既存ファイルがあれば拒否します。署名と検証の結果は JSON です。

```sh
gateaegis policy trust --trust /etc/gateaegis-policy/trust init
gateaegis policy trust --trust /etc/gateaegis-policy/trust add --public-key edge.pub
gateaegis policy trust --trust /etc/gateaegis-policy/trust list
gateaegis policy init-state --state /var/lib/gateaegis-policy/edge --id edge
gateaegis policy verify --policy aegis-policy.toml --signature aegis-policy.sig --trust /etc/gateaegis-policy/trust --state /var/lib/gateaegis-policy/edge
```

5. 起動定義で指定したパスにポリシーと署名を設置し、検査してから署名必須モードで再起動します。以下の 5 つのポリシー関連オプションを起動定義で保護します。稼働中のリビジョンは `gateaegis status --config /etc/gateaegis/node.toml` または認証済みのローカル Admin `GET /healthz` で確認します。

```sh
gateaegis check --config /etc/gateaegis/node.toml --require-signed-policy \
  --aegis-policy /etc/gateaegis-policy/aegis-policy.toml \
  --aegis-policy-signature /etc/gateaegis-policy/aegis-policy.sig \
  --aegis-policy-trust /etc/gateaegis-policy/trust \
  --aegis-policy-state /var/lib/gateaegis-policy/edge

gateaegis run --config /etc/gateaegis/node.toml --require-signed-policy \
  --aegis-policy /etc/gateaegis-policy/aegis-policy.toml \
  --aegis-policy-signature /etc/gateaegis-policy/aegis-policy.sig \
  --aegis-policy-trust /etc/gateaegis-policy/trust \
  --aegis-policy-state /var/lib/gateaegis-policy/edge
```

`config diff OLD NEW` も同じ署名関連オプションを受け取ります。`policy verify`、`check`、`config diff`、ライブラリのビルダーはリビジョン状態を参照するだけです。将来版を確認しても予約されません。`run` は準備とバインドの完了後、リクエストの処理前にリビジョンを永続化します。ライブラリでは `VerifiedPolicy::load`、`ServerBuilder::with_signed_aegis_policy`、`Server::start` を使います。既存の署名なし運用では従来どおり `--aegis-policy` のみを使えます。すべてのポリシー関連オプションを省略すると、通常の起動とリロードが使えます。

## 鍵の移行、失効、復旧

- **計画更新。** 新しい鍵を生成して信頼ストアに追加します。同じポリシー ID と大きいリビジョンで、承認済みの内容に新しい鍵で署名します。各ノードでファイルを配置して検証し、再起動後に稼働中の識別情報を確認します。移行が完了したら旧鍵を失効させます。
- **失効。** `gateaegis policy trust --trust /etc/gateaegis-policy/trust revoke --key-id FINGERPRINT` を実行します。失効した鍵は履歴に残り、同じ指紋の再登録は拒否されます。稼働中のポリシーはプロセス起動時に固定されます。即時の対処が必要なら影響のあるサービスを停止し、新しい信頼鍵で署名した版で再起動します。信頼ディレクトリやポリシーファイルの変更は次回起動時に適用されます。
- **復旧と切り戻し。** 鍵の紛失や侵害時は、審査済みのポリシーに新しい信頼鍵で署名し、対象 ID で適用済みの最大リビジョンより大きい版として配置します。侵害した鍵は各ノードで失効します。内容を戻す場合は、保管された承認済み TOML に現在の承認鍵で署名し、より大きいリビジョンを付けます。同一リビジョンでの起動には同一内容と同一署名鍵が必要です。署名付きの配布物とリビジョンの上限を記録した管理者の台帳を別々に保管します。
- **永続化の異常。** 履歴の欠落、不正なレコード、途中で途切れた追記、ロック取得失敗では起動を拒否します。追記後から起動許可までに異常終了した場合、完全なレコードが残ると、そのリビジョンが下限になります。リクエストの受付前に同期します。正当な同一版の再起動時は、新規レコードを書かず既存状態を同期します。並行する追記の途中で照合コマンドが失敗した場合は、状態を確認してやり直せます。リビジョンの履歴は 8 MiB、信頼の履歴は鍵登録 256 件が上限です。上限の前に保守を計画してください。
- **状態の修復。** サービスと Fleet ウォッチャーを停止し、障害時のファイルを保存します。ロックファイルを含む最新の完全な保護済みバックアップを復元し、独立した記録を基に失われた失効を適用します。保護されたノードとリリースの記録から、永続化された可能性のある最大リビジョンを確認します。配布から隔離した状態で、それを上回る復旧版に署名して起動を確認してから配布を再開します。安全な上限を確認できるまでノードを停止したままにします。状態、信頼鍵、起動定義の紛失や権限外の置換はセキュリティインシデントとして扱い、空の状態での初期化を復旧には使わないでください。

## Fleet と監査

配布計画でノードごとに `expected_policy` を指定できます。承認したペアを `policy verify` で確認し、出力の `verified_policy` の全 4 項目を [サンプル計画](../examples/fleet-signed-policy.plan.toml) の形式で設定します。Fleet のリリース番号と署名ポリシーのリビジョンは別々に管理します。ウォッチャーは開始時に観測した署名ポリシーの識別情報とサーバー起動インスタンスも固定します。サーバーはリロードロック内で照合し、条件が違えば設定を読み込む前に拒否します。`observe` でも同じ条件が適用されます。

識別情報を指定する前にコントローラー、ウォッチャー、サーバーをすべて更新します。固定条件付きの配布物には旧ウォッチャーが拒否する形式の Fleet ダイジェストを使います。

`fleet status` は最後の応答に記録された `verified_policy` と `observed_generation`、拒否理由を表示します。現在の状態はノードの認証付き Admin API で確認します。`aegis_policy_identity_changed` はサーバーが反映を拒否したことを表します。元の世代と起動インスタンスが維持され、ディスク上の内容が配布物またはバックアップと一致する場合、Fleet はファイルを元に戻します。応答を得られなかった場合はローカルの履歴を残します。起動インスタンスや世代が想定外に変わった場合、自動復元を止めて管理者に整合性の確認を求めます。

Fleet がファイルを切り替えている間は、サーバー再起動やポリシー変更を行わないでください。ステージ中に再起動すると、サービスは起動定義の設定ファイルを読み、ローカルの必須署名と Guard ルールで評価します。Fleet の条件は認証済みの条件付きリロードに適用され、起動時は管理者の起動定義に従います。中断でディスクと稼働内容の対応が不明な場合、ウォッチャーを止め、保護されたポリシーと Admin の状態を履歴およびバックアップと照合し、管理者が設定を復元または反映します。

管理監査を設定したノードでは、Guard の評価と条件付きリロードの対象に `id@revision:key_id` 形式で識別情報を記録します。理由コードと世代も記録します。評価記録とリロード完了記録を合わせて反映結果を確認してください。署名検査で起動が拒否された場合は、サービス診断に固定の理由コードと検証済みの公開情報を出します。公開鍵指紋とポリシーのハッシュは運用情報です。監査や診断に秘密鍵やポリシーの内容は含まれません。

## 形式と前提

分離署名は上限 2 KiB の UTF-8 JSON です。`version: 1`、`policy` 内の `id`、`revision`、`key_id`、`sha256`、および `signature` を含みます。16 進文字は小文字です。署名対象は ASCII の `gateaegis:aegis-guard:ed25519:v1`、NUL、ID、NUL、符号なし 64 ビットビッグエンディアンのリビジョン、公開鍵指紋の 64 ASCII バイト、TOML の SHA-256 の 64 ASCII バイトを連結したものです。ID は小文字の ASCII 英字、数字、アンダースコア、ハイフンの 1〜64 文字です。リビジョンは 1 から始まります。TOML の改行やコメントも署名対象です。

ホスト、起動定義、ファイルシステム、署名環境とアクセス制御が信頼できることを前提とします。保護ファイルを置換できる管理者またはサービスアカウントは、信頼やリビジョンの下限を変更できます。ホストやディスクのスナップショットを復元するときは独立した上限記録を確認します。下限はノード単位で、新規ノードは現在承認されているリリースで初回起動します。信頼鍵で緩いポリシーにも署名できるため、署名前の承認と秘密鍵の分離が必要です。
