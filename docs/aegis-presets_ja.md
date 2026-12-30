# Aegis Guard の導入プリセット

[English](aegis-presets.md) | **日本語**

| プリセット | 入口 | アプリケーションの制御 |
| --- | --- | --- |
| `public-web` | TLS 1.2 以上 | 公開コンテンツへの匿名アクセス |
| `api-gateway` | TLS 1.2 以上 | 発行者、対象、非対称アルゴリズム、公開 JWKS を指定した Bearer JWT |
| `internal` | TLS 1.3、クライアント証明書、許可 CIDR | 社内サービスの端末と接続元の制限 |
| `inference` | TLS 1.3 | `POST /v1/chat/completions` で JWT の検証済み主体とテナントを紐付け、モデルを認可し、予算と生成量を制限 |
| `strict` | TLS 1.3、クライアント証明書、許可 CIDR | Bearer JWT と永続的な管理監査ログ |

全プリセットで、接続先 IP を限定した検証付き上流 HTTPS、専用セキュリティイベントログ、アクセスログのパスマスクを生成します。既定のリスナーは `edge`、バインド先は `127.0.0.1:8443` で、厳格な SNI を使います。公開または社内ネットワークで待ち受ける場合は、用途に合ったアドレスを指定してください。

## 生成と検証

```sh
gateaegis preset list
gateaegis preset show public-web
gateaegis preset show public-web --spec public.toml --json
```

公開サイト用の入力を `public.toml` として保存します。リスナーと上流の名前には TLS SNI で使える単一の DNS 名を指定し、上流には指定した名前と一致する証明書を用意します。上流の接続先 IP とポートは名前と別に指定します。

```toml
[scope]
host = "www.example.net"

[server]
certificate = "/etc/gateaegis/public.pem"
private_key = "/etc/gateaegis/public.key"
security_log = "/var/log/gateaegis/public-security.jsonl"

[upstream]
address = "192.0.2.20:443"
server_name = "origin.example.net"
trust_bundle = "/etc/gateaegis/origin-ca.pem"
```

入力には絶対パスを使います。Windows では `'C:\GateAegis\certs\public.pem'` のように指定します。例のアドレスと名前を導入先の値に置き換え、サービスアカウントで使えるディレクトリを用意します。

- `api-gateway` では `[jwt]` に `issuer`、`audience`、`algorithm`、`jwks_file` を指定します。既存の JWT 検証が対応する非対称アルゴリズムを一つ選びます。例えば `ES256` を使えます。公開 JWKS を用意し、発行元と鍵の更新方法を揃えます。受け入れるトークンには、有効期限と指定した発行者・対象が必要です。
- `internal` では `[scope]` に `client_cidrs = ["192.0.2.0/24"]` を、`[server]` に `client_ca = "/etc/gateaegis/devices-ca.pem"` を追加します。リスナーから見える接続元ネットワークを指定します。TLS ハンドシェイクでクライアント CA に基づいて端末を認証し、ACL の末尾で残りの通信を拒否します。CIDR の上限を設定すると信頼済み転送プロキシも禁止するため、入口の構成を確認します。
- `strict` では JWT、クライアント CA、許可 CIDR を組み合わせ、`[server]` に `audit_log` と `audit_key_file` を追加します。専用の監査ディレクトリと、所有者のみがアクセスできる 32 バイトのランダムな監査鍵ファイルを用意します。セキュリティログには別のパスを使います。
- `inference` では[推論用入力例](../examples/aegis-preset.inference.toml)を使います。テナント表のキーは、検証済みトークンの主体 (`sub`) と一致させ、ASCII の英数字、ピリオド、アンダースコア、ハイフンを 1〜256 文字使います。テナントごとに重複しないモデル ID を 1〜256 件と、正のリクエスト数・トークン数・同時実行数の上限を指定します。同時実行数の上限は 4096 です。モデル ID にはテナントキーと同じ長さ・文字種に加え `/`、`:`、`@` を使えます。日次費用の上限を有効にする場合は、入力・出力両方のトークン単価も指定します。エンジンや容量に合わせて、本文、トークン、キュー、同時実行の上限を調整します。生成される設定では 1 リクエストにつき 1 件の生成候補を許可します。

リスナー鍵を暗号化している場合は `server.private_key_password_file` を指定します。秘密鍵やパスワードはアクセスを制限したファイルに置きます。生成されるサーバー TOML にはファイルの参照パスが入ります。

```sh
gateaegis preset generate public-web --spec public.toml --output-dir staged-public --preflight
gateaegis preset check public-web --spec public.toml --config staged-public/gateaegis.toml
gateaegis check --config staged-public/gateaegis.toml --aegis-policy staged-public/aegis-policy.toml
gateaegis preset generate inference --spec inference.toml --output-dir staged-chat --preflight
```

`generate` は新規ディレクトリに `gateaegis.toml` と独立したバージョン 1 の `aegis-policy.toml` を出力します。ハードリンクが使えるファイルシステムで、管理下にある既存の親ディレクトリを選び、その下の未使用ディレクトリ名を指定してください。コマンドが成功してから生成物を使用します。生成時に両方の TOML を検証し、生成された設定をポリシーで判定します。`--preflight` を指定すると出力前に実ファイルも検証します。`preset check` は既定で実ファイルを事前検証します。証明書、信頼バンドル、JWKS、ログの保存先を準備する前の確認には `--syntax-only` を使います。

## 既存設定から段階移行する

1. `scope.listener` に実際のリスナー ID、`scope.host` に単一の DNS 名を指定します。サービスの一部に適用するときは `scope.path_prefix` を指定します。既定のプレフィックスは `/` で、推論は Chat Completions のパスに固定されています。別リスナー、別名ホスト、ルートの競合、転送プロキシ、バックエンドを洗い出します。
2. 現行設定と生成候補を比較します。変更を手作業で取り込んだ場合は `--candidate` でその設定を指定します。現行と候補が満たさない要件、および項目ごとの追加・削除・変更が表示されます。値を伏せる項目も件数に含まれます。候補の拒否時は終了コード 2 になります。`inference` の `preset check` と `preset diff` では、テナントと上限を比較するために `[scope]` と `[inference]` が必要です。`generate --policy-only` には `[scope]` だけを指定できます。
   ```sh
   gateaegis preset diff api-gateway --spec api.toml --current current.toml --json
   gateaegis preset diff api-gateway --spec api.toml --current current.toml --candidate next.toml
   ```
3. 既存サービスやルートを候補に取り込み、事前検証とステージング環境で許可・拒否の代表例を試します。観測から始める場合は、対象を指定した入力だけでポリシーを生成できます。プリセット名の `strict` は適用する要件を指し、`--mode` は任意のプリセットで選べる判定モードで、既定値が `strict` です。
   ```sh
   gateaegis preset generate strict --spec strict-scope.toml --policy-only --mode observe --output-dir observed-policy
   gateaegis preset check strict --spec strict-scope.toml --config current.toml --syntax-only --mode observe
   gateaegis run --config current.toml --aegis-policy observed-policy/aegis-policy.toml
   ```
4. ステージングで指摘を解消し、`--mode enforce` または `--mode strict` で確認して、運用用ポリシーを新規ディレクトリに生成します。ポリシーとサービス起動引数には独立した管理権限を設定します。Aegis Guard は起動時にポリシーを読むため、選んだ設定とポリシーでサービスを再起動します。検証済みの旧設定とポリシーの組、および復旧手順を保管します。監査・セキュリティログの設定変更にも再起動が必要です。

各サブコマンドは `--json` に対応します。終了コード 0 は指定モード上の成功、1 は入力・検証・ファイル・出力エラー、2 は候補の拒否を示します。引数の使い方に誤りがある場合は Clap の標準の終了動作に従います。Observe は通常の検証を通過した候補を指摘付きで許可します。Enforce は違反を拒否し、不明を許可します。Strict は違反と不明の両方を拒否します。

## 脅威モデルと運用上の限界

入口の保護設定の消失、TLS や接続元制限の緩和、ルート優先順位による保護の迂回、CLI レポートへの機密流出、既存生成先の上書きを想定しています。管理下にある入力、実ファイル、出力先の親ディレクトリを使います。差分は既存の設定差分エンジンを利用し、任意の値、認証情報、ファイルパス、レスポンス本文を出力から省きます。対象を識別できるよう、指定したリスナー、ホスト、ルートパス、生成時のバインド先を表示します。

生成物はステージング用として扱います。導入責任者が内容を確認して本番反映を承認し、ポリシーとサービス定義の書き込み権限を通常設定の編集権限から分離し、保存時と配布時の両方で生成物を保護します。秘密鍵、証明書の信頼設定、認証基盤へのアクセス、ログの保存先は、導入先のファイル権限、認証基盤、ネットワーク制御を使って管理します。

配備したポリシーは指定範囲の Aegis Guard 要件を、起動時と設定反映前に評価します。別名、別リスナー、上流への直接通信は別途洗い出します。ポリシーは認証方式の設定を確認します。JWT のクレーム条件と発行者の鍵、クライアント CA の内容、証明書チェーン、権限、ログ保持は別途確認します。実ファイルの事前検証ではローカルの参照ファイルを確認します。上流への到達性、証明書の相手確認、クライアントの動作は、ステージングでサービスアカウントを使い実際に接続して検証します。

推論プリセットでは `preset check` と `preset diff` が、実効ルートの受付設定、検証済みテナントの紐付け、テナントの許可範囲と上限を追加で比較します。独立ポリシーは入口の要件を表現し、リクエスト時には GateAegis が現行設定の推論制御を適用します。本番への反映前にプリセット評価を行い、受付設定や予算の変更を検出します。生成される予算管理はプロセス内です。複数プロセスで永続的に共有する場合や、複数ホストで管理する場合は、対応する[推論の予算管理](inference_ja.md)を設定し検証します。費用・容量の上限として使う前に、モデル固有のトークン計測とキャンセルの動作を確認します。
