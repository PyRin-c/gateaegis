# nginx と GateAegis の実応答を比較する

[English](nginx-parity.md) | **日本語**

必須ケースの合格後、承認済みの TOML をそのまま [Fleet](fleet-integrity_ja.md) に渡します。配布後も監視を続け、封印済みの管理監査は[独立先へ配送](audit-delivery_ja.md)します。[併用手順](guard-deployment_ja.md)

`gateaegis migrate compare-nginx` は運用担当者が管理する二つの隔離済みリスナーで切替をリハーサルします。両側に同等のテストデータと上流を用意し、明示的なループバックのソケットに固定します。アクセスログは無効にし、認証情報、証明書、本文はリハーサル専用の値を使います。指定ソケットへ HTTP の `Host` と HTTPS の SNI を直接送ります。DNS 解決、プロキシの探索や環境変数の参照、リダイレクトの追従は行いません。

候補を `migrate nginx --strict` で変換して `check` で確認します。`migrate verify-nginx` は設定上の期待値を確認し、必要に応じて `nginx -t` を実行します。その後、切替に必要な経路と異常系を実応答で比較します。既存の互換性・運用リハーサルからもケースを作成できます。[移行時のセキュリティ確認](nginx-migration-security_ja.md) · [互換性の事例](nginx-compatibility/README_ja.md) · [運用リハーサル](operations/rehearsal_ja.md)

```sh
gateaegis migrate compare-nginx \
  --nginx 127.0.0.1:38180 --gateaegis 127.0.0.1:38181 \
  --cases cases.json --json
```

両側に別のソケットを割り当て、`127.0.0.1` または `[::1]` と 0 以外のポートを指定します。既定は HTTP です。HTTPS を比較する場合は `--ca-bundle roots.pem` で合成テスト用の信頼ルートを指定します。各ケースには `tls.server_name`、`tls.version`（`"1.3"` または `"1.2"`）、`tls.alpn`（`"http11"` または `"none"`）が必要です。クライアントは HTTP/1.1 ALPN を提示し、両側の証明書チェーンと DNS 名を接続ごとに検証します。Policy B の TLS 1.2 フォールバックは `--allow-tls12`、互換 RSA オプションは `--allow-rsa-signing` で許可します。交渉した TLS バージョンと ALPN はケースの期待値に一致し、暗号スイートと鍵交換グループは両側で観測でき、かつ一致する必要があります。

## ケースと期待値を指定する

JSON オブジェクトに `"version": 1` と空でない `"cases"` 配列を指定します。サンプルには ACL と Basic 認証の許可・拒否、上流で書き換え後の URI を観測する POST が含まれます。[ケース例](../examples/nginx-parity/cases.json)

| 項目 | 指定内容 |
| --- | --- |
| `method`、`host`、`path` | 必須です。メソッドは `GET`、`HEAD`、`POST`、`PUT`、`PATCH`、`DELETE`、`OPTIONS`。ホストまたはポート付きの authority と、先頭がスラッシュ一つのパスを使います。 |
| `query`、`body`、`authorization` | 任意の文字列です。クエリの先頭に区切りの `?` は付けません。パーセントエンコードはそのまま送ります。本文は UTF-8、認証はテスト用の `Authorization` 値一つを指定します。 |
| `headers` | 任意です。`{ "name": "name", "values": ["value"] }` を並べ、小文字の名前を重複させずに使います。`Host`、`Authorization`、`Expect`、`Content-Length`、ホップ単位のヘッダー、上流観測用のヘッダーは予約済みです。ホストと認証値はケースの `host` と `authorization` に指定します。 |
| `expect.status`、`expect.access`、`expect.upstream` | nginx の実応答とは独立した必須の期待値です。`unrestricted` は指定した最終ステータス、`authentication_allowed` は認証値と 2xx、`authentication_required` は 401 とチャレンジおよび上流マーカーの不在を確認します。`acl_allowed` は 2xx、`acl_denied` は 403 と上流マーカーの不在を確認します。 |
| `expect.headers`、`expect.body` | 両側に対する任意の完全一致条件です。ヘッダー値を応答順に指定し、`[]` は不在、`[""]` は空値が一つあることを要求します。応答の `content-length` は明示して照合できます。`transfer-encoding` などのホップ単位のヘッダーと上流観測用のヘッダーは予約済みです。本文には UTF-8 文字列を使い、空本文には `""` を指定します。 |
| `allowances` | `generated_date` と `server_identification` のうち必要なものを指定します。理由と適用の有無がレポートに残ります。 |

転送先を確認するには `"upstream": {"mode":"echo", "backend":"blue", "uri":"/item?fixture=one"}` を指定します。信頼した上流ごとに固有の固定値を `X-GateAegis-Parity-Backend` で返し、実際に受け取ったリクエストターゲットを `X-GateAegis-Parity-Uri` で返します。両側で各マーカーが一つずつあり、期待値に一致する必要があります。両マーカーの不在を求める経路は `{"mode":"none"}` を使います。不在は応答上の観測です。上流への通信がゼロであることや内部サブリクエストの件数を確認するには、管理下の上流で別途計測します。ACL はループバックの接続元と、テスト用ルールまたは独立に設定した信頼済みテスト属性で検証します。

最終 HTTP ステータス、エンドツーエンドのヘッダー値と同一ヘッダーの出現順、バイナリを含む本文全体のバイト列を比較します。`Location`、`Content-Type`、`Cache-Control`、認証チャレンジ、Cookie も対象です。通常の応答では `Content-Length` を転送フレーミングとして扱うため、固定長とチャンク転送でも両側の本文を受信し切れば一致と判定できます。`HEAD`、`204`、`304` では `Content-Length` も自動比較します。`expect.headers` に明示した場合は、受信したヘッダーを常に照合します。コンテンツエンコーディングは比較する本文に含めます。圧縮表現を扱う場合は両側で圧縮設定を揃えます。`generated_date` は両側に有効な HTTP 日付が一つずつある場合だけ差を許容します。`server_identification` は各側の `Server` が一つ以下の場合に値の差や不在を許容します。許容差と明示的なヘッダー期待値は併用できません。リダイレクト先や拒否時の本文も通常どおり比較します。

## サンプルを起動する

リポジトリのルートから信頼したローカルの nginx と GateAegis を指定します。Python 3 のハーネスが一時設定と二つの上流を準備します。両設定を検査し、ループバックでリスナーを起動し、終了時に停止します。HTTPS ではローカルの `openssl` で一時 ECDSA 証明書を用意します。GateAegis の比較処理は既存の Pure Rust TLS プロバイダーを使います。

```sh
python3 examples/nginx-parity/rehearse.py \
  --nginx /path/to/nginx --gateaegis /path/to/gateaegis
python3 examples/nginx-parity/rehearse.py \
  --nginx /path/to/nginx --gateaegis /path/to/gateaegis --https
```

最初に ACL と Basic 認証による許可、転送先と書き換え後の URI が一致することを確認します。次に拒否ケースを追加します。既定の拒否ページは本文が異なるため、期待どおり拒否していても切替判定は不可になります。二つの実行で期待どおりの判定が出れば、ハーネスは成功します。HTTPS で転送の比較を通過するには、nginx と GateAegis の暗号スイートと鍵交換グループも一致する必要があります。

## 切替判定と引継ぎ

| 終了コード | 判定 |
| --- | --- |
| `0` | 全ケースで両側の観測が一致し、期待値も満たしました。`cutover_ready` は `true` です。 |
| `1` | リスナー引数、ケース、信頼ルートなどが無効または読み取れないか、レポートを書き込めません。 |
| `2` | 差分、期待値の不一致、観測欠損、通信エラー、タイムアウトで切替を停止します。 |

JSON レポートの版は `1` です。JSON と人間向け出力のどちらも、ケース位置は 1 始まりで、診断コードと側の名前は共通の `snake_case` 表記です。引継ぎにはマスク済みレポートを使い、既存の変更記録にテスト環境と候補の版を記録します。アクセスを制限したケースファイルの位置を参照し、隔離環境で再現します。

上限は 64 ケース、JSON 256 KiB、リクエストターゲット 2,048 バイト、設定によるリクエストヘッダー 8 KiB、リクエスト本文 32 KiB、応答ヘッダーのバッファ 32 KiB・最大 64 フィールド、応答本文 256 KiB です。`--timeout-ms` は片側の TCP、TLS、HTTP を合わせて 50〜5,000 ミリ秒（既定 2,000）です。全体の通信は 60 秒で終了します。判定は指定した HTTP/1.1 ケースの範囲です。HTTP/2、HTTP/3、mTLS のクライアント識別、stream リスナー、トレーラー、ネットワークの ACL 境界、配備構成はそれぞれのリハーサルで確認します。
