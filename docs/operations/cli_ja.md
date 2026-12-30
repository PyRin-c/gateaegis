# 固定応答からリバースプロキシへ

[English](cli.md) | **日本語** · [ドキュメント一覧](../README_ja.md) · [クイックスタート](../../README_ja.md#クイックスタート)

起動前にルートを調べ、起動後に管理 CLI で稼働状況を確認します。最後に、同じポートでアプリへの転送を試します。

リポジトリのルートで `cargo build --locked -p gateaegis` を実行し、手元のソースから CLI をビルドします。以下の `gateaegis` は `./target/debug/gateaegis`、Windows では `./target/debug/gateaegis.exe` に読み替えてください。

**配布版 `v0.1.0-alpha.1`** には `explain request` がありません。[クイックスタート](../../README_ja.md#クイックスタート)で起動し、展開先の `./gateaegis` を使って手順2に進んでください。手順3にはリポジトリのサンプルファイルが必要です。

## 1. 起動前にルートを確認する

```sh
gateaegis explain request --config examples/gateaegis.quickstart.toml --host localhost --path /healthz
```

`route: healthz`、`action: fixed_response status=200` が選ばれます。`explain request` は通信を行いません。実際に待ち受けているかどうかは、[クイックスタート](../../README_ja.md#クイックスタート)の `curl` で確認します。

## 2. 稼働中の設定を確認する

クイックスタートを起動したまま、別の端末で**同じ作業ディレクトリ**から実行します。

```sh
gateaegis status --config examples/gateaegis.quickstart.toml
gateaegis status --raw-metrics --config examples/gateaegis.quickstart.toml
gateaegis upstream list --config examples/gateaegis.quickstart.toml
```

- `status` で現在の設定世代を、`--raw-metrics` で Prometheus 形式のメトリクスを確認できます。
- この設定では `(no upstreams configured)` が正常です。`/healthz` は GateAegis 自身が応答するため、アプリの稼働状況は分かりません。
- 管理コマンドは `[admin]` の `127.0.0.1:19099` に接続します。認証に失敗した場合は、作業ディレクトリと `.gateaegis-quickstart-admin.token` の読み取り権限を確認してください。トークンの内容は共有しないでください。

ローカルの設定を再読込する場合は、先に `check` が成功したことを確認します。

```sh
gateaegis check --config examples/gateaegis.quickstart.toml
gateaegis reload --config examples/gateaegis.quickstart.toml
gateaegis status --config examples/gateaegis.quickstart.toml
```

`generation` が進んだことと `/healthz` の応答を確認します。次の例もポート 8080 を使うため、ここでサーバーを `Ctrl+C` で停止してください。

## 3. ローカルアプリに転送する

[プロキシ設定](../../examples/gateaegis.python.toml)の `proxy` ルートは、ポート 8080 への要求を上流 `app` のポート 8000 に転送します。Python 拡張のインストールは不要です。

**端末1** で Python の標準ライブラリを使い、[サンプルページ](../../examples/operations/www/docs/index.html)を配信します。すでに `127.0.0.1:8000` でアプリを動かしている場合は、そのまま次に進めます。

```sh
python -m http.server 8000 --bind 127.0.0.1 --directory examples/operations/www/docs
```

**端末2** で設定を検査し、転送先が `proxy upstream=app` になることを確認してから起動します。

```sh
gateaegis check --config examples/gateaegis.python.toml
gateaegis explain request --config examples/gateaegis.python.toml --host localhost --path /
gateaegis run --config examples/gateaegis.python.toml
```

**端末3** で応答を確認します。Windows PowerShell では `curl.exe` を使います。

```sh
curl -i http://127.0.0.1:8000/
curl -i http://127.0.0.1:8080/
```

サンプルでは両方が `200 OK` で、本文に「GateAegis 運用資料」と表示されます。8000 で失敗したら上流を、8000 だけ成功したら 8080 の待受とルートを確認します。この設定には `[admin]` がないため、前節の管理コマンドは使えません。試験後は自分で起動した各プロセスを `Ctrl+C` で停止します。

## 4. 本番用の設定を準備する

[本番向けの設定例](../../examples/gateaegis.production.toml)は、証明書、鍵、ディレクトリを実環境に合わせて用意する前提です。

```sh
gateaegis check --syntax-only --config examples/gateaegis.production.toml
```

`--syntax-only` は構文と設定間の整合性を検査し、ディスク上のファイルの事前検査を省きます。配備先では実際の設定に対して通常の `check` を実行し、[設定差分とリプレイ](../config-inspection_ja.md)も確認してください。

| 変更するもの | 再読込を計画する前の確認事項 |
| --- | --- |
| リスナーと管理 API | 待受の追加・削除、アドレス、プロトコル、HTTP/3 の有効化、ソケット設定、`[admin]` の変更は再起動が必要です。 |
| 処理上限 | `[limits]` の `max_connections`、`max_handshakes`、`handshake_pool_threads` と `server.graceful_shutdown_timeout_ms` は起動時に決まります。ハンドシェイク用プールは TCP TLS 用です。QUIC は Quinn/Tokio 上で動きます。 |
| ログと推論 | 監査・セキュリティログの設定、推論機能の有効化・無効化、推論の `max_in_flight`、`max_pending`、`ledger_path`、`quota_service` の変更には再起動が必要です。 |
| HTTPS と ACME | HTTPS 上流と HTTPS の ACME プロバイダーには、信頼する CA の PEM を `trust_bundle` で明示します。起動時に無効だった ACME の初回有効化は再起動が必要です。[TLS の棚卸し](../pqc-operations_ja.md) |
| 暗号化したディスクキャッシュ | `encrypt_l2_at_rest = true` では平文のキャッシュを拒否します。既定の鍵はプロセスの起動ごとに変わります。再起動後も復号するには同じ32バイトのバイナリ鍵を `l2_key_file` で指定します。[分散キャッシュ（英語）](../distributed-cache.md) |

### 設定の上限と運用上の注意

- **設定ファイル**　既定ではルートと重複した `include` を含めて計 64 MiB、4,096 ファイル、`include` の深さは16段までです。Rust では `Config::load_file_with_limits` で読み込み上限を指定できます。nginx 変換のブロックの深さは128段までです。
- **ファイルログ**　既定は同期書き込みです。`async_file` は `overflow = "drop_newest"` の明示が必要で、書き込みが追いつかないと新しいレコードが欠落します。[ログ設定](configuration_ja.md#アクセスログ)
- **キャッシュの削除**　`cache purge` は稼働中のキャッシュを変更します。対象の設定とキャッシュ ID、キーを確認し、`gateaegis cache purge --help` で `exact`、`prefix`、`tag` の範囲を選びます。クイックスタートには削除対象がありません。
- **メモリの返却**　GNU/Linux の単体 CLI に限り、`cargo build --release --locked -p gateaegis --features idle-trim` で実験機能を有効にできます。既定は無効です。32接続以上の受付後に65秒、または Brotli・gzip 圧縮で 1 MiB 以上を解放した後に15秒のアイドルを観測すると、アロケータにページの返却を要求します。

[設定辞書](configuration_ja.md) · [切替と復旧](README_ja.md) · [複数ノードへの段階配布](../fleet-rollout_ja.md)
