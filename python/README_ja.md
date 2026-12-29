# Python から GateAegis を使う

[English](README.md) | **日本語**

リポジトリのルートで、仮想環境を有効にしてインストールします。ソースからビルドする場合は CPython 3.11 以降、Rust 1.88 以降とリンカーが必要です。ビルド済みの対応 wheel をインストールする場合は Rust は不要です。

```sh
python -m pip install .
gateaegis --version
gateaegis check --config examples/gateaegis.python.toml
```

1 回のインストールで、仮想環境に Rust 製の `gateaegis` コマンドと Python の `gateaegis` モジュールが入ります。どちらも同じ Rust コアを使います。nginx のインストールは不要です。

## 単独で起動

アプリを `127.0.0.1:8000` で起動した状態で次のコマンドを実行します。

```sh
gateaegis run --config examples/gateaegis.python.toml
```

`http://127.0.0.1:8080/` へのリクエストがアプリに届きます。Ctrl+C で停止します。既存の nginx 設定を移行する場合は `gateaegis migrate nginx nginx.conf -o gateaegis.toml` の診断を確認し、変換後の設定を検証してください。

## Python プロセスに組み込む

CLI を停止してから `python examples/python_proxy.py` で[単体で動くサンプル](../examples/python_proxy.py)を試せます。プロキシとアプリの間はループバック HTTP です。アプリ本体は普段使っている HTTP サーバーで動かせます。

```python
from gateaegis import Response, Server, Upstream, proxy_config

config = proxy_config(8000)  # 127.0.0.1:8080 → 127.0.0.1:8000
config["upstreams"].append({
    "id": "preview",
    "allowed_cidrs": ["127.0.0.1/32"],
    "endpoints": [{"addr": "127.0.0.1:8001"}],
})

def dispatch(request):
    if request.path == "/healthz":
        return Response(200, "ok\n")
    if request.path.startswith("/preview/"):
        return Upstream("preview")
    return None

with Server(config, on_request=dispatch) as server:
    print(server.addresses["http"])
    input("Enter で停止します\n")
```

`Server("examples/gateaegis.python.toml", on_request=dispatch)` の形でも使えます。その場合、上の例で `preview` を使うには TOML にも同名の上流を追加してください。

### ライフサイクル

- `start()` は待ち受けを開始してから自身を返します。各インスタンスの Tokio ランタイムがバックグラウンドで動きます。Python のシグナルハンドラーは変更しません。
- `server.running` は起動状態を返します。起動中は `server.addresses` で HTTP(S) リスナーごとのアドレスを確認できます。`bind="127.0.0.1:0"` なら OS がポートを割り当てます。
- `server.reload()` は指定した TOML とその `include`、または渡した辞書の現在の内容を読み直し、適用後の世代番号を返します。辞書は JSON に変換できる値で構成し、`include` にはファイルを使ってください。検証エラー時は旧設定が維持されます。`server.generation` で現在の世代番号を確認できます。バインド先の変更には再起動が必要です。
- `stop()` は新規受付を止め、設定した猶予時間内に処理中のリクエストが終わるのを待ちます。`with` は例外時も `stop()` を呼びます。制御操作はフック外で順番に実行してください。
- asyncio のアプリでは、起動時に `await asyncio.to_thread(server.start)`、終了時に `await asyncio.to_thread(server.stop)` を使えます。複数ワーカーのアプリでは同じポートを各ワーカーで開かないようにしてください。

### リクエストフック

フックを省略すると、通常の転送処理は Python に入りません。`on_request` は最大 16 個が並行して動く同期関数です。短時間で完了するスレッドセーフな処理にしてください。実行中の Python コードはプロキシの終了期限を過ぎても強制終了できません。

- `request.method`、`host`、正規化済みの `path`、`query`、`route_id` と `headers` を参照できます。ヘッダーは小文字の名前とバイト列のペアのリストです。本文は Rust 側で転送します。
- `None` で通常処理を続行し、`Response(status, body)` で UTF-8 テキストを直接返します。プロキシルートでは `Upstream("id")` で設定済みの転送先を選択できます。
- 例外や不正な戻り値は `sys.unraisablehook` に通知し、上流へ転送せずに汎用の HTTP 500 を返します。
- Rust の `ProxyHandler` と同じ適用範囲です。固定応答とリダイレクトでは実行されません。全ルート共通のアクセス制御には設定側のポリシーを使ってください。推論ルートとは併用できません。

## 検証

インストールした仮想環境でリポジトリのルートから `python -m unittest discover -s python/tests -v` を実行します。
