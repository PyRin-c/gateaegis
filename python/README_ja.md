# Python から GateAegis を使う

[English](README.md) | **日本語**

CPython 3.11 以降の仮想環境を有効にし、CLI と Python API をインストールします。対応する wheel には両方が含まれているため、Rust のインストールは不要です。

```sh
python -m pip install --only-binary=:all: gateaegis==0.1.0
gateaegis --version
```

GateAegis は Stage 2 の公開プレビューです。独立した第三者による監査は完了していません。[セキュリティ方針](../SECURITY_ja.md)をご確認ください。

以降の例は [v0.1.0 のソースツリー](https://github.com/PyRin-c/gateaegis/tree/v0.1.0) のルートで実行します。ソースからビルドする場合は、Rust 1.88 以降とリンカーを用意して同じ場所で `python -m pip install .` を実行してください。

```sh
gateaegis check --config examples/gateaegis.python.toml
```

## 単独で起動

アプリを `127.0.0.1:8000` で起動した状態で次のコマンドを実行します。

```sh
gateaegis run --config examples/gateaegis.python.toml
```

`http://127.0.0.1:8080/` へのリクエストがアプリに届きます。Ctrl+C で停止します。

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
- `stop()` は新規受付を止め、設定した猶予時間内に処理中のリクエストが終わるのを待ちます。Python フックが実行中の場合は、フックと呼び出し元が互いに待ち続けるのを防ぐため、停止処理をバックグラウンドで続けて呼び出し元に戻ります。
- フック内から停止を要求するときは `stop(wait=False)` を使います。フック内で直接 `stop()` や `stop(wait=True)` を呼ぶと `RuntimeError` になります。停止完了を待つには、`with Server(...)` を使うか、フックが完了を待っていないスレッドから `stop(wait=True)` を呼びます。どちらも進行中の停止処理の完了まで待ちます。
- 停止処理中は `running` が `False` になり、停止直前の `addresses` と `generation` を参照できます。この間は `start()` と `reload()` が `RuntimeError` になるので、再起動する場合は停止完了を待ってください。
- 停止に失敗すると、完了を待っていた呼び出し元に例外が届きます。待機中の呼び出し元がいない場合は、バックグラウンドでの停止エラーを `threading.excepthook` に通知します。
- asyncio のアプリでは、起動時に `await asyncio.to_thread(server.start)`、終了時に `await asyncio.to_thread(server.stop, wait=True)` を使えます。複数ワーカーのアプリでは同じポートを各ワーカーで開かないようにしてください。

### リクエストフック

フックを省略すると、通常の転送処理は Python に入りません。`on_request` は最大 16 個が並行して動く同期関数です。短時間で完了するスレッドセーフな処理にしてください。実行中の Python コードはプロキシの終了期限を過ぎても強制終了できません。

- 再起動前のフックから同じサーバーの `start()`、`reload()`、`stop()` を呼ぶと `RuntimeError` になります。スレッドプールに処理を渡す場合もこの判定を維持するには、`contextvars` の `copy_context` を使って `pool.submit(copy_context().run, server.stop)` とします。フックの実行コンテキストを引き継がないスレッドは独立した呼び出し元として扱われます。
- `__call__` や `functools.partial` が入れ子の場合も、登録時に呼び出し先を確認します。非同期関数、非同期ジェネレーター関数、呼び出し先が循環するオブジェクトは `TypeError` になります。同期フックがコルーチンを返した場合は、それを閉じて不正な戻り値として扱います。
- `request.method`、`host`、正規化済みの `path`、`query`、`route_id` と `headers` を参照できます。ヘッダーは小文字の名前とバイト列のペアのリストです。本文は Rust 側で転送します。
- `None` で通常処理を続行し、`Response(status, body)` で UTF-8 テキストを直接返します。プロキシルートでは `Upstream("id")` で設定済みの転送先を選択できます。
- 例外や不正な戻り値は `sys.unraisablehook` に通知し、上流へ転送せずに汎用の HTTP 500 を返します。
- Rust の `ProxyHandler` と同じ適用範囲です。固定応答とリダイレクトでは実行されません。全ルート共通のアクセス制御には設定側のポリシーを使ってください。推論ルートとは併用できません。

## 検証

インストールした仮想環境でリポジトリのルートから `python -m unittest discover -s python/tests -v` を実行します。
