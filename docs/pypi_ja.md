# GateAegis の PyPI 公開手順

[English](pypi.md) | **日本語**

[Python distributions](../.github/workflows/pypi.yml) は、単独で動作する CLI と Python API を同じパッケージにまとめます。`v*` タグを使う既存の [GitHub Release](../.github/workflows/release.yml) とは独立して実行されます。

| 起動方法 | 動作 |
| --- | --- |
| Python のパッケージやテスト、配布処理を変更する `main` 宛ての PR | ビルドと検証のみ |
| 手動実行の `destination=build`（既定） | ビルドと検証のみ |
| `main` から手動で `destination=testpypi` を指定 | 検証と CI の成功後に TestPyPI へ公開 |
| `main` の履歴にあるコミットに対応する `pypi-v<バージョン>` タグをプッシュ | 検証と CI の成功後に PyPI へ公開 |

## 公開先ごとの初期設定

[GitHub Environments](https://github.com/PyRin-c/gateaegis/settings/environments) に次の制限を設定します。本番タグを作成・変更できる人を制限し、必要に応じて本番環境に承認者を設定してください。各公開先の GitHub Trusted Publisher は個別に登録します。初回は [Pending Publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/)、既存プロジェクトではそのプロジェクトの Publishing 設定を使います。

| 設定項目 | [TestPyPI](https://test.pypi.org/manage/account/publishing/) | [PyPI](https://pypi.org/manage/account/publishing/) |
| --- | --- | --- |
| プロジェクト名 | `gateaegis` | `gateaegis` |
| オーナー / リポジトリ | `PyRin-c` / `gateaegis` | `PyRin-c` / `gateaegis` |
| ワークフローのファイル名 | `pypi.yml` | `pypi.yml` |
| 環境名 | `testpypi` | `pypi` |
| 許可する対象 | ブランチ `main` | タグ `pypi-v*` |

Trusted Publisher には環境名も指定します。Pending Publisher の登録だけではプロジェクト名は予約されません。公開ジョブは [OIDC](https://docs.pypi.org/trusted-publishers/using-a-publisher/) を使い、PEP 740 の証明を付けて送信します。公開ジョブではチェックアウトやビルドを行いません。PyPI の API トークンを保存する必要はありません。

## 配布物を検証する

1. `Cargo.toml` と `python/Cargo.toml` のバージョンを、`pyproject.toml` の PEP 440 表記と対応させます。Rust の `0.1.0-alpha.1` は Python の `0.1.0a1` に対応します。beta、rc、正式版にも対応しています。`python scripts/python_release.py` で照合できます。
2. ワークフローが既定ブランチに入ったら、`gh workflow run pypi.yml --ref main -f destination=build` を実行します。[実行履歴](https://github.com/PyRin-c/gateaegis/actions/workflows/pypi.yml) から 7 日以内に `verified-python` を取得します。
3. 新しい仮想環境を使い、チェックサムを照合してから、対応する wheel をインストールします。以下の例は Bash 用です。リポジトリのルートで、`RUN_ID` に実行 ID、`VERSION` に Python 版のバージョンを指定します。

```sh
gh run download "$RUN_ID" --name verified-python --dir verified
(cd verified && sha256sum --check --strict SHA256SUMS)
python -m pip install --no-index --find-links verified --only-binary=:all: "gateaegis==$VERSION"
gateaegis --version
gateaegis check --config examples/gateaegis.python.toml
python -m unittest discover -s python/tests -v
```

配布物はソース配布物（sdist）1 件と CPython 向け `cp311-abi3` wheel 7 件です。Linux は glibc と musl の各 x86-64 / ARM64、macOS は Intel / Apple Silicon、Windows は x86-64 を対象にします。同一実行内では全 wheel を同じ sdist から作成します。各環境でインストールした CLI と Python API の実通信をテストし、全件の名前、バージョン、wheel タグを検査してから Twine で検証します。公開ジョブで一覧と各ファイルのハッシュを再照合します。

## 公開する

試験公開には `gh workflow run pypi.yml --ref main -f destination=testpypi` を使います。TestPyPI に実際にファイルが公開されます。新しい仮想環境でインストールを確認します。

```sh
python -m pip install --index-url https://test.pypi.org/simple/ --only-binary=:all: --no-deps "gateaegis==$VERSION"
gateaegis --version
python -m unittest discover -s python/tests -v
```

本番公開時は、レビュー済みのコミット SHA、バージョン、公開先の設定を確認します。公開する段階でのみ、対象コミットにタグを付け、そのタグをプッシュします。

```sh
git tag "pypi-v$VERSION" "$REVIEWED_SHA"
git push origin "refs/tags/pypi-v$VERSION"
```

各実行で配布物をビルドします。公開先のプロジェクトページ、ハッシュ、証明を確認し、バージョンを固定した新規インストールも試します。途中で公開が失敗した場合は、アップロード済みのファイルを確認してから復旧方法を判断します。既存ファイルのスキップや上書きは行いません。
