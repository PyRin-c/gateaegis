# GateAegis はどのサイトで nginx を置き換えられるか

> **監査後の修正結果は [独立受入報告](acceptance_ja.md) にまとめた。** 以下は修正前の `b16a876` の記録。追加比較で差が出た 10 構成のうち、修正後は 5 構成で対照を含む 10 要求が一致し、残る 5 構成では strict が変換を止めて既存出力を保護した。自動移行できる範囲と手動対応の条件は [移行ガイド](../../config-inspection_ja.md) を参照。

**2026-12-30 判定　全面切替は保留。単純な静的配信と HTTP プロキシは、サイトごとの並行検証に進める。**

[ドラフト PR #21](https://github.com/PyRin-c/gateaegis/pull/21) の [`b16a876`](https://github.com/PyRin-c/gateaegis/commit/b16a8766921dc6ee4eb9c5fdbe040150003728de) を対象に、Gemini 4 Carbon の 3 担当がコード、移行・運用資料、実機比較を分担した。実機比較では同じコミットを WSL Ubuntu でビルドし、nginx OSS 1.30.9 と対照した。各報告で未実施と記した範囲は担当別のもの。以下は 3 担当の証拠を突き合わせた総合判定である。

既存の P0〜P2 の比較では受入結果を維持した。一方、追加で選んだ **10 構成で `nginx -t`、`migrate nginx --strict`、通常の `gateaegis check` がすべて成功し、実行結果に差が出た**。うち 5 構成で HTTP ステータスが変わり、残る 5 構成では同じステータスで本文や FastCGI の受信値が変わった。これはコードから差を予想して選んだ事例であり、任意のサイトにおける発生率は推定できない。[入力と出力](code-evidence.json) · [再現用スクリプト](code-verify.py)

## マージと切替をどう判断するか

- **PR のレビュー**　初回指摘に対する改善は確認できた。既存の移行対象に絞ってレビューを進められる。下表の最優先項目で意味を保てない入力には、変換を止めて既存出力を守るか、等価性を示す回帰試験を加えることを推奨する。特に `--strict` を自動配布の合格条件とする利用者には、現時点の制限を明示する。
- **サイトの移行**　元の設定と生成物を別ファイルに保存し、実際の Host・パス・メソッドでステータス、本文、ヘッダー、上流に渡る値を照合する。認証、転送先、ログ、切戻しを含めて確認できた経路から段階的に切り替える。移行後の設定を読み込めたことだけでは、配信先の正しさは確定しない。
- **CI**　対象 SHA の [GateAegis CI](https://github.com/PyRin-c/gateaegis/actions/runs/52496840705) と [Python distributions](https://github.com/PyRin-c/gateaegis/actions/runs/52496840711) は合計 15 ジョブ成功。`ci-gate` と `publish` はスキップ。下記の追加比較には CI の対象外のケースが含まれる。

## 最優先で扱う差

| 影響する設定 | 今回の実測 | 切替の受入条件 |
| --- | --- | --- |
| `stream` の `server`・`upstream`（RT-01 / OP-01） | クライアント証明書の検証や上流 TLS などを含む構成が警告のみで変換され、既存の出力が上書きされた。生成物には元の指定が残らない。確認範囲は設定変換と検査まで | 対応していない指定で変換を停止し、既存ファイルを保持する。移行先で実際の接続要件を確認できるまでは元系を維持 |
| `server` 直下の `rewrite` と `location` 内の `break`・`return`（CODE-01、05） | nginx の 200 が再書換えで 500、別経路で 404、旧パスの判定や後続の `return` で 403 になった | サーバー段階と location 段階の実行順を保証する。到達するルートの認可も維持する |
| `error_page` の内部転送（CODE-03） | 第 2 の `index` 候補が使われず、`try_files` を通るはずの 200 が 404 になった。転送先の置換が適用されない例と転送元の置換が残る例もあった | 転送先への直接アクセスと内部転送を別々に試し、最終ステータス、本文、ヘッダーを照合する |
| FastCGI の明示パラメーター（CODE-07） | 模擬 FastCGI が受け取る `SCRIPT_FILENAME`、`SCRIPT_NAME`、`HTTPS` が変わった。指定値についての診断は INFO。別にローカル上流の警告が 1 件あった | スクリプトの実行先とパラメーターをアプリ単位で確認し、保存できない指定を自動移行から除外する |
| 同じ `server` 内の証明書 2 組（OP-06） | 同一名の ECDSA と RSA の試験用証明書を両方の記載順で検査した。いずれも `nginx -t`、`--strict`、通常の `check` が成功し、生成物には後半の 1 組だけが残った。クライアントとの接続は未測定 | 必要な組をすべて保持できることと、対象クライアントでの実際の証明書選択を確認する |

詳細は [コード監査](code_ja.md)、[実機監査](runtime_ja.md)、[運用監査](operations_ja.md) を参照。優先度は切替時の影響を基準にした。たとえばサーバーの書換え規則の複製、標準 FastCGI 変数の特別扱い、証明書パスの単一変数への代入は [比較元の main](https://github.com/PyRin-c/gateaegis/blob/8e8a936fdfc2b049c403e954f431660d6a3a976b/crates/gateaegis-core/src/migrate_nginx.rs) にもある。追加で見つかった差の発生時期は、旧版でも同じ入力を実行しない限り確定しない。

## 日常運用で表面化する差

| 項目 | 判断と対応 |
| --- | --- |
| Unix ソケット（RT-02 / OP-02） | パス・モードの変更や追加・削除で世代が進んでも、旧ソケットが元の権限で応答した。変更時は再起動を計画し、実ファイルの権限と疎通を確認する |
| 配布判定（RT-03 / OP-04） | `fleet watch --probe` の `Host: localhost` で正しいサイトが 404 と判定される例と、未一致時の診断 JSON が 200 で合格する例を確認した。明示したヘルスルートに加え、実サイトの Host と期待本文を外から照合する |
| 運用リハーサル（RT-04） | **元のスクリプトは HTTP・HTTPS とも第 3 段階で失敗**。CLI の HTTP 422 とポート競合の表示に合わせて一時コピーの文字列判定 2 箇所を調整すると、両製品合計で HTTP 2,880 要求、HTTPS 2,880 要求を完走した。設定拒否後の世代維持と復元は確認できた。元の診断文を確認する試験は未解決 |
| アクセスログ（OP-03） | [設定辞書](../../operations/configuration_ja.md) にクエリを含み得るとの旧記述がある。現行コードはクエリを除去し Referer をマスクする。解析側の前提を更新する |
| 変数・分配（CODE-02、RT-05a） | `rewrite ... break` 後も `map` が元の URI に基づく例を確認した。`split_clients` の引数変数を使う例では nginx の 6 対 6 が 12 対 0 となった。分配先とキーごとの応答を照合する |
| 本文置換（CODE-04、RT-05b） | 複数の `sub_filter` が置換済みの文字列を再び置換した。別の例では GET が 52 バイト、HEAD が変換前の 18 バイトと強い ETag を返した。GET と HEAD の両方を比較する |
| WebSocket と待受（CODE-08、06） | `map` 変数を含む `proxy_set_header` は strict で拒否された。通常変換の下書きは HTTP で一致しても Upgrade 時の転送値が違った。ワイルドカードと個別 IP の同一ポート指定ではリスナー 2 件の生成まで確認し、起動時競合は未実測 |

## 改善を確認できた範囲

| 試験 | 今回の結果 |
| --- | --- |
| 固定した 48 HTTP 要求 | [初回](../README_ja.md) 24 一致 → [P0](../P0_slash_acceptance_ja.md) 40 → [P1](../P1_final_ja.md) 46 → 今回 46。残る 2 件は HEAD の Range 無視と静的 POST の 405 への Allow 付与 |
| P0 の信頼境界・内部転送 | ガード 8/8、リダイレクト 66/66、末尾スラッシュ 7/7。未信頼の転送ヘッダー除去と認可を優先する動作を維持 |
| P1 の HTTP とバッファ | 既存の契約 91/91、追加判定 52/52 が成立。重複する試験や意図差を含むため応答一致数には加算しない |
| [P2](../P2_final_ja.md) の移行 102 構成 | 30 受理、72 は strict 拒否・既存出力保持。nginx の構文確認は 46 構成。単独の正例で比較した 27 要求は全件一致。併用構成での実応答は未確認 |

**維持する仕様**　未信頼の転送ヘッダー除去、本文・バッファの上限、認可後の転送、Aegis Guard の保守的な判定を維持する。移行した静的ディレクトリの内部遷移を Guard が確定できない場合、指定したポリシーによっては `Unknown` が報告され、Guard の strict モードで拒否される。これは移行コマンドの `--strict` とは別の検査である。

**範囲と限界**　754 指令定義と 232 変数定義は静的調査の台帳であり、全定義の実行試験は行っていない。[P2 提供案](../P2_scope_ja.md) の 28 用途は標準 1、限定代替 7、外部委譲 17、非対応 3。必要な機能を [サイト別チェックリスト](../../operations/nginx-p2-checklist.csv) で選別する。HTTP/2・HTTP/3 の多重通信での nginx 対照、実 PHP-FPM、systemd の実起動、外部モジュール、共有バッファ 32 枠・128 MiB の飽和、長時間負荷、本番サイトの切替は未確認。

## 根拠と再現方法

- [コードの指摘一覧](findings.csv) · [追加比較の観測値](code-evidence.json) · [追加比較の再現](code-verify.py)
- [実機比較の集計](runtime-summary.json) · [実機比較の手順](runtime_ja.md) · [運用と応答の追加確認](runtime-repro.py)
- [機能台帳と証拠の取得時点](coverage.csv) · [運用条件と CLI の確認](operations_ja.md)

同じ事象を異なる担当から参照した RT-01 と OP-01、RT-02 と OP-02、RT-03 と OP-04 はそれぞれ 1 件として扱う。ここでの判断は対象コミットと上記の条件に限る。

### コード監査の 12 構成を再確認する

[実機比較の手順](runtime_ja.md) 第 6 節で作成した環境を使う。Python 3.11 以降で、作業用の空ディレクトリを実行ごとに用意する。下記では一時設定を実行後に片付け、集計だけを `$STAGE/out` に残す。`code-verify.py` の `target_commit` は監査対象の固定値なので、実行に使用したファイルの SHA-256 も確認する。

```sh
python3 -B - "$REPO_ROOT" "$STAGE" "$NG" "$GA" <<'PY'
import pathlib, subprocess, sys, tempfile
repo, stage, ng, ga = map(pathlib.Path, sys.argv[1:])
script = repo / "docs/nginx-compatibility/final-audit/code-verify.py"
with tempfile.TemporaryDirectory(dir=stage / "work") as work:
    subprocess.run([sys.executable, "-B", script, "--nginx", ng, "--gateaegis", ga,
                    "--work-dir", work, "--output", stage / "out/code-check.json"], check=True)
PY
```

スクリプトの終了コードは測定が終わったことを示す。生成した JSON の `cases` を [今回の観測記録](code-evidence.json) および [各構成で期待する応答](code_ja.md) と照合する。
