# GateAegis の運用と nginx からの段階移行

[ドキュメント一覧](../README_ja.md) · [ローカル起動と転送](cli_ja.md) · [設定辞書](configuration_ja.md) · [検証コマンドと初回実測](rehearsal_ja.md) · [設定例](../../examples/operations/gateaegis.toml)

[P2 サイト別切替判定とチェックリスト](nginx-p2_ja.md)

公開トラフィックを移す前に、サイト別の応答と転送の契約を記録し、nginx を残したまま GateAegis を別アドレスまたはポートで起動します。候補はネイティブ設定で組み立て、移行ツールの出力は既存設定のレビューに活用します。静的・API・FastCGI を含むループバックの [リハーサル](rehearsal_ja.md) で、切替と切戻しの流れを確認できます。

移行時も [セキュリティ不変条件](../../SECURITY_ja.md) を維持します。外部から渡された転送ヘッダーを信頼する条件、TLS/SNI と証明書の検証、許可された上流、認証とキャッシュの分離を確認します。移行比較は、HTTP の意味・キャッシュ（RFC 9110 / 9111）、転送ヘッダー（RFC 7239）、CGI（RFC 3875）を踏まえて実施します。nginx と異なる場合は、アプリの依存と GateAegis の動作を確認してから、許容差、再設計、切替保留のいずれかを決めます。

## サイト別の設定

設定例は `examples/operations/` 以下で `gateaegis check --config gateaegis.toml` が通ります。検査と起動を同じ作業ディレクトリから実行してください。例は平文ループバック、固定のテストポート、合成ドメインを使用します。リハーサルでは一時ディレクトリへコピーしてポートを割り当て直します。 [HTTPS の試験](rehearsal_ja.md#https-の段階切替と切戻し)では、一時 CA を使ってサーバー証明書と名前を検証し、両エッジでクライアント証明書も要求します。

| アプリ | 設定例 | 移植の要点 |
| --- | --- | --- |
| 複数サイト、静的、SPA | [sites.toml](../../examples/operations/sites.toml) | `docs.test` と `app.test` は別 root。SPA は深い URL から index へフォールバックし、`/assets/` の欠落には 404 を返す。未知ホストの 404 は親設定で明示。各サイトの GET/HEAD、index、条件付き応答、既存ブックマーク、Content-Type を確認 |
| HTTP API、SSE、認証、キャッシュ | [api.toml](../../examples/operations/api.toml) | `/v1/` を上流の `/` へ転送し、`auth_request` の 2xx 後に限り認証サービス由来のヘッダーを渡す。合成 fixture の `X-Fixture-Decision` はテスト判定用。本番では既存の認証サービスで資格情報を検証し、到達元を制限。 `/events` は圧縮とキャッシュを使わず、上流の heartbeat を無通信期限より短くする。 `/feed` のみ RFC 9111 の公開キャッシュを使い、Cookie と Authorization がある場合は読取りも保存も回避 |
| 有限サイズのアップロード | [buffered-upload.toml](../../examples/operations/buffered-upload.toml) | P1 の明示バッファを使う独立したネイティブ例。4 KiB の要求と 8 KiB の応答をそれぞれ 1.5 秒以内に読む。上流への接続・ヘッダー・無通信の期限は別。対象を POST の固定パスに限定し、再試行は無効 |
| PHP-FPM | [php.toml](../../examples/operations/php.toml) と [index.php](../../examples/operations/www/php/index.php) | `/index.php` だけを実行し、ローカルファイル検査を有効化。実際の FPM では GateAegis と FPM から同じパスを参照できる絶対 root を使う。同一ホストでは `endpoint = "unix:/run/php/gateaegis.sock"` 等に変更し、FPM の `listen.owner` / `listen.group` / `listen.mode` で専用ソケットへのアクセスを制限。FPM ユーザーの書込み先をスクリプト root から分離し、`security.limit_extensions = .php` で実行拡張子を制限。POST、アップロード、リダイレクト、必要な CGI 変数、PATH_INFO、index 内部転送は実アプリで検証 |

既存の静的サイトで nginx の仮想サーバー選択、複数 index、MIME の継承、location 単位の本文上限を維持したい場合は、[変換入力例](../../examples/operations/migrate-static.nginx.conf)の形で `migrate nginx --strict` を行います。この例では全体 2 MiB と特定 location の 4 KiB を使います。ネイティブ設定へ書き直した場合は GateAegis の通常の既定値が適用されます。移行ルートとネイティブルートを同時に使う場合はリスナーを分けてください。

通常の API と SSE はストリーミングを使い、有限のアップロードのように本文全体を先読みする必要がある箇所だけにバッファを指定します。nginx のバッファや送受信期限の明示指定で strict が止まった場合は、 [設定辞書](configuration_ja.md#上限期限バッファ) の適用範囲を確認して選び直します。隔離試験の `--p1-examples` は通常のアプリ切替後に、アップロードと移行した静的サイトも検証します。 [P1 の再現手順](rehearsal_ja.md#p1-最終修正後の再検証)

ネイティブ設定は nginx の仮想サーバーと location の継承、PCRE の全構文、名前付き location、任意の `if` / `set` に依存した設定をそのまま実行できません。nginx の独自モジュール、メールプロキシ、WebDAV 書込み、SSI、画像変換、XSLT、汎用 proxy バッファの一時ファイル運用は、利用箇所の切替を保留して代替の契約を決めます。FastCGI への任意パラメーター追加や複雑な WordPress の内部転送も案件ごとに確認が必要です。変換診断と既知差の確認には [nginx 互換性評価](../nginx-compatibility/README_ja.md) と [P0 の受入記録](../nginx-compatibility/P0_slash_acceptance_ja.md) を参照してください。

### P0 で生成した TOML を引き継ぐ

製品更新時は既存 TOML をそのまま使えます。 `routes.nginx.static_representations` がなければ従来の MIME 補完・圧縮選択・`Vary` が維持され、`routes.nginx.max_body_bytes` がなければ全体の本文上限を使います。現行の静的ファイルの事前条件判定と、ストリーミング中の上限超過を 413 と判定する処理は既存 TOML にも適用されます。

nginx の MIME・事前圧縮・ルート別本文上限を適用する場合は、元の nginx 設定から別ファイルに再変換し、既存設定を切戻し用に保持します。差分では `static_representations` と `max_body_bytes` の有無・値、静的アクションの MIME 表・`default_type`・圧縮設定、全体の本文上限を確認します。次のコマンドは稼働中の設定やプロセスを変更しません。

```sh
gateaegis migrate nginx --strict nginx.conf -o candidate.toml
gateaegis config diff existing.toml candidate.toml --json
gateaegis check --config candidate.toml
```

両候補を同じ静的ファイルと上流で試し、既知・未知の拡張子の Content-Type、identity と圧縮応答の `Vary`、上限付近の Content-Length 付き／チャンク送信の結果を比較します。ストリーミングで 413 を返す前に、一部の本文が上流へ届くことがあります。本文全体の上限を確かめてから転送する契約には明示の要求バッファを使います。 [設定検査の手順](../config-inspection_ja.md#既存の移行設定を見直す) · [同一 nginx 設定を使った実測](rehearsal_ja.md#p1-最終修正後の再検証)

## Linux systemd による監督

[ユニット例](../../examples/operations/gateaegis.service) と [組み合わせる設定](../../examples/operations/gateaegis.service.toml) は、8080 のループバックで動く候補用です。既存のプロキシが公開 TLS を担当する場合は、入口から候補のホスト名とルートを明示します。別ホストへ平文で転送する構成に広げる前に、HTTPS と上流検証を設計してください。公開 TLS や ACME の設定には [本番リファレンス](../../examples/gateaegis.production.toml) と [TLS 運用](../pqc-operations_ja.md) も参照します。

- 実行ファイルは管理者が管理する `/usr/local/bin/gateaegis`。スーパーユーザーで動かす必要のない専用の `gateaegis` ユーザーとグループを使用。設定は `/etc/gateaegis/gateaegis.toml` に置き、例として親ディレクトリを `root:gateaegis 0750`、ファイルを `root:gateaegis 0640` とする。設定、証明書、静的コンテンツはサービスから読取り専用にする。共有が必要な上流ソケットは専用グループで許可。
- `WorkingDirectory=/var/lib/gateaegis`。状態はここへ、Unix 管理ソケットは `/run/gateaegis/admin.sock` へ。 `StateDirectory` と `RuntimeDirectory` は systemd が専用の書込み領域として用意する。 `ProtectSystem=strict`、`ProtectHome=yes`、`PrivateTmp=yes` 下で読取りが必要なファイルや共有ソケットを、ホームやプロセス固有の /tmp に配置しない。鍵やトークンの内容を環境変数やコマンド引数に入れない。
- `ExecStartPre` で同じユーザー・作業パスの通常 `check` を実行。 `Type=exec` でフォアグラウンド PID を監督し、`Restart=on-failure` と起動頻度上限で連続失敗を抑える。起動成功は `MainPID`、Admin 世代、実際の Host を指定したデータプレーン要求で判定する。 `TimeoutStopSec=45s` は設定例の 30 秒ドレインと後処理を見込む。
- `LimitNOFILE=65536` と `TasksMax=256` は出発点。接続、上流接続、静的ファイル、ログ、キャッシュ、DNS、管理用の FD を合算して頭打ちを決める。 `max_connections` や `CONFIGURED_CAPACITY` の値とは別に、実測の FD・RSS・CPU・cgroup メモリと、H2/H3 の同時ストリームを確認する。

unit の実行環境と監督の仕様は [systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) と [systemd.service(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html) を参照してください。配置後の環境で `systemd-analyze verify /etc/systemd/system/gateaegis.service` を行います。例は capability を持たず、ソケットアクティベーションを使いません。80/443 が必要な場合は専用のフロントや、Linux の FD 引継ぎを別環境で検証して使用します。

```sh
systemctl show gateaegis.service -p MainPID -p ActiveState -p SubState -p Result -p LimitNOFILE
journalctl -u gateaegis.service -n 50 --no-pager
sudo -u gateaegis /usr/local/bin/gateaegis status --config /etc/gateaegis/gateaegis.toml --raw-metrics
curl --fail --silent --show-error -H 'Host: health.test' http://127.0.0.1:8080/healthz
```

終了には systemd の停止操作または Unix の SIGTERM / SIGINT を用います。CLI は新規受入を止め、期限まで処理中の要求をドレインします。Unix の SIGHUP は同一設定パスの再読込要求で、送達だけでは反映を判定できません。例の `ExecReload` は隔離 Admin IPC の `gateaegis reload` を使います。Windows の CLI では管理用名前付きパイプ等で再読込でき、停止は Ctrl-C 経路を使います。nginx の USR1 によるログ reopen、USR2 によるバイナリ更新、QUIT によるドレインを GateAegis CLI に送らないでください。PID と監督名を確認して対象だけを操作します。

## ログと監視

- 例のアクセスログは stdout の 1 行形式です。ルート ID、メソッド、正規化パス、HTTP ステータス、送信バイト数、所要秒を扱います。再書換後のパスが記録される場合があります。全形式の HTTP アクセスログで URI の `?` または `#` 以降を除去し、非空の `Referer` は `[redacted]` に置換します。切替前に収集側のパーサーと監視ルールがこの値を扱えることを確認します。stdout/stderr は journald に集約し、収集側は unit 名と時刻カーソルで追います。URL パスにも資格情報を入れず、保持期間と閲覧権限を絞ります。[ログの秘匿化](../security-logging_ja.md)
- journald の保持はホスト全体の用途と空き容量に合わせ、永続ストレージなら `SystemMaxUse`、`SystemKeepFree`、`MaxRetentionSec`、揮発ストレージなら `RuntimeMaxUse` と `RuntimeKeepFree` を設定します。 `journalctl --disk-usage` と転送側の遅延・欠落・ドロップ、メッセージのレート制限を監視します。ログを別基盤に送る場合も機密ヘッダー、本文、クエリを保存する経路を作らないでください。 [journald.conf(5)](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html)
- ファイル収集が必要な場合は、専用書込み領域に `[server.access_log.sink]` の `type = "file"`、`path = "/var/lib/gateaegis/access.log"`、`max_bytes = 10485760`、`max_backups = 5` を設定できます。収集側は名前変更後も旧 inode を EOF まで追い、新ファイルを開きます。同じファイルに対する外部 rename/copytruncate を併用しないでください。 `async_file` を選ぶ場合は、満杯時に新規行を落とす動作を前提に、ログ警告と収集件数を監視します。
- Admin の `status --raw-metrics` から世代、`gateaegis_http_request_duration_seconds` と `gateaegis_http_ttfb_seconds`、`gateaegis_connections_shed_total`、`gateaegis_upstream_errors_total`、`gateaegis_upstream_retries_total`、`gateaegis_cache_requests_total` を観測します。管理 IPC は変更権限を持つため収集サーバーへ直接公開しません。必要ならホスト内の権限を絞った収集ジョブが観測値だけを転送します。カウンターは世代やプロセス再起動を踏まえて差分で比較し、遅延の分位は該当するバケットを集計します。
- サイト別に固定応答の生存確認と、代表的な実アプリ要求の確認を用意します。HTTP 200 一件では出力の誤りを検出できません。本文やヘッダーの期待結果、上流での受信先・件数、エラー率、p95/p99、最初の SSE イベントまでの時間、ドレイン後の FD とメモリを比較します。

## 切替、再読込、切戻し

1. nginx の元設定に `nginx -t` を実行し、代表要求の期待値を記録します。 `gateaegis explain request` と `config diff` でルーティングをレビューし、通常の `check` と実プローブを行います。元のルート、直前の GateAegis 設定一式、証明書などの参照先、起動に使うバイナリ版を保存します。主設定と include の両方を固定した版で管理します。
2. nginx を稼働させたまま GateAegis を別の bind で起動し、候補だけに Host/SNI を指定してプローブします。LB 等の入口で 0%→少量→段階拡大し、各段階でエラー率、上流観測、p99、資源余裕を元系と同条件で比較します。書込み要求は重複実行しません。切戻し先の nginx に必要な容量と参照先を保持し、変動理由を説明できない間は拡大を止めます。
3. 同じプロセス内の変更は、同じファイルシステム上の候補を同一ユーザー・作業ディレクトリで `check` し、所有者とモードを維持して原子的に有効パスへ rename します。複数ファイルは版付きで先に展開し、主設定の参照を一度に切り替えます。 `systemctl reload gateaegis.service` を実行し、世代と実際の応答を確認します。管理 IPC、bind、クライアント用 Unix ソケットの `unix_bind`／`unix_mode` の追加・削除・変更は再起動が必要です。再起動必須項目の切替は別アドレスやソケットを使う新プロセスで検証し、対象ソケットの実パスとモードを確認します。[設定辞書](configuration_ja.md)
4. 障害時は先に入口を正常な nginx へ戻し、GateAegis への新規トラフィックが止まったことをログと上流で確認します。GateAegis を復旧する場合は正常版を原子的に戻し、再読込または再起動し、世代・応答を確認します。構文・事前検査エラーで旧世代が継続した場合も、再起動時に不良ファイルを読むことを防ぐためディスク上の正常版を復元します。Admin IPC の HTTP 422 では `restart_required` や `config_parse` と有効世代を確認できます。 `reload_published_degraded` では新世代が縮退状態で反映されています。失敗時は `status` と実応答を照合してください。
5. SSE、WebSocket、gRPC、UDP セッションなどの残存接続を観察し、アプリ側の再接続を確認します。元系の終了は合意した観察期間の後に行います。複数ノードの候補配布・受領・復元は [fleet の段階配布](../fleet-rollout_ja.md) を参照してください。

移行設定に Aegis Guard を適用する場合は、サービスと同じポリシーで `check --aegis-policy` と `config diff --aegis-policy` を実行し、判定不能箇所もレビューします。たとえば移行した静的ディレクトリで `index` が別ルートを選び、判定対象の認証・ACL・マスキング等を確定できない場合は `internal_route_transition` が `Unknown` になります。`observe` は指摘を報告し、`enforce` は違反を拒否し、`strict` は違反と判定不能を拒否します。違反がなくても判定不能のまま切替を決めず、内部遷移後の許可・拒否を確認し、静的に評価できるネイティブルートへの整理も検討します。ポリシーで拒否された `check`、`config diff`、`run`、`reload` の終了コードは `2` です。リロードが拒否された場合は旧世代の維持を確認し、ディスク上も正常版へ戻します。[Aegis Guard の設定と判定範囲](../aegis-guard_ja.md)

## 障害時の復旧

| 症状 | 診断と復旧 | 復旧の確認 |
| --- | --- | --- |
| 起動しない、config/preflight エラー | `journalctl -u gateaegis.service -n 100 --no-pager` で起動時診断を確認。同じユーザー・作業ディレクトリ・sandbox で、設定、include、root、証明書、管理ソケットの親ディレクトリの読取り・通過・書込み権限を点検。直前の正常版を復元して check。起動制限に達した場合は原因解消後に `systemctl reset-failed gateaegis.service` を使い、対象 unit を起動 | Admin とデータプレーンの両方、複数サイトの 200/404、アプリの応答まで確認 |
| TCP/UDP ポートや Unix ソケットが競合 | 起動ログの `reason="address_in_use"` と `ss -ltnp`、`ss -lunp`、`ss -xlp`、プロセス監督情報で確認。正常な nginx を残して候補を別ポートへ。稼働中の同一プロセス内で bind を変更できないため候補を再起動。Unix ソケットを手で除去する場合は、所有するプロセスが停止済みで、目的のソケットであることを確認 | 予定アドレスへの bind、旧エッジ継続、UDP や UDS を使う場合は対応経路もプローブ |
| ディスク容量・inode・クォータが不足 | `df -h`、`df -i`、ジャーナル容量、ログとキャッシュの保存先、クォータを確認。入口の流量を戻し、保存ポリシーに沿って古いログの保持操作を行う。キャッシュは対象ユニット・名前空間の管理手順に従って回復。設定と証明書、ACME 状態、配布ジャーナルは保持 | 書込み余裕とログ収集の再開、通常チェックとリロード、キャッシュ再温め中の上流負荷 |
| FD 枯渇、上流キュー飽和、OOM | `/proc/<MainPID>/limits` と `/proc/<MainPID>/fd`、systemd の `LimitNOFILE`、cgroup のメモリ・OOM、上流とクライアントの接続数を確認。まず流量を下げる。必要な容量と上限の対応を整理し、起動時限定の変更は別候補で再検証。[接続容量と安定性](../benchmarks/connection-capacity.md) の測定を使用 | 負荷停止後に FD が基準へ戻り、再試行・接続拒否・p99 が許容範囲に入る |
| 認証・上流・ストリーミングの失敗 | 認証を外さず、正常な経路へ戻す。上流ヘルス、接続・応答ヘッダー・無通信期限、失敗時の 401/403/5xx、アプリへの到達可否を確認。キャッシュ済み公開応答と動的処理を別に調べる | 拒否要求がアプリへ届かず、許可要求が期待本文を返し、途中切断後の資源を回収する |
