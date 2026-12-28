use std::path::PathBuf;
use std::process::ExitCode;

use gateaegis_core::receipts::{Receipt, ReceiptPhase, ReceiptReason};

#[derive(Debug, clap::Args)]
#[command(
    after_long_help = "Enable issuance with [server.receipts] and route_ids = [\"support\"]. Each entry must name a unique explicit route ID (1–64 ASCII letters, digits, '-' or '_'; up to 256 IDs). Use fixed identifiers without personal data. ttl_secs defaults to 900 (1–86400) and max_entries defaults to 2048 (1–16384). The local [admin] endpoint is required for lookup. Receipts expire in memory and are cleared on configuration reload."
)]
pub(crate) struct Args {
    /// Configuration file containing the [admin] endpoint.
    #[arg(short, long)]
    config: PathBuf,
    /// The 32 hexadecimal digits from the x-gateaegis-receipt response header.
    number: String,
    /// Print a JSON record or an `unknown_or_expired` error code.
    #[arg(long)]
    json: bool,
}

pub(crate) async fn run(args: Args) -> ExitCode {
    let result = async {
        let client = super::build_admin_client_from_config(&args.config)?;
        let Some(record) = client.receipt(&args.number).await? else {
            if args.json {
                println!("{{\"error\":\"unknown_or_expired\"}}");
            } else {
                eprintln!("照会番号が見つからないか、失効しています。番号と照会先のサーバーを確認してください。");
            }
            return Ok(ExitCode::FAILURE);
        };
        if args.json {
            println!("{}", serde_json::to_string(&record)?);
        } else {
            print_record(&record);
        }
        Ok(ExitCode::SUCCESS)
    }
    .await;
    match result {
        Ok(code) => code,
        Err(error) => super::report("receipt", Err(error)),
    }
}

fn print_record(record: &Receipt) {
    println!("対象ルート {} / HTTP {}", record.route, record.status);
    let phase = match record.phase {
        ReceiptPhase::NotSent => "処理先への送信前に応答",
        ReceiptPhase::ResponseHeaders => "処理先の応答ヘッダーを受信",
        ReceiptPhase::Unknown => {
            "処理先への送信状況は不明。再送する前に処理結果を確認してください。"
        }
    };
    println!("送信段階  {phase}");
    let advice = match record.reason {
        ReceiptReason::NotStarted => "受付開始時刻を確認してください。",
        ReceiptReason::Preview => "プレビューの利用条件を確認してください。",
        ReceiptReason::Closed => "受付終了日時と代替の手続き先を確認してください。",
        ReceiptReason::Retired | ReceiptReason::Gone => "現在の手続き先を確認してください。",
        ReceiptReason::MethodDenied => "許可されているHTTPメソッドを確認してください。",
        ReceiptReason::PublicNotice => "案内に記載された再開予定や手続き先を確認してください。",
        ReceiptReason::Unavailable => {
            "稼働状況を確認してください。送信済みの可能性がある場合は、再送前に処理結果を確認してください。"
        }
        ReceiptReason::ResultUnknown => {
            "再送する前に、処理先で申請や操作の結果を確認してください。"
        }
        ReceiptReason::RoleDenied | ReceiptReason::AccessDenied => {
            "利用に必要な認証と権限を確認してください。"
        }
        ReceiptReason::NotFound => "手続き先と受付状況を確認してください。",
        ReceiptReason::RateLimited => "送信頻度を下げ、指定された待ち時間があれば従ってください。",
        ReceiptReason::ClientError => "入力条件とリクエスト形式を確認してください。",
        ReceiptReason::ServerError => "運用担当者にHTTP状態と対象ルートを伝えてください。",
        ReceiptReason::Response => "HTTP状態と処理先での操作結果を確認してください。",
    };
    println!("対処案  {advice}");
}
