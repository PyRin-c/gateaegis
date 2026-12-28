//! Self-contained pages with no external scripts, fonts, images or telemetry.
use super::{IsTerminal, Result};
use qrcode::{
    QrCode,
    render::{svg, unicode::Dense1x2},
};

fn shell(title: &str, subtitle: &str, body: &str) -> String {
    format!(
        r##"<!doctype html><html lang="ja"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} | GateAegis</title>
<style>{}</style><main>
<header><svg viewBox="0 0 32 36" aria-hidden="true"><path d="M16 1 30 6v10q0 12-14 19Q2 28 2 16V6Z" fill="#086758"/><path d="M21 24H11V11h10v3m-4 4h4v6" stroke="white" fill="none" stroke-width="2.5"/></svg>GateAegis</header>
<h1>{title}</h1><p>{subtitle}</p>{body}</main></html>"##,
        include_str!("style.css")
    )
}

const VERIFY: &str = concat!(
    include_str!("verify.js"),
    "\n",
    include_str!("offline-sha256.js")
);

pub(super) fn policy(offline: bool) -> String {
    use base64ct::{Base64, Encoding};
    use sha2::{Digest, Sha256};
    let hash = Base64::encode_string(&Sha256::digest(VERIFY.replace("\r\n", "\n").as_bytes()));
    let network = if offline { "'none'" } else { "'self'" };
    format!(
        "default-src 'none'; connect-src {network}; style-src 'unsafe-inline'; script-src 'sha256-{hash}'; base-uri 'none'; form-action 'none'"
    )
}

pub(super) fn root() -> String {
    verification_page("", "配布元の QR と取得した証明書の指紋を照合します。")
}

pub(crate) fn receiver() -> String {
    let input = r#"<section id="entry">
<div id="photo" hidden><label>QR コードを撮影するか、画像を選択<input id="image" type="file" accept="image/*" capture="environment"></label></div>
<label>配布元の QR を読み取った文字列<textarea id="input" rows="4" autocomplete="off" spellcheck="false" maxlength="4096" placeholder="GA1.…"></textarea></label>
<button class="primary" id="read">指紋を照合</button>
</section>"#;
    verification_page(input, "配布元の PC に表示された QR を使ってください。指紋の照合と証明書の作成はこの端末内で行います。")
        .replace("<meta charset=\"utf-8\">",&format!(r#"<meta charset="utf-8"><meta name="referrer" content="no-referrer"><meta http-equiv="Content-Security-Policy" content="{}">"#,policy(true)))
}

fn verification_page(input: &str, subtitle: &str) -> String {
    shell(
        "ルート証明書を取得",
        subtitle,
        &format!(
            r#"
{input}
<noscript>照合には JavaScript が必要です。対応ブラウザーまたは site receive を使ってください。</noscript>
<p role="status" id="status"></p>
<section id="verified" hidden>
<code id="hash"></code>
<a id="cer" download="root.cer" class="primary"><span>証明書を保存</span><b>.cer</b></a>
<p>一般的な端末には DER 形式の .cer を使います。</p>
<a id="direct" href="install.cer" hidden>証明書を HTTPS で直接開く</a>
<details><summary>ほかの形式</summary>
<a id="crt" download="root.crt">PEM 形式の証明書 <b>.crt</b></a>
<a id="pem" download="root.pem">PEM 形式の証明書 <b>.pem</b></a>
</details></section>
<h2>信頼を有効にする前に</h2>
<p>配布元が管理する認証局を信頼する操作です。出所が不明な QR やファイルは使用しないでください。</p>
<details><summary>保存した証明書を開けない場合</summary>
<p>端末のセキュリティ設定から「CA 証明書のインストール」を選び、保存したファイルを指定してください。</p>
<p>構成プロファイルが必要な場合は、信頼済み HTTPS からの直接配布を管理者に依頼してください。インストール後に端末の「証明書信頼設定」で操作が必要な場合があります。HTTPS の警告が出たら中止してください。</p></details>
<p>端末の設定で証明書を取り込み、必要に応じて信頼を有効にします。端末証明書を使う場合は、次に配布元の「端末証明書」の QR を読み取ります。</p>
<script>{VERIFY}</script>"#
        ),
    )
}

pub(super) fn approval(name: &str, replaces: bool, details: Option<(&str, &str, bool)>) -> String {
    let body = match details {
        None => r#"<p>受け取り要求を待っています。</p><a href="approval">更新</a>"#.to_owned(),
        Some((code, id, approved)) => {
            let accept = if approved {
                "<p>承認しました。端末で受け取ってください。</p>".to_owned()
            } else {
                format!(
                    r#"<form method="post" action="approve/{id}"><button class="primary">番号が一致したので承認</button></form>"#
                )
            };
            format!(
                r#"<section><strong>{name}</strong><code class="number">{code}</code>
{accept}<form method="post" action="deny/{id}"><button>拒否してやり直す</button></form></section>"#
            )
        }
    };
    let page = shell(
        "端末の受け取りを承認",
        if replaces {
            "再発行です。受け取り時に以前の証明書が失効します。端末とこの画面の番号を比較して、一致する場合だけ承認してください。"
        } else {
            "端末とこの画面の番号を比較して、一致する場合だけ承認してください。"
        },
        &body,
    );
    if details.is_none() {
        page.replace(
            "<title>",
            r#"<meta http-equiv="refresh" content="2"><title>"#,
        )
    } else {
        page
    }
}

pub(super) fn pickup(code: &str, ticket: &str, filename: &str) -> String {
    shell(
        "配布元の承認を待っています",
        "配布元の PC で同じ番号を確認して承認してください。",
        &format!(
            r#"
<section><code class="number">{code}</code>
<form method="post" action="{ticket}/{filename}"><button class="primary">承認後に受け取る</button></form></section>
<p>ページを閉じると受け取れなくなることがあります。</p>"#
        ),
    )
}

pub(super) fn waiting(code: &str) -> String {
    shell(
        "承認待ち",
        "配布元の PC で承認してからもう一度お試しください。",
        &format!(
            r#"<section><code class="number">{code}</code><form method="post"><button class="primary">もう一度受け取る</button></form></section>"#
        ),
    )
}

pub(super) fn device() -> String {
    shell(
        "端末証明書を取得",
        "この端末専用の証明書と秘密鍵が入っています。ダウンロードは 1 回限りです。",
        r#"
<section><form method="post" action="device.p12">
<button class="primary"><span>受け取りを申請</span><b>.p12</b></button></form>
<p>パスワードで保護された PKCS#12 形式です。</p>
<details><summary>別の拡張子で受け取る</summary>
<form method="post" action="device.pfx"><button>受け取りを申請 <b>.pfx</b></button></form></details></section>
<h2>ダウンロードの後で</h2>
<p>端末の証明書設定からファイルを取り込みます。配布時に決めたパスワードは、端末のインストール画面で入力してください。このページでは入力を求めません。</p>
<p>ファイルやパスワードを他の端末と共有しないでください。</p>"#,
    )
}

pub(super) fn screenshot(data: &str) -> Result<Vec<u8>> {
    let qr = QrCode::new(data.as_bytes())?;
    let scale = 6;
    let width = (qr.width() + 8) * scale;
    let mut pixels = vec![255; width * width];
    for y in 0..qr.width() {
        for x in 0..qr.width() {
            if qr[(x, y)] == qrcode::Color::Dark {
                for dy in 0..scale {
                    let start = ((y + 4) * scale + dy) * width + (x + 4) * scale;
                    pixels[start..start + scale].fill(0);
                }
            }
        }
    }
    let size = u32::try_from(width)?;
    let mut data = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut data, size, size);
        encoder.set_color(png::ColorType::Grayscale);
        let mut writer = encoder.write_header()?;
        writer.write_image_data(&pixels)?;
        writer.finish()?;
    }
    Ok(data)
}

fn card(title: &str, url: &str, detail: &str, print_url: bool) -> Result<String> {
    let qr = QrCode::new(url.as_bytes())?;
    if std::io::stdout().is_terminal() {
        println!("\n{title}");
        let mut render = qr.render::<Dense1x2>();
        if std::env::var_os("NO_COLOR").is_some() {
            println!(
                "{}",
                render
                    .light_color(Dense1x2::Dark)
                    .dark_color(Dense1x2::Light)
                    .build()
            );
        } else {
            for line in render.build().lines() {
                println!("\x1b[30;107m{line}\x1b[0m");
            }
        }
    }
    if print_url {
        println!("{title}  {url}");
    }
    let svg = qr
        .render::<svg::Color<'_>>()
        .module_dimensions(8, 8)
        .build();
    let image = svg.split_once("?>").map_or(svg.as_str(), |(_, svg)| svg);
    let save = if url.starts_with("GA1") || url.contains("#GA1R.") {
        r#"<a href="setup.png" download>QR を画像で保存 <b>.png</b></a>"#
    } else {
        ""
    };
    // Host names and receiver URLs are validated before rendering.
    Ok(format!(
        r#"<section><h2>{title}</h2><p>{detail}</p><div class="code">{image}</div>{save}
<details><summary>カメラを使わずに受け取る</summary><code>{url}</code></details></section>"#
    ))
}

pub(super) fn viewer(
    root: Option<&str>,
    client: Option<&str>,
    fingerprint: &str,
    ttl: u64,
    print_url: bool,
) -> Result<String> {
    let mut cards = String::new();
    if let Some(url) = root {
        let shared;
        cards.push_str(&card(
            if url.starts_with("GA1D.") || url.starts_with("GA1X.") {"端末内で発行"} else {"ルート証明書"},
            url,
            if url.starts_with("GA1.") {
                r#"受信ページを信頼できる経路で端末に渡し、そこでこの QR を読み取ります。<a href="receiver.html" download>オフライン受信ページを保存</a>"#
            } else if let Some((page,_)) = url.split_once("#GA1R.") {
                shared = format!("端末のカメラで読み取り、開いたページが {page} であることと、両画面の SHA-256 がすべて一致することを確認してください。");
                &shared
            } else if url.starts_with("GA1X.") {
                "受信端末で site receive --qr setup.png --trust-bundle ca.pem を実行します。ca.pem には配布用 HTTPS の信頼済み認証局を指定します。"
            } else if url.starts_with("GA1") {
                "受け取る端末で site receive を実行して文字列を貼り付けるか、保存した画像を site receive --qr setup.png で指定します。"
            } else {
                "初回のみ。端末のブラウザーで読み取ると指紋を照合します。HTTPS の警告が出たら中止してください。"
            },
            print_url,
        )?);
    }
    if let Some(url) = client {
        cards.push_str(&card("端末証明書",url,"信頼設定の後に読み取ります。HTTPS の警告が出たら中止してください。受け取りは 1 回限りです。",print_url)?);
    }
    let hex = fingerprint
        .as_bytes()
        .chunks(8)
        .map(String::from_utf8_lossy)
        .collect::<Vec<_>>()
        .join(" ");
    let approval = if client.is_some()
        || root.is_some_and(|v| v.starts_with("GA1D.") || v.starts_with("GA1X."))
    {
        r#"<a class="primary" href="approval" target="_blank" rel="noopener">この PC で受け取りを承認 ↗</a>"#
    } else {
        ""
    };
    let body = format!(
        r#"{approval}<div class="cards">{cards}</div><aside><strong>ルート証明書の SHA-256</strong><code>{hex}</code></aside>
<p>ネットワーク配布は {ttl} 秒で終了します。保存済みの公開証明書はその後も使えます。QR コードや URL は、対象の端末以外に共有しないでください。</p>"#
    );
    Ok(shell(
        "証明書を配布",
        if root.is_some_and(|url| url.contains("#GA1R.")) {
            "ルート用の QR を端末のカメラで読み取ります。HTTPS の警告が出たら中止してください。"
        } else {
            "同じネットワーク上の端末で QR コードを読み取ってください。"
        },
        &body,
    ))
}
