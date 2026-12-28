//! HTTPS enrollment anchored to the operator's physical QR. No system trust changes.
use super::{Result, bare, export, export_password, fingerprint, qr, write_new};
use base64ct::{Base64UrlUnpadded, Encoding};
use bytes::Bytes;
use clap::Args;
use gateaegis_core::acme::local::{Authority, DeviceKey};
use gateaegis_tls::{TlsPolicySpec, build_tcp_client_config, load_trust_roots_from_pem_file};
use http::{Method, Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls_pki_types::{CertificateDer, ServerName};
use std::{
    fs,
    io::{BufReader, Cursor, IsTerminal, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpStream, lookup_host},
    time::{sleep, timeout},
};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

#[derive(Debug, Args)]
pub struct Options {
    /// Trusted screenshot (PNG) or QR text file. Otherwise paste the QR content.
    #[arg(long)]
    qr: Option<PathBuf>,
    /// New private output directory. Files are never installed automatically.
    #[arg(long, default_value = "gateaegis-device")]
    out: PathBuf,
    /// Local PKCS#12 passphrase file for an on-device enrollment.
    #[arg(long)]
    password_file: Option<PathBuf>,
    /// Existing PEM anchors for an enrollment using a separate HTTPS certificate.
    #[arg(long)]
    trust_bundle: Option<PathBuf>,
    /// Receiving machine's network interface index for IPv6 link-local enrollment.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    scope_id: Option<u32>,
}

fn screenshot(bytes: &[u8]) -> Result<String> {
    let mut decoder = png::Decoder::new(BufReader::new(Cursor::new(bytes)));
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = decoder.read_info()?;
    let width = usize::try_from(reader.info().width)?;
    let height = usize::try_from(reader.info().height)?;
    if width > 8192 || height > 8192 || width * height > 12_000_000 {
        return Err("crop the QR image to at most 12 megapixels".into());
    }
    let mut pixels = vec![
        0;
        reader
            .output_buffer_size()
            .ok_or("invalid PNG dimensions")?
    ];
    let info = reader.next_frame(&mut pixels)?;
    let channels = info.color_type.samples();
    let gray = pixels[..info.buffer_size()]
        .chunks_exact(channels)
        .map(|px| {
            let value = if channels >= 3 { px[1] } else { px[0] };
            if channels % 2 == 0 && px[channels - 1] < 128 {
                255
            } else {
                value
            }
        })
        .collect::<Vec<_>>();
    let mut decoder = quircs::Quirc::default();
    let mut codes = decoder
        .identify(width, height, &gray)
        .flatten()
        .filter_map(|qr| qr.decode().ok())
        .filter_map(|code| String::from_utf8(code.payload).ok())
        .filter(|text| text.starts_with("GA1"));
    match (codes.next(), codes.next()) {
        (Some(code), None) => Ok(code),
        _ => Err("use a clear PNG of a single GateAegis root or enrollment QR".into()),
    }
}

fn input(path: Option<&Path>) -> Result<String> {
    if let Some(path) = path {
        let mut data = Vec::new();
        fs::File::open(path)?
            .take(16_777_217)
            .read_to_end(&mut data)?;
        if data.len() > 16_777_216 {
            return Err("QR file exceeds 16 MiB".into());
        }
        return if data.starts_with(b"\x89PNG\r\n\x1a\n") {
            screenshot(&data)
        } else {
            Ok(String::from_utf8(data)?)
        };
    }
    if std::io::stdin().is_terminal() {
        Ok(rpassword::prompt_password(
            "Paste the QR text from the trusted PC: ",
        )?)
    } else {
        let mut text = String::new();
        std::io::stdin().take(4097).read_to_string(&mut text)?;
        Ok(text)
    }
}

fn valid_token(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

struct Invite {
    root: Vec<u8>,
    external: bool,
    enroll: bool,
    uri: Uri,
}

impl Invite {
    fn parse(text: &str) -> Result<Self> {
        if text.len() > 4096 {
            return Err("invalid QR length".into());
        }
        let mut fields = text.trim().splitn(4, '.');
        let mode = fields.next().ok_or("missing QR version")?;
        if !matches!(mode, "GA1" | "GA1H" | "GA1D" | "GA1X") {
            return Err("use the GateAegis setup QR from the trusted PC".into());
        }
        let pin = fields.next().ok_or("missing QR fingerprint")?;
        let root = Base64UrlUnpadded::decode_vec(fields.next().ok_or("missing QR root")?)?;
        if fingerprint(&root) != pin {
            return Err("QR SHA-256 mismatch".into());
        }
        let (rest, cert) =
            x509_parser::parse_x509_certificate(&root).map_err(|_| "invalid QR certificate")?;
        if !rest.is_empty()
            || !cert.is_ca()
            || !cert.validity().is_valid()
            || cert.issuer() != cert.subject()
        {
            return Err("expected a valid site root".into());
        }
        let url = fields.next().ok_or("missing enrollment endpoint")?;
        let uri = url.parse::<Uri>()?;
        if uri.scheme_str() != Some("https")
            || uri.query().is_some()
            || url.contains(['@', '#'])
            || uri.port_u16().is_none_or(|port| port == 0)
            || !uri
                .path()
                .strip_prefix('/')
                .and_then(|p| p.strip_suffix('/'))
                .is_some_and(valid_token)
        {
            return Err("expected a private HTTPS enrollment URL".into());
        }
        Ok(Self {
            root,
            external: mode == "GA1X",
            enroll: matches!(mode, "GA1D" | "GA1X"),
            uri,
        })
    }
}

struct Session {
    connector: TlsConnector,
    addresses: Vec<SocketAddr>,
    name: ServerName<'static>,
    uri: Uri,
}

impl Session {
    async fn connect(invite: &Invite, trust: Option<&Path>, scope: Option<u32>) -> Result<Self> {
        let roots = if invite.external {
            load_trust_roots_from_pem_file(
                trust.ok_or("provide --trust-bundle for the separate delivery certificate")?,
            )?
        } else {
            if trust.is_some() {
                return Err("this enrollment uses only the root pinned in the QR".into());
            }
            vec![CertificateDer::from(invite.root.clone())]
        };
        let (tls, _) = build_tcp_client_config(
            &TlsPolicySpec::default(),
            &roots,
            None,
            vec![b"http/1.1".to_vec()],
        )?;
        let host = bare(invite.uri.host().ok_or("missing host")?);
        let port = invite.uri.port_u16().ok_or("missing port")?;
        let addresses: Vec<_> = timeout(Duration::from_secs(8), lookup_host((host.as_str(), port)))
            .await??
            .filter(|a| qr::local(a.ip()))
            .filter_map(|a| qr::scoped(a, scope))
            .take(16)
            .collect();
        if addresses.is_empty() {
            return Err("no private address for the enrollment host".into());
        }
        Ok(Self {
            connector: TlsConnector::from(Arc::new(tls)),
            addresses,
            name: ServerName::try_from(host)?,
            uri: invite.uri.clone(),
        })
    }

    async fn send(&self, method: Method, file: &str, data: Vec<u8>) -> Result<(StatusCode, Bytes)> {
        let req = Request::builder()
            .method(method)
            .uri(format!("{}{file}", self.uri.path()))
            .header(
                header::HOST,
                self.uri.authority().ok_or("missing authority")?.as_str(),
            )
            .header(header::CONTENT_TYPE, "application/pkcs10")
            .header(header::CONNECTION, "close")
            .body(Full::new(Bytes::from(data)))?;
        timeout(Duration::from_secs(10), async {
            let tcp = TcpStream::connect(self.addresses.as_slice()).await?;
            let tls = self.connector.connect(self.name.clone(), tcp).await?;
            let (mut client, connection) = http1::handshake(TokioIo::new(tls)).await?;
            tokio::spawn(connection);
            let response = client.send_request(req).await?;
            let status = response.status();
            let bytes = Limited::new(response.into_body(), 8192)
                .collect()
                .await
                .map_err(|_| "invalid enrollment response")?
                .to_bytes();
            Ok((status, bytes))
        })
        .await?
    }

    async fn device(&self, password: &str) -> Result<Zeroizing<Vec<u8>>> {
        let (key, csr) = DeviceKey::generate()?;
        let (status, response) = self.send(Method::POST, "request.csr", csr).await?;
        if status != StatusCode::ACCEPTED {
            return Err(format!("enrollment request declined ({status})").into());
        }
        let (ticket, code) = std::str::from_utf8(&response)?
            .split_once(' ')
            .ok_or("missing approval code")?;
        if !valid_token(ticket) || code.len() != 8 || !code.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid approval challenge".into());
        }
        println!("Approval code  {code}");
        std::io::stdout().flush()?;
        for _ in 0..900 {
            sleep(Duration::from_secs(1)).await;
            let (status, bytes) = self
                .send(Method::POST, &format!("{ticket}/device.cer"), vec![])
                .await?;
            match status {
                StatusCode::TOO_EARLY => {}
                StatusCode::OK => {
                    let leaf = key.finish(bytes.to_vec())?;
                    return Ok(Zeroizing::new(export::pkcs12(&leaf, password)?));
                }
                _ => return Err(format!("request rejected or expired ({status})").into()),
            }
        }
        Err("enrollment expired".into())
    }
}

pub(super) async fn run(opts: Options) -> Result<()> {
    if opts.out.try_exists()? {
        return Err("choose a new --out directory".into());
    }
    let out = std::path::absolute(&opts.out)?;
    if !out.parent().is_some_and(Path::is_dir) || out.file_name().is_none() {
        return Err("choose an --out path with an existing parent directory".into());
    }
    let text = Zeroizing::new(input(opts.qr.as_deref())?);
    let invite = Invite::parse(&text)?;
    let session = Session::connect(&invite, opts.trust_bundle.as_deref(), opts.scope_id).await?;
    let (status, bytes) = session.send(Method::GET, "root.cer", vec![]).await?;
    if status != StatusCode::OK || bytes.as_ref() != invite.root {
        return Err("HTTPS root does not match the scanned QR".into());
    }
    println!("Verified root SHA-256  {}", fingerprint(&bytes));
    let password = invite
        .enroll
        .then(|| export_password(opts.password_file.as_deref()))
        .transpose()?;
    let device = if let Some(password) = password {
        Some(session.device(&password).await?)
    } else {
        None
    };
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let staged = builder
        .prefix(".gateaegis-receive-")
        .tempdir_in(out.parent().ok_or("missing output parent")?)?;
    write_new(&staged.path().join(".gitignore"), b"*\n")?;
    write_new(&staged.path().join("root.cer"), &bytes)?;
    write_new(
        &staged.path().join("root.pem"),
        Authority::trust_pem(&bytes).as_bytes(),
    )?;
    if let Some(p12) = device {
        write_new(&staged.path().join("device.p12"), &p12)?;
    }
    if out.try_exists()? {
        return Err("choose a new --out directory".into());
    }
    fs::rename(staged.path(), &out)?;
    let _ = staged.keep();
    println!(
        "Saved in {}. Install only if you trust this administrator.",
        opts.out.display()
    );
    Ok(())
}
