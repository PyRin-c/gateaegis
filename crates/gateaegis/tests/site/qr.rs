//! QR rendering, public CA bootstrap and protected device enrollment over loopback.
use super::{PASS, cli, client, get, setup_site};
use gateaegis_core::{Config, ServerBuilder, acme::local::Authority};
use http::Uri;
use rustls_pki_types::ServerName;
use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};

struct Session {
    process: Child,
    viewer: String,
    urls: Vec<String>,
}

impl Session {
    fn start(dir: &Path, args: &[&str]) -> Self {
        let mut process = Command::new(env!("CARGO_BIN_EXE_gateaegis"))
            .current_dir(dir)
            .args([
                "site",
                "qr",
                "--dir",
                "site",
                "--print-url",
                "--ca-password-file",
                "ca-pass",
            ])
            .args(args)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut urls = Vec::new();
        let mut viewer = String::new();
        for line in BufReader::new(process.stdout.as_mut().unwrap()).lines() {
            let line = line.unwrap();
            assert!(!line.contains(PASS));
            if line.starts_with("Expires in ") {
                break;
            }
            if let Some(url) = line
                .split_whitespace()
                .last()
                .filter(|s| s.starts_with("http") || s.starts_with("GA1"))
            {
                if line.starts_with("Open locally") {
                    viewer = url.into();
                } else if !line.starts_with("Approve on") {
                    urls.push(url.into());
                }
            }
        }
        assert!(!viewer.is_empty() && !urls.is_empty());
        Self {
            process,
            viewer,
            urls,
        }
    }

    async fn closed(&mut self) {
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if let Some(status) = self.process.try_wait().unwrap() {
                    assert!(status.success());
                    return;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .unwrap();
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(mut conn: S, req: &str) -> (String, Vec<u8>) {
    conn.write_all(req.as_bytes()).await.unwrap();
    let mut bytes = vec![];
    let mut buf = [0; 8192];
    while let Ok(n) = conn.read(&mut buf).await {
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&buf[..n]);
    }
    let sep = bytes.windows(4).position(|s| s == b"\r\n\r\n").unwrap();
    let body = bytes.split_off(sep + 4);
    (String::from_utf8(bytes).unwrap(), body)
}

async fn fetch(
    dir: &Path,
    url: &str,
    method: &str,
    tail: &str,
    headers: &str,
) -> (String, Vec<u8>) {
    tokio::time::timeout(Duration::from_secs(6),async{
        let uri=url.parse::<Uri>().unwrap();
        let addr=uri.authority().unwrap();
        let req=format!("{method} {}{tail} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: 0\r\n{headers}\r\n",uri.path());
        let conn=TcpStream::connect(("127.0.0.1",addr.port_u16().unwrap())).await.unwrap();
        if uri.scheme_str()==Some("https"){
            let tls=client(dir,None);
            let name=ServerName::try_from(addr.host().to_string()).unwrap();
            exchange(tls.connect(name,conn).await.unwrap(),&req).await
        }else{
            exchange(conn,&req).await
        }
    }).await.unwrap()
}

// Read the actual black rectangles of the displayed SVG, then use an independent QR decoder.
fn scan(svg: &str) -> String {
    let width = svg
        .split_once("width=\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap()
        .parse::<usize>()
        .unwrap();
    let mut image = vec![255u8; width * width];
    let path = svg
        .split_once("fill=\"#000\" d=\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    for run in path.split('M').skip(1) {
        let v: Vec<usize> = run
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|s| s.parse().ok())
            .collect();
        for y in v[1]..v[1] + v[3] {
            image[y * width + v[0]..y * width + v[0] + v[2]].fill(0);
        }
    }
    let mut decoder = quircs::Quirc::default();
    let code = decoder
        .identify(width, width, &image)
        .next()
        .unwrap()
        .unwrap();
    String::from_utf8(code.decode().unwrap().payload).unwrap()
}

fn check_registry(dir: &Path, issued: bool) {
    let json = fs::read_to_string(dir.join("site/devices/registry.json")).unwrap();
    assert_eq!(json.contains("device01"), issued);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scan_both_codes_and_connect() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    let mut qr = Session::start(
        dir,
        &[
            "--name",
            "device01",
            "--password-file",
            "password",
            "--ttl",
            "45",
        ],
    );
    let (head, html) = fetch(dir, &qr.viewer, "GET", "", "").await;
    assert!(
        head.contains("200 OK") && head.contains("no-store"),
        "{head}"
    );
    let html = String::from_utf8(html).unwrap();
    let urls: Vec<_> = html
        .split("<div class=\"code\">")
        .skip(1)
        .map(scan)
        .collect();
    assert_eq!(urls, qr.urls);
    assert!(urls[0].starts_with("GA1."));
    let root = urls[0].splitn(4, '.').nth(3).unwrap();
    let device = &urls[1];
    assert!(root.starts_with("https://127.0.0.1:") && device.starts_with("https://127.0.0.1:"));
    check_public_files(dir, root, device).await;
    check_preview(dir, device).await;
    let origin = device
        .parse::<Uri>()
        .unwrap()
        .authority()
        .unwrap()
        .to_string();
    let headers = format!("Origin: https://{origin}\r\nSec-Fetch-Site: same-origin\r\n");
    let path = request_approval(dir, &qr.viewer, device, "device.p12", &headers).await;
    let (head, data) = fetch(dir, device, "POST", &path, &headers).await;
    assert!(
        head.contains("200 OK") && head.contains("application/x-pkcs12"),
        "{head}"
    );
    qr.closed().await;
    check_registry(dir, true);
    check_download(dir, data).await;
}

async fn check_public_files(dir: &Path, root: &str, device: &str) {
    let (_, page) = fetch(dir, root, "GET", "", "").await;
    assert!(!String::from_utf8(page).unwrap().contains(device));
    let der = fs::read(dir.join("site/root.cer")).unwrap();
    let (head, direct) = fetch(dir, root, "GET", "install.cer", "").await;
    assert!(head.contains("inline") && head.contains("application/x-x509-ca-cert"));
    assert_eq!(direct, der);
    for format in ["root.cer", "root.crt", "root.pem"] {
        let (head, body) = fetch(dir, root, "GET", format, "").await;
        assert!(
            head.contains("200 OK") && head.contains(format) && head.contains("no-store"),
            "{head}"
        );
        if format == "root.cer" {
            assert_eq!(body, der);
        } else {
            assert_eq!(body, Authority::trust_pem(&der).as_bytes());
        }
    }
    assert!(
        fetch(dir, root, "POST", "device.p12", "")
            .await
            .0
            .contains("404")
    );
}

async fn check_preview(dir: &Path, device: &str) {
    let (head, page) = fetch(dir, device, "GET", "", "").await;
    assert!(head.contains("200 OK") && head.contains("content-security-policy"));
    assert!(!String::from_utf8(page).unwrap().contains(PASS));
    assert!(
        fetch(dir, device, "GET", "device.p12", "")
            .await
            .0
            .contains("405")
    );
    assert!(
        fetch(
            dir,
            device,
            "POST",
            "device.pfx",
            "Origin: https://other.invalid\r\n"
        )
        .await
        .0
        .contains("403")
    );
    check_registry(dir, false);
}

async fn check_download(dir: &Path, data: Vec<u8>) {
    fs::write(dir.join("download.p12"), data).unwrap();
    let tls = client(dir, Some("download.p12"));
    let config = Config::load_file(&dir.join("site/gateaegis.toml")).unwrap();
    let server = ServerBuilder::new(config)
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let addr = server.bound_listeners()[0].local_addr;
    assert!(
        get(addr, &tls, "home.test", "home.test")
            .await
            .unwrap()
            .contains("200 OK")
    );
    server.shutdown_gracefully().await.unwrap();
    cli(
        dir,
        &[
            "qr",
            "--dir",
            "site",
            "--name",
            "device01",
            "--password-file",
            "password",
            "--print-url",
            "--ttl",
            "1",
        ],
        false,
    );
}

fn receiver_retry(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gateaegis"));
    cmd.current_dir(dir)
        .args([
            "site",
            "receive",
            "--qr",
            "invite.txt",
            "--out",
            "retry",
            "--password-file",
            "password",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

#[tokio::test]
async fn external_on_device_denial_and_retry_replaces_only_after_claim() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    cli(
        dir,
        &[
            "create",
            "--dir",
            "delivery",
            "--bind",
            "127.0.0.1:0",
            "--root",
            "public",
        ],
        true,
    );
    let bundle = Authority::trust_pem(&fs::read(dir.join("delivery/root.cer")).unwrap());
    fs::write(dir.join("delivery.pem"), bundle).unwrap();
    cli(
        dir,
        &[
            "client",
            "--dir",
            "site",
            "--name",
            "device01",
            "--password-file",
            "password",
            "--out",
            "previous.p12",
        ],
        true,
    );
    let registry = dir.join("site/devices/registry.json");
    let original = fs::read(&registry).unwrap();
    let mut qr = Session::start(
        dir,
        &[
            "--name",
            "device01",
            "--replace",
            "--on-device",
            "--tls-cert",
            "delivery/server.pem",
            "--tls-key",
            "delivery/server.pem",
            "--tls-trust-bundle",
            "delivery.pem",
            "--ttl",
            "80",
        ],
    );
    assert_eq!(qr.urls.len(), 1);
    assert!(qr.urls[0].starts_with("GA1X."));
    fs::write(dir.join("invite.txt"), &qr.urls[0]).unwrap();
    assert!(!receiver_retry(dir).output().unwrap().status.success());
    assert!(!dir.join("retry").exists());
    for approval in [false, true] {
        let mut receiver = receiver_retry(dir)
            .args(["--trust-bundle", "delivery.pem"])
            .spawn()
            .unwrap();
        let code = BufReader::new(receiver.stdout.as_mut().unwrap())
            .lines()
            .map_while(Result::ok)
            .find_map(|line| line.strip_prefix("Approval code  ").map(str::to_owned))
            .unwrap();
        assert!(!dir.join("retry").exists());
        assert_eq!(fs::read(&registry).unwrap(), original);
        decide(dir, &qr.viewer, &code, approval).await;
        let out = receiver.wait_with_output().unwrap();
        assert_eq!(
            out.status.success(),
            approval,
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(dir.join("retry").exists(), approval);
    }
    qr.closed().await;
    assert_ne!(fs::read(&registry).unwrap(), original);
    assert_eq!(
        fs::read(dir.join("retry/root.cer")).unwrap(),
        fs::read(dir.join("site/root.cer")).unwrap()
    );
    check_download(dir, fs::read(dir.join("retry/device.p12")).unwrap()).await;
}

#[test]
fn external_chain_and_private_acme_storage_are_checked_before_display() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    let pem = fs::read_to_string(dir.join("site/server.pem")).unwrap();
    let end = pem.find("-----END CERTIFICATE-----").unwrap() + "-----END CERTIFICATE-----".len();
    fs::write(dir.join("leaf.pem"), format!("{}\n", &pem[..end])).unwrap();
    fs::write(
        dir.join("trust.pem"),
        Authority::trust_pem(&fs::read(dir.join("site/root.cer")).unwrap()),
    )
    .unwrap();
    let acme = r#"directory_url="https://127.0.0.1:0/directory"
contact_email="test@home.test"
challenge="dns01"
storage_dir="public/acme/nested"
trust_bundle="trust.pem"
dns01_webhook_url="https://127.0.0.1:0/dns""#;
    fs::write(dir.join("invalid.toml"), acme).unwrap();
    for args in [
        vec![
            "--tls-cert",
            "leaf.pem",
            "--tls-key",
            "site/server.pem",
            "--tls-trust-bundle",
            "trust.pem",
        ],
        vec!["--acme", "invalid.toml"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_gateaegis"))
            .current_dir(dir)
            .args([
                "site",
                "qr",
                "--dir",
                "site",
                "--print-url",
                "--host",
                "home.test",
                "--ttl",
                "1",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains("unverified HTTPS chain") || error.contains("document root"),
            "{error}"
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("Open locally"));
    }
    assert!(!dir.join("public/acme").exists());
    fs::write(
        dir.join("private.toml"),
        acme.replace("public/acme", "private/acme"),
    )
    .unwrap();
    cli(
        dir,
        &[
            "qr",
            "--dir",
            "site",
            "--print-url",
            "--host",
            "home.test",
            "--ttl",
            "1",
            "--acme",
            "private.toml",
        ],
        false,
    );
    assert!(dir.join("private/acme/nested").is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for folder in ["private", "private/acme", "private/acme/nested"] {
            assert_eq!(
                fs::metadata(dir.join(folder)).unwrap().permissions().mode() & 0o077,
                0
            );
        }
    }
}

#[test]
fn renewal_failure_uses_only_verified_acme_cache() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    let storage = dir.join("cached");
    fs::create_dir(&storage).unwrap();
    let hash = hex::encode_upper(<sha2::Sha256 as sha2::Digest>::digest(b"home.test"));
    let (cert, key) =
        gateaegis_core::acme::acme_cert_paths(&storage, &format!("qr-{}", &hash[..32]));
    let identity = fs::read_to_string(dir.join("site/server.pem")).unwrap();
    let pos = identity.find("-----BEGIN PRIVATE KEY-----").unwrap();
    fs::write(&cert, &identity[..pos]).unwrap();
    fs::write(&key, &identity[pos..]).unwrap();
    fs::write(
        dir.join("trust.pem"),
        Authority::trust_pem(&fs::read(dir.join("site/root.cer")).unwrap()),
    )
    .unwrap();
    fs::write(
        dir.join("dns.toml"),
        r#"directory_url="https://127.0.0.1:0/directory"
contact_email="test@home.test"
challenge="dns01"
renew_before_days=100
storage_dir="cached"
trust_bundle="trust.pem"
allow_private_ips=true
dns01_webhook_url="https://127.0.0.1:0/dns""#,
    )
    .unwrap();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_gateaegis"))
            .current_dir(dir)
            .args([
                "site",
                "qr",
                "--dir",
                "site",
                "--print-url",
                "--host",
                "home.test",
                "--acme",
                "dns.toml",
                "--ttl",
                "1",
            ])
            .output()
            .unwrap()
    };
    let result = run();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stderr).contains("verified cached HTTPS"));
    let end =
        identity.find("-----END CERTIFICATE-----").unwrap() + "-----END CERTIFICATE-----".len();
    fs::write(&cert, &identity[..end]).unwrap();
    let result = run();
    assert!(!result.status.success());
    assert!(!String::from_utf8_lossy(&result.stdout).contains("Open locally"));
}

#[tokio::test]
async fn expires_without_issuing() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    let mut qr = Session::start(
        dir,
        &[
            "--name",
            "device01",
            "--host",
            "home.test",
            "--password-file",
            "password",
            "--client-only",
            "--ttl",
            "2",
        ],
    );
    assert_eq!(qr.urls.len(), 1);
    assert!(qr.urls[0].starts_with("https://home.test:"));
    assert!(
        fetch(dir, &qr.urls[0], "HEAD", "", "")
            .await
            .0
            .contains("200 OK")
    );
    qr.closed().await;
    check_registry(dir, false);
}

#[tokio::test]
async fn public_root_needs_no_ca_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    for file in ["ca/issuer.key", "devices/issuer.key"] {
        fs::remove_file(dir.join("site").join(file)).unwrap();
    }
    let mut qr = Session::start(dir, &["--host", "home.test", "--ttl", "2"]);
    assert_eq!(qr.urls.len(), 1);
    let root = qr.urls[0].splitn(4, '.').nth(3).unwrap();
    assert!(root.starts_with("https://home.test:"));
    assert!(
        fetch(dir, root, "GET", "root.cer", "")
            .await
            .0
            .contains("200 OK")
    );
    qr.closed().await;
    for bind in ["0.0.0.0", "::", "203.0.113.9"] {
        cli(
            dir,
            &[
                "qr",
                "--dir",
                "site",
                "--ttl",
                "1",
                "--print-url",
                "--bind",
                bind,
            ],
            false,
        );
    }
}

#[tokio::test]
async fn trusted_device_download_closes_the_listener() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    let mut qr = Session::start(
        dir,
        &[
            "--name",
            "device01",
            "--host",
            "home.test",
            "--password-file",
            "password",
            "--client-only",
            "--ttl",
            "30",
        ],
    );
    let url = &qr.urls[0];
    let uri = url.parse::<Uri>().unwrap();
    let port = uri.port_u16().unwrap();
    let path = request_approval(dir, &qr.viewer, url, "device.pfx", "").await;
    let (head, body) = fetch(dir, url, "POST", &path, "").await;
    assert!(
        head.contains("200 OK") && head.contains("device.pfx"),
        "{head}"
    );
    qr.closed().await;
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    check_registry(dir, true);
    fs::write(dir.join("received.pfx"), body).unwrap();
    let _client = client(dir, Some("received.pfx"));
}

fn attr<'a>(page: &'a str, marker: &str) -> &'a str {
    page.split_once(marker)
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap()
}

async fn decide(dir: &Path, viewer: &str, code: &str, approve: bool) {
    let (_, page) = fetch(dir, viewer, "GET", "approval", "").await;
    let page = String::from_utf8(page).unwrap();
    assert!(page.contains(code), "{page}");
    let marker = if approve {
        "action=\"approve/"
    } else {
        "action=\"deny/"
    };
    let action = if approve { "approve" } else { "deny" };
    let id = attr(&page, marker);
    let route = format!("{action}/{id}");
    assert!(
        fetch(dir, viewer, "POST", &route, "")
            .await
            .0
            .contains("403")
    );
    assert!(
        fetch(
            dir,
            viewer,
            "POST",
            &route,
            "Origin: https://other.invalid\r\n"
        )
        .await
        .0
        .contains("403")
    );
    let origin = viewer
        .parse::<Uri>()
        .unwrap()
        .authority()
        .unwrap()
        .to_string();
    let headers = format!("Origin: http://{origin}\r\nSec-Fetch-Site: same-origin\r\n");
    let head = fetch(dir, viewer, "POST", &route, &headers).await.0;
    assert!(head.contains("303"), "{head}");
    assert!(
        fetch(dir, viewer, "POST", &route, &headers)
            .await
            .0
            .contains("409")
    );
}

async fn request_approval(
    dir: &Path,
    viewer: &str,
    url: &str,
    filename: &str,
    headers: &str,
) -> String {
    for approve in [false, true] {
        let (head, page) = fetch(dir, url, "POST", filename, headers).await;
        assert!(head.contains("202 Accepted"), "{head}");
        let page = String::from_utf8(page).unwrap();
        let path = attr(&page, "action=\"");
        assert!(path.ends_with(filename));
        let code = page
            .split_once("class=\"number\">")
            .unwrap()
            .1
            .split('<')
            .next()
            .unwrap();
        assert_eq!(code.len(), 8);
        let (early, retry) = fetch(dir, url, "POST", path, headers).await;
        assert!(early.contains("425"));
        assert!(String::from_utf8(retry).unwrap().contains(code));
        check_registry(dir, false);
        decide(dir, viewer, code, approve).await;
        if approve {
            assert!(
                fetch(dir, url, "POST", filename, headers)
                    .await
                    .0
                    .contains("409")
            );
            assert!(
                fetch(dir, url, "POST", &format!("wrong/{filename}"), headers)
                    .await
                    .0
                    .contains("410")
            );
            return path.to_owned();
        }
        assert!(
            fetch(dir, url, "POST", path, headers)
                .await
                .0
                .contains("410")
        );
    }
    unreachable!()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pinned_https_with_local_key_and_approval() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    let mut qr = Session::start(dir, &["--on-device", "--name", "device01", "--ttl", "40"]);
    assert_eq!(qr.urls.len(), 1);
    let code = &qr.urls[0];
    assert!(code.starts_with("GA1D."));
    let (_, html) = fetch(dir, &qr.viewer, "GET", "", "").await;
    let html = String::from_utf8(html).unwrap();
    assert_eq!(
        scan(html.split_once("<div class=\"code\">").unwrap().1),
        *code
    );
    let (head, png) = fetch(dir, &qr.viewer, "GET", "setup.png", "").await;
    assert!(head.contains("image/png"));
    fs::write(dir.join("setup.png"), png).unwrap();
    let mut receiver = Command::new(env!("CARGO_BIN_EXE_gateaegis"))
        .current_dir(dir)
        .args([
            "site",
            "receive",
            "--qr",
            "setup.png",
            "--out",
            "received",
            "--password-file",
            "password",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let lines = BufReader::new(receiver.stdout.as_mut().unwrap()).lines();
    let code = lines
        .map_while(std::result::Result::ok)
        .find_map(|line| line.strip_prefix("Approval code  ").map(str::to_owned))
        .unwrap();
    assert_eq!(code.len(), 8);
    assert!(!dir.join("received/device.p12").exists());
    check_registry(dir, false);
    decide(dir, &qr.viewer, &code, true).await;
    assert!(receiver.wait().unwrap().success());
    qr.closed().await;
    check_registry(dir, true);
    assert_eq!(
        fs::read(dir.join("site/root.cer")).unwrap(),
        fs::read(dir.join("received/root.cer")).unwrap()
    );
    check_download(dir, fs::read(dir.join("received/device.p12")).unwrap()).await;
}

#[tokio::test]
async fn strict_receiver_and_invalid_inputs() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    let qr = Session::start(dir, &["--https-only", "--ttl", "30"]);
    assert!(qr.urls[0].starts_with("GA1H."));
    assert!(
        fetch(dir, &qr.viewer, "GET", "receiver.html", "")
            .await
            .0
            .contains("404")
    );
    let args = ["receive", "--qr", "setup.txt", "--out", "accepted"];
    let wrongpin = qr.urls[0].replacen("GA1H.", "GA1H.X", 1);
    for bad in [
        wrongpin,
        qr.urls[0].replace("https://", "http://"),
        qr.urls[0].replace("127.0.0.1", "203.0.113.9"),
    ] {
        fs::write(dir.join("setup.txt"), bad).unwrap();
        cli(dir, &args, false);
        assert!(!dir.join("accepted").exists());
    }
    fs::write(dir.join("setup.txt"), &qr.urls[0]).unwrap();
    cli(dir, &args, true);
    assert_eq!(
        fs::read(dir.join("accepted/root.cer")).unwrap(),
        fs::read(dir.join("site/root.cer")).unwrap()
    );
    assert!(!dir.join("accepted/device.p12").exists());
}

#[test]
fn external_https_never_implicitly_trusts_the_site_root() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    for bundle in [None, Some("site/devices.pem")] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_gateaegis"));
        command.current_dir(dir).args([
            "site",
            "qr",
            "--dir",
            "site",
            "--print-url",
            "--ttl",
            "1",
            "--host",
            "home.test",
            "--tls-cert",
            "site/server.pem",
            "--tls-key",
            "site/server.pem",
        ]);
        if let Some(path) = bundle {
            command.args(["--tls-trust-bundle", path]);
        }
        let output = command.output().unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(
            error.contains("unverified HTTPS chain") && error.contains("--tls-trust-bundle"),
            "{error}"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!stdout.contains("Open locally") && !stdout.contains("https://home.test:"));
    }
}

#[tokio::test]
async fn bring_your_own_https_and_preflight_failures() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    fs::write(
        dir.join("trust.pem"),
        Authority::trust_pem(&fs::read(dir.join("site/root.cer")).unwrap()),
    )
    .unwrap();
    let qr = Session::start(
        dir,
        &[
            "--host",
            "home.test",
            "--tls-cert",
            "site/server.pem",
            "--tls-key",
            "site/server.pem",
            "--tls-trust-bundle",
            "trust.pem",
            "--ttl",
            "30",
        ],
    );
    let (root, pin) = qr.urls[0].split_once("#sha256=").unwrap();
    assert!(root.starts_with("https://home.test:"));
    assert_eq!(
        pin,
        hex::encode_upper(<sha2::Sha256 as sha2::Digest>::digest(
            fs::read(dir.join("site/root.cer")).unwrap()
        ))
    );
    let (head, page) = fetch(dir, root, "GET", "", "").await;
    assert!(head.contains("script-src 'sha256-") && head.contains("connect-src 'self'"));
    assert!(
        String::from_utf8(page)
            .unwrap()
            .contains("crypto.subtle.digest")
    );
    check_public_files(dir, root, "device.p12").await;
    cli(dir, &["receiver", "--out", "offline.html"], true);
    let offline = fs::read_to_string(dir.join("offline.html")).unwrap();
    assert!(offline.contains("connect-src 'none'") && offline.contains("BarcodeDetector"));
    fs::write(
        dir.join("bad.toml"),
        r#"directory_url="http://invalid.test/"
contact_email="nobody@invalid.test"
challenge="dns01"
storage_dir="acme"
trust_bundle="site/root.cer"
dns01_webhook_url="https://invalid.test/""#,
    )
    .unwrap();
    for extra in [
        vec![
            "--host",
            "other.test",
            "--tls-cert",
            "site/server.pem",
            "--tls-key",
            "site/server.pem",
            "--tls-trust-bundle",
            "trust.pem",
        ],
        vec!["--tls-cert", "site/server.pem", "--tls-key", "missing.key"],
        vec!["--host", "home.test", "--acme", "bad.toml"],
    ] {
        let mut args = vec![
            "qr",
            "--print-url",
            "--dir",
            "site",
            "--ttl",
            "1",
            "--https-only",
        ];
        args.extend(extra);
        cli(dir, &args, false);
    }
    assert!(!dir.join("acme").exists());
}

#[tokio::test]
async fn native_ipv6_needs_no_hostname() {
    if tokio::net::TcpListener::bind("[::1]:0").await.is_err() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    let qr = Session::start(dir, &["--https-only", "--bind", "::1", "--ttl", "20"]);
    assert!(qr.urls[0].contains("https://[::1]:"));
    fs::write(dir.join("ipv6.txt"), &qr.urls[0]).unwrap();
    cli(
        dir,
        &["receive", "--qr", "ipv6.txt", "--out", "received"],
        true,
    );
    assert_eq!(
        fs::read(dir.join("received/root.cer")).unwrap(),
        fs::read(dir.join("site/root.cer")).unwrap()
    );
}

#[tokio::test]
async fn cached_dns_certificate_is_used_without_contacting_the_provider() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    fs::create_dir(dir.join("cached")).unwrap();
    fs::write(
        dir.join("trust.pem"),
        gateaegis_core::acme::local::Authority::trust_pem(
            &fs::read(dir.join("site/root.cer")).unwrap(),
        ),
    )
    .unwrap();
    let hash = hex::encode_upper(<sha2::Sha256 as sha2::Digest>::digest(b"home.test"));
    let (cert, key) =
        gateaegis_core::acme::acme_cert_paths(&dir.join("cached"), &format!("qr-{}", &hash[..32]));
    let identity = fs::read_to_string(dir.join("site/server.pem")).unwrap();
    let pos = identity.find("-----BEGIN PRIVATE KEY-----").unwrap();
    fs::write(cert, &identity[..pos]).unwrap();
    fs::write(key, &identity[pos..]).unwrap();
    fs::write(
        dir.join("dns.toml"),
        r#"directory_url="https://127.0.0.1:0/directory"
contact_email="test@home.test"
challenge="dns01"
storage_dir="cached"
trust_bundle="unavailable.pem"
dns01_webhook_url="https://127.0.0.1:0/dns""#,
    )
    .unwrap();
    let qr = Session::start(
        dir,
        &[
            "--https-only",
            "--host",
            "home.test",
            "--acme",
            "dns.toml",
            "--tls-trust-bundle",
            "trust.pem",
            "--ttl",
            "20",
        ],
    );
    let (root, _) = qr.urls[0].split_once("#sha256=").unwrap();
    check_public_files(dir, root, "device.p12").await;
}

#[test]
fn broken_chain_stops_before_advertising_a_qr() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    // Same valid leaf and key but missing the intermediate.
    let pem = fs::read_to_string(dir.join("site/server.pem")).unwrap();
    let end = pem.find("-----END CERTIFICATE-----").unwrap() + "-----END CERTIFICATE-----".len();
    let key = pem.find("-----BEGIN PRIVATE KEY-----").unwrap();
    fs::write(
        dir.join("site/server.pem"),
        format!("{}\n{}", &pem[..end], &pem[key..]),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_gateaegis"))
        .current_dir(dir)
        .args([
            "site",
            "qr",
            "--dir",
            "site",
            "--https-only",
            "--print-url",
            "--ttl",
            "2",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!String::from_utf8_lossy(&out.stdout).contains("Open locally"));
}

#[tokio::test]
async fn hosted_receiver_qr_contains_only_the_public_root_digest_and_expiry() {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    // Neither local HTTPS nor an issuer key is needed for a shared static receiver.
    for file in ["server.pem", "ca/issuer.key", "devices/issuer.key"] {
        fs::remove_file(dir.join("site").join(file)).unwrap();
    }
    let receiver = "https://setup.example.test/tools/receiver.html";
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let qr = Session::start(dir, &["--receiver-url", receiver, "--ttl", "180"]);
    assert_eq!(qr.urls.len(), 1);
    let (_, viewer) = fetch(dir, &qr.viewer, "GET", "", "").await;
    let viewer = String::from_utf8(viewer).unwrap();
    let scanned = scan(viewer.split_once("<div class=\"code\">").unwrap().1);
    assert_eq!(scanned, qr.urls[0]);
    let (url, fragment) = scanned.split_once('#').unwrap();
    assert_eq!(url, receiver);
    let fields: Vec<_> = fragment.split('.').collect();
    assert_eq!(fields.len(), 4);
    assert_eq!(fields[0], "GA1R");
    assert!((now + 178..=now + 190).contains(&fields[1].parse::<i64>().unwrap()));
    let der = fs::read(dir.join("site/root.cer")).unwrap();
    assert_eq!(
        fields[2],
        hex::encode_upper(<sha2::Sha256 as sha2::Digest>::digest(&der))
    );
    assert_eq!(Base64UrlUnpadded::decode_vec(fields[3]).unwrap(), der);
    assert!(
        fetch(dir, &qr.viewer, "GET", "setup.png", "")
            .await
            .0
            .contains("image/png")
    );
    assert!(
        fetch(dir, &qr.viewer, "GET", "receiver.html", "")
            .await
            .0
            .contains("404")
    );
    assert!(!scanned.contains("127.0.0.1"));
}

#[tokio::test]
async fn hosted_receiver_keeps_enrollment_on_the_private_listener() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    let mut qr = Session::start(
        dir,
        &[
            "--receiver-url",
            "https://setup.example.test/receiver.html",
            "--name",
            "device01",
            "--password-file",
            "password",
            "--ttl",
            "30",
        ],
    );
    assert_eq!(qr.urls.len(), 2);
    assert!(qr.urls[0].starts_with("https://setup.example.test/receiver.html#GA1R."));
    assert!(qr.urls[1].starts_with("https://127.0.0.1:"));
    let device = &qr.urls[1];
    let ticket = request_approval(dir, &qr.viewer, device, "device.p12", "").await;
    let (head, data) = fetch(dir, device, "POST", &ticket, "").await;
    assert!(head.contains("application/x-pkcs12"));
    qr.closed().await;
    check_download(dir, data).await;
}

#[test]
fn receiver_requires_direct_https_and_preserves_strict_network_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    for value in [
        "http://example.test/setup",
        "https://user@example.test/",
        "https://example.test/?key=1",
        "https://example.test/#fragment",
        "https://example.test/<>",
        "https://example.test:0/file",
        "https://example.test:99999/file",
        "https://example.test/../file",
    ] {
        cli(
            dir,
            &[
                "qr",
                "--dir",
                "site",
                "--print-url",
                "--receiver-url",
                value,
                "--ttl",
                "1",
            ],
            false,
        );
    }
    cli(
        dir,
        &[
            "qr",
            "--dir",
            "site",
            "--print-url",
            "--receiver-url",
            "https://setup.example.test/",
            "--https-only",
            "--ttl",
            "1",
        ],
        false,
    );
}
