//! Real CLI listeners and temporary, isolated credential stores.
use super::{Duration, Path, SocketAddr, TlsConnector, cli, client, fs, get, setup_site};
use gateaegis_core::acme::local::{Authority, Purpose};
use pkcs8::{EncryptedPrivateKeyInfoOwned, der::Decode};
use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
};
use tokio::time::{sleep, timeout};

fn site(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gateaegis"));
    cmd.current_dir(dir)
        .args(["site", "--ca-password-file", "ca-pass"]);
    cmd
}

struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn serve(dir: &Path, args: &[&str]) -> (Running, SocketAddr) {
    serve_with_stderr(dir, args, Stdio::inherit())
}

fn serve_with_stderr(dir: &Path, args: &[&str], stderr: Stdio) -> (Running, SocketAddr) {
    let mut child = Running(
        site(dir)
            .args(["serve", "--dir", "site"])
            .args(args)
            .env("RUST_LOG", "warn")
            .stdout(Stdio::piped())
            .stderr(stderr)
            .spawn()
            .unwrap(),
    );
    let addr = BufReader::new(child.0.stdout.as_mut().unwrap())
        .lines()
        .map_while(Result::ok)
        .find_map(|line| {
            line.strip_prefix("HTTPS ")?
                .split_whitespace()
                .next()?
                .parse::<SocketAddr>()
                .ok()
        })
        .expect("site serve did not start");
    (child, addr)
}

fn issue(dir: &Path, name: &str, out: &str, replace: bool, success: bool) {
    let mut args = vec![
        "client",
        "--dir",
        "site",
        "--name",
        name,
        "--out",
        out,
        "--password-file",
        "password",
    ];
    if replace {
        args.push("--replace");
    }
    cli(dir, &args, success);
}

async fn accepts(addr: SocketAddr, tls: &TlsConnector) -> bool {
    get(addr, tls, "home.test", "home.test")
        .await
        .is_ok_and(|s| s.starts_with("HTTP/1.1 200"))
}

async fn wait_for_access(addr: SocketAddr, tls: &TlsConnector, expected: bool) {
    timeout(Duration::from_secs(7), async {
        while accepts(addr, tls).await != expected {
            sleep(Duration::from_millis(150)).await;
        }
    })
    .await
    .unwrap();
}

async fn peer(dir: &Path, addr: SocketAddr, p12: &str) -> Vec<u8> {
    let conn = client(dir, Some(p12))
        .connect(
            super::ServerName::try_from("home.test").unwrap(),
            super::TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    conn.get_ref().1.peer_certificates().unwrap()[0]
        .as_ref()
        .to_vec()
}

#[tokio::test]
async fn serve_survives_failed_updates_applies_revocation_and_retires() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    issue(dir, "one", "one.p12", false, true);
    issue(dir, "two", "two.p12", false, true);
    let one = client(dir, Some("one.p12"));
    let two = client(dir, Some("two.p12"));
    let key = dir.join("site/ca/issuer.key");
    let away = dir.join("detached.key");
    fs::rename(&key, &away).unwrap();
    let diagnostics = dir.join("site-stderr.log");
    let stderr = Stdio::from(fs::File::create(&diagnostics).unwrap());
    let (mut server, addr) = serve_with_stderr(dir, &[], stderr);
    fs::rename(away, key).unwrap();
    assert!(accepts(addr, &one).await);
    let old = peer(dir, addr, "two.p12").await;
    let path = dir.join("site/gateaegis.toml");
    let config = fs::read(&path).unwrap();
    let pem = dir.join("site/server.pem");
    let previous = fs::read(&pem).unwrap();
    cli(dir, &["renew", "--dir", "site"], true);
    let updated = fs::read(&pem).unwrap();
    fs::write(&path, b"[incomplete-SYNTHETIC_SITE_TOKEN").unwrap();
    fs::write(&pem, b"").unwrap();
    sleep(Duration::from_millis(2350)).await;
    assert_eq!(old, peer(dir, addr, "two.p12").await);
    fs::write(&pem, updated).unwrap();
    sleep(Duration::from_millis(2350)).await;
    assert!(accepts(addr, &two).await);
    assert_eq!(old, peer(dir, addr, "two.p12").await);
    fs::write(&path, &config).unwrap();
    timeout(Duration::from_secs(7), async {
        while old == peer(dir, addr, "two.p12").await {
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .unwrap();
    assert_ne!(previous, fs::read(&pem).unwrap());
    fs::write(&path, b"[editing").unwrap();
    cli(dir, &["revoke", "--dir", "site", "--name", "one"], true);
    wait_for_access(addr, &one, false).await;
    assert!(accepts(addr, &two).await);
    fs::write(&path, config).unwrap();
    let output = site(dir)
        .args(["status", "--dir", "site"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let status = String::from_utf8(output.stdout).unwrap();
    for line in [
        "one revoked",
        "two issued",
        "Renewal due: false",
        "devices issuer expires:",
    ] {
        assert!(status.contains(line), "{status}");
    }
    let meta: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("site/site.json")).unwrap()).unwrap();
    cli(
        dir,
        &[
            "retire",
            "--dir",
            "site",
            "--owner",
            "local",
            "--generation",
            meta["generation"].as_str().unwrap(),
        ],
        true,
    );
    timeout(Duration::from_secs(12), async {
        loop {
            if let Some(exit) = server.0.try_wait().unwrap() {
                assert!(exit.success());
                break;
            }
            sleep(Duration::from_millis(80)).await;
        }
    })
    .await
    .unwrap();
    let stderr = fs::read_to_string(diagnostics).unwrap();
    assert!(stderr.contains("Site refresh failed (config_parse)"));
    assert!(!stderr.contains("SYNTHETIC_SITE_TOKEN"));
}

#[tokio::test]
async fn reissue_preserves_each_revocation_through_issuer_renewal() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    let lock = dir.join("site/devices/registry.lock");
    fs::write(&lock, b"stale").unwrap();
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0);
    }
    let held = options.open(&lock).unwrap();
    #[cfg(unix)]
    rustix::fs::flock(&held, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    issue(dir, "a", "blocked.p12", false, false);
    assert!(!dir.join("blocked.p12").exists());
    drop(held);
    issue(dir, "a", "a.p12", false, true);
    issue(dir, "a", "b.p12", false, false);
    issue(dir, "a", "b.p12", true, true);
    let (server, addr) = serve(dir, &[]);
    let a = client(dir, Some("a.p12"));
    let b = client(dir, Some("b.p12"));
    assert!(!accepts(addr, &a).await);
    assert!(accepts(addr, &b).await);
    cli(dir, &["revoke", "--dir", "site", "--name", "a"], true);
    issue(dir, "a", "c.p12", true, true);
    let c = client(dir, Some("c.p12"));
    wait_for_access(addr, &b, false).await;
    assert!(accepts(addr, &c).await);
    let before = fs::read(dir.join("site/devices/issuer.cer")).unwrap();
    let root = fs::read(dir.join("site/root.cer")).unwrap();
    cli(dir, &["renew-issuer", "--dir", "site"], true);
    assert_ne!(
        before,
        fs::read(dir.join("site/devices/issuer.cer")).unwrap()
    );
    assert_eq!(root, fs::read(dir.join("site/root.cer")).unwrap());
    drop(server);
    let (_running, addr) = serve(dir, &[]);
    assert!(!accepts(addr, &a).await);
    assert!(!accepts(addr, &b).await);
    assert!(accepts(addr, &c).await);
    cli(dir, &["revoke", "--dir", "site", "--name", "a"], true);
    wait_for_access(addr, &c, false).await;
    assert!(!accepts(addr, &b).await);
    assert!(!accepts(addr, &a).await);
}

#[test]
fn import_separate_password_shared_root_and_equivalent_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::create_dir(dir.join("public")).unwrap();
    fs::write(dir.join("root-pass"), "a-private-offline-password").unwrap();
    cli(
        dir,
        &[
            "create",
            "--dir",
            "site",
            "--bind",
            "127.0.0.1:8443",
            "--root",
            "public",
            "--host",
            "192.168.1.10,home.test",
        ],
        false,
    );
    assert!(!dir.join("site").exists() && !dir.join("site.offline").exists());
    assert!(
        Command::new(env!("CARGO_BIN_EXE_gateaegis"))
            .current_dir(dir)
            .args([
                "site",
                "init",
                "--dir",
                "shared",
                "--ca-password-file",
                "root-pass"
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
    fs::write(dir.join("setup.json"),r#"{"dir":"site","bind":"127.0.0.1:0","root":"public","host":["home.test"],"mtls":true,"ca":"shared"}"#).unwrap();
    cli(dir, &["import", "--input", "setup.json"], false);
    cli(
        dir,
        &[
            "import",
            "--input",
            "setup.json",
            "--root-password-file",
            "root-pass",
        ],
        true,
    );
    let config = dir.join("site/gateaegis.toml");
    let mut parsed: toml::Value = toml::from_str(&fs::read_to_string(&config).unwrap()).unwrap();
    for key in ["certificate", "private_key"] {
        parsed["certificates"][0]["source"][key] = toml::Value::String("site/./server.pem".into());
    }
    fs::write(config, toml::to_string(&parsed).unwrap()).unwrap();
    cli(dir, &["renew", "--dir", "site"], true);
    cli(
        dir,
        &[
            "renew-issuer",
            "--dir",
            "site",
            "--ca",
            "shared",
            "--root-password-file",
            "root-pass",
        ],
        true,
    );
}

#[tokio::test]
async fn protect_shared_legacy_and_device_roots_without_replacing_trust() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    setup_site(dir);
    let app = dir.join("site");
    let server = Authority::create(Purpose::Server).unwrap();
    let device = Authority::create(Purpose::Device).unwrap();
    fs::create_dir(dir.join("shared")).unwrap();
    for stem in ["issuer.cer", "issuer.key"] {
        fs::rename(app.join("devices").join(stem), dir.join(stem)).unwrap();
    }
    for (path, id) in [("shared", &server), ("site/devices", &device)] {
        fs::write(dir.join(path).join("root.cer"), &id.certificate).unwrap();
        fs::write(dir.join(path).join("root.key"), &*id.key).unwrap();
    }
    fs::write(app.join("root.cer"), &server.certificate).unwrap();
    fs::write(
        app.join("devices.pem"),
        Authority::trust_pem(&device.certificate),
    )
    .unwrap();
    let signer = Authority::open(Purpose::Device, &device.certificate, device.key.clone()).unwrap();
    fs::write(app.join("devices.crl"), signer.revocations(&[]).unwrap()).unwrap();
    let meta = app.join("site.json");
    let mut json: serde_json::Value = serde_json::from_slice(&fs::read(&meta).unwrap()).unwrap();
    json.as_object_mut().unwrap().remove("issuer");
    json["fingerprint"] =
        hex::encode_upper(<sha2::Sha256 as sha2::Digest>::digest(&server.certificate)).into();
    fs::write(&meta, serde_json::to_vec(&json).unwrap()).unwrap();
    issue(dir, "legacy", "old.p12", false, true);
    cli(dir, &["protect", "--dir", "site", "--ca", "shared"], true);
    for (path, id) in [("shared", &server), ("site/devices", &device)] {
        let data = fs::read(dir.join(path).join("root.key")).unwrap();
        let encrypted = EncryptedPrivateKeyInfoOwned::from_der(&data).unwrap();
        assert_eq!(
            encrypted
                .decrypt("local-test-CA-password")
                .unwrap()
                .as_bytes(),
            &*id.key
        );
    }
    cli(dir, &["renew", "--dir", "site", "--ca", "shared"], true);
    let (_running, addr) = serve(dir, &["--ca", "shared"]);
    assert!(accepts(addr, &client(dir, Some("old.p12"))).await);
}

#[test]
fn failed_setup_removes_only_the_directories_it_created() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let root = Authority::create(Purpose::Server).unwrap();
    let shared = dir.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::write(shared.join("root.key"), &*root.key).unwrap();
    fs::write(shared.join("root.cer"), &root.certificate).unwrap();
    // An unencrypted shared legacy root opens, then encrypting the online key fails.
    fs::write(dir.join("ca-pass"), "too-short").unwrap();
    let result = site(dir)
        .args([
            "create",
            "--dir",
            "site",
            "--ca",
            "shared",
            "--mtls",
            "--bind",
            "127.0.0.1:0",
            "--upstream",
            "127.0.0.1:8080",
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("passphrase"));
    assert!(!dir.join("site").exists());
    assert!(!dir.join("site.offline").exists());
    assert!(shared.join("root.key").is_file());
    assert_eq!(fs::read(shared.join("root.cer")).unwrap(), root.certificate);
}

#[test]
fn interrupted_registry_publication_recovers_before_the_next_edit() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    setup_site(dir);
    issue(dir, "kept", "kept.p12", false, true);
    let records = dir.join("site/devices/registry.json");
    let before = fs::read(&records).unwrap();
    cli(dir, &["revoke", "--dir", "site", "--name", "kept"], true);
    let updates: serde_json::Value = serde_json::from_slice(&fs::read(&records).unwrap()).unwrap();
    let crl = fs::read_to_string(dir.join("site/devices.crl")).unwrap();
    let pending = dir.join("site/devices/registry.pending");
    fs::write(
        &pending,
        serde_json::to_vec(&serde_json::json!({"records":updates,"crl":crl})).unwrap(),
    )
    .unwrap();
    fs::write(&records, before).unwrap();
    issue(dir, "next", "next.p12", false, true);
    assert!(!pending.exists());
    let snapshot: serde_json::Value = serde_json::from_slice(&fs::read(&records).unwrap()).unwrap();
    assert!(snapshot["kept"]["revoked"].is_number());
    assert!(snapshot["next"]["serial"].is_array());
    assert_eq!(
        fs::read_to_string(dir.join("site/devices.crl")).unwrap(),
        crl
    );
}
