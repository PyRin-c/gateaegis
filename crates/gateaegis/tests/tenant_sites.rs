//! Exercise the customer lifecycle through the local operator CLI.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

const CA_PASS: &str = "test-only-tenant-ca-password";
const DEVICE_PASS: &str = "test-only-tenant-device-password";

struct Cli {
    _temp: tempfile::TempDir,
    base: PathBuf,
}

impl Cli {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let cli = Self {
            base: temp.path().canonicalize().unwrap(),
            _temp: temp,
        };
        cli.run(&["init"], true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(cli.path("")).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0);
        }
        cli.secret("ca", CA_PASS);
        cli.secret("device", DEVICE_PASS);
        cli.run(&["register", "--owner", "acme"], true);
        cli.run(&["register", "--owner", "beta"], true);
        cli
    }

    fn path(&self, path: &str) -> PathBuf {
        self.base.join("store").join(path)
    }

    fn secret(&self, name: &str, value: &str) {
        let mut opts = OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.write(true)
            .create(true)
            .truncate(true)
            .open(self.path(&format!("passwords/{name}")))
            .unwrap()
            .write_all(value.as_bytes())
            .unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_gateaegis"));
        cmd.current_dir(&self.base)
            .args([
                "site",
                "--ca-password-file",
                "store/passwords/ca",
                "tenant",
                "--store",
                "store",
            ])
            .args(args);
        cmd
    }

    fn run(&self, args: &[&str], success: bool) -> String {
        checked(args, &self.command(args).output().unwrap(), success)
    }

    fn create(&self, owner: &str, site: &str, bind: &str, hosts: &str, mtls: bool) -> Created {
        let mut args = create_args(owner, site, bind, hosts);
        if mtls {
            args.push("--mtls");
        }
        let out = self.run(&args, true);
        let generation = out
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap();
        let public = out
            .lines()
            .find_map(|line| line.strip_prefix("Public content: "))
            .unwrap();
        Created {
            generation: generation.to_owned(),
            dir: Path::new(public).parent().unwrap().to_owned(),
        }
    }

    fn grant(&self, owner: &str, role: &str) -> String {
        self.run(&["grant", "--owner", owner, "--role", role], true)
            .lines()
            .find_map(|line| line.strip_prefix("Grant ID: "))
            .unwrap()
            .to_owned()
    }
}

fn checked(args: &[&str], output: &Output, success: bool) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.success(),
        success,
        "{args:?}\n{stdout}\n{stderr}"
    );
    for secret in [CA_PASS, DEVICE_PASS] {
        assert!(!stdout.contains(secret));
        assert!(!stderr.contains(secret));
    }
    if success {
        stdout.into_owned()
    } else {
        stderr.into_owned()
    }
}

fn create_args<'a>(owner: &'a str, site: &'a str, bind: &'a str, hosts: &'a str) -> Vec<&'a str> {
    vec![
        "create", "--owner", owner, "--site", site, "--bind", bind, "--host", hosts,
    ]
}

fn access(id: &str) -> String {
    format!("store/credentials/{id}.access")
}

fn target<'a>(
    command: &'a str,
    owner: &'a str,
    site: &'a str,
    generation: &'a str,
    file: &'a str,
) -> Vec<&'a str> {
    vec![
        command,
        "--owner",
        owner,
        "--site",
        site,
        "--generation",
        generation,
        "--access-file",
        file,
    ]
}

fn retire<'a>(owner: &'a str, site: &'a str, generation: &'a str) -> [&'a str; 7] {
    [
        "retire",
        "--owner",
        owner,
        "--site",
        site,
        "--generation",
        generation,
    ]
}

struct Created {
    generation: String,
    dir: PathBuf,
}

#[test]
fn isolates_sites_and_checks_grants_before_disclosing_customer_data() {
    let cli = Cli::new();
    let help = cli.run(&["--help"], true);
    assert!(help.contains("private inherited ACLs"));
    assert!(help.contains("can bypass CLI grants"));
    let a = cli.create(
        "acme",
        "shop",
        "127.0.0.1:0",
        "ACME.test.,127.0.0.1,[0:0:0:0:0:0:0:1]",
        true,
    );
    let b = cli.create("beta", "shop", "127.0.0.1:0", "beta.test", true);
    let docs = cli.create("acme", "docs", "127.0.0.1:0", "docs.test", false);
    for (bind, hosts) in [
        ("127.0.0.1:0", "AcMe.TEST"),
        ("[::1]:0", "::1"),
        ("127.0.0.1:0", "127.0.0.1"),
    ] {
        let args = create_args("beta", "collision", bind, hosts);
        let error = cli.run(&args, false);
        assert!(error.contains("host is already reserved"), "{error}");
    }
    assert!(
        cli.run(
            &create_args("acme", "shop", "127.0.0.1:0", "free.test"),
            false
        )
        .contains("site ID")
    );
    cli.run(&["register", "--owner", ".."], false);
    cli.run(
        &create_args("beta", "foo\\bar", "127.0.0.1:0", "free.test"),
        false,
    );
    for file in [
        "site/root.cer",
        "site/devices/issuer.cer",
        "site/devices/issuer.key",
        "site/server.pem",
        "offline/sites/root.key",
    ] {
        assert_ne!(
            fs::read(a.dir.join(file)).unwrap(),
            fs::read(b.dir.join(file)).unwrap(),
            "{file}"
        );
    }
    assert_ne!(a.generation, b.generation);
    let view = access(&cli.grant("acme", "viewer"));
    let listing = cli.run(&["list", "--owner", "acme", "--access-file", &view], true);
    for value in [
        &a.generation,
        &docs.generation,
        "acme.test,127.0.0.1,::1",
        "docs.test",
    ] {
        assert!(listing.contains(value));
    }
    assert!(!listing.contains("beta.test"));
    for owner in ["beta", "unknown"] {
        let err = cli.run(
            &[
                "status",
                "--owner",
                owner,
                "--site",
                "shop",
                "--access-file",
                &view,
            ],
            false,
        );
        assert!(err.contains("tenant access denied"));
        assert!(!err.contains(&b.generation));
    }
}

#[test]
fn operator_can_update_the_current_generation_until_revoked() {
    let cli = Cli::new();
    let a = cli.create("acme", "shop", "127.0.0.1:0", "acme.test", true);
    let b = cli.create("beta", "shop", "127.0.0.1:0", "beta.test", true);
    let view = access(&cli.grant("acme", "viewer"));
    let grant = cli.grant("acme", "operator");
    let operate = access(&grant);
    cli.run(
        &target("renew", "acme", "shop", &a.generation, &view),
        false,
    );
    cli.run(
        &target("renew", "acme", "shop", &b.generation, &operate),
        false,
    );
    let pem = fs::read(a.dir.join("site/server.pem")).unwrap();
    cli.run(
        &target("renew", "acme", "shop", &a.generation, &operate),
        true,
    );
    assert_ne!(pem, fs::read(a.dir.join("site/server.pem")).unwrap());
    let mut issue = target("client", "acme", "shop", &a.generation, &operate);
    issue.extend([
        "--name",
        "phone",
        "--password-file",
        "store/passwords/device",
    ]);
    cli.run(&issue, true);
    assert_eq!(fs::read_dir(a.dir.join("exports")).unwrap().count(), 1);
    let mut revoke = target("revoke", "acme", "shop", &a.generation, &operate);
    revoke.extend(["--name", "phone"]);
    cli.run(&revoke, true);
    let state = cli.run(
        &[
            "status",
            "--owner",
            "acme",
            "--site",
            "shop",
            "--access-file",
            &view,
        ],
        true,
    );
    assert!(state.contains("phone revoked"));
    assert_eq!(
        fs::read(b.dir.join("site/devices/registry.json")).unwrap(),
        b"{}"
    );
    let credential = fs::read(cli.base.join(&operate)).unwrap();
    assert_eq!(credential.len(), 48);
    let mut forged = credential.clone();
    forged[16] ^= 1;
    fs::write(cli.base.join(&operate), forged).unwrap();
    assert!(
        cli.run(
            &["list", "--owner", "acme", "--access-file", &operate],
            false
        )
        .contains("tenant access denied")
    );
    fs::write(cli.base.join(&operate), &credential).unwrap();
    let ledger = fs::read(cli.path("catalog.json")).unwrap();
    assert!(!ledger.windows(32).any(|slice| slice == &credential[16..]));
    assert!(!String::from_utf8_lossy(&ledger).contains(&hex::encode(&credential[16..])));
    cli.run(
        &["revoke-grant", "--owner", "acme", "--grant", &grant],
        true,
    );
    cli.run(
        &target("renew", "acme", "shop", &a.generation, &operate),
        false,
    );
    cli.run(&["list", "--owner", "acme", "--access-file", &view], true);
}

#[test]
fn concurrent_creation_and_interrupted_retirement_can_be_retried() {
    let cli = Cli::new();
    cli.secret("ca", "short");
    cli.run(
        &create_args("acme", "shop", "127.0.0.1:0", "race.test"),
        false,
    );
    assert_eq!(
        fs::read_dir(cli.path("sites/tenant-acme")).unwrap().count(),
        0
    );
    cli.secret("ca", CA_PASS);
    let args1 = create_args("acme", "race", "127.0.0.1:0", "race.test");
    let args2 = create_args("beta", "race", "127.0.0.1:0", "RACE.TEST.");
    let child1 = cli
        .command(&args1)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let child2 = cli
        .command(&args2)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let statuses = [
        child1.wait_with_output().unwrap().status,
        child2.wait_with_output().unwrap().status,
    ];
    assert_ne!(statuses[0].success(), statuses[1].success());
    let created = cli.create("acme", "shop", "127.0.0.1:0", "recovery.test", false);
    let old_grant = access(&cli.grant("acme", "viewer"));
    cli.run(&retire("acme", "shop", "obsolete"), false);
    cli.run(&retire("beta", "shop", &created.generation), false);
    let original = created.dir.join("site/gateaegis.toml");
    let backup = created.dir.join("site/saved.toml");
    fs::rename(&original, &backup).unwrap();
    cli.run(&retire("acme", "shop", &created.generation), false);
    let collision = create_args("beta", "replacement", "127.0.0.1:0", "recovery.test");
    assert!(
        cli.run(&collision, false)
            .contains("host is already reserved")
    );
    fs::rename(backup, original).unwrap();
    let lease = OpenOptions::new()
        .read(true)
        .write(true)
        .open(created.dir.join("serve.lock"))
        .unwrap();
    fs2::FileExt::try_lock_exclusive(&lease).unwrap();
    assert!(
        cli.run(&retire("acme", "shop", &created.generation), true)
            .contains("Repeat")
    );
    assert!(
        cli.run(&collision, false)
            .contains("host is already reserved")
    );
    assert!(created.dir.join("site/retired.toml").exists());
    drop(lease);
    cli.run(&retire("acme", "shop", &created.generation), true);
    let replacement = cli.create("acme", "shop", "127.0.0.1:0", "RECOVERY.TEST.", false);
    assert_ne!(replacement.generation, created.generation);
    cli.run(
        &["list", "--owner", "acme", "--access-file", &old_grant],
        false,
    );
    cli.run(&retire("acme", "shop", &created.generation), false);
    assert!(created.dir.join("offline/sites/root.key").exists());
    assert!(created.dir.join("site/server.pem").exists());
}

#[test]
fn publication_revalidates_access_and_rejects_links() {
    let cli = Cli::new();
    let created = cli.create("acme", "shop", "127.0.0.1:0", "publish.test", false);
    let grant = cli.grant("acme", "operator");
    let file = access(&grant);
    let mut args = target("publish", "acme", "shop", &created.generation, &file);
    args.extend(["--path", "index.html"]);
    let mut process = cli
        .command(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    process.stdin.as_mut().unwrap().write_all(b"hello").unwrap();
    thread::sleep(Duration::from_millis(200));
    assert!(process.try_wait().unwrap().is_none());
    cli.run(
        &["revoke-grant", "--owner", "acme", "--grant", &grant],
        true,
    );
    let failed = process.wait_with_output().unwrap();
    assert!(checked(&args, &failed, false).contains("tenant access denied"));
    assert!(!created.dir.join("public/index.html").exists());

    let file = access(&cli.grant("acme", "operator"));
    for path in [
        "../site/server.pem",
        "dir\\file",
        "x:stream",
        "aux.txt",
        "index.html.",
    ] {
        let mut args = target("publish", "acme", "shop", &created.generation, &file);
        args.extend(["--path", path]);
        cli.run(&args, false);
    }
    let secret = created.dir.join("site/server.pem");
    let linked = created.dir.join("public/escape.txt");
    fs::hard_link(&secret, &linked).unwrap();
    let err = cli.run(
        &target("serve", "acme", "shop", &created.generation, &file),
        false,
    );
    assert!(err.contains("hard links"), "{err}");
    fs::remove_file(linked).unwrap();
    let link = created.dir.join("public/escape");
    #[cfg(unix)]
    let link_result = std::os::unix::fs::symlink(created.dir.join("site"), &link);
    #[cfg(windows)]
    let link_result = std::os::windows::fs::symlink_dir(created.dir.join("site"), &link);
    if link_result.is_ok() {
        let mut args = target("publish", "acme", "shop", &created.generation, &file);
        args.extend(["--path", "escape/server.pem"]);
        cli.run(&args, false);
        cli.run(
            &target("serve", "acme", "shop", &created.generation, &file),
            false,
        );
    }
}

struct Serving(Child);

impl Drop for Serving {
    fn drop(&mut self) {
        if self.0.try_wait().unwrap().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[tokio::test]
async fn serves_only_public_content_and_exits_when_retired() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let cli = Cli::new();
    let site = cli.create("acme", "web", "127.0.0.1:0", "127.0.0.1", false);
    let file = access(&cli.grant("acme", "operator"));
    let mut args = target("publish", "acme", "web", &site.generation, &file);
    args.extend(["--path", "index.html"]);
    let mut write = cli.command(&args).stdin(Stdio::piped()).spawn().unwrap();
    write
        .stdin
        .take()
        .unwrap()
        .write_all(b"customer home page")
        .unwrap();
    assert!(write.wait().unwrap().success());
    let mut serving = Serving(
        cli.command(&target("serve", "acme", "web", &site.generation, &file))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = serving.0.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout)
            .lines()
            .map_while(std::result::Result::ok)
        {
            if let Some(line) = line.strip_prefix("HTTPS ") {
                let _ = sender.send(
                    line.split_whitespace()
                        .next()
                        .unwrap()
                        .parse::<SocketAddr>()
                        .unwrap(),
                );
            }
        }
    });
    let address = receiver.recv_timeout(Duration::from_secs(15)).unwrap();
    let trust =
        rustls_pki_types::CertificateDer::from(fs::read(site.dir.join("site/root.cer")).unwrap());
    let (config, _) = gateaegis_tls::build_tcp_client_config(
        &gateaegis_tls::TlsPolicySpec::default(),
        &[trust],
        None,
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config));
    for (path, found) in [
        ("/index.html", true),
        ("/server.pem", false),
        ("/offline/sites/root.key", false),
    ] {
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let mut stream = tls
            .connect(
                rustls_pki_types::ServerName::IpAddress(address.ip().into()),
                stream,
            )
            .await
            .unwrap();
        stream
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert_eq!(response.contains("200 OK"), found, "{response}");
        assert_eq!(response.contains("customer home page"), found);
        assert!(!response.contains("PRIVATE KEY"));
    }
    cli.run(&retire("acme", "web", &site.generation), true);
    let deadline = Instant::now() + Duration::from_secs(10);
    while serving.0.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "managed serve did not stop");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(serving.0.wait().unwrap().success());
    cli.run(&retire("acme", "web", &site.generation), true);
    cli.create("beta", "web", "127.0.0.1:0", "127.0.0.1", false);
}
