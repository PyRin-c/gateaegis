//! CLI coverage for signed policy management, inspection, and startup.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::fs;
use std::io::{self, Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

const SIGNED: &[&str] = &[
    "--require-signed-policy",
    "--aegis-policy",
    "policy.toml",
    "--aegis-policy-signature",
    "policy.sig",
    "--aegis-policy-trust",
    "trust",
    "--aegis-policy-state",
    "state",
];
const CONFIG: &str = r#"
[[listeners]]
id = "loopback"
protocol = "http"
bind = "127.0.0.1:0"
[[routes]]
listener = "loopback"
host = "*"
path_prefix = "/"
[routes.action]
type = "fixed_response"
status = 200
body = "fixture-response"
content_type = "text/plain"
"#;

struct Cli(tempfile::TempDir);

impl Cli {
    fn new() -> Self {
        let cli = Self(tempfile::tempdir().expect("temp"));
        for dir in ["trust", "state"] {
            fs::create_dir(cli.0.path().join(dir)).expect("store");
        }
        cli.write(
            "policy.toml",
            b"version=1\nmode='observe'\nrequire_audit_log=true\n",
        );
        cli.write("config.toml", CONFIG.as_bytes());
        cli.ok(&["policy", "init-state", "--state", "state", "--id", "edge"]);
        cli.ok(&["policy", "trust", "--trust", "trust", "init"]);
        cli.ok(&[
            "policy",
            "keygen",
            "--private-key",
            "private",
            "--public-key",
            "public",
        ]);
        cli.ok(&[
            "policy",
            "trust",
            "--trust",
            "trust",
            "add",
            "--public-key",
            "public",
        ]);
        cli
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_gateaegis"));
        command
            .current_dir(self.0.path())
            .env("TOKIO_WORKER_THREADS", "2")
            .args(args);
        command
    }

    fn write(&self, path: &str, bytes: &[u8]) {
        fs::write(self.0.path().join(path), bytes).expect("fixture file");
    }

    fn read(&self, path: &str) -> Vec<u8> {
        fs::read(self.0.path().join(path)).expect("fixture bytes")
    }

    fn run(&self, args: &[&str]) -> Output {
        let output = self.command(args).output().expect("CLI");
        for bytes in [&output.stdout, &output.stderr] {
            assert!(!String::from_utf8_lossy(bytes).contains("secret-fixture-marker"));
            assert!(!String::from_utf8_lossy(bytes).contains("fixture-response"));
        }
        output
    }

    fn ok(&self, args: &[&str]) -> Value {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("JSON report")
    }

    fn sign(&self, signature: &str, revision: &str) -> Value {
        self.ok(&[
            "policy",
            "sign",
            "--policy",
            "policy.toml",
            "--private-key",
            "private",
            "--signature",
            signature,
            "--id",
            "edge",
            "--revision",
            revision,
        ])
    }
}

#[test]
fn signed_cli_management_check_and_diff_never_advance_revision() {
    let cli = Cli::new();
    let initial = cli.read("state/revisions.jsonl");
    let identity = cli.sign("policy.sig", "42");
    let key_id = identity["key_id"].as_str().expect("key id");
    assert_eq!(
        cli.ok(&[
            "policy",
            "public-key",
            "--private-key",
            "private",
            "--public-key",
            "public-copy"
        ])["key_id"],
        key_id
    );
    assert_eq!(cli.read("public"), cli.read("public-copy"));
    let verify = [
        "policy",
        "verify",
        "--policy",
        "policy.toml",
        "--signature",
        "policy.sig",
        "--trust",
        "trust",
        "--state",
        "state",
    ];
    assert_eq!(cli.ok(&verify)["verified_policy"], identity);
    let check = ["check", "-c", "config.toml", "--syntax-only", "--json"];
    assert_eq!(
        cli.ok(&[&check[..], SIGNED].concat())["aegis_guard"]["verified"],
        identity
    );
    let diff = ["config", "diff", "config.toml", "config.toml", "--json"];
    let after = cli.ok(&[&diff[..], SIGNED].concat());
    assert_eq!(after["aegis_guard"]["after"]["verified"], identity);
    assert_eq!(cli.read("state/revisions.jsonl"), initial);

    let incomplete = cli.run(&[
        "check",
        "-c",
        "config.toml",
        "--require-signed-policy",
        "--aegis-policy",
        "policy.toml",
    ]);
    assert_eq!(incomplete.status.code(), Some(2));
    assert!(
        cli.run(&["check", "-c", "config.toml", "--syntax-only"])
            .status
            .success()
    );
    assert!(
        cli.run(&[
            "check",
            "-c",
            "config.toml",
            "--syntax-only",
            "--aegis-policy",
            "policy.toml"
        ])
        .status
        .success()
    );

    let signature = cli.0.path().join("policy.sig");
    fs::rename(&signature, cli.0.path().join("saved.sig")).expect("remove signature");
    let missing = cli.run(&[&check[..], SIGNED].concat());
    assert!(!missing.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&missing.stdout).expect("JSON")["error"]["code"],
        "policy_signature_unreadable"
    );
    fs::rename(cli.0.path().join("saved.sig"), &signature).expect("restore signature");

    let revoke = cli.ok(&[
        "policy", "trust", "--trust", "trust", "revoke", "--key-id", key_id,
    ]);
    assert_eq!(revoke["revoked"], true);
    assert_eq!(
        cli.ok(&["policy", "trust", "--trust", "trust", "list"])["keys"][0]["revoked"],
        true
    );
    for command in [
        [&check[..], SIGNED].concat(),
        [&diff[..], SIGNED].concat(),
        [&["run", "-c", "config.toml"][..], SIGNED].concat(),
        verify.to_vec(),
    ] {
        let output = cli.run(&command);
        assert_eq!(output.status.code(), Some(1));
        let report = [output.stdout, output.stderr].concat();
        assert!(String::from_utf8_lossy(&report).contains("policy_signature_revoked_key"));
    }
    assert_eq!(cli.read("state/revisions.jsonl"), initial);
    cli.write("private", b"secret-fixture-marker");
    let invalid = cli.run(&[
        "policy",
        "sign",
        "--policy",
        "policy.toml",
        "--private-key",
        "private",
        "--signature",
        "invalid.sig",
        "--id",
        "edge",
        "--revision",
        "43",
    ]);
    assert_eq!(invalid.status.code(), Some(1));
    assert!(!cli.0.path().join("invalid.sig").exists());
}

fn nginx_fixture() -> Cli {
    let cli = Cli::new();
    cli.write(
        "policy.toml",
        b"version=1\nmode='strict'\n[[scopes]]\nhost='unlisted.test'\npath_exact='/private'\nrequired_auth='basic'\n",
    );
    cli.write(
        "nginx.conf",
        br"http { server {
            listen 127.0.0.1:18080 default_server;
            server_name fallback.test;
            location = /private {
                auth_basic fixture; auth_basic_user_file users; return 200 test;
            }
        } }",
    );
    cli
}

#[test]
fn signed_nginx_migration_gates_output_without_advancing_revision() {
    let cli = nginx_fixture();
    let identity = cli.sign("policy.sig", "42");
    let state = cli.read("state/revisions.jsonl");
    let generated = cli.ok(&signed_migration_args("candidate.toml"));
    assert_eq!(generated["aegis_guard"]["verified"], identity);
    let checked = cli.ok(&[
        &[
            "check",
            "--config",
            "candidate.toml",
            "--syntax-only",
            "--json",
        ][..],
        SIGNED,
    ]
    .concat());
    assert_eq!(checked["aegis_guard"], generated["aegis_guard"]);
    let candidate = cli.read("candidate.toml");
    let signature = cli.read("policy.sig");
    for destination in [
        "policy.sig",
        "state/unexpected.toml",
        "trust/unexpected.toml",
    ] {
        let conflict = cli.run(&signed_migration_args(destination));
        assert_eq!(conflict.status.code(), Some(1));
        let report: Value = serde_json::from_slice(&conflict.stdout).expect("conflict JSON");
        assert_eq!(report["error"], "migration_output_conflicts_with_input");
    }
    assert_eq!(cli.read("policy.sig"), signature);
    assert!(!cli.0.path().join("state/unexpected.toml").exists());
    assert!(!cli.0.path().join("trust/unexpected.toml").exists());

    let policy = cli.read("policy.toml");
    cli.write(
        "policy.toml",
        &[&policy[..], b"# changed after signing\n"].concat(),
    );
    let invalid = cli.run(&signed_migration_args("candidate.toml"));
    assert_eq!(invalid.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&invalid.stdout).expect("signature JSON");
    assert_eq!(report["status"], "error");
    assert!(
        report["error"]
            .as_str()
            .expect("signature error")
            .starts_with("policy_signature_")
    );
    assert_eq!(cli.read("candidate.toml"), candidate);

    cli.write("policy.toml", &policy);
    let raw = String::from_utf8(cli.read("nginx.conf")).expect("synthetic nginx source");
    cli.write(
        "nginx.conf",
        raw.replace(
            "server_name fallback.test;",
            "server_name fallback.test; root state;",
        )
        .as_bytes(),
    );
    let overlap = cli.run(&signed_migration_args("candidate.toml"));
    assert_eq!(overlap.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&overlap.stdout).expect("overlap JSON");
    assert_eq!(report["error"], "config_validation");
    assert_eq!(cli.read("candidate.toml"), candidate);

    cli.write(
        "nginx.conf",
        raw.replace("auth_basic fixture; auth_basic_user_file users; ", "")
            .as_bytes(),
    );
    let rejected = cli.run(&signed_migration_args("candidate.toml"));
    assert_eq!(rejected.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&rejected.stdout).expect("refusal JSON");
    assert_eq!(report["aegis_guard"]["verified"], identity);
    assert_eq!(report["aegis_guard"]["allowed"], false);
    assert_eq!(cli.read("candidate.toml"), candidate);
    assert_eq!(cli.read("state/revisions.jsonl"), state);
}

#[test]
fn signed_nginx_migration_preserves_signature_trust_and_revision_inputs() {
    let cli = nginx_fixture();
    cli.sign("policy.sig", "42");
    let inputs = [
        "nginx.conf",
        "policy.toml",
        "policy.sig",
        "trust/keys.jsonl",
        "state/revisions.jsonl",
    ];
    let original = inputs.map(|path| cli.read(path));
    for destination in inputs {
        assert_migration_error(&cli, destination, "migration_output_conflicts_with_input");
        for (path, bytes) in inputs.iter().zip(&original) {
            assert_eq!(
                &cli.read(path),
                bytes,
                "{path} changed targeting {destination}"
            );
        }
    }
}

fn signed_migration_args(destination: &str) -> Vec<&str> {
    [
        &["migrate", "nginx", "nginx.conf", "--json"][..],
        SIGNED,
        &["--output", destination],
    ]
    .concat()
}

fn assert_migration_error(cli: &Cli, destination: &str, code: &str) {
    let output = cli.run(&signed_migration_args(destination));
    assert_eq!(output.status.code(), Some(1), "{destination}");
    let report: Value = serde_json::from_slice(&output.stdout).expect("migration error JSON");
    assert_eq!(report["error"], code, "{destination}");
    assert_eq!(report["status"], "error");
}

#[test]
fn signed_nginx_migration_checks_missing_ancestors_without_creating_them() {
    let cli = nginx_fixture();
    let identity = cli.sign("policy.sig", "42");
    let inputs = [
        "nginx.conf",
        "policy.sig",
        "trust/keys.jsonl",
        "state/revisions.jsonl",
    ];
    let original = inputs.map(|path| cli.read(path));
    for dir in ["trust/existing", "state/existing/deep", "state-sibling"] {
        fs::create_dir_all(cli.0.path().join(dir)).expect("fixture directory");
    }
    let existing = "state/existing/deep/candidate.toml";
    cli.write(existing, b"secret-fixture-marker");
    for path in [
        existing,
        "trust/missing/deeper/candidate.toml",
        "trust/existing/missing/deeper/candidate.toml",
        "state/missing/deeper/candidate.toml",
        #[cfg(windows)]
        "StAtE/missing/deeper/candidate.toml",
    ] {
        assert_migration_error(&cli, path, "migration_output_conflicts_with_input");
    }
    assert_migration_error(
        &cli,
        "state-sibling/missing/deeper/candidate.toml",
        "migration_output_write_failed",
    );
    let sibling = "state-sibling/candidate.toml";
    assert_eq!(
        cli.ok(&signed_migration_args(sibling))["aegis_guard"]["verified"],
        identity
    );
    assert_ne!(cli.read(sibling), b"");
    assert_eq!(cli.read(existing), b"secret-fixture-marker");
    for dir in [
        "trust/missing",
        "trust/existing/missing",
        "state/missing",
        "state-sibling/missing",
    ] {
        assert!(
            !cli.0.path().join(dir).exists(),
            "unexpected directory {dir}"
        );
    }
    for (path, bytes) in inputs.iter().zip(&original) {
        assert_eq!(&cli.read(path), bytes, "{path} changed");
    }
}

#[cfg(unix)]
#[test]
fn signed_nginx_migration_checks_link_targets_and_replaced_names() {
    use std::os::unix::fs::symlink;

    let cli = nginx_fixture();
    cli.sign("policy.sig", "42");
    cli.write("outside.toml", b"secret-fixture-marker");
    let inputs = [
        "nginx.conf",
        "policy.sig",
        "state/revisions.jsonl",
        "outside.toml",
    ];
    let original = inputs.map(|path| cli.read(path));
    let links = [
        ("nginx.conf", "source-link"),
        ("policy.sig", "signature-link"),
        ("state/revisions.jsonl", "revision-link"),
        ("state", "state-link"),
        ("../outside.toml", "state/entry.toml"),
    ];
    for (target, name) in links {
        symlink(target, cli.0.path().join(name)).expect("fixture symlink");
    }
    for path in [
        "source-link",
        "signature-link",
        "revision-link",
        "state-link/uncreated/deep/candidate.toml",
        "state-link/entry.toml",
    ] {
        assert_migration_error(&cli, path, "migration_output_conflicts_with_input");
    }
    assert!(!cli.0.path().join("state/uncreated").exists());
    for (target, name) in links {
        assert_eq!(
            fs::read_link(cli.0.path().join(name)).expect("preserved symlink"),
            std::path::Path::new(target)
        );
    }
    for (path, bytes) in inputs.iter().zip(&original) {
        assert_eq!(&cli.read(path), bytes, "{path} changed");
    }
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn request(addr: SocketAddr) -> io::Result<String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(150))?;
    stream.set_read_timeout(Some(Duration::from_millis(250)))?;
    stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

fn serve(cli: &Cli, addr: SocketAddr) -> Running {
    let child = cli
        .command(&[&["run", "-c", "config.toml"][..], SIGNED].concat())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start CLI");
    let mut running = Running(child);
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        assert!(
            running.0.try_wait().expect("process status").is_none(),
            "process exited"
        );
        if request(addr).is_ok_and(|response| response.contains("fixture-response")) {
            return running;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(
        request(addr).is_ok_and(|response| response.contains("fixture-response")),
        "startup timed out"
    );
    running
}

#[test]
fn signed_cli_run_activation_advances_state_and_survives_restart() {
    let cli = Cli::new();
    let addr = TcpListener::bind("127.0.0.1:0")
        .expect("available port")
        .local_addr()
        .expect("address");
    cli.write(
        "config.toml",
        CONFIG.replace("127.0.0.1:0", &addr.to_string()).as_bytes(),
    );
    cli.sign("old.sig", "12");
    cli.sign("policy.sig", "13");
    let before = cli.read("state/revisions.jsonl");
    {
        let _running = serve(&cli, addr);
        assert_ne!(cli.read("state/revisions.jsonl"), before);
    }
    let committed = cli.read("state/revisions.jsonl");
    drop(serve(&cli, addr));
    assert_eq!(cli.read("state/revisions.jsonl"), committed);
    cli.write("policy.sig", &cli.read("old.sig"));
    let stale = cli.run(&[&["run", "-c", "config.toml"][..], SIGNED].concat());
    assert!(!stale.status.success());
    let diagnostics = [stale.stdout, stale.stderr].concat();
    assert!(String::from_utf8_lossy(&diagnostics).contains("policy_state_stale_revision"));
    assert_eq!(cli.read("state/revisions.jsonl"), committed);
}

#[test]
fn signed_cli_pkcs8_ed25519_import_and_public_export() {
    let cli = Cli::new();
    let seed = zeroize::Zeroizing::new(cli.read("private"));
    // PKCS#8 v1 with the RFC 8410 Ed25519 OID and a nested 32-byte seed.
    let mut der = zeroize::Zeroizing::new(
        hex::decode("302e020100300506032b657004220420").expect("DER prefix"),
    );
    der.extend_from_slice(&seed);
    cli.write("private", &der);
    cli.sign("pkcs8.sig", "1");
    cli.ok(&[
        "policy",
        "public-key",
        "--private-key",
        "private",
        "--public-key",
        "der.pub",
    ]);
    assert_eq!(cli.read("der.pub"), cli.read("public"));
    for wrong in [0x6e, 0xff] {
        // X25519 PKCS#8 and malformed ASN.1 both fail without echoing any bytes.
        der[11] = wrong;
        if wrong == 0xff {
            der[0] = wrong;
        }
        cli.write("private", &der);
        let output = cli.run(&[
            "policy",
            "public-key",
            "--private-key",
            "private",
            "--public-key",
            "rejected.pub",
        ]);
        assert!(!output.status.success());
        let json: Value = serde_json::from_slice(&output.stdout).expect("sanitized error");
        assert_eq!(json["error"]["code"], "policy_signing_invalid_private_key");
        assert!(json["error"]["verified"].is_null());
        assert!(!cli.0.path().join("rejected.pub").exists());
    }
}

#[test]
fn signed_cli_status_describes_active_policy() {
    let cli = Cli::new();
    let http = TcpListener::bind("127.0.0.1:0").expect("HTTP port");
    let admin = TcpListener::bind("127.0.0.1:0").expect("Admin port");
    let addr = http.local_addr().expect("address");
    let config = format!(
        "{}\n[admin]\ntype='loopback_token'\nbind='{}'\ntoken_file='admin.token'\n",
        CONFIG.replace("127.0.0.1:0", &addr.to_string()),
        admin.local_addr().expect("admin address")
    );
    cli.write("config.toml", config.as_bytes());
    let identity = cli.sign("policy.sig", "41");
    drop((http, admin));
    let _running = serve(&cli, addr);
    let output = cli.run(&["status", "--config", "config.toml"]);
    assert!(output.status.success());
    let status = String::from_utf8_lossy(&output.stdout);
    assert!(status.contains("signature verified id=edge revision=41"));
    assert!(status.contains(identity["key_id"].as_str().expect("public fingerprint")));
}
