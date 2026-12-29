//! End-to-end checks for the same exit statuses in CI and interactive use.

#![forbid(unsafe_code)]

use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::{Command, Output};

struct TestDir(PathBuf);
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(dir: &TestDir, args: &[&str], json: bool) -> io::Result<Output> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gateaegis"));
    command.current_dir(&dir.0).args(args);
    if json {
        command.arg("--json");
    }
    let output = command.output()?;
    for stream in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains("sensitive-marker"));
    }
    if json {
        let report = serde_json::from_slice::<serde_json::Value>(&output.stdout)?;
        assert!(report.is_object());
    }
    Ok(output)
}

#[test]
fn aegis_check_and_diff_gate_cli_without_exposing_configuration_values() -> io::Result<()> {
    let dir =
        TestDir(std::env::temp_dir().join(format!("ga-policy-inspection-{}", std::process::id())));
    fs::create_dir(&dir.0)?;
    let config = r#"
[[listeners]]
id = "plain"
bind = "127.0.0.1:0"
protocol = "http"
[[routes]]
id = "status"
listener = "plain"
host = "*"
path_exact = "/status"
auth_basic = {users = {alice = "plain:sensitive-marker"}}
action = {type = "fixed_response", status = 200, body = "sensitive-marker"}
"#;
    let weak = config
        .lines()
        .filter(|line| !line.starts_with("auth_basic"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(dir.0.join("old.toml"), config)?;
    fs::write(dir.0.join("new.toml"), weak)?;
    fs::write(
        dir.0.join("changed-auth.toml"),
        config.replace("plain:sensitive-marker", "plain:sensitive-marker-2"),
    )?;
    let policy = "version = 1\nmode = 'enforce'\n[[scopes]]\nhost = '*'\npath_exact = '/status'\nrequired_auth = 'basic'";
    fs::write(dir.0.join("policy.toml"), policy)?;
    let check = [
        "check",
        "-c",
        "new.toml",
        "--syntax-only",
        "--aegis-policy",
        "policy.toml",
    ];
    let diff = [
        "config",
        "diff",
        "old.toml",
        "new.toml",
        "--aegis-policy",
        "policy.toml",
    ];
    let changed_auth = [
        "config",
        "diff",
        "old.toml",
        "changed-auth.toml",
        "--aegis-policy",
        "policy.toml",
    ];
    let start = ["run", "-c", "new.toml", "--aegis-policy", "policy.toml"];
    assert_eq!(run(&dir, &start, false)?.status.code(), Some(2));
    for json in [false, true] {
        assert_eq!(run(&dir, &check[..4], json)?.status.code(), Some(0));
        assert_eq!(run(&dir, &changed_auth, json)?.status.code(), Some(0));
        for args in [&check[..], &diff[..]] {
            let output = run(&dir, args, json)?;
            assert_eq!(output.status.code(), Some(2));
            let report = String::from_utf8_lossy(&output.stdout);
            assert!(report.contains("route_authentication_required"));
            if args[0] == "config" {
                assert!(report.contains("introduced"));
            }
        }
    }
    fs::write(
        dir.0.join("policy.toml"),
        policy.replace("enforce", "observe"),
    )?;
    assert_eq!(run(&dir, &check, true)?.status.code(), Some(0));
    fs::write(dir.0.join("policy.toml"), "mode = 'sensitive-marker'")?;
    assert_eq!(run(&dir, &check, true)?.status.code(), Some(1));
    fs::remove_file(dir.0.join("policy.toml"))?;
    assert_eq!(run(&dir, &check, true)?.status.code(), Some(1));
    Ok(())
}

#[test]
fn replay_gates_exit_status_and_omits_query_and_body() -> io::Result<()> {
    let dir = TestDir(std::env::temp_dir().join(format!("ga-inspection-{}", std::process::id())));
    fs::create_dir(&dir.0)?;
    let config = r#"
[[listeners]]
id = "plain"
bind = "127.0.0.1:8080"
protocol = "http"

[[routes]]
id = "status"
listener = "plain"
host = "*"
path_exact = "/healthz"
[routes.action]
type = "fixed_response"
status = 200
body = "sensitive-marker"
content_type = "text/plain"
"#;
    fs::write(dir.0.join("old.toml"), config)?;
    fs::write(dir.0.join("new.toml"), config.replace("marker", "marker2"))?;
    fs::write(
        dir.0.join("nginx.conf"),
        r#"http { server { listen 8080; server_name localhost; location = /healthz { return 200 "ok"; } } }"#,
    )?;
    let diff = [
        "config",
        "diff",
        "old.toml",
        "new.toml",
        "--replay",
        "traffic.jsonl",
        "--fail-on-expectation",
    ];
    let verify = [
        "migrate",
        "verify-nginx",
        "nginx.conf",
        "--config",
        "new.toml",
        "--replay",
        "traffic.jsonl",
    ];
    for (route, expected) in [("status", true), ("missing", false)] {
        let case = serde_json::json!({
            "host":"localhost",
            "path":"/healthz?key=sensitive-marker",
            "method":"GET",
            "expect":{"route": route}
        });
        fs::write(dir.0.join("traffic.jsonl"), case.to_string())?;
        for json in [false, true] {
            assert!(run(&dir, &diff[..6], json)?.status.success());
            for args in [&diff[..], &verify[..]] {
                let output = run(&dir, args, json)?;
                assert_eq!(output.status.success(), expected, "{args:?} {output:?}");
            }
        }
    }
    Ok(())
}

#[test]
fn tls_commands_report_missing_material_without_disclosing_paths() -> io::Result<()> {
    let dir = TestDir(std::env::temp_dir().join(format!("ga-pqc-{}", std::process::id())));
    fs::create_dir(&dir.0)?;
    fs::write(
        dir.0.join("edge.toml"),
        r#"
[[listeners]]
id="local"
bind="127.0.0.1:8080"
protocol="http"
[tls_profiles.origin]
policy="pqc_strict"
[[upstreams]]
id="origin"
scheme="https"
sni_server_name="origin.example.test"
tls_profile="origin"
trust_bundle="sensitive-marker.pem"
endpoints=[{addr="192.0.2.1:443"}]
"#,
    )?;
    for mode in [
        "readiness",
        "inventory",
        "migration-plan",
        "compliance-report",
    ] {
        let output = run(&dir, &["tls", mode, "--config", "edge.toml"], true)?;
        let report = serde_json::from_slice::<serde_json::Value>(&output.stdout)?;
        assert_eq!(output.status.success(), mode == "inventory");
        assert_eq!(report["status"], "not_ready");
        assert_eq!(report["mode"], mode.replace('-', "_"));
    }
    Ok(())
}
