//! End-to-end checks for the same exit statuses in CI and interactive use.

#![forbid(unsafe_code)]

use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::{Command, Output};

const GUARDED_CONFIG: &str = r#"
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
const POLICY: &str = "version = 1\nmode = 'enforce'\n[[scopes]]\nhost = '*'\npath_exact = '/status'\nrequired_auth = 'basic'";
const AUTH_LINE: &str = "auth_basic = {users = {alice = \"plain:sensitive-marker\"}}";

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
    let weak = GUARDED_CONFIG.replace(AUTH_LINE, "");
    fs::write(dir.0.join("old.toml"), GUARDED_CONFIG)?;
    fs::write(dir.0.join("new.toml"), weak)?;
    fs::write(
        dir.0.join("changed-auth.toml"),
        GUARDED_CONFIG.replace("plain:sensitive-marker", "plain:sensitive-marker-2"),
    )?;
    fs::write(dir.0.join("policy.toml"), POLICY)?;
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
        POLICY.replace("enforce", "observe"),
    )?;
    assert_eq!(run(&dir, &check, true)?.status.code(), Some(0));
    fs::write(dir.0.join("policy.toml"), "mode = 'sensitive-marker'")?;
    assert_eq!(run(&dir, &check, true)?.status.code(), Some(1));
    fs::remove_file(dir.0.join("policy.toml"))?;
    assert_eq!(run(&dir, &check, true)?.status.code(), Some(1));
    Ok(())
}

#[test]
fn bundled_aegis_example_passes_the_strict_cli_check() -> io::Result<()> {
    let dir =
        TestDir(std::env::temp_dir().join(format!("ga-aegis-example-{}", std::process::id())));
    fs::create_dir(&dir.0)?;
    fs::write(
        dir.0.join("example.toml"),
        include_str!("../../../examples/gateaegis.aegis-guard.toml"),
    )?;
    fs::write(
        dir.0.join("policy.toml"),
        include_str!("../../../examples/aegis-policy.toml"),
    )?;
    let out = run(
        &dir,
        &[
            "check",
            "-c",
            "example.toml",
            "--syntax-only",
            "--aegis-policy",
            "policy.toml",
        ],
        true,
    )?;
    assert_eq!(out.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report["aegis_guard"]["mode"], "strict");
    assert_eq!(report["aegis_guard"]["findings"], serde_json::json!([]));
    Ok(())
}

#[test]
fn aegis_full_check_and_start_gate_before_disk_preflight() -> io::Result<()> {
    let dir =
        TestDir(std::env::temp_dir().join(format!("ga-aegis-preflight-{}", std::process::id())));
    fs::create_dir(&dir.0)?;
    fs::write(dir.0.join("policy.toml"), POLICY)?;
    let missing_key = format!(
        "[server.audit_log]\npath = 'audit.jsonl'\nkey_file = 'sensitive-marker.key'\n{GUARDED_CONFIG}"
    );
    let args = [
        "check",
        "-c",
        "candidate.toml",
        "--aegis-policy",
        "policy.toml",
    ];
    fs::write(dir.0.join("candidate.toml"), GUARDED_CONFIG)?;
    assert_eq!(run(&dir, &args, true)?.status.code(), Some(0));
    fs::write(dir.0.join("candidate.toml"), &missing_key)?;
    for json in [false, true] {
        let failed = run(&dir, &args, json)?;
        assert_eq!(failed.status.code(), Some(1));
        if json {
            let report: serde_json::Value = serde_json::from_slice(&failed.stdout)?;
            assert_eq!(report["error"], "io");
        } else {
            assert!(
                String::from_utf8_lossy(&failed.stderr).contains("preflight check FAILED (io)")
            );
        }
    }
    fs::write(
        dir.0.join("candidate.toml"),
        missing_key.replace(AUTH_LINE, ""),
    )?;
    assert_eq!(run(&dir, &args, true)?.status.code(), Some(2));
    let start = run(
        &dir,
        &[
            "run",
            "-c",
            "candidate.toml",
            "--aegis-policy",
            "policy.toml",
        ],
        false,
    )?;
    assert_eq!(start.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&start.stdout).contains("aegis_policy_rejected"));
    Ok(())
}

#[test]
fn aegis_replay_and_policy_exit_status_precedence() -> io::Result<()> {
    let dir = TestDir(std::env::temp_dir().join(format!("ga-aegis-replay-{}", std::process::id())));
    fs::create_dir(&dir.0)?;
    let file = dir.0.join("next.toml");
    let replay = dir.0.join("traffic.jsonl");
    fs::write(dir.0.join("old.toml"), GUARDED_CONFIG)?;
    fs::write(dir.0.join("policy.toml"), POLICY)?;
    let args = [
        "config",
        "diff",
        "old.toml",
        "next.toml",
        "--aegis-policy",
        "policy.toml",
        "--replay",
        "traffic.jsonl",
        "--fail-on-expectation",
    ];
    fs::write(
        &replay,
        r#"{"host":"localhost","path":"/status?key=sensitive-marker","method":"GET","expect":{"route":"different"}}"#,
    )?;
    for json in [false, true] {
        fs::write(&file, GUARDED_CONFIG.replace(AUTH_LINE, ""))?;
        assert_eq!(run(&dir, &args, json)?.status.code(), Some(2));
        fs::write(&file, GUARDED_CONFIG)?;
        assert_eq!(run(&dir, &args, json)?.status.code(), Some(1));
    }
    fs::write(
        &replay,
        r#"{"host":"localhost","path":"/status?key=sensitive-marker","method":"GET","expect":{"route":"status"}}"#,
    )?;
    fs::write(&file, GUARDED_CONFIG.replace(AUTH_LINE, &format!(
        "{AUTH_LINE}\nrewrites = [{{pattern = '^/elsewhere$', replacement = '/status', flag = 'last'}}]"
    )))?;
    let output = run(&dir, &args, true)?;
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("internal_route_transition"));
    fs::write(
        dir.0.join("policy.toml"),
        POLICY.replace("enforce", "strict"),
    )?;
    assert_eq!(run(&dir, &args, true)?.status.code(), Some(2));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::expect_used)]
async fn aegis_cli_reload_reports_policy_refusal_and_retains_generation() -> io::Result<()> {
    use gateaegis_core::{AdminClient, Config, ServerBuilder, aegis_guard::AegisPolicy};
    use gateaegis_platform::AdminEndpoint;

    let dir = TestDir(std::env::temp_dir().join(format!("ga-aegis-reload-{}", std::process::id())));
    fs::create_dir(&dir.0)?;
    let token_file = dir.0.join("token");
    let config = format!(
        "[admin]\ntype = 'loopback_token'\nbind = '127.0.0.1:0'\ntoken_file = '{}'\n{GUARDED_CONFIG}",
        token_file.display()
    );
    let startup_path = dir.0.join("startup.toml");
    fs::write(&startup_path, &config)?;
    let handle = ServerBuilder::new(Config::from_toml_str(&config).expect("server config"))
        .with_config_path(&startup_path)
        .with_aegis_policy(AegisPolicy::from_toml_str(POLICY).expect("policy"))
        .build()
        .expect("server")
        .start()
        .await
        .expect("start");
    let bind = handle
        .bound_admin()
        .and_then(|info| info.local_addr)
        .expect("admin address");
    fs::write(
        dir.0.join("client.toml"),
        format!(
            "[admin]\ntype = 'loopback_token'\nbind = '{bind}'\ntoken_file = '{}'\n",
            token_file.display()
        ),
    )?;
    let admin =
        AdminClient::new(AdminEndpoint::LoopbackToken { bind, token_file }).expect("client");
    let args = ["reload", "-c", "client.toml"];
    fs::write(&startup_path, config.replace(AUTH_LINE, ""))?;
    assert_eq!(run(&dir, &args, false)?.status.code(), Some(2));
    assert_eq!(admin.healthz().await.expect("health").generation, 1);
    fs::write(&startup_path, "invalid = [ 'sensitive-marker'")?;
    assert_eq!(run(&dir, &args, false)?.status.code(), Some(1));
    assert_eq!(admin.healthz().await.expect("health").generation, 1);
    fs::write(
        &startup_path,
        config.replace("body = \"sensitive-marker\"", "body = \"updated\""),
    )?;
    assert_eq!(run(&dir, &args, false)?.status.code(), Some(0));
    assert_eq!(admin.healthz().await.expect("health").generation, 2);
    handle.shutdown_gracefully().await.expect("shutdown");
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
