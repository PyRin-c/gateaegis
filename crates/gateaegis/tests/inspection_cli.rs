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
fn check_rejects_wildcard_and_specific_tcp_listeners_on_the_same_fixed_port() -> io::Result<()> {
    let dir = TestDir(std::env::temp_dir().join(format!("ga-tcp-overlap-{}", std::process::id())));
    fs::create_dir(&dir.0)?;
    let config = r#"
[[listeners]]
id = "all"
bind = "0.0.0.0:8080"
protocol = "http"
[[listeners]]
id = "loopback"
bind = "127.0.0.1:8080"
protocol = "http"
"#;
    let args = ["check", "--syntax-only", "--config", "target.toml"];
    fs::write(dir.0.join("target.toml"), config)?;
    let output = run(&dir, &args, false)?;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("overlapping TCP listener binds"));

    fs::write(dir.0.join("target.toml"), config.replace(":8080", ":0"))?;
    assert_eq!(run(&dir, &args, false)?.status.code(), Some(0));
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
        r#"http { server { listen 8080; server_name localhost; root html; location = /healthz { return 200 "ok"; } } }"#,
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
fn strict_nginx_preserves_destinations_and_validates_serialized_routes() -> io::Result<()> {
    let dir = TestDir(std::env::temp_dir().join(format!("ga-nginx-strict-{}", std::process::id())));
    fs::create_dir(&dir.0)?;
    let migrate = [
        "migrate",
        "nginx",
        "--strict",
        "nginx.conf",
        "-o",
        "target.toml",
    ];
    let target = dir.0.join("target.toml");
    let original = b"# existing configuration\r\n";
    for (source, diagnostic) in [
        (
            "server {\n  location @backend { return 200 ok; }\n}",
            "line 2: `location`",
        ),
        (
            "server {\n  server_name ~^api; return 200 ok;\n}",
            "line 2: `server_name`",
        ),
        (
            "server { listen 443 ssl; ssl_certificate site.pem; ssl_certificate_key site.key;\n  server_name _; return 200 ok;\n}",
            "line 2: `server_name`",
        ),
        (
            "server {\n  location = relative { return 200 ok; }\n}",
            "line 2: `location`",
        ),
        (
            "server {\n  index index.html $dynamic; root html;\n}",
            "line 2: `index`",
        ),
        (
            "server {\n  return 200 \"$unsupported_variable\";\n}",
            "$unsupported_variable",
        ),
        (
            "http {\n  limit_req_zone $host zone=edge:1m rate=6r/m;\n  server { location / { limit_req zone=edge burst=10 nodelay; return 200 ok; } }\n}",
            "burst=10 nodelay",
        ),
    ] {
        fs::write(dir.0.join("nginx.conf"), source)?;
        let first = run(&dir, &migrate, false)?;
        assert!(!first.status.success(), "{source}");
        assert!(!target.exists(), "{source}");
        let stderr = String::from_utf8_lossy(&first.stderr);
        assert!(
            stderr.contains("[MANUAL]") && stderr.contains(diagnostic),
            "{stderr}"
        );
        fs::write(&target, original)?;
        assert!(!run(&dir, &migrate, false)?.status.success(), "{source}");
        assert_eq!(fs::read(&target)?, original);
        fs::remove_file(&target)?;
    }

    for source in [
        "server { listen 127.0.0.1:8181; return https://app.test/next; }",
        "stream { upstream pool { server 127.0.0.1:8182; } server { listen 127.0.0.1:8181; proxy_pass pool; } }",
    ] {
        fs::write(dir.0.join("nginx.conf"), source)?;
        let result = run(&dir, &migrate, false)?;
        assert!(result.status.success(), "{source}: {:?}", result.stderr);
        let check = run(
            &dir,
            &["check", "--syntax-only", "--config", "target.toml"],
            false,
        )?;
        assert!(check.status.success(), "{source}: {:?}", check.stderr);
    }
    Ok(())
}

#[test]
fn verify_nginx_reports_source_diagnostics_when_generated_config_cannot_replay() -> io::Result<()> {
    let dir = TestDir(std::env::temp_dir().join(format!("ga-nginx-verify-{}", std::process::id())));
    fs::create_dir(&dir.0)?;
    fs::write(
        dir.0.join("nginx.conf"),
        "server {\n location = relative { return 200 ok; }\n}",
    )?;
    fs::write(
        dir.0.join("traffic.jsonl"),
        r#"{"host":"app.test","path":"/","method":"GET","expect":{"route":"route_0"}}"#,
    )?;
    let verify = Command::new(env!("CARGO_BIN_EXE_gateaegis"))
        .current_dir(&dir.0)
        .args([
            "migrate",
            "verify-nginx",
            "nginx.conf",
            "--replay",
            "traffic.jsonl",
            "--json",
        ])
        .output()?;
    assert!(!verify.status.success());
    assert_eq!(verify.stdout, [] as [u8; 0]);
    let diagnostics = String::from_utf8_lossy(&verify.stderr);
    assert!(diagnostics.contains("line 1 [ManualActionRequired] `server`"));
    assert!(diagnostics.contains("line 2 [ManualActionRequired] `location`"));
    assert!(diagnostics.contains("verification FAILED during replay"));

    Ok(())
}

#[test]
fn strict_nginx_requires_an_explicit_document_root_before_writing() -> io::Result<()> {
    let dir = TestDir(std::env::temp_dir().join(format!("ga-nginx-root-{}", std::process::id())));
    fs::create_dir_all(dir.0.join("html"))?;
    fs::write(dir.0.join("html/page.html"), "installed file")?;
    let args = [
        "migrate",
        "nginx",
        "--strict",
        "nginx.conf",
        "-o",
        "target.toml",
    ];
    let destination = dir.0.join("target.toml");
    for (source, directive) in [
        (
            "server {\n  location / { }\n  location = /health { return 200 healthy; }\n}",
            "line 2: `location`",
        ),
        (
            "server {\n  location = /health { return 200 healthy; }\n}",
            "line 1: `server`",
        ),
    ] {
        fs::write(dir.0.join("nginx.conf"), source)?;
        let absent = run(&dir, &args, false)?;
        assert!(!absent.status.success() && !destination.exists());
        let stderr = String::from_utf8_lossy(&absent.stderr);
        assert!(
            stderr.contains(&format!("[MANUAL] {directive}")) && stderr.contains("explicit root"),
            "{stderr}"
        );
        fs::write(&destination, b"keep me\r\n")?;
        assert!(!run(&dir, &args, false)?.status.success());
        assert_eq!(fs::read(&destination)?, b"keep me\r\n");
        fs::remove_file(&destination)?;
    }
    for source in [
        "server { root html; location / { } }",
        "server { return 200 stopped; location / { } }",
    ] {
        fs::write(dir.0.join("nginx.conf"), source)?;
        let success = run(&dir, &args, false)?;
        assert!(success.status.success(), "{success:?}");
        assert!(
            run(&dir, &["check", "--config", "target.toml"], false)?
                .status
                .success()
        );
    }
    Ok(())
}

const REJECTED_TRAFFIC_EXPRESSIONS: &[(&str, &str, &str, &str)] = &[
    (
        "map $date_local $zone { default $date_local; }",
        "",
        "line 2: `map`",
        "map input",
    ),
    (
        "map prefix-${geoip_country_code} $zone { default JP; }",
        "",
        "line 2: `map`",
        "$geoip_country_code",
    ),
    (
        "map $host $zone {\ndefault ${host}-$missing;\n}",
        "",
        "line 2: `map`",
        "map default value (line 3)",
    ),
    (
        "map $host $zone {\nlocalhost ${host}-$missing;\n}",
        "",
        "line 2: `map`",
        "map entry value (line 3)",
    ),
    (
        "map $host $zone {\n~^(.+)$ $1-tail;\n}",
        "",
        "line 2: `map`",
        "capture",
    ),
    (
        "map $host $zone {\ndefault '${host}-$';\n}",
        "",
        "line 2: `map`",
        "malformed variable",
    ),
    (
        "map ${second} $first { default none; }\nmap $host $second { default yes; }",
        "",
        "line 2: `map`",
        "not available",
    ),
    (
        "split_clients $host $bucket { * stable; }\nmap $bucket $choice { default none; }",
        "",
        "line 3: `map`",
        "not available",
    ),
    (
        "geo $http_x_client_ip $zone { default anywhere; }",
        "",
        "line 2: `geo`",
        "trusted-proxy checks",
    ),
    (
        "map $host $zone {\nvolatile;\ndefault anywhere;\n}",
        "",
        "line 2: `map`",
        "`volatile` (line 3)",
    ),
    (
        "geo $zone {\nvolatile;\ndefault anywhere;\n}",
        "",
        "line 2: `geo`",
        "`volatile` (line 3)",
    ),
    (
        "map $host $zone {\nhostnames;\n~^test$ matched;\n}",
        "",
        "line 2: `map`",
        "`~^test$` (line 4)",
    ),
    (
        "map $host $zone {\n~^test$ matched;\nhostnames;\n}",
        "",
        "line 2: `map`",
        "`~^test$` (line 3)",
    ),
    (
        "# no tables",
        "sub_filter 'text-${host}' replacement;",
        "line 5: `sub_filter`",
        "dynamic search pattern",
    ),
    (
        "# no tables",
        "sub_filter before 'prefix-$host-${date_gmt}';",
        "line 5: `sub_filter`",
        "$date_gmt",
    ),
];

#[test]
fn strict_nginx_guards_traffic_expressions_and_destination_files() -> io::Result<()> {
    let dir =
        TestDir(std::env::temp_dir().join(format!("ga-nginx-traffic-{}", std::process::id())));
    fs::create_dir(&dir.0)?;
    for &(table, rule, site, reason) in REJECTED_TRAFFIC_EXPRESSIONS {
        for mixed in [false, true] {
            let control = if mixed {
                "server { server_name control.test; location / { return 200 preserved; } }\n"
            } else {
                ""
            };
            let source = format!(
                "http {{\n{table}\nserver {{ root html;\nlocation / {{\n{rule}\n}}\n}}\n{control}}}"
            );
            let draft_toml = check_migration_rejection(&dir, &source, site, reason)?;
            if mixed {
                assert!(
                    draft_toml.contains("control.test") && draft_toml.contains("preserved"),
                    "{source}"
                );
            }
        }
    }
    Ok(())
}

fn check_migration_rejection(
    dir: &TestDir,
    source: &str,
    site: &str,
    reason: &str,
) -> io::Result<String> {
    let strict = [
        "migrate",
        "nginx",
        "nginx.conf",
        "-o",
        "strict.toml",
        "--strict",
    ];
    let normal = ["migrate", "nginx", "nginx.conf", "-o", "draft.toml"];
    let destination = dir.0.join("strict.toml");
    fs::write(dir.0.join("nginx.conf"), source)?;
    let draft = run(dir, &normal, false)?;
    let new = run(dir, &strict, false)?;
    assert!(
        draft.status.success() && !new.status.success(),
        "{source}: {draft:?} {new:?}"
    );
    assert!(!destination.exists(), "{source}");
    fs::write(&destination, b"preserve existing bytes\r\n")?;
    let existing = run(dir, &strict, false)?;
    assert!(!existing.status.success(), "{source}: {existing:?}");
    assert_eq!(fs::read(&destination)?, b"preserve existing bytes\r\n");
    fs::remove_file(&destination)?;
    let diagnostic = format!("[MANUAL] {site}");
    for output in [draft, new, existing] {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr
                .lines()
                .any(|line| line.contains(&diagnostic) && line.contains(reason)),
            "{source}: {stderr}"
        );
    }
    let path = dir.0.join("draft.toml");
    let draft_toml = fs::read_to_string(&path)?;
    fs::remove_file(path)?;
    Ok(draft_toml)
}

const AUDIT_MIGRATION_REJECTIONS: &[(&str, &str, &str)] = &[
    (
        "stream { server { listen 127.0.0.1:8080 ssl; ssl_certificate site.pem; ssl_certificate_key site.key;\nssl_verify_client on; proxy_pass 127.0.0.1:9000; } }",
        "line 2: `ssl_verify_client`",
        "not mapped automatically",
    ),
    (
        "stream { server { listen 127.0.0.1:8080;\nproxy_ssl on; proxy_pass 127.0.0.1:9000; } }",
        "line 2: `proxy_ssl`",
        "not mapped automatically",
    ),
    (
        "stream { server { listen 127.0.0.1:8080 udp;\nproxy_responses 1; proxy_pass 127.0.0.1:9000; } }",
        "line 2: `proxy_responses`",
        "not mapped automatically",
    ),
    (
        "stream { upstream pool { server 127.0.0.1:9000;\nzone backend 64k; } server { listen 127.0.0.1:8080; proxy_pass pool; } }",
        "line 2: `zone`",
        "not mapped automatically",
    ),
    (
        "stream { upstream pool { server 127.0.0.1:9000;\nhash $remote_addr consistent; } server { listen 127.0.0.1:8080; proxy_pass pool; } }",
        "line 2: `hash`",
        "not equivalent",
    ),
    (
        "stream { upstream pool {\nserver 127.0.0.1:9000 max_fails=4; } server { listen 127.0.0.1:8080; proxy_pass pool; } }",
        "line 2: `server`",
        "max_fails=4",
    ),
    (
        "stream { server {\nlisten unix:/tmp/listener.sock; proxy_pass 127.0.0.1:9000; } }",
        "line 2: `listen`",
        "unrecognized stream",
    ),
    (
        "server { listen 127.0.0.1:8443 ssl; server_name app.test; ssl_certificate first.pem; ssl_certificate_key first.key;\nssl_certificate second.pem; ssl_certificate_key second.key; return 200 ok; }",
        "line 2: `ssl_certificate`",
        "only one literal certificate and key pair",
    ),
    (
        "server { root html;\nrewrite ^/legacy/(.*)$ /current/$1 last; location /legacy/ { deny all; return 200 old; } location /current/ { return 200 ok; } }",
        "line 2: `rewrite`",
        "before location selection and authorization",
    ),
    (
        "server { root html;\nrewrite ^/legacy/(.*)$ /current/$1 break; location /current/ { return 200 ok; } }",
        "line 2: `rewrite`",
        "before location selection and authorization",
    ),
    (
        "server { root html; location /assets/ {\nrewrite ^/assets/current/(.*)$ /public/$1 break; return 404; } }",
        "line 2: `rewrite`",
        "skips the following return",
    ),
    (
        "server { listen 38080; server_name global.test; return 200 ok; }\nserver { listen 127.0.0.1:38080; server_name local.test; return 200 ok; }",
        "line 2: `listen`",
        "overlapping TCP listener binds",
    ),
    (
        "server { listen [::1]:38080; server_name local.test; return 200 ok; }\nserver { listen [::]:38080; server_name global.test; return 200 ok; }",
        "line 2: `listen`",
        "overlapping TCP listener binds",
    ),
    (
        "server { root html; location / {\nfastcgi_param SCRIPT_FILENAME /app/index.php; fastcgi_pass 127.0.0.1:9000; } }",
        "line 2: `fastcgi_param`",
        "not preserved by the synthesized CGI parameters",
    ),
    (
        "server { root html; location / {\nfastcgi_param HTTPS on; fastcgi_pass 127.0.0.1:9000; } }",
        "line 2: `fastcgi_param`",
        "not preserved by the synthesized CGI parameters",
    ),
    (
        "http {\nsplit_clients $arg_id $variant { 50% canary; * stable; }\nserver { return 200 ok; } }",
        "line 2: `split_clients`",
        "unsupported or undefined variable `$arg_id`",
    ),
    (
        "http {\nsplit_clients $host $variant { 50% canary; * stable; }\nserver { return 200 ok; } }",
        "line 2: `split_clients`",
        "MurmurHash2",
    ),
    (
        "http { map $host $variant { default stable; } server { location / {\nproxy_set_header X-Variant $variant; proxy_pass http://127.0.0.1:8081; } } }",
        "line 2: `proxy_set_header`",
        "$variant",
    ),
];

#[test]
fn strict_nginx_guards_untranslatable_audit_cases_and_preserves_output() -> io::Result<()> {
    let dir = TestDir(
        std::env::temp_dir().join(format!("ga-nginx-audit-negative-{}", std::process::id())),
    );
    fs::create_dir(&dir.0)?;
    for &(source, site, reason) in AUDIT_MIGRATION_REJECTIONS {
        let draft = check_migration_rejection(&dir, source, site, reason)?;
        if source.contains("second.pem") {
            assert!(draft.contains("first.pem"));
            assert!(!draft.contains("second.pem"));
        }
    }
    Ok(())
}

#[test]
fn strict_nginx_keeps_supported_audit_controls() -> io::Result<()> {
    let dir = TestDir(
        std::env::temp_dir().join(format!("ga-nginx-audit-positive-{}", std::process::id())),
    );
    fs::create_dir(&dir.0)?;
    for (source, expected) in [
        (
            "stream { upstream pool { server 127.0.0.1:9000 weight=2; } server { listen 127.0.0.1:8080; proxy_pass pool; proxy_connect_timeout 5s; } }",
            "connect_timeout_ms = 5000",
        ),
        (
            "stream { server { listen 127.0.0.1:8080; proxy_pass 127.0.0.1:9000; proxy_protocol on; } }",
            "proxy_protocol = \"v1\"",
        ),
        (
            "server { listen 127.0.0.1:8443 ssl; server_name app.test; ssl_certificate site.pem; ssl_certificate_key site.key; return 200 ok; }",
            "site.pem",
        ),
        (
            "server { root html; location /assets/ { rewrite ^/assets/(.*)$ /public/$1 break; } }",
            "break",
        ),
        (
            "server { root html; location = /old { rewrite ^ /new last; return 404; } location = /new { return 200 ok; } }",
            "last",
        ),
        (
            "server { root html; location / { fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; fastcgi_param HTTPS $https if_not_empty; fastcgi_param REQUEST_METHOD $request_method; fastcgi_pass 127.0.0.1:9000; } }",
            "fast_cgi",
        ),
        (
            "http { split_clients $host $variant { * stable; } server { return 200 ok; } }",
            "stable",
        ),
        (
            "server { listen 127.0.0.1:38080; server_name a.test; return 200 a; } server { listen 127.0.0.2:38080; server_name b.test; return 200 b; }",
            "127.0.0.2:38080",
        ),
    ] {
        let output = dir.0.join("target.toml");
        fs::write(dir.0.join("nginx.conf"), source)?;
        let strict = run(
            &dir,
            &[
                "migrate",
                "nginx",
                "nginx.conf",
                "--strict",
                "-o",
                "target.toml",
            ],
            false,
        )?;
        assert!(strict.status.success(), "{source}: {strict:?}");
        let draft = fs::read_to_string(output)?;
        assert!(
            draft.contains(expected),
            "{source}: expected {expected:?} in {draft}"
        );
    }
    Ok(())
}

#[test]
fn strict_nginx_reports_untranslatable_http_policies_without_writing() -> io::Result<()> {
    let dir =
        TestDir(std::env::temp_dir().join(format!("ga-nginx-http-policy-{}", std::process::id())));
    fs::create_dir_all(&dir.0)?;
    let args = [
        "migrate",
        "nginx",
        "--strict",
        "nginx.conf",
        "-o",
        "target.toml",
    ];
    let out = dir.0.join("target.toml");
    for (directive, name) in [
        ("client_max_body_size 0;", "client_max_body_size"),
        ("client_max_body_size 1mb;", "client_max_body_size"),
        ("client_max_body_size $size;", "client_max_body_size"),
        (
            "client_max_body_size 18446744073709551615g;",
            "client_max_body_size",
        ),
        ("types { include /etc/nginx/mime.types; }", "include"),
        ("default_type $custom;", "default_type"),
        ("gzip_static always;", "gzip_static"),
        ("gzip on;", "gzip"),
        ("proxy_read_timeout 2s;", "proxy_read_timeout"),
        ("proxy_request_buffering off;", "proxy_request_buffering"),
    ] {
        fs::write(
            dir.0.join("nginx.conf"),
            format!(
                "server {{\n    {directive}\n    location / {{ proxy_pass http://127.0.0.1:8080; }}\n}}"
            ),
        )?;
        let first = run(&dir, &args, false)?;
        assert!(!first.status.success() && !out.exists(), "{first:?}");
        assert!(
            String::from_utf8_lossy(&first.stderr).contains(&format!("[MANUAL] line 2: `{name}`")),
            "{first:?}"
        );
        fs::write(&out, b"existing output\r\n")?;
        assert!(!run(&dir, &args, false)?.status.success());
        assert_eq!(fs::read(&out)?, b"existing output\r\n");
        fs::remove_file(&out)?;
    }

    fs::create_dir(dir.0.join("html"))?;
    fs::write(
        dir.0.join("nginx.conf"),
        "http { client_max_body_size 16m; types { image/svg+xml svg; } gzip_static on; server { root html; default_type 'text/plain; charset=iso-8859-1'; location /raw/ { types { } gzip_static off; } } }",
    )?;
    let positive = run(&dir, &args, false)?;
    assert!(positive.status.success(), "{positive:?}");
    assert!(fs::read_to_string(&out)?.contains("text/plain; charset=iso-8859-1"));
    assert!(
        run(&dir, &["check", "--config", "target.toml"], false)?
            .status
            .success()
    );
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
