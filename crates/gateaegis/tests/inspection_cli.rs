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
