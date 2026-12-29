//! Migration security CLI decisions and reports use only synthetic input.

#![allow(clippy::expect_used)]

use std::fs;
use std::io;
use std::path::Path;
use std::process::{Command, Output};

use gateaegis_core::config::{Config, RouteAction};
use serde_json::Value;

const MARKER: &str = "fixture-sensitive-4741";
const SOURCE: &str = r#"
http {
    server {
        listen 127.0.0.1:18443 default_server;
        server_name api.example.test;
        location /private {
            return 200 "fixture-sensitive-4741";
        }
    }
}
"#;

fn migrate(dir: &Path, args: &[&str]) -> io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_gateaegis"))
        .current_dir(dir)
        .args(["migrate", "nginx", "nginx.conf"])
        .args(args)
        .output()
}

fn read_report(output: &Output) -> Value {
    assert_redacted(output);
    serde_json::from_slice(&output.stdout).expect("structured migration report")
}

fn assert_redacted(output: &Output) {
    for text in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(text).contains(MARKER));
    }
}

fn write_policy(dir: &Path, mode: &str) -> io::Result<()> {
    fs::write(
        dir.join("policy.toml"),
        format!(
            "version = 1\nmode = '{mode}'\n[[scopes]]\nhost = 'api.example.test'\npath_prefix = '/private'\nrequired_auth = 'basic'"
        ),
    )
}

#[test]
fn nginx_security_cli_policy_modes_and_atomic_output() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let input = path.join("nginx.conf");
    let output = path.join("candidate.toml");
    let args = [
        "--aegis-policy",
        "policy.toml",
        "--output",
        "candidate.toml",
        "--json",
    ];
    fs::write(&input, SOURCE)?;
    write_policy(path, "enforce")?;
    let rejected = migrate(path, &args)?;
    assert_eq!(rejected.status.code(), Some(2));
    assert!(!output.exists());
    let report = read_report(&rejected);
    assert_eq!(report["status"], "rejected");
    assert_eq!(report["aegis_guard"]["allowed"], false);
    assert_eq!(
        report["aegis_guard"]["findings"][0]["code"],
        "route_authentication_required"
    );

    fs::write(&output, b"older configuration")?;
    write_policy(path, "observe")?;
    let observed = migrate(path, &args)?;
    assert!(observed.status.success());
    let report = read_report(&observed);
    assert_eq!(report["aegis_guard"]["mode"], "observe");
    assert_eq!(report["aegis_guard"]["allowed"], true);
    assert_eq!(report["aegis_guard"]["findings"][0]["kind"], "violation");
    assert!(fs::read_to_string(&output)?.contains(MARKER));
    assert_eq!(
        report["nginx_unknowns"][0]["code"],
        "nginx_default_server_selection"
    );

    let candidate = SOURCE.replace(
        "location /private {",
        &format!(
            "location /private {{ auth_basic '{MARKER}'; auth_basic_user_file {MARKER}.users;"
        ),
    );
    fs::write(&input, &candidate)?;
    write_policy(path, "strict")?;
    assert!(migrate(path, &args)?.status.success());
    let previous = fs::read(&output)?;

    let regex = candidate.replace("location /private {", &format!("location ~ ^/private/[0-9]+$ {{ auth_basic fixture; auth_basic_user_file {MARKER}.users; return 200 ok; }} location /private {{"));
    fs::write(&input, &regex)?;
    let unknown = migrate(path, &args)?;
    assert_eq!(unknown.status.code(), Some(2));
    let report = read_report(&unknown);
    assert!(
        report["aegis_guard"]["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .any(|finding| finding["kind"] == "unknown"
                && finding["code"] == "dynamic_path_selection")
    );
    assert_eq!(fs::read(&output)?, previous);

    write_policy(path, "enforce")?;
    let unknown_allowed = migrate(path, &args)?;
    assert!(unknown_allowed.status.success());
    assert_eq!(
        read_report(&unknown_allowed)["aegis_guard"]["allowed"],
        true
    );
    Ok(())
}

#[test]
fn nginx_security_cli_errors_and_manual_actions_keep_destination() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let output = path.join("candidate.toml");
    let source = path.join("nginx.conf");
    let policy = path.join("policy.toml");
    let args = [
        "--aegis-policy",
        "policy.toml",
        "--output",
        "candidate.toml",
        "--json",
    ];
    fs::write(&source, SOURCE)?;
    fs::write(&output, b"prior generation")?;
    fs::write(&policy, format!("mode = '{MARKER}'"))?;
    let invalid_policy = migrate(path, &args)?;
    assert_eq!(invalid_policy.status.code(), Some(1));
    assert_eq!(
        read_report(&invalid_policy)["error"],
        "policy_invalid_toml_or_schema"
    );
    assert_eq!(fs::read(&output)?, b"prior generation");

    write_policy(path, "observe")?;
    fs::write(&source, format!("http {{ {MARKER}"))?;
    let parse_error = migrate(path, &args)?;
    assert_eq!(parse_error.status.code(), Some(1));
    assert_eq!(
        read_report(&parse_error)["error"],
        "nginx_conversion_failed"
    );

    fs::write(&source, SOURCE.replace("default_server", "proxy_protocol"))?;
    let invalid_config = migrate(path, &args)?;
    assert_eq!(invalid_config.status.code(), Some(1));
    assert_eq!(read_report(&invalid_config)["error"], "config_validation");

    fs::write(
        &source,
        SOURCE.replace("return 200", &format!("auth_basic '{MARKER}'; return 200")),
    )?;
    let mut strict_args = args.to_vec();
    strict_args.push("--strict");
    let manual = migrate(path, &strict_args)?;
    assert_eq!(manual.status.code(), Some(1));
    let report = read_report(&manual);
    assert_eq!(report["error"], "migration_manual_action_required");
    assert!(
        report["migration_diagnostics"]
            .as_array()
            .expect("diagnostics")
            .iter()
            .any(|diag| diag["code"] == "source_manual_action_required")
    );
    assert_eq!(fs::read(&output)?, b"prior generation");

    fs::write(path.join("baseline.toml"), format!("invalid = '{MARKER}'"))?;
    let invalid_baseline = migrate(
        path,
        &[
            "--baseline",
            "baseline.toml",
            "--json",
            "--output",
            "candidate.toml",
        ],
    )?;
    assert_eq!(invalid_baseline.status.code(), Some(1));
    assert_eq!(
        read_report(&invalid_baseline)["error"],
        "baseline_config_invalid"
    );
    assert_eq!(fs::read(&output)?, b"prior generation");
    fs::remove_file(path.join("baseline.toml"))?;

    // A failed publish into a directory cannot replace it or leave behind staged files.
    fs::create_dir(path.join("directory.toml"))?;
    let failed_write = migrate(path, &["--json", "--output", "directory.toml"])?;
    assert_eq!(
        read_report(&failed_write)["error"],
        "migration_output_write_failed"
    );
    assert_eq!(fs::read_dir(path)?.count(), 4);
    Ok(())
}

#[test]
fn nginx_security_cli_refuses_to_replace_any_input_file() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    fs::write(path.join("nginx.conf"), SOURCE)?;
    write_policy(path, "observe")?;
    fs::write(path.join("baseline.toml"), BASELINE)?;
    let inputs = ["nginx.conf", "policy.toml", "baseline.toml"];
    let original = inputs.map(|name| fs::read(path.join(name)).expect("input fixture"));
    for destination in ["./nginx.conf", "policy.toml", "./baseline.toml"] {
        let output = migrate(
            path,
            &[
                "--aegis-policy",
                "policy.toml",
                "--baseline",
                "baseline.toml",
                "--json",
                "--output",
                destination,
            ],
        )?;
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(
            read_report(&output)["error"],
            "migration_output_conflicts_with_input"
        );
        for (name, contents) in inputs.iter().zip(&original) {
            assert_eq!(&fs::read(path.join(name))?, contents);
        }
    }
    Ok(())
}

#[test]
fn nginx_security_cli_keeps_candidate_stdout_separate_from_diagnostics() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    fs::write(path.join("nginx.conf"), SOURCE)?;
    let args = ["--aegis-policy", "policy.toml"];
    write_policy(path, "observe")?;
    let allowed = migrate(path, &args)?;
    assert!(allowed.status.success());
    let config = Config::from_toml_str(std::str::from_utf8(&allowed.stdout).expect("TOML output"))
        .expect("only valid candidate TOML on stdout");
    assert!(config.routes.iter().any(
        |route| matches!(&route.action, RouteAction::FixedResponse { body, .. } if body == MARKER)
    ));
    let diagnostics = String::from_utf8_lossy(&allowed.stderr);
    assert!(diagnostics.contains("route_authentication_required"));
    assert!(!diagnostics.contains(MARKER));

    write_policy(path, "enforce")?;
    let denied = migrate(path, &args)?;
    assert_eq!(denied.status.code(), Some(2));
    assert_eq!(denied.stdout, b"");
    assert!(String::from_utf8_lossy(&denied.stderr).contains("route_authentication_required"));
    assert_redacted(&denied);
    Ok(())
}

#[test]
fn nginx_security_cli_reports_policy_scope_and_preserves_strict_precedence() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    fs::write(
        path.join("nginx.conf"),
        SOURCE.replace("return 200", &format!("auth_basic '{MARKER}'; return 200")),
    )?;
    let policy_path = path.join("policy.toml");
    let destination = path.join("candidate.toml");
    fs::write(&destination, b"prior generation")?;
    fs::write(
        &policy_path,
        format!(
            "version = 1\nmode = 'enforce'\n[[scopes]]\nhost = '*'\npath_prefix = '/private'\npath_exact = '/{MARKER}'\nrequired_auth = 'basic'"
        ),
    )?;
    let args = [
        "--aegis-policy",
        "policy.toml",
        "--output",
        "candidate.toml",
        "--json",
        "--strict",
    ];
    let invalid_scope = migrate(path, &args)?;
    assert_eq!(invalid_scope.status.code(), Some(1));
    let report = read_report(&invalid_scope);
    assert_eq!(report["error"], "policy_requires_one_path_selector");
    assert_eq!(report["policy_scope"], 0);
    assert_eq!(fs::read(&destination)?, b"prior generation");

    write_policy(path, "enforce")?;
    let both = migrate(path, &args)?;
    assert_eq!(both.status.code(), Some(1));
    let report = read_report(&both);
    assert_eq!(report["error"], "migration_manual_action_required");
    assert_eq!(report["aegis_guard"]["allowed"], false);
    assert_eq!(
        report["aegis_guard"]["findings"][0]["code"],
        "route_authentication_required"
    );
    assert_eq!(fs::read(&destination)?, b"prior generation");
    Ok(())
}

#[test]
fn bundled_nginx_security_example_reports_weaker_masking() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    for (name, contents) in [
        (
            "nginx.conf",
            include_str!("../../../examples/nginx-security/nginx.conf"),
        ),
        (
            "policy.toml",
            include_str!("../../../examples/nginx-security/policy.toml"),
        ),
        (
            "baseline.toml",
            include_str!("../../../examples/nginx-security/baseline.toml"),
        ),
    ] {
        fs::write(path.join(name), contents)?;
    }
    let output = migrate(
        path,
        &[
            "--aegis-policy",
            "policy.toml",
            "--baseline",
            "baseline.toml",
            "--json",
        ],
    )?;
    let report = read_report(&output);
    assert!(output.status.success(), "{report}");
    assert_eq!(report["aegis_guard"]["allowed"], true);
    assert_eq!(report["nginx_semantics"], "nginx_runtime_not_verified");
    assert_eq!(
        report["nginx_unknowns"][0]["code"],
        "nginx_access_log_format"
    );
    assert!(
        report["security_diff"]["changes"]
            .as_array()
            .expect("findings")
            .iter()
            .any(
                |change| change["kind"] == "weakened" && change["control"] == "access_path_masking"
            )
    );
    assert_eq!(fs::read_dir(path)?.count(), 3);
    Ok(())
}

const BASELINE: &str = r#"
[server.audit_log]
path = "fixture-sensitive-4741.audit"
key_file = "fixture-sensitive-4741.key"
[server.security_log]
path = "fixture-sensitive-4741.events"
[server.access_log]
redact_path = true
[[listeners]]
id = "old"
bind = "127.0.0.1:18443"
protocol = "https"
tls_profile = "baseline"
certificates = ["old"]
client_auth_trust_bundle = "fixture-sensitive-4741.client.pem"
[[listeners]]
id = "retired-listener"
bind = "127.0.0.1:18444"
protocol = "http"
[tls_profiles.baseline]
[[certificates]]
id = "old"
server_names = ["api.example.test"]
source = {type = "files", certificate = "fixture-sensitive-4741.pem", private_key = "fixture-sensitive-4741.key"}
[[upstreams]]
id = "origin"
scheme = "https"
tls_profile = "baseline"
sni_server_name = "origin.example.test"
trust_bundle = "fixture-sensitive-4741.ca"
endpoints = [{addr = "127.0.0.1:19443"}]
[[routes]]
listener = "old"
host = "api.example.test"
path_prefix = "/private"
auth_basic = {users = {fixture = "plain:fixture-sensitive-4741"}}
access_rules = [{action = "deny", cidr = "127.0.0.1"}, {action = "allow", cidr = "127.0.0.0/8"}, {action = "deny", cidr = "all"}]
action = {type = "proxy", upstream = "origin"}
[[routes]]
listener = "old"
host = "api.example.test"
path_exact = "/retired"
action = {type = "fixed_response", status = 200, body = "fixture-sensitive-4741"}
[[routes]]
listener = "retired-listener"
host = "*"
path_prefix = "/"
action = {type = "fixed_response", status = 200, body = "fixture-sensitive-4741"}
"#;
const CANDIDATE: &str = r"
http {
    access_log fixture-sensitive-4741.access combined if=$fixture_sensitive;
    server {
        listen 127.0.0.1:18443;
        server_name api.example.test;
        location /private {
            auth_basic 'fixture-sensitive-4741';
            auth_basic_user_file fixture-sensitive-4741.users;
            allow 127.0.0.1; deny 127.0.0.1; deny all;
            proxy_pass http://127.0.0.1:19443;
        }
        location = /private/health { return 200 'fixture-sensitive-4741'; }
        location = /introduced { return 200 'fixture-sensitive-4741'; }
    }
}
";

#[test]
fn nginx_security_cli_diff_uses_effective_protections_and_masks_values() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    fs::write(path.join("baseline.toml"), BASELINE)?;
    fs::write(path.join("nginx.conf"), CANDIDATE)?;

    let output = migrate(path, &["--baseline", "baseline.toml", "--json"])?;
    let report = read_report(&output);
    assert!(output.status.success(), "{report}");
    assert_eq!(report["nginx_semantics"], "nginx_runtime_not_verified");
    assert_eq!(
        report["nginx_unknowns"][0]["code"],
        "nginx_access_log_conditions"
    );
    assert!(!path.join("candidate.toml").exists());
    let changes = report["security_diff"]["changes"]
        .as_array()
        .expect("changes");
    for (kind, control) in [
        ("added", "route_reachability"),
        ("removed", "route_reachability"),
        ("removed", "audit_log"),
        ("removed", "security_log"),
        ("weakened", "listener_tls"),
        ("weakened", "listener_mtls"),
        ("weakened", "upstream_tls"),
        ("weakened", "access_path_masking"),
        ("weakened", "local_authentication"),
        ("weakened", "client_acl"),
        ("improved", "client_acl"),
        ("unknown", "winning_route_matcher"),
    ] {
        assert!(
            changes
                .iter()
                .any(|change| change["kind"] == kind && change["control"] == control),
            "missing {kind} {control}: {report}"
        );
    }
    assert!(
        changes
            .iter()
            .any(|change| change["control"] == "local_authentication"
                && change["before_route"] == 0
                && change["after_route"] == 1)
    );
    assert!(
        changes.iter().any(|change| {
            change["control"] == "winning_route_matcher"
                && change["before_route"] == 1
                && change["after_route"] == 3
        }),
        "the old exact route now selects the nginx server fallback"
    );
    let human = migrate(
        path,
        &["--baseline", "baseline.toml", "--output", "candidate.toml"],
    )?;
    assert!(human.status.success());
    assert_redacted(&human);
    assert_eq!(human.stdout, b"");
    assert!(String::from_utf8_lossy(&human.stderr).contains("Weakened listener_tls"));
    assert!(fs::read_to_string(path.join("candidate.toml"))?.contains(MARKER));
    Ok(())
}
