//! Exercise legacy and managed audit commands through the standalone binary.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use gateaegis_core::{AdminClient, Config, ServerBuilder};
use gateaegis_platform::AdminEndpoint;
use serde_json::Value;

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gateaegis"))
        .args(args)
        .output()
        .expect("CLI invocation")
}

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().into()
}

fn string(path: &Path) -> &str {
    path.to_str().expect("Unicode test path")
}

fn mkdir(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    #[cfg(not(unix))]
    fs::create_dir(path).unwrap();
}

fn protected(path: &Path, bytes: &[u8]) {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path).unwrap().write_all(bytes).unwrap();
}

fn audit_command(config: &Path, args: &[&str]) -> Output {
    let mut command = vec!["audit", "--config", string(config)];
    command.extend_from_slice(args);
    cli(&command)
}

#[test]
fn legacy_and_managed_cli_verify_export_rotate_archive_restore() {
    let root = tempfile::tempdir().unwrap();
    for name in ["local", "independent", "archive", "export", "backup"] {
        mkdir(&root.path().join(name));
    }
    let log = root.path().join("local/audit.jsonl");
    let checkpoint = root.path().join("independent/head");
    let archive = root.path().join("archive");
    let backup = root.path().join("backup");
    let pin = root.path().join("export/pin");
    let key = root.path().join("key-1");
    let key2 = root.path().join("key-2");
    let key3 = root.path().join("key-3");
    protected(&log, b"");
    protected(&key, &[1; 32]);
    protected(&key2, &[2; 32]);
    protected(&key3, &[3; 32]);
    let legacy = success(cli(&[
        "verify-audit",
        "--log",
        string(&log),
        "--key-file",
        string(&key),
    ]));
    assert!(legacy.starts_with("0:"));
    let config = root.path().join("gateaegis.toml");
    fs::write(&config, format!(
        "[[listeners]]\nid='local'\nprotocol='http'\nbind='127.0.0.1:0'\n\
         [server.audit_log]\npath='{}'\nkey_file='{}'\n\
         [server.audit_log.lifecycle]\nmax_segment_bytes=16384\nmax_age_seconds=3600\n\
         checkpoint_file='{}'\narchive_directory='{}'\nretain_seconds=3600\nkey_history=['{}','{}']\n",
        log.display(), key.display(), checkpoint.display(), archive.display(), key2.display(), key3.display()
    )).unwrap();
    let audit = |args: &[&str]| audit_command(&config, args);
    let config = string(&config);
    assert!(!cli(&["verify-audit", "--config", config]).status.success());
    assert_eq!(
        success(audit(&["initialize", "--legacy-checkpoint", &legacy])),
        legacy
    );
    assert_eq!(
        success(audit(&["export-checkpoint", "--destination", string(&pin)])),
        legacy
    );
    assert!(
        !audit(&["export-checkpoint", "--destination", string(&pin)])
            .status
            .success()
    );
    assert!(
        !cli(&[
            "verify-audit",
            "--log",
            string(&log),
            "--key-file",
            string(&key)
        ])
        .status
        .success()
    );
    let first = success(audit(&["rotate-key", "--next-key-file", string(&key2)]));
    assert!(first.starts_with("1:"));
    let second = success(audit(&["rotate-key", "--next-key-file", string(&key3)]));
    assert!(second.starts_with("3:"));
    assert_eq!(
        success(cli(&[
            "verify-audit",
            "--config",
            config,
            "--checkpoint-file",
            string(&pin)
        ])),
        second
    );
    assert_eq!(success(audit(&["archive"])), "1");
    assert_eq!(
        success(audit(&["backup", "--destination", string(&backup)])),
        second
    );
    assert!(
        !audit(&["backup", "--destination", string(&backup)])
            .status
            .success()
    );
    fs::rename(&log, root.path().join("quarantined")).unwrap();
    assert!(!cli(&["verify-audit", "--config", config]).status.success());
    assert_eq!(
        success(audit(&["restore", "--source", string(&backup)])),
        second
    );
    let inspection: Value = serde_json::from_str(&success(audit(&["inspect"]))).unwrap();
    assert_eq!(inspection["checkpoint_status"], "matched");
    assert_eq!(inspection["head"], second);
    assert_eq!(inspection["sealed_segments"], 1);
    assert_eq!(inspection["incomplete_intents"], 0);
    assert!(cli(&["check", "--config", config]).status.success());
}

async fn record_legacy_health(config: &Path, token_file: &Path) {
    let server = ServerBuilder::new(Config::load_file(config).unwrap())
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let bind = server
        .bound_admin()
        .and_then(|admin| admin.local_addr)
        .unwrap();
    let client = AdminClient::new(AdminEndpoint::LoopbackToken {
        bind,
        token_file: token_file.to_owned(),
    })
    .unwrap();
    assert_eq!(client.healthz().await.unwrap().status, "ok");
    server.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn cli_migrates_nonempty_legacy_and_reconciles_then_prunes() {
    let root = tempfile::tempdir().unwrap();
    for name in ["local", "independent", "archive"] {
        mkdir(&root.path().join(name));
    }
    let log = root.path().join("local/audit.jsonl");
    let checkpoint = root.path().join("independent/head");
    let archive = root.path().join("archive");
    let key = root.path().join("key-1");
    let next_key = root.path().join("key-2");
    let token = root.path().join("admin.token");
    protected(&key, &[1; 32]);
    protected(&next_key, &[2; 32]);
    let config = root.path().join("gateway.toml");
    let legacy_config = format!(
        "[admin]\ntype='loopback_token'\nbind='127.0.0.1:0'\ntoken_file='{}'\n\
         [[listeners]]\nid='local'\nprotocol='http'\nbind='127.0.0.1:0'\n\
         [server.audit_log]\npath='{}'\nkey_file='{}'\n",
        token.display(),
        log.display(),
        key.display()
    );
    fs::write(&config, &legacy_config).unwrap();
    record_legacy_health(&config, &token).await;
    let legacy = success(cli(&[
        "verify-audit",
        "--log",
        string(&log),
        "--key-file",
        string(&key),
    ]));
    assert!(legacy.starts_with("1:"));
    let original = fs::read(&log).unwrap();
    fs::write(&config, format!(
        "{legacy_config}\n[server.audit_log.lifecycle]\nmax_segment_bytes=16384\nmax_age_seconds=3600\n\
         checkpoint_file='{}'\narchive_directory='{}'\nretain_seconds=1\nkey_history=['{}']\n",
        checkpoint.display(), archive.display(), next_key.display()
    )).unwrap();
    let audit = |args: &[&str]| audit_command(&config, args);
    assert!(!audit(&["initialize"]).status.success());
    assert_eq!(
        success(audit(&["initialize", "--legacy-checkpoint", &legacy])),
        legacy
    );
    assert_eq!(fs::read(&log).unwrap(), original);
    let tip = success(audit(&["rotate-key", "--next-key-file", string(&next_key)]));
    let segment = log.with_file_name(".audit.jsonl.audit-00000000000000000002.jsonl");
    let history = fs::read_to_string(&segment).unwrap();
    let seal: Value = serde_json::from_str(history.lines().last().unwrap()).unwrap();
    let previous = format!("2:{}", seal["tag"].as_str().unwrap());
    fs::write(&checkpoint, format!("{previous}\n")).unwrap();
    assert!(
        !cli(&["verify-audit", "--config", string(&config)])
            .status
            .success()
    );
    assert!(
        !audit(&[
            "reconcile-checkpoint",
            "--previous",
            &legacy,
            "--candidate",
            &tip
        ])
        .status
        .success()
    );
    assert_eq!(
        success(audit(&[
            "reconcile-checkpoint",
            "--previous",
            &previous,
            "--candidate",
            &tip
        ])),
        tip
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(success(audit(&["archive", "--prune"])), "1");
    assert!(!segment.exists());
    assert_eq!(
        success(cli(&[
            "verify-audit",
            "--config",
            string(&config),
            "--checkpoint",
            &legacy
        ])),
        tip
    );
}

#[test]
fn audit_example_checks_syntax_and_rejects_overlapping_storage() {
    let example =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/gateaegis.audit-lifecycle.toml");
    success(cli(&[
        "check",
        "--syntax-only",
        "--config",
        string(&example),
    ]));
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("overlap.toml");
    let source = fs::read_to_string(example).unwrap();
    for archive in [
        "/var/lib/gateaegis-audit/live",
        "/var/lib/gateaegis-audit",
        "/mnt/security-audit-checkpoints/nested",
    ] {
        fs::write(
            &config,
            source.replace("/mnt/security-audit-archive/gateway-01", archive),
        )
        .unwrap();
        let failure = cli(&["check", "--syntax-only", "--config", string(&config)]);
        assert!(!failure.status.success());
        assert!(
            String::from_utf8_lossy(&failure.stderr)
                .contains("audit storage directories must be disjoint")
        );
    }
}

#[test]
fn config_diff_masks_audit_history_in_text_and_json() {
    let root = tempfile::tempdir().unwrap();
    let example = include_str!("../../../examples/gateaegis.audit-lifecycle.toml");
    let old = root.path().join("old.toml");
    let new = root.path().join("new.toml");
    for (path, key) in [
        (&old, "synthetic-old-history.key"),
        (&new, "synthetic-new-history.key"),
    ] {
        fs::write(
            path,
            example.replace("key_history = []", &format!("key_history = ['{key}']")),
        )
        .unwrap();
    }
    for extra in [None, Some("--json")] {
        let mut args = vec!["config", "diff", string(&old), string(&new)];
        args.extend(extra);
        let report = success(cli(&args));
        assert!(report.contains("key_history") && report.contains("[REDACTED]"));
        assert!(!report.contains("-history.key"));
    }
}
