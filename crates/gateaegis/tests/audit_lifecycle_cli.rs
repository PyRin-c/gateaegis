//! Exercise legacy and managed audit commands through the standalone binary.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output};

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
    let config = string(&config);
    let audit = |args: &[&str]| {
        let mut command = vec!["audit", "--config", config];
        command.extend_from_slice(args);
        cli(&command)
    };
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
