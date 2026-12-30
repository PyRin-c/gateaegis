use std::fs;
use std::io::{self, Write as _};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use gateaegis_core::{Config, admin::config_digest};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::{Gateway, admin_client, node_toml};

const LEGACY_TOKEN: &str = "synthetic-loopback-legacy-admin-token";
const LEGACY_BEARER: &str = "Bearer synthetic-loopback-legacy-admin-token";

struct LegacyAdmin {
    task: JoinHandle<()>,
    state: Arc<Mutex<LegacyState>>,
}

struct LegacyState {
    generation: u64,
    digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyReload {
    #[serde(default)]
    force_ticket_rotation: bool,
    expected_generation: u64,
    expected_config_sha256: String,
}

impl LegacyAdmin {
    fn start(listener: tokio::net::TcpListener, config: PathBuf, initial: &str) -> Self {
        let state = Arc::new(Mutex::new(LegacyState {
            generation: 1,
            digest: config_digest(initial.as_bytes()),
        }));
        let published = Arc::clone(&state);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let service = hyper::service::service_fn(|request| async {
                    Ok::<_, std::convert::Infallible>(reply(request, &config, &published).await)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            }
        });
        Self { task, state }
    }

    fn using(&self, generation: u64, bytes: &str) -> bool {
        let state = self.state.lock().expect("legacy state");
        state.generation == generation && state.digest == config_digest(bytes.as_bytes())
    }
}

impl Drop for LegacyAdmin {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn reply(
    request: Request<Incoming>,
    config: &Path,
    state: &Mutex<LegacyState>,
) -> Response<Full<Bytes>> {
    let json_response = |status, body: Value| {
        let mut response = Response::new(Full::new(Bytes::from(body.to_string())));
        *response.status_mut() = status;
        response
    };
    if request
        .headers()
        .get("authorization")
        .is_none_or(|header| header != LEGACY_BEARER)
    {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({"error":"missing or invalid admin bearer token"}),
        );
    }
    match (request.method(), request.uri().path()) {
        (&http::Method::GET, "/healthz") => {
            let generation = state.lock().expect("legacy state").generation;
            json_response(
                StatusCode::OK,
                json!({"status":"ok","generation":generation}),
            )
        }
        (&http::Method::POST, "/reload") => {
            let raw = request
                .into_body()
                .collect()
                .await
                .expect("fixture request")
                .to_bytes();
            let body = serde_json::from_slice::<LegacyReload>(&raw).ok();
            let config = fs::read_to_string(config).expect("staged config");
            let staged_digest = config_digest(config.as_bytes());
            let mut published = state.lock().expect("legacy state");
            if body.is_none_or(|body| {
                body.force_ticket_rotation
                    || body.expected_generation != published.generation
                    || body.expected_config_sha256 != staged_digest
            }) || Config::from_toml_str(&config).is_err()
            {
                return json_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    json!({"error":"reload refused"}),
                );
            }
            published.generation += 1;
            published.digest = staged_digest;
            json_response(
                StatusCode::OK,
                json!({"generation":published.generation,"tls_preserved":[],"tls_rebuilt":[]}),
            )
        }
        _ => json_response(
            StatusCode::NOT_FOUND,
            json!({"error":"unknown admin endpoint"}),
        ),
    }
}

fn fleet(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gateaegis"));
    command.current_dir(root).arg("fleet").stdin(Stdio::null());
    command
}

async fn run(root: &Path, arguments: &[&str]) -> io::Result<Output> {
    let mut command = fleet(root);
    command.args(arguments);
    timeout(
        Duration::from_secs(20),
        tokio::task::spawn_blocking(move || command.output()),
    )
    .await??
}

async fn require_strict_refusal(root: &Path, arguments: &[&str]) -> io::Result<()> {
    let output = run(root, arguments).await?;
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("running configuration integrity cannot be verified")
    );
    Ok(())
}

fn watch(root: &Path, node: &str, config: &str, legacy: bool) -> io::Result<Gateway> {
    let mut command = fleet(root);
    command.args([
        "watch",
        "--store",
        "store",
        "--node",
        node,
        "--config",
        config,
        "--healthy-seconds",
        "0",
    ]);
    if legacy {
        command.arg("--allow-legacy-server");
    }
    command
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(Gateway)
}

struct MixedFleet {
    dir: tempfile::TempDir,
    _modern_server: Gateway,
    legacy_server: LegacyAdmin,
    legacy_baseline: String,
    legacy_candidate: String,
}

impl MixedFleet {
    async fn start() -> io::Result<Self> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        for folder in ["store", "modern", "legacy"] {
            fs::create_dir(root.join(folder))?;
        }
        let modern_listener = TcpListener::bind("127.0.0.1:0")?;
        let legacy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let service = "127.0.0.1:0".parse().expect("loopback");
        let modern = node_toml(&root.join("modern"), service, modern_listener.local_addr()?);
        let legacy = node_toml(&root.join("legacy"), service, legacy_listener.local_addr()?);
        let modern_config = root.join("modern/node.toml");
        let legacy_config = root.join("legacy/node.toml");
        for (name, path, baseline) in [
            ("modern", &modern_config, &modern),
            ("legacy", &legacy_config, &legacy),
        ] {
            fs::write(path, baseline)?;
            fs::write(
                root.join(format!("{name}/candidate.toml")),
                baseline.replace("body='ready'", "body='candidate'"),
            )?;
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        options
            .open(root.join("legacy/ephemeral-admin-token"))?
            .write_all(LEGACY_TOKEN.as_bytes())?;
        for revision in [1, 2] {
            fs::write(
                root.join(format!("plan-{revision}.toml")),
                format!(
                    "revision={revision}\ncanaries=1\nbatch=1\ntimeout_seconds=8\n\
                 [[nodes]]\nid='modern'\ncandidate='modern/candidate.toml'\n\
                 [[nodes]]\nid='legacy'\ncandidate='legacy/candidate.toml'\n"
                ),
            )?;
        }
        let legacy_server = LegacyAdmin::start(legacy_listener, legacy_config, &legacy);
        drop(modern_listener);
        let mut modern_server = Gateway::start(&modern_config)?;
        modern_server.observe(&admin_client(&modern)?).await?;
        let legacy_candidate = legacy.replace("body='ready'", "body='candidate'");
        Ok(Self {
            dir,
            _modern_server: modern_server,
            legacy_server,
            legacy_baseline: legacy,
            legacy_candidate,
        })
    }

    async fn check_status(
        &self,
        phase: &str,
        generation: u64,
        rolled_back: bool,
        legacy_ok: bool,
    ) -> io::Result<()> {
        let output = run(self.dir.path(), &["status", "--store", "store"]).await?;
        assert!(output.status.success());
        let text = std::str::from_utf8(&output.stdout).map_err(io::Error::other)?;
        let rows = text
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<Vec<Value>, _>>()?;
        assert_eq!(rows.len(), 2);
        assert!(rows[0]["node"] == "modern" && rows[1]["node"] == "legacy");
        for (index, row) in rows.iter().enumerate() {
            let modern = index == 0;
            assert_eq!(row["phase"].as_str(), Some(phase));
            assert!(
                row["issued"].as_bool() == Some(true) && row["desired"]["rollback"] == rolled_back
            );
            assert!(row["accepted"] == modern && row["receipt"]["ok"] == (modern || legacy_ok));
            assert_eq!(
                row["receipt"]["observed_generation"].as_u64(),
                Some(generation)
            );
            assert_eq!(
                row["receipt"]["integrity"].as_str(),
                Some(if modern { "match" } else { "unavailable" })
            );
            if !modern && !legacy_ok {
                assert_eq!(
                    row["receipt"]["reason"].as_str(),
                    Some("active_config_unavailable")
                );
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn mixed_fleet_cli_requires_legacy_opt_ins_and_keeps_unverified_status() -> io::Result<()> {
    let fixture = MixedFleet::start().await?;
    let root = fixture.dir.path();
    let _modern = watch(root, "modern", "modern/node.toml", false)?;
    let legacy = watch(root, "legacy", "legacy/node.toml", true)?;
    let deploy = [
        "deploy",
        "--store",
        "store",
        "--plan",
        "plan-1.toml",
        "--allow-legacy-receipts",
    ];
    assert!(run(root, &deploy).await?.status.success());
    fixture.check_status("committed", 2, false, true).await?;
    assert!(fixture.legacy_server.using(2, &fixture.legacy_candidate));

    let rollback = [
        "rollback",
        "--store",
        "store",
        "--revision",
        "1",
        "--allow-legacy-receipts",
    ];
    require_strict_refusal(root, &rollback[..5]).await?;
    require_strict_refusal(
        root,
        &["deploy", "--store", "store", "--plan", "plan-2.toml"],
    )
    .await?;
    assert!(!root.join("store/v2").exists());
    fixture.check_status("committed", 2, false, true).await?;

    assert!(run(root, &rollback).await?.status.success());
    fixture.check_status("reverted", 3, true, true).await?;
    assert!(fixture.legacy_server.using(3, &fixture.legacy_baseline));
    let legacy_path = root.join("legacy/node.toml");
    assert!(fs::read_to_string(&legacy_path)?.eq(&fixture.legacy_baseline));
    drop(legacy);

    let strict_watch = [
        "watch",
        "--store",
        "store",
        "--node",
        "legacy",
        "--config",
        "legacy/node.toml",
        "--once",
        "--healthy-seconds",
        "0",
    ];
    require_strict_refusal(root, &strict_watch).await?;
    fixture.check_status("reverted", 3, true, false).await?;
    assert!(fixture.legacy_server.using(3, &fixture.legacy_baseline));
    assert!(fs::read_to_string(legacy_path)?.eq(&fixture.legacy_baseline));
    Ok(())
}
