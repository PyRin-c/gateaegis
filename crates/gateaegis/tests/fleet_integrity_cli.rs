//! File provenance and management-only observations against local servers.

#![allow(clippy::expect_used)]

use std::fs;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use gateaegis_core::admin::{
    ActiveConfigPrecondition, AdminActiveConfig, AdminClient, config_digest,
};
use gateaegis_core::config::Config;
use gateaegis_core::server::ServerBuilder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

#[path = "fleet_integrity_cli/legacy.rs"]
mod legacy;

struct Gateway(Child);

impl Gateway {
    fn start(path: &Path) -> io::Result<Self> {
        Command::new(env!("CARGO_BIN_EXE_gateaegis"))
            .args(["run", "--config"])
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(Self)
    }

    async fn observe(&mut self, client: &AdminClient) -> io::Result<AdminActiveConfig> {
        timeout(Duration::from_secs(8), async {
            loop {
                if let Some(status) = self.0.try_wait()? {
                    return Err(io::Error::other(format!(
                        "gateway exited during startup ({status})"
                    )));
                }
                if let Ok(Some(active)) = client.active_config().await {
                    return Ok(active);
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await?
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn node_toml(root: &Path, probe: SocketAddr, admin: SocketAddr) -> String {
    format!(
        "[[listeners]]\nid='local'\nbind='{probe}'\nprotocol='http'\n\
         [[routes]]\nlistener='local'\nhost='*'\npath_prefix='/healthz'\n\
         action={{type='fixed_response',status=200,body='ready'}}\n\
         [admin]\ntype='loopback_token'\nbind='{admin}'\ntoken_file='{}'\n",
        root.join("ephemeral-admin-token").display(),
    )
}

fn admin_client(config: &str) -> io::Result<AdminClient> {
    AdminClient::new(
        Config::from_toml_str(config)
            .map_err(io::Error::other)?
            .admin
            .expect("admin endpoint"),
    )
    .map_err(io::Error::other)
}

async fn get_without_authorization(addr: SocketAddr, path: &str) -> io::Result<String> {
    timeout(Duration::from_secs(3), async {
        let mut stream = TcpStream::connect(addr).await?;
        stream
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await?;
        let mut response = String::new();
        stream.read_to_string(&mut response).await?;
        Ok::<_, io::Error>(response)
    })
    .await?
}

#[tokio::test]
async fn cli_observes_applied_toml_and_refuses_stale_instance_without_public_fingerprint()
-> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let public_listener = TcpListener::bind("127.0.0.1:0")?;
    let admin_listener = TcpListener::bind("127.0.0.1:0")?;
    let public = public_listener.local_addr()?;
    let admin = admin_listener.local_addr()?;
    let config = node_toml(dir.path(), public, admin);
    let path = dir.path().join("edge.toml");
    fs::write(&path, &config)?;
    let client = admin_client(&config)?;

    drop((public_listener, admin_listener));
    let mut server = Gateway::start(&path)?;
    let started = server.observe(&client).await?;
    assert_eq!(started.health.generation, 1);
    let approved = config_digest(config.as_bytes());
    assert_eq!(started.sha256.as_deref(), Some(approved.as_str()));
    let first_instance = started.instance.expect("startup instance");
    let public_health = get_without_authorization(public, "/healthz").await?;
    assert!(public_health.starts_with("HTTP/1.1 200"));
    let anonymous = get_without_authorization(admin, "/config/active").await?;
    assert!(anonymous.starts_with("HTTP/1.1 401"));
    let admin_health = get_without_authorization(admin, "/healthz").await?;
    for response in [public_health, anonymous, admin_health] {
        assert!(!response.contains(&approved));
        assert!(!response.contains(&first_instance));
        assert!(!response.contains("sha256"));
    }

    fs::write(&path, "[broken = ")?;
    assert!(client.reload(false).await.is_err());
    let retained = server.observe(&client).await?;
    assert_eq!(retained.health.generation, 1);
    assert_eq!(retained.sha256.as_deref(), Some(approved.as_str()));
    let update = format!("# byte-exact update\r\n{config}");
    fs::write(&path, &update)?;
    assert_eq!(
        server.observe(&client).await?.sha256.as_deref(),
        Some(approved.as_str())
    );
    let next = client.reload(false).await.map_err(io::Error::other)?;
    let published = server.observe(&client).await?;
    assert_eq!(published.health.generation, next.generation);
    assert_eq!(published.instance.as_deref(), Some(first_instance.as_str()));
    let update_hash = config_digest(update.as_bytes());
    assert_eq!(published.sha256.as_deref(), Some(update_hash.as_str()));

    drop(server);
    let mut restarted = Gateway::start(&path)?;
    let active = restarted.observe(&client).await?;
    assert_eq!(active.health.generation, 1);
    assert_ne!(active.instance.as_deref(), Some(first_instance.as_str()));
    assert_eq!(active.sha256.as_deref(), Some(update_hash.as_str()));
    assert!(matches!(
        client
            .reload_if_active_config(
                1,
                update_hash.clone(),
                ActiveConfigPrecondition {
                    instance: first_instance,
                    sha256: update_hash
                },
                None,
            )
            .await,
        Err(gateaegis_core::Error::ActiveConfigChanged {
            active_generation: 1
        })
    ));
    Ok(())
}

#[tokio::test]
async fn fleet_status_expires_stopped_watchers_and_recovers_after_reobservation() -> io::Result<()>
{
    use serde_json::Value;
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let store = root.join("store");
    fs::create_dir(&store)?;
    let address = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let config = node_toml(root, "127.0.0.1:0".parse().expect("loopback"), address);
    let path = root.join("edge.toml");
    fs::write(&path, &config)?;
    fs::write(
        root.join("candidate.toml"),
        config.replace("body='ready'", "body='next'"),
    )?;
    for revision in [1, 2] {
        fs::write(
            root.join(format!("{revision}.toml")),
            format!(
                "revision={revision}\ncanaries=1\nbatch=1\ntimeout_seconds=8\n\
             [[nodes]]\nid='edge'\ncandidate='candidate.toml'\n"
            ),
        )?;
    }
    let mut gateway = Gateway::start(&path)?;
    gateway.observe(&admin_client(&config)?).await?;
    let fleet = |op: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_gateaegis"));
        cmd.current_dir(root)
            .args(["fleet", op, "--store", "store"])
            .stdin(Stdio::null());
        cmd
    };
    let watch = || {
        let mut cmd = fleet("watch");
        cmd.args([
            "--config",
            "edge.toml",
            "--node",
            "edge",
            "--healthy-seconds",
            "0",
        ]);
        cmd
    };
    let status = || -> io::Result<Value> {
        let result = fleet("status").output()?;
        assert!(result.status.success());
        Ok(serde_json::from_slice(&result.stdout)?)
    };
    let deploy = |plan: &str| -> io::Result<bool> {
        Ok(fleet("deploy")
            .args(["--plan", plan])
            .output()?
            .status
            .success())
    };
    let watcher = Gateway(watch().stderr(Stdio::null()).spawn()?);
    assert!(deploy("1.toml")?);
    let first = status()?;
    assert_eq!(first["freshness"], "fresh");
    assert_eq!(first["accepted"], true);
    let initial = first["receipt"]["observed_at_ms"]
        .as_u64()
        .expect("timestamp");
    assert_eq!(first["expires_at_ms"], initial + 5_000);
    let ack = store.join("ack-edge.json");
    // The acknowledgement must advance even if the generation never changes.
    timeout(Duration::from_secs(8), async {
        loop {
            let receipt: Value = serde_json::from_slice(&fs::read(&ack)?)?;
            if receipt["observed_at_ms"].as_u64() > Some(initial) {
                assert_eq!(receipt["generation"], first["receipt"]["generation"]);
                return Ok::<_, io::Error>(());
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await??;
    drop(watcher);
    let mut receipt = first["receipt"].clone();
    for (time, label) in [
        (Some(1), "stale"),
        (Some(u64::MAX), "clock_skew"),
        (None, "unknown"),
    ] {
        receipt["observed_at_ms"] = Value::from(time);
        fs::write(&ack, serde_json::to_vec(&receipt)?)?;
        let row = status()?;
        assert_eq!(row["freshness"], label);
        assert_eq!(row["receipt"]["ok"], true);
        assert_eq!(row["accepted"], false);
        assert!(!deploy("2.toml")?);
        assert!(!store.join("v2").exists());
    }
    fs::remove_file(&ack)?;
    assert_eq!(status()?["freshness"], "missing");
    assert!(!deploy("2.toml")?);
    assert!(watch().arg("--once").output()?.status.success());
    assert_eq!(status()?["accepted"], true);
    Ok(())
}

#[tokio::test]
async fn include_and_programmatic_generations_have_no_single_toml_identity() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let admin_listener = TcpListener::bind("127.0.0.1:0")?;
    let config = node_toml(
        dir.path(),
        "127.0.0.1:0".parse().expect("loopback"),
        admin_listener.local_addr()?,
    );
    let path = dir.path().join("edge.toml");
    fs::write(&path, format!("include=['optional-*.toml']\n{config}"))?;
    let builder = ServerBuilder::from_config_file(&path).map_err(io::Error::other)?;
    // Startup has already parsed the include-based input; disk edits must not make it attestable.
    fs::write(&path, &config)?;
    drop(admin_listener);
    let server = builder
        .build()
        .map_err(io::Error::other)?
        .start()
        .await
        .map_err(io::Error::other)?;
    let client = admin_client(&config)?;
    let included = client
        .active_config()
        .await
        .map_err(io::Error::other)?
        .expect("active config");
    assert_eq!(included.health.generation, 1);
    assert!(included.sha256.is_none());

    let disk = server
        .reload_from_file(&path, false)
        .await
        .map_err(io::Error::other)?;
    let standalone = client
        .active_config()
        .await
        .map_err(io::Error::other)?
        .expect("active config");
    assert_eq!(standalone.health.generation, disk.generation);
    assert_eq!(standalone.sha256, Some(config_digest(config.as_bytes())));
    let memory = server
        .reload_config(
            Config::from_toml_str(&config).map_err(io::Error::other)?,
            false,
        )
        .await
        .map_err(io::Error::other)?;
    let anonymous_source = client
        .active_config()
        .await
        .map_err(io::Error::other)?
        .expect("active config");
    assert_eq!(anonymous_source.health.generation, memory.generation);
    assert_eq!(anonymous_source.instance, included.instance);
    assert!(anonymous_source.sha256.is_none());
    server.shutdown_gracefully().await.map_err(io::Error::other)
}
