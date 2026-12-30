#![allow(clippy::expect_used)]

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use gateaegis_core::{ServerBuilder, ServerHandle, aegis_guard::AegisPolicy, audit_log};
use http_body_util::{BodyExt as _, Full};
use hyper::{
    Request, Response, StatusCode, body::Incoming, server::conn::http1, service::service_fn,
};
use hyper_util::rt::TokioIo;

use super::*;

async fn refuse_reload(
    listener: tokio::net::TcpListener,
    requests: Arc<AtomicUsize>,
    expected_digest: String,
    staged_path: PathBuf,
) {
    while let Ok((stream, _)) = listener.accept().await {
        let service = service_fn(|request: Request<Incoming>| async {
            assert_eq!(
                request.headers()["authorization"],
                "Bearer synthetic-fleet-admin-bearer-token"
            );
            let (status, body) = if request.uri().path() == "/reload" {
                requests.fetch_add(1, Ordering::Relaxed);
                let payload = request
                    .into_body()
                    .collect()
                    .await
                    .expect("request")
                    .to_bytes();
                let payload: serde_json::Value =
                    serde_json::from_slice(&payload).expect("request JSON");
                assert_eq!(payload["expected_generation"], 17);
                assert_eq!(payload["expected_config_sha256"], expected_digest);
                assert_eq!(
                    digest(&fs::read(&staged_path).expect("staged config")),
                    expected_digest
                );
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    r#"{"error":"audit_unavailable","active_generation":17}"#,
                )
            } else if request.uri().path() == "/config/active" {
                (
                    StatusCode::NOT_FOUND,
                    r#"{"error":"unknown admin endpoint"}"#,
                )
            } else {
                assert_eq!(request.uri().path(), "/healthz");
                (StatusCode::OK, r#"{"status":"ok","generation":17}"#)
            };
            let mut response = Response::new(Full::new(Bytes::from_static(body.as_bytes())));
            *response.status_mut() = status;
            Ok::<_, Infallible>(response)
        });
        http1::Builder::new()
            .keep_alive(false)
            .serve_connection(TokioIo::new(stream), service)
            .await
            .expect("mock connection");
    }
}

#[tokio::test]
async fn confirmed_audit_503_restores_staged_file_and_preserves_generation() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let bind = listener.local_addr()?;
    let token_file = dir.path().join("admin.token");
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options
        .open(&token_file)?
        .write_all(b"synthetic-fleet-admin-bearer-token")?;
    let original = format!(
        "[admin]\ntype='loopback_token'\nbind='{bind}'\ntoken_file='{}'\n\
         [[listeners]]\nid='public'\nbind='127.0.0.1:0'\nprotocol='http'\n\
         [[routes]]\nlistener='public'\nhost='*'\npath_prefix='/'\n\
         action={{type='fixed_response',status=200,body='current'}}\n",
        token_file.display(),
    );
    let next = original.replace("body='current'", "body='candidate'");
    let mut agent = Agent {
        store: dir.path().to_owned(),
        node: "node".into(),
        cfg: dir.path().join("gateway.toml"),
        journal: dir.path().join("fleet.json"),
        backup: dir.path().join("previous.toml"),
        probe: None,
        healthy_seconds: 0,
        allow_legacy_server: false,
    };
    fs::write(&agent.cfg, &original)?;
    let file = payload(&agent.store, 1, &agent.node);
    fs::create_dir_all(file.parent().expect("payload parent"))?;
    fs::write(file, &next)?;
    let target = Target::new(1, false, next.as_bytes(), None);
    let reloads = Arc::new(AtomicUsize::new(0));
    let mock = tokio::spawn(refuse_reload(
        listener,
        Arc::clone(&reloads),
        target.sha256.clone(),
        agent.cfg.clone(),
    ));
    let result = timeout(Duration::from_secs(10), async {
        let failure = agent
            .reconcile(&target)
            .await
            .expect_err("legacy server requires opt-in");
        assert!(is_integrity_stop(&failure));
        assert!(!agent.journal.exists());
        assert_eq!(fs::read_to_string(&agent.cfg)?, original);
        assert_eq!(reloads.load(Ordering::Relaxed), 0);
        agent.allow_legacy_server = true;
        let pinned = target.clone().with_integrity_required(true);
        assert!(is_integrity_stop(
            &agent
                .reconcile(&pinned)
                .await
                .expect_err("guarded target requires integrity")
        ));
        assert_eq!(reloads.load(Ordering::Relaxed), 0);
        let failure = agent
            .reconcile(&target)
            .await
            .expect_err("confirmed refusal");
        assert!(
            failure
                .to_string()
                .contains("audit unavailable before configuration publication")
        );
        assert_eq!(fs::read_to_string(&agent.cfg)?, original);
        let observed = active(&Agent::client(original.as_bytes())?).await?;
        assert_eq!(observed.generation, 17);
        let journal: Journal = load(&agent.journal)?;
        assert_eq!(journal.generation, 17);
        assert_eq!(journal.result, Some(false));
        assert!(agent.reconcile(&target).await.is_err());
        assert_eq!(reloads.load(Ordering::Relaxed), 1);
        Ok::<_, io::Error>(())
    })
    .await;
    mock.abort();
    result.expect("test deadline")
}

struct LiveAuditNode {
    _dir: tempfile::TempDir,
    agent: Agent,
    server: ServerHandle,
    original: String,
    candidate: String,
    checkpoint: PathBuf,
    target: Target,
}

pub(super) fn restricted_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    fs::create_dir(path)
}

impl LiveAuditNode {
    async fn start(guarded: bool) -> io::Result<Self> {
        let dir = tempfile::tempdir()?;
        let local = dir.path().join("audit");
        let independent = dir.path().join("checkpoints");
        restricted_dir(&local)?;
        restricted_dir(&independent)?;
        let key = dir.path().join("audit.key");
        let mut temp_key = tempfile::NamedTempFile::new_in(dir.path())?;
        temp_key.write_all(&[42; 32])?;
        temp_key.persist(&key)?;
        let admin = std::net::TcpListener::bind("127.0.0.1:0")?;
        let bind = admin.local_addr()?;
        let checkpoint = independent.join("head");
        let original = format!(
            "[admin]\ntype='loopback_token'\nbind='{bind}'\ntoken_file='{}'\n\
             [[listeners]]\nid='local'\nprotocol='http'\nbind='127.0.0.1:0'\n\
             [[routes]]\nlistener='local'\nhost='*'\npath_prefix='/'\n\
             action={{type='fixed_response',status=200,body='current'}}\n\
             [server.audit_log]\npath='{}'\nkey_file='{}'\n\
             [server.audit_log.lifecycle]\nmax_segment_bytes=16384\nmax_age_seconds=3600\ncheckpoint_file='{}'\n",
            dir.path().join("admin.token").display(),
            local.join("audit.jsonl").display(),
            key.display(),
            checkpoint.display(),
        );
        let config = parse(original.as_bytes())?;
        audit_log::initialize(
            config.server.audit_log.as_ref().expect("audit config"),
            None,
        )?;
        let agent = Agent {
            store: dir.path().to_owned(),
            node: "node".into(),
            cfg: dir.path().join("gateway.toml"),
            journal: dir.path().join("fleet.json"),
            backup: dir.path().join("previous.toml"),
            probe: None,
            healthy_seconds: 0,
            allow_legacy_server: false,
        };
        fs::write(&agent.cfg, &original)?;
        let candidate = original.replace("body='current'", "body='candidate'");
        let file = payload(&agent.store, 1, &agent.node);
        fs::create_dir_all(file.parent().expect("payload parent"))?;
        fs::write(file, &candidate)?;
        let target = Target::new(1, false, candidate.as_bytes(), None);
        let mut builder = ServerBuilder::from_config_file(&agent.cfg).map_err(io::Error::other)?;
        if guarded {
            builder = builder.with_aegis_policy(
                AegisPolicy::from_toml_str("version=1\nmode='enforce'\nrequire_audit_log=true")
                    .expect("policy"),
            );
        }
        let builder = builder.build().expect("build");
        drop(admin);
        let server = builder.start().await.expect("start");
        Ok(Self {
            _dir: dir,
            agent,
            server,
            original,
            candidate,
            checkpoint,
            target,
        })
    }

    fn interrupt_checkpoint(&self) -> io::Result<()> {
        fs::rename(&self.checkpoint, self.agent.store.join("saved-head"))?;
        fs::create_dir(&self.checkpoint)
    }

    fn audit_failures(&self) -> u64 {
        self.server
            .metrics()
            .render_prometheus()
            .lines()
            .find_map(|line| line.strip_prefix("gateaegis_audit_log_failures_total "))
            .expect("audit metric")
            .parse()
            .expect("failure count")
    }
}

#[tokio::test]
async fn real_audit_refusal_restores_fleet_and_converges_rollback() -> io::Result<()> {
    for guarded in [false, true] {
        let node = LiveAuditNode::start(guarded).await?;
        let generation = node.server.current_generation();
        node.interrupt_checkpoint()?;
        let error = node
            .agent
            .reconcile(&node.target)
            .await
            .expect_err("confirmed refusal");
        assert!(
            error
                .to_string()
                .contains("audit unavailable before configuration publication")
        );
        assert_eq!(
            node.audit_failures(),
            6,
            "five configuration observations and one reload intent"
        );
        assert_eq!(fs::read_to_string(&node.agent.cfg)?, node.original);
        assert_eq!(load::<Journal>(&node.agent.journal)?.result, Some(false));
        assert!(node.agent.reconcile(&node.target).await.is_err());
        assert_eq!(
            node.audit_failures(),
            8,
            "repeat poll only observes configuration"
        );
        let rollback = Target {
            rollback: true,
            ..node.target.clone()
        };
        assert_eq!(node.agent.reconcile(&rollback).await?, generation);
        assert_eq!(
            node.audit_failures(),
            12,
            "rollback only observes configuration"
        );
        assert_eq!(node.server.current_generation(), generation);
        assert_eq!(fs::read_to_string(&node.agent.cfg)?, node.original);
        let journal = load::<Journal>(&node.agent.journal)?;
        assert_eq!(journal.target, rollback);
        assert_eq!(journal.result, Some(true));
        node.server.shutdown_gracefully().await.expect("shutdown");
    }
    Ok(())
}

#[tokio::test]
async fn real_audit_refusal_preserves_previously_deployed_fleet_release() -> io::Result<()> {
    let node = LiveAuditNode::start(false).await?;
    let generation = node.agent.reconcile(&node.target).await?;
    node.interrupt_checkpoint()?;
    let journal = fs::read(&node.agent.journal)?;
    let rollback = Target {
        rollback: true,
        ..node.target.clone()
    };
    let error = node
        .agent
        .reconcile(&rollback)
        .await
        .expect_err("refused rollback");
    assert!(
        error
            .to_string()
            .contains("audit unavailable before configuration publication")
    );
    assert_eq!(node.server.current_generation(), generation);
    assert_eq!(fs::read_to_string(&node.agent.cfg)?, node.candidate);
    assert_eq!(fs::read(&node.agent.journal)?, journal);
    node.server.shutdown_gracefully().await.expect("shutdown");
    Ok(())
}
