#![allow(clippy::expect_used)]

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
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
    let agent = Agent {
        store: dir.path().to_owned(),
        node: "node".into(),
        cfg: dir.path().join("gateway.toml"),
        journal: dir.path().join("fleet.json"),
        backup: dir.path().join("previous.toml"),
        probe: None,
        healthy_seconds: 0,
    };
    fs::write(&agent.cfg, &original)?;
    let file = payload(&agent.store, 1, &agent.node);
    fs::create_dir_all(file.parent().expect("payload parent"))?;
    fs::write(file, &next)?;
    let target = Target {
        revision: 1,
        sha256: digest(next.as_bytes()),
        rollback: false,
    };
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
            .expect_err("confirmed refusal");
        assert!(
            failure
                .to_string()
                .contains("audit unavailable before configuration publication")
        );
        assert_eq!(fs::read_to_string(&agent.cfg)?, original);
        assert_eq!(live(&Agent::client(original.as_bytes())?).await?, 17);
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
