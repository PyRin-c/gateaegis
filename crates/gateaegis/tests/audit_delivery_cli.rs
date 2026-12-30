//! Exercise mounted archive and verified HTTPS delivery through the standalone CLI.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use gateaegis_core::acme::local::{Authority, Purpose};
use gateaegis_core::{AdminClient, Config, ServerBuilder};
use gateaegis_platform::AdminEndpoint;
use gateaegis_tls::{
    GateAegisCertResolver, SniCertTable, TlsPolicySpec, build_tcp_server_config,
    load_certificate_from_pem_bytes,
};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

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

#[derive(Default)]
struct Receiver {
    siem: AtomicU16,
    notification: AtomicU16,
    posts: Mutex<Vec<(String, String, Value)>>,
}

impl Receiver {
    fn check_retries(&self, original_incident: &(String, String, Value)) {
        let posts = self.posts.lock().unwrap();
        assert!(posts.iter().all(|post| post.0 != "/unexpected-redirect"));
        let first_incident: Vec<_> = posts
            .iter()
            .filter(|post| post.1 == original_incident.1)
            .collect();
        assert_eq!(first_incident, vec![original_incident; 3]);
        let events: Vec<_> = posts.iter().filter(|post| post.0 == "/siem").collect();
        assert_eq!(events[0].1, events[1].1);
        assert!(
            events
                .iter()
                .all(|event| event.2["event"].get("actor").is_none())
        );
    }

    async fn request(
        &self,
        request: Request<Incoming>,
    ) -> Result<Response<Full<Bytes>>, http::Error> {
        let path = request.uri().path().to_owned();
        let code = match path.as_str() {
            "/siem" => {
                assert_eq!(request.headers()["authorization"], "Bearer siem-dummy");
                self.siem.load(Ordering::Relaxed)
            }
            "/incident" => {
                assert_eq!(request.headers()["authorization"], "Bearer incident-dummy");
                self.notification.load(Ordering::Relaxed)
            }
            _ => 404,
        };
        let id = request.headers()["idempotency-key"]
            .to_str()
            .unwrap()
            .to_owned();
        let body = Limited::new(request.into_body(), 8192)
            .collect()
            .await
            .unwrap();
        let payload: Value = serde_json::from_slice(&body.to_bytes()).unwrap();
        assert_eq!(payload["id"], id);
        self.posts.lock().unwrap().push((path, id, payload));
        Response::builder()
            .status(StatusCode::from_u16(code).unwrap())
            .header("location", "/unexpected-redirect")
            .body(Full::new(Bytes::from_static(b"unused response data")))
    }
}

async fn receiver(root: &Path) -> (String, Arc<Receiver>, tokio::task::JoinHandle<()>) {
    let authority = Authority::create(Purpose::Server).unwrap();
    let pem = Authority::trust_pem(&authority.certificate);
    let issuer = Authority::open(Purpose::Server, &authority.certificate, authority.key).unwrap();
    let identity = issuer.server(&["127.0.0.1".into()]).unwrap();
    protected(&root.join("siem.pem"), pem.as_bytes());
    protected(&root.join("alert.pem"), pem.as_bytes());
    let policy = TlsPolicySpec::default();
    let bundle = identity.bundle();
    let certificate =
        load_certificate_from_pem_bytes("receiver", bundle.as_bytes(), bundle.as_bytes(), &policy)
            .unwrap();
    let mut table = SniCertTable::new(false);
    table.set_default(certificate);
    let tls = build_tcp_server_config(
        &policy,
        Arc::new(GateAegisCertResolver::new(table)),
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://127.0.0.1:{}",
        listener.local_addr().unwrap().port()
    );
    let receiver = Arc::new(Receiver::default());
    let requests = Arc::clone(&receiver);
    let task = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let requests = Arc::clone(&requests);
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(socket).await {
                    let _ = http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(tls),
                            service_fn(|request| requests.request(request)),
                        )
                        .await;
                }
            });
        }
    });
    (url, receiver, task)
}

struct Fixture {
    root: tempfile::TempDir,
    config: PathBuf,
    settings: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let path = root.path();
        for dir in ["local", "checkpoint", "spool"] {
            mkdir(&path.join(dir));
        }
        protected(&path.join("key"), &[41; 32]);
        protected(&path.join("siem.token"), b"siem-dummy\n");
        protected(&path.join("incident.token"), b"incident-dummy\n");
        let config = path.join("gateway.toml");
        let settings = path.join("delivery.toml");
        let home = path.display();
        fs::write(
            &config,
            format!(
                "[[listeners]]\nid='local'\nprotocol='http'\nbind='127.0.0.1:0'\n\
             [admin]\ntype='loopback_token'\nbind='127.0.0.1:0'\ntoken_file='{home}/admin.token'\n\
             [server.audit_log]\npath='{home}/local/audit.jsonl'\nkey_file='{home}/key'\n\
             [server.audit_log.lifecycle]\nmax_segment_bytes=8704\nmax_age_seconds=3600\n\
             checkpoint_file='{home}/checkpoint/head'\n",
            ),
        )
        .unwrap();
        Self {
            root,
            config,
            settings,
        }
    }

    fn configure(&self, url: &str) {
        let home = self.root.path().display();
        let example = include_str!("../../../examples/gateaegis.audit-delivery.toml")
            .replace("gateway-01", "integration-stream")
            .replace(
                "/var/lib/gateaegis-delivery/integration-stream",
                &format!("{home}/spool"),
            )
            .replace(
                "/mnt/gateaegis-delivery-vault/integration-stream",
                &format!("{home}/vault"),
            )
            .replace(
                "/etc/gateaegis-delivery/siem.token",
                &format!("{home}/siem.token"),
            )
            .replace(
                "/etc/gateaegis-delivery/siem-ca.pem",
                &format!("{home}/siem.pem"),
            )
            .replace(
                "/etc/gateaegis-delivery/alerts.token",
                &format!("{home}/incident.token"),
            )
            .replace(
                "/etc/gateaegis-delivery/alerts-ca.pem",
                &format!("{home}/alert.pem"),
            )
            .replace(
                "https://siem.example.net/v1/gateaegis-audit",
                &format!("{url}/siem"),
            )
            .replace(
                "https://alerts.example.net/v1/gateaegis-incidents",
                &format!("{url}/incident"),
            )
            .replace('\"', "'");
        protected(&self.settings, example.as_bytes());
    }

    fn command(&self, action: &str) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_gateaegis"));
        command
            .args(["audit", "--config"])
            .arg(&self.config)
            .arg(action);
        if action != "initialize" {
            command.arg("--settings").arg(&self.settings);
        }
        if action == "deliver" {
            command.arg("--once");
        }
        command.output().unwrap()
    }

    fn poll(&self, healthy: bool) -> Value {
        let output = self.command("deliver");
        assert_eq!(output.status.success(), healthy, "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_delivery_cli_retries_tls_storage_and_persisted_incident() {
    let fixture = Fixture::new();
    let root = fixture.root.path();
    let (url, receiver, task) = receiver(root).await;
    fixture.configure(&url);
    assert!(fixture.command("initialize").status.success());
    let server = ServerBuilder::new(Config::load_file(&fixture.config).unwrap())
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let client = AdminClient::new(AdminEndpoint::LoopbackToken {
        bind: server.bound_admin().unwrap().local_addr.unwrap(),
        token_file: root.join("admin.token"),
    })
    .unwrap();
    for _ in 0..45 {
        assert_eq!(client.healthz().await.unwrap().status, "ok");
    }
    let trust = fs::read(root.join("siem.pem")).unwrap();
    let wrong = Authority::create(Purpose::Server).unwrap();
    fs::write(
        root.join("siem.pem"),
        Authority::trust_pem(&wrong.certificate),
    )
    .unwrap();
    receiver.siem.store(307, Ordering::Relaxed);
    receiver.notification.store(503, Ordering::Relaxed);
    let first = fixture.poll(false);
    assert_eq!(first["storage_error"], "storage_unavailable");
    assert_eq!(first["siem_error"], "http_unavailable");
    assert_eq!(first["notification_error"], "http_rejected");
    assert_eq!(first["pending_notifications"], 1);
    assert!(!root.join("vault").exists());
    let saved = fixture.command("delivery-status");
    assert!(saved.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&saved.stdout).unwrap(),
        first
    );
    let original_incident = receiver.posts.lock().unwrap()[0].clone();
    assert_eq!(original_incident.0, "/incident");
    assert!(!original_incident.2.to_string().contains("siem-dummy"));

    fs::write(root.join("siem.pem"), trust).unwrap();
    let vault = root.join("vault");
    mkdir(&vault);
    protected(
        &vault.join(".gateaegis-audit-destination"),
        b"gateaegis-audit-delivery-v1\nintegration-stream\n",
    );
    let staged = fs::read_dir(root.join("spool"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "jsonl"))
        .min()
        .unwrap();
    let delivered = vault.join(staged.file_name().unwrap());
    let staged_bytes = fs::read(staged).unwrap();
    protected(&delivered, &staged_bytes);
    protected(
        &vault.join(".gateaegis-audit-incoming"),
        b"interrupted copy",
    );
    let redirect = fixture.poll(false);
    assert_eq!(redirect["siem_error"], "http_rejected");
    assert_eq!(redirect["storage_sequence"], redirect["queued_sequence"]);
    assert_eq!(redirect["siem_sequence"], 0);
    assert_eq!(redirect["pending_notifications"], 2);
    assert_eq!(fs::read(delivered).unwrap(), staged_bytes);
    assert!(!vault.join(".gateaegis-audit-incoming").exists());

    receiver.notification.store(204, Ordering::Relaxed);
    receiver.siem.store(200, Ordering::Relaxed);
    let resumed = fixture.poll(false);
    assert_eq!(resumed["pending_notifications"], 1);
    assert_eq!(resumed["siem_sequence"], resumed["storage_sequence"]);
    assert_eq!(resumed["pending_bytes"], 0);
    let finished = fixture.poll(true);
    assert_eq!(finished["pending_notifications"], 0);
    assert!(
        finished["checkpoint_sequence"].as_u64().unwrap()
            > finished["storage_sequence"].as_u64().unwrap()
    );
    receiver.check_retries(&original_incident);
    check_vault_reconciliation(&fixture, &vault);
    assert_eq!(client.healthz().await.unwrap().status, "ok");
    server.shutdown_gracefully().await.unwrap();
    task.abort();
}

fn check_vault_reconciliation(fixture: &Fixture, vault: &Path) {
    let segment = fs::read_dir(vault)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "jsonl"))
        .unwrap();
    let original = fs::read(&segment).unwrap();
    fs::write(&segment, b"damaged archival bytes").unwrap();
    assert_eq!(fixture.poll(false)["storage_error"], "storage_integrity");
    assert_eq!(fs::read(&segment).unwrap(), b"damaged archival bytes");
    fs::write(&segment, &original).unwrap();
    let missing = fixture.root.path().join("missing-segment");
    fs::rename(&segment, &missing).unwrap();
    assert_eq!(fixture.poll(false)["storage_error"], "storage_integrity");
    fs::rename(&missing, &segment).unwrap();
    let duplicate = vault.join(".audit.jsonl.audit-00000000000000099999.jsonl");
    protected(&duplicate, &original);
    assert_eq!(fixture.poll(false)["storage_error"], "storage_integrity");
    fs::remove_file(duplicate).unwrap();
    fixture.poll(true);
}
