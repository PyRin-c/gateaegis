//! Exercise mounted archive and verified HTTPS delivery through the standalone CLI.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs::{self, OpenOptions};
use std::io::{Read as _, Seek as _, Write as _};
use std::net::{SocketAddr, TcpListener as PortReservation};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use gateaegis_core::acme::local::{Authority, Purpose};
use gateaegis_core::admin::config_digest;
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
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;

struct Process(Child);

impl Process {
    fn spawn(command: &mut Command) -> Self {
        Self(
            command
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn capture(command: &mut Command) -> (ExitStatus, String) {
    let mut output = tempfile::tempfile().unwrap();
    let mut process = Process::spawn(command.stdout(output.try_clone().unwrap()));
    let status = timeout(Duration::from_secs(25), async {
        loop {
            if let Some(status) = process.0.try_wait().unwrap() {
                break status;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("CLI deadline");
    output.rewind().unwrap();
    let mut text = String::new();
    output.read_to_string(&mut text).unwrap();
    (status, text)
}

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_gateaegis"))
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

#[derive(Default)]
struct Receiver {
    siem: AtomicU16,
    notification: AtomicU16,
    posts: Mutex<Vec<(String, String, Value)>>,
    siem_authorization: Mutex<Option<SiemAuthorization>>,
    #[cfg(unix)]
    siem_ack_pause: Mutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
}

type SiemAuthorization = Box<dyn FnMut(&http::HeaderValue) + Send>;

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
                let mut check = self.siem_authorization.lock().unwrap();
                let authorization = &request.headers()["authorization"];
                if let Some(check) = check.as_mut() {
                    check(authorization);
                } else {
                    assert!(
                        authorization == "Bearer siem-dummy",
                        "unexpected SIEM authorization"
                    );
                }
                self.siem.load(Ordering::Relaxed)
            }
            "/incident" => {
                assert!(
                    request.headers()["authorization"] == "Bearer incident-dummy",
                    "unexpected incident authorization"
                );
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
        #[cfg(unix)]
        if path == "/siem" {
            let pause = self.siem_ack_pause.lock().unwrap().take();
            if let Some((started, release)) = pause {
                started.send(()).unwrap();
                release.await.unwrap();
            }
        }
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

    fn audit(&self, action: &str) -> Command {
        let mut command = cli();
        command
            .args(["audit", "--config"])
            .arg(&self.config)
            .arg(action);
        if matches!(action, "deliver" | "delivery-status") {
            command.arg("--settings").arg(&self.settings);
        }
        command
    }

    async fn command(&self, action: &str) -> (ExitStatus, String) {
        let mut command = self.audit(action);
        if action == "deliver" {
            command.arg("--once");
        }
        capture(&mut command).await
    }

    fn poll_limits(&self, records: usize, bytes: u64) {
        let settings = fs::read_to_string(&self.settings)
            .unwrap()
            .replace("poll_seconds = 5", "poll_seconds = 1")
            .replace(
                "siem_records_per_poll = 128",
                &format!("siem_records_per_poll = {records}"),
            )
            .replace(
                "max_pending_bytes = 1073741824",
                &format!("max_pending_bytes = {bytes}"),
            );
        fs::write(&self.settings, settings).unwrap();
    }

    async fn poll(&self, healthy: bool) -> Value {
        let (status, output) = self.command("deliver").await;
        assert_eq!(
            status.code(),
            Some(i32::from(!healthy)),
            "delivery exit status {status}"
        );
        serde_json::from_str(&output).unwrap()
    }

    fn vault(&self) -> PathBuf {
        let vault = self.root.path().join("vault");
        mkdir(&vault);
        protected(
            &vault.join(".gateaegis-audit-destination"),
            b"gateaegis-audit-delivery-v1\nintegration-stream\n",
        );
        vault
    }
}

async fn populate_journal(fixture: &Fixture) {
    let server = ServerBuilder::from_config_file(&fixture.config)
        .unwrap()
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    let client = AdminClient::new(AdminEndpoint::LoopbackToken {
        bind: server.bound_admin().unwrap().local_addr.unwrap(),
        token_file: fixture.root.path().join("admin.token"),
    })
    .unwrap();
    for _ in 0..45 {
        assert!(client.healthz().await.is_ok(), "authenticated audit read");
    }
    server.shutdown_gracefully().await.unwrap();
}

async fn wait_for_fixture(mut observed: impl FnMut() -> bool) {
    timeout(Duration::from_secs(20), async {
        while !observed() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("delivery fixture deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_delivery_migrates_oversized_legacy_startup_history() {
    let fixture = Fixture::new();
    let root = fixture.root.path();
    let (url, receiver, task) = receiver(root).await;
    fixture.configure(&url);
    let vault = fixture.vault();
    receiver.siem.store(204, Ordering::Relaxed);
    receiver.notification.store(204, Ordering::Relaxed);

    let managed = fs::read_to_string(&fixture.config).unwrap();
    let (legacy, _) = managed.split_once("[server.audit_log.lifecycle]").unwrap();
    fs::write(&fixture.config, legacy).unwrap();
    populate_journal(&fixture).await;
    let log = root.join("local/audit.jsonl");
    let original = fs::read(&log).unwrap();
    assert!(original.len() > 8704);
    let (verified, legacy_head) = capture(
        cli()
            .arg("verify-audit")
            .arg("--log")
            .arg(&log)
            .arg("--key-file")
            .arg(root.join("key")),
    )
    .await;
    assert!(verified.success());
    let legacy_head = legacy_head.trim();
    let legacy_end = legacy_head
        .split_once(':')
        .unwrap()
        .0
        .parse::<u64>()
        .unwrap();

    fs::write(&fixture.config, &managed).unwrap();
    let (initialized, _) = capture(
        fixture
            .audit("initialize")
            .args(["--legacy-checkpoint", legacy_head]),
    )
    .await;
    assert!(initialized.success());
    let server = ServerBuilder::from_config_file(&fixture.config)
        .unwrap()
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    server.shutdown_gracefully().await.unwrap();
    let seal = legacy_end + 1;
    let name = format!(".audit.jsonl.audit-{seal:020}.jsonl");
    let sealed = fs::read(root.join("local").join(&name)).unwrap();
    assert!(sealed.starts_with(&original) && sealed.len() > original.len());

    let settings = fs::read(&fixture.settings).unwrap();
    fixture.poll_limits(128, sealed.len() as u64 - 1);
    let blocked = fixture.poll(false).await;
    assert_eq!(blocked["spool_error"], "spool_full");
    assert_eq!(blocked["queued_sequence"], 0);
    assert_eq!(blocked["unqueued_segments"], 1);
    assert!(!vault.join(&name).exists());
    assert!(
        receiver
            .posts
            .lock()
            .unwrap()
            .iter()
            .all(|post| post.0 == "/incident")
    );

    fs::write(&fixture.settings, settings).unwrap();
    let complete = fixture.poll(true).await;
    assert_eq!(complete["storage_sequence"], seal);
    assert_eq!(complete["siem_sequence"], seal);
    assert_eq!(complete["pending_bytes"], 0);
    assert_eq!(complete["unqueued_segments"], 0);
    assert!(fs::read(vault.join(&name)).unwrap() == sealed);
    {
        let posts = receiver.posts.lock().unwrap();
        let siem: Vec<_> = posts
            .iter()
            .filter(|post| post.0 == "/siem")
            .map(|post| &post.2)
            .collect();
        assert!(
            siem.iter()
                .map(|event| event["sequence"].as_u64().unwrap())
                .eq(1..=seal)
        );
        assert_eq!(siem[0]["event"]["operation"], "activate_configuration");
        assert_eq!(siem.last().unwrap()["event"]["kind"], "seal");
    }
    restore_from_delivered_seal(&fixture, &vault.join(&name), &managed, legacy_head).await;
    task.abort();
}

async fn restore_from_delivered_seal(
    fixture: &Fixture,
    seal: &Path,
    config: &str,
    legacy_head: &str,
) {
    let root = fixture.root.path();
    let backup = root.join("recovery");
    mkdir(&backup);
    let (saved, current) = capture(fixture.audit("backup").arg("--destination").arg(&backup)).await;
    assert!(saved.success());
    let staged = backup.join(seal.file_name().unwrap());
    fs::remove_file(&staged).unwrap();
    protected(&staged, &fs::read(seal).unwrap());
    mkdir(&root.join("restored"));
    fs::write(
        &fixture.config,
        config.replace("/local/audit.jsonl", "/restored/audit.jsonl"),
    )
    .unwrap();
    let (restored, _) = capture(fixture.audit("restore").arg("--source").arg(&backup)).await;
    assert!(restored.success());
    let (verified, head) = capture(
        cli()
            .arg("verify-audit")
            .arg("--config")
            .arg(&fixture.config)
            .arg("--checkpoint")
            .arg(legacy_head),
    )
    .await;
    assert!(
        verified.success() && head == current,
        "recovery must match the original checkpoint"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_delivery_reuses_credentials_within_poll_and_reloads_them_between_polls() {
    let fixture = Fixture::new();
    let root = fixture.root.path();
    let (url, receiver, task) = receiver(root).await;
    fixture.configure(&url);
    fixture.poll_limits(2, 262_144);
    fixture.vault();
    assert!(fixture.command("initialize").await.0.success());
    populate_journal(&fixture).await;
    receiver.siem.store(204, Ordering::Relaxed);
    receiver.notification.store(204, Ordering::Relaxed);

    let ca = root.join("siem.pem");
    let trusted = fs::read(&ca).unwrap();
    let wrong = Authority::create(Purpose::Server).unwrap();
    let wrong = Authority::trust_pem(&wrong.certificate);
    let siem_ca = ca.clone();
    let token = root.join("siem.token");
    let mut requests = 0;
    *receiver.siem_authorization.lock().unwrap() = Some(Box::new(move |header| {
        requests += 1;
        let expected = if requests <= 2 {
            "Bearer siem-dummy"
        } else {
            "Bearer siem-next"
        };
        assert!(
            header == expected,
            "authorization must match the poll's protected file snapshot"
        );
        if requests == 1 {
            fs::write(&token, b"siem-next\n").unwrap();
            fs::write(&siem_ca, wrong.as_bytes()).unwrap();
        }
    }));
    let _daemon = Process::spawn(fixture.audit("deliver").stdout(Stdio::null()));
    wait_for_fixture(|| {
        let posts = receiver.posts.lock().unwrap();
        posts.iter().any(|post| {
            post.0 == "/incident" && post.2["status"]["siem_error"] == "http_unavailable"
        })
    })
    .await;
    assert_eq!(
        receiver
            .posts
            .lock()
            .unwrap()
            .iter()
            .filter(|post| post.0 == "/siem")
            .count(),
        2
    );
    fs::write(ca, trusted).unwrap();
    wait_for_fixture(|| {
        receiver
            .posts
            .lock()
            .unwrap()
            .iter()
            .filter(|post| post.0 == "/siem")
            .count()
            >= 4
    })
    .await;
    task.abort();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_delivery_sigterm_waits_for_the_active_poll_receipt() {
    let fixture = Fixture::new();
    let (url, receiver, task) = receiver(fixture.root.path()).await;
    fixture.configure(&url);
    fixture.poll_limits(1, 262_144);
    fixture.vault();
    assert!(fixture.command("initialize").await.0.success());
    populate_journal(&fixture).await;
    receiver.siem.store(204, Ordering::Relaxed);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    *receiver.siem_ack_pause.lock().unwrap() = Some((started_tx, release_rx));
    let mut daemon = Process::spawn(fixture.audit("deliver").stdout(Stdio::null()));
    timeout(Duration::from_secs(10), started_rx)
        .await
        .unwrap()
        .unwrap();
    let (sent, _) =
        capture(Command::new("kill").args(["-s", "TERM", &daemon.0.id().to_string()])).await;
    assert!(sent.success());
    assert!(
        daemon.0.try_wait().unwrap().is_none(),
        "poll still awaiting a receipt"
    );
    release_tx.send(()).unwrap();
    let mut exit = None;
    wait_for_fixture(|| {
        exit = daemon.0.try_wait().unwrap();
        exit.is_some()
    })
    .await;
    assert!(
        exit.unwrap().success(),
        "SIGTERM must stop the delivery daemon cleanly"
    );
    let (status, saved) = fixture.command("delivery-status").await;
    assert!(status.success());
    assert_eq!(
        serde_json::from_str::<Value>(&saved).unwrap()["siem_record_sequence"],
        1
    );
    assert_eq!(fixture.poll(true).await["siem_record_sequence"], 2);
    let posts = receiver.posts.lock().unwrap();
    assert_eq!(posts.len(), 2);
    assert_eq!(posts[0].2["sequence"], 1);
    assert_eq!(posts[1].2["sequence"], 2);
    task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_delivery_cli_retries_tls_storage_and_persisted_incident() {
    let fixture = Fixture::new();
    let root = fixture.root.path();
    let (url, receiver, task) = receiver(root).await;
    fixture.configure(&url);
    assert!(fixture.command("initialize").await.0.success());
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
    let first = fixture.poll(false).await;
    assert_eq!(first["storage_error"], "storage_unavailable");
    assert_eq!(first["siem_error"], "http_unavailable");
    assert_eq!(first["notification_error"], "http_rejected");
    assert_eq!(first["pending_notifications"], 1);
    assert!(!root.join("vault").exists());
    let (status, saved) = fixture.command("delivery-status").await;
    assert!(status.success());
    assert_eq!(serde_json::from_str::<Value>(&saved).unwrap(), first);
    let original_incident = receiver.posts.lock().unwrap()[0].clone();
    assert_eq!(original_incident.0, "/incident");
    assert!(!original_incident.2.to_string().contains("siem-dummy"));

    fs::write(root.join("siem.pem"), trust).unwrap();
    let vault = fixture.vault();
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
    let redirect = fixture.poll(false).await;
    assert_eq!(redirect["siem_error"], "http_rejected");
    assert_eq!(redirect["storage_sequence"], redirect["queued_sequence"]);
    assert_eq!(redirect["siem_sequence"], 0);
    assert_eq!(redirect["pending_notifications"], 2);
    assert_eq!(fs::read(delivered).unwrap(), staged_bytes);
    assert!(!vault.join(".gateaegis-audit-incoming").exists());

    receiver.notification.store(204, Ordering::Relaxed);
    receiver.siem.store(200, Ordering::Relaxed);
    let resumed = fixture.poll(false).await;
    assert_eq!(resumed["pending_notifications"], 1);
    assert_eq!(resumed["siem_sequence"], resumed["storage_sequence"]);
    assert_eq!(resumed["pending_bytes"], 0);
    let finished = fixture.poll(true).await;
    assert_eq!(finished["pending_notifications"], 0);
    assert!(
        finished["checkpoint_sequence"].as_u64().unwrap()
            > finished["storage_sequence"].as_u64().unwrap()
    );
    receiver.check_retries(&original_incident);
    check_vault_reconciliation(&fixture, &vault).await;
    assert_eq!(client.healthz().await.unwrap().status, "ok");
    server.shutdown_gracefully().await.unwrap();
    task.abort();
}

async fn check_vault_reconciliation(fixture: &Fixture, vault: &Path) {
    let segment = fs::read_dir(vault)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "jsonl"))
        .unwrap();
    let original = fs::read(&segment).unwrap();
    fs::write(&segment, b"damaged archival bytes").unwrap();
    assert_eq!(
        fixture.poll(false).await["storage_error"],
        "storage_integrity"
    );
    assert_eq!(fs::read(&segment).unwrap(), b"damaged archival bytes");
    fs::write(&segment, &original).unwrap();
    let missing = fixture.root.path().join("missing-segment");
    fs::rename(&segment, &missing).unwrap();
    assert_eq!(
        fixture.poll(false).await["storage_error"],
        "storage_integrity"
    );
    fs::rename(&missing, &segment).unwrap();
    let duplicate = vault.join(".audit.jsonl.audit-00000000000000099999.jsonl");
    protected(&duplicate, &original);
    assert_eq!(
        fixture.poll(false).await["storage_error"],
        "storage_integrity"
    );
    fs::remove_file(duplicate).unwrap();
    fixture.poll(true).await;
}

fn fleet(root: &Path, args: &[&str]) -> Command {
    let mut command = cli();
    command
        .current_dir(root)
        .arg("fleet")
        .args(args)
        .args(["--store", "fleet-store"]);
    command
}

async fn expect_generation(client: &AdminClient, generation: u64, config: &str) {
    let expected_digest = config_digest(config.as_bytes());
    timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(Some(active)) = client.active_config().await
                && active.health.generation >= generation
            {
                assert_eq!(active.health.generation, generation);
                let matches = active.sha256.as_deref() == Some(expected_digest.as_str());
                assert!(
                    matches,
                    "expected the fixture bytes for generation {generation}"
                );
                return;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("running generation deadline");
}

async fn reload_outside_fleet(server: &Process, client: &AdminClient, config: &str) {
    #[cfg(unix)]
    {
        let (status, _) =
            capture(Command::new("kill").args(["-s", "HUP", &server.0.id().to_string()])).await;
        assert!(status.success(), "send SIGHUP to the fixture server");
    }
    #[cfg(not(unix))]
    {
        let _ = server;
        assert!(client.reload(false).await.is_ok(), "direct Admin reload");
    }
    expect_generation(client, 3, config).await;
}

async fn fleet_status(root: &Path) -> Value {
    let (status, output) = capture(&mut fleet(root, &["status"])).await;
    assert!(status.success());
    serde_json::from_str(&output).unwrap()
}

fn fleet_config(template: &str, audit: &str, public: SocketAddr, admin: SocketAddr) -> String {
    let (_, audit) = audit.split_once("[server.audit_log]").unwrap();
    let frontend = template
        .replace("127.0.0.1:8080", &public.to_string())
        .replace("127.0.0.1:9909", &admin.to_string())
        .replace("fleet-demo-admin.token", "admin.token");
    format!("{frontend}\n[server.audit_log]{audit}")
}

async fn deploy_and_detect_disk_only_restore(
    fixture: &Fixture,
    server: &Process,
    client: &AdminClient,
    public: SocketAddr,
    candidate: &str,
) {
    let root = fixture.root.path();
    fs::write(root.join("fleet-integrity.candidate.toml"), candidate).unwrap();
    let plan = include_str!("../../../examples/fleet-integrity.plan.toml");
    fs::write(
        root.join("plan.toml"),
        plan.replace("timeout_seconds = 30", "timeout_seconds = 15"),
    )
    .unwrap();
    fs::write(
        root.join("next.toml"),
        plan.replace("revision = 1", "revision = 2"),
    )
    .unwrap();
    mkdir(&root.join("fleet-store"));
    let mut watch = fleet(
        root,
        &[
            "watch",
            "--node",
            "demo",
            "--config",
            "gateway.toml",
            "--healthy-seconds",
            "0",
        ],
    );
    watch.args([
        "--probe",
        &public.to_string(),
        "--probe-host",
        "health.test",
        "--probe-body",
        "ready",
    ]);
    let watcher = Process::spawn(watch.stdout(Stdio::null()));
    let (status, _) = capture(&mut fleet(root, &["deploy", "--plan", "plan.toml"])).await;
    assert!(status.success(), "Fleet deploy exit status {status}");
    let accepted = fleet_status(root).await;
    assert_eq!(accepted["accepted"].as_bool(), Some(true));
    assert_eq!(accepted["phase"].as_str(), Some("committed"));
    assert_eq!(accepted["receipt"]["integrity"].as_str(), Some("match"));
    expect_generation(client, 2, candidate).await;
    drop(watcher);

    let outside = candidate.replace("body = \"release 1\"", "body = \"outside-fleet\"");
    assert!(
        outside.contains("body = \"outside-fleet\""),
        "replace the fixture release marker"
    );
    fs::write(&fixture.config, &outside).unwrap();
    reload_outside_fleet(server, client, &outside).await;
    fs::write(&fixture.config, candidate).unwrap();
    assert_eq!(capture(watch.arg("--once")).await.0.code(), Some(1));
    let stopped = fleet_status(root).await;
    assert_eq!(stopped["accepted"].as_bool(), Some(false));
    assert_eq!(stopped["receipt"]["integrity"].as_str(), Some("mismatch"));
    assert_eq!(
        stopped["receipt"]["reason"].as_str(),
        Some("active_config_mismatch")
    );
    assert_eq!(stopped["receipt"]["observed_generation"].as_u64(), Some(3));
    for args in [
        ["deploy", "--plan", "next.toml"],
        ["rollback", "--revision", "1"],
    ] {
        assert_eq!(capture(&mut fleet(root, &args)).await.0.code(), Some(1));
    }
    assert_eq!(fleet_status(root).await["revision"].as_u64(), Some(1));
    let disk_is_approved = fs::read_to_string(&fixture.config).unwrap() == candidate;
    assert!(disk_is_approved, "Fleet left the restored file on disk");
    expect_generation(client, 3, &outside).await;
}

fn verify_delivered_history(vault: &Path, receiver: &Receiver, storage_sequence: u64) {
    let mut archived = Vec::new();
    for entry in fs::read_dir(vault).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "jsonl") {
            continue;
        }
        let mut segment: Vec<Value> = fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let seal = segment.last().expect("nonempty segment");
        assert_eq!(seal["record"]["kind"].as_str(), Some("seal"));
        assert!(seal["sequence"].as_u64().unwrap() <= storage_sequence);
        archived.append(&mut segment);
    }

    let posts = receiver.posts.lock().unwrap();
    let mut previous_sequence = 0;
    for (operation, result, generation) in [
        ("activate_configuration", "succeeded", 1),
        ("conditional_reload", "succeeded", 2),
        ("reload", "succeeded", 3),
        ("check_configuration", "denied", 3),
    ] {
        let entry = archived
            .iter()
            .find(|entry| {
                let record = &entry["record"];
                record["operation"] == operation
                    && record["result"] == result
                    && record["generation"] == generation
            })
            .expect("expected event in the sealed vault");
        let sequence = entry["sequence"].as_u64().unwrap();
        assert!(sequence > previous_sequence);
        previous_sequence = sequence;
        let record = &entry["record"];
        if matches!(operation, "conditional_reload" | "reload") {
            let intent = record["intent_sequence"].as_u64().unwrap();
            assert!(archived.iter().any(|entry| {
                entry["sequence"] == intent
                    && entry["record"]["operation"] == operation
                    && entry["record"]["result"] == "started"
            }));
            #[cfg(unix)]
            if generation == 3 {
                assert_eq!(record["endpoint"].as_str(), Some("signal_reload"));
            }
        } else if operation == "check_configuration" {
            assert_eq!(record["reason"].as_str(), Some("active_config_mismatch"));
        } else {
            assert_eq!(record["endpoint"].as_str(), Some("server_startup"));
            assert!(
                record.get("target_id").is_some(),
                "startup instance in restricted audit"
            );
        }
        let event = posts
            .iter()
            .find(|(path, _, payload)| path == "/siem" && payload["sequence"] == sequence)
            .map(|(_, _, payload)| &payload["event"])
            .expect("SIEM acknowledged the archived event");
        for field in ["operation", "result", "generation", "reason"] {
            assert!(
                event[field] == record[field],
                "redacted record field {field}"
            );
        }
        for field in ["actor", "authentication", "endpoint", "target_id"] {
            assert!(event.get(field).is_none(), "private record field {field}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fleet_drift_is_held_and_its_sealed_audit_is_delivered() {
    let fixture = Fixture::new();
    let root = fixture.root.path();
    let public_port = PortReservation::bind("127.0.0.1:0").unwrap();
    let public = public_port.local_addr().unwrap();
    let admin_port = PortReservation::bind("127.0.0.1:0").unwrap();
    let admin = admin_port.local_addr().unwrap();
    let audit = fs::read_to_string(&fixture.config).unwrap();
    let original = fleet_config(
        include_str!("../../../examples/fleet-integrity.node.toml"),
        &audit,
        public,
        admin,
    );
    let candidate = fleet_config(
        include_str!("../../../examples/fleet-integrity.candidate.toml"),
        &audit,
        public,
        admin,
    );
    fs::write(&fixture.config, &original).unwrap();
    let (url, receiver, task) = receiver(root).await;
    receiver.siem.store(204, Ordering::Relaxed);
    receiver.notification.store(204, Ordering::Relaxed);
    fixture.configure(&url);
    let vault = fixture.vault();
    assert!(fixture.command("initialize").await.0.success());
    drop((public_port, admin_port));
    let server = Process::spawn(
        cli()
            .current_dir(root)
            .args(["run", "--config", "gateway.toml"])
            .stdout(Stdio::null()),
    );
    let client = AdminClient::new(AdminEndpoint::LoopbackToken {
        bind: admin,
        token_file: root.join("admin.token"),
    })
    .unwrap();
    expect_generation(&client, 1, &original).await;
    deploy_and_detect_disk_only_restore(&fixture, &server, &client, public, &candidate).await;

    // Advance the real managed writer far enough to seal the drift checkpoint.
    timeout(Duration::from_secs(15), async {
        for _ in 0..45 {
            assert!(client.healthz().await.is_ok(), "authenticated audit read");
        }
    })
    .await
    .expect("audit rotation deadline");
    let delivered = fixture.poll(true).await;
    let stored = delivered["storage_sequence"].as_u64().unwrap();
    assert!(stored > 0);
    assert_eq!(delivered["siem_sequence"].as_u64(), Some(stored));
    assert_eq!(delivered["pending_bytes"].as_u64(), Some(0));
    assert_eq!(delivered["unqueued_segments"].as_u64(), Some(0));
    verify_delivered_history(&vault, &receiver, stored);
    assert_eq!(
        fixture.poll(true).await["storage_sequence"].as_u64(),
        Some(stored)
    );
    let (status, persisted) = fixture.command("delivery-status").await;
    assert!(status.success());
    assert_eq!(
        serde_json::from_str::<Value>(&persisted).unwrap()["storage_sequence"].as_u64(),
        Some(stored)
    );
    task.abort();
}
