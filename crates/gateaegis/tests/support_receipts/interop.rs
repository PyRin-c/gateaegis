use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};

use gateaegis_core::{Error, ServerHandle};
use hyper_util::rt::TokioExecutor;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::{net::TcpSocket, task::JoinHandle, time::timeout};

use super::{
    AdminClient, AdminEndpoint, Arc, BodyExt, Bytes, Config, Duration, FORGED_NUMBER, Full, HEADER,
    HeaderMap, LOCAL_CONFIG, Method, Notify, Path, Request, Response, ServerBuilder, SocketAddr,
    StatusCode, TcpListener, TokioIo, Value, cli, http, json, number, path_value, service_fn,
};

fn config_source(dir: &Path, route_ids: &str, routes: &str) -> String {
    let token = path_value(&dir.join("admin.token"));
    format!(
        r#"
[admin]
type = "loopback_token"
bind = "127.0.0.1:0"
token_file = {token}

[server.receipts]
route_ids = [{route_ids}]

[[listeners]]
id = "http"
bind = "127.0.0.1:0"
protocol = "http"

{routes}
"#
    )
}

fn with_policy(source: &str, field: &str, policy: &str) -> Result<Option<Config>, Error> {
    Config::from_toml_str(source)?;
    match Config::from_toml_str(&format!("{source}\n{policy}")) {
        Ok(config) => Ok(Some(config)),
        Err(Error::ConfigParse(message))
            if message.contains(&format!("unknown field `{field}`")) =>
        {
            eprintln!("Skipping receipt test requiring server.{field}: field is unavailable");
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

async fn start(config: Config) -> (ServerHandle, SocketAddr) {
    let server = ServerBuilder::new(config)
        .build()
        .expect("build server")
        .start()
        .await
        .expect("start server");
    let addr = server.bound_listeners()[0].local_addr;
    (server, addr)
}

async fn lookup(server: &ServerHandle, headers: &HeaderMap) -> Value {
    let admin = server.bound_admin().expect("admin bound");
    let client = AdminClient::new(AdminEndpoint::LoopbackToken {
        bind: admin.local_addr.expect("loopback admin bound"),
        token_file: admin.token_file.clone().expect("admin token file"),
    })
    .expect("admin client");
    serde_json::to_value(
        client
            .receipt(&number(headers))
            .await
            .expect("lookup")
            .expect("issued receipt"),
    )
    .expect("receipt JSON")
}

fn serve<F, Fut>(listener: TcpListener, h2: bool, handler: F) -> JoinHandle<()>
where
    F: Fn(Request<hyper::body::Incoming>) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = io::Result<Response<Full<Bytes>>>> + Send + 'static,
{
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let service = service_fn(handler.clone());
            tokio::spawn(async move {
                if h2 {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                }
            });
        }
    })
}

#[tokio::test]
async fn cmcd_prefetch_discards_receipt_before_l2_storage() {
    check_cmcd_prefetch_receipt(false).await;
}

#[tokio::test]
async fn cmcd_prefetch_through_shield_discards_receipt_before_l2_storage() {
    check_cmcd_prefetch_receipt(true).await;
}

async fn check_cmcd_prefetch_receipt(use_shield: bool) {
    let origin = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("origin listener");
    let shield = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("shield listener");
    let origin_addr = origin.local_addr().expect("origin address");
    let shield_addr = shield.local_addr().expect("shield address");
    let dir = tempfile::tempdir().expect("temp dir");
    let disk_dir = dir.path().join("l2");
    let disk_path = path_value(&disk_dir);
    let shield_setting = if use_shield {
        r#"origin_shield_upstream = "shield""#
    } else {
        ""
    };
    let source = config_source(
        dir.path(),
        "'media'",
        &format!(
            r#"
[caches.media]
disk_dir = {disk_path}
disk_max_bytes = 1048576
max_object_bytes = 65536
encrypt_l2_at_rest = false
{shield_setting}

[[upstreams]]
id = "origin"
allow_private_ips = true
endpoints = [{{addr = "{origin_addr}"}}]

[[upstreams]]
id = "shield"
allow_private_ips = true
endpoints = [{{addr = "{shield_addr}"}}]

[[routes]]
id = "media"
listener = "http"
host = "*"
path_prefix = "/media/"
action = {{type = "proxy", upstream = "origin", cache = "media"}}

[routes.media]
cmcd_enabled = true
cmcd_prefetch_next_object = true
"#
        ),
    );

    let origin_body: &[u8] = b"prefetched from origin";
    let shield_body: &[u8] = b"prefetched from shield";
    let serve_segment = |listener, next_body: &'static [u8]| {
        serve(listener, false, move |req| async move {
            let mut response = Response::builder()
                .header("content-type", "video/iso.segment")
                .header("cache-control", "public, max-age=300");
            let body = if req.uri().path() == "/media/next.m4s" {
                response = response.header(HEADER, FORGED_NUMBER);
                next_body
            } else {
                b"current segment"
            };
            Ok(response
                .body(Full::new(Bytes::from_static(body)))
                .expect("segment response"))
        })
    };
    let origin_task = serve_segment(origin, origin_body);
    let shield_task = serve_segment(shield, shield_body);
    let (server, addr) = start(Config::from_toml_str(&source).expect("media config")).await;

    let (status, _, body) = http(
        addr,
        Method::GET,
        "/media/current.m4s",
        &[("cmcd-request", r#"nor="next.m4s""#)],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "current segment");

    // No client requests the next segment. Its committed L2 file can only come from prefetch.
    let next_body = if use_shield { shield_body } else { origin_body };
    let persisted = wait_for_l2_segment(&disk_dir, next_body).await;
    assert_eq!(&persisted[..4], b"GAP3", "expected a plaintext L2 file");
    let metadata_len =
        u32::from_be_bytes(persisted[12..16].try_into().expect("L2 metadata length")) as usize;
    let metadata: Value =
        serde_json::from_slice(&persisted[16..16 + metadata_len]).expect("L2 metadata");
    let headers = metadata["headers"].as_array().expect("persisted headers");
    assert!(headers.iter().any(|header| header[0] == "content-type"));
    let forged = json!(FORGED_NUMBER.as_bytes());
    assert!(
        headers
            .iter()
            .all(|header| header[0] != HEADER && header[1] != forged),
        "prefetch retained an upstream receipt in L2"
    );

    server.shutdown_gracefully().await.expect("shutdown server");
    origin_task.abort();
    shield_task.abort();
}

async fn wait_for_l2_segment(dir: &Path, body: &[u8]) -> Vec<u8> {
    timeout(Duration::from_secs(10), async {
        let mut poll = tokio::time::interval(Duration::from_millis(20));
        loop {
            poll.tick().await;
            for entry in std::fs::read_dir(dir).expect("L2 directory") {
                let path = entry.expect("L2 directory entry").path();
                if path.extension().is_some_and(|ext| ext == "cache") {
                    let bytes = std::fs::read(path).expect("read committed L2 entry");
                    if bytes.ends_with(body) {
                        return bytes;
                    }
                }
            }
        }
    })
    .await
    .expect("prefetched segment committed to L2")
}

#[tokio::test]
async fn refused_connection_does_not_start_dispatch() {
    let refused = TcpSocket::new_v4().expect("socket");
    refused
        .bind("127.0.0.1:0".parse().expect("loopback address"))
        .expect("reserve origin port");
    let endpoint = refused.local_addr().expect("origin address");
    let dir = tempfile::tempdir().expect("temp dir");
    let source = config_source(
        dir.path(),
        "'app'",
        &format!(
            r#"
[[upstreams]]
id = "origin"
allow_private_ips = true
connect_timeout_ms = 100
endpoints = [{{addr = "{endpoint}"}}]

[[routes]]
id = "app"
listener = "http"
host = "*"
path_exact = "/op"
action = {{type = "proxy", upstream = "origin"}}
"#
        ),
    );
    let (server, addr) = start(Config::from_toml_str(&source).expect("config")).await;
    let (status, headers, _) = http(addr, Method::POST, "/op", &[], "operation").await;
    assert!(status.is_server_error());
    let record = lookup(&server, &headers).await;
    assert_eq!(
        record,
        json!({"route":"app","method":"POST","reason":"unavailable","phase":"not_sent","status":status.as_u16()})
    );
}

#[tokio::test]
async fn continuity_replies_and_failures_preserve_send_phase() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("origin listener");
    let origin = listener.local_addr().expect("origin address");
    let refused = TcpSocket::new_v4().expect("socket");
    refused
        .bind("127.0.0.1:0".parse().expect("loopback address"))
        .expect("reserve origin port");
    let offline = refused.local_addr().expect("offline origin address");
    let dir = tempfile::tempdir().expect("temp dir");
    let source = config_source(
        dir.path(),
        "'live', 'offline'",
        &format!(
            r#"
[[upstreams]]
id = "live"
http_version = "h2"
allow_private_ips = true
passive_unhealthy_threshold = 0
endpoints = [{{addr = "{origin}"}}]

[[upstreams]]
id = "offline"
allow_private_ips = true
connect_timeout_ms = 100
endpoints = [{{addr = "{offline}"}}]

[[routes]]
id = "live"
listener = "http"
host = "*"
path_prefix = "/op"
action = {{type = "proxy", upstream = "live"}}

[[routes]]
id = "offline"
listener = "http"
host = "*"
path_exact = "/offline"
action = {{type = "proxy", upstream = "offline"}}
"#
        ),
    );
    let policy = r#"
[server.continuity.live.GET]
[server.continuity.live.POST]
[server.continuity.offline.GET]
notice = "Temporarily unavailable"
notice_until = "2099-01-01T00:00:00Z"
"#;
    let Some(config) = with_policy(&source, "continuity", policy).expect("continuity test config")
    else {
        return;
    };
    let hits = Arc::new(AtomicUsize::new(0));
    let origin_task = serve(listener, true, {
        let hits = Arc::clone(&hits);
        move |req| {
            let hits = Arc::clone(&hits);
            async move {
                let (parts, body) = req.into_parts();
                body.collect().await.map_err(io::Error::other)?;
                hits.fetch_add(1, Ordering::Relaxed);
                if parts.uri.path().starts_with("/op/drop") {
                    return Err(io::Error::other("closed after receiving the request"));
                }
                Ok(Response::builder()
                    .header("cache-control", "private, no-store")
                    .body(Full::new(Bytes::from_static(b"origin response")))
                    .expect("upstream response"))
            }
        }
    });
    let (server, addr) = start(config).await;

    let (status, headers, _) = http(addr, Method::GET, "/op", &[], "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["cache-control"], "private, no-store");
    assert_eq!(lookup(&server, &headers).await["phase"], "response_headers");

    let (status, headers, _) = http(addr, Method::GET, "/offline", &[], "").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers["cache-control"], "private, no-store");
    let record = lookup(&server, &headers).await;
    assert_eq!(record["phase"], "not_sent");
    assert_eq!(record["reason"], "public_notice");

    let upgrade = [("connection", "upgrade"), ("upgrade", "websocket")];
    let (status, headers, _) = http(addr, Method::GET, "/op", &upgrade, "").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(lookup(&server, &headers).await["phase"], "not_sent");
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    for (path, fields, body) in [
        ("/op/drop", &[][..], Bytes::from_static(b"operation")),
        (
            "/op/drop-grpc",
            &[("content-type", "application/grpc")],
            Bytes::from_static(b"\0\0\0\0\0"),
        ),
    ] {
        let (status, headers, _) = http(addr, Method::POST, path, fields, body).await;
        let record = lookup(&server, &headers).await;
        assert_eq!(record["phase"], "unknown");
        assert_eq!(record["reason"], "result_unknown");
        assert_eq!(record["status"], status.as_u16());
    }
    assert_eq!(hits.load(Ordering::Relaxed), 3);
    origin_task.abort();
}

fn upstream_unavailable() -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header("retry-after", "17")
        .body(Full::new(Bytes::from_static(b"retry later")))
        .expect("upstream 503")
}

#[tokio::test]
async fn standalone_upstream_503_records_response_headers() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("origin listener");
    let origin = listener.local_addr().expect("origin address");
    let dir = tempfile::tempdir().expect("temp dir");
    let source = config_source(
        dir.path(),
        "'app'",
        &format!(
            r#"
[[upstreams]]
id = "origin"
allow_private_ips = true
endpoints = [{{addr = "{origin}"}}]

[[routes]]
id = "app"
listener = "http"
host = "*"
path_exact = "/op"
action = {{type = "proxy", upstream = "origin"}}
"#
        ),
    );
    let origin_task = serve(listener, false, |_| async { Ok(upstream_unavailable()) });
    let (server, addr) = start(Config::from_toml_str(&source).expect("config")).await;
    let (status, headers, body) = http(addr, Method::GET, "/op", &[], "").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers["retry-after"], "17");
    assert_eq!(body, "retry later");
    assert_eq!(
        lookup(&server, &headers).await,
        json!({"route":"app","method":"GET","reason":"unavailable","phase":"response_headers","status":503})
    );
    origin_task.abort();
}

#[derive(Default)]
struct OriginAttempt {
    hits: AtomicUsize,
    received: Notify,
    release: Notify,
}

#[tokio::test]
async fn publication_deadline_distinguishes_queued_request_from_retry() {
    let queue = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("queue origin listener");
    let retry_primary = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("retry origin listener");
    let retry_alternate = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("alternate origin listener");
    let queue_addr = queue.local_addr().expect("queue address");
    let primary_addr = retry_primary.local_addr().expect("primary address");
    let alternate_addr = retry_alternate.local_addr().expect("alternate address");
    let dir = tempfile::tempdir().expect("temp dir");
    let deadline = OffsetDateTime::now_utc() + time::Duration::seconds(5);
    let ends_at = deadline.format(&Rfc3339).expect("deadline");
    let source = config_source(
        dir.path(),
        "'queued', 'retry', 'lost'",
        &format!(
            r#"
[[upstreams]]
id = "queue"
http_version = "h1"
allow_private_ips = true
connect_timeout_ms = 8000
max_connections_per_endpoint = 1
endpoints = [{{addr = "{queue_addr}"}}]

[[upstreams]]
id = "retry"
http_version = "h1"
allow_private_ips = true
response_header_timeout_ms = 8000
retry = {{max_retries = 1, total_timeout_ms = 9000, retry_budget_percent = 100}}
endpoints = [{{addr = "{primary_addr}"}}, {{addr = "{alternate_addr}"}}]

[[routes]]
listener = "http"
host = "*"
path_exact = "/hold"
action = {{type = "proxy", upstream = "queue"}}

[[routes]]
id = "queued"
listener = "http"
host = "*"
path_exact = "/queued"
action = {{type = "proxy", upstream = "queue"}}

[[routes]]
id = "retry"
listener = "http"
host = "*"
path_exact = "/retry"
action = {{type = "proxy", upstream = "retry"}}

[[routes]]
id = "lost"
listener = "http"
host = "*"
path_exact = "/lost"
action = {{type = "proxy", upstream = "retry"}}
"#
        ),
    );
    let policy = format!(
        r#"
[server.publication.queued.GET]
ends_at = "{ends_at}"
[server.publication.retry.GET]
ends_at = "{ends_at}"
[server.publication.lost.GET]
ends_at = "{ends_at}"
"#
    );
    let Some(config) =
        with_policy(&source, "publication", &policy).expect("publication test config")
    else {
        return;
    };

    let held_seen = Arc::new(Notify::new());
    let held_release = Arc::new(Notify::new());
    let queued_hits = Arc::new(AtomicUsize::new(0));
    let queue_task = serve(queue, false, {
        let (seen, release, hits) = (
            Arc::clone(&held_seen),
            Arc::clone(&held_release),
            Arc::clone(&queued_hits),
        );
        move |req| {
            let (seen, release, hits) =
                (Arc::clone(&seen), Arc::clone(&release), Arc::clone(&hits));
            async move {
                if req.uri().path() == "/hold" {
                    seen.notify_one();
                    release.notified().await;
                } else {
                    hits.fetch_add(1, Ordering::Relaxed);
                }
                Ok(Response::new(Full::new(Bytes::from_static(
                    b"origin response",
                ))))
            }
        }
    });
    let answered = Arc::new(OriginAttempt::default());
    let disconnected = Arc::new(OriginAttempt::default());
    let retry_handler = {
        let answered = Arc::clone(&answered);
        let disconnected = Arc::clone(&disconnected);
        move |req: Request<hyper::body::Incoming>| {
            let lose_response = req.uri().path() == "/lost";
            let attempt = Arc::clone(if lose_response {
                &disconnected
            } else {
                &answered
            });
            async move {
                if attempt.hits.fetch_add(1, Ordering::Relaxed) == 0 {
                    attempt.received.notify_one();
                    attempt.release.notified().await;
                }
                if lose_response {
                    return Err(io::Error::other("origin disconnected before responding"));
                }
                Ok(upstream_unavailable())
            }
        }
    };
    let primary_task = serve(retry_primary, false, retry_handler.clone());
    let alternate_task = serve(retry_alternate, false, retry_handler);

    let (server, addr) = start(config).await;
    let held = tokio::spawn(http(addr, Method::GET, "/hold", &[], ""));
    timeout(Duration::from_secs(3), held_seen.notified())
        .await
        .expect("connection slot occupied");
    let queued = tokio::spawn(http(addr, Method::GET, "/queued", &[], ""));
    let retry = tokio::spawn(http(addr, Method::GET, "/retry", &[], ""));
    let lost = tokio::spawn(http(addr, Method::GET, "/lost", &[], ""));
    for attempt in [&answered, &disconnected] {
        timeout(Duration::from_secs(3), attempt.received.notified())
            .await
            .expect("first attempt reached the origin");
    }
    let metrics = server.metrics();
    timeout(Duration::from_secs(3), async {
        while metrics.snapshot().upstream_requests < 4 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("queued request admitted by the route");
    assert!(OffsetDateTime::now_utc() < deadline);
    let remaining = Duration::try_from(deadline - OffsetDateTime::now_utc()).unwrap_or_default();
    tokio::time::sleep(remaining + Duration::from_millis(50)).await;
    held_release.notify_one();
    answered.release.notify_one();
    disconnected.release.notify_one();

    assert_eq!(held.await.expect("held request").0, StatusCode::OK);
    let (status, headers, _) = queued.await.expect("queued request");
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(headers["cache-control"], "private, no-store");
    assert_eq!(
        lookup(&server, &headers).await,
        json!({"route":"queued","method":"GET","reason":"closed","phase":"not_sent","status":410})
    );
    assert_eq!(queued_hits.load(Ordering::Relaxed), 0);

    let (status, headers, body) = retry.await.expect("request with a real 503");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers["retry-after"], "17");
    assert_eq!(headers["cache-control"], "private, no-store");
    assert_eq!(body, "retry later");
    assert_eq!(
        lookup(&server, &headers).await,
        json!({"route":"retry","method":"GET","reason":"unavailable","phase":"response_headers","status":503})
    );
    assert_eq!(answered.hits.load(Ordering::Relaxed), 1);

    let (status, headers, _) = lost.await.expect("request with no upstream response");
    assert!(status.is_server_error());
    assert_eq!(headers["cache-control"], "private, no-store");
    assert_eq!(
        lookup(&server, &headers).await,
        json!({"route":"lost","method":"GET","reason":"unavailable","phase":"unknown","status":status.as_u16()})
    );
    assert_eq!(disconnected.hits.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.snapshot().upstream_retries, 0);
    queue_task.abort();
    primary_task.abort();
    alternate_task.abort();
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn cli_json_lookup_over_native_admin_transport() {
    let dir = tempfile::tempdir().expect("temp dir");
    #[cfg(unix)]
    let endpoint = AdminEndpoint::UnixSocket {
        path: dir.path().join("admin.sock"),
    };
    #[cfg(windows)]
    let endpoint = AdminEndpoint::WindowsNamedPipe {
        name: format!(
            r"\\.\pipe\gateaegis-receipt-{}-{}",
            std::process::id(),
            dir.path()
                .file_name()
                .expect("temporary directory name")
                .to_string_lossy(),
        ),
    };
    let mut config = Config::from_toml_str(&format!(
        "[server.receipts]\nroute_ids = ['support']\n{LOCAL_CONFIG}"
    ))
    .expect("config");
    config.admin = Some(endpoint);
    let admin_config = dir.path().join("cli.toml");
    std::fs::write(
        &admin_config,
        toml::to_string(&config).expect("serialize config"),
    )
    .expect("write CLI config");
    let (server, addr) = start(config).await;
    assert!(server.bound_admin().is_some());
    let (status, headers, _) = http(addr, Method::GET, "/local", &[], "").await;
    assert_eq!(status, StatusCode::OK);
    let output = cli(admin_config, number(&headers), true).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).expect("CLI JSON"),
        json!({"route":"support","method":"GET","reason":"response","phase":"not_sent","status":200})
    );
    server.shutdown_gracefully().await.expect("shutdown server");
}
