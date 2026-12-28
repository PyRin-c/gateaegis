//! Verify support receipts over loopback HTTP, the authenticated admin API and the CLI.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use gateaegis_core::{AdminClient, Config, ServerBuilder};
use gateaegis_platform::AdminEndpoint;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

#[path = "support_receipts/interop.rs"]
mod interop;

const HEADER: &str = "x-gateaegis-receipt";
const LOOKUP: &str = "/receipts/lookup";
const MARKER: &str = "PRIVATE_MARKER";
const FORGED_NUMBER: &str = "abcdabcdabcdabcdabcdabcdabcdabcd";
const MISSING_NUMBER: &str = "00000000000000000000000000000000";
const LOCAL_CONFIG: &str = r#"
[[listeners]]
id = "http"
bind = "127.0.0.1:0"
protocol = "http"

[[routes]]
id = "support"
listener = "http"
host = "*"
path_exact = "/local"
allowed_methods = ["GET"]
action = { type = "fixed_response", status = 200, body = "local" }

[[routes]]
listener = "http"
host = "*"
path_exact = "/anonymous"
action = { type = "fixed_response", status = 200, body = "anonymous" }
"#;

async fn http(
    addr: SocketAddr,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: impl Into<Bytes>,
) -> (StatusCode, HeaderMap, Bytes) {
    let request = headers
        .iter()
        .fold(
            Request::builder()
                .method(method)
                .uri(path)
                .header("host", "example.test"),
            |builder, &(name, value)| builder.header(name, value),
        )
        .body(Full::new(body.into()))
        .expect("request");
    tokio::time::timeout(Duration::from_secs(10), async {
        let stream = TcpStream::connect(addr).await.expect("connect");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .expect("HTTP handshake");
        let connection = tokio::spawn(connection);
        let response = sender.send_request(request).await.expect("response");
        let (parts, body) = response.into_parts();
        let body = body.collect().await.expect("body").to_bytes();
        connection.abort();
        (parts.status, parts.headers, body)
    })
    .await
    .expect("request deadline")
}

fn number(headers: &HeaderMap) -> String {
    assert_eq!(headers.get_all(HEADER).iter().count(), 1);
    assert_eq!(headers.get_all("cache-control").iter().count(), 1);
    let policy = headers["cache-control"].to_str().expect("cache-control");
    for required in ["private", "no-store"] {
        assert_eq!(
            policy
                .split(',')
                .filter(|directive| directive.trim() == required)
                .count(),
            1
        );
    }
    let number = headers[HEADER].to_str().expect("receipt number");
    assert_eq!(number.len(), 32);
    assert!(
        number
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    number.to_owned()
}

fn path_value(path: &Path) -> String {
    // A JSON string also has the escapes needed for these UTF-8 TOML paths.
    serde_json::to_string(path).expect("temporary path")
}

async fn cli(config: PathBuf, number: String, as_json: bool) -> Output {
    tokio::task::spawn_blocking(move || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_gateaegis"));
        command
            .arg("receipt")
            .arg("--config")
            .arg(config)
            .arg(&number);
        if as_json {
            command.arg("--json");
        }
        let output = command.output().expect("receipt CLI");
        for bytes in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains(&number));
            assert!(!text.contains(MARKER));
        }
        output
    })
    .await
    .expect("CLI task")
}

#[tokio::test]
async fn issuance_cache_privacy_and_authenticated_lookup() {
    let origin = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("origin listener");
    let origin_addr = origin.local_addr().expect("origin address");
    let waiting = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let origin_task = tokio::spawn(serve_origin(
        origin,
        Arc::clone(&waiting),
        Arc::clone(&release),
    ));
    verify_issuance(origin_addr, &waiting, &release).await;
    origin_task.abort();
}

async fn serve_origin(origin: TcpListener, waiting: Arc<Notify>, release: Arc<Notify>) {
    while let Ok((stream, _)) = origin.accept().await {
        let waiting = Arc::clone(&waiting);
        let release = Arc::clone(&release);
        tokio::spawn(async move {
            let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                let waiting = Arc::clone(&waiting);
                let release = Arc::clone(&release);
                async move {
                    match req.uri().path() {
                        "/proxy/failure" => {
                            return Err(std::io::Error::other("test application disconnected"));
                        }
                        "/proxy/drain" => {
                            waiting.notify_one();
                            release.notified().await;
                        }
                        _ => {}
                    }
                    let forwarded_number = req.headers().contains_key(HEADER);
                    let mut response = Response::new(Full::new(Bytes::from_static(b"origin body")));
                    if forwarded_number {
                        *response.status_mut() = StatusCode::BAD_REQUEST;
                    }
                    response
                        .headers_mut()
                        .insert(HEADER, http::HeaderValue::from_static(FORGED_NUMBER));
                    response.headers_mut().insert(
                        "x-decision-tag",
                        http::HeaderValue::from_static("role_denied"),
                    );
                    response.headers_mut().insert(
                        "cache-control",
                        http::HeaderValue::from_static("public, max-age=600, no-transform"),
                    );
                    response.headers_mut().insert(
                        "cdn-cache-control",
                        http::HeaderValue::from_static("public, max-age=600"),
                    );
                    Ok(response)
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

async fn verify_issuance(origin_addr: SocketAddr, waiting: &Notify, release: &Notify) {
    let dir = tempfile::tempdir().expect("temp dir");
    let token_file = dir.path().join("admin.token");
    let log_file = dir.path().join("access.log");
    let settings = format!(
        r#"
[admin]
type = "loopback_token"
bind = "127.0.0.1:0"
token_file = {}

[server.receipts]
route_ids = ["support", "proxy", "cached"]

[server.access_log]
enabled = true
format = {{ type = "json" }}
sink = {{ type = "file", path = {} }}

[server.error_pages."405"]
type = "inline"
body = "method denied by configuration"
status_override = 403

[caches.shared]
memory_max_bytes = 65536
max_object_bytes = 8192

[[upstreams]]
id = "origin"
allow_private_ips = true
endpoints = [{{ addr = "{origin_addr}" }}]

{LOCAL_CONFIG}

[[routes]]
id = "proxy"
listener = "http"
host = "*"
path_prefix = "/proxy/"
action = {{ type = "proxy", upstream = "origin" }}
add_headers = [{{ name = "x-gateaegis-receipt", value = "configured-spoof", always = true }}]

[[routes]]
id = "cached"
listener = "http"
host = "*"
path_exact = "/cached"
action = {{ type = "proxy", upstream = "origin", cache = "shared" }}

[[routes]]
id = "outside"
listener = "http"
host = "*"
path_exact = "/outside"
action = {{ type = "proxy", upstream = "origin" }}
"#,
        path_value(&token_file),
        path_value(&log_file)
    );
    let cfg = Config::from_toml_str(&settings).expect("server configuration");
    let server = ServerBuilder::new(cfg.clone())
        .build()
        .expect("build server")
        .start()
        .await
        .expect("start server");
    let http_addr = server.bound_listeners()[0].local_addr;
    let admin_addr = server
        .bound_admin()
        .expect("admin bound")
        .local_addr
        .expect("loopback admin");
    let client = AdminClient::new(AdminEndpoint::LoopbackToken {
        bind: admin_addr,
        token_file: token_file.clone(),
    })
    .expect("admin client");
    let cli_config = dir.path().join("cli.toml");
    std::fs::write(
        &cli_config,
        format!(
            "[admin]\ntype = \"loopback_token\"\nbind = \"{admin_addr}\"\ntoken_file = {}\n",
            path_value(&token_file)
        ),
    )
    .expect("write CLI config");

    let private_path = format!("/proxy/{MARKER}?customer={MARKER}");
    let custom_method = Method::from_bytes(MARKER.as_bytes()).expect("extension method");
    let private_headers = [
        (HEADER, FORGED_NUMBER),
        ("x-customer-id", MARKER),
        ("x-role", MARKER),
    ];
    let (status, headers, body) = http(
        http_addr,
        custom_method.clone(),
        &private_path,
        &private_headers,
        MARKER,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "origin body");
    assert!(!headers.contains_key("cdn-cache-control"));
    assert_eq!(
        headers["cache-control"],
        "private, no-store, max-age=600, no-transform"
    );
    let first = number(&headers);
    let (_, repeated, _) = http(
        http_addr,
        custom_method,
        &private_path,
        &private_headers,
        MARKER,
    )
    .await;
    let second = number(&repeated);
    assert_ne!(first, second);
    assert_ne!(first, FORGED_NUMBER);

    let expected = json!({"route":"proxy","method":"OTHER","reason":"response","phase":"response_headers","status":200});
    for item in [&first, &second] {
        let record = client
            .receipt(item)
            .await
            .expect("lookup")
            .expect("issued record");
        assert_eq!(serde_json::to_value(record).expect("JSON record"), expected);
    }
    assert_eq!(client.receipt(FORGED_NUMBER).await.expect("lookup"), None);
    assert!(client.receipt("wrong-format").await.is_err());

    let (status, failed, _) = http(http_addr, Method::POST, "/proxy/failure", &[], "payload").await;
    assert!(status.is_server_error());
    let failed = number(&failed);
    let record = client
        .receipt(&failed)
        .await
        .expect("lookup")
        .expect("failure record");
    assert_eq!(
        serde_json::to_value(record).expect("failure JSON"),
        json!({"route":"proxy","method":"POST","reason":"unavailable","phase":"unknown","status":status.as_u16()})
    );

    let (_, cache_first, _) = http(http_addr, Method::GET, "/cached", &[], "").await;
    let (_, cache_hit, _) = http(http_addr, Method::GET, "/cached", &[], "").await;
    assert_eq!(cache_hit["x-cache"], "HIT");
    let cache_first = number(&cache_first);
    let cache_hit = number(&cache_hit);
    assert_ne!(cache_first, cache_hit);
    let cached = client
        .receipt(&cache_hit)
        .await
        .expect("lookup")
        .expect("cache record");
    assert_eq!(
        serde_json::to_value(cached).expect("JSON cache record")["phase"],
        "unknown"
    );
    let (_, outside, _) = http(http_addr, Method::GET, "/outside", &[], "").await;
    assert!(!outside.contains_key(HEADER));
    assert_eq!(outside["cdn-cache-control"], "public, max-age=600");

    let (status, denied, _) = http(http_addr, Method::POST, "/local", &[], "").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let denied = number(&denied);
    let record = client
        .receipt(&denied)
        .await
        .expect("lookup")
        .expect("denial record");
    assert_eq!(
        serde_json::to_value(record).expect("JSON denial record"),
        json!({"route":"support","method":"POST","reason":"method_denied","phase":"not_sent","status":403})
    );

    let valid_request = json!({"number": first.to_ascii_uppercase()}).to_string();
    let (status, rejected_headers, _) =
        http(admin_addr, Method::POST, LOOKUP, &[], valid_request.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(rejected_headers["cache-control"], "no-store");
    let (status, _, _) = http(
        admin_addr,
        Method::POST,
        LOOKUP,
        &[("authorization", "Bearer invalid")],
        valid_request.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let auth = format!(
        "Bearer {}",
        std::fs::read_to_string(&token_file)
            .expect("read token")
            .trim()
    );
    let admin_headers = [("authorization", auth.as_str())];
    let (status, headers, rejected) = http(
        admin_addr,
        Method::POST,
        &format!("{LOOKUP}?number={first}"),
        &admin_headers,
        valid_request.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(headers["cache-control"], "no-store");
    assert!(headers.values().all(|value| {
        !String::from_utf8_lossy(value.as_bytes())
            .to_ascii_lowercase()
            .contains(&first)
    }));
    assert!(
        !String::from_utf8_lossy(&rejected)
            .to_ascii_lowercase()
            .contains(&first)
    );

    let (_, public_headers, public_body) = http(
        http_addr,
        Method::POST,
        LOOKUP,
        &admin_headers,
        valid_request.clone(),
    )
    .await;
    let public_record =
        serde_json::from_slice::<Value>(&public_body).expect("default handler JSON");
    assert_eq!(public_record["server"], "GateAegis");
    assert!(public_record.get("reason").is_none());
    assert!(!public_headers.contains_key(HEADER));
    let (status, headers, data) = http(
        admin_addr,
        Method::POST,
        LOOKUP,
        &admin_headers,
        valid_request,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(
        serde_json::from_slice::<Value>(&data).expect("lookup JSON"),
        expected
    );
    let (status, _, _) = http(admin_addr, Method::GET, "/receipts", &admin_headers, "").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, headers, body) = http(
        admin_addr,
        Method::POST,
        LOOKUP,
        &admin_headers,
        json!({"number": MARKER}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(headers["cache-control"], "no-store");
    assert!(!String::from_utf8_lossy(&body).contains(MARKER));
    let (status, _, _) = http(
        admin_addr,
        Method::POST,
        LOOKUP,
        &admin_headers,
        "x".repeat(97),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    let output = cli(cli_config.clone(), first.clone(), true).await;
    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).expect("CLI JSON"),
        expected
    );
    let output = cli(cli_config.clone(), cache_hit.clone(), false).await;
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("送信状況は不明"));
    let output = cli(cli_config.clone(), MISSING_NUMBER.into(), true).await;
    assert!(!output.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).expect("CLI not-found JSON"),
        json!({"error":"unknown_or_expired"})
    );

    let draining = tokio::spawn(http(http_addr, Method::GET, "/proxy/drain", &[], ""));
    tokio::time::timeout(Duration::from_secs(5), waiting.notified())
        .await
        .expect("in-flight upstream request");
    server
        .reload_config(cfg, false)
        .await
        .expect("publish new generation");
    assert_eq!(client.receipt(&first).await.expect("old lookup"), None);
    release.notify_one();
    let (status, retired, _) = draining.await.expect("draining request");
    assert_eq!(status, StatusCode::OK);
    assert!(!retired.contains_key(HEADER));
    let (_, fresh, _) = http(http_addr, Method::GET, "/local", &[], "").await;
    let fresh = number(&fresh);
    assert!(client.receipt(&fresh).await.expect("new lookup").is_some());
    let log = std::fs::read_to_string(&log_file).expect("access log");
    assert!(log.contains("/local"));
    for receipt in [
        first,
        second,
        failed,
        cache_first,
        cache_hit,
        denied,
        fresh,
        FORGED_NUMBER.into(),
    ] {
        assert!(!log.contains(&receipt));
    }
}

#[tokio::test]
async fn capacity_expiry_and_hot_reload_disable() {
    let dir = tempfile::tempdir().expect("temp dir");
    let token_file = dir.path().join("admin.token");
    let source = format!(
        r#"
[admin]
type = "loopback_token"
bind = "127.0.0.1:0"
token_file = {}

[server.receipts]
route_ids = ["support"]
ttl_secs = 1
max_entries = 1

{LOCAL_CONFIG}
"#,
        path_value(&token_file)
    );
    let cfg = Config::from_toml_str(&source).expect("config");
    let server = ServerBuilder::new(cfg.clone())
        .build()
        .expect("build server")
        .start()
        .await
        .expect("start server");
    let addr = server.bound_listeners()[0].local_addr;
    let admin = server
        .bound_admin()
        .expect("bound admin")
        .local_addr
        .expect("loopback admin");
    let client = AdminClient::new(AdminEndpoint::LoopbackToken {
        bind: admin,
        token_file: token_file.clone(),
    })
    .expect("admin client");
    let (_, first, _) = http(addr, Method::GET, "/local", &[], "").await;
    let (_, second, _) = http(addr, Method::GET, "/local", &[], "").await;
    let first = number(&first);
    let second = number(&second);
    assert_eq!(client.receipt(&first).await.expect("eviction lookup"), None);
    assert!(
        client
            .receipt(&second)
            .await
            .expect("lookup before expiration")
            .is_some()
    );
    tokio::time::sleep(Duration::from_millis(1050)).await;
    let auth = format!(
        "Bearer {}",
        std::fs::read_to_string(&token_file)
            .expect("read token")
            .trim()
    );
    let expired = http(
        admin,
        Method::POST,
        LOOKUP,
        &[("authorization", &auth)],
        json!({"number": second}).to_string(),
    )
    .await;
    let unknown = http(
        admin,
        Method::POST,
        LOOKUP,
        &[("authorization", &auth)],
        json!({"number": MISSING_NUMBER}).to_string(),
    )
    .await;
    assert_eq!(expired.0, StatusCode::NOT_FOUND);
    assert_eq!(expired.0, unknown.0);
    assert_eq!(expired.2, unknown.2);
    let (_, fresh, _) = http(addr, Method::GET, "/local", &[], "").await;
    let fresh = number(&fresh);
    // Validation failure leaves the active store intact.
    let mut bad = cfg.clone();
    bad.server.receipts.as_mut().expect("receipts").max_entries = 0;
    assert!(server.reload_config(bad, false).await.is_err());
    assert!(
        client
            .receipt(&fresh)
            .await
            .expect("lookup after rejected reload")
            .is_some()
    );
    let mut disabled = cfg;
    disabled.server.receipts = None;
    server
        .reload_config(disabled, false)
        .await
        .expect("disable receipts");
    let (status, headers, body) =
        http(addr, Method::GET, "/local", &[(HEADER, FORGED_NUMBER)], "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "local");
    assert!(!headers.contains_key(HEADER));
    assert!(!headers.contains_key("cache-control"));
    assert_eq!(client.receipt(&fresh).await.expect("retired lookup"), None);
}

#[tokio::test]
async fn default_configuration_has_no_admin_or_receipts() {
    let cfg = Config::from_toml_str(LOCAL_CONFIG).expect("config");
    assert!(cfg.server.receipts.is_none());
    assert!(
        !toml::to_string(&cfg.server)
            .expect("serialize server")
            .contains("receipts")
    );
    let server = ServerBuilder::new(cfg)
        .build()
        .expect("build server")
        .start()
        .await
        .expect("start server");
    assert!(server.bound_admin().is_none());
    let (status, headers, _) = http(
        server.bound_listeners()[0].local_addr,
        Method::GET,
        "/local",
        &[],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key(HEADER));
}

#[test]
fn configuration_requires_safe_and_unique_explicit_route_ids() {
    let valid = Config::from_toml_str(&format!(
        "[server.receipts]\nroute_ids = ['support']\n{LOCAL_CONFIG}"
    ))
    .expect("config");
    let receipts = valid.server.receipts.as_ref().expect("receipts config");
    assert_eq!(receipts.ttl_secs, 900);
    assert_eq!(receipts.max_entries, 2048);
    for invalid in [
        "route_ids = []",
        "route_ids = ['nonexistent']",
        "route_ids = ['route_1']",
        "route_ids = ['support', 'support']",
        "route_ids = ['support']\nttl_secs = 0",
        "route_ids = ['support']\nttl_secs = 86401",
        "route_ids = ['support']\nmax_entries = 0",
        "route_ids = ['support']\nmax_entries = 16385",
        "route_ids = ['support']\nunexpected = true",
    ] {
        assert!(
            Config::from_toml_str(&format!("[server.receipts]\n{invalid}\n{LOCAL_CONFIG}"))
                .is_err(),
            "accepted {invalid}"
        );
    }
    for invalid in ["contains.dot".to_owned(), "a".repeat(65)] {
        let mut cfg = valid.clone();
        cfg.routes[0].id = Some(invalid.clone());
        cfg.server
            .receipts
            .as_mut()
            .expect("receipts config")
            .route_ids = vec![invalid];
        assert!(cfg.validate().is_err());
    }
    let mut cfg = valid;
    cfg.routes[1].id = cfg.routes[0].id.clone();
    assert!(cfg.validate().is_err());
}
