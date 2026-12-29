//! Regression tests for live administrative and defensive logging.
#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use gateaegis_core::{AdminClient, Config, ServerBuilder, UpstreamMutationOp, audit_log};
use gateaegis_platform::AdminEndpoint;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::io::AsyncReadExt as _;
use tokio::net::TcpStream;

async fn request(
    addr: SocketAddr,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: &'static str,
) -> StatusCode {
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "test.example");
    for &(name, value) in headers {
        builder = builder.header(name, value);
    }
    let response = sender
        .send_request(
            builder
                .body(Full::new(Bytes::from_static(body.as_bytes())))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    response.into_body().collect().await.expect("response body");
    status
}

fn path_value(path: &Path) -> String {
    // JSON and TOML both accept escaped strings for these fixture paths.
    serde_json::to_string(path).expect("path string")
}

fn create_key(path: &Path) {
    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(path)
        .expect("key")
        .write_all(&[42; 32])
        .expect("write key");
}

fn json_lines(text: &str) -> Vec<Value> {
    text.lines()
        .map(|line| serde_json::from_str(line).expect("JSON Lines"))
        .collect()
}

#[tokio::test]
async fn admin_writes_signed_attempts_and_outcomes_without_request_secrets() {
    let dir = tempfile::tempdir().expect("temp dir");
    let key = dir.path().join("audit.key");
    let journal = dir.path().join("audit.jsonl");
    let token = dir.path().join("admin.token");
    let path = dir.path().join("config.toml");
    create_key(&key);
    let input = format!(
        r#"
[server.audit_log]
path = {}
key_file = {}
[admin]
type = "loopback_token"
bind = "127.0.0.1:0"
token_file = {}
[[listeners]]
id = "public"
bind = "127.0.0.1:0"
protocol = "http"
[[upstreams]]
id = "app"
allow_private_ips = true
endpoints = [{{addr = "127.0.0.1:3001"}}]
[caches.edge]
"#,
        path_value(&journal),
        path_value(&key),
        path_value(&token)
    );
    std::fs::write(&path, &input).expect("config");
    let handle = ServerBuilder::new(Config::load_file(&path).expect("config"))
        .with_config_path(&path)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle
        .bound_admin()
        .expect("admin")
        .local_addr
        .expect("bound address");
    let client = AdminClient::new(AdminEndpoint::LoopbackToken {
        bind: addr,
        token_file: token.clone(),
    })
    .expect("client");
    let token = std::fs::read_to_string(token).expect("token");
    let auth = format!("Bearer {}", token.trim());

    assert_eq!(
        request(
            addr,
            "POST",
            "/reload?token=SYNTH_QUERY",
            &[("authorization", "Bearer SYNTH_INVALID")],
            ""
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            addr,
            "POST",
            "/unknown/SYNTH_ENDPOINT",
            &[("authorization", &auth)],
            ""
        )
        .await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(
            addr,
            "POST",
            "/cache/purge",
            &[("authorization", &auth), ("cookie", "session=SYNTH_COOKIE")],
            r#"{"cache":"edge","mode":"exact","key":"test.example/?secret=SYNTH_PURGE_KEY"}"#
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(request(addr, "POST", "/upstreams/mutate", &[("authorization", &auth)],
        r#"{"upstream":"SYNTH_UNKNOWN_UPSTREAM","operation":{"op":"remove","address":"127.0.0.1:3001"}}"#).await, StatusCode::UNPROCESSABLE_ENTITY);
    let mutation = UpstreamMutationOp::Remove {
        address: "127.0.0.1:3001".into(),
    };
    assert!(client.mutate_upstream("app", mutation).await.is_err());
    let outcome = client
        .reload_if_current(1, gateaegis_core::admin::config_digest(input.as_bytes()))
        .await
        .expect("Fleet reload");
    assert_eq!(outcome.generation, 2);
    assert!(
        client
            .reload_if_current(1, gateaegis_core::admin::config_digest(input.as_bytes()))
            .await
            .is_err()
    );
    std::fs::write(&path, format!("{input}\n[SYNTH_INVALID_CONFIG]\n")).expect("invalid config");
    assert!(client.reload(false).await.is_err());
    assert_eq!(handle.current_generation(), 2);
    handle.shutdown_gracefully().await.expect("shutdown");

    let text = std::fs::read_to_string(&journal).expect("journal");
    assert!(!text.contains("SYNTH_"));
    assert!(!text.contains(token.trim()));
    let entries = json_lines(&text);
    let records: Vec<_> = entries.iter().map(|line| &line["record"]).collect();
    assert!(records.iter().any(|r| r["reason"] == "admin_bearer_invalid"
        && r["result"] == "denied"
        && r["actor"]["peer"].is_string()));
    assert!(records.iter().any(|r| r["operation"] == "cache_purge_exact"
        && r["target_id"] == "edge"
        && r["result"] == "succeeded"));
    assert!(records.iter().any(|r| r["operation"] == "upstream_remove"
        && r["target_id"] == "app"
        && r["result"] == "failed"));
    assert!(
        records
            .iter()
            .any(|r| r["operation"] == "conditional_reload"
                && r["generation"] == 2
                && r["result"] == "succeeded")
    );
    assert!(
        records
            .iter()
            .any(|r| r["operation"] == "conditional_reload"
                && r["generation"] == 2
                && r["result"] == "failed")
    );
    for outcome in records.iter().filter(|r| r["intent_sequence"].is_u64()) {
        let seq = outcome["intent_sequence"].as_u64().expect("sequence");
        let intent = entries
            .iter()
            .find(|line| line["sequence"] == seq)
            .expect("intent");
        assert_eq!(intent["record"]["result"], "started");
        assert_eq!(intent["record"]["operation"], outcome["operation"]);
    }
    let head = audit_log::verify(&journal, &key, None).expect("verified");
    let edited = dir.path().join("edited.jsonl");
    std::fs::write(&edited, text.replacen("shared_bearer", "invented_user", 1)).expect("edit");
    assert!(audit_log::verify(&edited, &key, None).is_err());
    let last = text.trim_end().rfind('\n').expect("last record");
    std::fs::write(&edited, &text[..=last]).expect("truncate at record boundary");
    assert!(audit_log::verify(&edited, &key, None).is_ok());
    assert!(audit_log::verify(&edited, &key, Some(&head)).is_err());

    std::fs::write(&path, input).expect("restore config");
    let restarted = ServerBuilder::new(Config::load_file(&path).expect("config"))
        .with_config_path(&path)
        .build()
        .expect("build")
        .start()
        .await
        .expect("restart");
    restarted
        .reload_from_signal(&path)
        .await
        .expect("signal reload");
    restarted.shutdown_gracefully().await.expect("shutdown");
    let continued =
        audit_log::verify(&journal, &key, Some(&head)).expect("continued verified chain");
    assert_ne!(continued, head);
}

#[tokio::test]
async fn http_and_stream_decisions_are_separate_and_access_formats_redact_early_requests() {
    let dir = tempfile::tempdir().expect("temp dir");
    let access = dir.path().join("access.jsonl");
    let combined = dir.path().join("combined.log");
    let custom = dir.path().join("custom.log");
    let security = dir.path().join("security.jsonl");
    let input = format!(
        r#"
[server.access_log.sink]
type = "file"
path = {}
[server.security_log]
path = {}
[[listeners]]
id = "public"
bind = "127.0.0.1:0"
protocol = "http"
[rate_limits.client]
requests_per_second = 1
burst = 1
[[routes]]
id = "limited"
listener = "public"
host = "*"
path_exact = "/limit"
rate_limit = "client"
action = {{type = "fixed_response", status = 200, body = "ok"}}
access_log = {{format = {{type = "combined"}}, sink = {{type = "file", path = {}}}}}
[[routes]]
id = "blocked"
listener = "public"
host = "*"
path_prefix = "/blocked"
access_rules = [{{action = "deny", cidr = "127.0.0.1/32"}}]
action = {{type = "fixed_response", status = 200, body = "ok"}}
access_log = {{redact_path = true, format = {{type = "custom", template = "$status $uri $request_uri $http_referer $http_authorization $http_cookie"}}, sink = {{type = "file", path = {}}}}}
[[routes]]
id = "authenticated"
listener = "public"
host = "*"
path_exact = "/auth"
auth_basic = {{users = {{test_user = "plain:SYNTH_PASSWORD"}}}}
action = {{type = "fixed_response", status = 200, body = "ok"}}
[[stream_upstreams]]
id = "tcp-backend"
allow_private_ips = true
endpoints = [{{addr = "127.0.0.1:3003"}}]
[[stream_listeners]]
id = "tcp-edge"
bind = "127.0.0.1:0"
upstream = "tcp-backend"
access_rules = [{{action = "deny", cidr = "127.0.0.1/32"}}]
"#,
        path_value(&access),
        path_value(&security),
        path_value(&combined),
        path_value(&custom)
    );
    let handle = ServerBuilder::new(Config::from_toml_str(&input).expect("config"))
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;
    let headers = [
        ("authorization", "Bearer SYNTH_AUTH_HEADER"),
        ("cookie", "session=SYNTH_COOKIE_HEADER"),
        (
            "referer",
            "https://user:SYNTH_USERINFO@example.test/SYNTH_REFERER_PATH?q=SYNTH_REFERER_QUERY",
        ),
    ];
    assert_eq!(
        request(addr, "GET", "/%2f?token=SYNTH_EARLY", &headers, "").await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request(
            addr,
            "GET",
            "/limit?X-Amz-Signature=SYNTH_SIGNATURE",
            &headers,
            ""
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        request(addr, "GET", "/limit?token=SYNTH_LIMIT", &headers, "").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        request(
            addr,
            "GET",
            "/blocked/SYNTH_PATH?token=SYNTH_CUSTOM",
            &headers,
            ""
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(addr, "GET", "/auth?token=SYNTH_AUTH_QUERY", &headers, "").await,
        StatusCode::UNAUTHORIZED
    );
    let mut stream = TcpStream::connect(handle.bound_stream_listeners()[0].local_addr)
        .await
        .expect("stream");
    assert_eq!(stream.read(&mut [0u8; 1]).await.expect("closed"), 0);
    let events = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let contents = std::fs::read_to_string(&security).expect("security");
            if contents.lines().count() >= 5 && contents.ends_with('\n') {
                break contents;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("security records");
    handle.shutdown_gracefully().await.expect("shutdown");

    for log in [&access, &combined, &custom, &security] {
        let text = std::fs::read_to_string(log).expect("log");
        assert!(!text.contains("SYNTH_"));
        if log != &security {
            assert!(!text.contains("stream_acl"));
        }
    }
    assert!(
        std::fs::read_to_string(&combined)
            .expect("combined")
            .contains("GET /limit HTTP/1.1")
    );
    assert!(
        std::fs::read_to_string(&custom)
            .expect("custom")
            .contains("403 - - [redacted]")
    );
    let events = json_lines(&events);
    for (reason, plane, result) in [
        ("route_acl", "http", "denied"),
        ("invalid_request_path", "http", "denied"),
        ("rate_limit", "http", "limited"),
        ("basic_auth_denied", "http", "denied"),
        ("stream_acl", "stream_tcp", "denied"),
    ] {
        assert!(
            events.iter().any(|e| e["reason"] == reason
                && e["plane"] == plane
                && e["action"] == result
                && e["generation"] == 1),
            "{reason}"
        );
    }
}

#[tokio::test]
async fn security_log_overflow_preserves_rejection_and_reports_drop() {
    let dir = tempfile::tempdir().expect("temp dir");
    let security = dir.path().join("security.jsonl");
    let input = format!(
        r#"
[server.security_log]
path = {}
queue_bytes = 1
[server]
access_rules = [{{action = "deny", cidr = "all"}}]
[[listeners]]
id = "public"
bind = "127.0.0.1:0"
protocol = "http"
"#,
        path_value(&security)
    );
    let handle = ServerBuilder::new(Config::from_toml_str(&input).expect("config"))
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    assert_eq!(
        request(handle.bound_listeners()[0].local_addr, "GET", "/", &[], "").await,
        StatusCode::FORBIDDEN
    );
    assert!(
        handle
            .metrics()
            .render_prometheus()
            .contains("gateaegis_security_log_dropped_total 1")
    );
    handle.shutdown_gracefully().await.expect("shutdown");
    assert_eq!(std::fs::metadata(security).expect("log").len(), 0);
}
