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
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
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
[[routes]]
id = "masked-before-redirect"
listener = "public"
host = "*"
path_prefix = "/private/"
rewrites = [{{pattern = "^/private/.*$", replacement = "/landing", flag = "last"}}]
access_log = {{redact_path = true}}
action = {{type = "fixed_response", status = 201, body = "before redirect"}}
[[routes]]
id = "landing"
listener = "public"
host = "*"
path_exact = "/landing"
action = {{type = "fixed_response", status = 202, body = "after redirect"}}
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
    assert_eq!(
        request(addr, "GET", "/private/SYNTH_REWRITE_PATH", &headers, "").await,
        StatusCode::ACCEPTED
    );
    let mut stream = TcpStream::connect(handle.bound_stream_listeners()[0].local_addr)
        .await
        .expect("stream");
    assert_eq!(stream.read(&mut [0u8; 1]).await.expect("closed"), 0);
    // Metrics readers may outlive shutdown, but must not keep the writer running.
    let metrics = handle.metrics();
    handle.shutdown_gracefully().await.expect("shutdown");
    let events = std::fs::read_to_string(&security).expect("security");
    assert!(
        metrics
            .render_prometheus()
            .contains("gateaegis_security_log_dropped_total 0")
    );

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
    assert!(
        json_lines(&std::fs::read_to_string(&access).expect("access"))
            .iter()
            .any(|row| row["route_id"] == "landing"
                && row["uri"] == "-"
                && row["request_uri"] == "-")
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

#[test]
fn preflight_checks_audit_keys_journals_and_security_destinations() {
    let dir = tempfile::tempdir().expect("directory");
    let key = dir.path().join("audit.key");
    let journal = dir.path().join("audit.jsonl");
    let security = dir.path().join("security.jsonl");
    let input = format!(
        r#"
[server.audit_log]
path = {}
key_file = {}
[server.security_log]
path = {}
[[listeners]]
id = "public"
bind = "127.0.0.1:0"
protocol = "http"
"#,
        path_value(&journal),
        path_value(&key),
        path_value(&security)
    );
    let cfg = Config::from_toml_str(&input).expect("config");
    assert!(cfg.preflight_check().is_err(), "missing key");
    create_key(&key);
    assert!(cfg.preflight_check().is_ok());
    assert!(
        !journal.exists() && !security.exists(),
        "preflight is read-only"
    );
    std::fs::write(&key, [0u8; 33]).expect("wrong key length");
    assert!(cfg.preflight_check().is_err());
    std::fs::write(&key, [42u8; 32]).expect("valid length");
    std::fs::create_dir(&security).expect("path occupied by directory");
    assert!(cfg.preflight_check().is_err());
    std::fs::remove_dir(&security).expect("remove test directory");
    create_key(&journal);
    assert!(cfg.preflight_check().is_err(), "invalid journal");
}

#[cfg(windows)]
#[test]
fn windows_preflight_accepts_writable_folder_with_readonly_attribute() {
    let dir = tempfile::tempdir().expect("directory");
    let log = dir.path().join("security.jsonl");
    let input = format!(
        r#"
[server.security_log]
path = {}
[[listeners]]
id = "public"
bind = "127.0.0.1:0"
protocol = "http"
"#,
        path_value(&log)
    );
    let config = Config::from_toml_str(&input).expect("config");
    let permissions = std::fs::metadata(dir.path())
        .expect("metadata")
        .permissions();
    let mut readonly = permissions.clone();
    readonly.set_readonly(true);
    std::fs::set_permissions(dir.path(), readonly).expect("set attribute");
    let preflight = config.preflight_check();
    let writable = std::fs::write(&log, b"");
    std::fs::set_permissions(dir.path(), permissions).expect("restore attribute");
    writable.expect("folder accepts new files");
    preflight.expect("writable folder preflight");
}

#[test]
fn protected_log_destinations_cannot_overlap_writers_or_backups() {
    let dir = tempfile::tempdir().expect("directory");
    let base = dir.path().join("security.jsonl");
    let input = format!(
        r#"
[server.security_log]
path = {}
max_bytes = 1024
max_backups = 2
[[listeners]]
id = "public"
bind = "127.0.0.1:0"
protocol = "http"
"#,
        path_value(&base)
    );
    let mut conflicts = vec![base.clone(), dir.path().join("security.jsonl.1")];
    if cfg!(any(windows, target_os = "macos")) {
        conflicts.extend([
            dir.path().join("Security.JSONL"),
            dir.path().join("SECURITY.jsonl.2"),
        ]);
    }
    for conflict in conflicts {
        let cfg = format!(
            r#"{input}
[admin]
type = "loopback_token"
bind = "127.0.0.1:0"
token_file = {}
"#,
            path_value(&conflict)
        );
        assert!(
            Config::from_toml_str(&cfg).is_err(),
            "conflict at {conflict:?}"
        );
    }
}

#[tokio::test]
async fn reload_keeps_startup_log_destinations() {
    let dir = tempfile::tempdir().expect("directory");
    let log = dir.path().join("security.jsonl");
    let cfg = Config::from_toml_str(&format!(
        r#"
[server.security_log]
path = {}
[[listeners]]
id = "public"
bind = "127.0.0.1:0"
protocol = "http"
"#,
        path_value(&log)
    ))
    .expect("config");
    let handle = ServerBuilder::new(cfg.clone())
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let mut changed = cfg;
    changed.server.security_log.as_mut().expect("security").path =
        dir.path().join("replacement.jsonl");
    let error = handle
        .reload_config(changed, false)
        .await
        .expect_err("restart required");
    assert!(error.to_string().contains("restart required"));
    assert_eq!(handle.current_generation(), 1);
    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn framing_rejection_on_existing_connection_uses_current_generation() {
    let dir = tempfile::tempdir().expect("directory");
    let log = dir.path().join("security.jsonl");
    let cfg = Config::from_toml_str(&format!(
        r#"
[server.security_log]
path = {}
[[listeners]]
id = "public"
bind = "127.0.0.1:0"
protocol = "http"
[[routes]]
listener = "public"
host = "*"
path_exact = "/"
action = {{type = "fixed_response", status = 204, body = ""}}
"#,
        path_value(&log)
    ))
    .expect("config");
    let handle = ServerBuilder::new(cfg.clone())
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let mut conn = TcpStream::connect(handle.bound_listeners()[0].local_addr)
        .await
        .expect("connection");
    conn.write_all(b"GET / HTTP/1.1\r\nHost: test.example\r\n\r\n")
        .await
        .expect("valid request");
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") {
            assert_ne!(
                conn.read_buf(&mut response).await.expect("response bytes"),
                0
            );
        }
        assert!(response.starts_with(b"HTTP/1.1 204"));
    })
    .await
    .expect("valid response");
    assert_eq!(
        handle
            .reload_config(cfg, false)
            .await
            .expect("reload")
            .generation,
        2
    );
    conn.write_all(b"POST / HTTP/1.1\r\nHost: test.example\r\nContent-Length: invalid\r\n\r\n")
        .await
        .expect("invalid request");
    tokio::time::timeout(Duration::from_secs(3), conn.read_to_end(&mut Vec::new()))
        .await
        .expect("closed")
        .expect("read");
    handle.shutdown_gracefully().await.expect("shutdown");
    let events = json_lines(&std::fs::read_to_string(log).expect("events"));
    assert!(
        events
            .iter()
            .any(|event| event["reason"] == "h1_framing_rejected" && event["generation"] == 2)
    );
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn native_admin_transport_audits_the_observed_actor() {
    let dir = tempfile::tempdir().expect("directory");
    let journal = dir.path().join("audit.jsonl");
    let key = dir.path().join("audit.key");
    create_key(&key);
    let mut cfg = Config::from_toml_str(&format!(
        r#"
[server.audit_log]
path = {}
key_file = {}
[[listeners]]
id = "public"
bind = "127.0.0.1:0"
protocol = "http"
"#,
        path_value(&journal),
        path_value(&key)
    ))
    .expect("config");
    #[cfg(unix)]
    let endpoint = AdminEndpoint::UnixSocket {
        path: dir.path().join("ctl.sock"),
    };
    #[cfg(windows)]
    let endpoint = AdminEndpoint::WindowsNamedPipe {
        name: format!(
            r"\\.\pipe\ga-audit-{}-{}",
            std::process::id(),
            gateaegis_core::telemetry::now_unix_nanos()
        ),
    };
    cfg.admin = Some(endpoint.clone());
    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    assert_eq!(
        AdminClient::new(endpoint)
            .expect("client")
            .healthz()
            .await
            .expect("health")
            .generation,
        1
    );
    handle.shutdown_gracefully().await.expect("shutdown");
    let entries = json_lines(&std::fs::read_to_string(&journal).expect("journal"));
    let actor = &entries[0]["record"]["actor"];
    assert_eq!(entries[0]["record"]["authentication"], "os_endpoint");
    assert!(actor.get("peer").is_none());
    #[cfg(unix)]
    {
        assert_eq!(actor["transport"], "unix_socket");
        assert!(actor["unix_uid"].is_u64());
    }
    #[cfg(windows)]
    {
        assert_eq!(actor["transport"], "windows_named_pipe");
        assert!(actor.get("unix_uid").is_none());
    }
}
