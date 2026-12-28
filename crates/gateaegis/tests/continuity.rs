//! Loopback coverage of opt-in continuity and upstream send boundaries.

#![allow(clippy::expect_used)]

use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use gateaegis_core::{Config, DefaultHandler, ServerBuilder, ServerHandle};
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpSocket, TcpStream},
    task::JoinHandle,
};

const NOTICE: &str = r#"
[server.continuity.public.GET]
notice = "The public page is temporarily unavailable."
notice_until = "2099-01-01T00:00:00Z"
"#;

fn config_text(endpoints: &[SocketAddr], rules: &str, route_fields: &str) -> String {
    let endpoints = endpoints
        .iter()
        .map(|addr| format!(r#"{{addr="{addr}"}}"#))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        r#"
{rules}

[[listeners]]
id = "local"
protocol = "http"
bind = "127.0.0.1:0"

[[upstreams]]
id = "origin"
http_version = "h1"
allow_private_ips = true
endpoints = [{endpoints}]
passive_unhealthy_threshold = 0
retry = {{max_retries=1, retry_budget_percent=100, backoff_base_ms=0}}
[upstreams.adaptive]
enabled = true
mode = "enforce"
deadline_ms = 2000
hedge_delay_ms = 10
max_hedges = 1
retry_budget_percent = 100

[[routes]]
id = "public"
listener = "local"
host = "*"
path_prefix = "/op"
action = {{type="proxy", upstream="origin"}}
{route_fields}

[[routes]]
id = "legacy"
listener = "local"
host = "*"
path_prefix = "/legacy"
action = {{type="proxy", upstream="origin"}}
"#,
    )
}

async fn start(builder: ServerBuilder) -> ServerHandle {
    builder
        .build()
        .expect("build proxy")
        .start()
        .await
        .expect("start proxy")
}

async fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &'static [u8],
) -> (http::response::Parts, Bytes) {
    tokio::time::timeout(Duration::from_secs(5), async {
        let stream = TcpStream::connect(addr).await.expect("proxy connect");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .expect("proxy handshake");
        tokio::spawn(connection);
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "public.test");
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let req = req
            .body(Full::new(Bytes::from_static(body)))
            .expect("request");
        let (parts, body) = sender
            .send_request(req)
            .await
            .expect("response")
            .into_parts();
        (parts, body.collect().await.expect("body").to_bytes())
    })
    .await
    .expect("response deadline")
}

async fn origin(hits: Arc<AtomicUsize>, h2: bool) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
    let address = listener.local_addr().expect("origin address");
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let hits = Arc::clone(&hits);
            let service = service_fn(move |req: Request<hyper::body::Incoming>| {
                let hits = Arc::clone(&hits);
                async move {
                    let (parts, body) = req.into_parts();
                    body.collect().await.map_err(io::Error::other)?;
                    hits.fetch_add(1, Ordering::SeqCst);
                    if parts.uri.path().ends_with("/drop") {
                        return Err(io::Error::other("origin closed after reading request"));
                    }
                    if parts.uri.path().ends_with("/stall") {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    if parts.uri.path().ends_with("/grpc-response") {
                        return Ok(Response::builder()
                            .header(header::CONTENT_TYPE, "application/grpc")
                            .header("grpc-status", "7")
                            .header("grpc-message", "origin denied")
                            .body(Full::new(Bytes::new()))
                            .expect("origin grpc response"));
                    }
                    // Make the response slower than the configured hedge delay.
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    Ok(Response::builder()
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .header("x-origin", "real")
                        .body(Full::new(Bytes::from_static(b"origin error")))
                        .expect("origin response"))
                }
            });
            tokio::spawn(async move {
                if h2 {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                }
            });
        }
    });
    (address, task)
}

fn assert_no_notice(parts: &http::response::Parts, body: &Bytes, status: StatusCode) {
    assert_eq!(parts.status, status);
    assert!(!parts.headers.contains_key("x-gateaegis-notice"));
    assert!(!body.starts_with(b"The public page"));
}

fn assert_connect_failure(parts: &http::response::Parts, body: &Bytes) {
    // A bound, non-listening loopback socket can refuse or time out, depending on the host.
    assert!(matches!(
        parts.status,
        StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT
    ));
    assert_no_notice(parts, body, parts.status);
}

#[tokio::test]
async fn public_notice_requires_original_anonymous_get_and_expires_on_reload() {
    let socket = TcpSocket::new_v4().expect("reserve origin port");
    socket
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind origin without listening");
    let endpoint = socket.local_addr().expect("refused origin address");
    let source = config_text(
        &[endpoint],
        NOTICE,
        r#"
proxy_set_headers = { authorization = "", cookie = "", x-api-key = "", x-user-id = "" }
proxy_hide_headers = ["x-gateaegis-notice", "content-type"]
add_headers = [{name="Cache-Control", value="no-cache", always=true, overwrite=true}]
rewrites = [
    {pattern="^/op/wrapped$", replacement="/op?api=local", flag="break"},
    {pattern="^/op$", replacement="/origin?", flag="break"},
]
"#,
    )
    .replace("max_retries=1", "max_retries=0")
    .replace(
        "http_version = \"h1\"",
        "http_version = \"h1\"\nconnect_timeout_ms = 100",
    );
    let server = start(ServerBuilder::new(
        Config::from_toml_str(&source).expect("config"),
    ))
    .await;
    let addr = server.bound_listeners()[0].local_addr;

    let (parts, body) = request(addr, "GET", "/op", &[], b"").await;
    assert_eq!(parts.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(parts.headers["x-gateaegis-notice"], "1");
    assert_eq!(
        parts.headers[header::CONTENT_TYPE],
        "text/plain; charset=utf-8"
    );
    assert_eq!(parts.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(parts.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(body, "The public page is temporarily unavailable.");

    let (parts, _) = request(
        addr,
        "GET",
        "/op",
        &[("priority", "u=0, i"), ("te", "trailers")],
        b"",
    )
    .await;
    assert_eq!(parts.headers["x-gateaegis-notice"], "1");

    for headers in [
        vec![("authorization", "Bearer user-token")],
        vec![("cookie", "session=private")],
        vec![("x-api-key", "private")],
        vec![("x-user-id", "example-user"), ("connection", "x-user-id")],
        vec![("x-forwarded-client-cert", "test-client-cert")],
        vec![("accept", "application/json, */*")],
        vec![("referer", "https://public.test/account")],
        vec![("forwarded", "for=192.0.2.1")],
        vec![("x-forwarded-for", "192.0.2.1")],
        vec![("priority", "token=secret")],
        vec![("te", "gzip, trailers")],
    ] {
        let (parts, body) = request(addr, "GET", "/op", &headers, b"").await;
        assert_connect_failure(&parts, &body);
    }
    let (parts, body) = request(addr, "GET", "/op?signature=private", &[], b"").await;
    assert_connect_failure(&parts, &body);
    let (parts, body) = request(addr, "GET", "/op/wrapped", &[], b"").await;
    assert_connect_failure(&parts, &body);
    let (parts, body) = request(addr, "GET", "/op", &[("content-length", "4")], b"data").await;
    assert_connect_failure(&parts, &body);
    for (method, path) in [("HEAD", "/op"), ("PUT", "/op"), ("GET", "/legacy")] {
        let (parts, body) = request(addr, method, path, &[], b"").await;
        assert_connect_failure(&parts, &body);
        assert!(!body.starts_with(b"{"));
    }

    let expired = source.replace("2099-01-01T00:00:00Z", "1970-01-01T00:00:00Z");
    server
        .reload_config(
            Config::from_toml_str(&expired).expect("valid expired config"),
            false,
        )
        .await
        .expect("reload");
    let (parts, body) = request(addr, "GET", "/op", &[], b"").await;
    assert_connect_failure(&parts, &body);
    assert_eq!(parts.headers[header::CACHE_CONTROL], "no-cache");
    server.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn requests_stopped_before_send_do_not_reach_the_origin() {
    let hits = Arc::new(AtomicUsize::new(0));
    let (endpoint, task) = origin(Arc::clone(&hits), false).await;

    let cases = [
        (
            config_text(
                &[endpoint],
                NOTICE,
                r#"access_rules = [{action="deny", cidr="all"}]"#,
            ),
            StatusCode::FORBIDDEN,
        ),
        (
            config_text(&[endpoint], NOTICE, "")
                .replace("allow_private_ips = true", "allow_private_ips = false"),
            StatusCode::BAD_GATEWAY,
        ),
        (
            config_text(
                &[endpoint],
                "[server.continuity.public.GET]",
                r#"auth_basic = {users = {alice="plain:local-only"}}"#,
            ),
            StatusCode::UNAUTHORIZED,
        ),
    ];
    for (source, status) in cases {
        let server = start(ServerBuilder::new(
            Config::from_toml_str(&source).expect("config"),
        ))
        .await;
        let addr = server.bound_listeners()[0].local_addr;
        let (parts, body) = request(addr, "GET", "/op", &[], b"").await;
        assert_no_notice(&parts, &body, status);
        server.shutdown_gracefully().await.expect("shutdown");
    }
    let source = format!(
        "{}{}",
        config_text(&[endpoint], NOTICE, ""),
        r#"
[[routes]]
listener = "local"
host = "*"
path_exact = "/rewrite"
rewrites = [{pattern="^/rewrite$", replacement="/op", flag="last"}]
action = {type="fixed_response", status=200}

[[routes]]
listener = "local"
host = "*"
path_exact = "/error"
action = {type="fixed_response", status=503}
error_pages = {"503"={type="internal_uri", uri="/op"}}
"#,
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start(ServerBuilder::new(config.clone())).await;
    let addr = server.bound_listeners()[0].local_addr;
    let upgrade = [("connection", "Upgrade"), ("upgrade", "websocket")];
    let (parts, body) = request(addr, "GET", "/op", &upgrade, b"").await;
    assert_no_notice(&parts, &body, StatusCode::BAD_REQUEST);
    for path in ["/rewrite", "/error"] {
        let (parts, body) = request(addr, "GET", path, &[], b"").await;
        assert_no_notice(&parts, &body, StatusCode::BAD_REQUEST);
    }
    server.shutdown_gracefully().await.expect("shutdown");

    let server = start(ServerBuilder::new(config).with_handler(DefaultHandler)).await;
    let addr = server.bound_listeners()[0].local_addr;
    let (parts, body) = request(addr, "GET", "/op", &[], b"").await;
    assert_no_notice(&parts, &body, StatusCode::BAD_REQUEST);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    server.shutdown_gracefully().await.expect("shutdown");
    task.abort();
}

#[tokio::test]
async fn tls_handshake_rejection_does_not_trigger_a_notice() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind TLS endpoint");
    let endpoint = listener.local_addr().expect("TLS endpoint address");
    let origin = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("TLS connection");
        assert_eq!(stream.read_u8().await.expect("TLS record type"), 22);
        // Close while the origin is still negotiating TLS, before any HTTP request.
        stream.shutdown().await.expect("close TLS connection");
    });
    let source = format!("[tls_profiles.origin]\n{}", config_text(&[endpoint], NOTICE, ""))
        .replace(
            "http_version = \"h1\"",
            "http_version = \"h1\"\nscheme = \"https\"\nsni_server_name = \"origin.test\"\ntls_profile = \"origin\"",
        );
    let config = Config::from_toml_str(&source).expect("TLS config");
    let challenge = gateaegis_core::AcmeChallengeStore::new();
    challenge
        .install_tls_alpn01("origin.test", "local test key authorization")
        .expect("test root");
    let root = challenge
        .tls_alpn_registry()
        .lookup("origin.test")
        .expect("test certificate");
    let server = start(
        ServerBuilder::new(config).with_in_memory_upstream_roots("origin", root.cert.clone()),
    )
    .await;
    let addr = server.bound_listeners()[0].local_addr;
    let (parts, body) = request(addr, "GET", "/op", &[], b"").await;
    assert_no_notice(&parts, &body, StatusCode::BAD_GATEWAY);
    origin.await.expect("origin closed during TLS");
    server.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn lost_response_to_a_mutation_is_reported_without_retries() {
    for h2 in [false, true] {
        let hits = Arc::new(AtomicUsize::new(0));
        let (first, first_task) = origin(Arc::clone(&hits), h2).await;
        let (second, second_task) = origin(Arc::clone(&hits), h2).await;
        let mut source = config_text(
            &[first, second],
            &format!(
                "{NOTICE}\n[server.continuity.public.PUT]\n[server.continuity.public.DELETE]\n[server.continuity.public.POST]"
            ),
            "",
        );
        if h2 {
            source = source.replace("http_version = \"h1\"", "http_version = \"h2\"");
        }
        let server = start(ServerBuilder::new(
            Config::from_toml_str(&source).expect("config"),
        ))
        .await;
        let addr = server.bound_listeners()[0].local_addr;
        let mut expected = 0;
        for (method, body) in [
            ("PUT", &b""[..]),
            ("DELETE", &b""[..]),
            ("POST", &b"update"[..]),
        ] {
            let (parts, body) = request(addr, method, "/op/drop", &[], body).await;
            assert_no_notice(&parts, &body, StatusCode::BAD_GATEWAY);
            assert_eq!(
                parts.headers[header::CONTENT_TYPE],
                "application/problem+json"
            );
            assert_eq!(parts.headers[header::CACHE_CONTROL], "no-store");
            let problem: serde_json::Value = serde_json::from_slice(&body).expect("problem JSON");
            assert_eq!(problem["code"], "result_unknown");
            assert_eq!(problem["detail"], "Check the result before resubmitting.");
            expected += 1;
            assert_eq!(
                hits.load(Ordering::SeqCst),
                expected,
                "HTTP/2={h2} {method}"
            );
        }

        let (parts, body) = request(addr, "GET", "/op/drop", &[], b"").await;
        assert_no_notice(&parts, &body, StatusCode::BAD_GATEWAY);
        assert!(!body.starts_with(b"{"));
        expected += 1;
        assert_eq!(hits.load(Ordering::SeqCst), expected);

        for method in ["GET", "DELETE"] {
            let (parts, body) = request(addr, method, "/op/busy", &[], b"").await;
            assert_no_notice(&parts, &body, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(parts.headers["x-origin"], "real");
            assert_eq!(body, "origin error");
            expected += 1;
            assert_eq!(hits.load(Ordering::SeqCst), expected);
        }
        assert_eq!(server.metrics().snapshot().upstream_retries, 0);

        // The same empty method on a legacy route retains normal retry behavior.
        let (parts, body) = request(addr, "PUT", "/legacy/drop", &[], b"").await;
        assert_no_notice(&parts, &body, StatusCode::BAD_GATEWAY);
        assert!(!body.starts_with(b"{"));
        assert_eq!(hits.load(Ordering::SeqCst), expected + 2);
        assert_eq!(server.metrics().snapshot().upstream_retries, 1);
        server.shutdown_gracefully().await.expect("shutdown");
        first_task.abort();
        second_task.abort();
    }
}

#[tokio::test]
async fn grpc_mutation_failure_preserves_result_status_and_media_type() {
    let hits = Arc::new(AtomicUsize::new(0));
    let (endpoint, task) = origin(Arc::clone(&hits), false).await;
    let source = config_text(
        &[endpoint],
        "[server.continuity.public.POST]",
        r#"
add_headers = [{name="grpc-status", value="0", overwrite=true}]
early_hints = ["</asset>; rel=preload"]
"#,
    )
    .replace(
        "http_version = \"h1\"",
        "http_version = \"h1\"\nresponse_header_timeout_ms = 200",
    );
    let server = start(ServerBuilder::new(
        Config::from_toml_str(&source).expect("config"),
    ))
    .await;
    let addr = server.bound_listeners()[0].local_addr;
    for (media_type, path) in [
        ("application/grpc", "/op/drop"),
        ("application/grpc+proto", "/op/stall"),
        ("application/grpc-web+proto", "/op/drop"),
        ("application/grpc-web-text+proto", "/op/stall"),
    ] {
        let (parts, body) =
            request(addr, "POST", path, &[("content-type", media_type)], b"data").await;
        assert_no_notice(&parts, &body, StatusCode::OK);
        assert_eq!(parts.headers[header::CONTENT_TYPE], media_type);
        assert_eq!(parts.headers["grpc-status"], "2");
        assert_eq!(
            parts.headers["grpc-message"],
            "Check the result before resubmitting."
        );
        assert_eq!(parts.headers[header::CACHE_CONTROL], "no-store");
        assert!(!parts.headers.contains_key(header::LINK));
        assert!(body.is_empty());
    }
    assert_eq!(hits.load(Ordering::SeqCst), 4);
    assert_eq!(server.metrics().snapshot().upstream_retries, 0);
    server.shutdown_gracefully().await.expect("shutdown");

    let source = source.replace(
        r#"add_headers = [{name="grpc-status", value="0", overwrite=true}]"#,
        "",
    );
    let config = Config::from_toml_str(&source).expect("config");
    let server = start(ServerBuilder::new(config.clone())).await;
    let addr = server.bound_listeners()[0].local_addr;
    let (parts, body) = request(
        addr,
        "POST",
        "/op/grpc-response",
        &[("content-type", "application/grpc")],
        b"",
    )
    .await;
    assert_eq!(parts.status, StatusCode::OK);
    assert_eq!(parts.headers["grpc-status"], "7");
    assert_eq!(parts.headers["grpc-message"], "origin denied");
    assert!(body.is_empty());
    server.shutdown_gracefully().await.expect("shutdown");

    let mut blocked = config;
    blocked.upstreams[0].allow_private_ips = false;
    let server = start(ServerBuilder::new(blocked)).await;
    let addr = server.bound_listeners()[0].local_addr;
    let (parts, body) = request(
        addr,
        "POST",
        "/op/drop",
        &[("content-type", "application/grpc")],
        b"",
    )
    .await;
    assert_eq!(parts.status, StatusCode::OK);
    assert_eq!(parts.headers["grpc-status"], "14");
    assert_eq!(parts.headers["grpc-message"], "upstream request failed");
    assert!(body.is_empty());
    assert_eq!(hits.load(Ordering::SeqCst), 5);
    server.shutdown_gracefully().await.expect("shutdown");
    task.abort();
}

#[tokio::test]
async fn continuity_responses_skip_media_headers() {
    const PLAYER: &str = "https://player.test";
    let hits = Arc::new(AtomicUsize::new(0));
    let (endpoint, task) = origin(Arc::clone(&hits), false).await;
    let source = config_text(
        &[endpoint],
        &format!("{NOTICE}\n[server.continuity.public.POST]"),
        r#"
media = { rfc9218_priority = true, cmsd_enabled = true, cmsd_server_name = "test-media", cmsd_max_bitrate_kbps = 1400 }
cors = { allow_origins = ["https://player.test"] }
"#,
    );
    let mut config = Config::from_toml_str(&source).expect("media and continuity config");
    let server = start(ServerBuilder::new(config.clone())).await;
    let addr = server.bound_listeners()[0].local_addr;
    let grpc_headers = [
        ("content-type", "application/grpc"),
        ("origin", PLAYER),
        ("priority", "u=1, i"),
    ];
    let (parts, _) = request(addr, "POST", "/op/grpc-response", &grpc_headers, b"").await;
    assert_eq!(parts.status, StatusCode::OK);
    assert_eq!(parts.headers["grpc-status"], "7");
    assert_eq!(parts.headers["priority"], "u=1, i");
    assert_eq!(parts.headers["cmsd-static"], r#"n="test-media""#);
    assert_eq!(parts.headers["cmsd-dynamic"], "mb=1400");
    assert_eq!(parts.headers["access-control-allow-origin"], PLAYER);
    assert_eq!(parts.headers["timing-allow-origin"], PLAYER);

    for (content_type, status) in [
        ("application/grpc", StatusCode::OK),
        ("application/octet-stream", StatusCode::BAD_GATEWAY),
    ] {
        let headers = [
            ("content-type", content_type),
            ("origin", PLAYER),
            ("priority", "u=1, i"),
        ];
        let (parts, body) = request(addr, "POST", "/op/drop", &headers, b"data").await;
        assert_eq!(parts.status, status);
        if status == StatusCode::OK {
            assert_eq!(parts.headers["grpc-status"], "2");
            assert!(body.is_empty());
        } else {
            let problem: serde_json::Value = serde_json::from_slice(&body).expect("problem JSON");
            assert_eq!(problem["code"], "result_unknown");
        }
        for name in ["priority", "cmsd-static", "cmsd-dynamic"] {
            assert!(!parts.headers.contains_key(name), "{content_type}: {name}");
        }
        assert_eq!(parts.headers["access-control-allow-origin"], PLAYER);
        assert_eq!(parts.headers["timing-allow-origin"], PLAYER);
    }

    let unavailable = TcpSocket::new_v4().expect("origin socket");
    unavailable
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("reserve origin without listening");
    config.upstreams[0].endpoints[0].addr = unavailable
        .local_addr()
        .expect("origin address")
        .to_string();
    config.upstreams[0].connect_timeout_ms = 100;
    server.reload_config(config, false).await.expect("reload");
    // Origin-bearing requests are ineligible for the public notice.
    let (parts, body) = request(addr, "GET", "/op", &[("priority", "u=1, i")], b"").await;
    assert_eq!(parts.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(parts.headers["x-gateaegis-notice"], "1");
    assert_eq!(body, "The public page is temporarily unavailable.");
    for name in ["priority", "cmsd-static", "cmsd-dynamic"] {
        assert!(!parts.headers.contains_key(name), "public notice: {name}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    server.shutdown_gracefully().await.expect("shutdown");
    task.abort();
}

#[tokio::test]
async fn a_mutation_on_a_reused_connection_is_counted_once() {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let endpoint = origin.local_addr().expect("origin address");
    let read_request = |request: String, method: &str| {
        assert!(request.starts_with(method), "{request}");
        assert!(request.ends_with("\r\n\r\n"), "{request}");
    };
    let peer = tokio::spawn(async move {
        let (stream, _) = origin.accept().await.expect("accept");
        let mut stream = BufReader::new(stream);
        for method in ["GET /op/", "DELETE /op/"] {
            let mut request = String::new();
            loop {
                let mut line = String::new();
                assert_ne!(stream.read_line(&mut line).await.expect("request line"), 0);
                request.push_str(&line);
                if line == "\r\n" {
                    break;
                }
            }
            read_request(request, method);
            if method.starts_with("GET") {
                stream
                    .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                    .await
                    .expect("response");
            }
        }
    });
    let source = config_text(&[endpoint], "[server.continuity.public.DELETE]", "");
    let server = start(ServerBuilder::new(
        Config::from_toml_str(&source).expect("config"),
    ))
    .await;
    let addr = server.bound_listeners()[0].local_addr;
    assert_eq!(
        request(addr, "GET", "/op/warm", &[], b"").await.0.status,
        StatusCode::NO_CONTENT
    );
    let (parts, body) = request(addr, "DELETE", "/op/drop", &[], b"").await;
    assert_eq!(parts.status, StatusCode::BAD_GATEWAY);
    let problem: serde_json::Value = serde_json::from_slice(&body).expect("problem JSON");
    assert_eq!(problem["code"], "result_unknown");
    peer.await
        .expect("both requests arrived on the same connection");
    assert_eq!(server.metrics().snapshot().upstream_retries, 0);
    server.shutdown_gracefully().await.expect("shutdown");
}

#[test]
fn continuity_configuration_rejects_unsupported_combinations() {
    let endpoint = SocketAddr::from(([127, 0, 0, 1], 23456));
    let parse = |rules: &str, route_fields: &str| {
        Config::from_toml_str(&config_text(&[endpoint], rules, route_fields))
    };
    let config = parse(NOTICE, "").expect("valid public continuity");
    assert!(
        toml::to_string(&config)
            .expect("serialize")
            .contains("notice_until")
    );
    assert!(
        !toml::to_string(&parse("", "").expect("default config"))
            .expect("serialize")
            .contains("continuity")
    );

    for rules in [
        NOTICE.replace(".GET]", ".POST]"),
        NOTICE.replace(".GET]", ".get]"),
        NOTICE.replace(".GET]", ".CONNECT]"),
        NOTICE.replace(".public.", ".route_0."),
        NOTICE.replace("notice_until", "notice_expiry"),
        NOTICE.replace("2099-01-01T00:00:00Z", "invalid"),
        NOTICE.replace("The public page is temporarily unavailable.", " "),
        NOTICE.replace(
            "The public page is temporarily unavailable.",
            &"x".repeat(16 * 1024 + 1),
        ),
        "[server.continuity.public.GET]\nnotice = \"missing expiry\"".to_owned(),
    ] {
        assert!(parse(&rules, "").is_err(), "{rules:.200}");
    }
    for fields in [
        r#"allowed_methods = ["POST"]"#,
        r#"auth_basic = {users = {alice="plain:local-only"}}"#,
        r#"mirror = {upstream="origin", sample_percent=100}"#,
        r#"upstream_var = "dynamic""#,
        r#"rewrites = [{pattern="^/op$", replacement="/legacy", flag="last"}]"#,
        r#"error_pages = {"503"={type="inline", body="error"}}"#,
    ] {
        assert!(parse(NOTICE, fields).is_err(), "{fields}");
    }
    let cached = config_text(&[endpoint], NOTICE, "").replace(
        r#"type="proxy", upstream="origin""#,
        r#"type="proxy", upstream="origin", cache="test""#,
    );
    assert!(
        Config::from_toml_str(&cached)
            .expect_err("cache must be rejected")
            .to_string()
            .contains("server.continuity.public")
    );
    let error = parse(NOTICE, "propagate_pqc_headers = true").expect_err("incompatible notice");
    assert!(
        error
            .to_string()
            .contains("public notice is incompatible with propagate_pqc_headers")
    );
    parse(
        "[server.continuity.public.POST]",
        "propagate_pqc_headers = true",
    )
    .expect("continuity without a notice");
}

#[test]
fn signed_cookie_allows_mutation_continuity_without_a_public_notice() {
    let endpoint = SocketAddr::from(([127, 0, 0, 1], 23456));
    let fields = r#"signed_cookie = { secret = "local-test-signing-key" }"#;
    let with_notice = config_text(&[endpoint], NOTICE, fields);
    let error = Config::from_toml_str(&with_notice).expect_err("notice requires a public route");
    assert!(
        error.to_string().contains("server.continuity.public")
            && error.to_string().contains("require a public GET"),
        "{error}"
    );

    let without_notice = config_text(&[endpoint], "[server.continuity.public.POST]", fields);
    Config::from_toml_str(&without_notice).expect("signed-cookie mutation without a notice");
}

#[test]
fn public_notice_requires_a_tcp_upstream_version() {
    let endpoint = SocketAddr::from(([127, 0, 0, 1], 23456));
    let parse = |version: &str, rules: &str| {
        let source = format!(
            "[tls_profiles.origin]\n{}",
            config_text(&[endpoint], rules, "")
        );
        Config::from_toml_str(&source.replace(
            "http_version = \"h1\"",
            &format!("http_version = \"{version}\"\nscheme = \"https\"\nsni_server_name = \"origin.test\"\ntls_profile = \"origin\""),
        ))
    };
    for version in ["h1", "h2", "auto"] {
        parse(version, NOTICE).expect("TCP upstream supports public notices");
    }
    for version in ["h3", "prefer_h3"] {
        let error = parse(version, NOTICE).expect_err("only TCP may have a public notice");
        match error {
            // The standalone parser rejects unimplemented protocol values at deserialization.
            gateaegis_core::Error::ConfigParse(message) => {
                assert!(
                    message.contains("http_version")
                        && message.contains(&format!("unknown variant `{version}`")),
                    "{message}"
                );
            }
            gateaegis_core::Error::ConfigValidation(message) => {
                assert!(
                    message.contains("server.continuity.public")
                        && message.contains(
                            "public notice requires an upstream http_version of h1, h2, or auto"
                        ),
                    "{message}"
                );
                parse(version, "[server.continuity.public.POST]")
                    .expect("HTTP/3 continuity is available without a notice");
            }
            other => assert!(
                matches!(other, gateaegis_core::Error::ConfigValidation(_)),
                "{other}"
            ),
        }
    }
}
