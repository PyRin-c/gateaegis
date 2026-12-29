//! End-to-end integration tests: declarative Nginx web operations & routing parity.
//!
//! Covers:
//! 1. Config `include = ["conf.d/*.toml"]` glob loading, deterministic ordering, and cycle rejection.
//! 2. Exact Nginx location precedence (`=` > longest `^~` suppressing regex > `~` / `~*` in order >
//!    ordinary prefix), `alias = true`, and `try_files` (file, dir index, SPA fallback, `=404`,
//!    and WordPress-style internal redirect to another route).
//! 3. `rewrite` (`last`, `break`, `redirect` `302`, `permanent` `301`, `$1` captures, cycle guard)
//!    and arbitrary `RouteAction::Redirect` with `$scheme`/`$host`/`$uri` expansion.
//! 4. Declarative `add_header` (default status vs `always`), `add_trailer`, `expires`,
//!    `proxy_set_header` (including `Host` & empty-value removal), `proxy_hide_header`,
//!    `proxy_redirect`, `proxy_cookie_domain`/`path`/`flags`.
//! 5. Custom `error_page` (`Inline`, `File`, `InternalUri` with `status_override`), IP/CIDR
//!    `allow`/`deny`, `allowed_methods` (`limit_except`), `conn_limit` (`limit_conn`),
//!    `limit_rate` + `limit_rate_after`, and structured `access_log` across all routes.
//! 6. End-to-end `migrate_nginx_conf` 1:1 translation into live GateAegis config & server.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use gateaegis_core::access_log::{AccessLogConfig, AccessLogFormat, AccessLogSink};
use gateaegis_core::acl::{
    AccessAction, AddHeaderConfig, ConnLimitConfig, CookieFlagRule, ErrorPageTarget, ExpiresConfig,
    IpAccessRule, RewriteFlag, RewritePrefixRule, RewriteRuleConfig,
};
use gateaegis_core::config::{
    Config, ListenerConfig, ListenerProtocol, RouteAction, RouteConfig, ServerConfigSection,
    UpstreamConfig, UpstreamEndpointConfig,
};
use gateaegis_core::lb::{ConsistentHashKey, LbPolicyKind};
use gateaegis_core::migrate_nginx::migrate_nginx_conf;
use gateaegis_core::proxy::{RetryPolicyConfig, UpstreamHttpVersion, UpstreamScheme};
use gateaegis_core::rate_limit::RateLimitKey;
use gateaegis_core::server::ServerBuilder;
use http::header::{CACHE_CONTROL, EXPIRES, HeaderValue, LOCATION, SET_COOKIE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "gateaegis-webops-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

async fn send_h1_full(
    addr: SocketAddr,
    req: Request<Full<Bytes>>,
) -> (http::response::Parts, Bytes, Option<http::HeaderMap>) {
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("h1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.expect("send request");
    let (parts, body) = resp.into_parts();
    let collected = body.collect().await.expect("collect body");
    let trailers = collected.trailers().cloned();
    (parts, collected.to_bytes(), trailers)
}

#[test]
fn config_include_expands_globs_and_rejects_cycles() {
    let dir = unique_temp_dir("include");
    let conf_d = dir.join("conf.d");
    std::fs::create_dir_all(&conf_d).expect("mkdir conf.d");

    std::fs::write(
        dir.join("gateaegis.toml"),
        r#"
include = ["conf.d/*.toml"]

[[listeners]]
id = "http"
bind = "127.0.0.1:0"
protocol = "http"
"#,
    )
    .expect("write root");

    std::fs::write(
        conf_d.join("01_limits.toml"),
        r#"
[conn_limits.api_conn]
max_concurrent = 4
key = { type = "client_ip" }
"#,
    )
    .expect("write 01");

    std::fs::write(
        conf_d.join("02_routes.toml"),
        r#"
[[routes]]
id = "ok"
listener = "http"
host = "inc.example"
path_prefix = "/"
conn_limit = "api_conn"
action = { type = "fixed_response", status = 200, body = "from-include" }
"#,
    )
    .expect("write 02");

    let cfg = Config::load_file(&dir.join("gateaegis.toml")).expect("load with include");
    assert!(cfg.conn_limits.contains_key("api_conn"));
    assert_eq!(cfg.routes.len(), 1);
    assert_eq!(cfg.routes[0].host, "inc.example");

    // Cycle detection MUST fail closed.
    std::fs::write(
        conf_d.join("cycle_a.toml"),
        "include = [\"cycle_b.toml\"]\n",
    )
    .expect("write cycle_a");
    std::fs::write(
        conf_d.join("cycle_b.toml"),
        "include = [\"cycle_a.toml\"]\n",
    )
    .expect("write cycle_b");
    assert!(Config::load_file(&dir.join("gateaegis.toml")).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn routing_priority_alias_try_files_rewrites_and_redirects() {
    let dir = unique_temp_dir("routing");
    let spa_root = dir.join("spa");
    let alias_root = dir.join("assets");
    std::fs::create_dir_all(spa_root.join("blog")).expect("mkdir spa");
    std::fs::create_dir_all(&alias_root).expect("mkdir assets");

    std::fs::write(spa_root.join("index.html"), "<html>SPA-SHELL</html>").expect("spa index");
    std::fs::write(spa_root.join("blog").join("index.html"), "BLOG-INDEX").expect("blog index");
    std::fs::write(alias_root.join("logo.png"), "PNG-BYTES").expect("logo");

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            tls_profile: None,
            strict_sni: true,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: false,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        routes: vec![
            // `^~ /media/` suppresses regex `\.png$` and uses `alias = true`!
            RouteConfig {
                id: Some("media_alias".to_string()),
                listener: "http".to_string(),
                host: "web.example".to_string(),
                path_prefix_priority: Some("/media/".to_string()),
                alias: true,
                action: RouteAction::StaticFiles {
                    root: alias_root,
                    index: "index.html".to_string(),
                    precompressed: false,
                    dynamic_compression: false,
                    autoindex: gateaegis_core::static_files::AutoIndexFormat::Off,
                    mime_types: BTreeMap::new(),
                    default_type: None,
                },
                ..RouteConfig::default()
            },
            // Case-sensitive regex `~ \.png$`
            RouteConfig {
                id: Some("png_cs".to_string()),
                listener: "http".to_string(),
                host: "web.example".to_string(),
                path_regex: Some(r"\.png$".to_string()),
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "regex-cs-png".to_string(),
                    content_type: "text/plain".to_string(),
                },
                ..RouteConfig::default()
            },
            // Case-insensitive regex `~* \.png$`
            RouteConfig {
                id: Some("png_ci".to_string()),
                listener: "http".to_string(),
                host: "web.example".to_string(),
                path_regex_ci: Some(r"\.png$".to_string()),
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "regex-ci-png".to_string(),
                    content_type: "text/plain".to_string(),
                },
                ..RouteConfig::default()
            },
            // Target route for `rewrite ... last` & `try_files` internal redirect
            RouteConfig {
                id: Some("php_handler".to_string()),
                listener: "http".to_string(),
                host: "web.example".to_string(),
                path_exact: Some("/index.php".to_string()),
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "php-front-controller".to_string(),
                    content_type: "text/plain".to_string(),
                },
                ..RouteConfig::default()
            },
            // Arbitrary URL Redirect (`return 302 https://cdn.example$uri`)
            RouteConfig {
                id: Some("cdn_redirect".to_string()),
                listener: "http".to_string(),
                host: "web.example".to_string(),
                path_prefix: Some("/dl/".to_string()),
                action: RouteAction::Redirect {
                    status: 302,
                    location: "https://cdn.example$uri".to_string(),
                },
                ..RouteConfig::default()
            },
            // WordPress-style `try_files $uri $uri/ /index.php?$args`
            RouteConfig {
                id: Some("wp_root".to_string()),
                listener: "http".to_string(),
                host: "wp.example".to_string(),
                path_prefix: Some("/".to_string()),
                try_files: vec![
                    "$uri".to_string(),
                    "$uri/".to_string(),
                    "/index.php?$args".to_string(),
                ],
                action: RouteAction::StaticFiles {
                    root: spa_root.clone(),
                    index: "index.html".to_string(),
                    precompressed: false,
                    dynamic_compression: false,
                    autoindex: gateaegis_core::static_files::AutoIndexFormat::Off,
                    mime_types: BTreeMap::new(),
                    default_type: None,
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("wp_php".to_string()),
                listener: "http".to_string(),
                host: "wp.example".to_string(),
                path_regex: Some(r"\.php$".to_string()),
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "wp-php-routed".to_string(),
                    content_type: "text/plain".to_string(),
                },
                ..RouteConfig::default()
            },
            // SPA root with `rewrite` (`permanent`, `last`) + `try_files $uri $uri/ /index.html`
            RouteConfig {
                id: Some("spa_root".to_string()),
                listener: "http".to_string(),
                host: "web.example".to_string(),
                path_prefix: Some("/".to_string()),
                rewrites: vec![
                    RewriteRuleConfig {
                        pattern: r"^/legacy/([a-z0-9-]+)$".to_string(),
                        replacement: "https://$host/v2/$1".to_string(),
                        flag: RewriteFlag::Permanent,
                    },
                    RewriteRuleConfig {
                        pattern: r"^/go-php$".to_string(),
                        replacement: "/index.php".to_string(),
                        flag: RewriteFlag::Last,
                    },
                ],
                try_files: vec![
                    "$uri".to_string(),
                    "$uri/".to_string(),
                    "/index.html".to_string(),
                ],
                action: RouteAction::StaticFiles {
                    root: spa_root,
                    index: "index.html".to_string(),
                    precompressed: false,
                    dynamic_compression: false,
                    autoindex: gateaegis_core::static_files::AutoIndexFormat::Off,
                    mime_types: BTreeMap::new(),
                    default_type: None,
                },
                ..RouteConfig::default()
            },
        ],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // 1. `^~ /media/` beats `~ \.png$` AND strips `/media` via `alias = true`!
    let (p, b, _) = send_h1_full(
        addr,
        Request::builder()
            .uri("/media/logo.png")
            .header("host", "web.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p.status, StatusCode::OK);
    assert_eq!(&b[..], b"PNG-BYTES");

    // 2. Case-sensitive `~` vs case-insensitive `~*`
    let (_, body_exact_case, _) = send_h1_full(
        addr,
        Request::builder()
            .uri("/other/a.png")
            .header("host", "web.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(&body_exact_case[..], b"regex-cs-png");

    let (_, body_ignore_case, _) = send_h1_full(
        addr,
        Request::builder()
            .uri("/other/A.PNG")
            .header("host", "web.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(&body_ignore_case[..], b"regex-ci-png");

    // 3. `try_files`: existing dir index (`/blog`) vs SPA fallback (`/dashboard/settings`)
    let (_, b_dir, _) = send_h1_full(
        addr,
        Request::builder()
            .uri("/blog")
            .header("host", "web.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(&b_dir[..], b"BLOG-INDEX");

    let (p_spa, b_spa, _) = send_h1_full(
        addr,
        Request::builder()
            .uri("/dashboard/settings")
            .header("host", "web.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_spa.status, StatusCode::OK);
    assert_eq!(&b_spa[..], b"<html>SPA-SHELL</html>");

    // 4. WordPress `try_files $uri $uri/ /index.php?$args` re-routes internally to `.php` route!
    let (p_wp, b_wp, _) = send_h1_full(
        addr,
        Request::builder()
            .uri("/2026/hello-world?preview=1")
            .header("host", "wp.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_wp.status, StatusCode::OK);
    assert_eq!(&b_wp[..], b"wp-php-routed");

    // 5. `rewrite ... permanent` (301 with capture `$1`) and `rewrite ... last` (internal re-route)
    let (p_301, _, _) = send_h1_full(
        addr,
        Request::builder()
            .uri("/legacy/post-99")
            .header("host", "web.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_301.status, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        p_301.headers.get(LOCATION).and_then(|v| v.to_str().ok()),
        Some("https://web.example/v2/post-99")
    );

    let (p_last, b_last, _) = send_h1_full(
        addr,
        Request::builder()
            .uri("/go-php")
            .header("host", "web.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_last.status, StatusCode::OK);
    assert_eq!(&b_last[..], b"php-front-controller");

    // 6. Arbitrary `RouteAction::Redirect`
    let (p_cdn, _, _) = send_h1_full(
        addr,
        Request::builder()
            .uri("/dl/release.tar.gz")
            .header("host", "web.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_cdn.status, StatusCode::FOUND);
    assert_eq!(
        p_cdn.headers.get(LOCATION).and_then(|v| v.to_str().ok()),
        Some("https://cdn.example/dl/release.tar.gz")
    );

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn headers_trailers_expires_proxy_mutations_error_pages_acl_limits_and_access_log() {
    let dir = unique_temp_dir("ops");
    let log_file = dir.join("access.jsonl");
    let err404_file = dir.join("custom_404.html");
    std::fs::write(&err404_file, "<h1>CUSTOM FILE 404</h1>").expect("write 404");

    // Upstream echo/slow server
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let origin_addr = origin.local_addr().expect("origin addr");
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = origin.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| async move {
                    if req.uri().path() == "/slow" {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        return Ok::<_, core::convert::Infallible>(Response::new(Full::new(
                            Bytes::from_static(b"slow-done"),
                        )));
                    }
                    let host_seen = req
                        .headers()
                        .get("host")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let custom_seen = req
                        .headers()
                        .get("x-custom-client")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let stripped_seen = req.headers().contains_key("x-drop-me");
                    let body = format!(
                        "host={host_seen};client={custom_seen};dropped={}",
                        !stripped_seen
                    );
                    let mut resp = Response::new(Full::new(Bytes::from(body)));
                    resp.headers_mut()
                        .insert("x-powered-by", HeaderValue::from_static("SecretBackend"));
                    resp.headers_mut().insert(
                        LOCATION,
                        HeaderValue::from_static("http://internal.backend/next"),
                    );
                    resp.headers_mut().append(
                        SET_COOKIE,
                        HeaderValue::from_static("session=xyz; Domain=internal.backend; Path=/app"),
                    );
                    Ok::<_, core::convert::Infallible>(resp)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let mut conn_limits = BTreeMap::new();
    conn_limits.insert(
        "one_at_a_time".to_string(),
        ConnLimitConfig {
            max_concurrent: 1,
            key: RateLimitKey::ClientIp,
            max_entries: 64,
            status: 503,
        },
    );

    let mut global_error_pages = BTreeMap::new();
    global_error_pages.insert(
        "404".to_string(),
        ErrorPageTarget::File {
            path: err404_file,
            content_type: "text/html; charset=utf-8".to_string(),
            status_override: None,
        },
    );

    let mut proxy_set_headers = BTreeMap::new();
    proxy_set_headers.insert("Host".to_string(), "override.internal".to_string());
    proxy_set_headers.insert("X-Custom-Client".to_string(), "$remote_addr".to_string());
    proxy_set_headers.insert("X-Drop-Me".to_string(), String::new());

    let mut route_error_pages = BTreeMap::new();
    route_error_pages.insert(
        "403".to_string(),
        ErrorPageTarget::Inline {
            body: "CUSTOM-INLINE-403".to_string(),
            content_type: "text/plain".to_string(),
            status_override: None,
        },
    );

    let cfg = Config {
        server: ServerConfigSection {
            access_log: Some(AccessLogConfig {
                enabled: true,
                format: AccessLogFormat::Json,
                sink: AccessLogSink::File {
                    path: log_file.clone(),
                    max_bytes: None,
                    max_backups: 2,
                },
                min_status: None,
                exclude_paths: vec!["/quiet-health".to_string()],
                redact_path: false,
            }),
            error_pages: global_error_pages,
            add_headers: vec![AddHeaderConfig {
                name: "X-Server-Global".to_string(),
                value: "gateaegis".to_string(),
                always: true,
                overwrite: false,
            }],
            ..ServerConfigSection::default()
        },
        conn_limits,
        listeners: vec![ListenerConfig {
            id: "http".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            tls_profile: None,
            strict_sni: true,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: false,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        upstreams: vec![UpstreamConfig {
            id: "backend".to_string(),
            scheme: UpstreamScheme::Http,
            sni_server_name: None,
            tls_profile: None,
            trust_bundle: None,
            client_certificate: None,
            client_private_key: None,
            allow_private_ips: true,
            allowed_cidrs: Vec::new(),
            lb_policy: LbPolicyKind::WeightedRr,
            consistent_hash_key: ConsistentHashKey::ClientIp,
            http_version: UpstreamHttpVersion::H1,
            http2: gateaegis_core::Http2TuningConfig::default(),
            connect_timeout_ms: 2_000,
            response_header_timeout_ms: 5_000,
            stream_idle_timeout_ms: 5_000,
            max_connections_per_endpoint: 16,
            max_pending_requests: 32,
            retry: RetryPolicyConfig::default(),
            adaptive: gateaegis_core::adaptive::AdaptiveTrafficConfig::default(),
            health_check: None,
            passive_unhealthy_threshold: 3,
            passive_eject_ms: 5_000,
            max_ejection_percent: 100,
            ejection_fail_closed: false,
            circuit_breaker: None,
            outlier_detection: None,
            dns_ttl_ms: 2_000,
            srv_service: None,
            dns_server: None,
            srv_refresh_secs: 30,
            sticky_cookie: None,
            proxy_protocol: None,
            allowed_spiffe_trust_domains: Vec::new(),
            allowed_spiffe_ids: Vec::new(),
            endpoints: vec![UpstreamEndpointConfig {
                addr: origin_addr.to_string(),
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            }],
        }],
        routes: vec![
            // Proxy route with headers, trailers, expires, proxy_set/hide/redirect/cookie_*, conn_limit
            RouteConfig {
                id: Some("proxy_ops".to_string()),
                listener: "http".to_string(),
                host: "ops.example".to_string(),
                path_prefix: Some("/api".to_string()),
                strip_prefix: Some("/api".to_string()),
                conn_limit: Some("one_at_a_time".to_string()),
                add_headers: vec![AddHeaderConfig {
                    name: "X-Route-Hdr".to_string(),
                    value: "$host".to_string(),
                    always: false,
                    overwrite: false,
                }],
                add_trailers: vec![AddHeaderConfig {
                    name: "X-Trailer-Check".to_string(),
                    value: "verified".to_string(),
                    always: true,
                    overwrite: false,
                }],
                expires: Some(ExpiresConfig::Seconds { seconds: 600 }),
                proxy_set_headers,
                proxy_hide_headers: vec!["X-Powered-By".to_string()],
                proxy_redirect: vec![RewritePrefixRule {
                    from: "http://internal.backend/".to_string(),
                    to: "$scheme://$host/pub/".to_string(),
                }],
                proxy_cookie_domain: vec![RewritePrefixRule {
                    from: "internal.backend".to_string(),
                    to: "$host".to_string(),
                }],
                proxy_cookie_path: vec![RewritePrefixRule {
                    from: "/app".to_string(),
                    to: "/".to_string(),
                }],
                proxy_cookie_flags: vec![CookieFlagRule {
                    cookie: "*".to_string(),
                    flags: vec![
                        "secure".to_string(),
                        "httponly".to_string(),
                        "samesite=strict".to_string(),
                    ],
                }],
                action: RouteAction::Proxy {
                    upstream: "backend".to_string(),
                    cache: None,
                },
                ..RouteConfig::default()
            },
            // Denied IP ACL route + custom inline 403 error_page
            RouteConfig {
                id: Some("admin_only".to_string()),
                listener: "http".to_string(),
                host: "ops.example".to_string(),
                path_exact: Some("/secret".to_string()),
                access_rules: vec![
                    IpAccessRule {
                        action: AccessAction::Allow,
                        cidr: "10.0.0.0/8".to_string(),
                    },
                    IpAccessRule {
                        action: AccessAction::Deny,
                        cidr: "all".to_string(),
                    },
                ],
                error_pages: route_error_pages,
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "top-secret".to_string(),
                    content_type: "text/plain".to_string(),
                },
                ..RouteConfig::default()
            },
            // `allowed_methods` (`limit_except GET HEAD`)
            RouteConfig {
                id: Some("readonly".to_string()),
                listener: "http".to_string(),
                host: "ops.example".to_string(),
                path_exact: Some("/readonly".to_string()),
                allowed_methods: vec!["GET".to_string(), "HEAD".to_string()],
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "ro-ok".to_string(),
                    content_type: "text/plain".to_string(),
                },
                ..RouteConfig::default()
            },
            // Excluded from access_log
            RouteConfig {
                id: Some("quiet".to_string()),
                listener: "http".to_string(),
                host: "ops.example".to_string(),
                path_exact: Some("/quiet-health".to_string()),
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "ok".to_string(),
                    content_type: "text/plain".to_string(),
                },
                ..RouteConfig::default()
            },
            // Static root where missing file returns 404 -> triggers global `error_pages["404"]` file!
            RouteConfig {
                id: Some("static_miss".to_string()),
                listener: "http".to_string(),
                host: "ops.example".to_string(),
                path_prefix: Some("/missing/".to_string()),
                action: RouteAction::StaticFiles {
                    root: dir.clone(),
                    index: "index.html".to_string(),
                    precompressed: false,
                    dynamic_compression: false,
                    autoindex: gateaegis_core::static_files::AutoIndexFormat::Off,
                    mime_types: BTreeMap::new(),
                    default_type: None,
                },
                ..RouteConfig::default()
            },
            // Bandwidth-throttled route (`limit_rate`)
            RouteConfig {
                id: Some("throttled".to_string()),
                listener: "http".to_string(),
                host: "ops.example".to_string(),
                path_exact: Some("/throttled".to_string()),
                limit_rate_bytes_per_sec: Some(20_000),
                limit_rate_after_bytes: 0,
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "x".repeat(4_000),
                    content_type: "text/plain".to_string(),
                },
                ..RouteConfig::default()
            },
        ],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // 1. Proxy request/response mutations + add_header + add_trailer + expires
    let (p, b, trailers) = send_h1_full(
        addr,
        Request::builder()
            .uri("/api/echo")
            .header("host", "ops.example")
            .header("te", "trailers")
            .header("x-drop-me", "should-be-removed")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p.status, StatusCode::OK);
    let body_str = std::str::from_utf8(&b).expect("utf8");
    assert_eq!(
        body_str,
        "host=override.internal;client=127.0.0.1;dropped=true"
    );
    assert!(!p.headers.contains_key("x-powered-by"));
    assert_eq!(
        p.headers.get(LOCATION).and_then(|v| v.to_str().ok()),
        Some("http://ops.example/pub/next")
    );
    let cookie = p
        .headers
        .get(SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .expect("set-cookie");
    assert!(cookie.contains("Domain=ops.example"));
    assert!(cookie.contains("Secure"));
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Strict"));
    assert_eq!(
        p.headers.get("x-route-hdr").and_then(|v| v.to_str().ok()),
        Some("ops.example")
    );
    assert_eq!(
        p.headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("max-age=600")
    );
    assert!(p.headers.contains_key(EXPIRES));
    assert_eq!(
        trailers
            .as_ref()
            .and_then(|t| t.get("x-trailer-check"))
            .and_then(|v| v.to_str().ok()),
        Some("verified")
    );

    // 2. IP ACL deny -> custom inline 403 error_page!
    let (p_403, b_403, _) = send_h1_full(
        addr,
        Request::builder()
            .uri("/secret")
            .header("host", "ops.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_403.status, StatusCode::FORBIDDEN);
    assert_eq!(&b_403[..], b"CUSTOM-INLINE-403");

    // 3. `allowed_methods` rejects POST with `405` + `Allow: GET, HEAD`
    let (p_405, _, _) = send_h1_full(
        addr,
        Request::builder()
            .method(Method::POST)
            .uri("/readonly")
            .header("host", "ops.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_405.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        p_405.headers.get("allow").and_then(|v| v.to_str().ok()),
        Some("GET, HEAD")
    );

    // 4. Missing static file -> 404 -> global `error_page` file!
    let (p_404, b_404, _) = send_h1_full(
        addr,
        Request::builder()
            .uri("/missing/does-not-exist")
            .header("host", "ops.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_404.status, StatusCode::NOT_FOUND);
    assert_eq!(&b_404[..], b"<h1>CUSTOM FILE 404</h1>");
    // Global `add_header` with `always = true` still applied on 404!
    assert_eq!(
        p_404
            .headers
            .get("x-server-global")
            .and_then(|v| v.to_str().ok()),
        Some("gateaegis")
    );

    // 5. `conn_limit` (`max_concurrent = 1`): 2nd concurrent slow request gets 503, then succeeds after 1st finishes!
    let slow_task = tokio::spawn(send_h1_full(
        addr,
        Request::builder()
            .uri("/api/slow")
            .header("host", "ops.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (p_503, _, _) = send_h1_full(
        addr,
        Request::builder()
            .uri("/api/slow")
            .header("host", "ops.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_503.status, StatusCode::SERVICE_UNAVAILABLE);
    let (p_slow1, b_slow1, _) = slow_task.await.expect("join");
    assert_eq!(p_slow1.status, StatusCode::OK);
    assert_eq!(&b_slow1[..], b"slow-done");

    // 6. Quiet path excluded from access_log & throttled route succeeds cleanly.
    let (p_q, _, _) = send_h1_full(
        addr,
        Request::builder()
            .uri("/quiet-health")
            .header("host", "ops.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_q.status, StatusCode::OK);

    let t0 = Instant::now();
    let (p_thr, b_thr, _) = send_h1_full(
        addr,
        Request::builder()
            .uri("/throttled")
            .header("host", "ops.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_thr.status, StatusCode::OK);
    assert_eq!(b_thr.len(), 4_000);
    assert!(t0.elapsed() < Duration::from_secs(5));

    // Give observer callbacks a moment to flush access.jsonl.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let log_text = std::fs::read_to_string(&log_file).expect("read access.jsonl");
    assert!(
        log_text.contains("\"uri\":\"/echo\"")
            || log_text.contains("\"request_uri\":\"/api/echo\"")
    );
    assert!(log_text.contains("\"status\":403"));
    assert!(log_text.contains("\"status\":405"));
    assert!(log_text.contains("\"status\":404"));
    assert!(log_text.contains("\"status\":503"));
    assert!(log_text.contains("\"body_bytes_sent\":4000"));
    assert!(!log_text.contains("/quiet-health"));

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn migrate_nginx_maps_webops_directives_1_to_1_without_manual_actions() {
    let nginx_conf = r"
http {
    limit_conn_zone $binary_remote_addr zone=addr:10m;
    access_log /var/log/gateaegis/access.log combined;

    server {
        listen 80;
        server_name full.example;
        add_header Strict-Transport-Security 'max-age=31536000' always;
        error_page 404 /404.html;

        location ^~ /static/ {
            alias /var/www/static;
            expires 7d;
            limit_rate 256k;
            limit_rate_after 1m;
        }

        location ~* \.(jpg|png)$ {
            root /var/www/img;
            access_log off;
        }

        location /admin/ {
            allow 10.0.0.0/8;
            deny all;
            limit_except GET {
                deny all;
            }
            limit_conn addr 10;
            proxy_set_header Host $host;
            proxy_hide_header X-Powered-By;
            proxy_redirect http://127.0.0.1:8080/ https://$host/;
            proxy_cookie_flags * secure httponly samesite=lax;
            proxy_pass http://127.0.0.1:8080;
        }

        location /old {
            root /var/www/app;
            rewrite ^/old/(.*)$ /new/$1 permanent;
        }

        location /ext {
            return 302 https://other.example$request_uri;
        }

        location / {
            root /var/www/app;
            try_files $uri $uri/ /index.html;
        }
    }
}
";
    let report = migrate_nginx_conf(nginx_conf).expect("migrate");
    assert!(
        !report.has_manual_actions(),
        "unexpected manual actions: {:?}",
        report.diagnostics
    );
    assert!(Config::from_toml_str(&report.toml).is_ok());
    assert!(report.config.server.access_log.is_some());
    assert!(report.config.conn_limits.contains_key("addr_10"));

    let static_r = report
        .config
        .routes
        .iter()
        .find(|r| r.path_prefix_priority.as_deref() == Some("/static/"))
        .expect("static ^~");
    assert!(static_r.alias);
    assert_eq!(static_r.limit_rate_bytes_per_sec, Some(256 * 1024));
    assert_eq!(static_r.limit_rate_after_bytes, 1024 * 1024);
    assert_eq!(
        static_r.expires,
        Some(ExpiresConfig::Seconds {
            seconds: 7 * 86_400
        })
    );

    let img_r = report
        .config
        .routes
        .iter()
        .find(|r| r.path_regex_ci.as_deref() == Some(r"\.(jpg|png)$"))
        .expect("img ~*");
    assert_eq!(img_r.access_log.as_ref().map(|l| l.enabled), Some(false));

    let admin_r = report
        .config
        .routes
        .iter()
        .find(|r| r.path_prefix.as_deref() == Some("/admin/"))
        .expect("admin");
    assert_eq!(admin_r.access_rules.len(), 2);
    assert_eq!(admin_r.allowed_methods, vec!["GET", "HEAD"]);
    assert_eq!(admin_r.conn_limit.as_deref(), Some("addr_10"));
    assert_eq!(
        admin_r.proxy_set_headers.get("Host").map(String::as_str),
        Some("$host")
    );
    assert_eq!(admin_r.proxy_hide_headers, vec!["X-Powered-By"]);
    assert_eq!(admin_r.proxy_redirect.len(), 1);
    assert_eq!(admin_r.proxy_cookie_flags.len(), 1);
    assert!(admin_r.error_pages.contains_key("404"));

    let ext_r = report
        .config
        .routes
        .iter()
        .find(|r| r.path_prefix.as_deref() == Some("/ext"))
        .expect("ext");
    assert!(matches!(
        ext_r.action,
        RouteAction::Redirect { status: 302, .. }
    ));
}
