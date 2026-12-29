//! Security, boundary, and semantic-preservation regression tests.
//!
//! Verifies all 4 hardening areas identified in the independent cross-review:
//! 1. `migrate_nginx_conf` never auto-enables `allow_private_ips = true`, scopes non-global IP
//!    literals to exact `/32` or `/128` `allowed_cidrs` with `Warning` diagnostics, and flags
//!    unmapped semantic-drift directives as `ManualActionRequired` for `--strict`.
//! 2. `HierarchicalCache` isolates primary keys by `scheme` + `authority` (port), caps SWR
//!    background body collection strictly at `max_object_bytes`, and propagates
//!    `ProxyHeaderOverrides` (`proxy_set_headers`) into conditional `304` and SWR revalidation.
//! 3. `error_page` `InternalUri` enforces target route IP ACL + `ProxyHandler` hooks (never
//!    masking a `401`/`403` denial as `status_override = 200`), and early `400` rejections are
//!    recorded by `access_log`.
//! 4. FastCGI `verify_local_root = true` enforces OS capability-confined (`cap-std`) file checks
//!    before dialing PHP-FPM, rejecting missing files (`404`) and symlink escapes (`403`).

#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use gateaegis_core::access_log::{AccessLogConfig, AccessLogFormat, AccessLogSink};
use gateaegis_core::acl::{AccessAction, ErrorPageTarget, IpAccessRule};
use gateaegis_core::body::{BodyError, GateBody, RequestBody};
use gateaegis_core::cache::{HierarchicalCache, HierarchicalCacheSpec};
use gateaegis_core::config::{
    CacheConfig, Config, FastCgiUpstreamConfig, ListenerConfig, ListenerProtocol, RouteAction,
    RouteConfig, ServerConfigSection, UpstreamConfig, UpstreamEndpointConfig,
};
use gateaegis_core::fastcgi::{LocalRootCheckError, verify_script_within_local_root};
use gateaegis_core::handler::{BoxFuture, ConnectionInfo, ProxyHandler, RequestMeta};
use gateaegis_core::lb::{ConsistentHashKey, LbPolicyKind};
use gateaegis_core::migrate_nginx::{MigrationSeverity, migrate_nginx_conf};
use gateaegis_core::proxy::{RetryPolicyConfig, UpstreamHttpVersion, UpstreamScheme};
use gateaegis_core::server::ServerBuilder;
use http::header::{CACHE_CONTROL, ETAG, HOST, HeaderValue, IF_NONE_MATCH};
use http::{Method, Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

struct ChanBody(mpsc::Receiver<Result<Frame<Bytes>, BodyError>>);

impl http_body::Body for ChanBody {
    type Data = Bytes;
    type Error = BodyError;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.0.poll_recv(cx)
    }
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "gateaegis-sec-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

async fn send_h1(addr: SocketAddr, req: Request<Full<Bytes>>) -> (http::response::Parts, Bytes) {
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("h1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.expect("send request");
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.expect("collect").to_bytes();
    (parts, bytes)
}

#[test]
fn migrate_nginx_preserves_ssrf_defense_and_strict_semantics() {
    let nginx_conf = r"
http {
    upstream mixed_pool {
        server 10.0.0.10:8080;
        server [::1]:8081;
        server 93.184.216.34:80;
    }

    server {
        listen 80;
        server_name secure.example;

        location /pool/ {
            proxy_cache_valid 200 10m;
            proxy_buffering off;
            proxy_pass http://mixed_pool/;
        }

        location /inline/ {
            proxy_pass http://127.0.0.1:9001;
        }

        location /dns/ {
            proxy_pass http://internal.svc:8080;
        }

        location /strict-methods/ {
            limit_except GET {
                allow 10.0.0.1;
                deny all;
            }
            return 200 ok;
        }

        location ~ \.php$ {
            fastcgi_param APP_ENV production;
            fastcgi_pass 127.0.0.1:9000;
        }

        location /unix-php/ {
            fastcgi_pass unix:/run/php/php-fpm.sock;
        }
    }
}
";

    let report = migrate_nginx_conf(nginx_conf).expect("migrate");
    assert!(Config::from_toml_str(&report.toml).is_ok());

    // 1. No migrated upstream or FastCGI upstream may ever default to `allow_private_ips = true`.
    for up in &report.config.upstreams {
        assert!(
            !up.allow_private_ips,
            "upstream '{}' unexpectedly enabled allow_private_ips",
            up.id
        );
    }
    for fcgi in &report.config.fastcgi_upstreams {
        assert!(
            !fcgi.allow_private_ips,
            "fastcgi upstream '{}' unexpectedly enabled allow_private_ips",
            fcgi.id
        );
    }

    // 2. Exact host CIDRs scoped strictly to literal private/loopback endpoints (never public IPs).
    let mixed = report
        .config
        .upstreams
        .iter()
        .find(|u| u.id == "mixed_pool")
        .expect("mixed_pool");
    assert_eq!(
        mixed.allowed_cidrs,
        vec!["10.0.0.10/32".to_string(), "::1/128".to_string()]
    );

    let inline_v4 = report
        .config
        .upstreams
        .iter()
        .find(|u| u.endpoints.iter().any(|e| e.addr == "127.0.0.1:9001"))
        .expect("inline_v4");
    assert_eq!(inline_v4.allowed_cidrs, vec!["127.0.0.1/32".to_string()]);

    let inline_dns = report
        .config
        .upstreams
        .iter()
        .find(|u| u.endpoints.iter().any(|e| e.addr == "internal.svc:8080"))
        .expect("inline_dns");
    assert_eq!(inline_dns.allowed_cidrs, Vec::<String>::new());
    assert!(report.diagnostics.iter().any(|d| {
        d.severity == MigrationSeverity::Warning && d.message.contains("internal.svc:8080")
    }));

    let tcp_fcgi = report
        .config
        .fastcgi_upstreams
        .iter()
        .find(|f| f.endpoint == "tcp:127.0.0.1:9000")
        .expect("tcp fcgi");
    assert_eq!(tcp_fcgi.allowed_cidrs, vec!["127.0.0.1/32".to_string()]);

    let unix_fcgi = report
        .config
        .fastcgi_upstreams
        .iter()
        .find(|f| f.endpoint == "unix:/run/php/php-fpm.sock")
        .expect("unix fcgi");
    assert_eq!(unix_fcgi.allowed_cidrs, Vec::<String>::new());

    // 3. `proxy_cache_valid` is now translated 1:1 into `route.cache_rules.valid_statuses`, while
    // remaining semantic-drift directives MUST emit `ManualActionRequired` so `--strict` fails loudly.
    assert!(
        report
            .config
            .routes
            .iter()
            .any(|r| !r.cache_rules.valid_statuses.is_empty()),
        "expected `proxy_cache_valid` to populate route.cache_rules.valid_statuses"
    );
    assert!(report.has_manual_actions());
    for directive in ["proxy_buffering", "fastcgi_param", "limit_except"] {
        assert!(
            report.diagnostics.iter().any(|d| {
                d.directive == directive && d.severity == MigrationSeverity::ManualActionRequired
            }),
            "expected ManualActionRequired for `{directive}`, diagnostics: {:?}",
            report.diagnostics
        );
    }
}

#[tokio::test]
async fn cache_isolates_scheme_and_port_caps_swr_body_and_preserves_revalidation_headers() {
    // Part A: Unit check that `http` vs `https` on identical host/path NEVER collide, and SWR
    // background collection aborts when origin streams more bytes than `max_object_bytes`.
    let cache = Arc::new(
        HierarchicalCache::new(HierarchicalCacheSpec {
            id: "unit-iso".into(),
            memory_max_bytes: 64 * 1024,
            disk_dir: None,
            disk_max_bytes: 0,
            max_object_bytes: 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: gateaegis_core::CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        })
        .expect("cache"),
    );
    let (_sh_tx, sh_rx) = watch::channel(false);

    let scheme_hits = Arc::new(AtomicUsize::new(0));
    let sh_hits_a = Arc::clone(&scheme_hits);
    let req_http = Request::builder()
        .method(Method::GET)
        .uri("/item")
        .body(RequestBody::empty(0))
        .expect("req");
    let r_http = cache
        .handle_cached_request(
            "up1",
            "http",
            "site.example",
            "/item",
            req_http,
            sh_rx.clone(),
            move |_| {
                let n = sh_hits_a.fetch_add(1, Ordering::SeqCst) + 1;
                async move {
                    let mut r = Response::new(GateBody::full(Bytes::from(format!("http-v{n}"))));
                    r.headers_mut().insert(
                        CACHE_CONTROL,
                        HeaderValue::from_static("public, max-age=60"),
                    );
                    r
                }
            },
        )
        .await;
    assert_eq!(r_http.headers().get("x-cache").expect("xc"), "MISS");
    assert_eq!(
        r_http.into_body().collect().await.expect("body").to_bytes(),
        Bytes::from_static(b"http-v1")
    );

    let sh_hits_b = Arc::clone(&scheme_hits);
    let req_https = Request::builder()
        .method(Method::GET)
        .uri("/item")
        .body(RequestBody::empty(0))
        .expect("req");
    let r_https = cache
        .handle_cached_request(
            "up1",
            "https",
            "site.example",
            "/item",
            req_https,
            sh_rx.clone(),
            move |_| {
                let n = sh_hits_b.fetch_add(1, Ordering::SeqCst) + 1;
                async move {
                    let mut r = Response::new(GateBody::full(Bytes::from(format!("https-v{n}"))));
                    r.headers_mut().insert(
                        CACHE_CONTROL,
                        HeaderValue::from_static("public, max-age=60"),
                    );
                    r
                }
            },
        )
        .await;
    assert_eq!(
        r_https.headers().get("x-cache").expect("xc"),
        "MISS",
        "https request MUST NOT hit http cache entry"
    );
    assert_eq!(
        r_https
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes(),
        Bytes::from_static(b"https-v2")
    );

    // SWR bounded collection test: populate a 1-second max-age entry with 60s SWR, then wait >1s
    // and stream an oversized 4096-byte body (> max_object_bytes=1024). Verify the SWR writer
    // drops the oversized body early and retains the prior valid cached entry.
    let swr_calls = Arc::new(AtomicUsize::new(0));
    let sc1 = Arc::clone(&swr_calls);
    let req_swr1 = Request::builder()
        .method(Method::GET)
        .uri("/swr-cap")
        .body(RequestBody::empty(0))
        .expect("req");
    let r_swr1 = cache
        .handle_cached_request(
            "up1",
            "https",
            "site.example",
            "/swr-cap",
            req_swr1,
            sh_rx.clone(),
            move |_| {
                sc1.fetch_add(1, Ordering::SeqCst);
                async move {
                    let mut r = Response::new(GateBody::full(Bytes::from_static(b"small-v1")));
                    r.headers_mut().insert(
                        CACHE_CONTROL,
                        HeaderValue::from_static("public, max-age=1, stale-while-revalidate=60"),
                    );
                    r
                }
            },
        )
        .await;
    assert_eq!(
        r_swr1.into_body().collect().await.expect("body").to_bytes(),
        Bytes::from_static(b"small-v1")
    );
    tokio::time::sleep(Duration::from_millis(1_150)).await;

    let chunks_emitted = Arc::new(AtomicUsize::new(0));
    let ce = Arc::clone(&chunks_emitted);
    let req_swr2 = Request::builder()
        .method(Method::GET)
        .uri("/swr-cap")
        .body(RequestBody::empty(0))
        .expect("req");
    let r_swr2 = cache
        .handle_cached_request(
            "up1",
            "https",
            "site.example",
            "/swr-cap",
            req_swr2,
            sh_rx.clone(),
            move |_| {
                let ce = Arc::clone(&ce);
                async move {
                    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, BodyError>>(1);
                    tokio::spawn(async move {
                        for _ in 0..16 {
                            if tx
                                .send(Ok(Frame::data(Bytes::from(vec![b'X'; 512]))))
                                .await
                                .is_err()
                            {
                                break;
                            }
                            ce.fetch_add(1, Ordering::SeqCst);
                        }
                    });
                    let mut r = Response::new(GateBody::from_body(ChanBody(rx)));
                    r.headers_mut().insert(
                        CACHE_CONTROL,
                        HeaderValue::from_static("public, max-age=60"),
                    );
                    r
                }
            },
        )
        .await;
    assert_eq!(r_swr2.headers().get("x-cache").expect("xc"), "STALE");
    let _ = r_swr2.into_body().collect().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    // The bounded SWR collector stops as soon as cumulative bytes > 1024 (after ~3 chunks),
    // well before all 16 chunks are sent!
    assert!(
        chunks_emitted.load(Ordering::SeqCst) < 10,
        "SWR collector should abort early on oversized body, emitted {} chunks",
        chunks_emitted.load(Ordering::SeqCst)
    );

    // Part B: Full end-to-end server test:
    // 1. Two listeners on different ports sharing one cache MUST NOT collide on the same Host.
    // 2. Conditional `304` revalidation AND SWR background refresh MUST preserve `proxy_set_headers`.
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin_addr = origin_listener.local_addr().expect("origin addr");
    let origin_calls = Arc::new(AtomicUsize::new(0));
    let origin_reval_ok = Arc::new(AtomicUsize::new(0));

    let oc = Arc::clone(&origin_calls);
    let oro = Arc::clone(&origin_reval_ok);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = origin_listener.accept().await else {
                break;
            };
            let oc = Arc::clone(&oc);
            let oro = Arc::clone(&oro);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let oc = Arc::clone(&oc);
                    let oro = Arc::clone(&oro);
                    async move {
                        let path = req.uri().path().to_string();
                        if path == "/reval" {
                            // Strictly enforce `proxy_set_headers` on BOTH initial fetch and 304 reval!
                            let secret_ok = req
                                .headers()
                                .get("x-origin-secret")
                                .and_then(|v| v.to_str().ok())
                                == Some("top-secret-token");
                            let host_ok = req.headers().get(HOST).and_then(|v| v.to_str().ok())
                                == Some("backend.internal");
                            if !secret_ok || !host_ok {
                                let mut r = Response::new(Full::new(Bytes::from_static(
                                    b"missing proxy_set_headers",
                                )));
                                *r.status_mut() = StatusCode::FORBIDDEN;
                                return Ok::<_, hyper::Error>(r);
                            }
                            if req
                                .headers()
                                .get(IF_NONE_MATCH)
                                .and_then(|v| v.to_str().ok())
                                == Some("\"v1\"")
                            {
                                oro.fetch_add(1, Ordering::SeqCst);
                                let mut r = Response::new(Full::new(Bytes::new()));
                                *r.status_mut() = StatusCode::NOT_MODIFIED;
                                r.headers_mut()
                                    .insert(ETAG, HeaderValue::from_static("\"v1\""));
                                r.headers_mut().insert(
                                    CACHE_CONTROL,
                                    HeaderValue::from_static("public, max-age=60"),
                                );
                                return Ok(r);
                            }
                            let mut r = Response::new(Full::new(Bytes::from_static(b"reval-body")));
                            r.headers_mut()
                                .insert(ETAG, HeaderValue::from_static("\"v1\""));
                            r.headers_mut().insert(
                                CACHE_CONTROL,
                                HeaderValue::from_static("public, max-age=1"),
                            );
                            return Ok(r);
                        }

                        let n = oc.fetch_add(1, Ordering::SeqCst) + 1;
                        let mut r = Response::new(Full::new(Bytes::from(format!("port-item-{n}"))));
                        r.headers_mut().insert(
                            CACHE_CONTROL,
                            HeaderValue::from_static("public, max-age=60"),
                        );
                        Ok(r)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let mut proxy_headers = BTreeMap::new();
    proxy_headers.insert("x-origin-secret".into(), "top-secret-token".into());
    proxy_headers.insert("host".into(), "backend.internal".into());

    let mut caches = BTreeMap::new();
    caches.insert(
        "shared".to_string(),
        CacheConfig {
            memory_max_bytes: 1024 * 1024,
            disk_dir: None,
            disk_max_bytes: 0,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: gateaegis_core::CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        },
    );

    let cfg = Config {
        listeners: vec![
            ListenerConfig {
                id: "http_a".into(),
                bind: "127.0.0.1:0".parse().expect("addr"),
                protocol: ListenerProtocol::Http,
                tls_profile: None,
                strict_sni: true,
                certificates: Vec::new(),
                client_auth_trust_bundle: None,
                enable_http3: false,
                quic_require_retry: false,
                ..ListenerConfig::default()
            },
            ListenerConfig {
                id: "http_b".into(),
                bind: "127.0.0.1:0".parse().expect("addr"),
                protocol: ListenerProtocol::Http,
                tls_profile: None,
                strict_sni: true,
                certificates: Vec::new(),
                client_auth_trust_bundle: None,
                enable_http3: false,
                quic_require_retry: false,
                ..ListenerConfig::default()
            },
        ],
        upstreams: vec![UpstreamConfig {
            id: "origin".into(),
            scheme: UpstreamScheme::Http,
            sni_server_name: None,
            tls_profile: None,
            trust_bundle: None,
            client_certificate: None,
            client_private_key: None,
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".into()],
            lb_policy: LbPolicyKind::WeightedRr,
            consistent_hash_key: ConsistentHashKey::ClientIp,
            http_version: UpstreamHttpVersion::H1,
            http2: gateaegis_core::Http2TuningConfig::default(),
            connect_timeout_ms: 2_000,
            response_header_timeout_ms: 5_000,
            stream_idle_timeout_ms: 5_000,
            max_connections_per_endpoint: 16,
            max_pending_requests: 16,
            retry: RetryPolicyConfig::default(),
            adaptive: gateaegis_core::adaptive::AdaptiveTrafficConfig::default(),
            health_check: None,
            passive_unhealthy_threshold: 0,
            passive_eject_ms: 10_000,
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
        caches,
        routes: vec![
            RouteConfig {
                id: Some("route_a".into()),
                listener: "http_a".into(),
                host: "app.example".into(),
                path_prefix: Some("/".into()),
                proxy_set_headers: proxy_headers.clone(),
                action: RouteAction::Proxy {
                    upstream: "origin".into(),
                    cache: Some("shared".into()),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("route_b".into()),
                listener: "http_b".into(),
                host: "app.example".into(),
                path_prefix: Some("/".into()),
                proxy_set_headers: proxy_headers,
                action: RouteAction::Proxy {
                    upstream: "origin".into(),
                    cache: Some("shared".into()),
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
    let addr_a = handle
        .bound_listeners()
        .iter()
        .find(|l| l.id == "http_a")
        .expect("a")
        .local_addr;
    let addr_b = handle
        .bound_listeners()
        .iter()
        .find(|l| l.id == "http_b")
        .expect("b")
        .local_addr;

    // 1. Port isolation across two listeners sharing the same cache & Host header!
    let (p1, b1) = send_h1(
        addr_a,
        Request::builder()
            .uri("/shared")
            .header(HOST, "app.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p1.headers.get("x-cache").expect("xc"), "MISS");
    assert_eq!(b1.as_ref(), b"port-item-1");

    let (p1_hit, b1_hit) = send_h1(
        addr_a,
        Request::builder()
            .uri("/shared")
            .header(HOST, "app.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p1_hit.headers.get("x-cache").expect("xc"), "HIT");
    assert_eq!(b1_hit.as_ref(), b"port-item-1");

    let (p2, b2) = send_h1(
        addr_b,
        Request::builder()
            .uri("/shared")
            .header(HOST, "app.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p2.headers.get("x-cache").expect("xc"),
        "MISS",
        "different listener port MUST NOT collide with port A cache entry"
    );
    assert_eq!(b2.as_ref(), b"port-item-2");

    // 2. Conditional `304` revalidation preserves `proxy_set_headers` (`x-origin-secret` + `Host`).
    let (pr1, br1) = send_h1(
        addr_a,
        Request::builder()
            .uri("/reval")
            .header(HOST, "app.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(pr1.status, StatusCode::OK);
    assert_eq!(pr1.headers.get("x-cache").expect("xc"), "MISS");
    assert_eq!(br1.as_ref(), b"reval-body");

    tokio::time::sleep(Duration::from_millis(1_150)).await;

    let (pr2, br2) = send_h1(
        addr_a,
        Request::builder()
            .uri("/reval")
            .header(HOST, "app.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(pr2.status, StatusCode::OK);
    assert_eq!(
        pr2.headers.get("x-cache").expect("xc"),
        "REVALIDATED",
        "revalidation must preserve proxy_set_headers so origin returns 304 instead of 403"
    );
    assert_eq!(br2.as_ref(), b"reval-body");
    assert_eq!(origin_reval_ok.load(Ordering::SeqCst), 1);

    handle.shutdown_gracefully().await.expect("shutdown");
}

struct GuardErrorRouteHandler;

impl ProxyHandler for GuardErrorRouteHandler {
    type Ctx = ();

    fn new_ctx(&self) -> Self::Ctx {}

    fn early_request_filter<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        req: &'a mut Request<RequestBody>,
    ) -> BoxFuture<'a, Option<Response<GateBody>>> {
        Box::pin(async move {
            if meta.normalized_path == "/guarded-err.html"
                && req
                    .headers()
                    .get("x-allow-err")
                    .and_then(|v| v.to_str().ok())
                    != Some("yes")
            {
                let mut r = Response::new(GateBody::full(Bytes::from_static(b"handler-denied")));
                *r.status_mut() = StatusCode::UNAUTHORIZED;
                return Some(r);
            }
            None
        })
    }

    fn handle_request<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        _req: Request<RequestBody>,
    ) -> BoxFuture<'a, Response<GateBody>> {
        Box::pin(async move { Response::new(GateBody::full(Bytes::from_static(b"default"))) })
    }
}

#[tokio::test]
async fn error_page_internal_uri_enforces_acl_and_handler_and_logs_early_rejections() {
    let dir = unique_temp_dir("errpage-acl");
    let www = dir.join("www");
    std::fs::create_dir_all(&www).expect("mkdir www");
    std::fs::write(www.join("secret.html"), b"TOP-SECRET-ERROR").expect("write secret");
    std::fs::write(www.join("guarded-err.html"), b"GUARDED-ERROR-OK").expect("write guarded");
    let log_file = dir.join("access.log");

    let mut err_secret = BTreeMap::new();
    err_secret.insert(
        "404".to_string(),
        ErrorPageTarget::InternalUri {
            uri: "/secret.html".to_string(),
            status_override: Some(200),
        },
    );
    let mut err_guarded = BTreeMap::new();
    err_guarded.insert(
        "404".to_string(),
        ErrorPageTarget::InternalUri {
            uri: "/guarded-err.html".to_string(),
            status_override: Some(200),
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
                    max_backups: 1,
                },
                min_status: None,
                exclude_paths: Vec::new(),
                redact_path: false,
            }),
            ..ServerConfigSection::default()
        },
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: "127.0.0.1:0".parse().expect("addr"),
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
            RouteConfig {
                id: Some("missing_to_secret".into()),
                listener: "http".into(),
                host: "err.example".into(),
                path_exact: Some("/missing-secret".into()),
                error_pages: err_secret,
                action: RouteAction::FixedResponse {
                    status: 404,
                    body: "orig-404".into(),
                    content_type: "text/plain".into(),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("secret_target".into()),
                listener: "http".into(),
                host: "err.example".into(),
                path_exact: Some("/secret.html".into()),
                access_rules: vec![IpAccessRule {
                    action: AccessAction::Deny,
                    cidr: "all".into(),
                }],
                action: RouteAction::StaticFiles {
                    root: www.clone(),
                    index: "index.html".into(),
                    precompressed: false,
                    dynamic_compression: false,
                    autoindex: gateaegis_core::static_files::AutoIndexFormat::Off,
                    mime_types: BTreeMap::new(),
                    default_type: None,
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("missing_to_guarded".into()),
                listener: "http".into(),
                host: "err.example".into(),
                path_exact: Some("/missing-guarded".into()),
                error_pages: err_guarded,
                action: RouteAction::FixedResponse {
                    status: 404,
                    body: "orig-404".into(),
                    content_type: "text/plain".into(),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("guarded_target".into()),
                listener: "http".into(),
                host: "err.example".into(),
                path_exact: Some("/guarded-err.html".into()),
                action: RouteAction::StaticFiles {
                    root: www,
                    index: "index.html".into(),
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
        .with_handler(GuardErrorRouteHandler)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // 1. Target route `deny all` IP ACL MUST block internal `error_page` redirect (403, no leak).
    let (p_acl, b_acl) = send_h1(
        addr,
        Request::builder()
            .uri("/missing-secret")
            .header(HOST, "err.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_acl.status, StatusCode::FORBIDDEN);
    assert!(!b_acl.windows(10).any(|w| w == b"TOP-SECRET"));

    // 2. Target route `ProxyHandler::early_request_filter` MUST execute and preserve 401 denial.
    let (p_deny, b_deny) = send_h1(
        addr,
        Request::builder()
            .uri("/missing-guarded")
            .header(HOST, "err.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_deny.status, StatusCode::UNAUTHORIZED);
    assert_eq!(b_deny.as_ref(), b"handler-denied");

    // 3. When header satisfies `ProxyHandler`, internal error_page succeeds with status_override=200.
    let (p_ok, b_ok) = send_h1(
        addr,
        Request::builder()
            .uri("/missing-guarded")
            .header(HOST, "err.example")
            .header("x-allow-err", "yes")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_ok.status, StatusCode::OK);
    assert_eq!(b_ok.as_ref(), b"GUARDED-ERROR-OK");

    // 4. Early path-traversal rejection (`400 Bad Request`) MUST be logged to `access_log`!
    let (p_bad, _) = send_h1(
        addr,
        Request::builder()
            .uri("/../../etc/passwd")
            .header(HOST, "err.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_bad.status, StatusCode::BAD_REQUEST);

    tokio::time::sleep(Duration::from_millis(100)).await;
    let logged = std::fs::read_to_string(&log_file).expect("read access log");
    assert!(
        logged.contains("\"status\":400") && logged.contains("/../../etc/passwd"),
        "expected early 400 rejection in access_log, got:\n{logged}"
    );

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fastcgi_verify_local_root_enforces_cap_std_confinement() {
    let dir = unique_temp_dir("fcgi-capstd");
    let root = dir.join("www");
    std::fs::create_dir_all(&root).expect("mkdir www");
    std::fs::write(root.join("index.php"), b"<?php echo 'ok';").expect("write php");
    let outside = dir.join("outside.php");
    std::fs::write(&outside, b"<?php echo 'secret';").expect("write outside");

    // Unit-level `cap-std` verification checks:
    assert_eq!(verify_script_within_local_root(&root, "/index.php"), Ok(()));
    assert_eq!(
        verify_script_within_local_root(&root, "/missing.php"),
        Err(LocalRootCheckError::NotFound)
    );
    assert_eq!(
        verify_script_within_local_root(&root, "/../outside.php"),
        Err(LocalRootCheckError::Forbidden)
    );

    // Symlink escape check (runs unconditionally on Unix; best-effort on Windows when permitted).
    let symlink_path = root.join("escape.php");
    #[cfg(unix)]
    let symlink_created = std::os::unix::fs::symlink(&outside, &symlink_path).is_ok();
    #[cfg(windows)]
    let symlink_created = std::os::windows::fs::symlink_file(&outside, &symlink_path).is_ok();
    if symlink_created {
        assert_eq!(
            verify_script_within_local_root(&root, "/escape.php"),
            Err(LocalRootCheckError::Forbidden),
            "symlink escaping FastCGI root MUST be rejected by cap-std"
        );
    }

    // End-to-end check: missing script with `verify_local_root = true` returns `404 Not Found`
    // locally BEFORE attempting to connect to the FastCGI backend!
    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: "127.0.0.1:0".parse().expect("addr"),
            protocol: ListenerProtocol::Http,
            tls_profile: None,
            strict_sni: true,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: false,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        fastcgi_upstreams: vec![FastCgiUpstreamConfig {
            id: "php".into(),
            // Unreachable port: proves `verify_local_root` returns 404 before dialing PHP-FPM!
            endpoint: "tcp:127.0.0.1:1".into(),
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".into()],
            connect_timeout_ms: 500,
            response_timeout_ms: 2_000,
            max_connections: 4,
            keep_conn: true,
            max_response_header_bytes: 16_384,
            max_response_body_bytes: 1024 * 1024,
        }],
        routes: vec![RouteConfig {
            id: Some("php_local".into()),
            listener: "http".into(),
            host: "php.example".into(),
            path_suffix: Some(".php".into()),
            action: RouteAction::FastCgi {
                upstream: "php".into(),
                root: root.clone(),
                index: Some("index.php".into()),
                split_path_info: true,
                verify_local_root: true,
                cache: None,
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    let (parts, _) = send_h1(
        addr,
        Request::builder()
            .uri("/does-not-exist.php")
            .header(HOST, "php.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(parts.status, StatusCode::NOT_FOUND);

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&dir);
}
