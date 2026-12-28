//! End-to-end integration tests for Pingora-class programmable `ProxyHandler` hooks and custom
//! `LoadBalancer` / `CacheStorage` library injection:
//! - `upstream_peer`: dynamic upstream cluster switch & endpoint pinning
//! - `upstream_request_filter`: outbound header mutation (only on cache misses / upstream trips)
//! - `cache_key` & `cache_policy` (`Bypass`, `NoStore`, `OverrideTtlSecs`, preserving RFC 9111
//!   `private` / `Set-Cookie` safety invariants)
//! - `fail_to_proxy`: custom failover response synthesis on upstream errors
//! - `ServerBuilder::with_load_balancer` custom `LoadBalancer` injection (surviving hot reload)
//! - `ServerBuilder::with_cache_storage` custom `CacheStorage` injection (put/get/purge)

#![allow(clippy::expect_used, clippy::too_many_lines)]

use core::sync::atomic::{AtomicUsize, Ordering};
use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use gateaegis_core::body::{GateBody, RequestBody};
use gateaegis_core::cache::{CacheStorage, CachedEntry, PurgeMode};
use gateaegis_core::config::{
    CacheConfig, Config, ListenerConfig, ListenerProtocol, RouteAction, RouteConfig,
    UpstreamConfig, UpstreamEndpointConfig,
};
use gateaegis_core::handler::{
    BoxFuture, CachePolicyDecision, ConnectionInfo, ProxyFailureInfo, ProxyHandler, RequestMeta,
    UpstreamPeerOverride,
};
use gateaegis_core::lb::{LbSelectionKey, LoadBalancer, SelectedEndpoint};
use gateaegis_core::proxy::RetryPolicyConfig;
use gateaegis_core::server::ServerBuilder;
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};

async fn send_get(
    addr: SocketAddr,
    host: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, http::HeaderMap, String) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder().uri(path).header("host", host);
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Empty::<Bytes>::new()).expect("req");
    let resp = sender.send_request(req).await.expect("send");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    (status, headers, String::from_utf8_lossy(&body).to_string())
}

async fn spawn_echo_backend(tag: &'static str, hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let h = Arc::clone(&hits);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let h = Arc::clone(&h);
                    async move {
                        let count = h.fetch_add(1, Ordering::AcqRel) + 1;
                        let injected = req
                            .headers()
                            .get("x-upstream-token")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("none");
                        let path = req.uri().path();
                        let mut builder = Response::builder().status(StatusCode::OK);
                        if path == "/private" {
                            builder = builder.header("cache-control", "private, max-age=60");
                        } else if path == "/cookies" {
                            assert_eq!(req.headers()["cookie"], "session=fixture-in");
                            builder = builder
                                .header("set-cookie", "session=fixture-out")
                                .header("set-cookie", "theme=fixture-theme");
                        }
                        let body = format!("{tag}|hit={count}|tok={injected}|path={path}");
                        Ok::<_, hyper::Error>(
                            builder.body(Full::new(Bytes::from(body))).expect("resp"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

struct FullHooksHandler {
    upstream_filter_calls: Arc<AtomicUsize>,
    pinned_ep: String,
}

#[derive(Default)]
struct HookCtx {
    routed_to: Option<String>,
}

impl ProxyHandler for FullHooksHandler {
    type Ctx = HookCtx;

    fn new_ctx(&self) -> Self::Ctx {
        HookCtx::default()
    }

    fn handle_request<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        _req: Request<RequestBody>,
    ) -> BoxFuture<'a, Response<GateBody>> {
        Box::pin(async { Response::new(GateBody::empty()) })
    }

    fn upstream_peer<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        ctx: &'a mut Self::Ctx,
        req: &'a Request<RequestBody>,
        _default_upstream: &'a str,
    ) -> BoxFuture<'a, Option<UpstreamPeerOverride>> {
        if req.uri().path() == "/cookies" {
            assert!(req.headers()["cookie"].is_sensitive());
            assert!(!format!("{:?}", req.headers()).contains("fixture-in"));
        }
        let target_hdr = req
            .headers()
            .get("x-route-cluster")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let pin = req.headers().contains_key("x-pin-secondary");
        let pinned_ep = self.pinned_ep.clone();
        Box::pin(async move {
            if let Some(cluster) = target_hdr {
                ctx.routed_to = Some(cluster.clone());
                return Some(UpstreamPeerOverride {
                    upstream: Some(cluster),
                    preferred_endpoint: None,
                });
            }
            if pin {
                ctx.routed_to = Some("pinned".into());
                return Some(UpstreamPeerOverride {
                    upstream: None,
                    preferred_endpoint: Some(pinned_ep),
                });
            }
            None
        })
    }

    fn upstream_request_filter<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        req: &'a mut Request<RequestBody>,
    ) -> BoxFuture<'a, ()> {
        let calls = Arc::clone(&self.upstream_filter_calls);
        Box::pin(async move {
            let n = calls.fetch_add(1, Ordering::AcqRel) + 1;
            if let Ok(val) = HeaderValue::from_str(&format!("secret-{n}")) {
                req.headers_mut().insert("x-upstream-token", val);
            }
        })
    }

    fn cache_key<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        req: &'a Request<RequestBody>,
    ) -> BoxFuture<'a, Option<String>> {
        let custom = req
            .headers()
            .get("x-custom-cache-key")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        Box::pin(async move { custom })
    }

    fn cache_policy<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        req: &'a Request<RequestBody>,
    ) -> BoxFuture<'a, CachePolicyDecision> {
        let mode = req
            .headers()
            .get("x-cache-mode")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        Box::pin(async move {
            match mode.as_deref() {
                Some("bypass") => CachePolicyDecision::Bypass,
                Some("no_store") => CachePolicyDecision::NoStore,
                Some("ttl30") => CachePolicyDecision::OverrideTtlSecs(30),
                _ => CachePolicyDecision::Default,
            }
        })
    }

    fn fail_to_proxy<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        failure: &'a ProxyFailureInfo,
    ) -> BoxFuture<'a, Option<Response<GateBody>>> {
        let body = format!(
            "{{\"failover\":true,\"upstream\":\"{}\",\"status\":{}}}",
            failure.upstream,
            failure.status.as_u16()
        );
        Box::pin(async move {
            let mut resp = Response::new(GateBody::full(Bytes::from(body)));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut()
                .insert("x-failover", HeaderValue::from_static("degraded"));
            Some(resp)
        })
    }

    fn response_filter<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        ctx: &'a mut Self::Ctx,
        resp: &'a mut Response<GateBody>,
    ) -> BoxFuture<'a, ()> {
        if meta.normalized_path == "/cookies" {
            assert!(
                resp.headers()
                    .get_all("set-cookie")
                    .iter()
                    .all(HeaderValue::is_sensitive)
            );
            assert!(!format!("{:?}", resp.headers()).contains("fixture-"));
        }
        let routed = ctx.routed_to.clone();
        Box::pin(async move {
            if let Some(tag) = routed
                && let Ok(hv) = HeaderValue::from_str(&tag)
            {
                resp.headers_mut().insert("x-routed-via", hv);
            }
        })
    }
}

#[tokio::test]
async fn proxy_handler_supports_full_pingora_class_lifecycle_hooks() {
    let hits_a1 = Arc::new(AtomicUsize::new(0));
    let hits_a2 = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));
    let ep_a1 = spawn_echo_backend("a1", Arc::clone(&hits_a1)).await;
    let ep_a2 = spawn_echo_backend("a2", Arc::clone(&hits_a2)).await;
    let ep_b = spawn_echo_backend("b", Arc::clone(&hits_b)).await;

    // Bind and drop a TCP port so `dead_cluster` always fails to connect for `fail_to_proxy`.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("dead bind");
    let dead_addr = dead_listener.local_addr().expect("dead addr");
    drop(dead_listener);

    let mut caches = BTreeMap::new();
    caches.insert(
        "edge".into(),
        CacheConfig {
            memory_max_bytes: 1024 * 1024,
            disk_dir: None,
            disk_max_bytes: 0,
            max_object_bytes: 256 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: gateaegis_core::cache::CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        },
    );

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        caches,
        upstreams: vec![
            UpstreamConfig {
                id: "primary".into(),
                allow_private_ips: true,
                endpoints: vec![
                    UpstreamEndpointConfig {
                        addr: ep_a1.to_string(),
                        weight: 1,
                        backup: false,
                        down: false,
                        slow_start_ms: 0,
                    },
                    UpstreamEndpointConfig {
                        addr: ep_a2.to_string(),
                        weight: 1,
                        backup: false,
                        down: false,
                        slow_start_ms: 0,
                    },
                ],
                ..UpstreamConfig::default()
            },
            UpstreamConfig {
                id: "secondary".into(),
                allow_private_ips: true,
                endpoints: vec![UpstreamEndpointConfig {
                    addr: ep_b.to_string(),
                    weight: 1,
                    backup: false,
                    down: false,
                    slow_start_ms: 0,
                }],
                ..UpstreamConfig::default()
            },
            UpstreamConfig {
                id: "dead".into(),
                allow_private_ips: true,
                retry: RetryPolicyConfig {
                    max_retries: 0,
                    ..RetryPolicyConfig::default()
                },
                endpoints: vec![UpstreamEndpointConfig {
                    addr: dead_addr.to_string(),
                    weight: 1,
                    backup: false,
                    down: false,
                    slow_start_ms: 0,
                }],
                ..UpstreamConfig::default()
            },
        ],
        routes: vec![RouteConfig {
            listener: "http".into(),
            host: "hooks.test".into(),
            path_prefix: Some("/".into()),
            action: RouteAction::Proxy {
                upstream: "primary".into(),
                cache: Some("edge".into()),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let filter_calls = Arc::new(AtomicUsize::new(0));
    let handle = ServerBuilder::new(cfg)
        .with_handler(FullHooksHandler {
            upstream_filter_calls: Arc::clone(&filter_calls),
            pinned_ep: ep_a2.to_string(),
        })
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // 1. `upstream_peer` dynamic cluster switch (`secondary`) + `cache_policy(OverrideTtlSecs(30))`
    //    + `cache_key("shared-item")` + `upstream_request_filter` injecting `x-upstream-token`.
    let (st1, hdr1, b1) = send_get(
        addr,
        "hooks.test",
        "/v1/item",
        &[
            ("x-route-cluster", "secondary"),
            ("x-cache-mode", "ttl30"),
            ("x-custom-cache-key", "shared-item"),
        ],
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(
        hdr1.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(
        hdr1.get("x-routed-via").and_then(|v| v.to_str().ok()),
        Some("secondary")
    );
    assert!(b1.starts_with("b|hit=1|tok=secret-1|path=/v1/item"));
    assert_eq!(filter_calls.load(Ordering::Acquire), 1);

    // 2. Different URL `/v2/item` with SAME custom `cache_key("shared-item")` hits cache!
    //    `upstream_request_filter` MUST NOT fire on cache HIT.
    let (st2, hdr2, b2) = send_get(
        addr,
        "hooks.test",
        "/v2/item",
        &[
            ("x-route-cluster", "secondary"),
            ("x-cache-mode", "ttl30"),
            ("x-custom-cache-key", "shared-item"),
        ],
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(
        hdr2.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    assert_eq!(b2, b1);
    assert_eq!(filter_calls.load(Ordering::Acquire), 1);

    // 3. `cache_policy(Bypass)` forces upstream fetch even when cached.
    let (st3, hdr3, b3) = send_get(
        addr,
        "hooks.test",
        "/v2/item",
        &[
            ("x-route-cluster", "secondary"),
            ("x-cache-mode", "bypass"),
            ("x-custom-cache-key", "shared-item"),
        ],
    )
    .await;
    assert_eq!(st3, StatusCode::OK);
    assert_eq!(
        hdr3.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("BYPASS")
    );
    assert!(b3.starts_with("b|hit=2|tok=secret-2|path=/v2/item"));

    // 4. `OverrideTtlSecs` MUST STILL respect RFC 9111 `Cache-Control: private` (never store!).
    let (_, _, priv1) = send_get(
        addr,
        "hooks.test",
        "/private",
        &[("x-route-cluster", "secondary"), ("x-cache-mode", "ttl30")],
    )
    .await;
    let (_, _, priv2) = send_get(
        addr,
        "hooks.test",
        "/private",
        &[("x-route-cluster", "secondary"), ("x-cache-mode", "ttl30")],
    )
    .await;
    assert_ne!(priv1, priv2, "private response must never be cached");

    // 5. `upstream_peer` preferred_endpoint pinning routes deterministically to `ep_a2`.
    for _ in 0..3 {
        let (st, _, body) = send_get(
            addr,
            "hooks.test",
            "/pin",
            &[("x-pin-secondary", "1"), ("x-cache-mode", "bypass")],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(body.starts_with("a2|"), "expected pinned a2, got {body}");
    }
    assert_eq!(hits_a1.load(Ordering::Acquire), 0);

    // Headers are masked for Debug inside hooks, while HTTP peers receive the original values.
    let (status, headers, _) = send_get(
        addr,
        "hooks.test",
        "/cookies",
        &[("cookie", "session=fixture-in"), ("x-cache-mode", "bypass")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let mut cookies = headers.get_all("set-cookie").iter();
    assert_eq!(cookies.next().expect("session"), "session=fixture-out");
    assert_eq!(cookies.next().expect("theme"), "theme=fixture-theme");
    assert!(cookies.next().is_none());

    // 6. `fail_to_proxy` catches upstream dial failure to `dead` cluster (including gRPC requests
    //    whose fallback maps to HTTP 200 + grpc-status!) and returns degraded 200.
    let (st_f, hdr_f, body_f) = send_get(
        addr,
        "hooks.test",
        "/fail",
        &[("x-route-cluster", "dead"), ("x-cache-mode", "bypass")],
    )
    .await;
    assert_eq!(st_f, StatusCode::OK);
    assert_eq!(
        hdr_f.get("x-failover").and_then(|v| v.to_str().ok()),
        Some("degraded")
    );
    assert!(body_f.contains("\"failover\":true"));
    assert!(body_f.contains("\"upstream\":\"dead\""));

    // Send TWO consecutive cached gRPC requests to `dead` with `x-cache-mode: ttl30` (which
    // installs a 200 TTL via `OverrideTtlSecs(30)`!): NEITHER request may cache the synthetic
    // HTTP 200 gRPC error, and BOTH must trigger `fail_to_proxy`.
    for attempt in 1..=2 {
        let (st_grpc, hdr_grpc, body_grpc) = send_get(
            addr,
            "hooks.test",
            "/grpc.Fail/Call",
            &[
                ("x-route-cluster", "dead"),
                ("x-cache-mode", "ttl30"),
                ("content-type", "application/grpc"),
            ],
        )
        .await;
        assert_eq!(st_grpc, StatusCode::OK);
        assert_eq!(
            hdr_grpc.get("x-failover").and_then(|v| v.to_str().ok()),
            Some("degraded"),
            "cached gRPC upstream failure #{attempt} must trigger fail_to_proxy and never serve a cached synthetic 200"
        );
        assert_ne!(
            hdr_grpc.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "synthetic gRPC failure must never be cached under OverrideTtlSecs"
        );
        assert!(body_grpc.contains("\"failover\":true"));
    }

    handle.shutdown_gracefully().await.expect("shutdown");
}

struct AuthInjectingHandler;

impl ProxyHandler for AuthInjectingHandler {
    type Ctx = ();

    fn new_ctx(&self) -> Self::Ctx {}

    fn handle_request<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        _req: Request<RequestBody>,
    ) -> BoxFuture<'a, Response<GateBody>> {
        Box::pin(async { Response::new(GateBody::empty()) })
    }

    fn upstream_request_filter<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        req: &'a mut Request<RequestBody>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            req.headers_mut().insert(
                http::header::AUTHORIZATION,
                HeaderValue::from_static("Bearer internal-injected-secret"),
            );
        })
    }
}

#[tokio::test]
async fn upstream_request_filter_injected_authorization_prevents_shared_caching() {
    let hits = Arc::new(AtomicUsize::new(0));
    let ep = spawn_echo_backend("auth-origin", Arc::clone(&hits)).await;

    let mut caches = BTreeMap::new();
    caches.insert(
        "c1".into(),
        CacheConfig {
            memory_max_bytes: 256 * 1024,
            disk_dir: None,
            disk_max_bytes: 0,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: gateaegis_core::cache::CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        },
    );
    let mut valid_statuses = BTreeMap::new();
    valid_statuses.insert("200".into(), 60);

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        caches,
        upstreams: vec![UpstreamConfig {
            id: "u1".into(),
            allow_private_ips: true,
            endpoints: vec![UpstreamEndpointConfig {
                addr: ep.to_string(),
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            }],
            ..UpstreamConfig::default()
        }],
        routes: vec![RouteConfig {
            listener: "http".into(),
            host: "authcache.test".into(),
            path_prefix: Some("/".into()),
            cache_rules: gateaegis_core::cache::RouteCacheRules {
                valid_statuses,
                ..gateaegis_core::cache::RouteCacheRules::default()
            },
            action: RouteAction::Proxy {
                upstream: "u1".into(),
                cache: Some("c1".into()),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .with_handler(AuthInjectingHandler)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    let (st1, h1, b1) = send_get(addr, "authcache.test", "/secret", &[]).await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(
        h1.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("BYPASS")
    );
    let (st2, h2, b2) = send_get(addr, "authcache.test", "/secret", &[]).await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(
        h2.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("BYPASS")
    );
    assert_ne!(b1, b2, "post-filter Authorization must prevent caching");
    assert_eq!(hits.load(Ordering::Acquire), 2);

    handle.shutdown_gracefully().await.expect("shutdown");
}

struct PathPrefixCustomLb {
    ep_alpha: String,
    ep_beta: String,
}

impl LoadBalancer for PathPrefixCustomLb {
    fn select(&self, key: &LbSelectionKey<'_>, excluded: &[usize]) -> Option<SelectedEndpoint> {
        if key.path.starts_with("/beta") && !excluded.contains(&1) {
            Some(SelectedEndpoint::new_external(1, self.ep_beta.clone()))
        } else if !excluded.contains(&0) {
            Some(SelectedEndpoint::new_external(0, self.ep_alpha.clone()))
        } else {
            None
        }
    }
}

#[derive(Default)]
struct InMemoryExternalCache {
    entries: Mutex<HashMap<(String, String), Arc<CachedEntry>>>,
    puts: AtomicUsize,
    gets: AtomicUsize,
    purges: AtomicUsize,
}

impl CacheStorage for InMemoryExternalCache {
    fn get(&self, primary_key: &str, secondary_key: &str) -> Option<Arc<CachedEntry>> {
        self.gets.fetch_add(1, Ordering::AcqRel);
        self.entries
            .lock()
            .ok()?
            .get(&(primary_key.to_string(), secondary_key.to_string()))
            .cloned()
    }

    fn put(&self, primary_key: &str, secondary_key: &str, entry: Arc<CachedEntry>) {
        if let Ok(mut map) = self.entries.lock() {
            map.insert((primary_key.to_string(), secondary_key.to_string()), entry);
        }
        self.puts.fetch_add(1, Ordering::AcqRel);
    }

    fn purge(&self, mode: &PurgeMode, target: &str) -> usize {
        self.purges.fetch_add(1, Ordering::AcqRel);
        let Ok(mut map) = self.entries.lock() else {
            return 0;
        };
        let before = map.len();
        map.retain(|(pk, _), _| match mode {
            PurgeMode::Exact => !pk.ends_with(target),
            PurgeMode::Prefix => !pk.contains(target),
            PurgeMode::Tag => false,
        });
        before.saturating_sub(map.len())
    }
}

#[tokio::test]
async fn server_builder_injects_custom_load_balancer_and_cache_storage() {
    let alpha_hits = Arc::new(AtomicUsize::new(0));
    let beta_hits = Arc::new(AtomicUsize::new(0));
    let ep_alpha = spawn_echo_backend("alpha", Arc::clone(&alpha_hits)).await;
    let ep_beta = spawn_echo_backend("beta", Arc::clone(&beta_hits)).await;

    let mut caches = BTreeMap::new();
    caches.insert(
        "ext_cache".into(),
        CacheConfig {
            memory_max_bytes: 64 * 1024,
            disk_dir: None,
            disk_max_bytes: 0,
            max_object_bytes: 32 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: gateaegis_core::cache::CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        },
    );

    let mut valid_statuses = BTreeMap::new();
    valid_statuses.insert("200".into(), 60);

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        caches,
        upstreams: vec![UpstreamConfig {
            id: "custom_pool".into(),
            allow_private_ips: true,
            endpoints: vec![
                UpstreamEndpointConfig {
                    addr: ep_alpha.to_string(),
                    weight: 1,
                    backup: false,
                    down: false,
                    slow_start_ms: 0,
                },
                UpstreamEndpointConfig {
                    addr: ep_beta.to_string(),
                    weight: 1,
                    backup: false,
                    down: false,
                    slow_start_ms: 0,
                },
            ],
            ..UpstreamConfig::default()
        }],
        routes: vec![RouteConfig {
            listener: "http".into(),
            host: "inject.test".into(),
            path_prefix: Some("/".into()),
            cache_rules: gateaegis_core::cache::RouteCacheRules {
                valid_statuses,
                ..gateaegis_core::cache::RouteCacheRules::default()
            },
            action: RouteAction::Proxy {
                upstream: "custom_pool".into(),
                cache: Some("ext_cache".into()),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let custom_lb = Arc::new(PathPrefixCustomLb {
        ep_alpha: ep_alpha.to_string(),
        ep_beta: ep_beta.to_string(),
    });
    let ext_cache = Arc::new(InMemoryExternalCache::default());

    let handle = ServerBuilder::new(cfg.clone())
        .with_load_balancer("custom_pool", custom_lb)
        .with_cache_storage("ext_cache", Arc::clone(&ext_cache) as Arc<dyn CacheStorage>)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // 1. Custom LB routes `/alpha` -> alpha and `/beta` -> beta, storing into `ext_cache`.
    let (s1, h1, b1) = send_get(addr, "inject.test", "/alpha", &[]).await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(
        h1.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert!(b1.starts_with("alpha|hit=1"));

    let (s2, h2, b2) = send_get(addr, "inject.test", "/beta", &[]).await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(
        h2.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert!(b2.starts_with("beta|hit=1"));
    let puts_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let ready = ext_cache.puts.load(Ordering::Acquire) >= 2
            && ext_cache.entries.lock().is_ok_and(|g| {
                ["/alpha", "/beta"].iter().all(|p| {
                    g.iter().any(|((pk, _), e)| {
                        pk.ends_with(p) && e.status == 200 && !e.body.is_empty()
                    })
                })
            });
        if ready {
            break;
        }
        assert!(
            tokio::time::Instant::now() < puts_deadline,
            "timed out waiting for async RWW external cache commits (saw {})",
            ext_cache.puts.load(Ordering::Acquire)
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(ext_cache.puts.load(Ordering::Acquire), 2);

    // 2. Hot-reload cache size so L1 is rebuilt cold, while `ext_cache` & `custom_lb` are preserved!
    let mut cfg2 = cfg;
    cfg2.caches
        .get_mut("ext_cache")
        .expect("cache")
        .memory_max_bytes = 128 * 1024;
    handle.reload_config(cfg2, false).await.expect("reload");

    // `/alpha` hits `ext_cache` (HIT without hitting alpha backend again)!
    let (s3, h3, b3) = send_get(addr, "inject.test", "/alpha", &[]).await;
    assert_eq!(s3, StatusCode::OK);
    assert_eq!(h3.get("x-cache").and_then(|v| v.to_str().ok()), Some("HIT"));
    assert_eq!(b3, b1);
    assert_eq!(alpha_hits.load(Ordering::Acquire), 1);

    // Purge propagates to external `CacheStorage`.
    let purged = handle
        .purge_cache("ext_cache", &PurgeMode::Prefix, "/")
        .expect("purge");
    assert!(purged >= 1);
    assert_eq!(ext_cache.purges.load(Ordering::Acquire), 1);

    // After purge, `/beta2` still routes via preserved custom LB to `beta`.
    let (s4, _, b4) = send_get(addr, "inject.test", "/beta2", &[]).await;
    assert_eq!(s4, StatusCode::OK);
    assert!(b4.starts_with("beta|hit=2"));

    handle.shutdown_gracefully().await.expect("shutdown");
}

struct HookOnlyUpstreamRouter;

impl ProxyHandler for HookOnlyUpstreamRouter {
    type Ctx = ();

    fn new_ctx(&self) -> Self::Ctx {}

    fn handle_request<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        _req: Request<RequestBody>,
    ) -> BoxFuture<'a, Response<GateBody>> {
        Box::pin(async { Response::new(GateBody::empty()) })
    }

    fn upstream_peer<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        req: &'a Request<RequestBody>,
        _default_upstream: &'a str,
    ) -> BoxFuture<'a, Option<UpstreamPeerOverride>> {
        let use_hook_only = req.headers().contains_key("x-use-hook-upstream");
        Box::pin(async move {
            if use_hook_only {
                Some(UpstreamPeerOverride {
                    upstream: Some("u_hook_only".into()),
                    preferred_endpoint: None,
                })
            } else {
                None
            }
        })
    }
}

#[tokio::test]
async fn hook_only_upstream_cache_scope_invalidates_after_endpoint_reload() {
    let default_hits = Arc::new(AtomicUsize::new(0));
    let v1_hits = Arc::new(AtomicUsize::new(0));
    let v2_hits = Arc::new(AtomicUsize::new(0));
    let ep_default = spawn_echo_backend("default", Arc::clone(&default_hits)).await;
    let ep_v1 = spawn_echo_backend("hook-v1", Arc::clone(&v1_hits)).await;
    let ep_v2 = spawn_echo_backend("hook-v2", Arc::clone(&v2_hits)).await;

    let mut caches = BTreeMap::new();
    caches.insert(
        "shared".into(),
        CacheConfig {
            memory_max_bytes: 256 * 1024,
            disk_dir: None,
            disk_max_bytes: 0,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: gateaegis_core::cache::CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        },
    );
    let mut valid_statuses = BTreeMap::new();
    valid_statuses.insert("200".into(), 60);

    let make_cfg = |hook_ep: SocketAddr| Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        caches: caches.clone(),
        upstreams: vec![
            UpstreamConfig {
                id: "u_default".into(),
                allow_private_ips: true,
                endpoints: vec![UpstreamEndpointConfig {
                    addr: ep_default.to_string(),
                    weight: 1,
                    backup: false,
                    down: false,
                    slow_start_ms: 0,
                }],
                ..UpstreamConfig::default()
            },
            // Not referenced by any static route; only reachable via `ProxyHandler::upstream_peer`.
            UpstreamConfig {
                id: "u_hook_only".into(),
                allow_private_ips: true,
                endpoints: vec![UpstreamEndpointConfig {
                    addr: hook_ep.to_string(),
                    weight: 1,
                    backup: false,
                    down: false,
                    slow_start_ms: 0,
                }],
                ..UpstreamConfig::default()
            },
        ],
        routes: vec![RouteConfig {
            listener: "http".into(),
            host: "hookscope.test".into(),
            path_prefix: Some("/".into()),
            cache_rules: gateaegis_core::cache::RouteCacheRules {
                valid_statuses: valid_statuses.clone(),
                ..gateaegis_core::cache::RouteCacheRules::default()
            },
            action: RouteAction::Proxy {
                upstream: "u_default".into(),
                cache: Some("shared".into()),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(make_cfg(ep_v1))
        .with_handler(HookOnlyUpstreamRouter)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    let (s1, h1, b1) = send_get(
        addr,
        "hookscope.test",
        "/item",
        &[("x-use-hook-upstream", "1")],
    )
    .await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(
        h1.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert!(b1.starts_with("hook-v1|hit=1"));

    let (s2, h2, b2) = send_get(
        addr,
        "hookscope.test",
        "/item",
        &[("x-use-hook-upstream", "1")],
    )
    .await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(h2.get("x-cache").and_then(|v| v.to_str().ok()), Some("HIT"));
    assert_eq!(b2, b1);
    assert_eq!(v1_hits.load(Ordering::Acquire), 1);

    // Hot-reload `u_hook_only` to point at `ep_v2`: cache scope fingerprint must change.
    handle
        .reload_config(make_cfg(ep_v2), false)
        .await
        .expect("reload");

    let (s3, h3, b3) = send_get(
        addr,
        "hookscope.test",
        "/item",
        &[("x-use-hook-upstream", "1")],
    )
    .await;
    assert_eq!(s3, StatusCode::OK);
    assert_eq!(
        h3.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert!(
        b3.starts_with("hook-v2|hit=1"),
        "expected fresh response from reloaded hook-only upstream, got {b3}"
    );
    assert_eq!(v2_hits.load(Ordering::Acquire), 1);

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[derive(Default)]
struct TaggedExternalCache {
    entries: Mutex<HashMap<(String, String), Arc<CachedEntry>>>,
}

impl CacheStorage for TaggedExternalCache {
    fn get(&self, primary_key: &str, secondary_key: &str) -> Option<Arc<CachedEntry>> {
        self.entries
            .lock()
            .ok()?
            .get(&(primary_key.to_string(), secondary_key.to_string()))
            .cloned()
    }

    fn put(&self, primary_key: &str, secondary_key: &str, entry: Arc<CachedEntry>) {
        if let Ok(mut map) = self.entries.lock() {
            map.insert((primary_key.to_string(), secondary_key.to_string()), entry);
        }
    }

    fn purge(&self, mode: &PurgeMode, target: &str) -> usize {
        let Ok(mut map) = self.entries.lock() else {
            return 0;
        };
        let before = map.len();
        map.retain(|(pk, _), entry| match mode {
            PurgeMode::Exact => pk != target && !pk.ends_with(target),
            PurgeMode::Prefix => !pk.contains(target),
            PurgeMode::Tag => !entry.tags.iter().any(|t| t == target),
        });
        before.saturating_sub(map.len())
    }
}

#[tokio::test]
async fn external_cache_tag_purge_is_selective_and_304_no_store_evicts_external() {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind");
    let backend_addr = listener.local_addr().expect("addr");
    let reval_calls = Arc::new(AtomicUsize::new(0));
    let b_hits = Arc::new(AtomicUsize::new(0));
    let reval_calls_task = Arc::clone(&reval_calls);
    let b_hits_task = Arc::clone(&b_hits);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let reval_calls = Arc::clone(&reval_calls_task);
            let b_hits = Arc::clone(&b_hits_task);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let reval_calls = Arc::clone(&reval_calls);
                    let b_hits = Arc::clone(&b_hits);
                    async move {
                        let path = req.uri().path().to_string();
                        let resp = match path.as_str() {
                            "/a" => Response::builder()
                                .status(StatusCode::OK)
                                .header("cache-control", "public, max-age=60")
                                .header("surrogate-key", "group-a")
                                .body(Full::new(Bytes::from_static(b"body-a")))
                                .expect("resp"),
                            "/b" => {
                                let n = b_hits.fetch_add(1, Ordering::AcqRel) + 1;
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("cache-control", "public, max-age=60")
                                    .header("surrogate-key", "group-b")
                                    .body(Full::new(Bytes::from(format!("body-b-{n}"))))
                                    .expect("resp")
                            }
                            "/reval" => {
                                let n = reval_calls.fetch_add(1, Ordering::AcqRel) + 1;
                                if n == 1 {
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("cache-control", "public, max-age=1")
                                        .header("etag", "\"v1\"")
                                        .body(Full::new(Bytes::from_static(b"reval-v1")))
                                        .expect("resp")
                                } else if n == 2 && req.headers().contains_key("if-none-match") {
                                    Response::builder()
                                        .status(StatusCode::NOT_MODIFIED)
                                        .header("cache-control", "no-store")
                                        .header("etag", "\"v1\"")
                                        .body(Full::new(Bytes::new()))
                                        .expect("resp")
                                } else {
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("cache-control", "no-store")
                                        .body(Full::new(Bytes::from(format!("reval-fresh-{n}"))))
                                        .expect("resp")
                                }
                            }
                            _ => Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::new()))
                                .expect("resp"),
                        };
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let mut caches = BTreeMap::new();
    caches.insert(
        "ext".into(),
        CacheConfig {
            memory_max_bytes: 64 * 1024,
            disk_dir: None,
            disk_max_bytes: 0,
            max_object_bytes: 32 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: gateaegis_core::cache::CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        },
    );
    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        caches,
        upstreams: vec![UpstreamConfig {
            id: "u1".into(),
            allow_private_ips: true,
            endpoints: vec![UpstreamEndpointConfig {
                addr: backend_addr.to_string(),
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            }],
            ..UpstreamConfig::default()
        }],
        routes: vec![RouteConfig {
            listener: "http".into(),
            host: "ext.test".into(),
            path_prefix: Some("/".into()),
            action: RouteAction::Proxy {
                upstream: "u1".into(),
                cache: Some("ext".into()),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let ext = Arc::new(TaggedExternalCache::default());
    let handle = ServerBuilder::new(cfg.clone())
        .with_cache_storage("ext", Arc::clone(&ext) as Arc<dyn CacheStorage>)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // Populate `/a` (group-a), `/b` (group-b), and `/reval` (max-age=1s).
    assert_eq!(
        send_get(addr, "ext.test", "/a", &[]).await.0,
        StatusCode::OK
    );
    let (_, _, b_initial) = send_get(addr, "ext.test", "/b", &[]).await;
    assert_eq!(b_initial, "body-b-1");
    let (_, _, r1) = send_get(addr, "ext.test", "/reval", &[]).await;
    assert_eq!(r1, "reval-v1");
    let seed_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let seeded = {
            let g = ext.entries.lock().expect("lock");
            ["/a", "/b", "/reval"].iter().all(|p| {
                g.iter()
                    .any(|((pk, _), e)| pk.ends_with(p) && e.status == 200 && !e.body.is_empty())
            })
        };
        if seeded {
            break;
        }
        assert!(
            tokio::time::Instant::now() < seed_deadline,
            "timed out waiting for async RWW external cache seeding"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Purge only `group-a`: `/b` must remain indexed and servable from external storage even after
    // L1 is rebuilt cold via hot reload!
    handle
        .purge_cache("ext", &PurgeMode::Tag, "group-a")
        .expect("tag purge");

    let mut cfg2 = cfg;
    cfg2.caches.get_mut("ext").expect("cache").memory_max_bytes = 128 * 1024;
    handle.reload_config(cfg2, false).await.expect("reload");

    let (sb, hb, bb) = send_get(addr, "ext.test", "/b", &[]).await;
    assert_eq!(sb, StatusCode::OK);
    assert_eq!(hb.get("x-cache").and_then(|v| v.to_str().ok()), Some("HIT"));
    assert_eq!(bb, "body-b-1");
    assert_eq!(b_hits.load(Ordering::Acquire), 1);

    // Wait for `/reval` (max-age=1s) to expire; backend returns `304` + `Cache-Control: no-store`.
    // RFC 9111 non-cacheable 304 evicts both L1 and external CacheStorage and immediately returns
    // a fresh unconditional BYPASS fetch (`reval-fresh-3`).
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let (sr2, hr2, br2) = send_get(addr, "ext.test", "/reval", &[]).await;
    assert_eq!(sr2, StatusCode::OK);
    assert_eq!(
        hr2.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("BYPASS")
    );
    assert_eq!(br2, "reval-fresh-3");

    // External storage must no longer contain `/reval` (evicted by 304 no-store propagation).
    assert!(
        ext.entries
            .lock()
            .expect("lock")
            .keys()
            .all(|(pk, _)| !pk.contains("/reval")),
        "304 no-store must evict the stale entry from external CacheStorage"
    );

    // Next request must fetch fresh content from backend instead of resurrecting stale external data.
    let (sr3, _, br3) = send_get(addr, "ext.test", "/reval", &[]).await;
    assert_eq!(sr3, StatusCode::OK);
    assert_eq!(br3, "reval-fresh-4");

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn proxy_set_header_authorization_prevents_shared_caching() {
    let hits = Arc::new(AtomicUsize::new(0));
    let ep = spawn_echo_backend("route-auth-origin", Arc::clone(&hits)).await;

    let mut caches = BTreeMap::new();
    caches.insert(
        "c1".into(),
        CacheConfig {
            memory_max_bytes: 256 * 1024,
            disk_dir: None,
            disk_max_bytes: 0,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: gateaegis_core::cache::CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        },
    );
    let mut valid_statuses = BTreeMap::new();
    valid_statuses.insert("200".into(), 60);
    let mut proxy_set_headers = BTreeMap::new();
    proxy_set_headers.insert("authorization".into(), "Bearer route-injected".into());

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        caches,
        upstreams: vec![UpstreamConfig {
            id: "u1".into(),
            allow_private_ips: true,
            endpoints: vec![UpstreamEndpointConfig {
                addr: ep.to_string(),
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            }],
            ..UpstreamConfig::default()
        }],
        routes: vec![RouteConfig {
            listener: "http".into(),
            host: "psetauth.test".into(),
            path_prefix: Some("/".into()),
            proxy_set_headers,
            cache_rules: gateaegis_core::cache::RouteCacheRules {
                valid_statuses,
                ..gateaegis_core::cache::RouteCacheRules::default()
            },
            action: RouteAction::Proxy {
                upstream: "u1".into(),
                cache: Some("c1".into()),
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

    let (s1, h1, b1) = send_get(addr, "psetauth.test", "/private-data", &[]).await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(
        h1.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("BYPASS")
    );
    let (s2, h2, b2) = send_get(addr, "psetauth.test", "/private-data", &[]).await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(
        h2.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("BYPASS")
    );
    assert_ne!(b1, b2);
    assert_eq!(hits.load(Ordering::Acquire), 2);

    handle.shutdown_gracefully().await.expect("shutdown");
}

struct MissingPinHandler;

impl ProxyHandler for MissingPinHandler {
    type Ctx = ();

    fn new_ctx(&self) -> Self::Ctx {}

    fn handle_request<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        _req: Request<RequestBody>,
    ) -> BoxFuture<'a, Response<GateBody>> {
        Box::pin(async { Response::new(GateBody::empty()) })
    }

    fn upstream_peer<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        _req: &'a Request<RequestBody>,
        _default_upstream: &'a str,
    ) -> BoxFuture<'a, Option<UpstreamPeerOverride>> {
        Box::pin(async {
            Some(UpstreamPeerOverride {
                upstream: None,
                preferred_endpoint: Some("127.0.0.1:1".into()),
            })
        })
    }
}

struct AlwaysBetaLb {
    ep_beta: String,
}

impl LoadBalancer for AlwaysBetaLb {
    fn select(&self, _key: &LbSelectionKey<'_>, excluded: &[usize]) -> Option<SelectedEndpoint> {
        if excluded.contains(&1) {
            None
        } else {
            Some(SelectedEndpoint::new_external(1, self.ep_beta.clone()))
        }
    }
}

#[tokio::test]
async fn missing_preferred_endpoint_falls_back_to_custom_load_balancer() {
    let alpha_hits = Arc::new(AtomicUsize::new(0));
    let beta_hits = Arc::new(AtomicUsize::new(0));
    let ep_alpha = spawn_echo_backend("alpha", Arc::clone(&alpha_hits)).await;
    let ep_beta = spawn_echo_backend("beta", Arc::clone(&beta_hits)).await;

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        upstreams: vec![UpstreamConfig {
            id: "pool".into(),
            allow_private_ips: true,
            endpoints: vec![
                UpstreamEndpointConfig {
                    addr: ep_alpha.to_string(),
                    weight: 100,
                    backup: false,
                    down: false,
                    slow_start_ms: 0,
                },
                UpstreamEndpointConfig {
                    addr: ep_beta.to_string(),
                    weight: 1,
                    backup: false,
                    down: false,
                    slow_start_ms: 0,
                },
            ],
            ..UpstreamConfig::default()
        }],
        routes: vec![RouteConfig {
            listener: "http".into(),
            host: "customfb.test".into(),
            path_prefix: Some("/".into()),
            action: RouteAction::Proxy {
                upstream: "pool".into(),
                cache: None,
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .with_handler(MissingPinHandler)
        .with_load_balancer(
            "pool",
            Arc::new(AlwaysBetaLb {
                ep_beta: ep_beta.to_string(),
            }),
        )
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    for _ in 0..3 {
        let (st, _, body) = send_get(addr, "customfb.test", "/check", &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            body.starts_with("beta|"),
            "missing preferred_endpoint must fall back to custom LB, got {body}"
        );
    }
    assert_eq!(alpha_hits.load(Ordering::Acquire), 0);
    assert_eq!(beta_hits.load(Ordering::Acquire), 3);

    handle.shutdown_gracefully().await.expect("shutdown");
}
