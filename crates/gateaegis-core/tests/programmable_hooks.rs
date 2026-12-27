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
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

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
        _meta: &'a RequestMeta,
        ctx: &'a mut Self::Ctx,
        resp: &'a mut Response<GateBody>,
    ) -> BoxFuture<'a, ()> {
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
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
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

    // 6. `fail_to_proxy` catches upstream dial failure to `dead` cluster and returns degraded 200.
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
        self.puts.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut map) = self.entries.lock() {
            map.insert((primary_key.to_string(), secondary_key.to_string()), entry);
        }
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
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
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
