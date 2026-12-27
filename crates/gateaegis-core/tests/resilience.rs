//! End-to-end resilience tests for:
//! - Cluster-wide Circuit Breaker (`Closed` -> `Open` -> `HalfOpen` -> `Closed`, fast-reject `503`,
//!   concurrency cap, Admin `GET /upstreams` & Prometheus exposition)
//! - Statistical Outlier Detection (rolling error-rate outlier ejection, relative latency-outlier
//!   ejection against peer median, and strict `max_ejection_percent` enforcement)

#![allow(clippy::expect_used, clippy::too_many_lines)]

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use gateaegis_core::config::{
    Config, ListenerConfig, ListenerProtocol, RouteAction, RouteConfig, UpstreamConfig,
    UpstreamEndpointConfig,
};
use gateaegis_core::lb::{
    CircuitBreakerConfig, CircuitBreakerState, ConsistentHashKey, EndpointSpec, LbPolicyKind,
    LbSelectionKey, LoadBalancer, OutlierDetectionConfig, PassiveHealthPolicy, UpstreamPool,
};
use gateaegis_core::proxy::RetryPolicyConfig;
use gateaegis_core::server::ServerBuilder;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};

async fn send_http1_get(addr: SocketAddr, host: &str, path: &str) -> (StatusCode, String) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri(path)
        .header("host", host)
        .body(Empty::<Bytes>::new())
        .expect("req");
    let resp = sender.send_request(req).await.expect("send");
    let status = resp.status();
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    (status, String::from_utf8_lossy(&body).to_string())
}

async fn spawn_toggle_backend(
    fail_mode: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
    delay_ms: u64,
    tag: &'static str,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let fail = Arc::clone(&fail_mode);
            let h = Arc::clone(&hits);
            tokio::spawn(async move {
                let svc = service_fn(move |_req| {
                    let f = Arc::clone(&fail);
                    let h = Arc::clone(&h);
                    async move {
                        h.fetch_add(1, Ordering::AcqRel);
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        let (status, body) = if f.load(Ordering::Acquire) {
                            (StatusCode::INTERNAL_SERVER_ERROR, "boom")
                        } else {
                            (StatusCode::OK, tag)
                        };
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(status)
                                .body(Full::new(Bytes::from_static(body.as_bytes())))
                                .expect("resp"),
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

#[tokio::test]
async fn cluster_circuit_breaker_trips_open_rejects_fast_and_recovers_via_half_open() {
    let fail = Arc::new(AtomicBool::new(true));
    let hits = Arc::new(AtomicUsize::new(0));
    let backend = spawn_toggle_backend(Arc::clone(&fail), Arc::clone(&hits), 0, "ok").await;

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        upstreams: vec![UpstreamConfig {
            id: "cb_cluster".into(),
            allow_private_ips: true,
            passive_unhealthy_threshold: 0, // Isolate cluster circuit breaker behavior.
            retry: RetryPolicyConfig {
                max_retries: 0,
                ..RetryPolicyConfig::default()
            },
            circuit_breaker: Some(CircuitBreakerConfig {
                max_concurrent_requests: Some(16),
                error_rate_threshold_percent: 50,
                min_requests: 4,
                window_ms: 5_000,
                open_duration_ms: 200,
                half_open_max_probes: 2,
            }),
            endpoints: vec![UpstreamEndpointConfig {
                addr: backend.to_string(),
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            }],
            ..UpstreamConfig::default()
        }],
        routes: vec![RouteConfig {
            listener: "http".into(),
            host: "cb.test".into(),
            path_prefix: Some("/".into()),
            action: RouteAction::Proxy {
                upstream: "cb_cluster".into(),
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

    // 4 failing requests hit backend and trip the cluster circuit breaker to Open.
    for _ in 0..4 {
        let (st, _) = send_http1_get(addr, "cb.test", "/test").await;
        assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    }
    assert_eq!(hits.load(Ordering::Acquire), 4);

    // Next requests MUST fast-reject with 503 WITHOUT hitting backend!
    for _ in 0..3 {
        let (st, _) = send_http1_get(addr, "cb.test", "/test").await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    }
    assert_eq!(hits.load(Ordering::Acquire), 4);

    let ups = handle.list_upstreams();
    assert_eq!(
        ups[0].circuit_breaker_state,
        Some(CircuitBreakerState::Open)
    );
    assert_eq!(ups[0].circuit_breaker_trips, 1);
    assert_eq!(
        handle
            .metrics()
            .snapshot()
            .upstream_circuit_breaker_rejected,
        3
    );
    let prom = handle.metrics().render_prometheus_with_upstreams(&ups);
    assert!(prom.contains("gateaegis_upstream_circuit_breaker_rejected_total 3"));
    assert!(prom.contains("gateaegis_upstream_circuit_breaker_state{upstream=\"cb_cluster\"} 2"));

    // Heal backend and wait past open_duration_ms (200ms) -> HalfOpen -> 2 probes -> Closed!
    fail.store(false, Ordering::Release);
    tokio::time::sleep(Duration::from_millis(250)).await;

    let (st1, b1) = send_http1_get(addr, "cb.test", "/test").await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(b1, "ok");
    let (st2, b2) = send_http1_get(addr, "cb.test", "/test").await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(b2, "ok");

    let ups_after = handle.list_upstreams();
    assert_eq!(
        ups_after[0].circuit_breaker_state,
        Some(CircuitBreakerState::Closed)
    );

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn cluster_circuit_breaker_enforces_max_concurrent_requests_cap() {
    let fail = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let backend = spawn_toggle_backend(Arc::clone(&fail), Arc::clone(&hits), 180, "slow-ok").await;

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        upstreams: vec![UpstreamConfig {
            id: "cap_cluster".into(),
            allow_private_ips: true,
            retry: RetryPolicyConfig {
                max_retries: 0,
                ..RetryPolicyConfig::default()
            },
            circuit_breaker: Some(CircuitBreakerConfig {
                max_concurrent_requests: Some(1),
                ..CircuitBreakerConfig::default()
            }),
            endpoints: vec![UpstreamEndpointConfig {
                addr: backend.to_string(),
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            }],
            ..UpstreamConfig::default()
        }],
        routes: vec![RouteConfig {
            listener: "http".into(),
            host: "cap.test".into(),
            path_prefix: Some("/".into()),
            action: RouteAction::Proxy {
                upstream: "cap_cluster".into(),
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

    let first = tokio::spawn(send_http1_get(addr, "cap.test", "/1"));
    tokio::time::sleep(Duration::from_millis(40)).await;
    let (second_status, _) = send_http1_get(addr, "cap.test", "/2").await;
    let (first_status, _) = first.await.expect("join");

    assert_eq!(first_status, StatusCode::OK);
    assert_eq!(second_status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        handle
            .metrics()
            .snapshot()
            .upstream_circuit_breaker_rejected
            >= 1
    );

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[test]
fn statistical_outlier_detection_ejects_high_error_rate_and_high_latency_outliers() {
    let specs = vec![
        EndpointSpec {
            address: "10.0.0.1:80".into(),
            weight: 1,
            ..EndpointSpec::default()
        },
        EndpointSpec {
            address: "10.0.0.2:80".into(),
            weight: 1,
            ..EndpointSpec::default()
        },
        EndpointSpec {
            address: "10.0.0.3:80".into(),
            weight: 1,
            ..EndpointSpec::default()
        },
    ];
    let key = LbSelectionKey {
        client_ip: "127.0.0.1",
        path: "/",
        header_value: None,
    };

    // 1. Error-rate outlier detection (50% error rate over 4 requests, consecutive threshold disabled).
    let err_pool = UpstreamPool::new(
        LbPolicyKind::WeightedRr,
        ConsistentHashKey::Path,
        specs.clone(),
        PassiveHealthPolicy {
            unhealthy_threshold: 0,
            eject_duration: Duration::from_secs(30),
            max_ejection_percent: 50,
            fail_closed: false,
            outlier_detection: Some(OutlierDetectionConfig {
                window_ms: 10_000,
                min_requests: 4,
                error_rate_threshold_percent: 50,
                latency_multiplier_tenths: 0,
                min_latency_ms: 50,
                eject_duration_ms: 30_000,
            }),
        },
    );
    // Feed alternating OK / FAIL (never 2 consecutive failures!) to endpoint 0 (10.0.0.1:80).
    for i in 0..4 {
        let mut sel = err_pool.select(&key, &[1, 2]).expect("ep0");
        assert_eq!(sel.address, "10.0.0.1:80");
        sel.guard
            .record_outcome(Duration::from_millis(5), i % 2 == 0);
        drop(sel);
    }
    let statuses = err_pool.list_endpoint_statuses();
    assert!(statuses[0].passively_ejected);
    assert_eq!(statuses[0].outlier_ejections, 1);
    assert!(!statuses[1].passively_ejected);

    // 2. Relative latency-outlier detection (>= 3.0x peer median & >= 50ms floor).
    let lat_pool = UpstreamPool::new(
        LbPolicyKind::WeightedRr,
        ConsistentHashKey::Path,
        specs,
        PassiveHealthPolicy {
            unhealthy_threshold: 0,
            eject_duration: Duration::from_secs(30),
            max_ejection_percent: 50,
            fail_closed: false,
            outlier_detection: Some(OutlierDetectionConfig {
                window_ms: 10_000,
                min_requests: 4,
                error_rate_threshold_percent: 0,
                latency_multiplier_tenths: 30, // 3.0x median
                min_latency_ms: 50,
                eject_duration_ms: 30_000,
            }),
        },
    );
    // Peers 0 & 1 are fast (10ms).
    for _ in 0..4 {
        let mut s0 = lat_pool.select(&key, &[1, 2]).expect("ep0");
        s0.guard.record_outcome(Duration::from_millis(10), true);
        drop(s0);
        let mut s1 = lat_pool.select(&key, &[0, 2]).expect("ep1");
        s1.guard.record_outcome(Duration::from_millis(10), true);
        drop(s1);
    }
    // Peer 2 is degraded (120ms = 12x peer median of 10ms, above 50ms floor).
    for _ in 0..4 {
        let mut s2 = lat_pool.select(&key, &[0, 1]).expect("ep2");
        s2.guard.record_outcome(Duration::from_millis(120), true);
        drop(s2);
    }
    let lat_statuses = lat_pool.list_endpoint_statuses();
    assert!(!lat_statuses[0].passively_ejected);
    assert!(!lat_statuses[1].passively_ejected);
    assert!(lat_statuses[2].passively_ejected);
    assert_eq!(lat_statuses[2].outlier_ejections, 1);
}
