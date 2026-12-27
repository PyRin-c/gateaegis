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

#[test]
fn statistical_outlier_detects_slow_peer_in_two_endpoint_cluster_and_ignores_inflight_success() {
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
    ];
    let key = LbSelectionKey {
        client_ip: "127.0.0.1",
        path: "/",
        header_value: None,
    };
    let pool = UpstreamPool::new(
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
                latency_multiplier_tenths: 30, // 3.0x peer median
                min_latency_ms: 50,
                eject_duration_ms: 30_000,
            }),
        },
    );

    // Hold an already-in-flight guard on endpoint 1 before it becomes an outlier.
    let mut inflight_slow = pool.select(&key, &[0]).expect("inflight");
    assert_eq!(inflight_slow.address, "10.0.0.2:80");

    // Fast peer 0 (10ms) vs slow peer 1 (150ms = 15x peer median of 10ms).
    for _ in 0..4 {
        let mut s0 = pool.select(&key, &[1]).expect("ep0");
        s0.guard.record_outcome(Duration::from_millis(10), true);
        drop(s0);
        let mut s1 = pool.select(&key, &[0]).expect("ep1");
        s1.guard.record_outcome(Duration::from_millis(150), true);
        drop(s1);
    }
    assert!(
        pool.list_endpoint_statuses()[1].passively_ejected,
        "2-endpoint cluster must eject degraded slow peer"
    );

    // Completing an already-in-flight request with success MUST NOT clear active outlier ejection!
    inflight_slow
        .guard
        .record_outcome(Duration::from_millis(5), true);
    drop(inflight_slow);
    assert!(
        pool.list_endpoint_statuses()[1].passively_ejected,
        "in-flight success must not prematurely clear statistical outlier ejection"
    );

    // Passing active health probes MUST NOT clear an active statistical outlier ejection either!
    pool.endpoints()[1].record_active_probe_at(true, 1, 1, 1);
    assert!(
        pool.list_endpoint_statuses()[1].passively_ejected,
        "passing active health check must not clear active statistical outlier ejection"
    );
}

#[test]
fn circuit_breaker_ignores_stale_half_open_probe_from_prior_generation() {
    use gateaegis_core::lb::{CircuitBreaker, CircuitBreakerRejectReason};

    let cb = Arc::new(CircuitBreaker::new(CircuitBreakerConfig {
        max_concurrent_requests: None,
        error_rate_threshold_percent: 50,
        min_requests: 2,
        window_ms: 5_000,
        open_duration_ms: 50,
        half_open_max_probes: 2,
    }));

    // Trip Closed -> Open.
    for _ in 0..2 {
        let mut p = cb.try_acquire().expect("closed");
        p.record_outcome(false);
    }
    assert_eq!(cb.status().0, CircuitBreakerState::Open);

    // Wait for HalfOpen generation 1, acquire 2 probes.
    std::thread::sleep(Duration::from_millis(70));
    let mut probe_g1_fail = cb.try_acquire().expect("g1 p1");
    let mut probe_g1_stale = cb.try_acquire().expect("g1 p2");

    // Probe 1 fails -> re-trips Open (generation 1 ends!).
    probe_g1_fail.record_outcome(false);
    drop(probe_g1_fail);
    assert_eq!(cb.status().0, CircuitBreakerState::Open);

    // Wait for HalfOpen generation 2, acquire 1 probe.
    std::thread::sleep(Duration::from_millis(70));
    let mut probe_g2 = cb.try_acquire().expect("g2 p1");

    // Stale generation-1 probe completing with failure MUST NOT re-trip generation 2!
    probe_g1_stale.record_outcome(false);
    drop(probe_g1_stale);
    assert_eq!(cb.status().0, CircuitBreakerState::HalfOpen);

    // Generation-2 probe 2 succeeds cleanly -> closes circuit!
    let probe_g2_b = cb.try_acquire().expect("g2 p2");
    assert_eq!(
        cb.try_acquire().err(),
        Some(CircuitBreakerRejectReason::Open),
        "half_open_max_probes=2 must still be enforced accurately"
    );
    // Cancelling a HalfOpen permit must NOT close the circuit or trip it, and must free its slot!
    probe_g2_b.cancel();
    assert_eq!(cb.status().0, CircuitBreakerState::HalfOpen);
    let mut probe_g2_replacement = cb.try_acquire().expect("slot freed by cancel");
    probe_g2.record_outcome(true);
    probe_g2_replacement.record_outcome(true);
    assert_eq!(cb.status().0, CircuitBreakerState::Closed);
}

#[tokio::test]
async fn circuit_breaker_holds_concurrency_permit_until_streaming_body_completes() {
    // Backend sends HTTP 200 headers immediately, then holds the chunked response body open for
    // 200ms before sending the final chunk.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let backend = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut req_buf = [0u8; 512];
                let _ = sock.read(&mut req_buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
                    )
                    .await;
                let _ = sock.flush().await;
                tokio::time::sleep(Duration::from_millis(220)).await;
                let _ = sock.write_all(b"0\r\n\r\n").await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        upstreams: vec![UpstreamConfig {
            id: "stream_cb".into(),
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
            host: "streamcb.test".into(),
            path_prefix: Some("/".into()),
            action: RouteAction::Proxy {
                upstream: "stream_cb".into(),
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

    // Request 1 receives headers immediately, then keeps streaming body open for 220ms.
    let s1 = TcpStream::connect(addr).await.expect("c1");
    let (mut sender1, conn1) = hyper::client::conn::http1::handshake(TokioIo::new(s1))
        .await
        .expect("h1");
    tokio::spawn(async move {
        let _ = conn1.await;
    });
    let req1 = Request::builder()
        .uri("/stream")
        .header("host", "streamcb.test")
        .body(Empty::<Bytes>::new())
        .expect("r1");
    let resp1 = sender1.send_request(req1).await.expect("send1");
    assert_eq!(resp1.status(), StatusCode::OK);

    // While request 1's streaming body is STILL active, request 2 MUST be rejected with 503!
    let (st2, _) = send_http1_get(addr, "streamcb.test", "/second").await;
    assert_eq!(st2, StatusCode::SERVICE_UNAVAILABLE);

    // Once request 1 finishes consuming its body, request 3 succeeds!
    let body1 = resp1.into_body().collect().await.expect("b1").to_bytes();
    assert_eq!(body1.as_ref(), b"hello");
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (st3, body3) = send_http1_get(addr, "streamcb.test", "/third").await;
    assert_eq!(st3, StatusCode::OK);
    assert_eq!(body3, "hello");

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn websocket_connect_failures_trip_circuit_breaker() {
    // Bind and immediately drop a TCP listener to obtain a guaranteed refused port.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_addr = dead_listener.local_addr().expect("addr");
    drop(dead_listener);

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        upstreams: vec![UpstreamConfig {
            id: "ws_dead".into(),
            allow_private_ips: true,
            retry: RetryPolicyConfig {
                max_retries: 0,
                ..RetryPolicyConfig::default()
            },
            circuit_breaker: Some(CircuitBreakerConfig {
                max_concurrent_requests: None,
                error_rate_threshold_percent: 50,
                min_requests: 2,
                window_ms: 5_000,
                open_duration_ms: 5_000,
                half_open_max_probes: 1,
            }),
            endpoints: vec![UpstreamEndpointConfig {
                addr: dead_addr.to_string(),
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            }],
            ..UpstreamConfig::default()
        }],
        routes: vec![RouteConfig {
            listener: "http".into(),
            host: "wscb.test".into(),
            path_prefix: Some("/".into()),
            action: RouteAction::Proxy {
                upstream: "ws_dead".into(),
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

    for _ in 0..2 {
        let stream = TcpStream::connect(addr).await.expect("conn");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .expect("h1");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .uri("/ws")
            .header("host", "wscb.test")
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .body(Empty::<Bytes>::new())
            .expect("ws req");
        let resp = sender.send_request(req).await.expect("send");
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    // After 2 failed WS upgrade connects (`min_requests = 2`), the circuit breaker MUST be Open!
    let (st3, _) = send_http1_get(addr, "wscb.test", "/after-ws-failures").await;
    assert_eq!(
        st3,
        StatusCode::SERVICE_UNAVAILABLE,
        "WebSocket upstream failures must trip the cluster circuit breaker"
    );
    assert!(
        handle
            .metrics()
            .snapshot()
            .upstream_circuit_breaker_rejected
            >= 1
    );

    handle.shutdown_gracefully().await.expect("shutdown");
}
