//! Cache, LB ejection, gRPC deadline, and reload integration tests:
//! 1. L1 W-TinyLFU scan-resistant eviction & persistent encrypted L2 (`l2_key_file`).
//! 2. Route-level declarative cache rules (`valid_statuses`, `bypass_headers`, `no_cache_headers`,
//!    custom `key_template`) and FastCGI caching (`RouteAction::FastCgi { cache }`).
//! 3. Load balancer `max_ejection_percent` panic cap and `ejection_fail_closed` behavior.
//! 4. Unified gRPC `grpc-timeout` deadline across headers AND streaming body.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{BufMut, Bytes, BytesMut};
use gateaegis_core::cache::{
    CacheStorage, CachedEntry, HierarchicalCache, HierarchicalCacheSpec, RouteCacheRules,
};
use gateaegis_core::config::{
    CacheConfig, Config, FastCgiUpstreamConfig, ListenerConfig, ListenerProtocol, RouteAction,
    RouteConfig, UpstreamConfig, UpstreamEndpointConfig,
};
use gateaegis_core::lb::{
    ConsistentHashKey, EndpointSpec, LbPolicyKind, LbSelectionKey, LoadBalancer,
    PassiveHealthPolicy, UpstreamPool,
};
use gateaegis_core::proxy::{RetryPolicyConfig, UpstreamHttpVersion, UpstreamScheme};
use gateaegis_core::server::ServerBuilder;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, HOST, HeaderValue};
use http::{Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "gateaegis-cache-lb-{label}-{}-{nanos}",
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

fn make_entry(pk: &str, body_len: usize) -> Arc<CachedEntry> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    Arc::new(CachedEntry {
        primary_key: pk.to_string(),
        secondary_key: "sec-default".to_string(),
        upstream_id: "origin".to_string(),
        status: 200,
        headers: vec![("content-type".into(), b"text/plain".to_vec())],
        body: bytes::Bytes::from(vec![b'A'; body_len]),
        stored_at_secs: now,
        initial_age_secs: 0,
        max_age_secs: 300,
        stale_while_revalidate_secs: 0,
        stale_if_error_secs: 0,
        must_revalidate: false,
        vary_headers: Vec::new(),
        etag: None,
        last_modified: None,
        tags: Vec::new(),
    })
}

#[test]
fn l1_wtinylfu_protects_hot_entries_and_l2_key_file_persists_across_restarts() {
    // 1. W-TinyLFU scan resistance: hot entry survives a flood of cold one-hit-wonder entries.
    let mem_cache = HierarchicalCache::new(HierarchicalCacheSpec {
        id: "wtinylfu".into(),
        memory_max_bytes: 4096,
        disk_dir: None,
        disk_max_bytes: 0,
        max_object_bytes: 2048,
        collapsed_forwarding: true,
        read_while_writer: true,
        l2_write_policy: gateaegis_core::CacheL2WritePolicy::Always,
        max_vary_variants: 4,
        encrypt_l2_at_rest: false,
        l2_key_file: None,
        distributed_purge_dir: None,
    })
    .expect("cache");

    // Fill cache to warm state with 3 hot entries (~1000B each + overhead -> ~3800B of 4096B).
    for hot in [
        "https://site/hot-a",
        "https://site/hot-b",
        "https://site/hot-c",
    ] {
        mem_cache.put(hot, "sec-default", make_entry(hot, 1000));
        for _ in 0..8 {
            assert!(mem_cache.get(hot, "sec-default").is_some());
        }
    }

    // Flood with 25 distinct one-hit-wonder scan keys.
    for i in 0..25 {
        let cold = format!("https://site/scan-{i}");
        mem_cache.put(&cold, "sec-default", make_entry(&cold, 900));
    }

    // All hot entries must have survived scan pollution!
    for hot in [
        "https://site/hot-a",
        "https://site/hot-b",
        "https://site/hot-c",
    ] {
        assert!(
            mem_cache.get(hot, "sec-default").is_some(),
            "hot entry '{hot}' should survive W-TinyLFU scan flood"
        );
    }

    // 2. Persistent encrypted L2 across simulated cold restarts via `l2_key_file`.
    let dir = unique_temp_dir("l2-persist");
    let cache_dir = dir.join("l2");
    let key_file = dir.join("l2.key");
    std::fs::write(
        &key_file,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
    )
    .expect("write key");

    {
        let c1 = HierarchicalCache::new(HierarchicalCacheSpec {
            id: "persist".into(),
            memory_max_bytes: 8192,
            disk_dir: Some(cache_dir.clone()),
            disk_max_bytes: 1_048_576,
            max_object_bytes: 4096,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: gateaegis_core::CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: true,
            l2_key_file: Some(key_file.clone()),
            distributed_purge_dir: None,
        })
        .expect("c1");
        let mut entry = (*make_entry("https://persist.example/secret", 16)).clone();
        entry.body = bytes::Bytes::from_static(b"encrypted-across-restart");
        c1.put(
            "https://persist.example/secret",
            "sec-default",
            Arc::new(entry),
        );
    }

    // Cold-start instance #2 with the SAME key file MUST recover the encrypted L2 entry!
    {
        let c2 = HierarchicalCache::new(HierarchicalCacheSpec {
            id: "persist".into(),
            memory_max_bytes: 8192,
            disk_dir: Some(cache_dir.clone()),
            disk_max_bytes: 1_048_576,
            max_object_bytes: 4096,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: gateaegis_core::CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: true,
            l2_key_file: Some(key_file.clone()),
            distributed_purge_dir: None,
        })
        .expect("c2");
        let recovered = c2
            .get("https://persist.example/secret", "sec-default")
            .expect("must recover encrypted L2 entry across cold restart");
        assert_eq!(recovered.body.as_ref(), b"encrypted-across-restart");
    }

    // Cold-start instance #3 with a ROTATED key file MUST purge undecryptable prior files cleanly.
    let key_file_2 = dir.join("l2-rotated.key");
    std::fs::write(
        &key_file_2,
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
    )
    .expect("write rotated key");
    {
        let c3 = HierarchicalCache::new(HierarchicalCacheSpec {
            id: "persist".into(),
            memory_max_bytes: 8192,
            disk_dir: Some(cache_dir.clone()),
            disk_max_bytes: 1_048_576,
            max_object_bytes: 4096,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: gateaegis_core::CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: true,
            l2_key_file: Some(key_file_2),
            distributed_purge_dir: None,
        })
        .expect("c3");
        assert!(
            c3.get("https://persist.example/secret", "sec-default")
                .is_none()
        );
        assert_eq!(c3.usage_bytes().1, 0);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lb_max_ejection_percent_and_fail_closed_behavior() {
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
        EndpointSpec {
            address: "10.0.0.4:80".into(),
            weight: 1,
            ..EndpointSpec::default()
        },
    ];
    let pool = UpstreamPool::new(
        LbPolicyKind::WeightedRr,
        ConsistentHashKey::Path,
        specs,
        PassiveHealthPolicy {
            unhealthy_threshold: 1,
            eject_duration: Duration::from_secs(60),
            max_ejection_percent: 50,
            fail_closed: false,
            outlier_detection: None,
        },
    );
    let key = LbSelectionKey {
        client_ip: "127.0.0.1",
        path: "/",
        header_value: None,
    };

    // Fail 4 consecutive distinct endpoints: max_ejection_percent = 50% caps ejections at 2/4!
    for _ in 0..4 {
        let mut sel = pool.select(&key, &[]).expect("select");
        sel.guard.record_outcome(Duration::from_millis(5), false);
        drop(sel);
    }
    let ejected_count = pool
        .endpoints()
        .iter()
        .filter(|ep| ep.is_passively_ejected(1))
        .count();
    assert_eq!(
        ejected_count, 2,
        "max_ejection_percent=50 on 4 endpoints must cap ejected count at 2"
    );

    // `fail_closed = true` returns None once all endpoints are passively ejected.
    let fc_pool = UpstreamPool::new(
        LbPolicyKind::WeightedRr,
        ConsistentHashKey::Path,
        vec![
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
        ],
        PassiveHealthPolicy {
            unhealthy_threshold: 1,
            eject_duration: Duration::from_secs(60),
            max_ejection_percent: 100,
            fail_closed: true,
            outlier_detection: None,
        },
    );
    for _ in 0..2 {
        let mut sel = fc_pool.select(&key, &[]).expect("select before full eject");
        sel.guard.record_outcome(Duration::from_millis(5), false);
        drop(sel);
    }
    assert!(
        fc_pool.select(&key, &[]).is_none(),
        "fail_closed pool must return None when all endpoints are passively ejected"
    );
}

fn encode_fcgi_record(rec_type: u8, req_id: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = BytesMut::with_capacity(8 + payload.len());
    out.put_u8(1); // FCGI_VERSION_1
    out.put_u8(rec_type);
    out.put_u16(req_id);
    out.put_u16(u16::try_from(payload.len()).expect("len"));
    out.put_u8(0); // paddingLength
    out.put_u8(0); // reserved
    out.extend_from_slice(payload);
    out.to_vec()
}

async fn spawn_mock_fastcgi_counter() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fcgi");
    let addr = listener.local_addr().expect("fcgi addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let hits_bg = Arc::clone(&hits_bg);
            tokio::spawn(async move {
                loop {
                    let mut hdr = [0u8; 8];
                    if sock.read_exact(&mut hdr).await.is_err() {
                        break;
                    }
                    let rec_type = hdr[1];
                    let req_id = u16::from_be_bytes([hdr[2], hdr[3]]);
                    let content_len = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
                    let pad_len = usize::from(hdr[6]);
                    let mut body = vec![0u8; content_len + pad_len];
                    if sock.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    // FCGI_STDIN (5) with len 0 terminates request input.
                    if rec_type == 5 && content_len == 0 {
                        let n = hits_bg.fetch_add(1, Ordering::SeqCst) + 1;
                        let cgi = format!(
                            "Status: 200 OK\r\nContent-Type: text/plain\r\nCache-Control: public, max-age=60\r\n\r\nphp-v{n}"
                        );
                        let _ = sock
                            .write_all(&encode_fcgi_record(6, req_id, cgi.as_bytes()))
                            .await;
                        let _ = sock.write_all(&encode_fcgi_record(6, req_id, &[])).await;
                        let end_payload = [0u8; 8];
                        let _ = sock
                            .write_all(&encode_fcgi_record(3, req_id, &end_payload))
                            .await;
                    }
                }
            });
        }
    });
    (addr, hits)
}

#[tokio::test]
async fn route_cache_rules_and_fastcgi_cache_end_to_end() {
    // Origin returning header-less 200 (relies on `valid_statuses`) and `private` (must never cache).
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin_addr = origin_listener.local_addr().expect("addr");
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let oh = Arc::clone(&origin_hits);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = origin_listener.accept().await else {
                break;
            };
            let oh = Arc::clone(&oh);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let oh = Arc::clone(&oh);
                    async move {
                        let n = oh.fetch_add(1, Ordering::SeqCst) + 1;
                        let mut r = Response::new(Full::new(Bytes::from(format!("v{n}"))));
                        if req.uri().path() == "/private" {
                            r.headers_mut()
                                .insert(CACHE_CONTROL, HeaderValue::from_static("private"));
                        }
                        Ok::<_, hyper::Error>(r)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let (fcgi_addr, fcgi_hits) = spawn_mock_fastcgi_counter().await;

    let mut caches = BTreeMap::new();
    caches.insert(
        "edge".into(),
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

    let mut valid_statuses = BTreeMap::new();
    valid_statuses.insert("200".into(), 60);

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
            consistent_hash_key: ConsistentHashKey::Path,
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
        fastcgi_upstreams: vec![FastCgiUpstreamConfig {
            id: "php".into(),
            endpoint: format!("tcp:{fcgi_addr}"),
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".into()],
            connect_timeout_ms: 2_000,
            response_timeout_ms: 5_000,
            max_connections: 8,
            keep_conn: true,
            max_response_header_bytes: 16_384,
            max_response_body_bytes: 1024 * 1024,
        }],
        caches,
        routes: vec![
            RouteConfig {
                id: Some("php_cached".into()),
                listener: "http".into(),
                host: "app.example".into(),
                path_suffix: Some(".php".into()),
                action: RouteAction::FastCgi {
                    upstream: "php".into(),
                    root: PathBuf::from("/srv/php"),
                    index: Some("index.php".into()),
                    split_path_info: true,
                    verify_local_root: false,
                    cache: Some("edge".into()),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("proxy_rules".into()),
                listener: "http".into(),
                host: "app.example".into(),
                path_prefix: Some("/".into()),
                cache_rules: RouteCacheRules {
                    valid_statuses,
                    streaming_fill: false,
                    bypass_headers: vec!["x-bypass=1".into()],
                    no_cache_headers: vec!["x-no-cache".into()],
                    key_template: Some("$scheme://$host$uri".into()),
                    ..RouteCacheRules::default()
                },
                action: RouteAction::Proxy {
                    upstream: "origin".into(),
                    cache: Some("edge".into()),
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

    // 1. `valid_statuses` caches header-less 200 AND custom `key_template` coalesces query string.
    let (p1, b1) = send_h1(
        addr,
        Request::builder()
            .uri("/item?a=1")
            .header(HOST, "app.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p1.headers.get("x-cache").expect("xc"), "MISS");
    assert_eq!(b1.as_ref(), b"v1");

    let (p2, b2) = send_h1(
        addr,
        Request::builder()
            .uri("/item?a=2")
            .header(HOST, "app.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p2.headers.get("x-cache").expect("xc"), "HIT");
    assert_eq!(b2.as_ref(), b"v1");

    // 2. `bypass_headers` fetches fresh and refreshes cache.
    let (p3, b3) = send_h1(
        addr,
        Request::builder()
            .uri("/item?a=3")
            .header(HOST, "app.example")
            .header("x-bypass", "1")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p3.headers.get("x-cache").expect("xc"), "BYPASS");
    assert_eq!(b3.as_ref(), b"v2");

    let (p4, b4) = send_h1(
        addr,
        Request::builder()
            .uri("/item?a=4")
            .header(HOST, "app.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p4.headers.get("x-cache").expect("xc"), "HIT");
    assert_eq!(b4.as_ref(), b"v2");

    // 3. `no_cache_headers` prevents storing response.
    let (p5, _) = send_h1(
        addr,
        Request::builder()
            .uri("/nostore")
            .header(HOST, "app.example")
            .header("x-no-cache", "yes")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p5.headers.get("x-cache").expect("xc"), "BYPASS");
    let (p6, _) = send_h1(
        addr,
        Request::builder()
            .uri("/nostore")
            .header(HOST, "app.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p6.headers.get("x-cache").expect("xc"), "MISS");

    // 4. `Cache-Control: private` is NEVER cached even when `valid_statuses["200"]` is set.
    let (p_priv, _) = send_h1(
        addr,
        Request::builder()
            .uri("/private")
            .header(HOST, "app.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_priv.headers.get("x-cache").expect("xc"), "BYPASS");

    // 5. FastCGI cache: first hit calls PHP-FPM, second hit serves from cache without dialing PHP!
    let (pf1, bf1) = send_h1(
        addr,
        Request::builder()
            .uri("/index.php")
            .header(HOST, "app.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(pf1.status, StatusCode::OK);
    assert_eq!(pf1.headers.get("x-cache").expect("xc"), "MISS");
    assert_eq!(bf1.as_ref(), b"php-v1");

    let (pf2, bf2) = send_h1(
        addr,
        Request::builder()
            .uri("/index.php")
            .header(HOST, "app.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(pf2.status, StatusCode::OK);
    assert_eq!(pf2.headers.get("x-cache").expect("xc"), "HIT");
    assert_eq!(bf2.as_ref(), b"php-v1");
    assert_eq!(fcgi_hits.load(Ordering::SeqCst), 1);

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn origin_shield_is_used_only_for_cacheable_get_misses() {
    let spawn_origin = |label: &'static str, hits: Arc<AtomicUsize>| async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
        let addr = listener.local_addr().expect("origin addr");
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits);
                tokio::spawn(async move {
                    let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                        let hits = Arc::clone(&hits);
                        async move {
                            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                            let mut response =
                                Response::new(Full::new(Bytes::from(format!("{label}-v{n}"))));
                            response.headers_mut().insert(
                                CACHE_CONTROL,
                                HeaderValue::from_static("public, max-age=60"),
                            );
                            Ok::<_, hyper::Error>(response)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        addr
    };

    let origin_hits = Arc::new(AtomicUsize::new(0));
    let shield_hits = Arc::new(AtomicUsize::new(0));
    let origin_addr = spawn_origin("origin", Arc::clone(&origin_hits)).await;
    let shield_addr = spawn_origin("shield", Arc::clone(&shield_hits)).await;

    let make_upstream = |id: &str, addr: SocketAddr| UpstreamConfig {
        id: id.into(),
        scheme: UpstreamScheme::Http,
        sni_server_name: None,
        tls_profile: None,
        trust_bundle: None,
        client_certificate: None,
        client_private_key: None,
        allow_private_ips: false,
        allowed_cidrs: vec!["127.0.0.1/32".into()],
        lb_policy: LbPolicyKind::WeightedRr,
        consistent_hash_key: ConsistentHashKey::Path,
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
            addr: addr.to_string(),
            weight: 1,
            backup: false,
            down: false,
            slow_start_ms: 0,
        }],
    };

    let mut caches = BTreeMap::new();
    caches.insert(
        "edge".into(),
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
            origin_shield_upstream: Some("shield".into()),
            distributed_purge_dir: None,
        },
    );

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: "127.0.0.1:0".parse().expect("listener addr"),
            protocol: ListenerProtocol::Http,
            tls_profile: None,
            strict_sni: true,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: false,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        upstreams: vec![
            make_upstream("origin", origin_addr),
            make_upstream("shield", shield_addr),
        ],
        caches,
        routes: vec![RouteConfig {
            id: Some("shielded".into()),
            listener: "http".into(),
            host: "shield.example".into(),
            path_prefix: Some("/".into()),
            action: RouteAction::Proxy {
                upstream: "origin".into(),
                cache: Some("edge".into()),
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

    let (first, first_body) = send_h1(
        addr,
        Request::builder()
            .uri("/cached")
            .header(HOST, "shield.example")
            .body(Full::new(Bytes::new()))
            .expect("request"),
    )
    .await;
    assert_eq!(first.headers.get("x-cache").expect("x-cache"), "MISS");
    assert_eq!(first_body.as_ref(), b"shield-v1");
    assert_eq!(shield_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

    let (hit, hit_body) = send_h1(
        addr,
        Request::builder()
            .uri("/cached")
            .header(HOST, "shield.example")
            .body(Full::new(Bytes::new()))
            .expect("request"),
    )
    .await;
    assert_eq!(hit.headers.get("x-cache").expect("x-cache"), "HIT");
    assert_eq!(hit_body.as_ref(), b"shield-v1");
    assert_eq!(shield_hits.load(Ordering::SeqCst), 1);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0);

    let (unsafe_response, unsafe_body) = send_h1(
        addr,
        Request::builder()
            .method("POST")
            .uri("/unsafe")
            .header(HOST, "shield.example")
            .body(Full::new(Bytes::from_static(b"payload")))
            .expect("request"),
    )
    .await;
    assert_eq!(
        unsafe_response.headers.get("x-cache").expect("x-cache"),
        "BYPASS"
    );
    assert_eq!(unsafe_body.as_ref(), b"origin-v1");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
    assert_eq!(shield_hits.load(Ordering::SeqCst), 1);

    let (no_store, no_store_body) = send_h1(
        addr,
        Request::builder()
            .uri("/cached")
            .header(HOST, "shield.example")
            .header(CACHE_CONTROL, "no-store")
            .body(Full::new(Bytes::new()))
            .expect("request"),
    )
    .await;
    assert_eq!(no_store.headers.get("x-cache").expect("x-cache"), "BYPASS");
    assert_eq!(no_store_body.as_ref(), b"origin-v2");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 2);
    assert_eq!(shield_hits.load(Ordering::SeqCst), 1);

    let (authorized, authorized_body) = send_h1(
        addr,
        Request::builder()
            .uri("/cached")
            .header(HOST, "shield.example")
            .header("authorization", "Bearer test-token")
            .body(Full::new(Bytes::new()))
            .expect("request"),
    )
    .await;
    assert_eq!(
        authorized.headers.get("x-cache").expect("x-cache"),
        "BYPASS"
    );
    assert_eq!(authorized_body.as_ref(), b"origin-v3");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 3);
    assert_eq!(shield_hits.load(Ordering::SeqCst), 1);

    handle.shutdown_gracefully().await.expect("shutdown");
}

struct DelayedGrpcBody(mpsc::Receiver<Result<Frame<Bytes>, hyper::Error>>);

impl http_body::Body for DelayedGrpcBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.0.poll_recv(cx)
    }
}

#[tokio::test]
async fn grpc_unified_deadline_aborts_slow_streaming_body() {
    // H2 gRPC server that immediately flushes headers, then stalls 3 seconds before body/trailers.
    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind grpc");
    let grpc_addr = grpc_listener.local_addr().expect("grpc addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = grpc_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<hyper::body::Incoming>| async move {
                    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, hyper::Error>>(4);
                    tokio::spawn(async move {
                        let _ = tx
                            .send(Ok(Frame::data(Bytes::from_static(b"chunk-1"))))
                            .await;
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        let _ = tx
                            .send(Ok(Frame::data(Bytes::from_static(b"chunk-2"))))
                            .await;
                    });
                    let mut r = Response::new(DelayedGrpcBody(rx));
                    r.headers_mut()
                        .insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
                    Ok::<_, hyper::Error>(r)
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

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
        upstreams: vec![UpstreamConfig {
            id: "grpc_up".into(),
            scheme: UpstreamScheme::Http,
            sni_server_name: None,
            tls_profile: None,
            trust_bundle: None,
            client_certificate: None,
            client_private_key: None,
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".into()],
            lb_policy: LbPolicyKind::WeightedRr,
            consistent_hash_key: ConsistentHashKey::Path,
            http_version: UpstreamHttpVersion::H2,
            http2: gateaegis_core::Http2TuningConfig::default(),
            connect_timeout_ms: 2_000,
            response_header_timeout_ms: 5_000,
            stream_idle_timeout_ms: 10_000,
            max_connections_per_endpoint: 8,
            max_pending_requests: 8,
            retry: RetryPolicyConfig {
                max_retries: 0,
                ..RetryPolicyConfig::default()
            },
            adaptive: gateaegis_core::adaptive::AdaptiveTrafficConfig::default(),
            health_check: None,
            passive_unhealthy_threshold: 0,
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
                addr: grpc_addr.to_string(),
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            }],
        }],
        routes: vec![RouteConfig {
            id: Some("grpc_route".into()),
            listener: "http".into(),
            host: "grpc.example".into(),
            path_prefix: Some("/".into()),
            action: RouteAction::Proxy {
                upstream: "grpc_up".into(),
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

    let started = Instant::now();
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("h1");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("POST")
        .uri("/pkg.Svc/SlowStream")
        .header(HOST, "grpc.example")
        .header(CONTENT_TYPE, "application/grpc")
        .header("grpc-timeout", "300m")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let resp = sender.send_request(req).await.expect("send");
    assert_eq!(resp.status(), StatusCode::OK);
    // Body streaming MUST abort once the 300ms `grpc-timeout` expires (far before the 3s server
    // delay and 10s `stream_idle_timeout_ms`)!
    let body_res = resp.into_body().collect().await;
    let elapsed = started.elapsed();
    assert!(
        body_res.is_err(),
        "expected gRPC stream body to abort on unified grpc-timeout deadline"
    );
    assert!(
        elapsed < Duration::from_millis(1_500),
        "expected unified gRPC deadline (~300ms) to abort promptly, took {elapsed:?}"
    );

    handle.shutdown_gracefully().await.expect("shutdown");
}
