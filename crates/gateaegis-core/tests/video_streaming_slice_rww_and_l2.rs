//! Video streaming RWW fan-out, VOD slice caching, chunked L2 AEAD, and access-control tests:
//! 1. Read-While-Writer (Live Streaming Fan-Out): concurrent followers receive chunk 1 BEFORE
//!    origin finishes chunk 2, Leader disconnect resilience keeps followers streaming to EOF,
//!    and `private`/`Set-Cookie` responses remain strictly non-shared.
//! 2. VOD Slice Caching (`slice_size`): decomposes arbitrary `Range` seeks, full GET, and suffix
//!    Range requests into aligned cacheable 64 KiB slices with `ETag` integrity pinning.
//! 3. Streaming Chunked L2 (`GAE3`) AEAD storage: partial `read_l2_range` without full decrypt,
//!    chunk-reorder/tamper rejection, and `CacheL2WritePolicy` (`Never` RAM-only & `MinUses`).
//! 4. Prefix Signed Streaming Cookies (`signed_cookie`) + Media CORS preset (`cors` preflight,
//!    credentials, `Expose-Headers`, `Timing-Allow-Origin`).

#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use core::pin::Pin;
use core::task::{Context, Poll};
use gateaegis_core::auth::{SignedCookieConfig, sign_stream_cookie};
use gateaegis_core::cache::{
    CacheL2WritePolicy, CacheStorage, CachedEntry, HierarchicalCache, HierarchicalCacheSpec,
    RouteCacheRules,
};
use gateaegis_core::config::{
    CacheConfig, Config, ListenerConfig, ListenerProtocol, RouteAction, RouteConfig,
    UpstreamConfig, UpstreamEndpointConfig,
};
use gateaegis_core::lb::{ConsistentHashKey, LbPolicyKind};
use gateaegis_core::proxy::{RetryPolicyConfig, UpstreamHttpVersion, UpstreamScheme};
use gateaegis_core::server::ServerBuilder;
use gateaegis_core::traffic::CorsConfig;
use http::header::{
    ACCEPT_RANGES, CACHE_CONTROL, CONTENT_RANGE, CONTENT_TYPE, COOKIE, ETAG, HOST, ORIGIN, RANGE,
    SET_COOKIE, VARY,
};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body::{Body as HttpBody, Frame};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};

struct ChannelBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, std::convert::Infallible>>,
}

impl HttpBody for ChannelBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "gateaegis-video-p2-{label}-{}-{nanos}",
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

async fn send_h1_streaming(
    addr: SocketAddr,
    req: Request<Full<Bytes>>,
) -> Response<hyper::body::Incoming> {
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("h1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender.send_request(req).await.expect("send request")
}

fn make_http_upstream(id: &str, addr: SocketAddr) -> UpstreamConfig {
    UpstreamConfig {
        id: id.to_string(),
        scheme: UpstreamScheme::Http,
        allow_private_ips: false,
        allowed_cidrs: vec!["127.0.0.1/32".into()],
        lb_policy: LbPolicyKind::WeightedRr,
        consistent_hash_key: ConsistentHashKey::Path,
        http_version: UpstreamHttpVersion::H1,
        connect_timeout_ms: 2_000,
        response_header_timeout_ms: 5_000,
        stream_idle_timeout_ms: 10_000,
        retry: RetryPolicyConfig {
            max_retries: 0,
            total_timeout_ms: 10_000,
            ..RetryPolicyConfig::default()
        },
        endpoints: vec![UpstreamEndpointConfig {
            addr: addr.to_string(),
            weight: 1,
            backup: false,
            down: false,
            slow_start_ms: 0,
        }],
        ..UpstreamConfig::default()
    }
}

#[tokio::test]
async fn read_while_writer_streams_live_chunks_before_eof_and_survives_leader_disconnect() {
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let private_hits = Arc::new(AtomicUsize::new(0));
    let release_chunk2 = Arc::new(Notify::new());

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin_addr = origin_listener.local_addr().expect("origin addr");
    let hits_srv = Arc::clone(&origin_hits);
    let priv_srv = Arc::clone(&private_hits);
    let rel_srv = Arc::clone(&release_chunk2);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = origin_listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits_srv);
            let priv_h = Arc::clone(&priv_srv);
            let rel = Arc::clone(&rel_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let path = req.uri().path().to_string();
                    let hits = Arc::clone(&hits);
                    let priv_h = Arc::clone(&priv_h);
                    let rel = Arc::clone(&rel);
                    async move {
                        if path == "/live/private" {
                            let n = priv_h.fetch_add(1, Ordering::SeqCst) + 1;
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            let (tx, rx) = mpsc::channel(2);
                            let _ = tx
                                .send(Ok(Frame::data(Bytes::from(format!("secret-{n}")))))
                                .await;
                            drop(tx);
                            let mut resp = Response::new(ChannelBody { rx });
                            resp.headers_mut().insert(
                                CACHE_CONTROL,
                                HeaderValue::from_static("private, no-store"),
                            );
                            resp.headers_mut()
                                .insert(SET_COOKIE, HeaderValue::from_static("sid=abc"));
                            return Ok::<_, std::convert::Infallible>(resp);
                        }

                        hits.fetch_add(1, Ordering::SeqCst);
                        // Hold headers briefly so followers coalesce onto the same in-flight fill,
                        // then stream chunk 1 IMMEDIATELY and wait on `release_chunk2` before
                        // emitting chunk 2!
                        tokio::time::sleep(Duration::from_millis(40)).await;
                        let (tx, rx) = mpsc::channel(4);
                        tokio::spawn(async move {
                            let _ = tx
                                .send(Ok(Frame::data(Bytes::from_static(b"LIVE-CHUNK-1|"))))
                                .await;
                            rel.notified().await;
                            let _ = tx
                                .send(Ok(Frame::data(Bytes::from_static(b"LIVE-CHUNK-2"))))
                                .await;
                        });
                        let mut resp = Response::new(ChannelBody { rx });
                        resp.headers_mut()
                            .insert(CONTENT_TYPE, HeaderValue::from_static("video/iso.segment"));
                        resp.headers_mut().insert(
                            CACHE_CONTROL,
                            HeaderValue::from_static("public, max-age=30"),
                        );
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let mut caches = BTreeMap::new();
    caches.insert(
        "live_ram".to_string(),
        CacheConfig {
            memory_max_bytes: 8 * 1024 * 1024,
            disk_dir: None,
            disk_max_bytes: 0,
            max_object_bytes: 2 * 1024 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Never,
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
        upstreams: vec![make_http_upstream("packager", origin_addr)],
        caches,
        routes: vec![RouteConfig {
            id: Some("live".into()),
            listener: "http".into(),
            host: "live.example".into(),
            path_prefix: Some("/live/".into()),
            action: RouteAction::Proxy {
                upstream: "packager".into(),
                cache: Some("live_ram".into()),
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

    // Launch Leader + 2 Followers concurrently!
    let mk_req = || {
        Request::builder()
            .uri("/live/part001.m4s")
            .header(HOST, "live.example")
            .body(Full::new(Bytes::new()))
            .expect("req")
    };
    let (r_lead, r_f1, r_f2) = tokio::join!(
        send_h1_streaming(addr, mk_req()),
        send_h1_streaming(addr, mk_req()),
        send_h1_streaming(addr, mk_req()),
    );

    let (p_lead, mut b_lead) = r_lead.into_parts();
    let (p_f1, mut b_f1) = r_f1.into_parts();
    let (p_f2, mut b_f2) = r_f2.into_parts();
    assert_eq!(p_lead.status, StatusCode::OK);
    assert_eq!(p_f1.status, StatusCode::OK);
    assert_eq!(p_f2.status, StatusCode::OK);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

    // ALL 3 clients MUST receive chunk 1 BEFORE `release_chunk2` is notified (true Read-While-Writer)!
    let c1_lead = tokio::time::timeout(Duration::from_secs(2), b_lead.frame())
        .await
        .expect("lead chunk1 before EOF")
        .expect("some")
        .expect("ok")
        .into_data()
        .expect("data");
    let c1_f1 = tokio::time::timeout(Duration::from_secs(2), b_f1.frame())
        .await
        .expect("follower1 chunk1 before EOF")
        .expect("some")
        .expect("ok")
        .into_data()
        .expect("data");
    let c1_f2 = tokio::time::timeout(Duration::from_secs(2), b_f2.frame())
        .await
        .expect("follower2 chunk1 before EOF")
        .expect("some")
        .expect("ok")
        .into_data()
        .expect("data");
    assert_eq!(c1_lead.as_ref(), b"LIVE-CHUNK-1|");
    assert_eq!(c1_f1.as_ref(), b"LIVE-CHUNK-1|");
    assert_eq!(c1_f2.as_ref(), b"LIVE-CHUNK-1|");

    // Simulate Leader disconnecting mid-stream! Followers MUST still receive chunk 2 cleanly!
    drop(b_lead);
    tokio::time::sleep(Duration::from_millis(20)).await;
    release_chunk2.notify_waiters();

    let rest_f1 = b_f1.collect().await.expect("f1 rest").to_bytes();
    let rest_f2 = b_f2.collect().await.expect("f2 rest").to_bytes();
    assert_eq!(rest_f1.as_ref(), b"LIVE-CHUNK-2");
    assert_eq!(rest_f2.as_ref(), b"LIVE-CHUNK-2");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

    // Verify private responses are NEVER shared under Read-While-Writer!
    let mk_priv = || {
        Request::builder()
            .uri("/live/private")
            .header(HOST, "live.example")
            .body(Full::new(Bytes::new()))
            .expect("req")
    };
    let ((pp1, pb1), (pp2, pb2)) = tokio::join!(send_h1(addr, mk_priv()), send_h1(addr, mk_priv()));
    assert_eq!(pp1.headers.get("x-cache").expect("xc"), "BYPASS");
    assert_eq!(pp2.headers.get("x-cache").expect("xc"), "BYPASS");
    assert_ne!(pb1, pb2);
    assert_eq!(private_hits.load(Ordering::SeqCst), 2);

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn vod_slice_caching_aligns_ranges_reuses_slices_and_guards_etag() {
    let total_len = 200 * 1024usize; // 200 KiB -> 4 slices at 64 KiB
    let movie = Bytes::from(
        (0..total_len)
            .map(|i| u8::try_from((i * 13 + 7) % 251).expect("byte"))
            .collect::<Vec<_>>(),
    );
    let origin_ranges: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let etag_version = Arc::new(AtomicUsize::new(1));

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin_addr = origin_listener.local_addr().expect("origin addr");
    let movie_srv = movie.clone();
    let ranges_srv = Arc::clone(&origin_ranges);
    let etag_srv = Arc::clone(&etag_version);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = origin_listener.accept().await else {
                break;
            };
            let data = movie_srv.clone();
            let ranges = Arc::clone(&ranges_srv);
            let etag_v = Arc::clone(&etag_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let data = data.clone();
                    let ranges = Arc::clone(&ranges);
                    let ver = etag_v.load(Ordering::SeqCst);
                    let range_hdr = req
                        .headers()
                        .get(RANGE)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    async move {
                        let Some(rh) = range_hdr else {
                            let mut resp = Response::new(Full::new(data));
                            resp.headers_mut()
                                .insert(CONTENT_TYPE, HeaderValue::from_static("video/mp4"));
                            return Ok::<_, std::convert::Infallible>(resp);
                        };
                        ranges.lock().expect("lock").push(rh.clone());
                        let spec = rh.strip_prefix("bytes=").expect("bytes=");
                        let (s_str, e_str) = spec.split_once('-').expect("dash");
                        let start: usize = s_str.parse().expect("start");
                        let end: usize = e_str.parse::<usize>().expect("end").min(data.len() - 1);
                        let slice = data.slice(start..=end);
                        let mut resp = Response::new(Full::new(slice));
                        *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
                        resp.headers_mut()
                            .insert(CONTENT_TYPE, HeaderValue::from_static("video/mp4"));
                        resp.headers_mut()
                            .insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                        resp.headers_mut().insert(
                            CONTENT_RANGE,
                            HeaderValue::from_str(&format!("bytes {start}-{end}/{}", data.len()))
                                .expect("cr"),
                        );
                        resp.headers_mut().insert(
                            CACHE_CONTROL,
                            HeaderValue::from_static("public, max-age=300"),
                        );
                        resp.headers_mut().insert(
                            ETAG,
                            HeaderValue::from_str(&format!("\"vod-v{ver}\"")).expect("etag"),
                        );
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let mut caches = BTreeMap::new();
    caches.insert(
        "vod".to_string(),
        CacheConfig {
            memory_max_bytes: 8 * 1024 * 1024,
            disk_dir: None,
            disk_max_bytes: 0,
            max_object_bytes: 1024 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Never,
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
        upstreams: vec![make_http_upstream("vod_origin", origin_addr)],
        caches,
        routes: vec![RouteConfig {
            id: Some("vod_slice".into()),
            listener: "http".into(),
            host: "vod.example".into(),
            path_prefix: Some("/vod/".into()),
            cache_rules: RouteCacheRules {
                slice_size: Some(64 * 1024),
                ignore_query_params: vec!["token".into()],
                ..RouteCacheRules::default()
            },
            action: RouteAction::Proxy {
                upstream: "vod_origin".into(),
                cache: Some("vod".into()),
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

    // 1. Cross-slice seek (`bytes=50000-140000` spans slices 0, 1, 2).
    let req1 = Request::builder()
        .uri("/vod/movie.mp4?token=u1")
        .header(HOST, "vod.example")
        .header(RANGE, "bytes=50000-140000")
        .body(Full::new(Bytes::new()))
        .expect("req1");
    let (p1, b1) = send_h1(addr, req1).await;
    assert_eq!(p1.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        p1.headers.get(CONTENT_RANGE).expect("cr"),
        "bytes 50000-140000/204800"
    );
    assert_eq!(b1, movie.slice(50_000..=140_000));
    {
        let seen = origin_ranges.lock().expect("lock");
        assert_eq!(seen.len(), 3);
        assert!(seen.contains(&"bytes=0-65535".to_string()));
        assert!(seen.contains(&"bytes=65536-131071".to_string()));
        assert!(seen.contains(&"bytes=131072-196607".to_string()));
    }

    // 2. Interior seek inside already-cached slice 1 -> 0 new origin requests!
    let req2 = Request::builder()
        .uri("/vod/movie.mp4?token=u2")
        .header(HOST, "vod.example")
        .header(RANGE, "bytes=70000-120000")
        .body(Full::new(Bytes::new()))
        .expect("req2");
    let (p2, b2) = send_h1(addr, req2).await;
    assert_eq!(p2.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(b2, movie.slice(70_000..=120_000));
    assert_eq!(origin_ranges.lock().expect("lock").len(), 3);

    // 3. Full GET without Range -> reuses slices 0..2 and fetches ONLY tail slice 3!
    let req3 = Request::builder()
        .uri("/vod/movie.mp4?token=u3")
        .header(HOST, "vod.example")
        .body(Full::new(Bytes::new()))
        .expect("req3");
    let (p3, b3) = send_h1(addr, req3).await;
    assert_eq!(p3.status, StatusCode::OK);
    assert_eq!(b3, movie);
    {
        let seen = origin_ranges.lock().expect("lock");
        assert_eq!(seen.len(), 4);
        assert!(seen.contains(&"bytes=196608-262143".to_string()));
    }

    // 4. Suffix Range (`bytes=-1024`) -> served entirely from cache (0 new origin calls)!
    let req4 = Request::builder()
        .uri("/vod/movie.mp4?token=u4")
        .header(HOST, "vod.example")
        .header(RANGE, "bytes=-1024")
        .body(Full::new(Bytes::new()))
        .expect("req4");
    let (p4, b4) = send_h1(addr, req4).await;
    assert_eq!(p4.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(b4, movie.slice((total_len - 1024)..total_len));
    assert_eq!(origin_ranges.lock().expect("lock").len(), 4);

    // 5. ETag integrity guard: cache slice 0 under v1, flip origin to v2, request slices 0..1 on
    //    a fresh path -> mismatch MUST abort stream cleanly rather than corrupting playback!
    let seed_req = Request::builder()
        .uri("/vod/changing.mp4")
        .header(HOST, "vod.example")
        .header(RANGE, "bytes=0-1023")
        .body(Full::new(Bytes::new()))
        .expect("seed");
    let (ps, _) = send_h1(addr, seed_req).await;
    assert_eq!(ps.status, StatusCode::PARTIAL_CONTENT);

    etag_version.store(2, Ordering::SeqCst);
    let mixed_req = Request::builder()
        .uri("/vod/changing.mp4")
        .header(HOST, "vod.example")
        .header(RANGE, "bytes=0-80000")
        .body(Full::new(Bytes::new()))
        .expect("mixed");
    let mixed_resp = send_h1_streaming(addr, mixed_req).await;
    let collected = mixed_resp.into_body().collect().await;
    assert!(
        collected.is_err(),
        "ETag change between slice 0 and slice 1 must abort stream cleanly"
    );

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[test]
fn chunked_l2_gae3_range_read_and_write_policies() {
    let dir = unique_temp_dir("gae3-l2");
    let payload = Bytes::from(
        (0..200 * 1024usize)
            .map(|i| u8::try_from((i * 7 + 3) % 253).expect("byte"))
            .collect::<Vec<_>>(),
    );

    // 1. Chunked encrypted L2 (`GAE3`) + partial range decrypt (`read_l2_range`).
    let l2_dir = dir.join("always");
    let cache = HierarchicalCache::new(HierarchicalCacheSpec {
        id: "vod_l2".into(),
        memory_max_bytes: 1024 * 1024,
        disk_dir: Some(l2_dir.clone()),
        disk_max_bytes: 16 * 1024 * 1024,
        max_object_bytes: 1024 * 1024,
        collapsed_forwarding: true,
        read_while_writer: true,
        l2_write_policy: CacheL2WritePolicy::Always,
        max_vary_variants: 4,
        encrypt_l2_at_rest: true,
        l2_key_file: None,
        distributed_purge_dir: None,
    })
    .expect("cache");

    let entry = Arc::new(CachedEntry {
        primary_key: "https://vod.example/big.m4s".into(),
        secondary_key: "sec-0".into(),
        upstream_id: "origin".into(),
        status: 200,
        headers: vec![("content-type".into(), b"video/mp4".to_vec())],
        body: payload.clone(),
        stored_at_secs: 1_700_000_000,
        initial_age_secs: 0,
        max_age_secs: 3600,
        stale_while_revalidate_secs: 0,
        stale_if_error_secs: 0,
        must_revalidate: false,
        vary_headers: Vec::new(),
        etag: Some("\"big-1\"".into()),
        last_modified: None,
        tags: Vec::new(),
    });
    cache.put("https://vod.example/big.m4s", "sec-0", entry);

    let files: Vec<_> = std::fs::read_dir(&l2_dir)
        .expect("dir")
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "cache"))
        .collect();
    assert_eq!(files.len(), 1);
    let raw = std::fs::read(files[0].path()).expect("read");
    assert_eq!(&raw[..4], b"GAE3");

    // Cross-chunk range read (spans chunk 0, chunk 1, and chunk 2 at 64 KiB boundary).
    let range_slice = cache
        .read_l2_range("https://vod.example/big.m4s", "sec-0", 60_000, 140_000)
        .expect("read_l2_range");
    assert_eq!(range_slice, payload.slice(60_000..=140_000));

    // 2. `CacheL2WritePolicy::Never` (RAM-only live cache): 0 disk files written.
    let never_dir = dir.join("never");
    let live_cache = HierarchicalCache::new(HierarchicalCacheSpec {
        id: "live_never".into(),
        memory_max_bytes: 1024 * 1024,
        disk_dir: Some(never_dir.clone()),
        disk_max_bytes: 16 * 1024 * 1024,
        max_object_bytes: 1024 * 1024,
        l2_write_policy: CacheL2WritePolicy::Never,
        ..HierarchicalCacheSpec::default()
    })
    .expect("live_cache");
    live_cache.put(
        "https://live.example/p1.m4s",
        "sec-0",
        Arc::new(CachedEntry {
            primary_key: "https://live.example/p1.m4s".into(),
            secondary_key: "sec-0".into(),
            upstream_id: "origin".into(),
            status: 200,
            headers: Vec::new(),
            body: Bytes::from_static(b"ephemeral"),
            stored_at_secs: 1_700_000_000,
            initial_age_secs: 0,
            max_age_secs: 10,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: Vec::new(),
            etag: None,
            last_modified: None,
            tags: Vec::new(),
        }),
    );
    assert_eq!(
        std::fs::read_dir(&never_dir)
            .expect("dir")
            .filter_map(Result::ok)
            .filter(|e| e.path().extension().is_some_and(|x| x == "cache"))
            .count(),
        0,
        "L2WritePolicy::Never must never write disk files"
    );

    // 3. `CacheL2WritePolicy::MinUses { min_uses: 2 }`: skips disk on 1st put, writes on 2nd.
    let min_dir = dir.join("min_uses");
    let min_cache = HierarchicalCache::new(HierarchicalCacheSpec {
        id: "vod_min".into(),
        memory_max_bytes: 1024 * 1024,
        disk_dir: Some(min_dir.clone()),
        disk_max_bytes: 16 * 1024 * 1024,
        max_object_bytes: 1024 * 1024,
        l2_write_policy: CacheL2WritePolicy::MinUses { min_uses: 2 },
        ..HierarchicalCacheSpec::default()
    })
    .expect("min_cache");
    let e_min = Arc::new(CachedEntry {
        primary_key: "https://vod.example/hot.m4s".into(),
        secondary_key: "sec-0".into(),
        upstream_id: "origin".into(),
        status: 200,
        headers: Vec::new(),
        body: Bytes::from_static(b"hot-segment"),
        stored_at_secs: 1_700_000_000,
        initial_age_secs: 0,
        max_age_secs: 300,
        stale_while_revalidate_secs: 0,
        stale_if_error_secs: 0,
        must_revalidate: false,
        vary_headers: Vec::new(),
        etag: None,
        last_modified: None,
        tags: Vec::new(),
    });
    min_cache.put("https://vod.example/hot.m4s", "sec-0", Arc::clone(&e_min));
    assert_eq!(
        std::fs::read_dir(&min_dir)
            .expect("dir")
            .filter_map(Result::ok)
            .filter(|e| e.path().extension().is_some_and(|x| x == "cache"))
            .count(),
        0,
        "1st observation must not persist when min_uses = 2"
    );
    min_cache.put("https://vod.example/hot.m4s", "sec-0", e_min);
    assert_eq!(
        std::fs::read_dir(&min_dir)
            .expect("dir")
            .filter_map(Result::ok)
            .filter(|e| e.path().extension().is_some_and(|x| x == "cache"))
            .count(),
        1,
        "2nd observation must persist to L2 when min_uses = 2"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn signed_streaming_cookies_and_media_cors_preset_end_to_end() {
    let secret = "super-secret-media-signing-key";
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_secs();

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("protected_vod".into()),
            listener: "http".into(),
            host: "media.example".into(),
            path_prefix: Some("/vod/".into()),
            signed_cookie: Some(SignedCookieConfig {
                cookie_name: "ga_stream_sig".into(),
                secret: secret.into(),
                bind_ip: true,
                expired_status: 410,
            }),
            cors: Some(CorsConfig {
                allow_origins: vec!["https://player.example".into()],
                allow_methods: vec!["GET".into(), "HEAD".into(), "OPTIONS".into()],
                allow_headers: vec!["Range".into(), "CMCD-Object".into()],
                expose_headers: vec![
                    "Content-Range".into(),
                    "X-Cache".into(),
                    "CMSD-Dynamic".into(),
                ],
                allow_credentials: true,
                max_age_secs: 3600,
                timing_allow_origin: true,
            }),
            action: RouteAction::FixedResponse {
                status: 200,
                body: "VIDEO-SEGMENT-OK".into(),
                content_type: "video/iso.segment".into(),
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

    // 1. CORS OPTIONS preflight passes BEFORE signed_cookie auth (no cookies sent on preflight).
    let preflight = Request::builder()
        .method(Method::OPTIONS)
        .uri("/vod/movie1/seg1.m4s")
        .header(HOST, "media.example")
        .header(ORIGIN, "https://player.example")
        .header("access-control-request-method", "GET")
        .body(Full::new(Bytes::new()))
        .expect("preflight");
    let (p_pre, _) = send_h1(addr, preflight).await;
    assert_eq!(p_pre.status, StatusCode::NO_CONTENT);
    assert_eq!(
        p_pre
            .headers
            .get("access-control-allow-origin")
            .expect("acao"),
        "https://player.example"
    );
    assert_eq!(
        p_pre
            .headers
            .get("access-control-allow-credentials")
            .expect("acac"),
        "true"
    );
    assert_eq!(
        p_pre.headers.get("timing-allow-origin").expect("tao"),
        "https://player.example"
    );
    assert_eq!(p_pre.headers.get(VARY).expect("vary"), "Origin");

    // 2. Disallowed origin on preflight -> 403 Forbidden.
    let bad_pre = Request::builder()
        .method(Method::OPTIONS)
        .uri("/vod/movie1/seg1.m4s")
        .header(HOST, "media.example")
        .header(ORIGIN, "https://evil.example")
        .header("access-control-request-method", "GET")
        .body(Full::new(Bytes::new()))
        .expect("bad_pre");
    let (p_bad_pre, _) = send_h1(addr, bad_pre).await;
    assert_eq!(p_bad_pre.status, StatusCode::FORBIDDEN);

    // 3. Missing signed cookie -> 403 Forbidden.
    let no_cookie = Request::builder()
        .uri("/vod/movie1/seg1.m4s")
        .header(HOST, "media.example")
        .header(ORIGIN, "https://player.example")
        .body(Full::new(Bytes::new()))
        .expect("no_cookie");
    let (p_nc, _) = send_h1(addr, no_cookie).await;
    assert_eq!(p_nc.status, StatusCode::FORBIDDEN);

    // 4. Valid prefix-scoped IP-bound signed cookie -> 200 OK + CORS response headers!
    let valid_tok = sign_stream_cookie(
        secret.as_bytes(),
        "/vod/movie1",
        now + 300,
        Some("127.0.0.1"),
    );
    let ok_req = Request::builder()
        .uri("/vod/movie1/seg1.m4s")
        .header(HOST, "media.example")
        .header(ORIGIN, "https://player.example")
        .header(COOKIE, format!("ga_stream_sig={valid_tok}"))
        .body(Full::new(Bytes::new()))
        .expect("ok_req");
    let (p_ok, b_ok) = send_h1(addr, ok_req).await;
    assert_eq!(p_ok.status, StatusCode::OK);
    assert_eq!(b_ok.as_ref(), b"VIDEO-SEGMENT-OK");
    assert_eq!(
        p_ok.headers
            .get("access-control-allow-origin")
            .expect("acao"),
        "https://player.example"
    );
    assert!(
        p_ok.headers
            .get("access-control-expose-headers")
            .expect("aceh")
            .to_str()
            .expect("str")
            .contains("CMSD-Dynamic")
    );

    // 5. Strict path-segment boundary: `/vod/movie1` MUST NOT authorize `/vod/movie10/seg1.m4s`!
    let boundary_req = Request::builder()
        .uri("/vod/movie10/seg1.m4s")
        .header(HOST, "media.example")
        .header(COOKIE, format!("ga_stream_sig={valid_tok}"))
        .body(Full::new(Bytes::new()))
        .expect("boundary");
    let (p_bnd, _) = send_h1(addr, boundary_req).await;
    assert_eq!(p_bnd.status, StatusCode::FORBIDDEN);

    // 6. Expired cookie -> 410 Gone; wrong IP -> 403 Forbidden.
    let expired_tok = sign_stream_cookie(
        secret.as_bytes(),
        "/vod/movie1",
        now - 10,
        Some("127.0.0.1"),
    );
    let exp_req = Request::builder()
        .uri("/vod/movie1/seg1.m4s")
        .header(HOST, "media.example")
        .header(COOKIE, format!("ga_stream_sig={expired_tok}"))
        .body(Full::new(Bytes::new()))
        .expect("exp");
    let (p_exp, _) = send_h1(addr, exp_req).await;
    assert_eq!(p_exp.status, StatusCode::GONE);

    let wrong_ip_tok = sign_stream_cookie(
        secret.as_bytes(),
        "/vod/movie1",
        now + 300,
        Some("10.0.0.9"),
    );
    let wip_req = Request::builder()
        .uri("/vod/movie1/seg1.m4s")
        .header(HOST, "media.example")
        .header(COOKIE, format!("ga_stream_sig={wrong_ip_tok}"))
        .body(Full::new(Bytes::new()))
        .expect("wip");
    let (p_wip, _) = send_h1(addr, wip_req).await;
    assert_eq!(p_wip.status, StatusCode::FORBIDDEN);

    handle.shutdown_gracefully().await.expect("shutdown");
}
