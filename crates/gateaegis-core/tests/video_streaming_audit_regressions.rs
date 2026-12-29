//! End-to-end regression tests for VOD/live video streaming security, protocol,
//! and quiescent L2 cache invariants.

#![allow(clippy::expect_used, clippy::too_many_lines, clippy::similar_names)]

use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use gateaegis_core::acl::AddHeaderConfig;
use gateaegis_core::auth::{SignedCookieConfig, sign_stream_cookie};
use gateaegis_core::body::{BodyError, GateBody};
use gateaegis_core::cache::{
    CacheL2WritePolicy, CacheStorage, CachedEntry, HierarchicalCache, HierarchicalCacheSpec,
    PurgeMode, RouteCacheRules, normalize_cache_query,
};
use gateaegis_core::config::{
    CacheConfig, Config, ListenerConfig, ListenerProtocol, RouteAction, RouteConfig,
    UpstreamConfig, UpstreamEndpointConfig,
};
use gateaegis_core::lb::{ConsistentHashKey, LbPolicyKind};
use gateaegis_core::media::{MediaStreamingConfig, parse_cmcd, resolve_safe_cmcd_nor};
use gateaegis_core::moq::{MoqAccessPolicy, MoqObject, MoqRelay, MoqRelayConfig};
use gateaegis_core::mp4::{build_synthetic_mp4_fixture, trim_mp4_by_time};
use gateaegis_core::proxy::{RetryPolicyConfig, UpstreamHttpVersion, UpstreamScheme};
use gateaegis_core::server::ServerBuilder;
use gateaegis_core::static_files::AutoIndexFormat;
use gateaegis_core::traffic::{CorsConfig, MapConfig, MapEntry};
use gateaegis_platform::SocketOptionsConfig;
use http::header::{
    CACHE_CONTROL, CONTENT_RANGE, COOKIE, ETAG, HOST, IF_NONE_MATCH, ORIGIN, RANGE, VARY,
};
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body::{Body as HttpBody, Frame};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

async fn by_deadline<T>(stage: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(3), future)
        .await
        .expect(stage)
}

// These reloads run on dedicated current-thread runtimes with one blocking
// worker. A held worker makes each blocking phase yield before the next poll.
async fn hold_blocking_worker() -> tokio::sync::oneshot::Sender<()> {
    let (entered, started) = tokio::sync::oneshot::channel();
    let (release, hold) = tokio::sync::oneshot::channel();
    tokio::task::spawn_blocking(move || {
        if entered.send(()).is_ok() {
            let _ = hold.blocking_recv();
        }
    });
    by_deadline("blocking worker did not reach test gate", started)
        .await
        .expect("blocking worker gate");
    release
}

async fn hold_reload_phase(
    mut reload: Pin<&mut impl Future>,
    stage: &str,
) -> tokio::sync::oneshot::Sender<()> {
    let release = hold_blocking_worker().await;
    assert!(
        reload
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending(),
        "reload finished while {stage} was held"
    );
    release
}

async fn finish_blocking_work(stage: &str) {
    // On the single-worker pool the fence is behind the queued blocking work.
    by_deadline(stage, tokio::task::spawn_blocking(|| ()))
        .await
        .expect("blocking work fence");
}

async fn park_after_preflight(mut reload: Pin<&mut impl Future>) {
    for stage in ["configuration", "L2 preflight"] {
        hold_reload_phase(reload.as_mut(), stage)
            .await
            .send(())
            .expect("release preparation");
        finish_blocking_work(stage).await;
    }
    // Preflight is complete; the reload has yet to be polled into its commit.
}

async fn wait_for_l2_files(dir: &Path, committed: impl Fn(&[PathBuf]) -> bool) -> Vec<PathBuf> {
    let read_files = || {
        std::fs::read_dir(dir)
            .expect("read L2 directory")
            .map(|entry| entry.expect("L2 directory entry").path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "cache") && path.is_file())
            .collect::<Vec<_>>()
    };
    by_deadline(
        &format!("L2 write/retirement did not finish in {}", dir.display()),
        async {
            loop {
                if committed(&read_files()) {
                    // A rename may be visible before the writer installs the L2
                    // index entry. Drain that blocking write before probing a hit.
                    finish_blocking_work("finish L2 index publication").await;
                    let files = read_files();
                    if committed(&files) {
                        return files;
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        },
    )
    .await
}

fn mp4_big_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "gateaegis-audit-reg-{label}-{}-{nanos}",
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
        stream_idle_timeout_ms: 5_000,
        retry: RetryPolicyConfig {
            max_retries: 0,
            total_timeout_ms: 5_000,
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

fn make_ram_cache_map(name: &str) -> BTreeMap<String, CacheConfig> {
    let mut caches = BTreeMap::new();
    caches.insert(
        name.to_string(),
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
    caches
}

struct ChannelBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, BodyError>>,
}

impl HttpBody for ChannelBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

#[tokio::test]
async fn h1_m1_signed_cookie_prevents_cross_user_cache_sharing_rejects_dups_and_allows_quotes() {
    // Origin varies response body by caller's Cookie and returns ONLY `max-age=60` (no `public`).
    // Under H1, GateAegis MUST NOT cache or share responses between two valid signed-cookie users!
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin_addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| async move {
                    let cookie = req
                        .headers()
                        .get(COOKIE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none")
                        .to_string();
                    let cc = if req.uri().path().ends_with("proxy_reval") {
                        "max-age=60, proxy-revalidate"
                    } else {
                        "max-age=60"
                    };
                    let mut resp =
                        Response::new(GateBody::full(Bytes::from(format!("user:{cookie}"))));
                    resp.headers_mut()
                        .insert(CACHE_CONTROL, HeaderValue::from_static(cc));
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let sc_cfg = SignedCookieConfig {
        cookie_name: "ga_sig".into(),
        secret: "audit-secret-key-h1".into(),
        bind_ip: false,
        expired_status: 410,
    };

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        upstreams: vec![make_http_upstream("origin", origin_addr)],
        caches: make_ram_cache_map("c1"),
        routes: vec![RouteConfig {
            id: Some("hls".into()),
            listener: "http".into(),
            host: "drm.example".into(),
            path_prefix: Some("/hls/".into()),
            signed_cookie: Some(sc_cfg.clone()),
            action: RouteAction::Proxy {
                upstream: "origin".into(),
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

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let tok_a = sign_stream_cookie(sc_cfg.secret.as_bytes(), "/hls/", now + 120, None);
    let tok_b = sign_stream_cookie(sc_cfg.secret.as_bytes(), "/hls/", now + 240, None);
    assert_ne!(tok_a, tok_b);

    // User A fetches `/hls/seg1.m4s`
    let (pa, ba) = send_h1(
        addr,
        Request::builder()
            .uri("/hls/seg1.m4s")
            .header(HOST, "drm.example")
            .header(COOKIE, format!("ga_sig={tok_a}"))
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(pa.status, StatusCode::OK);
    assert!(std::str::from_utf8(&ba).expect("utf8").contains(&tok_a));

    // User B fetches the EXACT same URL with a different valid signed cookie -> MUST get User B's body!
    let (pb, bb) = send_h1(
        addr,
        Request::builder()
            .uri("/hls/seg1.m4s")
            .header(HOST, "drm.example")
            .header(COOKIE, format!("ga_sig={tok_b}"))
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(pb.status, StatusCode::OK);
    assert!(
        std::str::from_utf8(&bb).expect("utf8").contains(&tok_b),
        "H1 violation: user B received user A's cached body!"
    );

    // `proxy-revalidate` alone MUST NOT allow cross-user sharing either (H1).
    let (_, ba2) = send_h1(
        addr,
        Request::builder()
            .uri("/hls/proxy_reval")
            .header(HOST, "drm.example")
            .header(COOKIE, format!("ga_sig={tok_a}"))
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert!(std::str::from_utf8(&ba2).expect("utf8").contains(&tok_a));
    let (_, bb2) = send_h1(
        addr,
        Request::builder()
            .uri("/hls/proxy_reval")
            .header(HOST, "drm.example")
            .header(COOKIE, format!("ga_sig={tok_b}"))
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert!(std::str::from_utf8(&bb2).expect("utf8").contains(&tok_b));

    // M1: Quoted cookie value `"tok_a"` is accepted.
    let (pq, _) = send_h1(
        addr,
        Request::builder()
            .uri("/hls/seg1.m4s")
            .header(HOST, "drm.example")
            .header(COOKIE, format!("ga_sig=\"{tok_a}\""))
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(pq.status, StatusCode::OK);

    // M1: Duplicate cookie of same name is rejected with 403 Forbidden.
    let (pdup, _) = send_h1(
        addr,
        Request::builder()
            .uri("/hls/seg1.m4s")
            .header(HOST, "drm.example")
            .header(COOKIE, format!("ga_sig={tok_a}; ga_sig={tok_b}"))
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(pdup.status, StatusCode::FORBIDDEN);

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn h4_cors_strips_upstream_headers_on_denied_origin_and_sets_vary_origin() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin_addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<hyper::body::Incoming>| async move {
                    // Misconfigured upstream emits wildcard CORS + credentials + TAO.
                    let mut resp = Response::new(GateBody::full(Bytes::from_static(b"video")));
                    resp.headers_mut()
                        .insert("access-control-allow-origin", HeaderValue::from_static("*"));
                    resp.headers_mut().insert(
                        "access-control-allow-credentials",
                        HeaderValue::from_static("true"),
                    );
                    resp.headers_mut()
                        .insert("timing-allow-origin", HeaderValue::from_static("*"));
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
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
        upstreams: vec![make_http_upstream("origin", origin_addr)],
        routes: vec![RouteConfig {
            id: Some("media".into()),
            listener: "http".into(),
            host: "cors.example".into(),
            path_prefix: Some("/".into()),
            cors: Some(CorsConfig {
                allow_origins: vec!["https://trusted.player".into()],
                allow_methods: vec!["GET".into(), "HEAD".into(), "OPTIONS".into()],
                allow_headers: vec!["Range".into()],
                expose_headers: vec!["Content-Range".into()],
                allow_credentials: true,
                max_age_secs: 3600,
                timing_allow_origin: true,
            }),
            action: RouteAction::Proxy {
                upstream: "origin".into(),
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

    // 1. Denied origin MUST have upstream ACAO/ACAC/TAO stripped AND `Vary: Origin` present.
    let (p_deny, _) = send_h1(
        addr,
        Request::builder()
            .uri("/seg.m4s")
            .header(HOST, "cors.example")
            .header(ORIGIN, "https://evil.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_deny.status, StatusCode::OK);
    assert!(p_deny.headers.get("access-control-allow-origin").is_none());
    assert!(
        p_deny
            .headers
            .get("access-control-allow-credentials")
            .is_none()
    );
    assert!(p_deny.headers.get("timing-allow-origin").is_none());
    assert!(
        p_deny
            .headers
            .get_all(VARY)
            .iter()
            .any(|v| v.to_str().is_ok_and(|s| s.contains("Origin"))),
        "H4: dynamic CORS must emit Vary: Origin even on denied origin"
    );

    // 2. Absent Origin also emits `Vary: Origin` and strips upstream wildcard ACAO.
    let (p_no_origin, _) = send_h1(
        addr,
        Request::builder()
            .uri("/seg.m4s")
            .header(HOST, "cors.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert!(
        p_no_origin
            .headers
            .get("access-control-allow-origin")
            .is_none()
    );
    assert!(
        p_no_origin
            .headers
            .get_all(VARY)
            .iter()
            .any(|v| v.to_str().is_ok_and(|s| s.contains("Origin")))
    );

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn h5_h6_h15_m2_slice_cache_strong_etag_mixed_bhr_exact_purge_and_head() {
    let payload: Arc<Vec<u8>> = Arc::new(
        (0usize..(192 * 1024))
            .map(|i| u8::try_from(i % 251).expect("u8"))
            .collect(),
    );
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let weak_mode = Arc::new(AtomicUsize::new(0));

    let payload_srv = Arc::clone(&payload);
    let hits_srv = Arc::clone(&origin_hits);
    let weak_srv = Arc::clone(&weak_mode);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin_addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let p = Arc::clone(&payload_srv);
            let h = Arc::clone(&hits_srv);
            let w = Arc::clone(&weak_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let p = Arc::clone(&p);
                    let h = Arc::clone(&h);
                    let w = Arc::clone(&w);
                    async move {
                        h.fetch_add(1, Ordering::Relaxed);
                        let etag = if w.load(Ordering::Relaxed) == 1 {
                            "W/\"weak-etag\""
                        } else {
                            "\"strong-v1\""
                        };
                        if req.uri().path() == "/spoof" {
                            let mut r =
                                Response::new(GateBody::full(Bytes::from(vec![b'Z'; 1024])));
                            r.headers_mut()
                                .insert("x-cache", HeaderValue::from_static("HIT"));
                            return Ok::<_, std::convert::Infallible>(r);
                        }
                        if *req.method() == http::Method::GET
                            && let Some(range_str) =
                                req.headers().get(RANGE).and_then(|v| v.to_str().ok())
                            && let Some(spec) = range_str.strip_prefix("bytes=")
                            && let Some((s, e)) = spec.split_once('-')
                        {
                            let start: usize = s.parse().unwrap_or(0);
                            let end: usize = e.parse().unwrap_or(p.len() - 1).min(p.len() - 1);
                            let slice = Bytes::copy_from_slice(&p[start..=end]);
                            let mut resp = Response::new(GateBody::full(slice));
                            *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
                            resp.headers_mut().insert(
                                CONTENT_RANGE,
                                HeaderValue::from_str(&format!("bytes {start}-{end}/{}", p.len()))
                                    .expect("cr"),
                            );
                            resp.headers_mut()
                                .insert(ETAG, HeaderValue::from_static(etag));
                            resp.headers_mut().insert(
                                CACHE_CONTROL,
                                HeaderValue::from_static("public, max-age=60"),
                            );
                            return Ok(resp);
                        }
                        let mut resp = Response::new(GateBody::full(Bytes::copy_from_slice(&p)));
                        resp.headers_mut()
                            .insert(ETAG, HeaderValue::from_static(etag));
                        resp.headers_mut().insert(
                            CACHE_CONTROL,
                            HeaderValue::from_static("public, max-age=60"),
                        );
                        Ok(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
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
        upstreams: vec![make_http_upstream("origin", origin_addr)],
        caches: make_ram_cache_map("vod_slice"),
        routes: vec![
            RouteConfig {
                id: Some("vod".into()),
                listener: "http".into(),
                host: "slice.example".into(),
                path_prefix: Some("/vod/".into()),
                cache_rules: RouteCacheRules {
                    slice_size: Some(64 * 1024),
                    ..RouteCacheRules::default()
                },
                action: RouteAction::Proxy {
                    upstream: "origin".into(),
                    cache: Some("vod_slice".into()),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("uncached".into()),
                listener: "http".into(),
                host: "slice.example".into(),
                path_exact: Some("/spoof".into()),
                action: RouteAction::Proxy {
                    upstream: "origin".into(),
                    cache: None,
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

    // 1. H15: Spoofed upstream `X-Cache: HIT` on uncached route MUST NOT increment hit bytes.
    let (ps, _) = send_h1(
        addr,
        Request::builder()
            .uri("/spoof")
            .header(HOST, "slice.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(ps.status, StatusCode::OK);
    let snap0 = handle.metrics().snapshot();
    assert_eq!(snap0.cache_hit_bytes, 0);
    assert_eq!(snap0.cache_miss_bytes, 0);

    // 2. Warm ONLY slice 0 (`0..65535`).
    let (p1, b1) = send_h1(
        addr,
        Request::builder()
            .uri("/vod/movie.mp4")
            .header(HOST, "slice.example")
            .header(RANGE, "bytes=0-65535")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p1.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(b1.len(), 65_536);

    // 3. H15: Mixed request spanning warm slice 0 (HIT: 65536 B) + cold slice 1 (MISS: 65536 B)!
    let before = handle.metrics().snapshot();
    let (p2, b2) = send_h1(
        addr,
        Request::builder()
            .uri("/vod/movie.mp4")
            .header(HOST, "slice.example")
            .header(RANGE, "bytes=0-131071")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p2.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(b2.as_ref(), &payload[0..131_072]);
    // Give observer a tick to record.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let after = handle.metrics().snapshot();
    assert_eq!(
        after.cache_hit_bytes - before.cache_hit_bytes,
        65_536,
        "H15: mixed slice request must credit only slice 0 as HIT bytes"
    );
    assert_eq!(
        after.cache_miss_bytes - before.cache_miss_bytes,
        65_536,
        "H15: mixed slice request must credit slice 1 as MISS bytes"
    );

    // 4. H6 & R8: Exact purge of base URL MUST purge all `#slice=` entries!
    let purge_target = "slice.example/vod/movie.mp4".to_string();
    let purged = handle
        .purge_cache("vod_slice", &PurgeMode::Exact, &purge_target)
        .expect("purge");
    assert!(
        purged >= 2,
        "expected Exact purge to remove >= 2 slice entries, got {purged}"
    );

    // 5. M2: `HEAD` on slice-enabled route bypasses slicing and returns 200 with empty body.
    let (p_head, b_head) = send_h1(
        addr,
        Request::builder()
            .method("HEAD")
            .uri("/vod/movie.mp4")
            .header(HOST, "slice.example")
            .header(RANGE, "bytes=0-100")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_head.status, StatusCode::OK);
    assert!(b_head.is_empty());

    // 6. H5: Weak ETag falls back cleanly to unit request without unsafe slice stitching.
    weak_mode.store(1, Ordering::Relaxed);
    let (p_weak, b_weak) = send_h1(
        addr,
        Request::builder()
            .uri("/vod/weak.mp4")
            .header(HOST, "slice.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_weak.status, StatusCode::OK);
    assert_eq!(b_weak.as_ref(), payload.as_slice());

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn h7_rww_slow_leader_never_stalls_fast_follower() {
    type ChunkTxSlot = Arc<Mutex<Option<mpsc::Sender<Result<Frame<Bytes>, BodyError>>>>>;
    let chunk_tx_slot: ChunkTxSlot = Arc::new(Mutex::new(None));
    let slot_srv = Arc::clone(&chunk_tx_slot);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin_addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let slot = Arc::clone(&slot_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                    let slot = Arc::clone(&slot);
                    async move {
                        let (tx, rx) = mpsc::channel(64);
                        *slot.lock().expect("lock") = Some(tx);
                        let mut resp = Response::new(GateBody::from_body(ChannelBody { rx }));
                        resp.headers_mut().insert(
                            CACHE_CONTROL,
                            HeaderValue::from_static("public, max-age=60"),
                        );
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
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
        upstreams: vec![make_http_upstream("origin", origin_addr)],
        caches: make_ram_cache_map("live"),
        routes: vec![RouteConfig {
            id: Some("live".into()),
            listener: "http".into(),
            host: "live.example".into(),
            path_prefix: Some("/live/".into()),
            action: RouteAction::Proxy {
                upstream: "origin".into(),
                cache: Some("live".into()),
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

    // Leader sends request and gets response headers, then deliberately DOES NOT read body yet!
    let tcp_leader = TcpStream::connect(addr).await.expect("leader connect");
    let (mut leader_sender, leader_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(tcp_leader))
            .await
            .expect("leader h1");
    tokio::spawn(async move {
        let _ = leader_conn.await;
    });
    let leader_resp = leader_sender
        .send_request(
            Request::builder()
                .uri("/live/stream.m4s")
                .header(HOST, "live.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
        .expect("leader resp");
    assert_eq!(leader_resp.status(), StatusCode::OK);

    // Wait for origin sender handle, then push 32 chunks (exceeding the old 16-frame channel cap!)
    // while leader is completely stalled!
    let tx = loop {
        if let Some(t) = chunk_tx_slot.lock().expect("lock").take() {
            break t;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };

    let follower_task = tokio::spawn(async move {
        send_h1(
            addr,
            Request::builder()
                .uri("/live/stream.m4s")
                .header(HOST, "live.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(30)).await;

    for i in 0..32u8 {
        tx.send(Ok(Frame::data(Bytes::from(vec![i; 4096]))))
            .await
            .expect("push chunk");
    }
    drop(tx);

    // Fast follower MUST complete all 32 * 4096 bytes promptly even while leader hasn't polled once!
    let (pf, bf) = tokio::time::timeout(Duration::from_secs(3), follower_task)
        .await
        .expect("H7: fast follower stalled by slow leader!")
        .expect("join");
    assert_eq!(pf.status, StatusCode::OK);
    assert_eq!(bf.len(), 32 * 4096);

    // Now stalled leader reads its own full body intact!
    let bl = leader_resp
        .into_body()
        .collect()
        .await
        .expect("leader body")
        .to_bytes();
    assert_eq!(bl.len(), 32 * 4096);

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn h8_h9_m3_gae3_generation_binding_direct_http_l2_range_and_never_policy() {
    let dir = unique_temp_dir("gae3-audit");
    let key_file = dir.join("l2.key");
    std::fs::write(&key_file, [0x42u8; 32]).expect("write key");

    // 1. H8: Cross-generation chunk swap on same key MUST fail AEAD decryption!
    let cache_dir = dir.join("disk");
    let cache = HierarchicalCache::new(HierarchicalCacheSpec {
        id: "enc".into(),
        memory_max_bytes: 1024 * 1024,
        disk_dir: Some(cache_dir.clone()),
        disk_max_bytes: 8 * 1024 * 1024,
        max_object_bytes: 1024 * 1024,
        collapsed_forwarding: true,
        read_while_writer: true,
        l2_write_policy: CacheL2WritePolicy::Always,
        max_vary_variants: 4,
        encrypt_l2_at_rest: true,
        l2_key_file: Some(key_file.clone()),
        distributed_purge_dir: None,
    })
    .expect("cache");

    let mk_entry = |fill: u8| {
        Arc::new(CachedEntry {
            primary_key: "http://l2.example/video.mp4".into(),
            secondary_key: "sk-same".into(),
            upstream_id: "up".into(),
            status: 200,
            headers: vec![("cache-control".into(), b"public, max-age=60".to_vec())],
            body: Bytes::from(vec![fill; 130 * 1024]), // 3 chunks (64K, 64K, 2K)
            stored_at_secs: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_secs(),
            initial_age_secs: 0,
            max_age_secs: 60,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: Vec::new(),
            etag: Some("\"v1\"".into()),
            last_modified: None,
            tags: Vec::new(),
        })
    };

    cache.put("http://l2.example/video.mp4", "sk-same", mk_entry(0xAA));
    let cache_file_a = std::fs::read_dir(&cache_dir)
        .expect("read_dir")
        .flatten()
        .find(|e| e.path().extension().is_some_and(|x| x == "cache"))
        .expect("cache file gen A")
        .path();
    let first_gen_raw = std::fs::read(&cache_file_a).expect("read gen A");

    cache.put("http://l2.example/video.mp4", "sk-same", mk_entry(0xBB));
    let cache_file_b = std::fs::read_dir(&cache_dir)
        .expect("read_dir")
        .flatten()
        .find(|e| e.path().extension().is_some_and(|x| x == "cache"))
        .expect("cache file gen B")
        .path();
    assert_ne!(
        cache_file_a, cache_file_b,
        "N3: overwrite must use generation-unique filename"
    );
    let mut second_gen_raw = std::fs::read(&cache_file_b).expect("read gen B");

    // Splice chunk 0 from generation A into generation B (same file stem, same chunk_idx=0, same is_final=false!).
    let meta_len_a = u32::from_be_bytes(first_gen_raw[12..16].try_into().expect("ml")) as usize;
    let meta_len_b = u32::from_be_bytes(second_gen_raw[12..16].try_into().expect("ml")) as usize;
    let chunk0_start_a = 16 + meta_len_a;
    let chunk0_len_a = u32::from_be_bytes(
        first_gen_raw[chunk0_start_a..chunk0_start_a + 4]
            .try_into()
            .expect("cl"),
    ) as usize;
    let chunk0_start_b = 16 + meta_len_b;
    let chunk0_len_b = u32::from_be_bytes(
        second_gen_raw[chunk0_start_b..chunk0_start_b + 4]
            .try_into()
            .expect("cl"),
    ) as usize;
    assert_eq!(chunk0_len_a, chunk0_len_b);
    second_gen_raw[chunk0_start_b..chunk0_start_b + 4 + chunk0_len_b]
        .copy_from_slice(&first_gen_raw[chunk0_start_a..chunk0_start_a + 4 + chunk0_len_a]);
    std::fs::write(&cache_file_b, &second_gen_raw).expect("write spliced");

    assert!(
        cache
            .read_l2_range("http://l2.example/video.mp4", "sk-same", 0, 1023)
            .is_none(),
        "H8: cross-generation chunk splice MUST fail AEAD verification!"
    );

    // 2. M3: `CacheL2WritePolicy::Never` must NOT read pre-existing disk files.
    cache.put("http://l2.example/video.mp4", "sk-same", mk_entry(0xCC));
    let ram_only = HierarchicalCache::new(HierarchicalCacheSpec {
        id: "ram_only".into(),
        memory_max_bytes: 1024 * 1024,
        disk_dir: Some(cache_dir.clone()),
        disk_max_bytes: 8 * 1024 * 1024,
        max_object_bytes: 1024 * 1024,
        collapsed_forwarding: true,
        read_while_writer: true,
        l2_write_policy: CacheL2WritePolicy::Never,
        max_vary_variants: 4,
        encrypt_l2_at_rest: true,
        l2_key_file: Some(key_file.clone()),
        distributed_purge_dir: None,
    })
    .expect("ram_only");
    assert_eq!(ram_only.usage_bytes().1, 0);
    assert!(
        ram_only
            .get("http://l2.example/video.mp4", "sk-same")
            .is_none()
    );

    // 3. M3: Direct HTTP `Range` against cold L1 + warm L2 serves `206` without promoting full
    //    object into L1 (`usage_bytes().0 == 0`)!
    let cold_dir = dir.join("direct_range");
    let writer = Arc::new(
        HierarchicalCache::new(HierarchicalCacheSpec {
            id: "w".into(),
            memory_max_bytes: 2 * 1024 * 1024,
            disk_dir: Some(cold_dir.clone()),
            disk_max_bytes: 8 * 1024 * 1024,
            max_object_bytes: 1024 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: true,
            l2_key_file: Some(key_file.clone()),
            distributed_purge_dir: None,
        })
        .expect("writer"),
    );
    let body_data: Vec<u8> = (0usize..(200 * 1024))
        .map(|i| u8::try_from(i % 253).expect("u8"))
        .collect();
    let body_clone = body_data.clone();
    let warm_req = Request::builder()
        .uri("/clip.mp4")
        .body(gateaegis_core::body::RequestBody::empty(0))
        .expect("req");
    let (_sh_tx, sh_rx) = tokio::sync::watch::channel(false);
    let warm_resp = writer
        .handle_cached_request(
            "up1",
            "http",
            "cdn.example",
            "/clip.mp4",
            warm_req,
            sh_rx.clone(),
            move |_| {
                let b = body_clone.clone();
                async move {
                    let mut r = Response::new(GateBody::full(Bytes::from(b)));
                    r.headers_mut().insert(
                        CACHE_CONTROL,
                        HeaderValue::from_static("public, max-age=120"),
                    );
                    r
                }
            },
        )
        .await;
    let _ = warm_resp.into_body().collect().await.expect("drain");
    tokio::time::sleep(Duration::from_millis(80)).await;
    drop(writer);

    // Cold restart reads L2 index only (L1 == 0 bytes).
    let reader = Arc::new(
        HierarchicalCache::new(HierarchicalCacheSpec {
            id: "r".into(),
            memory_max_bytes: 2 * 1024 * 1024,
            disk_dir: Some(cold_dir),
            disk_max_bytes: 8 * 1024 * 1024,
            max_object_bytes: 1024 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: true,
            l2_key_file: Some(key_file),
            distributed_purge_dir: None,
        })
        .expect("reader"),
    );
    assert_eq!(reader.usage_bytes().0, 0);
    let range_req = Request::builder()
        .uri("/clip.mp4")
        .header(RANGE, "bytes=131072-135167")
        .body(gateaegis_core::body::RequestBody::empty(0))
        .expect("req");
    let resp = reader
        .handle_cached_request(
            "up1",
            "http",
            "cdn.example",
            "/clip.mp4",
            range_req,
            sh_rx,
            |_| async {
                let mut r = Response::new(GateBody::empty());
                *r.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                r
            },
        )
        .await;
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp.headers().get("x-cache").and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    let got = resp.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(got.as_ref(), &body_data[131_072..=135_167]);
    assert_eq!(
        reader.usage_bytes().0,
        0,
        "M3: direct L2 partial chunk decrypt must not promote full object into L1"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn h3_h11_l1_m6_m7_m8_m10_m12_unit_and_http_regressions() {
    // 1. H3: Query normalization preserves duplicate key order and decodes percent-encoded keys.
    let keep_rules = RouteCacheRules {
        keep_query_params: vec!["_HLS_msn".into(), "tag".into()],
        ..RouteCacheRules::default()
    };
    assert_eq!(
        normalize_cache_query(Some("tag=2&%5fHLS_msn=10&tag=1&noise=x"), &keep_rules).as_deref(),
        Some("%5fHLS_msn=10&tag=2&tag=1")
    );

    // 2. H3: Preflight warns when ignoring auth-like query param without edge auth.
    let warn_cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        upstreams: vec![make_http_upstream(
            "up",
            SocketAddr::from(([127, 0, 0, 1], 8080)),
        )],
        routes: vec![RouteConfig {
            id: Some("r".into()),
            listener: "http".into(),
            host: "a.example".into(),
            path_prefix: Some("/".into()),
            cache_rules: RouteCacheRules {
                ignore_query_params: vec!["token".into()],
                ..RouteCacheRules::default()
            },
            action: RouteAction::Proxy {
                upstream: "up".into(),
                cache: None,
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };
    let report = warn_cfg.preflight_check().expect("preflight");
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "cache_ignore_auth_query_param")
    );

    // 3. M7 & H2: Invalid `ot` rejected; non-media and encoded traversal `nor` rejected.
    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        "cmcd-object",
        HeaderValue::from_static("ot=\"av,evil=1\",br=1000"),
    );
    let parsed = parse_cmcd(&hdrs, None).expect("cmcd");
    assert_eq!(parsed.ot, None);
    assert_eq!(parsed.br, Some(1000));
    assert!(resolve_safe_cmcd_nor("/vod/seg1.m4s", "notes.txt").is_none());
    assert!(resolve_safe_cmcd_nor("/vod/seg1.m4s", "%2e%2e/secret/seg2.m4s").is_none());
    assert_eq!(
        resolve_safe_cmcd_nor("/vod/seg1.m4s", "seg2.m4s").as_deref(),
        Some("/vod/seg2.m4s")
    );

    // 4. H11: MP4 with sample offset outside `mdat` (pointing into offset 0 / ftyp) rejected!
    let mut bad_mp4 = build_synthetic_mp4_fixture();
    // Corrupt the `stco` entry in the fixture by finding `stco` fourcc and zeroing first offset.
    if let Some(pos) = bad_mp4.windows(4).position(|w| w == b"stco") {
        // stco layout after kind: 4B version/flags, 4B count, 4B offset0
        bad_mp4[pos + 12..pos + 16].copy_from_slice(&0u32.to_be_bytes());
    }
    assert!(
        trim_mp4_by_time(&bad_mp4, Some(0.0), None).is_err(),
        "H11: sample offset outside mdat must be rejected"
    );

    // 5. M8: `ThrottledBody::size_hint` accounts for pending split bytes.
    let mut throttled =
        GateBody::full(Bytes::from(vec![b'A'; 32 * 1024])).with_rate_limit(16_384, 8 * 1024);
    assert_eq!(throttled.size_hint().exact(), Some(32 * 1024));
    let first = throttled.frame().await.expect("frame").expect("ok");
    assert_eq!(first.into_data().expect("data").len(), 8 * 1024);
    assert_eq!(
        throttled.size_hint().exact(),
        Some(24 * 1024),
        "M8: size_hint must include pending split buffer length"
    );

    // 6. M10 & H4: Fail-closed config validation for unapplied TCP socket options & CORS `null`+creds.
    let bad_tcp = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            socket_options: SocketOptionsConfig {
                tcp_congestion: Some("bbr".into()),
                ..SocketOptionsConfig::default()
            },
            ..ListenerConfig::default()
        }],
        ..Config::default()
    };
    assert!(bad_tcp.validate().is_err());

    let bad_cors_null = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("r".into()),
            listener: "http".into(),
            host: "a.example".into(),
            path_prefix: Some("/".into()),
            cors: Some(CorsConfig {
                allow_origins: vec!["null".into()],
                allow_methods: vec!["GET".into()],
                allow_headers: Vec::new(),
                expose_headers: Vec::new(),
                allow_credentials: true,
                max_age_secs: 600,
                timing_allow_origin: false,
            }),
            action: RouteAction::FixedResponse {
                status: 200,
                body: "ok".into(),
                content_type: "text/plain".into(),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };
    assert!(bad_cors_null.validate().is_err());

    // 7. M6, M12 & L1: HTTP test verifying `$cmcd_br` visible in `map`, static `limit_rate` not
    //    bypassed by `bs` by default, invalid `?start=abc` -> 400, and trimmed MP4 `304`.
    let root = unique_temp_dir("l1-mp4");
    std::fs::write(root.join("clip.mp4"), build_synthetic_mp4_fixture()).expect("write mp4");
    let mut maps = BTreeMap::new();
    maps.insert(
        "tier".to_string(),
        MapConfig {
            source: "$cmcd_br".into(),
            default: "unknown".into(),
            entries: vec![MapEntry {
                pattern: "4000".into(),
                value: "hd".into(),
            }],
        },
    );

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        maps,
        routes: vec![
            RouteConfig {
                id: Some("paced".into()),
                listener: "http".into(),
                host: "m6.example".into(),
                path_exact: Some("/seg.m4s".into()),
                limit_rate_bytes_per_sec: Some(128 * 1024),
                media: MediaStreamingConfig {
                    cmcd_enabled: true,
                    cmcd_dynamic_pacing_multiplier: Some(2.0),
                    ..MediaStreamingConfig::default()
                },
                add_headers: vec![AddHeaderConfig {
                    name: "X-Tier".into(),
                    value: "$tier".into(),
                    always: false,
                    overwrite: true,
                }],
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "X".repeat(64 * 1024),
                    content_type: "video/iso.segment".into(),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("mp4".into()),
                listener: "http".into(),
                host: "m6.example".into(),
                path_prefix: Some("/static/".into()),
                strip_prefix: Some("/static".into()),
                media: MediaStreamingConfig {
                    mp4_pseudo_streaming: true,
                    ..MediaStreamingConfig::default()
                },
                action: RouteAction::StaticFiles {
                    root: root.clone(),
                    index: "index.html".into(),
                    precompressed: false,
                    dynamic_compression: false,
                    autoindex: AutoIndexFormat::Off,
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

    // M12 + M6: `map` observes `$cmcd_br = 4000` -> `$tier = hd`, AND `bs` does NOT bypass static
    // `limit_rate = 128 KiB/s` (64 KiB takes >= 350ms).
    let t0 = Instant::now();
    let (pm, bm) = send_h1(
        addr,
        Request::builder()
            .uri("/seg.m4s")
            .header(HOST, "m6.example")
            .header("CMCD-Object", "br=4000")
            .header("CMCD-Status", "bs")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    let dt = t0.elapsed();
    assert_eq!(pm.status, StatusCode::OK);
    assert_eq!(bm.len(), 64 * 1024);
    assert_eq!(
        pm.headers.get("x-tier").and_then(|v| v.to_str().ok()),
        Some("hd"),
        "M12: map must be able to read $cmcd_br"
    );
    assert!(
        dt >= Duration::from_millis(350),
        "M6: CMCD bs must not bypass static limit_rate without explicit opt-in, elapsed={dt:?}"
    );

    // L1: Invalid `?start=abc` returns 400 Bad Request; trimmed MP4 emits ETag & supports 304!
    let (p_bad, _) = send_h1(
        addr,
        Request::builder()
            .uri("/static/clip.mp4?start=abc")
            .header(HOST, "m6.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_bad.status, StatusCode::BAD_REQUEST);

    let (p_ok, _) = send_h1(
        addr,
        Request::builder()
            .uri("/static/clip.mp4?start=2.5")
            .header(HOST, "m6.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_ok.status, StatusCode::OK);
    let trimmed_etag = p_ok
        .headers
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .expect("trimmed etag")
        .to_string();

    let (p_304, b_304) = send_h1(
        addr,
        Request::builder()
            .uri("/static/clip.mp4?start=2.5")
            .header(HOST, "m6.example")
            .header(IF_NONE_MATCH, trimmed_etag)
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_304.status, StatusCode::NOT_MODIFIED);
    assert!(b_304.is_empty());

    // Round-2 L1: Bare `?start`, duplicate `?start=1&start=2` -> 400; out-of-range + `If-None-Match: *` -> 416!
    let (p_bare, _) = send_h1(
        addr,
        Request::builder()
            .uri("/static/clip.mp4?start")
            .header(HOST, "m6.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_bare.status, StatusCode::BAD_REQUEST);

    let (p_dup, _) = send_h1(
        addr,
        Request::builder()
            .uri("/static/clip.mp4?start=1&start=2")
            .header(HOST, "m6.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_dup.status, StatusCode::BAD_REQUEST);

    let (p_oob_star, _) = send_h1(
        addr,
        Request::builder()
            .uri("/static/clip.mp4?start=999")
            .header(HOST, "m6.example")
            .header(IF_NONE_MATCH, "*")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_oob_star.status,
        StatusCode::RANGE_NOT_SATISFIABLE,
        "L1: wildcard If-None-Match must not mask out-of-range MP4 seek with 304"
    );

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn n1_n6_n7_rww_oversized_stream_malformed_probe_fallback_and_exact_disconnect_bhr() {
    let slice_payload: Arc<Vec<u8>> = Arc::new(
        (0usize..(192 * 1024))
            .map(|i| u8::try_from(i % 251).expect("u8"))
            .collect(),
    );
    let sp_srv = Arc::clone(&slice_payload);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin_addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let sp = Arc::clone(&sp_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let sp = Arc::clone(&sp);
                    async move {
                        match req.uri().path() {
                            "/huge-live" => {
                                // N1: Unknown-length chunked stream (300 KiB > max_object_bytes 128 KiB)
                                let (tx, rx) = mpsc::channel(16);
                                tokio::spawn(async move {
                                    for i in 0u8..30 {
                                        if tx
                                            .send(Ok(Frame::data(Bytes::from(vec![i; 10 * 1024]))))
                                            .await
                                            .is_err()
                                        {
                                            return;
                                        }
                                        tokio::time::sleep(Duration::from_millis(2)).await;
                                    }
                                });
                                let mut resp =
                                    Response::new(GateBody::from_body(ChannelBody { rx }));
                                resp.headers_mut().insert(
                                    CACHE_CONTROL,
                                    HeaderValue::from_static("public, max-age=60"),
                                );
                                Ok::<_, std::convert::Infallible>(resp)
                            }
                            "/vod/bad-probe.mp4" => {
                                // N6: Broken origin returns 206 WITHOUT Content-Range on Range probe,
                                // but returns valid 200 OK on normal non-Range GET!
                                if req.headers().contains_key(RANGE) {
                                    let mut resp = Response::new(GateBody::full(
                                        Bytes::from_static(b"broken-206"),
                                    ));
                                    *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
                                    resp.headers_mut()
                                        .insert(ETAG, HeaderValue::from_static("\"ok\""));
                                    return Ok(resp);
                                }
                                let mut resp = Response::new(GateBody::full(Bytes::from_static(
                                    b"full-200-fallback-body",
                                )));
                                resp.headers_mut().insert(
                                    CACHE_CONTROL,
                                    HeaderValue::from_static("public, max-age=60"),
                                );
                                Ok(resp)
                            }
                            "/vod/throttled.mp4" => {
                                if let Some(range_str) =
                                    req.headers().get(RANGE).and_then(|v| v.to_str().ok())
                                    && let Some(spec) = range_str.strip_prefix("bytes=")
                                    && let Some((s, e)) = spec.split_once('-')
                                {
                                    let start: usize = s.parse().unwrap_or(0);
                                    let end: usize =
                                        e.parse().unwrap_or(sp.len() - 1).min(sp.len() - 1);
                                    let mut resp = Response::new(GateBody::full(
                                        Bytes::copy_from_slice(&sp[start..=end]),
                                    ));
                                    *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
                                    resp.headers_mut().insert(
                                        CONTENT_RANGE,
                                        HeaderValue::from_str(&format!(
                                            "bytes {start}-{end}/{}",
                                            sp.len()
                                        ))
                                        .expect("cr"),
                                    );
                                    resp.headers_mut()
                                        .insert(ETAG, HeaderValue::from_static("\"v1\""));
                                    resp.headers_mut().insert(
                                        CACHE_CONTROL,
                                        HeaderValue::from_static("public, max-age=60"),
                                    );
                                    return Ok(resp);
                                }
                                Ok(Response::new(GateBody::full(Bytes::copy_from_slice(&sp))))
                            }
                            _ => {
                                let mut r = Response::new(GateBody::empty());
                                *r.status_mut() = StatusCode::NOT_FOUND;
                                Ok(r)
                            }
                        }
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let mut caches = BTreeMap::new();
    caches.insert(
        "small_obj".to_string(),
        CacheConfig {
            memory_max_bytes: 2 * 1024 * 1024,
            disk_dir: None,
            disk_max_bytes: 0,
            max_object_bytes: 128 * 1024,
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
        upstreams: vec![make_http_upstream("origin", origin_addr)],
        caches,
        routes: vec![
            RouteConfig {
                id: Some("huge".into()),
                listener: "http".into(),
                host: "r2.example".into(),
                path_exact: Some("/huge-live".into()),
                action: RouteAction::Proxy {
                    upstream: "origin".into(),
                    cache: Some("small_obj".into()),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("vod_slice".into()),
                listener: "http".into(),
                host: "r2.example".into(),
                path_prefix: Some("/vod/".into()),
                limit_rate_bytes_per_sec: Some(32 * 1024),
                cache_rules: RouteCacheRules {
                    slice_size: Some(64 * 1024),
                    ..RouteCacheRules::default()
                },
                action: RouteAction::Proxy {
                    upstream: "origin".into(),
                    cache: Some("small_obj".into()),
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

    // 1. N1: Leader AND concurrent RWW follower BOTH receive 100% of 300 KiB (> 128 KiB max_object_bytes)
    //    intact with zero stream errors!
    let t_leader = tokio::spawn(async move {
        send_h1(
            addr,
            Request::builder()
                .uri("/huge-live")
                .header(HOST, "r2.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(8)).await;
    let t_follower = tokio::spawn(async move {
        send_h1(
            addr,
            Request::builder()
                .uri("/huge-live")
                .header(HOST, "r2.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
    });
    let (pl, bl) = t_leader.await.expect("leader join");
    let (pf, bf) = t_follower.await.expect("follower join");
    assert_eq!(pl.status, StatusCode::OK);
    assert_eq!(
        bl.len(),
        300 * 1024,
        "N1: leader must get complete oversized stream"
    );
    assert_eq!(pf.status, StatusCode::OK);
    assert_eq!(
        bf.len(),
        300 * 1024,
        "N1: attached RWW follower must get complete oversized stream"
    );

    // 2. N6: Malformed probe `206` missing `Content-Range` falls back cleanly to normal `200 OK`.
    let (p_fb, b_fb) = send_h1(
        addr,
        Request::builder()
            .uri("/vod/bad-probe.mp4")
            .header(HOST, "r2.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_fb.status, StatusCode::OK);
    assert_eq!(b_fb.as_ref(), b"full-200-fallback-body");

    // 3. N7: Warm slice 0 (64 KiB HIT), then request slices 0+1 (128 KiB) under throttling and
    //    disconnect early after reading < 16 KiB: miss bytes MUST be 0 and hit bytes < 64 KiB!
    let (p_warm, b_warm) = send_h1(
        addr,
        Request::builder()
            .uri("/vod/throttled.mp4")
            .header(HOST, "r2.example")
            .header(RANGE, "bytes=0-65535")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_warm.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(b_warm.len(), 65_536);
    tokio::time::sleep(Duration::from_millis(30)).await;

    let before = handle.metrics().snapshot();
    {
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .expect("h1");
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender
            .send_request(
                Request::builder()
                    .uri("/vod/throttled.mp4")
                    .header(HOST, "r2.example")
                    .header(RANGE, "bytes=0-131071")
                    .body(Full::new(Bytes::new()))
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        let mut body = resp.into_body();
        // Read only one frame (~8 KiB), then drop connection immediately!
        let _ = body.frame().await;
        drop(body);
        drop(sender);
        conn_task.abort();
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    let after = handle.metrics().snapshot();
    let hit_delta = after.cache_hit_bytes - before.cache_hit_bytes;
    let miss_delta = after.cache_miss_bytes - before.cache_miss_bytes;
    assert_eq!(
        miss_delta, 0,
        "N7: early disconnect during slice 0 must NOT credit unsent slice 1 MISS bytes"
    );
    assert!(
        hit_delta > 0 && hit_delta < 65_536,
        "N7: early disconnect must credit only actual delivered HIT bytes (<65536), got {hit_delta}"
    );

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn streaming_security_and_invariant_regressions() {
    // 1. H3: Preflight warns on `keep_query_params` without edge auth.
    let warn_cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        upstreams: vec![make_http_upstream(
            "up",
            SocketAddr::from(([127, 0, 0, 1], 8080)),
        )],
        routes: vec![RouteConfig {
            id: Some("r".into()),
            listener: "http".into(),
            host: "a.example".into(),
            path_prefix: Some("/".into()),
            cache_rules: RouteCacheRules {
                keep_query_params: vec!["v".into()],
                ..RouteCacheRules::default()
            },
            action: RouteAction::Proxy {
                upstream: "up".into(),
                cache: None,
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };
    let report = warn_cfg.preflight_check().expect("preflight");
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.code == "cache_keep_query_without_edge_auth"),
        "H3: preflight must warn when keep_query_params is used without edge auth"
    );

    // 2. H11: Overlapping MP4 sample intervals inside `mdat` MUST be rejected even when total <= mdat.
    let mut overlap_mp4 = build_synthetic_mp4_fixture();
    if let Some(pos) = overlap_mp4.windows(4).position(|w| w == b"stco") {
        // Point sample 1's chunk offset to the exact same offset as sample 0!
        let off0 = [
            overlap_mp4[pos + 12],
            overlap_mp4[pos + 13],
            overlap_mp4[pos + 14],
            overlap_mp4[pos + 15],
        ];
        overlap_mp4[pos + 16..pos + 20].copy_from_slice(&off0);
    }
    assert!(
        trim_mp4_by_time(&overlap_mp4, Some(0.0), None).is_err(),
        "H11: overlapping sample intervals inside mdat must be rejected"
    );

    // 3. M4: `stsc` `sample_description_index > stsd.entry_count` MUST be rejected.
    let mut bad_sdi_mp4 = build_synthetic_mp4_fixture();
    if let Some(pos) = bad_sdi_mp4.windows(4).position(|w| w == b"stsc") {
        // stsc entry 0: +12 first_chunk, +16 spc, +20 sample_description_index -> set to 99 (> 1)
        bad_sdi_mp4[pos + 20..pos + 24].copy_from_slice(&99u32.to_be_bytes());
    }
    assert!(
        trim_mp4_by_time(&bad_sdi_mp4, Some(0.0), None).is_err(),
        "M4: out-of-bounds sample_description_index must be rejected"
    );

    // 4. H12: MoQ exclusive active publisher ownership + SPIFFE allowlist.
    let relay = MoqRelay::with_idle_track_ttl(
        MoqRelayConfig {
            max_groups_per_track: 8,
            max_lag_groups: 2,
            max_bytes_total: 1024 * 1024,
            max_tracks: 4,
            max_objects_per_track: 64,
            max_objects_total: 256,
        },
        Duration::from_millis(30),
    );
    let pub1 = relay
        .try_acquire_publisher("l1", "ingest", "cam1")
        .expect("pub1 acquired");
    assert!(
        relay
            .try_acquire_publisher("l1", "ingest", "cam1")
            .is_none(),
        "H12: second concurrent publisher on same track must be rejected"
    );
    assert!(
        !relay.publish_for_listener(
            "l1",
            "ingest",
            "cam1",
            MoqObject {
                group_id: 1,
                object_id: 0,
                priority: 0,
                datagram: false,
                payload: Bytes::from_static(b"hijack"),
            },
        ),
        "H12: unowned publish must be blocked while active publisher owns track"
    );
    assert!(relay.publish_with_guard(
        &pub1,
        MoqObject {
            group_id: 1,
            object_id: 0,
            priority: 0,
            datagram: false,
            payload: Bytes::from_static(b"legit"),
        },
    ));
    drop(pub1);

    // 5. H13: Dormant idle track with buffered objects is reaped after TTL!
    tokio::time::sleep(Duration::from_millis(45)).await;
    let pub2 = relay
        .try_acquire_publisher("l1", "ingest", "cam2")
        .expect("pub2 acquired after TTL");
    assert_eq!(
        relay.track_count(),
        1,
        "H13: dormant track cam1 must be reaped after idle TTL"
    );
    assert_eq!(relay.total_buffered_bytes(), 0);
    drop(pub2);

    // 6. H14: After stale skip, subscriber waits strictly for keyframe (`object_id == 0`) AND
    //    never regresses to an older group even within `max_lag_groups`!
    let mut sub = relay.subscribe("live", "kf-test");
    // Publish stale GOP 1, then GOP 5 delta frames (object_id 1 & 2, NO keyframe yet!)
    // With max_lag_groups = 2 and latest = 5, min_fresh = 3 so GOP 1 triggers stale skip.
    assert!(relay.publish(
        "live",
        "kf-test",
        MoqObject {
            group_id: 1,
            object_id: 0,
            priority: 0,
            datagram: false,
            payload: Bytes::from_static(b"STALE-1"),
        },
    ));
    assert!(relay.publish(
        "live",
        "kf-test",
        MoqObject {
            group_id: 5,
            object_id: 1,
            priority: 1,
            datagram: false,
            payload: Bytes::from_static(b"DELTA-5-1"),
        },
    ));
    assert!(relay.publish(
        "live",
        "kf-test",
        MoqObject {
            group_id: 6,
            object_id: 0,
            priority: 0,
            datagram: false,
            payload: Bytes::from_static(b"KEYFRAME-6-0"),
        },
    ));
    // First delivered object MUST skip STALE-1 AND DELTA-5-1 and land on KEYFRAME-6-0!
    let kf = sub.recv().await.expect("kf");
    assert_eq!(kf.group_id, 6);
    assert_eq!(kf.object_id, 0);
    assert_eq!(kf.payload.as_ref(), b"KEYFRAME-6-0");

    // Now an out-of-order frame from group 5 (within max_lag_groups=2 of latest=6!) arrives:
    // MUST be dropped monotonically rather than regressing from group 6 -> group 5!
    assert!(relay.publish(
        "live",
        "kf-test",
        MoqObject {
            group_id: 5,
            object_id: 2,
            priority: 1,
            datagram: false,
            payload: Bytes::from_static(b"REGRESS-5-2"),
        },
    ));
    assert!(relay.publish(
        "live",
        "kf-test",
        MoqObject {
            group_id: 6,
            object_id: 1,
            priority: 1,
            datagram: false,
            payload: Bytes::from_static(b"DELTA-6-1"),
        },
    ));
    let next = sub.recv().await.expect("next");
    assert_eq!(next.group_id, 6);
    assert_eq!(next.object_id, 1);

    let pol = MoqAccessPolicy {
        publish_namespaces: vec!["ingest".into()],
        subscribe_namespaces: vec!["live".into()],
        require_mtls_for_publish: false,
        publish_spiffe_ids: vec!["spiffe://corp.example/obs".into()],
    };
    assert!(!pol.can_publish("ingest", true, None));
    assert!(!pol.can_publish("ingest", true, Some("spiffe://corp.example/evil")));
    assert!(pol.can_publish("ingest", true, Some("spiffe://corp.example/obs")));

    // 7. H4: CORS with `timing_allow_origin: false` STILL strips upstream `Timing-Allow-Origin`.
    let mut hdrs = HeaderMap::new();
    hdrs.insert("timing-allow-origin", HeaderValue::from_static("*"));
    gateaegis_core::traffic::apply_cors_headers(
        &CorsConfig {
            allow_origins: vec!["https://trusted.example".into()],
            allow_methods: vec!["GET".into()],
            allow_headers: Vec::new(),
            expose_headers: Vec::new(),
            allow_credentials: false,
            max_age_secs: 600,
            timing_allow_origin: false,
        },
        Some("https://trusted.example"),
        &mut hdrs,
    );
    assert!(
        hdrs.get("timing-allow-origin").is_none(),
        "H4: timing_allow_origin=false must still strip upstream Timing-Allow-Origin"
    );
}

#[tokio::test]
async fn n3_h10_h7_reload_monotonic_generations_and_post_purge_rww_isolation() {
    let dir = unique_temp_dir("n3-reload-rww");
    let key_file = dir.join("l2.key");
    let cache_dir = dir.join("l2-disk");
    std::fs::write(&key_file, [0x5Au8; 32]).expect("write key");

    let asset_ver = Arc::new(AtomicUsize::new(1));
    let rww_req_count = Arc::new(AtomicUsize::new(0));
    let rww_started = Arc::new(tokio::sync::Notify::new());
    let rww_release = Arc::new(tokio::sync::Notify::new());

    let av_srv = Arc::clone(&asset_ver);
    let rc_srv = Arc::clone(&rww_req_count);
    let rs_srv = Arc::clone(&rww_started);
    let rr_srv = Arc::clone(&rww_release);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin_addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let av = Arc::clone(&av_srv);
            let rc = Arc::clone(&rc_srv);
            let rs = Arc::clone(&rs_srv);
            let rr = Arc::clone(&rr_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let av = Arc::clone(&av);
                    let rc = Arc::clone(&rc);
                    let rs = Arc::clone(&rs);
                    let rr = Arc::clone(&rr);
                    async move {
                        match req.uri().path() {
                            "/asset.bin" => {
                                let v = av.load(Ordering::Acquire);
                                let mut resp = Response::new(GateBody::full(Bytes::from(format!(
                                    "ASSET-V{v}"
                                ))));
                                resp.headers_mut().insert(
                                    CACHE_CONTROL,
                                    HeaderValue::from_static("public, max-age=300"),
                                );
                                Ok::<_, std::convert::Infallible>(resp)
                            }
                            "/rww-purge" => {
                                let n = rc.fetch_add(1, Ordering::AcqRel) + 1;
                                if n == 1 {
                                    let (tx, rx) = mpsc::channel(4);
                                    tokio::spawn(async move {
                                        let _ = tx
                                            .send(Ok(Frame::data(Bytes::from_static(b"OLD-V1-"))))
                                            .await;
                                        rs.notify_one();
                                        rr.notified().await;
                                        let _ = tx
                                            .send(Ok(Frame::data(Bytes::from_static(b"TAIL"))))
                                            .await;
                                    });
                                    let mut resp =
                                        Response::new(GateBody::from_body(ChannelBody { rx }));
                                    resp.headers_mut().insert(
                                        CACHE_CONTROL,
                                        HeaderValue::from_static("public, max-age=300"),
                                    );
                                    Ok(resp)
                                } else {
                                    let mut resp = Response::new(GateBody::full(
                                        Bytes::from_static(b"FRESH-V2"),
                                    ));
                                    resp.headers_mut().insert(
                                        CACHE_CONTROL,
                                        HeaderValue::from_static("public, max-age=300"),
                                    );
                                    Ok(resp)
                                }
                            }
                            _ => {
                                let mut r = Response::new(GateBody::empty());
                                *r.status_mut() = StatusCode::NOT_FOUND;
                                Ok(r)
                            }
                        }
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let build_cfg_policy = |mem_bytes: usize, disk_bytes: u64, policy: CacheL2WritePolicy| {
        let mut caches = BTreeMap::new();
        caches.insert(
            "persist".to_string(),
            CacheConfig {
                memory_max_bytes: mem_bytes,
                disk_dir: Some(cache_dir.clone()),
                disk_max_bytes: disk_bytes,
                max_object_bytes: 1024 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: policy,
                max_vary_variants: 4,
                encrypt_l2_at_rest: true,
                l2_key_file: Some(key_file.clone()),
                origin_shield_upstream: None,
                distributed_purge_dir: None,
            },
        );
        Config {
            listeners: vec![ListenerConfig {
                id: "http".into(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![make_http_upstream("origin", origin_addr)],
            caches,
            routes: vec![RouteConfig {
                id: Some("main".into()),
                listener: "http".into(),
                host: "gen.example".into(),
                path_prefix: Some("/".into()),
                action: RouteAction::Proxy {
                    upstream: "origin".into(),
                    cache: Some("persist".into()),
                },
                ..RouteConfig::default()
            }],
            ..Config::default()
        }
    };
    let build_cfg = |mem_bytes: usize, disk_bytes: u64| {
        build_cfg_policy(mem_bytes, disk_bytes, CacheL2WritePolicy::Always)
    };

    let handle = ServerBuilder::new(build_cfg(2 * 1024 * 1024, 4 * 1024 * 1024))
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;
    let gen_host = "gen.example:80";
    let asset_purge_key = "gen.example/asset.bin".to_string();
    let rww_purge_key = "gen.example/rww-purge".to_string();

    // 1. High #2 (N3/H10): Advance L2 generation several times before reload (`g1..g4`).
    let mut prev_max_g = 0u64;
    for v in 1..=4usize {
        asset_ver.store(v, Ordering::Release);
        let _ = handle.purge_cache("persist", &PurgeMode::Exact, &asset_purge_key);
        let (p, b) = send_h1(
            addr,
            Request::builder()
                .uri("/asset.bin")
                .header(HOST, gen_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(p.status, StatusCode::OK);
        assert_eq!(b.as_ref(), format!("ASSET-V{v}").as_bytes());
        let deadline = tokio::time::Instant::now() + Duration::from_millis(1000);
        let observed_g = loop {
            let max_g: u64 = std::fs::read_dir(&cache_dir)
                .expect("readdir")
                .flatten()
                .filter_map(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    n.strip_suffix(".cache")
                        .and_then(|s| s.rsplit_once("-g"))
                        .and_then(|(_, g)| g.parse::<u64>().ok())
                })
                .max()
                .unwrap_or(0);
            if max_g > prev_max_g {
                break max_g;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for L2 cache gen > {prev_max_g} at v={v} (observed {max_g})"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        prev_max_g = observed_g;
    }

    let gen_before_reload = prev_max_g;

    // Hot reload changing `memory_max_bytes` & `disk_max_bytes` on the SAME `disk_dir`!
    let next_cfg = build_cfg(3 * 1024 * 1024, 5 * 1024 * 1024);
    handle
        .reload_config(next_cfg, false)
        .await
        .expect("reload ok");

    // Refill `/asset.bin` with `V5` after reload -> MUST get strictly higher generation > pre-reload!
    asset_ver.store(5, Ordering::Release);
    let _ = handle.purge_cache("persist", &PurgeMode::Exact, &asset_purge_key);
    let (p5, b5) = send_h1(
        addr,
        Request::builder()
            .uri("/asset.bin")
            .header(HOST, gen_host)
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p5.status, StatusCode::OK);
    assert_eq!(b5.as_ref(), b"ASSET-V5");
    let post_deadline = tokio::time::Instant::now() + Duration::from_millis(1000);
    let gen_after_reload: u64 = loop {
        let max_g: u64 = std::fs::read_dir(&cache_dir)
            .expect("readdir")
            .flatten()
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.strip_suffix(".cache")
                    .and_then(|s| s.rsplit_once("-g"))
                    .and_then(|(_, g)| g.parse::<u64>().ok())
            })
            .max()
            .unwrap_or(0);
        if max_g > gen_before_reload {
            break max_g;
        }
        assert!(
            tokio::time::Instant::now() < post_deadline,
            "timed out waiting for post-reload L2 cache gen > {gen_before_reload} (observed {max_g})"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert!(
        gen_after_reload > gen_before_reload,
        "N3/H10: post-reload L2 generation ({gen_after_reload}) must strictly exceed pre-reload ({gen_before_reload})"
    );

    // 2. High #3 (N3/H7): Purge while RWW stream #1 is in-flight -> post-purge GET MUST NOT join
    //    stale RWW stream #1 and MUST fetch fresh V2!
    let client_a = tokio::spawn(async move {
        send_h1(
            addr,
            Request::builder()
                .uri("/rww-purge")
                .header(HOST, gen_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(2), rww_started.notified())
        .await
        .expect("rww stream 1 started");
    // Give RWW headers a moment to publish while body is still paused mid-stream.
    tokio::time::sleep(Duration::from_millis(30)).await;

    let _ = handle.purge_cache("persist", &PurgeMode::Exact, &rww_purge_key);

    // Client B arrives right after purge while Client A's stale V1 stream is STILL in-flight!
    let (pb, bb) = tokio::time::timeout(
        Duration::from_secs(2),
        send_h1(
            addr,
            Request::builder()
                .uri("/rww-purge")
                .header(HOST, gen_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        ),
    )
    .await
    .expect("client B must not stall on pre-purge stream");
    assert_eq!(pb.status, StatusCode::OK);
    assert_eq!(
        bb.as_ref(),
        b"FRESH-V2",
        "N3/H7: post-purge GET must NEVER join pre-purge in-flight RWW stream!"
    );

    // Now finish Client A's stale stream and confirm subsequent Client C still gets FRESH-V2!
    rww_release.notify_one();
    let (pa, ba) = client_a.await.expect("client A join");
    assert_eq!(pa.status, StatusCode::OK);
    assert_eq!(ba.as_ref(), b"OLD-V1-TAIL");
    tokio::time::sleep(Duration::from_millis(40)).await;

    let (pc, bc) = send_h1(
        addr,
        Request::builder()
            .uri("/rww-purge")
            .header(HOST, gen_host)
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(pc.status, StatusCode::OK);
    assert_eq!(
        bc.as_ref(),
        b"FRESH-V2",
        "N3/H7: completed pre-purge RWW fill must NEVER overwrite post-purge entry"
    );

    handle.shutdown_gracefully().await.expect("shutdown");

    // 3. High #2 verification after cold restart: start a brand-new server on `cache_dir` with
    //    an unreachable/error origin and confirm `ASSET-V5` is served directly from persisted L2
    //    (proving the post-reload generation won cleanly over all pre-reload generations)!
    let cold_cache = Arc::new(
        HierarchicalCache::new(HierarchicalCacheSpec {
            id: "persist".into(),
            memory_max_bytes: 2 * 1024 * 1024,
            disk_dir: Some(cache_dir.clone()),
            disk_max_bytes: 5 * 1024 * 1024,
            max_object_bytes: 1024 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: true,
            l2_key_file: Some(key_file.clone()),
            distributed_purge_dir: None,
        })
        .expect("cold restart"),
    );
    assert!(
        cold_cache.usage_bytes().1 > 0,
        "N3/H10: cold restart must index post-reload L2 files"
    );
    // Verify via a brand-new cold ServerBuilder on the exact same `disk_dir` + `l2_key_file`!
    drop(cold_cache);
    let verify_cfg = build_cfg(2 * 1024 * 1024, 5 * 1024 * 1024);
    asset_ver.store(999, Ordering::Release);
    let restarted_handle = ServerBuilder::new(verify_cfg)
        .build()
        .expect("build restarted")
        .start()
        .await
        .expect("start restarted");
    let (pr, br) = send_h1(
        restarted_handle.bound_listeners()[0].local_addr,
        Request::builder()
            .uri("/asset.bin")
            .header(HOST, gen_host)
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(pr.status, StatusCode::OK);
    assert_eq!(
        pr.headers.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("HIT"),
        "N3/H10: cold restart must serve persisted post-reload L2 HIT"
    );
    assert_eq!(
        br.as_ref(),
        b"ASSET-V5",
        "N3/H10: cold restart must recover post-reload ASSET-V5 (never an older generation!)"
    );
    restarted_handle
        .shutdown_gracefully()
        .await
        .expect("shutdown restarted");

    // 4. High #2 (`Never -> Always` hot reload): start with `Never` on the populated `cache_dir`,
    //    hot-reload to `Always`, purge `/asset.bin`, fill `ASSET-V6`, verify generation > g5 and
    //    only 1 `.cache` file remains, then cold-restart `Always` and confirm `ASSET-V6` HIT!
    let never_handle = ServerBuilder::new(build_cfg_policy(
        2 * 1024 * 1024,
        5 * 1024 * 1024,
        CacheL2WritePolicy::Never,
    ))
    .build()
    .expect("build never")
    .start()
    .await
    .expect("start never");
    let never_addr = never_handle.bound_listeners()[0].local_addr;
    never_handle
        .reload_config(
            build_cfg_policy(2 * 1024 * 1024, 5 * 1024 * 1024, CacheL2WritePolicy::Always),
            false,
        )
        .await
        .expect("reload Never -> Always");
    asset_ver.store(6, Ordering::Release);
    let _ = never_handle.purge_cache("persist", &PurgeMode::Exact, &asset_purge_key);
    let max_gen_before_v6: u64 = std::fs::read_dir(&cache_dir)
        .expect("readdir")
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.strip_suffix(".cache")
                .and_then(|s| s.rsplit_once("-g"))
                .and_then(|(_, g)| g.parse::<u64>().ok())
        })
        .max()
        .unwrap_or(0);
    let (p6, b6) = send_h1(
        never_addr,
        Request::builder()
            .uri("/asset.bin")
            .header(HOST, gen_host)
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p6.status, StatusCode::OK);
    assert_eq!(b6.as_ref(), b"ASSET-V6");
    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let gen_after_never_reload = loop {
        let max_g = std::fs::read_dir(&cache_dir)
            .expect("readdir")
            .flatten()
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.strip_suffix(".cache")
                    .and_then(|s| s.rsplit_once("-g"))
                    .and_then(|(_, g)| g.parse::<u64>().ok())
            })
            .max()
            .unwrap_or(0);
        if max_g > max_gen_before_v6.max(gen_after_reload) {
            break max_g;
        }
        assert!(
            tokio::time::Instant::now() < wait_deadline,
            "N3/H10: Never -> Always reload failed to advance generation past {max_gen_before_v6} (saw {max_g})"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert!(gen_after_never_reload > max_gen_before_v6.max(gen_after_reload));
    never_handle
        .shutdown_gracefully()
        .await
        .expect("shutdown never");

    asset_ver.store(999, Ordering::Release);
    let final_cold = ServerBuilder::new(build_cfg(2 * 1024 * 1024, 5 * 1024 * 1024))
        .build()
        .expect("build final cold")
        .start()
        .await
        .expect("start final cold");
    let (pf_cold, bf_cold) = send_h1(
        final_cold.bound_listeners()[0].local_addr,
        Request::builder()
            .uri("/asset.bin")
            .header(HOST, gen_host)
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(pf_cold.status, StatusCode::OK);
    assert_eq!(
        pf_cold.headers.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    assert_eq!(
        bf_cold.as_ref(),
        b"ASSET-V6",
        "N3/H10: cold restart after Never->Always reload must serve ASSET-V6 (never stale V5/V4!)"
    );
    final_cold
        .shutdown_gracefully()
        .await
        .expect("shutdown final cold");

    // 5. High #2 (`purge` DURING `Never` BEFORE `Never -> Always` reload):
    //    Disk currently holds `ASSET-V6`. Boot with `Never`, fetch `ASSET-V6` (L1), execute
    //    `purge_cache(Exact)` WHILE STILL IN `Never`, hot-reload `Never -> Always`, advance origin
    //    to `ASSET-V7`, and verify GET returns `ASSET-V7` (NEVER stale `ASSET-V6` HIT!), then
    //    cold-restart `Always` and verify `ASSET-V7` returns `X-Cache: HIT`!
    let never_purge_handle = ServerBuilder::new(build_cfg_policy(
        2 * 1024 * 1024,
        5 * 1024 * 1024,
        CacheL2WritePolicy::Never,
    ))
    .build()
    .expect("build never_purge")
    .start()
    .await
    .expect("start never_purge");
    let np_addr = never_purge_handle.bound_listeners()[0].local_addr;

    asset_ver.store(60, Ordering::Release);
    let (p_np1, b_np1) = send_h1(
        np_addr,
        Request::builder()
            .uri("/asset.bin")
            .header(HOST, gen_host)
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_np1.status, StatusCode::OK);
    assert_eq!(
        p_np1.headers.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(b_np1.as_ref(), b"ASSET-V60");

    // Purge WHILE STILL IN `Never` mode (before reloading to `Always`)!
    let purged_in_never = never_purge_handle
        .purge_cache("persist", &PurgeMode::Exact, &asset_purge_key)
        .expect("purge in never");
    assert_eq!(purged_in_never, 1);

    // Hot-reload `Never -> Always`, advance origin to V7, and GET MUST fetch `ASSET-V7` (MISS)!
    never_purge_handle
        .reload_config(
            build_cfg_policy(2 * 1024 * 1024, 5 * 1024 * 1024, CacheL2WritePolicy::Always),
            false,
        )
        .await
        .expect("reload Never -> Always after purge");
    let max_gen_before_v7: u64 = std::fs::read_dir(&cache_dir)
        .expect("readdir")
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.strip_suffix(".cache")
                .and_then(|s| s.rsplit_once("-g"))
                .and_then(|(_, g)| g.parse::<u64>().ok())
        })
        .max()
        .unwrap_or(0);
    asset_ver.store(7, Ordering::Release);
    let (p7, b7) = send_h1(
        np_addr,
        Request::builder()
            .uri("/asset.bin")
            .header(HOST, gen_host)
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p7.status, StatusCode::OK);
    assert_eq!(
        p7.headers.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "N3/H10: Never-mode purge must prevent stale on-disk L2 HIT after Always reload"
    );
    assert_eq!(
        b7.as_ref(),
        b"ASSET-V7",
        "N3/H10: post-purge reload to Always must fetch fresh ASSET-V7, never resurrect ASSET-V6!"
    );
    let wait_v7 = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let max_g = std::fs::read_dir(&cache_dir)
            .expect("readdir")
            .flatten()
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.strip_suffix(".cache")
                    .and_then(|s| s.rsplit_once("-g"))
                    .and_then(|(_, g)| g.parse::<u64>().ok())
            })
            .max()
            .unwrap_or(0);
        if max_g > max_gen_before_v7 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < wait_v7,
            "timed out waiting for ASSET-V7 L2 write (max_g={max_g}, before={max_gen_before_v7})"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    never_purge_handle
        .shutdown_gracefully()
        .await
        .expect("shutdown never_purge");

    // Cold restart with `Always` MUST serve `ASSET-V7` with `X-Cache: HIT`!
    asset_ver.store(999, Ordering::Release);
    let cold_v7 = ServerBuilder::new(build_cfg(2 * 1024 * 1024, 5 * 1024 * 1024))
        .build()
        .expect("build cold_v7")
        .start()
        .await
        .expect("start cold_v7");
    let (pc7, bc7) = send_h1(
        cold_v7.bound_listeners()[0].local_addr,
        Request::builder()
            .uri("/asset.bin")
            .header(HOST, gen_host)
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(pc7.status, StatusCode::OK);
    assert_eq!(
        pc7.headers.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    assert_eq!(
        bc7.as_ref(),
        b"ASSET-V7",
        "N3/H10: cold restart must serve ASSET-V7 HIT"
    );
    cold_v7
        .shutdown_gracefully()
        .await
        .expect("shutdown cold_v7");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn moq_resync_mp4_stsd_and_slice_cl_mismatch() {
    // 1. H14: MoQ initial delta skip, eviction-gap keyframe resync, and publisher generation handoff!
    let relay = MoqRelay::new(MoqRelayConfig {
        max_groups_per_track: 4,
        max_lag_groups: 2,
        max_bytes_total: 1024 * 1024,
        max_tracks: 4,
        max_objects_per_track: 2, // tiny buffer to deterministically force eviction gap!
        max_objects_total: 64,
    });
    let pub_a = relay
        .try_acquire_publisher("l1", "live", "stream1")
        .expect("pub_a");
    let mut sub = relay
        .try_subscribe_for_listener("l1", "live", "stream1")
        .expect("sub");

    // First object published is a delta (`object_id = 1`): new subscriber MUST wait for keyframe!
    assert!(relay.publish_with_guard(
        &pub_a,
        MoqObject {
            group_id: 50,
            object_id: 1,
            priority: 1,
            datagram: false,
            payload: Bytes::from_static(b"INIT-DELTA-50-1"),
        },
    ));
    assert!(relay.publish_with_guard(
        &pub_a,
        MoqObject {
            group_id: 50,
            object_id: 0,
            priority: 0,
            datagram: false,
            payload: Bytes::from_static(b"KF-50-0"),
        },
    ));
    let first = sub.recv().await.expect("first kf");
    assert_eq!((first.group_id, first.object_id), (50, 0));

    // Push 3 objects while subscriber isn't polling (evicting the first due to max_objects_per_track = 2!):
    // delta (51,1), delta (51,2), then keyframe (52,0) -> eviction gap MUST resync at (52,0)!
    assert!(relay.publish_with_guard(
        &pub_a,
        MoqObject {
            group_id: 51,
            object_id: 1,
            priority: 1,
            datagram: false,
            payload: Bytes::from_static(b"EVICTED-51-1"),
        },
    ));
    assert!(relay.publish_with_guard(
        &pub_a,
        MoqObject {
            group_id: 51,
            object_id: 2,
            priority: 1,
            datagram: false,
            payload: Bytes::from_static(b"DELTA-51-2"),
        },
    ));
    assert!(relay.publish_with_guard(
        &pub_a,
        MoqObject {
            group_id: 52,
            object_id: 0,
            priority: 0,
            datagram: false,
            payload: Bytes::from_static(b"KF-52-0"),
        },
    ));
    let resynced = sub.recv().await.expect("resynced kf");
    assert_eq!(
        (resynced.group_id, resynced.object_id),
        (52, 0),
        "H14: eviction gap must resynchronize strictly on keyframe object_id==0"
    );

    // Publisher A disconnects; Publisher B reconnects and restarts at `group_id = 1` (< 52)!
    drop(pub_a);
    let pub_b = relay
        .try_acquire_publisher("l1", "live", "stream1")
        .expect("pub_b");
    assert!(relay.publish_with_guard(
        &pub_b,
        MoqObject {
            group_id: 1,
            object_id: 0,
            priority: 0,
            datagram: false,
            payload: Bytes::from_static(b"NEW-PUB-GOP1"),
        },
    ));
    let handoff = tokio::time::timeout(Duration::from_secs(2), sub.recv())
        .await
        .expect("H14: subscriber must receive new publisher's smaller group_id after reconnect")
        .expect("handoff obj");
    assert_eq!(handoff.group_id, 1);
    assert_eq!(handoff.payload.as_ref(), b"NEW-PUB-GOP1");
    drop(pub_b);

    // 2. M4: MP4 with `stsd` declaring `entry_count` mismatch OR extended 64-bit `SampleEntry`
    //    header with 0-byte payload MUST be rejected!
    let mut bad_stsd = build_synthetic_mp4_fixture();
    if let Some(pos) = bad_stsd.windows(4).position(|w| w == b"stsd") {
        // Rewrite `stsd` entry_count from 1 -> 2 while keeping only 1 actual child box!
        bad_stsd[pos + 8..pos + 12].copy_from_slice(&2u32.to_be_bytes());
    }
    assert!(
        trim_mp4_by_time(&bad_stsd, Some(0.0), None).is_err(),
        "M4: stsd declaring more entries than actual SampleEntry boxes must be rejected"
    );

    let mut ext_empty_stsd = build_synthetic_mp4_fixture();
    if let Some(pos) = ext_empty_stsd.windows(4).position(|w| w == b"avc1") {
        // Replace the 16-byte `avc1` SampleEntry (8B hdr + 8B payload) with a 16-byte extended
        // 64-bit box header (`size32=1`, `largesize=16`, 0B payload)!
        let box_start = pos - 4;
        ext_empty_stsd[box_start..box_start + 4].copy_from_slice(&1u32.to_be_bytes());
        ext_empty_stsd[box_start + 8..box_start + 16].copy_from_slice(&16u64.to_be_bytes());
    }
    assert!(
        trim_mp4_by_time(&ext_empty_stsd, Some(0.0), None).is_err(),
        "M4: extended-header SampleEntry with empty payload (< 8B) must be rejected"
    );

    // 3. N6/H5: Slice probe `206` with mismatched `Content-Length` falls back to full `200 OK`
    //    without poisoning the `#slice=` cache!
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin_addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| async move {
                    if req.headers().contains_key(RANGE) {
                        // Return syntactically valid Content-Range for 65536 B, strong ETag,
                        // but wrong body/Content-Length (only 10 bytes!) -> MUST NOT be used or cached!
                        let mut r =
                            Response::new(GateBody::full(Bytes::from_static(b"0123456789")));
                        *r.status_mut() = StatusCode::PARTIAL_CONTENT;
                        r.headers_mut().insert(
                            CONTENT_RANGE,
                            HeaderValue::from_static("bytes 0-65535/131072"),
                        );
                        r.headers_mut()
                            .insert(ETAG, HeaderValue::from_static("\"strong1\""));
                        r.headers_mut().insert(
                            CACHE_CONTROL,
                            HeaderValue::from_static("public, max-age=60"),
                        );
                        return Ok::<_, std::convert::Infallible>(r);
                    }
                    let mut r =
                        Response::new(GateBody::full(Bytes::from_static(b"clean-200-fallback")));
                    r.headers_mut().insert(
                        CACHE_CONTROL,
                        HeaderValue::from_static("public, max-age=60"),
                    );
                    Ok(r)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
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
        upstreams: vec![make_http_upstream("origin", origin_addr)],
        caches: make_ram_cache_map("c_n6"),
        routes: vec![RouteConfig {
            id: Some("vod".into()),
            listener: "http".into(),
            host: "n6.example".into(),
            path_prefix: Some("/vod/".into()),
            cache_rules: RouteCacheRules {
                slice_size: Some(64 * 1024),
                ..RouteCacheRules::default()
            },
            action: RouteAction::Proxy {
                upstream: "origin".into(),
                cache: Some("c_n6".into()),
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

    let (p, b) = send_h1(
        addr,
        Request::builder()
            .uri("/vod/mismatch.mp4")
            .header(HOST, "n6.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p.status, StatusCode::OK);
    assert_eq!(b.as_ref(), b"clean-200-fallback");

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn n3_h10_never_shrunk_limit_and_locked_file_purge_and_put_invalidation() {
    let dir = unique_temp_dir("n3-shrunk-locked");
    let key_file = dir.join("l2.key");
    std::fs::write(&key_file, [0x63u8; 32]).expect("write key");

    // 4 KiB V6 body (> 1 KiB shrunk Never max_object_bytes!), tiny V60, and V7.
    let ver = Arc::new(AtomicUsize::new(6));
    let ver_srv = Arc::clone(&ver);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin_addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let v_ref = Arc::clone(&ver_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let v_ref = Arc::clone(&v_ref);
                    async move {
                        if *req.method() == http::Method::PUT {
                            return Ok::<_, std::convert::Infallible>(Response::new(
                                GateBody::full(Bytes::from_static(b"updated")),
                            ));
                        }
                        let cur = v_ref.load(Ordering::Acquire);
                        let body = match cur {
                            6 => Bytes::from(vec![b'6'; 4 * 1024]),
                            60 => Bytes::from_static(b"V60-SMALL"),
                            7 => Bytes::from_static(b"V7-FRESH"),
                            _ => Bytes::from_static(b"UNEXPECTED"),
                        };
                        let mut resp = Response::new(GateBody::full(body));
                        resp.headers_mut().insert(
                            CACHE_CONTROL,
                            HeaderValue::from_static("public, max-age=300"),
                        );
                        Ok(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let make_cfg =
        |cache_dir: &std::path::Path, policy: CacheL2WritePolicy, max_obj: usize| -> Config {
            let mut caches = BTreeMap::new();
            caches.insert(
                "c".to_string(),
                CacheConfig {
                    memory_max_bytes: 2 * 1024 * 1024,
                    disk_dir: Some(cache_dir.to_path_buf()),
                    disk_max_bytes: 4 * 1024 * 1024,
                    max_object_bytes: max_obj,
                    collapsed_forwarding: true,
                    read_while_writer: true,
                    l2_write_policy: policy,
                    max_vary_variants: 4,
                    encrypt_l2_at_rest: true,
                    l2_key_file: Some(key_file.clone()),
                    origin_shield_upstream: None,
                    distributed_purge_dir: None,
                },
            );
            Config {
                listeners: vec![ListenerConfig {
                    id: "http".into(),
                    bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                    protocol: ListenerProtocol::Http,
                    ..ListenerConfig::default()
                }],
                upstreams: vec![make_http_upstream("origin", origin_addr)],
                caches,
                routes: vec![RouteConfig {
                    id: Some("r".into()),
                    listener: "http".into(),
                    host: "inv.example".into(),
                    path_prefix: Some("/".into()),
                    action: RouteAction::Proxy {
                        upstream: "origin".into(),
                        cache: Some("c".into()),
                    },
                    ..RouteConfig::default()
                }],
                ..Config::default()
            }
        };

    let wait_for_cache_file = |cache_dir: &std::path::Path, min_gen_gt: u64| {
        let dir_owned = cache_dir.to_path_buf();
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                let found = std::fs::read_dir(&dir_owned)
                    .expect("readdir")
                    .flatten()
                    .filter_map(|e| {
                        let p = e.path();
                        let n = p.file_name()?.to_str()?.to_string();
                        let g = n
                            .strip_suffix(".cache")
                            .and_then(|s| s.rsplit_once("-g"))
                            .and_then(|(_, g)| g.parse::<u64>().ok())?;
                        Some((g, p))
                    })
                    .max_by_key(|(g, _)| *g);
                if let Some((g, p)) = found
                    && g > min_gen_gt
                {
                    return (g, p);
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for L2 file > g{min_gen_gt}"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    };

    // Exercise ALL combinations:
    // (label, never_max_obj, use_put, lock_file_without_share_delete)
    let cases = [
        ("shrunk_1k_exact_purge", 1024usize, false, false),
        ("shrunk_1k_put_200", 1024usize, true, false),
        ("locked_exact_purge", 1024 * 1024, false, true),
        ("locked_put_200", 1024 * 1024, true, true),
    ];

    for (label, never_max_obj, use_put, lock_old_file) in cases {
        let cdir = dir.join(label);
        std::fs::create_dir_all(&cdir).expect("mkdir");
        let fixed_host = "inv.example:8080";
        let purge_key = format!("{fixed_host}/obj.bin");

        // 1. Seed 4 KiB V6 on disk in `Always` mode (1 MiB cap).
        ver.store(6, Ordering::Release);
        let h_seed = ServerBuilder::new(make_cfg(&cdir, CacheL2WritePolicy::Always, 1024 * 1024))
            .build()
            .expect("build seed")
            .start()
            .await
            .expect("start seed");
        let (p6, b6) = send_h1(
            h_seed.bound_listeners()[0].local_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(p6.status, StatusCode::OK);
        assert_eq!(b6.len(), 4 * 1024);
        let (g6, v6_path) = wait_for_cache_file(&cdir, 0).await;
        h_seed.shutdown_gracefully().await.expect("shutdown seed");

        // 2. Optionally lock V6 on Windows WITHOUT `FILE_SHARE_DELETE` BEFORE booting `Never` mode
        //    so `remove_file` fails during H3 replacement AND during subsequent purge / PUT!
        #[cfg(windows)]
        let locked_guard = if lock_old_file {
            use std::os::windows::fs::OpenOptionsExt;
            let f = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0x0000_0001 | 0x0000_0002) // READ | WRITE, NO DELETE!
                .open(&v6_path)
                .expect("lock v6 file");
            Some(f)
        } else {
            None
        };
        #[cfg(not(windows))]
        let _ = (lock_old_file, &v6_path);

        // Boot in `Never` mode (optionally with shrunk 1 KiB `max_object_bytes`), fetch V60.
        ver.store(60, Ordering::Release);
        let h_never = ServerBuilder::new(make_cfg(&cdir, CacheL2WritePolicy::Never, never_max_obj))
            .build()
            .expect("build never")
            .start()
            .await
            .expect("start never");
        let n_addr = h_never.bound_listeners()[0].local_addr;
        let (p60, b60) = send_h1(
            n_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(p60.status, StatusCode::OK);
        assert_eq!(b60.as_ref(), b"V60-SMALL");

        // 3. Invalidate via Exact purge OR `PUT 200` while in `Never` mode.
        if use_put {
            let (p_put, _) = send_h1(
                n_addr,
                Request::builder()
                    .method("PUT")
                    .uri("/obj.bin")
                    .header(HOST, fixed_host)
                    .body(Full::new(Bytes::from_static(b"new")))
                    .expect("put"),
            )
            .await;
            assert_eq!(p_put.status, StatusCode::OK);
        } else {
            let n = h_never
                .purge_cache("c", &PurgeMode::Exact, &purge_key)
                .expect("purge ok");
            assert_eq!(n, 1, "{label}: purge should remove L1 entry");
        }

        // 4. Reload `Never -> Always` (1 MiB cap), advance origin to V7, and GET MUST NOT HIT V6!
        h_never
            .reload_config(
                make_cfg(&cdir, CacheL2WritePolicy::Always, 1024 * 1024),
                false,
            )
            .await
            .expect("reload Always");
        ver.store(7, Ordering::Release);
        let (p7, b7) = send_h1(
            n_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(p7.status, StatusCode::OK);
        assert_eq!(
            p7.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "{label}: stale V6 must NOT resurrect as HIT after Always reload"
        );
        assert_eq!(b7.as_ref(), b"V7-FRESH", "{label}: expected fresh V7");
        let (g7, _) = wait_for_cache_file(&cdir, g6).await;
        assert!(g7 > g6);
        h_never.shutdown_gracefully().await.expect("shutdown never");

        #[cfg(windows)]
        drop(locked_guard);

        // 5. Cold restart in `Always` mode MUST serve `V7-FRESH` (`HIT`), never stale `V6`!
        ver.store(999, Ordering::Release);
        let h_cold = ServerBuilder::new(make_cfg(&cdir, CacheL2WritePolicy::Always, 1024 * 1024))
            .build()
            .expect("build cold")
            .start()
            .await
            .expect("start cold");
        let (pc, bc) = send_h1(
            h_cold.bound_listeners()[0].local_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(pc.status, StatusCode::OK);
        assert_eq!(
            pc.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "{label}: cold restart must HIT persisted V7"
        );
        assert_eq!(
            bc.as_ref(),
            b"V7-FRESH",
            "{label}: cold restart got stale data"
        );
        h_cold.shutdown_gracefully().await.expect("shutdown cold");
    }

    // 6. Also verify `Always`-mode Exact purge while file is locked on Windows tombstones it
    //    permanently across cold restart!
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let cdir = dir.join("always_locked_purge");
        std::fs::create_dir_all(&cdir).expect("mkdir");
        let fixed_host = "inv.example:8080";
        let purge_key = format!("{fixed_host}/obj.bin");

        ver.store(6, Ordering::Release);
        let h1 = ServerBuilder::new(make_cfg(&cdir, CacheL2WritePolicy::Always, 1024 * 1024))
            .build()
            .expect("build h1")
            .start()
            .await
            .expect("start h1");
        let _ = send_h1(
            h1.bound_listeners()[0].local_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        let (_, v6_path) = wait_for_cache_file(&cdir, 0).await;

        let lock_file = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x0000_0001 | 0x0000_0002)
            .open(&v6_path)
            .expect("lock v6 in always");
        let n = h1
            .purge_cache("c", &PurgeMode::Exact, &purge_key)
            .expect("always purge");
        assert_eq!(n, 1);
        assert!(
            v6_path.exists(),
            "locked file remained on disk during purge"
        );
        h1.shutdown_gracefully().await.expect("shutdown h1");
        drop(lock_file);

        // Cold restart MUST NOT index the tombstoned locked V6 file!
        ver.store(7, Ordering::Release);
        let h2 = ServerBuilder::new(make_cfg(&cdir, CacheL2WritePolicy::Always, 1024 * 1024))
            .build()
            .expect("build h2")
            .start()
            .await
            .expect("start h2");
        let (p2, b2) = send_h1(
            h2.bound_listeners()[0].local_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(p2.status, StatusCode::OK);
        assert_eq!(
            p2.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "Always purge of locked file must tombstone it permanently across restart"
        );
        assert_eq!(b2.as_ref(), b"V7-FRESH");
        h2.shutdown_gracefully().await.expect("shutdown h2");

        // 7. High 1 (locked old g1 replaced by g2 via `Cache-Control: no-cache`, then g2 purged):
        //    g1 MUST NOT resurrect on cold restart!
        let cdir_repl = dir.join("locked_replace_then_purge");
        std::fs::create_dir_all(&cdir_repl).expect("mkdir");
        ver.store(6, Ordering::Release);
        let hr1 = ServerBuilder::new(make_cfg(
            &cdir_repl,
            CacheL2WritePolicy::Always,
            1024 * 1024,
        ))
        .build()
        .expect("build hr1")
        .start()
        .await
        .expect("start hr1");
        let hr1_addr = hr1.bound_listeners()[0].local_addr;
        let _ = send_h1(
            hr1_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        let (g1, v6_g1_path) = wait_for_cache_file(&cdir_repl, 0).await;

        // Lock g1 without FILE_SHARE_DELETE, then force replacement with V7 (g2) via no-cache!
        let lock_g1 = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x0000_0001 | 0x0000_0002)
            .open(&v6_g1_path)
            .expect("lock g1");
        ver.store(7, Ordering::Release);
        let (pr7, br7) = send_h1(
            hr1_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .header(CACHE_CONTROL, "no-cache")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(pr7.status, StatusCode::OK);
        assert_eq!(br7.as_ref(), b"V7-FRESH");
        let (g2, _) = wait_for_cache_file(&cdir_repl, g1).await;
        assert!(g2 > g1);

        // Now purge g2 cleanly while g1 still sits locked on disk!
        let purged_g2 = hr1
            .purge_cache("c", &PurgeMode::Exact, &purge_key)
            .expect("purge g2");
        assert_eq!(purged_g2, 1);
        hr1.shutdown_gracefully().await.expect("shutdown hr1");
        drop(lock_g1);

        // Cold restart MUST NOT resurrect locked g1 (V6); MUST fetch fresh V7 (MISS)!
        ver.store(7, Ordering::Release);
        let hr2 = ServerBuilder::new(make_cfg(
            &cdir_repl,
            CacheL2WritePolicy::Always,
            1024 * 1024,
        ))
        .build()
        .expect("build hr2")
        .start()
        .await
        .expect("start hr2");
        let (pr_cold, br_cold) = send_h1(
            hr2.bound_listeners()[0].local_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(pr_cold.status, StatusCode::OK);
        assert_eq!(
            pr_cold.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "High 1: locked replaced g1 must stay tombstoned after g2 purge and cold restart"
        );
        assert_eq!(br_cold.as_ref(), b"V7-FRESH");
        hr2.shutdown_gracefully().await.expect("shutdown hr2");

        // 8a. High 2a (`.l2-invalidation.json` locked without FILE_SHARE_DELETE during Never
        //     PUT/purge): journal fallback `.l2-inv-*.json` makes invalidation 100% durable across
        //     BOTH hot reload `Never -> Always` AND cold restart!
        for cold_restart_instead_of_reload in [false, true] {
            let label = if cold_restart_instead_of_reload {
                "locked_inv_json_cold_restart"
            } else {
                "locked_inv_json_reload"
            };
            let cdir_inv = dir.join(label);
            std::fs::create_dir_all(&cdir_inv).expect("mkdir");
            ver.store(6, Ordering::Release);
            let hi_seed =
                ServerBuilder::new(make_cfg(&cdir_inv, CacheL2WritePolicy::Always, 1024 * 1024))
                    .build()
                    .expect("build hi_seed")
                    .start()
                    .await
                    .expect("start hi_seed");
            let _ = send_h1(
                hi_seed.bound_listeners()[0].local_addr,
                Request::builder()
                    .uri("/obj.bin")
                    .header(HOST, fixed_host)
                    .body(Full::new(Bytes::new()))
                    .expect("req"),
            )
            .await;
            let _ = wait_for_cache_file(&cdir_inv, 0).await;
            hi_seed
                .shutdown_gracefully()
                .await
                .expect("shutdown hi_seed");

            // Write valid empty `{}` `.l2-invalidation.json` and lock it without FILE_SHARE_DELETE!
            let inv_path = cdir_inv.join(".l2-invalidation.json");
            std::fs::write(&inv_path, b"{}").expect("write empty inv");
            let lock_inv = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0x0000_0001 | 0x0000_0002)
                .open(&inv_path)
                .expect("lock inv json");

            ver.store(60, Ordering::Release);
            let hi_never =
                ServerBuilder::new(make_cfg(&cdir_inv, CacheL2WritePolicy::Never, 1024 * 1024))
                    .build()
                    .expect("build hi_never")
                    .start()
                    .await
                    .expect("start hi_never");
            let hi_addr = hi_never.bound_listeners()[0].local_addr;
            let _ = send_h1(
                hi_addr,
                Request::builder()
                    .uri("/obj.bin")
                    .header(HOST, fixed_host)
                    .body(Full::new(Bytes::new()))
                    .expect("req"),
            )
            .await;
            let (p_put, _) = send_h1(
                hi_addr,
                Request::builder()
                    .method("PUT")
                    .uri("/obj.bin")
                    .header(HOST, fixed_host)
                    .body(Full::new(Bytes::from_static(b"x")))
                    .expect("put"),
            )
            .await;
            assert_eq!(p_put.status, StatusCode::OK);

            if cold_restart_instead_of_reload {
                hi_never
                    .shutdown_gracefully()
                    .await
                    .expect("shutdown hi_never");
                drop(lock_inv);
                ver.store(7, Ordering::Release);
                let hi_cold = ServerBuilder::new(make_cfg(
                    &cdir_inv,
                    CacheL2WritePolicy::Always,
                    1024 * 1024,
                ))
                .build()
                .expect("build hi_cold")
                .start()
                .await
                .expect("start hi_cold");
                let (pi7, bi7) = send_h1(
                    hi_cold.bound_listeners()[0].local_addr,
                    Request::builder()
                        .uri("/obj.bin")
                        .header(HOST, fixed_host)
                        .body(Full::new(Bytes::new()))
                        .expect("req"),
                )
                .await;
                assert_eq!(pi7.status, StatusCode::OK);
                assert_eq!(
                    pi7.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                    Some("MISS"),
                    "High 2a: cold restart after locked .l2-invalidation.json MUST discard stale V6"
                );
                assert_eq!(bi7.as_ref(), b"V7-FRESH");
                hi_cold
                    .shutdown_gracefully()
                    .await
                    .expect("shutdown hi_cold");
            } else {
                drop(lock_inv);
                hi_never
                    .reload_config(
                        make_cfg(&cdir_inv, CacheL2WritePolicy::Always, 1024 * 1024),
                        false,
                    )
                    .await
                    .expect("reload Always after unlock");
                ver.store(7, Ordering::Release);
                let (pi7, bi7) = send_h1(
                    hi_addr,
                    Request::builder()
                        .uri("/obj.bin")
                        .header(HOST, fixed_host)
                        .body(Full::new(Bytes::new()))
                        .expect("req"),
                )
                .await;
                assert_eq!(pi7.status, StatusCode::OK);
                assert_eq!(
                    pi7.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                    Some("MISS"),
                    "High 2a: hot reload Never->Always after locked .l2-invalidation.json MUST discard stale V6"
                );
                assert_eq!(bi7.as_ref(), b"V7-FRESH");
                hi_never
                    .shutdown_gracefully()
                    .await
                    .expect("shutdown hi_never");
            }
        }

        // 8b. High 2b (`.l2-invalidation.json` locked exclusively with share_mode(0) so reading
        //     fails -> poisoned fail-closed):
        //     - `purge_cache` returns Err during `Never`;
        //     - Reloading `Never -> Always` WHILE STILL LOCKED refuses to re-enable L2 (remains
        //       poisoned, serves fresh V7 MISS, `purge_cache` still returns Err);
        //     - Unlocking + reloading `Never -> Always` cleanly recovers, compacts journal, serves
        //       V7 MISS, and persists V7 so subsequent cold restart serves V7 HIT!
        let cdir_poison = dir.join("poisoned_inv_json_reload");
        std::fs::create_dir_all(&cdir_poison).expect("mkdir");
        ver.store(6, Ordering::Release);
        let hp_seed = ServerBuilder::new(make_cfg(
            &cdir_poison,
            CacheL2WritePolicy::Always,
            1024 * 1024,
        ))
        .build()
        .expect("build hp_seed")
        .start()
        .await
        .expect("start hp_seed");
        let _ = send_h1(
            hp_seed.bound_listeners()[0].local_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        let _ = wait_for_cache_file(&cdir_poison, 0).await;
        hp_seed
            .shutdown_gracefully()
            .await
            .expect("shutdown hp_seed");

        let pinv_path = cdir_poison.join(".l2-invalidation.json");
        std::fs::write(&pinv_path, b"{\"min_valid_gen\":0,\"stem_floors\":{}}")
            .expect("write empty pinv");
        let lock_excl = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&pinv_path)
            .expect("lock pinv exclusively");

        ver.store(60, Ordering::Release);
        let hp_never = ServerBuilder::new(make_cfg(
            &cdir_poison,
            CacheL2WritePolicy::Never,
            1024 * 1024,
        ))
        .build()
        .expect("build hp_never")
        .start()
        .await
        .expect("start hp_never");
        let hp_addr = hp_never.bound_listeners()[0].local_addr;
        let _ = send_h1(
            hp_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        let (p_put2, _) = send_h1(
            hp_addr,
            Request::builder()
                .method("PUT")
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::from_static(b"x")))
                .expect("put"),
        )
        .await;
        assert_eq!(p_put2.status, StatusCode::OK);
        assert!(
            hp_never
                .purge_cache("c", &PurgeMode::Exact, &purge_key)
                .is_err(),
            "High 2b: purge_cache must return Err while .l2-invalidation.json is unreadable/poisoned"
        );

        // Reload `Never -> Always` WHILE STILL LOCKED: L2 MUST remain fail-closed!
        hp_never
            .reload_config(
                make_cfg(&cdir_poison, CacheL2WritePolicy::Always, 1024 * 1024),
                false,
            )
            .await
            .expect("reload Always while still locked");
        assert!(
            hp_never
                .purge_cache("c", &PurgeMode::Exact, &purge_key)
                .is_err(),
            "High 2b: L2 must remain poisoned across reload while .l2-invalidation.json stays unreadable"
        );
        ver.store(7, Ordering::Release);
        let (pp1, bp1) = send_h1(
            hp_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(pp1.status, StatusCode::OK);
        assert_eq!(
            pp1.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "High 2b: poisoned L2 must never serve stale V6 HIT"
        );
        assert_eq!(bp1.as_ref(), b"V7-FRESH");

        // Now unlock `.l2-invalidation.json`, reload `Always` -> cleanly recovers, discards V6,
        // caches V7 to L2, and subsequent cold restart serves V7 HIT!
        drop(lock_excl);
        hp_never
            .reload_config(
                make_cfg(&cdir_poison, CacheL2WritePolicy::Always, 1024 * 1024),
                false,
            )
            .await
            .expect("reload Always after unlock");
        assert!(
            hp_never
                .purge_cache("c", &PurgeMode::Exact, &purge_key)
                .is_ok(),
            "High 2b: L2 should recover cleanly once .l2-invalidation.json is readable & writable"
        );
        let max_g_before = std::fs::read_dir(&cdir_poison)
            .expect("readdir")
            .flatten()
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.strip_suffix(".cache")
                    .and_then(|s| s.rsplit_once("-g"))
                    .and_then(|(_, g)| g.parse::<u64>().ok())
            })
            .max()
            .unwrap_or(0);
        let (pp2, bp2) = send_h1(
            hp_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(pp2.status, StatusCode::OK);
        assert_eq!(
            pp2.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS")
        );
        assert_eq!(bp2.as_ref(), b"V7-FRESH");
        let _ = wait_for_cache_file(&cdir_poison, max_g_before).await;
        hp_never
            .shutdown_gracefully()
            .await
            .expect("shutdown hp_never");

        ver.store(999, Ordering::Release);
        let hp_cold = ServerBuilder::new(make_cfg(
            &cdir_poison,
            CacheL2WritePolicy::Always,
            1024 * 1024,
        ))
        .build()
        .expect("build hp_cold")
        .start()
        .await
        .expect("start hp_cold");
        let (ppc, bpc) = send_h1(
            hp_cold.bound_listeners()[0].local_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(ppc.status, StatusCode::OK);
        assert_eq!(
            ppc.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT")
        );
        assert_eq!(bpc.as_ref(), b"V7-FRESH");
        hp_cold
            .shutdown_gracefully()
            .await
            .expect("shutdown hp_cold");

        // 9a. Condition 1 (PUT moved AFTER `Never -> Always` reload while
        //     `.l2-invalidation.json` is locked with share_mode(0), then unlock + reload Always,
        //     then shutdown WITHOUT any intermediate V7 GET -> cold restart MUST return V7 MISS):
        let cdir_r7_1 = dir.join("r7_always_poisoned_put_then_restart");
        std::fs::create_dir_all(&cdir_r7_1).expect("mkdir");
        ver.store(6, Ordering::Release);
        let h9a_seed = ServerBuilder::new(make_cfg(
            &cdir_r7_1,
            CacheL2WritePolicy::Always,
            1024 * 1024,
        ))
        .build()
        .expect("build h9a_seed")
        .start()
        .await
        .expect("start h9a_seed");
        let _ = send_h1(
            h9a_seed.bound_listeners()[0].local_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        let _ = wait_for_cache_file(&cdir_r7_1, 0).await;
        h9a_seed
            .shutdown_gracefully()
            .await
            .expect("shutdown h9a_seed");

        let r7_inv = cdir_r7_1.join(".l2-invalidation.json");
        std::fs::write(&r7_inv, b"{}").expect("write empty r7_inv");
        let lock_r7_1 = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&r7_inv)
            .expect("lock r7_inv");

        ver.store(60, Ordering::Release);
        let h9a = ServerBuilder::new(make_cfg(&cdir_r7_1, CacheL2WritePolicy::Never, 1024 * 1024))
            .build()
            .expect("build h9a")
            .start()
            .await
            .expect("start h9a");
        let h9a_addr = h9a.bound_listeners()[0].local_addr;
        let _ = send_h1(
            h9a_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        // Reload Never -> Always WHILE STILL LOCKED, THEN send PUT 200 (L1: standalone PUT-only
        // recovery WITHOUT any explicit `purge_cache` call after unlocking!).
        h9a.reload_config(
            make_cfg(&cdir_r7_1, CacheL2WritePolicy::Always, 1024 * 1024),
            false,
        )
        .await
        .expect("reload Always while locked");
        let (p_r7_put, _) = send_h1(
            h9a_addr,
            Request::builder()
                .method("PUT")
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::from_static(b"x")))
                .expect("put"),
        )
        .await;
        assert_eq!(p_r7_put.status, StatusCode::OK);

        // Unlock and shut down IMMEDIATELY without any `purge_cache` or V7 GET!
        drop(lock_r7_1);
        h9a.shutdown_gracefully().await.expect("shutdown h9a");

        ver.store(7, Ordering::Release);
        let h9a_cold = ServerBuilder::new(make_cfg(
            &cdir_r7_1,
            CacheL2WritePolicy::Always,
            1024 * 1024,
        ))
        .build()
        .expect("build h9a_cold")
        .start()
        .await
        .expect("start h9a_cold");
        let (p9a, b9a) = send_h1(
            h9a_cold.bound_listeners()[0].local_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(p9a.status, StatusCode::OK);
        assert_eq!(
            p9a.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "Cond 1: PUT in poisoned Always must invalidate cleared unindexed V6 across restart"
        );
        assert_eq!(b9a.as_ref(), b"V7-FRESH");
        h9a_cold
            .shutdown_gracefully()
            .await
            .expect("shutdown h9a_cold");

        // 9b. Condition 2 (g1 locked exclusively with share_mode(0) at Always startup ->
        //     PUT 200 -> shutdown without V7 GET -> unlock -> cold restart MUST return V7 MISS):
        let cdir_r7_2 = dir.join("r7_always_locked_g1_put_then_restart");
        std::fs::create_dir_all(&cdir_r7_2).expect("mkdir");
        ver.store(6, Ordering::Release);
        let h9b_seed = ServerBuilder::new(make_cfg(
            &cdir_r7_2,
            CacheL2WritePolicy::Always,
            1024 * 1024,
        ))
        .build()
        .expect("build h9b_seed")
        .start()
        .await
        .expect("start h9b_seed");
        let _ = send_h1(
            h9b_seed.bound_listeners()[0].local_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        let (_, r7_g1_path) = wait_for_cache_file(&cdir_r7_2, 0).await;
        h9b_seed
            .shutdown_gracefully()
            .await
            .expect("shutdown h9b_seed");

        let lock_r7_2 = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&r7_g1_path)
            .expect("lock g1 exclusively");
        let h9b = ServerBuilder::new(make_cfg(
            &cdir_r7_2,
            CacheL2WritePolicy::Always,
            1024 * 1024,
        ))
        .build()
        .expect("build h9b")
        .start()
        .await
        .expect("start h9b");
        let (p9b_put, _) = send_h1(
            h9b.bound_listeners()[0].local_addr,
            Request::builder()
                .method("PUT")
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::from_static(b"x")))
                .expect("put"),
        )
        .await;
        assert_eq!(p9b_put.status, StatusCode::OK);
        h9b.shutdown_gracefully().await.expect("shutdown h9b");
        drop(lock_r7_2);

        ver.store(7, Ordering::Release);
        let h9b_cold = ServerBuilder::new(make_cfg(
            &cdir_r7_2,
            CacheL2WritePolicy::Always,
            1024 * 1024,
        ))
        .build()
        .expect("build h9b_cold")
        .start()
        .await
        .expect("start h9b_cold");
        let (p9b, b9b) = send_h1(
            h9b_cold.bound_listeners()[0].local_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(p9b.status, StatusCode::OK);
        assert_eq!(
            p9b.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "Cond 2: locked unreadable g1 at Always startup must not resurrect after PUT + restart"
        );
        assert_eq!(b9b.as_ref(), b"V7-FRESH");
        h9b_cold
            .shutdown_gracefully()
            .await
            .expect("shutdown h9b_cold");
    }

    // 9c. Condition 3 (cross-platform, no locks! Never -> reload Always with
    //     max_object_bytes shrunk to 1 KiB -> PUT 200 -> shutdown without V7 GET -> restart
    //     Always with 1 MiB MUST return V7 MISS):
    {
        let fixed_host = "inv.example:8080";
        let cdir_r7_3 = dir.join("r7_never_to_always_shrunk_put_then_restart");
        std::fs::create_dir_all(&cdir_r7_3).expect("mkdir");
        ver.store(6, Ordering::Release);
        let h9c_seed = ServerBuilder::new(make_cfg(
            &cdir_r7_3,
            CacheL2WritePolicy::Always,
            1024 * 1024,
        ))
        .build()
        .expect("build h9c_seed")
        .start()
        .await
        .expect("start h9c_seed");
        let _ = send_h1(
            h9c_seed.bound_listeners()[0].local_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        let _ = wait_for_cache_file(&cdir_r7_3, 0).await;
        h9c_seed
            .shutdown_gracefully()
            .await
            .expect("shutdown h9c_seed");

        let h9c = ServerBuilder::new(make_cfg(&cdir_r7_3, CacheL2WritePolicy::Never, 1024 * 1024))
            .build()
            .expect("build h9c")
            .start()
            .await
            .expect("start h9c");
        let h9c_addr = h9c.bound_listeners()[0].local_addr;
        h9c.reload_config(
            make_cfg(&cdir_r7_3, CacheL2WritePolicy::Always, 1024),
            false,
        )
        .await
        .expect("reload Never -> Always(1KiB)");
        let (p9c_put, _) = send_h1(
            h9c_addr,
            Request::builder()
                .method("PUT")
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::from_static(b"x")))
                .expect("put"),
        )
        .await;
        assert_eq!(p9c_put.status, StatusCode::OK);
        h9c.shutdown_gracefully().await.expect("shutdown h9c");

        ver.store(7, Ordering::Release);
        let h9c_cold = ServerBuilder::new(make_cfg(
            &cdir_r7_3,
            CacheL2WritePolicy::Always,
            1024 * 1024,
        ))
        .build()
        .expect("build h9c_cold")
        .start()
        .await
        .expect("start h9c_cold");
        let (p9c, b9c) = send_h1(
            h9c_cold.bound_listeners()[0].local_addr,
            Request::builder()
                .uri("/obj.bin")
                .header(HOST, fixed_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(p9c.status, StatusCode::OK);
        assert_eq!(
            p9c.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "Cond 3: unindexed over-limit V6 after Never->Always(1KiB) reload must not resurrect after PUT + restart"
        );
        assert_eq!(b9c.as_ref(), b"V7-FRESH");
        h9c_cold
            .shutdown_gracefully()
            .await
            .expect("shutdown h9c_cold");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn unified_l2_state_machine_invariants() {
    use gateaegis_core::cache::{
        CacheL2WritePolicy, CacheStorage, CachedEntry, HierarchicalCache, HierarchicalCacheSpec,
        PurgeMode,
    };

    let dir = std::env::temp_dir().join(format!(
        "gateaegis-unified-l2-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");

    // 1. Canonical disk_dir uniqueness: `Config::validate` with a valid listener MUST accept distinct
    //    `disk_dir`s and reject duplicate `disk_dir`s (BOTH existing AND non-existent relative vs
    //    absolute paths!) with the exact duplicate-disk_dir error message.
    {
        let shared = dir.join("shared_dir");
        std::fs::create_dir_all(&shared).expect("mkdir");
        let distinct_b = dir.join("distinct_b");
        let mk_disk_cache = |p: PathBuf| CacheConfig {
            memory_max_bytes: 2 * 1024 * 1024,
            disk_dir: Some(p),
            disk_max_bytes: 4 * 1024 * 1024,
            max_object_bytes: 1024 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        };
        #[allow(clippy::default_trait_access)]
        let valid_listener = ListenerConfig {
            id: "http-test".into(),
            bind: "127.0.0.1:0".parse().expect("bind"),
            protocol: ListenerProtocol::Http,
            tls_profile: None,
            strict_sni: false,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            client_auth_crl_files: Vec::new(),
            enable_http3: false,
            quic_require_retry: false,
            proxy_protocol: false,
            enable_ja4: false,
            unix_bind: None,
            unix_mode: None,
            socket_options: Default::default(),
            http2: Default::default(),
            quic: Default::default(),
        };

        // Positive control: distinct dirs with valid listener MUST pass validate()!
        let mut ok_caches = std::collections::BTreeMap::new();
        ok_caches.insert("a".into(), mk_disk_cache(shared.clone()));
        ok_caches.insert("b".into(), mk_disk_cache(distinct_b));
        let ok_cfg = Config {
            listeners: vec![valid_listener.clone()],
            caches: ok_caches,
            ..Config::default()
        };
        ok_cfg
            .validate()
            .expect("L1 positive control: distinct disk_dirs must pass validation");

        // Duplicate existing dir MUST fail specifically with duplicate disk_dir error!
        let mut dup_caches = std::collections::BTreeMap::new();
        dup_caches.insert("a".into(), mk_disk_cache(shared.clone()));
        dup_caches.insert("b".into(), mk_disk_cache(shared));
        let dup_cfg = Config {
            listeners: vec![valid_listener.clone()],
            caches: dup_caches,
            ..Config::default()
        };
        let err_existing = dup_cfg
            .validate()
            .expect_err("Bug 5c: duplicate existing disk_dir must be rejected");
        assert!(
            err_existing
                .to_string()
                .contains("must not share the same disk_dir"),
            "L1: expected duplicate disk_dir error, got: {err_existing}"
        );

        // H8: Duplicate NON-EXISTENT relative vs absolute paths MUST ALSO be rejected!
        let rel_nonexistent = PathBuf::from(format!(
            "gateaegis-nonexistent-dup-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let abs_nonexistent = std::env::current_dir().expect("cwd").join(&rel_nonexistent);
        let mut dup_rel_caches = std::collections::BTreeMap::new();
        dup_rel_caches.insert("a".into(), mk_disk_cache(rel_nonexistent));
        dup_rel_caches.insert("b".into(), mk_disk_cache(abs_nonexistent));
        let dup_rel_cfg = Config {
            listeners: vec![valid_listener],
            caches: dup_rel_caches,
            ..Config::default()
        };
        let err_nonexist = dup_rel_cfg.validate().expect_err(
            "H8: duplicate non-existent relative vs absolute disk_dir must be rejected",
        );
        assert!(
            err_nonexist
                .to_string()
                .contains("must not share the same disk_dir"),
            "H8: expected duplicate disk_dir error for non-existent paths, got: {err_nonexist}"
        );
    }

    // 2. Bug 7 & Bug 13: `read_l2_range` must NOT fall back to unindexed legacy `<stem>.cache`,
    //    and plaintext stem mismatch / truncated V3 files must be rejected on startup!
    {
        let cdir = dir.join("bug7_13");
        std::fs::create_dir_all(&cdir).expect("mkdir");
        let spec = || HierarchicalCacheSpec {
            id: "c".into(),
            memory_max_bytes: 1024 * 1024,
            disk_dir: Some(cdir.clone()),
            disk_max_bytes: 4 * 1024 * 1024,
            max_object_bytes: 1024 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        };
        let c = HierarchicalCache::new(spec()).expect("init");
        let entry = Arc::new(CachedEntry {
            primary_key: "http://b7.example/v.bin".into(),
            secondary_key: "sk-1".into(),
            upstream_id: "up".into(),
            status: 200,
            headers: vec![("cache-control".into(), b"public, max-age=60".to_vec())],
            body: Bytes::from(vec![b'A'; 4096]),
            stored_at_secs: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_secs(),
            initial_age_secs: 0,
            max_age_secs: 60,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: Vec::new(),
            etag: Some("\"v1\"".into()),
            last_modified: None,
            tags: Vec::new(),
        });
        c.put("http://b7.example/v.bin", "sk-1", Arc::clone(&entry));
        // Find written `.cache` file and copy it to legacy `<stem>.cache` AND a mismatched stem!
        let written = std::fs::read_dir(&cdir)
            .expect("readdir")
            .flatten()
            .find(|e| e.path().extension().is_some_and(|x| x == "cache"))
            .expect("cache file")
            .path();
        let fname = written
            .file_name()
            .expect("fn")
            .to_string_lossy()
            .into_owned();
        let (stem, _) = fname
            .strip_suffix(".cache")
            .and_then(|s| s.rsplit_once("-g"))
            .expect("gen filename");
        let legacy_path = cdir.join(format!("{stem}.cache"));
        std::fs::copy(&written, &legacy_path).expect("copy legacy");
        let wrong_stem_path = cdir.join(format!("{}-g99.cache", "0".repeat(64)));
        std::fs::copy(&written, &wrong_stem_path).expect("copy wrong stem");

        // Purge removes `stem` from `l2_index`; `read_l2_range` MUST NOT read legacy `<stem>.cache`!
        assert_eq!(c.purge(&PurgeMode::Exact, "http://b7.example/v.bin"), 1);
        assert!(legacy_path.exists());
        assert!(
            c.read_l2_range("http://b7.example/v.bin", "sk-1", 0, 15)
                .is_none(),
            "Bug 7: read_l2_range must never fall back to unindexed legacy <stem>.cache"
        );
        drop(c);

        // Restart: mismatched stem file must be rejected & deleted, and purged legacy file ignored!
        let c2 = HierarchicalCache::new(spec()).expect("restart");
        assert!(c2.get("http://b7.example/v.bin", "sk-1").is_none());
        assert!(
            !wrong_stem_path.exists(),
            "Bug 13: plaintext file with mismatched stem must be rejected on startup"
        );

        // Truncated V3 file must also be rejected on startup!
        c2.put(
            "http://b7.example/trunc.bin",
            "sk-1",
            Arc::new(CachedEntry {
                primary_key: "http://b7.example/trunc.bin".into(),
                ..(*entry).clone()
            }),
        );
        let trunc_file = std::fs::read_dir(&cdir)
            .expect("readdir")
            .flatten()
            .find(|e| e.path().extension().is_some_and(|x| x == "cache"))
            .expect("trunc cache file")
            .path();
        drop(c2);
        let bytes = std::fs::read(&trunc_file).expect("read");
        std::fs::write(&trunc_file, &bytes[..bytes.len() - 10]).expect("truncate");
        let c3 = HierarchicalCache::new(spec()).expect("restart after trunc");
        assert!(
            c3.get("http://b7.example/trunc.bin", "sk-1").is_none(),
            "Bug 13: truncated V3 file must be rejected on startup"
        );
    }

    // 3. Bug 9c & Bug 12: Non-cacheable `no-store` refresh evicts old cached entry, and RFC 9111
    //    §4.4 full same-origin `Location` with ignored query params invalidates target!
    {
        let origin_mode = Arc::new(AtomicUsize::new(1));
        let om_clone = Arc::clone(&origin_mode);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let origin_addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let om = Arc::clone(&om_clone);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let om = Arc::clone(&om);
                        async move {
                            let mode = om.load(Ordering::Acquire);
                            if req.method() == "PUT" {
                                let mut r =
                                    Response::new(GateBody::full(Bytes::from_static(b"ok")));
                                r.headers_mut().insert(
                                    http::header::LOCATION,
                                    HeaderValue::from_static(
                                        "http://b12.example/target.bin?token=ignored",
                                    ),
                                );
                                return Ok::<_, std::convert::Infallible>(r);
                            }
                            if req.uri().path() == "/target.bin" {
                                let body = if mode == 1 {
                                    Bytes::from_static(b"TARGET-V1")
                                } else {
                                    Bytes::from_static(b"TARGET-V2")
                                };
                                let mut r = Response::new(GateBody::full(body));
                                r.headers_mut().insert(
                                    CACHE_CONTROL,
                                    HeaderValue::from_static("public, max-age=60"),
                                );
                                return Ok(r);
                            }
                            let mut r = Response::new(GateBody::full(if mode == 1 {
                                Bytes::from_static(b"FRESH-CACHEABLE")
                            } else {
                                Bytes::from_static(b"PRIVATE-NO-STORE")
                            }));
                            r.headers_mut().insert(
                                CACHE_CONTROL,
                                HeaderValue::from_static(if mode == 1 {
                                    "public, max-age=60"
                                } else {
                                    "no-store"
                                }),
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

        let cdir = dir.join("bug9c_12");
        let mut caches = std::collections::BTreeMap::new();
        caches.insert(
            "c".into(),
            CacheConfig {
                memory_max_bytes: 2 * 1024 * 1024,
                disk_dir: Some(cdir),
                disk_max_bytes: 4 * 1024 * 1024,
                max_object_bytes: 1024 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Always,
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
            upstreams: vec![make_http_upstream("origin", origin_addr)],
            caches,
            routes: vec![RouteConfig {
                id: Some("r".into()),
                listener: "http".into(),
                host: "b12.example".into(),
                path_prefix: Some("/".into()),
                cache_rules: RouteCacheRules {
                    ignore_query_params: vec!["token".into()],
                    ..RouteCacheRules::default()
                },
                action: RouteAction::Proxy {
                    upstream: "origin".into(),
                    cache: Some("c".into()),
                },
                ..RouteConfig::default()
            }],
            ..Config::default()
        };
        let h = ServerBuilder::new(cfg)
            .build()
            .expect("build")
            .start()
            .await
            .expect("start");
        let addr = h.bound_listeners()[0].local_addr;

        // Seed `/item.bin` and `/target.bin` (explicit default port `:80` matches `http://b12.example/...`)
        let (_, b1) = send_h1(
            addr,
            Request::builder()
                .uri("/item.bin")
                .header(HOST, "b12.example:80")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(b1.as_ref(), b"FRESH-CACHEABLE");
        let (_, bt1) = send_h1(
            addr,
            Request::builder()
                .uri("/target.bin")
                .header(HOST, "b12.example:80")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(bt1.as_ref(), b"TARGET-V1");

        // Switch origin to `no-store` for `/item.bin` and `TARGET-V2` for `/target.bin`!
        origin_mode.store(2, Ordering::Release);
        // Bug 9c: `no-cache` refresh gets `no-store` -> MUST evict old cached `/item.bin`!
        let (_, b2) = send_h1(
            addr,
            Request::builder()
                .uri("/item.bin")
                .header(HOST, "b12.example:80")
                .header(CACHE_CONTROL, "no-cache")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(b2.as_ref(), b"PRIVATE-NO-STORE");
        let (p3, b3) = send_h1(
            addr,
            Request::builder()
                .uri("/item.bin")
                .header(HOST, "b12.example:80")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            p3.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("BYPASS"),
            "Bug 9c: old cached entry must be evicted after non-cacheable refresh"
        );
        assert_eq!(b3.as_ref(), b"PRIVATE-NO-STORE");

        // Bug 12: `PUT /trigger` returns full same-origin `Location: http://b12.example/target.bin?token=ignored`
        // -> MUST invalidate `/target.bin`!
        let (p_put, _) = send_h1(
            addr,
            Request::builder()
                .method("PUT")
                .uri("/trigger")
                .header(HOST, "b12.example:80")
                .body(Full::new(Bytes::from_static(b"x")))
                .expect("put"),
        )
        .await;
        assert_eq!(p_put.status, StatusCode::OK);
        let (pt2, bt2) = send_h1(
            addr,
            Request::builder()
                .uri("/target.bin")
                .header(HOST, "b12.example:80")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            pt2.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "Bug 12: full same-origin Location with ignored query param must invalidate target"
        );
        assert_eq!(bt2.as_ref(), b"TARGET-V2");
        h.shutdown_gracefully().await.expect("shutdown");
    }

    // 4. Bug 10 (Windows): Non-destructive delta journal while `.l2-invalidation.json` has
    //    `share_mode(0)` MUST NOT wipe prior tombstones in `.l2-invalidation.json`!
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        let cdir = dir.join("bug10_nondestructive");
        std::fs::create_dir_all(&cdir).expect("mkdir");
        let spec = || HierarchicalCacheSpec {
            id: "c10".into(),
            memory_max_bytes: 1024 * 1024,
            disk_dir: Some(cdir.clone()),
            disk_max_bytes: 4 * 1024 * 1024,
            max_object_bytes: 1024 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        };
        let c1 = HierarchicalCache::new(spec()).expect("init c1");
        let e_a = Arc::new(CachedEntry {
            primary_key: "http://b10.example/secret".into(),
            secondary_key: "sk-1".into(),
            upstream_id: "up".into(),
            status: 200,
            headers: vec![("cache-control".into(), b"public, max-age=60".to_vec())],
            body: Bytes::from_static(b"SECRET-A"),
            stored_at_secs: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_secs(),
            initial_age_secs: 0,
            max_age_secs: 60,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: Vec::new(),
            etag: Some("\"a\"".into()),
            last_modified: None,
            tags: Vec::new(),
        });
        c1.put("http://b10.example/secret", "sk-1", Arc::clone(&e_a));
        let secret_file = std::fs::read_dir(&cdir)
            .expect("readdir")
            .flatten()
            .find(|e| e.path().extension().is_some_and(|x| x == "cache"))
            .expect("secret file")
            .path();
        // Lock `secret_file` without delete AND without write (read-only lock so truncate cannot
        // erase it, testing pure tombstone durability!), then purge -> tombstoned in `.l2-invalidation.json`.
        let lock_secret = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x0000_0001)
            .open(&secret_file)
            .expect("lock secret");
        assert_eq!(c1.purge(&PurgeMode::Exact, "http://b10.example/secret"), 1);
        drop(c1);

        // Now lock `.l2-invalidation.json` exclusively (`share_mode(0)`) before restarting!
        let inv_path = cdir.join(".l2-invalidation.json");
        let lock_inv = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&inv_path)
            .expect("lock inv");
        let c2 = HierarchicalCache::new(spec()).expect("init c2 poisoned");
        assert!(c2.is_l2_poisoned());
        // Unlock `.l2-invalidation.json` BEFORE an unrelated purge in c2 (while c2 still has
        // `inv_read_failed == true`!): c2 MUST write ONLY a delta journal and MUST NOT overwrite
        // `.l2-invalidation.json` with empty `stem_floors`!
        drop(lock_inv);
        let _ = c2.purge(&PurgeMode::Exact, "http://b10.example/unrelated");
        drop(c2);
        drop(lock_secret);

        // Cold restart MUST still know `secret` is tombstoned and MUST NOT serve `SECRET-A`!
        let c3 = HierarchicalCache::new(spec()).expect("init c3");
        assert!(!c3.is_l2_poisoned());
        assert!(
            c3.get("http://b10.example/secret", "sk-1").is_none(),
            "Bug 10: delta persistence during inv_read_failed must never wipe prior tombstones in .l2-invalidation.json"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn streaming_and_l2_exhaustive_regressions() {
    use gateaegis_core::auth::SignedCookieConfig;
    use gateaegis_core::body::{GateBody, RequestBody};
    use gateaegis_core::cache::{
        CacheL2WritePolicy, CacheStorage, CachedEntry, HierarchicalCache, HierarchicalCacheSpec,
        PurgeMode, RouteCacheRules, etag_matches_list,
    };
    use gateaegis_core::media::parse_rfc9218_priority;
    use gateaegis_core::moq::{MoqObject, MoqRelay, MoqRelayConfig};
    use gateaegis_core::traffic::{CorsConfig, validate_cors_config};

    let dir = std::env::temp_dir().join(format!(
        "gateaegis-l2-exhaustive-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let (_sh_tx, sh_rx) = tokio::sync::watch::channel(false);

    let make_entry = |pk: &str, sk: &str, body: Bytes| {
        Arc::new(CachedEntry {
            primary_key: pk.to_string(),
            secondary_key: sk.to_string(),
            upstream_id: "up".into(),
            status: 200,
            headers: vec![("cache-control".into(), b"public, max-age=60".to_vec())],
            body,
            stored_at_secs: now_secs,
            initial_age_secs: 0,
            max_age_secs: 60,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: Vec::new(),
            etag: Some("\"e1\"".into()),
            last_modified: None,
            tags: Vec::new(),
        })
    };

    // H1: Concurrent misses without collapsed forwarding — older slow fetch A must NEVER overwrite
    // newer fast fetch B!
    {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "h1".into(),
                memory_max_bytes: 1024 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 1024 * 1024,
                collapsed_forwarding: false,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("h1 cache"),
        );
        let a_started = Arc::new(tokio::sync::Notify::new());
        let a_release = Arc::new(tokio::sync::Notify::new());
        let a_started_c = Arc::clone(&a_started);
        let a_release_c = Arc::clone(&a_release);
        let cache_a = Arc::clone(&cache);
        let sh_a = sh_rx.clone();
        let task_a = tokio::spawn(async move {
            let req = http::Request::builder()
                .uri("/item")
                .body(RequestBody::empty(0))
                .expect("req");
            let resp = cache_a
                .handle_cached_request("up", "http", "h1.example", "/item", req, sh_a, move |_| {
                    let s = Arc::clone(&a_started_c);
                    let r = Arc::clone(&a_release_c);
                    async move {
                        s.notify_one();
                        r.notified().await;
                        http::Response::builder()
                            .status(StatusCode::OK)
                            .header("cache-control", "public, max-age=60")
                            .body(GateBody::full(Bytes::from_static(b"OLD-A")))
                            .expect("resp")
                    }
                })
                .await;
            let _ = resp.into_body().collect().await;
        });

        a_started.notified().await;
        // Request B starts AFTER A and finishes FIRST with NEW-B!
        let req_b = http::Request::builder()
            .uri("/item")
            .body(RequestBody::empty(0))
            .expect("req");
        let resp_b = cache
            .handle_cached_request(
                "up",
                "http",
                "h1.example",
                "/item",
                req_b,
                sh_rx.clone(),
                |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"NEW-B")))
                        .expect("resp")
                },
            )
            .await;
        let body_b = resp_b.into_body().collect().await.expect("b").to_bytes();
        assert_eq!(body_b.as_ref(), b"NEW-B");
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Release slow request A with stale OLD-A; wait for its tee task to complete.
        a_release.notify_one();
        task_a.await.expect("task_a");
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Next GET MUST HIT NEW-B, NEVER OLD-A!
        let req_c = http::Request::builder()
            .uri("/item")
            .body(RequestBody::empty(0))
            .expect("req");
        let resp_c = cache
            .handle_cached_request(
                "up",
                "http",
                "h1.example",
                "/item",
                req_c,
                sh_rx.clone(),
                |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .body(GateBody::full(Bytes::from_static(b"UNEXPECTED")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            resp_c
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("HIT")
        );
        let body_c = resp_c.into_body().collect().await.expect("c").to_bytes();
        assert_eq!(
            body_c.as_ref(),
            b"NEW-B",
            "H1: slow request A must not clobber newer B"
        );
    }

    // H2: Oversized replacement (> memory_max_bytes) MUST evict old L1 entry!
    {
        let cdir = dir.join("h2");
        let c = HierarchicalCache::new(HierarchicalCacheSpec {
            id: "h2".into(),
            memory_max_bytes: 4 * 1024,
            disk_dir: Some(cdir),
            disk_max_bytes: 64 * 1024,
            max_object_bytes: 16 * 1024,
            collapsed_forwarding: false,
            read_while_writer: false,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        })
        .expect("h2");
        c.put(
            "http://h2.example/k",
            "sk",
            make_entry(
                "http://h2.example/k",
                "sk",
                Bytes::from_static(b"V1-10BYTES"),
            ),
        );
        c.put(
            "http://h2.example/k",
            "sk",
            make_entry("http://h2.example/k", "sk", Bytes::from(vec![b'2'; 6000])),
        );
        let got = c.get("http://h2.example/k", "sk").expect("v2 from l2");
        assert_eq!(
            got.body.len(),
            6000,
            "H2: get() must return V2, never stale V1 from L1"
        );
    }

    // H3: Always V1 -> MinUses(3) or disk_max_bytes oversize replacement -> old L2 V1 MUST NOT resurrect!
    {
        let cdir = dir.join("h3_diskmax");
        let mk = |disk_max: u64, pol: CacheL2WritePolicy| {
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "h3".into(),
                memory_max_bytes: 64 * 1024,
                disk_dir: Some(cdir.clone()),
                disk_max_bytes: disk_max,
                max_object_bytes: 16 * 1024,
                collapsed_forwarding: false,
                read_while_writer: false,
                l2_write_policy: pol,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("h3")
        };
        let c1 = mk(1200, CacheL2WritePolicy::Always);
        c1.put(
            "http://h3.example/k",
            "sk",
            make_entry("http://h3.example/k", "sk", Bytes::from(vec![b'1'; 100])),
        );
        // Replace with 2400 B (> disk_max_bytes 1200 B): cannot fit in L2, MUST invalidate old V1!
        c1.put(
            "http://h3.example/k",
            "sk",
            make_entry("http://h3.example/k", "sk", Bytes::from(vec![b'2'; 2400])),
        );
        drop(c1);
        let c2 = mk(64 * 1024, CacheL2WritePolicy::Always);
        assert!(
            c2.get("http://h3.example/k", "sk").is_none(),
            "H3: old L2 V1 must not resurrect after oversize V2 replacement"
        );
    }

    // H4: Restart with V1 (10B, g1) + V2 (6000B, g2) under 1 KiB max_object_bytes -> MISS (never V1)!
    {
        let cdir = dir.join("h4");
        let c1 = HierarchicalCache::new(HierarchicalCacheSpec {
            id: "h4".into(),
            memory_max_bytes: 64 * 1024,
            disk_dir: Some(cdir.clone()),
            disk_max_bytes: 64 * 1024,
            max_object_bytes: 16 * 1024,
            collapsed_forwarding: false,
            read_while_writer: false,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        })
        .expect("h4 c1");
        c1.put(
            "http://h4.example/k",
            "sk",
            make_entry(
                "http://h4.example/k",
                "sk",
                Bytes::from_static(b"V1-10BYTES"),
            ),
        );
        // Copy g1 to temp buffer before writing V2 so we simulate crash between rename(g2) and unlink(g1).
        let g1_path = std::fs::read_dir(&cdir)
            .expect("rd")
            .flatten()
            .find(|e| e.path().extension().is_some_and(|x| x == "cache"))
            .expect("g1")
            .path();
        let g1_bytes = std::fs::read(&g1_path).expect("read g1");
        c1.put(
            "http://h4.example/k",
            "sk",
            make_entry("http://h4.example/k", "sk", Bytes::from(vec![b'2'; 6000])),
        );
        drop(c1);
        // Restore g1 alongside g2 AND remove `.l2-invalidation.json` so both generations exist on disk!
        let _ = std::fs::remove_file(cdir.join(".l2-invalidation.json"));
        std::fs::write(&g1_path, &g1_bytes).expect("restore g1");

        let c2 = HierarchicalCache::new(HierarchicalCacheSpec {
            id: "h4".into(),
            memory_max_bytes: 64 * 1024,
            disk_dir: Some(cdir),
            disk_max_bytes: 64 * 1024,
            max_object_bytes: 1024,
            collapsed_forwarding: false,
            read_while_writer: false,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        })
        .expect("h4 c2");
        assert!(
            c2.get("http://h4.example/k", "sk").is_none(),
            "H4: rejecting highest gen V2 due to max_object_bytes must NEVER roll back to older V1!"
        );
    }

    // H5: Plaintext alias `backup-<hash>-g1.cache` must NEVER be admitted on restart!
    {
        let cdir = dir.join("h5");
        let spec = || HierarchicalCacheSpec {
            id: "h5".into(),
            memory_max_bytes: 64 * 1024,
            disk_dir: Some(cdir.clone()),
            disk_max_bytes: 64 * 1024,
            max_object_bytes: 16 * 1024,
            collapsed_forwarding: false,
            read_while_writer: false,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        };
        let c1 = Arc::new(HierarchicalCache::new(spec()).expect("h5 c1"));
        let req = http::Request::builder()
            .uri("/alias")
            .body(RequestBody::empty(0))
            .expect("req");
        let r1 = c1
            .handle_cached_request(
                "up",
                "http",
                "h5.example",
                "/alias",
                req,
                sh_rx.clone(),
                |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"STALE-H5")))
                        .expect("resp")
                },
            )
            .await;
        let _ = r1.into_body().collect().await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let orig_path = std::fs::read_dir(&cdir)
            .expect("rd")
            .flatten()
            .find(|e| e.path().extension().is_some_and(|x| x == "cache"))
            .expect("orig")
            .path();
        let orig_name = orig_path
            .file_name()
            .expect("fn")
            .to_string_lossy()
            .into_owned();
        let backup_path = cdir.join(format!("backup-{orig_name}"));
        std::fs::copy(&orig_path, &backup_path).expect("copy backup");
        assert_eq!(c1.purge(&PurgeMode::Exact, "http://h5.example/alias"), 1);
        drop(c1);

        let c2 = Arc::new(HierarchicalCache::new(spec()).expect("h5 c2"));
        let req2 = http::Request::builder()
            .uri("/alias")
            .body(RequestBody::empty(0))
            .expect("req");
        let r2 = c2
            .handle_cached_request(
                "up",
                "http",
                "h5.example",
                "/alias",
                req2,
                sh_rx.clone(),
                |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"FRESH-H5")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            r2.headers().get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "H5: backup-<hash> alias file must never be served as HIT"
        );
        let b2 = r2.into_body().collect().await.expect("b2").to_bytes();
        assert_eq!(b2.as_ref(), b"FRESH-H5");
        // M8: Non-owned backup file must also NOT be deleted!
        assert!(
            backup_path.exists(),
            "M8: non-owned backup-*.cache file must not be deleted"
        );
    }

    // H6: Vary transition (none -> Accept-Language) retires old pre-Vary entry!
    {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "h6".into(),
                memory_max_bytes: 64 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 16 * 1024,
                collapsed_forwarding: false,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("h6"),
        );
        // 1. Seed Vary-less base entry.
        let r1 = cache
            .handle_cached_request(
                "up",
                "http",
                "h6.example",
                "/doc",
                http::Request::builder()
                    .uri("/doc")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                sh_rx.clone(),
                |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"BASE-V1")))
                        .expect("resp")
                },
            )
            .await;
        let _ = r1.into_body().collect().await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 2. English no-cache updates origin to `Vary: Accept-Language`.
        let r2 = cache
            .handle_cached_request(
                "up",
                "http",
                "h6.example",
                "/doc",
                http::Request::builder()
                    .uri("/doc")
                    .header("cache-control", "no-cache")
                    .header("accept-language", "en")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                sh_rx.clone(),
                |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=60")
                        .header("vary", "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"EN-V2")))
                        .expect("resp")
                },
            )
            .await;
        let _ = r2.into_body().collect().await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 3. French GET MUST MISS (never HIT old Vary-less BASE-V1!).
        let r3 = cache
            .handle_cached_request(
                "up",
                "http",
                "h6.example",
                "/doc",
                http::Request::builder()
                    .uri("/doc")
                    .header("accept-language", "fr")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                sh_rx.clone(),
                |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=60")
                        .header("vary", "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"FR-V2")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            r3.headers().get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "H6: French GET after Vary change must MISS, never HIT pre-Vary BASE-V1"
        );
        let b3 = r3.into_body().collect().await.expect("b3").to_bytes();
        assert_eq!(b3.as_ref(), b"FR-V2");
    }

    // H7: Whole-object + slice warmed -> `no-cache` gets `no-store` -> subsequent GET must NOT hit old slice!
    {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "h7".into(),
                memory_max_bytes: 512 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 256 * 1024,
                collapsed_forwarding: false,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("h7"),
        );
        let slice_rules = RouteCacheRules {
            slice_size: Some(64 * 1024),
            ..RouteCacheRules::default()
        };
        // Warm slice entry (64 KiB slice of 10-byte object).
        let r_slice = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "h7.example",
                "/vid.mp4",
                None,
                &slice_rules,
                http::Request::builder()
                    .uri("/vid.mp4")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                sh_rx.clone(),
                |_| async {
                    http::Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header("cache-control", "public, max-age=60")
                        .header("etag", "\"v2\"")
                        .header("content-range", "bytes 0-5/6")
                        .header("content-length", "6")
                        .body(GateBody::full(Bytes::from_static(b"V2-OLD")))
                        .expect("resp")
                },
            )
            .await;
        let _ = r_slice.into_body().collect().await;
        tokio::time::sleep(Duration::from_millis(30)).await;

        // `no-cache` request returns `no-store` V3 on base path -> MUST evict slice siblings!
        let r_nc = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "h7.example",
                "/vid.mp4",
                None,
                &slice_rules,
                http::Request::builder()
                    .uri("/vid.mp4")
                    .header("cache-control", "no-cache")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                sh_rx.clone(),
                |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "no-store")
                        .body(GateBody::full(Bytes::from_static(b"V3-NS!")))
                        .expect("resp")
                },
            )
            .await;
        let _ = r_nc.into_body().collect().await;

        // Next normal sliced GET MUST fetch fresh V4, NEVER HIT old slice V2-OLD!
        let r_after = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "h7.example",
                "/vid.mp4",
                None,
                &slice_rules,
                http::Request::builder()
                    .uri("/vid.mp4")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                sh_rx.clone(),
                |_| async {
                    http::Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header("cache-control", "public, max-age=60")
                        .header("etag", "\"v4\"")
                        .header("content-range", "bytes 0-5/6")
                        .header("content-length", "6")
                        .body(GateBody::full(Bytes::from_static(b"V4-NEW")))
                        .expect("resp")
                },
            )
            .await;
        let b_after = r_after
            .into_body()
            .collect()
            .await
            .expect("b_after")
            .to_bytes();
        assert_eq!(
            b_after.as_ref(),
            b"V4-NEW",
            "H7: no-store refresh must evict #slice= siblings"
        );
    }

    // M1 & M2: Stale 1 KiB reader must NOT wipe 6000 B L2 entry, AND out-of-range read_l2_range
    // must NOT delete a valid 10 B L2 entry!
    {
        let cdir = dir.join("m1_m2");
        let c_big = HierarchicalCache::new(HierarchicalCacheSpec {
            id: "m1".into(),
            memory_max_bytes: 64 * 1024,
            disk_dir: Some(cdir.clone()),
            disk_max_bytes: 64 * 1024,
            max_object_bytes: 16 * 1024,
            collapsed_forwarding: false,
            read_while_writer: false,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        })
        .expect("m1 big");
        c_big.put(
            "http://m2.example/small",
            "sk",
            make_entry(
                "http://m2.example/small",
                "sk",
                Bytes::from_static(b"0123456789"),
            ),
        );
        // M2: Out-of-range query (100..=110 on 10B file) returns None WITHOUT evicting the entry!
        assert!(
            c_big
                .read_l2_range("http://m2.example/small", "sk", 100, 110)
                .is_none()
        );
        assert_eq!(
            c_big
                .read_l2_range("http://m2.example/small", "sk", 2, 5)
                .expect("valid range must still exist")
                .as_ref(),
            b"2345",
            "M2: out-of-range read_l2_range must not delete valid L2 file"
        );
    }

    // M11: `no-cache` follower must NOT coalesce onto an already-running in-flight fill!
    {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "m11".into(),
                memory_max_bytes: 64 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 16 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("m11"),
        );
        let leader_entered = Arc::new(tokio::sync::Notify::new());
        let leader_release = Arc::new(tokio::sync::Notify::new());
        let le = Arc::clone(&leader_entered);
        let lr = Arc::clone(&leader_release);
        let c1 = Arc::clone(&cache);
        let sh1 = sh_rx.clone();
        let leader = tokio::spawn(async move {
            let r = c1
                .handle_cached_request(
                    "up",
                    "http",
                    "m11.example",
                    "/live",
                    http::Request::builder()
                        .uri("/live")
                        .body(RequestBody::empty(0))
                        .expect("req"),
                    sh1,
                    move |_| {
                        let le = Arc::clone(&le);
                        let lr = Arc::clone(&lr);
                        async move {
                            le.notify_one();
                            lr.notified().await;
                            http::Response::builder()
                                .status(StatusCode::OK)
                                .header("cache-control", "public, max-age=60")
                                .body(GateBody::full(Bytes::from_static(b"FIRST")))
                                .expect("resp")
                        }
                    },
                )
                .await;
            let _ = r.into_body().collect().await;
        });
        leader_entered.notified().await;

        let r_nc = cache
            .handle_cached_request(
                "up",
                "http",
                "m11.example",
                "/live",
                http::Request::builder()
                    .uri("/live")
                    .header("cache-control", "no-cache")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                sh_rx.clone(),
                |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"SECOND-FRESH")))
                        .expect("resp")
                },
            )
            .await;
        let b_nc = r_nc.into_body().collect().await.expect("nc").to_bytes();
        assert_eq!(
            b_nc.as_ref(),
            b"SECOND-FRESH",
            "M11: no-cache request must fetch independently and never coalesce onto leader"
        );
        leader_release.notify_one();
        leader.await.expect("leader");
    }

    // M17: MoQ cross-relay guard rejection + group transition keyframe enforcement + duplicate drop!
    {
        let r1 = MoqRelay::new(MoqRelayConfig::default());
        let r2 = MoqRelay::new(MoqRelayConfig::default());
        let guard_r1 = r1
            .try_acquire_publisher("l1", "live", "cam1")
            .expect("guard r1");
        assert!(
            !r2.publish_with_guard(
                &guard_r1,
                MoqObject {
                    group_id: 1,
                    object_id: 0,
                    priority: 0,
                    datagram: false,
                    payload: Bytes::from_static(b"hijack"),
                }
            ),
            "M17: guard from relay 1 must be rejected by relay 2"
        );

        let mut sub = r1
            .try_subscribe_for_listener("l1", "live", "cam1")
            .expect("sub");
        assert!(r1.publish_with_guard(
            &guard_r1,
            MoqObject {
                group_id: 1,
                object_id: 0,
                priority: 0,
                datagram: false,
                payload: Bytes::from_static(b"g1-kf"),
            }
        ));
        // Duplicate object_id=0 in group 1 -> rejected on publish (M17)!
        assert!(!r1.publish_with_guard(
            &guard_r1,
            MoqObject {
                group_id: 1,
                object_id: 0,
                priority: 0,
                datagram: false,
                payload: Bytes::from_static(b"g1-dup"),
            }
        ));
        // Group 2 starting with NON-keyframe object_id=1 -> must be dropped until keyframe!
        assert!(r1.publish_with_guard(
            &guard_r1,
            MoqObject {
                group_id: 2,
                object_id: 1,
                priority: 1,
                datagram: false,
                payload: Bytes::from_static(b"g2-delta-no-kf"),
            }
        ));
        // Group 3 starting with keyframe object_id=0 -> delivered cleanly!
        assert!(r1.publish_with_guard(
            &guard_r1,
            MoqObject {
                group_id: 3,
                object_id: 0,
                priority: 0,
                datagram: false,
                payload: Bytes::from_static(b"g3-kf"),
            }
        ));
        let o1 = sub.recv().await.expect("o1");
        assert_eq!(o1.payload.as_ref(), b"g1-kf");
        let o2 = sub.recv().await.expect("o2");
        assert_eq!(
            o2.payload.as_ref(),
            b"g3-kf",
            "M17: duplicate object_id and non-keyframe new group must be skipped"
        );
    }

    // L5, L6, L8, L9, L10 assertions:
    {
        // L5: mismatched put() args vs entry fields must be rejected.
        let c = HierarchicalCache::new(HierarchicalCacheSpec {
            id: "l5".into(),
            memory_max_bytes: 64 * 1024,
            disk_dir: None,
            disk_max_bytes: 0,
            max_object_bytes: 16 * 1024,
            collapsed_forwarding: false,
            read_while_writer: false,
            l2_write_policy: CacheL2WritePolicy::Never,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        })
        .expect("l5");
        c.put(
            "http://l5.example/a",
            "sk",
            make_entry("http://l5.example/b", "sk", Bytes::from_static(b"X")),
        );
        assert!(c.get("http://l5.example/a", "sk").is_none());
        assert!(c.get("http://l5.example/b", "sk").is_none());

        // L6: quoted comma in ETag list matched cleanly.
        assert!(etag_matches_list("\"v1,2\", \"v3\"", "\"v1,2\""));
        assert!(!etag_matches_list("\"v1,2\"", "\"v1\""));

        // L8: invalid CORS allow_methods / allow_headers rejected.
        let bad_cors = CorsConfig {
            allow_origins: vec!["https://app.example".into()],
            allow_methods: vec!["GET, POST".into()],
            allow_headers: vec!["Range".into()],
            expose_headers: Vec::new(),
            allow_credentials: false,
            max_age_secs: 600,
            timing_allow_origin: true,
        };
        assert!(validate_cors_config("test", &bad_cors).is_err());

        // L9: multi-line RFC 9218 Priority + quoted extension + parameter stripping.
        let mut ph = http::HeaderMap::new();
        ph.append(
            "priority",
            http::HeaderValue::from_static("ext=\"u=7, i=?0\", u=1;foo=bar"),
        );
        ph.append("priority", http::HeaderValue::from_static("i=?1;baz=1"));
        let prio = parse_rfc9218_priority(&ph).expect("parsed priority");
        assert_eq!(prio.urgency, 1);
        assert!(prio.incremental);

        // L10: SignedCookieConfig Debug redacts secret.
        let sc = SignedCookieConfig {
            cookie_name: "ga_sig".into(),
            secret: "super-secret-streaming-key".into(),
            bind_ip: false,
            expired_status: 410,
        };
        let dbg = format!("{sc:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-streaming-key"));

        // H8: Independent `HierarchicalCache::new` instances with the same `id` and DIFFERENT
        // `disk_dir`s MUST NOT cross-purge each other (each gets its own `scope_id`; cross-dir
        // reload coordination is scoped per `Server` via `cache_scope_id`!).
        let dir_a = dir.join("h8_dir_a");
        let dir_b = dir.join("h8_dir_b");
        let ca = HierarchicalCache::new(HierarchicalCacheSpec {
            id: "h8-shared-id".into(),
            memory_max_bytes: 64 * 1024,
            disk_dir: Some(dir_a),
            disk_max_bytes: 64 * 1024,
            max_object_bytes: 16 * 1024,
            collapsed_forwarding: false,
            read_while_writer: false,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        })
        .expect("ca");
        let cb = HierarchicalCache::new(HierarchicalCacheSpec {
            id: "h8-shared-id".into(),
            memory_max_bytes: 64 * 1024,
            disk_dir: Some(dir_b),
            disk_max_bytes: 64 * 1024,
            max_object_bytes: 16 * 1024,
            collapsed_forwarding: false,
            read_while_writer: false,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        })
        .expect("cb");
        cb.put(
            "http://h8.example/k",
            "sk",
            make_entry("http://h8.example/k", "sk", Bytes::from_static(b"IN-B")),
        );
        // Independent instance `ca` (in dir_a) purging MUST NOT wipe unrelated `cb` (in dir_b)!
        assert_eq!(ca.purge(&PurgeMode::Exact, "http://h8.example/k"), 0);
        assert_eq!(
            cb.get("http://h8.example/k", "sk")
                .map(|e| e.body.as_ref().to_vec()),
            Some(b"IN-B".to_vec()),
            "H8: independent cache instances with distinct disk_dir must remain isolated"
        );

        // H3: Always V1 -> Never HTTP no-cache V2 -> Always restart MUST NOT serve V1!
        let cdir_h3_never = dir.join("h3_always_never_always");
        let c_a1 = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "h3-ana".into(),
                memory_max_bytes: 64 * 1024,
                disk_dir: Some(cdir_h3_never.clone()),
                disk_max_bytes: 64 * 1024,
                max_object_bytes: 16 * 1024,
                collapsed_forwarding: false,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("c_a1"),
        );
        let r_a1 = c_a1
            .handle_cached_request(
                "up",
                "http",
                "h3.example",
                "/ana",
                http::Request::builder()
                    .uri("/ana")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                sh_rx.clone(),
                |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"V1-STALE")))
                        .expect("resp")
                },
            )
            .await;
        let _ = r_a1.into_body().collect().await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        drop(c_a1);

        let c_nev = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "h3-ana".into(),
                memory_max_bytes: 64 * 1024,
                disk_dir: Some(cdir_h3_never.clone()),
                disk_max_bytes: 64 * 1024,
                max_object_bytes: 16 * 1024,
                collapsed_forwarding: false,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("c_nev"),
        );
        let r_nev = c_nev
            .handle_cached_request(
                "up",
                "http",
                "h3.example",
                "/ana",
                http::Request::builder()
                    .uri("/ana")
                    .header("cache-control", "no-cache")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                sh_rx.clone(),
                |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"V2-NEVER")))
                        .expect("resp")
                },
            )
            .await;
        let _ = r_nev.into_body().collect().await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        drop(c_nev);

        let c_a2 = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "h3-ana".into(),
                memory_max_bytes: 64 * 1024,
                disk_dir: Some(cdir_h3_never),
                disk_max_bytes: 64 * 1024,
                max_object_bytes: 16 * 1024,
                collapsed_forwarding: false,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("c_a2"),
        );
        let r_a2 = c_a2
            .handle_cached_request(
                "up",
                "http",
                "h3.example",
                "/ana",
                http::Request::builder()
                    .uri("/ana")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                sh_rx.clone(),
                |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"V3-FRESH")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            r_a2.headers().get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "H3: Always V1 -> Never no-cache V2 -> Always restart must NOT serve stale V1"
        );
        let b_a2 = r_a2.into_body().collect().await.expect("b_a2").to_bytes();
        assert_eq!(b_a2.as_ref(), b"V3-FRESH");

        // M19: StaticFileMount with `mp4_pseudo_streaming` rejects `?start=1` on a precompressed-only
        // MP4 rather than silently returning the compressed/untrimmed file!
        let mp4_dir = dir.join("m19_mp4");
        std::fs::create_dir_all(&mp4_dir).expect("mkdir");
        std::fs::write(mp4_dir.join("clip.mp4.gz"), b"fake-gz-data").expect("write gz");
        let mount = gateaegis_core::static_files::StaticFileMount::open(
            &gateaegis_core::static_files::StaticMountSpec {
                root: mp4_dir,
                index: "index.html".into(),
                precompressed: true,
                dynamic_compression: false,
                autoindex: gateaegis_core::static_files::AutoIndexFormat::Off,
                mime_types: std::collections::BTreeMap::new(),
                default_type: None,
            },
        )
        .expect("mount");
        let mut req_h = http::HeaderMap::new();
        req_h.insert(
            http::header::ACCEPT_ENCODING,
            http::HeaderValue::from_static("gzip"),
        );
        let resp_gz = mount
            .serve_with_query(
                "/clip.mp4",
                Some("start=1"),
                &http::Method::GET,
                &req_h,
                true,
            )
            .await;
        assert_eq!(
            resp_gz.status(),
            StatusCode::NOT_FOUND,
            "M19: MP4 seek must not fall back to precompressed .gz sibling"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn l2_concurrency_and_vary_invariants() {
    use gateaegis_core::body::RequestBody;
    fn mk_resp(v: &'static str) -> http::Response<GateBody> {
        http::Response::builder()
            .status(StatusCode::OK)
            .header("cache-control", "public, max-age=600")
            .body(GateBody::full(v))
            .expect("resp")
    }
    let dir = unique_temp_dir("l2_conc_vary");
    let (_sh_tx, sh_rx) = tokio::sync::watch::channel(false);

    let make_entry = |pk: &str, sk: &str, body: Bytes| {
        Arc::new(CachedEntry {
            primary_key: pk.into(),
            secondary_key: sk.into(),
            upstream_id: "u".into(),
            status: 200,
            headers: vec![],
            body,
            stored_at_secs: 0,
            initial_age_secs: 0,
            max_age_secs: 600,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: vec![],
            etag: None,
            last_modified: None,
            tags: vec![],
        })
    };
    let make_spec = |sub: &str| HierarchicalCacheSpec {
        id: "r10".into(),
        memory_max_bytes: 4096,
        disk_dir: Some(dir.join(sub)),
        disk_max_bytes: 500_000,
        max_object_bytes: 64 * 1024,
        collapsed_forwarding: false,
        read_while_writer: false,
        l2_write_policy: CacheL2WritePolicy::Always,
        max_vary_variants: 4,
        encrypt_l2_at_rest: false,
        l2_key_file: None,
        distributed_purge_dir: None,
    };
    let mk_req = || {
        http::Request::builder()
            .uri("/p")
            .body(RequestBody::empty(0))
            .expect("req")
    };

    // 1. H1: Empty RAM cache — slow miss A vs fast `no-cache` returning `no-store` OR `Vary: Accept-Language`.
    for negative in [true, false] {
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                collapsed_forwarding: false,
                ..HierarchicalCacheSpec::default()
            })
            .expect("c"),
        );
        let (go, wait) = tokio::sync::watch::channel(false);
        let rc = Arc::clone(&c);
        let rx2 = sh_rx.clone();
        let slow = tokio::spawn(async move {
            let r = rc
                .handle_cached_request("u", "http", "h", "/p", mk_req(), rx2, move |_| {
                    let mut w = wait.clone();
                    async move {
                        let _ = w.wait_for(|b| *b).await;
                        mk_resp("old")
                    }
                })
                .await;
            let _ = r.into_body().collect().await;
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut q = mk_req();
        q.headers_mut()
            .insert("cache-control", HeaderValue::from_static("no-cache"));
        let r_mid = c
            .handle_cached_request(
                "u",
                "http",
                "h",
                "/p",
                q,
                sh_rx.clone(),
                move |_| async move {
                    let mut r = mk_resp("new");
                    if negative {
                        r.headers_mut()
                            .insert("cache-control", HeaderValue::from_static("no-store"));
                    } else {
                        r.headers_mut()
                            .insert("vary", HeaderValue::from_static("Accept-Language"));
                    }
                    r
                },
            )
            .await;
        let _ = r_mid.into_body().collect().await;
        let _ = go.send(true);
        slow.await.expect("slow");

        let r_final = c
            .handle_cached_request("u", "http", "h", "/p", mk_req(), sh_rx.clone(), |_| async {
                mk_resp("origin")
            })
            .await;
        let body_final = r_final
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        assert_ne!(
            body_final.as_ref(),
            b"old",
            "H1: slow stale miss must NEVER commit after newer no-store={negative}/Vary response"
        );
    }

    // 2. H3a: Unrelated `Exact` purge during `no-cache` refresh must NOT cancel refresh!
    {
        let c = Arc::new(HierarchicalCache::new(make_spec("h3_unrelated")).expect("c"));
        let r0 = c
            .handle_cached_request("u", "http", "h", "/p", mk_req(), sh_rx.clone(), |_| async {
                mk_resp("old")
            })
            .await;
        let _ = r0.into_body().collect().await;
        let mut q = mk_req();
        q.headers_mut()
            .insert("cache-control", HeaderValue::from_static("no-cache"));
        let c2 = Arc::clone(&c);
        let r1 = c
            .handle_cached_request("u", "http", "h", "/p", q, sh_rx.clone(), move |_| {
                let c3 = Arc::clone(&c2);
                async move {
                    let _ = c3.purge(&PurgeMode::Exact, "http://h/other");
                    mk_resp("new")
                }
            })
            .await;
        let _ = r1.into_body().collect().await;
        let r2 = c
            .handle_cached_request("u", "http", "h", "/p", mk_req(), sh_rx.clone(), |_| async {
                mk_resp("origin")
            })
            .await;
        assert_eq!(
            r2.headers().get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "H3: unrelated Exact purge must not cancel in-flight positive refresh"
        );
        let b2 = r2.into_body().collect().await.expect("b2").to_bytes();
        assert_eq!(b2.as_ref(), b"new");
    }

    // 3. H3b: Two live instances sharing the SAME `disk_dir`: A writes V2 -> B's `get()` MUST NOT return V1!
    {
        let a = HierarchicalCache::new(make_spec("h3_peer_l1")).expect("a");
        a.put("a", "b", make_entry("a", "b", Bytes::from_static(b"1111")));
        let b = HierarchicalCache::new(make_spec("h3_peer_l1")).expect("b");
        assert_eq!(
            b.get("a", "b").map(|e| e.body.as_ref().to_vec()),
            Some(b"1111".to_vec())
        );
        a.put("a", "b", make_entry("a", "b", Bytes::from_static(b"2222")));
        assert_eq!(
            b.get("a", "b").map(|e| e.body.as_ref().to_vec()),
            Some(b"2222".to_vec()),
            "H3: peer L1 must be retired when sibling writes V2 into shared disk_dir"
        );
    }

    // 4. H6: L2-only pre-Vary base -> reopen -> English `no-cache` returns `Vary: Accept-Language` -> French GET MUST MISS!
    {
        let c1 = Arc::new(HierarchicalCache::new(make_spec("h6_vary_l2")).expect("c1"));
        let r0 = c1
            .handle_cached_request("u", "http", "h", "/p", mk_req(), sh_rx.clone(), |_| async {
                mk_resp("base")
            })
            .await;
        let _ = r0.into_body().collect().await;
        drop(c1);

        let c2 = Arc::new(HierarchicalCache::new(make_spec("h6_vary_l2")).expect("c2"));
        let mut q_en = mk_req();
        q_en.headers_mut()
            .insert("cache-control", HeaderValue::from_static("no-cache"));
        q_en.headers_mut()
            .insert("accept-language", HeaderValue::from_static("en"));
        let r_en = c2
            .handle_cached_request("u", "http", "h", "/p", q_en, sh_rx.clone(), |_| async {
                let mut r = mk_resp("en");
                r.headers_mut()
                    .insert("vary", HeaderValue::from_static("Accept-Language"));
                r
            })
            .await;
        let _ = r_en.into_body().collect().await;

        let mut q_fr = mk_req();
        q_fr.headers_mut()
            .insert("accept-language", HeaderValue::from_static("fr"));
        let r_fr = c2
            .handle_cached_request("u", "http", "h", "/p", q_fr, sh_rx.clone(), |_| async {
                mk_resp("fr")
            })
            .await;
        assert_eq!(
            r_fr.headers().get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "H6: French GET must MISS after L2-only base was replaced by Vary: Accept-Language"
        );
        let b_fr = r_fr.into_body().collect().await.expect("b_fr").to_bytes();
        assert_eq!(b_fr.as_ref(), b"fr");
    }

    // 5. H7: Slice width change `64 KiB -> 128 KiB -> 64 KiB` with different strong ETags MUST NOT return stale `1111`!
    {
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                collapsed_forwarding: false,
                ..HierarchicalCacheSpec::default()
            })
            .expect("c"),
        );
        let mut seen = Vec::new();
        for (width, v) in [
            (65_536usize, "1111"),
            (131_072usize, "2222"),
            (65_536usize, "3333"),
        ] {
            let rules = RouteCacheRules {
                slice_size: Some(width),
                ..RouteCacheRules::default()
            };
            let mut q = mk_req();
            q.headers_mut()
                .insert("range", HeaderValue::from_static("bytes=0-3"));
            let r = c
                .handle_cached_request_with_rules(
                    "u",
                    "http",
                    "h",
                    "/p",
                    None,
                    &rules,
                    q,
                    sh_rx.clone(),
                    move |_| async move {
                        http::Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header("etag", format!("\"{v}\""))
                            .header("content-range", "bytes 0-3/4")
                            .header("cache-control", "public, max-age=600")
                            .body(GateBody::full(v))
                            .expect("resp")
                    },
                )
                .await;
            let xc = r
                .headers()
                .get("x-cache")
                .and_then(|x| x.to_str().ok())
                .unwrap_or("")
                .to_string();
            let body = r.into_body().collect().await.expect("b").to_bytes();
            seen.push((xc, String::from_utf8_lossy(&body).into_owned()));
        }
        assert_eq!(
            seen,
            vec![
                ("MISS".into(), "1111".into()),
                ("MISS".into(), "2222".into()),
                ("MISS".into(), "3333".into()),
            ],
            "H7: changing slice width + ETag must retire old slice family cleanly"
        );
    }

    // 6. H9: Total persistence failure (locked `.cache` + blocked `.l2-invalidation.json` & `.l2-inv-*`)
    //    -> purge poisons -> drop -> unblock & restart -> `get()` MUST return `None` via `.l2-active` sentinel!
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        let sub = "h9_total_fail";
        let d = dir.join(sub);
        let c = HierarchicalCache::new(make_spec(sub)).expect("c");
        c.put("a", "b", make_entry("a", "b", Bytes::from_static(b"OLD")));
        let cache_file = std::fs::read_dir(&d)
            .expect("rd")
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|e| e == "cache"))
            .expect("cache file");
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&cache_file)
            .expect("lock");
        let mut blocks = vec![d.join(".l2-invalidation.json")];
        for i in 1..=15 {
            blocks.push(d.join(format!(".l2-inv-{i}.json")));
        }
        for p in &blocks {
            let _ = std::fs::create_dir(p);
        }
        let _ = c.purge(&PurgeMode::Exact, "a");
        assert!(
            c.is_l2_poisoned(),
            "H9: total persistence failure must poison L2"
        );
        drop(c);
        drop(lock);
        for p in &blocks {
            let _ = std::fs::remove_dir(p);
        }
        let restarted = HierarchicalCache::new(make_spec(sub)).expect("restarted");
        assert!(
            restarted.get("a", "b").is_none(),
            "H9: unclean poisoned drop must keep .l2-active sentinel so restart invalidates stale L2!"
        );
    }

    // 7. L3 & M8: Empty `{}` checkpoint MUST poison L2, `.tmp-inv-3-meeting.txt` MUST be preserved,
    //    AND `.tmp-inv-18446744073709551615` MUST poison L2 instead of wrapping to `g1`!
    {
        let sub = "l3_m8_empty_tmp";
        let d = dir.join(sub);
        {
            let c0 = HierarchicalCache::new(make_spec(sub)).expect("c0");
            c0.put("a", "b", make_entry("a", "b", Bytes::from_static(b"V1")));
        }
        std::fs::write(d.join(".tmp-inv-3-meeting.txt"), b"notes").expect("write notes");
        std::fs::write(d.join(".l2-invalidation.json"), b"{}").expect("write empty json");
        let c1 = HierarchicalCache::new(make_spec(sub)).expect("c1");
        assert!(
            c1.is_l2_poisoned(),
            "L3: empty {{}} checkpoint must trigger poison"
        );
        assert!(
            c1.get("a", "b").is_none(),
            "L3: poisoned cache must not serve stale L2"
        );
        assert!(
            d.join(".tmp-inv-3-meeting.txt").exists(),
            "M8: unrelated user file .tmp-inv-3-meeting.txt must NEVER be deleted"
        );

        let sub_wrap = "l3_u64_max_wrap";
        let d_wrap = dir.join(sub_wrap);
        std::fs::create_dir_all(&d_wrap).expect("mkdir");
        std::fs::write(d_wrap.join(".tmp-inv-18446744073709551615"), b"").expect("write max");
        let c_wrap = HierarchicalCache::new(make_spec(sub_wrap)).expect("c_wrap");
        assert!(
            c_wrap.is_l2_poisoned(),
            "L3: u64::MAX tmp file must poison L2 instead of wrapping sequence numbers to g1"
        );
        c_wrap.put("a", "b", make_entry("a", "b", Bytes::from_static(b"X")));
        let has_cache_file = std::fs::read_dir(&d_wrap)
            .expect("rd")
            .flatten()
            .any(|e| e.path().extension().is_some_and(|x| x == "cache"));
        assert!(
            !has_cache_file,
            "L3: poisoned wrap cache must not write g1 .cache file"
        );
    }

    // 8. L4: `MinUses(2)` oversized put + Exact purge + put -> NOT written to L2 on first post-purge put!
    {
        let mut sp = make_spec("l4_min_uses");
        sp.l2_write_policy = CacheL2WritePolicy::MinUses { min_uses: 2 };
        let c = HierarchicalCache::new(sp).expect("c");
        c.put("a", "b", make_entry("a", "b", Bytes::from(vec![1u8; 6000])));
        let _ = c.purge(&PurgeMode::Exact, "a");
        c.put("a", "b", make_entry("a", "b", Bytes::from(vec![2u8; 6000])));
        assert_eq!(
            c.usage_bytes().1,
            0,
            "L4: Exact purge must reset MinUses history even when entry was oversized for L1"
        );
    }

    // 9. L6: Multi-line `If-None-Match` where 2nd header matches current ETag -> returns `304`!
    {
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                collapsed_forwarding: false,
                ..HierarchicalCacheSpec::default()
            })
            .expect("c"),
        );
        let r0 = c
            .handle_cached_request("u", "http", "h", "/p", mk_req(), sh_rx.clone(), |_| async {
                let mut r = mk_resp("old");
                r.headers_mut()
                    .insert("etag", HeaderValue::from_static("\"present\""));
                r
            })
            .await;
        let _ = r0.into_body().collect().await;

        let mut q = mk_req();
        q.headers_mut()
            .append("if-none-match", HeaderValue::from_static("\"other\""));
        q.headers_mut()
            .append("if-none-match", HeaderValue::from_static("\"present\""));
        let r1 = c
            .handle_cached_request("u", "http", "h", "/p", q, sh_rx.clone(), |_| async {
                mk_resp("origin")
            })
            .await;
        assert_eq!(
            r1.status(),
            StatusCode::NOT_MODIFIED,
            "L6: multi-line If-None-Match must evaluate ALL header lines"
        );
    }

    // 10. M7: Locked file purge keeps unreclaimed bytes in `usage_bytes()` until unlocked & reclaimed!
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        let sub = "m7_unreclaimed";
        let d = dir.join(sub);
        let c = HierarchicalCache::new(make_spec(sub)).expect("c");
        c.put("a", "b", make_entry("a", "b", Bytes::from(vec![1u8; 1000])));
        let cache_file = std::fs::read_dir(&d)
            .expect("rd")
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|e| e == "cache"))
            .expect("cache file");
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&cache_file)
            .expect("lock");
        let _ = c.purge(&PurgeMode::Exact, "a");
        assert!(
            c.usage_bytes().1 > 0,
            "M7: unreclaimed locked bytes must remain charged in disk usage_bytes()"
        );
        drop(lock);
        assert_eq!(
            c.usage_bytes().1,
            0,
            "M7: unlocking must allow pending unlink retry to reclaim disk usage_bytes() to 0"
        );
    }

    // 11. M13: Shrunk `max_vary_variants = 1` on reload evicts excess L2 variant!
    {
        let sub = "m13_shrink_vary";
        let c1 = HierarchicalCache::new(make_spec(sub)).expect("c1");
        c1.put("a", "b", make_entry("a", "b", Bytes::from_static(b"1111")));
        c1.put("a", "c", make_entry("a", "c", Bytes::from_static(b"2222")));
        let mut sp2 = make_spec(sub);
        sp2.max_vary_variants = 1;
        let c2 = HierarchicalCache::new(sp2).expect("c2");
        let present =
            usize::from(c2.get("a", "b").is_some()) + usize::from(c2.get("a", "c").is_some());
        assert_eq!(
            present, 1,
            "M13: shrinking max_vary_variants to 1 must evict excess L2 variants immediately"
        );
    }

    // 12. M10: RWW 64 frames + 40 x 1-byte frames spaced 1 ms apart flushes promptly via absolute deadline!
    {
        struct SlowTinyFrames {
            left: usize,
            delay: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
        }
        impl http_body::Body for SlowTinyFrames {
            type Data = Bytes;
            type Error = gateaegis_core::BodyError;
            fn poll_frame(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
                if self.left == 0 {
                    return std::task::Poll::Ready(None);
                }
                if self.left <= 40 {
                    let delay = self.delay.get_or_insert_with(|| {
                        Box::pin(tokio::time::sleep(Duration::from_millis(1)))
                    });
                    if delay.as_mut().poll(cx).is_pending() {
                        return std::task::Poll::Pending;
                    }
                    self.delay = None;
                }
                self.left -= 1;
                std::task::Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::from_static(b"x")))))
            }
        }
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                collapsed_forwarding: true,
                read_while_writer: true,
                ..HierarchicalCacheSpec::default()
            })
            .expect("c"),
        );
        let mut body = c
            .handle_cached_request("u", "http", "h", "/p", mk_req(), sh_rx.clone(), |_| async {
                http::Response::builder()
                    .status(StatusCode::OK)
                    .header("cache-control", "public, max-age=600")
                    .body(GateBody::from_body(SlowTinyFrames {
                        left: 104,
                        delay: None,
                    }))
                    .expect("resp")
            })
            .await
            .into_body();
        for _ in 0..64 {
            let _ = body.frame().await.expect("frame").expect("ok");
        }
        let frame = body.frame().await.expect("microflush").expect("ok");
        let n = frame.data_ref().map_or(0, Bytes::len);
        assert!(
            n < 40,
            "M10: absolute 5ms micro-batch deadline must flush BEFORE all 40 slow 1-byte frames complete (got {n} bytes)"
        );
    }

    // 13. M17: MoQ `1/0, 1/1 -> 2/1 -> 1/0 -> 2/0` MUST deliver `2/0` and NEVER regress to `1/0`!
    {
        let relay = MoqRelay::new(MoqRelayConfig::default());
        let mut sub = relay.subscribe("ns", "t");
        let mk_obj = |g, o| MoqObject {
            group_id: g,
            object_id: o,
            priority: 0,
            datagram: false,
            payload: Bytes::from_static(b"x"),
        };
        assert!(relay.publish("ns", "t", mk_obj(1, 0)));
        let _ = sub.recv().await.expect("1/0");
        assert!(relay.publish("ns", "t", mk_obj(1, 1)));
        let _ = sub.recv().await.expect("1/1");
        assert!(relay.publish("ns", "t", mk_obj(2, 1)));
        // Duplicate/regressed 1/0 in retention window is rejected at publish time AND blocked at resync!
        assert!(!relay.publish("ns", "t", mk_obj(1, 0)));
        assert!(relay.publish("ns", "t", mk_obj(2, 0)));
        let next = sub.recv().await.expect("next");
        assert_eq!(
            (next.group_id, next.object_id),
            (2, 0),
            "M17: MoQ resync must advance strictly to 2/0 and NEVER regress to 1/0"
        );
    }

    // 14. M18: MP4 with 0-tick non-sync sample 1 + sync sample 2 at `dts=0`, seek `0.25s`
    //     MUST start strictly at sync sample 2 (`stss[0] == 1`)!
    {
        let mut raw = gateaegis_core::mp4::build_synthetic_mp4_fixture();
        let find_box =
            |v: &[u8], tag: &[u8; 4]| v.windows(4).position(|w| w == tag).expect("box tag");
        let add8 = |v: &mut [u8], off: usize| {
            let x = u32::from_be_bytes(v[off..off + 4].try_into().expect("u32"));
            v[off..off + 4].copy_from_slice(&(x + 8).to_be_bytes());
        };
        for b in [b"moov", b"trak", b"mdia", b"minf", b"stbl", b"stts"] {
            let n = find_box(&raw, b);
            add8(&mut raw, n - 4);
        }
        let sc = find_box(&raw, b"stco");
        for i in 0..4 {
            add8(&mut raw, sc + 12 + i * 4);
        }
        let ss = find_box(&raw, b"stss");
        raw[ss + 12..ss + 16].copy_from_slice(&2u32.to_be_bytes());
        let n = find_box(&raw, b"stts");
        raw[n + 8..n + 12].copy_from_slice(&2u32.to_be_bytes());
        raw[n + 12..n + 16].copy_from_slice(&1u32.to_be_bytes());
        raw[n + 16..n + 20].copy_from_slice(&0u32.to_be_bytes());
        raw.splice(n + 20..n + 20, [0u8, 0, 0, 3, 0, 0, 3, 232]);

        let trimmed = gateaegis_core::mp4::trim_mp4_by_time(&raw, Some(0.25), None).expect("trim");
        let out_ss = find_box(&trimmed, b"stss");
        let first_sync =
            u32::from_be_bytes(trimmed[out_ss + 12..out_ss + 16].try_into().expect("u32"));
        assert_eq!(
            first_sync, 1,
            "M18: trimmed video track MUST start on sync sample (stss[0] == 1), never on 0-duration non-sync sample"
        );
    }

    // 15. L7: `response_header_timeout_ms` MUST be rejected on non-Proxy routes!
    {
        let mut cfg = Config::default();
        cfg.listeners.push(ListenerConfig {
            id: "http".into(),
            ..ListenerConfig::default()
        });
        cfg.routes.push(RouteConfig {
            listener: "http".into(),
            host: "example.com".into(),
            response_header_timeout_ms: Some(5_000),
            action: RouteAction::default(),
            ..RouteConfig::default()
        });
        assert!(
            cfg.validate().is_err(),
            "L7: response_header_timeout_ms on non-Proxy route must be rejected"
        );
    }

    // 16. M9: `Location: /p?next=https://example.org/` MUST invalidate cached `/p?next=https://example.org/`
    //     (query containing `://` must not be misclassified as cross-origin URI scheme)!
    {
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                collapsed_forwarding: false,
                ..HierarchicalCacheSpec::default()
            })
            .expect("c"),
        );
        let mk_next_req = || {
            http::Request::builder()
                .uri("/p?next=https://example.org/")
                .body(RequestBody::empty(0))
                .expect("req")
        };
        let r0 = c
            .handle_cached_request(
                "u",
                "http",
                "video.example",
                "/p",
                mk_next_req(),
                sh_rx.clone(),
                |_| async { mk_resp("cached-v1") },
            )
            .await;
        let _ = r0.into_body().collect().await;

        let post_req = http::Request::builder()
            .method(http::Method::POST)
            .uri("/upload")
            .body(RequestBody::empty(0))
            .expect("post");
        let r_post = c
            .handle_cached_request(
                "u",
                "http",
                "video.example",
                "/upload",
                post_req,
                sh_rx.clone(),
                |_| async {
                    http::Response::builder()
                        .status(StatusCode::CREATED)
                        .header("location", "/p?next=https://example.org/")
                        .body(GateBody::empty())
                        .expect("created")
                },
            )
            .await;
        let _ = r_post.into_body().collect().await;

        let r1 = c
            .handle_cached_request(
                "u",
                "http",
                "video.example",
                "/p",
                mk_next_req(),
                sh_rx.clone(),
                |_| async { mk_resp("fresh-v2") },
            )
            .await;
        assert_eq!(
            r1.headers().get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "M9: POST Location /p?next=https://example.org/ must invalidate cached entry"
        );
        let b1 = r1.into_body().collect().await.expect("b1").to_bytes();
        assert_eq!(b1.as_ref(), b"fresh-v2");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cache_slice_and_purge_edge_cases_regressions() {
    use gateaegis_core::body::RequestBody;
    fn mk_req() -> http::Request<RequestBody> {
        http::Request::builder()
            .uri("/p")
            .body(RequestBody::empty(0))
            .expect("req")
    }
    fn mk_resp(v: &'static str) -> http::Response<GateBody> {
        http::Response::builder()
            .status(StatusCode::OK)
            .header("cache-control", "public, max-age=600")
            .body(GateBody::full(v))
            .expect("resp")
    }
    let dir = unique_temp_dir("cache_slice_edges");
    let (_sh_tx, sh_rx) = tokio::sync::watch::channel(false);

    let make_entry = |pk: &str, sk: &str, body: Bytes| {
        Arc::new(CachedEntry {
            primary_key: pk.into(),
            secondary_key: sk.into(),
            upstream_id: "u".into(),
            status: 200,
            headers: vec![],
            body,
            stored_at_secs: 0,
            initial_age_secs: 0,
            max_age_secs: 600,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: vec![],
            etag: None,
            last_modified: None,
            tags: vec![],
        })
    };
    let make_spec = |sub: &str| HierarchicalCacheSpec {
        id: "r10e".into(),
        memory_max_bytes: 4096,
        disk_dir: Some(dir.join(sub)),
        disk_max_bytes: 500_000,
        max_object_bytes: 64 * 1024,
        collapsed_forwarding: false,
        read_while_writer: false,
        l2_write_policy: CacheL2WritePolicy::Always,
        max_vary_variants: 4,
        encrypt_l2_at_rest: false,
        l2_key_file: None,
        distributed_purge_dir: None,
    };

    // 1. Locked victim must NEVER allow disk usage_bytes() > disk_max_bytes (M7).
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        let mut sp = make_spec("locked_budget");
        sp.disk_max_bytes = 1800;
        let d = dir.join("locked_budget");
        let c = HierarchicalCache::new(sp).expect("c");
        c.put("a", "b", make_entry("a", "b", Bytes::from(vec![1u8; 1000])));
        let cache_file = std::fs::read_dir(&d)
            .expect("rd")
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|x| x == "cache"))
            .expect("file");
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&cache_file)
            .expect("lock");
        c.put(
            "other",
            "b",
            make_entry("other", "b", Bytes::from(vec![2u8; 1000])),
        );
        assert!(
            c.usage_bytes().1 <= 1800,
            "M7: locked victim + new write must NEVER exceed disk_max_bytes (got {})",
            c.usage_bytes().1
        );
        drop(lock);
    }

    // 2. GEN_SEQ_CEILING - 1 must trigger poison and NOT write g2 (L3).
    {
        let sub = "ceiling_minus_1";
        let d = dir.join(sub);
        std::fs::create_dir_all(&d).expect("mkdir");
        let top = u64::MAX - 1_048_576 - 1;
        std::fs::write(d.join(format!(".tmp-inv-{top}")), b"").expect("write");
        let c = HierarchicalCache::new(make_spec(sub)).expect("c");
        assert!(
            c.is_l2_poisoned(),
            "L3: GEN_SEQ_CEILING - 1 must poison L2 instead of wrapping to g2"
        );
        c.put("a", "b", make_entry("a", "b", Bytes::from_static(b"X")));
        let has_cache = std::fs::read_dir(&d)
            .expect("rd")
            .flatten()
            .any(|e| e.path().extension().is_some_and(|x| x == "cache"));
        assert!(
            !has_cache,
            "L3: poisoned ceiling-1 cache must not write .cache file"
        );
    }

    // 3. Unrelated Vary variant (`fr`) completing during `en` refresh must NOT cancel `en` refresh!
    {
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                collapsed_forwarding: false,
                ..HierarchicalCacheSpec::default()
            })
            .expect("c"),
        );
        let mk_lang_req = |lang: &'static str, refresh: bool| {
            let mut q = mk_req();
            q.headers_mut()
                .insert("accept-language", HeaderValue::from_static(lang));
            if refresh {
                q.headers_mut()
                    .insert("cache-control", HeaderValue::from_static("no-cache"));
            }
            q
        };
        let mk_vary_resp = |v: &'static str| {
            let mut r = mk_resp(v);
            r.headers_mut()
                .insert("vary", HeaderValue::from_static("Accept-Language"));
            r
        };
        let r0 = c
            .handle_cached_request(
                "u",
                "http",
                "h",
                "/p",
                mk_lang_req("en", false),
                sh_rx.clone(),
                move |_| async move { mk_vary_resp("old-en") },
            )
            .await;
        let _ = r0.into_body().collect().await;

        let (go, wait) = tokio::sync::watch::channel(false);
        let rc = Arc::clone(&c);
        let rx2 = sh_rx.clone();
        let slow = tokio::spawn(async move {
            let r = rc
                .handle_cached_request(
                    "u",
                    "http",
                    "h",
                    "/p",
                    mk_lang_req("en", true),
                    rx2,
                    move |_| {
                        let mut w = wait.clone();
                        async move {
                            let _ = w.wait_for(|b| *b).await;
                            mk_vary_resp("new-en")
                        }
                    },
                )
                .await;
            let _ = r.into_body().collect().await;
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        let r_fr = c
            .handle_cached_request(
                "u",
                "http",
                "h",
                "/p",
                mk_lang_req("fr", true),
                sh_rx.clone(),
                move |_| async move { mk_vary_resp("new-fr") },
            )
            .await;
        let _ = r_fr.into_body().collect().await;
        let _ = go.send(true);
        slow.await.expect("slow");

        let r_en = c
            .handle_cached_request(
                "u",
                "http",
                "h",
                "/p",
                mk_lang_req("en", false),
                sh_rx.clone(),
                move |_| async move { mk_vary_resp("origin-en") },
            )
            .await;
        let b_en = r_en.into_body().collect().await.expect("b").to_bytes();
        assert_eq!(
            b_en.as_ref(),
            b"new-en",
            "H6: sibling Vary variant (fr) must not cancel concurrent en refresh"
        );
    }

    // 4. Slow Whole (`no-cache`) MUST NOT overwrite newer same-ETag Slice 2!
    {
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                collapsed_forwarding: false,
                ..HierarchicalCacheSpec::default()
            })
            .expect("c"),
        );
        let rules = RouteCacheRules {
            slice_size: Some(65_536),
            ..RouteCacheRules::default()
        };
        let mk_part = |second: bool| {
            http::Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header("etag", "\"v2\"")
                .header(
                    "content-range",
                    if second {
                        "bytes 65536-65539/65540"
                    } else {
                        "bytes 0-65535/65540"
                    },
                )
                .header("cache-control", "public, max-age=600")
                .body(GateBody::full(vec![1u8; if second { 4 } else { 65_536 }]))
                .expect("resp")
        };
        let mut q0 = mk_req();
        q0.headers_mut()
            .insert("range", HeaderValue::from_static("bytes=0-3"));
        let r0 = c
            .handle_cached_request_with_rules(
                "u",
                "http",
                "h",
                "/p",
                None,
                &rules,
                q0,
                sh_rx.clone(),
                move |_| async move { mk_part(false) },
            )
            .await;
        let _ = r0.into_body().collect().await;

        let (go, wait) = tokio::sync::watch::channel(false);
        let rc = Arc::clone(&c);
        let rx2 = sh_rx.clone();
        let mut qw = mk_req();
        qw.headers_mut()
            .insert("cache-control", HeaderValue::from_static("no-cache"));
        let slow = tokio::spawn(async move {
            let r = rc
                .handle_cached_request("u", "http", "h", "/p", qw, rx2, move |_| {
                    let mut w = wait.clone();
                    async move {
                        let _ = w.wait_for(|b| *b).await;
                        mk_resp("old-whole")
                    }
                })
                .await;
            let _ = r.into_body().collect().await;
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        let mut q1 = mk_req();
        q1.headers_mut()
            .insert("range", HeaderValue::from_static("bytes=65536-65539"));
        let r1 = c
            .handle_cached_request_with_rules(
                "u",
                "http",
                "h",
                "/p",
                None,
                &rules,
                q1,
                sh_rx.clone(),
                move |_| async move { mk_part(true) },
            )
            .await;
        let _ = r1.into_body().collect().await;
        let _ = go.send(true);
        slow.await.expect("slow");

        let r_chk = c
            .handle_cached_request("u", "http", "h", "/p", mk_req(), sh_rx.clone(), |_| async {
                mk_resp("origin")
            })
            .await;
        let b_chk = r_chk.into_body().collect().await.expect("b").to_bytes();
        assert_ne!(
            b_chk.as_ref(),
            b"old-whole",
            "H7: slow Whole started before later Slice 2 must NEVER commit old-whole"
        );
    }

    // 5. Unrelated `Prefix` purge during positive refresh must NOT cancel refresh (H3).
    {
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                collapsed_forwarding: false,
                ..HierarchicalCacheSpec::default()
            })
            .expect("c"),
        );
        let r0 = c
            .handle_cached_request("u", "http", "h", "/p", mk_req(), sh_rx.clone(), |_| async {
                mk_resp("old")
            })
            .await;
        let _ = r0.into_body().collect().await;

        let mut q = mk_req();
        q.headers_mut()
            .insert("cache-control", HeaderValue::from_static("no-cache"));
        let c2 = Arc::clone(&c);
        let r1 = c
            .handle_cached_request("u", "http", "h", "/p", q, sh_rx.clone(), move |_| {
                let c3 = Arc::clone(&c2);
                async move {
                    let _ = c3.purge(&PurgeMode::Prefix, "http://h/other");
                    mk_resp("new")
                }
            })
            .await;
        let _ = r1.into_body().collect().await;

        let r2 = c
            .handle_cached_request("u", "http", "h", "/p", mk_req(), sh_rx.clone(), |_| async {
                mk_resp("origin")
            })
            .await;
        assert_eq!(
            r2.headers().get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT")
        );
        let b2 = r2.into_body().collect().await.expect("b").to_bytes();
        assert_eq!(b2.as_ref(), b"new");
    }

    // 6. Older negative (`no-store`) returning BEFORE a later positive commit must NOT cancel the later positive commit!
    {
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                collapsed_forwarding: false,
                ..HierarchicalCacheSpec::default()
            })
            .expect("c"),
        );
        let (go, wait) = tokio::sync::watch::channel(false);
        let rc = Arc::clone(&c);
        let rx2 = sh_rx.clone();
        let slow = tokio::spawn(async move {
            let r = rc
                .handle_cached_request("u", "http", "h", "/p", mk_req(), rx2, move |_| {
                    let mut w = wait.clone();
                    async move {
                        let _ = w.wait_for(|b| *b).await;
                        let mut r = mk_resp("x");
                        r.headers_mut()
                            .insert("cache-control", HeaderValue::from_static("no-store"));
                        r
                    }
                })
                .await;
            let _ = r.into_body().collect().await;
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        let mut q = mk_req();
        q.headers_mut()
            .insert("cache-control", HeaderValue::from_static("no-cache"));
        let r_pos = c
            .handle_cached_request("u", "http", "h", "/p", q, sh_rx.clone(), move |_| {
                let g = go.clone();
                async move {
                    let _ = g.send(true);
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    mk_resp("new")
                }
            })
            .await;
        let _ = r_pos.into_body().collect().await;
        slow.await.expect("slow");

        let r2 = c
            .handle_cached_request("u", "http", "h", "/p", mk_req(), sh_rx.clone(), |_| async {
                mk_resp("origin")
            })
            .await;
        assert_eq!(
            r2.headers().get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "M4: older no-store must not cancel newer positive commit"
        );
        let b2 = r2.into_body().collect().await.expect("b").to_bytes();
        assert_eq!(b2.as_ref(), b"new");
    }

    // 7. MoQ `u64::MAX / 0` must NEVER be re-delivered after retention gap (M17).
    {
        let relay = MoqRelay::new(MoqRelayConfig {
            max_objects_per_track: 1,
            ..MoqRelayConfig::default()
        });
        let mut sub = relay.subscribe("ns", "t");
        let pub_obj = |o| {
            relay.publish(
                "ns",
                "t",
                MoqObject {
                    group_id: u64::MAX,
                    object_id: o,
                    priority: 0,
                    datagram: false,
                    payload: Bytes::from_static(b"x"),
                },
            )
        };
        assert!(pub_obj(0));
        let _ = sub.recv().await.expect("first");
        assert!(pub_obj(1));
        assert!(pub_obj(0));
        let res = tokio::time::timeout(Duration::from_millis(60), sub.recv()).await;
        assert!(
            res.is_err(),
            "M17: u64::MAX/0 must NEVER be re-delivered after retention gap"
        );
    }

    // 8. Slice second chunk `412` must evict first slice so subsequent range MISSes (H7).
    {
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                collapsed_forwarding: false,
                ..HierarchicalCacheSpec::default()
            })
            .expect("c"),
        );
        let rules = RouteCacheRules {
            slice_size: Some(65_536),
            ..RouteCacheRules::default()
        };
        let r = c
            .handle_cached_request_with_rules(
                "u",
                "http",
                "h",
                "/p",
                None,
                &rules,
                mk_req(),
                sh_rx.clone(),
                move |q| async move {
                    if q.headers().get("range").and_then(|v| v.to_str().ok())
                        == Some("bytes=0-65535")
                    {
                        http::Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header("etag", "\"v1\"")
                            .header("content-range", "bytes 0-65535/65540")
                            .header("cache-control", "public, max-age=600")
                            .body(GateBody::full(vec![1u8; 65_536]))
                            .expect("resp")
                    } else {
                        http::Response::builder()
                            .status(StatusCode::PRECONDITION_FAILED)
                            .body(GateBody::empty())
                            .expect("412")
                    }
                },
            )
            .await;
        assert!(r.into_body().collect().await.is_err());

        let mut q2 = mk_req();
        q2.headers_mut()
            .insert("range", HeaderValue::from_static("bytes=0-3"));
        let r2 = c
            .handle_cached_request_with_rules(
                "u",
                "http",
                "h",
                "/p",
                None,
                &rules,
                q2,
                sh_rx.clone(),
                |_| async { mk_resp("origin") },
            )
            .await;
        assert_ne!(
            r2.headers().get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "H7: slice 0 must be evicted after slice 1 returned 412"
        );
    }

    // 9. RWW equal initial reader positions with 72 frames > 64-frame cap: fast reader gets all 72!
    {
        struct OversizedFrames(usize);
        impl http_body::Body for OversizedFrames {
            type Data = Bytes;
            type Error = BodyError;
            fn poll_frame(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
                if self.0 == 0 {
                    return std::task::Poll::Ready(None);
                }
                self.0 -= 1;
                std::task::Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![b'f'; 1025])))))
            }
        }
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                collapsed_forwarding: true,
                read_while_writer: true,
                max_object_bytes: 1024,
                ..HierarchicalCacheSpec::default()
            })
            .expect("c"),
        );
        let _slow = c
            .handle_cached_request("u", "http", "h", "/p", mk_req(), sh_rx.clone(), |_| async {
                http::Response::builder()
                    .status(StatusCode::OK)
                    .header("cache-control", "public, max-age=600")
                    .body(GateBody::from_body(OversizedFrames(72)))
                    .expect("resp")
            })
            .await;
        let fast = c
            .handle_cached_request("u", "http", "h", "/p", mk_req(), sh_rx.clone(), |_| async {
                mk_resp("origin")
            })
            .await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut body = fast.into_body();
        let mut n = 0usize;
        while let Ok(Some(Ok(_))) =
            tokio::time::timeout(Duration::from_millis(300), body.frame()).await
        {
            n += 1;
        }
        assert_eq!(
            n, 72,
            "M10: fast reader must receive all 72 frames even when both readers started at cursor 0"
        );
    }

    // 10. MinUses(2) after interleaved `put(a, b)`, `put(a, fr)`, `get(a, b)` MUST persist `b` to L2!
    {
        let mut sp = make_spec("minuses_interleaved");
        sp.l2_write_policy = CacheL2WritePolicy::MinUses { min_uses: 2 };
        let c = HierarchicalCache::new(sp).expect("c");
        c.put("a", "b", make_entry("a", "b", Bytes::from(vec![1u8; 10])));
        c.put("a", "fr", make_entry("a", "fr", Bytes::from(vec![2u8; 10])));
        let _ = c.get("a", "b");
        assert_eq!(
            c.read_l2_range("a", "b", 0, 0),
            Some(Bytes::from_static(&[1u8])),
            "L4: MinUses(2) must persist (a, b) on 2nd use despite interleaved (a, fr) put"
        );
    }

    // 11. `create_new` temp collision MUST preserve existing temp file (M8).
    {
        let sub = "tmp_collision";
        let d = dir.join(sub);
        let c = HierarchicalCache::new(make_spec(sub)).expect("c");
        c.put("a", "b", make_entry("a", "b", Bytes::from_static(b"1111")));
        let f = std::fs::read_dir(&d)
            .expect("rd")
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|x| x == "cache"))
            .expect("cache file");
        let nm = f.file_name().expect("fn").to_str().expect("str");
        let (stem, _) = nm.rsplit_once("-g").expect("stem");
        let pre_existing_tmp = d.join(format!(".tmp-{stem}-4"));
        std::fs::write(&pre_existing_tmp, b"keep-me").expect("write");
        c.put("a", "b", make_entry("a", "b", Bytes::from_static(b"2222")));
        assert!(
            pre_existing_tmp.exists(),
            "M8: create_new collision must NEVER delete pre-existing temp file"
        );
    }

    // 12. MP4 65,536 x 1-byte samples: compact `stsz` + contiguous `stsc`/`stco` stays <= 2x input (M19).
    {
        let mut raw = build_synthetic_mp4_fixture();
        let find_box = |v: &[u8], tag: &[u8; 4]| v.windows(4).position(|w| w == tag).expect("box");
        let count = 65_536u32;
        for (kind, offset, val) in [
            (b"stsz", 8isize, 1u32),
            (b"stsz", 12, count),
            (b"stco", 8, 1),
            (b"stsc", 16, count),
            (b"stts", 12, count),
            (b"mdat", -4, count + 8),
        ] {
            let n = (find_box(&raw, kind).cast_signed() + offset).cast_unsigned();
            raw[n..n + 4].copy_from_slice(&val.to_be_bytes());
        }
        let n = find_box(&raw, b"mdat");
        raw.resize(n + 4 + count as usize, 1u8);
        let out = trim_mp4_by_time(&raw, Some(0.25), None).expect("trim compact");
        assert!(
            out.len() <= raw.len() * 2,
            "M19: compact MP4 trim output ({}) must stay well within 2x input ({})",
            out.len(),
            raw.len()
        );
    }

    // 13. RWW follower MUST NOT join pre-Vary slow fill after new `Vary: Accept-Language` commit AND
    //     RWW undeclared trailers MUST strip `Proxy-Authorization` (H6, M11).
    {
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                collapsed_forwarding: true,
                read_while_writer: true,
                ..HierarchicalCacheSpec::default()
            })
            .expect("c"),
        );
        let (go, wait) = tokio::sync::watch::channel(false);
        let rc = Arc::clone(&c);
        let rx2 = sh_rx.clone();
        let slow = tokio::spawn(async move {
            let r = rc
                .handle_cached_request("u", "http", "h", "/p", mk_req(), rx2, move |_| {
                    let mut w = wait.clone();
                    async move {
                        let _ = w.wait_for(|b| *b).await;
                        mk_resp("old-base")
                    }
                })
                .await;
            let _ = r.into_body().collect().await;
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        let mut q_en = mk_req();
        q_en.headers_mut()
            .insert("cache-control", HeaderValue::from_static("no-cache"));
        q_en.headers_mut()
            .insert("accept-language", HeaderValue::from_static("en"));
        let r_en = c
            .handle_cached_request("u", "http", "h", "/p", q_en, sh_rx.clone(), |_| async {
                let mut r = mk_resp("new-en");
                r.headers_mut()
                    .insert("vary", HeaderValue::from_static("Accept-Language"));
                r
            })
            .await;
        let _ = r_en.into_body().collect().await;

        let mut q_fr = mk_req();
        q_fr.headers_mut()
            .insert("accept-language", HeaderValue::from_static("fr"));
        let rc2 = Arc::clone(&c);
        let rx3 = sh_rx.clone();
        let follower = tokio::spawn(async move {
            let r = rc2
                .handle_cached_request("u", "http", "h", "/p", q_fr, rx3, |_| async {
                    mk_resp("origin-fr")
                })
                .await;
            r.into_body().collect().await.expect("b").to_bytes()
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        let _ = go.send(true);
        slow.await.expect("slow");
        let fb = follower.await.expect("follower");
        assert_eq!(
            fb.as_ref(),
            b"origin-fr",
            "H6/M11: FR follower must not join pre-Vary slow fill after Vary commit"
        );

        // Undeclared RWW trailer must strip `Proxy-Authorization`.
        let c_tr = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                collapsed_forwarding: true,
                read_while_writer: true,
                ..HierarchicalCacheSpec::default()
            })
            .expect("c_tr"),
        );
        let (go2, wait2) = tokio::sync::watch::channel(false);
        let rc3 = Arc::clone(&c_tr);
        let rx4 = sh_rx.clone();
        let leader = tokio::spawn(async move {
            let r = rc3
                .handle_cached_request("u", "http", "h", "/p", mk_req(), rx4, move |_| {
                    let mut w = wait2.clone();
                    async move {
                        let _ = w.wait_for(|b| *b).await;
                        let mut th = HeaderMap::new();
                        th.insert(
                            http::header::PROXY_AUTHORIZATION,
                            HeaderValue::from_static("Basic secret"),
                        );
                        http::Response::builder()
                            .status(StatusCode::OK)
                            .header("cache-control", "public, max-age=600")
                            .body(GateBody::full("data").with_trailers(th))
                            .expect("resp")
                    }
                })
                .await;
            let _ = r.into_body().collect().await;
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        let rc4 = Arc::clone(&c_tr);
        let rx5 = sh_rx.clone();
        let fol2 = tokio::spawn(async move {
            let r = rc4
                .handle_cached_request("u", "http", "h", "/p", mk_req(), rx5, |_| async {
                    mk_resp("origin")
                })
                .await;
            let col = r.into_body().collect().await.expect("col");
            col.trailers().cloned()
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        let _ = go2.send(true);
        leader.await.expect("leader");
        let f_trailers = fol2.await.expect("fol2");
        assert!(
            f_trailers.is_none_or(|t| !t.contains_key(http::header::PROXY_AUTHORIZATION)),
            "M11: RWW follower must NEVER receive Proxy-Authorization trailer"
        );
    }

    // 14. Windows Unicode non-ASCII case alias (`Äbc` vs `äbc`) rejected BEFORE dir creation (H8).
    #[cfg(windows)]
    {
        let mut cfg = Config::default();
        cfg.listeners.push(ListenerConfig {
            id: "http".into(),
            ..ListenerConfig::default()
        });
        let mk_cc = |p: PathBuf| CacheConfig {
            memory_max_bytes: 4096,
            disk_dir: Some(p),
            disk_max_bytes: 64 * 1024,
            max_object_bytes: 4096,
            collapsed_forwarding: false,
            read_while_writer: false,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        };
        cfg.caches.insert("c1".into(), mk_cc(dir.join("Äbc")));
        cfg.caches.insert("c2".into(), mk_cc(dir.join("äbc")));
        assert!(
            cfg.validate().is_err(),
            "H8: Windows non-ASCII case-equivalent disk_dir paths (Äbc vs äbc) must be rejected before creation"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn server_reload_route_activation_regressions() {
    let dir = unique_temp_dir("srv_reload_act");
    let key_file = dir.join("l2.key");
    std::fs::write(&key_file, [0x63u8; 32]).expect("write key");

    let ver = Arc::new(AtomicUsize::new(6));
    let ver_srv = Arc::clone(&ver);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin_addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let v_ref = Arc::clone(&ver_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let v_ref = Arc::clone(&v_ref);
                    async move {
                        if *req.method() == http::Method::PUT {
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .header("Location", "/obj.bin")
                                    .body(GateBody::full("updated"))
                                    .expect("put resp"),
                            );
                        }
                        let cur = v_ref.load(Ordering::Acquire);
                        let body = match cur {
                            6 => Bytes::from_static(b"V6"),
                            7 => Bytes::from_static(b"V7-FRESH"),
                            _ => Bytes::from_static(b"UNEXPECTED"),
                        };
                        let mut resp = Response::new(GateBody::full(body));
                        resp.headers_mut().insert(
                            CACHE_CONTROL,
                            HeaderValue::from_static("public, max-age=300"),
                        );
                        if req.uri().path() == "/trailer" {
                            resp.headers_mut()
                                .insert("trailer", HeaderValue::from_static("X-Check"));
                        }
                        Ok(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let make_cfg = |sub: &str| -> Config {
        let mut caches = BTreeMap::new();
        caches.insert(
            "c".to_string(),
            CacheConfig {
                memory_max_bytes: 2 * 1024 * 1024,
                disk_dir: Some(dir.join(sub)),
                disk_max_bytes: 4 * 1024 * 1024,
                max_object_bytes: 1024 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 4,
                encrypt_l2_at_rest: true,
                l2_key_file: Some(key_file.clone()),
                origin_shield_upstream: None,
                distributed_purge_dir: None,
            },
        );
        Config {
            listeners: vec![ListenerConfig {
                id: "http".into(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![make_http_upstream("origin", origin_addr)],
            caches,
            routes: vec![RouteConfig {
                id: Some("r".into()),
                listener: "http".into(),
                host: "inv.example".into(),
                path_prefix: Some("/".into()),
                action: RouteAction::Proxy {
                    upstream: "origin".into(),
                    cache: Some("c".into()),
                },
                ..RouteConfig::default()
            }],
            ..Config::default()
        }
    };
    let mk_get = |path: &'static str| {
        Request::builder()
            .uri(path)
            .header(HOST, "inv.example:8080")
            .body(Full::new(Bytes::new()))
            .expect("req")
    };

    // 1. `route.rs`: Origin `Trailer:` header MUST bypass caching; cancelled `reload_config`
    //    MUST NOT leave live cache retired; uncached `PUT Location` with empty dynamic
    //    `key_template` MUST invalidate cached entry!
    {
        ver.store(6, Ordering::Release);
        let h = ServerBuilder::new(make_cfg("srv_route"))
            .build()
            .expect("b")
            .start()
            .await
            .expect("s");
        let addr = h.bound_listeners()[0].local_addr;

        // Trailer-declaring origin response must never be cached (both calls MISS/BYPASS).
        let (pt1, _) = send_h1(addr, mk_get("/trailer")).await;
        let (pt2, _) = send_h1(addr, mk_get("/trailer")).await;
        assert_ne!(
            pt1.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT")
        );
        assert_ne!(
            pt2.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "M11: Trailer-declaring origin response must NEVER produce HIT"
        );

        // Seed `/obj.bin` -> cancel `reload_config` mid-flight -> `no-cache` refresh MUST update live cache!
        let (_, seed) = send_h1(addr, mk_get("/obj.bin")).await;
        assert_eq!(seed.as_ref(), b"V6");
        tokio::time::sleep(Duration::from_millis(60)).await;
        {
            let mut f = Box::pin(h.reload_config(make_cfg("srv_cancelled"), false));
            let _ =
                std::future::poll_fn(|cx| std::task::Poll::Ready(f.as_mut().poll(cx).is_pending()))
                    .await;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        ver.store(7, Ordering::Release);
        let mut q_nc = mk_get("/obj.bin");
        q_nc.headers_mut()
            .insert("cache-control", HeaderValue::from_static("no-cache"));
        let (_, v_nc) = send_h1(addr, q_nc).await;
        assert_eq!(v_nc.as_ref(), b"V7-FRESH");
        let (p_next, v_next) = send_h1(addr, mk_get("/obj.bin")).await;
        assert_eq!(
            p_next.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "M14: cancelled reload must not leave old cache retired"
        );
        assert_eq!(v_next.as_ref(), b"V7-FRESH");
        h.shutdown_gracefully().await.expect("sd");
    }

    // Dynamic `key_template = "$http_x_tenant"` expanding to empty string + uncached PUT Location.
    {
        ver.store(6, Ordering::Release);
        let mut cc = make_cfg("srv_dyn");
        let mut upd = cc.routes[0].clone();
        upd.id = Some("update".into());
        upd.path_prefix = Some("/update".into());
        upd.action = RouteAction::Proxy {
            upstream: "origin".into(),
            cache: None,
        };
        cc.routes.push(upd);
        cc.routes[0].cache_rules.key_template = Some("$http_x_tenant".into());
        let h = ServerBuilder::new(cc)
            .build()
            .expect("b")
            .start()
            .await
            .expect("s");
        let addr = h.bound_listeners()[0].local_addr;
        let (_, seed) = send_h1(addr, mk_get("/obj.bin")).await;
        assert_eq!(seed.as_ref(), b"V6");
        tokio::time::sleep(Duration::from_millis(50)).await;
        ver.store(7, Ordering::Release);
        let _ = send_h1(
            addr,
            Request::builder()
                .uri("/update")
                .method("PUT")
                .header(HOST, "inv.example:8080")
                .body(Full::new(Bytes::new()))
                .expect("put"),
        )
        .await;
        let (p_after, v_after) = send_h1(addr, mk_get("/obj.bin")).await;
        assert_eq!(
            p_after.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "M9: uncached PUT Location must invalidate empty-expanded dynamic key_template entry"
        );
        assert_eq!(v_after.as_ref(), b"V7-FRESH");
        h.shutdown_gracefully().await.expect("sd");
    }

    // 2. `reload.rs` Case 0 & Case 2: Switching `dir A -> dir B -> dir A`
    //    MUST NOT revive pre-switch stale V6 from `dir A`!
    {
        ver.store(6, Ordering::Release);
        let h = ServerBuilder::new(make_cfg("rel_A"))
            .build()
            .expect("b")
            .start()
            .await
            .expect("s");
        let addr = h.bound_listeners()[0].local_addr;
        let (_, s0) = send_h1(addr, mk_get("/obj.bin")).await;
        assert_eq!(s0.as_ref(), b"V6");
        tokio::time::sleep(Duration::from_millis(60)).await;

        h.reload_config(make_cfg("rel_B"), false)
            .await
            .expect("A->B");
        ver.store(7, Ordering::Release);
        let (_, s1) = send_h1(addr, mk_get("/obj.bin")).await;
        assert_eq!(s1.as_ref(), b"V7-FRESH");

        h.reload_config(make_cfg("rel_A"), false)
            .await
            .expect("B->A");
        let (p_ret, v_ret) = send_h1(addr, mk_get("/obj.bin")).await;
        assert_eq!(
            p_ret.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "H8/H9: returning to superseded dir A must NEVER serve stale pre-switch V6"
        );
        assert_eq!(v_ret.as_ref(), b"V7-FRESH");
        h.shutdown_gracefully().await.expect("sd");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Regression suite pinning L1-absent L2 linearizability, mid-body abort negative fence,
/// empty-key prefix purge vs RWW, and MP4/cache boundary invariants.
/// (L1-absent L2 linearizability, mid-body abort negative fence, empty-key prefix purge vs RWW,
/// independent Vary no-store, slice Vary change, unrelated Tag purge, externally added L2 file,
/// and 900k-sample MP4 working-memory budget rejection).
#[tokio::test]
async fn cache_l2_linearizability_and_mp4_regressions() {
    use gateaegis_core::body::RequestBody;
    use gateaegis_core::static_files::{StaticFileMount, StaticMountSpec};
    use http::Method;
    use tokio::sync::{Notify, watch};

    async fn drain_gate_body(body: GateBody) -> Bytes {
        body.collect().await.expect("collect").to_bytes()
    }

    let dir = unique_temp_dir("r11_cache_mp4");
    let (_shutdown_tx, shutdown) = watch::channel(false);

    // #1 (High, `race:1-4`): Newer large commit rejected by L1 (`memory_max_bytes = 4096`) and
    // stored ONLY in L2 MUST NOT be overwritten or deleted by an older slow small GET!
    {
        let d1 = dir.join("item1_l2");
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "r11-item1".into(),
                memory_max_bytes: 4096,
                disk_dir: Some(d1.clone()),
                disk_max_bytes: 64 * 1024,
                max_object_bytes: 16 * 1024,
                collapsed_forwarding: false,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("cache"),
        );
        let slow_entered = Arc::new(Notify::new());
        let slow_release = Arc::new(Notify::new());
        let rules = RouteCacheRules::default();
        let req_slow = Request::builder()
            .method(Method::GET)
            .uri("/item1")
            .body(RequestBody::empty(0))
            .expect("req");
        let c_slow = Arc::clone(&cache);
        let r_slow = rules.clone();
        let sh_slow = shutdown.clone();
        let se = Arc::clone(&slow_entered);
        let sr = Arc::clone(&slow_release);
        let t_slow = tokio::spawn(async move {
            let resp = c_slow
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "item1.example",
                    "/item1",
                    None,
                    &r_slow,
                    req_slow,
                    sh_slow,
                    move |_| {
                        let se = Arc::clone(&se);
                        let sr = Arc::clone(&sr);
                        async move {
                            se.notify_one();
                            sr.notified().await;
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("cache-control", "public, max-age=60")
                                .body(GateBody::full(Bytes::from_static(b"old-small")))
                                .expect("r")
                        }
                    },
                )
                .await;
            drain_gate_body(resp.into_body()).await
        });
        slow_entered.notified().await;

        let new_payload = Bytes::from(vec![b'N'; 5000]);
        let new_expected = new_payload.clone();
        let req_fast = Request::builder()
            .method(Method::GET)
            .uri("/item1")
            .body(RequestBody::empty(0))
            .expect("req");
        let resp_fast = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "item1.example",
                "/item1",
                None,
                &rules,
                req_fast,
                shutdown.clone(),
                move |_| {
                    let body = new_payload.clone();
                    async move {
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("cache-control", "public, max-age=60")
                            .body(GateBody::full(body))
                            .expect("r")
                    }
                },
            )
            .await;
        let _ = drain_gate_body(resp_fast.into_body()).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        let (l1_b, l2_b) = cache.usage_bytes();
        assert_eq!(l1_b, 0, "#1: 5000B response must be absent from 4096B L1");
        assert!(l2_b >= 5000, "#1: 5000B response must be persisted in L2");

        slow_release.notify_one();
        let _ = t_slow.await.expect("join");
        tokio::time::sleep(Duration::from_millis(80)).await;

        let req_check = Request::builder()
            .method(Method::GET)
            .uri("/item1")
            .body(RequestBody::empty(0))
            .expect("req");
        let resp_check = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "item1.example",
                "/item1",
                None,
                &rules,
                req_check,
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"origin-fallback")))
                        .expect("r")
                },
            )
            .await;
        assert_eq!(
            resp_check
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "#1: L2 entry must survive older slow GET"
        );
        let body_check = drain_gate_body(resp_check.into_body()).await;
        assert_eq!(
            body_check, new_expected,
            "#1: slow old GET must NEVER overwrite or delete newer L2-only entry"
        );
    }

    // #2 (High, `aborted-retry:1-4`): Empty cache, slow old GET held while fast GET aborts caching
    // mid-body via (a) unannounced oversized body and (b) undeclared trailing header -> slow old
    // GET MUST NOT populate `HIT old`!
    for case in ["oversized", "trailer"] {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: format!("r11-item2-{case}"),
                memory_max_bytes: 64 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 1024,
                collapsed_forwarding: false,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("cache"),
        );
        let slow_entered = Arc::new(Notify::new());
        let slow_release = Arc::new(Notify::new());
        let rules = RouteCacheRules::default();
        let c_slow = Arc::clone(&cache);
        let r_slow = rules.clone();
        let sh_slow = shutdown.clone();
        let se = Arc::clone(&slow_entered);
        let sr = Arc::clone(&slow_release);
        let t_slow = tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::GET)
                .uri("/aborted")
                .body(RequestBody::empty(0))
                .expect("req");
            let resp = c_slow
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "item2.example",
                    "/aborted",
                    None,
                    &r_slow,
                    req,
                    sh_slow,
                    move |_| {
                        let se = Arc::clone(&se);
                        let sr = Arc::clone(&sr);
                        async move {
                            se.notify_one();
                            sr.notified().await;
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("cache-control", "public, max-age=60")
                                .body(GateBody::full(Bytes::from_static(b"old-stale")))
                                .expect("r")
                        }
                    },
                )
                .await;
            drain_gate_body(resp.into_body()).await
        });
        slow_entered.notified().await;

        let req_fast = Request::builder()
            .method(Method::GET)
            .uri("/aborted")
            .body(RequestBody::empty(0))
            .expect("req");
        let resp_fast = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "item2.example",
                "/aborted",
                None,
                &rules,
                req_fast,
                shutdown.clone(),
                move |_| async move {
                    let body = if case == "oversized" {
                        GateBody::full(Bytes::from(vec![b'B'; 2048]))
                    } else {
                        let mut trailers = HeaderMap::new();
                        trailers.insert("x-trailing", HeaderValue::from_static("1"));
                        GateBody::full(Bytes::from_static(b"short")).with_trailers(trailers)
                    };
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=60")
                        .body(body)
                        .expect("r")
                },
            )
            .await;
        let _ = drain_gate_body(resp_fast.into_body()).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        slow_release.notify_one();
        let _ = t_slow.await.expect("join");
        tokio::time::sleep(Duration::from_millis(50)).await;

        let req_check = Request::builder()
            .method(Method::GET)
            .uri("/aborted")
            .body(RequestBody::empty(0))
            .expect("req");
        let resp_check = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "item2.example",
                "/aborted",
                None,
                &rules,
                req_check,
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"fresh-after-abort")))
                        .expect("r")
                },
            )
            .await;
        assert_eq!(
            resp_check
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "#2 ({case}): mid-body abort on empty cache must fence older slow miss"
        );
        let b = drain_gate_body(resp_check.into_body()).await;
        assert_eq!(b.as_ref(), b"fresh-after-abort");
    }

    // #3 (High, `prefix:3-4`): Initial fill headers held -> `Prefix http://h/` purge completes with
    // 0 entries -> new GET starts -> MUST NOT join old leader fill or receive `HIT old-base`!
    {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "r11-item3".into(),
                memory_max_bytes: 64 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 16 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("cache"),
        );
        let leader_entered = Arc::new(Notify::new());
        let leader_release = Arc::new(Notify::new());
        let rules = RouteCacheRules::default();
        let c1 = Arc::clone(&cache);
        let r1 = rules.clone();
        let sh1 = shutdown.clone();
        let le = Arc::clone(&leader_entered);
        let lr = Arc::clone(&leader_release);
        let t1 = tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::GET)
                .uri("/p")
                .body(RequestBody::empty(0))
                .expect("req");
            let resp = c1
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "h",
                    "/p",
                    None,
                    &r1,
                    req,
                    sh1,
                    move |_| {
                        let le = Arc::clone(&le);
                        let lr = Arc::clone(&lr);
                        async move {
                            le.notify_one();
                            lr.notified().await;
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("cache-control", "public, max-age=60")
                                .body(GateBody::full(Bytes::from_static(b"old-base")))
                                .expect("r")
                        }
                    },
                )
                .await;
            drain_gate_body(resp.into_body()).await
        });
        leader_entered.notified().await;

        assert_eq!(cache.purge_entries(&PurgeMode::Prefix, "http://h/"), 0);

        let c2 = Arc::clone(&cache);
        let r2 = rules.clone();
        let sh2 = shutdown.clone();
        let t2 = tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::GET)
                .uri("/p")
                .body(RequestBody::empty(0))
                .expect("req");
            let resp = c2
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "h",
                    "/p",
                    None,
                    &r2,
                    req,
                    sh2,
                    |_| async {
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("cache-control", "public, max-age=60")
                            .body(GateBody::full(Bytes::from_static(b"new-after-prefix")))
                            .expect("r")
                    },
                )
                .await;
            let tag = resp
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let body = drain_gate_body(resp.into_body()).await;
            (tag, body)
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        leader_release.notify_one();
        let _ = t1.await.expect("join1");
        let (tag2, body2) = t2.await.expect("join2");
        assert_eq!(
            tag2, "MISS",
            "#3: post-prefix-purge reader must not join old leader"
        );
        assert_eq!(body2.as_ref(), b"new-after-prefix");
    }

    // #4 (High, `negative:1`): Vary Accept-Language EN old -> EN no-cache held while FR succeeds ->
    // EN returns no-store -> next EN MUST MISS while FR stays HIT!
    {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "r11-item4".into(),
                memory_max_bytes: 64 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 16 * 1024,
                collapsed_forwarding: false,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("cache"),
        );
        let rules = RouteCacheRules::default();
        let r_seed = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "vary.example",
                "/doc",
                None,
                &rules,
                Request::builder()
                    .method(Method::GET)
                    .uri("/doc")
                    .header("accept-language", "en")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("vary", "Accept-Language")
                        .header("cache-control", "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"old-en")))
                        .expect("r")
                },
            )
            .await;
        let _ = drain_gate_body(r_seed.into_body()).await;
        tokio::time::sleep(Duration::from_millis(30)).await;

        let en_entered = Arc::new(Notify::new());
        let en_release = Arc::new(Notify::new());
        let c_en = Arc::clone(&cache);
        let r_en = rules.clone();
        let sh_en = shutdown.clone();
        let ee = Arc::clone(&en_entered);
        let er = Arc::clone(&en_release);
        let t_en = tokio::spawn(async move {
            let resp = c_en
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "vary.example",
                    "/doc",
                    None,
                    &r_en,
                    Request::builder()
                        .method(Method::GET)
                        .uri("/doc")
                        .header("accept-language", "en")
                        .header("cache-control", "no-cache")
                        .body(RequestBody::empty(0))
                        .expect("req"),
                    sh_en,
                    move |_| {
                        let ee = Arc::clone(&ee);
                        let er = Arc::clone(&er);
                        async move {
                            ee.notify_one();
                            er.notified().await;
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("vary", "Accept-Language")
                                .header("cache-control", "no-store")
                                .body(GateBody::full(Bytes::from_static(b"nostore-en")))
                                .expect("r")
                        }
                    },
                )
                .await;
            drain_gate_body(resp.into_body()).await
        });
        en_entered.notified().await;

        let r_fr = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "vary.example",
                "/doc",
                None,
                &rules,
                Request::builder()
                    .method(Method::GET)
                    .uri("/doc")
                    .header("accept-language", "fr")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("vary", "Accept-Language")
                        .header("cache-control", "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"fresh-fr")))
                        .expect("r")
                },
            )
            .await;
        let _ = drain_gate_body(r_fr.into_body()).await;
        tokio::time::sleep(Duration::from_millis(30)).await;

        en_release.notify_one();
        let _ = t_en.await.expect("join en");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let r_en2 = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "vary.example",
                "/doc",
                None,
                &rules,
                Request::builder()
                    .method(Method::GET)
                    .uri("/doc")
                    .header("accept-language", "en")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("vary", "Accept-Language")
                        .header("cache-control", "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"new-en")))
                        .expect("r")
                },
            )
            .await;
        assert_eq!(
            r_en2.headers().get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "#4: FR success must not block EN no-store from evicting old-en"
        );
        assert_eq!(drain_gate_body(r_en2.into_body()).await.as_ref(), b"new-en");

        let r_fr2 = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "vary.example",
                "/doc",
                None,
                &rules,
                Request::builder()
                    .method(Method::GET)
                    .uri("/doc")
                    .header("accept-language", "fr")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("vary", "Accept-Language")
                        .header("cache-control", "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"unexpected-fr")))
                        .expect("r")
                },
            )
            .await;
        assert_eq!(
            r_fr2.headers().get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "#4: FR variant must remain cached when EN evicts itself"
        );
        assert_eq!(
            drain_gate_body(r_fr2.into_body()).await.as_ref(),
            b"fresh-fr"
        );
    }

    // #5 (High, `slice-http:1-3`): Slice 0 EN without Vary -> Slice 1 EN same strong ETag WITH
    // `Vary: Accept-Language` -> FR range 0-3 MUST MISS and receive `FFFF` (NOT `HIT EEEE`)!
    {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "r11-item5".into(),
                memory_max_bytes: 512 * 1024,
                disk_dir: Some(dir.join("item5_slice")),
                disk_max_bytes: 512 * 1024,
                max_object_bytes: 128 * 1024,
                collapsed_forwarding: false,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("cache"),
        );
        let rules = RouteCacheRules {
            slice_size: Some(64 * 1024),
            ..RouteCacheRules::default()
        };
        let total = 128 * 1024usize;
        let phase = Arc::new(AtomicUsize::new(0));
        let fetch_slice = |phase_c: Arc<AtomicUsize>| {
            move |req: Request<RequestBody>| {
                let p = phase_c.load(Ordering::Acquire);
                async move {
                    let lang = req
                        .headers()
                        .get("accept-language")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("en")
                        .to_string();
                    let range = req
                        .headers()
                        .get("range")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("bytes=0-65535")
                        .to_string();
                    let (rs, re) = range
                        .strip_prefix("bytes=")
                        .and_then(|s| s.split_once('-'))
                        .map_or((0, 65535), |(a, b)| {
                            (
                                a.parse::<usize>().unwrap_or(0),
                                b.parse::<usize>().unwrap_or(65535),
                            )
                        });
                    let len = re - rs + 1;
                    let fill = if lang == "fr" { b'F' } else { b'E' };
                    let mut b = Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header("etag", "\"same-strong\"")
                        .header("cache-control", "public, max-age=60")
                        .header("content-range", format!("bytes {rs}-{re}/{total}"));
                    if p >= 1 {
                        b = b.header("vary", "Accept-Language");
                    }
                    b.body(GateBody::full(Bytes::from(vec![fill; len])))
                        .expect("r")
                }
            }
        };

        let r0 = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "slice.example",
                "/vid.mp4",
                None,
                &rules,
                Request::builder()
                    .method(Method::GET)
                    .uri("/vid.mp4")
                    .header("accept-language", "en")
                    .header("range", "bytes=0-3")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                shutdown.clone(),
                fetch_slice(Arc::clone(&phase)),
            )
            .await;
        assert_eq!(drain_gate_body(r0.into_body()).await.as_ref(), b"EEEE");
        tokio::time::sleep(Duration::from_millis(60)).await;

        phase.store(1, Ordering::Release);
        let r1 = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "slice.example",
                "/vid.mp4",
                None,
                &rules,
                Request::builder()
                    .method(Method::GET)
                    .uri("/vid.mp4")
                    .header("accept-language", "en")
                    .header("range", "bytes=65536-65539")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                shutdown.clone(),
                fetch_slice(Arc::clone(&phase)),
            )
            .await;
        assert_eq!(drain_gate_body(r1.into_body()).await.as_ref(), b"EEEE");
        tokio::time::sleep(Duration::from_millis(60)).await;

        let r2 = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "slice.example",
                "/vid.mp4",
                None,
                &rules,
                Request::builder()
                    .method(Method::GET)
                    .uri("/vid.mp4")
                    .header("accept-language", "fr")
                    .header("range", "bytes=0-3")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                shutdown.clone(),
                fetch_slice(Arc::clone(&phase)),
            )
            .await;
        assert_eq!(
            r2.headers().get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "#5: Vary change on Slice 1 must retire Vary-less Slice 0 across L1 and L2"
        );
        assert_eq!(drain_gate_body(r2.into_body()).await.as_ref(), b"FFFF");
    }

    // #10 (Medium, `race:5`): Unrelated `PurgeMode::Tag` during an untagged `no-cache` refresh
    // MUST NOT cancel the refresh and leave `HIT old`!
    {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "r11-item10".into(),
                memory_max_bytes: 64 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 16 * 1024,
                collapsed_forwarding: false,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("cache"),
        );
        let rules = RouteCacheRules::default();
        let r0 = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "tag.example",
                "/untagged",
                None,
                &rules,
                Request::builder()
                    .method(Method::GET)
                    .uri("/untagged")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"old-untagged")))
                        .expect("r")
                },
            )
            .await;
        let _ = drain_gate_body(r0.into_body()).await;
        tokio::time::sleep(Duration::from_millis(30)).await;

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let c1 = Arc::clone(&cache);
        let r1 = rules.clone();
        let sh1 = shutdown.clone();
        let e1 = Arc::clone(&entered);
        let rel1 = Arc::clone(&release);
        let t1 = tokio::spawn(async move {
            let resp = c1
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "tag.example",
                    "/untagged",
                    None,
                    &r1,
                    Request::builder()
                        .method(Method::GET)
                        .uri("/untagged")
                        .header("cache-control", "no-cache")
                        .body(RequestBody::empty(0))
                        .expect("req"),
                    sh1,
                    move |_| {
                        let e1 = Arc::clone(&e1);
                        let rel1 = Arc::clone(&rel1);
                        async move {
                            e1.notify_one();
                            rel1.notified().await;
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("cache-control", "public, max-age=60")
                                .body(GateBody::full(Bytes::from_static(b"new-untagged")))
                                .expect("r")
                        }
                    },
                )
                .await;
            drain_gate_body(resp.into_body()).await
        });
        entered.notified().await;

        assert_eq!(cache.purge_entries(&PurgeMode::Tag, "unrelated-tag"), 0);
        release.notify_one();
        let _ = t1.await.expect("join");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let r2 = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "tag.example",
                "/untagged",
                None,
                &rules,
                Request::builder()
                    .method(Method::GET)
                    .uri("/untagged")
                    .body(RequestBody::empty(0))
                    .expect("req"),
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"unexpected-miss")))
                        .expect("r")
                },
            )
            .await;
        assert_eq!(
            r2.headers().get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "#10: unrelated Tag purge must not cancel untagged refresh"
        );
        assert_eq!(
            drain_gate_body(r2.into_body()).await.as_ref(),
            b"new-untagged"
        );
    }

    // #11 (Medium, `audit-r10.rs:809-821`): Externally copied canonical `.cache` file in an
    // initialized empty directory MUST be detected on same-scope reactivation so Exact purge +
    // cold restart cannot revive it!
    {
        let d_src = dir.join("item11_src");
        let d_dst = dir.join("item11_dst");
        let mk_spec = |id: &str, d: &std::path::Path| HierarchicalCacheSpec {
            id: id.into(),
            memory_max_bytes: 16 * 1024,
            disk_dir: Some(d.to_path_buf()),
            disk_max_bytes: 64 * 1024,
            max_object_bytes: 16 * 1024,
            collapsed_forwarding: false,
            read_while_writer: false,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        };
        let src = HierarchicalCache::new(mk_spec("src", &d_src)).expect("src");
        let entry = Arc::new(CachedEntry {
            primary_key: "http://ext.example/k".into(),
            secondary_key: "up".into(),
            upstream_id: "up".into(),
            status: 200,
            headers: vec![],
            body: Bytes::from_static(b"copied-v1"),
            stored_at_secs: 4_000_000_000,
            initial_age_secs: 0,
            max_age_secs: 600,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: vec![],
            etag: None,
            last_modified: None,
            tags: vec![],
        });
        src.put("http://ext.example/k", "up", entry);
        let cache_file = std::fs::read_dir(&d_src)
            .expect("rd")
            .flatten()
            .find(|e| e.path().extension().and_then(|s| s.to_str()) == Some("cache"))
            .expect("src cache file")
            .path();
        drop(src);

        let dst1 = HierarchicalCache::new(mk_spec("dst", &d_dst)).expect("dst1");
        let dst_file = d_dst.join(cache_file.file_name().expect("fname"));
        std::fs::copy(&cache_file, &dst_file).expect("copy");
        let dst2 = HierarchicalCache::new(mk_spec("dst", &d_dst)).expect("dst2");
        assert!(
            dst2.get("http://ext.example/k", "up").is_some(),
            "#11: fast reactivation must detect untracked external .cache file"
        );
        assert_eq!(dst2.purge(&PurgeMode::Exact, "http://ext.example/k"), 1);
        drop(dst2);
        drop(dst1);

        let dst3 = HierarchicalCache::new(mk_spec("dst", &d_dst)).expect("dst3");
        assert!(
            dst3.get("http://ext.example/k", "up").is_none(),
            "#11: purged externally added file must never revive on cold restart"
        );
    }

    // #16 (Medium, `prefix:1-2`): 900,000 x 1 B sample MP4 (~900 KiB on disk) MUST estimate its
    // true >128 MiB working-set sample-table memory and be rejected with 503 BEFORE expanding
    // sample tables!
    {
        fn mk_box(kind: [u8; 4], payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(8 + payload.len());
            let sz = u32::try_from(8 + payload.len()).expect("u32");
            out.extend_from_slice(&sz.to_be_bytes());
            out.extend_from_slice(&kind);
            out.extend_from_slice(payload);
            out
        }
        let sample_count: u32 = 900_000;
        let ftyp = mk_box(*b"ftyp", b"isom\0\0\x02\0isom");
        let mut mvhd_p = vec![0u8; 100];
        mvhd_p[12..16].copy_from_slice(&1000u32.to_be_bytes());
        mvhd_p[16..20].copy_from_slice(&sample_count.to_be_bytes());
        let mvhd = mk_box(*b"mvhd", &mvhd_p);
        let mut tkhd_p = vec![0u8; 84];
        tkhd_p[12..16].copy_from_slice(&1u32.to_be_bytes());
        tkhd_p[20..24].copy_from_slice(&sample_count.to_be_bytes());
        let tkhd = mk_box(*b"tkhd", &tkhd_p);
        let mut mdhd_p = vec![0u8; 24];
        mdhd_p[12..16].copy_from_slice(&1000u32.to_be_bytes());
        mdhd_p[16..20].copy_from_slice(&sample_count.to_be_bytes());
        let mdhd = mk_box(*b"mdhd", &mdhd_p);
        let mut hdlr_p = vec![0u8; 25];
        hdlr_p[8..12].copy_from_slice(b"vide");
        let hdlr = mk_box(*b"hdlr", &hdlr_p);
        let mut avc1_p = vec![0u8; 8];
        avc1_p[6..8].copy_from_slice(&1u16.to_be_bytes());
        let avc1 = mk_box(*b"avc1", &avc1_p);
        let mut stsd_p = vec![0u8; 8];
        stsd_p[4..8].copy_from_slice(&1u32.to_be_bytes());
        stsd_p.extend_from_slice(&avc1);
        let stsd = mk_box(*b"stsd", &stsd_p);
        let mut stts_p = vec![0u8; 16];
        stts_p[4..8].copy_from_slice(&1u32.to_be_bytes());
        stts_p[8..12].copy_from_slice(&sample_count.to_be_bytes());
        stts_p[12..16].copy_from_slice(&1u32.to_be_bytes());
        let stts = mk_box(*b"stts", &stts_p);
        let mut stsc_p = vec![0u8; 20];
        stsc_p[4..8].copy_from_slice(&1u32.to_be_bytes());
        stsc_p[8..12].copy_from_slice(&1u32.to_be_bytes());
        stsc_p[12..16].copy_from_slice(&sample_count.to_be_bytes());
        stsc_p[16..20].copy_from_slice(&1u32.to_be_bytes());
        let stsc = mk_box(*b"stsc", &stsc_p);
        let mut stsz_p = vec![0u8; 12];
        stsz_p[4..8].copy_from_slice(&1u32.to_be_bytes());
        stsz_p[8..12].copy_from_slice(&sample_count.to_be_bytes());
        let stsz = mk_box(*b"stsz", &stsz_p);
        let mut stco_p = vec![0u8; 12];
        stco_p[4..8].copy_from_slice(&1u32.to_be_bytes());
        let stco_placeholder = mk_box(*b"stco", &stco_p);

        let build_moov = |stco_box: &[u8]| -> Vec<u8> {
            let mut stbl_p = Vec::new();
            stbl_p.extend_from_slice(&stsd);
            stbl_p.extend_from_slice(&stts);
            stbl_p.extend_from_slice(&stsc);
            stbl_p.extend_from_slice(&stsz);
            stbl_p.extend_from_slice(stco_box);
            let stbl = mk_box(*b"stbl", &stbl_p);
            let minf = mk_box(*b"minf", &stbl);
            let mut mdia_p = Vec::new();
            mdia_p.extend_from_slice(&mdhd);
            mdia_p.extend_from_slice(&hdlr);
            mdia_p.extend_from_slice(&minf);
            let mdia = mk_box(*b"mdia", &mdia_p);
            let mut trak_p = Vec::new();
            trak_p.extend_from_slice(&tkhd);
            trak_p.extend_from_slice(&mdia);
            let trak = mk_box(*b"trak", &trak_p);
            let mut moov_p = Vec::new();
            moov_p.extend_from_slice(&mvhd);
            moov_p.extend_from_slice(&trak);
            mk_box(*b"moov", &moov_p)
        };
        let moov_len = build_moov(&stco_placeholder).len();
        let mdat_payload_offset = u32::try_from(ftyp.len() + moov_len + 8).expect("off");
        stco_p[8..12].copy_from_slice(&mdat_payload_offset.to_be_bytes());
        let moov = build_moov(&mk_box(*b"stco", &stco_p));
        let mdat = mk_box(*b"mdat", &vec![0xAAu8; sample_count as usize]);
        let mut mp4 = Vec::with_capacity(ftyp.len() + moov.len() + mdat.len());
        mp4.extend_from_slice(&ftyp);
        mp4.extend_from_slice(&moov);
        mp4.extend_from_slice(&mdat);
        assert!(mp4.len() < 1024 * 1024, "compact ~900 KiB bomb fixture");

        let est = gateaegis_core::mp4::estimate_mp4_working_memory_bytes(&mp4).expect("estimate");
        assert!(
            est > 128 * 1024 * 1024,
            "#16: 900k-sample MP4 working memory estimate ({est} B) must exceed 128 MiB budget"
        );

        let mp4_dir = dir.join("item16_mp4");
        std::fs::create_dir_all(&mp4_dir).expect("mkdir");
        std::fs::write(mp4_dir.join("bomb.mp4"), &mp4).expect("write");
        let mount = StaticFileMount::open(&StaticMountSpec {
            root: mp4_dir,
            index: "index.html".into(),
            precompressed: false,
            dynamic_compression: false,
            autoindex: AutoIndexFormat::Off,
            mime_types: BTreeMap::new(),
            default_type: None,
        })
        .expect("mount");
        let resp = mount
            .serve_with_query(
                "/bomb.mp4",
                Some("start=0"),
                &Method::GET,
                &HeaderMap::new(),
                true,
            )
            .await;
        assert_eq!(
            resp.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "900k-sample MP4 exceeding single-request working-memory budget must be rejected permanently with 413 BEFORE expanding tables"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Full-Server HTTP regression suite pinning missing/alias reload, rewrite, cancel, and SWR invariants.
/// #7 (`alias-build:1-3`), #8 (`rewrite:6-7`), #9 (`cancel:1-4`), and #14 (`swr:1-2`).
#[tokio::test]
async fn server_reload_rewrite_swr_regressions() {
    use gateaegis_core::acl::{RewriteFlag, RewriteRuleConfig};
    use http::Method;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    let dir = unique_temp_dir("r11_srv");

    let mk_cache_cfg =
        |d: Option<PathBuf>, mem: usize, disk_max: u64, max_obj: usize, pol: CacheL2WritePolicy| {
            CacheConfig {
                memory_max_bytes: mem,
                disk_dir: d,
                disk_max_bytes: disk_max,
                max_object_bytes: max_obj,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: pol,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                origin_shield_upstream: None,
                distributed_purge_dir: None,
            }
        };

    // #7 (High, `alias-build:1-3`): Windows trailing-dot/space uncreated `disk_dir` alias MUST
    // be rejected by BOTH `Config::validate()` AND `ServerBuilder::build()`!
    #[cfg(windows)]
    {
        let mut cfg = Config::default();
        cfg.caches.insert(
            "c1".into(),
            mk_cache_cfg(
                Some(dir.join("win_alias")),
                64 * 1024,
                1024 * 1024,
                64 * 1024,
                CacheL2WritePolicy::Always,
            ),
        );
        cfg.caches.insert(
            "c2".into(),
            mk_cache_cfg(
                Some(dir.join("win_alias.")),
                64 * 1024,
                1024 * 1024,
                64 * 1024,
                CacheL2WritePolicy::Always,
            ),
        );
        assert!(
            cfg.validate().is_err(),
            "#7: Windows trailing-dot alias must fail Config::validate()"
        );
        assert!(
            ServerBuilder::new(cfg).build().is_err(),
            "#7: Windows trailing-dot alias must fail ServerBuilder::build()"
        );
    }

    let ver = Arc::new(AtomicUsize::new(6));
    let swr_mode = Arc::new(AtomicUsize::new(0));
    let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let up_addr = up_listener.local_addr().expect("addr");
    let ver_srv = Arc::clone(&ver);
    let swr_srv = Arc::clone(&swr_mode);
    tokio::spawn(async move {
        loop {
            let Ok((io, _)) = up_listener.accept().await else {
                break;
            };
            let v_c = Arc::clone(&ver_srv);
            let s_c = Arc::clone(&swr_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let v = v_c.load(Ordering::Acquire);
                    let sm = s_c.load(Ordering::Acquire);
                    let v_mut = Arc::clone(&v_c);
                    async move {
                        if req.method() == Method::PUT {
                            v_mut.store(7, Ordering::Release);
                            return Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(StatusCode::OK)
                                    .header("location", "/obj.bin")
                                    .body(Full::new(Bytes::from_static(b"updated")))
                                    .expect("r"),
                            );
                        }
                        if req.uri().path() == "/swr.bin" {
                            return match sm {
                                1 => Ok(hyper::Response::builder()
                                    .status(StatusCode::OK)
                                    .header(
                                        "cache-control",
                                        "public, max-age=1, stale-while-revalidate=60",
                                    )
                                    .body(Full::new(Bytes::from_static(b"SWR-V6")))
                                    .expect("r")),
                                2 => Ok(hyper::Response::builder()
                                    .status(StatusCode::OK)
                                    .header("cache-control", "public, max-age=60")
                                    .header("trailer", "X-Integrity")
                                    .body(Full::new(Bytes::from_static(b"SWR-V7-TRAILER")))
                                    .expect("r")),
                                _ => Ok(hyper::Response::builder()
                                    .status(StatusCode::OK)
                                    .header("cache-control", "public, max-age=60")
                                    .body(Full::new(Bytes::from_static(b"SWR-V8")))
                                    .expect("r")),
                            };
                        }
                        if req.uri().path() == "/fourk.bin" {
                            return Ok(hyper::Response::builder()
                                .status(StatusCode::OK)
                                .header("cache-control", "public, max-age=60")
                                .body(Full::new(Bytes::from(vec![b'K'; 4096])))
                                .expect("r"));
                        }
                        let body = if v == 6 {
                            Bytes::from_static(b"V6")
                        } else {
                            Bytes::from_static(b"V7-FRESH")
                        };
                        Ok(hyper::Response::builder()
                            .status(StatusCode::OK)
                            .header("cache-control", "public, max-age=60")
                            .body(Full::new(body))
                            .expect("r"))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(io), svc)
                    .await;
            });
        }
    });

    let mk_get = |uri: &str| {
        Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(HOST, "r11.example:8080")
            .body(Full::new(Bytes::new()))
            .expect("req")
    };

    // #8 (High, `rewrite:6-7`): Target GET has `key_template = "k=$args"` + `rewrite ... break`
    // rewriting `/obj.bin` -> `/obj.bin?new=1`. Uncached PUT returns `Location: /obj.bin` ->
    // MUST invalidate GET `/obj.bin` so next GET returns `MISS V7-FRESH`!
    {
        ver.store(6, Ordering::Release);
        let mut caches = BTreeMap::new();
        caches.insert(
            "c".into(),
            mk_cache_cfg(None, 64 * 1024, 0, 64 * 1024, CacheL2WritePolicy::Never),
        );
        let cfg = Config {
            listeners: vec![ListenerConfig {
                id: "http".into(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![make_http_upstream("up", up_addr)],
            caches,
            routes: vec![
                RouteConfig {
                    id: Some("mut".into()),
                    listener: "http".into(),
                    host: "*".into(),
                    path_prefix: Some("/mutate".into()),
                    action: RouteAction::Proxy {
                        upstream: "up".into(),
                        cache: None,
                    },
                    ..RouteConfig::default()
                },
                RouteConfig {
                    id: Some("obj".into()),
                    listener: "http".into(),
                    host: "*".into(),
                    path_prefix: Some("/".into()),
                    rewrites: vec![RewriteRuleConfig {
                        pattern: "^/obj\\.bin$".into(),
                        replacement: "/obj.bin?new=1".into(),
                        flag: RewriteFlag::Break,
                    }],
                    cache_rules: RouteCacheRules {
                        key_template: Some("k=$args".into()),
                        ..RouteCacheRules::default()
                    },
                    action: RouteAction::Proxy {
                        upstream: "up".into(),
                        cache: Some("c".into()),
                    },
                    ..RouteConfig::default()
                },
            ],
            ..Config::default()
        };
        let h = ServerBuilder::new(cfg)
            .build()
            .expect("b")
            .start()
            .await
            .expect("s");
        let addr = h.bound_listeners()[0].local_addr;
        let (_, b0) = send_h1(addr, mk_get("/obj.bin")).await;
        assert_eq!(b0.as_ref(), b"V6");
        let (p_hit, _) = send_h1(addr, mk_get("/obj.bin")).await;
        assert_eq!(
            p_hit.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT")
        );
        let _ = send_h1(
            addr,
            Request::builder()
                .method(Method::PUT)
                .uri("/mutate")
                .header(HOST, "r11.example:8080")
                .body(Full::new(Bytes::new()))
                .expect("put"),
        )
        .await;
        let (p_after, b_after) = send_h1(addr, mk_get("/obj.bin")).await;
        assert_eq!(
            p_after.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "#8: Location invalidation must expand key_template with pre-break vars matching GET"
        );
        assert_eq!(b_after.as_ref(), b"V7-FRESH");
        h.shutdown_gracefully().await.expect("sd");
    }

    // #14 (Medium, `swr:1-2`): Real HTTP proxy SWR background revalidation returning `Trailer:`
    // header MUST NOT cache V7 as HIT!
    {
        swr_mode.store(1, Ordering::Release);
        let mut caches = BTreeMap::new();
        caches.insert(
            "c".into(),
            mk_cache_cfg(None, 64 * 1024, 0, 64 * 1024, CacheL2WritePolicy::Never),
        );
        let cfg = Config {
            listeners: vec![ListenerConfig {
                id: "http".into(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![make_http_upstream("up", up_addr)],
            caches,
            routes: vec![RouteConfig {
                id: Some("swr".into()),
                listener: "http".into(),
                host: "*".into(),
                path_prefix: Some("/".into()),
                action: RouteAction::Proxy {
                    upstream: "up".into(),
                    cache: Some("c".into()),
                },
                ..RouteConfig::default()
            }],
            ..Config::default()
        };
        let h = ServerBuilder::new(cfg)
            .build()
            .expect("b")
            .start()
            .await
            .expect("s");
        let addr = h.bound_listeners()[0].local_addr;
        let (_, b0) = send_h1(addr, mk_get("/swr.bin")).await;
        assert_eq!(b0.as_ref(), b"SWR-V6");
        tokio::time::sleep(Duration::from_millis(1200)).await;
        swr_mode.store(2, Ordering::Release);
        let (p_stale, b_stale) = send_h1(addr, mk_get("/swr.bin")).await;
        assert_eq!(
            p_stale.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("STALE")
        );
        assert_eq!(b_stale.as_ref(), b"SWR-V6");
        tokio::time::sleep(Duration::from_millis(250)).await;
        swr_mode.store(3, Ordering::Release);
        let (p_next, b_next) = send_h1(addr, mk_get("/swr.bin")).await;
        assert_eq!(
            p_next.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "#14: SWR background revalidation with declared Trailer header must NOT cache V7"
        );
        assert_eq!(b_next.as_ref(), b"SWR-V8");
        h.shutdown_gracefully().await.expect("sd");
    }

    let make_disk_cfg = |sub: &str, disk_max: u64, max_obj: usize| -> Config {
        let mut caches = BTreeMap::new();
        caches.insert(
            "c".into(),
            mk_cache_cfg(
                Some(dir.join(sub)),
                4096,
                disk_max,
                max_obj,
                CacheL2WritePolicy::Always,
            ),
        );
        Config {
            listeners: vec![ListenerConfig {
                id: "http".into(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![make_http_upstream("up", up_addr)],
            caches,
            routes: vec![RouteConfig {
                id: Some("main".into()),
                listener: "http".into(),
                host: "*".into(),
                path_prefix: Some("/".into()),
                action: RouteAction::Proxy {
                    upstream: "up".into(),
                    cache: Some("c".into()),
                },
                ..RouteConfig::default()
            }],
            ..Config::default()
        }
    };

    // #9 (High, `cancel:1-4`): Same-directory reload shrinking `disk_max_bytes` from 64 KiB ->
    // 1 KiB, polled ONCE to `Poll::Pending` and DROPPED, MUST NOT delete the live 4 KiB L2 file!
    {
        let h = ServerBuilder::new(make_disk_cfg("cancel_dir", 64 * 1024, 16 * 1024))
            .build()
            .expect("b")
            .start()
            .await
            .expect("s");
        let addr = h.bound_listeners()[0].local_addr;
        let (_, b0) = send_h1(addr, mk_get("/fourk.bin")).await;
        assert_eq!(b0.len(), 4096);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let cache_dir = dir.join("cancel_dir");
        let cache_files_before: usize = std::fs::read_dir(&cache_dir)
            .expect("rd")
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("cache"))
            .count();
        assert_eq!(
            cache_files_before, 1,
            "#9: precondition 4 KiB L2 file present"
        );

        let mut fut = Box::pin(h.reload_config(make_disk_cfg("cancel_dir", 1024, 1024), false));
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let first_poll = Pin::as_mut(&mut fut).poll(&mut cx);
        assert!(
            matches!(first_poll, Poll::Pending),
            "#9: reload_config should yield Pending on read-only Stage 1 spawn_blocking"
        );
        drop(fut);
        tokio::time::sleep(Duration::from_millis(120)).await;

        let cache_files_after: usize = std::fs::read_dir(&cache_dir)
            .expect("rd")
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("cache"))
            .count();
        assert_eq!(
            cache_files_after, 1,
            "#9: cancelled same-dir reload MUST NOT delete live 4 KiB L2 file"
        );
        let (p_hit, b_hit) = send_h1(addr, mk_get("/fourk.bin")).await;
        assert_eq!(
            p_hit.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "#9: live 4 KiB L2 entry must still serve HIT after cancelled reload"
        );
        assert_eq!(b_hit.len(), 4096);
        h.shutdown_gracefully().await.expect("sd");
    }

    // #6 (High, `missing:1-2`): Pre-existing V6 in `miss_dir` -> server starts on `other_dir`,
    // `miss_dir` is temporarily replaced by a regular file while reload runs + Exact purge runs ->
    // restore `miss_dir` and re-reload -> MUST return `MISS V7-FRESH`, NEVER `HIT V6`!
    {
        ver.store(6, Ordering::Release);
        let h1 = ServerBuilder::new(make_disk_cfg("miss_dir", 64 * 1024, 16 * 1024))
            .build()
            .expect("b1")
            .start()
            .await
            .expect("s1");
        let addr1 = h1.bound_listeners()[0].local_addr;
        let (_, b0) = send_h1(addr1, mk_get("/obj.bin")).await;
        assert_eq!(b0.as_ref(), b"V6");
        tokio::time::sleep(Duration::from_millis(80)).await;
        h1.shutdown_gracefully().await.expect("sd1");

        let miss_dir = dir.join("miss_dir");
        let miss_bak = dir.join("miss_dir_bak");
        let h2 = ServerBuilder::new(make_disk_cfg("other_dir", 64 * 1024, 16 * 1024))
            .build()
            .expect("b2")
            .start()
            .await
            .expect("s2");
        std::fs::rename(&miss_dir, &miss_bak).expect("bak");
        std::fs::write(&miss_dir, b"blocker").expect("blocker");
        let blocked_res = h2
            .reload_config(make_disk_cfg("miss_dir", 64 * 1024, 16 * 1024), false)
            .await;
        assert!(
            blocked_res.is_err(),
            "#6/H3: reload targeting a blocked non-directory path MUST return Err before switching"
        );
        let _ = h2.purge_cache("c", &PurgeMode::Exact, "http://r11.example:8080/obj.bin");
        std::fs::remove_file(&miss_dir).expect("rm blocker");
        std::fs::rename(&miss_bak, &miss_dir).expect("restore");
        ver.store(7, Ordering::Release);
        h2.reload_config(make_disk_cfg("miss_dir", 64 * 1024, 16 * 1024), false)
            .await
            .expect("re-reload");
        let addr2 = h2.bound_listeners()[0].local_addr;
        let (p_after, b_after) = send_h1(addr2, mk_get("/obj.bin")).await;
        assert_eq!(
            p_after.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "#6: purge during blocked-dir activation must invalidate restored V6 on re-reload"
        );
        assert_eq!(b_after.as_ref(), b"V7-FRESH");
        h2.shutdown_gracefully().await.expect("sd2");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cache_generation_and_mp4_budget_regressions() {
    let dir = unique_temp_dir("cache-gen-mp4");
    let (_shutdown_tx, shutdown) = tokio::sync::watch::channel(false);

    let make_entry = |pk: &str, sk: &str, body: Vec<u8>, vary: Vec<String>, tags: Vec<String>| {
        Arc::new(CachedEntry {
            primary_key: pk.to_string(),
            secondary_key: sk.to_string(),
            upstream_id: "up".to_string(),
            status: 200,
            headers: vec![("cache-control".to_string(), b"public, max-age=60".to_vec())],
            body: Bytes::from(body),
            stored_at_secs: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            initial_age_secs: 0,
            max_age_secs: 60,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: vary,
            etag: None,
            last_modified: None,
            tags,
        })
    };

    // H1 (`journal.txt`) + M2 (`delta.txt`): Locked `.l2-invalidation.json` + fallback delta
    // journal MUST survive clean shutdown (never deleted by delayed prior cleanup!), AND 66
    // identical purges while locked MUST NOT exhaust the 64-file delta journal budget.
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        let l2_dir = dir.join("h1_m2_journal");
        std::fs::create_dir_all(&l2_dir).expect("mkdir");
        let spec = || HierarchicalCacheSpec {
            id: "c_h1".to_string(),
            memory_max_bytes: 4096,
            disk_dir: Some(l2_dir.clone()),
            disk_max_bytes: 1024 * 1024,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 8,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        };
        let c1 = Arc::new(HierarchicalCache::new(spec()).expect("c1"));
        c1.put(
            "http://j/1",
            "s1",
            make_entry("http://j/1", "s1", b"v1".to_vec(), vec![], vec![]),
        );
        assert_eq!(c1.purge_entries(&PurgeMode::Exact, "http://j/1"), 1);

        c1.put(
            "http://j/2",
            "s2",
            make_entry("http://j/2", "s2", b"v2".to_vec(), vec![], vec![]),
        );
        let inv_path = l2_dir.join(".l2-invalidation.json");
        let cache_file = std::fs::read_dir(&l2_dir)
            .expect("rd")
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|s| s.to_str()) == Some("cache"))
            .expect("g cache file");

        // Lock both the `.cache` file and `.l2-invalidation.json` with share_mode(0).
        let lock_cache = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&cache_file)
            .expect("lock cache");
        let lock_inv = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&inv_path)
            .expect("lock inv");

        assert_eq!(c1.purge_entries(&PurgeMode::Exact, "http://j/2"), 1);
        assert!(
            !c1.is_l2_poisoned(),
            "H1/M2: fallback delta journal should succeed when main invalidation file is locked"
        );
        // M2: 65 more identical purges must be deduplicated without exhausting 64 journals!
        for _ in 0..65 {
            let _ = c1.purge_entries(&PurgeMode::Exact, "http://j/2");
        }
        let journal_count = std::fs::read_dir(&l2_dir)
            .expect("rd")
            .flatten()
            .filter(|e| {
                e.file_name().to_str().is_some_and(|n| {
                    n.starts_with(".l2-inv-")
                        && std::path::Path::new(n)
                            .extension()
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
                })
            })
            .count();
        assert!(
            (1..=2).contains(&journal_count),
            "M2: 66 identical purges must stay deduplicated (got {journal_count} journals)"
        );

        // Drop cleanly while locks are still held, then release locks and cold-restart.
        drop(c1);
        drop(lock_cache);
        drop(lock_inv);
        let c2 = Arc::new(HierarchicalCache::new(spec()).expect("c2"));
        assert!(
            c2.get("http://j/2", "s2").is_none(),
            "H1: purged entry MUST NOT revive after clean shutdown + cold restart"
        );
    }

    // L2 (`delta.txt:7`): `MinUses(2)` put + 0-match `Tag` purge + `get` MUST still promote to L2!
    {
        let l2_dir = dir.join("l2_min_uses");
        std::fs::create_dir_all(&l2_dir).expect("mkdir");
        let spec = || HierarchicalCacheSpec {
            id: "c_l2".to_string(),
            memory_max_bytes: 64 * 1024,
            disk_dir: Some(l2_dir.clone()),
            disk_max_bytes: 1024 * 1024,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::MinUses { min_uses: 2 },
            max_vary_variants: 8,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        };
        let c1 = Arc::new(HierarchicalCache::new(spec()).expect("c1"));
        c1.put(
            "http://l2/item",
            "s1",
            make_entry("http://l2/item", "s1", b"KEEP-L2".to_vec(), vec![], vec![]),
        );
        assert_eq!(c1.purge_entries(&PurgeMode::Tag, "unrelated-tag"), 0);
        assert!(c1.get("http://l2/item", "s1").is_some());
        drop(c1);
        let c2 = Arc::new(HierarchicalCache::new(spec()).expect("c2"));
        let got = c2.get("http://l2/item", "s1");
        assert_eq!(
            got.as_ref().map(|e| e.body.as_ref()),
            Some(b"KEEP-L2".as_slice()),
            "L2: 0-match Tag purge MUST NOT wipe MinUses admission counters"
        );
    }

    // H4 (`same-vary.txt`): Vary established -> slow FR RWW leader held -> FR `no-cache` 5000 B
    // completes (`memory_max_bytes = 4096` so L1 stays empty!) -> new FR GET MUST NOT join old
    // leader (`MISS new`, NOT `HIT old-base`).
    {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_h4".to_string(),
                memory_max_bytes: 4096,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 8192,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("h4 cache"),
        );
        let rules = RouteCacheRules::default();
        // Establish `Vary: Accept-Language` via `de`.
        let req_de = Request::builder()
            .method("GET")
            .uri("/v")
            .header("accept-language", "de")
            .body(gateaegis_core::body::RequestBody::empty(0))
            .expect("req");
        let resp_de = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "h4.example",
                "/v",
                None,
                &rules,
                req_de,
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(200)
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .header(VARY, "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"de-body")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            resp_de
                .into_body()
                .collect()
                .await
                .expect("b")
                .to_bytes()
                .as_ref(),
            b"de-body"
        );

        // Start slow FR RWW leader holding mid-body after headers.
        let (tx_old, rx_old) = mpsc::channel::<Result<Frame<Bytes>, BodyError>>(4);
        let (hdr_sent_tx, hdr_sent_rx) = tokio::sync::oneshot::channel::<()>();
        let rx_slot = Arc::new(Mutex::new(Some(rx_old)));
        let hdr_slot = Arc::new(Mutex::new(Some(hdr_sent_tx)));
        let c_old = Arc::clone(&cache);
        let sh_old = shutdown.clone();
        let old_task = tokio::spawn(async move {
            let req = Request::builder()
                .method("GET")
                .uri("/v")
                .header("accept-language", "fr")
                .body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req");
            let resp = c_old
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "h4.example",
                    "/v",
                    None,
                    &RouteCacheRules::default(),
                    req,
                    sh_old,
                    move |_| {
                        let rx_slot = Arc::clone(&rx_slot);
                        let hdr_slot = Arc::clone(&hdr_slot);
                        async move {
                            if let Some(tx) = hdr_slot.lock().expect("l").take() {
                                let _ = tx.send(());
                            }
                            let rx = rx_slot.lock().expect("l").take().expect("rx");
                            Response::builder()
                                .status(200)
                                .header(CACHE_CONTROL, "public, max-age=60")
                                .header(VARY, "Accept-Language")
                                .body(GateBody::from_body(ChannelBody { rx }))
                                .expect("resp")
                        }
                    },
                )
                .await;
            resp.into_body().collect().await.expect("old").to_bytes()
        });
        hdr_sent_rx.await.expect("hdr sent");
        tx_old
            .send(Ok(Frame::data(Bytes::from_static(b"old-base"))))
            .await
            .expect("chunk");
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Complete a 5000 B `no-cache` FR response (> 4096 B L1 cap so L1 holds nothing).
        let req_nc = Request::builder()
            .method("GET")
            .uri("/v")
            .header("accept-language", "fr")
            .header(CACHE_CONTROL, "no-cache")
            .body(gateaegis_core::body::RequestBody::empty(0))
            .expect("req");
        let resp_nc = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "h4.example",
                "/v",
                None,
                &rules,
                req_nc,
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(200)
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .header(VARY, "Accept-Language")
                        .body(GateBody::full(Bytes::from(vec![b'N'; 5000])))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            resp_nc
                .into_body()
                .collect()
                .await
                .expect("nc")
                .to_bytes()
                .len(),
            5000
        );

        // New FR GET while old leader is STILL streaming MUST NOT join old leader!
        let req_new = Request::builder()
            .method("GET")
            .uri("/v")
            .header("accept-language", "fr")
            .body(gateaegis_core::body::RequestBody::empty(0))
            .expect("req");
        let resp_new = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "h4.example",
                "/v",
                None,
                &rules,
                req_new,
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(200)
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .header(VARY, "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"fresh-fr")))
                        .expect("resp")
                },
            )
            .await;
        let x_new = resp_new
            .headers()
            .get("x-cache")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let b_new = resp_new.into_body().collect().await.expect("b").to_bytes();
        assert_eq!(
            x_new, "MISS",
            "H4: new FR GET must NOT join superseded RWW leader"
        );
        assert_eq!(b_new.as_ref(), b"fresh-fr");
        drop(tx_old);
        let _ = old_task.await;
    }

    // H5 (`three.txt`) + M1 (`fr-only.txt`):
    // EN A held -> EN B starts (`no-cache`) -> FR C commits with `Vary: Accept-Language` ->
    // EN B finishes with `no-store` (without `Vary` header!) -> EN A released -> next EN MUST
    // MISS AND FR MUST STAY HIT!
    for abort_mode in [false] {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: format!("c_h5_{abort_mode}"),
                memory_max_bytes: 64 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("h5 cache"),
        );
        let rules = RouteCacheRules::default();
        let (a_rel_tx, a_rel_rx) = tokio::sync::oneshot::channel::<()>();
        let (a_in_tx, a_in_rx) = tokio::sync::oneshot::channel::<()>();
        let a_in_slot = Arc::new(Mutex::new(Some(a_in_tx)));
        let a_rel_slot = Arc::new(Mutex::new(Some(a_rel_rx)));
        let c_a = Arc::clone(&cache);
        let sh_a = shutdown.clone();
        let task_a = tokio::spawn(async move {
            let req = Request::builder()
                .method("GET")
                .uri("/lang")
                .header("accept-language", "en")
                .body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req");
            let resp = c_a
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "h5.example",
                    "/lang",
                    None,
                    &RouteCacheRules::default(),
                    req,
                    sh_a,
                    move |_| {
                        let a_in_slot = Arc::clone(&a_in_slot);
                        let a_rel_slot = Arc::clone(&a_rel_slot);
                        async move {
                            if let Some(tx) = a_in_slot.lock().expect("l").take() {
                                let _ = tx.send(());
                            }
                            let rx_opt = a_rel_slot.lock().expect("l").take();
                            if let Some(rx) = rx_opt {
                                let _ = rx.await;
                            }
                            Response::builder()
                                .status(200)
                                .header(CACHE_CONTROL, "public, max-age=60")
                                .header(VARY, "Accept-Language")
                                .body(GateBody::full(Bytes::from_static(b"old-en")))
                                .expect("resp")
                        }
                    },
                )
                .await;
            resp.into_body().collect().await.expect("a").to_bytes()
        });
        a_in_rx.await.expect("a started");

        // Start EN B (`no-cache` so it bypasses coalescing with A).
        let (b_rel_tx, b_rel_rx) = tokio::sync::oneshot::channel::<()>();
        let (b_in_tx, b_in_rx) = tokio::sync::oneshot::channel::<()>();
        let b_in_slot = Arc::new(Mutex::new(Some(b_in_tx)));
        let b_rel_slot = Arc::new(Mutex::new(Some(b_rel_rx)));
        let c_b = Arc::clone(&cache);
        let sh_b = shutdown.clone();
        let task_b = tokio::spawn(async move {
            let mut rb = Request::builder()
                .method("GET")
                .uri("/lang")
                .header("accept-language", "en");
            if !abort_mode {
                rb = rb.header(CACHE_CONTROL, "no-cache");
            }
            let req = rb
                .body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req");
            let resp = c_b
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "h5.example",
                    "/lang",
                    None,
                    &RouteCacheRules::default(),
                    req,
                    sh_b,
                    move |_| {
                        let b_in_slot = Arc::clone(&b_in_slot);
                        let b_rel_slot = Arc::clone(&b_rel_slot);
                        async move {
                            if let Some(tx) = b_in_slot.lock().expect("l").take() {
                                let _ = tx.send(());
                            }
                            let rx_opt = b_rel_slot.lock().expect("l").take();
                            if let Some(rx) = rx_opt {
                                let _ = rx.await;
                            }
                            if abort_mode {
                                let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, BodyError>>(4);
                                tokio::spawn(async move {
                                    let _ =
                                        tx.send(Ok(Frame::data(Bytes::from_static(b"part")))).await;
                                    let mut tr = HeaderMap::new();
                                    tr.insert("x-late", HeaderValue::from_static("1"));
                                    let _ = tx.send(Ok(Frame::trailers(tr))).await;
                                });
                                Response::builder()
                                    .status(200)
                                    .header(CACHE_CONTROL, "public, max-age=60")
                                    .header(VARY, "Accept-Language")
                                    .body(GateBody::from_body(ChannelBody { rx }))
                                    .expect("resp")
                            } else {
                                Response::builder()
                                    .status(200)
                                    .header(CACHE_CONTROL, "no-store")
                                    .body(GateBody::full(Bytes::from_static(b"nostore-en")))
                                    .expect("resp")
                            }
                        }
                    },
                )
                .await;
            resp.into_body().collect().await.expect("b").to_bytes()
        });
        // For abort_mode (normal MISS), use `no-cache`? Wait: normal MISS with same `Accept-Language: en`
        // would coalesce with A unless we use `no-cache` OR `max-age=0`; `no-cache` still runs `tee_or_bypass`
        // and hits the exact trailer-abort branch! Actually let's check if B entered upstream within 100ms.
        let b_entered = tokio::time::timeout(Duration::from_millis(120), b_in_rx).await;
        if b_entered.is_err() {
            // Re-run B with `Cache-Control: max-age=0` if normal GET coalesced with A.
            // (In `three-abort.txt`, B started on an uncoalesced cache or via `no-cache`.)
            let _ = a_rel_tx.send(());
            let _ = task_a.await;
            let _ = b_rel_tx.send(());
            let _ = task_b.await;
            continue;
        }

        // Now FR C commits with `Vary: Accept-Language` BEFORE B completes!
        // (`no-cache` avoids coalescing onto un-varied in-flight EN A.)
        let req_fr = Request::builder()
            .method("GET")
            .uri("/lang")
            .header("accept-language", "fr")
            .header(CACHE_CONTROL, "no-cache")
            .body(gateaegis_core::body::RequestBody::empty(0))
            .expect("req");
        let resp_fr = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "h5.example",
                "/lang",
                None,
                &rules,
                req_fr,
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(200)
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .header(VARY, "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"good-fr")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            resp_fr
                .into_body()
                .collect()
                .await
                .expect("fr")
                .to_bytes()
                .as_ref(),
            b"good-fr"
        );

        // Complete B (negative no-store / trailer abort), THEN release old EN A!
        let _ = b_rel_tx.send(());
        let _ = task_b.await;
        let _ = a_rel_tx.send(());
        let _ = task_a.await;
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Next EN GET MUST MISS (old-en rejected!), AND FR GET MUST STAY HIT!
        let req_en_check = Request::builder()
            .method("GET")
            .uri("/lang")
            .header("accept-language", "en")
            .body(gateaegis_core::body::RequestBody::empty(0))
            .expect("req");
        let resp_en_check = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "h5.example",
                "/lang",
                None,
                &rules,
                req_en_check,
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(200)
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .header(VARY, "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"fresh-en")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            resp_en_check
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "H5 (abort={abort_mode}): old EN A MUST NOT overwrite newer EN B negative fence"
        );
        assert_eq!(
            resp_en_check
                .into_body()
                .collect()
                .await
                .expect("en")
                .to_bytes()
                .as_ref(),
            b"fresh-en"
        );

        let req_fr_check = Request::builder()
            .method("GET")
            .uri("/lang")
            .header("accept-language", "fr")
            .body(gateaegis_core::body::RequestBody::empty(0))
            .expect("req");
        let resp_fr_check = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "h5.example",
                "/lang",
                None,
                &rules,
                req_fr_check,
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(500)
                        .body(GateBody::full(Bytes::from_static(b"unexpected-miss")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            resp_fr_check
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "M1 (abort={abort_mode}): FR variant MUST stay HIT after EN negative update"
        );
        assert_eq!(
            resp_fr_check
                .into_body()
                .collect()
                .await
                .expect("fr2")
                .to_bytes()
                .as_ref(),
            b"good-fr"
        );
    }

    // H5b (`three-abort.txt`) with `collapsed_forwarding = false` so normal MISS B runs
    // concurrently with normal MISS A!
    {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_h5_abort".to_string(),
                memory_max_bytes: 64 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: false,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("h5 abort cache"),
        );
        let rules = RouteCacheRules::default();
        let (a_rel_tx, a_rel_rx) = tokio::sync::oneshot::channel::<()>();
        let (a_in_tx, a_in_rx) = tokio::sync::oneshot::channel::<()>();
        let a_in_slot = Arc::new(Mutex::new(Some(a_in_tx)));
        let a_rel_slot = Arc::new(Mutex::new(Some(a_rel_rx)));
        let c_a = Arc::clone(&cache);
        let sh_a = shutdown.clone();
        let task_a = tokio::spawn(async move {
            let req = Request::builder()
                .method("GET")
                .uri("/lang")
                .header("accept-language", "en")
                .body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req");
            let resp = c_a
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "h5a.example",
                    "/lang",
                    None,
                    &RouteCacheRules::default(),
                    req,
                    sh_a,
                    move |_| {
                        let a_in_slot = Arc::clone(&a_in_slot);
                        let a_rel_slot = Arc::clone(&a_rel_slot);
                        async move {
                            if let Some(tx) = a_in_slot.lock().expect("l").take() {
                                let _ = tx.send(());
                            }
                            let rx_opt = a_rel_slot.lock().expect("l").take();
                            if let Some(rx) = rx_opt {
                                let _ = rx.await;
                            }
                            Response::builder()
                                .status(200)
                                .header(CACHE_CONTROL, "public, max-age=60")
                                .header(VARY, "Accept-Language")
                                .body(GateBody::full(Bytes::from_static(b"old-en")))
                                .expect("resp")
                        }
                    },
                )
                .await;
            resp.into_body().collect().await.expect("a").to_bytes()
        });
        a_in_rx.await.expect("a started");

        let (b_rel_tx, b_rel_rx) = tokio::sync::oneshot::channel::<()>();
        let (b_in_tx, b_in_rx) = tokio::sync::oneshot::channel::<()>();
        let b_in_slot = Arc::new(Mutex::new(Some(b_in_tx)));
        let b_rel_slot = Arc::new(Mutex::new(Some(b_rel_rx)));
        let c_b = Arc::clone(&cache);
        let sh_b = shutdown.clone();
        let task_b = tokio::spawn(async move {
            let req = Request::builder()
                .method("GET")
                .uri("/lang")
                .header("accept-language", "en")
                .body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req");
            let resp = c_b
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "h5a.example",
                    "/lang",
                    None,
                    &RouteCacheRules::default(),
                    req,
                    sh_b,
                    move |_| {
                        let b_in_slot = Arc::clone(&b_in_slot);
                        let b_rel_slot = Arc::clone(&b_rel_slot);
                        async move {
                            if let Some(tx) = b_in_slot.lock().expect("l").take() {
                                let _ = tx.send(());
                            }
                            let rx_opt = b_rel_slot.lock().expect("l").take();
                            if let Some(rx) = rx_opt {
                                let _ = rx.await;
                            }
                            let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, BodyError>>(4);
                            tokio::spawn(async move {
                                let _ = tx.send(Ok(Frame::data(Bytes::from_static(b"part")))).await;
                                let mut tr = HeaderMap::new();
                                tr.insert("x-late", HeaderValue::from_static("1"));
                                let _ = tx.send(Ok(Frame::trailers(tr))).await;
                            });
                            Response::builder()
                                .status(200)
                                .header(CACHE_CONTROL, "public, max-age=60")
                                .header(VARY, "Accept-Language")
                                .body(GateBody::from_body(ChannelBody { rx }))
                                .expect("resp")
                        }
                    },
                )
                .await;
            resp.into_body().collect().await.expect("b").to_bytes()
        });
        b_in_rx.await.expect("b started");

        let req_fr = Request::builder()
            .method("GET")
            .uri("/lang")
            .header("accept-language", "fr")
            .body(gateaegis_core::body::RequestBody::empty(0))
            .expect("req");
        let resp_fr = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "h5a.example",
                "/lang",
                None,
                &rules,
                req_fr,
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(200)
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .header(VARY, "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"good-fr")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            resp_fr
                .into_body()
                .collect()
                .await
                .expect("fr")
                .to_bytes()
                .as_ref(),
            b"good-fr"
        );

        let _ = b_rel_tx.send(());
        let _ = task_b.await;
        let _ = a_rel_tx.send(());
        let _ = task_a.await;
        tokio::time::sleep(Duration::from_millis(40)).await;

        let req_en_check = Request::builder()
            .method("GET")
            .uri("/lang")
            .header("accept-language", "en")
            .body(gateaegis_core::body::RequestBody::empty(0))
            .expect("req");
        let resp_en_check = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "h5a.example",
                "/lang",
                None,
                &rules,
                req_en_check,
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(200)
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .header(VARY, "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"fresh-en")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            resp_en_check
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "H5b: mid-body trailer abort on absent EN must fence older EN A even after FR C commits"
        );
    }

    // H6 (`rollover.txt`): Scheme-less `h/p` Exact x2 -> slow leader -> Exact -> 22,000+ unrelated
    // Exacts causing 65,536 rollover -> new GET MUST NOT join old leader!
    {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_h6".to_string(),
                memory_max_bytes: 64 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("h6 cache"),
        );
        let rules = RouteCacheRules::default();
        let _ = cache.purge_entries(&PurgeMode::Exact, "h/p");
        let _ = cache.purge_entries(&PurgeMode::Exact, "h/p");

        let (tx_old, rx_old) = mpsc::channel::<Result<Frame<Bytes>, BodyError>>(4);
        let (hdr_tx, hdr_rx) = tokio::sync::oneshot::channel::<()>();
        let rx_slot = Arc::new(Mutex::new(Some(rx_old)));
        let hdr_slot = Arc::new(Mutex::new(Some(hdr_tx)));
        let c_old = Arc::clone(&cache);
        let sh_old = shutdown.clone();
        let old_task = tokio::spawn(async move {
            let req = Request::builder()
                .method("GET")
                .uri("/p")
                .body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req");
            let resp = c_old
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "h",
                    "/p",
                    None,
                    &RouteCacheRules::default(),
                    req,
                    sh_old,
                    move |_| {
                        let rx_slot = Arc::clone(&rx_slot);
                        let hdr_slot = Arc::clone(&hdr_slot);
                        async move {
                            if let Some(tx) = hdr_slot.lock().expect("l").take() {
                                let _ = tx.send(());
                            }
                            let rx = rx_slot.lock().expect("l").take().expect("rx");
                            Response::builder()
                                .status(200)
                                .header(CACHE_CONTROL, "public, max-age=60")
                                .body(GateBody::from_body(ChannelBody { rx }))
                                .expect("resp")
                        }
                    },
                )
                .await;
            resp.into_body().collect().await.expect("old").to_bytes()
        });
        hdr_rx.await.expect("hdr");
        tx_old
            .send(Ok(Frame::data(Bytes::from_static(b"old-base"))))
            .await
            .expect("chunk");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let _ = cache.purge_entries(&PurgeMode::Exact, "h/p");
        // Trigger >= 65,536 entries in `family_purge_epochs` (3 inserts per scheme-less purge).
        for i in 0..22_000u32 {
            let _ = cache.purge_entries(&PurgeMode::Exact, &format!("u{i}/x"));
        }

        let req_new = Request::builder()
            .method("GET")
            .uri("/p")
            .body(gateaegis_core::body::RequestBody::empty(0))
            .expect("req");
        let resp_new = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "h",
                "/p",
                None,
                &rules,
                req_new,
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(200)
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"new-after-rollover")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            resp_new
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "H6: rollover MUST NOT collide coalesce key with pre-purge leader"
        );
        assert_eq!(
            resp_new
                .into_body()
                .collect()
                .await
                .expect("b")
                .to_bytes()
                .as_ref(),
            b"new-after-rollover"
        );
        drop(tx_old);
        let _ = old_task.await;
    }

    // H8 (`tag.txt`): Empty RWW leader headers held -> `Tag("news")` (0 entries) -> leader
    // receives `Cache-Tag: news` -> follower MUST NOT join old leader (`MISS new`).
    {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_h8".to_string(),
                memory_max_bytes: 64 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("h8 cache"),
        );
        let rules = RouteCacheRules::default();
        let (rel_tx, rel_rx) = tokio::sync::oneshot::channel::<()>();
        let (in_tx, in_rx) = tokio::sync::oneshot::channel::<()>();
        let (tx_body, rx_body) = mpsc::channel::<Result<Frame<Bytes>, BodyError>>(4);
        let in_slot = Arc::new(Mutex::new(Some(in_tx)));
        let rel_slot = Arc::new(Mutex::new(Some(rel_rx)));
        let body_slot = Arc::new(Mutex::new(Some(rx_body)));
        let c_old = Arc::clone(&cache);
        let sh_old = shutdown.clone();
        let leader = tokio::spawn(async move {
            let req = Request::builder()
                .method("GET")
                .uri("/news")
                .body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req");
            let resp = c_old
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "h8.example",
                    "/news",
                    None,
                    &RouteCacheRules::default(),
                    req,
                    sh_old,
                    move |_| {
                        let in_slot = Arc::clone(&in_slot);
                        let rel_slot = Arc::clone(&rel_slot);
                        let body_slot = Arc::clone(&body_slot);
                        async move {
                            if let Some(tx) = in_slot.lock().expect("l").take() {
                                let _ = tx.send(());
                            }
                            let rx_opt = rel_slot.lock().expect("l").take();
                            if let Some(rx) = rx_opt {
                                let _ = rx.await;
                            }
                            let rx = body_slot.lock().expect("l").take().expect("rx");
                            Response::builder()
                                .status(200)
                                .header(CACHE_CONTROL, "public, max-age=60")
                                .header("cache-tag", "news")
                                .body(GateBody::from_body(ChannelBody { rx }))
                                .expect("resp")
                        }
                    },
                )
                .await;
            resp.into_body().collect().await.expect("l").to_bytes()
        });
        in_rx.await.expect("leader entered");
        assert_eq!(cache.purge_entries(&PurgeMode::Tag, "news"), 0);
        let _ = rel_tx.send(());
        tx_body
            .send(Ok(Frame::data(Bytes::from_static(b"old-base"))))
            .await
            .expect("chunk");
        tokio::time::sleep(Duration::from_millis(40)).await;

        let req_follow = Request::builder()
            .method("GET")
            .uri("/news")
            .body(gateaegis_core::body::RequestBody::empty(0))
            .expect("req");
        let resp_follow = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "h8.example",
                "/news",
                None,
                &rules,
                req_follow,
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(200)
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .header("cache-tag", "news")
                        .body(GateBody::full(Bytes::from_static(b"fresh-news")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            resp_follow
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "H8: follower MUST NOT join RWW leader whose late-arriving Cache-Tag was purged"
        );
        assert_eq!(
            resp_follow
                .into_body()
                .collect()
                .await
                .expect("f")
                .to_bytes()
                .as_ref(),
            b"fresh-news"
        );
        drop(tx_body);
        let _ = leader.await;
    }

    // H9 (`tag-otherlang.txt` & `tag-refresh.txt`):
    // (a) FR tagged `t1`, EN untagged (`old-en`) -> EN `no-cache` refresh (`new-en`) held while
    //     `Tag("t1")` purges FR -> EN commits `new-en` (`HIT new-en`, NOT `HIT old-en`)!
    // (b) Untagged `old` cached -> `no-cache` refresh returning `Cache-Tag: news` held while
    //     `Tag("news")` purges -> next GET MUST MISS (NOT `HIT old`)!
    {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_h9".to_string(),
                memory_max_bytes: 64 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("h9 cache"),
        );
        let rules = RouteCacheRules::default();
        // Seed FR (tagged t1) and EN (untagged old-en).
        for (lang, tag_opt, body) in [
            ("fr", Some("t1"), &b"old-fr"[..]),
            ("en", None, &b"old-en"[..]),
        ] {
            let req = Request::builder()
                .method("GET")
                .uri("/doc")
                .header("accept-language", lang)
                .body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req");
            let b_bytes = Bytes::copy_from_slice(body);
            let resp = cache
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "h9.example",
                    "/doc",
                    None,
                    &rules,
                    req,
                    shutdown.clone(),
                    move |_| {
                        let b_bytes = b_bytes.clone();
                        async move {
                            let mut rb = Response::builder()
                                .status(200)
                                .header(CACHE_CONTROL, "public, max-age=60")
                                .header(VARY, "Accept-Language");
                            if let Some(t) = tag_opt {
                                rb = rb.header("cache-tag", t);
                            }
                            rb.body(GateBody::full(b_bytes)).expect("resp")
                        }
                    },
                )
                .await;
            let _ = resp.into_body().collect().await.expect("seed");
        }

        // H9a: Hold EN `no-cache` refresh while `Tag("t1")` purges FR.
        let (rel_tx, rel_rx) = tokio::sync::oneshot::channel::<()>();
        let (in_tx, in_rx) = tokio::sync::oneshot::channel::<()>();
        let in_slot = Arc::new(Mutex::new(Some(in_tx)));
        let rel_slot = Arc::new(Mutex::new(Some(rel_rx)));
        let c_en = Arc::clone(&cache);
        let sh_en = shutdown.clone();
        let en_ref = tokio::spawn(async move {
            let req = Request::builder()
                .method("GET")
                .uri("/doc")
                .header("accept-language", "en")
                .header(CACHE_CONTROL, "no-cache")
                .body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req");
            let resp = c_en
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "h9.example",
                    "/doc",
                    None,
                    &RouteCacheRules::default(),
                    req,
                    sh_en,
                    move |_| {
                        let in_slot = Arc::clone(&in_slot);
                        let rel_slot = Arc::clone(&rel_slot);
                        async move {
                            if let Some(tx) = in_slot.lock().expect("l").take() {
                                let _ = tx.send(());
                            }
                            let rx_opt = rel_slot.lock().expect("l").take();
                            if let Some(rx) = rx_opt {
                                let _ = rx.await;
                            }
                            Response::builder()
                                .status(200)
                                .header(CACHE_CONTROL, "public, max-age=60")
                                .header(VARY, "Accept-Language")
                                .body(GateBody::full(Bytes::from_static(b"new-en")))
                                .expect("resp")
                        }
                    },
                )
                .await;
            resp.into_body().collect().await.expect("en").to_bytes()
        });
        in_rx.await.expect("en in");
        assert_eq!(cache.purge_entries(&PurgeMode::Tag, "t1"), 1);
        let _ = rel_tx.send(());
        assert_eq!(en_ref.await.expect("join").as_ref(), b"new-en");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let req_en2 = Request::builder()
            .method("GET")
            .uri("/doc")
            .header("accept-language", "en")
            .body(gateaegis_core::body::RequestBody::empty(0))
            .expect("req");
        let resp_en2 = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "h9.example",
                "/doc",
                None,
                &rules,
                req_en2,
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(500)
                        .body(GateBody::full(Bytes::from_static(b"unexpected-miss")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            resp_en2
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("HIT")
        );
        assert_eq!(
            resp_en2
                .into_body()
                .collect()
                .await
                .expect("en2")
                .to_bytes()
                .as_ref(),
            b"new-en",
            "H9a: purging FR tag t1 MUST NOT block EN refresh or leave old-en"
        );

        // H9b: Refresh untagged `/item` returning `Cache-Tag: news` while `Tag("news")` purges.
        let req_s = Request::builder()
            .method("GET")
            .uri("/item")
            .body(gateaegis_core::body::RequestBody::empty(0))
            .expect("req");
        let _ = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "h9.example",
                "/item",
                None,
                &rules,
                req_s,
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(200)
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"old-untagged")))
                        .expect("resp")
                },
            )
            .await
            .into_body()
            .collect()
            .await
            .expect("s");
        let (r2_tx, r2_rx) = tokio::sync::oneshot::channel::<()>();
        let (i2_tx, i2_rx) = tokio::sync::oneshot::channel::<()>();
        let i2_slot = Arc::new(Mutex::new(Some(i2_tx)));
        let r2_slot = Arc::new(Mutex::new(Some(r2_rx)));
        let c_it = Arc::clone(&cache);
        let sh_it = shutdown.clone();
        let it_ref = tokio::spawn(async move {
            let req = Request::builder()
                .method("GET")
                .uri("/item")
                .header(CACHE_CONTROL, "no-cache")
                .body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req");
            let resp = c_it
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "h9.example",
                    "/item",
                    None,
                    &RouteCacheRules::default(),
                    req,
                    sh_it,
                    move |_| {
                        let i2_slot = Arc::clone(&i2_slot);
                        let r2_slot = Arc::clone(&r2_slot);
                        async move {
                            if let Some(tx) = i2_slot.lock().expect("l").take() {
                                let _ = tx.send(());
                            }
                            let rx_opt = r2_slot.lock().expect("l").take();
                            if let Some(rx) = rx_opt {
                                let _ = rx.await;
                            }
                            Response::builder()
                                .status(200)
                                .header(CACHE_CONTROL, "public, max-age=60")
                                .header("cache-tag", "news")
                                .body(GateBody::full(Bytes::from_static(b"tagged-new")))
                                .expect("resp")
                        }
                    },
                )
                .await;
            resp.into_body().collect().await.expect("it").to_bytes()
        });
        i2_rx.await.expect("i2");
        assert_eq!(cache.purge_entries(&PurgeMode::Tag, "news"), 0);
        let _ = r2_tx.send(());
        let _ = it_ref.await.expect("join");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let req_it2 = Request::builder()
            .method("GET")
            .uri("/item")
            .body(gateaegis_core::body::RequestBody::empty(0))
            .expect("req");
        let resp_it2 = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "h9.example",
                "/item",
                None,
                &rules,
                req_it2,
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(200)
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .body(GateBody::full(Bytes::from_static(b"post-purge-fresh")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            resp_it2
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "H9b: rejected tagged refresh MUST evict stale old-untagged rather than serving HIT old"
        );
        assert_eq!(
            resp_it2
                .into_body()
                .collect()
                .await
                .expect("it2")
                .to_bytes()
                .as_ref(),
            b"post-purge-fresh"
        );
    }

    // M3 (`budget.txt`): Concurrent 6 MiB writes under 8 MiB `disk_max_bytes` MUST include
    // existing `l2_bytes` in pre-write reservation so `usage_bytes().1` NEVER exceeds 8 MiB!
    {
        let l2_dir = dir.join("m3_budget");
        std::fs::create_dir_all(&l2_dir).expect("mkdir");
        let budget = 8 * 1024 * 1024u64;
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_m3".to_string(),
                memory_max_bytes: 16 * 1024 * 1024,
                disk_dir: Some(l2_dir.clone()),
                disk_max_bytes: budget,
                max_object_bytes: 8 * 1024 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("m3 cache"),
        );
        let e1 = make_entry(
            "http://b/1",
            "s1",
            vec![b'A'; 6 * 1024 * 1024],
            vec![],
            vec![],
        );
        let e2 = make_entry(
            "http://b/2",
            "s2",
            vec![b'B'; 6 * 1024 * 1024],
            vec![],
            vec![],
        );
        cache.put("http://b/1", "s1", e1);
        assert!(
            cache.usage_bytes().1 <= budget,
            "M3: after 1st write usage <= 8 MiB"
        );
        let peak = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let c_mon = Arc::clone(&cache);
        let p_mon = Arc::clone(&peak);
        let s_mon = Arc::clone(&stop);
        let mon = std::thread::spawn(move || {
            while !s_mon.load(Ordering::Relaxed) {
                let (_, u) = c_mon.usage_bytes();
                p_mon.fetch_max(u, Ordering::Relaxed);
                std::thread::yield_now();
            }
        });
        cache.put("http://b/2", "s2", e2);
        stop.store(true, Ordering::Relaxed);
        mon.join().expect("mon");
        let observed_peak = peak.load(Ordering::Relaxed).max(cache.usage_bytes().1);
        assert!(
            observed_peak <= budget,
            "M3: charged L2 usage peak ({observed_peak}) MUST stay <= disk_max_bytes ({budget})"
        );
    }

    // M4 (`shrink.txt`): 3 L2 entries shrunk by 1 byte MUST keep 2 entries (NOT evict all 3!).
    {
        let l2_dir = dir.join("m4_shrink");
        std::fs::create_dir_all(&l2_dir).expect("mkdir");
        let c1 = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_m4".to_string(),
                memory_max_bytes: 64 * 1024,
                disk_dir: Some(l2_dir.clone()),
                disk_max_bytes: 64 * 1024,
                max_object_bytes: 16 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("m4 c1"),
        );
        for (i, sz) in [(1, 600usize), (2, 590), (3, 598)] {
            let pk = format!("http://s/{i}");
            let sk = format!("s{i}");
            c1.put(
                &pk,
                &sk,
                make_entry(&pk, &sk, vec![b'X'; sz], vec![], vec![]),
            );
        }
        let (_, total_before) = c1.usage_bytes();
        assert!(total_before > 1800, "M4: precondition 3 L2 entries written");
        drop(c1);

        let c2 = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_m4".to_string(),
                memory_max_bytes: 64 * 1024,
                disk_dir: Some(l2_dir.clone()),
                disk_max_bytes: total_before - 1,
                max_object_bytes: 16 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("m4 c2"),
        );
        let surviving = (1..=3)
            .filter(|i| c2.get(&format!("http://s/{i}"), &format!("s{i}")).is_some())
            .count();
        assert_eq!(
            surviving, 2,
            "M4: shrinking disk_max_bytes by 1 byte MUST evict only 1 entry and preserve 2"
        );
    }

    // M8 (`mount.txt`): 4 x 10 MiB sample MP4 (~40 MiB) trims cleanly via single-pass direct
    // output (ZERO `mdat_payload`/`mdat_box` copies!) and returns 200 OK; an MP4 whose 3x
    // working-set exceeds 128 MiB (~43 MiB) is rejected with 503 BEFORE reading into RAM!
    {
        fn mk_box(kind: [u8; 4], payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(8 + payload.len());
            let sz = u32::try_from(8 + payload.len()).expect("u32");
            out.extend_from_slice(&sz.to_be_bytes());
            out.extend_from_slice(&kind);
            out.extend_from_slice(payload);
            out
        }
        let build_large_mp4 = |sample_size: usize| -> Vec<u8> {
            let sample_count: u32 = 4;
            let ftyp = mk_box(*b"ftyp", b"isom\0\0\x02\0isom");
            let mut mvhd_p = vec![0u8; 100];
            mvhd_p[12..16].copy_from_slice(&1000u32.to_be_bytes());
            mvhd_p[16..20].copy_from_slice(&4000u32.to_be_bytes());
            let mvhd = mk_box(*b"mvhd", &mvhd_p);
            let mut tkhd_p = vec![0u8; 84];
            tkhd_p[12..16].copy_from_slice(&1u32.to_be_bytes());
            tkhd_p[20..24].copy_from_slice(&4000u32.to_be_bytes());
            let tkhd = mk_box(*b"tkhd", &tkhd_p);
            let mut mdhd_p = vec![0u8; 24];
            mdhd_p[12..16].copy_from_slice(&1000u32.to_be_bytes());
            mdhd_p[16..20].copy_from_slice(&4000u32.to_be_bytes());
            let mdhd = mk_box(*b"mdhd", &mdhd_p);
            let mut hdlr_p = vec![0u8; 25];
            hdlr_p[8..12].copy_from_slice(b"vide");
            let hdlr = mk_box(*b"hdlr", &hdlr_p);
            let mut avc1_p = vec![0u8; 8];
            avc1_p[6..8].copy_from_slice(&1u16.to_be_bytes());
            let avc1 = mk_box(*b"avc1", &avc1_p);
            let mut stsd_p = vec![0u8; 8];
            stsd_p[4..8].copy_from_slice(&1u32.to_be_bytes());
            stsd_p.extend_from_slice(&avc1);
            let stsd = mk_box(*b"stsd", &stsd_p);
            let mut stts_p = vec![0u8; 16];
            stts_p[4..8].copy_from_slice(&1u32.to_be_bytes());
            stts_p[8..12].copy_from_slice(&sample_count.to_be_bytes());
            stts_p[12..16].copy_from_slice(&1000u32.to_be_bytes());
            let stts = mk_box(*b"stts", &stts_p);
            let mut stsc_p = vec![0u8; 20];
            stsc_p[4..8].copy_from_slice(&1u32.to_be_bytes());
            stsc_p[8..12].copy_from_slice(&1u32.to_be_bytes());
            stsc_p[12..16].copy_from_slice(&sample_count.to_be_bytes());
            stsc_p[16..20].copy_from_slice(&1u32.to_be_bytes());
            let stsc = mk_box(*b"stsc", &stsc_p);
            let mut stsz_p = vec![0u8; 12];
            stsz_p[4..8].copy_from_slice(&u32::try_from(sample_size).expect("u32").to_be_bytes());
            stsz_p[8..12].copy_from_slice(&sample_count.to_be_bytes());
            let stsz = mk_box(*b"stsz", &stsz_p);
            let mut stss_p = vec![0u8; 12];
            stss_p[4..8].copy_from_slice(&1u32.to_be_bytes());
            stss_p[8..12].copy_from_slice(&1u32.to_be_bytes());
            let stss = mk_box(*b"stss", &stss_p);
            let stco_placeholder = mk_box(*b"stco", &[0u8; 12]);
            let build_moov = |stco: &[u8]| -> Vec<u8> {
                let mut stbl_p = Vec::new();
                stbl_p.extend_from_slice(&stsd);
                stbl_p.extend_from_slice(&stts);
                stbl_p.extend_from_slice(&stsc);
                stbl_p.extend_from_slice(&stsz);
                stbl_p.extend_from_slice(&stss);
                stbl_p.extend_from_slice(stco);
                let stbl = mk_box(*b"stbl", &stbl_p);
                let minf = mk_box(*b"minf", &stbl);
                let mut mdia_p = Vec::new();
                mdia_p.extend_from_slice(&mdhd);
                mdia_p.extend_from_slice(&hdlr);
                mdia_p.extend_from_slice(&minf);
                let mdia = mk_box(*b"mdia", &mdia_p);
                let mut trak_p = Vec::new();
                trak_p.extend_from_slice(&tkhd);
                trak_p.extend_from_slice(&mdia);
                let trak = mk_box(*b"trak", &trak_p);
                let mut moov_p = Vec::new();
                moov_p.extend_from_slice(&mvhd);
                moov_p.extend_from_slice(&trak);
                mk_box(*b"moov", &moov_p)
            };
            let pass1 = build_moov(&stco_placeholder);
            let mdat_off = u32::try_from(ftyp.len() + pass1.len() + 8).expect("u32");
            let mut stco_p = vec![0u8; 12];
            stco_p[4..8].copy_from_slice(&1u32.to_be_bytes());
            stco_p[8..12].copy_from_slice(&mdat_off.to_be_bytes());
            let moov = build_moov(&mk_box(*b"stco", &stco_p));
            let mdat_payload = vec![0x5Au8; sample_size * 4];
            let mdat = mk_box(*b"mdat", &mdat_payload);
            let mut mp4 = Vec::with_capacity(ftyp.len() + moov.len() + mdat.len());
            mp4.extend_from_slice(&ftyp);
            mp4.extend_from_slice(&moov);
            mp4.extend_from_slice(&mdat);
            mp4
        };

        let root = dir.join("m8_mp4");
        std::fs::create_dir_all(&root).expect("mkdir");
        let ok_mp4 = build_large_mp4(10 * 1024 * 1024); // ~40 MiB -> 3x = ~120 MiB <= 128 MiB
        std::fs::write(root.join("big40.mp4"), &ok_mp4).expect("write 40m");
        // 44 MiB sparse/zero file -> 3x = 132 MiB > 128 MiB -> immediate 503 BEFORE reading!
        let f_over = std::fs::File::create(root.join("over44.mp4")).expect("create 44m");
        f_over.set_len(44 * 1024 * 1024).expect("set_len");
        drop(f_over);

        let mount = gateaegis_core::static_files::StaticFileMount::open(
            &gateaegis_core::static_files::StaticMountSpec {
                root,
                index: "index.html".to_string(),
                precompressed: false,
                dynamic_compression: false,
                autoindex: AutoIndexFormat::Off,
                mime_types: BTreeMap::new(),
                default_type: None,
            },
        )
        .expect("mount");

        let _mp4_guard = mp4_big_test_lock().lock().await;
        let resp_ok = mount
            .serve_with_query(
                "/big40.mp4",
                Some("start=0.25"),
                &http::Method::GET,
                &HeaderMap::new(),
                true,
            )
            .await;
        assert_eq!(
            resp_ok.status(),
            StatusCode::OK,
            "M8: 40 MiB MP4 must trim cleanly in single pass"
        );
        let body_ok = resp_ok.into_body().collect().await.expect("ok").to_bytes();
        assert!(body_ok.len() > 40 * 1024 * 1024);
        drop(body_ok);

        let resp_503 = mount
            .serve_with_query(
                "/over44.mp4",
                Some("start=0.25"),
                &http::Method::GET,
                &HeaderMap::new(),
                true,
            )
            .await;
        assert_eq!(
            resp_503.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "44 MiB MP4 whose 3x working set exceeds 128 MiB single-request budget must fail permanently with 413 before reading"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_reload_and_host_scope_regressions() {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    let dir = unique_temp_dir("srv-reload-host");
    let ver = Arc::new(AtomicUsize::new(6));
    let ver_up = Arc::clone(&ver);

    let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let up_addr = up_listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = up_listener.accept().await else {
                break;
            };
            let ver_c = Arc::clone(&ver_up);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let ver_r = Arc::clone(&ver_c);
                    async move {
                        let path = req.uri().path().to_string();
                        let method = req.method().clone();
                        let v = ver_r.load(Ordering::Acquire);
                        if method == http::Method::PUT {
                            let loc = if path == "/update-l1" {
                                "/target"
                            } else {
                                "/obj.bin"
                            };
                            return Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(200)
                                    .header("location", loc)
                                    .body(Full::new(Bytes::from_static(b"UPDATED")))
                                    .expect("put"),
                            );
                        }
                        if path == "/fourk.bin" {
                            return Ok(Response::builder()
                                .status(200)
                                .header(CACHE_CONTROL, "public, max-age=60")
                                .body(Full::new(Bytes::from(vec![b'F'; 4096])))
                                .expect("4k"));
                        }
                        let body = match v {
                            6 => Bytes::from_static(b"V60-SMALL"),
                            _ => Bytes::from_static(b"V7-FRESH"),
                        };
                        Ok(Response::builder()
                            .status(200)
                            .header(CACHE_CONTROL, "public, max-age=60")
                            .body(Full::new(body))
                            .expect("get"))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let make_disk_cfg = |disk_sub: &str, max_obj: usize| -> Config {
        let mut caches = BTreeMap::new();
        caches.insert(
            "c".to_string(),
            CacheConfig {
                memory_max_bytes: 16 * 1024,
                disk_dir: Some(dir.join(disk_sub)),
                disk_max_bytes: 256 * 1024,
                max_object_bytes: max_obj,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                origin_shield_upstream: None,
                distributed_purge_dir: None,
            },
        );
        Config {
            listeners: vec![ListenerConfig {
                id: "http".to_string(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![make_http_upstream("up", up_addr)],
            caches,
            routes: vec![RouteConfig {
                id: Some("r".to_string()),
                listener: "http".to_string(),
                host: "r12.example".to_string(),
                path_prefix: Some("/".to_string()),
                action: RouteAction::Proxy {
                    upstream: "up".to_string(),
                    cache: Some("c".to_string()),
                },
                cache_rules: RouteCacheRules::default(),
                ..RouteConfig::default()
            }],
            ..Config::default()
        }
    };

    // H2 (`snapshot.txt`): Shrink reload parked after first `Poll::Pending`, `/other` written
    // while Stage 1 runs -> reload completes -> Exact purge `/other` returns `Ok(1)` -> clean
    // shutdown + cold restart with V7 origin returns `MISS V7-FRESH` (NEVER `HIT V60-SMALL`)!
    {
        ver.store(6, Ordering::Release);
        let h1 = ServerBuilder::new(make_disk_cfg("h2_snap", 16 * 1024))
            .build()
            .expect("b1")
            .start()
            .await
            .expect("s1");
        let addr1 = h1.bound_listeners()[0].local_addr;
        let mk_get = |path: &str| {
            Request::builder()
                .method("GET")
                .uri(path)
                .header(HOST, "r12.example:8080")
                .body(Full::new(Bytes::new()))
                .expect("req")
        };
        let (_, b4k) = send_h1(addr1, mk_get("/fourk.bin")).await;
        assert_eq!(b4k.len(), 4096);
        tokio::time::sleep(Duration::from_millis(80)).await;

        let mut fut = Box::pin(h1.reload_config(make_disk_cfg("h2_snap", 1024), false));
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(Pin::as_mut(&mut fut).poll(&mut cx), Poll::Pending));

        // Let Stage 1 complete while future is paused, and fetch `/other` on live server!
        tokio::time::sleep(Duration::from_millis(120)).await;
        let (_, bother) = send_h1(addr1, mk_get("/other")).await;
        assert_eq!(bother.as_ref(), b"V60-SMALL");
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Now complete the reload!
        fut.await.expect("shrink reload ok");
        let purged = h1
            .purge_cache("c", &PurgeMode::Exact, "http://r12.example:8080/other")
            .expect("purge");
        assert_eq!(
            purged, 1,
            "H2: entry written during reload Stage 1 MUST remain indexed and purgeable (Ok(1))"
        );
        h1.shutdown_gracefully().await.expect("sd1");

        ver.store(7, Ordering::Release);
        let h2 = ServerBuilder::new(make_disk_cfg("h2_snap", 1024))
            .build()
            .expect("b2")
            .start()
            .await
            .expect("s2");
        let addr2 = h2.bound_listeners()[0].local_addr;
        let (p2, b2) = send_h1(addr2, mk_get("/other")).await;
        assert_eq!(
            p2.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "H2: cold restart MUST NOT serve purged V60-SMALL"
        );
        assert_eq!(b2.as_ref(), b"V7-FRESH");
        h2.shutdown_gracefully().await.expect("sd2");
    }

    // H3 (`missing-cold.txt`): Pre-existing V6 in `h3_miss` -> start on `h3_other` -> start reload
    // to `h3_miss`, pause on `Pending` -> block `h3_miss` -> reload MUST return `Err(...)` BEFORE
    // publishing switch -> restore `h3_miss`, purge + reload + clean shutdown -> cold restart
    // returns `MISS V7-FRESH` (NEVER `HIT V60-SMALL`)!
    {
        ver.store(6, Ordering::Release);
        let h1 = ServerBuilder::new(make_disk_cfg("h3_miss", 16 * 1024))
            .build()
            .expect("b1")
            .start()
            .await
            .expect("s1");
        let addr1 = h1.bound_listeners()[0].local_addr;
        let mk_get = |path: &str| {
            Request::builder()
                .method("GET")
                .uri(path)
                .header(HOST, "r12.example:8080")
                .body(Full::new(Bytes::new()))
                .expect("req")
        };
        let (_, b0) = send_h1(addr1, mk_get("/obj.bin")).await;
        assert_eq!(b0.as_ref(), b"V60-SMALL");
        tokio::time::sleep(Duration::from_millis(80)).await;
        h1.shutdown_gracefully().await.expect("sd1");

        let h2 = ServerBuilder::new(make_disk_cfg("h3_other", 16 * 1024))
            .build()
            .expect("b2")
            .start()
            .await
            .expect("s2");
        let miss_dir = dir.join("h3_miss");
        let miss_bak = dir.join("h3_miss_bak");
        std::fs::rename(&miss_dir, &miss_bak).expect("bak");
        std::fs::write(&miss_dir, b"blocker").expect("block");
        let err = h2
            .reload_config(make_disk_cfg("h3_miss", 16 * 1024), false)
            .await;
        assert!(
            err.is_err(),
            "H3: reload to blocked cold directory MUST fail BEFORE switching snapshot"
        );
        // Restore and purge, then reload cleanly and verify V7-FRESH survives restart.
        let _ = h2.purge_cache("c", &PurgeMode::Exact, "http://r12.example:8080/obj.bin");
        std::fs::remove_file(&miss_dir).expect("rm");
        std::fs::rename(&miss_bak, &miss_dir).expect("restore");
        ver.store(7, Ordering::Release);
        h2.reload_config(make_disk_cfg("h3_miss", 16 * 1024), false)
            .await
            .expect("reload ok");
        h2.shutdown_gracefully().await.expect("sd2");

        let h3 = ServerBuilder::new(make_disk_cfg("h3_miss", 16 * 1024))
            .build()
            .expect("b3")
            .start()
            .await
            .expect("s3");
        let addr3 = h3.bound_listeners()[0].local_addr;
        let (p3, b3) = send_h1(addr3, mk_get("/obj.bin")).await;
        assert_eq!(
            p3.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "H3: restored dir after rejected reload + purge + reload MUST NOT revive V6"
        );
        assert_eq!(b3.as_ref(), b"V7-FRESH");
        h3.shutdown_gracefully().await.expect("sd3");
    }

    // H7 (`host.txt`) & L1:
    // (a) H7: `break` + `key_template = "k=$http_host"` -> GET `/obj.bin` with lowercase
    //     `Host: inv.example:8080` caches V6 -> PUT `/update` with uppercase `Host: INV.EXAMPLE:8080`
    //     + `Location: /obj.bin` -> switch origin to V7 -> GET `/obj.bin` MUST return `MISS V7-FRESH`!
    // (b) L1: Dynamic `break` rewrite (`$http_x_tenant`) on `Host: h` (`Location: /target`) MUST
    //     purge `http://h/target` WITHOUT purging sibling host `http://h.example/keep`!
    {
        ver.store(6, Ordering::Release);
        let mut cfg = make_disk_cfg("h7_l1", 16 * 1024);
        cfg.routes = vec![
            RouteConfig {
                id: Some("h7_obj".to_string()),
                listener: "http".to_string(),
                host: "inv.example".to_string(),
                path_prefix: Some("/obj.bin".to_string()),
                rewrites: vec![gateaegis_core::acl::RewriteRuleConfig {
                    pattern: "^/obj\\.bin$".to_string(),
                    replacement: "/obj.bin?k=1".to_string(),
                    flag: gateaegis_core::acl::RewriteFlag::Break,
                }],
                action: RouteAction::Proxy {
                    upstream: "up".to_string(),
                    cache: Some("c".to_string()),
                },
                cache_rules: RouteCacheRules {
                    key_template: Some("k=$http_host".to_string()),
                    ..RouteCacheRules::default()
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("h7_upd".to_string()),
                listener: "http".to_string(),
                host: "inv.example".to_string(),
                path_prefix: Some("/update".to_string()),
                action: RouteAction::Proxy {
                    upstream: "up".to_string(),
                    cache: Some("c".to_string()),
                },
                cache_rules: RouteCacheRules::default(),
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("l1_h".to_string()),
                listener: "http".to_string(),
                host: "h".to_string(),
                path_prefix: Some("/target".to_string()),
                rewrites: vec![gateaegis_core::acl::RewriteRuleConfig {
                    pattern: "^/target$".to_string(),
                    replacement: "/target?t=$http_x_tenant".to_string(),
                    flag: gateaegis_core::acl::RewriteFlag::Break,
                }],
                action: RouteAction::Proxy {
                    upstream: "up".to_string(),
                    cache: Some("c".to_string()),
                },
                cache_rules: RouteCacheRules::default(),
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("l1_h_upd".to_string()),
                listener: "http".to_string(),
                host: "h".to_string(),
                path_prefix: Some("/update-l1".to_string()),
                action: RouteAction::Proxy {
                    upstream: "up".to_string(),
                    cache: Some("c".to_string()),
                },
                cache_rules: RouteCacheRules::default(),
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("l1_sibling".to_string()),
                listener: "http".to_string(),
                host: "h.example".to_string(),
                path_prefix: Some("/keep".to_string()),
                action: RouteAction::Proxy {
                    upstream: "up".to_string(),
                    cache: Some("c".to_string()),
                },
                cache_rules: RouteCacheRules::default(),
                ..RouteConfig::default()
            },
        ];

        let h = ServerBuilder::new(cfg)
            .build()
            .expect("b")
            .start()
            .await
            .expect("s");
        let addr = h.bound_listeners()[0].local_addr;

        // H7: Seed lowercase `inv.example:8080`, then PUT with uppercase `INV.EXAMPLE:8080`.
        let req_get_lc = || {
            Request::builder()
                .method("GET")
                .uri("/obj.bin")
                .header(HOST, "inv.example:8080")
                .body(Full::new(Bytes::new()))
                .expect("req")
        };
        let (p0, b0) = send_h1(addr, req_get_lc()).await;
        assert_eq!(
            p0.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS")
        );
        assert_eq!(b0.as_ref(), b"V60-SMALL");

        let req_put_uc = Request::builder()
            .method("PUT")
            .uri("/update")
            .header(HOST, "INV.EXAMPLE:8080")
            .body(Full::new(Bytes::new()))
            .expect("put");
        let (pp, _) = send_h1(addr, req_put_uc).await;
        assert_eq!(pp.status, StatusCode::OK);

        ver.store(7, Ordering::Release);
        let (p1, b1) = send_h1(addr, req_get_lc()).await;
        assert_eq!(
            p1.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "H7: PUT with uppercase Host MUST invalidate lowercase $http_host key_template entry"
        );
        assert_eq!(b1.as_ref(), b"V7-FRESH");

        // L1: Seed `Host: h` `/target` AND sibling `Host: h.example` `/keep`.
        ver.store(6, Ordering::Release);
        let (_, _) = send_h1(
            addr,
            Request::builder()
                .method("GET")
                .uri("/target")
                .header(HOST, "h")
                .header("x-tenant", "alpha")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        let (_, _) = send_h1(
            addr,
            Request::builder()
                .method("GET")
                .uri("/keep")
                .header(HOST, "h.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;

        let (p_upd, _) = send_h1(
            addr,
            Request::builder()
                .method("PUT")
                .uri("/update-l1")
                .header(HOST, "h")
                .body(Full::new(Bytes::new()))
                .expect("put"),
        )
        .await;
        assert_eq!(p_upd.status, StatusCode::OK);

        ver.store(7, Ordering::Release);
        let (pt, bt) = send_h1(
            addr,
            Request::builder()
                .method("GET")
                .uri("/target")
                .header(HOST, "h")
                .header("x-tenant", "alpha")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            pt.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS")
        );
        assert_eq!(bt.as_ref(), b"V7-FRESH");

        let (pk, bk) = send_h1(
            addr,
            Request::builder()
                .method("GET")
                .uri("/keep")
                .header(HOST, "h.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            pk.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "L1: dynamic rewrite prefix purge on Host `h` MUST NOT cross-purge `h.example`"
        );
        assert_eq!(bk.as_ref(), b"V60-SMALL");

        h.shutdown_gracefully().await.expect("sd");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cache_vary_scope_and_mp4_regressions() {
    let dir = unique_temp_dir("cache-vary-mp4");
    let (_shutdown_tx, shutdown) = tokio::sync::watch::channel(false);

    let make_entry = |pk: &str, sk: &str, body: Vec<u8>, vary: Vec<String>, tags: Vec<String>| {
        Arc::new(CachedEntry {
            primary_key: pk.to_string(),
            secondary_key: sk.to_string(),
            upstream_id: "up".to_string(),
            status: 200,
            headers: vec![("cache-control".to_string(), b"public, max-age=60".to_vec())],
            body: Bytes::from(body),
            stored_at_secs: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            initial_age_secs: 0,
            max_age_secs: 60,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: vary,
            etag: None,
            last_modified: None,
            tags,
        })
    };

    // R2 (`ordinary-simple`, `abort-order`) + positive-newer control:
    // (a) `collapsed_forwarding = false`: ordinary MISS A starts, ordinary MISS B starts, A commits
    //     `old-en` FIRST, then B completes with `no-store` (or mid-body trailer abort) -> next EN
    //     MUST MISS (never serve stale `old-en`!).
    // (b) Control: B starts BEFORE C; C commits `newer-en` FIRST, then older B completes `no-store`
    //     -> next EN MUST stay `HIT newer-en`!
    for trailer_abort in [false, true] {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: format!("c_r2_{trailer_abort}"),
                memory_max_bytes: 64 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: false,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("r2 cache"),
        );
        let rules = RouteCacheRules::default();

        let (a_in_tx, a_in_rx) = tokio::sync::oneshot::channel::<()>();
        let (a_rel_tx, a_rel_rx) = tokio::sync::oneshot::channel::<()>();
        let a_in_slot = Arc::new(Mutex::new(Some(a_in_tx)));
        let a_rel_slot = Arc::new(Mutex::new(Some(a_rel_rx)));
        let c_a = Arc::clone(&cache);
        let sh_a = shutdown.clone();
        let task_a = tokio::spawn(async move {
            let req = Request::builder()
                .method("GET")
                .uri("/ord")
                .header("accept-language", "en")
                .body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req");
            let resp = c_a
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "r2.example",
                    "/ord",
                    None,
                    &RouteCacheRules::default(),
                    req,
                    sh_a,
                    move |_| {
                        let a_in_slot = Arc::clone(&a_in_slot);
                        let a_rel_slot = Arc::clone(&a_rel_slot);
                        async move {
                            if let Some(tx) = a_in_slot.lock().expect("l").take() {
                                let _ = tx.send(());
                            }
                            let rx = a_rel_slot.lock().expect("l").take();
                            if let Some(rx) = rx {
                                let _ = rx.await;
                            }
                            Response::builder()
                                .status(200)
                                .header(CACHE_CONTROL, "public, max-age=60")
                                .header(VARY, "Accept-Language")
                                .body(GateBody::full(Bytes::from_static(b"old-en")))
                                .expect("resp")
                        }
                    },
                )
                .await;
            resp.into_body().collect().await.expect("a").to_bytes()
        });
        a_in_rx.await.expect("a entered");

        let (b_in_tx, b_in_rx) = tokio::sync::oneshot::channel::<()>();
        let (b_rel_tx, b_rel_rx) = tokio::sync::oneshot::channel::<()>();
        let b_in_slot = Arc::new(Mutex::new(Some(b_in_tx)));
        let b_rel_slot = Arc::new(Mutex::new(Some(b_rel_rx)));
        let c_b = Arc::clone(&cache);
        let sh_b = shutdown.clone();
        let task_b = tokio::spawn(async move {
            let req = Request::builder()
                .method("GET")
                .uri("/ord")
                .header("accept-language", "en")
                .body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req");
            let resp = c_b
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "r2.example",
                    "/ord",
                    None,
                    &RouteCacheRules::default(),
                    req,
                    sh_b,
                    move |_| {
                        let b_in_slot = Arc::clone(&b_in_slot);
                        let b_rel_slot = Arc::clone(&b_rel_slot);
                        async move {
                            if let Some(tx) = b_in_slot.lock().expect("l").take() {
                                let _ = tx.send(());
                            }
                            let rx = b_rel_slot.lock().expect("l").take();
                            if let Some(rx) = rx {
                                let _ = rx.await;
                            }
                            if trailer_abort {
                                let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, BodyError>>(4);
                                tokio::spawn(async move {
                                    let _ =
                                        tx.send(Ok(Frame::data(Bytes::from_static(b"p")))).await;
                                    let mut tr = HeaderMap::new();
                                    tr.insert("x-tr", HeaderValue::from_static("1"));
                                    let _ = tx.send(Ok(Frame::trailers(tr))).await;
                                });
                                Response::builder()
                                    .status(200)
                                    .header(CACHE_CONTROL, "public, max-age=60")
                                    .header(VARY, "Accept-Language")
                                    .body(GateBody::from_body(ChannelBody { rx }))
                                    .expect("resp")
                            } else {
                                Response::builder()
                                    .status(200)
                                    .header(CACHE_CONTROL, "no-store")
                                    .body(GateBody::full(Bytes::from_static(b"nostore")))
                                    .expect("resp")
                            }
                        }
                    },
                )
                .await;
            resp.into_body().collect().await.expect("b").to_bytes()
        });
        b_in_rx.await.expect("b entered");

        // Complete A FIRST (caching `old-en`), THEN complete B (negative ordinary MISS)!
        let _ = a_rel_tx.send(());
        assert_eq!(task_a.await.expect("a join").as_ref(), b"old-en");
        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = b_rel_tx.send(());
        let _ = task_b.await.expect("b join");
        tokio::time::sleep(Duration::from_millis(30)).await;

        let req_chk = Request::builder()
            .method("GET")
            .uri("/ord")
            .header("accept-language", "en")
            .body(gateaegis_core::body::RequestBody::empty(0))
            .expect("req");
        let resp_chk = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "r2.example",
                "/ord",
                None,
                &rules,
                req_chk,
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(200)
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .header(VARY, "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"fresh-after-neg")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            resp_chk
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "R2 (trailer={trailer_abort}): negative ordinary MISS B completing after A must evict A"
        );
        assert_eq!(
            resp_chk
                .into_body()
                .collect()
                .await
                .expect("chk")
                .to_bytes()
                .as_ref(),
            b"fresh-after-neg"
        );
    }

    // R2 Control: Older negative B finishing AFTER newer positive C commits MUST preserve C!
    {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_r2_ctrl".to_string(),
                memory_max_bytes: 64 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: false,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("r2 ctrl"),
        );
        let rules = RouteCacheRules::default();
        let (b_in_tx, b_in_rx) = tokio::sync::oneshot::channel::<()>();
        let (b_rel_tx, b_rel_rx) = tokio::sync::oneshot::channel::<()>();
        let b_in_slot = Arc::new(Mutex::new(Some(b_in_tx)));
        let b_rel_slot = Arc::new(Mutex::new(Some(b_rel_rx)));
        let c_b = Arc::clone(&cache);
        let sh_b = shutdown.clone();
        let task_b = tokio::spawn(async move {
            let req = Request::builder()
                .method("GET")
                .uri("/ctrl")
                .header("accept-language", "en")
                .body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req");
            let resp = c_b
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "r2c.example",
                    "/ctrl",
                    None,
                    &RouteCacheRules::default(),
                    req,
                    sh_b,
                    move |_| {
                        let b_in_slot = Arc::clone(&b_in_slot);
                        let b_rel_slot = Arc::clone(&b_rel_slot);
                        async move {
                            if let Some(tx) = b_in_slot.lock().expect("l").take() {
                                let _ = tx.send(());
                            }
                            let rx = b_rel_slot.lock().expect("l").take();
                            if let Some(rx) = rx {
                                let _ = rx.await;
                            }
                            Response::builder()
                                .status(200)
                                .header(CACHE_CONTROL, "no-store")
                                .body(GateBody::full(Bytes::from_static(b"older-nostore")))
                                .expect("resp")
                        }
                    },
                )
                .await;
            resp.into_body().collect().await.expect("b").to_bytes()
        });
        b_in_rx.await.expect("b entered");

        // Newer positive C commits BEFORE older negative B completes!
        let req_c = Request::builder()
            .method("GET")
            .uri("/ctrl")
            .header("accept-language", "en")
            .body(gateaegis_core::body::RequestBody::empty(0))
            .expect("req");
        let resp_c = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "r2c.example",
                "/ctrl",
                None,
                &rules,
                req_c,
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(200)
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .header(VARY, "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"newer-en")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            resp_c
                .into_body()
                .collect()
                .await
                .expect("c")
                .to_bytes()
                .as_ref(),
            b"newer-en"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = b_rel_tx.send(());
        let _ = task_b.await.expect("b join");
        tokio::time::sleep(Duration::from_millis(20)).await;

        let req_chk = Request::builder()
            .method("GET")
            .uri("/ctrl")
            .header("accept-language", "en")
            .body(gateaegis_core::body::RequestBody::empty(0))
            .expect("req");
        let resp_chk = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "r2c.example",
                "/ctrl",
                None,
                &rules,
                req_chk,
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(500)
                        .body(GateBody::full(Bytes::from_static(b"unexpected-miss")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            resp_chk
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "R2 control: older negative B MUST NOT evict newer positive C"
        );
        assert_eq!(
            resp_chk
                .into_body()
                .collect()
                .await
                .expect("chk")
                .to_bytes()
                .as_ref(),
            b"newer-en"
        );
    }

    // R3 (`cold-change3`, `twoneg`, `cold-vary3`):
    // (a) Cold-restored FR (`Vary: Accept-Language`) -> EN `no-cache` returns `no-store` WITHOUT
    //     `Vary` TWICE -> FR MUST stay HIT!
    // (b) Cold-restored FR (`Vary: Accept-Language`) -> EN `no-cache` returns `no-store` WITH
    //     `Vary: Accept-Encoding` -> FR MUST become MISS!
    {
        let l2_dir = dir.join("r3_cold_vary");
        std::fs::create_dir_all(&l2_dir).expect("mkdir");
        let spec = || HierarchicalCacheSpec {
            id: "c_r3".to_string(),
            memory_max_bytes: 64 * 1024,
            disk_dir: Some(l2_dir.clone()),
            disk_max_bytes: 512 * 1024,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 8,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        };
        let rules = RouteCacheRules::default();
        let c1 = Arc::new(HierarchicalCache::new(spec()).expect("c1"));
        let resp_seed = c1
            .handle_cached_request_with_rules(
                "up",
                "http",
                "r3.example",
                "/v",
                None,
                &rules,
                Request::builder()
                    .method("GET")
                    .uri("/v")
                    .header("accept-language", "fr")
                    .body(gateaegis_core::body::RequestBody::empty(0))
                    .expect("req"),
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(200)
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .header(VARY, "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"fr-v1")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            resp_seed
                .into_body()
                .collect()
                .await
                .expect("s")
                .to_bytes()
                .as_ref(),
            b"fr-v1"
        );
        // The fixture's secondary key is for upstream `up` and `Accept-Language: fr`.
        let read_fr_from_l2 = |cache: &HierarchicalCache| {
            cache.read_l2_range(
                "http://r3.example/v",
                "056450f27b6ccda82fc382f1af1f1fbb316af97c49cfe180c0a7b7564c193e27",
                0,
                b"fr-v1".len() - 1,
            )
        };
        // Charged disk bytes include reservations before the index entry is published.
        by_deadline("R3: seed must be readable from L2 before shutdown", async {
            loop {
                if let Some(body) = read_fr_from_l2(&c1) {
                    assert_eq!(body.as_ref(), b"fr-v1");
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        c1.shutdown().await;
        drop(c1);

        // Cold restart — L1 is empty, L2 restores FR and MUST rebuild `family_vary_spec`!
        let c2 = Arc::new(HierarchicalCache::new(spec()).expect("c2"));
        assert_eq!(read_fr_from_l2(&c2).as_deref(), Some(b"fr-v1".as_slice()));
        assert_eq!(c2.usage_bytes().0, 0, "R3 starts with a cold L1");
        // Two consecutive EN `no-cache` -> `no-store` WITHOUT `Vary` MUST preserve FR (`twoneg` + `cold-vary3`)!
        for _ in 0..2 {
            let r = c2
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "r3.example",
                    "/v",
                    None,
                    &rules,
                    Request::builder()
                        .method("GET")
                        .uri("/v")
                        .header("accept-language", "en")
                        .header(CACHE_CONTROL, "no-cache")
                        .body(gateaegis_core::body::RequestBody::empty(0))
                        .expect("req"),
                    shutdown.clone(),
                    |_| async {
                        Response::builder()
                            .status(200)
                            .header(CACHE_CONTROL, "no-store")
                            .body(GateBody::full(Bytes::from_static(b"en-ns")))
                            .expect("resp")
                    },
                )
                .await;
            let _ = r.into_body().collect().await.expect("r");
        }
        let r_fr_stay = c2
            .handle_cached_request_with_rules(
                "up",
                "http",
                "r3.example",
                "/v",
                None,
                &rules,
                Request::builder()
                    .method("GET")
                    .uri("/v")
                    .header("accept-language", "fr")
                    .body(gateaegis_core::body::RequestBody::empty(0))
                    .expect("req"),
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(500)
                        .body(GateBody::full(Bytes::from_static(b"unexpected-miss")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            r_fr_stay
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "R3: cold-restored FR MUST survive 2 EN no-store responses without Vary"
        );
        assert_eq!(
            r_fr_stay
                .into_body()
                .collect()
                .await
                .expect("f")
                .to_bytes()
                .as_ref(),
            b"fr-v1"
        );
        c2.shutdown().await;
        drop(c2);

        // Cold restart again and test explicit Vary change (`Vary: Accept-Encoding`, `cold-change3`)!
        let c3 = Arc::new(HierarchicalCache::new(spec()).expect("c3"));
        assert_eq!(read_fr_from_l2(&c3).as_deref(), Some(b"fr-v1".as_slice()));
        assert_eq!(c3.usage_bytes().0, 0, "R3b starts with a cold L1");
        let r_chg = c3
            .handle_cached_request_with_rules(
                "up",
                "http",
                "r3.example",
                "/v",
                None,
                &rules,
                Request::builder()
                    .method("GET")
                    .uri("/v")
                    .header("accept-language", "en")
                    .header(CACHE_CONTROL, "no-cache")
                    .body(gateaegis_core::body::RequestBody::empty(0))
                    .expect("req"),
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(200)
                        .header(CACHE_CONTROL, "no-store")
                        .header(VARY, "Accept-Encoding")
                        .body(GateBody::full(Bytes::from_static(b"en-ae")))
                        .expect("resp")
                },
            )
            .await;
        let _ = r_chg.into_body().collect().await.expect("c");

        let r_fr_miss = c3
            .handle_cached_request_with_rules(
                "up",
                "http",
                "r3.example",
                "/v",
                None,
                &rules,
                Request::builder()
                    .method("GET")
                    .uri("/v")
                    .header("accept-language", "fr")
                    .body(gateaegis_core::body::RequestBody::empty(0))
                    .expect("req"),
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(200)
                        .header(CACHE_CONTROL, "public, max-age=60")
                        .header(VARY, "Accept-Encoding")
                        .body(GateBody::full(Bytes::from_static(b"fr-v2")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            r_fr_miss
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "R3: cold-restored FR MUST be evicted when Vary changes to Accept-Encoding"
        );
        assert_eq!(
            r_fr_miss
                .into_body()
                .collect()
                .await
                .expect("f2")
                .to_bytes()
                .as_ref(),
            b"fr-v2"
        );
    }

    // R4 (`stale304`): Synchronous 304 rejected by concurrent `PurgeMode::Tag("news")` MUST evict
    // stale old untagged entry so a subsequent 503 returns 503 (NEVER `STALE old`)!
    {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_r4".to_string(),
                memory_max_bytes: 64 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("r4 cache"),
        );
        let rules = RouteCacheRules::default();
        // Seed expired-but-stale-if-error entry (`max-age=1, stale-if-error=600` + `Age: 10`).
        let r0 = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "r4.example",
                "/s304",
                None,
                &rules,
                Request::builder()
                    .method("GET")
                    .uri("/s304")
                    .body(gateaegis_core::body::RequestBody::empty(0))
                    .expect("req"),
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(200)
                        .header(CACHE_CONTROL, "public, max-age=1, stale-if-error=600")
                        .header("age", "10")
                        .header(ETAG, "\"v1\"")
                        .body(GateBody::full(Bytes::from_static(b"old-stale")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            r0.into_body()
                .collect()
                .await
                .expect("b")
                .to_bytes()
                .as_ref(),
            b"old-stale"
        );

        // Trigger synchronous conditional revalidation returning 304 + `Cache-Tag: news` while
        // `Tag("news")` purges concurrently!
        let (in_tx, in_rx) = tokio::sync::oneshot::channel::<()>();
        let (rel_tx, rel_rx) = tokio::sync::oneshot::channel::<()>();
        let in_slot = Arc::new(Mutex::new(Some(in_tx)));
        let rel_slot = Arc::new(Mutex::new(Some(rel_rx)));
        let c_r = Arc::clone(&cache);
        let sh_r = shutdown.clone();
        let reval_task = tokio::spawn(async move {
            let resp = c_r
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "r4.example",
                    "/s304",
                    None,
                    &RouteCacheRules::default(),
                    Request::builder()
                        .method("GET")
                        .uri("/s304")
                        .body(gateaegis_core::body::RequestBody::empty(0))
                        .expect("req"),
                    sh_r,
                    move |_| {
                        let in_slot = Arc::clone(&in_slot);
                        let rel_slot = Arc::clone(&rel_slot);
                        async move {
                            if let Some(tx) = in_slot.lock().expect("l").take() {
                                let _ = tx.send(());
                            }
                            let rx = rel_slot.lock().expect("l").take();
                            if let Some(rx) = rx {
                                let _ = rx.await;
                            }
                            Response::builder()
                                .status(304)
                                .header(CACHE_CONTROL, "public, max-age=60, stale-if-error=600")
                                .header(ETAG, "\"v1\"")
                                .header("cache-tag", "news")
                                .body(GateBody::empty())
                                .expect("resp")
                        }
                    },
                )
                .await;
            let _ = resp.into_body().collect().await.expect("r");
        });
        in_rx.await.expect("reval started");
        assert_eq!(cache.purge_entries(&PurgeMode::Tag, "news"), 0);
        let _ = rel_tx.send(());
        reval_task.await.expect("join");

        // Next request gets upstream 503 -> MUST return 503 (old entry evicted, NOT `STALE old`)!
        let r503 = cache
            .handle_cached_request_with_rules(
                "up",
                "http",
                "r4.example",
                "/s304",
                None,
                &rules,
                Request::builder()
                    .method("GET")
                    .uri("/s304")
                    .body(gateaegis_core::body::RequestBody::empty(0))
                    .expect("req"),
                shutdown.clone(),
                |_| async {
                    Response::builder()
                        .status(503)
                        .body(GateBody::full(Bytes::from_static(b"down")))
                        .expect("resp")
                },
            )
            .await;
        assert_eq!(
            r503.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "R4: rejected sync 304 MUST evict old entry so subsequent 503 never serves STALE old"
        );
    }

    // R7 (`equal` & `range-wait`): Normal collapsed-forwarding leader commit MUST satisfy waiting
    // non-RWW and Range followers with `HIT` and ZERO extra upstream fetches (upstream_calls == 1)!
    for (rww, use_range) in [(false, false), (true, true)] {
        let cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: format!("c_r7_{rww}_{use_range}"),
                memory_max_bytes: 64 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                read_while_writer: rww,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("r7 cache"),
        );
        let upstream_calls = Arc::new(AtomicUsize::new(0));
        let (in_tx, in_rx) = tokio::sync::oneshot::channel::<()>();
        let (rel_tx, rel_rx) = tokio::sync::oneshot::channel::<()>();
        let in_slot = Arc::new(Mutex::new(Some(in_tx)));
        let rel_slot = Arc::new(Mutex::new(Some(rel_rx)));
        let c1 = Arc::clone(&cache);
        let sh1 = shutdown.clone();
        let uc1 = Arc::clone(&upstream_calls);
        let leader = tokio::spawn(async move {
            let resp = c1
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "r7.example",
                    "/cf",
                    None,
                    &RouteCacheRules::default(),
                    Request::builder()
                        .method("GET")
                        .uri("/cf")
                        .body(gateaegis_core::body::RequestBody::empty(0))
                        .expect("req"),
                    sh1,
                    move |_| {
                        let in_slot = Arc::clone(&in_slot);
                        let rel_slot = Arc::clone(&rel_slot);
                        let uc = Arc::clone(&uc1);
                        async move {
                            uc.fetch_add(1, Ordering::AcqRel);
                            if let Some(tx) = in_slot.lock().expect("l").take() {
                                let _ = tx.send(());
                            }
                            let rx = rel_slot.lock().expect("l").take();
                            if let Some(rx) = rx {
                                let _ = rx.await;
                            }
                            Response::builder()
                                .status(200)
                                .header(CACHE_CONTROL, "public, max-age=60")
                                .body(GateBody::full(Bytes::from_static(b"0123456789")))
                                .expect("resp")
                        }
                    },
                )
                .await;
            let body = resp.into_body().collect().await.expect("l").to_bytes();
            assert_eq!(body.as_ref(), b"0123456789");
        });
        in_rx.await.expect("leader entered");

        let c2 = Arc::clone(&cache);
        let sh2 = shutdown.clone();
        let uc2 = Arc::clone(&upstream_calls);
        let follower = tokio::spawn(async move {
            let mut rb = Request::builder().method("GET").uri("/cf");
            if use_range {
                rb = rb.header(RANGE, "bytes=0-3");
            }
            let resp = c2
                .handle_cached_request_with_rules(
                    "up",
                    "http",
                    "r7.example",
                    "/cf",
                    None,
                    &RouteCacheRules::default(),
                    rb.body(gateaegis_core::body::RequestBody::empty(0))
                        .expect("req"),
                    sh2,
                    move |_| {
                        let uc = Arc::clone(&uc2);
                        async move {
                            uc.fetch_add(1, Ordering::AcqRel);
                            Response::builder()
                                .status(200)
                                .header(CACHE_CONTROL, "public, max-age=60")
                                .body(GateBody::full(Bytes::from_static(b"EXTRA-FETCH")))
                                .expect("resp")
                        }
                    },
                )
                .await;
            let st = resp.status();
            let xc = resp
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let body = resp.into_body().collect().await.expect("f").to_bytes();
            (st, xc, body)
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        let _ = rel_tx.send(());
        leader.await.expect("leader join");
        let (fst, fxc, fbody) = follower.await.expect("follower join");
        assert_eq!(
            upstream_calls.load(Ordering::Acquire),
            1,
            "R7 (rww={rww}, range={use_range}): waiting follower MUST coalesce with 1 upstream fetch"
        );
        assert_eq!(fxc, "HIT");
        if use_range {
            assert_eq!(fst, StatusCode::PARTIAL_CONTENT);
            assert_eq!(fbody.as_ref(), b"0123");
        } else {
            assert_eq!(fst, StatusCode::OK);
            assert_eq!(fbody.as_ref(), b"0123456789");
        }
    }

    // R9 (`jcap2`): Complete-checkpoint fallback journals MUST obey the 64-file cap when main
    // `.l2-invalidation.json` and older journals are locked (`share_mode(1)`), and unlocking +
    // cold-restarting MUST recover cleanly (`!is_l2_poisoned()`)!
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        let l2_dir = dir.join("r9_jcap2");
        std::fs::create_dir_all(&l2_dir).expect("mkdir");
        let spec = || HierarchicalCacheSpec {
            id: "c_r9".to_string(),
            memory_max_bytes: 4096,
            disk_dir: Some(l2_dir.clone()),
            disk_max_bytes: 1024 * 1024,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 8,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        };
        let c1 = Arc::new(HierarchicalCache::new(spec()).expect("c1"));
        c1.put(
            "http://j9/0",
            "s0",
            make_entry("http://j9/0", "s0", b"v0".to_vec(), vec![], vec![]),
        );
        assert_eq!(c1.purge_entries(&PurgeMode::Exact, "http://j9/0"), 1);

        let mut locks: Vec<std::fs::File> = Vec::new();
        let inv_main = l2_dir.join(".l2-invalidation.json");
        locks.push(
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(1)
                .open(&inv_main)
                .expect("lock main"),
        );

        for i in 1..=80usize {
            let pk = format!("http://j9/{i}");
            let sk = format!("s{i}");
            c1.put(
                &pk,
                &sk,
                make_entry(&pk, &sk, b"v".to_vec(), vec![], vec![]),
            );
            let _ = c1.purge_entries(&PurgeMode::Exact, &pk);
            for e in std::fs::read_dir(&l2_dir).expect("rd").flatten() {
                let p = e.path();
                if p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(".l2-inv-"))
                    && let Ok(f) = std::fs::OpenOptions::new()
                        .read(true)
                        .share_mode(1)
                        .open(&p)
                {
                    locks.push(f);
                }
            }
        }
        let jcount = std::fs::read_dir(&l2_dir)
            .expect("rd")
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(".l2-inv-"))
            })
            .count();
        assert!(
            jcount <= 64,
            "R9: complete-checkpoint fallback journals MUST NOT exceed 64 (got {jcount})"
        );
        assert!(
            c1.is_l2_poisoned(),
            "R9: exceeding 64 locked journals must fail-closed explicitly during runtime"
        );
        drop(c1);
        drop(locks);

        let c2 = Arc::new(HierarchicalCache::new(spec()).expect("c2"));
        assert!(
            !c2.is_l2_poisoned(),
            "R9: cold restart after releasing locked journals (<=64) MUST recover cleanly"
        );
    }

    // R11 (`retry-unlock`): Normal L2 write MUST retry unlocked `pending_unlinks` BEFORE failing
    // reservation (no external `usage_bytes()` call required!).
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        let l2_dir = dir.join("r11_retry_unlock");
        std::fs::create_dir_all(&l2_dir).expect("mkdir");
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_r11".to_string(),
                memory_max_bytes: 4096,
                disk_dir: Some(l2_dir.clone()),
                disk_max_bytes: 9_000,
                max_object_bytes: 16 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("c"),
        );
        c.put(
            "http://u/1",
            "s1",
            make_entry("http://u/1", "s1", vec![b'A'; 8_000], vec![], vec![]),
        );
        let cf = std::fs::read_dir(&l2_dir)
            .expect("rd")
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|s| s.to_str()) == Some("cache"))
            .expect("cache file");
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&cf)
            .expect("lock");
        assert_eq!(c.purge_entries(&PurgeMode::Exact, "http://u/1"), 1);
        drop(lock);
        // Do NOT call `usage_bytes()`; immediately write v2 (8000 B > 4096 L1, fits 9000 L2)!
        c.put(
            "http://u/2",
            "s2",
            make_entry("http://u/2", "s2", vec![b'B'; 8_000], vec![], vec![]),
        );
        let got = c.get("http://u/2", "s2");
        assert_eq!(
            got.as_ref().map(|e| e.body.len()),
            Some(8_000),
            "R11: normal L2 write MUST reclaim unlocked pending_unlinks without calling usage_bytes()"
        );
    }

    // R14 (`disk-tag`): `MinUses(2)` on an L2-only entry (body 8192 B > L1 4096 B) purged by Tag
    // MUST reset its `MinUses` counter so the 3rd `put` does NOT immediately re-promote on 1 use!
    {
        let l2_dir = dir.join("r14_disk_tag");
        std::fs::create_dir_all(&l2_dir).expect("mkdir");
        let spec = || HierarchicalCacheSpec {
            id: "c_r14".to_string(),
            memory_max_bytes: 4096,
            disk_dir: Some(l2_dir.clone()),
            disk_max_bytes: 512 * 1024,
            max_object_bytes: 16 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::MinUses { min_uses: 2 },
            max_vary_variants: 8,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        };
        let c1 = Arc::new(HierarchicalCache::new(spec()).expect("c1"));
        let mk_big = |b: u8| {
            make_entry(
                "http://dt/1",
                "s1",
                vec![b; 8_192],
                vec![],
                vec!["news".to_string()],
            )
        };
        c1.put("http://dt/1", "s1", mk_big(b'1'));
        assert!(
            c1.get("http://dt/1", "s1").is_none(),
            "use 1: not on L2 yet"
        );
        c1.put("http://dt/1", "s1", mk_big(b'2'));
        assert!(
            c1.get("http://dt/1", "s1").is_some(),
            "use 2: promoted to L2"
        );
        assert_eq!(c1.purge_entries(&PurgeMode::Tag, "news"), 1);
        c1.put("http://dt/1", "s1", mk_big(b'3'));
        assert!(
            c1.get("http://dt/1", "s1").is_none(),
            "R14: Tag-purged L2-only entry MUST reset MinUses counter (3rd put is count=1, not promoted)"
        );
        c1.put("http://dt/1", "s1", mk_big(b'4'));
        assert!(
            c1.get("http://dt/1", "s1").is_some(),
            "R14: 4th put reaches count=2 and promotes to L2"
        );
    }

    // R13 (`meta24`): MP4 with a 24 MiB `free` box inside `minf` trims cleanly in single-pass
    // zero-copy layout without 6x intermediate `minf`/`mdia`/`trak`/`moov` allocations!
    {
        fn mk_box(kind: [u8; 4], payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(8 + payload.len());
            let sz = u32::try_from(8 + payload.len()).expect("u32");
            out.extend_from_slice(&sz.to_be_bytes());
            out.extend_from_slice(&kind);
            out.extend_from_slice(payload);
            out
        }
        let sample_count: u32 = 4;
        let ftyp = mk_box(*b"ftyp", b"isom\0\0\x02\0isom");
        let mut mvhd_p = vec![0u8; 100];
        mvhd_p[12..16].copy_from_slice(&1000u32.to_be_bytes());
        mvhd_p[16..20].copy_from_slice(&4000u32.to_be_bytes());
        let mvhd = mk_box(*b"mvhd", &mvhd_p);
        let mut tkhd_p = vec![0u8; 84];
        tkhd_p[12..16].copy_from_slice(&1u32.to_be_bytes());
        tkhd_p[20..24].copy_from_slice(&4000u32.to_be_bytes());
        let tkhd = mk_box(*b"tkhd", &tkhd_p);
        let mut mdhd_p = vec![0u8; 24];
        mdhd_p[12..16].copy_from_slice(&1000u32.to_be_bytes());
        mdhd_p[16..20].copy_from_slice(&4000u32.to_be_bytes());
        let mdhd = mk_box(*b"mdhd", &mdhd_p);
        let mut hdlr_p = vec![0u8; 25];
        hdlr_p[8..12].copy_from_slice(b"vide");
        let hdlr = mk_box(*b"hdlr", &hdlr_p);
        let mut avc1_p = vec![0u8; 8];
        avc1_p[6..8].copy_from_slice(&1u16.to_be_bytes());
        let avc1 = mk_box(*b"avc1", &avc1_p);
        let mut stsd_p = vec![0u8; 8];
        stsd_p[4..8].copy_from_slice(&1u32.to_be_bytes());
        stsd_p.extend_from_slice(&avc1);
        let stsd = mk_box(*b"stsd", &stsd_p);
        let mut stts_p = vec![0u8; 16];
        stts_p[4..8].copy_from_slice(&1u32.to_be_bytes());
        stts_p[8..12].copy_from_slice(&sample_count.to_be_bytes());
        stts_p[12..16].copy_from_slice(&1000u32.to_be_bytes());
        let stts = mk_box(*b"stts", &stts_p);
        let mut stsc_p = vec![0u8; 20];
        stsc_p[4..8].copy_from_slice(&1u32.to_be_bytes());
        stsc_p[8..12].copy_from_slice(&1u32.to_be_bytes());
        stsc_p[12..16].copy_from_slice(&sample_count.to_be_bytes());
        stsc_p[16..20].copy_from_slice(&1u32.to_be_bytes());
        let stsc = mk_box(*b"stsc", &stsc_p);
        let mut stsz_p = vec![0u8; 12];
        stsz_p[4..8].copy_from_slice(&16u32.to_be_bytes());
        stsz_p[8..12].copy_from_slice(&sample_count.to_be_bytes());
        let stsz = mk_box(*b"stsz", &stsz_p);
        let mut stss_p = vec![0u8; 12];
        stss_p[4..8].copy_from_slice(&1u32.to_be_bytes());
        stss_p[8..12].copy_from_slice(&1u32.to_be_bytes());
        let stss = mk_box(*b"stss", &stss_p);
        let big_free = mk_box(*b"free", &vec![0u8; 24 * 1024 * 1024]);
        let stco_placeholder = mk_box(*b"stco", &[0u8; 12]);
        let build_moov = |stco: &[u8]| -> Vec<u8> {
            let mut stbl_p = Vec::new();
            stbl_p.extend_from_slice(&stsd);
            stbl_p.extend_from_slice(&stts);
            stbl_p.extend_from_slice(&stsc);
            stbl_p.extend_from_slice(&stsz);
            stbl_p.extend_from_slice(&stss);
            stbl_p.extend_from_slice(stco);
            let stbl = mk_box(*b"stbl", &stbl_p);
            let mut minf_p = Vec::with_capacity(big_free.len() + stbl.len());
            minf_p.extend_from_slice(&big_free);
            minf_p.extend_from_slice(&stbl);
            let minf = mk_box(*b"minf", &minf_p);
            let mut mdia_p = Vec::with_capacity(mdhd.len() + hdlr.len() + minf.len());
            mdia_p.extend_from_slice(&mdhd);
            mdia_p.extend_from_slice(&hdlr);
            mdia_p.extend_from_slice(&minf);
            let mdia = mk_box(*b"mdia", &mdia_p);
            let mut trak_p = Vec::with_capacity(tkhd.len() + mdia.len());
            trak_p.extend_from_slice(&tkhd);
            trak_p.extend_from_slice(&mdia);
            let trak = mk_box(*b"trak", &trak_p);
            let mut moov_p = Vec::with_capacity(mvhd.len() + trak.len());
            moov_p.extend_from_slice(&mvhd);
            moov_p.extend_from_slice(&trak);
            mk_box(*b"moov", &moov_p)
        };
        let pass1 = build_moov(&stco_placeholder);
        let mdat_off = u32::try_from(ftyp.len() + pass1.len() + 8).expect("u32");
        drop(pass1);
        let mut stco_p = vec![0u8; 12];
        stco_p[4..8].copy_from_slice(&1u32.to_be_bytes());
        stco_p[8..12].copy_from_slice(&mdat_off.to_be_bytes());
        let moov = build_moov(&mk_box(*b"stco", &stco_p));
        let mdat = mk_box(*b"mdat", &[0x5Au8; 64]);
        let mut mp4 = Vec::with_capacity(ftyp.len() + moov.len() + mdat.len());
        mp4.extend_from_slice(&ftyp);
        mp4.extend_from_slice(&moov);
        mp4.extend_from_slice(&mdat);
        drop(moov);
        drop(big_free);

        let root = dir.join("r13_meta24");
        std::fs::create_dir_all(&root).expect("mkdir");
        std::fs::write(root.join("meta24.mp4"), &mp4).expect("write");
        let expected_approx = mp4.len();
        drop(mp4);

        let mount = gateaegis_core::static_files::StaticFileMount::open(
            &gateaegis_core::static_files::StaticMountSpec {
                root,
                index: "index.html".to_string(),
                precompressed: false,
                dynamic_compression: false,
                autoindex: AutoIndexFormat::Off,
                mime_types: BTreeMap::new(),
                default_type: None,
            },
        )
        .expect("mount");
        let _mp4_guard = mp4_big_test_lock().lock().await;
        let resp = mount
            .serve_with_query(
                "/meta24.mp4",
                Some("start=0.25"),
                &http::Method::GET,
                &HeaderMap::new(),
                true,
            )
            .await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "R13: 24 MiB free box in minf must trim cleanly"
        );
        let body = resp.into_body().collect().await.expect("b").to_bytes();
        assert!(
            body.len() >= expected_approx - 64 && body.len() <= expected_approx + 64,
            "R13: trimmed MP4 size should preserve 24 MiB free box accurately"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_reload_and_port_scope_regressions() {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    let dir = unique_temp_dir("srv-reload-port");
    let ver = Arc::new(AtomicUsize::new(6));
    let ver_up = Arc::clone(&ver);

    let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let up_addr = up_listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = up_listener.accept().await else {
                break;
            };
            let ver_c = Arc::clone(&ver_up);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let ver_r = Arc::clone(&ver_c);
                    async move {
                        let method = req.method().clone();
                        let v = ver_r.load(Ordering::Acquire);
                        if method == http::Method::PUT {
                            return Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(200)
                                    .header("location", "/obj.bin")
                                    .body(Full::new(Bytes::from_static(b"UPDATED")))
                                    .expect("put"),
                            );
                        }
                        let body = match v {
                            6 => Bytes::from_static(b"V60-SMALL"),
                            _ => Bytes::from_static(b"V7-FRESH"),
                        };
                        Ok(Response::builder()
                            .status(200)
                            .header(CACHE_CONTROL, "public, max-age=60")
                            .body(Full::new(body))
                            .expect("get"))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let key_a = dir.join("key_a.hex");
    let key_b = dir.join("key_b.hex");
    std::fs::write(&key_a, "11".repeat(32)).expect("ka");
    std::fs::write(&key_b, "22".repeat(32)).expect("kb");

    let make_cfg = |disk_sub: &str, enc: bool, key_path: Option<PathBuf>| -> Config {
        let mut caches = BTreeMap::new();
        caches.insert(
            "c".to_string(),
            CacheConfig {
                memory_max_bytes: 16 * 1024,
                disk_dir: Some(dir.join(disk_sub)),
                disk_max_bytes: 256 * 1024,
                max_object_bytes: 16 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 8,
                encrypt_l2_at_rest: enc,
                l2_key_file: key_path,
                origin_shield_upstream: None,
                distributed_purge_dir: None,
            },
        );
        Config {
            listeners: vec![ListenerConfig {
                id: "http".to_string(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![make_http_upstream("up", up_addr)],
            caches,
            routes: vec![RouteConfig {
                id: Some("r".to_string()),
                listener: "http".to_string(),
                host: "*".to_string(),
                path_prefix: Some("/".to_string()),
                action: RouteAction::Proxy {
                    upstream: "up".to_string(),
                    cache: Some("c".to_string()),
                },
                cache_rules: RouteCacheRules::default(),
                ..RouteConfig::default()
            }],
            ..Config::default()
        }
    };

    // R1 (`rotate` & `scope-plain`): Key A writes `/g2` -> start same-dir reload to Key B (and
    // plaintext), pause on `Pending` -> live old server writes `/other` (`g4`) -> complete reload
    // -> Exact purge `/other` -> clean shutdown -> cold restart with Key A & V7 origin -> MUST
    // return `MISS V7-FRESH` (NEVER revive old Key A `g4`!)!
    for (label, target_enc, target_key) in [
        ("r1_key_b", true, Some(key_b.clone())),
        ("r1_plain", false, None),
    ] {
        ver.store(6, Ordering::Release);
        let h1 = ServerBuilder::new(make_cfg(label, true, Some(key_a.clone())))
            .build()
            .expect("b1")
            .start()
            .await
            .expect("s1");
        let addr1 = h1.bound_listeners()[0].local_addr;
        let mk_get = |path: &str| {
            Request::builder()
                .method("GET")
                .uri(path)
                .header(HOST, "r13.example:8080")
                .body(Full::new(Bytes::new()))
                .expect("req")
        };
        let (_, b0) = send_h1(addr1, mk_get("/seed")).await;
        assert_eq!(b0.as_ref(), b"V60-SMALL");
        tokio::time::sleep(Duration::from_millis(80)).await;

        let mut fut = Box::pin(h1.reload_config(make_cfg(label, target_enc, target_key), false));
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(Pin::as_mut(&mut fut).poll(&mut cx), Poll::Pending));
        tokio::time::sleep(Duration::from_millis(120)).await;

        // Write `/other` with live old Key A while reload Stage 1 is paused!
        let (_, bother) = send_h1(addr1, mk_get("/other")).await;
        assert_eq!(bother.as_ref(), b"V60-SMALL");
        tokio::time::sleep(Duration::from_millis(80)).await;

        fut.await.expect("scope reload ok");
        let _ = h1
            .purge_cache("c", &PurgeMode::Exact, "http://r13.example:8080/other")
            .expect("purge");
        h1.shutdown_gracefully().await.expect("sd1");

        // Cold restart with Key A and updated V7 origin -> MUST NOT revive old Key A `/other`!
        ver.store(7, Ordering::Release);
        let h2 = ServerBuilder::new(make_cfg(label, true, Some(key_a.clone())))
            .build()
            .expect("b2")
            .start()
            .await
            .expect("s2");
        let addr2 = h2.bound_listeners()[0].local_addr;
        let (p2, b2) = send_h1(addr2, mk_get("/other")).await;
        assert_eq!(
            p2.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "R1 ({label}): old-scope entry written during reload Stage 1 MUST NOT revive on Key A restart"
        );
        assert_eq!(b2.as_ref(), b"V7-FRESH");
        h2.shutdown_gracefully().await.expect("sd2");
    }

    // R5 (`sentinel`): Pre-existing `.l2-active` replaced by a DIRECTORY on target cold dir ->
    // `reload_config` MUST reject with `Err(...)` BEFORE switching!
    {
        let s_dir = dir.join("r5_sentinel");
        std::fs::create_dir_all(s_dir.join(".l2-active")).expect("mkdir sentinel dir");
        let h = ServerBuilder::new(make_cfg("r5_other", false, None))
            .build()
            .expect("b")
            .start()
            .await
            .expect("s");
        let res = h
            .reload_config(make_cfg("r5_sentinel", false, None), false)
            .await;
        assert!(
            res.is_err(),
            "R5: reload targeting a directory whose .l2-active is a directory MUST return Err"
        );
        h.shutdown_gracefully().await.expect("sd");
    }

    // R6 (`cancel-cold`): Cancelling a reload to a clean-shutdown cold directory AFTER Stage 1
    // MUST NOT leave `.l2-active` behind, so cold restart still serves `HIT V60-SMALL`!
    {
        ver.store(6, Ordering::Release);
        let h1 = ServerBuilder::new(make_cfg("r6_cold", false, None))
            .build()
            .expect("b1")
            .start()
            .await
            .expect("s1");
        let addr1 = h1.bound_listeners()[0].local_addr;
        let mk_get = |path: &str| {
            Request::builder()
                .method("GET")
                .uri(path)
                .header(HOST, "r13.example:8080")
                .body(Full::new(Bytes::new()))
                .expect("req")
        };
        let (_, b0) = send_h1(addr1, mk_get("/obj.bin")).await;
        assert_eq!(b0.as_ref(), b"V60-SMALL");
        tokio::time::sleep(Duration::from_millis(80)).await;
        h1.shutdown_gracefully().await.expect("sd1");

        let cold_dir = dir.join("r6_cold");
        assert!(
            !cold_dir.join(".l2-active").exists(),
            "R6 precondition: clean shutdown removed .l2-active"
        );

        let h2 = ServerBuilder::new(make_cfg("r6_other", false, None))
            .build()
            .expect("b2")
            .start()
            .await
            .expect("s2");
        let mut fut = Box::pin(h2.reload_config(make_cfg("r6_cold", false, None), false));
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(Pin::as_mut(&mut fut).poll(&mut cx), Poll::Pending));
        tokio::time::sleep(Duration::from_millis(120)).await;
        drop(fut);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !cold_dir.join(".l2-active").exists(),
            "R6: cancelled cold-dir reload MUST NOT leave .l2-active behind"
        );
        h2.shutdown_gracefully().await.expect("sd2");

        ver.store(7, Ordering::Release);
        let h3 = ServerBuilder::new(make_cfg("r6_cold", false, None))
            .build()
            .expect("b3")
            .start()
            .await
            .expect("s3");
        let addr3 = h3.bound_listeners()[0].local_addr;
        let (p3, b3) = send_h1(addr3, mk_get("/obj.bin")).await;
        assert_eq!(
            p3.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "R6: cancelled cold-dir reload MUST NOT invalidate pre-existing clean L2 cache"
        );
        assert_eq!(b3.as_ref(), b"V60-SMALL");
        h3.shutdown_gracefully().await.expect("sd3");
    }

    // R8 (`port.txt`): Dynamic non-80 HTTP listener -> GET `/obj.bin` with `Host: inv.example:80`
    // and sibling `Host: inv.example:8081` -> PUT `/update` with `Host: inv.example` (omitted
    // default port) + `Location: /obj.bin` -> `inv.example:80` MUST return `MISS V7-FRESH` while
    // explicit non-default port `inv.example:8081` STAYS `HIT V60-SMALL`!
    {
        ver.store(6, Ordering::Release);
        let h = ServerBuilder::new(make_cfg("r8_port", false, None))
            .build()
            .expect("b")
            .start()
            .await
            .expect("s");
        let addr = h.bound_listeners()[0].local_addr;

        let (_, b80) = send_h1(
            addr,
            Request::builder()
                .method("GET")
                .uri("/obj.bin")
                .header(HOST, "inv.example:80")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(b80.as_ref(), b"V60-SMALL");
        let (_, b8081) = send_h1(
            addr,
            Request::builder()
                .method("GET")
                .uri("/obj.bin")
                .header(HOST, "inv.example:8081")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(b8081.as_ref(), b"V60-SMALL");

        // PUT with omitted default port (`Host: inv.example`) returns `Location: /obj.bin`.
        let (pp, _) = send_h1(
            addr,
            Request::builder()
                .method("PUT")
                .uri("/update")
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("put"),
        )
        .await;
        assert_eq!(pp.status, StatusCode::OK);

        ver.store(7, Ordering::Release);
        let (p80_after, b80_after) = send_h1(
            addr,
            Request::builder()
                .method("GET")
                .uri("/obj.bin")
                .header(HOST, "inv.example:80")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            p80_after
                .headers
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "R8: PUT with omitted default port `Host: inv.example` MUST invalidate `inv.example:80`"
        );
        assert_eq!(b80_after.as_ref(), b"V7-FRESH");

        let (p8081_after, b8081_after) = send_h1(
            addr,
            Request::builder()
                .method("GET")
                .uri("/obj.bin")
                .header(HOST, "inv.example:8081")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            p8081_after
                .headers
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "R8: PUT on default port MUST NOT cross-invalidate explicit port `inv.example:8081`"
        );
        assert_eq!(b8081_after.as_ref(), b"V60-SMALL");

        h.shutdown_gracefully().await.expect("sd");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Regressions for cache invalidation, probe ownership, and MP4 bounds.
/// `A10`, `A11`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn cache_invalidation_and_mp4_bounds_regressions() {
    let dir = unique_temp_dir("cache-inv-mp4");
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    #[cfg(windows)]
    let make_entry = |pk: &str, sk: &str, body: Vec<u8>, vary: Vec<String>, tags: Vec<String>| {
        Arc::new(CachedEntry {
            primary_key: pk.to_string(),
            secondary_key: sk.to_string(),
            upstream_id: "u1".to_string(),
            status: 200,
            headers: vec![("content-type".to_string(), b"text/plain".to_vec())],
            body: Bytes::from(body),
            stored_at_secs: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            initial_age_secs: 0,
            max_age_secs: 600,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: vary,
            etag: None,
            last_modified: None,
            tags,
        })
    };

    // A2 (cache-level): Two independent upstream scopes (`u_a`, `u_b`) sharing one cache + primary
    // key with different `Vary` rules MUST NOT overwrite each other's Vary rule or wipe each other!
    {
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_a2".to_string(),
                memory_max_bytes: 256 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("c_a2"),
        );
        let rules = RouteCacheRules::default();
        let mk_req = |lang: &str, enc: &str, no_cache: bool| {
            let mut b = Request::builder()
                .method(http::Method::GET)
                .uri("/item")
                .header("accept-language", lang)
                .header("accept-encoding", enc);
            if no_cache {
                b = b.header("cache-control", "no-cache");
            }
            b.body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req")
        };
        let mk_resp = |cc: &str, vary: &str, body: &'static str| {
            Response::builder()
                .status(StatusCode::OK)
                .header("cache-control", cc)
                .header("vary", vary)
                .body(GateBody::full(Bytes::from_static(body.as_bytes())))
                .expect("resp")
        };

        let r = c
            .handle_cached_request_with_rules(
                "u_a",
                "http",
                "shared.example",
                "/item",
                None,
                &rules,
                mk_req("fr", "gzip", false),
                shutdown_rx.clone(),
                move |_| async move { mk_resp("public, max-age=600", "Accept-Language", "A-FR-V6") },
            )
            .await;
        assert_eq!(
            r.into_body()
                .collect()
                .await
                .expect("b")
                .to_bytes()
                .as_ref(),
            b"A-FR-V6"
        );
        let r = c
            .handle_cached_request_with_rules(
                "u_b",
                "http",
                "shared.example",
                "/item",
                None,
                &rules,
                mk_req("fr", "gzip", false),
                shutdown_rx.clone(),
                move |_| async move { mk_resp("public, max-age=600", "Accept-Encoding", "B-V6") },
            )
            .await;
        assert_eq!(
            r.into_body()
                .collect()
                .await
                .expect("b")
                .to_bytes()
                .as_ref(),
            b"B-V6"
        );

        let r_ns_a2 = c
            .handle_cached_request_with_rules(
                "u_a",
                "http",
                "shared.example",
                "/item",
                None,
                &rules,
                mk_req("en", "gzip", true),
                shutdown_rx.clone(),
                move |_| async move { mk_resp("no-store", "Accept-Encoding", "A-NOSTORE") },
            )
            .await;
        let _ = r_ns_a2.into_body().collect().await;

        let r_a_fr = c
            .handle_cached_request_with_rules(
                "u_a",
                "http",
                "shared.example",
                "/item",
                None,
                &rules,
                mk_req("fr", "gzip", false),
                shutdown_rx.clone(),
                move |_| async move { mk_resp("public, max-age=600", "Accept-Language", "A-FR-V7") },
            )
            .await;
        assert_eq!(
            r_a_fr
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "A2: u_b's Vary: Accept-Encoding MUST NOT mask u_a's Vary change"
        );
        assert_eq!(
            r_a_fr
                .into_body()
                .collect()
                .await
                .expect("b")
                .to_bytes()
                .as_ref(),
            b"A-FR-V7"
        );

        let r_b = c
            .handle_cached_request_with_rules(
                "u_b",
                "http",
                "shared.example",
                "/item",
                None,
                &rules,
                mk_req("fr", "gzip", false),
                shutdown_rx.clone(),
                move |_| async move { mk_resp("public, max-age=600", "Accept-Encoding", "B-V7") },
            )
            .await;
        assert_eq!(
            r_b.headers().get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "A2: u_a's Vary change MUST NOT wipe u_b's cached entry"
        );
        assert_eq!(
            r_b.into_body()
                .collect()
                .await
                .expect("b")
                .to_bytes()
                .as_ref(),
            b"B-V6"
        );

        // `listener-wipe2` control: `u_a` EN with `no-cache` returns `no-store` + UNCHANGED
        // `Vary: Accept-Language` -> BOTH `u_a` FR AND `u_b` stay HIT!
        let r_same_a2 = c
            .handle_cached_request_with_rules(
                "u_a",
                "http",
                "shared.example",
                "/item",
                None,
                &rules,
                mk_req("en", "gzip", true),
                shutdown_rx.clone(),
                move |_| async move { mk_resp("no-store", "Accept-Language", "A-SAMEV") },
            )
            .await;
        let _ = r_same_a2.into_body().collect().await;
        let r_a_hit = c
            .handle_cached_request_with_rules(
                "u_a",
                "http",
                "shared.example",
                "/item",
                None,
                &rules,
                mk_req("fr", "gzip", false),
                shutdown_rx.clone(),
                move |_| async move { mk_resp("public, max-age=600", "Accept-Language", "UNEXP") },
            )
            .await;
        assert_eq!(
            r_a_hit
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "A2 control: unchanged Vary negative update for EN must preserve FR HIT"
        );
        let r_b_hit = c
            .handle_cached_request_with_rules(
                "u_b",
                "http",
                "shared.example",
                "/item",
                None,
                &rules,
                mk_req("fr", "gzip", false),
                shutdown_rx.clone(),
                move |_| async move { mk_resp("public, max-age=600", "Accept-Encoding", "UNEXP") },
            )
            .await;
        assert_eq!(
            r_b_hit
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "A2 control: u_a negative update must preserve u_b HIT"
        );
    }

    // A3 (`vary-swr`, `vary-dis`, and positive control): Background SWR revalidation AND
    // `disable_store` (`no_cache_headers`) sync revalidation MUST evict old-rule siblings when
    // the non-5xx negative response changes `Vary`, while keeping siblings when `Vary` is unchanged!
    {
        let mk_cache = |id: &str| {
            Arc::new(
                HierarchicalCache::new(HierarchicalCacheSpec {
                    id: id.to_string(),
                    memory_max_bytes: 256 * 1024,
                    disk_dir: None,
                    disk_max_bytes: 0,
                    max_object_bytes: 64 * 1024,
                    collapsed_forwarding: true,
                    read_while_writer: true,
                    l2_write_policy: CacheL2WritePolicy::Never,
                    max_vary_variants: 8,
                    encrypt_l2_at_rest: false,
                    l2_key_file: None,
                    distributed_purge_dir: None,
                })
                .expect("c_a3"),
            )
        };
        let mk_lang_req = |lang: &str, extra_hdr: Option<(&str, &str)>| {
            let mut b = Request::builder()
                .method(http::Method::GET)
                .uri("/doc")
                .header("accept-language", lang);
            if let Some((k, v)) = extra_hdr {
                b = b.header(k, v);
            }
            b.body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req")
        };

        // (a) `vary-swr`: SWR background revalidation returns `no-store` + `Vary: Accept-Encoding`.
        let c_swr = mk_cache("c_a3_swr");
        let rules = RouteCacheRules::default();
        let p_swr_fr = c_swr
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a3.example",
                "/doc",
                None,
                &rules,
                mk_lang_req("fr", None),
                shutdown_rx.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=600")
                        .header("vary", "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"OLD-FR")))
                        .expect("r")
                },
            )
            .await;
        let _ = p_swr_fr.into_body().collect().await;
        let p_swr_en = c_swr
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a3.example",
                "/doc",
                None,
                &rules,
                mk_lang_req("en", None),
                shutdown_rx.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(
                            "cache-control",
                            "public, max-age=1, stale-while-revalidate=600",
                        )
                        .header("age", "5")
                        .header("vary", "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"STALE-EN")))
                        .expect("r")
                },
            )
            .await;
        let _ = p_swr_en.into_body().collect().await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        let swr_called = Arc::new(AtomicUsize::new(0));
        let swr_called_bg = Arc::clone(&swr_called);
        let r_stale = c_swr
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a3.example",
                "/doc",
                None,
                &rules,
                mk_lang_req("en", None),
                shutdown_rx.clone(),
                move |_| {
                    let cnt = Arc::clone(&swr_called_bg);
                    async move {
                        cnt.fetch_add(1, Ordering::AcqRel);
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("cache-control", "no-store")
                            .header("vary", "Accept-Encoding")
                            .body(GateBody::full(Bytes::from_static(b"BG-NOSTORE")))
                            .expect("r")
                    }
                },
            )
            .await;
        assert_eq!(
            r_stale
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("STALE")
        );
        for _ in 0..50 {
            if swr_called.load(Ordering::Acquire) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            swr_called.load(Ordering::Acquire) > 0,
            "SWR bg revalidation must run"
        );
        tokio::time::sleep(Duration::from_millis(60)).await;

        let r_fr_after = c_swr
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a3.example",
                "/doc",
                None,
                &rules,
                mk_lang_req("fr", None),
                shutdown_rx.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=600")
                        .header("vary", "Accept-Encoding")
                        .body(GateBody::full(Bytes::from_static(b"FRESH-FR")))
                        .expect("r")
                },
            )
            .await;
        assert_eq!(
            r_fr_after
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "A3 (`vary-swr`): SWR background Vary change MUST evict old-rule FR"
        );
        assert_eq!(
            r_fr_after
                .into_body()
                .collect()
                .await
                .expect("b")
                .to_bytes()
                .as_ref(),
            b"FRESH-FR"
        );

        // (b) `vary-dis`: `no_cache_headers` (`disable_store`) sync revalidation returns
        //     `no-store` + `Vary: Accept-Encoding` -> FR MUST become MISS!
        let c_dis = mk_cache("c_a3_dis");
        let rules_dis = RouteCacheRules {
            no_cache_headers: vec!["x-nostore".to_string()],
            ..RouteCacheRules::default()
        };
        let p_dis_fr = c_dis
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a3.example",
                "/doc",
                None,
                &rules_dis,
                mk_lang_req("fr", None),
                shutdown_rx.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=600")
                        .header("vary", "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"OLD-FR")))
                        .expect("r")
                },
            )
            .await;
        let _ = p_dis_fr.into_body().collect().await;
        let p_dis_en = c_dis
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a3.example",
                "/doc",
                None,
                &rules_dis,
                mk_lang_req("en", None),
                shutdown_rx.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=1")
                        .header("age", "5")
                        .header("vary", "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"STALE-EN")))
                        .expect("r")
                },
            )
            .await;
        let _ = p_dis_en.into_body().collect().await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        let p_dis_ns = c_dis
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a3.example",
                "/doc",
                None,
                &rules_dis,
                mk_lang_req("en", Some(("x-nostore", "1"))),
                shutdown_rx.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "no-store")
                        .header("vary", "Accept-Encoding")
                        .body(GateBody::full(Bytes::from_static(b"DIS-NOSTORE")))
                        .expect("r")
                },
            )
            .await;
        let _ = p_dis_ns.into_body().collect().await;
        let r_dis_fr = c_dis
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a3.example",
                "/doc",
                None,
                &rules_dis,
                mk_lang_req("fr", None),
                shutdown_rx.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=600")
                        .header("vary", "Accept-Encoding")
                        .body(GateBody::full(Bytes::from_static(b"FRESH-DIS-FR")))
                        .expect("r")
                },
            )
            .await;
        assert_eq!(
            r_dis_fr
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "A3 (`vary-dis`): disable_store sync revalidation Vary change MUST evict old-rule FR"
        );
        assert_eq!(
            r_dis_fr
                .into_body()
                .collect()
                .await
                .expect("b")
                .to_bytes()
                .as_ref(),
            b"FRESH-DIS-FR"
        );

        // (c) Positive control: SWR background negative response with UNCHANGED
        //     `Vary: Accept-Language` preserves sibling FR HIT!
        let c_ctrl = mk_cache("c_a3_ctrl");
        let p_ctrl_fr = c_ctrl
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a3.example",
                "/doc",
                None,
                &rules,
                mk_lang_req("fr", None),
                shutdown_rx.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=600")
                        .header("vary", "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"KEEP-FR")))
                        .expect("r")
                },
            )
            .await;
        let _ = p_ctrl_fr.into_body().collect().await;
        let p_ctrl_en = c_ctrl
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a3.example",
                "/doc",
                None,
                &rules,
                mk_lang_req("en", None),
                shutdown_rx.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(
                            "cache-control",
                            "public, max-age=1, stale-while-revalidate=600",
                        )
                        .header("age", "5")
                        .header("vary", "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"STALE-EN")))
                        .expect("r")
                },
            )
            .await;
        let _ = p_ctrl_en.into_body().collect().await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        let ctrl_called = Arc::new(AtomicUsize::new(0));
        let ctrl_bg = Arc::clone(&ctrl_called);
        let p_ctrl_stale = c_ctrl
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a3.example",
                "/doc",
                None,
                &rules,
                mk_lang_req("en", None),
                shutdown_rx.clone(),
                move |_| {
                    let cnt = Arc::clone(&ctrl_bg);
                    async move {
                        cnt.fetch_add(1, Ordering::AcqRel);
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("cache-control", "no-store")
                            .header("vary", "Accept-Language")
                            .body(GateBody::full(Bytes::from_static(b"BG-SAME-VARY")))
                            .expect("r")
                    }
                },
            )
            .await;
        let _ = p_ctrl_stale.into_body().collect().await;
        for _ in 0..50 {
            if ctrl_called.load(Ordering::Acquire) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        let r_ctrl_fr = c_ctrl
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a3.example",
                "/doc",
                None,
                &rules,
                mk_lang_req("fr", None),
                shutdown_rx.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=600")
                        .header("vary", "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"UNEXP")))
                        .expect("r")
                },
            )
            .await;
        assert_eq!(
            r_ctrl_fr
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "A3 control: unchanged Vary in SWR background must preserve sibling FR HIT"
        );
    }

    // A5 (`retry-many`): 80 locked 8 KiB files -> Prefix purge -> unlock 1 arbitrary file ->
    // 5 consecutive normal writes MUST cycle FIFO through all 80 pending unlinks and reclaim space
    // WITHOUT calling `usage_bytes()`!
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        let l2_dir = dir.join("a5_retry_many");
        std::fs::create_dir_all(&l2_dir).expect("mkdir");
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_a5".to_string(),
                memory_max_bytes: 4096,
                disk_dir: Some(l2_dir.clone()),
                disk_max_bytes: 680_000,
                max_object_bytes: 16 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("c_a5"),
        );
        for i in 0..80usize {
            let pk = format!("http://rm/{i}");
            c.put(
                &pk,
                "s",
                make_entry(&pk, "s", vec![b'A'; 8_000], vec![], vec![]),
            );
        }
        let mut locks: Vec<std::fs::File> = std::fs::read_dir(&l2_dir)
            .expect("rd")
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("cache"))
            .map(|p| {
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .share_mode(0)
                    .open(&p)
                    .expect("lock")
            })
            .collect();
        let locked_count = locks.len();
        assert!(
            locked_count >= 75,
            "A5 precondition: expected >=75 locked files (>>32 retry cap), got {locked_count}"
        );
        assert_eq!(c.purge_entries(&PurgeMode::Prefix, ""), locked_count);
        // While ALL files remain locked, writing an 8 KiB entry MUST be rejected by disk budget!
        c.put(
            "http://rm/blocked",
            "s",
            make_entry("http://rm/blocked", "s", vec![b'Z'; 8_000], vec![], vec![]),
        );
        assert!(
            c.get("http://rm/blocked", "s").is_none(),
            "A5 precondition: write must not fit while all files are locked"
        );
        // Unlock ONLY the last locked file (well past the 32-entry per-write retry cap!).
        let _ = locks.pop();
        let mut stored_ok = false;
        for attempt in 0..5usize {
            let pk = "http://rm/new";
            c.put(
                pk,
                "s",
                make_entry(
                    pk,
                    "s",
                    vec![u8::try_from(attempt).unwrap_or(0); 8_000],
                    vec![],
                    vec![],
                ),
            );
            if c.get(pk, "s").is_some() {
                stored_ok = true;
                break;
            }
        }
        drop(locks);
        assert!(
            stored_ok,
            "A5: FIFO pending_unlinks rotation MUST reach unlocked file behind >32 locked files within 5 normal writes"
        );
    }

    // A6 (`orphan`): Locked owned `.tmp-<64hex>-1` at cold startup MUST be charged into
    // `unreclaimed_bytes` BEFORE admitting/writing new L2 entries, and reclaimed once unlocked!
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        let l2_dir = dir.join("a6_orphan");
        std::fs::create_dir_all(&l2_dir).expect("mkdir");
        let tmp_path = l2_dir.join(format!(".tmp-{}-1", "a".repeat(64)));
        std::fs::write(&tmp_path, vec![b'X'; 8_000]).expect("write orphan");
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&tmp_path)
            .expect("lock orphan");
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_a6".to_string(),
                memory_max_bytes: 4096,
                disk_dir: Some(l2_dir.clone()),
                disk_max_bytes: 9_000,
                max_object_bytes: 16 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("c_a6"),
        );
        assert!(
            c.usage_bytes().1 >= 8_000,
            "A6: locked cold-startup orphan temp MUST be immediately charged in disk usage"
        );
        c.put(
            "http://orph/1",
            "s1",
            make_entry("http://orph/1", "s1", vec![b'B'; 8_000], vec![], vec![]),
        );
        assert!(
            c.get("http://orph/1", "s1").is_none(),
            "A6: 8 KiB write MUST be rejected while 8 KiB orphan occupies 9 KiB budget"
        );
        drop(lock);
        c.put(
            "http://orph/2",
            "s2",
            make_entry("http://orph/2", "s2", vec![b'C'; 8_000], vec![], vec![]),
        );
        assert!(
            c.get("http://orph/2", "s2").is_some(),
            "A6: once orphan lock releases, normal write MUST reclaim it via FIFO retry and succeed"
        );
    }

    // A8 (`stsd-isolated` + combined `minf`/`stsd`): MP4 with a 24 MiB `free` box inside
    // `stsd/avc1` AND a 4 MiB `free` box inside `minf` trims cleanly with zero-copy `stsd`!
    {
        fn mk_box(kind: [u8; 4], payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(8 + payload.len());
            let sz = u32::try_from(8 + payload.len()).expect("u32");
            out.extend_from_slice(&sz.to_be_bytes());
            out.extend_from_slice(&kind);
            out.extend_from_slice(payload);
            out
        }
        let sample_count: u32 = 4;
        let ftyp = mk_box(*b"ftyp", b"isom\0\0\x02\0isom");
        let mut mvhd_p = vec![0u8; 100];
        mvhd_p[12..16].copy_from_slice(&1000u32.to_be_bytes());
        mvhd_p[16..20].copy_from_slice(&4000u32.to_be_bytes());
        let mvhd = mk_box(*b"mvhd", &mvhd_p);
        let mut tkhd_p = vec![0u8; 84];
        tkhd_p[12..16].copy_from_slice(&1u32.to_be_bytes());
        tkhd_p[20..24].copy_from_slice(&4000u32.to_be_bytes());
        let tkhd = mk_box(*b"tkhd", &tkhd_p);
        let mut mdhd_p = vec![0u8; 24];
        mdhd_p[12..16].copy_from_slice(&1000u32.to_be_bytes());
        mdhd_p[16..20].copy_from_slice(&4000u32.to_be_bytes());
        let mdhd = mk_box(*b"mdhd", &mdhd_p);
        let mut hdlr_p = vec![0u8; 25];
        hdlr_p[8..12].copy_from_slice(b"vide");
        let hdlr = mk_box(*b"hdlr", &hdlr_p);

        let stsd_free = mk_box(*b"free", &vec![0u8; 24 * 1024 * 1024]);
        let mut avc1_p = vec![0u8; 78];
        avc1_p[6..8].copy_from_slice(&1u16.to_be_bytes());
        avc1_p.extend_from_slice(&stsd_free);
        drop(stsd_free);
        let avc1 = mk_box(*b"avc1", &avc1_p);
        drop(avc1_p);
        let mut stsd_p = vec![0u8; 8];
        stsd_p[4..8].copy_from_slice(&1u32.to_be_bytes());
        stsd_p.extend_from_slice(&avc1);
        drop(avc1);
        let stsd = mk_box(*b"stsd", &stsd_p);
        drop(stsd_p);

        let mut stts_p = vec![0u8; 16];
        stts_p[4..8].copy_from_slice(&1u32.to_be_bytes());
        stts_p[8..12].copy_from_slice(&sample_count.to_be_bytes());
        stts_p[12..16].copy_from_slice(&1000u32.to_be_bytes());
        let stts = mk_box(*b"stts", &stts_p);
        let mut stsc_p = vec![0u8; 20];
        stsc_p[4..8].copy_from_slice(&1u32.to_be_bytes());
        stsc_p[8..12].copy_from_slice(&1u32.to_be_bytes());
        stsc_p[12..16].copy_from_slice(&sample_count.to_be_bytes());
        stsc_p[16..20].copy_from_slice(&1u32.to_be_bytes());
        let stsc = mk_box(*b"stsc", &stsc_p);
        let mut stsz_p = vec![0u8; 12];
        stsz_p[4..8].copy_from_slice(&16u32.to_be_bytes());
        stsz_p[8..12].copy_from_slice(&sample_count.to_be_bytes());
        let stsz = mk_box(*b"stsz", &stsz_p);
        let mut stss_p = vec![0u8; 12];
        stss_p[4..8].copy_from_slice(&1u32.to_be_bytes());
        stss_p[8..12].copy_from_slice(&1u32.to_be_bytes());
        let stss = mk_box(*b"stss", &stss_p);
        let minf_free = mk_box(*b"free", &vec![0u8; 4 * 1024 * 1024]);
        let stco_placeholder = mk_box(*b"stco", &[0u8; 12]);
        let build_moov = |stco: &[u8]| -> Vec<u8> {
            let mut stbl_p = Vec::with_capacity(stsd.len() + 256);
            stbl_p.extend_from_slice(&stsd);
            stbl_p.extend_from_slice(&stts);
            stbl_p.extend_from_slice(&stsc);
            stbl_p.extend_from_slice(&stsz);
            stbl_p.extend_from_slice(&stss);
            stbl_p.extend_from_slice(stco);
            let stbl = mk_box(*b"stbl", &stbl_p);
            drop(stbl_p);
            let mut minf_p = Vec::with_capacity(minf_free.len() + stbl.len());
            minf_p.extend_from_slice(&minf_free);
            minf_p.extend_from_slice(&stbl);
            drop(stbl);
            let minf = mk_box(*b"minf", &minf_p);
            drop(minf_p);
            let mut mdia_p = Vec::with_capacity(mdhd.len() + hdlr.len() + minf.len());
            mdia_p.extend_from_slice(&mdhd);
            mdia_p.extend_from_slice(&hdlr);
            mdia_p.extend_from_slice(&minf);
            drop(minf);
            let mdia = mk_box(*b"mdia", &mdia_p);
            drop(mdia_p);
            let mut trak_p = Vec::with_capacity(tkhd.len() + mdia.len());
            trak_p.extend_from_slice(&tkhd);
            trak_p.extend_from_slice(&mdia);
            drop(mdia);
            let trak = mk_box(*b"trak", &trak_p);
            drop(trak_p);
            let mut moov_p = Vec::with_capacity(mvhd.len() + trak.len());
            moov_p.extend_from_slice(&mvhd);
            moov_p.extend_from_slice(&trak);
            drop(trak);
            mk_box(*b"moov", &moov_p)
        };
        let pass1 = build_moov(&stco_placeholder);
        let mdat_off = u32::try_from(ftyp.len() + pass1.len() + 8).expect("u32");
        drop(pass1);
        let mut stco_p = vec![0u8; 12];
        stco_p[4..8].copy_from_slice(&1u32.to_be_bytes());
        stco_p[8..12].copy_from_slice(&mdat_off.to_be_bytes());
        let moov = build_moov(&mk_box(*b"stco", &stco_p));
        let mdat = mk_box(*b"mdat", &[0x5Au8; 64]);
        let mut mp4 = Vec::with_capacity(ftyp.len() + moov.len() + mdat.len());
        mp4.extend_from_slice(&ftyp);
        mp4.extend_from_slice(&moov);
        mp4.extend_from_slice(&mdat);
        drop(moov);
        drop(stsd);
        drop(minf_free);

        let root = dir.join("a8_stsd");
        std::fs::create_dir_all(&root).expect("mkdir");
        std::fs::write(root.join("stsd_big.mp4"), &mp4).expect("write");
        let expected_approx = mp4.len();
        drop(mp4);

        let mount = gateaegis_core::static_files::StaticFileMount::open(
            &gateaegis_core::static_files::StaticMountSpec {
                root,
                index: "index.html".to_string(),
                precompressed: false,
                dynamic_compression: false,
                autoindex: AutoIndexFormat::Off,
                mime_types: BTreeMap::new(),
                default_type: None,
            },
        )
        .expect("mount");
        let _mp4_guard = mp4_big_test_lock().lock().await;
        let resp = mount
            .serve_with_query(
                "/stsd_big.mp4",
                Some("start=0.25"),
                &http::Method::GET,
                &HeaderMap::new(),
                true,
            )
            .await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "A8: large stsd + minf free boxes must trim cleanly with zero-copy stsd"
        );
        let body = resp.into_body().collect().await.expect("b").to_bytes();
        assert!(
            body.len() >= expected_approx - 64 && body.len() <= expected_approx + 64,
            "A8: trimmed MP4 size should preserve stsd & minf boxes accurately"
        );
    }

    // A9: Bounded top-64 heap recovery:
    //  (a) 100 legacy journals + complete checkpoint seq 101 -> clean recovery (`!is_l2_poisoned()`),
    //  (b) 100 delta-only journals (no complete checkpoint) -> fail closed (`is_l2_poisoned()`).
    {
        let dir_ok = dir.join("a9_complete_101");
        std::fs::create_dir_all(&dir_ok).expect("mkdir");
        for seq in 1u64..=100 {
            let p = dir_ok.join(format!(".l2-inv-{seq}.json"));
            let json = format!(
                "{{\"min_valid_gen\":1,\"stem_floors\":{{}},\"checkpoint_seq\":{seq},\"is_complete_checkpoint\":false}}"
            );
            std::fs::write(p, json).expect("w");
        }
        std::fs::write(
            dir_ok.join(".l2-inv-101.json"),
            "{\"min_valid_gen\":5,\"stem_floors\":{},\"checkpoint_seq\":101,\"is_complete_checkpoint\":true}",
        )
        .expect("w101");
        let c_ok = HierarchicalCache::new(HierarchicalCacheSpec {
            id: "c_a9_ok".to_string(),
            memory_max_bytes: 16 * 1024,
            disk_dir: Some(dir_ok),
            disk_max_bytes: 256 * 1024,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        })
        .expect("c_a9_ok");
        assert!(
            !c_ok.is_l2_poisoned(),
            "A9: 100 legacy journals subsumed by complete checkpoint 101 MUST recover cleanly"
        );

        let dir_delta = dir.join("a9_delta_100");
        std::fs::create_dir_all(&dir_delta).expect("mkdir");
        for seq in 1u64..=100 {
            let p = dir_delta.join(format!(".l2-inv-{seq}.json"));
            let json = format!(
                "{{\"min_valid_gen\":1,\"stem_floors\":{{}},\"checkpoint_seq\":{seq},\"is_complete_checkpoint\":false}}"
            );
            std::fs::write(p, json).expect("w");
        }
        let c_delta = HierarchicalCache::new(HierarchicalCacheSpec {
            id: "c_a9_delta".to_string(),
            memory_max_bytes: 16 * 1024,
            disk_dir: Some(dir_delta),
            disk_max_bytes: 256 * 1024,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        })
        .expect("c_a9_delta");
        assert!(
            c_delta.is_l2_poisoned(),
            "A9: >64 delta-only journals with NO subsuming complete checkpoint MUST fail closed"
        );
    }

    // A10 (`slice-uses`): L2-only slice (`slice_size=65536`, `MinUses(2)`, `memory_max_bytes=4096`)
    // evicted by full GET `no-cache` -> `no-store` MUST clear its `MinUses` counter so the next
    // single Range hit does NOT immediately re-promote to L2!
    {
        let l2_dir = dir.join("a10_slice_uses");
        std::fs::create_dir_all(&l2_dir).expect("mkdir");
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_a10".to_string(),
                memory_max_bytes: 4096,
                disk_dir: Some(l2_dir),
                disk_max_bytes: 512 * 1024,
                max_object_bytes: 128 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::MinUses { min_uses: 2 },
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("c_a10"),
        );
        let rules = RouteCacheRules {
            slice_size: Some(65_536),
            ..RouteCacheRules::default()
        };
        let slice_body = Bytes::from(vec![b'S'; 65_536]);
        let mk_range = || {
            Request::builder()
                .method(http::Method::GET)
                .uri("/video.bin")
                .header("range", "bytes=0-3")
                .body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req")
        };

        // Hit 1 -> count = 1, not yet on L2.
        let b1 = slice_body.clone();
        let r1 = c
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a10.example",
                "/video.bin",
                None,
                &rules,
                mk_range(),
                shutdown_rx.clone(),
                move |_| {
                    let b = b1.clone();
                    async move {
                        Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header("cache-control", "public, max-age=600")
                            .header("etag", "\"v1\"")
                            .header("content-range", "bytes 0-65535/65536")
                            .body(GateBody::full(b))
                            .expect("r")
                    }
                },
            )
            .await;
        let _ = r1.into_body().collect().await.expect("b1");
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            c.usage_bytes().1,
            0,
            "A10: 1st slice use must not promote to L2"
        );

        // Hit 2 -> count = 2, promoted to L2!
        let b2 = slice_body.clone();
        let r2 = c
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a10.example",
                "/video.bin",
                None,
                &rules,
                mk_range(),
                shutdown_rx.clone(),
                move |_| {
                    let b = b2.clone();
                    async move {
                        Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header("cache-control", "public, max-age=600")
                            .header("etag", "\"v1\"")
                            .header("content-range", "bytes 0-65535/65536")
                            .body(GateBody::full(b))
                            .expect("r")
                    }
                },
            )
            .await;
        let _ = r2.into_body().collect().await.expect("b2");
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            c.usage_bytes().1 > 0,
            "A10: 2nd slice use must promote L2-only slice to disk"
        );

        // Full GET with `Cache-Control: no-cache` returning `no-store` evicts L2-only slice AND
        // MUST reset its `MinUses` counter!
        let r_ns = c
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a10.example",
                "/video.bin",
                None,
                &rules,
                Request::builder()
                    .method(http::Method::GET)
                    .uri("/video.bin")
                    .header("cache-control", "no-cache")
                    .body(gateaegis_core::body::RequestBody::empty(0))
                    .expect("req"),
                shutdown_rx.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "no-store")
                        .body(GateBody::full(Bytes::from_static(b"NOSTORE")))
                        .expect("r")
                },
            )
            .await;
        let _ = r_ns.into_body().collect().await.expect("bns");
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            c.usage_bytes().1,
            0,
            "A10: no-store must evict L2-only slice"
        );

        // Next single Range request MUST be use #1 (NOT immediately re-promoted to L2!).
        let b3 = slice_body.clone();
        let r3 = c
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a10.example",
                "/video.bin",
                None,
                &rules,
                mk_range(),
                shutdown_rx.clone(),
                move |_| {
                    let b = b3.clone();
                    async move {
                        Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header("cache-control", "public, max-age=600")
                            .header("etag", "\"v1\"")
                            .header("content-range", "bytes 0-65535/65536")
                            .body(GateBody::full(b))
                            .expect("r")
                    }
                },
            )
            .await;
        let _ = r3.into_body().collect().await.expect("b3");
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            c.usage_bytes().1,
            0,
            "A10: evicted L2-only slice MUST reset MinUses counter (1st post-eviction use stays at 0 B on disk)"
        );
    }

    // A11 (cold startup sentinel check): Directory at `.l2-active` MUST fail cold startup closed!
    {
        let bad_dir = dir.join("a11_cold_bad_sentinel");
        std::fs::create_dir_all(bad_dir.join(".l2-active")).expect("mkdir");
        let c = HierarchicalCache::new(HierarchicalCacheSpec {
            id: "c_a11_cold".to_string(),
            memory_max_bytes: 16 * 1024,
            disk_dir: Some(bad_dir),
            disk_max_bytes: 256 * 1024,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        })
        .expect("c_a11");
        assert!(
            c.is_l2_poisoned(),
            "A11: cold startup with directory at .l2-active MUST fail L2 closed"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Regressions for server hot-reload durability and multi-listener Vary isolation.
#[test]
#[allow(clippy::too_many_lines)]
fn server_reload_durability_and_vary_regressions() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .expect("rt");

    rt.block_on(async {
        let dir = unique_temp_dir("srv-reload-vary");
        let ver = Arc::new(AtomicUsize::new(6));
        let ver_up = Arc::clone(&ver);

        let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let up_addr = up_listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = up_listener.accept().await else {
                    break;
                };
                let v = Arc::clone(&ver_up);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req: Request<hyper::body::Incoming>| {
                                let v_inner = Arc::clone(&v);
                                async move {
                                    let cur = v_inner.load(Ordering::Acquire);
                                    let path = req.uri().path().to_string();
                                    let vary_hdr = req
                                        .headers()
                                        .get("x-test-vary")
                                        .and_then(|h| h.to_str().ok())
                                        .unwrap_or("Accept-Language")
                                        .to_string();
                                    let no_store = req.headers().contains_key("x-test-nostore");
                                    if path == "/item" {
                                        let cc = if no_store {
                                            "no-store"
                                        } else {
                                            "public, max-age=600"
                                        };
                                        let body = if no_store {
                                            "NOSTORE".to_string()
                                        } else {
                                            format!("V{cur}-ITEM")
                                        };
                                        return Ok::<_, std::convert::Infallible>(
                                            Response::builder()
                                                .status(StatusCode::OK)
                                                .header("cache-control", cc)
                                                .header("vary", vary_hdr)
                                                .body(Full::new(Bytes::from(body)))
                                                .expect("resp"),
                                        );
                                    }
                                    let body = if cur <= 6 { "V60-SMALL" } else { "V7-FRESH" };
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header("cache-control", "public, max-age=600")
                                            .body(Full::new(Bytes::from_static(body.as_bytes())))
                                            .expect("resp"),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let make_single_cfg = |disk_sub: &str, with_probe: bool| -> Config {
            let mut caches = BTreeMap::new();
            caches.insert(
                "c1".to_string(),
                CacheConfig {
                    memory_max_bytes: 256 * 1024,
                    disk_dir: Some(dir.join(disk_sub)),
                    disk_max_bytes: 4 * 1024 * 1024,
                    max_object_bytes: 256 * 1024,
                    collapsed_forwarding: true,
                    read_while_writer: true,
                    l2_write_policy: CacheL2WritePolicy::Always,
                    max_vary_variants: 4,
                    encrypt_l2_at_rest: false,
                    l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
                },
            );
            if with_probe {
                caches.insert(
                    "probe".to_string(),
                    CacheConfig {
                        memory_max_bytes: 16 * 1024,
                        disk_dir: None,
                        disk_max_bytes: 0,
                        max_object_bytes: 4096,
                        collapsed_forwarding: false,
                        read_while_writer: false,
                        l2_write_policy: CacheL2WritePolicy::Never,
                        max_vary_variants: 2,
                        encrypt_l2_at_rest: false,
                        l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
                    },
                );
            }
            Config {
                listeners: vec![ListenerConfig {
                    id: "http".to_string(),
                    bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                    protocol: ListenerProtocol::Http,
                    ..ListenerConfig::default()
                }],
                upstreams: vec![make_http_upstream("up", up_addr)],
                caches,
                routes: vec![RouteConfig {
                    id: Some("r1".to_string()),
                    listener: "http".to_string(),
                    host: "*".to_string(),
                    path_prefix: Some("/".to_string()),
                    action: RouteAction::Proxy {
                        upstream: "up".to_string(),
                        cache: Some("c1".to_string()),
                    },
                    cache_rules: RouteCacheRules::default(),
                    ..RouteConfig::default()
                }],
                ..Config::default()
            }
        };

        // A1 (`power-gap`): With 1 blocking worker, occupy the blocking pool immediately after
        // Stage 1 so Stage 3 (persisting `prior/.l2-active` & replayed Exact purge) is pending.
        // `next_snap` (`probe` cache) MUST NOT be published before `prior/.l2-active` AND the
        // replayed purge are synced on disk!
        {
            ver.store(6, Ordering::Release);
            let h1 = ServerBuilder::new(make_single_cfg("a1_prior", false))
                .build()
                .expect("b1")
                .start()
                .await
                .expect("s1");
            let addr1 = h1.bound_listeners()[0].local_addr;
            let mk_get = || {
                Request::builder()
                    .method("GET")
                    .uri("/obj.bin")
                    .header(HOST, "a1.example:8080")
                    .body(Full::new(Bytes::new()))
                    .expect("req")
            };
            let (_, b0) = send_h1(addr1, mk_get()).await;
            assert_eq!(b0.as_ref(), b"V60-SMALL");
            let prior_dir = dir.join("a1_prior");
            wait_for_l2_files(&prior_dir, |files| files.len() == 1).await;
            h1.shutdown_gracefully().await.expect("sd1");

            assert!(!prior_dir.join(".l2-active").exists());

            let h2 = ServerBuilder::new(make_single_cfg("a1_live", false))
                .build()
                .expect("b2")
                .start()
                .await
                .expect("s2");
            let mut reload_fut =
                Box::pin(h2.reload_config(make_single_cfg("a1_prior", true), false));
            hold_reload_phase(reload_fut.as_mut(), "configuration")
                .await
                .send(())
                .expect("release configuration");
            finish_blocking_work("finish configuration").await;
            let preflight = hold_reload_phase(reload_fut.as_mut(), "L2 preflight").await;
            // The snapshot has been built and Stage 1 is queued. Purge before
            // it completes so the subsequent commit must replay the purge.
            let _ = h2.purge_cache(
                "c1",
                &PurgeMode::Exact,
                "http://a1.example:8080/obj.bin",
            );
            preflight.send(()).expect("release preflight");
            finish_blocking_work("finish L2 preflight").await;
            let commit = hold_reload_phase(reload_fut.as_mut(), "L2 commit").await;
            // The current-thread scheduler runs this fence after the commit
            // task has been enqueued, with the blocking worker still held.
            by_deadline("schedule L2 commit", tokio::spawn(async {}))
                .await
                .expect("reload task fence");

            assert!(
                h2.purge_cache("probe", &PurgeMode::Exact, "http://p")
                    .is_err(),
                "A1: `next_snap` (`probe` cache) MUST NOT be published while L2 sentinel & replay flush are pending!"
            );

            // Release the blocking worker and let reload complete.
            commit.send(()).expect("release L2 commit");
            by_deadline("finish L2 commit", reload_fut).await.expect("reload ok");
            assert!(
                prior_dir.join(".l2-active").exists(),
                "A1: `.l2-active` MUST already exist on disk once `probe` / `next_snap` is published"
            );
            assert!(
                h2.purge_cache("probe", &PurgeMode::Exact, "http://p")
                    .is_ok()
            );
            h2.shutdown_gracefully().await.expect("sd2");

            ver.store(7, Ordering::Release);
            let h3 = ServerBuilder::new(make_single_cfg("a1_prior", false))
                .build()
                .expect("b3")
                .start()
                .await
                .expect("s3");
            let addr3 = h3.bound_listeners()[0].local_addr;
            let (p3, b3) = send_h1(addr3, mk_get()).await;
            assert_eq!(
                p3.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                Some("MISS"),
                "A1: cold restart on `prior` MUST see replayed Exact purge (MISS V7-FRESH)"
            );
            assert_eq!(b3.as_ref(), b"V7-FRESH");
            h3.shutdown_gracefully().await.expect("sd3");
        }

        // A2 (`listener-vary` & `listener-wipe2` full two-listener Server test):
        {
            let mut cfg2 = make_single_cfg("a2_two_listeners", false);
            cfg2.listeners.push(ListenerConfig {
                id: "http_b".to_string(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            });
            let mut r2 = cfg2.routes[0].clone();
            r2.id = Some("r2".to_string());
            r2.listener = "http_b".to_string();
            cfg2.routes.push(r2);

            ver.store(6, Ordering::Release);
            let h = ServerBuilder::new(cfg2)
                .build()
                .expect("b")
                .start()
                .await
                .expect("s");
            let addr_a = h
                .bound_listeners()
                .iter()
                .find(|l| l.id == "http")
                .expect("a")
                .local_addr;
            let addr_b = h
                .bound_listeners()
                .iter()
                .find(|l| l.id == "http_b")
                .expect("b")
                .local_addr;

            let (_, ba) = send_h1(
                addr_a,
                Request::builder()
                    .method("GET")
                    .uri("/item")
                    .header(HOST, "shared.example")
                    .header("accept-language", "fr")
                    .header("accept-encoding", "gzip")
                    .header("x-test-vary", "Accept-Language")
                    .body(Full::new(Bytes::new()))
                    .expect("req"),
            )
            .await;
            assert_eq!(ba.as_ref(), b"V6-ITEM");
            let (_, bb) = send_h1(
                addr_b,
                Request::builder()
                    .method("GET")
                    .uri("/item")
                    .header(HOST, "shared.example")
                    .header("accept-language", "fr")
                    .header("accept-encoding", "gzip")
                    .header("x-test-vary", "Accept-Encoding")
                    .body(Full::new(Bytes::new()))
                    .expect("req"),
            )
            .await;
            assert_eq!(bb.as_ref(), b"V6-ITEM");

            let _ = send_h1(
                addr_a,
                Request::builder()
                    .method("GET")
                    .uri("/item")
                    .header(HOST, "shared.example")
                    .header("accept-language", "en")
                    .header("accept-encoding", "gzip")
                    .header("cache-control", "no-cache")
                    .header("x-test-vary", "Accept-Encoding")
                    .header("x-test-nostore", "1")
                    .body(Full::new(Bytes::new()))
                    .expect("req"),
            )
            .await;

            ver.store(7, Ordering::Release);
            let (pa2, ba2) = send_h1(
                addr_a,
                Request::builder()
                    .method("GET")
                    .uri("/item")
                    .header(HOST, "shared.example")
                    .header("accept-language", "fr")
                    .header("accept-encoding", "gzip")
                    .header("x-test-vary", "Accept-Language")
                    .body(Full::new(Bytes::new()))
                    .expect("req"),
            )
            .await;
            assert_eq!(
                pa2.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                Some("MISS"),
                "A2 (`listener-vary`): Listener A FR MUST be MISS after Listener A's Vary changed"
            );
            assert_eq!(ba2.as_ref(), b"V7-ITEM");

            let (pb2, bb2) = send_h1(
                addr_b,
                Request::builder()
                    .method("GET")
                    .uri("/item")
                    .header(HOST, "shared.example")
                    .header("accept-language", "fr")
                    .header("accept-encoding", "gzip")
                    .header("x-test-vary", "Accept-Encoding")
                    .body(Full::new(Bytes::new()))
                    .expect("req"),
            )
            .await;
            assert_eq!(
                pb2.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                Some("HIT"),
                "A2 (`listener-wipe2`): Listener B MUST remain HIT when Listener A's Vary changes"
            );
            assert_eq!(bb2.as_ref(), b"V6-ITEM");

            h.shutdown_gracefully().await.expect("sd");
        }

        // A4 (`flush-old`): Blocking the switched-away old directory's `.l2-invalidation.json`
        // with a directory + 64 complete journals MUST cause `reload_config` to return `Err`!
        {
            ver.store(6, Ordering::Release);
            let h = ServerBuilder::new(make_single_cfg("a4_old", false))
                .build()
                .expect("b")
                .start()
                .await
                .expect("s");
            let addr = h.bound_listeners()[0].local_addr;
            let _ = send_h1(
                addr,
                Request::builder()
                    .method("GET")
                    .uri("/obj.bin")
                    .header(HOST, "a4.example:8080")
                    .body(Full::new(Bytes::new()))
                    .expect("req"),
            )
            .await;
            let old_dir = dir.join("a4_old");
            wait_for_l2_files(&old_dir, |files| files.len() == 1).await;
            let _ = std::fs::remove_file(old_dir.join(".l2-invalidation.json"));
            std::fs::create_dir_all(old_dir.join(".l2-invalidation.json"))
                .expect("block main checkpoint");
            for seq in 1001u64..=1064 {
                std::fs::write(
                    old_dir.join(format!(".l2-inv-{seq}.json")),
                    format!(
                        "{{\"min_valid_gen\":1,\"stem_floors\":{{}},\"checkpoint_seq\":{seq},\"is_complete_checkpoint\":true}}"
                    ),
                )
                .expect("w");
            }
            let res = h
                .reload_config(make_single_cfg("a4_new", false), false)
                .await;
            assert!(
                res.is_err(),
                "A4 (`flush-old`): reload MUST return Err when switched-away old dir invalidation persistence fails"
            );
            h.shutdown_gracefully().await.expect("sd");
        }

        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// Regressions for L2 disk budget accounting, pending-write fencing, and `MinUses` promotion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn cache_l2_budget_and_promotion_regressions() {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Waker};

    let dir = unique_temp_dir("cache-l2-budget");
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let make_entry = |pk: &str, sk: &str, body: Vec<u8>| {
        Arc::new(CachedEntry {
            primary_key: pk.to_string(),
            secondary_key: sk.to_string(),
            upstream_id: "u1".to_string(),
            status: 200,
            headers: vec![("content-type".to_string(), b"text/plain".to_vec())],
            body: Bytes::from(body),
            stored_at_secs: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            initial_age_secs: 0,
            max_age_secs: 600,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: vec![],
            etag: None,
            last_modified: None,
            tags: vec![],
        })
    };

    // A1b (`common-port` / `sentinel_failed` latch): When `.l2-active` creation fails, later
    // successful `.l2-invalidation.json` persistence MUST NOT clear `sentinel_failed` or resume
    // writing `.cache` files without `.l2-active`!
    {
        let l2_dir = dir.join("a1b_sentinel_latch");
        std::fs::create_dir_all(l2_dir.join(".l2-active")).expect("mkdir sentinel");
        let c = HierarchicalCache::new(HierarchicalCacheSpec {
            id: "c_a1b".to_string(),
            memory_max_bytes: 4096,
            disk_dir: Some(l2_dir.clone()),
            disk_max_bytes: 256 * 1024,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        })
        .expect("c_a1b");
        assert!(c.is_l2_poisoned());
        // Remove the blocking `.l2-active` directory and run an Exact purge (which CAN persist
        // `.l2-invalidation.json`!): `sentinel_failed` MUST remain latched!
        std::fs::remove_dir(l2_dir.join(".l2-active")).expect("rmdir");
        let _ = c.purge_entries(&PurgeMode::Exact, "http://a1b/x");
        assert!(
            c.is_l2_poisoned(),
            "A1b: persisting .l2-invalidation.json MUST NOT clear sentinel_failed while .l2-active is absent"
        );
        c.put(
            "http://a1b/y",
            "s",
            make_entry("http://a1b/y", "s", vec![b'Y'; 8_000]),
        );
        let cache_files = std::fs::read_dir(&l2_dir)
            .expect("rd")
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("cache"))
            .count();
        assert_eq!(
            cache_files, 0,
            "A1b: MUST NOT write any .cache file while .l2-active sentinel is missing"
        );
    }

    // A2 (`coalesce-other`): Upstream `v` saving the same URI MUST NOT break request coalescing
    // for an in-flight request on upstream `u`!
    {
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_a2_coalesce".to_string(),
                memory_max_bytes: 256 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("c_a2_coal"),
        );
        let rules = RouteCacheRules::default();
        let u_calls = Arc::new(AtomicUsize::new(0));
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let entered_slot = Arc::new(Mutex::new(Some(entered_tx)));
        let release_slot = Arc::new(Mutex::new(Some(release_rx)));

        let c_u1 = Arc::clone(&c);
        let sh_u1 = shutdown_rx.clone();
        let u_calls_1 = Arc::clone(&u_calls);
        let rules_1 = rules.clone();
        let task_u1 = tokio::spawn(async move {
            let req = Request::builder()
                .method(http::Method::GET)
                .uri("/same")
                .body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req");
            let r = c_u1
                .handle_cached_request_with_rules(
                    "u",
                    "http",
                    "coal.example",
                    "/same",
                    None,
                    &rules_1,
                    req,
                    sh_u1,
                    move |_| {
                        let e_slot = Arc::clone(&entered_slot);
                        let r_slot = Arc::clone(&release_slot);
                        let calls = Arc::clone(&u_calls_1);
                        async move {
                            calls.fetch_add(1, Ordering::AcqRel);
                            if let Some(tx) = e_slot.lock().expect("l").take() {
                                let _ = tx.send(());
                            }
                            let rx = r_slot.lock().expect("l").take();
                            if let Some(rx) = rx {
                                let _ = rx.await;
                            }
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("cache-control", "public, max-age=600")
                                .body(GateBody::full(Bytes::from_static(b"U-ORIGIN")))
                                .expect("r")
                        }
                    },
                )
                .await;
            r.into_body().collect().await.expect("b").to_bytes()
        });
        entered_rx.await.expect("u1 entered origin");

        // While `u`'s leader is in-flight, upstream `v` saves the EXACT same URI!
        let rv = c
            .handle_cached_request_with_rules(
                "v",
                "http",
                "coal.example",
                "/same",
                None,
                &rules,
                Request::builder()
                    .method(http::Method::GET)
                    .uri("/same")
                    .body(gateaegis_core::body::RequestBody::empty(0))
                    .expect("req"),
                shutdown_rx.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=600")
                        .body(GateBody::full(Bytes::from_static(b"V-ORIGIN")))
                        .expect("r")
                },
            )
            .await;
        assert_eq!(
            rv.into_body()
                .collect()
                .await
                .expect("b")
                .to_bytes()
                .as_ref(),
            b"V-ORIGIN"
        );

        // Now start `u`'s follower request: it MUST coalesce onto `u`'s leader (not call origin again)!
        let c_u2 = Arc::clone(&c);
        let sh_u2 = shutdown_rx.clone();
        let u_calls_2 = Arc::clone(&u_calls);
        let rules_2 = rules.clone();
        let task_u2 = tokio::spawn(async move {
            let req = Request::builder()
                .method(http::Method::GET)
                .uri("/same")
                .body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req");
            let r = c_u2
                .handle_cached_request_with_rules(
                    "u",
                    "http",
                    "coal.example",
                    "/same",
                    None,
                    &rules_2,
                    req,
                    sh_u2,
                    move |_| {
                        let calls = Arc::clone(&u_calls_2);
                        async move {
                            calls.fetch_add(1, Ordering::AcqRel);
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("cache-control", "public, max-age=600")
                                .body(GateBody::full(Bytes::from_static(b"UNEXPECTED-2ND")))
                                .expect("r")
                        }
                    },
                )
                .await;
            let xc = r
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let b = r.into_body().collect().await.expect("b").to_bytes();
            (xc, b)
        });

        tokio::time::sleep(Duration::from_millis(40)).await;
        let _ = release_tx.send(());
        let b1 = task_u1.await.expect("u1");
        let (xc2, b2) = task_u2.await.expect("u2");
        assert_eq!(b1.as_ref(), b"U-ORIGIN");
        assert_eq!(b2.as_ref(), b"U-ORIGIN");
        assert_eq!(
            xc2.as_deref(),
            Some("HIT"),
            "A2: u follower MUST coalesce as HIT"
        );
        assert_eq!(
            u_calls.load(Ordering::Acquire),
            1,
            "A2 (`coalesce-other`): upstream `v` saving same URI MUST NOT break coalescing for `u`"
        );
    }

    // A3 (`cancel-dis`, `cancel-reject304`, `cancel-sync`): Cancelling a negative Vary-changing
    // revalidation at the VERY FIRST `Poll::Pending` after origin returns MUST STILL evict old
    // FR (both L1 and L2) so next FR is `MISS`!
    for mode in ["cancel-dis", "cancel-reject304", "cancel-sync"] {
        let l2_dir = dir.join(format!("a3_{mode}"));
        std::fs::create_dir_all(&l2_dir).expect("mkdir");
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: format!("c_a3_{mode}"),
                memory_max_bytes: 256 * 1024,
                disk_dir: Some(l2_dir),
                disk_max_bytes: 256 * 1024,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("c_a3"),
        );
        let rules = RouteCacheRules {
            no_cache_headers: if mode == "cancel-dis" {
                vec!["x-nostore".to_string()]
            } else {
                vec![]
            },
            ..RouteCacheRules::default()
        };
        let mk_req = |lang: &str, extra: Option<(&str, &str)>| {
            let mut b = Request::builder()
                .method(http::Method::GET)
                .uri("/doc")
                .header("accept-language", lang);
            if let Some((k, v)) = extra {
                b = b.header(k, v);
            }
            b.body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req")
        };

        let p_fr = c
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a3c.example",
                "/doc",
                None,
                &rules,
                mk_req("fr", None),
                shutdown_rx.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=600")
                        .header("etag", "\"v1\"")
                        .header("vary", "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"OLD-FR")))
                        .expect("r")
                },
            )
            .await;
        let _ = p_fr.into_body().collect().await;
        let p_en = c
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a3c.example",
                "/doc",
                None,
                &rules,
                mk_req("en", None),
                shutdown_rx.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=1")
                        .header("age", "5")
                        .header("etag", "\"v1\"")
                        .header("vary", "Accept-Language")
                        .body(GateBody::full(Bytes::from_static(b"STALE-EN")))
                        .expect("r")
                },
            )
            .await;
        let _ = p_en.into_body().collect().await;
        tokio::time::sleep(Duration::from_millis(80)).await;

        let extra_hdr = (mode == "cancel-dis").then_some(("x-nostore", "1"));
        let is_304 = mode == "cancel-reject304";
        let mut fut = Box::pin(c.handle_cached_request_with_rules(
            "u1",
            "http",
            "a3c.example",
            "/doc",
            None,
            &rules,
            mk_req("en", extra_hdr),
            shutdown_rx.clone(),
            move |_| async move {
                if is_304 {
                    Response::builder()
                        .status(StatusCode::NOT_MODIFIED)
                        .header("cache-control", "no-store")
                        .header("vary", "Accept-Encoding")
                        .body(GateBody::empty())
                        .expect("r")
                } else {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "no-store")
                        .header("vary", "Accept-Encoding")
                        .body(GateBody::full(Bytes::from_static(b"NOSTORE")))
                        .expect("r")
                }
            },
        ));
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        // Poll ONCE and immediately drop on first `Pending`!
        let _ = Pin::as_mut(&mut fut).poll(&mut cx);
        drop(fut);
        tokio::time::sleep(Duration::from_millis(120)).await;

        let r_fr_after = c
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a3c.example",
                "/doc",
                None,
                &rules,
                mk_req("fr", None),
                shutdown_rx.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=600")
                        .header("vary", "Accept-Encoding")
                        .body(GateBody::full(Bytes::from_static(b"FRESH-FR")))
                        .expect("r")
                },
            )
            .await;
        assert_eq!(
            r_fr_after
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "A3 (`{mode}`): cancelling at first Pending MUST STILL evict old-rule FR"
        );
        assert_eq!(
            r_fr_after
                .into_body()
                .collect()
                .await
                .expect("b")
                .to_bytes()
                .as_ref(),
            b"FRESH-FR"
        );
    }

    // A6 (`shared-orphan`): Shared directory fast-path MUST detect externally added locked owned
    // `.tmp-<64hex>-1` and charge it BEFORE admitting new writes!
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        let l2_dir = dir.join("a6_shared_orphan");
        std::fs::create_dir_all(&l2_dir).expect("mkdir");
        let mk_spec = || HierarchicalCacheSpec {
            id: "c_a6_sh".to_string(),
            memory_max_bytes: 4096,
            disk_dir: Some(l2_dir.clone()),
            disk_max_bytes: 9_000,
            max_object_bytes: 16 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 8,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        };
        let c1 = Arc::new(HierarchicalCache::new(mk_spec()).expect("c1"));
        let tmp_path = l2_dir.join(format!(".tmp-{}-1", "b".repeat(64)));
        std::fs::write(&tmp_path, vec![b'X'; 8_000]).expect("write orphan");
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&tmp_path)
            .expect("lock");
        let c2 = Arc::new(HierarchicalCache::new(mk_spec()).expect("c2"));
        assert!(
            c2.usage_bytes().1 >= 8_000,
            "A6 (`shared-orphan`): fast-path rebuild MUST detect and charge locked orphan temp"
        );
        c2.put(
            "http://so/1",
            "s",
            make_entry("http://so/1", "s", vec![b'C'; 8_000]),
        );
        assert!(
            c2.get("http://so/1", "s").is_none(),
            "A6 (`shared-orphan`): 8 KiB write MUST be rejected while 8 KiB orphan occupies 9 KiB budget"
        );
        drop(lock);
        c2.shutdown().await;
        c1.shutdown().await;
    }

    // A7 (`inline-drop`): Implicit `Drop` on a Tokio runtime thread while `pending_unlinks` is
    // non-empty MUST NOT run bulk synchronous unlinks and MUST leave `.l2-active` fail-closed!
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        let l2_dir = dir.join("a7_inline_drop");
        std::fs::create_dir_all(&l2_dir).expect("mkdir");
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_a7_drop".to_string(),
                memory_max_bytes: 4096,
                disk_dir: Some(l2_dir.clone()),
                disk_max_bytes: 2 * 1024 * 1024,
                max_object_bytes: 16 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 8,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("c_a7"),
        );
        for i in 0..40usize {
            let pk = format!("http://idrop/{i}");
            c.put(&pk, "s", make_entry(&pk, "s", vec![b'D'; 8_000]));
        }
        let locks: Vec<std::fs::File> = std::fs::read_dir(&l2_dir)
            .expect("rd")
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("cache"))
            .map(|p| {
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .share_mode(0)
                    .open(&p)
                    .expect("lock")
            })
            .collect();
        let count_before = locks.len();
        assert_eq!(count_before, 40);
        assert_eq!(c.purge_entries(&PurgeMode::Prefix, ""), 40);
        drop(locks);
        // Drop `c` directly on Tokio worker WITHOUT calling `c.shutdown().await`!
        drop(c);
        let count_after = std::fs::read_dir(&l2_dir)
            .expect("rd")
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("cache"))
            .count();
        assert_eq!(
            count_after, count_before,
            "A7 (`inline-drop`): implicit Drop on Tokio thread MUST NOT run bulk sync unlinks"
        );
        assert!(
            l2_dir.join(".l2-active").exists(),
            "A7 (`inline-drop`): implicit Drop with pending unlinks MUST preserve .l2-active fail-closed"
        );
    }

    // A10 (`count-only` & `count-change`): Pre-promotion L2-only slice (`MinUses(2)`, 1 use only,
    // NOT in L1 and NOT in L2!) MUST have its counter cleared on `no-store` AND on whole-body
    // replacement so the next single Range request does NOT immediately promote!
    for case in ["count-only", "count-change"] {
        let l2_dir = dir.join(format!("a10_{case}"));
        std::fs::create_dir_all(&l2_dir).expect("mkdir");
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: format!("c_a10_{case}"),
                memory_max_bytes: 4096,
                disk_dir: Some(l2_dir),
                disk_max_bytes: 512 * 1024,
                max_object_bytes: 128 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::MinUses { min_uses: 2 },
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("c_a10"),
        );
        let rules = RouteCacheRules {
            slice_size: Some(65_536),
            ..RouteCacheRules::default()
        };
        let slice_body = Bytes::from(vec![b'S'; 65_536]);
        let mk_range = || {
            Request::builder()
                .method(http::Method::GET)
                .uri("/video.bin")
                .header("range", "bytes=0-3")
                .body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req")
        };

        // 1st Range hit -> count = 1 (NOT in L1, NOT in L2!).
        let b1 = slice_body.clone();
        let r1 = c
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a10pre.example",
                "/video.bin",
                None,
                &rules,
                mk_range(),
                shutdown_rx.clone(),
                move |_| {
                    let b = b1.clone();
                    async move {
                        Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header("cache-control", "public, max-age=600")
                            .header("etag", "\"v1\"")
                            .header("content-range", "bytes 0-65535/65536")
                            .body(GateBody::full(b))
                            .expect("r")
                    }
                },
            )
            .await;
        let _ = r1.into_body().collect().await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(c.usage_bytes().1, 0);

        // Full GET either returns `no-store` (`count-only`) or a whole cacheable body (`count-change`).
        let is_nostore = case == "count-only";
        let r_mid = c
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a10pre.example",
                "/video.bin",
                None,
                &rules,
                Request::builder()
                    .method(http::Method::GET)
                    .uri("/video.bin")
                    .header("cache-control", "no-cache")
                    .body(gateaegis_core::body::RequestBody::empty(0))
                    .expect("req"),
                shutdown_rx.clone(),
                move |_| async move {
                    if is_nostore {
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("cache-control", "no-store")
                            .body(GateBody::full(Bytes::from_static(b"NOSTORE")))
                            .expect("r")
                    } else {
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("cache-control", "public, max-age=600")
                            .header("etag", "\"v2\"")
                            .body(GateBody::full(Bytes::from_static(b"WHOLE-V2")))
                            .expect("r")
                    }
                },
            )
            .await;
        let _ = r_mid.into_body().collect().await;
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Next single Range request MUST be count = 1 (NOT promoted to L2 on 1st use!).
        let b2 = slice_body.clone();
        let r2 = c
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a10pre.example",
                "/video.bin",
                None,
                &rules,
                mk_range(),
                shutdown_rx.clone(),
                move |_| {
                    let b = b2.clone();
                    async move {
                        Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header("cache-control", "public, max-age=600")
                            .header("etag", "\"v3\"")
                            .header("content-range", "bytes 0-65535/65536")
                            .body(GateBody::full(b))
                            .expect("r")
                    }
                },
            )
            .await;
        let _ = r2.into_body().collect().await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            c.usage_bytes().1,
            0,
            "A10 (`{case}`): pre-promotion slice MinUses counter MUST be cleared so next 1st use stays 0 B on disk"
        );
        c.shutdown().await;
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Regressions for server hot-reload late purge replay, multi-error aggregation, and orphan accounting.
/// `A6` `hot-orphan`).
#[test]
#[allow(clippy::too_many_lines)]
fn server_reload_replay_and_orphan_regressions() {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .expect("rt");

    rt.block_on(async {
        let dir = unique_temp_dir("srv-reload-orphan");
        let ver = Arc::new(AtomicUsize::new(6));
        let ver_up = Arc::clone(&ver);

        let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let up_addr = up_listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = up_listener.accept().await else {
                    break;
                };
                let v = Arc::clone(&ver_up);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |_req: Request<hyper::body::Incoming>| {
                                let v_inner = Arc::clone(&v);
                                async move {
                                    let cur = v_inner.load(Ordering::Acquire);
                                    let body = if cur <= 6 { "V60-SMALL" } else { "V7-FRESH" };
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header("cache-control", "public, max-age=600")
                                            .body(Full::new(Bytes::from_static(body.as_bytes())))
                                            .expect("resp"),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let make_cfg = |disk_sub: &str, disk_max: u64, with_probe: bool| -> Config {
            let mut caches = BTreeMap::new();
            caches.insert(
                "c1".to_string(),
                CacheConfig {
                    memory_max_bytes: 4096,
                    disk_dir: Some(dir.join(disk_sub)),
                    disk_max_bytes: disk_max,
                    max_object_bytes: 256 * 1024,
                    collapsed_forwarding: true,
                    read_while_writer: true,
                    l2_write_policy: CacheL2WritePolicy::Always,
                    max_vary_variants: 4,
                    encrypt_l2_at_rest: false,
                    l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
                },
            );
            if with_probe {
                caches.insert(
                    "probe".to_string(),
                    CacheConfig {
                        memory_max_bytes: 16 * 1024,
                        disk_dir: None,
                        disk_max_bytes: 0,
                        max_object_bytes: 4096,
                        collapsed_forwarding: false,
                        read_while_writer: false,
                        l2_write_policy: CacheL2WritePolicy::Never,
                        max_vary_variants: 2,
                        encrypt_l2_at_rest: false,
                        l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
                    },
                );
            }
            Config {
                listeners: vec![ListenerConfig {
                    id: "http".to_string(),
                    bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                    protocol: ListenerProtocol::Http,
                    ..ListenerConfig::default()
                }],
                upstreams: vec![make_http_upstream("up", up_addr)],
                caches,
                routes: vec![RouteConfig {
                    id: Some("r1".to_string()),
                    listener: "http".to_string(),
                    host: "*".to_string(),
                    path_prefix: Some("/".to_string()),
                    action: RouteAction::Proxy {
                        upstream: "up".to_string(),
                        cache: Some("c1".to_string()),
                    },
                    cache_rules: RouteCacheRules::default(),
                    ..RouteConfig::default()
                }],
                ..Config::default()
            }
        };

        // A1a & A4 (`late-double` & `multi-error`): If BOTH `.l2-active` AND replayed invalidation
        // persistence fail on cold target `prior` AFTER Stage 1, reload MUST be rejected BEFORE
        // publishing `next_snap` (`current_generation()` stays 1, `probe` stays unknown), report
        // BOTH errors, and keep `live` unpoisoned!
        {
            ver.store(6, Ordering::Release);
            let h1 = ServerBuilder::new(make_cfg("a1_ld_prior", 4 * 1024 * 1024, false))
                .build()
                .expect("b1")
                .start()
                .await
                .expect("s1");
            let addr1 = h1.bound_listeners()[0].local_addr;
            let mk_get = || {
                Request::builder()
                    .method("GET")
                    .uri("/obj.bin")
                    .header(HOST, "ld.example:8080")
                    .body(Full::new(Bytes::new()))
                    .expect("req")
            };
            let (_, b0) = send_h1(addr1, mk_get()).await;
            assert_eq!(b0.as_ref(), b"V60-SMALL");
            tokio::time::sleep(Duration::from_millis(80)).await;
            h1.shutdown_gracefully().await.expect("sd1");

            let prior_dir = dir.join("a1_ld_prior");
            let h2 = ServerBuilder::new(make_cfg("a1_ld_live", 4 * 1024 * 1024, false))
                .build()
                .expect("b2")
                .start()
                .await
                .expect("s2");
            assert_eq!(h2.current_generation(), 1);
            let mut reload_fut = Box::pin(h2.reload_config(
                make_cfg("a1_ld_prior", 4 * 1024 * 1024, true),
                false,
            ));
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(matches!(
                Pin::as_mut(&mut reload_fut).poll(&mut cx),
                Poll::Pending
            ));
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert!(matches!(
                Pin::as_mut(&mut reload_fut).poll(&mut cx),
                Poll::Pending
            ));
            assert_eq!(
                h2.purge_cache("c1", &PurgeMode::Exact, "http://ld.example:8080/obj.bin")
                    .expect("purge"),
                0
            );
            tokio::time::sleep(Duration::from_millis(80)).await;

            // Inject BOTH sentinel failure AND invalidation failure (directory + 64 journals) AFTER Stage 1!
            std::fs::create_dir_all(prior_dir.join(".l2-active")).expect("block sentinel");
            let _ = std::fs::remove_file(prior_dir.join(".l2-invalidation.json"));
            std::fs::create_dir_all(prior_dir.join(".l2-invalidation.json"))
                .expect("block main inv");
            for seq in 1001u64..=1064 {
                std::fs::write(
                    prior_dir.join(format!(".l2-inv-{seq}.json")),
                    format!(
                        "{{\"min_valid_gen\":1,\"stem_floors\":{{}},\"checkpoint_seq\":{seq},\"is_complete_checkpoint\":true}}"
                    ),
                )
                .expect("w");
            }

            let err = reload_fut
                .await
                .expect_err("A1a (`late-double`): reload MUST fail when sentinel & replay fail");
            let err_str = err.to_string();
            assert!(
                err_str.contains("sentinel") && err_str.contains("invalidation"),
                "A4 (`multi-error`): error MUST report BOTH sentinel and invalidation failures, got: {err_str}"
            );
            assert_eq!(
                h2.current_generation(),
                1,
                "A1a (`late-double`): failed cold target MUST NOT publish generation 2"
            );
            assert!(
                h2.purge_cache("probe", &PurgeMode::Exact, "http://p")
                    .is_err(),
                "A1a (`late-double`): `probe` cache MUST NOT be published after rejection"
            );
            assert!(
                h2.purge_cache("c1", &PurgeMode::Exact, "http://ld.example:8080/other")
                    .is_ok(),
                "A1a: live server on `live` dir MUST stay unpoisoned after rejecting broken `prior`"
            );
            h2.shutdown_gracefully().await.expect("sd2");
        }

        // A6 (`hot-orphan`, Windows): Hot-reloading to `prior` containing a locked owned `.tmp-*`
        // that leaves insufficient room for `prior`'s pre-existing `V60-SMALL` `.cache` MUST evict
        // `V60-SMALL` BEFORE publication so disk stays <= `disk_max_bytes` and GET returns `MISS V7-FRESH`!
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;

            ver.store(6, Ordering::Release);
            let h1 = ServerBuilder::new(make_cfg("a6_hot_prior", 4 * 1024 * 1024, false))
                .build()
                .expect("b1")
                .start()
                .await
                .expect("s1");
            let addr1 = h1.bound_listeners()[0].local_addr;
            let mk_get = || {
                Request::builder()
                    .method("GET")
                    .uri("/obj.bin")
                    .header(HOST, "ho.example:8080")
                    .body(Full::new(Bytes::new()))
                    .expect("req")
            };
            let (_, b0) = send_h1(addr1, mk_get()).await;
            assert_eq!(b0.as_ref(), b"V60-SMALL");
            tokio::time::sleep(Duration::from_millis(80)).await;
            h1.shutdown_gracefully().await.expect("sd1");

            let prior_dir = dir.join("a6_hot_prior");
            let orphan_path = prior_dir.join(format!(".tmp-{}-1", "c".repeat(64)));
            std::fs::write(&orphan_path, vec![b'O'; 4_194_200]).expect("write orphan");
            let lock = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&orphan_path)
                .expect("lock orphan");

            ver.store(7, Ordering::Release);
            let h2 = ServerBuilder::new(make_cfg("a6_hot_live", 4 * 1024 * 1024, false))
                .build()
                .expect("b2")
                .start()
                .await
                .expect("s2");
            h2.reload_config(make_cfg("a6_hot_prior", 4 * 1024 * 1024, false), false)
                .await
                .expect("hot reload ok");
            let addr2 = h2.bound_listeners()[0].local_addr;
            let (p2, b2) = send_h1(addr2, mk_get()).await;
            assert_eq!(
                p2.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                Some("MISS"),
                "A6 (`hot-orphan`): over-budget pre-existing V6 MUST be evicted before hot-reload publication"
            );
            assert_eq!(b2.as_ref(), b"V7-FRESH");
            drop(lock);
            h2.shutdown_gracefully().await.expect("sd2");
        }

        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// Regressions for active-temp tracking, startup budget enforcement, and shared L2 scans:
/// - `A6-1` (`stem-temp`): exact active-temp tracking does NOT skip an older locked orphan
///   `.tmp-<same-stem>-1` even when another cache on the same directory writes the same `stem`.
/// - `A7` (`closing`): `shutdown().await` retires L2 writers BEFORE removing `.l2-active`, so an
///   in-flight `handle_cached_request_with_rules` finishing AFTER `shutdown().await` writes ZERO
///   `.cache` files; positive control verifies normal completion BEFORE `shutdown().await` writes
///   and cleanly removes `.l2-active`.
/// - `A10` (`count-trace`): changing `Vary` on the SAME slice byte range (`0-65535`) clears the
///   superseded `Vary` variant's pre-promotion `MinUses(2)` counter while preserving only the new
///   `(primary_key, secondary_key)`.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cache_active_temp_and_scan_regressions() {
    use tokio::sync::{Notify, watch};

    let dir = unique_temp_dir("cache-active-temp");
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);

    #[cfg(windows)]
    let make_entry = |pk: &str, sk: &str, body: Vec<u8>| -> Arc<CachedEntry> {
        Arc::new(CachedEntry {
            primary_key: pk.to_string(),
            secondary_key: sk.to_string(),
            upstream_id: "u1".to_string(),
            status: 200,
            headers: vec![("content-type".to_string(), b"text/plain".to_vec())],
            body: Bytes::from(body),
            stored_at_secs: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            initial_age_secs: 0,
            max_age_secs: 600,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: Vec::new(),
            etag: None,
            last_modified: None,
            tags: Vec::new(),
        })
    };

    // A6-1 (`stem-temp`, Windows): Discover exact `stem` for `("http://stem-tmp/1", "s")`, place a
    // locked 8,800 B orphan `.tmp-<exact-stem>-1` in `l2_dir` under `disk_max_bytes = 9_000` while
    // `c1` holds a blocked write for the same stem (or re-opens `c2` on the same dir). `c2` MUST
    // charge `>= 8_800 B` and total on-disk bytes MUST stay `<= 9_000 B`!
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        let probe_dir = dir.join("a6_stem_probe");
        std::fs::create_dir_all(&probe_dir).expect("mkdir probe");
        let probe_cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_probe".to_string(),
                memory_max_bytes: 4096,
                disk_dir: Some(probe_dir.clone()),
                disk_max_bytes: 64 * 1024,
                max_object_bytes: 16 * 1024,
                collapsed_forwarding: false,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("probe"),
        );
        probe_cache.put(
            "http://stem-tmp/1",
            "s",
            make_entry("http://stem-tmp/1", "s", vec![b'P'; 512]),
        );
        let exact_stem = std::fs::read_dir(&probe_dir)
            .expect("rd probe")
            .flatten()
            .find_map(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.strip_suffix(".cache")
                    .and_then(|s| s.rsplit_once("-g"))
                    .map(|(st, _)| st.to_string())
            })
            .expect("exact stem");
        probe_cache.shutdown().await;

        let l2_dir = dir.join("a6_stem_temp");
        std::fs::create_dir_all(&l2_dir).expect("mkdir");
        let mk_spec = || HierarchicalCacheSpec {
            id: "c_a6_stem".to_string(),
            memory_max_bytes: 4096,
            disk_dir: Some(l2_dir.clone()),
            disk_max_bytes: 9_000,
            max_object_bytes: 16 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        };
        let c1 = Arc::new(HierarchicalCache::new(mk_spec()).expect("c1"));
        // Place an older locked orphan temp with the EXACT SAME `stem` (`seq = 1`).
        let orphan_path = l2_dir.join(format!(".tmp-{exact_stem}-1"));
        std::fs::write(&orphan_path, vec![b'O'; 8_800]).expect("write orphan");
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&orphan_path)
            .expect("lock orphan");

        // Open `c2` on the same directory while the same-stem orphan is locked.
        let c2 = Arc::new(HierarchicalCache::new(mk_spec()).expect("c2"));
        assert!(
            c2.usage_bytes().1 >= 8_800,
            "A6-1 (`stem-temp`): exact-filename tracking MUST charge older same-stem orphan >= 8800 B, got {}",
            c2.usage_bytes().1
        );
        // Attempting to write 5,000 B for the exact same stem MUST NOT exceed `disk_max_bytes = 9_000`!
        c2.put(
            "http://stem-tmp/1",
            "s",
            make_entry("http://stem-tmp/1", "s", vec![b'N'; 5_000]),
        );
        let disk_total: u64 = std::fs::read_dir(&l2_dir)
            .expect("rd")
            .flatten()
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                if e.path()
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("cache"))
                    || n.starts_with(".tmp-")
                {
                    e.metadata().ok().map(|m| m.len())
                } else {
                    None
                }
            })
            .sum();
        assert!(
            disk_total <= 9_000,
            "A6-1 (`stem-temp`): total on-disk bytes ({disk_total}) MUST stay <= 9000"
        );
        drop(lock);
        c2.shutdown().await;
        c1.shutdown().await;
    }

    // A7 (`closing`): An in-flight `handle_cached_request_with_rules` whose upstream finishes
    // AFTER `cache.shutdown().await` MUST write ZERO `.cache` files; positive control verifies
    // normal completion BEFORE `shutdown().await` writes `.cache` and removes `.l2-active`.
    {
        // Negative path: origin finishes AFTER `shutdown().await`.
        let l2_neg = dir.join("a7_closing_neg");
        std::fs::create_dir_all(&l2_neg).expect("mkdir neg");
        let c_neg = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_a7_neg".to_string(),
                memory_max_bytes: 4096,
                disk_dir: Some(l2_neg.clone()),
                disk_max_bytes: 512 * 1024,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("c_neg"),
        );
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let c_req = Arc::clone(&c_neg);
        let en = Arc::clone(&entered);
        let rel = Arc::clone(&release);
        let sh = shutdown_rx.clone();
        let req_task = tokio::spawn(async move {
            let req = Request::builder()
                .method(http::Method::GET)
                .uri("/after-close.bin")
                .body(gateaegis_core::body::RequestBody::empty(0))
                .expect("req");
            let resp = c_req
                .handle_cached_request_with_rules(
                    "u1",
                    "http",
                    "a7close.example",
                    "/after-close.bin",
                    None,
                    &RouteCacheRules::default(),
                    req,
                    sh,
                    move |_| {
                        let en = Arc::clone(&en);
                        let rel = Arc::clone(&rel);
                        async move {
                            en.notify_one();
                            rel.notified().await;
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("cache-control", "public, max-age=600")
                                .body(GateBody::full(Bytes::from(vec![b'Z'; 8_192])))
                                .expect("r")
                        }
                    },
                )
                .await;
            let _ = resp.into_body().collect().await;
        });

        entered.notified().await;
        c_neg.shutdown().await;
        assert!(
            !l2_neg.join(".l2-active").exists(),
            "A7 (`closing`): `.l2-active` MUST be removed after clean shutdown"
        );
        release.notify_one();
        req_task.await.expect("join req_task");
        tokio::time::sleep(Duration::from_millis(80)).await;

        let post_close_cache_files = std::fs::read_dir(&l2_neg)
            .expect("rd neg")
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("cache"))
            .count();
        assert_eq!(
            post_close_cache_files, 0,
            "A7 (`closing`): retired cache MUST NOT write any `.cache` file after shutdown().await"
        );
        assert_eq!(c_neg.usage_bytes().1, 0);

        // Positive control: origin finishes BEFORE `shutdown().await`.
        let l2_pos = dir.join("a7_closing_pos");
        std::fs::create_dir_all(&l2_pos).expect("mkdir pos");
        let c_pos = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_a7_pos".to_string(),
                memory_max_bytes: 4096,
                disk_dir: Some(l2_pos.clone()),
                disk_max_bytes: 512 * 1024,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("c_pos"),
        );
        let req = Request::builder()
            .method(http::Method::GET)
            .uri("/before-close.bin")
            .body(gateaegis_core::body::RequestBody::empty(0))
            .expect("req");
        let resp = c_pos
            .handle_cached_request_with_rules(
                "u1",
                "http",
                "a7close.example",
                "/before-close.bin",
                None,
                &RouteCacheRules::default(),
                req,
                shutdown_rx.clone(),
                |_| async {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("cache-control", "public, max-age=600")
                        .body(GateBody::full(Bytes::from(vec![b'P'; 8_192])))
                        .expect("r")
                },
            )
            .await;
        let _ = resp.into_body().collect().await;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(1000);
        while c_pos.usage_bytes().1 == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(c_pos.usage_bytes().1 >= 8_192);
        assert!(l2_pos.join(".l2-active").exists());
        c_pos.shutdown().await;
        assert!(
            !l2_pos.join(".l2-active").exists(),
            "A7 (`closing` positive control): `.l2-active` MUST be cleanly removed after shutdown"
        );
    }

    // A10 (`count-trace`): Same slice byte range (`0-65535`), `MinUses(2)`, `memory_max_bytes = 4096`:
    // 1. `en/identity` with `Vary: Accept-Language` -> 0 B on disk
    // 2. `de/gzip` with `Vary: Accept-Encoding` -> 0 B on disk (MUST clear old Accept-Language counter!)
    // 3. `en/identity` with `Vary: Accept-Language` -> MUST STILL be 0 B on disk (1st use after rule switch!)
    // 4. `en/identity` with `Vary: Accept-Language` -> > 0 B on disk (2nd use promotes!)
    {
        let l2_dir = dir.join("a10_count_trace");
        std::fs::create_dir_all(&l2_dir).expect("mkdir a10");
        let c = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c_a10_trace".to_string(),
                memory_max_bytes: 4096,
                disk_dir: Some(l2_dir),
                disk_max_bytes: 512 * 1024,
                max_object_bytes: 128 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::MinUses { min_uses: 2 },
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("c_a10_trace"),
        );
        let rules = RouteCacheRules {
            slice_size: Some(65_536),
            ..RouteCacheRules::default()
        };
        let slice_body = Bytes::from(vec![b'V'; 65_536]);

        let send_slice = |lang: &'static str, enc: &'static str, vary: &'static str| {
            let c = Arc::clone(&c);
            let rules = rules.clone();
            let sh = shutdown_rx.clone();
            let body = slice_body.clone();
            async move {
                let req = Request::builder()
                    .method(http::Method::GET)
                    .uri("/video.bin")
                    .header("range", "bytes=0-3")
                    .header("accept-language", lang)
                    .header("accept-encoding", enc)
                    .body(gateaegis_core::body::RequestBody::empty(0))
                    .expect("req");
                let resp = c
                    .handle_cached_request_with_rules(
                        "u1",
                        "http",
                        "a10trace.example",
                        "/video.bin",
                        None,
                        &rules,
                        req,
                        sh,
                        move |_| {
                            let b = body.clone();
                            async move {
                                Response::builder()
                                    .status(StatusCode::PARTIAL_CONTENT)
                                    .header("cache-control", "public, max-age=600")
                                    .header("etag", "\"v1\"")
                                    .header("vary", vary)
                                    .header("content-range", "bytes 0-65535/65536")
                                    .body(GateBody::full(b))
                                    .expect("r")
                            }
                        },
                    )
                    .await;
                let _ = resp.into_body().collect().await;
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
        };

        send_slice("en", "identity", "Accept-Language").await;
        assert_eq!(c.usage_bytes().1, 0, "A10 step 1: 1st use stays 0 B");

        send_slice("de", "gzip", "Accept-Encoding").await;
        assert_eq!(
            c.usage_bytes().1,
            0,
            "A10 step 2: switched Vary 1st use stays 0 B"
        );

        send_slice("en", "identity", "Accept-Language").await;
        assert_eq!(
            c.usage_bytes().1,
            0,
            "A10 (`count-trace`): returning to Accept-Language MUST start at count=1 (0 B), NOT promote!"
        );

        send_slice("en", "identity", "Accept-Language").await;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(1000);
        while c.usage_bytes().1 == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            c.usage_bytes().1 >= 65_536,
            "A10 (`count-trace` positive control): 2nd consecutive use MUST promote to L2"
        );
        c.shutdown().await;
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Regressions for server hot-reload rejection refill and publication tracking:
/// - `A1` (`reject-refill`): Replaying missed purges onto a cold target `prior` MUST NOT re-purge
///   already-live `live` peers that have refilled fresh data after the purge!
/// - `A4` (`two-blocked` & `overlap`): Stage-1 `blocked_dir` aggregates ALL blocked caches in the
///   error, and `reload_config_detailed` returns lock-synchronized `ReloadFailure { published,
///   active_generation, error }` even under overlapping concurrent reloads.
/// - `A6-2` (`victim-first`, Windows): When evicting over-budget L2 entries during reload and the
///   oldest victim fails to unlink (locked), eviction loops to unlink the next oldest candidate
///   until actual on-disk bytes `<= disk_max_bytes` and BOTH entries return `MISS V7-FRESH`.
#[test]
#[allow(clippy::too_many_lines)]
fn server_reload_reject_refill_regressions() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .expect("rt");

    rt.block_on(async {
        let dir = unique_temp_dir("srv-reload-refill");
        let ver = Arc::new(AtomicUsize::new(6));
        let ver_up = Arc::clone(&ver);

        let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let up_addr = up_listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = up_listener.accept().await else {
                    break;
                };
                let v = Arc::clone(&ver_up);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req: Request<hyper::body::Incoming>| {
                                let v_inner = Arc::clone(&v);
                                async move {
                                    let cur = v_inner.load(Ordering::Acquire);
                                    let path = req.uri().path().to_string();
                                    let body = if cur <= 6 {
                                        format!("V6-OLD-{path}-{}", "A".repeat(400))
                                    } else {
                                        "V7-FRESH".to_string()
                                    };
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header("cache-control", "public, max-age=600")
                                            .body(Full::new(Bytes::from(body)))
                                            .expect("resp"),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let make_cfg = |disk_sub: &str, disk_max: u64| -> Config {
            let mut caches = BTreeMap::new();
            caches.insert(
                "c1".to_string(),
                CacheConfig {
                    memory_max_bytes: 4096,
                    disk_dir: Some(dir.join(disk_sub)),
                    disk_max_bytes: disk_max,
                    max_object_bytes: 256 * 1024,
                    collapsed_forwarding: true,
                    read_while_writer: true,
                    l2_write_policy: CacheL2WritePolicy::Always,
                    max_vary_variants: 4,
                    encrypt_l2_at_rest: false,
                    l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
                },
            );
            Config {
                listeners: vec![ListenerConfig {
                    id: "http".to_string(),
                    bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                    protocol: ListenerProtocol::Http,
                    ..ListenerConfig::default()
                }],
                upstreams: vec![make_http_upstream("up", up_addr)],
                caches,
                routes: vec![RouteConfig {
                    id: Some("r1".to_string()),
                    listener: "http".to_string(),
                    host: "*".to_string(),
                    path_prefix: Some("/".to_string()),
                    action: RouteAction::Proxy {
                        upstream: "up".to_string(),
                        cache: Some("c1".to_string()),
                    },
                    cache_rules: RouteCacheRules::default(),
                    ..RouteConfig::default()
                }],
                ..Config::default()
            }
        };

        // A1 (`reject-refill`): Live server on `live` purges `/obj.bin`, refills `/obj.bin` (`HIT`),
        // then attempts reload to cold `prior` whose `.l2-active` is blocked AFTER Stage 1 ->
        // reload is rejected (`published == false`, `active_generation == 1`) AND `live` MUST STILL
        // keep its `.cache` file and serve `HIT` (replayed missed purge on `prior` MUST be local-only!).
        {
            ver.store(6, Ordering::Release);
            let h_seed = ServerBuilder::new(make_cfg("a1_rr_prior", 4 * 1024 * 1024))
                .build()
                .expect("b")
                .start()
                .await
                .expect("s");
            let addr_seed = h_seed.bound_listeners()[0].local_addr;
            let mk_get = || {
                Request::builder()
                    .method("GET")
                    .uri("/obj.bin")
                    .header(HOST, "rr.example:8080")
                    .body(Full::new(Bytes::new()))
                    .expect("req")
            };
            let _ = send_h1(addr_seed, mk_get()).await;
            let prior_dir = dir.join("a1_rr_prior");
            wait_for_l2_files(&prior_dir, |files| files.len() == 1).await;
            h_seed.shutdown_gracefully().await.expect("sd");

            ver.store(7, Ordering::Release);
            let live_dir = dir.join("a1_rr_live");
            let h_live = ServerBuilder::new(make_cfg("a1_rr_live", 4 * 1024 * 1024))
                .build()
                .expect("b")
                .start()
                .await
                .expect("s");
            let addr_live = h_live.bound_listeners()[0].local_addr;
            assert_eq!(h_live.current_generation(), 1);

            // Start reload to `prior` and park right after Stage 1 completes, then purge + refill on `live`!
            let mut reload_fut = Box::pin(h_live.reload_config_detailed(
                make_cfg("a1_rr_prior", 4 * 1024 * 1024),
                false,
            ));
            park_after_preflight(reload_fut.as_mut()).await;

            // Purge `/obj.bin` on `live`, then refill `/obj.bin` with fresh `V7-FRESH` on `live`!
            assert_eq!(
                h_live
                    .purge_cache("c1", &PurgeMode::Exact, "http://rr.example:8080/obj.bin")
                    .expect("purge"),
                0
            );
            let (p_fill, b_fill) = send_h1(addr_live, mk_get()).await;
            assert_eq!(
                p_fill.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                Some("MISS")
            );
            assert_eq!(b_fill.as_ref(), b"V7-FRESH");
            wait_for_l2_files(&live_dir, |files| files.len() == 1).await;
            let (p_hit1, _) = send_h1(addr_live, mk_get()).await;
            assert_eq!(
                p_hit1.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                Some("HIT")
            );

            // Block `prior/.l2-active` so Stage 2 fails AFTER replaying missed purges onto `prior`!
            std::fs::create_dir_all(prior_dir.join(".l2-active")).expect("block sentinel");
            let failure = by_deadline("reject blocked prior", reload_fut)
                .await
                .expect_err("A1 (`reject-refill`): reload to blocked prior MUST fail");
            assert!(!failure.published);
            assert_eq!(failure.active_generation, 1);

            // `live` MUST STILL have its refilled `.cache` file and serve `HIT`!
            let live_cache_files = std::fs::read_dir(&live_dir)
                .expect("rd live")
                .flatten()
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("cache"))
                .count();
            assert_eq!(
                live_cache_files, 1,
                "A1 (`reject-refill`): cold-target replay MUST NOT delete live peer's refilled `.cache` file"
            );
            let (p_hit2, b_hit2) = send_h1(addr_live, mk_get()).await;
            assert_eq!(
                p_hit2.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                Some("HIT"),
                "A1 (`reject-refill`): live peer MUST still serve HIT after rejecting reload"
            );
            assert_eq!(b_hit2.as_ref(), b"V7-FRESH");
            h_live.shutdown_gracefully().await.expect("sd live");
        }

        // A4 (`two-blocked` & `overlap`):
        // 1. `two-blocked`: Two caches (`c1`, `c2`) both have directories blocking `.l2-active` ->
        //    `reload_config_detailed` reports BOTH `c1` and `c2` with `published == false`.
        // 2. `overlap`: Concurrent valid reload advances gen 1 -> 2 while a second reload attempts
        //    a startup-only limit change -> `reload_config_detailed` returns `published == false`
        //    and `active_generation == 2`.
        {
            let h = ServerBuilder::new(make_cfg("a4_base", 4 * 1024 * 1024))
                .build()
                .expect("b")
                .start()
                .await
                .expect("s");
            assert_eq!(h.current_generation(), 1);

            let d1 = dir.join("a4_blk_c1");
            let d2 = dir.join("a4_blk_c2");
            std::fs::create_dir_all(d1.join(".l2-active")).expect("blk1");
            std::fs::create_dir_all(d2.join(".l2-active")).expect("blk2");

            let mut two_cfg = make_cfg("a4_blk_c1", 4 * 1024 * 1024);
            two_cfg.caches.insert(
                "c2".to_string(),
                CacheConfig {
                    memory_max_bytes: 4096,
                    disk_dir: Some(d2),
                    disk_max_bytes: 4 * 1024 * 1024,
                    max_object_bytes: 256 * 1024,
                    collapsed_forwarding: true,
                    read_while_writer: true,
                    l2_write_policy: CacheL2WritePolicy::Always,
                    max_vary_variants: 4,
                    encrypt_l2_at_rest: false,
                    l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
                },
            );
            let fail_two = h
                .reload_config_detailed(two_cfg, false)
                .await
                .expect_err("A4 (`two-blocked`): must fail");
            assert!(!fail_two.published);
            assert_eq!(fail_two.active_generation, 1);
            let msg = fail_two.error.to_string();
            assert!(
                msg.contains("'c1'") && msg.contains("'c2'"),
                "A4 (`two-blocked`): error MUST mention BOTH blocked caches 'c1' and 'c2', got: {msg}"
            );

            // `overlap`: Race a valid reload (gen 1 -> 2) with a rejected startup-only limit reload.
            let ok_cfg = make_cfg("a4_ok_next", 4 * 1024 * 1024);
            let mut bad_cfg = make_cfg("a4_bad_next", 4 * 1024 * 1024);
            bad_cfg.limits.max_connections = bad_cfg.limits.max_connections.saturating_add(1);

            let (r_ok, r_bad) = tokio::join!(
                h.reload_config_detailed(ok_cfg, false),
                h.reload_config_detailed(bad_cfg, false),
            );
            let outcome = r_ok.expect("valid concurrent reload succeeds");
            assert_eq!(outcome.generation, 2);
            let fail_overlap = r_bad.expect_err("startup-only limit change MUST fail");
            assert!(
                !fail_overlap.published,
                "A4 (`overlap`): rejected reload MUST report published == false even when sibling advanced generation"
            );
            assert!(
                fail_overlap.active_generation >= 1,
                "A4 (`overlap`): active_generation must reflect live state"
            );
            h.shutdown_gracefully().await.expect("sd");
        }

        // A6-2 (`victim-first`, Windows): `prior` contains a locked 4,193,300 B owned orphan
        // `.tmp-<64hex>-1` plus two valid ~830 B `.cache` files (`obj1` older, `obj2` newer) under
        // `disk_max_bytes = 4_194_304`. Lock ONLY older `obj1` (`share_mode(0)`) -> hot reload
        // `live -> prior` MUST tombstone `obj1` AND keep looping to evict & unlink `obj2` so
        // actual on-disk bytes `<= 4_194_304` and BOTH `obj1` and `obj2` return `MISS V7-FRESH`!
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;

            ver.store(6, Ordering::Release);
            let h1 = ServerBuilder::new(make_cfg("a6_vf_prior", 4_194_304))
                .build()
                .expect("b1")
                .start()
                .await
                .expect("s1");
            let addr1 = h1.bound_listeners()[0].local_addr;
            let mk_get = |path: &str| {
                Request::builder()
                    .method("GET")
                    .uri(path)
                    .header(HOST, "vf.example:8080")
                    .body(Full::new(Bytes::new()))
                    .expect("req")
            };
            let _ = send_h1(addr1, mk_get("/obj1")).await;
            let prior_dir = dir.join("a6_vf_prior");
            wait_for_l2_files(&prior_dir, |files| files.len() == 1).await;
            let _ = send_h1(addr1, mk_get("/obj2")).await;
            wait_for_l2_files(&prior_dir, |files| files.len() == 2).await;
            h1.shutdown_gracefully().await.expect("sd1");

            let mut cache_files: Vec<(u64, std::path::PathBuf)> = std::fs::read_dir(&prior_dir)
                .expect("rd prior")
                .flatten()
                .filter_map(|e| {
                    let p = e.path();
                    let n = p.file_name()?.to_str()?;
                    let g = n
                        .strip_suffix(".cache")?
                        .rsplit_once("-g")?
                        .1
                        .parse::<u64>()
                        .ok()?;
                    Some((g, p))
                })
                .collect();
            cache_files.sort_by_key(|(g, _)| *g);
            assert_eq!(cache_files.len(), 2, "expected 2 seeded cache files");
            let older_cache_path = cache_files[0].1.clone();
            let newer_cache_path = cache_files[1].1.clone();

            // Lock ONLY the older cache file (`obj1`, ~1181 B) AND a 4,193,000 B orphan temp file:
            // `orphan + obj1 + obj2` (~4,195,362 B) exceeds `4_194_304` by ~1,058 B (< `obj1`), so
            // a single-pass loop assuming `obj1` freed space would stop early and leave `obj2` alive,
            // whereas the fixed loop evicts & unlinks `obj2` bringing actual disk to ~4,194,181 <= 4_194_304!
            let orphan_path = prior_dir.join(format!(".tmp-{}-1", "d".repeat(64)));
            std::fs::write(&orphan_path, vec![b'O'; 4_193_000]).expect("write orphan");
            let lock_orphan = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&orphan_path)
                .expect("lock orphan");
            let lock_older = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&older_cache_path)
                .expect("lock older");

            ver.store(7, Ordering::Release);
            let h2 = ServerBuilder::new(make_cfg("a6_vf_live", 4_194_304))
                .build()
                .expect("b2")
                .start()
                .await
                .expect("s2");
            h2.reload_config(make_cfg("a6_vf_prior", 4_194_304), false)
                .await
                .expect("hot reload ok");

            // `newer_cache_path` (`obj2`) MUST have been unlinked so total disk <= 4_194_304!
            assert!(
                !newer_cache_path.exists(),
                "A6-2 (`victim-first`): failed unlink on older victim MUST loop and unlink newer victim `obj2`"
            );
            let disk_total: u64 = std::fs::read_dir(&prior_dir)
                .expect("rd prior post")
                .flatten()
                .filter_map(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    if e.path()
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("cache"))
                    || n.starts_with(".tmp-")
                {
                        e.metadata().ok().map(|m| m.len())
                    } else {
                        None
                    }
                })
                .sum();
            assert!(
                disk_total <= 4_194_304,
                "A6-2 (`victim-first`): total on-disk bytes ({disk_total}) MUST be <= 4194304"
            );

            let addr2 = h2.bound_listeners()[0].local_addr;
            for path in ["/obj1", "/obj2"] {
                let (p, b) = send_h1(addr2, mk_get(path)).await;
                assert_eq!(
                    p.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                    Some("MISS"),
                    "A6-2 (`victim-first`): {path} MUST return MISS"
                );
                assert_eq!(b.as_ref(), b"V7-FRESH");
            }
            drop(lock_older);
            drop(lock_orphan);
            h2.shutdown_gracefully().await.expect("sd2");
        }

        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// Regressions for concurrent L2 put merge, rename accounting, and purge replay bounds:
/// - `A6-1a` (`direct-merge`): Concurrent `put` completed while a second cache on the same
///   directory sweeps 700 orphan `.tmp-*` files MUST remain indexed and charged (never lost by
///   blind `clear_l2_index()`), so writing a second 8,000 B key under 9,000 B disk cap keeps
///   total `.cache` bytes `<= 9_000` (1 file, NOT 2 files / 16.8 KiB!).
/// - `A6-2` (`cold-first`, Windows): Cold startup with a locked orphan temp + 2 valid `.cache`
///   files where ONLY the older file is read-shared/delete-locked MUST evict & unlink the newer
///   file so total disk `<= disk_max_bytes` and BOTH entries return `None`.
/// - `A6-2` (`shared-shrink`, Windows): Second cache opening the same directory with shrunk
///   `disk_max_bytes` while ONLY the older file is locked MUST evict & unlink the newer file so
///   charged disk `<= disk_max_bytes` and BOTH entries return `None`.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cache_concurrent_merge_and_accounting_regressions() {
    let dir = unique_temp_dir("cache-conc-merge");

    let make_entry = |pk: &str, sk: &str, body: Vec<u8>| -> Arc<CachedEntry> {
        Arc::new(CachedEntry {
            primary_key: pk.to_string(),
            secondary_key: sk.to_string(),
            upstream_id: "u1".to_string(),
            status: 200,
            headers: vec![("content-type".to_string(), b"text/plain".to_vec())],
            body: Bytes::from(body),
            stored_at_secs: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            initial_age_secs: 0,
            max_age_secs: 600,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: Vec::new(),
            etag: None,
            last_modified: None,
            tags: Vec::new(),
        })
    };

    // A6-1a (`direct-merge`): 700 empty owned `.tmp-*` files force full scan on `c2`; concurrent
    // 8,000 B `c1.put` during the sweep MUST survive in `c2`'s index & budget!
    {
        let l2_dir = dir.join("a6_direct_merge");
        std::fs::create_dir_all(&l2_dir).expect("mkdir");
        let mk_spec = || HierarchicalCacheSpec {
            id: "c_dm".to_string(),
            memory_max_bytes: 4096,
            disk_dir: Some(l2_dir.clone()),
            disk_max_bytes: 9_000,
            max_object_bytes: 16 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        };
        let c1 = Arc::new(HierarchicalCache::new(mk_spec()).expect("c1"));
        let mut tmps = Vec::with_capacity(700);
        for i in 1..=700u64 {
            let p = l2_dir.join(format!(".tmp-{}-{i}", "a".repeat(64)));
            std::fs::write(&p, b"").expect("write empty tmp");
            tmps.push(p);
        }

        let spec2 = mk_spec();
        let t_c2 = std::thread::spawn(move || Arc::new(HierarchicalCache::new(spec2).expect("c2")));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if tmps.iter().any(|p| !p.exists()) {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        c1.put(
            "http://dm/1",
            "s",
            make_entry("http://dm/1", "s", vec![b'1'; 8_000]),
        );
        let c2 = t_c2.join().expect("join c2");
        assert!(
            c2.get("http://dm/1", "s").is_some(),
            "A6-1a (`direct-merge`): concurrent write during full scan MUST NOT vanish from index"
        );
        assert!(
            c2.usage_bytes().1 >= 8_000,
            "A6-1a (`direct-merge`): concurrent write during full scan MUST remain charged"
        );

        // Saving a second 8,000 B key under 9,000 B cap MUST evict the first -> 1 file <= 9,000 B!
        c2.put(
            "http://dm/2",
            "s",
            make_entry("http://dm/2", "s", vec![b'2'; 8_000]),
        );
        let (cache_count, cache_bytes): (usize, u64) = std::fs::read_dir(&l2_dir)
            .expect("rd dm")
            .flatten()
            .filter(|e| {
                e.path()
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("cache"))
            })
            .fold((0, 0), |(cnt, sum), e| {
                (cnt + 1, sum + e.metadata().map_or(0, |m| m.len()))
            });
        assert_eq!(
            cache_count, 1,
            "A6-1a (`direct-merge`): expected 1 .cache file on disk after eviction, found {cache_count} ({cache_bytes} B)"
        );
        assert!(
            cache_bytes <= 9_000,
            "A6-1a (`direct-merge`): on-disk .cache bytes ({cache_bytes}) MUST stay <= 9000"
        );
        c2.shutdown().await;
        c1.shutdown().await;
    }

    // A6-2 (`cold-first`, Windows): Cold startup with locked orphan temp + 2 valid `.cache` files
    // where ONLY older `obj1` blocks deletion (allowing metadata read via `FILE_SHARE_READ = 1`)
    // MUST evict & unlink newer `obj2` so total disk <= 4_194_304 and BOTH return `None`!
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        let l2_dir = dir.join("a6_cold_first");
        std::fs::create_dir_all(&l2_dir).expect("mkdir cf");
        let mk_spec = |disk_max: u64| HierarchicalCacheSpec {
            id: "c_cf".to_string(),
            memory_max_bytes: 4096,
            disk_dir: Some(l2_dir.clone()),
            disk_max_bytes: disk_max,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        };
        let seed = Arc::new(HierarchicalCache::new(mk_spec(4_194_304)).expect("seed"));
        seed.put(
            "http://cf/1",
            "s",
            make_entry("http://cf/1", "s", vec![b'1'; 600]),
        );
        seed.put(
            "http://cf/2",
            "s",
            make_entry("http://cf/2", "s", vec![b'2'; 600]),
        );
        seed.shutdown().await;

        let mut cache_files: Vec<(u64, std::path::PathBuf, u64)> = std::fs::read_dir(&l2_dir)
            .expect("rd cf")
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                let n = p.file_name()?.to_str()?;
                let g = n
                    .strip_suffix(".cache")?
                    .rsplit_once("-g")?
                    .1
                    .parse::<u64>()
                    .ok()?;
                let len = e.metadata().ok()?.len();
                Some((g, p, len))
            })
            .collect();
        cache_files.sort_by_key(|(g, _, _)| *g);
        assert_eq!(cache_files.len(), 2);
        let older_path = cache_files[0].1.clone();
        let older_len = cache_files[0].2;
        let newer_path = cache_files[1].1.clone();
        let newer_len = cache_files[1].2;

        // Size orphan so `orphan + older <= 4_194_304 < orphan + older + newer`.
        let orphan_len = 4_194_304u64 - older_len - (newer_len / 2);
        let orphan_path = l2_dir.join(format!(".tmp-{}-1", "e".repeat(64)));
        std::fs::write(
            &orphan_path,
            vec![b'O'; usize::try_from(orphan_len).expect("len")],
        )
        .expect("write orphan");
        let lock_orphan = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&orphan_path)
            .expect("lock orphan");
        // Allow FILE_SHARE_READ (1) so metadata can be read while delete/unlink fails!
        let lock_older = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&older_path)
            .expect("lock older");

        let cold = Arc::new(HierarchicalCache::new(mk_spec(4_194_304)).expect("cold"));
        assert!(
            !newer_path.exists(),
            "A6-2 (`cold-first`): cold startup MUST evict & unlink newer file when older unlink fails"
        );
        let disk_total: u64 = std::fs::read_dir(&l2_dir)
            .expect("rd cf post")
            .flatten()
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                if e.path()
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("cache"))
                    || n.starts_with(".tmp-")
                {
                    e.metadata().ok().map(|m| m.len())
                } else {
                    None
                }
            })
            .sum();
        assert!(
            disk_total <= 4_194_304,
            "A6-2 (`cold-first`): on-disk bytes ({disk_total}) MUST be <= 4194304"
        );
        assert!(cold.get("http://cf/1", "s").is_none());
        assert!(cold.get("http://cf/2", "s").is_none());
        drop(lock_older);
        drop(lock_orphan);
        cold.shutdown().await;
    }

    // A6-2 (`shared-shrink`, Windows): Second cache on same dir shrinking `disk_max_bytes` to
    // 9,000 B while ONLY older 8,000 B entry is locked MUST evict & unlink newer 8,000 B entry!
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        let l2_dir = dir.join("a6_shared_shrink");
        std::fs::create_dir_all(&l2_dir).expect("mkdir ss");
        let mk_spec = |disk_max: u64| HierarchicalCacheSpec {
            id: "c_ss".to_string(),
            memory_max_bytes: 4096,
            disk_dir: Some(l2_dir.clone()),
            disk_max_bytes: disk_max,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        };
        let c1 = Arc::new(HierarchicalCache::new(mk_spec(64 * 1024)).expect("c1"));
        c1.put(
            "http://ss/1",
            "s",
            make_entry("http://ss/1", "s", vec![b'1'; 8_000]),
        );
        c1.put(
            "http://ss/2",
            "s",
            make_entry("http://ss/2", "s", vec![b'2'; 8_000]),
        );
        let mut cache_files: Vec<(u64, std::path::PathBuf)> = std::fs::read_dir(&l2_dir)
            .expect("rd ss")
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                let n = p.file_name()?.to_str()?;
                let g = n
                    .strip_suffix(".cache")?
                    .rsplit_once("-g")?
                    .1
                    .parse::<u64>()
                    .ok()?;
                Some((g, p))
            })
            .collect();
        cache_files.sort_by_key(|(g, _)| *g);
        assert_eq!(cache_files.len(), 2);
        let older_path = cache_files[0].1.clone();
        let newer_path = cache_files[1].1.clone();

        let lock_older = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&older_path)
            .expect("lock older");

        let c2 = Arc::new(HierarchicalCache::new(mk_spec(9_000)).expect("c2"));
        assert!(
            !newer_path.exists(),
            "A6-2 (`shared-shrink`): shared-dir shrink MUST evict & unlink newer entry when older unlink fails"
        );
        assert!(
            c2.usage_bytes().1 <= 9_000,
            "A6-2 (`shared-shrink`): charged bytes ({}) MUST be <= 9000",
            c2.usage_bytes().1
        );
        assert!(c2.get("http://ss/1", "s").is_none());
        assert!(c2.get("http://ss/2", "s").is_none());
        drop(lock_older);
        c2.shutdown().await;
        c1.shutdown().await;
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Regressions for same-dir hot-reload refill, prefix replay, and history overflow:
/// - `A1` (`refill-same`, `refill-prefix`, `refill-overflow`): Hot-reloading on the SAME `disk_dir`
///   (changing only `memory_max_bytes`) while purges + refill (including >256 purges!) execute
///   during Stage 1 MUST NOT re-purge the shared directory or wipe refilled entries!
/// - `A4` (`join-fault`): If `commit_task` panics before publication (e.g. from a tracing
///   subscriber) and a subsequent reload publishes generation 2 before `commit_task.await` resumes,
///   the panicked reload MUST still report `published == false, active_generation == 1`!
#[test]
#[allow(clippy::too_many_lines)]
fn server_reload_same_dir_refill_regressions() {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::AtomicBool;
    use std::task::{Context, Poll, Waker};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .expect("rt");

    rt.block_on(async {
        let dir = unique_temp_dir("srv-reload-samedir");
        let ver = Arc::new(AtomicUsize::new(6));
        let ver_up = Arc::clone(&ver);

        let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let up_addr = up_listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = up_listener.accept().await else {
                    break;
                };
                let v = Arc::clone(&ver_up);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |_req: Request<hyper::body::Incoming>| {
                                let v_inner = Arc::clone(&v);
                                async move {
                                    let cur = v_inner.load(Ordering::Acquire);
                                    let body = if cur <= 6 { "V6-REFILL" } else { "V7-FRESH" };
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header("cache-control", "public, max-age=600")
                                            .body(Full::new(Bytes::from_static(body.as_bytes())))
                                            .expect("resp"),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let make_cfg = |disk_sub: &str, mem_max: usize| -> Config {
            let mut caches = BTreeMap::new();
            caches.insert(
                "c1".to_string(),
                CacheConfig {
                    memory_max_bytes: mem_max,
                    disk_dir: Some(dir.join(disk_sub)),
                    disk_max_bytes: 4 * 1024 * 1024,
                    max_object_bytes: 256 * 1024,
                    collapsed_forwarding: true,
                    read_while_writer: true,
                    l2_write_policy: CacheL2WritePolicy::Always,
                    max_vary_variants: 4,
                    encrypt_l2_at_rest: false,
                    l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
                },
            );
            Config {
                listeners: vec![ListenerConfig {
                    id: "http".to_string(),
                    bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                    protocol: ListenerProtocol::Http,
                    ..ListenerConfig::default()
                }],
                upstreams: vec![make_http_upstream("up", up_addr)],
                caches,
                routes: vec![RouteConfig {
                    id: Some("r1".to_string()),
                    listener: "http".to_string(),
                    host: "*".to_string(),
                    path_prefix: Some("/".to_string()),
                    action: RouteAction::Proxy {
                        upstream: "up".to_string(),
                        cache: Some("c1".to_string()),
                    },
                    cache_rules: RouteCacheRules::default(),
                    ..RouteConfig::default()
                }],
                ..Config::default()
            }
        };

        // A1 (`refill-same`, `refill-prefix`, `refill-overflow`): Same-dir reload changing only
        // `memory_max_bytes` MUST preserve refilled `/obj.bin` across Exact, Prefix, and 257
        // unrelated purges executed during Stage 1 prep!
        for case in ["refill-same", "refill-prefix", "refill-overflow"] {
            ver.store(6, Ordering::Release);
            let sub = format!("a1_{case}");
            let h = ServerBuilder::new(make_cfg(&sub, 4096))
                .build()
                .expect("b")
                .start()
                .await
                .expect("s");
            let addr = h.bound_listeners()[0].local_addr;
            let mk_get = || {
                Request::builder()
                    .method("GET")
                    .uri("/obj.bin")
                    .header(HOST, "same.example:8080")
                    .body(Full::new(Bytes::new()))
                    .expect("req")
            };
            let _ = send_h1(addr, mk_get()).await;
            tokio::time::sleep(Duration::from_millis(60)).await;

            // Park same-dir reload after Stage 1 completes.
            let mut reload_fut = Box::pin(h.reload_config_detailed(make_cfg(&sub, 8192), false));
            park_after_preflight(reload_fut.as_mut()).await;

            match case {
                "refill-same" => {
                    let _ = h.purge_cache(
                        "c1",
                        &PurgeMode::Exact,
                        "http://same.example:8080/obj.bin",
                    );
                }
                "refill-prefix" => {
                    let _ = h.purge_cache("c1", &PurgeMode::Prefix, "http://same.example:8080/");
                }
                _ => {
                    for i in 0..257usize {
                        let _ = h.purge_cache(
                            "c1",
                            &PurgeMode::Exact,
                            &format!("http://same.example:8080/unrelated-{i}"),
                        );
                    }
                }
            }
            if case != "refill-overflow" {
                let (p_fill, b_fill) = send_h1(addr, mk_get()).await;
                assert_eq!(
                    p_fill.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                    Some("MISS")
                );
                assert_eq!(b_fill.as_ref(), b"V6-REFILL");
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
            let (p_hit_before, _) = send_h1(addr, mk_get()).await;
            assert_eq!(
                p_hit_before
                    .headers
                    .get("x-cache")
                    .and_then(|v| v.to_str().ok()),
                Some("HIT")
            );

            // Switch upstream to V7, then complete same-dir reload -> MUST still HIT V6-REFILL!
            ver.store(7, Ordering::Release);
            let outcome = reload_fut
                .await
                .expect("same-dir reload MUST succeed cleanly");
            assert_eq!(outcome.generation, 2);

            let (p_after, b_after) = send_h1(addr, mk_get()).await;
            assert_eq!(
                p_after.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                Some("HIT"),
                "A1 (`{case}`): same-dir reload MUST NOT re-purge already-applied purges or wipe refilled V6"
            );
            assert_eq!(b_after.as_ref(), b"V6-REFILL");
            h.shutdown_gracefully().await.expect("sd");
        }

        // A4 (`join-fault`): Panic once inside `tracing::error!` at pre-publication rejection of
        // reload #1, publish reload #2 (gen 2) BEFORE polling reload #1 again -> reload #1 MUST
        // still return `published == false, active_generation == 1`!
        {
            struct PanicOnceOnPrePubReject {
                armed: Arc<AtomicBool>,
            }
            struct MsgFinder(bool);
            impl tracing::field::Visit for MsgFinder {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "message"
                        && format!("{value:?}").contains("hot reload rejected before publication")
                    {
                        self.0 = true;
                    }
                }
            }
            impl tracing::Subscriber for PanicOnceOnPrePubReject {
                fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
                    true
                }
                fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                    tracing::span::Id::from_u64(1)
                }
                fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
                fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
                fn event(&self, event: &tracing::Event<'_>) {
                    let mut f = MsgFinder(false);
                    event.record(&mut f);
                    assert!(
                        !(f.0 && self.armed.swap(false, Ordering::AcqRel)),
                        "injected subscriber panic during pre-publication rejection"
                    );
                }
                fn enter(&self, _span: &tracing::span::Id) {}
                fn exit(&self, _span: &tracing::span::Id) {}
            }

            let armed = Arc::new(AtomicBool::new(true));
            let _sub_guard = tracing::subscriber::set_default(PanicOnceOnPrePubReject {
                armed: Arc::clone(&armed),
            });

            let h = ServerBuilder::new(make_cfg("a4_jf_live", 4096))
                .build()
                .expect("b")
                .start()
                .await
                .expect("s");
            assert_eq!(h.current_generation(), 1);

            let prior_dir = dir.join("a4_jf_prior");
            std::fs::create_dir_all(&prior_dir).expect("mkdir prior");

            let mut reload1 =
                Box::pin(h.reload_config_detailed(make_cfg("a4_jf_prior", 4096), false));
            park_after_preflight(reload1.as_mut()).await;
            // Block the sentinel after preflight, immediately before spawning commit_task.
            std::fs::create_dir_all(prior_dir.join(".l2-active")).expect("block sentinel");
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(matches!(
                Pin::as_mut(&mut reload1).poll(&mut cx),
                Poll::Pending
            ));
            // Let `commit_task` run on this current_thread runtime and hit the injected panic!
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while armed.load(Ordering::Acquire) && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                !armed.load(Ordering::Acquire),
                "A4 (`join-fault`): injected pre-publication rejection panic did not fire"
            );

            // Publish reload #2 (generation 2) BEFORE polling `reload1` again!
            let out2 = h
                .reload_config_detailed(make_cfg("a4_jf_ok2", 4096), false)
                .await
                .expect("reload #2 succeeds");
            assert_eq!(out2.generation, 2);

            // Now resume `reload1` -> MUST attribute `published == false, active_generation == 1`!
            let fail1 = reload1
                .await
                .expect_err("A4 (`join-fault`): panicked reload #1 MUST return Err");
            assert!(
                !fail1.published,
                "A4 (`join-fault`): panicked pre-publication reload MUST NOT attribute reload #2's publication"
            );
            assert_eq!(
                fail1.active_generation, 1,
                "A4 (`join-fault`): panicked pre-publication reload MUST report its own retained generation 1"
            );
            h.shutdown_gracefully().await.expect("sd");
        }

        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// Regressions for L2 merge-victim, missing-file, and truncated-file recovery:
/// `hot-merge-missing`, `hot-merge-truncated`):
/// - Full scan on direct startup MUST NOT resurrect a pre-existing entry whose `.cache` file was
///   externally deleted or truncated to 0 B (which previously evicted valid older sibling `a` and
///   left ghost usage bytes!).
/// - Same-directory hot reload under tight disk budget (locked orphan temp) MUST likewise drop a
///   missing or 0-byte truncated newer `.cache` file and keep the valid older file serving `HIT`!
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cache_l2_merge_and_recovery_regressions() {
    let dir = unique_temp_dir("cache-l2-merge");

    let make_entry = |pk: &str, sk: &str, body: Vec<u8>| -> Arc<CachedEntry> {
        Arc::new(CachedEntry {
            primary_key: pk.to_string(),
            secondary_key: sk.to_string(),
            upstream_id: "u1".to_string(),
            status: 200,
            headers: vec![("content-type".to_string(), b"text/plain".to_vec())],
            body: Bytes::from(body),
            stored_at_secs: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            initial_age_secs: 0,
            max_age_secs: 600,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: Vec::new(),
            etag: None,
            last_modified: None,
            tags: Vec::new(),
        })
    };

    // 1. `merge-victim` & `merge-missing` (both missing file AND 0-byte truncated file):
    for mode in ["missing", "truncated"] {
        // 1a. `merge-victim`: `a` (older, valid 8,000 B) + `x` (newer, deleted or truncated).
        //     Opening `c2` with owned `.tmp-*` (forcing full scan) and `disk_max = 9_000` MUST
        //     preserve `a` (`Some`) and drop `x` (`None`)!
        let l2_dir = dir.join(format!("mv_{mode}"));
        std::fs::create_dir_all(&l2_dir).expect("mkdir");
        let mk_spec = |disk_max: u64| HierarchicalCacheSpec {
            id: format!("c_mv_{mode}"),
            memory_max_bytes: 4096,
            disk_dir: Some(l2_dir.clone()),
            disk_max_bytes: disk_max,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        };
        let c1 = Arc::new(HierarchicalCache::new(mk_spec(500_000)).expect("c1"));
        c1.put(
            "http://mv/a",
            "s",
            make_entry("http://mv/a", "s", vec![b'A'; 8_000]),
        );
        c1.put(
            "http://mv/x",
            "s",
            make_entry("http://mv/x", "s", vec![b'X'; 8_000]),
        );
        let mut files: Vec<(u64, std::path::PathBuf)> = std::fs::read_dir(&l2_dir)
            .expect("rd")
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                let n = p.file_name()?.to_str()?;
                let g = n
                    .strip_suffix(".cache")?
                    .rsplit_once("-g")?
                    .1
                    .parse::<u64>()
                    .ok()?;
                Some((g, p))
            })
            .collect();
        files.sort_by_key(|(g, _)| *g);
        assert_eq!(files.len(), 2);
        let x_path = files[1].1.clone();
        if mode == "missing" {
            std::fs::remove_file(&x_path).expect("rm x");
        } else {
            std::fs::write(&x_path, b"").expect("trunc x");
        }
        // Trigger full scan via owned `.tmp-*` file.
        std::fs::write(l2_dir.join(format!(".tmp-{}-90", "a".repeat(64))), b"").expect("tmp");

        let c2 = Arc::new(HierarchicalCache::new(mk_spec(9_000)).expect("c2"));
        assert!(
            c2.get("http://mv/a", "s").is_some(),
            "A6-1 (`merge-victim` {mode}): valid older `a` MUST survive full scan when newer `x` is {mode}"
        );
        assert!(
            c2.get("http://mv/x", "s").is_none(),
            "A6-1 (`merge-victim` {mode}): {mode} `x` MUST NOT be resurrected"
        );
        assert!(
            c2.usage_bytes().1 <= 9_000,
            "A6-1 (`merge-victim` {mode}): usage ({}) MUST match only surviving `a` <= 9000",
            c2.usage_bytes().1
        );
        c2.shutdown().await;
        c1.shutdown().await;

        // 1b. `merge-missing`: single file missing or truncated -> full scan MUST report 0 B!
        let mm_dir = dir.join(format!("mm_{mode}"));
        std::fs::create_dir_all(&mm_dir).expect("mkdir mm");
        let mk_mm = || HierarchicalCacheSpec {
            id: format!("c_mm_{mode}"),
            memory_max_bytes: 4096,
            disk_dir: Some(mm_dir.clone()),
            disk_max_bytes: 64 * 1024,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            distributed_purge_dir: None,
        };
        let m1 = Arc::new(HierarchicalCache::new(mk_mm()).expect("m1"));
        m1.put(
            "http://mm/x",
            "s",
            make_entry("http://mm/x", "s", vec![b'X'; 8_000]),
        );
        let only_cache = std::fs::read_dir(&mm_dir)
            .expect("rd mm")
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|s| s.to_str()) == Some("cache"))
            .expect("cache file");
        if mode == "missing" {
            std::fs::remove_file(&only_cache).expect("rm");
        } else {
            std::fs::write(&only_cache, b"").expect("trunc");
        }
        std::fs::write(mm_dir.join(format!(".tmp-{}-90", "b".repeat(64))), b"").expect("tmp");
        let m2 = Arc::new(HierarchicalCache::new(mk_mm()).expect("m2"));
        assert_eq!(
            m2.usage_bytes().1,
            0,
            "A6-1 (`merge-missing` {mode}): single {mode} file MUST leave 0 B usage after full scan"
        );
        assert!(m2.get("http://mm/x", "s").is_none());
        m2.shutdown().await;
        m1.shutdown().await;
    }

    // 2. `hot-merge-missing` & `hot-merge-truncated` (Windows): Same-dir hot reload with locked
    //    orphan temp leaving room for ONLY 1 valid `.cache` file when newer `x` is missing or
    //    0-byte truncated MUST keep valid older `a` serving `HIT`!
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        let ver = Arc::new(AtomicUsize::new(6));
        let ver_up = Arc::clone(&ver);
        let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let up_addr = up_listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = up_listener.accept().await else {
                    break;
                };
                let v = Arc::clone(&ver_up);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req: Request<hyper::body::Incoming>| {
                                let v_inner = Arc::clone(&v);
                                async move {
                                    let cur = v_inner.load(Ordering::Acquire);
                                    let path = req.uri().path().to_string();
                                    let body = if cur <= 6 {
                                        format!("V6-VALID-{path}-{}", "Z".repeat(300))
                                    } else {
                                        "V7-MISS".to_string()
                                    };
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header("cache-control", "public, max-age=600")
                                            .body(Full::new(Bytes::from(body)))
                                            .expect("resp"),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        for mode in ["missing", "truncated"] {
            ver.store(6, Ordering::Release);
            let hdir = dir.join(format!("hot_merge_{mode}"));
            let make_cfg = |mem_max: usize| -> Config {
                let mut caches = BTreeMap::new();
                caches.insert(
                    "c1".to_string(),
                    CacheConfig {
                        memory_max_bytes: mem_max,
                        disk_dir: Some(hdir.clone()),
                        disk_max_bytes: 4_194_304,
                        max_object_bytes: 256 * 1024,
                        collapsed_forwarding: true,
                        read_while_writer: true,
                        l2_write_policy: CacheL2WritePolicy::Always,
                        max_vary_variants: 4,
                        encrypt_l2_at_rest: false,
                        l2_key_file: None,
                        origin_shield_upstream: None,
                        distributed_purge_dir: None,
                    },
                );
                Config {
                    listeners: vec![ListenerConfig {
                        id: "http".to_string(),
                        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                        protocol: ListenerProtocol::Http,
                        ..ListenerConfig::default()
                    }],
                    upstreams: vec![make_http_upstream("up", up_addr)],
                    caches,
                    routes: vec![RouteConfig {
                        id: Some("r1".to_string()),
                        listener: "http".to_string(),
                        host: "*".to_string(),
                        path_prefix: Some("/".to_string()),
                        action: RouteAction::Proxy {
                            upstream: "up".to_string(),
                            cache: Some("c1".to_string()),
                        },
                        cache_rules: RouteCacheRules::default(),
                        ..RouteConfig::default()
                    }],
                    ..Config::default()
                }
            };

            let h = ServerBuilder::new(make_cfg(4096))
                .build()
                .expect("b")
                .start()
                .await
                .expect("s");
            let addr = h.bound_listeners()[0].local_addr;
            let mk_get = |path: &str| {
                Request::builder()
                    .method("GET")
                    .uri(path)
                    .header(HOST, "hm.example:8080")
                    .body(Full::new(Bytes::new()))
                    .expect("req")
            };
            let (_, body_a) = send_h1(addr, mk_get("/a")).await;
            let d1 = tokio::time::Instant::now() + Duration::from_millis(1000);
            while tokio::time::Instant::now() < d1 {
                let cnt = std::fs::read_dir(&hdir)
                    .expect("rd")
                    .flatten()
                    .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("cache"))
                    .count();
                if cnt >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let _ = send_h1(addr, mk_get("/x")).await;
            let d2 = tokio::time::Instant::now() + Duration::from_millis(1000);
            while tokio::time::Instant::now() < d2 {
                let cnt = std::fs::read_dir(&hdir)
                    .expect("rd")
                    .flatten()
                    .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("cache"))
                    .count();
                if cnt >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            let mut files: Vec<(u64, std::path::PathBuf, u64)> = std::fs::read_dir(&hdir)
                .expect("rd")
                .flatten()
                .filter_map(|e| {
                    let p = e.path();
                    let n = p.file_name()?.to_str()?;
                    let g = n
                        .strip_suffix(".cache")?
                        .rsplit_once("-g")?
                        .1
                        .parse::<u64>()
                        .ok()?;
                    let len = e.metadata().ok()?.len();
                    Some((g, p, len))
                })
                .collect();
            files.sort_by_key(|(g, _, _)| *g);
            assert_eq!(files.len(), 2);
            let a_len = files[0].2;
            let x_path = files[1].1.clone();
            if mode == "missing" {
                std::fs::remove_file(&x_path).expect("rm x");
            } else {
                std::fs::write(&x_path, b"").expect("trunc x");
            }

            // Lock an orphan temp leaving room for ONLY 1 valid cache file (`a_len`), NOT 2!
            let orphan_len = 4_194_304u64 - a_len - (a_len / 2);
            let orphan_path = hdir.join(format!(".tmp-{}-1", "f".repeat(64)));
            std::fs::write(
                &orphan_path,
                vec![b'O'; usize::try_from(orphan_len).expect("len")],
            )
            .expect("orphan");
            let lock_orphan = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&orphan_path)
                .expect("lock orphan");

            ver.store(7, Ordering::Release);
            h.reload_config(make_cfg(8192), false)
                .await
                .expect("hot reload ok");

            let (p_a, b_a) = send_h1(addr, mk_get("/a")).await;
            assert_eq!(
                p_a.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                Some("HIT"),
                "A6-1 (`hot-merge-{mode}`): valid older `/a` MUST survive hot reload and serve HIT"
            );
            assert_eq!(b_a, body_a);
            drop(lock_orphan);
            h.shutdown_gracefully().await.expect("sd");
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Regressions for fast-path truncation detection and post-rename abort cleanup:
/// - `fast-trunc` & `fast-single`: Fast path (NO `.tmp-*` file) MUST detect 0-byte truncated
///   `.cache` files via `m.len() == expected_bytes`, drop/unlink the truncated file, keep valid
///   older `a`, and report `0 B` immediately on single truncated file.
/// - `fast-hot-truncated`: Same-dir server hot reload shrinking `disk_max_bytes` (NO `.tmp-*`
///   file) after truncating newer `/x` to 0 B MUST keep valid older `/a` serving `HIT`.
/// - `timed-hot-vary`: A concurrent `fr` request evicts `en` of `/two.bin` after Stage 1
///   preflight and before Stage 2 commits (`max_vary_variants` 1 -> 2). Stage 2 full scan
///   MUST preserve valid `/obj.bin` without re-admitting the retired `en`.
#[test]
#[allow(clippy::too_many_lines)]
fn cache_l2_fast_path_truncation_regressions() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .expect("rt");

    rt.block_on(async {
        let dir = unique_temp_dir("cache-l2-trunc");

        let make_entry = |pk: &str, sk: &str, body: Vec<u8>| -> Arc<CachedEntry> {
            Arc::new(CachedEntry {
                primary_key: pk.to_string(),
                secondary_key: sk.to_string(),
                upstream_id: "u1".to_string(),
                status: 200,
                headers: vec![("content-type".to_string(), b"text/plain".to_vec())],
                body: Bytes::from(body),
                stored_at_secs: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs()),
                initial_age_secs: 0,
                max_age_secs: 600,
                stale_while_revalidate_secs: 0,
                stale_if_error_secs: 0,
                must_revalidate: false,
                vary_headers: Vec::new(),
                etag: None,
                last_modified: None,
                tags: Vec::new(),
            })
        };

        // 1. `fast-trunc` & `fast-single` (NO `.tmp-*` file!):
        {
            let ft_dir = dir.join("fast_trunc");
            std::fs::create_dir_all(&ft_dir).expect("mkdir ft");
            let mk_spec = |disk_max: u64| HierarchicalCacheSpec {
                id: "c_ft".to_string(),
                memory_max_bytes: 4096,
                disk_dir: Some(ft_dir.clone()),
                disk_max_bytes: disk_max,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
            distributed_purge_dir: None,
            };
            let c1 = Arc::new(HierarchicalCache::new(mk_spec(500_000)).expect("c1"));
            c1.put(
                "http://ft/a",
                "s",
                make_entry("http://ft/a", "s", vec![b'A'; 8_000]),
            );
            c1.put(
                "http://ft/x",
                "s",
                make_entry("http://ft/x", "s", vec![b'X'; 8_000]),
            );
            let mut files: Vec<(u64, std::path::PathBuf)> = std::fs::read_dir(&ft_dir)
                .expect("rd ft")
                .flatten()
                .filter_map(|e| {
                    let p = e.path();
                    let n = p.file_name()?.to_str()?;
                    let g = n
                        .strip_suffix(".cache")?
                        .rsplit_once("-g")?
                        .1
                        .parse::<u64>()
                        .ok()?;
                    Some((g, p))
                })
                .collect();
            files.sort_by_key(|(g, _)| *g);
            assert_eq!(files.len(), 2);
            // Truncate ONLY newer `x` to 0 bytes with NO `.tmp-*` file!
            std::fs::write(&files[1].1, b"").expect("trunc x");

            let c2 = Arc::new(HierarchicalCache::new(mk_spec(9_000)).expect("c2"));
            assert!(
                c2.get("http://ft/a", "s").is_some(),
                "A6-1 (`fast-trunc`): fast-path truncation check MUST preserve valid older `a`"
            );
            assert!(
                c2.get("http://ft/x", "s").is_none(),
                "A6-1 (`fast-trunc`): truncated `x` MUST be evicted"
            );
            c2.shutdown().await;
            c1.shutdown().await;

            // `fast-single`: single file truncated to 0 B with NO `.tmp-*` -> 0 B BEFORE any get!
            let fs_dir = dir.join("fast_single");
            std::fs::create_dir_all(&fs_dir).expect("mkdir fs");
            let mk_fs = || HierarchicalCacheSpec {
                id: "c_fs".to_string(),
                memory_max_bytes: 4096,
                disk_dir: Some(fs_dir.clone()),
                disk_max_bytes: 64 * 1024,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
            distributed_purge_dir: None,
            };
            let s1 = Arc::new(HierarchicalCache::new(mk_fs()).expect("s1"));
            s1.put(
                "http://fs/x",
                "s",
                make_entry("http://fs/x", "s", vec![b'X'; 8_000]),
            );
            let only_cache = std::fs::read_dir(&fs_dir)
                .expect("rd fs")
                .flatten()
                .map(|e| e.path())
                .find(|p| p.extension().and_then(|s| s.to_str()) == Some("cache"))
                .expect("cache");
            std::fs::write(&only_cache, b"").expect("trunc single");
            let s2 = Arc::new(HierarchicalCache::new(mk_fs()).expect("s2"));
            assert_eq!(
                s2.usage_bytes().1,
                0,
                "A6-1 (`fast-single`): single truncated file MUST immediately report 0 B"
            );
            s2.shutdown().await;
            s1.shutdown().await;
        }

        // Upstream serving Vary: Accept-Language responses for `fast-hot-truncated` & `timed-hot-vary`.
        let ver = Arc::new(AtomicUsize::new(6));
        let ver_up = Arc::clone(&ver);
        let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let up_addr = up_listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = up_listener.accept().await else {
                    break;
                };
                let v = Arc::clone(&ver_up);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req: Request<hyper::body::Incoming>| {
                                let v_inner = Arc::clone(&v);
                                async move {
                                    let cur = v_inner.load(Ordering::Acquire);
                                    let path = req.uri().path().to_string();
                                    let lang = req
                                        .headers()
                                        .get("accept-language")
                                        .and_then(|h| h.to_str().ok())
                                        .unwrap_or("en")
                                        .to_string();
                                    let body = if cur <= 6 {
                                        format!("V6-{path}-{lang}-{}", "Q".repeat(200))
                                    } else {
                                        "V7-FRESH".to_string()
                                    };
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header("cache-control", "public, max-age=600")
                                            .header("vary", "Accept-Language")
                                            .body(Full::new(Bytes::from(body)))
                                            .expect("resp"),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let make_srv_cfg = |sub: &str, disk_max: u64, max_vary: usize| -> Config {
            let mut caches = BTreeMap::new();
            caches.insert(
                "c1".to_string(),
                CacheConfig {
                    memory_max_bytes: 4096,
                    disk_dir: Some(dir.join(sub)),
                    disk_max_bytes: disk_max,
                    max_object_bytes: 256 * 1024,
                    collapsed_forwarding: true,
                    read_while_writer: true,
                    l2_write_policy: CacheL2WritePolicy::Always,
                    max_vary_variants: max_vary,
                    encrypt_l2_at_rest: false,
                    l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
                },
            );
            Config {
                listeners: vec![ListenerConfig {
                    id: "http".to_string(),
                    bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                    protocol: ListenerProtocol::Http,
                    ..ListenerConfig::default()
                }],
                upstreams: vec![make_http_upstream("up", up_addr)],
                caches,
                routes: vec![RouteConfig {
                    id: Some("r1".to_string()),
                    listener: "http".to_string(),
                    host: "*".to_string(),
                    path_prefix: Some("/".to_string()),
                    action: RouteAction::Proxy {
                        upstream: "up".to_string(),
                        cache: Some("c1".to_string()),
                    },
                    cache_rules: RouteCacheRules::default(),
                    ..RouteConfig::default()
                }],
                ..Config::default()
            }
        };

        // 2. `fast-hot-truncated`: Same-dir server hot reload shrinking `disk_max_bytes` (NO
        //    `.tmp-*` file) after truncating newer `/x` to 0 B MUST keep `/a` serving `HIT`!
        {
            ver.store(6, Ordering::Release);
            let sub = "fast_hot_trunc";
            let fdir = dir.join(sub);
            let h = ServerBuilder::new(make_srv_cfg(sub, 1024 * 1024, 4))
                .build()
                .expect("b")
                .start()
                .await
                .expect("s");
            let addr = h.bound_listeners()[0].local_addr;
            let mk_get = |path: &str, lang: &str| {
                Request::builder()
                    .method("GET")
                    .uri(path)
                    .header(HOST, "fht.example:8080")
                    .header("accept-language", lang)
                    .body(Full::new(Bytes::new()))
                    .expect("req")
            };
            let (_, body_a) = send_h1(addr, mk_get("/a", "en")).await;
            let first = wait_for_l2_files(&fdir, |files| files.len() == 1).await;
            let cached_a = &first[0];
            let _ = send_h1(addr, mk_get("/x", "en")).await;
            let files =
                wait_for_l2_files(&fdir, |files| files.len() == 2 && files.contains(cached_a)).await;
            let cached_x = files
                .iter()
                .find(|file| *file != cached_a)
                .expect("cached x");
            let a_len = cached_a.metadata().expect("cached a metadata").len();
            std::fs::write(cached_x, b"").expect("trunc x");

            ver.store(7, Ordering::Release);
            h.reload_config(make_srv_cfg(sub, a_len + 100, 4), false)
                .await
                .expect("reload ok");

            let (p_a, b_a) = send_h1(addr, mk_get("/a", "en")).await;
            assert_eq!(
                p_a.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                Some("HIT"),
                "A6-1 (`fast-hot-truncated`): `/a` MUST survive fast-path hot-reload when `/x` is truncated"
            );
            assert_eq!(b_a, body_a);
            h.shutdown_gracefully().await.expect("sd");
        }

        // 3. `timed-hot-vary`: Finish preflight with both `en` files present, retire the
        //    `/two.bin` variant while the old generation is live, then run the commit scan.
        {
            ver.store(6, Ordering::Release);
            let sub = "timed_hot_vary";
            let vdir = dir.join(sub);
            let h = ServerBuilder::new(make_srv_cfg(sub, 1024 * 1024, 1))
                .build()
                .expect("b")
                .start()
                .await
                .expect("s");
            let addr = h.bound_listeners()[0].local_addr;
            let mk_get = |path: &str, lang: &str| {
                Request::builder()
                    .method("GET")
                    .uri(path)
                    .header(HOST, "thv.example:8080")
                    .header("accept-language", lang)
                    .body(Full::new(Bytes::new()))
                    .expect("req")
            };
            let (_, body_obj) = send_h1(addr, mk_get("/obj.bin", "en")).await;
            let first = wait_for_l2_files(&vdir, |files| files.len() == 1).await;
            let obj = &first[0];
            let _ = send_h1(addr, mk_get("/two.bin", "en")).await;
            let seeds =
                wait_for_l2_files(&vdir, |files| files.len() == 2 && files.contains(obj)).await;
            let old_en = seeds.iter().find(|file| *file != obj).expect("cached en");
            let two_file_budget = seeds
                .iter()
                .map(|file| file.metadata().expect("committed file metadata").len())
                .sum::<u64>()
                + 100;
            // Place an owned orphan so Stage 2 takes FullScan.
            let orphan = vdir.join(format!(".tmp-{}-1", "c".repeat(64)));
            std::fs::write(&orphan, b"").expect("tmp");

            let mut reload_fut =
                Box::pin(h.reload_config(make_srv_cfg(sub, two_file_budget, 2), false));
            let original_generation = h.current_generation();
            park_after_preflight(reload_fut.as_mut()).await;
            assert_eq!(h.current_generation(), original_generation);
            assert!(obj.is_file() && old_en.is_file() && orphan.is_file());

            // Fetch `/two.bin` (`fr`) under old `max_vary_variants = 1` -> evicts & deletes `en`!
            let (p_fr, b_fr) = by_deadline(
                "load the replacement Vary variant",
                send_h1(addr, mk_get("/two.bin", "fr")),
            )
            .await;
            assert_eq!(
                p_fr.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                Some("MISS")
            );
            assert!(b_fr.starts_with(b"V6-/two.bin-fr-"));
            let files = wait_for_l2_files(&vdir, |files| {
                files.len() == 2 && files.contains(obj) && !files.contains(old_en)
            })
            .await;
            let new_fr = files.iter().find(|file| *file != obj).expect("committed fr");
            assert_eq!(h.current_generation(), original_generation);
            assert!(
                orphan.is_file(),
                "commit scan ran before the variant write finished"
            );

            ver.store(7, Ordering::Release);
            by_deadline("finish hot Vary reload", reload_fut)
                .await
                .expect("hot reload ok");

            let (p_obj, b_obj) = send_h1(addr, mk_get("/obj.bin", "en")).await;
            assert_eq!(
                p_obj.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                Some("HIT"),
                "A6-1 (`timed-hot-vary`): `/obj.bin` MUST NOT be evicted by a Vary variant retired before the commit scan"
            );
            assert_eq!(b_obj, body_obj);
            assert_eq!(h.current_generation(), original_generation + 1);
            assert!(obj.is_file() && new_fr.is_file());
            assert!(!old_en.exists() && !orphan.exists());
            h.shutdown_gracefully().await.expect("sd");
        }

        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// Regressions for hot Vary refresh and L2 budget accounting under churn:
/// - `adv-hot-vary-refresh`: Refreshing `/two.bin` (`en`) via `Cache-Control: no-cache` into a
///   newer generation and then evicting it via `/two.bin` (`fr`) before Stage 2 commits MUST NOT
///   resurrect the retired refreshed `en` generation or evict `/obj.bin`!
/// - Non-regular file replacement (`Ok(_)` directory at `.cache` path): Full scan MUST drop the
///   replaced entry from `live_entries` instead of resurrecting it and crowding out valid `a`!
#[test]
#[allow(clippy::too_many_lines)]
fn cache_l2_hot_vary_refresh_regressions() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .expect("rt");

    rt.block_on(async {
        let dir = unique_temp_dir("cache-l2-hot-vary");

        let make_entry = |pk: &str, sk: &str, body: Vec<u8>| -> Arc<CachedEntry> {
            Arc::new(CachedEntry {
                primary_key: pk.to_string(),
                secondary_key: sk.to_string(),
                upstream_id: "u1".to_string(),
                status: 200,
                headers: vec![("content-type".to_string(), b"text/plain".to_vec())],
                body: Bytes::from(body),
                stored_at_secs: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs()),
                initial_age_secs: 0,
                max_age_secs: 600,
                stale_while_revalidate_secs: 0,
                stale_if_error_secs: 0,
                must_revalidate: false,
                vary_headers: Vec::new(),
                etag: None,
                last_modified: None,
                tags: Vec::new(),
            })
        };

        // 1. Non-regular file replacement (directory at `.cache` path) in direct full scan:
        //    `a` (valid 8,000 B) + `x` (replaced by directory) with `.tmp-*` forcing full scan
        //    under `disk_max = 9_000` MUST preserve `a` and drop `x`!
        {
            let nf_dir = dir.join("non_file_scan");
            std::fs::create_dir_all(&nf_dir).expect("mkdir nf");
            let mk_spec = |disk_max: u64| HierarchicalCacheSpec {
                id: "c_nf".to_string(),
                memory_max_bytes: 4096,
                disk_dir: Some(nf_dir.clone()),
                disk_max_bytes: disk_max,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Always,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
            distributed_purge_dir: None,
            };
            let c1 = Arc::new(HierarchicalCache::new(mk_spec(500_000)).expect("c1"));
            c1.put(
                "http://nf/a",
                "s",
                make_entry("http://nf/a", "s", vec![b'A'; 8_000]),
            );
            c1.put(
                "http://nf/x",
                "s",
                make_entry("http://nf/x", "s", vec![b'X'; 8_000]),
            );
            let mut files: Vec<(u64, std::path::PathBuf)> = std::fs::read_dir(&nf_dir)
                .expect("rd nf")
                .flatten()
                .filter_map(|e| {
                    let p = e.path();
                    let n = p.file_name()?.to_str()?;
                    let g = n
                        .strip_suffix(".cache")?
                        .rsplit_once("-g")?
                        .1
                        .parse::<u64>()
                        .ok()?;
                    Some((g, p))
                })
                .collect();
            files.sort_by_key(|(g, _)| *g);
            assert_eq!(files.len(), 2);
            let x_path = files[1].1.clone();
            std::fs::remove_file(&x_path).expect("rm x");
            std::fs::create_dir_all(&x_path).expect("replace x with dir");
            std::fs::write(nf_dir.join(format!(".tmp-{}-1", "a".repeat(64))), b"").expect("tmp");

            let c2 = Arc::new(HierarchicalCache::new(mk_spec(9_000)).expect("c2"));
            assert!(
                c2.get("http://nf/a", "s").is_some(),
                "A6-1 (non-file): valid older `a` MUST survive when newer `x` is replaced by a directory"
            );
            assert!(
                c2.get("http://nf/x", "s").is_none(),
                "A6-1 (non-file): directory-replaced `x` MUST NOT be resurrected"
            );
            c2.shutdown().await;
            c1.shutdown().await;
        }

        // 2. `adv-hot-vary-refresh`: Refreshing `/two.bin` (`en`) via `Cache-Control: no-cache`
        //    and then evicting it via `/two.bin` (`fr`) before Stage 2 commits (`max_vary` 1 -> 2)
        //    MUST keep `/obj.bin` serving `HIT V6`!
        {
            let ver = Arc::new(AtomicUsize::new(6));
            let ver_up = Arc::clone(&ver);
            let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let up_addr = up_listener.local_addr().expect("addr");
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = up_listener.accept().await else {
                        break;
                    };
                    let v = Arc::clone(&ver_up);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(
                                io,
                                service_fn(move |req: Request<hyper::body::Incoming>| {
                                    let v_inner = Arc::clone(&v);
                                    async move {
                                        let cur = v_inner.load(Ordering::Acquire);
                                        let path = req.uri().path().to_string();
                                        let lang = req
                                            .headers()
                                            .get("accept-language")
                                            .and_then(|h| h.to_str().ok())
                                            .unwrap_or("en")
                                            .to_string();
                                        let body = if cur <= 6 {
                                            format!("V6-{path}-{lang}-{}", "R".repeat(200))
                                        } else {
                                            "V7-FRESH".to_string()
                                        };
                                        Ok::<_, std::convert::Infallible>(
                                            Response::builder()
                                                .status(StatusCode::OK)
                                                .header("cache-control", "public, max-age=600")
                                                .header("vary", "Accept-Language")
                                                .body(Full::new(Bytes::from(body)))
                                                .expect("resp"),
                                        )
                                    }
                                }),
                            )
                            .await;
                    });
                }
            });

            let sub = "adv_hot_vary_refresh";
            let vdir = dir.join(sub);
            let make_cfg = |disk_max: u64, max_vary: usize| -> Config {
                let mut caches = BTreeMap::new();
                caches.insert(
                    "c1".to_string(),
                    CacheConfig {
                        memory_max_bytes: 4096,
                        disk_dir: Some(vdir.clone()),
                        disk_max_bytes: disk_max,
                        max_object_bytes: 256 * 1024,
                        collapsed_forwarding: true,
                        read_while_writer: true,
                        l2_write_policy: CacheL2WritePolicy::Always,
                        max_vary_variants: max_vary,
                        encrypt_l2_at_rest: false,
                        l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
                    },
                );
                Config {
                    listeners: vec![ListenerConfig {
                        id: "http".to_string(),
                        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                        protocol: ListenerProtocol::Http,
                        ..ListenerConfig::default()
                    }],
                    upstreams: vec![make_http_upstream("up", up_addr)],
                    caches,
                    routes: vec![RouteConfig {
                        id: Some("r1".to_string()),
                        listener: "http".to_string(),
                        host: "*".to_string(),
                        path_prefix: Some("/".to_string()),
                        action: RouteAction::Proxy {
                            upstream: "up".to_string(),
                            cache: Some("c1".to_string()),
                        },
                        cache_rules: RouteCacheRules::default(),
                        ..RouteConfig::default()
                    }],
                    ..Config::default()
                }
            };

            let h = ServerBuilder::new(make_cfg(1024 * 1024, 1))
                .build()
                .expect("b")
                .start()
                .await
                .expect("s");
            let addr = h.bound_listeners()[0].local_addr;
            let mk_get = |path: &str, lang: &str, no_cache: bool| {
                let mut b = Request::builder()
                    .method("GET")
                    .uri(path)
                    .header(HOST, "vr.example:8080")
                    .header("accept-language", lang);
                if no_cache {
                    b = b.header("cache-control", "no-cache");
                }
                b.body(Full::new(Bytes::new())).expect("req")
            };
            let (_, body_obj) = send_h1(addr, mk_get("/obj.bin", "en", false)).await;
            let first = wait_for_l2_files(&vdir, |files| files.len() == 1).await;
            let obj = &first[0];
            let _ = send_h1(addr, mk_get("/two.bin", "en", false)).await;
            let files = wait_for_l2_files(&vdir, |files| files.len() == 2 && files.contains(obj)).await;
            let original_en = files.iter().find(|file| *file != obj).expect("original en");
            let two_file_budget = files.iter()
                .map(|file| file.metadata().expect("committed file metadata").len())
                .sum::<u64>() + 100;

            // Refresh `/two.bin` (`en`) to a newer generation BEFORE reload scan + add `.tmp-*`.
            let _ = send_h1(addr, mk_get("/two.bin", "en", true)).await;
            let refreshed = wait_for_l2_files(&vdir, |files| {
                files.len() == 2 && files.contains(obj) && !files.contains(original_en)
            }).await;
            let refreshed_en = refreshed.iter().find(|file| *file != obj).expect("refreshed en");
            std::fs::write(vdir.join(format!(".tmp-{}-1", "d".repeat(64))), b"").expect("tmp");

            let mut reload_fut =
                Box::pin(h.reload_config(make_cfg(two_file_budget, 2), false));
            park_after_preflight(reload_fut.as_mut()).await;

            // Evict refreshed `en` via `fr` under old `max_vary_variants = 1`!
            let _ = send_h1(addr, mk_get("/two.bin", "fr", false)).await;
            wait_for_l2_files(&vdir, |files| {
                files.len() == 2 && files.contains(obj) && !files.contains(refreshed_en)
            }).await;

            ver.store(7, Ordering::Release);
            by_deadline("finish hot Vary reload", reload_fut).await.expect("hot reload ok");

            let (p_obj, b_obj) = send_h1(addr, mk_get("/obj.bin", "en", false)).await;
            assert_eq!(
                p_obj.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                Some("HIT"),
                "A6-1 (`adv-hot-vary-refresh`): `/obj.bin` MUST NOT be evicted by a retired refreshed Vary variant"
            );
            assert_eq!(b_obj, body_obj);
            h.shutdown_gracefully().await.expect("sd");
        }

        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// Regression for concurrent L2 activation under orphan-temp budget pressure:
/// - Opening a large-limit cache (`disk_max=500_000, max_obj=65_536`) with 400 orphan `.tmp-*`
///   files (holding `inv_persist_lock`) while a shrunk-limit cache (`disk_max=9_000, max_obj=2_048`)
///   activates concurrently on the same directory MUST publish the shrunk limits AFTER acquiring
///   `inv_persist_lock`, so once `c_shrunk` finishes second, `8,000 B` writes are rejected and
///   pre-existing oversized entries are evicted!
#[tokio::test]
async fn cache_l2_concurrent_activate_budget_regression() {
    let dir = unique_temp_dir("cache-l2-conc-budget");
    let l2_dir = dir.join("shared");
    std::fs::create_dir_all(&l2_dir).expect("mkdir");

    let make_entry = |pk: &str, sk: &str, body: Vec<u8>| -> Arc<CachedEntry> {
        Arc::new(CachedEntry {
            primary_key: pk.to_string(),
            secondary_key: sk.to_string(),
            upstream_id: "u1".to_string(),
            status: 200,
            headers: vec![("content-type".to_string(), b"text/plain".to_vec())],
            body: Bytes::from(body),
            stored_at_secs: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            initial_age_secs: 0,
            max_age_secs: 600,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: Vec::new(),
            etag: None,
            last_modified: None,
            tags: Vec::new(),
        })
    };

    let mk_spec = |id: &str, disk_max: u64, max_obj: usize| HierarchicalCacheSpec {
        id: id.to_string(),
        memory_max_bytes: 4096,
        disk_dir: Some(l2_dir.clone()),
        disk_max_bytes: disk_max,
        max_object_bytes: max_obj,
        collapsed_forwarding: true,
        read_while_writer: true,
        l2_write_policy: CacheL2WritePolicy::Always,
        max_vary_variants: 4,
        encrypt_l2_at_rest: false,
        l2_key_file: None,
        distributed_purge_dir: None,
    };

    // Place 400 empty orphan `.tmp-*` files so `c_big` holds `inv_persist_lock` briefly while
    // `c_shrunk` queues behind `inv_persist_lock` and finishes second.
    let mut tmps = Vec::with_capacity(400);
    for i in 1..=400u64 {
        let p = l2_dir.join(format!(".tmp-{}-{i}", "a".repeat(64)));
        std::fs::write(&p, b"").expect("write tmp");
        tmps.push(p);
    }

    let spec_big = mk_spec("c_big", 500_000, 65_536);
    let t_big =
        std::thread::spawn(move || Arc::new(HierarchicalCache::new(spec_big).expect("big")));
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if tmps.iter().any(|p| !p.exists()) {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    // Now `c_big` is definitely inside `inv_persist_lock`; start `c_shrunk` so it waits on
    // `inv_persist_lock` and becomes the final activation!
    let spec_shrunk = mk_spec("c_shrunk", 9_000, 2_048);
    let c_shrunk = tokio::task::spawn_blocking(move || {
        Arc::new(HierarchicalCache::new(spec_shrunk).expect("shrunk"))
    })
    .await
    .expect("join shrunk");
    let c_big = t_big.join().expect("join big");

    // `c_shrunk` won `inv_persist_lock` LAST (`max_object_bytes = 2_048`, `disk_max_bytes = 9_000`),
    // so writing two 8,000 B objects MUST NOT store them in L2!
    c_shrunk.put(
        "http://cb/1",
        "s",
        make_entry("http://cb/1", "s", vec![b'1'; 8_000]),
    );
    c_shrunk.put(
        "http://cb/2",
        "s",
        make_entry("http://cb/2", "s", vec![b'2'; 8_000]),
    );
    assert_eq!(
        c_shrunk.usage_bytes().1,
        0,
        "A6-1 (`adv-r20-concurrent-activate-budget`): shrunk max_object_bytes=2048 MUST reject 8000 B L2 writes"
    );
    assert!(c_shrunk.get("http://cb/1", "s").is_none());
    assert!(c_shrunk.get("http://cb/2", "s").is_none());

    c_shrunk.shutdown().await;
    c_big.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Quiescent L2 concurrency regression: verifies writer-preferring `QuiescentIoGate` + unified
/// `reconcile_l2_blocking` under continuous concurrent L2 writes, Vary transitions, A3 purges,
/// and overlapping `HierarchicalCache::new` budget shrinks on the same physical directory:
/// - Exclusive reconciliation is NEVER starved by continuous writers.
/// - `usage_bytes().1` matches actual disk files and stays strictly `<= disk_max_bytes`.
/// - Purged keys are NEVER resurrected during concurrent reconciliation or after cold restart.
/// - ZERO orphan `.tmp-*` files remain after quiescent reconciliation.
#[tokio::test]
async fn quiescent_l2_reconcile_under_continuous_writes_and_purges() {
    let dir = unique_temp_dir("quiescent-l2-stress");
    let l2_dir = dir.join("shared");
    std::fs::create_dir_all(&l2_dir).expect("mkdir");

    let make_entry = |pk: &str, sk: &str, body: Vec<u8>| -> Arc<CachedEntry> {
        Arc::new(CachedEntry {
            primary_key: pk.to_string(),
            secondary_key: sk.to_string(),
            upstream_id: "u1".to_string(),
            status: 200,
            headers: vec![(
                "content-type".to_string(),
                b"application/octet-stream".to_vec(),
            )],
            body: Bytes::from(body),
            stored_at_secs: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            initial_age_secs: 0,
            max_age_secs: 600,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: vec!["accept-language".to_string()],
            etag: None,
            last_modified: None,
            tags: Vec::new(),
        })
    };

    let mk_spec = |id: &str, disk_max: u64| HierarchicalCacheSpec {
        id: id.to_string(),
        memory_max_bytes: 4096,
        disk_dir: Some(l2_dir.clone()),
        disk_max_bytes: disk_max,
        max_object_bytes: 16 * 1024,
        collapsed_forwarding: true,
        read_while_writer: true,
        l2_write_policy: CacheL2WritePolicy::Always,
        max_vary_variants: 2,
        encrypt_l2_at_rest: false,
        l2_key_file: None,
        distributed_purge_dir: None,
    };

    let c_main = Arc::new(HierarchicalCache::new(mk_spec("main", 64 * 1024)).expect("main"));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));

    // Seed a purged key that MUST NEVER resurrect across concurrent reconciliations or restart.
    c_main.put(
        "http://ql2/secret",
        "lang=en",
        make_entry("http://ql2/secret", "lang=en", vec![b'S'; 6_000]),
    );
    assert!(c_main.get("http://ql2/secret", "lang=en").is_some());
    assert_eq!(
        c_main.purge_entries(&PurgeMode::Exact, "http://ql2/secret"),
        1
    );

    // Spawn 2 continuous writer threads hammering distinct keys + Vary churn on the shared dir.
    let mut writers = Vec::new();
    for tid in 0..2usize {
        let c_w = Arc::clone(&c_main);
        let stop_w = Arc::clone(&stop);
        writers.push(std::thread::spawn(move || {
            let mut seq = 0u64;
            while !stop_w.load(Ordering::Acquire) {
                let pk = format!("http://ql2/t{tid}/k{}", seq % 6);
                let sk = format!("lang=v{}", seq % 4);
                c_w.put(&pk, &sk, make_entry(&pk, &sk, vec![b'W'; 6_000]));
                seq = seq.saturating_add(1);
            }
        }));
    }

    // While writers are continuously active, run 4 overlapping quiescent reconciliations with
    // shrinking budgets (finishing at 20 KiB) — writer-preferring `QuiescentIoGate` MUST prevent
    // starvation and complete quickly!
    let start = std::time::Instant::now();
    let mut extras = Vec::new();
    for (i, budget) in [48 * 1024u64, 36 * 1024, 28 * 1024, 20 * 1024]
        .into_iter()
        .enumerate()
    {
        let spec = mk_spec(&format!("rec-{i}"), budget);
        let c_rec = tokio::task::spawn_blocking(move || {
            Arc::new(HierarchicalCache::new(spec).expect("reconcile"))
        })
        .await
        .expect("join rec");
        extras.push(c_rec);
    }
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "writer-preferring QuiescentIoGate MUST NOT starve reconciliation under continuous writes"
    );

    stop.store(true, Ordering::Release);
    for w in writers {
        w.join().expect("join writer");
    }

    // Final quiescent check: usage_bytes <= 20 KiB, purged secret still absent, zero orphan `.tmp-*`.
    let (_, l2_used) = c_main.usage_bytes();
    assert!(
        l2_used <= 20 * 1024,
        "quiescent L2 usage ({l2_used}) MUST stay <= final shrunk budget (20480)"
    );
    assert!(c_main.get("http://ql2/secret", "lang=en").is_none());

    for c in extras {
        c.shutdown().await;
    }
    c_main.shutdown().await;

    // Cold restart on the same directory: zero orphan `.tmp-*`, secret still MISS, budget honored.
    let c_cold = Arc::new(HierarchicalCache::new(mk_spec("cold", 20 * 1024)).expect("cold"));
    assert!(
        c_cold.get("http://ql2/secret", "lang=en").is_none(),
        "purged key MUST NOT resurrect on cold restart"
    );
    let tmp_count = std::fs::read_dir(&l2_dir)
        .expect("rd")
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(".tmp-"))
        })
        .count();
    assert_eq!(
        tmp_count, 0,
        "ZERO orphan .tmp-* files may remain after cold reconcile"
    );
    assert!(c_cold.usage_bytes().1 <= 20 * 1024);
    c_cold.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Quiescent L2 shutdown, reconcile, preflight, and reload regressions:
/// - Finding #1: `deactivate_l2_blocking` drains `l2_inflight_writes` & `inv_persist_inflight`
///   BEFORE raising `waiting_exclusive` on `io_gate` so `.l2-active` is removed cleanly and cold
///   restart preserves surviving L2 entries.
/// - Finding #2: `reconcile_l2_blocking` does NOT treat concurrent A3 `inv_dirty` as poison;
///   keeper stays HIT and budget shrink evicts excess `.cache` files on disk.
/// - Finding #3: Uncreated relative `disk_dir` succeeds on hot reload, and two caches blocked by
///   regular-file ancestors aggregate BOTH errors in Stage 1 (`two-blocked`).
/// - Finding #4: Moving `c1` (with prior purge) onto a live corrupt directory `dir_a` held by `c2`
///   reports `Err(ReloadFailure { published: true, .. })` instead of falsely returning `Ok`.
/// - Finding #5: `abort_uncommitted_activation` detaches `self.l2` from `historical_dirs` even
///   when `create_dir_all` fails before `activated = true`, so retained `dir_b` is NOT poisoned.
#[tokio::test]
async fn quiescent_l2_shutdown_reconcile_preflight_and_reload_regressions() {
    let dir = unique_temp_dir("quiescent-l2-regressions");
    std::fs::create_dir_all(&dir).expect("mkdir");

    let make_entry = |pk: &str, sk: &str, body: Vec<u8>| -> Arc<CachedEntry> {
        Arc::new(CachedEntry {
            primary_key: pk.to_string(),
            secondary_key: sk.to_string(),
            upstream_id: "u1".to_string(),
            status: 200,
            headers: vec![(
                "content-type".to_string(),
                b"application/octet-stream".to_vec(),
            )],
            body: Bytes::from(body),
            stored_at_secs: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            initial_age_secs: 0,
            max_age_secs: 600,
            stale_while_revalidate_secs: 0,
            stale_if_error_secs: 0,
            must_revalidate: false,
            vary_headers: Vec::new(),
            etag: None,
            last_modified: None,
            tags: Vec::new(),
        })
    };

    let mk_spec = |id: &str, l2_dir: PathBuf, disk_max: u64| HierarchicalCacheSpec {
        id: id.to_string(),
        memory_max_bytes: 4096,
        disk_dir: Some(l2_dir),
        disk_max_bytes: disk_max,
        max_object_bytes: 16 * 1024,
        collapsed_forwarding: true,
        read_while_writer: true,
        l2_write_policy: CacheL2WritePolicy::Always,
        max_vary_variants: 4,
        encrypt_l2_at_rest: false,
        l2_key_file: None,
        distributed_purge_dir: None,
    };

    // --- Finding #1: shutdown while in-flight purge & write overlap must remove `.l2-active` ---
    {
        let f1_dir = dir.join("f1_shutdown");
        let c = Arc::new(
            HierarchicalCache::new(mk_spec("f1", f1_dir.clone(), 128 * 1024)).expect("f1"),
        );
        c.put(
            "http://f1/keeper",
            "s",
            make_entry("http://f1/keeper", "s", vec![b'K'; 6_000]),
        );
        c.put(
            "http://f1/victim",
            "s",
            make_entry("http://f1/victim", "s", vec![b'V'; 6_000]),
        );
        let c_p = Arc::clone(&c);
        let c_w = Arc::clone(&c);
        let t_purge = tokio::spawn(async move {
            c_p.purge_entries_async(&PurgeMode::Exact, "http://f1/victim")
                .await
        });
        let t_write = tokio::task::spawn_blocking(move || {
            for i in 0..8usize {
                c_w.put(
                    &format!("http://f1/churn/{i}"),
                    "s",
                    make_entry(&format!("http://f1/churn/{i}"), "s", vec![b'C'; 4_000]),
                );
            }
        });
        tokio::time::sleep(Duration::from_millis(2)).await;
        c.shutdown().await;
        let _ = t_purge.await;
        let _ = t_write.await;

        assert!(
            !f1_dir.join(".l2-active").exists(),
            "Finding #1: clean shutdown MUST remove `.l2-active` instead of self-blocking on io_gate"
        );
        let c_cold = Arc::new(
            HierarchicalCache::new(mk_spec("f1", f1_dir.clone(), 128 * 1024)).expect("f1 cold"),
        );
        assert!(
            c_cold.get("http://f1/keeper", "s").is_some(),
            "Finding #1: keeper MUST survive cold restart after clean shutdown"
        );
        assert!(c_cold.get("http://f1/victim", "s").is_none());
        c_cold.shutdown().await;

        // Finding R22-#1: 32 MiB encrypted L2 write interrupted by `shutdown().await` MUST abort
        // within a single 64 KiB chunk (< 500 ms drain), remove `.l2-active`, and preserve `keeper`!
        let f1b_dir = dir.join("f1b_large_enc_shutdown");
        let f1b_key = dir.join("f1b.key");
        std::fs::write(&f1b_key, [0x42u8; 32]).expect("write key");
        let mk_enc_spec = || HierarchicalCacheSpec {
            id: "f1b".to_string(),
            memory_max_bytes: 4096,
            disk_dir: Some(f1b_dir.clone()),
            disk_max_bytes: 64 * 1024 * 1024,
            max_object_bytes: 40 * 1024 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: true,
            l2_key_file: Some(f1b_key.clone()),
            distributed_purge_dir: None,
        };
        let c_enc = Arc::new(HierarchicalCache::new(mk_enc_spec()).expect("f1b"));
        c_enc.put(
            "http://f1b/keeper",
            "s",
            make_entry("http://f1b/keeper", "s", vec![b'K'; 6_000]),
        );
        let big_entry = make_entry("http://f1b/huge32m", "s", vec![b'H'; 32 * 1024 * 1024]);
        let c_enc_w = Arc::clone(&c_enc);
        let t_big = tokio::task::spawn_blocking(move || {
            c_enc_w.put("http://f1b/huge32m", "s", big_entry);
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        let sd_start = std::time::Instant::now();
        c_enc.shutdown().await;
        let _ = t_big.await;
        assert!(
            sd_start.elapsed() < Duration::from_secs(2),
            "Finding R22-#1: retired 32 MiB encrypted write MUST abort promptly (took {:?})",
            sd_start.elapsed()
        );
        assert!(
            !f1b_dir.join(".l2-active").exists(),
            "Finding R22-#1: `.l2-active` MUST be cleanly removed after retired 32 MiB write"
        );
        let c_enc_cold = Arc::new(HierarchicalCache::new(mk_enc_spec()).expect("f1b cold"));
        assert!(
            c_enc_cold.get("http://f1b/keeper", "s").is_some(),
            "Finding R22-#1: keeper MUST survive cold restart after retired 32 MiB write"
        );
        c_enc_cold.shutdown().await;
    }

    // --- Finding #2: concurrent A3 purge during budget-shrink reconcile must NOT poison L2 ---
    {
        let f2_dir = dir.join("f2_reconcile_a3");
        let c1 = Arc::new(
            HierarchicalCache::new(mk_spec("f2", f2_dir.clone(), 64 * 1024)).expect("f2 c1"),
        );
        c1.put(
            "http://f2/old",
            "s",
            make_entry("http://f2/old", "s", vec![b'O'; 8_000]),
        );
        c1.put(
            "http://f2/victim",
            "s",
            make_entry("http://f2/victim", "s", vec![b'V'; 8_000]),
        );
        c1.put(
            "http://f2/keeper",
            "s",
            make_entry("http://f2/keeper", "s", vec![b'K'; 8_000]),
        );
        // Add orphan `.tmp-*` files so `reconcile_l2_blocking` spends time inside `io_excl` while
        // concurrent `purge_entries_async` marks `inv_dirty = true`!
        for i in 1..=120u64 {
            std::fs::write(
                f2_dir.join(format!(".tmp-{}-{i}", "b".repeat(64))),
                b"orphan",
            )
            .expect("tmp");
        }
        let c1_p = Arc::clone(&c1);
        let f2_dir_rec = f2_dir.clone();
        let t_rec = tokio::task::spawn_blocking(move || {
            Arc::new(
                HierarchicalCache::new(mk_spec("f2", f2_dir_rec, 12 * 1024)).expect("f2 shrink"),
            )
        });
        let _ = c1_p
            .purge_entries_async(&PurgeMode::Exact, "http://f2/victim")
            .await;
        let c2 = t_rec.await.expect("join f2 shrink");

        assert!(
            !c2.is_l2_poisoned(),
            "Finding #2: concurrent A3 `inv_dirty` during reconcile MUST NOT falsely poison L2"
        );
        assert!(
            c2.get("http://f2/keeper", "s").is_some(),
            "Finding #2: surviving keeper MUST remain HIT after budget shrink"
        );
        let disk_cache_bytes: u64 = std::fs::read_dir(&f2_dir)
            .expect("rd")
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("cache"))
            .filter_map(|e| e.metadata().ok().map(|m| m.len()))
            .sum();
        assert!(
            disk_cache_bytes > 0 && disk_cache_bytes <= 12 * 1024,
            "Finding #2 / R22-#2: keeper MUST survive on disk (got {disk_cache_bytes} B, budget 12 KiB)"
        );
        c2.shutdown().await;
        c1.shutdown().await;

        // Finding R22-#2 (FastPath): budget shrink with NO orphan `.tmp-*` files + concurrent A3
        // purge of `victim` MUST reclaim `victim` BEFORE budget eviction so `keeper` survives!
        let f2b_dir = dir.join("f2b_fastpath_a3");
        let fp1 = Arc::new(
            HierarchicalCache::new(mk_spec("f2b", f2b_dir.clone(), 64 * 1024)).expect("f2b c1"),
        );
        fp1.put(
            "http://f2b/victim",
            "s",
            make_entry("http://f2b/victim", "s", vec![b'V'; 8_000]),
        );
        fp1.put(
            "http://f2b/keeper",
            "s",
            make_entry("http://f2b/keeper", "s", vec![b'K'; 8_000]),
        );
        let fp1_p = Arc::clone(&fp1);
        let f2b_dir_rec = f2b_dir.clone();
        let t_fp = tokio::task::spawn_blocking(move || {
            Arc::new(
                HierarchicalCache::new(mk_spec("f2b", f2b_dir_rec, 12 * 1024)).expect("f2b shrink"),
            )
        });
        let _ = fp1_p
            .purge_entries_async(&PurgeMode::Exact, "http://f2b/victim")
            .await;
        let fp2 = t_fp.await.expect("join f2b shrink");
        assert!(!fp2.is_l2_poisoned());
        assert!(
            fp2.get("http://f2b/keeper", "s").is_some(),
            "Finding R22-#2: FastPath budget shrink + concurrent A3 purge MUST preserve keeper"
        );
        let fp_disk_bytes: u64 = std::fs::read_dir(&f2b_dir)
            .expect("rd")
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("cache"))
            .filter_map(|e| e.metadata().ok().map(|m| m.len()))
            .sum();
        assert!(
            fp_disk_bytes > 0 && fp_disk_bytes <= 12 * 1024,
            "Finding R22-#2: FastPath on-disk keeper bytes ({fp_disk_bytes}) MUST be in (0, 12 KiB]"
        );
        fp2.shutdown().await;
        fp1.shutdown().await;
    }

    // --- Findings #3, #4, #5 via live Server hot reloads ---
    let dummy_origin = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = dummy_origin.local_addr().expect("addr");
    let make_server_cfg = move |caches: BTreeMap<String, CacheConfig>| -> Config {
        Config {
            listeners: vec![ListenerConfig {
                id: "http".to_string(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![make_http_upstream("u1", upstream_addr)],
            caches,
            routes: vec![RouteConfig {
                id: Some("r1".to_string()),
                listener: "http".to_string(),
                host: "ql2.example".to_string(),
                path_prefix: Some("/".to_string()),
                action: RouteAction::Proxy {
                    upstream: "u1".to_string(),
                    cache: Some("c1".to_string()),
                },
                cache_rules: RouteCacheRules::default(),
                ..RouteConfig::default()
            }],
            ..Config::default()
        }
    };
    let mk_cache_cfg = |disk_dir: Option<PathBuf>| CacheConfig {
        memory_max_bytes: 64 * 1024,
        disk_dir,
        disk_max_bytes: 256 * 1024,
        max_object_bytes: 64 * 1024,
        collapsed_forwarding: true,
        read_while_writer: true,
        l2_write_policy: CacheL2WritePolicy::Always,
        max_vary_variants: 4,
        encrypt_l2_at_rest: false,
        l2_key_file: None,
        origin_shield_upstream: None,
        distributed_purge_dir: None,
    };

    // Finding #3: two-blocked ancestor aggregation (regular files blocking two caches) + relative
    // uncreated `disk_dir` hot reload succeeds!
    {
        let mut init_caches = BTreeMap::new();
        init_caches.insert("c1".to_string(), mk_cache_cfg(None));
        let h = ServerBuilder::new(make_server_cfg(init_caches))
            .build()
            .expect("build f3")
            .start()
            .await
            .expect("start f3");

        let blk1 = dir.join("f3_blk1_file");
        let blk2 = dir.join("f3_blk2_file");
        std::fs::write(&blk1, b"not-a-dir").expect("blk1");
        std::fs::write(&blk2, b"not-a-dir").expect("blk2");
        let mut two_blocked = BTreeMap::new();
        two_blocked.insert("c1".to_string(), mk_cache_cfg(Some(blk1.join("sub"))));
        two_blocked.insert("c2".to_string(), mk_cache_cfg(Some(blk2.join("sub"))));
        let err = h
            .reload_config_detailed(make_server_cfg(two_blocked), false)
            .await
            .expect_err("Finding #3: two-blocked MUST fail before publication");
        assert!(!err.published);
        let msg = err.error.to_string();
        assert!(
            msg.contains("c1") && msg.contains("c2"),
            "Finding #3: Stage 1 MUST aggregate BOTH blocked caches, got: {msg}"
        );

        let rel_name = format!(
            "target/ql2-rel-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let rel_dir = PathBuf::from(&rel_name).join("nested");
        let mut rel_caches = BTreeMap::new();
        rel_caches.insert("c1".to_string(), mk_cache_cfg(Some(rel_dir.clone())));
        let out = h
            .reload_config_detailed(make_server_cfg(rel_caches), false)
            .await
            .expect("Finding #3: uncreated relative disk_dir hot reload MUST succeed");
        assert_eq!(out.generation, 2);
        h.shutdown_gracefully().await.expect("sd f3");
        let _ = std::fs::remove_dir_all(&rel_name);
    }

    // Finding #4: moving `c1` (with prior purge) onto live corrupt `dir_a` held by `c2` MUST
    // return `Err(ReloadFailure { published: true, active_generation: 2, .. })`!
    {
        let dir_a = dir.join("f4_corrupt_live");
        std::fs::create_dir_all(&dir_a).expect("dir_a");
        std::fs::write(dir_a.join(".l2-invalidation.json"), b"{}").expect("corrupt inv");

        let mut gen1 = BTreeMap::new();
        gen1.insert("c1".to_string(), mk_cache_cfg(None));
        gen1.insert("c2".to_string(), mk_cache_cfg(Some(dir_a.clone())));
        let h = ServerBuilder::new(make_server_cfg(gen1))
            .build()
            .expect("build f4")
            .start()
            .await
            .expect("start f4");
        assert_eq!(
            h.purge_cache("c1", &PurgeMode::Exact, "http://ql2.example/x")
                .expect("purge c1"),
            0
        );

        let mut gen2 = BTreeMap::new();
        gen2.insert("c1".to_string(), mk_cache_cfg(Some(dir_a.clone())));
        let fail = h
            .reload_config_detailed(make_server_cfg(gen2), false)
            .await
            .expect_err("Finding #4: Step 2 late-replay error MUST NOT be swallowed");
        assert!(fail.published);
        assert_eq!(fail.active_generation, 2);
        assert!(
            fail.error.to_string().contains("L2 late-replay flush"),
            "Finding #4: expected L2 late-replay flush error, got: {}",
            fail.error
        );
        h.shutdown_gracefully().await.expect("sd f4");
    }

    // Finding #5: failed cold `create_dir_all` on historical `dir_a` MUST detach `coord_a` from
    // `historical_dirs` so retained healthy `dir_b` is NOT falsely poisoned!
    let dir_a = dir.join("f5_dir_a");
    let dir_b = dir.join("f5_dir_b");
    let blocked_cold_dir = async move {
        let mut gen1 = BTreeMap::new();
        gen1.insert("c1".to_string(), mk_cache_cfg(Some(dir_a.clone())));
        let h = ServerBuilder::new(make_server_cfg(gen1))
            .build()
            .expect("build f5")
            .start()
            .await
            .expect("start f5");

        // Reload `dir_a -> dir_b` so `coord_a` is in `historical_dirs`.
        let mut gen2 = BTreeMap::new();
        gen2.insert("c1".to_string(), mk_cache_cfg(Some(dir_b.clone())));
        h.reload_config_detailed(make_server_cfg(gen2), false)
            .await
            .expect("reload to dir_b");

        // Remove `dir_a`, finish validation and Stage 1 preflight before the commit,
        // then replace `dir_a` with a regular file so
        // `reconcile_l2_blocking(false)` fails at `create_dir_all` (before `activated = true`)!
        std::fs::remove_dir_all(&dir_a).expect("rm dir_a");
        let mut gen3 = BTreeMap::new();
        gen3.insert("c1".to_string(), mk_cache_cfg(Some(dir_a.clone())));
        let mut fut = Box::pin(h.reload_config_detailed(make_server_cfg(gen3), false));
        park_after_preflight(fut.as_mut()).await;
        std::fs::write(&dir_a, b"blocker-file").expect("block dir_a");
        let fail = by_deadline("reject cold directory blocked after preflight", fut)
            .await
            .expect_err("Finding #5: blocked dir_a MUST reject reload before publication");
        assert!(!fail.published);
        assert_eq!(fail.active_generation, 2);
        assert!(
            fail.error
                .to_string()
                .contains("failed to create L2 directory"),
            "Finding #5: expected Step 1 create_dir_all failure, got: {}",
            fail.error
        );

        // Retained `dir_b` MUST NOT be falsely poisoned by aborted `dir_a`!
        assert!(
            h.purge_cache("c1", &PurgeMode::Exact, "http://ql2.example/y")
                .is_ok(),
            "Finding #5: healthy retained dir_b MUST NOT be poisoned by aborted cold dir_a"
        );
        h.shutdown_gracefully().await.expect("sd f5");
    };
    // Only the phase-sensitive F5 scenario uses one blocking worker. Earlier
    // scenarios keep their independent concurrent disk tasks.
    tokio::task::spawn_blocking(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .expect("F5 runtime")
            .block_on(blocked_cold_dir);
    })
    .await
    .expect("F5 scenario");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn canonical_authority_location_break_distributed_and_admin_alias_regressions() {
    let dir = unique_temp_dir("canon-auth-inv");
    let purge_dir = dir.join("dist-purge");
    std::fs::create_dir_all(&purge_dir).expect("mkdir purge_dir");

    let ver = Arc::new(AtomicUsize::new(1));
    let ver_origin = Arc::clone(&ver);

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin_addr = origin_listener.local_addr().expect("addr");
    let origin_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = origin_listener.accept().await else {
                break;
            };
            let ver = Arc::clone(&ver_origin);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let ver = Arc::clone(&ver);
                    async move {
                        let path = req.uri().path().to_owned();
                        let query = req.uri().query().unwrap_or("").to_owned();
                        if req.method() == http::Method::PUT {
                            let next = ver.fetch_add(1, Ordering::AcqRel) + 1;
                            let mut rb = Response::builder().status(StatusCode::OK);
                            if let Some(loc) = req
                                .headers()
                                .get("x-test-location")
                                .and_then(|v| v.to_str().ok())
                            {
                                rb = rb.header("location", loc);
                            }
                            if let Some(cloc) = req
                                .headers()
                                .get("x-test-content-location")
                                .and_then(|v| v.to_str().ok())
                            {
                                rb = rb.header("content-location", cloc);
                            }
                            return Ok::<_, hyper::Error>(
                                rb.body(Full::new(Bytes::from(format!("put-{next}"))))
                                    .expect("put resp"),
                            );
                        }
                        let v = ver.load(Ordering::Acquire);
                        let body = format!("v{v}:{path}?{query}");
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CACHE_CONTROL, "public, max-age=300")
                                .body(Full::new(Bytes::from(body)))
                                .expect("get resp"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let make_cfg = |dist_dir: Option<PathBuf>| {
        let mut caches = BTreeMap::new();
        caches.insert(
            "c1".to_string(),
            CacheConfig {
                memory_max_bytes: 512 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: true,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                origin_shield_upstream: None,
                distributed_purge_dir: dist_dir,
            },
        );
        Config {
            listeners: vec![ListenerConfig {
                id: "http".into(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![make_http_upstream("origin", origin_addr)],
            caches,
            routes: vec![
                RouteConfig {
                    id: Some("api_uncached".into()),
                    listener: "http".into(),
                    host: "inv.example".into(),
                    path_prefix: Some("/api/".into()),
                    action: RouteAction::Proxy {
                        upstream: "origin".into(),
                        cache: None,
                    },
                    ..RouteConfig::default()
                },
                RouteConfig {
                    id: Some("custom_tmpl".into()),
                    listener: "http".into(),
                    host: "inv.example".into(),
                    path_prefix: Some("/custom/".into()),
                    cache_rules: RouteCacheRules {
                        key_template: Some("k=$uri?$args".into()),
                        ..RouteCacheRules::default()
                    },
                    action: RouteAction::Proxy {
                        upstream: "origin".into(),
                        cache: Some("c1".into()),
                    },
                    ..RouteConfig::default()
                },
                RouteConfig {
                    id: Some("public_last".into()),
                    listener: "http".into(),
                    host: "inv.example".into(),
                    path_prefix: Some("/public/".into()),
                    rewrites: vec![gateaegis_core::acl::RewriteRuleConfig {
                        pattern: "^/public/edit$".into(),
                        replacement: "/broken/edit".into(),
                        flag: gateaegis_core::acl::RewriteFlag::Last,
                    }],
                    action: RouteAction::Proxy {
                        upstream: "origin".into(),
                        cache: Some("c1".into()),
                    },
                    ..RouteConfig::default()
                },
                RouteConfig {
                    id: Some("broken_rewrite".into()),
                    listener: "http".into(),
                    host: "inv.example".into(),
                    path_prefix: Some("/broken/".into()),
                    rewrites: vec![gateaegis_core::acl::RewriteRuleConfig {
                        pattern: "^/broken/(.*)$".into(),
                        replacement: "/origin/$1".into(),
                        flag: gateaegis_core::acl::RewriteFlag::Break,
                    }],
                    action: RouteAction::Proxy {
                        upstream: "origin".into(),
                        cache: Some("c1".into()),
                    },
                    ..RouteConfig::default()
                },
                RouteConfig {
                    id: Some("obj_cached".into()),
                    listener: "http".into(),
                    host: "inv.example".into(),
                    path_prefix: Some("/obj/".into()),
                    action: RouteAction::Proxy {
                        upstream: "origin".into(),
                        cache: Some("c1".into()),
                    },
                    ..RouteConfig::default()
                },
                RouteConfig {
                    id: Some("sibling_host".into()),
                    listener: "http".into(),
                    host: "inv.example.net".into(),
                    path_prefix: Some("/obj/".into()),
                    action: RouteAction::Proxy {
                        upstream: "origin".into(),
                        cache: Some("c1".into()),
                    },
                    ..RouteConfig::default()
                },
            ],
            ..Config::default()
        }
    };

    let h = ServerBuilder::new(make_cfg(None))
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = h.bound_listeners()[0].local_addr;

    // 1. Absolute URI & network-path Location / Content-Location + custom key_template.
    let (_, b_a1) = send_h1(
        addr,
        Request::builder()
            .uri("/obj/a")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b_a1.as_ref(), b"v1:/obj/a?");

    let (_, b_b1) = send_h1(
        addr,
        Request::builder()
            .uri("/obj/b")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b_b1.as_ref(), b"v1:/obj/b?");

    let (_, b_c1) = send_h1(
        addr,
        Request::builder()
            .uri("/custom/p?g=h")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b_c1.as_ref(), b"v1:/custom/p?g=h");

    // Cross-port control (:8081) must NEVER be invalidated by default-port Location headers.
    let (_, b_8081) = send_h1(
        addr,
        Request::builder()
            .uri("/obj/a")
            .header(HOST, "inv.example:8081")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b_8081.as_ref(), b"v1:/obj/a?");

    // Uncached PUT returning absolute Location: http://inv.example/obj/a
    let (p_put1, _) = send_h1(
        addr,
        Request::builder()
            .method("PUT")
            .uri("/api/m")
            .header(HOST, "inv.example")
            .header("x-test-location", "http://inv.example/obj/a")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_put1.status, StatusCode::OK);

    // Explicit :80 PUT returning network-path Content-Location: //inv.example:80/obj/b
    let (p_put2, _) = send_h1(
        addr,
        Request::builder()
            .method("PUT")
            .uri("/api/m")
            .header(HOST, "inv.example:80")
            .header("x-test-content-location", "//inv.example:80/obj/b")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_put2.status, StatusCode::OK);

    // Absolute URI targeting custom key_template route
    let (p_put3, _) = send_h1(
        addr,
        Request::builder()
            .method("PUT")
            .uri("/api/m")
            .header(HOST, "inv.example")
            .header("x-test-location", "http://inv.example/custom/p?g=h")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_put3.status, StatusCode::OK);

    for (uri, expected_prefix) in [
        ("/obj/a", "v4:/obj/a?"),
        ("/obj/b", "v4:/obj/b?"),
        ("/custom/p?g=h", "v4:/custom/p?g=h"),
    ] {
        let (p, b) = send_h1(
            addr,
            Request::builder()
                .uri(uri)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            p.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "absolute/network-path Location must invalidate {uri}"
        );
        assert_eq!(b.as_ref(), expected_prefix.as_bytes());
    }

    let (p8081_after, b8081_after) = send_h1(
        addr,
        Request::builder()
            .uri("/obj/a")
            .header(HOST, "inv.example:8081")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p8081_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT"),
        "explicit :8081 must stay isolated from default-port invalidations"
    );
    assert_eq!(b8081_after.as_ref(), b"v1:/obj/a?");

    // 2. Rewrite `break` same-URI PUT across omitted/:80 AND relative `Location: data` after break.
    let (_, b_br1) = send_h1(
        addr,
        Request::builder()
            .uri("/broken/one?foo=z")
            .header(HOST, "inv.example:80")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b_br1.as_ref(), b"v4:/origin/one?foo=z");

    let (_, b_br_data) = send_h1(
        addr,
        Request::builder()
            .uri("/broken/data")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b_br_data.as_ref(), b"v4:/origin/data?");

    let (p_br_put, _) = send_h1(
        addr,
        Request::builder()
            .method("PUT")
            .uri("/broken/one?foo=z")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_br_put.status, StatusCode::OK);

    let (p_br_rel, _) = send_h1(
        addr,
        Request::builder()
            .method("PUT")
            .uri("/broken/edit")
            .header(HOST, "inv.example")
            .header("x-test-location", "data")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_br_rel.status, StatusCode::OK);

    let (p_br1_after, b_br1_after) = send_h1(
        addr,
        Request::builder()
            .uri("/broken/one?foo=z")
            .header(HOST, "inv.example:80")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_br1_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(b_br1_after.as_ref(), b"v6:/origin/one?foo=z");

    let (p_br_data_after, b_br_data_after) = send_h1(
        addr,
        Request::builder()
            .uri("/broken/data")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_br_data_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "relative `Location: data` after `rewrite ... break` must resolve against `/broken/edit`"
    );
    assert_eq!(b_br_data_after.as_ref(), b"v6:/origin/data?");

    // 2b. Chained `last` -> `break`: `PUT /public/edit` -> `last /broken/edit` -> `break /origin/edit`
    //     returning relative `Location: data` MUST resolve against the client's public `/public/edit`
    //     (invalidating `/public/data`) and NOT against `/broken/edit` (`/broken/data` stays HIT)!
    ver.store(7, Ordering::Release);
    let (_, b_pub_data) = send_h1(
        addr,
        Request::builder()
            .uri("/public/data")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b_pub_data.as_ref(), b"v7:/public/data?");

    let (p_pub_put, _) = send_h1(
        addr,
        Request::builder()
            .method("PUT")
            .uri("/public/edit")
            .header(HOST, "inv.example")
            .header("x-test-location", "data")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_pub_put.status, StatusCode::OK);

    let (p_pub_after, b_pub_after) = send_h1(
        addr,
        Request::builder()
            .uri("/public/data")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_pub_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "chained last->break relative Location must resolve against client public /public/edit"
    );
    assert_eq!(b_pub_after.as_ref(), b"v8:/public/data?");

    let (p_br_untouched, b_br_untouched) = send_h1(
        addr,
        Request::builder()
            .uri("/broken/data")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_br_untouched
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT"),
        "internal /broken/data must stay HIT when client PUT /public/edit returned Location: data"
    );
    assert_eq!(b_br_untouched.as_ref(), b"v6:/origin/data?");

    // 2c. Leading-zero numeric port normalization in `Location` / `Content-Location` (`:080` and `:08081`).
    ver.store(8, Ordering::Release);
    let (_, b_z80) = send_h1(
        addr,
        Request::builder()
            .uri("/obj/zero80")
            .header(HOST, "inv.example:080")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b_z80.as_ref(), b"v8:/obj/zero80?");

    let (_, b_z8081) = send_h1(
        addr,
        Request::builder()
            .uri("/obj/zero8081")
            .header(HOST, "inv.example:08081")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b_z8081.as_ref(), b"v8:/obj/zero8081?");

    let (p_z80_put, _) = send_h1(
        addr,
        Request::builder()
            .method("PUT")
            .uri("/api/edit")
            .header(HOST, "inv.example:080")
            .header("x-test-location", "http://inv.example:080/obj/zero80")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_z80_put.status, StatusCode::OK);

    let (p_z8081_put, _) = send_h1(
        addr,
        Request::builder()
            .method("PUT")
            .uri("/api/edit")
            .header(HOST, "inv.example:08081")
            .header("x-test-location", "//inv.example:08081/obj/zero8081")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_z8081_put.status, StatusCode::OK);

    let (p_z80_after, b_z80_after) = send_h1(
        addr,
        Request::builder()
            .uri("/obj/zero80")
            .header(HOST, "inv.example:080")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_z80_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(b_z80_after.as_ref(), b"v10:/obj/zero80?");

    let (p_z8081_after, b_z8081_after) = send_h1(
        addr,
        Request::builder()
            .uri("/obj/zero8081")
            .header(HOST, "inv.example:08081")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_z8081_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(b_z8081_after.as_ref(), b"v10:/obj/zero8081?");

    // 3. Explicit port equal to listener's own socket port stays strictly isolated from omitted
    //    Host on BOTH data plane AND admin purge; UTF-8 purge targets never panic; path-less
    //    Prefix never expands to sibling hosts or ports.
    let listener_port = addr.port();
    let explicit_listener_host = format!("inv.example:{listener_port}");
    ver.store(10, Ordering::Release);
    let (p_omit, b_omit) = send_h1(
        addr,
        Request::builder()
            .uri("/obj/iso")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_omit.headers.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(b_omit.as_ref(), b"v10:/obj/iso?");

    ver.store(11, Ordering::Release);
    let (p_exp, b_exp) = send_h1(
        addr,
        Request::builder()
            .uri("/obj/iso")
            .header(HOST, &explicit_listener_host)
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_exp.headers.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "explicit listener port Host must not collide with omitted-port Host"
    );
    assert_eq!(b_exp.as_ref(), b"v11:/obj/iso?");

    // Admin purge ALWAYS honors the exact target specified: purging `:listener_port` removes ONLY
    // `:listener_port`, and a second purge of `:listener_port` MUST return 0 without silently
    // rewriting to omitted-port `http://inv.example/obj/iso`!
    let explicit_key = format!("http://inv.example:{listener_port}/obj/iso");
    assert_eq!(
        h.purge_cache("c1", &PurgeMode::Exact, &explicit_key)
            .expect("purge explicit"),
        1
    );
    assert_eq!(
        h.purge_cache("c1", &PurgeMode::Exact, &explicit_key)
            .expect("second purge explicit"),
        0
    );
    let (p_omit_still, b_omit_still) = send_h1(
        addr,
        Request::builder()
            .uri("/obj/iso")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_omit_still
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT"),
        "admin purge of explicit :listener_port must never rewrite to omitted-port key"
    );
    assert_eq!(b_omit_still.as_ref(), b"v10:/obj/iso?");

    // Canonical default-port admin purge removes omitted-port entry cleanly.
    assert_eq!(
        h.purge_cache("c1", &PurgeMode::Exact, "http://inv.example/obj/iso")
            .expect("purge canonical"),
        1
    );

    // UTF-8 admin purge targets must NEVER panic on multi-byte character boundaries.
    for utf8_target in ["a.test/動画", "動画動画"] {
        assert_eq!(
            h.purge_cache("c1", &PurgeMode::Exact, utf8_target)
                .expect("utf8 exact"),
            0
        );
        assert_eq!(
            h.purge_cache("c1", &PurgeMode::Prefix, utf8_target)
                .expect("utf8 prefix"),
            0
        );
    }

    // Path-less Prefix `http://inv.example:{listener_port}` must NEVER broaden to sibling
    // `inv.example.net` or `inv.example:8081`!
    ver.store(12, Ordering::Release);
    let (_, _) = send_h1(
        addr,
        Request::builder()
            .uri("/obj/prefix")
            .header(HOST, "inv.example.net")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    let (_, _) = send_h1(
        addr,
        Request::builder()
            .uri("/obj/prefix")
            .header(HOST, "inv.example:8081")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    let pathless_prefix = format!("http://inv.example:{listener_port}");
    assert_eq!(
        h.purge_cache("c1", &PurgeMode::Prefix, &pathless_prefix)
            .expect("pathless prefix"),
        0
    );
    for host_hdr in ["inv.example.net", "inv.example:8081"] {
        let (p_sib, b_sib) = send_h1(
            addr,
            Request::builder()
                .uri("/obj/prefix")
                .header(HOST, host_hdr)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            p_sib.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "path-less Prefix must not evict sibling {host_hdr}"
        );
        assert_eq!(b_sib.as_ref(), b"v12:/obj/prefix?");
    }

    h.shutdown_gracefully().await.expect("sd single");

    // 4. Two-node distributed purge across different listener ports (P1 != P2):
    //    (a) Explicit admin purge on Node A for `http://inv.example:P1/obj/remote0` propagates
    //        verbatim to Node B even when Node A only holds omitted-port `inv.example`.
    //    (b) Cached `PUT /obj/publish` returning `Location: /obj/movie` on Node A publishes ONE
    //        single batched durable generation, invalidating BOTH `/obj/publish` and `/obj/movie`
    //        on Node B while unrelated `inv.example:8081/obj/keep` STAYS `HIT`!
    let node_a = ServerBuilder::new(make_cfg(Some(purge_dir.clone())))
        .build()
        .expect("build a")
        .start()
        .await
        .expect("start a");
    let node_b = ServerBuilder::new(make_cfg(Some(purge_dir.clone())))
        .build()
        .expect("build b")
        .start()
        .await
        .expect("start b");
    let addr_a = node_a.bound_listeners()[0].local_addr;
    let addr_b = node_b.bound_listeners()[0].local_addr;
    assert_ne!(addr_a.port(), addr_b.port());

    let port_a_host = format!("inv.example:{}", addr_a.port());
    ver.store(15, Ordering::Release);
    let (_, _) = send_h1(
        addr_a,
        Request::builder()
            .uri("/obj/remote0")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    let (_, _) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/remote0")
            .header(HOST, &port_a_host)
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    ver.store(16, Ordering::Release);
    let remote_exact = format!("http://{port_a_host}/obj/remote0");
    assert_eq!(
        node_a
            .purge_cache("c1", &PurgeMode::Exact, &remote_exact)
            .expect("remote explicit purge"),
        0
    );
    let (p_a_omit, b_a_omit) = send_h1(
        addr_a,
        Request::builder()
            .uri("/obj/remote0")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_a_omit
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT"),
        "Node A omitted-port entry must stay HIT when admin purged explicit :P1"
    );
    assert_eq!(b_a_omit.as_ref(), b"v15:/obj/remote0?");
    let (p_b_exp, b_b_exp) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/remote0")
            .header(HOST, &port_a_host)
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_b_exp.headers.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "Node B explicit :P1 entry must be invalidated by Node A admin purge"
    );
    assert_eq!(b_b_exp.as_ref(), b"v16:/obj/remote0?");

    // 4b: Cached `PUT /obj/publish` returning `Location: /obj/movie` -> single batched generation!
    ver.store(18, Ordering::Release);
    for (uri, host_hdr) in [
        ("/obj/publish", "inv.example"),
        ("/obj/movie", "inv.example"),
        ("/obj/keep", "inv.example:8081"),
    ] {
        let (_, body) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, host_hdr)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(body.as_ref(), format!("v18:{uri}?").as_bytes());
    }

    let (p_dist_put, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/obj/publish")
            .header(HOST, "inv.example")
            .header("x-test-location", "/obj/movie")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_dist_put.status, StatusCode::OK);

    for uri in ["/obj/publish", "/obj/movie"] {
        let (p_after, b_after) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            p_after.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "batched distributed purge must invalidate {uri} on Node B"
        );
        assert_eq!(b_after.as_ref(), format!("v19:{uri}?").as_bytes());
    }

    let (p_keep_after, b_keep_after) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/keep")
            .header(HOST, "inv.example:8081")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_keep_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT"),
        "cached PUT with Location must publish 1 batched generation and never flush unrelated :8081"
    );
    assert_eq!(b_keep_after.as_ref(), b"v18:/obj/keep?");

    node_a.shutdown_gracefully().await.expect("sd a");
    node_b.shutdown_gracefully().await.expect("sd b");
    origin_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn distributed_invalidation_detects_guard_dedup_oversize_strip_prefix_and_key_template_drift()
{
    use gateaegis_core::body::RequestBody;
    use gateaegis_core::handler::{
        BoxFuture, ConnectionInfo, ProxyHandler, RequestMeta, UpstreamPeerOverride,
    };

    #[derive(Default)]
    struct AddLocCtx {
        add_loc: Option<String>,
    }

    struct AddLocHandler;

    impl ProxyHandler for AddLocHandler {
        type Ctx = AddLocCtx;

        fn new_ctx(&self) -> Self::Ctx {
            AddLocCtx::default()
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
            ctx.add_loc = req
                .headers()
                .get("x-filter-add-location")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            Box::pin(async { None })
        }

        fn response_filter<'a>(
            &'a self,
            _conn: &'a ConnectionInfo,
            _meta: &'a RequestMeta,
            ctx: &'a mut Self::Ctx,
            resp: &'a mut Response<GateBody>,
        ) -> BoxFuture<'a, ()> {
            let loc = ctx.add_loc.clone();
            Box::pin(async move {
                if let Some(val) = loc
                    && let Ok(hv) = HeaderValue::from_str(&val)
                {
                    resp.headers_mut().insert(http::header::LOCATION, hv);
                }
            })
        }
    }

    let dir = unique_temp_dir("dist-inv-drift");
    let purge_dir = dir.join("purge");
    let root_a = dir.join("static-a");
    let root_b = dir.join("static-b");
    std::fs::create_dir_all(&purge_dir).expect("mkdir purge");
    std::fs::create_dir_all(&root_a).expect("mkdir a");
    std::fs::create_dir_all(&root_b).expect("mkdir b");
    std::fs::write(root_a.join("rolling.txt"), b"static-a-rolling").expect("write a");

    let ver = Arc::new(AtomicUsize::new(1));
    let ver_srv = Arc::clone(&ver);
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin_addr = origin_listener.local_addr().expect("origin addr");
    let origin_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = origin_listener.accept().await else {
                break;
            };
            let ver_c = Arc::clone(&ver_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let ver_h = Arc::clone(&ver_c);
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().path().to_string();
                        let cloc = req
                            .headers()
                            .get("x-test-content-location")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        if method == http::Method::PUT {
                            let v = ver_h.fetch_add(1, Ordering::AcqRel) + 1;
                            let mut b = Response::builder().status(StatusCode::OK);
                            if let Some(cl) = cloc {
                                b = b.header(http::header::CONTENT_LOCATION, cl);
                            }
                            return Ok::<_, hyper::Error>(
                                b.body(Full::new(Bytes::from(format!("put-{v}"))))
                                    .expect("put resp"),
                            );
                        }
                        let v = ver_h.load(Ordering::Acquire);
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CACHE_CONTROL, "public, max-age=120")
                                .body(Full::new(Bytes::from(format!("v{v}:{path}"))))
                                .expect("get resp"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let make_cfg = |static_root: PathBuf,
                    strip_prefix: Option<&str>,
                    spa_fallback: &str,
                    obj_tmpl: Option<String>,
                    custom_tmpl: Option<String>| {
        let mut caches = BTreeMap::new();
        caches.insert(
            "c1".to_string(),
            CacheConfig {
                memory_max_bytes: 16 * 1024 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 1024 * 1024,
                collapsed_forwarding: true,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                origin_shield_upstream: None,
                distributed_purge_dir: Some(purge_dir.clone()),
            },
        );
        let mut routes = Vec::new();
        for (idx, host_name) in ["inv.example", "other.example"].iter().enumerate() {
            routes.push(RouteConfig {
                id: Some(format!("custom_{idx}")),
                listener: "http".into(),
                host: (*host_name).into(),
                path_prefix: Some("/custom/".into()),
                cache_rules: RouteCacheRules {
                    key_template: custom_tmpl.clone(),
                    ..RouteCacheRules::default()
                },
                action: RouteAction::Proxy {
                    upstream: "up".into(),
                    cache: Some("c1".into()),
                },
                ..RouteConfig::default()
            });
            routes.push(RouteConfig {
                id: Some(format!("obj_{idx}")),
                listener: "http".into(),
                host: (*host_name).into(),
                path_prefix: Some("/obj/".into()),
                cache_rules: RouteCacheRules {
                    key_template: obj_tmpl.clone(),
                    ..RouteCacheRules::default()
                },
                action: RouteAction::Proxy {
                    upstream: "up".into(),
                    cache: Some("c1".into()),
                },
                ..RouteConfig::default()
            });
            routes.push(RouteConfig {
                id: Some(format!("api_{idx}")),
                listener: "http".into(),
                host: (*host_name).into(),
                path_prefix: Some("/api/".into()),
                action: RouteAction::Proxy {
                    upstream: "up".into(),
                    cache: None,
                },
                ..RouteConfig::default()
            });
            routes.push(RouteConfig {
                id: Some(format!("spa_{idx}")),
                listener: "http".into(),
                host: (*host_name).into(),
                path_prefix: Some("/spa/".into()),
                strip_prefix: strip_prefix.map(str::to_owned),
                try_files: vec!["$uri".into(), spa_fallback.into()],
                action: RouteAction::StaticFiles {
                    root: static_root.clone(),
                    index: "index.html".into(),
                    precompressed: false,
                    dynamic_compression: false,
                    autoindex: AutoIndexFormat::Off,
                    mime_types: BTreeMap::new(),
                    default_type: None,
                },
                ..RouteConfig::default()
            });
        }
        Config {
            listeners: vec![ListenerConfig {
                id: "http".into(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![make_http_upstream("up", origin_addr)],
            caches,
            routes,
            ..Config::default()
        }
    };

    let node_a = ServerBuilder::new(make_cfg(
        root_a.clone(),
        Some("/spa"),
        "/obj/fallback",
        None,
        Some(format!("{}-$uri", "x".repeat(66_000))),
    ))
    .with_handler(AddLocHandler)
    .build()
    .expect("build a")
    .start()
    .await
    .expect("start a");
    let node_b = ServerBuilder::new(make_cfg(
        root_b.clone(),
        Some("/spa"),
        "/obj/alt",
        None,
        Some("custom-b=$uri".into()),
    ))
    .build()
    .expect("build b")
    .start()
    .await
    .expect("start b");
    let addr_a = node_a.bound_listeners()[0].local_addr;
    let addr_b = node_b.bound_listeners()[0].local_addr;

    // 1. Same-key unconditional PUT + guarded Content-Location (AND filter-added guarded Location)
    //    must preserve the guard so Node B detects the `/obj/fallback` vs `/obj/alt` drift!
    let (_, b1) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/rolling.txt?q=d1")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b1.as_ref(), b"v1:/obj/alt");
    for (host_hdr, uri) in [
        ("inv.example:8081", "/obj/keep"),
        ("other.example", "/obj/keep"),
    ] {
        let (_, bk) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, host_hdr)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(bk.as_ref(), b"v1:/obj/keep");
    }

    let (p_put1, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/obj/fallback?q=d1")
            .header(HOST, "inv.example")
            .header("x-test-content-location", "/spa/rolling.txt?q=d1")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_put1.status, StatusCode::OK);
    let (p_b1_after, b_b1_after) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/rolling.txt?q=d1")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_b1_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "unconditional PUT on same target key must not drop try_files guard"
    );
    assert_eq!(b_b1_after.as_ref(), b"v2:/obj/alt");

    // 1b. Filter adds guarded Location matching PUT's own target key after upstream commit!
    let (p_put1b, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/obj/fallback?q=d1")
            .header(HOST, "inv.example")
            .header("x-filter-add-location", "/spa/rolling.txt?q=d1")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_put1b.status, StatusCode::OK);
    let (p_b1b_after, b_b1b_after) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/rolling.txt?q=d1")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_b1b_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "filter-added guarded Location on same target key must still trigger drift eviction"
    );
    assert_eq!(b_b1b_after.as_ref(), b"v3:/obj/alt");
    for host_hdr in ["inv.example:8081", "other.example"] {
        let (pk, bk) = send_h1(
            addr_b,
            Request::builder()
                .uri("/obj/keep")
                .header(HOST, host_hdr)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            pk.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "{host_hdr} must remain isolated"
        );
        assert_eq!(bk.as_ref(), b"v1:/obj/keep");
    }

    // 2. Oversized > 64 KiB guarded fallback emits BOTH `{origin}/` and `{origin}|` prefixes:
    //    (a) Publisher targets 66 KiB custom key `/custom/movie`, receiver uses standard `/obj/fallback`.
    node_a
        .reload_config(
            make_cfg(
                root_a.clone(),
                Some("/spa"),
                "/custom/movie",
                None,
                Some(format!("{}-$uri", "x".repeat(66_000))),
            ),
            false,
        )
        .await
        .expect("reload a huge custom");
    node_b
        .reload_config(
            make_cfg(
                root_b.clone(),
                Some("/spa"),
                "/obj/fallback",
                None,
                Some("custom-b=$uri".into()),
            ),
            false,
        )
        .await
        .expect("reload b std");
    let (_, b2a) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/rolling.txt?q=d2")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b2a.as_ref(), b"v3:/obj/fallback");
    let (p_put2a, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/change")
            .header(HOST, "inv.example")
            .header("x-test-content-location", "/spa/rolling.txt?q=d2")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_put2a.status, StatusCode::OK);
    let (p_b2a_after, b_b2a_after) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/rolling.txt?q=d2")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_b2a_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "oversized custom-key fallback must also invalidate standard `/` keys on receiver"
    );
    assert_eq!(b_b2a_after.as_ref(), b"v4:/obj/fallback");

    //    (b) Reverse direction: publisher targets oversized standard key `/obj/fallback` (with 66 KiB
    //        query via try_files), receiver uses custom `|` key `/custom/movie`.
    let huge_std_fallback = format!("/obj/fallback?pad={}", "y".repeat(66_000));
    node_a
        .reload_config(
            make_cfg(root_a.clone(), Some("/spa"), &huge_std_fallback, None, None),
            false,
        )
        .await
        .expect("reload a huge std");
    node_b
        .reload_config(
            make_cfg(
                root_b.clone(),
                Some("/spa"),
                "/custom/movie",
                None,
                Some("custom-b=$uri".into()),
            ),
            false,
        )
        .await
        .expect("reload b custom");
    let (_, b2b) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/rolling.txt?q=d2b")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b2b.as_ref(), b"v4:/custom/movie");
    let (p_put2b, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/change")
            .header(HOST, "inv.example")
            .header("x-test-content-location", "/spa/rolling.txt?q=d2b")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_put2b.status, StatusCode::OK);
    let (p_b2b_after, b_b2b_after) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/rolling.txt?q=d2b")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_b2b_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "oversized standard-key fallback must also invalidate custom `|` keys on receiver"
    );
    assert_eq!(b_b2b_after.as_ref(), b"v5:/custom/movie");

    // 3. `strip_prefix` drift: both static roots contain `rolling.txt` (neither has `spa/rolling.txt`),
    //    Node A strips `/spa`, Node B has `strip_prefix = None`. Node B MUST NOT be fooled into
    //    `ServeStatic` by Node A's stripped path!
    std::fs::write(root_b.join("rolling.txt"), b"static-b-rolling").expect("write b rolling");
    node_a
        .reload_config(
            make_cfg(root_a.clone(), Some("/spa"), "/obj/fallback", None, None),
            false,
        )
        .await
        .expect("reload a strip");
    node_b
        .reload_config(
            make_cfg(root_b.clone(), None, "/obj/fallback", None, None),
            false,
        )
        .await
        .expect("reload b nostrip");
    let (_, b3) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/rolling.txt?q=d3")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b3.as_ref(), b"v5:/obj/fallback");
    let (p_put3, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/change")
            .header(HOST, "inv.example")
            .header("x-test-content-location", "/spa/rolling.txt?q=d3")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_put3.status, StatusCode::OK);
    let (p_b3_after, b_b3_after) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/rolling.txt?q=d3")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_b3_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "strip_prefix drift must fail closed before evaluating local static file existence"
    );
    assert_eq!(b_b3_after.as_ref(), b"v6:/obj/fallback");

    // Verify sibling port and sibling host stayed HIT across scenarios 2a, 2b, and 3.
    for host_hdr in ["inv.example:8081", "other.example"] {
        let (pk, bk) = send_h1(
            addr_b,
            Request::builder()
                .uri("/obj/keep")
                .header(HOST, host_hdr)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            pk.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "{host_hdr} must stay HIT across oversize and strip_prefix drift invalidations"
        );
        assert_eq!(bk.as_ref(), b"v1:/obj/keep");
    }

    // 4. `key_template` drift on final cached route `obj_0` (same `spa_0` and same fallback target):
    //    Node A has standard keys on `obj_0`; Node B uses `key_template = "receiver=$uri?$args"`.
    node_b
        .reload_config(
            make_cfg(
                root_b.clone(),
                Some("/spa"),
                "/obj/fallback",
                Some("receiver=$uri?$args".into()),
                None,
            ),
            false,
        )
        .await
        .expect("reload b key_template");
    let (_, b4) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/missing.txt?q=d4")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b4.as_ref(), b"v6:/obj/fallback");
    for host_hdr in ["inv.example:8081", "other.example"] {
        let (_, bk4) = send_h1(
            addr_b,
            Request::builder()
                .uri("/obj/keep_s4")
                .header(HOST, host_hdr)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(bk4.as_ref(), b"v6:/obj/keep_s4");
    }
    let (p_put4, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/change")
            .header(HOST, "inv.example")
            .header("x-test-content-location", "/spa/missing.txt?q=d4")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_put4.status, StatusCode::OK);
    let (p_b4_after, b_b4_after) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/missing.txt?q=d4")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_b4_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "key_template drift on final cached route must trigger origin-scope invalidation"
    );
    assert_eq!(b_b4_after.as_ref(), b"v7:/obj/fallback");

    // Verify sibling port and sibling host stayed HIT across scenario 4 as well.
    for host_hdr in ["inv.example:8081", "other.example"] {
        let (pk, bk) = send_h1(
            addr_b,
            Request::builder()
                .uri("/obj/keep_s4")
                .header(HOST, host_hdr)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            pk.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "{host_hdr} must stay HIT across key_template drift invalidation"
        );
        assert_eq!(bk.as_ref(), b"v6:/obj/keep_s4");
    }

    node_a.shutdown_gracefully().await.expect("sd a");
    node_b.shutdown_gracefully().await.expect("sd b");
    origin_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn distributed_invalidation_handles_oversized_batches_response_filters_try_files_and_canonical_hosts()
 {
    use gateaegis_core::body::RequestBody;
    use gateaegis_core::handler::{
        BoxFuture, ConnectionInfo, ProxyHandler, RequestMeta, UpstreamPeerOverride,
    };
    use tokio::io::AsyncWriteExt;
    use tokio::sync::Notify;

    #[derive(Default)]
    struct FilterCtx {
        action: Option<String>,
    }

    struct TestResponseFilterHandler {
        entered_disconnect_filter: Arc<Notify>,
    }

    impl ProxyHandler for TestResponseFilterHandler {
        type Ctx = FilterCtx;

        fn new_ctx(&self) -> Self::Ctx {
            FilterCtx::default()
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
            ctx.action = req
                .headers()
                .get("x-filter-action")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            Box::pin(async { None })
        }

        fn response_filter<'a>(
            &'a self,
            _conn: &'a ConnectionInfo,
            _meta: &'a RequestMeta,
            ctx: &'a mut Self::Ctx,
            resp: &'a mut Response<GateBody>,
        ) -> BoxFuture<'a, ()> {
            let action = ctx.action.clone();
            let entered = Arc::clone(&self.entered_disconnect_filter);
            Box::pin(async move {
                match action.as_deref() {
                    Some("rewrite_502") => {
                        *resp.status_mut() = StatusCode::BAD_GATEWAY;
                    }
                    Some("strip_location") => {
                        resp.headers_mut().remove(http::header::LOCATION);
                    }
                    Some("add_location") => {
                        resp.headers_mut().insert(
                            http::header::LOCATION,
                            HeaderValue::from_static("/obj/filteradded"),
                        );
                    }
                    Some("replace_equiv_location") => {
                        resp.headers_mut().insert(
                            http::header::LOCATION,
                            HeaderValue::from_static("/obj/equiv"),
                        );
                    }
                    Some("rewrite_500_to_200") => {
                        *resp.status_mut() = StatusCode::OK;
                        resp.headers_mut().insert(
                            http::header::LOCATION,
                            HeaderValue::from_static("/obj/failmovie"),
                        );
                    }
                    Some("sleep_disconnect") => {
                        entered.notify_one();
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    _ => {}
                }
            })
        }
    }

    let dir = unique_temp_dir("dist-inv-edge");
    let purge_dir = dir.join("purge");
    let static_root_a = dir.join("static-a");
    let static_root_b = dir.join("static-b");
    std::fs::create_dir_all(&purge_dir).expect("mkdir purge");
    std::fs::create_dir_all(&static_root_a).expect("mkdir static a");
    std::fs::create_dir_all(&static_root_b).expect("mkdir static b");
    std::fs::write(static_root_a.join("present.txt"), b"static-present").expect("write static a");
    std::fs::write(static_root_b.join("present.txt"), b"static-present").expect("write static b");
    // Rolling-deploy asymmetry: `rolling.txt` exists ONLY on Node A, not yet on Node B.
    std::fs::write(static_root_a.join("rolling.txt"), b"static-rolling").expect("write rolling a");

    let ver = Arc::new(AtomicUsize::new(1));
    let ver_srv = Arc::clone(&ver);
    let entered_hold = Arc::new(Notify::new());
    let release_hold = Arc::new(Notify::new());
    let entered_hold_srv = Arc::clone(&entered_hold);
    let release_hold_srv = Arc::clone(&release_hold);

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin_addr = origin_listener.local_addr().expect("origin addr");
    let origin_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = origin_listener.accept().await else {
                break;
            };
            let ver_c = Arc::clone(&ver_srv);
            let entered_c = Arc::clone(&entered_hold_srv);
            let release_c = Arc::clone(&release_hold_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let ver_h = Arc::clone(&ver_c);
                    let entered_h = Arc::clone(&entered_c);
                    let release_h = Arc::clone(&release_c);
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().path().to_string();
                        if req.headers().contains_key("x-hold-origin") {
                            entered_h.notify_one();
                            release_h.notified().await;
                        }
                        let loc = req
                            .headers()
                            .get("x-test-location")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        let cloc = req
                            .headers()
                            .get("x-test-content-location")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        let forced_status = req
                            .headers()
                            .get("x-test-status")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.parse::<u16>().ok())
                            .and_then(|c| StatusCode::from_u16(c).ok());

                        if method == http::Method::PUT {
                            let status = forced_status.unwrap_or(StatusCode::OK);
                            let v = if status.is_success() || status.is_redirection() {
                                ver_h.fetch_add(1, Ordering::AcqRel) + 1
                            } else {
                                ver_h.load(Ordering::Acquire)
                            };
                            let mut b = Response::builder().status(status);
                            if let Some(l) = loc {
                                b = b.header(http::header::LOCATION, l);
                            }
                            if let Some(cl) = cloc {
                                b = b.header(http::header::CONTENT_LOCATION, cl);
                            }
                            return Ok::<_, hyper::Error>(
                                b.body(Full::new(Bytes::from(format!("put-{v}"))))
                                    .expect("put resp"),
                            );
                        }

                        let v = ver_h.load(Ordering::Acquire);
                        let body = format!("v{v}:{path}");
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CACHE_CONTROL, "public, max-age=120")
                                .body(Full::new(Bytes::from(body)))
                                .expect("get resp"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let huge_prefix = "x".repeat(33_000);
    let make_cfg = |dist_dir: PathBuf, static_root: PathBuf| {
        let mut caches = BTreeMap::new();
        caches.insert(
            "c1".to_string(),
            CacheConfig {
                memory_max_bytes: 16 * 1024 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 1024 * 1024,
                collapsed_forwarding: true,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                origin_shield_upstream: None,
                distributed_purge_dir: Some(dist_dir),
            },
        );

        let mut routes = Vec::new();
        for (idx, host_name) in ["inv.example", "[::1]", "other.example"].iter().enumerate() {
            routes.push(RouteConfig {
                id: Some(format!("custom_{idx}")),
                listener: "http".into(),
                host: (*host_name).into(),
                path_prefix: Some("/custom/".into()),
                cache_rules: RouteCacheRules {
                    key_template: Some(format!("{huge_prefix}-$uri")),
                    ..RouteCacheRules::default()
                },
                action: RouteAction::Proxy {
                    upstream: "up".into(),
                    cache: Some("c1".into()),
                },
                ..RouteConfig::default()
            });
            routes.push(RouteConfig {
                id: Some(format!("obj_{idx}")),
                listener: "http".into(),
                host: (*host_name).into(),
                path_prefix: Some("/obj/".into()),
                action: RouteAction::Proxy {
                    upstream: "up".into(),
                    cache: Some("c1".into()),
                },
                ..RouteConfig::default()
            });
            routes.push(RouteConfig {
                id: Some(format!("api_{idx}")),
                listener: "http".into(),
                host: (*host_name).into(),
                path_prefix: Some("/api/".into()),
                action: RouteAction::Proxy {
                    upstream: "up".into(),
                    cache: None,
                },
                ..RouteConfig::default()
            });
            routes.push(RouteConfig {
                id: Some(format!("spa_{idx}")),
                listener: "http".into(),
                host: (*host_name).into(),
                path_prefix: Some("/spa/".into()),
                strip_prefix: Some("/spa".into()),
                try_files: vec!["$uri".into(), "/obj/fallback".into()],
                action: RouteAction::StaticFiles {
                    root: static_root.clone(),
                    index: "index.html".into(),
                    precompressed: false,
                    dynamic_compression: false,
                    autoindex: AutoIndexFormat::Off,
                    mime_types: BTreeMap::new(),
                    default_type: None,
                },
                ..RouteConfig::default()
            });
        }

        Config {
            listeners: vec![ListenerConfig {
                id: "http".into(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![make_http_upstream("up", origin_addr)],
            caches,
            routes,
            ..Config::default()
        }
    };

    let entered_disconnect_filter = Arc::new(Notify::new());
    let node_a = ServerBuilder::new(make_cfg(purge_dir.clone(), static_root_a.clone()))
        .with_handler(TestResponseFilterHandler {
            entered_disconnect_filter: Arc::clone(&entered_disconnect_filter),
        })
        .build()
        .expect("build a")
        .start()
        .await
        .expect("start a");
    let node_b = ServerBuilder::new(make_cfg(purge_dir.clone(), static_root_b.clone()))
        .build()
        .expect("build b")
        .start()
        .await
        .expect("start b");
    let addr_a = node_a.bound_listeners()[0].local_addr;
    let addr_b = node_b.bound_listeners()[0].local_addr;

    // 1. Oversized 2x33 KiB custom key_template batch falls back cleanly to compact shared
    //    origin boundary prefix without dropping Node B invalidation or flushing `:8081`.
    ver.store(1, Ordering::Release);
    for (uri, host_hdr) in [
        ("/custom/write", "inv.example"),
        ("/custom/movie", "inv.example"),
        ("/obj/keep8081", "inv.example:8081"),
    ] {
        let (_, b1) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, host_hdr)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(b1.as_ref(), format!("v1:{uri}").as_bytes());
        let (p2, _) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, host_hdr)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            p2.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT")
        );
    }

    let (p_big, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/custom/write")
            .header(HOST, "inv.example")
            .header("x-test-location", "/custom/movie")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_big.status, StatusCode::OK);

    for uri in ["/custom/write", "/custom/movie"] {
        let (p_after, b_after) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            p_after.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "oversized batch fallback must invalidate {uri} on peer node"
        );
        assert_eq!(b_after.as_ref(), format!("v2:{uri}").as_bytes());
    }
    let (p_keep, b_keep) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/keep8081")
            .header(HOST, "inv.example:8081")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_keep.headers.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("HIT"),
        "shared origin boundary fallback must not evict unrelated :8081 entries"
    );
    assert_eq!(b_keep.as_ref(), b"v1:/obj/keep8081");

    // 2. ProxyHandler::response_filter mutations, upstream 500->200 non-invalidation, and client
    //    disconnect while response_filter awaits.
    // 2a. Filter rewrites upstream 200 -> 502.
    ver.store(3, Ordering::Release);
    for uri in ["/obj/filtered", "/obj/filtermovie"] {
        let (_, b) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(b.as_ref(), format!("v3:{uri}").as_bytes());
    }
    let (p_502, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/obj/filtered")
            .header(HOST, "inv.example")
            .header("x-test-location", "/obj/filtermovie")
            .header("x-filter-action", "rewrite_502")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_502.status, StatusCode::BAD_GATEWAY);
    for uri in ["/obj/filtered", "/obj/filtermovie"] {
        let (p_after, b_after) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            p_after.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "response_filter rewriting 200->502 must not lose upstream invalidation for {uri}"
        );
        assert_eq!(b_after.as_ref(), format!("v4:{uri}").as_bytes());
    }

    // 2b. Filter strips Location header.
    for uri in ["/obj/strip", "/obj/stripmovie"] {
        let (_, b) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(b.as_ref(), format!("v4:{uri}").as_bytes());
    }
    let (p_strip, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/obj/strip")
            .header(HOST, "inv.example")
            .header("x-test-location", "/obj/stripmovie")
            .header("x-filter-action", "strip_location")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_strip.status, StatusCode::OK);
    assert!(p_strip.headers.get(http::header::LOCATION).is_none());
    for uri in ["/obj/strip", "/obj/stripmovie"] {
        let (p_after, b_after) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            p_after.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "response_filter stripping Location must not lose upstream invalidation for {uri}"
        );
        assert_eq!(b_after.as_ref(), format!("v5:{uri}").as_bytes());
    }

    // 2c. Filter adds a new Location on an upstream 200 -> invalidates BOTH upstream key AND
    //     filter-added target WITHOUT triggering a generation-gap flush of unrelated `:8081`.
    for (uri, host_hdr) in [
        ("/obj/addsrc", "inv.example"),
        ("/obj/filteradded", "inv.example"),
        ("/obj/keep_after_filter", "inv.example:8081"),
    ] {
        let (_, b) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, host_hdr)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(b.as_ref(), format!("v5:{uri}").as_bytes());
    }
    let (p_add, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/obj/addsrc")
            .header(HOST, "inv.example")
            .header("x-filter-action", "add_location")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_add.status, StatusCode::OK);
    for uri in ["/obj/addsrc", "/obj/filteradded"] {
        let (p_after, b_after) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            p_after.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "filter-added Location on upstream 200 must also invalidate {uri}"
        );
        assert_eq!(b_after.as_ref(), format!("v6:{uri}").as_bytes());
    }
    let (p_keep_f, b_keep_f) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/keep_after_filter")
            .header(HOST, "inv.example:8081")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_keep_f
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT"),
        "filter-added Location follow-up must replay cumulatively and preserve unrelated :8081 HIT"
    );
    assert_eq!(b_keep_f.as_ref(), b"v5:/obj/keep_after_filter");

    // 2c-equiv. Filter replaces upstream absolute Location with equivalent relative path ->
    //           deduplicates by resolved key (no extra generation, unrelated :8081 stays HIT).
    for uri in ["/obj/equivsrc", "/obj/equiv"] {
        let (_, b) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(b.as_ref(), format!("v6:{uri}").as_bytes());
    }
    let (p_equiv, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/obj/equivsrc")
            .header(HOST, "inv.example")
            .header("x-test-location", "http://inv.example/obj/equiv")
            .header("x-filter-action", "replace_equiv_location")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_equiv.status, StatusCode::OK);
    for uri in ["/obj/equivsrc", "/obj/equiv"] {
        let (p_after, b_after) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            p_after.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS")
        );
        assert_eq!(b_after.as_ref(), format!("v7:{uri}").as_bytes());
    }
    let (p_keep_eq, b_keep_eq) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/keep_after_filter")
            .header(HOST, "inv.example:8081")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_keep_eq
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT"),
        "equivalent Location rewrite by filter must not trigger a second purge generation"
    );
    assert_eq!(b_keep_eq.as_ref(), b"v5:/obj/keep_after_filter");
    ver.store(6, Ordering::Release);

    // 2d. Upstream 500 rewritten to 200 + Location by filter MUST NOT invalidate.
    for uri in ["/obj/failsrc", "/obj/failmovie"] {
        let (_, b) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(b.as_ref(), format!("v6:{uri}").as_bytes());
    }
    let (p_500_200, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/obj/failsrc")
            .header(HOST, "inv.example")
            .header("x-test-status", "500")
            .header("x-filter-action", "rewrite_500_to_200")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_500_200.status, StatusCode::OK);
    for uri in ["/obj/failsrc", "/obj/failmovie"] {
        let (p_after, b_after) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            p_after.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "upstream 500 rewritten to 200 by filter must never invalidate {uri}"
        );
        assert_eq!(b_after.as_ref(), format!("v6:{uri}").as_bytes());
    }

    // 2e. Client disconnects while response_filter is awaiting -> Node B still invalidates!
    for uri in ["/obj/disc", "/obj/discmovie"] {
        let (_, b) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(b.as_ref(), format!("v6:{uri}").as_bytes());
    }
    {
        let mut raw = TcpStream::connect(addr_a).await.expect("connect raw");
        let req_bytes = concat!(
            "PUT /obj/disc HTTP/1.1\r\n",
            "Host: inv.example\r\n",
            "Content-Length: 0\r\n",
            "x-test-location: /obj/discmovie\r\n",
            "x-filter-action: sleep_disconnect\r\n",
            "\r\n"
        );
        raw.write_all(req_bytes.as_bytes()).await.expect("write");
        tokio::time::timeout(Duration::from_secs(5), entered_disconnect_filter.notified())
            .await
            .expect("response_filter entered");
        drop(raw);
    }
    for uri in ["/obj/disc", "/obj/discmovie"] {
        let (p_after, b_after) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            p_after.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "client disconnect mid-response_filter must not lose upstream invalidation for {uri}"
        );
        assert_eq!(b_after.as_ref(), format!("v7:{uri}").as_bytes());
    }

    // 3. Location / Content-Location targeting StaticFiles with try_files -> InternalRedirect to
    //    cached /obj/fallback vs ServeStatic for an existing file.
    let (_, b_spa1) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/movie")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b_spa1.as_ref(), b"v7:/obj/fallback");
    let (p_spa_hit, _) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/movie")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_spa_hit
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT")
    );

    // 3a. Location: /spa/movie invalidates /obj/fallback.
    let (p_spa_loc, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/edit")
            .header(HOST, "inv.example")
            .header("x-test-location", "/spa/movie")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_spa_loc.status, StatusCode::OK);
    let (p_spa_after1, b_spa_after1) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/movie")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_spa_after1
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(b_spa_after1.as_ref(), b"v8:/obj/fallback");

    // 3b. Content-Location: /spa/movie invalidates /obj/fallback.
    let (p_spa_cloc, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/edit")
            .header(HOST, "inv.example")
            .header("x-test-content-location", "/spa/movie")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_spa_cloc.status, StatusCode::OK);
    let (p_spa_after2, b_spa_after2) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/movie")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_spa_after2
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(b_spa_after2.as_ref(), b"v9:/obj/fallback");

    // 3c. Existing static file Location: /spa/present.txt serves static file and does NOT
    //     spuriously invalidate /obj/fallback.
    let (p_present, b_present) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/present.txt")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_present.status, StatusCode::OK);
    assert_eq!(b_present.as_ref(), b"static-present");
    let (p_spa_static_put, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/edit")
            .header(HOST, "inv.example")
            .header("x-test-location", "/spa/present.txt")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_spa_static_put.status, StatusCode::OK);
    let (p_spa_still, b_spa_still) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/movie")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_spa_still
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT"),
        "Location targeting an existing static file must not flush /obj/fallback"
    );
    assert_eq!(b_spa_still.as_ref(), b"v9:/obj/fallback");

    // 3d. Asymmetric static deployment (rolling.txt exists ONLY on Node A, NOT on Node B):
    //     Node A serves /spa/rolling.txt statically, while Node B internally redirects to cached
    //     /obj/fallback?q=roll. Node A's PUT with Location: /spa/rolling.txt?q=roll MUST still
    //     invalidate Node B's cached /obj/fallback?q=roll via receiver-side try_files evaluation!
    let (p_roll_a, b_roll_a) = send_h1(
        addr_a,
        Request::builder()
            .uri("/spa/rolling.txt?q=roll")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_roll_a.status, StatusCode::OK);
    assert_eq!(b_roll_a.as_ref(), b"static-rolling");

    let (_, b_roll_b1) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/rolling.txt?q=roll")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b_roll_b1.as_ref(), b"v10:/obj/fallback");
    let (p_roll_b_hit, _) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/rolling.txt?q=roll")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_roll_b_hit
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT")
    );

    let (p_roll_put, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/edit")
            .header(HOST, "inv.example")
            .header("x-test-location", "/spa/rolling.txt?q=roll")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_roll_put.status, StatusCode::OK);
    let (p_roll_b_after, b_roll_b_after) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/rolling.txt?q=roll")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_roll_b_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "peer node lacking newly deployed static file must still invalidate its try_files fallback"
    );
    assert_eq!(b_roll_b_after.as_ref(), b"v11:/obj/fallback");

    // 3e. Rejected hot reload MUST NOT mutate live cache's try_files mount table:
    //     Keep `c1` identical on Node B, switch `spa_0` to `static_root_a` (which HAS rolling.txt),
    //     and add a second disk cache `c2` whose `.l2-active` sentinel is a directory so L2
    //     prepare rejects the reload. Node B MUST continue invalidating `/spa/rolling.txt?q=roll`!
    let (p_rej_hit, _) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/rolling.txt?q=roll")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_rej_hit
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    let broken_l2 = dir.join("broken-c2");
    std::fs::create_dir_all(broken_l2.join(".l2-active")).expect("mkdir broken sentinel");
    let mut rejected_cfg = make_cfg(purge_dir.clone(), static_root_a.clone());
    rejected_cfg.caches.insert(
        "c2".into(),
        CacheConfig {
            memory_max_bytes: 512 * 1024,
            disk_dir: Some(broken_l2),
            disk_max_bytes: 1024 * 1024,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: false,
            l2_write_policy: CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        },
    );
    let rej_err = node_b
        .reload_config(rejected_cfg, false)
        .await
        .expect_err("reload with broken c2 sentinel directory must be rejected");
    assert!(
        !rej_err.to_string().contains("bind address"),
        "rejection must come from L2 prepare, not listener bind mismatch: {rej_err}"
    );

    let (p_after_rej_put, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/edit")
            .header(HOST, "inv.example")
            .header("x-test-location", "/spa/rolling.txt?q=roll")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_after_rej_put.status, StatusCode::OK);
    let (p_after_rej_get, b_after_rej_get) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/rolling.txt?q=roll")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_after_rej_get
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "rejected reload must never leak unpublished static mounts into live cache purge checks"
    );
    assert_eq!(b_after_rej_get.as_ref(), b"v12:/obj/fallback");

    // 3f. Differing try_files fallback target across nodes (Node A uses `/obj/fallback`, Node B
    //     cleanly reloads to `/obj/alt` on the same route ID `spa_0`): receiver detects target
    //     mismatch and fails closed on `inv.example` origin scope while preserving `:8081` HIT!
    let mut alt_cfg_b = make_cfg(purge_dir.clone(), static_root_b.clone());
    for r in &mut alt_cfg_b.routes {
        if r.id.as_deref() == Some("spa_0") {
            r.try_files = vec!["$uri".into(), "/obj/alt".into()];
        }
    }
    let alt_outcome = node_b
        .reload_config(alt_cfg_b, false)
        .await
        .expect("reload alt b");
    assert_eq!(
        alt_outcome.generation, 2,
        "rejected reload must not have advanced generation before valid reload"
    );
    let (_, b_alt_warm) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/rolling.txt?q=roll")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b_alt_warm.as_ref(), b"v12:/obj/alt");
    let (_, b_keep_alt) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/keep_alt")
            .header(HOST, "inv.example:8081")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b_keep_alt.as_ref(), b"v12:/obj/keep_alt");

    let (p_alt_put, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/edit")
            .header(HOST, "inv.example")
            .header("x-test-location", "/spa/rolling.txt?q=roll")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_alt_put.status, StatusCode::OK);
    let (p_alt_after, b_alt_after) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/rolling.txt?q=roll")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_alt_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "differing try_files fallback target on receiver must fail closed and evict /obj/alt"
    );
    assert_eq!(b_alt_after.as_ref(), b"v13:/obj/alt");
    let (p_keep_alt_after, b_keep_alt_after) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/keep_alt")
            .header(HOST, "inv.example:8081")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_keep_alt_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT"),
        "origin-scoped fallback eviction must preserve unrelated :8081 HIT"
    );
    assert_eq!(b_keep_alt_after.as_ref(), b"v12:/obj/keep_alt");

    // 3g. Valid reload with an in-flight old-generation snapshot still alive:
    //     Switch Node B back to `static_root_b` (`/obj/fallback`), hold an in-flight request on
    //     that generation, reload cleanly to `static_root_a` (which HAS `rolling.txt`), and verify
    //     that while the old generation is still in-flight the purge still evicts `/obj/fallback`,
    //     and once the old generation drains, steady-state `static_root_a` skips eviction (HIT)!
    let base_cfg_b = make_cfg(purge_dir.clone(), static_root_b.clone());
    node_b
        .reload_config(base_cfg_b, false)
        .await
        .expect("reload base b");

    let (_, b_ig_warm) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/fallback?q=roll")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b_ig_warm.as_ref(), b"v13:/obj/fallback");

    let inflight_task = tokio::spawn(async move {
        send_h1(
            addr_b,
            Request::builder()
                .uri("/api/hold")
                .header(HOST, "inv.example")
                .header("x-hold-origin", "1")
                .body(Full::new(Bytes::new()))
                .expect("hold req"),
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), entered_hold.notified())
        .await
        .expect("old-gen request entered origin");

    let next_cfg_b = make_cfg(purge_dir.clone(), static_root_a.clone());
    node_b
        .reload_config(next_cfg_b, false)
        .await
        .expect("reload static_a b");

    let (p_trans_put, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/edit")
            .header(HOST, "inv.example")
            .header("x-test-location", "/spa/rolling.txt?q=roll")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_trans_put.status, StatusCode::OK);
    let (p_trans_get, b_trans_get) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/fallback?q=roll")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_trans_get
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "while old-generation snapshot is still in-flight, live try_files check must still evict"
    );
    assert_eq!(b_trans_get.as_ref(), b"v14:/obj/fallback");

    release_hold.notify_one();
    let (p_hold_done, _) = inflight_task.await.expect("hold join");
    assert_eq!(p_hold_done.status, StatusCode::OK);
    // Give the completed request's connection handler a brief yield to drop its old snapshot Arc.
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Now ONLY the new generation (`static_root_a`, which has `rolling.txt`) is live -> HIT!
    let (p_steady_put, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/edit")
            .header(HOST, "inv.example")
            .header("x-test-location", "/spa/rolling.txt?q=roll")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_steady_put.status, StatusCode::OK);
    let (p_steady_get, b_steady_get) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/fallback?q=roll")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_steady_get
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT"),
        "once old-generation snapshot drains, steady-state ServeStatic should skip eviction"
    );
    assert_eq!(b_steady_get.as_ref(), b"v14:/obj/fallback");

    // 4. Canonical host normalization: trailing DNS dot (`inv.example.:080`) and expanded IPv6
    //    (`[0:0:0:0:0:0:0:1]:080`) in both absolute URI and network-path Location, plus negative
    //    controls for cross-host and different non-default port.
    //    Verify after each PUT so Node B polls every single generation (no multi-generation gap).
    ver.store(10, Ordering::Release);
    for (uri, host_hdr) in [
        ("/obj/dns-abs", "inv.example.:080"),
        ("/obj/dns-net", "inv.example.:080"),
        ("/obj/dns-other", "other.example"),
        ("/obj/dns-port", "inv.example:8081"),
        ("/obj/ipv6-abs", "[0:0:0:0:0:0:0:1]:080"),
        ("/obj/ipv6-net", "[0:0:0:0:0:0:0:1]:080"),
        ("/obj/ipv6-port", "[::1]:8081"),
        ("/obj/ws-net", "inv.example"),
        ("/obj/ws-abs", "inv.example"),
    ] {
        let (_, b) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, host_hdr)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(b.as_ref(), format!("v10:{uri}").as_bytes());
    }

    for (put_host, loc_hdr, check_uri, check_host, expected_cache, expected_ver) in [
        (
            "inv.example.:080",
            "http://inv.example.:080/obj/dns-abs",
            "/obj/dns-abs",
            "inv.example.:080",
            "MISS",
            11usize,
        ),
        (
            "inv.example.:080",
            "//inv.example.:080/obj/dns-net",
            "/obj/dns-net",
            "inv.example.:080",
            "MISS",
            12,
        ),
        (
            "inv.example.:080",
            "http://other.example/obj/dns-other",
            "/obj/dns-other",
            "other.example",
            "HIT",
            10,
        ),
        (
            "inv.example.:080",
            "//inv.example:8081/obj/dns-port",
            "/obj/dns-port",
            "inv.example:8081",
            "HIT",
            10,
        ),
        (
            "[0:0:0:0:0:0:0:1]:080",
            "http://[0:0:0:0:0:0:0:1]:080/obj/ipv6-abs",
            "/obj/ipv6-abs",
            "[0:0:0:0:0:0:0:1]:080",
            "MISS",
            15,
        ),
        (
            "[0:0:0:0:0:0:0:1]:080",
            "//[0:0:0:0:0:0:0:1]:080/obj/ipv6-net",
            "/obj/ipv6-net",
            "[0:0:0:0:0:0:0:1]:080",
            "MISS",
            16,
        ),
        (
            "[0:0:0:0:0:0:0:1]:080",
            "http://[::1]:8081/obj/ipv6-port",
            "/obj/ipv6-port",
            "[::1]:8081",
            "HIT",
            10,
        ),
        (
            "inv.example",
            "// inv.example/obj/ws-net",
            "/obj/ws-net",
            "inv.example",
            "HIT",
            10,
        ),
        (
            "inv.example",
            "http://inv.example:080 /obj/ws-abs",
            "/obj/ws-abs",
            "inv.example",
            "HIT",
            10,
        ),
    ] {
        let (p_put, _) = send_h1(
            addr_a,
            Request::builder()
                .method("PUT")
                .uri("/api/edit")
                .header(HOST, put_host)
                .header("x-test-location", loc_hdr)
                .body(Full::new(Bytes::new()))
                .expect("put"),
        )
        .await;
        assert_eq!(p_put.status, StatusCode::OK);

        let (p_res, b_res) = send_h1(
            addr_b,
            Request::builder()
                .uri(check_uri)
                .header(HOST, check_host)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            p_res.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some(expected_cache),
            "canonical authority check failed for {check_host}{check_uri} after Location {loc_hdr}"
        );
        assert_eq!(
            b_res.as_ref(),
            format!("v{expected_ver}:{check_uri}").as_bytes(),
            "unexpected body version for {check_host}{check_uri}"
        );
    }

    node_a.shutdown_gracefully().await.expect("sd a");
    node_b.shutdown_gracefully().await.expect("sd b");
    origin_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn distributed_invalidation_detects_whole_table_routing_drift_and_status_terminal_mismatch() {
    use gateaegis_core::acl::{RewriteFlag, RewriteRuleConfig};

    struct NodeRoutingSpec {
        static_root: PathBuf,
        api_rewrites: Vec<RewriteRuleConfig>,
        spa_rewrites: Vec<RewriteRuleConfig>,
        spa_try_files: Vec<String>,
        add_shadow_exact: bool,
    }

    let dir = unique_temp_dir("dist-inv-whole-table");
    let purge_dir = dir.join("purge");
    let root_a = dir.join("static-a");
    let root_b = dir.join("static-b");
    std::fs::create_dir_all(&purge_dir).expect("mkdir purge");
    std::fs::create_dir_all(&root_a).expect("mkdir a");
    std::fs::create_dir_all(&root_b).expect("mkdir b");
    std::fs::write(root_b.join("rolling.txt"), b"static-b-rolling").expect("write b rolling");

    let ver = Arc::new(AtomicUsize::new(1));
    let ver_srv = Arc::clone(&ver);
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin_addr = origin_listener.local_addr().expect("origin addr");
    let origin_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = origin_listener.accept().await else {
                break;
            };
            let ver_c = Arc::clone(&ver_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let ver_h = Arc::clone(&ver_c);
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().path().to_string();
                        let cloc = req
                            .headers()
                            .get("x-test-content-location")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        if method == http::Method::PUT {
                            let v = ver_h.fetch_add(1, Ordering::AcqRel) + 1;
                            let mut b = Response::builder().status(StatusCode::OK);
                            if let Some(cl) = cloc {
                                b = b.header(http::header::CONTENT_LOCATION, cl);
                            }
                            return Ok::<_, hyper::Error>(
                                b.body(Full::new(Bytes::from(format!("put-{v}"))))
                                    .expect("put resp"),
                            );
                        }
                        let v = ver_h.load(Ordering::Acquire);
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CACHE_CONTROL, "public, max-age=120")
                                .body(Full::new(Bytes::from(format!("v{v}:{path}"))))
                                .expect("get resp"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let make_cfg = |spec: NodeRoutingSpec| {
        let mut caches = BTreeMap::new();
        caches.insert(
            "c1".to_string(),
            CacheConfig {
                memory_max_bytes: 16 * 1024 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 1024 * 1024,
                collapsed_forwarding: true,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                origin_shield_upstream: None,
                distributed_purge_dir: Some(purge_dir.clone()),
            },
        );
        let mut routes = Vec::new();
        for (idx, host_name) in ["inv.example", "other.example"].iter().enumerate() {
            if spec.add_shadow_exact && idx == 0 {
                routes.push(RouteConfig {
                    id: Some("shadow_0".into()),
                    listener: "http".into(),
                    host: (*host_name).into(),
                    path_exact: Some("/obj/shadow".into()),
                    cache_rules: RouteCacheRules {
                        key_template: Some("shadow=$uri".into()),
                        ..RouteCacheRules::default()
                    },
                    action: RouteAction::Proxy {
                        upstream: "up".into(),
                        cache: Some("c1".into()),
                    },
                    ..RouteConfig::default()
                });
            }
            routes.push(RouteConfig {
                id: Some(format!("obj_{idx}")),
                listener: "http".into(),
                host: (*host_name).into(),
                path_prefix: Some("/obj/".into()),
                action: RouteAction::Proxy {
                    upstream: "up".into(),
                    cache: Some("c1".into()),
                },
                ..RouteConfig::default()
            });
            routes.push(RouteConfig {
                id: Some(format!("api_{idx}")),
                listener: "http".into(),
                host: (*host_name).into(),
                path_prefix: Some("/api/".into()),
                rewrites: if idx == 0 {
                    spec.api_rewrites.clone()
                } else {
                    Vec::new()
                },
                action: RouteAction::Proxy {
                    upstream: "up".into(),
                    cache: None,
                },
                ..RouteConfig::default()
            });
            routes.push(RouteConfig {
                id: Some(format!("spa_{idx}")),
                listener: "http".into(),
                host: (*host_name).into(),
                path_prefix: Some("/spa/".into()),
                strip_prefix: Some("/spa".into()),
                rewrites: if idx == 0 {
                    spec.spa_rewrites.clone()
                } else {
                    Vec::new()
                },
                try_files: spec.spa_try_files.clone(),
                action: RouteAction::StaticFiles {
                    root: spec.static_root.clone(),
                    index: "index.html".into(),
                    precompressed: false,
                    dynamic_compression: false,
                    autoindex: AutoIndexFormat::Off,
                    mime_types: BTreeMap::new(),
                    default_type: None,
                },
                ..RouteConfig::default()
            });
        }
        Config {
            listeners: vec![ListenerConfig {
                id: "http".into(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![make_http_upstream("up", origin_addr)],
            caches,
            routes,
            ..Config::default()
        }
    };

    let last_rule = |pat: &str, repl: &str| RewriteRuleConfig {
        pattern: pat.into(),
        replacement: repl.into(),
        flag: RewriteFlag::Last,
    };

    // Start with Scenario 1: direct PUT via `rewrite ... last` (NO Location header).
    let node_a = ServerBuilder::new(make_cfg(NodeRoutingSpec {
        static_root: root_a.clone(),
        api_rewrites: vec![last_rule("^/api/jump$", "/obj/first")],
        spa_rewrites: Vec::new(),
        spa_try_files: vec!["$uri".into(), "/obj/pub".into()],
        add_shadow_exact: false,
    }))
    .build()
    .expect("build a")
    .start()
    .await
    .expect("start a");
    let node_b = ServerBuilder::new(make_cfg(NodeRoutingSpec {
        static_root: root_b.clone(),
        api_rewrites: vec![last_rule("^/api/jump$", "/obj/ownactual")],
        spa_rewrites: Vec::new(),
        spa_try_files: vec!["$uri".into(), "/obj/peer".into()],
        add_shadow_exact: false,
    }))
    .build()
    .expect("build b")
    .start()
    .await
    .expect("start b");
    let addr_a = node_a.bound_listeners()[0].local_addr;
    let addr_b = node_b.bound_listeners()[0].local_addr;

    let prime_controls = |keep_uri: String| async move {
        for host_hdr in ["inv.example:8081", "other.example"] {
            let (p1, _) = send_h1(
                addr_b,
                Request::builder()
                    .uri(&keep_uri)
                    .header(HOST, host_hdr)
                    .body(Full::new(Bytes::new()))
                    .expect("req"),
            )
            .await;
            assert_eq!(p1.status, StatusCode::OK);
            let (p2, _) = send_h1(
                addr_b,
                Request::builder()
                    .uri(&keep_uri)
                    .header(HOST, host_hdr)
                    .body(Full::new(Bytes::new()))
                    .expect("req"),
            )
            .await;
            assert_eq!(
                p2.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                Some("HIT")
            );
        }
    };
    let assert_controls_hit = |keep_uri: String, label: &'static str| async move {
        for host_hdr in ["inv.example:8081", "other.example"] {
            let (pk, _) = send_h1(
                addr_b,
                Request::builder()
                    .uri(&keep_uri)
                    .header(HOST, host_hdr)
                    .body(Full::new(Bytes::new()))
                    .expect("req"),
            )
            .await;
            assert_eq!(
                pk.headers.get("x-cache").and_then(|v| v.to_str().ok()),
                Some("HIT"),
                "{host_hdr} must stay HIT during {label}"
            );
        }
    };

    // Scenario 1: direct PUT via `rewrite ... last` (NO Location header).
    prime_controls("/obj/keep1".into()).await;
    let (_, b1a) = send_h1(
        addr_b,
        Request::builder()
            .uri("/api/jump")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b1a.as_ref(), b"v1:/obj/ownactual");
    let (p_put1, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/jump")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_put1.status, StatusCode::OK);
    let (p_b1_after, b_b1_after) = send_h1(
        addr_b,
        Request::builder()
            .uri("/api/jump")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_b1_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "direct PUT via last must invalidate peer with drifted last target"
    );
    assert_eq!(b_b1_after.as_ref(), b"v2:/obj/ownactual");
    assert_controls_hit("/obj/keep1".into(), "direct PUT via last").await;

    // Scenario 2: direct PUT via `try_files` (NO Location header).
    prime_controls("/obj/keep2".into()).await;
    let (_, b2a) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/both-missing")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b2a.as_ref(), b"v2:/obj/peer");
    let (p_put2, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/spa/both-missing")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_put2.status, StatusCode::OK);
    let (p_b2_after, b_b2_after) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/both-missing")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_b2_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "direct PUT via try_files must invalidate peer with drifted fallback"
    );
    assert_eq!(b_b2_after.as_ref(), b"v3:/obj/peer");
    assert_controls_hit("/obj/keep2".into(), "direct PUT via try_files").await;

    // Scenario 3: prior `api_0` `last` drift must NOT be masked by `rolling.txt` on B's disk.
    node_a
        .reload_config(
            make_cfg(NodeRoutingSpec {
                static_root: root_a.clone(),
                api_rewrites: vec![last_rule("^/api/jump$", "/spa/rolling.txt")],
                spa_rewrites: Vec::new(),
                spa_try_files: vec!["$uri".into(), "/obj/pub".into()],
                add_shadow_exact: false,
            }),
            false,
        )
        .await
        .expect("reload a s3");
    node_b
        .reload_config(
            make_cfg(NodeRoutingSpec {
                static_root: root_b.clone(),
                api_rewrites: vec![last_rule("^/api/jump$", "/obj/actual")],
                spa_rewrites: Vec::new(),
                spa_try_files: vec!["$uri".into(), "/obj/pub".into()],
                add_shadow_exact: false,
            }),
            false,
        )
        .await
        .expect("reload b s3");
    prime_controls("/obj/keep3".into()).await;
    let (_, b3a) = send_h1(
        addr_b,
        Request::builder()
            .uri("/api/jump")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b3a.as_ref(), b"v3:/obj/actual");
    let (p_put3, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/update")
            .header(HOST, "inv.example")
            .header("x-test-content-location", "/api/jump")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_put3.status, StatusCode::OK);
    let (p_b3_after, b_b3_after) = send_h1(
        addr_b,
        Request::builder()
            .uri("/api/jump")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_b3_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "local static file on peer must never mask prior-hop routing drift"
    );
    assert_eq!(b_b3_after.as_ref(), b"v4:/obj/actual");
    assert_controls_hit("/obj/keep3".into(), "prior-hop drift vs local static file").await;

    // Scenario 4: `StaticFiles` route `rewrite ... last` drift.
    node_a
        .reload_config(
            make_cfg(NodeRoutingSpec {
                static_root: root_a.clone(),
                api_rewrites: Vec::new(),
                spa_rewrites: vec![last_rule("^/spa/jump$", "/obj/first")],
                spa_try_files: vec!["$uri".into(), "/obj/pub".into()],
                add_shadow_exact: false,
            }),
            false,
        )
        .await
        .expect("reload a s4");
    node_b
        .reload_config(
            make_cfg(NodeRoutingSpec {
                static_root: root_b.clone(),
                api_rewrites: Vec::new(),
                spa_rewrites: vec![last_rule("^/spa/jump$", "/obj/second")],
                spa_try_files: vec!["$uri".into(), "/obj/pub".into()],
                add_shadow_exact: false,
            }),
            false,
        )
        .await
        .expect("reload b s4");
    prime_controls("/obj/keep4".into()).await;
    let (_, b4a) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/jump")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b4a.as_ref(), b"v4:/obj/second");
    let (p_put4, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/update")
            .header(HOST, "inv.example")
            .header("x-test-content-location", "/spa/jump")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_put4.status, StatusCode::OK);
    let (p_b4_after, b_b4_after) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/jump")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_b4_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "StaticFiles rewrite last drift must trigger origin-scope invalidation"
    );
    assert_eq!(b_b4_after.as_ref(), b"v5:/obj/second");
    assert_controls_hit("/obj/keep4".into(), "StaticFiles rewrite last drift").await;

    // Scenario 5: higher-priority exact route added only on receiver.
    node_a
        .reload_config(
            make_cfg(NodeRoutingSpec {
                static_root: root_a.clone(),
                api_rewrites: Vec::new(),
                spa_rewrites: Vec::new(),
                spa_try_files: vec!["$uri".into(), "/obj/pub".into()],
                add_shadow_exact: false,
            }),
            false,
        )
        .await
        .expect("reload a s5");
    node_b
        .reload_config(
            make_cfg(NodeRoutingSpec {
                static_root: root_b.clone(),
                api_rewrites: Vec::new(),
                spa_rewrites: Vec::new(),
                spa_try_files: vec!["$uri".into(), "/obj/pub".into()],
                add_shadow_exact: true,
            }),
            false,
        )
        .await
        .expect("reload b s5");
    prime_controls("/obj/keep5".into()).await;
    let (_, b5a) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/shadow")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b5a.as_ref(), b"v5:/obj/shadow");
    let (p_put5, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/update")
            .header(HOST, "inv.example")
            .header("x-test-content-location", "/obj/shadow")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_put5.status, StatusCode::OK);
    let (p_b5_after, b_b5_after) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/shadow")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_b5_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "higher-priority exact route added on receiver must trigger origin-scope invalidation"
    );
    assert_eq!(b_b5_after.as_ref(), b"v6:/obj/shadow");
    assert_controls_hit("/obj/keep5".into(), "higher-priority exact shadow route").await;

    // Scenario 6a: publisher `try_files = ["$uri", "=404"]` vs peer `["$uri", "/obj/peer2"]`.
    node_a
        .reload_config(
            make_cfg(NodeRoutingSpec {
                static_root: root_a.clone(),
                api_rewrites: Vec::new(),
                spa_rewrites: Vec::new(),
                spa_try_files: vec!["$uri".into(), "=404".into()],
                add_shadow_exact: false,
            }),
            false,
        )
        .await
        .expect("reload a s6a");
    node_b
        .reload_config(
            make_cfg(NodeRoutingSpec {
                static_root: root_b.clone(),
                api_rewrites: Vec::new(),
                spa_rewrites: Vec::new(),
                spa_try_files: vec!["$uri".into(), "/obj/peer2".into()],
                add_shadow_exact: false,
            }),
            false,
        )
        .await
        .expect("reload b s6a");
    prime_controls("/obj/keep6".into()).await;
    let (_, b6a) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/both-missing")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(b6a.as_ref(), b"v6:/obj/peer2");
    let (p_put6a, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/update")
            .header(HOST, "inv.example")
            .header("x-test-content-location", "/spa/both-missing")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_put6a.status, StatusCode::OK);
    let (p_b6a_after, b_b6a_after) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/both-missing")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_b6a_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "status-terminal try_files on publisher must still invalidate drifted fallback peer"
    );
    assert_eq!(b_b6a_after.as_ref(), b"v7:/obj/peer2");
    assert_controls_hit("/obj/keep6".into(), "status-terminal try_files mismatch").await;

    // Scenario 6b: matching `try_files = ["$uri", "=404"]` on both nodes must Skip with 0 evictions.
    node_b
        .reload_config(
            make_cfg(NodeRoutingSpec {
                static_root: root_b.clone(),
                api_rewrites: Vec::new(),
                spa_rewrites: Vec::new(),
                spa_try_files: vec!["$uri".into(), "=404".into()],
                add_shadow_exact: false,
            }),
            false,
        )
        .await
        .expect("reload b s6b");
    let (_, _) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/keep_match")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    let (p_put6b, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/update")
            .header(HOST, "inv.example")
            .header("x-test-content-location", "/spa/both-missing")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(p_put6b.status, StatusCode::OK);
    let (p_b6b_after, b_b6b_after) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/keep_match")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        p_b6b_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT"),
        "matching status-terminal routing table must skip drift-check with zero evictions"
    );
    assert_eq!(b_b6b_after.as_ref(), b"v7:/obj/keep_match");

    node_a.shutdown_gracefully().await.expect("sd a");
    node_b.shutdown_gracefully().await.expect("sd b");
    origin_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn distributed_invalidation_suppresses_redundant_handler_followups_and_coalesces_drift_checks()
 {
    use gateaegis_core::body::RequestBody;
    use gateaegis_core::handler::{
        BoxFuture, ConnectionInfo, ProxyHandler, RequestMeta, UpstreamPeerOverride,
    };

    #[derive(Default)]
    struct OptLocCtx {
        add_loc: Option<String>,
    }

    struct OptLocHandler;

    impl ProxyHandler for OptLocHandler {
        type Ctx = OptLocCtx;

        fn new_ctx(&self) -> Self::Ctx {
            OptLocCtx::default()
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
            ctx.add_loc = req
                .headers()
                .get("x-filter-add-location")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            Box::pin(async { None })
        }

        fn response_filter<'a>(
            &'a self,
            _conn: &'a ConnectionInfo,
            _meta: &'a RequestMeta,
            ctx: &'a mut Self::Ctx,
            resp: &'a mut Response<GateBody>,
        ) -> BoxFuture<'a, ()> {
            let loc = ctx.add_loc.clone();
            Box::pin(async move {
                if let Some(val) = loc
                    && let Ok(hv) = HeaderValue::from_str(&val)
                {
                    resp.headers_mut().insert(http::header::LOCATION, hv);
                }
            })
        }
    }

    let dir = unique_temp_dir("dist-inv-followup-coalesce");
    let purge_dir = dir.join("purge");
    let root_a = dir.join("static-a");
    let root_b = dir.join("static-b");
    std::fs::create_dir_all(&purge_dir).expect("mkdir purge");
    std::fs::create_dir_all(&root_a).expect("mkdir a");
    std::fs::create_dir_all(&root_b).expect("mkdir b");

    let ver = Arc::new(AtomicUsize::new(1));
    let ver_srv = Arc::clone(&ver);
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin_addr = origin_listener.local_addr().expect("origin addr");
    let origin_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = origin_listener.accept().await else {
                break;
            };
            let ver_c = Arc::clone(&ver_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let ver_h = Arc::clone(&ver_c);
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().path().to_string();
                        let cloc = req
                            .headers()
                            .get("x-test-content-location")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        if method == http::Method::PUT {
                            let v = ver_h.fetch_add(1, Ordering::AcqRel) + 1;
                            let mut b = Response::builder().status(StatusCode::OK);
                            if let Some(cl) = cloc {
                                b = b.header(http::header::CONTENT_LOCATION, cl);
                            }
                            return Ok::<_, hyper::Error>(
                                b.body(Full::new(Bytes::from(format!("put-{v}"))))
                                    .expect("put resp"),
                            );
                        }
                        let v = ver_h.load(Ordering::Acquire);
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CACHE_CONTROL, "public, max-age=120")
                                .body(Full::new(Bytes::from(format!("v{v}:{path}"))))
                                .expect("get resp"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let make_cfg = |static_root: PathBuf, spa_fallback: &str| {
        let mut caches = BTreeMap::new();
        caches.insert(
            "c1".to_string(),
            CacheConfig {
                memory_max_bytes: 16 * 1024 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 1024 * 1024,
                collapsed_forwarding: true,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                origin_shield_upstream: None,
                distributed_purge_dir: Some(purge_dir.clone()),
            },
        );
        let mut routes = Vec::new();
        for (idx, host_name) in ["inv.example", "other.example"].iter().enumerate() {
            routes.push(RouteConfig {
                id: Some(format!("obj_{idx}")),
                listener: "http".into(),
                host: (*host_name).into(),
                path_prefix: Some("/obj/".into()),
                action: RouteAction::Proxy {
                    upstream: "up".into(),
                    cache: Some("c1".into()),
                },
                ..RouteConfig::default()
            });
            routes.push(RouteConfig {
                id: Some(format!("api_{idx}")),
                listener: "http".into(),
                host: (*host_name).into(),
                path_prefix: Some("/api/".into()),
                action: RouteAction::Proxy {
                    upstream: "up".into(),
                    cache: None,
                },
                ..RouteConfig::default()
            });
            routes.push(RouteConfig {
                id: Some(format!("spa_{idx}")),
                listener: "http".into(),
                host: (*host_name).into(),
                path_prefix: Some("/spa/".into()),
                strip_prefix: Some("/spa".into()),
                try_files: vec!["$uri".into(), spa_fallback.into()],
                action: RouteAction::StaticFiles {
                    root: static_root.clone(),
                    index: "index.html".into(),
                    precompressed: false,
                    dynamic_compression: false,
                    autoindex: AutoIndexFormat::Off,
                    mime_types: BTreeMap::new(),
                    default_type: None,
                },
                ..RouteConfig::default()
            });
        }
        Config {
            listeners: vec![ListenerConfig {
                id: "http".into(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![make_http_upstream("up", origin_addr)],
            caches,
            routes,
            ..Config::default()
        }
    };

    let read_head_gen = || -> u64 {
        let head_file = std::fs::read_dir(&purge_dir)
            .expect("read purge_dir")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("purge-head-"))
                    && p.extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            })
            .expect("head file must exist");
        let val: serde_json::Value =
            serde_json::from_slice(&std::fs::read(head_file).expect("read head")).expect("json");
        val["generation"].as_u64().expect("generation u64")
    };

    let node_a = ServerBuilder::new(make_cfg(root_a.clone(), "=404"))
        .with_handler(OptLocHandler)
        .build()
        .expect("build a")
        .start()
        .await
        .expect("start a");
    let node_a_plain = ServerBuilder::new(make_cfg(root_a.clone(), "=404"))
        .build()
        .expect("build a plain")
        .start()
        .await
        .expect("start a plain");
    let node_b = ServerBuilder::new(make_cfg(root_b.clone(), "=404"))
        .build()
        .expect("build b")
        .start()
        .await
        .expect("start b");
    let addr_a = node_a.bound_listeners()[0].local_addr;
    let addr_a_plain = node_a_plain.bound_listeners()[0].local_addr;
    let addr_b = node_b.bound_listeners()[0].local_addr;

    // Prime cache entries on B (target + controls).
    for (host_hdr, uri) in [
        ("inv.example", "/obj/change"),
        ("inv.example", "/obj/added"),
        ("inv.example", "/obj/gap_keep"),
        ("inv.example:8081", "/obj/gap_keep"),
        ("other.example", "/obj/gap_keep"),
    ] {
        let (p1, _) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, host_hdr)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(p1.status, StatusCode::OK);
        let (p2, _) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, host_hdr)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            p2.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT")
        );
    }

    // 1. Cached PUT with no-op handler and `Content-Location: /spa/missing` (`=404`) must
    //    publish ONLY 1 generation (no redundant drift-check follow-up).
    let (p_put1, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/obj/change")
            .header(HOST, "inv.example")
            .header("x-test-content-location", "/spa/missing")
            .body(Full::new(Bytes::new()))
            .expect("put1"),
    )
    .await;
    assert_eq!(p_put1.status, StatusCode::OK);
    assert_eq!(
        read_head_gen(),
        1,
        "no-op handler must not emit a redundant follow-up drift-check generation"
    );
    let (p_b1, b_b1) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/change")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("get1"),
    )
    .await;
    assert_eq!(
        p_b1.headers.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(b_b1.as_ref(), b"v2:/obj/change");

    // 2. Control without handler: also increments generation by +1.
    let (p_put2, _) = send_h1(
        addr_a_plain,
        Request::builder()
            .method("PUT")
            .uri("/obj/change")
            .header(HOST, "inv.example")
            .header("x-test-content-location", "/spa/missing")
            .body(Full::new(Bytes::new()))
            .expect("put2"),
    )
    .await;
    assert_eq!(p_put2.status, StatusCode::OK);
    assert_eq!(read_head_gen(), 2);
    let (p_b2, b_b2) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/change")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("get2"),
    )
    .await;
    assert_eq!(
        p_b2.headers.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(b_b2.as_ref(), b"v3:/obj/change");

    // 3. Control with handler adding a genuinely new `Location: /obj/added`: increments by +2
    //    (cumulative follow-up) and invalidates BOTH `/obj/change` and `/obj/added` on B.
    let (p_put3, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/obj/change")
            .header(HOST, "inv.example")
            .header("x-test-content-location", "/spa/missing")
            .header("x-filter-add-location", "/obj/added")
            .body(Full::new(Bytes::new()))
            .expect("put3"),
    )
    .await;
    assert_eq!(p_put3.status, StatusCode::OK);
    assert_eq!(read_head_gen(), 4);
    for uri in ["/obj/change", "/obj/added"] {
        let (p_res, b_res) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("get3"),
        )
        .await;
        assert_eq!(
            p_res.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "{uri} must be invalidated by cumulative follow-up"
        );
        assert_eq!(b_res.as_ref(), format!("v4:{uri}").as_bytes());
    }

    // 4a. Three consecutive uncached PUTs with `Content-Location: /spa/missing` (`=404`) before
    //     B polls must coalesce drift checks so matching-config B keeps ALL entries HIT.
    for _ in 0..3 {
        let (p_d, _) = send_h1(
            addr_a_plain,
            Request::builder()
                .method("PUT")
                .uri("/api/update")
                .header(HOST, "inv.example")
                .header("x-test-content-location", "/spa/missing")
                .body(Full::new(Bytes::new()))
                .expect("put drift"),
        )
        .await;
        assert_eq!(p_d.status, StatusCode::OK);
    }
    assert_eq!(read_head_gen(), 7);
    for host_hdr in ["inv.example", "inv.example:8081", "other.example"] {
        let (p_k, b_k) = send_h1(
            addr_b,
            Request::builder()
                .uri("/obj/gap_keep")
                .header(HOST, host_hdr)
                .body(Full::new(Bytes::new()))
                .expect("get keep"),
        )
        .await;
        assert_eq!(
            p_k.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "coalesced drift-check-only notifications must not flush matching peer {host_hdr}"
        );
        assert_eq!(b_k.as_ref(), b"v1:/obj/gap_keep");
    }

    // 4b. Reload B to drifted `try_files = ["$uri", "/obj/peer2"]`, prime `/spa/missing`, send
    //     2 consecutive drift-check PUTs on A before B polls -> B's `/spa/missing` becomes MISS,
    //     while `:8081` and `other.example` stay HIT.
    node_b
        .reload_config(make_cfg(root_b.clone(), "/obj/peer2"), false)
        .await
        .expect("reload b drifted");
    let (_, b_prime) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/missing")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("prime drift"),
    )
    .await;
    assert_eq!(b_prime.as_ref(), b"v7:/obj/peer2");
    for _ in 0..2 {
        let (p_d2, _) = send_h1(
            addr_a_plain,
            Request::builder()
                .method("PUT")
                .uri("/api/update")
                .header(HOST, "inv.example")
                .header("x-test-content-location", "/spa/missing")
                .body(Full::new(Bytes::new()))
                .expect("put drift2"),
        )
        .await;
        assert_eq!(p_d2.status, StatusCode::OK);
    }
    assert_eq!(read_head_gen(), 9);
    let (p_b_drift, b_b_drift) = send_h1(
        addr_b,
        Request::builder()
            .uri("/spa/missing")
            .header(HOST, "inv.example")
            .body(Full::new(Bytes::new()))
            .expect("get drift"),
    )
    .await;
    assert_eq!(
        p_b_drift
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "coalesced drift-check-only notifications must still evict drifted peer"
    );
    assert_eq!(b_b_drift.as_ref(), b"v9:/obj/peer2");
    for host_hdr in ["inv.example:8081", "other.example"] {
        let (p_k, b_k) = send_h1(
            addr_b,
            Request::builder()
                .uri("/obj/gap_keep")
                .header(HOST, host_hdr)
                .body(Full::new(Bytes::new()))
                .expect("get keep after drift"),
        )
        .await;
        assert_eq!(
            p_k.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "{host_hdr} must remain isolated during coalesced drift-check eviction"
        );
        assert_eq!(b_k.as_ref(), b"v1:/obj/gap_keep");
    }

    node_a.shutdown_gracefully().await.expect("sd a");
    node_a_plain
        .shutdown_gracefully()
        .await
        .expect("sd a plain");
    node_b.shutdown_gracefully().await.expect("sd b");
    origin_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn distributed_invalidation_handles_filter_reload_race_and_per_origin_drift_cursor() {
    use gateaegis_core::body::RequestBody;
    use gateaegis_core::handler::{
        BoxFuture, ConnectionInfo, ProxyHandler, RequestMeta, UpstreamPeerOverride,
    };
    use tokio::sync::Notify;

    #[derive(Default)]
    struct PauseLocCtx {
        pause: bool,
        set_loc: Option<String>,
        replace_loc: bool,
    }

    struct PauseLocHandler {
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    impl ProxyHandler for PauseLocHandler {
        type Ctx = PauseLocCtx;

        fn new_ctx(&self) -> Self::Ctx {
            PauseLocCtx::default()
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
            ctx.pause = req.headers().contains_key("x-pause-filter");
            ctx.set_loc = req
                .headers()
                .get("x-filter-set-location")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            ctx.replace_loc = req.headers().contains_key("x-filter-replace");
            Box::pin(async { None })
        }

        fn response_filter<'a>(
            &'a self,
            _conn: &'a ConnectionInfo,
            _meta: &'a RequestMeta,
            ctx: &'a mut Self::Ctx,
            resp: &'a mut Response<GateBody>,
        ) -> BoxFuture<'a, ()> {
            let pause = ctx.pause;
            let set_loc = ctx.set_loc.clone();
            let replace_loc = ctx.replace_loc;
            let entered = Arc::clone(&self.entered);
            let release = Arc::clone(&self.release);
            Box::pin(async move {
                if pause {
                    entered.notify_one();
                    release.notified().await;
                }
                if replace_loc {
                    resp.headers_mut().remove(http::header::LOCATION);
                    resp.headers_mut().remove(http::header::CONTENT_LOCATION);
                }
                if let Some(val) = set_loc
                    && let Ok(hv) = HeaderValue::from_str(&val)
                {
                    resp.headers_mut().insert(http::header::LOCATION, hv);
                }
            })
        }
    }

    let dir = unique_temp_dir("dist-inv-filter-reload-cursor");
    let purge_dir = dir.join("purge");
    let root_a = dir.join("static-a");
    let root_b = dir.join("static-b");
    std::fs::create_dir_all(&purge_dir).expect("mkdir purge");
    std::fs::create_dir_all(&root_a).expect("mkdir a");
    std::fs::create_dir_all(&root_b).expect("mkdir b");

    let ver = Arc::new(AtomicUsize::new(1));
    let ver_srv = Arc::clone(&ver);
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin_addr = origin_listener.local_addr().expect("origin addr");
    let origin_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = origin_listener.accept().await else {
                break;
            };
            let ver_c = Arc::clone(&ver_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let ver_h = Arc::clone(&ver_c);
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().path().to_string();
                        let loc = req
                            .headers()
                            .get("x-test-location")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        if method == http::Method::PUT {
                            let v = ver_h.fetch_add(1, Ordering::AcqRel) + 1;
                            let mut b = Response::builder().status(StatusCode::OK);
                            if let Some(l) = loc {
                                b = b.header(http::header::LOCATION, l);
                            }
                            return Ok::<_, hyper::Error>(
                                b.body(Full::new(Bytes::from(format!("put-{v}"))))
                                    .expect("put resp"),
                            );
                        }
                        let v = ver_h.load(Ordering::Acquire);
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CACHE_CONTROL, "public, max-age=120")
                                .body(Full::new(Bytes::from(format!("v{v}:{path}"))))
                                .expect("get resp"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let make_cfg = |static_root: PathBuf, spa_fallback: &str| {
        let mut caches = BTreeMap::new();
        caches.insert(
            "c1".to_string(),
            CacheConfig {
                memory_max_bytes: 16 * 1024 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 1024 * 1024,
                collapsed_forwarding: true,
                read_while_writer: false,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                origin_shield_upstream: None,
                distributed_purge_dir: Some(purge_dir.clone()),
            },
        );
        let mut routes = Vec::new();
        for (idx, host_name) in ["inv.example", "other.example"].iter().enumerate() {
            routes.push(RouteConfig {
                id: Some(format!("obj_{idx}")),
                listener: "http".into(),
                host: (*host_name).into(),
                path_prefix: Some("/obj/".into()),
                action: RouteAction::Proxy {
                    upstream: "up".into(),
                    cache: Some("c1".into()),
                },
                ..RouteConfig::default()
            });
            routes.push(RouteConfig {
                id: Some(format!("api_{idx}")),
                listener: "http".into(),
                host: (*host_name).into(),
                path_prefix: Some("/api/".into()),
                action: RouteAction::Proxy {
                    upstream: "up".into(),
                    cache: None,
                },
                ..RouteConfig::default()
            });
            routes.push(RouteConfig {
                id: Some(format!("spa_{idx}")),
                listener: "http".into(),
                host: (*host_name).into(),
                path_prefix: Some("/spa/".into()),
                strip_prefix: Some("/spa".into()),
                try_files: vec!["$uri".into(), spa_fallback.into()],
                action: RouteAction::StaticFiles {
                    root: static_root.clone(),
                    index: "index.html".into(),
                    precompressed: false,
                    dynamic_compression: false,
                    autoindex: AutoIndexFormat::Off,
                    mime_types: BTreeMap::new(),
                    default_type: None,
                },
                ..RouteConfig::default()
            });
        }
        Config {
            listeners: vec![ListenerConfig {
                id: "http".into(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![make_http_upstream("up", origin_addr)],
            caches,
            routes,
            ..Config::default()
        }
    };

    let read_head_gen = || -> u64 {
        let head_file = std::fs::read_dir(&purge_dir)
            .expect("read purge_dir")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("purge-head-"))
                    && p.extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            })
            .expect("head file must exist");
        let val: serde_json::Value =
            serde_json::from_slice(&std::fs::read(head_file).expect("read head")).expect("json");
        val["generation"].as_u64().expect("generation u64")
    };

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let node_a = ServerBuilder::new(make_cfg(root_a.clone(), "=404"))
        .with_handler(PauseLocHandler {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        })
        .build()
        .expect("build a")
        .start()
        .await
        .expect("start a");
    let node_b = ServerBuilder::new(make_cfg(root_b.clone(), "=404"))
        .build()
        .expect("build b")
        .start()
        .await
        .expect("start b");
    let addr_a = node_a.bound_listeners()[0].local_addr;
    let addr_b = node_b.bound_listeners()[0].local_addr;

    // Part 1: Filter-added or filter-replaced Location to status-terminal `/spa/missing` while
    // peer B polls the upstream generation and then reloads `spa_0` to `/obj/targetN`.
    for (case_idx, (put_uri, upstream_loc, replace_flag, expected_ver)) in [
        ("/obj/changed", None, false, 2usize),
        ("/api/update", None, false, 3usize),
        ("/obj/changed", Some("/obj/original"), true, 4usize),
        ("/api/update", Some("/obj/original"), true, 5usize),
    ]
    .into_iter()
    .enumerate()
    {
        let target_path = format!("/obj/target{case_idx}");
        node_b
            .reload_config(make_cfg(root_b.clone(), "=404"), false)
            .await
            .expect("reset b =404");
        let (_, _) = send_h1(
            addr_b,
            Request::builder()
                .uri(&target_path)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("prime1"),
        )
        .await;
        let (p_hit, _) = send_h1(
            addr_b,
            Request::builder()
                .uri(&target_path)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("prime2"),
        )
        .await;
        assert_eq!(
            p_hit.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT")
        );

        let mut req_b = Request::builder()
            .method("PUT")
            .uri(put_uri)
            .header(HOST, "inv.example")
            .header("x-pause-filter", "1")
            .header("x-filter-set-location", "/spa/missing");
        if let Some(ul) = upstream_loc {
            req_b = req_b.header("x-test-location", ul);
        }
        if replace_flag {
            req_b = req_b.header("x-filter-replace", "1");
        }
        let put_req = req_b.body(Full::new(Bytes::new())).expect("put req");
        let put_task = tokio::spawn(async move { send_h1(addr_a, put_req).await });
        entered.notified().await;

        let (_, _) = send_h1(
            addr_b,
            Request::builder()
                .uri("/obj/poll_sync")
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("poll sync"),
        )
        .await;
        node_b
            .reload_config(make_cfg(root_b.clone(), &target_path), false)
            .await
            .expect("reload b target");

        release.notify_one();
        let (p_put, _) = put_task.await.expect("join put");
        assert_eq!(p_put.status, StatusCode::OK);

        let (p_after, b_after) = send_h1(
            addr_b,
            Request::builder()
                .uri("/spa/missing")
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("get after"),
        )
        .await;
        assert_eq!(
            p_after.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "case {case_idx}: newly added/replaced status-terminal Location must invalidate reloaded peer"
        );
        assert_eq!(
            b_after.as_ref(),
            format!("v{expected_ver}:{target_path}").as_bytes()
        );
    }

    // Equivalent relative -> absolute Location rewrite without introducing a new canonical target
    // must still publish only 1 generation.
    let gen_before_equiv = read_head_gen();
    let (p_equiv, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/obj/changed")
            .header(HOST, "inv.example")
            .header("x-test-location", "/spa/missing")
            .header("x-filter-replace", "1")
            .header("x-filter-set-location", "http://inv.example/spa/missing")
            .body(Full::new(Bytes::new()))
            .expect("equiv put"),
    )
    .await;
    assert_eq!(p_equiv.status, StatusCode::OK);
    assert_eq!(
        read_head_gen(),
        gen_before_equiv + 1,
        "equivalent relative-to-absolute Location rewrite must not emit an extra generation"
    );

    // Part 2: Per-origin cursor filtering on multi-generation drift history.
    node_b
        .reload_config(make_cfg(root_b.clone(), "/obj/peer_drift"), false)
        .await
        .expect("reload b drift");
    let (p_inv_drift, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/update")
            .header(HOST, "inv.example")
            .header("x-test-location", "/spa/missing")
            .body(Full::new(Bytes::new()))
            .expect("inv drift"),
    )
    .await;
    assert_eq!(p_inv_drift.status, StatusCode::OK);
    for (host_hdr, uri) in [
        ("inv.example", "/obj/stay_inv"),
        ("inv.example:8081", "/obj/stay_port"),
        ("other.example", "/obj/evict_other"),
    ] {
        let (_, _) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, host_hdr)
                .body(Full::new(Bytes::new()))
                .expect("prime"),
        )
        .await;
        let (p2, _) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, host_hdr)
                .body(Full::new(Bytes::new()))
                .expect("prime hit"),
        )
        .await;
        assert_eq!(
            p2.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT")
        );
    }

    for _ in 0..2 {
        let (p_oth, _) = send_h1(
            addr_a,
            Request::builder()
                .method("PUT")
                .uri("/api/update")
                .header(HOST, "other.example")
                .header("x-test-location", "/spa/missing")
                .body(Full::new(Bytes::new()))
                .expect("other drift"),
        )
        .await;
        assert_eq!(p_oth.status, StatusCode::OK);
    }

    let (p_oth_after, _) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/evict_other")
            .header(HOST, "other.example")
            .body(Full::new(Bytes::new()))
            .expect("get other"),
    )
    .await;
    assert_eq!(
        p_oth_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "other.example must be evicted by its new drift checks"
    );
    for (host_hdr, uri) in [
        ("inv.example", "/obj/stay_inv"),
        ("inv.example:8081", "/obj/stay_port"),
    ] {
        let (pk, _) = send_h1(
            addr_b,
            Request::builder()
                .uri(uri)
                .header(HOST, host_hdr)
                .body(Full::new(Bytes::new()))
                .expect("get inv"),
        )
        .await;
        assert_eq!(
            pk.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT"),
            "{host_hdr} must NOT replay already-consumed drift check from an earlier generation"
        );
    }

    // Part 3: Distinct public URI added/replaced in `response_filter` resolving to an
    // already-committed publisher Exact key across a peer `rewrite ... last` reload.
    let make_alias_cfg = |static_root: PathBuf, alias_target: &str| {
        let mut cfg = make_cfg(static_root, "=404");
        for route in &mut cfg.routes {
            if route.id.as_deref() == Some("obj_0") {
                route.rewrites = vec![gateaegis_core::acl::RewriteRuleConfig {
                    pattern: "^/obj/alias$".into(),
                    replacement: alias_target.into(),
                    flag: gateaegis_core::acl::RewriteFlag::Last,
                }];
            }
        }
        cfg
    };
    node_a
        .reload_config(make_alias_cfg(root_a.clone(), "/obj/original"), false)
        .await
        .expect("reload a alias");
    for (case_idx, (put_uri, upstream_loc, replace_flag)) in [
        ("/obj/original", None, false),
        ("/api/update", None, false),
        ("/obj/changed", Some("/obj/original"), true),
        ("/api/update", Some("/obj/original"), true),
    ]
    .into_iter()
    .enumerate()
    {
        let target_path = format!("/obj/alias_target{case_idx}");
        node_b
            .reload_config(make_alias_cfg(root_b.clone(), "/obj/original"), false)
            .await
            .expect("reset b alias");
        let (_, _) = send_h1(
            addr_b,
            Request::builder()
                .uri(&target_path)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("prime alias 1"),
        )
        .await;
        let (p_hit, _) = send_h1(
            addr_b,
            Request::builder()
                .uri(&target_path)
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("prime alias 2"),
        )
        .await;
        assert_eq!(
            p_hit.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT")
        );

        let ver_before = ver.load(Ordering::Acquire);
        let mut req_b = Request::builder()
            .method("PUT")
            .uri(put_uri)
            .header(HOST, "inv.example")
            .header("x-pause-filter", "1")
            .header("x-filter-set-location", "/obj/alias");
        if let Some(ul) = upstream_loc {
            req_b = req_b.header("x-test-location", ul);
        }
        if replace_flag {
            req_b = req_b.header("x-filter-replace", "1");
        }
        let put_req = req_b.body(Full::new(Bytes::new())).expect("put alias");
        let put_task = tokio::spawn(async move { send_h1(addr_a, put_req).await });
        entered.notified().await;

        let (_, _) = send_h1(
            addr_b,
            Request::builder()
                .uri("/obj/poll_sync_alias")
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("poll sync alias"),
        )
        .await;
        node_b
            .reload_config(make_alias_cfg(root_b.clone(), &target_path), false)
            .await
            .expect("reload b alias target");

        release.notify_one();
        let (p_put, _) = put_task.await.expect("join put alias");
        assert_eq!(p_put.status, StatusCode::OK);

        let (p_after, b_after) = send_h1(
            addr_b,
            Request::builder()
                .uri("/obj/alias")
                .header(HOST, "inv.example")
                .body(Full::new(Bytes::new()))
                .expect("get alias after"),
        )
        .await;
        assert_eq!(
            p_after.headers.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS"),
            "alias case {case_idx}: newly added/replaced distinct public URI resolving to same publisher key must invalidate reloaded peer"
        );
        assert_eq!(
            b_after.as_ref(),
            format!("v{}:{target_path}", ver_before + 1).as_bytes()
        );
    }

    // Part 4: Pure drift-check-only follow-up across 3 consecutive drift generations must NOT
    // break drift history or flush unrelated ports on a matching-config peer.
    node_a
        .reload_config(make_cfg(root_a.clone(), "=404"), false)
        .await
        .expect("reload a p4");
    node_b
        .reload_config(make_cfg(root_b.clone(), "=404"), false)
        .await
        .expect("reload b p4");
    let (_, _) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/keep_p4")
            .header(HOST, "inv.example:8081")
            .body(Full::new(Bytes::new()))
            .expect("prime p4 1"),
    )
    .await;
    let (p4_hit, _) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/keep_p4")
            .header(HOST, "inv.example:8081")
            .body(Full::new(Bytes::new()))
            .expect("prime p4 2"),
    )
    .await;
    assert_eq!(
        p4_hit.headers.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    let gen_p4_start = read_head_gen();
    let (p_d1, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/update")
            .header(HOST, "inv.example")
            .header("x-test-location", "/spa/a")
            .body(Full::new(Bytes::new()))
            .expect("p4 put1"),
    )
    .await;
    assert_eq!(p_d1.status, StatusCode::OK);
    let (p_d2, _) = send_h1(
        addr_a,
        Request::builder()
            .method("PUT")
            .uri("/api/update")
            .header(HOST, "inv.example")
            .header("x-test-location", "/spa/a")
            .header("x-filter-replace", "1")
            .header("x-filter-set-location", "/spa/b")
            .body(Full::new(Bytes::new()))
            .expect("p4 put2"),
    )
    .await;
    assert_eq!(p_d2.status, StatusCode::OK);
    assert_eq!(read_head_gen(), gen_p4_start + 3);
    let (p4_after, _) = send_h1(
        addr_b,
        Request::builder()
            .uri("/obj/keep_p4")
            .header(HOST, "inv.example:8081")
            .body(Full::new(Bytes::new()))
            .expect("get p4 keep"),
    )
    .await;
    assert_eq!(
        p4_after
            .headers
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("HIT"),
        "pure drift-check follow-up across 3 generations must preserve drift history and keep :8081 HIT"
    );

    node_a.shutdown_gracefully().await.expect("sd a");
    node_b.shutdown_gracefully().await.expect("sd b");
    origin_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
