//! Video streaming transport, zero-copy L1 cache, pacing, and MIME end-to-end integration tests:
//! 1. Zero-copy `Bytes` L1 cache + Range (`206`) + `ignore_query_params` + Byte Hit Ratio & TTFB
//!    Prometheus telemetry (`gateaegis_http_ttfb_seconds`, `gateaegis_cache_hit_bytes_total`,
//!    `gateaegis_cache_miss_bytes_total`).
//! 2. LL-HLS `keep_query_params` (canonical permutation collapsing while preserving raw upstream
//!    query) + per-route `response_header_timeout_ms` override (blocking reload support).
//! 3. Chunk-splitting `ThrottledBody` pacing (`limit_rate_after` + `limit_rate`) on single-frame
//!    `GateBody::full` responses.
//! 4. Video/audio/manifest default MIME types and manifest dynamic compression (`.m3u8`/`.mpd`/
//!    `.vtt` compressed; `.mp4`/`.m4s`/`.ts` never compressed).
//! 5. Pure-Rust HTTP/3 (QUIC) with BBR congestion control + tuned QUIC flow-control windows and
//!    HTTP/2 `adaptive_window` + custom frame/send-buffer sizing.
//! 6. Fail-closed `Config::validate` checks for conflicting query rules and out-of-range
//!    HTTP/2 / QUIC tuning parameters.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{Buf, Bytes};
use ed25519_dalek::Signer as _;
use gateaegis_core::body::GateBody;
use gateaegis_core::cache::RouteCacheRules;
use gateaegis_core::config::{
    CacheConfig, CertificateConfig, CertificateSource, Config, Http2TuningConfig, ListenerConfig,
    ListenerProtocol, RouteAction, RouteConfig, UpstreamConfig, UpstreamEndpointConfig,
};
use gateaegis_core::lb::{ConsistentHashKey, LbPolicyKind};
use gateaegis_core::proxy::{RetryPolicyConfig, UpstreamHttpVersion, UpstreamScheme};
use gateaegis_core::server::ServerBuilder;
use gateaegis_core::static_files::AutoIndexFormat;
use gateaegis_tls::{
    QuicCongestionControl, QuicTransportTuning, TlsPolicySpec, TlsProfileKind,
    build_quic_client_config, build_quic_endpoint_config, build_tcp_client_config,
    parse_sni_server_name,
};
use http::header::{
    ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_RANGE, CONTENT_TYPE, ETAG, HOST,
    RANGE,
};
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use quantaegis_rustls::OsSecureRandom;
use rcgen::{
    CertificateParams, PKCS_ED25519, PublicKeyData, SerialNumber, SignatureAlgorithm,
    SigningKey as RcgenSigningKey,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "gateaegis-video-p1-{label}-{}-{nanos}",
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

fn make_http_upstream(id: &str, addr: SocketAddr, header_timeout_ms: u64) -> UpstreamConfig {
    UpstreamConfig {
        id: id.to_string(),
        scheme: UpstreamScheme::Http,
        allow_private_ips: false,
        allowed_cidrs: vec!["127.0.0.1/32".into()],
        lb_policy: LbPolicyKind::WeightedRr,
        consistent_hash_key: ConsistentHashKey::Path,
        http_version: UpstreamHttpVersion::H1,
        connect_timeout_ms: 2_000,
        response_header_timeout_ms: header_timeout_ms,
        stream_idle_timeout_ms: 5_000,
        retry: RetryPolicyConfig {
            max_retries: 0,
            total_timeout_ms: header_timeout_ms.max(250),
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

struct TestEd25519 {
    signing: ed25519_dalek::SigningKey,
    pub_raw: [u8; 32],
}

impl TestEd25519 {
    fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsSecureRandom::fill_bytes(&mut seed).expect("rng");
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let pub_raw = signing.verifying_key().to_bytes();
        Self { signing, pub_raw }
    }

    fn pkcs8(&self) -> PrivateKeyDer<'static> {
        const PREFIX: [u8; 16] = [
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        let mut der = Vec::with_capacity(48);
        der.extend_from_slice(&PREFIX);
        der.extend_from_slice(&self.signing.to_bytes());
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))
    }
}

impl PublicKeyData for TestEd25519 {
    fn der_bytes(&self) -> &[u8] {
        &self.pub_raw
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ED25519
    }
}

impl RcgenSigningKey for TestEd25519 {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.signing.sign(msg).to_bytes().to_vec())
    }
}

fn write_self_signed_ed25519_pem(
    dir: &std::path::Path,
    host: &str,
) -> (PathBuf, PathBuf, CertificateDer<'static>) {
    let key = TestEd25519::generate();
    let mut params = CertificateParams::new(vec![host.to_string()]).expect("params");
    params.serial_number = Some(SerialNumber::from(42u64));
    let cert = params.self_signed(&key).expect("self-signed");
    let cert_pem = pem_encode("CERTIFICATE", cert.der().as_ref());
    let pkcs8 = key.pkcs8();
    let key_der = match &pkcs8 {
        PrivateKeyDer::Pkcs8(k) => k.secret_pkcs8_der(),
        _ => unreachable!(),
    };
    let key_pem = pem_encode("PRIVATE KEY", key_der);
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert_pem).expect("write cert");
    std::fs::write(&key_path, key_pem).expect("write key");
    (cert_path, key_path, cert.der().clone())
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        b64.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        b64.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        b64.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        b64.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("ascii"));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

#[tokio::test]
async fn vod_zero_copy_cache_ignore_query_and_byte_hit_ratio_metrics() {
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let seen_queries: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let segment_payload = Bytes::from(
        (0..256 * 1024usize)
            .map(|i| u8::try_from(i % 251).expect("mod 251 fits u8"))
            .collect::<Vec<_>>(),
    );

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin_addr = origin_listener.local_addr().expect("origin addr");
    let hits_srv = Arc::clone(&origin_hits);
    let queries_srv = Arc::clone(&seen_queries);
    let seg_srv = segment_payload.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = origin_listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits_srv);
            let queries = Arc::clone(&queries_srv);
            let seg = seg_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    hits.fetch_add(1, Ordering::SeqCst);
                    if let Some(q) = req.uri().query() {
                        queries.lock().expect("lock").push(q.to_string());
                    }
                    let body = seg.clone();
                    async move {
                        let mut resp = Response::new(Full::new(body));
                        resp.headers_mut()
                            .insert(CONTENT_TYPE, HeaderValue::from_static("video/iso.segment"));
                        resp.headers_mut().insert(
                            CACHE_CONTROL,
                            HeaderValue::from_static("public, max-age=60"),
                        );
                        resp.headers_mut()
                            .insert(ETAG, HeaderValue::from_static("\"seg-v1\""));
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
            max_object_bytes: 2 * 1024 * 1024,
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
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        upstreams: vec![make_http_upstream("vod_origin", origin_addr, 5_000)],
        caches,
        routes: vec![RouteConfig {
            id: Some("vod_route".into()),
            listener: "http".into(),
            host: "video.example".into(),
            path_prefix: Some("/vod/".into()),
            cache_rules: RouteCacheRules {
                ignore_query_params: vec!["token".into(), "exp".into(), "CMCD".into()],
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
        .expect("build server")
        .start()
        .await
        .expect("start server");
    let addr = handle.bound_listeners()[0].local_addr;

    // 1. First viewer with token=alice -> MISS (256 KiB), origin receives raw query unmodified.
    let req1 = Request::builder()
        .uri("/vod/seg001.m4s?token=alice&exp=1000")
        .header(HOST, "video.example")
        .body(Full::new(Bytes::new()))
        .expect("req1");
    let (p1, b1) = send_h1(addr, req1).await;
    assert_eq!(p1.status, StatusCode::OK);
    assert_eq!(p1.headers.get("x-cache").expect("x-cache"), "MISS");
    assert_eq!(b1, segment_payload);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        seen_queries.lock().expect("lock").as_slice(),
        &["token=alice&exp=1000"]
    );

    // 2. Second viewer with different signed token + CMCD -> HIT (0 additional origin calls).
    let req2 = Request::builder()
        .uri("/vod/seg001.m4s?token=bob&exp=2000&CMCD=bl%3D5000")
        .header(HOST, "video.example")
        .body(Full::new(Bytes::new()))
        .expect("req2");
    let (p2, b2) = send_h1(addr, req2).await;
    assert_eq!(p2.status, StatusCode::OK);
    assert_eq!(p2.headers.get("x-cache").expect("x-cache"), "HIT");
    assert_eq!(b2, segment_payload);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

    // 3. Third viewer issues Byte-Range seek -> 206 Partial Content zero-copy slice HIT.
    let req3 = Request::builder()
        .uri("/vod/seg001.m4s?token=carol")
        .header(HOST, "video.example")
        .header(RANGE, "bytes=1024-2047")
        .body(Full::new(Bytes::new()))
        .expect("req3");
    let (p3, b3) = send_h1(addr, req3).await;
    assert_eq!(p3.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(p3.headers.get("x-cache").expect("x-cache"), "HIT");
    assert_eq!(
        p3.headers.get(CONTENT_RANGE).expect("content-range"),
        "bytes 1024-2047/262144"
    );
    assert_eq!(b3, segment_payload.slice(1024..=2047));
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1);

    // Give observer callbacks a brief tick to settle after body completion.
    tokio::time::sleep(Duration::from_millis(25)).await;
    let snap = handle.metrics().snapshot();
    assert_eq!(snap.cache_misses, 1);
    assert_eq!(snap.cache_hits, 2);
    assert_eq!(snap.cache_miss_bytes, 256 * 1024);
    assert_eq!(snap.cache_hit_bytes, 256 * 1024 + 1024);
    assert!(snap.http_ttfb_count >= 3);

    let prom = handle.metrics().render_prometheus();
    assert!(prom.contains("gateaegis_cache_hit_bytes_total 263168"));
    assert!(prom.contains("gateaegis_cache_miss_bytes_total 262144"));
    assert!(prom.contains("gateaegis_http_ttfb_seconds_count"));

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn ll_hls_keep_query_params_and_per_route_response_header_timeout_override() {
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin_addr = origin_listener.local_addr().expect("origin addr");
    let hits_srv = Arc::clone(&origin_hits);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = origin_listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let count = hits.fetch_add(1, Ordering::SeqCst) + 1;
                    let uri_str = req.uri().to_string();
                    async move {
                        // Simulate LL-HLS blocking playlist wait (350 ms > upstream default 150 ms).
                        tokio::time::sleep(Duration::from_millis(350)).await;
                        let body = format!("#EXTM3U\n#HIT={count}\n#URI={uri_str}\n");
                        let mut resp = Response::new(Full::new(Bytes::from(body)));
                        resp.headers_mut().insert(
                            CONTENT_TYPE,
                            HeaderValue::from_static("application/vnd.apple.mpegurl"),
                        );
                        resp.headers_mut().insert(
                            CACHE_CONTROL,
                            HeaderValue::from_static("public, max-age=10"),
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
            memory_max_bytes: 4 * 1024 * 1024,
            disk_dir: None,
            disk_max_bytes: 0,
            max_object_bytes: 1024 * 1024,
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
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        // Tight 150 ms default upstream header timeout.
        upstreams: vec![make_http_upstream("packager", origin_addr, 150)],
        caches,
        routes: vec![
            RouteConfig {
                id: Some("api_default_timeout".into()),
                listener: "http".into(),
                host: "live.example".into(),
                path_prefix: Some("/api/".into()),
                action: RouteAction::Proxy {
                    upstream: "packager".into(),
                    cache: None,
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("ll_hls_blocking".into()),
                listener: "http".into(),
                host: "live.example".into(),
                path_prefix: Some("/live/".into()),
                response_header_timeout_ms: Some(2_000),
                cache_rules: RouteCacheRules {
                    keep_query_params: vec!["_HLS_msn".into(), "_HLS_part".into()],
                    ..RouteCacheRules::default()
                },
                action: RouteAction::Proxy {
                    upstream: "packager".into(),
                    cache: Some("live_ram".into()),
                },
                ..RouteConfig::default()
            },
        ],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build server")
        .start()
        .await
        .expect("start server");
    let addr = handle.bound_listeners()[0].local_addr;

    // 1. Default route hits the 150 ms upstream timeout -> 504 Gateway Timeout.
    let api_req = Request::builder()
        .uri("/api/slow")
        .header(HOST, "live.example")
        .body(Full::new(Bytes::new()))
        .expect("api_req");
    let (p_api, _) = send_h1(addr, api_req).await;
    assert_eq!(p_api.status, StatusCode::GATEWAY_TIMEOUT);

    // 2. LL-HLS route overrides header timeout to 2000 ms -> succeeds after 350 ms wait.
    let hls1 = Request::builder()
        .uri("/live/stream.m3u8?_HLS_part=2&_HLS_msn=100&token=viewer1")
        .header(HOST, "live.example")
        .body(Full::new(Bytes::new()))
        .expect("hls1");
    let (p_h1, b_h1) = send_h1(addr, hls1).await;
    assert_eq!(p_h1.status, StatusCode::OK);
    assert_eq!(p_h1.headers.get("x-cache").expect("x-cache"), "MISS");
    let body_str = std::str::from_utf8(&b_h1).expect("utf8");
    assert!(
        body_str.contains("token=viewer1"),
        "raw upstream query must remain intact"
    );
    let hits_after_first = origin_hits.load(Ordering::SeqCst);

    // 3. Reordered LL-HLS query parameters + different viewer token -> cache HIT!
    let hls2 = Request::builder()
        .uri("/live/stream.m3u8?token=viewer2&_HLS_msn=100&_HLS_part=2")
        .header(HOST, "live.example")
        .body(Full::new(Bytes::new()))
        .expect("hls2");
    let (p_h2, b_h2) = send_h1(addr, hls2).await;
    assert_eq!(p_h2.status, StatusCode::OK);
    assert_eq!(p_h2.headers.get("x-cache").expect("x-cache"), "HIT");
    assert_eq!(b_h2, b_h1);
    assert_eq!(origin_hits.load(Ordering::SeqCst), hits_after_first);

    // 4. Next LL-HLS part (`_HLS_part=3`) -> distinct cache MISS!
    let hls3 = Request::builder()
        .uri("/live/stream.m3u8?_HLS_msn=100&_HLS_part=3&token=viewer2")
        .header(HOST, "live.example")
        .body(Full::new(Bytes::new()))
        .expect("hls3");
    let (p_h3, _) = send_h1(addr, hls3).await;
    assert_eq!(p_h3.status, StatusCode::OK);
    assert_eq!(p_h3.headers.get("x-cache").expect("x-cache"), "MISS");
    assert_eq!(origin_hits.load(Ordering::SeqCst), hits_after_first + 1);

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn throttled_body_splits_single_large_frame_and_paces_after_burst() {
    let total = 96 * 1024usize;
    let burst = 32 * 1024u64;
    let rate_bps = 128 * 1024u64; // remaining 64 KiB at 128 KiB/s -> ~500 ms

    let payload = Bytes::from(vec![0x5au8; total]);
    let mut body = GateBody::full(payload).with_rate_limit(rate_bps, burst);

    let start = Instant::now();
    let mut frame_sizes = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.expect("frame ok");
        if let Some(data) = frame.data_ref() {
            frame_sizes.push(data.len());
        }
    }
    let elapsed = start.elapsed();

    assert_eq!(frame_sizes.iter().sum::<usize>(), total);
    assert_eq!(
        frame_sizes[0],
        usize::try_from(burst).expect("burst fits usize"),
        "first emitted frame must equal unthrottled burst prefix"
    );
    assert!(
        frame_sizes.len() >= 3,
        "single large GateBody::full must be split into multiple paced chunks, got {frame_sizes:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(350),
        "expected >= 350ms pacing duration, got {elapsed:?}"
    );
}

#[tokio::test]
async fn static_media_default_mimes_and_manifest_compression() {
    let root = unique_temp_dir("media-static");
    let m3u8 = "#EXTM3U\n".repeat(128);
    let mpd = "<?xml version=\"1.0\"?><MPD>".to_string() + &"<Segment/>".repeat(128) + "</MPD>";
    let vtt = "WEBVTT\n\n00:00.000 --> 00:05.000\nHello streaming!\n".repeat(64);
    let mp4 = vec![0x00u8; 4096];
    let m4s = vec![0x11u8; 4096];
    let ts = vec![0x47u8; 4096];

    std::fs::write(root.join("live.m3u8"), &m3u8).expect("write m3u8");
    std::fs::write(root.join("vod.mpd"), &mpd).expect("write mpd");
    std::fs::write(root.join("subs.vtt"), &vtt).expect("write vtt");
    std::fs::write(root.join("movie.mp4"), &mp4).expect("write mp4");
    std::fs::write(root.join("seg1.m4s"), &m4s).expect("write m4s");
    std::fs::write(root.join("chunk.ts"), &ts).expect("write ts");

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("media_files".into()),
            listener: "http".into(),
            host: "cdn.example".into(),
            path_prefix: Some("/".into()),
            action: RouteAction::StaticFiles {
                root: root.clone(),
                index: "index.html".into(),
                precompressed: false,
                dynamic_compression: true,
                autoindex: AutoIndexFormat::Off,
                mime_types: BTreeMap::new(),
                default_type: None,
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build server")
        .start()
        .await
        .expect("start server");
    let addr = handle.bound_listeners()[0].local_addr;

    for (path, expected_mime, expect_compressed) in [
        ("/live.m3u8", "application/vnd.apple.mpegurl", true),
        ("/vod.mpd", "application/dash+xml", true),
        ("/subs.vtt", "text/vtt; charset=utf-8", true),
        ("/movie.mp4", "video/mp4", false),
        ("/seg1.m4s", "video/iso.segment", false),
        ("/chunk.ts", "video/mp2t", false),
    ] {
        let req = Request::builder()
            .uri(path)
            .header(HOST, "cdn.example")
            .header(ACCEPT_ENCODING, "gzip")
            .body(Full::new(Bytes::new()))
            .expect("req");
        let (parts, _) = send_h1(addr, req).await;
        assert_eq!(parts.status, StatusCode::OK, "path {path}");
        assert_eq!(
            parts
                .headers
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some(expected_mime),
            "MIME mismatch for {path}"
        );
        if expect_compressed {
            assert_eq!(
                parts
                    .headers
                    .get(CONTENT_ENCODING)
                    .and_then(|v| v.to_str().ok()),
                Some("gzip"),
                "manifest/caption {path} should be dynamically compressed"
            );
        } else {
            assert!(
                parts.headers.get(CONTENT_ENCODING).is_none(),
                "binary media {path} must NOT be dynamically compressed"
            );
        }
    }

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn quic_bbr_and_h2_adaptive_window_serve_video_payload_end_to_end() {
    let dir = unique_temp_dir("h3-bbr-h2");
    let (cert_path, key_path, cert_der) = write_self_signed_ed25519_pem(&dir, "stream.example");
    let payload = "M".repeat(256 * 1024);

    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert(
        "media_tls".to_string(),
        TlsPolicySpec {
            policy: TlsProfileKind::Compatible,
            ..TlsPolicySpec::default()
        },
    );

    let cfg = Config {
        tls_profiles,
        listeners: vec![ListenerConfig {
            id: "media_https".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("media_tls".into()),
            enable_http3: true,
            http2: Http2TuningConfig {
                adaptive_window: true,
                max_frame_size: Some(32_768),
                max_send_buf_size: Some(512 * 1024),
                ..Http2TuningConfig::default()
            },
            quic: QuicTransportTuning {
                congestion_control: QuicCongestionControl::Bbr,
                send_window: Some(16 * 1024 * 1024),
                receive_window: Some(16 * 1024 * 1024),
                stream_receive_window: Some(2 * 1024 * 1024),
                enable_mtu_discovery: true,
                ..QuicTransportTuning::default()
            },
            ..ListenerConfig::default()
        }],
        certificates: vec![CertificateConfig {
            id: "stream_cert".into(),
            server_names: vec!["stream.example".into()],
            source: CertificateSource::Files {
                certificate: cert_path,
                private_key: key_path,
                private_key_password_file: None,
                ocsp_staple_file: None,
            },
        }],
        routes: vec![RouteConfig {
            id: Some("segment".into()),
            listener: "media_https".into(),
            host: "stream.example".into(),
            path_exact: Some("/segment.m4s".into()),
            action: RouteAction::FixedResponse {
                status: 200,
                body: payload.clone(),
                content_type: "video/iso.segment".into(),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build server")
        .start()
        .await
        .expect("start server");
    let addr = handle.bound_listeners()[0].local_addr;

    // 1. Verify HTTP/2 with `adaptive_window = true` + 32 KiB max_frame_size.
    let (h2_tls_cfg, _) = build_tcp_client_config(
        &TlsPolicySpec {
            policy: TlsProfileKind::Compatible,
            ..TlsPolicySpec::default()
        },
        std::slice::from_ref(&cert_der),
        None,
        vec![b"h2".to_vec()],
    )
    .expect("client tls");
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let sni = parse_sni_server_name("stream.example").expect("sni");
    let tls_stream = TlsConnector::from(Arc::new(h2_tls_cfg))
        .connect(sni, tcp)
        .await
        .expect("tls connect");
    let (mut h2_sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await
            .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });
    let h2_req = Request::builder()
        .uri("https://stream.example/segment.m4s")
        .body(Full::new(Bytes::new()))
        .expect("h2 req");
    let h2_resp = h2_sender.send_request(h2_req).await.expect("h2 send");
    assert_eq!(h2_resp.status(), StatusCode::OK);
    let h2_body = h2_resp
        .into_body()
        .collect()
        .await
        .expect("h2 body")
        .to_bytes();
    assert_eq!(h2_body.len(), payload.len());
    assert_eq!(h2_body.as_ref(), payload.as_bytes());

    // 2. Verify Pure-Rust HTTP/3 (QUIC) with BBR congestion control + custom flow-control windows.
    let (quic_client_cfg, _) = build_quic_client_config(
        &TlsPolicySpec {
            policy: TlsProfileKind::Compatible,
            ..TlsPolicySpec::default()
        },
        std::slice::from_ref(&cert_der),
        None,
        vec![b"h3".to_vec()],
    )
    .expect("quic client cfg");
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind client udp");
    let runtime = quinn::default_runtime().expect("tokio runtime");
    let mut endpoint = quinn::Endpoint::new(
        build_quic_endpoint_config().expect("ep cfg"),
        None,
        udp,
        runtime,
    )
    .expect("client endpoint");
    endpoint.set_default_client_config(quic_client_cfg);
    let qconn = endpoint
        .connect(addr, "stream.example")
        .expect("connect")
        .await
        .expect("quic handshake");
    let (mut h3_driver, mut h3_send) = h3::client::new(h3_quinn::Connection::new(qconn))
        .await
        .expect("h3 client");
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| h3_driver.poll_close(cx)).await;
    });
    let h3_req = Request::builder()
        .uri("https://stream.example/segment.m4s")
        .body(())
        .expect("h3 req");
    let mut stream = h3_send.send_request(h3_req).await.expect("h3 send");
    stream.finish().await.expect("h3 finish");
    let h3_resp = stream.recv_response().await.expect("h3 resp");
    assert_eq!(h3_resp.status(), StatusCode::OK);
    let mut received = Vec::with_capacity(payload.len());
    while let Some(mut chunk) = stream.recv_data().await.expect("h3 data") {
        received.extend_from_slice(chunk.chunk());
        chunk.advance(chunk.remaining());
    }
    assert_eq!(received.len(), payload.len());
    assert_eq!(received.as_slice(), payload.as_bytes());

    drop(h3_send);
    endpoint.close(0u32.into(), b"done");
    let _ = driver_task.await;
    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn config_validation_rejects_invalid_streaming_tuning_and_conflicting_query_rules() {
    let base_listener = ListenerConfig {
        id: "http".into(),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        protocol: ListenerProtocol::Http,
        ..ListenerConfig::default()
    };

    // 1. Conflicting ignore_query_params + keep_query_params.
    let bad_query = Config {
        listeners: vec![base_listener.clone()],
        routes: vec![RouteConfig {
            listener: "http".into(),
            host: "video.example".into(),
            cache_rules: RouteCacheRules {
                ignore_query_params: vec!["token".into()],
                keep_query_params: vec!["_HLS_msn".into()],
                ..RouteCacheRules::default()
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };
    assert!(bad_query.validate().is_err());

    // 2. Zero response_header_timeout_ms on route.
    let bad_timeout = Config {
        listeners: vec![base_listener.clone()],
        routes: vec![RouteConfig {
            listener: "http".into(),
            host: "live.example".into(),
            response_header_timeout_ms: Some(0),
            ..RouteConfig::default()
        }],
        ..Config::default()
    };
    assert!(bad_timeout.validate().is_err());

    // 3. Out-of-range HTTP/2 max_frame_size and QUIC send_window.
    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("p".into(), TlsPolicySpec::default());
    let bad_h2 = Config {
        tls_profiles: tls_profiles.clone(),
        listeners: vec![ListenerConfig {
            id: "https".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("p".into()),
            http2: Http2TuningConfig {
                max_frame_size: Some(1_024), // below RFC 9113 minimum 16384
                ..Http2TuningConfig::default()
            },
            ..ListenerConfig::default()
        }],
        ..Config::default()
    };
    assert!(bad_h2.validate().is_err());

    let bad_quic = Config {
        tls_profiles,
        listeners: vec![ListenerConfig {
            id: "https".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("p".into()),
            quic: QuicTransportTuning {
                send_window: Some(1_024), // below minimum 65536
                ..QuicTransportTuning::default()
            },
            ..ListenerConfig::default()
        }],
        ..Config::default()
    };
    assert!(bad_quic.validate().is_err());
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn http2_and_http3_authority_ports_are_strictly_isolated_in_cache() {
    let dir = unique_temp_dir("h2-h3-auth-port");
    let (cert_path, key_path, cert_der) = write_self_signed_ed25519_pem(&dir, "stream.example");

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
                        if req.method() == http::Method::PUT {
                            let next = ver.fetch_add(1, Ordering::AcqRel) + 1;
                            return Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(format!("put-{next}"))))
                                    .expect("put"),
                            );
                        }
                        let v = ver.load(Ordering::Acquire);
                        let path = req.uri().path().to_owned();
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("cache-control", "public, max-age=300")
                                .body(Full::new(Bytes::from(format!("v{v}:{path}"))))
                                .expect("get"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert(
        "edge".into(),
        TlsPolicySpec {
            policy: TlsProfileKind::Compatible,
            ..TlsPolicySpec::default()
        },
    );
    let mut caches = BTreeMap::new();
    caches.insert(
        "c1".into(),
        CacheConfig {
            memory_max_bytes: 512 * 1024,
            disk_dir: None,
            disk_max_bytes: 0,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: false,
            l2_write_policy: gateaegis_core::cache::CacheL2WritePolicy::Never,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        },
    );

    let cfg = Config {
        tls_profiles,
        certificates: vec![CertificateConfig {
            id: "cert".into(),
            server_names: vec!["stream.example".into()],
            source: CertificateSource::Files {
                certificate: cert_path,
                private_key: key_path,
                private_key_password_file: None,
                ocsp_staple_file: None,
            },
        }],
        listeners: vec![ListenerConfig {
            id: "https".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("edge".into()),
            certificates: vec!["cert".into()],
            enable_http3: true,
            ..ListenerConfig::default()
        }],
        upstreams: vec![make_http_upstream("origin", origin_addr, 5_000)],
        caches,
        routes: vec![RouteConfig {
            id: Some("cached".into()),
            listener: "https".into(),
            host: "stream.example".into(),
            path_prefix: Some("/".into()),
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

    // 1. HTTP/2 over TLS with ONLY `:authority` (NO `Host` header): :8081 vs :8082 isolated!
    let (h2_tls_cfg, _) = build_tcp_client_config(
        &TlsPolicySpec {
            policy: TlsProfileKind::Compatible,
            ..TlsPolicySpec::default()
        },
        std::slice::from_ref(&cert_der),
        None,
        vec![b"h2".to_vec()],
    )
    .expect("client tls");
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let sni = parse_sni_server_name("stream.example").expect("sni");
    let tls_stream = TlsConnector::from(Arc::new(h2_tls_cfg))
        .connect(sni, tcp)
        .await
        .expect("tls connect");
    let (mut h2_sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await
            .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let send_h2 = |sender: &mut hyper::client::conn::http2::SendRequest<Full<Bytes>>,
                   method: &str,
                   uri: &str| {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .body(Full::new(Bytes::new()))
            .expect("h2 req");
        let fut = sender.send_request(req);
        async move {
            let resp = fut.await.expect("h2 send");
            let status = resp.status();
            let xcache = resp
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = resp
                .into_body()
                .collect()
                .await
                .expect("h2 body")
                .to_bytes();
            (status, xcache, body)
        }
    };

    let (st1, xc1, b1) = send_h2(&mut h2_sender, "GET", "https://stream.example:8081/obj/h2").await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(xc1.as_deref(), Some("MISS"));
    assert_eq!(b1.as_ref(), b"v1:/obj/h2");

    let (_, xc1_hit, b1_hit) =
        send_h2(&mut h2_sender, "GET", "https://stream.example:8081/obj/h2").await;
    assert_eq!(xc1_hit.as_deref(), Some("HIT"));
    assert_eq!(b1_hit.as_ref(), b"v1:/obj/h2");

    ver.store(2, Ordering::Release);
    let (_, xc2, b2) = send_h2(&mut h2_sender, "GET", "https://stream.example:8082/obj/h2").await;
    assert_eq!(
        xc2.as_deref(),
        Some("MISS"),
        "HTTP/2 `:authority` port :8082 MUST NOT hit :8081 cache entry"
    );
    assert_eq!(b2.as_ref(), b"v2:/obj/h2");

    // PUT on :8082 invalidates :8082 only; :8081 stays HIT!
    let (st_put, _, _) = send_h2(&mut h2_sender, "PUT", "https://stream.example:8082/obj/h2").await;
    assert_eq!(st_put, StatusCode::OK);

    let (_, xc1_after, b1_after) =
        send_h2(&mut h2_sender, "GET", "https://stream.example:8081/obj/h2").await;
    assert_eq!(
        xc1_after.as_deref(),
        Some("HIT"),
        "PUT on HTTP/2 :8082 MUST NOT invalidate :8081"
    );
    assert_eq!(b1_after.as_ref(), b"v1:/obj/h2");

    let (_, xc2_after, b2_after) =
        send_h2(&mut h2_sender, "GET", "https://stream.example:8082/obj/h2").await;
    assert_eq!(xc2_after.as_deref(), Some("MISS"));
    assert_eq!(b2_after.as_ref(), b"v3:/obj/h2");

    // 2. HTTP/3 over QUIC with ONLY `:authority`: :8091 vs :8092 strictly isolated!
    let (quic_client_cfg, _) = build_quic_client_config(
        &TlsPolicySpec {
            policy: TlsProfileKind::Compatible,
            ..TlsPolicySpec::default()
        },
        std::slice::from_ref(&cert_der),
        None,
        vec![b"h3".to_vec()],
    )
    .expect("quic client cfg");
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind client udp");
    let runtime = quinn::default_runtime().expect("tokio runtime");
    let mut endpoint = quinn::Endpoint::new(
        build_quic_endpoint_config().expect("ep cfg"),
        None,
        udp,
        runtime,
    )
    .expect("client endpoint");
    endpoint.set_default_client_config(quic_client_cfg);
    let qconn = endpoint
        .connect(addr, "stream.example")
        .expect("connect")
        .await
        .expect("quic handshake");
    let (mut h3_driver, mut h3_send) = h3::client::new(h3_quinn::Connection::new(qconn))
        .await
        .expect("h3 client");
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| h3_driver.poll_close(cx)).await;
    });

    ver.store(10, Ordering::Release);
    let mut s1 = h3_send
        .send_request(
            Request::builder()
                .uri("https://stream.example:8091/obj/h3")
                .body(())
                .expect("h3 req"),
        )
        .await
        .expect("h3 send");
    s1.finish().await.expect("h3 finish");
    let r1 = s1.recv_response().await.expect("h3 resp");
    assert_eq!(
        r1.headers().get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    let mut b_h3_1 = Vec::new();
    while let Some(mut chunk) = s1.recv_data().await.expect("h3 data") {
        b_h3_1.extend_from_slice(chunk.chunk());
        chunk.advance(chunk.remaining());
    }
    assert_eq!(b_h3_1, b"v10:/obj/h3");

    ver.store(11, Ordering::Release);
    let mut s2 = h3_send
        .send_request(
            Request::builder()
                .uri("https://stream.example:8092/obj/h3")
                .body(())
                .expect("h3 req"),
        )
        .await
        .expect("h3 send");
    s2.finish().await.expect("h3 finish");
    let r2 = s2.recv_response().await.expect("h3 resp");
    assert_eq!(
        r2.headers().get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "HTTP/3 `:authority` port :8092 MUST NOT hit :8091 cache entry"
    );
    let mut b_h3_2 = Vec::new();
    while let Some(mut chunk) = s2.recv_data().await.expect("h3 data") {
        b_h3_2.extend_from_slice(chunk.chunk());
        chunk.advance(chunk.remaining());
    }
    assert_eq!(b_h3_2, b"v11:/obj/h3");

    drop(h3_send);
    driver_task.abort();
    handle.shutdown_gracefully().await.expect("shutdown");
    origin_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
