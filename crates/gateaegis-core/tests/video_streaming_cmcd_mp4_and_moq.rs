//! Video streaming CMCD/CMSD, MP4 pseudo-streaming, and native QUIC `MoQ` end-to-end tests:
//! 1. CTA-5004 CMCD (header + query) parsing, `$cmcd_*` variable expansion, dynamic bitrate pacing
//!    with automatic buffer-starvation (`bs`) bypass, CTA-5006 CMSD (`CMSD-Static`/`CMSD-Dynamic`)
//!    headers, and RFC 9218 Extensible HTTP Priorities (`Priority: u=0..7, i`).
//! 2. CMCD `nor` (Next Object Request) bounded background cache prefetch warming L1/L2 while
//!    strictly rejecting path traversal (`..`), cross-route paths, and SSRF URLs.
//! 3. Pure Safe Rust ISO BMFF MP4 pseudo-streaming (`?start=`/`?end=`) on static `.mp4` files
//!    (`ngx_http_mp4_module` equivalent) with keyframe alignment and out-of-range `416` handling.
//! 4. Native Pure-Rust QUIC ALPN `moq-00` Media over QUIC Pub-Sub relay over loopback `quinn`
//!    (bidirectional stream object delivery + RFC 9221 QUIC unreliable datagram delivery +
//!    stale-group dropping + `SocketOptionsConfig` send/recv buffer tuning).
//! 5. Fail-closed `Config::validate` checks for `MediaStreamingConfig` and QUIC datagram
//!    buffer limits.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ed25519_dalek::Signer as _;
use gateaegis_core::acl::AddHeaderConfig;
use gateaegis_core::body::GateBody;
use gateaegis_core::cache::CacheL2WritePolicy;
use gateaegis_core::config::{
    CacheConfig, CertificateConfig, CertificateSource, Config, ListenerConfig, ListenerProtocol,
    RouteAction, RouteConfig, UpstreamConfig, UpstreamEndpointConfig,
};
use gateaegis_core::lb::{ConsistentHashKey, LbPolicyKind};
use gateaegis_core::media::MediaStreamingConfig;
use gateaegis_core::moq::{MOQ_ALPN_PROTOCOL, MoqObject};
use gateaegis_core::mp4::{build_synthetic_mp4_fixture, trim_mp4_by_time};
use gateaegis_core::proxy::{RetryPolicyConfig, UpstreamHttpVersion, UpstreamScheme};
use gateaegis_core::server::ServerBuilder;
use gateaegis_core::static_files::AutoIndexFormat;
use gateaegis_platform::SocketOptionsConfig;
use gateaegis_tls::{
    QuicCongestionControl, QuicTransportTuning, TlsPolicySpec, TlsProfileKind,
    build_quic_client_config, build_quic_endpoint_config,
};
use http::header::{ACCEPT_RANGES, CACHE_CONTROL, CONTENT_TYPE, HOST};
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use quantaegis_rustls::OsSecureRandom;
use rcgen::{
    CertificateParams, PKCS_ED25519, PublicKeyData, SerialNumber, SignatureAlgorithm,
    SigningKey as RcgenSigningKey,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::{TcpListener, TcpStream};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "gateaegis-video-p3-{label}-{}-{nanos}",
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

fn pem_encode(label: &str, der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        b64.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
        b64.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
        b64.push(if chunk.len() > 1 {
            char::from(TABLE[((n >> 6) & 0x3f) as usize])
        } else {
            '='
        });
        b64.push(if chunk.len() > 2 {
            char::from(TABLE[(n & 0x3f) as usize])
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

fn write_self_signed_ed25519_pem(
    dir: &std::path::Path,
    host: &str,
) -> (PathBuf, PathBuf, CertificateDer<'static>) {
    let key = TestEd25519::generate();
    let mut params = CertificateParams::new(vec![host.to_string()]).expect("params");
    params.serial_number = Some(SerialNumber::from(77u64));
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

#[tokio::test]
async fn cmcd_cmsd_rfc9218_and_dynamic_pacing_end_to_end() {
    let seg_payload = "S".repeat(128 * 1024);
    let media_cfg = MediaStreamingConfig {
        cmcd_enabled: true,
        cmcd_dynamic_pacing_multiplier: Some(1.0),
        cmcd_min_pacing_bytes_per_sec: 16_384,
        cmsd_enabled: true,
        cmsd_server_name: Some("edge-jp-1".into()),
        cmsd_max_bitrate_kbps: Some(12_000),
        rfc9218_priority: true,
        ..MediaStreamingConfig::default()
    };

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        routes: vec![
            RouteConfig {
                id: Some("segment".into()),
                listener: "http".into(),
                host: "abr.example".into(),
                path_exact: Some("/live/seg1.m4s".into()),
                media: media_cfg.clone(),
                add_headers: vec![
                    AddHeaderConfig {
                        name: "X-Cmcd-Br".into(),
                        value: "$cmcd_br".into(),
                        always: false,
                        overwrite: true,
                    },
                    AddHeaderConfig {
                        name: "X-Cmcd-Bs".into(),
                        value: "$cmcd_bs".into(),
                        always: false,
                        overwrite: true,
                    },
                    AddHeaderConfig {
                        name: "X-Cmcd-Sid".into(),
                        value: "$cmcd_sid".into(),
                        always: false,
                        overwrite: true,
                    },
                    AddHeaderConfig {
                        name: "X-Prio-U".into(),
                        value: "$priority_u".into(),
                        always: false,
                        overwrite: true,
                    },
                    AddHeaderConfig {
                        name: "X-Prio-I".into(),
                        value: "$priority_i".into(),
                        always: false,
                        overwrite: true,
                    },
                ],
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: seg_payload.clone(),
                    content_type: "video/iso.segment".into(),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("manifest".into()),
                listener: "http".into(),
                host: "abr.example".into(),
                path_exact: Some("/live/master.m3u8".into()),
                media: media_cfg,
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "#EXTM3U\n#EXT-X-VERSION:7\n".into(),
                    content_type: "application/vnd.apple.mpegurl".into(),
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

    // 1. Normal playback with CMCD headers -> dynamic pacing active (~250 KB/s for br=2000 kbps).
    let req_normal = Request::builder()
        .uri("/live/seg1.m4s")
        .header(HOST, "abr.example")
        .header("CMCD-Object", "br=2000,ot=av")
        .header("CMCD-Request", "bl=10000,mtp=8000")
        .header("CMCD-Session", "sid=\"sess-1\"")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let t0 = Instant::now();
    let (p1, b1) = send_h1(addr, req_normal).await;
    let paced_elapsed = t0.elapsed();
    assert_eq!(p1.status, StatusCode::OK);
    assert_eq!(b1.len(), seg_payload.len());
    assert_eq!(
        p1.headers.get("x-cmcd-br").and_then(|v| v.to_str().ok()),
        Some("2000")
    );
    assert_eq!(
        p1.headers.get("x-cmcd-bs").and_then(|v| v.to_str().ok()),
        Some("0")
    );
    assert_eq!(
        p1.headers.get("x-cmcd-sid").and_then(|v| v.to_str().ok()),
        Some("sess-1")
    );
    assert_eq!(
        p1.headers.get("cmsd-static").and_then(|v| v.to_str().ok()),
        Some("n=\"edge-jp-1\",ot=av")
    );
    assert_eq!(
        p1.headers.get("cmsd-dynamic").and_then(|v| v.to_str().ok()),
        Some("etp=8000,mb=12000")
    );
    assert_eq!(
        p1.headers.get("priority").and_then(|v| v.to_str().ok()),
        Some("u=2, i")
    );
    assert_eq!(
        p1.headers.get("x-prio-u").and_then(|v| v.to_str().ok()),
        Some("2")
    );
    assert_eq!(
        p1.headers.get("x-prio-i").and_then(|v| v.to_str().ok()),
        Some("1")
    );
    // 128 KiB at 250_000 B/s with chunked pacing should take >= 250ms (first chunk immediate).
    assert!(
        paced_elapsed >= Duration::from_millis(250),
        "expected CMCD dynamic pacing >= 250ms, got {paced_elapsed:?}"
    );

    // 2. Buffer starvation (`bs` + query `?CMCD=br%3D2000`) -> priority boosted to u=0 & pacing bypassed!
    let req_starve = Request::builder()
        .uri("/live/seg1.m4s?CMCD=br%3D2000%2Cbs")
        .header(HOST, "abr.example")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let t1 = Instant::now();
    let (p2, b2) = send_h1(addr, req_starve).await;
    let unthrottled_elapsed = t1.elapsed();
    assert_eq!(p2.status, StatusCode::OK);
    assert_eq!(b2.len(), seg_payload.len());
    assert_eq!(
        p2.headers.get("x-cmcd-bs").and_then(|v| v.to_str().ok()),
        Some("1")
    );
    assert_eq!(
        p2.headers.get("priority").and_then(|v| v.to_str().ok()),
        Some("u=0, i")
    );
    assert!(
        unthrottled_elapsed < Duration::from_millis(200),
        "expected starvation bypass < 200ms, got {unthrottled_elapsed:?}"
    );

    // 3. Manifest `.m3u8` without CMCD -> RFC 9218 urgency 0 + CMSD object type `m`.
    let req_m3u8 = Request::builder()
        .uri("/live/master.m3u8")
        .header(HOST, "abr.example")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let (p3, _) = send_h1(addr, req_m3u8).await;
    assert_eq!(p3.status, StatusCode::OK);
    assert_eq!(
        p3.headers.get("priority").and_then(|v| v.to_str().ok()),
        Some("u=0")
    );
    assert_eq!(
        p3.headers.get("cmsd-static").and_then(|v| v.to_str().ok()),
        Some("n=\"edge-jp-1\",ot=m")
    );

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn cmcd_nor_bounded_prefetch_warms_cache_and_rejects_traversal() {
    let origin_hits: Arc<Mutex<BTreeMap<String, usize>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let hits_srv = Arc::clone(&origin_hits);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin_addr = listener.local_addr().expect("origin addr");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let hits = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        let path = req.uri().path().to_string();
                        *hits.lock().expect("lock").entry(path.clone()).or_insert(0) += 1;
                        let body = format!("payload-for:{path}");
                        let mut resp = Response::new(GateBody::full(Bytes::from(body)));
                        resp.headers_mut().insert(
                            CACHE_CONTROL,
                            HeaderValue::from_static("public, max-age=60"),
                        );
                        resp.headers_mut()
                            .insert(CONTENT_TYPE, HeaderValue::from_static("video/iso.segment"));
                        Ok::<_, hyper::Error>(resp)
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
        "vod_cache".to_string(),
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
        routes: vec![
            RouteConfig {
                id: Some("vod".into()),
                listener: "http".into(),
                host: "vod.example".into(),
                path_prefix: Some("/vod/".into()),
                media: MediaStreamingConfig {
                    cmcd_enabled: true,
                    cmcd_prefetch_next_object: true,
                    ..MediaStreamingConfig::default()
                },
                action: RouteAction::Proxy {
                    upstream: "vod_origin".into(),
                    cache: Some("vod_cache".into()),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("secret".into()),
                listener: "http".into(),
                host: "vod.example".into(),
                path_prefix: Some("/secret/".into()),
                action: RouteAction::Proxy {
                    upstream: "vod_origin".into(),
                    cache: Some("vod_cache".into()),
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

    // 1. Request seg1 with `nor="seg2.m4s"` -> warms seg2.m4s in background!
    let r1 = Request::builder()
        .uri("/vod/seg1.m4s")
        .header(HOST, "vod.example")
        .header("CMCD-Request", "nor=\"seg2.m4s\"")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let (p1, b1) = send_h1(addr, r1).await;
    assert_eq!(p1.status, StatusCode::OK);
    assert_eq!(b1.as_ref(), b"payload-for:/vod/seg1.m4s");
    assert_eq!(
        p1.headers.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );

    // Wait up to 2s for background prefetch to hit origin for /vod/seg2.m4s and populate cache.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let count = origin_hits
            .lock()
            .expect("lock")
            .get("/vod/seg2.m4s")
            .copied()
            .unwrap_or(0);
        if count >= 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for CMCD nor prefetch"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Give background task a brief moment to finish draining body into L1.
    tokio::time::sleep(Duration::from_millis(60)).await;

    // 2. Request seg2.m4s -> MUST be a warm cache HIT with zero extra origin hits!
    let r2 = Request::builder()
        .uri("/vod/seg2.m4s")
        .header(HOST, "vod.example")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let (p2, b2) = send_h1(addr, r2).await;
    assert_eq!(p2.status, StatusCode::OK);
    assert_eq!(b2.as_ref(), b"payload-for:/vod/seg2.m4s");
    assert_eq!(
        p2.headers.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    assert_eq!(
        origin_hits
            .lock()
            .expect("lock")
            .get("/vod/seg2.m4s")
            .copied(),
        Some(1)
    );

    // 3. Traversal, cross-route, and absolute SSRF `nor` values MUST all be ignored safely.
    for bad_nor in [
        "../secret/private.txt",
        "/secret/private.txt",
        "http://127.0.0.1/secret/private.txt",
    ] {
        let req_bad = Request::builder()
            .uri("/vod/seg1.m4s")
            .header(HOST, "vod.example")
            .header("CMCD-Request", format!("nor=\"{bad_nor}\""))
            .body(Full::new(Bytes::new()))
            .expect("req");
        let (pb, _) = send_h1(addr, req_bad).await;
        assert_eq!(pb.status, StatusCode::OK);
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        origin_hits
            .lock()
            .expect("lock")
            .get("/secret/private.txt")
            .copied()
            .unwrap_or(0),
        0,
        "malicious or cross-route nor must never be prefetched"
    );

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn static_mp4_pseudo_streaming_trims_to_keyframe_and_validates_bounds() {
    let root = unique_temp_dir("mp4-pseudo");
    let mp4_bytes = build_synthetic_mp4_fixture();
    std::fs::write(root.join("clip.mp4"), &mp4_bytes).expect("write clip.mp4");

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("static_vod".into()),
            listener: "http".into(),
            host: "mp4.example".into(),
            path_prefix: Some("/".into()),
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
                default_type: None,
                mime_types: BTreeMap::new(),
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

    // 1. Unmodified full MP4 without `?start=`.
    let (p_full, b_full) = send_h1(
        addr,
        Request::builder()
            .uri("/clip.mp4")
            .header(HOST, "mp4.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_full.status, StatusCode::OK);
    assert_eq!(
        p_full
            .headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("video/mp4")
    );
    assert_eq!(
        p_full
            .headers
            .get(ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok()),
        Some("bytes")
    );
    assert_eq!(b_full.as_ref(), mp4_bytes.as_slice());

    // 2. Time-offset pseudo-streaming `?start=2.5` snaps to keyframe at 2.0s (samples 2..4).
    let (p_trim, b_trim) = send_h1(
        addr,
        Request::builder()
            .uri("/clip.mp4?start=2.5")
            .header(HOST, "mp4.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_trim.status, StatusCode::OK);
    assert_eq!(
        p_trim
            .headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("video/mp4")
    );
    assert_eq!(
        p_trim
            .headers
            .get(ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok()),
        Some("none")
    );
    assert!(b_trim.len() < mp4_bytes.len());
    assert!(
        b_trim.windows(16).any(|w| w == b"FRAME2-KEY-22222"),
        "trimmed MP4 must include keyframe 2"
    );
    assert!(
        b_trim.windows(16).any(|w| w == b"FRAME3-P---33333"),
        "trimmed MP4 must include frame 3"
    );
    assert!(
        !b_trim.windows(16).any(|w| w == b"FRAME0-KEY-00000"),
        "trimmed MP4 must drop pre-seek frame 0"
    );
    // Re-parsing the trimmed MP4 must succeed cleanly (valid moov + stco/co64!).
    assert!(trim_mp4_by_time(&b_trim, Some(0.0), None).is_ok());

    // 3. Out-of-range `?start=999` returns `416 Range Not Satisfiable`.
    let (p_oob, _) = send_h1(
        addr,
        Request::builder()
            .uri("/clip.mp4?start=999")
            .header(HOST, "mp4.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_oob.status, StatusCode::RANGE_NOT_SATISFIABLE);

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn moq_quic_alpn_pubsub_stream_datagram_and_socket_buffers() {
    let dir = unique_temp_dir("moq-quic");
    let (cert_path, key_path, cert_der) = write_self_signed_ed25519_pem(&dir, "moq.example");

    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert(
        "moq_tls".to_string(),
        TlsPolicySpec {
            policy: TlsProfileKind::Compatible,
            ..TlsPolicySpec::default()
        },
    );

    let cfg = Config {
        tls_profiles,
        listeners: vec![ListenerConfig {
            id: "moq_https".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("moq_tls".into()),
            enable_http3: true,
            socket_options: SocketOptionsConfig {
                send_buffer_bytes: Some(262_144),
                recv_buffer_bytes: Some(262_144),
                ..SocketOptionsConfig::default()
            },
            quic: QuicTransportTuning {
                congestion_control: QuicCongestionControl::Bbr,
                datagram_receive_buffer_size: Some(65_536),
                datagram_send_buffer_size: Some(65_536),
                moq_alpn: true,
                moq_publish_namespaces: vec!["live".into()],
                moq_subscribe_namespaces: vec!["live".into()],
                ..QuicTransportTuning::default()
            },
            ..ListenerConfig::default()
        }],
        certificates: vec![CertificateConfig {
            id: "moq_cert".into(),
            server_names: vec!["moq.example".into()],
            source: CertificateSource::Files {
                certificate: cert_path,
                private_key: key_path,
                private_key_password_file: None,
                ocsp_staple_file: None,
            },
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let quic_addr = handle.bound_listeners()[0]
        .quic_local_addr
        .expect("quic addr");

    // Configure Pure-Rust QUIC client negotiating ALPN `moq-00` with RFC 9221 datagrams enabled.
    let (mut client_cfg, _) = build_quic_client_config(
        &TlsPolicySpec {
            policy: TlsProfileKind::Compatible,
            ..TlsPolicySpec::default()
        },
        std::slice::from_ref(&cert_der),
        None,
        vec![MOQ_ALPN_PROTOCOL.to_vec()],
    )
    .expect("client quic cfg");
    let mut client_transport = quinn::TransportConfig::default();
    client_transport.datagram_receive_buffer_size(Some(65_536));
    client_transport.datagram_send_buffer_size(65_536);
    client_cfg.transport_config(Arc::new(client_transport));

    let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind udp");
    let runtime = quinn::default_runtime().expect("tokio runtime");
    let mut endpoint = quinn::Endpoint::new(
        build_quic_endpoint_config().expect("ep cfg"),
        None,
        udp,
        runtime,
    )
    .expect("endpoint");
    endpoint.set_default_client_config(client_cfg);

    let conn = endpoint
        .connect(quic_addr, "moq.example")
        .expect("connect")
        .await
        .expect("moq quic handshake");

    // 1. Open subscriber bidirectional stream (`0x01`) for track `live/cam1`.
    let (mut sub_send, mut sub_recv) = conn.open_bi().await.expect("open sub bi");
    let mut sub_req = Vec::new();
    sub_req.push(0x01);
    sub_req.extend_from_slice(&4u16.to_be_bytes());
    sub_req.extend_from_slice(b"live");
    sub_req.extend_from_slice(&4u16.to_be_bytes());
    sub_req.extend_from_slice(b"cam1");
    sub_send.write_all(&sub_req).await.expect("write sub req");
    let _ = sub_send.finish();

    // Read 4-byte connection-unique `subscription_id` header assigned by server (M5).
    let mut sub_id_buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(3), sub_recv.read_exact(&mut sub_id_buf))
        .await
        .expect("sub id timeout")
        .expect("read sub id");
    let sub_id = u32::from_be_bytes(sub_id_buf);
    assert!(sub_id >= 1);

    // 2. Open publisher bidirectional stream (`0x02`) and publish 1 stream object + 1 datagram object.
    let (mut pub_send, _pub_recv) = conn.open_bi().await.expect("open pub bi");
    let mut pub_hdr = Vec::new();
    pub_hdr.push(0x02);
    pub_hdr.extend_from_slice(&4u16.to_be_bytes());
    pub_hdr.extend_from_slice(b"live");
    pub_hdr.extend_from_slice(&4u16.to_be_bytes());
    pub_hdr.extend_from_slice(b"cam1");
    pub_send.write_all(&pub_hdr).await.expect("write pub hdr");

    // Wait briefly so subscriber registers before publisher emits objects.
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Frame A: reliable QUIC stream delivery (`datagram = 0`).
    let payload_a = b"gop1-keyframe-bytes";
    let mut frame_a = Vec::new();
    frame_a.extend_from_slice(&1u64.to_be_bytes()); // group_id = 1
    frame_a.extend_from_slice(&0u64.to_be_bytes()); // object_id = 0
    frame_a.push(0u8); // priority = 0
    frame_a.push(0u8); // datagram = false
    frame_a.extend_from_slice(&u32::try_from(payload_a.len()).expect("len").to_be_bytes());
    frame_a.extend_from_slice(payload_a);
    pub_send.write_all(&frame_a).await.expect("write frame_a");

    // Frame B: unreliable QUIC datagram delivery (`datagram = 1`).
    let payload_b = b"gop1-delta-datagram";
    let mut frame_b = Vec::new();
    frame_b.extend_from_slice(&1u64.to_be_bytes());
    frame_b.extend_from_slice(&1u64.to_be_bytes());
    frame_b.push(2u8);
    frame_b.push(1u8); // datagram = true
    frame_b.extend_from_slice(&u32::try_from(payload_b.len()).expect("len").to_be_bytes());
    frame_b.extend_from_slice(payload_b);
    pub_send.write_all(&frame_b).await.expect("write frame_b");

    // Receive Frame A over the subscriber QUIC stream.
    let mut hdr_in = [0u8; 21];
    tokio::time::timeout(Duration::from_secs(3), sub_recv.read_exact(&mut hdr_in))
        .await
        .expect("stream frame timeout")
        .expect("read hdr");
    let group_id = u64::from_be_bytes(hdr_in[0..8].try_into().expect("g"));
    let object_id = u64::from_be_bytes(hdr_in[8..16].try_into().expect("o"));
    let plen = u32::from_be_bytes(hdr_in[17..21].try_into().expect("l")) as usize;
    let mut data_in = vec![0u8; plen];
    sub_recv.read_exact(&mut data_in).await.expect("read data");
    assert_eq!((group_id, object_id), (1, 0));
    assert_eq!(data_in.as_slice(), payload_a);

    // Receive Frame B over QUIC unreliable datagram prefixed with 4-byte `subscription_id` (M5)!
    let dg = tokio::time::timeout(Duration::from_secs(3), conn.read_datagram())
        .await
        .expect("datagram timeout")
        .expect("read datagram");
    assert_eq!(dg.len(), 25 + payload_b.len());
    assert_eq!(
        u32::from_be_bytes(dg[0..4].try_into().expect("sub id")),
        sub_id
    );
    assert_eq!(&dg[25..], payload_b);

    // 3. H12: While the QUIC publisher stream still holds exclusive ownership of `cam1`, another
    //    concurrent publisher MUST be rejected. Once the QUIC publisher finishes, server-side
    //    `publish_for_listener` cleanly takes over and pushes `server-pushed-gop2`!
    assert!(
        handle
            .moq_relay()
            .try_acquire_publisher("moq_https", "live", "cam1")
            .is_none(),
        "H12: active QUIC publisher must retain exclusive ownership until stream closes"
    );
    let _ = pub_send.finish();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if handle.moq_relay().publish_for_listener(
            "moq_https",
            "live",
            "cam1",
            MoqObject {
                group_id: 2,
                object_id: 0,
                priority: 0,
                datagram: false,
                payload: Bytes::from_static(b"server-pushed-gop2"),
            },
        ) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for closed QUIC publisher lock release"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut hdr2 = [0u8; 21];
    tokio::time::timeout(Duration::from_secs(3), sub_recv.read_exact(&mut hdr2))
        .await
        .expect("gop2 timeout")
        .expect("read hdr2");
    let plen2 = u32::from_be_bytes(hdr2[17..21].try_into().expect("l")) as usize;
    let mut data2 = vec![0u8; plen2];
    sub_recv.read_exact(&mut data2).await.expect("read data2");
    assert_eq!(data2.as_slice(), b"server-pushed-gop2");

    endpoint.close(0u32.into(), b"done");
    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn media_streaming_config_validation_rejects_invalid_media_and_datagram_settings() {
    let bad_nan = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("r1".into()),
            listener: "http".into(),
            host: "a.example".into(),
            path_prefix: Some("/".into()),
            media: MediaStreamingConfig {
                cmcd_dynamic_pacing_multiplier: Some(f64::NAN),
                ..MediaStreamingConfig::default()
            },
            action: RouteAction::FixedResponse {
                status: 200,
                body: "ok".into(),
                content_type: "text/plain".into(),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };
    assert!(bad_nan.validate().is_err());

    let bad_mult = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("r1".into()),
            listener: "http".into(),
            host: "a.example".into(),
            path_prefix: Some("/".into()),
            media: MediaStreamingConfig {
                cmcd_dynamic_pacing_multiplier: Some(0.1),
                ..MediaStreamingConfig::default()
            },
            action: RouteAction::FixedResponse {
                status: 200,
                body: "ok".into(),
                content_type: "text/plain".into(),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };
    assert!(bad_mult.validate().is_err());

    let bad_cmsd_name = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("r1".into()),
            listener: "http".into(),
            host: "a.example".into(),
            path_prefix: Some("/".into()),
            media: MediaStreamingConfig {
                cmsd_enabled: true,
                cmsd_server_name: Some("bad\r\nname".into()),
                ..MediaStreamingConfig::default()
            },
            action: RouteAction::FixedResponse {
                status: 200,
                body: "ok".into(),
                content_type: "text/plain".into(),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };
    assert!(bad_cmsd_name.validate().is_err());

    let bad_datagram = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            quic: QuicTransportTuning {
                datagram_receive_buffer_size: Some(128),
                ..QuicTransportTuning::default()
            },
            ..ListenerConfig::default()
        }],
        ..Config::default()
    };
    assert!(bad_datagram.validate().is_err());

    // Keep unused import guard clean via atomic counter sanity check.
    let counter = AtomicUsize::new(1);
    assert_eq!(counter.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn cmcd_prefetch_uses_origin_shield_and_shared_scope_and_cross_route_location_distributes_purge()
 {
    // 1. CMCD `nor` prefetch with `origin_shield_upstream` must fetch via the shield (0 direct
    //    origin hits) and populate the exact same scope used by normal GETs!
    let shield_hits = Arc::new(AtomicUsize::new(0));
    let origin_hits = Arc::new(AtomicUsize::new(0));

    let shield_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind shield");
    let shield_addr = shield_listener.local_addr().expect("shield addr");
    let sh_c = Arc::clone(&shield_hits);
    let shield_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = shield_listener.accept().await else {
                break;
            };
            let sh_c = Arc::clone(&sh_c);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let sh_c = Arc::clone(&sh_c);
                    async move {
                        let n = sh_c.fetch_add(1, Ordering::Relaxed) + 1;
                        let body = format!("shield:{}:{n}", req.uri().path());
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CACHE_CONTROL, "public, max-age=300")
                                .header(CONTENT_TYPE, "video/iso.segment")
                                .body(GateBody::full(Bytes::from(body)))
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

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin_addr = origin_listener.local_addr().expect("origin addr");
    let or_c = Arc::clone(&origin_hits);
    let origin_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = origin_listener.accept().await else {
                break;
            };
            let or_c = Arc::clone(&or_c);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let or_c = Arc::clone(&or_c);
                    async move {
                        if req.method() == http::Method::POST {
                            return Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::CREATED)
                                    .header(http::header::LOCATION, "/vod/seg1.m4s")
                                    .body(GateBody::full(Bytes::from_static(b"created")))
                                    .expect("post resp"),
                            );
                        }
                        let n = or_c.fetch_add(1, Ordering::Relaxed) + 1;
                        let body = format!("origin:{}:{n}", req.uri().path());
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CACHE_CONTROL, "public, max-age=300")
                                .header(CONTENT_TYPE, "video/iso.segment")
                                .body(GateBody::full(Bytes::from(body)))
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

    let purge_dir = unique_temp_dir("dist-loc-purge");
    let make_cfg = |purge_dir: PathBuf| {
        let mut caches = BTreeMap::new();
        caches.insert(
            "vod_cache".to_string(),
            CacheConfig {
                memory_max_bytes: 2 * 1024 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 1024 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Never,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                origin_shield_upstream: Some("shield".into()),
                distributed_purge_dir: Some(purge_dir),
            },
        );
        caches.insert(
            "api_cache".to_string(),
            CacheConfig {
                memory_max_bytes: 1024 * 1024,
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
        Config {
            listeners: vec![ListenerConfig {
                id: "http".into(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![
                make_http_upstream("origin", origin_addr),
                make_http_upstream("shield", shield_addr),
            ],
            caches,
            routes: vec![
                RouteConfig {
                    id: Some("vod".into()),
                    listener: "http".into(),
                    host: "vod.example".into(),
                    path_prefix: Some("/vod/".into()),
                    media: MediaStreamingConfig {
                        cmcd_enabled: true,
                        cmcd_prefetch_next_object: true,
                        ..MediaStreamingConfig::default()
                    },
                    action: RouteAction::Proxy {
                        upstream: "origin".into(),
                        cache: Some("vod_cache".into()),
                    },
                    ..RouteConfig::default()
                },
                RouteConfig {
                    id: Some("api".into()),
                    listener: "http".into(),
                    host: "vod.example".into(),
                    path_prefix: Some("/api/".into()),
                    action: RouteAction::Proxy {
                        upstream: "origin".into(),
                        cache: Some("api_cache".into()),
                    },
                    ..RouteConfig::default()
                },
            ],
            ..Config::default()
        }
    };

    let node1 = ServerBuilder::new(make_cfg(purge_dir.clone()))
        .build()
        .expect("build node1")
        .start()
        .await
        .expect("start node1");
    let node2 = ServerBuilder::new(make_cfg(purge_dir.clone()))
        .build()
        .expect("build node2")
        .start()
        .await
        .expect("start node2");
    let addr1 = node1.bound_listeners()[0].local_addr;
    let addr2 = node2.bound_listeners()[0].local_addr;

    // Request `/vod/seg1.m4s` with CMCD `nor="seg2.m4s"` on node1.
    let (p1, b1) = send_h1(
        addr1,
        Request::builder()
            .uri("/vod/seg1.m4s")
            .header(HOST, "vod.example")
            .header("cmcd-request", "nor=\"seg2.m4s\"")
            .body(Full::new(Bytes::new()))
            .expect("req1"),
    )
    .await;
    assert_eq!(p1.status, StatusCode::OK);
    assert_eq!(p1.headers["x-cache"], "MISS");
    assert!(
        std::str::from_utf8(&b1)
            .expect("utf8")
            .starts_with("shield:/vod/seg1.m4s:")
    );

    // Wait for bounded background prefetch to hit the shield (`shield_hits == 2`) and commit L1.
    let deadline = Instant::now() + Duration::from_secs(3);
    while shield_hits.load(Ordering::Relaxed) < 2 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        shield_hits.load(Ordering::Relaxed),
        2,
        "CMCD prefetch must fetch seg2.m4s through origin_shield_upstream"
    );
    assert_eq!(
        origin_hits.load(Ordering::Relaxed),
        0,
        "neither normal GET nor CMCD prefetch should bypass origin_shield_upstream"
    );

    // Normal GET for `/vod/seg2.m4s` on node1 must HIT the prefetched shield-scoped entry!
    let (p2, b2) = send_h1(
        addr1,
        Request::builder()
            .uri("/vod/seg2.m4s")
            .header(HOST, "vod.example")
            .body(Full::new(Bytes::new()))
            .expect("req2"),
    )
    .await;
    assert_eq!(p2.status, StatusCode::OK);
    assert_eq!(p2.headers["x-cache"], "HIT");
    assert!(
        std::str::from_utf8(&b2)
            .expect("utf8")
            .starts_with("shield:/vod/seg2.m4s:")
    );
    assert_eq!(shield_hits.load(Ordering::Relaxed), 2);
    assert_eq!(origin_hits.load(Ordering::Relaxed), 0);

    // 2. Cross-route `Location: /vod/seg1.m4s` invalidation from POST `/api/publish` (which uses
    //    `api_cache`) MUST publish to `vod_cache`'s `distributed_purge_dir` so independent node2
    //    invalidates its cached `/vod/seg1.m4s`!
    let (p_n2_warm, _) = send_h1(
        addr2,
        Request::builder()
            .uri("/vod/seg1.m4s")
            .header(HOST, "vod.example")
            .body(Full::new(Bytes::new()))
            .expect("n2 warm"),
    )
    .await;
    assert_eq!(p_n2_warm.status, StatusCode::OK);
    assert_eq!(p_n2_warm.headers["x-cache"], "MISS");
    let (p_n2_hit, _) = send_h1(
        addr2,
        Request::builder()
            .uri("/vod/seg1.m4s")
            .header(HOST, "vod.example")
            .body(Full::new(Bytes::new()))
            .expect("n2 hit"),
    )
    .await;
    assert_eq!(p_n2_hit.headers["x-cache"], "HIT");

    // POST to `/api/publish` on node1 returns 201 + `Location: /vod/seg1.m4s`.
    let (p_post, _) = send_h1(
        addr1,
        Request::builder()
            .method(http::Method::POST)
            .uri("/api/publish")
            .header(HOST, "vod.example")
            .body(Full::new(Bytes::new()))
            .expect("post"),
    )
    .await;
    assert_eq!(p_post.status, StatusCode::CREATED);

    // Node2 must now MISS `/vod/seg1.m4s` because node1 published the cross-route purge!
    let (p_n2_after, _) = send_h1(
        addr2,
        Request::builder()
            .uri("/vod/seg1.m4s")
            .header(HOST, "vod.example")
            .body(Full::new(Bytes::new()))
            .expect("n2 after"),
    )
    .await;
    assert_eq!(p_n2_after.status, StatusCode::OK);
    assert_eq!(
        p_n2_after.headers["x-cache"], "MISS",
        "node2 must observe distributed purge triggered by cross-route Location invalidation"
    );

    node1.shutdown_gracefully().await.expect("shutdown node1");
    node2.shutdown_gracefully().await.expect("shutdown node2");
    shield_task.abort();
    origin_task.abort();
    let _ = std::fs::remove_dir_all(&purge_dir);
}

#[tokio::test]
async fn shield_vary_mismatch_during_streaming_fill_routes_through_origin_shield_http() {
    use gateaegis_core::body::BodyError;
    use gateaegis_core::cache::RouteCacheRules;
    use http::header::{CONTENT_LENGTH, VARY};
    use http_body::{Body as HttpBody, Frame};
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct ChannelBody(tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, BodyError>>);
    impl HttpBody for ChannelBody {
        type Data = Bytes;
        type Error = BodyError;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            self.0.poll_recv(cx)
        }
    }

    for known_len in [true, false] {
        let shield_hits = Arc::new(AtomicUsize::new(0));
        let origin_hits = Arc::new(AtomicUsize::new(0));
        let release_en = Arc::new(tokio::sync::Notify::new());

        let shield_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind shield");
        let shield_addr = shield_listener.local_addr().expect("shield addr");
        let sh_c = Arc::clone(&shield_hits);
        let rel_s = Arc::clone(&release_en);
        let shield_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = shield_listener.accept().await else {
                    break;
                };
                let sh_c = Arc::clone(&sh_c);
                let rel_s = Arc::clone(&rel_s);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let sh_c = Arc::clone(&sh_c);
                        let rel_s = Arc::clone(&rel_s);
                        async move {
                            sh_c.fetch_add(1, Ordering::Relaxed);
                            let lang = req
                                .headers()
                                .get("accept-language")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("none")
                                .to_string();
                            if lang == "en" {
                                let (tx, rx) = tokio::sync::mpsc::channel(4);
                                let rel = Arc::clone(&rel_s);
                                tokio::spawn(async move {
                                    let _ =
                                        tx.send(Ok(Frame::data(Bytes::from_static(b"abc")))).await;
                                    rel.notified().await;
                                    let _ =
                                        tx.send(Ok(Frame::data(Bytes::from_static(b"def")))).await;
                                    drop(tx);
                                });
                                let mut b = Response::builder()
                                    .status(StatusCode::OK)
                                    .header(VARY, "accept-language")
                                    .header(CACHE_CONTROL, "public, max-age=300");
                                if known_len {
                                    b = b.header(CONTENT_LENGTH, 6);
                                }
                                Ok::<_, hyper::Error>(
                                    b.body(GateBody::from_body(ChannelBody(rx)))
                                        .expect("en resp"),
                                )
                            } else {
                                Ok::<_, hyper::Error>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(VARY, "accept-language")
                                        .header(CACHE_CONTROL, "public, max-age=300")
                                        .body(GateBody::full(Bytes::from_static(b"fr-via-shield")))
                                        .expect("fr resp"),
                                )
                            }
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
        let origin_addr = origin_listener.local_addr().expect("origin addr");
        let or_c = Arc::clone(&origin_hits);
        let origin_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = origin_listener.accept().await else {
                    break;
                };
                let or_c = Arc::clone(&or_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                        let or_c = Arc::clone(&or_c);
                        async move {
                            or_c.fetch_add(1, Ordering::Relaxed);
                            Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(GateBody::full(Bytes::from_static(b"direct-origin")))
                                    .expect("origin resp"),
                            )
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
            "edge".to_string(),
            CacheConfig {
                memory_max_bytes: 2 * 1024 * 1024,
                disk_dir: None,
                disk_max_bytes: 0,
                max_object_bytes: 1024 * 1024,
                collapsed_forwarding: true,
                read_while_writer: true,
                l2_write_policy: CacheL2WritePolicy::Never,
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
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Http,
                ..ListenerConfig::default()
            }],
            upstreams: vec![
                make_http_upstream("origin", origin_addr),
                make_http_upstream("shield", shield_addr),
            ],
            caches,
            routes: vec![RouteConfig {
                id: Some("media".into()),
                listener: "http".into(),
                host: "sv.example".into(),
                path_prefix: Some("/".into()),
                cache_rules: RouteCacheRules {
                    streaming_fill: true,
                    ..RouteCacheRules::default()
                },
                action: RouteAction::Proxy {
                    upstream: "origin".into(),
                    cache: Some("edge".into()),
                },
                ..RouteConfig::default()
            }],
            ..Config::default()
        };

        let server = ServerBuilder::new(cfg)
            .build()
            .expect("build")
            .start()
            .await
            .expect("start");
        let addr = server.bound_listeners()[0].local_addr;

        // Open `en` over raw H1 client connection and observe its headers + first chunk on the
        // client side before sending `fr`, eliminating fixed sleeps and guaranteeing `en` is
        // already published in the edge coalesce map.
        let en_tcp = TcpStream::connect(addr).await.expect("connect en");
        let (mut en_sender, en_conn) = hyper::client::conn::http1::handshake(TokioIo::new(en_tcp))
            .await
            .expect("en h1 handshake");
        let en_conn_task = tokio::spawn(async move {
            let _ = en_conn.await;
        });
        let en_resp = tokio::time::timeout(
            Duration::from_secs(3),
            en_sender.send_request(
                Request::builder()
                    .uri("/item")
                    .header(HOST, "sv.example")
                    .header("accept-language", "en")
                    .body(Full::new(Bytes::new()))
                    .expect("en req"),
            ),
        )
        .await
        .expect("en headers timeout")
        .expect("en headers");
        assert_eq!(en_resp.status(), StatusCode::OK);
        let mut en_body_stream = en_resp.into_body();
        let first_frame = tokio::time::timeout(Duration::from_secs(3), en_body_stream.frame())
            .await
            .expect("en first chunk timeout")
            .expect("en first chunk some")
            .expect("en first chunk ok");
        let mut en_collected = first_frame.into_data().expect("en data frame").to_vec();
        assert_ne!(en_collected.len(), 0);

        // Bound `fr` with an explicit timeout and ALWAYS release `en` before asserting so a
        // regression can never deadlock the test.
        let fr_res = tokio::time::timeout(
            Duration::from_secs(3),
            send_h1(
                addr,
                Request::builder()
                    .uri("/item")
                    .header(HOST, "sv.example")
                    .header("accept-language", "fr")
                    .body(Full::new(Bytes::new()))
                    .expect("fr req"),
            ),
        )
        .await;
        release_en.notify_one();

        let (fr_parts, fr_body) = fr_res.expect("fr must not block on en or time out");
        assert_eq!(fr_parts.status, StatusCode::OK);
        assert_eq!(
            fr_body.as_ref(),
            b"fr-via-shield",
            "known_len={known_len}: Vary mismatch must route via shield, not direct origin"
        );

        let en_tail = tokio::time::timeout(Duration::from_secs(3), en_body_stream.collect())
            .await
            .expect("en tail timeout")
            .expect("en tail")
            .to_bytes();
        en_collected.extend_from_slice(&en_tail);
        assert_eq!(en_collected.as_slice(), b"abcdef");
        en_conn_task.abort();

        assert_eq!(
            shield_hits.load(Ordering::Relaxed),
            2,
            "known_len={known_len}: both en and fr must hit shield"
        );
        assert_eq!(
            origin_hits.load(Ordering::Relaxed),
            0,
            "known_len={known_len}: neither en nor fr may bypass shield to direct origin"
        );

        server.shutdown_gracefully().await.expect("shutdown");
        shield_task.abort();
        origin_task.abort();
    }
}
