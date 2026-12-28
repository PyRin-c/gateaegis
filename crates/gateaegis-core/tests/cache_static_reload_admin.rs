//! Cache, static files, atomic reload, and Admin IPC integration tests:
//! 1. RFC 9111 L1/L2 encrypted HTTP cache, non-shared-safe Collapsed Forwarding (`private` /
//!    `Set-Cookie` isolation), conditional `304` revalidation, `Range` (`206`) + `If-Range`, and
//!    Admin API `POST /cache/purge`
//! 2. `cap-std` TOCTOU-safe static file serving, pre-compressed `.br` siblings, Pure-Rust dynamic
//!    `gzip` compression, `ETag` `304`, `Range` `206`, `HEAD`, `405`, and Windows reserved name block
//! 3. GCRA rate limiting (`429` + `Retry-After`), isolated `LoopbackToken` Admin API (`401` on
//!    bad token, `/healthz`, `/metrics`, `/reload`), and zero-downtime atomic reload verifying
//!    `Ticketer` preservation vs forced rotation

#![allow(clippy::expect_used, clippy::too_many_lines)]

use core::sync::atomic::{AtomicUsize, Ordering};
use std::collections::BTreeMap;
use std::io::Read as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ed25519_dalek::Signer as _;
use gateaegis_core::config::{
    CacheConfig, Config, ListenerConfig, ListenerProtocol, RouteAction, RouteConfig,
    UpstreamConfig, UpstreamEndpointConfig,
};
use gateaegis_core::lb::{ConsistentHashKey, LbPolicyKind};
use gateaegis_core::proxy::{RetryPolicyConfig, UpstreamHttpVersion, UpstreamScheme};
use gateaegis_core::rate_limit::{RateLimitConfig, RateLimitKey};
use gateaegis_core::server::ServerBuilder;
use gateaegis_platform::AdminEndpoint;
use gateaegis_tls::{TlsPolicySpec, load_certificate_from_der};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use quantaegis_rustls::{OsSecureRandom, TlsPolicy, client_config_with_roots};
use rcgen::{
    CertificateParams, PKCS_ED25519, PublicKeyData, SerialNumber, SignatureAlgorithm,
    SigningKey as RcgenSigningKey,
};
use rustls::{HandshakeKind, RootCertStore};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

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

fn self_signed_ed25519(
    host: &str,
    serial: u64,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = TestEd25519::generate();
    let mut params = CertificateParams::new(vec![host.to_string()]).expect("params");
    params.serial_number = Some(SerialNumber::from(serial));
    let cert = params.self_signed(&key).expect("cert");
    (cert.der().clone(), key.pkcs8())
}

fn unique_temp_dir(prefix: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("gateaegis-{prefix}-{nanos}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

async fn send_h1(addr: SocketAddr, req: Request<Full<Bytes>>) -> Response<Bytes> {
    let tcp = TcpStream::connect(addr).await.expect("tcp");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("h1");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.expect("resp");
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.expect("body").to_bytes();
    Response::from_parts(parts, bytes)
}

#[tokio::test]
async fn rfc9111_l1_l2_cache_collapsed_forwarding_revalidation_range_and_admin_purge() {
    let public_hits = Arc::new(AtomicUsize::new(0));
    let private_hits = Arc::new(AtomicUsize::new(0));
    let reval_hits = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin_addr = listener.local_addr().expect("addr");

    let pub_c = Arc::clone(&public_hits);
    let priv_c = Arc::clone(&private_hits);
    let rev_c = Arc::clone(&reval_hits);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let pub_c = Arc::clone(&pub_c);
            let priv_c = Arc::clone(&priv_c);
            let rev_c = Arc::clone(&rev_c);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let pub_c = Arc::clone(&pub_c);
                    let priv_c = Arc::clone(&priv_c);
                    let rev_c = Arc::clone(&rev_c);
                    async move {
                        match req.uri().path() {
                            "/public" => {
                                tokio::time::sleep(Duration::from_millis(40)).await;
                                let n = pub_c.fetch_add(1, Ordering::SeqCst) + 1;
                                let mut resp = Response::new(Full::new(Bytes::from(format!(
                                    "public-payload-{n}"
                                ))));
                                resp.headers_mut().insert(
                                    "cache-control",
                                    HeaderValue::from_static("public, max-age=120"),
                                );
                                resp.headers_mut()
                                    .insert("etag", HeaderValue::from_static("\"v1\""));
                                resp.headers_mut()
                                    .insert("cache-tag", HeaderValue::from_static("hero, front"));
                                resp.headers_mut()
                                    .insert("vary", HeaderValue::from_static("Accept-Encoding"));
                                Ok::<_, core::convert::Infallible>(resp)
                            }
                            "/private" => {
                                tokio::time::sleep(Duration::from_millis(40)).await;
                                let n = priv_c.fetch_add(1, Ordering::SeqCst) + 1;
                                let mut resp = Response::new(Full::new(Bytes::from(format!(
                                    "secret-user-{n}"
                                ))));
                                resp.headers_mut().insert(
                                    "cache-control",
                                    HeaderValue::from_static("private, no-store"),
                                );
                                resp.headers_mut().insert(
                                    "set-cookie",
                                    HeaderValue::from_str(&format!("sid=u{n}")).expect("hdr"),
                                );
                                Ok(resp)
                            }
                            "/revalidate" => {
                                let _ = rev_c.fetch_add(1, Ordering::SeqCst);
                                if req
                                    .headers()
                                    .get("if-none-match")
                                    .and_then(|v| v.to_str().ok())
                                    == Some("\"r1\"")
                                {
                                    let mut resp = Response::new(Full::new(Bytes::new()));
                                    *resp.status_mut() = StatusCode::NOT_MODIFIED;
                                    resp.headers_mut().insert(
                                        "cache-control",
                                        HeaderValue::from_static("public, max-age=120"),
                                    );
                                    resp.headers_mut()
                                        .insert("etag", HeaderValue::from_static("\"r1\""));
                                    Ok(resp)
                                } else {
                                    let mut resp = Response::new(Full::new(Bytes::from_static(
                                        b"revalidated-body",
                                    )));
                                    resp.headers_mut().insert(
                                        "cache-control",
                                        HeaderValue::from_static(
                                            "public, max-age=0, must-revalidate",
                                        ),
                                    );
                                    resp.headers_mut()
                                        .insert("etag", HeaderValue::from_static("\"r1\""));
                                    Ok(resp)
                                }
                            }
                            "/head-check" => {
                                let body_bytes = if req.method() == Method::HEAD {
                                    Bytes::new()
                                } else {
                                    Bytes::from_static(b"full-head-check-body")
                                };
                                let mut resp = Response::new(Full::new(body_bytes));
                                resp.headers_mut().insert(
                                    "cache-control",
                                    HeaderValue::from_static("public, max-age=120"),
                                );
                                resp.headers_mut()
                                    .insert("content-length", HeaderValue::from_static("20"));
                                Ok(resp)
                            }
                            "/quoted-private" => {
                                let mut resp = Response::new(Full::new(Bytes::from_static(
                                    b"user-scoped-quoted-private",
                                )));
                                resp.headers_mut().insert(
                                    "cache-control",
                                    HeaderValue::from_static(
                                        r#"private="X-User, Set-Cookie", max-age=120"#,
                                    ),
                                );
                                Ok(resp)
                            }
                            _ => {
                                let mut resp = Response::new(Full::new(Bytes::from_static(b"404")));
                                *resp.status_mut() = StatusCode::NOT_FOUND;
                                Ok(resp)
                            }
                        }
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let tmp_dir = unique_temp_dir("cache-it");
    let token_file = tmp_dir.join("admin.token");
    let disk_dir = tmp_dir.join("l2");

    let mut caches = BTreeMap::new();
    caches.insert(
        "edge_cache".to_string(),
        CacheConfig {
            memory_max_bytes: 1_048_576,
            disk_dir: Some(disk_dir),
            disk_max_bytes: 4_194_304,
            max_object_bytes: 262_144,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: gateaegis_core::CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: true,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        },
    );

    let cfg = Config {
        admin: Some(AdminEndpoint::LoopbackToken {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            token_file: token_file.clone(),
        }),
        listeners: vec![ListenerConfig {
            id: "http".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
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
            id: "origin".to_string(),
            scheme: UpstreamScheme::Http,
            sni_server_name: None,
            tls_profile: None,
            trust_bundle: None,
            client_certificate: None,
            client_private_key: None,
            allow_private_ips: true,
            allowed_cidrs: Vec::new(),
            lb_policy: LbPolicyKind::WeightedRr,
            consistent_hash_key: ConsistentHashKey::Path,
            http_version: UpstreamHttpVersion::H1,
            http2: gateaegis_core::Http2TuningConfig::default(),
            connect_timeout_ms: 2_000,
            response_header_timeout_ms: 5_000,
            stream_idle_timeout_ms: 5_000,
            max_connections_per_endpoint: 16,
            max_pending_requests: 32,
            retry: RetryPolicyConfig::default(),
            adaptive: gateaegis_core::adaptive::AdaptiveTrafficConfig::default(),
            health_check: None,
            passive_unhealthy_threshold: 3,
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
        caches,
        routes: vec![RouteConfig {
            id: Some("cached_proxy".to_string()),
            listener: "http".to_string(),
            host: "*".to_string(),
            path_exact: None,
            path_prefix: Some("/".to_string()),
            path_suffix: None,
            strip_prefix: None,
            propagate_pqc_headers: false,
            rate_limit: None,
            action: RouteAction::Proxy {
                upstream: "origin".to_string(),
                cache: Some("edge_cache".to_string()),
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
    let proxy_addr = handle.bound_listeners()[0].local_addr;
    let admin_addr = handle
        .bound_admin()
        .expect("admin")
        .local_addr
        .expect("addr");
    let bearer = std::fs::read_to_string(&token_file).expect("token");

    // 1. Collapsed Forwarding on cacheable `/public`: 5 concurrent requests -> ONLY 1 origin hit!
    let mut futs = Vec::new();
    for _ in 0..5 {
        let req = Request::builder()
            .uri("/public")
            .header("host", "cache.example")
            .header("accept-encoding", "gzip")
            .body(Full::new(Bytes::new()))
            .expect("req");
        futs.push(send_h1(proxy_addr, req));
    }
    let resps = futures_join_all(futs).await;
    for r in &resps {
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(&r.body()[..], b"public-payload-1");
    }
    assert_eq!(public_hits.load(Ordering::SeqCst), 1);

    // 2. Client `Range` (206) + `If-Range` & `If-None-Match` (304) served directly from cache!
    let range_req = Request::builder()
        .uri("/public")
        .header("host", "cache.example")
        .header("accept-encoding", "gzip")
        .header("range", "bytes=0-5")
        .header("if-range", "\"v1\"")
        .body(Full::new(Bytes::new()))
        .expect("range");
    let range_resp = send_h1(proxy_addr, range_req).await;
    assert_eq!(range_resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(&range_resp.body()[..], b"public");
    assert_eq!(range_resp.headers().get("x-cache").expect("xc"), "HIT");

    let inm_req = Request::builder()
        .uri("/public")
        .header("host", "cache.example")
        .header("accept-encoding", "gzip")
        .header("if-none-match", "\"v1\"")
        .body(Full::new(Bytes::new()))
        .expect("inm");
    let inm_resp = send_h1(proxy_addr, inm_req).await;
    assert_eq!(inm_resp.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(public_hits.load(Ordering::SeqCst), 1);

    // 3. Non-shared-safe Collapsed Forwarding on `/private` (`private, no-store` + `Set-Cookie`):
    //    3 concurrent clients MUST each get their OWN distinct response (`private_hits == 3`)!
    let mut priv_futs = Vec::new();
    for _ in 0..3 {
        let req = Request::builder()
            .uri("/private")
            .header("host", "cache.example")
            .body(Full::new(Bytes::new()))
            .expect("priv req");
        priv_futs.push(send_h1(proxy_addr, req));
    }
    let priv_resps = futures_join_all(priv_futs).await;
    let mut seen_bodies = std::collections::HashSet::new();
    for r in priv_resps {
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers().get("x-cache").expect("xc"), "BYPASS");
        seen_bodies.insert(r.body().clone());
    }
    assert_eq!(
        seen_bodies.len(),
        3,
        "private responses MUST NEVER be shared across Collapsed Forwarding followers"
    );
    assert_eq!(private_hits.load(Ordering::SeqCst), 3);

    // 4. Conditional `304` revalidation (`max-age=0, must-revalidate` -> `304` merge -> `HIT`).
    let r1 = send_h1(
        proxy_addr,
        Request::builder()
            .uri("/revalidate")
            .header("host", "cache.example")
            .body(Full::new(Bytes::new()))
            .expect("r1"),
    )
    .await;
    assert_eq!(r1.headers().get("x-cache").expect("xc"), "MISS");
    assert_eq!(&r1.body()[..], b"revalidated-body");

    let r2 = send_h1(
        proxy_addr,
        Request::builder()
            .uri("/revalidate")
            .header("host", "cache.example")
            .body(Full::new(Bytes::new()))
            .expect("r2"),
    )
    .await;
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(r2.headers().get("x-cache").expect("xc"), "REVALIDATED");
    assert_eq!(&r2.body()[..], b"revalidated-body");

    let r3 = send_h1(
        proxy_addr,
        Request::builder()
            .uri("/revalidate")
            .header("host", "cache.example")
            .body(Full::new(Bytes::new()))
            .expect("r3"),
    )
    .await;
    assert_eq!(r3.headers().get("x-cache").expect("xc"), "HIT");

    // 5. Admin API `POST /cache/purge` by tag `"hero"` invalidates `/public` across L1 & L2!
    let purge_req = Request::builder()
        .method(Method::POST)
        .uri("/cache/purge")
        .header("host", "127.0.0.1")
        .header("authorization", format!("Bearer {bearer}"))
        .body(Full::new(Bytes::from_static(
            br#"{"cache":"edge_cache","mode":"tag","key":"hero"}"#,
        )))
        .expect("purge");
    let purge_resp = send_h1(admin_addr, purge_req).await;
    assert_eq!(purge_resp.status(), StatusCode::OK);
    assert!(
        std::str::from_utf8(purge_resp.body())
            .expect("utf8")
            .contains("\"purged\":1")
    );

    let after_purge = send_h1(
        proxy_addr,
        Request::builder()
            .uri("/public")
            .header("host", "cache.example")
            .header("accept-encoding", "gzip")
            .body(Full::new(Bytes::new()))
            .expect("after purge"),
    )
    .await;
    assert_eq!(after_purge.headers().get("x-cache").expect("xc"), "MISS");
    assert_eq!(&after_purge.body()[..], b"public-payload-2");

    // 6. [C-1] Uncached `HEAD` MUST NOT poison subsequent `GET` with a 0-byte body!
    let head_miss = send_h1(
        proxy_addr,
        Request::builder()
            .method(Method::HEAD)
            .uri("/head-check")
            .header("host", "cache.example")
            .body(Full::new(Bytes::new()))
            .expect("head"),
    )
    .await;
    assert_eq!(head_miss.status(), StatusCode::OK);
    assert_eq!(head_miss.headers().get("x-cache").expect("xc"), "BYPASS");
    assert!(head_miss.body().is_empty());

    let get_after_head = send_h1(
        proxy_addr,
        Request::builder()
            .uri("/head-check")
            .header("host", "cache.example")
            .body(Full::new(Bytes::new()))
            .expect("get"),
    )
    .await;
    assert_eq!(get_after_head.status(), StatusCode::OK);
    assert_eq!(&get_after_head.body()[..], b"full-head-check-body");

    // 7. [C-2] Quoted `Cache-Control: private="X-User, Set-Cookie", max-age=120` MUST NOT be cached!
    let qp_resp = send_h1(
        proxy_addr,
        Request::builder()
            .uri("/quoted-private")
            .header("host", "cache.example")
            .body(Full::new(Bytes::new()))
            .expect("qp"),
    )
    .await;
    assert_eq!(qp_resp.status(), StatusCode::OK);
    assert_eq!(qp_resp.headers().get("x-cache").expect("xc"), "BYPASS");

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

async fn futures_join_all<F>(futs: Vec<F>) -> Vec<Response<Bytes>>
where
    F: std::future::Future<Output = Response<Bytes>> + Send + 'static,
{
    let mut set = tokio::task::JoinSet::new();
    for fut in futs {
        set.spawn(fut);
    }
    let mut out = Vec::new();
    while let Some(res) = set.join_next().await {
        out.push(res.expect("task joined"));
    }
    out
}

#[tokio::test]
async fn cap_std_static_files_precompressed_dynamic_compression_range_and_hygiene() {
    let root = unique_temp_dir("static-it");
    std::fs::write(root.join("index.html"), b"<h1>GateAegis PQC</h1>").expect("index");
    std::fs::write(root.join("app.js"), b"console.log('raw');").expect("js");
    std::fs::write(root.join("app.js.br"), b"PRECOMPRESSED_BROTLI_BYTES").expect("br");
    let big_content = "GateAegis pure-Rust PQC static content! ".repeat(40);
    std::fs::write(root.join("big.txt"), big_content.as_bytes()).expect("big");

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            tls_profile: None,
            strict_sni: true,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: false,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("static_site".to_string()),
            listener: "http".to_string(),
            host: "*".to_string(),
            path_exact: None,
            path_prefix: Some("/".to_string()),
            path_suffix: None,
            strip_prefix: None,
            propagate_pqc_headers: false,
            rate_limit: None,
            action: RouteAction::StaticFiles {
                root: root.clone(),
                index: "index.html".to_string(),
                precompressed: true,
                dynamic_compression: true,
                autoindex: gateaegis_core::static_files::AutoIndexFormat::Off,
                mime_types: std::collections::BTreeMap::new(),
                default_type: None,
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

    // 1. Index + ETag + 304
    let r_idx = send_h1(
        addr,
        Request::builder()
            .uri("/")
            .header("host", "static.local")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(r_idx.status(), StatusCode::OK);
    assert_eq!(&r_idx.body()[..], b"<h1>GateAegis PQC</h1>");
    let etag = r_idx
        .headers()
        .get("etag")
        .expect("etag")
        .to_str()
        .expect("s")
        .to_string();

    let r_304 = send_h1(
        addr,
        Request::builder()
            .uri("/")
            .header("host", "static.local")
            .header("if-none-match", &etag)
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(r_304.status(), StatusCode::NOT_MODIFIED);

    // 2. Pre-compressed `.br` sibling
    let r_br = send_h1(
        addr,
        Request::builder()
            .uri("/app.js")
            .header("host", "static.local")
            .header("accept-encoding", "br, gzip")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(r_br.status(), StatusCode::OK);
    assert_eq!(r_br.headers().get("content-encoding").expect("ce"), "br");
    assert_eq!(&r_br.body()[..], b"PRECOMPRESSED_BROTLI_BYTES");

    // 3. Dynamic Pure-Rust `gzip` compression (`flate2/rust_backend`)
    let r_gz = send_h1(
        addr,
        Request::builder()
            .uri("/big.txt")
            .header("host", "static.local")
            .header("accept-encoding", "gzip")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(r_gz.status(), StatusCode::OK);
    assert_eq!(r_gz.headers().get("content-encoding").expect("ce"), "gzip");
    let mut decoder = flate2::read::GzDecoder::new(r_gz.body().as_ref());
    let mut decompressed = String::new();
    decoder.read_to_string(&mut decompressed).expect("gunzip");
    assert_eq!(decompressed, big_content);

    // 4. Range `206` + `HEAD` + `405` + Windows reserved device `CON`
    let r_range = send_h1(
        addr,
        Request::builder()
            .uri("/big.txt")
            .header("host", "static.local")
            .header("range", "bytes=0-8")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(r_range.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(&r_range.body()[..], b"GateAegis");

    let r_head = send_h1(
        addr,
        Request::builder()
            .method(Method::HEAD)
            .uri("/index.html")
            .header("host", "static.local")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(r_head.status(), StatusCode::OK);
    assert!(r_head.body().is_empty());

    let r_post = send_h1(
        addr,
        Request::builder()
            .method(Method::POST)
            .uri("/index.html")
            .header("host", "static.local")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(r_post.status(), StatusCode::METHOD_NOT_ALLOWED);

    let r_con = send_h1(
        addr,
        Request::builder()
            .uri("/CON")
            .header("host", "static.local")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(r_con.status(), StatusCode::BAD_REQUEST);

    // 5. [H-5] `Range` + `Accept-Encoding: br` MUST slice uncompressed `/app.js` (never `.br`),
    //    and weak ETag `If-Range: W/"..."` MUST NOT satisfy range (returns full `200 OK`)!
    let r_range_br = send_h1(
        addr,
        Request::builder()
            .uri("/app.js")
            .header("host", "static.local")
            .header("accept-encoding", "br, gzip")
            .header("range", "bytes=0-6")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(r_range_br.status(), StatusCode::PARTIAL_CONTENT);
    assert!(r_range_br.headers().get("content-encoding").is_none());
    assert_eq!(&r_range_br.body()[..], b"console");

    let r_weak_if_range = send_h1(
        addr,
        Request::builder()
            .uri("/index.html")
            .header("host", "static.local")
            .header("range", "bytes=0-3")
            .header("if-range", format!("W/{etag}"))
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(r_weak_if_range.status(), StatusCode::OK);
    assert_eq!(&r_weak_if_range.body()[..], b"<h1>GateAegis PQC</h1>");

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&root);
}

async fn tls_handshake_kind(addr: SocketAddr, cfg: &Arc<rustls::ClientConfig>) -> HandshakeKind {
    let tcp = TcpStream::connect(addr).await.expect("tls tcp");
    let tls = TlsConnector::from(Arc::clone(cfg))
        .connect(ServerName::try_from("reload.example").expect("sni"), tcp)
        .await
        .expect("tls handshake");
    let kind = tls
        .get_ref()
        .1
        .handshake_kind()
        .expect("handshake kind present");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("https h1");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender
        .send_request(
            Request::builder()
                .uri("/tls")
                .header("host", "reload.example")
                .header("connection", "close")
                .body(Empty::<Bytes>::new())
                .expect("req"),
        )
        .await
        .expect("https resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.into_body().collect().await;
    drop(sender);
    let _ = conn_task.await;
    kind
}

#[tokio::test]
async fn gcra_rate_limit_atomic_reload_ticketer_preservation_and_admin_api() {
    let tmp = unique_temp_dir("reload-it");
    let token_file = tmp.join("admin.token");

    let policy_spec = TlsPolicySpec::default();
    let (cert, key) = self_signed_ed25519("reload.example", 71);
    let loaded =
        load_certificate_from_der("site", vec![cert.clone()], key, &policy_spec).expect("cert");

    let mut roots = RootCertStore::empty();
    roots.add(cert).expect("add root");
    let mut tls_client_cfg =
        client_config_with_roots(&TlsPolicy::compatible(), roots).expect("tls client cfg");
    tls_client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls_client_cfg = Arc::new(tls_client_cfg);

    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("edge".to_string(), policy_spec);

    let mut rate_limits = BTreeMap::new();
    rate_limits.insert(
        "strict_rl".to_string(),
        RateLimitConfig {
            requests_per_second: 1,
            burst: 2,
            key: RateLimitKey::ClientIp,
            max_entries: 128,
        },
    );

    let base_cfg = Config {
        admin: Some(AdminEndpoint::LoopbackToken {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            token_file: token_file.clone(),
        }),
        tls_profiles,
        rate_limits,
        listeners: vec![
            ListenerConfig {
                id: "http".to_string(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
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
                id: "https".to_string(),
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                protocol: ListenerProtocol::Https,
                tls_profile: Some("edge".to_string()),
                strict_sni: true,
                certificates: Vec::new(),
                client_auth_trust_bundle: None,
                enable_http3: false,
                quic_require_retry: false,
                ..ListenerConfig::default()
            },
        ],
        routes: vec![
            RouteConfig {
                id: Some("v1_route".to_string()),
                listener: "http".to_string(),
                host: "*".to_string(),
                path_exact: None,
                path_prefix: Some("/".to_string()),
                path_suffix: None,
                strip_prefix: None,
                propagate_pqc_headers: false,
                rate_limit: Some("strict_rl".to_string()),
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "version-1".to_string(),
                    content_type: "text/plain".to_string(),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("https_route".to_string()),
                listener: "https".to_string(),
                host: "reload.example".to_string(),
                path_exact: None,
                path_prefix: Some("/".to_string()),
                path_suffix: None,
                strip_prefix: None,
                propagate_pqc_headers: false,
                rate_limit: None,
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "https-ok".to_string(),
                    content_type: "text/plain".to_string(),
                },
                ..RouteConfig::default()
            },
        ],
        ..Config::default()
    };

    let handle = ServerBuilder::new(base_cfg.clone())
        .with_in_memory_certificate("site", vec!["reload.example".to_string()], loaded)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let http_addr = handle.bound_listeners()[0].local_addr;
    let tls_addr = handle.bound_listeners()[1].local_addr;
    let admin_addr = handle
        .bound_admin()
        .expect("admin")
        .local_addr
        .expect("addr");
    let bearer = std::fs::read_to_string(&token_file).expect("token");

    // [G9] Baseline TLS 1.3 handshake: first is Full, second resumes using server session store.
    assert!(matches!(
        tls_handshake_kind(tls_addr, &tls_client_cfg).await,
        HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest
    ));
    assert_eq!(
        tls_handshake_kind(tls_addr, &tls_client_cfg).await,
        HandshakeKind::Resumed,
        "second connection before reload must resume TLS 1.3 session"
    );

    // 1. GCRA rate limiting: 2 burst requests succeed, 3rd returns 429 + Retry-After!
    for _ in 0..2 {
        let r = send_h1(
            http_addr,
            Request::builder()
                .uri("/test")
                .header("host", "reload.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(&r.body()[..], b"version-1");
    }
    let r_429 = send_h1(
        http_addr,
        Request::builder()
            .uri("/test")
            .header("host", "reload.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(r_429.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(r_429.headers().contains_key("retry-after"));

    // 2. Admin API rejects unauthorized requests (401) and serves /healthz + /metrics with token.
    let unauth = send_h1(
        admin_addr,
        Request::builder()
            .uri("/healthz")
            .header("host", "127.0.0.1")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let health = send_h1(
        admin_addr,
        Request::builder()
            .uri("/healthz")
            .header("host", "127.0.0.1")
            .header("authorization", format!("Bearer {bearer}"))
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(health.status(), StatusCode::OK);
    assert!(
        std::str::from_utf8(health.body())
            .expect("utf8")
            .contains("\"generation\":1")
    );

    let metrics_resp = send_h1(
        admin_addr,
        Request::builder()
            .uri("/metrics")
            .header("host", "127.0.0.1")
            .header("authorization", format!("Bearer {bearer}"))
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    assert!(
        std::str::from_utf8(metrics_resp.body())
            .expect("utf8")
            .contains("gateaegis_rate_limit_rejected_total 1")
    );

    // [C-3] Admin `POST /reload` MUST reject attacker-supplied `config_path` (`400 Bad Request`).
    let evil_reload = send_h1(
        admin_addr,
        Request::builder()
            .method(Method::POST)
            .uri("/reload")
            .header("host", "127.0.0.1")
            .header("authorization", format!("Bearer {bearer}"))
            .body(Full::new(Bytes::from_static(
                br#"{"config_path":"/etc/passwd"}"#,
            )))
            .expect("req"),
    )
    .await;
    assert_eq!(evil_reload.status(), StatusCode::BAD_REQUEST);

    // 3. Atomic reload #1 (route change only, TLS crypto identity unchanged):
    //    `https` listener MUST preserve its existing ServerConfig & Ticketer!
    let mut cfg_v2 = base_cfg.clone();
    cfg_v2.routes[0].rate_limit = None;
    cfg_v2.routes[0].action = RouteAction::FixedResponse {
        status: 200,
        body: "version-2-reloaded".to_string(),
        content_type: "text/plain".to_string(),
    };
    let outcome1 = handle
        .reload_config(cfg_v2.clone(), false)
        .await
        .expect("reload 1");
    assert_eq!(outcome1.generation, 2);
    assert_eq!(outcome1.tls_preserved, vec!["https".to_string()]);
    assert_eq!(outcome1.tls_rebuilt, Vec::<String>::new());

    // [G9] Preserved reload MUST keep existing TLS 1.3 session state resumable!
    assert_eq!(
        tls_handshake_kind(tls_addr, &tls_client_cfg).await,
        HandshakeKind::Resumed,
        "preserved TLS listener reload must keep session resumption active"
    );

    // Live traffic immediately serves `version-2-reloaded` with zero downtime!
    let tcp = TcpStream::connect(http_addr).await.expect("tcp");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("h1");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let r_v2 = sender
        .send_request(
            Request::builder()
                .uri("/check")
                .header("host", "reload.example")
                .body(Empty::<Bytes>::new())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(r_v2.status(), StatusCode::OK);
    let b_v2 = r_v2.into_body().collect().await.expect("b").to_bytes();
    assert_eq!(&b_v2[..], b"version-2-reloaded");

    // 4. Atomic reload #2 with `force_ticket_rotation = true`:
    //    `https` listener MUST rebuild ServerConfig & rotate Ticketer!
    let outcome2 = handle
        .reload_config(cfg_v2.clone(), true)
        .await
        .expect("reload 2");
    assert_eq!(outcome2.generation, 3);
    assert_eq!(outcome2.tls_preserved, Vec::<String>::new());
    assert_eq!(outcome2.tls_rebuilt, vec!["https".to_string()]);

    // [G9] Forced rotation MUST invalidate prior TLS 1.3 session state (forcing a Full handshake),
    //      and the subsequent connection resumes cleanly under the rotated session store.
    assert!(
        matches!(
            tls_handshake_kind(tls_addr, &tls_client_cfg).await,
            HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest
        ),
        "forced rotation reload must invalidate prior TLS 1.3 session state"
    );
    assert_eq!(
        tls_handshake_kind(tls_addr, &tls_client_cfg).await,
        HandshakeKind::Resumed,
        "new session established after rotation must resume cleanly"
    );

    // 5. Invalid reload (unknown rate_limit) fails closed without affecting live generation (3)!
    let mut bad_cfg = cfg_v2;
    bad_cfg.routes[0].rate_limit = Some("nonexistent".to_string());
    assert!(handle.reload_config(bad_cfg, false).await.is_err());

    let health3 = send_h1(
        admin_addr,
        Request::builder()
            .uri("/healthz")
            .header("host", "127.0.0.1")
            .header("authorization", format!("Bearer {bearer}"))
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert!(
        std::str::from_utf8(health3.body())
            .expect("utf8")
            .contains("\"generation\":3")
    );

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn two_embedded_servers_coexist_on_host_runtime_without_global_state() {
    let make_cfg = |body: &str| Config {
        listeners: vec![ListenerConfig {
            id: "http".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            tls_profile: None,
            strict_sni: true,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: false,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("root".to_string()),
            listener: "http".to_string(),
            host: "*".to_string(),
            path_exact: None,
            path_prefix: Some("/".to_string()),
            path_suffix: None,
            strip_prefix: None,
            propagate_pqc_headers: false,
            rate_limit: None,
            action: RouteAction::FixedResponse {
                status: 200,
                body: body.to_string(),
                content_type: "text/plain".to_string(),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let srv_a = ServerBuilder::new(make_cfg("embedded-alpha"))
        .build()
        .expect("build a")
        .start()
        .await
        .expect("start a");
    let srv_b = ServerBuilder::new(make_cfg("embedded-beta"))
        .build()
        .expect("build b")
        .start()
        .await
        .expect("start b");

    let addr_a = srv_a.bound_listeners()[0].local_addr;
    let addr_b = srv_b.bound_listeners()[0].local_addr;
    assert_ne!(addr_a, addr_b);

    let (resp_a, resp_b) = tokio::join!(
        send_h1(
            addr_a,
            Request::builder()
                .uri("/")
                .header("host", "alpha.local")
                .body(Full::new(Bytes::new()))
                .expect("req a"),
        ),
        send_h1(
            addr_b,
            Request::builder()
                .uri("/")
                .header("host", "beta.local")
                .body(Full::new(Bytes::new()))
                .expect("req b"),
        ),
    );
    assert_eq!(resp_a.status(), StatusCode::OK);
    assert_eq!(&resp_a.body()[..], b"embedded-alpha");
    assert_eq!(resp_b.status(), StatusCode::OK);
    assert_eq!(&resp_b.body()[..], b"embedded-beta");

    srv_a.shutdown_gracefully().await.expect("shutdown a");
    srv_b.shutdown_gracefully().await.expect("shutdown b");
}
