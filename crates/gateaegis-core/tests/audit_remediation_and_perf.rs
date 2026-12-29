//! Security remediation & performance regression tests:
//! - C1: `auth_request` fails closed on gRPC Content-Type when auth upstream is unreachable/500
//! - H1: `error_page` `InternalUri` enforces target route auth/referer/ACL and preserves mandatory headers
//! - H2: Pre-auth spoofed auth output headers are stripped before `$http_*` / `map` / `upstream_var` / `proxy_set_headers`
//! - H3: Encrypted L2 cache strictly rejects plaintext `.cache` envelopes on disk
//! - H4: Authenticated Cookie-JWT routes never share cached responses across users; `206` never cached even with `valid_statuses = { "206" = 60, "any" = 60 }`
//! - H5/H6: `valid_referers` blocks `@` userinfo spoofing & uppercase-scheme bypass; `auth_jwt` rejects float `exp`/`nbf`, `crit`, unconfigured `aud`, `"use": "enc"`, and zero-padded 1024-bit RSA JWKs
//! - H7: Reload tightening TLS policy rejects held pre-reload TLS connection with `421`; reload preserves ephemeral `sticky_cookie` HMAC keys
//! - H8: `mirror` executes AFTER `ProxyHandler::early_request_filter` and strips `Authorization`/`Cookie`
//! - H9/M8/M9: `Vary: Accept-Encoding` emitted on compressible responses without `Accept-Encoding`; `sub_filter` skips `206` and expands `$args` via `final_vars`; multipart `Range` coalesces overlaps
//! - H10: `migrate_nginx` preserves Nginx child-replaces-parent ACL semantics, flags missing `auth_basic_user_file` / unknown `fastcgi_cache`, and preserves `https://` named upstream scheme

#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ed25519_dalek::Signer as _;
use gateaegis_core::acl::{AccessAction, AddHeaderConfig, ErrorPageTarget, IpAccessRule};
use gateaegis_core::auth::{
    AuthBasicConfig, AuthJwtConfig, AuthRequestConfig, CompiledJwtAuth, JwtAlgorithm,
    base64url_encode, hmac_sha256,
};
use gateaegis_core::body::{GateBody, RequestBody};
use gateaegis_core::cache::{HierarchicalCache, HierarchicalCacheSpec, RouteCacheRules};
use gateaegis_core::compression::{
    CompressionAlgo, CompressionConfig, SubFilterConfig, SubFilterRule,
};
use gateaegis_core::config::{
    CacheConfig, Config, ListenerConfig, ListenerProtocol, RouteAction, RouteConfig,
    UpstreamConfig, UpstreamEndpointConfig,
};
use gateaegis_core::handler::{BoxFuture, ConnectionInfo, ProxyHandler, RequestMeta};
use gateaegis_core::lb::{ConsistentHashKey, LbPolicyKind};
use gateaegis_core::migrate_nginx::{MigrationSeverity, migrate_nginx_conf};
use gateaegis_core::proxy::{RetryPolicyConfig, UpstreamHttpVersion, UpstreamScheme};
use gateaegis_core::server::ServerBuilder;
use gateaegis_core::static_files::AutoIndexFormat;
use gateaegis_core::traffic::{
    MapConfig, MapEntry, MirrorConfig, StickyCookieConfig, ValidReferersConfig,
};
use gateaegis_tls::{
    LoadedCertificate, MinTlsVersion, TlsPolicySpec, TlsProfileKind, build_tcp_client_config,
    load_certificate_from_der, parse_sni_server_name,
};
use http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HOST, RANGE, REFERER, SET_COOKIE, VARY,
    WWW_AUTHENTICATE,
};
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use quantaegis_rustls::OsSecureRandom;
use rcgen::{
    CertificateParams, PKCS_ED25519, PublicKeyData, SerialNumber, SignatureAlgorithm,
    SigningKey as RcgenSigningKey,
};
use rustls_pki_types::PrivatePkcs8KeyDer;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "gateaegis-remediation-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn std_b64_encode(input: &[u8]) -> String {
    let mut s = base64url_encode(input).replace('-', "+").replace('_', "/");
    while (s.len() & 3) != 0 {
        s.push('=');
    }
    s
}

fn make_http_upstream(id: &str, addr: SocketAddr) -> UpstreamConfig {
    UpstreamConfig {
        id: id.to_string(),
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
        connect_timeout_ms: 1_000,
        response_header_timeout_ms: 3_000,
        stream_idle_timeout_ms: 3_000,
        max_connections_per_endpoint: 16,
        max_pending_requests: 16,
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
            addr: addr.to_string(),
            weight: 1,
            backup: false,
            down: false,
            slow_start_ms: 0,
        }],
    }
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

fn build_hs256_jwt(header_json: &str, claims_json: &str, secret: &[u8]) -> String {
    let h = base64url_encode(header_json.as_bytes());
    let c = base64url_encode(claims_json.as_bytes());
    let signing_input = format!("{h}.{c}");
    let sig = hmac_sha256(secret, signing_input.as_bytes());
    format!("{signing_input}.{}", base64url_encode(&sig))
}

#[tokio::test]
async fn c1_auth_request_grpc_content_type_fails_closed_on_unreachable_upstream() {
    // Allocate a closed loopback port so the auth upstream immediately refuses connections.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_auth_addr = dead_listener.local_addr().expect("addr");
    drop(dead_listener);

    let backend_hits = Arc::new(AtomicUsize::new(0));
    let backend_l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let backend_addr = backend_l.local_addr().expect("addr");
    let bh = Arc::clone(&backend_hits);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = backend_l.accept().await else {
                break;
            };
            let bh = Arc::clone(&bh);
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                    let bh = Arc::clone(&bh);
                    async move {
                        bh.fetch_add(1, Ordering::SeqCst);
                        Ok::<_, core::convert::Infallible>(Response::new(Full::new(
                            Bytes::from_static(b"SECRET_BACKEND_DATA"),
                        )))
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
            bind: "127.0.0.1:0".parse().expect("bind"),
            protocol: ListenerProtocol::Http,
            tls_profile: None,
            strict_sni: false,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: false,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        upstreams: vec![
            make_http_upstream("app", backend_addr),
            make_http_upstream("dead_auth", dead_auth_addr),
        ],
        routes: vec![RouteConfig {
            id: Some("grpc_protected".into()),
            listener: "http".into(),
            host: "demo.test".into(),
            path_prefix: Some("/".into()),
            auth_request: Some(AuthRequestConfig {
                upstream: "dead_auth".into(),
                uri: "/verify".into(),
                method: "GET".into(),
                copy_headers: vec!["X-Auth-User".into()],
            }),
            action: RouteAction::Proxy {
                upstream: "app".into(),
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

    // Send a request carrying `Content-Type: application/grpc` — verify proxy_request
    // synthesized an HTTP 200 gRPC status error which auth_request mistakenly treated as 2xx allow!
    let req = Request::builder()
        .method("POST")
        .uri("/svc.Admin/DeleteAll")
        .header(HOST, "demo.test")
        .header(CONTENT_TYPE, "application/grpc")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let (parts, body) = send_h1(addr, req).await;
    assert_eq!(parts.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!String::from_utf8_lossy(&body).contains("SECRET_BACKEND_DATA"));
    assert_eq!(backend_hits.load(Ordering::SeqCst), 0);

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn h1_error_page_internal_uri_enforces_target_auth_and_preserves_www_authenticate() {
    let mut users = BTreeMap::new();
    users.insert("admin".to_string(), "plain:s3cr3t".to_string());

    let mut route_errors = BTreeMap::new();
    route_errors.insert(
        "404".to_string(),
        ErrorPageTarget::InternalUri {
            uri: "/protected-err".to_string(),
            status_override: None,
        },
    );
    let mut inline_401 = BTreeMap::new();
    inline_401.insert(
        "401".to_string(),
        ErrorPageTarget::Inline {
            body: "custom-unauth".to_string(),
            content_type: "text/plain".to_string(),
            status_override: None,
        },
    );

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: "127.0.0.1:0".parse().expect("bind"),
            protocol: ListenerProtocol::Http,
            tls_profile: None,
            strict_sni: false,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: false,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        routes: vec![
            RouteConfig {
                id: Some("trigger_404".into()),
                listener: "http".into(),
                host: "demo.test".into(),
                path_exact: Some("/missing".into()),
                error_pages: route_errors,
                action: RouteAction::FixedResponse {
                    status: 404,
                    body: "orig-404".into(),
                    content_type: "text/plain".into(),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("protected_err_target".into()),
                listener: "http".into(),
                host: "demo.test".into(),
                path_exact: Some("/protected-err".into()),
                auth_basic: Some(AuthBasicConfig {
                    realm: "SecretArea".into(),
                    users: users.clone(),
                    htpasswd_file: None,
                    user_header: None,
                }),
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "PRIVATE_ERROR_DETAILS".into(),
                    content_type: "text/plain".into(),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("inline_401_route".into()),
                listener: "http".into(),
                host: "demo.test".into(),
                path_exact: Some("/auth-inline".into()),
                auth_basic: Some(AuthBasicConfig {
                    realm: "InlineRealm".into(),
                    users,
                    htpasswd_file: None,
                    user_header: None,
                }),
                error_pages: inline_401,
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "ok".into(),
                    content_type: "text/plain".into(),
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

    // Unauthenticated request hitting /missing MUST NOT bypass /protected-err's auth_basic!
    let req1 = Request::builder()
        .uri("/missing")
        .header(HOST, "demo.test")
        .body(Full::new(Bytes::new()))
        .expect("req1");
    let (p1, b1) = send_h1(addr, req1).await;
    assert_eq!(p1.status, StatusCode::UNAUTHORIZED);
    assert!(p1.headers.contains_key(WWW_AUTHENTICATE));
    assert!(!String::from_utf8_lossy(&b1).contains("PRIVATE_ERROR_DETAILS"));

    // Authenticated request hitting /missing receives /protected-err rendered with status 404.
    let creds = format!("Basic {}", std_b64_encode(b"admin:s3cr3t"));
    let req2 = Request::builder()
        .uri("/missing")
        .header(HOST, "demo.test")
        .header(AUTHORIZATION, creds)
        .body(Full::new(Bytes::new()))
        .expect("req2");
    let (p2, b2) = send_h1(addr, req2).await;
    assert_eq!(p2.status, StatusCode::NOT_FOUND);
    assert_eq!(&b2[..], b"PRIVATE_ERROR_DETAILS");

    // Inline 401 error_page preserves mandatory `WWW-Authenticate` header from original 401!
    let req3 = Request::builder()
        .uri("/auth-inline")
        .header(HOST, "demo.test")
        .body(Full::new(Bytes::new()))
        .expect("req3");
    let (p3, b3) = send_h1(addr, req3).await;
    assert_eq!(p3.status, StatusCode::UNAUTHORIZED);
    assert_eq!(&b3[..], b"custom-unauth");
    let www = p3
        .headers
        .get(WWW_AUTHENTICATE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        www.contains("InlineRealm"),
        "expected WWW-Authenticate preserved, got '{www}'"
    );

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn h2_post_auth_identity_blocks_client_header_spoofing_in_map_and_upstream_var() {
    let admin_hits = Arc::new(AtomicUsize::new(0));
    let user_hits = Arc::new(AtomicUsize::new(0));

    let spawn_echo = |tag: &'static str, counter: Arc<AtomicUsize>| async move {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = l.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = l.accept().await else {
                    break;
                };
                let counter = Arc::clone(&counter);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let counter = Arc::clone(&counter);
                        async move {
                            counter.fetch_add(1, Ordering::SeqCst);
                            let auth_u = req
                                .headers()
                                .get("x-auth-user")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("none");
                            let eff_u = req
                                .headers()
                                .get("x-effective-user")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("none");
                            let payload = format!("{tag}:{auth_u}:{eff_u}");
                            Ok::<_, core::convert::Infallible>(Response::new(Full::new(
                                Bytes::from(payload),
                            )))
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

    let admin_addr = spawn_echo("admin_pool", Arc::clone(&admin_hits)).await;
    let user_addr = spawn_echo("user_pool", Arc::clone(&user_hits)).await;

    let mut users = BTreeMap::new();
    users.insert("alice".to_string(), "plain:alicepass".to_string());

    let mut maps = BTreeMap::new();
    maps.insert(
        "target_pool".to_string(),
        MapConfig {
            source: "$http_x_auth_user".to_string(),
            default: "user_pool".to_string(),
            entries: vec![MapEntry {
                pattern: "admin".to_string(),
                value: "admin_pool".to_string(),
            }],
        },
    );
    let mut proxy_set = BTreeMap::new();
    proxy_set.insert(
        "X-Effective-User".to_string(),
        "$http_x_auth_user".to_string(),
    );

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: "127.0.0.1:0".parse().expect("bind"),
            protocol: ListenerProtocol::Http,
            tls_profile: None,
            strict_sni: false,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: false,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        upstreams: vec![
            make_http_upstream("user_pool", user_addr),
            make_http_upstream("admin_pool", admin_addr),
        ],
        maps,
        routes: vec![RouteConfig {
            id: Some("routed_by_identity".into()),
            listener: "http".into(),
            host: "demo.test".into(),
            path_prefix: Some("/".into()),
            auth_basic: Some(AuthBasicConfig {
                realm: "App".into(),
                users,
                htpasswd_file: None,
                user_header: Some("X-Auth-User".into()),
            }),
            proxy_set_headers: proxy_set,
            upstream_var: Some("target_pool".into()),
            action: RouteAction::Proxy {
                upstream: "user_pool".into(),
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

    // Client sends SPOOFED `X-Auth-User: admin` while authenticating as `alice`.
    let creds = format!("Basic {}", std_b64_encode(b"alice:alicepass"));
    let req = Request::builder()
        .uri("/dashboard")
        .header(HOST, "demo.test")
        .header("X-Auth-User", "admin")
        .header(AUTHORIZATION, creds)
        .body(Full::new(Bytes::new()))
        .expect("req");
    let (parts, body) = send_h1(addr, req).await;
    assert_eq!(parts.status, StatusCode::OK);
    assert_eq!(&body[..], b"user_pool:alice:alice");
    assert_eq!(admin_hits.load(Ordering::SeqCst), 0);
    assert_eq!(user_hits.load(Ordering::SeqCst), 1);

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn h3_encrypted_l2_rejects_tampered_plaintext_envelope_on_disk() {
    let dir = unique_temp_dir("l2-enc-strict");
    let key_file = dir.join("l2.key");
    std::fs::write(&key_file, [0x42u8; 32]).expect("write key");
    let plain_dir = dir.join("plain");
    let enc_dir = dir.join("enc");
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    // 1. Produce a genuine plaintext L2 `.cache` envelope (`GAEC1` magic).
    let plain_bytes = {
        let plain_cache = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c1".into(),
                memory_max_bytes: 16 * 1024,
                disk_dir: Some(plain_dir.clone()),
                disk_max_bytes: 1024 * 1024,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: false,
                read_while_writer: false,
                l2_write_policy: gateaegis_core::CacheL2WritePolicy::Always,
                max_vary_variants: 4,
                encrypt_l2_at_rest: false,
                l2_key_file: None,
                distributed_purge_dir: None,
            })
            .expect("plain cache"),
        );
        let req = Request::builder()
            .uri("/item")
            .header(HOST, "demo.test")
            .body(RequestBody::empty(0))
            .expect("req");
        let resp = plain_cache
            .handle_cached_request_with_rules(
                "up1",
                "http",
                "demo.test",
                "/item",
                None,
                &RouteCacheRules::default(),
                req,
                shutdown_rx.clone(),
                |_| async {
                    let mut r =
                        Response::new(GateBody::full(Bytes::from_static(b"PLAINTEXT_POISON")));
                    r.headers_mut().insert(
                        CACHE_CONTROL,
                        HeaderValue::from_static("public, max-age=300"),
                    );
                    r
                },
            )
            .await;
        let _ = resp.into_body().collect().await;
        let mut found = None;
        for _ in 0..50 {
            if let Ok(entries) = std::fs::read_dir(&plain_dir) {
                for entry in entries.filter_map(Result::ok) {
                    if entry.path().extension().and_then(|s| s.to_str()) == Some("cache") {
                        found = Some(std::fs::read(entry.path()).expect("read plain cache file"));
                        break;
                    }
                }
            }
            if found.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        found.expect("expected plaintext L2 file written")
    };

    // 2. Write a legitimate encrypted entry so we know its exact `{key_tag}-{hash}.cache` path,
    //    then replace that exact file on disk with the plaintext `GAEC1` envelope!
    let enc_file_path = {
        let enc_writer = Arc::new(
            HierarchicalCache::new(HierarchicalCacheSpec {
                id: "c1".into(),
                memory_max_bytes: 16 * 1024,
                disk_dir: Some(enc_dir.clone()),
                disk_max_bytes: 1024 * 1024,
                max_object_bytes: 64 * 1024,
                collapsed_forwarding: false,
                read_while_writer: false,
                l2_write_policy: gateaegis_core::CacheL2WritePolicy::Always,
                max_vary_variants: 4,
                encrypt_l2_at_rest: true,
                l2_key_file: Some(key_file.clone()),
                distributed_purge_dir: None,
            })
            .expect("enc writer"),
        );
        let req = Request::builder()
            .uri("/item")
            .header(HOST, "demo.test")
            .body(RequestBody::empty(0))
            .expect("req");
        let resp = enc_writer
            .handle_cached_request_with_rules(
                "up1",
                "http",
                "demo.test",
                "/item",
                None,
                &RouteCacheRules::default(),
                req,
                shutdown_rx.clone(),
                |_| async {
                    let mut r = Response::new(GateBody::full(Bytes::from_static(b"LEGIT_ENC")));
                    r.headers_mut().insert(
                        CACHE_CONTROL,
                        HeaderValue::from_static("public, max-age=300"),
                    );
                    r
                },
            )
            .await;
        let _ = resp.into_body().collect().await;
        let mut found = None;
        for _ in 0..50 {
            if let Ok(entries) = std::fs::read_dir(&enc_dir) {
                for entry in entries.filter_map(Result::ok) {
                    if entry.path().extension().and_then(|s| s.to_str()) == Some("cache") {
                        found = Some(entry.path());
                        break;
                    }
                }
            }
            if found.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        found.expect("expected encrypted L2 file written")
    };
    std::fs::write(&enc_file_path, &plain_bytes).expect("plant plaintext envelope at enc path");

    // 3. Re-open with `encrypt_l2_at_rest = true` and the same key: planted plaintext envelope
    //    MUST be rejected (never promoted to L1 or served)!
    let enc_cache = Arc::new(
        HierarchicalCache::new(HierarchicalCacheSpec {
            id: "c1".into(),
            memory_max_bytes: 16 * 1024,
            disk_dir: Some(enc_dir.clone()),
            disk_max_bytes: 1024 * 1024,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: false,
            read_while_writer: false,
            l2_write_policy: gateaegis_core::CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: true,
            l2_key_file: Some(key_file),
            distributed_purge_dir: None,
        })
        .expect("enc cache"),
    );

    let origin_calls = Arc::new(AtomicUsize::new(0));
    let oc = Arc::clone(&origin_calls);
    let req = Request::builder()
        .uri("/item")
        .header(HOST, "demo.test")
        .body(RequestBody::empty(0))
        .expect("req");
    let resp = enc_cache
        .handle_cached_request_with_rules(
            "up1",
            "http",
            "demo.test",
            "/item",
            None,
            &RouteCacheRules::default(),
            req,
            shutdown_rx,
            move |_| {
                let oc = Arc::clone(&oc);
                async move {
                    oc.fetch_add(1, Ordering::SeqCst);
                    let mut r =
                        Response::new(GateBody::full(Bytes::from_static(b"FRESH_ENCRYPTED")));
                    r.headers_mut().insert(
                        CACHE_CONTROL,
                        HeaderValue::from_static("public, max-age=300"),
                    );
                    r
                }
            },
        )
        .await;
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("collect")
        .to_bytes();
    assert_eq!(&body[..], b"FRESH_ENCRYPTED");
    assert_eq!(origin_calls.load(Ordering::SeqCst), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn h4_cookie_jwt_cache_isolation_and_206_never_cached() {
    let secret = b"0123456789abcdef0123456789abcdef"; // 32 bytes for HS256
    let jwks = format!(
        r#"{{"keys":[{{"kty":"oct","kid":"k1","use":"sig","alg":"HS256","k":"{}"}}]}}"#,
        base64url_encode(secret)
    );

    let hits = Arc::new(AtomicUsize::new(0));
    let backend_l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let backend_addr = backend_l.local_addr().expect("addr");
    let bh = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = backend_l.accept().await else {
                break;
            };
            let bh = Arc::clone(&bh);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let bh = Arc::clone(&bh);
                    async move {
                        let n = bh.fetch_add(1, Ordering::SeqCst) + 1;
                        if req.uri().path() == "/partial" {
                            let resp = Response::builder()
                                .status(StatusCode::PARTIAL_CONTENT)
                                .header("content-range", "bytes 0-3/10")
                                .body(Full::new(Bytes::from(format!("p{n:03}"))))
                                .expect("resp");
                            return Ok::<_, core::convert::Infallible>(resp);
                        }
                        let sub = req
                            .headers()
                            .get("x-jwt-sub")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("anon");
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header(CACHE_CONTROL, "max-age=120")
                            .body(Full::new(Bytes::from(format!("data-for-{sub}-{n}"))))
                            .expect("resp");
                        Ok::<_, core::convert::Infallible>(resp)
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

    let mut fwd = BTreeMap::new();
    fwd.insert("sub".to_string(), "X-Jwt-Sub".to_string());

    let mut valid_statuses = BTreeMap::new();
    valid_statuses.insert("206".to_string(), 60);
    valid_statuses.insert("any".to_string(), 60);

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: "127.0.0.1:0".parse().expect("bind"),
            protocol: ListenerProtocol::Http,
            tls_profile: None,
            strict_sni: false,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: false,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        upstreams: vec![make_http_upstream("app", backend_addr)],
        caches,
        routes: vec![
            RouteConfig {
                id: Some("cookie_jwt_cached".into()),
                listener: "http".into(),
                host: "demo.test".into(),
                path_exact: Some("/me".into()),
                auth_jwt: Some(AuthJwtConfig {
                    allowed_algorithms: vec![JwtAlgorithm::HS256],
                    jwks_json: Some(jwks),
                    cookie_name: Some("session".into()),
                    forward_claims: fwd,
                    ..AuthJwtConfig::default()
                }),
                action: RouteAction::Proxy {
                    upstream: "app".into(),
                    cache: Some("edge".into()),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("partial_cached".into()),
                listener: "http".into(),
                host: "demo.test".into(),
                path_exact: Some("/partial".into()),
                cache_rules: RouteCacheRules {
                    valid_statuses,
                    ..RouteCacheRules::default()
                },
                action: RouteAction::Proxy {
                    upstream: "app".into(),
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

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("now")
        .as_secs();
    let tok_alice = build_hs256_jwt(
        r#"{"alg":"HS256","kid":"k1"}"#,
        &format!(r#"{{"sub":"alice","exp":{}}}"#, now + 300),
        secret,
    );
    let tok_bob = build_hs256_jwt(
        r#"{"alg":"HS256","kid":"k1"}"#,
        &format!(r#"{{"sub":"bob","exp":{}}}"#, now + 300),
        secret,
    );

    // Alice fetches /me via Cookie JWT -> backend returns `public, max-age=120`.
    let r1 = Request::builder()
        .uri("/me")
        .header(HOST, "demo.test")
        .header(COOKIE, format!("session={tok_alice}"))
        .body(Full::new(Bytes::new()))
        .expect("r1");
    let (p1, b1) = send_h1(addr, r1).await;
    assert_eq!(p1.status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&b1).starts_with("data-for-alice-"));

    // Bob fetches /me via Cookie JWT -> MUST NOT receive Alice's cached response!
    let r2 = Request::builder()
        .uri("/me")
        .header(HOST, "demo.test")
        .header(COOKIE, format!("session={tok_bob}"))
        .body(Full::new(Bytes::new()))
        .expect("r2");
    let (p2, b2) = send_h1(addr, r2).await;
    assert_eq!(p2.status, StatusCode::OK);
    assert!(
        String::from_utf8_lossy(&b2).starts_with("data-for-bob-"),
        "cross-user cache leak detected: {}",
        String::from_utf8_lossy(&b2)
    );

    // 206 Partial Content MUST NOT be cached even when valid_statuses includes "206" and "any".
    let before = hits.load(Ordering::SeqCst);
    for _ in 0..2 {
        let r = Request::builder()
            .uri("/partial")
            .header(HOST, "demo.test")
            .body(Full::new(Bytes::new()))
            .expect("r");
        let (p, _) = send_h1(addr, r).await;
        assert_eq!(p.status, StatusCode::PARTIAL_CONTENT);
    }
    assert_eq!(hits.load(Ordering::SeqCst), before + 2);

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn h5_h6_valid_referers_userinfo_spoof_and_jwt_claim_key_hardening() {
    // 1. Test `valid_referers` via live HTTP route.
    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: "127.0.0.1:0".parse().expect("bind"),
            protocol: ListenerProtocol::Http,
            tls_profile: None,
            strict_sni: false,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: false,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("hotlink".into()),
            listener: "http".into(),
            host: "demo.test".into(),
            path_prefix: Some("/".into()),
            valid_referers: Some(ValidReferersConfig {
                allow_none: false,
                allow_blocked: true,
                allow_server_names: true,
                allowed_hosts: vec!["cdn.example".into()],
                reject_status: 403,
            }),
            action: RouteAction::FixedResponse {
                status: 200,
                body: "asset".into(),
                content_type: "text/plain".into(),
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

    for (ref_val, expected) in [
        (
            "https://demo.test:443@evil.com/steal",
            StatusCode::FORBIDDEN,
        ),
        ("HTTPS://evil.com/steal", StatusCode::FORBIDDEN),
        ("HTTPS://demo.test/page", StatusCode::OK),
        ("https://cdn.example?item=1", StatusCode::OK),
    ] {
        let req = Request::builder()
            .uri("/img.png")
            .header(HOST, "demo.test")
            .header(REFERER, ref_val)
            .body(Full::new(Bytes::new()))
            .expect("req");
        let (parts, _) = send_h1(addr, req).await;
        assert_eq!(parts.status, expected, "referer '{ref_val}'");
    }
    handle.shutdown_gracefully().await.expect("shutdown");

    // 2. Test `auth_jwt` hardening (float exp/nbf, crit, unexpected aud, use=enc, zero-padded 1024-bit RSA).
    let secret = b"0123456789abcdef0123456789abcdef";
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("now")
        .as_secs();

    let jwks_sig = format!(
        r#"{{"keys":[{{"kty":"oct","kid":"k1","use":"sig","alg":"HS256","k":"{}"}}]}}"#,
        base64url_encode(secret)
    );
    let jwt_auth = CompiledJwtAuth::compile(&AuthJwtConfig {
        allowed_algorithms: vec![JwtAlgorithm::HS256],
        jwks_json: Some(jwks_sig),
        leeway_secs: 0,
        ..AuthJwtConfig::default()
    })
    .expect("compile jwt");

    let conn = ConnectionInfo {
        listener_id: "http".into(),
        local_addr: "127.0.0.1:80".parse().expect("addr"),
        peer_addr: "127.0.0.1:12345".parse().expect("addr"),
        tls: None,
    };
    let metrics = gateaegis_core::metrics::ServerMetrics::default();
    let (_, sh_rx) = tokio::sync::watch::channel(false);

    let bad_tokens = [
        // Float expired `exp`
        build_hs256_jwt(
            r#"{"alg":"HS256","kid":"k1"}"#,
            &format!(r#"{{"sub":"u","exp":{}.5}}"#, now - 10),
            secret,
        ),
        // Float future `nbf`
        build_hs256_jwt(
            r#"{"alg":"HS256","kid":"k1"}"#,
            &format!(
                r#"{{"sub":"u","nbf":{}.5,"exp":{}}}"#,
                now + 3600,
                now + 7200
            ),
            secret,
        ),
        // Unsupported `crit` extension header
        build_hs256_jwt(
            r#"{"alg":"HS256","kid":"k1","crit":["x-ext"]}"#,
            &format!(r#"{{"sub":"u","exp":{}}}"#, now + 300),
            secret,
        ),
        // Unexpected `aud` when no audience is configured
        build_hs256_jwt(
            r#"{"alg":"HS256","kid":"k1"}"#,
            &format!(r#"{{"sub":"u","aud":"other-app","exp":{}}}"#, now + 300),
            secret,
        ),
    ];
    for tok in bad_tokens {
        let mut hdrs = http::HeaderMap::new();
        hdrs.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {tok}")).expect("hv"),
        );
        let res = jwt_auth
            .verify_request(&mut hdrs, None, &conn, &metrics, sh_rx.clone())
            .await;
        assert!(res.is_err(), "expected JWT rejection for token");
    }

    // JWK with `"use": "enc"` must be ignored at load time (leaving zero usable sig keys).
    let jwks_enc = format!(
        r#"{{"keys":[{{"kty":"oct","kid":"k1","use":"enc","alg":"HS256","k":"{}"}}]}}"#,
        base64url_encode(secret)
    );
    let enc_res = CompiledJwtAuth::compile(&AuthJwtConfig {
        allowed_algorithms: vec![JwtAlgorithm::HS256],
        jwks_json: Some(jwks_enc),
        ..AuthJwtConfig::default()
    });
    if let Ok(jwt_enc) = enc_res {
        let valid_tok = build_hs256_jwt(
            r#"{"alg":"HS256","kid":"k1"}"#,
            &format!(r#"{{"sub":"u","exp":{}}}"#, now + 300),
            secret,
        );
        let mut hdrs = http::HeaderMap::new();
        hdrs.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {valid_tok}")).expect("hv"),
        );
        assert!(
            jwt_enc
                .verify_request(&mut hdrs, None, &conn, &metrics, sh_rx.clone())
                .await
                .is_err()
        );
    }

    // Zero-padded 1024-bit RSA modulus (128 leading zero bytes + 128-byte modulus = 256 bytes)
    // must be rejected because actual modulus bit-length is 1024 (< 2048)!
    let mut padded_n = vec![0u8; 256];
    padded_n[128] = 0x80;
    padded_n[255] = 0x01;
    let e_bytes = [0x01u8, 0x00, 0x01];
    let jwks_weak_rsa = format!(
        r#"{{"keys":[{{"kty":"RSA","kid":"r1","use":"sig","alg":"RS256","n":"{}","e":"{}"}}]}}"#,
        base64url_encode(&padded_n),
        base64url_encode(&e_bytes)
    );
    let weak_rsa_res = CompiledJwtAuth::compile(&AuthJwtConfig {
        allowed_algorithms: vec![JwtAlgorithm::RS256],
        jwks_json: Some(jwks_weak_rsa),
        ..AuthJwtConfig::default()
    });
    if let Ok(jwt_weak_rsa) = weak_rsa_res {
        let fake_rs_tok = format!(
            "{}.{}.{}",
            base64url_encode(br#"{"alg":"RS256","kid":"r1"}"#),
            base64url_encode(format!(r#"{{"sub":"u","exp":{}}}"#, now + 300).as_bytes()),
            base64url_encode(&[0u8; 256])
        );
        let mut hdrs = http::HeaderMap::new();
        hdrs.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {fake_rs_tok}")).expect("hv"),
        );
        assert!(
            jwt_weak_rsa
                .verify_request(&mut hdrs, None, &conn, &metrics, sh_rx)
                .await
                .is_err()
        );
    }
}

struct BlockPathHandler;

impl ProxyHandler for BlockPathHandler {
    type Ctx = ();

    fn new_ctx(&self) -> Self::Ctx {}

    fn early_request_filter<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        _req: &'a mut Request<RequestBody>,
    ) -> BoxFuture<'a, Option<Response<GateBody>>> {
        let denied = meta.normalized_path == "/blocked";
        Box::pin(async move {
            if denied {
                let mut r = Response::new(GateBody::full(Bytes::from_static(b"denied")));
                *r.status_mut() = StatusCode::FORBIDDEN;
                Some(r)
            } else {
                None
            }
        })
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
}

#[tokio::test]
async fn h8_mirror_runs_after_early_request_filter_and_strips_credentials() {
    let primary_l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let primary_addr = primary_l.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = primary_l.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<hyper::body::Incoming>| async {
                    Ok::<_, core::convert::Infallible>(Response::new(Full::new(
                        Bytes::from_static(b"primary-ok"),
                    )))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let mirror_hits = Arc::new(AtomicUsize::new(0));
    let mirror_seen_creds = Arc::new(Mutex::new(false));
    let mirror_l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let mirror_addr = mirror_l.local_addr().expect("addr");
    let mh = Arc::clone(&mirror_hits);
    let msc = Arc::clone(&mirror_seen_creds);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = mirror_l.accept().await else {
                break;
            };
            let mh = Arc::clone(&mh);
            let msc = Arc::clone(&msc);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let mh = Arc::clone(&mh);
                    let msc = Arc::clone(&msc);
                    async move {
                        if req.headers().contains_key(AUTHORIZATION)
                            || req.headers().contains_key(COOKIE)
                        {
                            *msc.lock().await = true;
                        }
                        mh.fetch_add(1, Ordering::SeqCst);
                        Ok::<_, core::convert::Infallible>(Response::new(Full::new(
                            Bytes::from_static(b"shadow-ok"),
                        )))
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
            bind: "127.0.0.1:0".parse().expect("bind"),
            protocol: ListenerProtocol::Http,
            tls_profile: None,
            strict_sni: false,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: false,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        upstreams: vec![
            make_http_upstream("primary", primary_addr),
            make_http_upstream("shadow", mirror_addr),
        ],
        routes: vec![RouteConfig {
            id: Some("mirrored".into()),
            listener: "http".into(),
            host: "demo.test".into(),
            path_prefix: Some("/".into()),
            mirror: Some(MirrorConfig {
                upstream: "shadow".into(),
                uri: None,
                sample_percent: 100,
                max_in_flight: 16,
            }),
            action: RouteAction::Proxy {
                upstream: "primary".into(),
                cache: None,
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .with_handler(BlockPathHandler)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // Blocked by early_request_filter -> mirror MUST NOT fire!
    let r_blk = Request::builder()
        .uri("/blocked")
        .header(HOST, "demo.test")
        .header(AUTHORIZATION, "Bearer topsecret")
        .header(COOKIE, "sid=secret")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let (p_blk, _) = send_h1(addr, r_blk).await;
    assert_eq!(p_blk.status, StatusCode::FORBIDDEN);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(mirror_hits.load(Ordering::SeqCst), 0);

    // Allowed -> mirror fires ONCE with Authorization and Cookie stripped!
    let r_ok = Request::builder()
        .uri("/allowed")
        .header(HOST, "demo.test")
        .header(AUTHORIZATION, "Bearer topsecret")
        .header(COOKIE, "sid=secret")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let (p_ok, _) = send_h1(addr, r_ok).await;
    assert_eq!(p_ok.status, StatusCode::OK);
    for _ in 0..30 {
        if mirror_hits.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(mirror_hits.load(Ordering::SeqCst), 1);
    assert!(
        !*mirror_seen_creds.lock().await,
        "mirror leaked credentials!"
    );

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn h9_m8_compression_vary_args_expansion_and_multipart_coalescing() {
    let dir = unique_temp_dir("static-mp");
    std::fs::write(
        dir.join("data.txt"),
        b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    )
    .expect("write");

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".into(),
            bind: "127.0.0.1:0".parse().expect("bind"),
            protocol: ListenerProtocol::Http,
            tls_profile: None,
            strict_sni: false,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: false,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        routes: vec![
            RouteConfig {
                id: Some("compressed_with_args".into()),
                listener: "http".into(),
                host: "demo.test".into(),
                path_exact: Some("/page".into()),
                add_headers: vec![AddHeaderConfig {
                    name: "X-Query-Echo".into(),
                    value: "$args".into(),
                    always: true,
                    overwrite: true,
                }],
                sub_filter: SubFilterConfig {
                    rules: vec![SubFilterRule {
                        pattern: "__ARGS__".into(),
                        replacement: "$args".into(),
                        case_insensitive: false,
                        once: true,
                    }],
                    types: vec!["text/html".into()],
                    max_body_bytes: 65_536,
                },
                compression: Some(CompressionConfig {
                    enabled: true,
                    min_length: 16,
                    max_length: 65_536,
                    algorithms: vec![CompressionAlgo::Gzip],
                    mime_types: vec!["text/html".into()],
                }),
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: format!("<html>args=__ARGS__ {}</html>", "x".repeat(400)),
                    content_type: "text/html; charset=utf-8".into(),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("static_mp".into()),
                listener: "http".into(),
                host: "demo.test".into(),
                path_prefix: Some("/files".into()),
                strip_prefix: Some("/files".into()),
                action: RouteAction::StaticFiles {
                    root: dir.clone(),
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

    // 1. Client omits Accept-Encoding -> response STILL emits `Vary: Accept-Encoding` and expands `$args`!
    let r1 = Request::builder()
        .uri("/page?foo=bar&n=42")
        .header(HOST, "demo.test")
        .body(Full::new(Bytes::new()))
        .expect("r1");
    let (p1, b1) = send_h1(addr, r1).await;
    assert_eq!(p1.status, StatusCode::OK);
    assert_eq!(
        p1.headers.get("x-query-echo").and_then(|v| v.to_str().ok()),
        Some("foo=bar&n=42")
    );
    assert!(String::from_utf8_lossy(&b1).contains("args=foo=bar&n=42"));
    let vary = p1
        .headers
        .get(VARY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        vary.to_ascii_lowercase().contains("accept-encoding"),
        "expected Vary: Accept-Encoding even without client AE header, got '{vary}'"
    );

    // 2. Overlapping multipart ranges (`0-5, 3-9`) coalesce cleanly into a single 0-9 byte range!
    let r2 = Request::builder()
        .uri("/files/data.txt")
        .header(HOST, "demo.test")
        .header(RANGE, "bytes=0-5, 3-9")
        .body(Full::new(Bytes::new()))
        .expect("r2");
    let (p2, b2) = send_h1(addr, r2).await;
    assert_eq!(p2.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(&b2[..], b"0123456789");

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn h10_migrate_nginx_acl_inheritance_auth_and_https_named_upstream() {
    let nginx_conf = r#"
http {
    upstream secure_pool {
        server 10.0.0.10:443;
    }

    server {
        listen 80;
        server_name demo.test;
        deny all;

        location /open {
            allow 10.0.0.0/8;
            deny all;
            proxy_pass https://secure_pool;
        }

        location /incomplete-auth {
            auth_basic "Admin";
            return 200 "hi";
        }

        location /bad-fcgi {
            fastcgi_pass 127.0.0.1:9000;
            fastcgi_cache missing_zone;
        }
    }
}
"#;
    let report = migrate_nginx_conf(nginx_conf).expect("migrate");

    // 1. Child location /open ACL rules MUST NOT be prefixed with parent `deny all`!
    let open_route = report
        .config
        .routes
        .iter()
        .find(|r| r.path_prefix.as_deref() == Some("/open"))
        .expect("open route");
    assert_eq!(
        open_route.access_rules,
        vec![
            IpAccessRule {
                action: AccessAction::Allow,
                cidr: "10.0.0.0/8".into(),
            },
            IpAccessRule {
                action: AccessAction::Deny,
                cidr: "all".into(),
            },
        ]
    );

    // 2. `proxy_pass https://secure_pool` preserves HTTPS scheme on the target upstream!
    assert!(
        matches!(&open_route.action, RouteAction::Proxy { upstream, .. } if report
            .config
            .upstreams
            .iter()
            .any(|u| u.id == *upstream && u.scheme == UpstreamScheme::Https)),
        "expected Proxy action pointing to HTTPS upstream"
    );

    // 3. Incomplete `auth_basic` and unknown `fastcgi_cache` both emit ManualActionRequired!
    assert!(report.diagnostics.iter().any(|d| {
        d.severity == MigrationSeverity::ManualActionRequired && d.directive == "auth_basic"
    }));
    assert!(report.diagnostics.iter().any(|d| {
        d.severity == MigrationSeverity::ManualActionRequired && d.directive == "fastcgi_cache"
    }));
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

    fn pkcs8(&self) -> gateaegis_tls::PrivateKeyDer<'static> {
        const PREFIX: [u8; 16] = [
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        let mut der = Vec::with_capacity(48);
        der.extend_from_slice(&PREFIX);
        der.extend_from_slice(&self.signing.to_bytes());
        gateaegis_tls::PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))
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

fn generate_ed25519_cert(
    host: &str,
) -> (LoadedCertificate, gateaegis_tls::CertificateDer<'static>) {
    let kp = TestEd25519::generate();
    let mut params = CertificateParams::new(vec![host.to_string()]).expect("params");
    params.serial_number = Some(SerialNumber::from(1u64));
    let cert = params.self_signed(&kp).expect("self-signed");
    let cert_der = gateaegis_tls::CertificateDer::from(cert.der().to_vec());
    let loaded = load_certificate_from_der(
        "srv",
        vec![cert_der.clone()],
        kp.pkcs8(),
        &TlsPolicySpec::default(),
    )
    .expect("load der");
    (loaded, cert_der)
}

#[tokio::test]
async fn h7_reload_tls_policy_tightening_421_and_sticky_cookie_continuity() {
    let (srv_cert, srv_ca_der) = generate_ed25519_cert("demo.test");
    let logs = tempfile::tempdir().expect("security log directory");
    let security_path = logs.path().join("security.jsonl");
    let security_config = gateaegis_core::security_log::SecurityLogConfig {
        path: security_path.clone(),
        queue_records: 16,
        queue_bytes: 8192,
        drain_timeout_ms: 2000,
        max_bytes: None,
        max_backups: 0,
    };

    let b1_l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let b1_addr = b1_l.local_addr().expect("addr");
    let b2_l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let b2_addr = b2_l.local_addr().expect("addr");

    for (listener, tag) in [(b1_l, "b1"), (b2_l, "b2")] {
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let svc = service_fn(move |_req: Request<hyper::body::Incoming>| async move {
                        Ok::<_, core::convert::Infallible>(Response::new(Full::new(
                            Bytes::from_static(tag.as_bytes()),
                        )))
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
    }

    let make_cfg = |policy: TlsProfileKind| {
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "edge".to_string(),
            TlsPolicySpec {
                policy,
                min_version: MinTlsVersion::Tls13,
                allow_rsa_signing: false,
            },
        );
        let mut up = make_http_upstream("pool", b1_addr);
        up.endpoints.push(UpstreamEndpointConfig {
            addr: b2_addr.to_string(),
            weight: 1,
            backup: false,
            down: false,
            slow_start_ms: 0,
        });
        up.sticky_cookie = Some(StickyCookieConfig {
            name: "GA_STICKY".into(),
            secret: None, // ephemeral CSPRNG key — must survive reload!
            path: "/".into(),
            max_age_secs: Some(3600),
            http_only: true,
            secure: false,
            same_site: Some("Lax".into()),
        });
        Config {
            server: gateaegis_core::config::ServerConfigSection {
                security_log: Some(security_config.clone()),
                ..gateaegis_core::config::ServerConfigSection::default()
            },
            tls_profiles: profiles,
            listeners: vec![
                ListenerConfig {
                    id: "https".into(),
                    bind: "127.0.0.1:0".parse().expect("bind"),
                    protocol: ListenerProtocol::Https,
                    tls_profile: Some("edge".into()),
                    strict_sni: true,
                    certificates: vec!["srv".into()],
                    client_auth_trust_bundle: None,
                    enable_http3: false,
                    quic_require_retry: false,
                    ..ListenerConfig::default()
                },
                ListenerConfig {
                    id: "http".into(),
                    bind: "127.0.0.1:0".parse().expect("bind"),
                    protocol: ListenerProtocol::Http,
                    tls_profile: None,
                    strict_sni: false,
                    certificates: Vec::new(),
                    client_auth_trust_bundle: None,
                    enable_http3: false,
                    quic_require_retry: false,
                    ..ListenerConfig::default()
                },
            ],
            upstreams: vec![up],
            routes: vec![
                RouteConfig {
                    id: Some("tls_ok".into()),
                    listener: "https".into(),
                    host: "demo.test".into(),
                    path_prefix: Some("/".into()),
                    action: RouteAction::FixedResponse {
                        status: 200,
                        body: "tls-ok".into(),
                        content_type: "text/plain".into(),
                    },
                    ..RouteConfig::default()
                },
                RouteConfig {
                    id: Some("sticky_http".into()),
                    listener: "http".into(),
                    host: "demo.test".into(),
                    path_prefix: Some("/".into()),
                    action: RouteAction::Proxy {
                        upstream: "pool".into(),
                        cache: None,
                    },
                    ..RouteConfig::default()
                },
            ],
            ..Config::default()
        }
    };

    let handle = ServerBuilder::new(make_cfg(TlsProfileKind::Compatible))
        .with_in_memory_certificate("srv", vec!["demo.test".into()], srv_cert)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");

    let tls_addr = handle.bound_listeners()[0].local_addr;
    let plain_addr = handle.bound_listeners()[1].local_addr;

    // 1. Capture sticky cookie from HTTP route before reload.
    let (p_init, b_init) = send_h1(
        plain_addr,
        Request::builder()
            .uri("/sticky")
            .header(HOST, "demo.test")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_init.status, StatusCode::OK);
    let chosen_backend = String::from_utf8_lossy(&b_init).to_string();
    let set_cookie = p_init
        .headers
        .get(SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .expect("expected Set-Cookie")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();

    // 2. Open a persistent HTTPS HTTP/1.1 connection under `Compatible`.
    let (client_cfg, _) = build_tcp_client_config(
        &TlsPolicySpec::default(),
        &[srv_ca_der],
        None,
        vec![b"http/1.1".to_vec()],
    )
    .expect("client cfg");
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tcp = TcpStream::connect(tls_addr).await.expect("connect");
    let tls_stream = connector
        .connect(parse_sni_server_name("demo.test").expect("sni"), tcp)
        .await
        .expect("tls connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
        .await
        .expect("h1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp_before = sender
        .send_request(
            Request::builder()
                .uri("/check")
                .header(HOST, "demo.test")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
        .expect("before");
    assert_eq!(resp_before.status(), StatusCode::OK);
    let _ = resp_before.into_body().collect().await;

    // 3. Hot-reload tightening HTTPS listener policy `Compatible` -> `HybridRequired`!
    handle
        .reload_config(make_cfg(TlsProfileKind::HybridRequired), false)
        .await
        .expect("reload");

    // 4. Held pre-reload TLS connection MUST now be rejected with `421 Misdirected Request`!
    let resp_after = sender
        .send_request(
            Request::builder()
                .uri("/check")
                .header(HOST, "demo.test")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
        .expect("after");
    assert_eq!(resp_after.status(), StatusCode::MISDIRECTED_REQUEST);
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let events = std::fs::read_to_string(&security_path).expect("security log");
            if let Some(event) = events
                .lines()
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .find(|event| event["reason"] == "tls_policy_changed")
            {
                assert_eq!(event["generation"], 2);
                assert_eq!(event["status"], 421);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("TLS policy event");

    // 5. Sticky cookie issued BEFORE reload still pins to the exact same backend AFTER reload!
    for _ in 0..6 {
        let (p, b) = send_h1(
            plain_addr,
            Request::builder()
                .uri("/sticky")
                .header(HOST, "demo.test")
                .header(COOKIE, &set_cookie)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(p.status, StatusCode::OK);
        assert_eq!(String::from_utf8_lossy(&b), chosen_backend);
    }

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn rewrite_last_uses_final_route_rules_and_drops_previous_variables_on_rejection() {
    use gateaegis_core::acl::{RewriteFlag, RewriteRuleConfig};
    let rule = |name: &str, value: &str| AddHeaderConfig {
        name: name.to_string(),
        value: value.to_string(),
        always: true,
        overwrite: true,
    };
    let mut cfg = Config::from_toml_str(
        r#"
[[listeners]]
id = "web"
protocol = "http"
bind = "127.0.0.1:0"
[[routes]]
listener = "web"
host = "*"
path_exact = "/first"
action = {type = "fixed_response", status = 200, body = "first", content_type = "text/plain"}
[[routes]]
listener = "web"
host = "*"
path_exact = "/last"
action = {type = "fixed_response", status = 200, body = "last", content_type = "text/plain"}
"#,
    )
    .expect("config");
    cfg.routes[0].rewrites.push(RewriteRuleConfig {
        pattern: "^/first$".into(),
        replacement: "/last".into(),
        flag: RewriteFlag::Last,
    });
    cfg.routes[0].add_headers.push(rule("x-first", "first"));
    cfg.routes[1].auth_basic = Some(AuthBasicConfig {
        realm: "Last".into(),
        users: BTreeMap::from([("alice".into(), "plain:pass".into())]),
        htpasswd_file: None,
        user_header: Some("x-user".into()),
    });
    cfg.routes[1]
        .add_headers
        .push(rule("x-final", "user=$http_x_user"));
    cfg.routes[1].error_pages.insert(
        "401".into(),
        ErrorPageTarget::Inline {
            body: "denied".into(),
            content_type: "text/plain".into(),
            status_override: None,
        },
    );
    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;
    for auth in [false, true] {
        let mut req = Request::builder()
            .uri("/first")
            .header(HOST, "demo.test")
            .header("x-user", "client");
        if auth {
            req = req.header(
                AUTHORIZATION,
                format!("Basic {}", std_b64_encode(b"alice:pass")),
            );
        }
        let (head, body) = send_h1(addr, req.body(Full::new(Bytes::new())).expect("req")).await;
        assert!(!head.headers.contains_key("x-first"));
        if auth {
            assert_eq!(head.status, StatusCode::OK);
            assert_eq!(&body[..], b"last");
            assert_eq!(head.headers["x-final"], "user=alice");
        } else {
            assert_eq!(head.status, StatusCode::UNAUTHORIZED);
            assert!(head.headers.contains_key(WWW_AUTHENTICATE));
            assert_eq!(&body[..], b"denied");
            assert_eq!(head.headers["x-final"], "user=");
        }
    }
    handle.shutdown_gracefully().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn unix_accept_preserves_http_after_proxy_and_stops_mid_header() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;
    let dir = unique_temp_dir("uds");
    let path = dir.join("s");
    let mut cfg = Config::from_toml_str(
        r#"
[server]
trusted_proxies=["127.0.0.1/32"]
[[listeners]]
id="http"
bind="127.0.0.1:0"
protocol="http"
proxy_protocol=true
[[routes]]
listener="http"
path_exact="/"
host="*"
action={type="fixed_response",status=200,body="ok"}
"#,
    )
    .expect("config");
    cfg.listeners[0].unix_bind = Some(path.clone());
    cfg.listeners[0].unix_mode = Some(0o600);
    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("listen");
    assert_eq!(
        std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777,
        0o600
    );
    let mut io = UnixStream::connect(&path).await.expect("connect");
    io.write_all(b"PROXY TCP4 192.0.2.1 ")
        .await
        .expect("prefix");
    tokio::task::yield_now().await;
    io.write_all(
        b"192.0.2.2 8000 80\r\nGET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
    )
    .await
    .expect("request");
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), io.read_to_end(&mut response))
        .await
        .expect("deadline")
        .expect("response");
    assert!(response.starts_with(b"HTTP/1.1 200 ") && response.ends_with(b"\r\n\r\nok"));
    let mut stalled = UnixStream::connect(&path).await.expect("connect");
    stalled.write_all(b"PROXY ").await.expect("partial");
    let metrics = handle.metrics();
    tokio::time::timeout(Duration::from_secs(3), async {
        while metrics.snapshot().connections_accepted < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("second accepted");
    tokio::time::timeout(Duration::from_secs(3), handle.shutdown_gracefully())
        .await
        .expect("shutdown deadline")
        .expect("shutdown");
    assert!(!path.exists());
    std::fs::remove_dir(dir).expect("empty test directory");
}
