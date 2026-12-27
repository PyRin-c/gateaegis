//! Edge auth, dynamic compression, content filters, and early hints integration tests:
//! 1. Edge auth: `auth_basic` (PBKDF2-SHA256 / SHA-256 + `htpasswd_file`), `auth_request`
//!    (external subrequest + `copy_headers` + `WWW-Authenticate` passthrough), `auth_jwt`
//!    (Pure-Rust HS256 / ES256 / `EdDSA` / RS256 + remote JWKS + alg-confusion rejection), and
//!    `secure_link` (HMAC-SHA256 expiring URL verification).
//! 2. Dynamic proxy/FastCGI compression (`zstd` via Pure-Rust `ruzstd`, `br`, `gzip`),
//!    `sub_filter` response body rewriting, and RFC 8297 `103 Early Hints` (declarative +
//!    upstream `103` capture).
//! 3. Static `autoindex` (HTML & JSON), custom MIME `types`, multipart `Range` (`206`), and
//!    static dynamic `zstd` compression.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ed25519_dalek::Signer as _;
use gateaegis_core::auth::{
    AuthBasicConfig, AuthJwtConfig, AuthRequestConfig, JwtAlgorithm, SecureLinkConfig,
    base64url_encode, compute_secure_link_signature, hmac_sha256, pbkdf2_hmac_sha256,
};
use gateaegis_core::compression::{
    CompressionAlgo, CompressionConfig, SubFilterConfig, SubFilterRule,
};
use gateaegis_core::config::{
    Config, ListenerConfig, ListenerProtocol, RouteAction, RouteConfig, ServerConfigSection,
    UpstreamConfig, UpstreamEndpointConfig,
};
use gateaegis_core::lb::{ConsistentHashKey, LbPolicyKind};
use gateaegis_core::proxy::{RetryPolicyConfig, UpstreamHttpVersion, UpstreamScheme};
use gateaegis_core::server::ServerBuilder;
use gateaegis_core::static_files::AutoIndexFormat;
use http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, ETAG, HOST, HeaderValue, LINK,
    RANGE, VARY, WWW_AUTHENTICATE,
};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use quantaegis_rustls::OsSecureRandom;
use rsa::traits::PublicKeyParts as _;
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "gateaegis-auth-comp-{label}-{}-{nanos}",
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
        connect_timeout_ms: 2_000,
        response_header_timeout_ms: 5_000,
        stream_idle_timeout_ms: 5_000,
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

#[tokio::test]
async fn auth_basic_auth_request_and_secure_link_end_to_end() {
    let dir = unique_temp_dir("auth-all");

    // Backend echoing received auth headers.
    let backend_l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let backend_addr = backend_l.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = backend_l.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let ru = req
                        .headers()
                        .get("x-remote-user")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("-");
                    let au = req
                        .headers()
                        .get("x-auth-user")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("-");
                    let ar = req
                        .headers()
                        .get("x-auth-role")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("-");
                    Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from(format!(
                        "remote={ru};auth_user={au};auth_role={ar}"
                    )))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // External auth_request server.
    let auth_l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let auth_addr = auth_l.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = auth_l.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    match req
                        .headers()
                        .get("x-session-token")
                        .and_then(|v| v.to_str().ok())
                    {
                        Some("valid-ops") => {
                            let mut r = Response::new(Full::new(Bytes::new()));
                            r.headers_mut()
                                .insert("x-auth-user", HeaderValue::from_static("bob"));
                            r.headers_mut()
                                .insert("x-auth-role", HeaderValue::from_static("ops"));
                            Ok::<_, hyper::Error>(r)
                        }
                        Some("banned") => {
                            let mut r = Response::new(Full::new(Bytes::new()));
                            *r.status_mut() = StatusCode::FORBIDDEN;
                            Ok(r)
                        }
                        _ => {
                            let mut r = Response::new(Full::new(Bytes::new()));
                            *r.status_mut() = StatusCode::UNAUTHORIZED;
                            r.headers_mut().insert(
                                WWW_AUTHENTICATE,
                                HeaderValue::from_static("Bearer realm=\"ext-sso\""),
                            );
                            Ok(r)
                        }
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // Build htpasswd file with PBKDF2-SHA256 entry for `alice:wonderland`.
    let salt = b"saltsaltsalt1234";
    let dk = pbkdf2_hmac_sha256(b"wonderland", salt, 1000);
    let htpasswd = dir.join("users.htpasswd");
    std::fs::write(
        &htpasswd,
        format!(
            "# comment\nalice:$pbkdf2-sha256$1000${}${}\n",
            std_b64_encode(salt),
            std_b64_encode(&dk)
        ),
    )
    .expect("write htpasswd");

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
        upstreams: vec![
            make_http_upstream("backend", backend_addr),
            make_http_upstream("ext_auth", auth_addr),
        ],
        routes: vec![
            RouteConfig {
                id: Some("basic_route".into()),
                listener: "http".into(),
                host: "auth.example".into(),
                path_prefix: Some("/basic".into()),
                auth_basic: Some(AuthBasicConfig {
                    realm: "Admin Zone".into(),
                    users: BTreeMap::new(),
                    htpasswd_file: Some(htpasswd),
                    user_header: Some("X-Remote-User".into()),
                }),
                action: RouteAction::Proxy {
                    upstream: "backend".into(),
                    cache: None,
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("ext_route".into()),
                listener: "http".into(),
                host: "auth.example".into(),
                path_prefix: Some("/ext".into()),
                auth_request: Some(AuthRequestConfig {
                    upstream: "ext_auth".into(),
                    uri: "/verify".into(),
                    method: "GET".into(),
                    copy_headers: vec!["X-Auth-User".into(), "X-Auth-Role".into()],
                }),
                action: RouteAction::Proxy {
                    upstream: "backend".into(),
                    cache: None,
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("signed_route".into()),
                listener: "http".into(),
                host: "auth.example".into(),
                path_prefix: Some("/dl/".into()),
                secure_link: Some(SecureLinkConfig {
                    secret: "dl-secret-key".into(),
                    ..SecureLinkConfig::default()
                }),
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "signed-download-ok".into(),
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

    // 1. Basic auth: unauthenticated -> 401 + WWW-Authenticate
    let (p, _) = send_h1(
        addr,
        Request::builder()
            .uri("/basic/home")
            .header(HOST, "auth.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p.status, StatusCode::UNAUTHORIZED);
    assert!(
        p.headers
            .get(WWW_AUTHENTICATE)
            .expect("www")
            .to_str()
            .expect("str")
            .contains("Basic realm=\"Admin Zone\"")
    );

    // Valid Basic auth + spoofed X-Remote-User -> 200, backend sees verified `alice`!
    let creds = format!("Basic {}", std_b64_encode(b"alice:wonderland"));
    let (p, b) = send_h1(
        addr,
        Request::builder()
            .uri("/basic/home")
            .header(HOST, "auth.example")
            .header(AUTHORIZATION, creds)
            .header("x-remote-user", "spoofed-root")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p.status, StatusCode::OK);
    assert_eq!(b.as_ref(), b"remote=alice;auth_user=-;auth_role=-");

    // 2. auth_request: 401 preserves WWW-Authenticate, 403 returns 403, 200 copies headers!
    let (p, _) = send_h1(
        addr,
        Request::builder()
            .uri("/ext/data")
            .header(HOST, "auth.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        p.headers.get(WWW_AUTHENTICATE).expect("www"),
        "Bearer realm=\"ext-sso\""
    );

    let (p, _) = send_h1(
        addr,
        Request::builder()
            .uri("/ext/data")
            .header(HOST, "auth.example")
            .header("x-session-token", "banned")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p.status, StatusCode::FORBIDDEN);

    let (p, b) = send_h1(
        addr,
        Request::builder()
            .uri("/ext/data")
            .header(HOST, "auth.example")
            .header("x-session-token", "valid-ops")
            .header("x-auth-user", "spoofed")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p.status, StatusCode::OK);
    assert_eq!(b.as_ref(), b"remote=-;auth_user=bob;auth_role=ops");

    // 3. secure_link: missing -> 403, expired -> 410, valid -> 200!
    let (p, _) = send_h1(
        addr,
        Request::builder()
            .uri("/dl/pkg.tar.zst")
            .header(HOST, "auth.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p.status, StatusCode::FORBIDDEN);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let exp_ok = now + 300;
    let sig_ok = compute_secure_link_signature(
        b"dl-secret-key",
        format!("{exp_ok}/dl/pkg.tar.zst").as_bytes(),
    );
    let (p, b) = send_h1(
        addr,
        Request::builder()
            .uri(format!("/dl/pkg.tar.zst?sig={sig_ok}&expires={exp_ok}"))
            .header(HOST, "auth.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p.status, StatusCode::OK);
    assert_eq!(b.as_ref(), b"signed-download-ok");

    let exp_old = 1_000_000u64;
    let sig_old = compute_secure_link_signature(
        b"dl-secret-key",
        format!("{exp_old}/dl/pkg.tar.zst").as_bytes(),
    );
    let (p, _) = send_h1(
        addr,
        Request::builder()
            .uri(format!("/dl/pkg.tar.zst?sig={sig_old}&expires={exp_old}"))
            .header(HOST, "auth.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p.status, StatusCode::GONE);

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn auth_jwt_hs256_es256_eddsa_rs256_and_remote_jwks_end_to_end() {
    // 1. Construct real HS256, ES256 (P-256), EdDSA (Ed25519), and RS256 (2048-bit RSA) keys!
    let hs_secret = b"super-strong-hmac-secret-32-bytes!!";

    let ed_signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let ed_verifying = ed_signing.verifying_key();

    let p256_sk = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).expect("p256 sk");
    let p256_point = p256_sk.verifying_key().to_sec1_point(false);
    let p256_x = p256_point.x().expect("x").as_slice();
    let p256_y = p256_point.y().expect("y").as_slice();

    // Generate a 2048-bit RSA key via Pure-Rust `rsa 0.10` + `OsSecureRandom`.
    let mut rng = OsSecureRandom;
    let rsa_priv = rsa::PrivateKey::new(&mut rng, 2048).expect("rsa 2048");
    let rsa_pub = rsa_priv.to_public_key();
    let rsa_mod_bytes = rsa_pub.n().to_be_bytes_trimmed_vartime();
    let rsa_exp_bytes = rsa_pub.e().to_be_bytes_trimmed_vartime();

    let jwks_doc = serde_json::json!({
        "keys": [
            {
                "kty": "oct",
                "kid": "k-hs",
                "alg": "HS256",
                "k": base64url_encode(hs_secret),
            },
            {
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "k-ed",
                "alg": "EdDSA",
                "x": base64url_encode(ed_verifying.as_bytes()),
            },
            {
                "kty": "EC",
                "crv": "P-256",
                "kid": "k-ec",
                "alg": "ES256",
                "x": base64url_encode(p256_x),
                "y": base64url_encode(p256_y),
            },
            {
                "kty": "RSA",
                "kid": "k-rsa",
                "alg": "RS256",
                "n": base64url_encode(&rsa_mod_bytes),
                "e": base64url_encode(&rsa_exp_bytes),
            }
        ]
    })
    .to_string();

    // Serve JWKS remotely over HTTP to test remote JWKS fetching + TTL caching!
    let jwks_l = TcpListener::bind("127.0.0.1:0").await.expect("bind jwks");
    let jwks_addr = jwks_l.local_addr().expect("jwks addr");
    let jwks_fetches = Arc::new(AtomicUsize::new(0));
    let jf = Arc::clone(&jwks_fetches);
    let jwks_body = jwks_doc.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = jwks_l.accept().await else {
                break;
            };
            let jf = Arc::clone(&jf);
            let jwks_body = jwks_body.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                    let jf = Arc::clone(&jf);
                    let body = jwks_body.clone();
                    async move {
                        jf.fetch_add(1, Ordering::SeqCst);
                        let mut r = Response::new(Full::new(Bytes::from(body)));
                        r.headers_mut()
                            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                        Ok::<_, hyper::Error>(r)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // Backend echoing forwarded JWT claims.
    let api_l = TcpListener::bind("127.0.0.1:0").await.expect("bind api");
    let api_addr = api_l.local_addr().expect("api addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = api_l.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let sub = req
                        .headers()
                        .get("x-jwt-sub")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("-");
                    let role = req
                        .headers()
                        .get("x-jwt-role")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("-");
                    Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from(format!(
                        "sub={sub};role={role}"
                    )))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let mut fwd = BTreeMap::new();
    fwd.insert("sub".into(), "X-Jwt-Sub".into());
    fwd.insert("role".into(), "X-Jwt-Role".into());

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
        upstreams: vec![
            make_http_upstream("api", api_addr),
            make_http_upstream("jwks_srv", jwks_addr),
        ],
        routes: vec![RouteConfig {
            id: Some("jwt_api".into()),
            listener: "http".into(),
            host: "jwt.example".into(),
            path_prefix: Some("/".into()),
            auth_jwt: Some(AuthJwtConfig {
                realm: "GateAegis API".into(),
                allowed_algorithms: vec![
                    JwtAlgorithm::HS256,
                    JwtAlgorithm::ES256,
                    JwtAlgorithm::EdDSA,
                    JwtAlgorithm::RS256,
                ],
                jwks_json: None,
                jwks_file: None,
                jwks_upstream: Some("jwks_srv".into()),
                jwks_path: Some("/.well-known/jwks.json".into()),
                jwks_cache_ttl_secs: 300,
                issuer: Some("https://idp.example".into()),
                audience: Some("gateaegis-api".into()),
                leeway_secs: 30,
                allow_no_exp: false,
                header_name: None,
                cookie_name: None,
                forward_claims: fwd,
            }),
            action: RouteAction::Proxy {
                upstream: "api".into(),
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

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let payload = serde_json::json!({
        "sub": "user-42",
        "role": "pqc-admin",
        "iss": "https://idp.example",
        "aud": ["gateaegis-api", "other"],
        "exp": now + 600,
    })
    .to_string();
    let payload_b64 = base64url_encode(payload.as_bytes());

    let make_jwt = |hdr_json: &str, signer: &dyn Fn(&[u8]) -> Vec<u8>| -> String {
        let h_b64 = base64url_encode(hdr_json.as_bytes());
        let input = format!("{h_b64}.{payload_b64}");
        let sig = signer(input.as_bytes());
        format!("{input}.{}", base64url_encode(&sig))
    };

    let tok_hs = make_jwt(r#"{"alg":"HS256","kid":"k-hs"}"#, &|m| {
        hmac_sha256(hs_secret, m).to_vec()
    });
    let tok_eddsa = make_jwt(r#"{"alg":"EdDSA","kid":"k-ed"}"#, &|m| {
        ed_signing.sign(m).to_bytes().to_vec()
    });
    let tok_es256 = make_jwt(r#"{"alg":"ES256","kid":"k-ec"}"#, &|m| {
        let s: p256::ecdsa::Signature = p256_sk.sign(m);
        s.to_bytes().to_vec()
    });
    let tok_rsa = make_jwt(r#"{"alg":"RS256","kid":"k-rsa"}"#, &|m| {
        rsa_priv.pkcs1v15_sign::<Sha256>(m).expect("rsa sign")
    });

    // All 4 algorithms MUST succeed & forward claims (and remote JWKS fetched only once via cache!).
    for (label, tok) in [
        ("HS256", tok_hs),
        ("EdDSA", tok_eddsa),
        ("ES256", tok_es256),
        ("RS256", tok_rsa),
    ] {
        let (p, b) = send_h1(
            addr,
            Request::builder()
                .uri("/v1/me")
                .header(HOST, "jwt.example")
                .header(AUTHORIZATION, format!("Bearer {tok}"))
                .header("x-jwt-sub", "spoofed")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(p.status, StatusCode::OK, "JWT {label} failed");
        assert_eq!(b.as_ref(), b"sub=user-42;role=pqc-admin");
    }
    assert_eq!(
        jwks_fetches.load(Ordering::SeqCst),
        1,
        "remote JWKS should be cached across requests"
    );

    // Negative: `alg: "none"` MUST be rejected with 401!
    let none_tok = format!("{}.{payload_b64}.", base64url_encode(br#"{"alg":"none"}"#));
    let (p_none, _) = send_h1(
        addr,
        Request::builder()
            .uri("/v1/me")
            .header(HOST, "jwt.example")
            .header(AUTHORIZATION, format!("Bearer {none_tok}"))
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_none.status, StatusCode::UNAUTHORIZED);

    // Negative: alg-confusion (HS256 signed with Ed25519 public key bytes targeting `k-ed`) -> 401!
    let confused_tok = make_jwt(r#"{"alg":"HS256","kid":"k-ed"}"#, &|m| {
        hmac_sha256(ed_verifying.as_bytes(), m).to_vec()
    });
    let (p_conf, _) = send_h1(
        addr,
        Request::builder()
            .uri("/v1/me")
            .header(HOST, "jwt.example")
            .header(AUTHORIZATION, format!("Bearer {confused_tok}"))
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_conf.status, StatusCode::UNAUTHORIZED);

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn dynamic_proxy_compression_zstd_br_gzip_sub_filter_and_early_hints() {
    // Raw TCP HTTP/1.1 origin that sends a genuine `103 Early Hints` informational response
    // followed by a `200 OK` HTML body with strong ETag!
    let origin_l = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin_addr = origin_l.local_addr().expect("origin addr");
    tokio::spawn(async move {
        let html_body = format!(
            "<html><head><title>OLD-TITLE</title></head><body>{}</body></html>",
            "GateAegis Pure-Rust PQC Proxy Content! ".repeat(40)
        );
        loop {
            let Ok((mut sock, _)) = origin_l.accept().await else {
                break;
            };
            let body_clone = html_body.clone();
            tokio::spawn(async move {
                let mut req_buf = [0u8; 4096];
                let _ = sock.read(&mut req_buf).await;
                let wire = format!(
                    "HTTP/1.1 103 Early Hints\r\nLink: </upstream-preload.js>; rel=preload; as=script\r\n\r\n\
                     HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nETag: \"orig-v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_clone.len(),
                    body_clone
                );
                let _ = sock.write_all(wire.as_bytes()).await;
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
        upstreams: vec![make_http_upstream("origin", origin_addr)],
        routes: vec![RouteConfig {
            id: Some("edge_html".into()),
            listener: "http".into(),
            host: "edge.example".into(),
            path_prefix: Some("/".into()),
            compression: Some(CompressionConfig {
                enabled: true,
                min_length: 64,
                max_length: 1024 * 1024,
                algorithms: vec![
                    CompressionAlgo::Zstd,
                    CompressionAlgo::Br,
                    CompressionAlgo::Gzip,
                ],
                mime_types: Vec::new(),
            }),
            sub_filter: SubFilterConfig {
                rules: vec![SubFilterRule {
                    pattern: "old-title".into(),
                    replacement: "$host-NEW-TITLE".into(),
                    case_insensitive: true,
                    once: true,
                }],
                types: vec!["text/html".into()],
                max_body_bytes: 1024 * 1024,
            },
            early_hints: vec!["</app.css>; rel=preload; as=style".into()],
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

    // 1. Dynamic proxy `zstd` compression (Pure-Rust `ruzstd`) + `sub_filter` + `103 Early Hints`!
    let (p_zst, b_zst) = send_h1(
        addr,
        Request::builder()
            .uri("/page")
            .header(HOST, "edge.example")
            .header(ACCEPT_ENCODING, "zstd, br, gzip")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_zst.status, StatusCode::OK);
    assert_eq!(p_zst.headers.get(CONTENT_ENCODING).expect("ce"), "zstd");
    assert!(p_zst.headers.get(VARY).is_some());
    // Both upstream 103 Early Hints Link AND route-configured Early Hints Link are present!
    let links: Vec<&str> = p_zst
        .headers
        .get_all(LINK)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert!(
        links.contains(&"</upstream-preload.js>; rel=preload; as=script"),
        "missing upstream 103 Link: {links:?}"
    );
    assert!(
        links.contains(&"</app.css>; rel=preload; as=style"),
        "missing route early_hints Link: {links:?}"
    );

    let mut dec = ruzstd::decoding::StreamingDecoder::new(b_zst.as_ref()).expect("zstd dec");
    let mut plain = String::new();
    dec.read_to_string(&mut plain).expect("read zstd");
    assert!(plain.contains("<title>edge.example-NEW-TITLE</title>"));
    assert!(!plain.contains("OLD-TITLE"));

    // 2. Dynamic proxy `br` compression.
    let (p_br, b_br) = send_h1(
        addr,
        Request::builder()
            .uri("/page")
            .header(HOST, "edge.example")
            .header(ACCEPT_ENCODING, "br")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_br.headers.get(CONTENT_ENCODING).expect("ce"), "br");
    let mut br_plain = String::new();
    brotli::Decompressor::new(b_br.as_ref(), 4096)
        .read_to_string(&mut br_plain)
        .expect("br dec");
    assert!(br_plain.contains("edge.example-NEW-TITLE"));

    // 3. Dynamic proxy `gzip` compression.
    let (p_gz, b_gz) = send_h1(
        addr,
        Request::builder()
            .uri("/page")
            .header(HOST, "edge.example")
            .header(ACCEPT_ENCODING, "gzip")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_gz.headers.get(CONTENT_ENCODING).expect("ce"), "gzip");
    let mut gz_plain = String::new();
    flate2::read::GzDecoder::new(b_gz.as_ref())
        .read_to_string(&mut gz_plain)
        .expect("gz dec");
    assert!(gz_plain.contains("edge.example-NEW-TITLE"));

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn static_autoindex_custom_mime_multipart_range_and_zstd() {
    let dir = unique_temp_dir("static-content-it");
    let www = dir.join("www");
    std::fs::create_dir_all(www.join("subdir")).expect("mkdir");
    std::fs::write(www.join("data.txt"), b"0123456789abcdefghij").expect("write data");
    std::fs::write(www.join("notes.customext"), b"custom-mime-payload").expect("write custom");
    std::fs::write(www.join(".hidden"), b"secret-dotfile").expect("write hidden");
    let big_content = "Static Zstd Pure-Rust Compression Line\n".repeat(40);
    std::fs::write(www.join("big.txt"), big_content.as_bytes()).expect("write big");

    let mut global_mimes = BTreeMap::new();
    global_mimes.insert("customext".into(), "application/x-gateaegis-custom".into());

    let cfg = Config {
        server: ServerConfigSection {
            mime_types: global_mimes,
            ..ServerConfigSection::default()
        },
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
        routes: vec![
            RouteConfig {
                id: Some("static_html".into()),
                listener: "http".into(),
                host: "html.example".into(),
                path_prefix: Some("/".into()),
                action: RouteAction::StaticFiles {
                    root: www.clone(),
                    index: "index.html".into(),
                    precompressed: false,
                    dynamic_compression: true,
                    autoindex: AutoIndexFormat::Html,
                    mime_types: BTreeMap::new(),
                    default_type: None,
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("static_json".into()),
                listener: "http".into(),
                host: "json.example".into(),
                path_prefix: Some("/".into()),
                action: RouteAction::StaticFiles {
                    root: www,
                    index: "index.html".into(),
                    precompressed: false,
                    dynamic_compression: false,
                    autoindex: AutoIndexFormat::Json,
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

    // 1. HTML autoindex lists `subdir/` and `data.txt`, omits `.hidden`!
    let (p_html, b_html) = send_h1(
        addr,
        Request::builder()
            .uri("/")
            .header(HOST, "html.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_html.status, StatusCode::OK);
    let html = core::str::from_utf8(&b_html).expect("utf8");
    assert!(html.contains("subdir/"));
    assert!(html.contains("data.txt"));
    assert!(!html.contains(".hidden"));

    // 2. JSON autoindex returns structured array!
    let (p_json, b_json) = send_h1(
        addr,
        Request::builder()
            .uri("/")
            .header(HOST, "json.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_json.status, StatusCode::OK);
    assert_eq!(
        p_json.headers.get(CONTENT_TYPE).expect("ct"),
        "application/json; charset=utf-8"
    );
    let arr: Vec<serde_json::Value> = serde_json::from_slice(&b_json).expect("json");
    assert!(
        arr.iter()
            .any(|v| v["name"] == "subdir" && v["type"] == "directory")
    );
    assert!(
        arr.iter()
            .any(|v| v["name"] == "data.txt" && v["type"] == "file")
    );
    assert!(!arr.iter().any(|v| v["name"] == ".hidden"));

    // 3. Custom MIME type resolution!
    let (p_mime, _) = send_h1(
        addr,
        Request::builder()
            .uri("/notes.customext")
            .header(HOST, "html.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_mime.status, StatusCode::OK);
    assert_eq!(
        p_mime.headers.get(CONTENT_TYPE).expect("ct"),
        "application/x-gateaegis-custom"
    );

    // 4. Multipart `Range: bytes=0-3, 10-13` -> 206 `multipart/byteranges`!
    let (p_mr, b_mr) = send_h1(
        addr,
        Request::builder()
            .uri("/data.txt")
            .header(HOST, "html.example")
            .header(RANGE, "bytes=0-3, 10-13")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_mr.status, StatusCode::PARTIAL_CONTENT);
    assert!(
        p_mr.headers
            .get(CONTENT_TYPE)
            .expect("ct")
            .to_str()
            .expect("str")
            .starts_with("multipart/byteranges; boundary=")
    );
    let mr_str = core::str::from_utf8(&b_mr).expect("utf8");
    assert!(mr_str.contains("Content-Range: bytes 0-3/20\r\n\r\n0123\r\n"));
    assert!(mr_str.contains("Content-Range: bytes 10-13/20\r\n\r\nabcd\r\n"));

    // 5. Static dynamic `zstd` compression via Pure-Rust `ruzstd`!
    let (p_sz, b_sz) = send_h1(
        addr,
        Request::builder()
            .uri("/big.txt")
            .header(HOST, "html.example")
            .header(ACCEPT_ENCODING, "zstd")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(p_sz.status, StatusCode::OK);
    assert_eq!(p_sz.headers.get(CONTENT_ENCODING).expect("ce"), "zstd");
    assert!(p_sz.headers.get(ETAG).is_some());
    let mut zdec = ruzstd::decoding::StreamingDecoder::new(b_sz.as_ref()).expect("zdec");
    let mut zout = String::new();
    zdec.read_to_string(&mut zout).expect("zread");
    assert_eq!(zout, big_content);

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&dir);
}
