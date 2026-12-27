//! Core security and routing end-to-end integration tests:
//! - HTTP/2 Connection Coalescing (`421 Misdirected Request`) across distinct TLS certificates
//! - Path traversal & ambiguous encoding rejection (`400 Bad Request`)
//! - Streamed body enforcement (`BodyError::BodyTooLarge` without `Content-Length`)
//! - Plaintext HTTP -> HTTPS `308` redirect
//! - External `Sec-GateAegis-*` / `X-Forwarded-*` anti-spoofing + verified PQC header propagation
//! - Dedicated Crypto Handshake Pool (`handshake_pool_threads = 2`) + Prometheus metrics
//! - Full Pingora-style `ProxyHandler` lifecycle (`new_ctx`, `early_request_filter`, `handle_request`,
//!   `response_filter`, `logging`)

#![allow(clippy::expect_used, clippy::too_many_lines)]

use core::sync::atomic::{AtomicU64, Ordering};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ed25519_dalek::Signer as _;
use gateaegis_core::body::{BodyError, GateBody, RequestBody};
use gateaegis_core::config::{
    Config, LimitsConfig, ListenerConfig, ListenerProtocol, RouteAction, RouteConfig,
};
use gateaegis_core::handler::{BoxFuture, ConnectionInfo, ProxyHandler, RequestMeta};
use gateaegis_core::http_sec::{HDR_PQC_KX, HDR_TLS_KX, HDR_TLS_VERSION};
use gateaegis_core::server::ServerBuilder;
use gateaegis_tls::{TlsPolicySpec, load_certificate_from_der};
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use quantaegis_rustls::{OsSecureRandom, TlsPolicy, client_config_with_roots};
use rcgen::{
    CertificateParams, PKCS_ED25519, PublicKeyData, SerialNumber, SignatureAlgorithm,
    SigningKey as RcgenSigningKey,
};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::net::TcpStream;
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

fn self_signed_cert(host: &str, serial: u64) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = TestEd25519::generate();
    let mut params = CertificateParams::new(vec![host.to_string()]).expect("params");
    params.serial_number = Some(SerialNumber::from(serial));
    let cert = params.self_signed(&key).expect("cert");
    (cert.der().clone(), key.pkcs8())
}

struct LifecycleCtx {
    tag: &'static str,
}

struct InspectingHandler {
    logged_requests: Arc<AtomicU64>,
}

impl ProxyHandler for InspectingHandler {
    type Ctx = LifecycleCtx;

    fn new_ctx(&self) -> Self::Ctx {
        LifecycleCtx { tag: "unfiltered" }
    }

    fn early_request_filter<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        ctx: &'a mut Self::Ctx,
        _req: &'a mut Request<RequestBody>,
    ) -> BoxFuture<'a, Option<Response<GateBody>>> {
        Box::pin(async move {
            ctx.tag = "filtered";
            if meta.normalized_path == "/blocked" {
                let mut resp = Response::new(GateBody::full(Bytes::from_static(b"forbidden")));
                *resp.status_mut() = StatusCode::FORBIDDEN;
                return Some(resp);
            }
            None
        })
    }

    fn handle_request<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        ctx: &'a mut Self::Ctx,
        req: Request<RequestBody>,
    ) -> BoxFuture<'a, Response<GateBody>> {
        Box::pin(async move {
            let pqc = req
                .headers()
                .get(&HDR_PQC_KX)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("missing")
                .to_string();
            let kx = req
                .headers()
                .get(&HDR_TLS_KX)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("missing")
                .to_string();
            let tls_ver = req
                .headers()
                .get(&HDR_TLS_VERSION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("missing")
                .to_string();
            let xff_present = req.headers().contains_key("x-forwarded-for");
            let uri_path = req.uri().path().to_string();

            let body_bytes = match req.into_body().collect_bytes().await {
                Ok(b) => b,
                Err(BodyError::BodyTooLarge { .. }) => {
                    let mut resp = Response::new(GateBody::full(Bytes::from_static(b"stream-413")));
                    *resp.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                    return resp;
                }
                Err(_) => {
                    let mut resp = Response::new(GateBody::full(Bytes::from_static(b"stream-err")));
                    *resp.status_mut() = StatusCode::BAD_REQUEST;
                    return resp;
                }
            };

            let summary = format!(
                "route={}|path={}|uri_path={uri_path}|pqc={pqc}|kx={kx}|ver={tls_ver}|xff={xff_present}|ctx={}|body_len={}",
                meta.matched_route_id.as_deref().unwrap_or("none"),
                meta.forwarded_path,
                ctx.tag,
                body_bytes.len()
            );
            let mut resp = Response::new(GateBody::full(Bytes::from(summary)));
            *resp.status_mut() = StatusCode::OK;
            resp
        })
    }

    fn response_filter<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        ctx: &'a mut Self::Ctx,
        resp: &'a mut Response<GateBody>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            resp.headers_mut()
                .insert("x-lifecycle-ctx", HeaderValue::from_static(ctx.tag));
        })
    }

    fn logging<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a Self::Ctx,
        _status: StatusCode,
        _elapsed: Duration,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.logged_requests.fetch_add(1, Ordering::Relaxed);
        })
    }
}

#[tokio::test]
async fn core_security_routing_coalescing_handshake_pool_and_metrics() {
    let policy_spec = TlsPolicySpec::default();
    let (alpha_cert, alpha_key) = self_signed_cert("alpha.example", 21);
    let (beta_cert, beta_key) = self_signed_cert("beta.example", 22);

    let loaded_alpha =
        load_certificate_from_der("alpha", vec![alpha_cert.clone()], alpha_key, &policy_spec)
            .expect("alpha");
    let loaded_beta =
        load_certificate_from_der("beta", vec![beta_cert.clone()], beta_key, &policy_spec)
            .expect("beta");

    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("edge".to_string(), policy_spec);

    let config = Config {
        limits: LimitsConfig {
            handshake_pool_threads: 2,
            max_body_bytes: 16,
            ..LimitsConfig::default()
        },
        tls_profiles,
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
                id: Some("http_redirect".to_string()),
                listener: "http".to_string(),
                host: "alpha.example".to_string(),
                path_exact: None,
                path_prefix: Some("/".to_string()),
                path_suffix: None,
                strip_prefix: None,
                propagate_pqc_headers: false,
                rate_limit: None,
                action: RouteAction::RedirectHttps { status: 308 },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("api_route".to_string()),
                listener: "https".to_string(),
                host: "alpha.example".to_string(),
                path_exact: None,
                path_prefix: Some("/api/".to_string()),
                path_suffix: None,
                strip_prefix: Some("/api".to_string()),
                propagate_pqc_headers: true,
                rate_limit: None,
                action: RouteAction::Default,
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("catchall_prefix".to_string()),
                listener: "https".to_string(),
                host: "alpha.example".to_string(),
                path_exact: None,
                path_prefix: Some("/".to_string()),
                path_suffix: None,
                strip_prefix: None,
                propagate_pqc_headers: false,
                rate_limit: None,
                action: RouteAction::Default,
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("php_suffix".to_string()),
                listener: "https".to_string(),
                host: "alpha.example".to_string(),
                path_exact: None,
                path_prefix: None,
                path_suffix: Some(".php".to_string()),
                strip_prefix: None,
                propagate_pqc_headers: false,
                rate_limit: None,
                action: RouteAction::Default,
                ..RouteConfig::default()
            },
        ],
        ..Config::default()
    };

    let logged_requests = Arc::new(AtomicU64::new(0));
    let server = ServerBuilder::new(config)
        .with_handler(InspectingHandler {
            logged_requests: Arc::clone(&logged_requests),
        })
        .with_in_memory_certificate("alpha", vec!["alpha.example".to_string()], loaded_alpha)
        .with_in_memory_certificate("beta", vec!["beta.example".to_string()], loaded_beta)
        .build()
        .expect("build");

    let handle = server.start().await.expect("start");
    let plain_addr = handle.bound_listeners()[0].local_addr;
    let tls_addr = handle.bound_listeners()[1].local_addr;

    // 1. Plaintext HTTP listener redirects cleanly to HTTPS with 308.
    let tcp = TcpStream::connect(plain_addr).await.expect("http tcp");
    let (mut h1_sender, h1_conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("h1 handshake");
    tokio::spawn(async move {
        let _ = h1_conn.await;
    });
    let redir_req = Request::builder()
        .uri("/docs?v=1")
        .header("host", "alpha.example")
        .body(Empty::<Bytes>::new())
        .expect("req");
    let redir_resp = h1_sender.send_request(redir_req).await.expect("redir resp");
    assert_eq!(redir_resp.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        redir_resp.headers().get("location").expect("loc"),
        "https://alpha.example/docs?v=1"
    );

    // Prepare HTTP/2 TLS 1.3 client trusting both alpha and beta certs.
    let mut roots = RootCertStore::empty();
    roots.add(alpha_cert).expect("alpha root");
    roots.add(beta_cert).expect("beta root");
    let mut h2_cfg = client_config_with_roots(&TlsPolicy::compatible(), roots).expect("cfg");
    h2_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(h2_cfg));

    let tcp = TcpStream::connect(tls_addr).await.expect("https tcp");
    let tls = connector
        .connect(ServerName::try_from("alpha.example").expect("sni"), tcp)
        .await
        .expect("tls connect via handshake pool");
    let (mut h2_sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // 2. HTTP/2 Connection Coalescing to beta.example on alpha.example TLS conn -> 421!
    let coalesced_req = Request::builder()
        .uri("https://beta.example/api/secret")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let coalesced_resp = h2_sender
        .send_request(coalesced_req)
        .await
        .expect("421 resp");
    assert_eq!(coalesced_resp.status(), StatusCode::MISDIRECTED_REQUEST);

    // 3. Traversal / ambiguous path -> 400 Bad Request.
    let bad_path_req = Request::builder()
        .uri("https://alpha.example/api/%2e%2e/etc/passwd")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let bad_path_resp = h2_sender
        .send_request(bad_path_req)
        .await
        .expect("400 resp");
    assert_eq!(bad_path_resp.status(), StatusCode::BAD_REQUEST);

    // 4. Spoofed Sec-GateAegis-* & X-Forwarded-For stripped; verified PQC headers injected;
    //    strip_prefix applied; ProxyHandler lifecycle executed.
    let api_req = Request::builder()
        .uri("https://alpha.example/api/v1/items")
        .header("x-forwarded-for", "1.2.3.4")
        .header("sec-gateaegis-pqc-kx", "false")
        .body(Full::new(Bytes::from_static(b"hello")))
        .expect("req");
    let api_resp = h2_sender.send_request(api_req).await.expect("api resp");
    assert_eq!(api_resp.status(), StatusCode::OK);
    assert_eq!(
        api_resp.headers().get("x-lifecycle-ctx").expect("ctx hdr"),
        "filtered"
    );
    let body = String::from_utf8(
        api_resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    assert!(body.contains("route=api_route"), "body={body}");
    assert!(body.contains("path=/v1/items"), "body={body}");
    assert!(body.contains("pqc=true"), "body={body}");
    assert!(body.contains("kx=X25519MLKEM768"), "body={body}");
    assert!(body.contains("ver=TLSv1.3"), "body={body}");
    assert!(body.contains("xff=false"), "body={body}");
    assert!(body.contains("ctx=filtered"), "body={body}");
    assert!(body.contains("body_len=5"), "body={body}");

    // 5. Early filter short-circuiting works on both plain `/blocked` and percent-encoded
    //    `/%62locked` (canonicalized before ACL/routing), and `.php` suffix beats `/` prefix
    //    even when percent-encoded as `/index.%70hp`.
    let blocked_req = Request::builder()
        .uri("https://alpha.example/%62locked")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let blocked_resp = h2_sender.send_request(blocked_req).await.expect("403 resp");
    assert_eq!(blocked_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        blocked_resp.headers().get("x-lifecycle-ctx").expect("ctx"),
        "filtered"
    );

    let php_req = Request::builder()
        .uri("https://alpha.example/index.%70hp")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let php_resp = h2_sender.send_request(php_req).await.expect("php resp");
    assert_eq!(php_resp.status(), StatusCode::OK);
    let php_body = String::from_utf8(
        php_resp
            .into_body()
            .collect()
            .await
            .expect("php body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    assert!(php_body.contains("route=php_suffix"), "php_body={php_body}");
    assert!(
        php_body.contains("uri_path=/index.php"),
        "php_body={php_body}"
    );

    // 6. Streamed HTTP/2 body without Content-Length exceeding max_body_bytes (16) -> 413!
    let big_stream_req = Request::builder()
        .method("POST")
        .uri("https://alpha.example/api/upload")
        .body(Full::new(Bytes::from_static(
            b"this payload definitely exceeds sixteen bytes",
        )))
        .expect("req");
    let big_stream_resp = h2_sender
        .send_request(big_stream_req)
        .await
        .expect("413 stream resp");
    assert_eq!(big_stream_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 7. Verify Prometheus metrics & logging hook invocations.
    let snap = handle.metrics().snapshot();
    assert_eq!(snap.handshakes_succeeded, 1);
    assert_eq!(snap.tls13_connections, 1);
    assert_eq!(snap.pqc_kx_connections, 1);
    assert_eq!(snap.responses_421, 1);
    assert_eq!(snap.responses_400, 1);
    assert_eq!(snap.responses_413, 1);
    assert!(logged_requests.load(Ordering::Relaxed) >= 2);
    let prom = handle.metrics().render_prometheus();
    assert!(prom.contains("gateaegis_tls_kx_class_total{class=\"pqc\"} 1"));
    assert!(prom.contains("# TYPE gateaegis_http_rejections_total counter"));
    assert!(prom.contains("gateaegis_http_rejections_total{status=\"421\"} 1"));

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn handshake_pool_drop_in_async_context_and_stalled_timeout_recovery() {
    let policy_spec = TlsPolicySpec::default();
    let (alpha_cert, alpha_key) = self_signed_cert("alpha.example", 31);
    let (beta_cert, beta_key) = self_signed_cert("beta.example", 32);

    // 1. Regression for C-1: dropping `Server` (never started) with `handshake_pool_threads = 2`
    //    inside an active Tokio runtime must NOT panic.
    {
        let mut tls_profiles = BTreeMap::new();
        tls_profiles.insert("edge".to_string(), policy_spec.clone());
        let cfg = Config {
            limits: LimitsConfig {
                handshake_pool_threads: 2,
                ..LimitsConfig::default()
            },
            tls_profiles,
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
            ..Config::default()
        };
        let server = ServerBuilder::new(cfg).build().expect("build");
        drop(server);
    }

    // 2. Regression for C-2 & H-2:
    //    - `max_handshakes = 1`, `handshake_pool_threads = 2`, short `tls_handshake_timeout_ms`
    //    - `strict_sni = false` listener must STILL reject cross-host HTTP/2 coalescing (`421`).
    let loaded_alpha =
        load_certificate_from_der("alpha", vec![alpha_cert.clone()], alpha_key, &policy_spec)
            .expect("alpha");
    let loaded_beta =
        load_certificate_from_der("beta", vec![beta_cert.clone()], beta_key, &policy_spec)
            .expect("beta");
    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("edge".to_string(), policy_spec);

    let cfg = Config {
        limits: LimitsConfig {
            handshake_pool_threads: 2,
            max_handshakes: 1,
            tls_handshake_timeout_ms: 150,
            ..LimitsConfig::default()
        },
        tls_profiles,
        listeners: vec![ListenerConfig {
            id: "https-non-strict".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("edge".to_string()),
            strict_sni: false,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: false,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        ..Config::default()
    };

    let server = ServerBuilder::new(cfg)
        .with_in_memory_certificate("alpha", vec!["alpha.example".to_string()], loaded_alpha)
        .with_in_memory_certificate("beta", vec!["beta.example".to_string()], loaded_beta)
        .build()
        .expect("build");
    let handle = server.start().await.expect("start");
    let tls_addr = handle.bound_listeners()[0].local_addr;

    // Open a stalled raw TCP connection that sends no ClientHello, wait past handshake timeout,
    // and keep the client handle alive to verify the server aborted the offloaded handshake task
    // and released the single `max_handshakes` permit.
    let _stalled = TcpStream::connect(tls_addr).await.expect("stalled connect");
    tokio::time::sleep(Duration::from_millis(260)).await;

    let mut roots = RootCertStore::empty();
    roots.add(alpha_cert).expect("alpha root");
    roots.add(beta_cert).expect("beta root");
    let mut h2_cfg = client_config_with_roots(&TlsPolicy::compatible(), roots).expect("cfg");
    h2_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(h2_cfg));

    let tcp = TcpStream::connect(tls_addr).await.expect("real tcp");
    let tls = connector
        .connect(ServerName::try_from("alpha.example").expect("sni"), tcp)
        .await
        .expect("subsequent TLS handshake must succeed after stalled task abort");
    let (mut h2_sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // Under `strict_sni = false`, coalescing to an unregistered host (`evil.example`) or distinct
    // cert host (`beta.example`) MUST still fail closed with 421.
    let evil_req = Request::builder()
        .uri("https://evil.example/")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let evil_resp = h2_sender.send_request(evil_req).await.expect("421 evil");
    assert_eq!(evil_resp.status(), StatusCode::MISDIRECTED_REQUEST);

    let beta_req = Request::builder()
        .uri("https://beta.example/")
        .body(Full::new(Bytes::new()))
        .expect("req");
    let beta_resp = h2_sender.send_request(beta_req).await.expect("421 beta");
    assert_eq!(beta_resp.status(), StatusCode::MISDIRECTED_REQUEST);

    assert!(handle.metrics().snapshot().handshakes_timed_out >= 1);

    // Regression for C-1: dropping `ServerHandle` directly inside `#[tokio::test]` without calling
    // `shutdown_gracefully()` must also never panic.
    drop(handle);
}
