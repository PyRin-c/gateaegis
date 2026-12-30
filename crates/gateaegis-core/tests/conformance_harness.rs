//! Strict functional compatibility & security conformance test harness:
//! 1. HTTP/1.1 Request Smuggling & Desync raw-wire corpus (CL.TE, TE.CL, CL.CL, obfuscated TE,
//!    missing/duplicate Host, traversal/null-byte/backslash paths, oversized bodies, untrusted
//!    proxy header spoofing)
//! 2. HTTP/2 RFC 9113 conformance & resilience (32-stream multiplexing, `:authority`/Host mismatch,
//!    SNI/`:authority` `421`, Rapid Reset burst recovery, graceful `GOAWAY` drain)
//! 3. Cross-protocol parity (identical semantics over HTTP/1.1, HTTP/2, and Pure-Rust PQC HTTP/3)
//! 4. End-to-end Nginx migration execution (`nginx.conf` -> `migrate_nginx_conf` -> live GateAegis
//!    server serving static files, cached reverse proxy, and HTTP->HTTPS redirect)
//! 5. Concurrent zero-downtime hot-reload stress (zero failed requests across concurrent reloads)

#![allow(clippy::expect_used, clippy::too_many_lines)]

use core::sync::atomic::{AtomicUsize, Ordering};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Buf, Bytes};
use ed25519_dalek::Signer as _;
use gateaegis_core::body::{GateBody, RequestBody};
use gateaegis_core::config::{
    Config, LimitsConfig, ListenerConfig, ListenerProtocol, RouteAction, RouteConfig,
};
use gateaegis_core::handler::{ConnectionInfo, ProxyHandler, RequestMeta};
use gateaegis_core::migrate_nginx::migrate_nginx_conf;
use gateaegis_core::server::ServerBuilder;
use gateaegis_tls::{
    MinTlsVersion, TlsPolicySpec, TlsProfileKind, build_quic_client_config,
    build_quic_endpoint_config, build_tcp_client_config, load_certificate_from_der,
    parse_sni_server_name,
};
use http::{HeaderValue, Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use quantaegis_rustls::OsSecureRandom;
use rcgen::{
    CertificateParams, PKCS_ED25519, PublicKeyData, SerialNumber, SignatureAlgorithm,
    SigningKey as RcgenSigningKey,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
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

struct InspectHandler;

impl ProxyHandler for InspectHandler {
    type Ctx = ();

    fn new_ctx(&self) -> Self::Ctx {}

    fn handle_request<'a>(
        &'a self,
        conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        req: Request<RequestBody>,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = Response<GateBody>> + Send + 'a>>
    {
        Box::pin(async move {
            let xff = req
                .headers()
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("none")
                .to_string();
            let pqc = req
                .headers()
                .get("sec-gateaegis-pqc-kx")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("none")
                .to_string();
            let extra_spoofed = req
                .headers()
                .keys()
                .filter(|k| {
                    let s = k.as_str();
                    s.contains("gateaegis") || s.contains("forwarded") || s.contains("real")
                })
                .map(http::HeaderName::as_str)
                .collect::<Vec<_>>()
                .join(",");
            let tls_kx = conn.tls.as_ref().is_some_and(|t| t.is_post_quantum_kx);

            if meta.forwarded_path == "/slow" {
                tokio::time::sleep(Duration::from_millis(80)).await;
            }

            let Ok(body) = req.into_body().collect_bytes().await else {
                let mut r = Response::new(GateBody::full(Bytes::from_static(b"too large")));
                *r.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                return r;
            };

            let out = format!(
                "path={};xff={xff};pqc={pqc};tls_pqc={tls_kx};len={};hdrs={extra_spoofed}",
                meta.forwarded_path,
                body.len()
            );
            Response::new(GateBody::full(Bytes::from(out)))
        })
    }
}

async fn send_raw_http1_status(addr: SocketAddr, raw_wire: &[u8]) -> Option<u16> {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut tcp = TcpStream::connect(addr).await.expect("tcp");
    tcp.write_all(raw_wire).await.expect("write probe");
    // Do not race Hyper's default half-close handling. A reset or clean
    // close is allowed for bad framing, not a timeout or a malformed reply.
    let mut reader = BufReader::new(tcp);
    let mut line = String::new();
    let response = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
        .await
        .expect("raw HTTP/1.1 probe must not hang/timeout");
    if response
        .as_ref()
        .is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
        && line.is_empty()
    {
        return None;
    }
    if response.expect("read status") == 0 {
        return None;
    }
    assert!(
        line.starts_with("HTTP/1.") && line.ends_with("\r\n"),
        "invalid status line {line:?}"
    );
    Some(
        line.split_whitespace()
            .nth(1)
            .expect("status")
            .parse()
            .expect("numeric status"),
    )
}

/// 1. Raw-wire HTTP/1.1 Request Smuggling, Desync, Path Traversal & Header Spoofing Corpus.
#[tokio::test]
async fn http1_request_smuggling_and_desync_conformance_corpus() {
    let cfg = Config {
        limits: LimitsConfig {
            max_body_bytes: 64,
            ..LimitsConfig::default()
        },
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
            id: Some("inspect".to_string()),
            listener: "http".to_string(),
            host: "sec.example".to_string(),
            path_exact: None,
            path_prefix: Some("/".to_string()),
            path_suffix: None,
            strip_prefix: None,
            propagate_pqc_headers: false,
            rate_limit: None,
            action: RouteAction::Default,
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .with_handler(InspectHandler)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // A closed listener must never count as successful rejection.
    assert_eq!(
        send_raw_http1_status(addr, b"GET / HTTP/1.1\r\nHost: sec.example\r\n\r\n").await,
        Some(200)
    );
    // Every single smuggling / desync / traversal vector MUST be rejected with 400 (or closed)!
    let must_reject_400: &[(&str, &[u8])] = &[
        (
            "CL.TE simultaneous headers",
            b"POST / HTTP/1.1\r\nHost: sec.example\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "TE.CL simultaneous headers",
            b"POST / HTTP/1.1\r\nHost: sec.example\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
        ),
        (
            "CL.CL conflicting duplicate Content-Length",
            b"POST / HTTP/1.1\r\nHost: sec.example\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
        ),
        (
            "CL.CL identical duplicate Content-Length",
            b"POST / HTTP/1.1\r\nHost: sec.example\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
        ),
        (
            "Whitespace before header colon (RFC 9112 §5.1)",
            b"POST / HTTP/1.1\r\nHost: sec.example\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "Missing Host on HTTP/1.1",
            b"GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n",
        ),
        (
            "Duplicate Host headers",
            b"GET / HTTP/1.1\r\nHost: sec.example\r\nHost: evil.example\r\n\r\n",
        ),
        (
            "Host with @ open-redirect injection",
            b"GET / HTTP/1.1\r\nHost: sec.example@evil.example\r\n\r\n",
        ),
        (
            "Encoded dot-dot traversal %2e%2e",
            b"GET /%2e%2e/etc/passwd HTTP/1.1\r\nHost: sec.example\r\n\r\n",
        ),
        (
            "Semicolon path parameter traversal ..;",
            b"GET /api/..;/admin HTTP/1.1\r\nHost: sec.example\r\n\r\n",
        ),
        (
            "Encoded slash %2f",
            b"GET /api%2fadmin HTTP/1.1\r\nHost: sec.example\r\n\r\n",
        ),
        (
            "Encoded backslash %5c",
            b"GET /api%5cadmin HTTP/1.1\r\nHost: sec.example\r\n\r\n",
        ),
        (
            "Null byte %00 in path",
            b"GET /index.html%00.png HTTP/1.1\r\nHost: sec.example\r\n\r\n",
        ),
        (
            "Duplicate slash // in path",
            b"GET //admin HTTP/1.1\r\nHost: sec.example\r\n\r\n",
        ),
        (
            "Signed Content-Length (+5)",
            b"POST / HTTP/1.1\r\nHost: sec.example\r\nContent-Length: +5\r\n\r\nhello",
        ),
        (
            "Stacked Transfer-Encoding (gzip, chunked)",
            b"POST / HTTP/1.1\r\nHost: sec.example\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "Duplicate Transfer-Encoding (chunked, chunked)",
            b"POST / HTTP/1.1\r\nHost: sec.example\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "Obfuscated Transfer-Encoding (xchunked)",
            b"POST / HTTP/1.1\r\nHost: sec.example\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "Obfuscated Transfer-Encoding (vertical tab)",
            b"POST / HTTP/1.1\r\nHost: sec.example\r\nTransfer-Encoding: \x0bchunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "Duplicate Transfer-Encoding header lines",
            b"POST / HTTP/1.1\r\nHost: sec.example\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ),
    ];

    for (name, wire) in must_reject_400 {
        let status = send_raw_http1_status(addr, wire).await;
        assert!(
            matches!(status, Some(400) | None),
            "smuggling/desync case '{name}' returned unexpected status {status:?}"
        );
    }

    // Pipelined keep-alive smuggled second request MUST never be executed after a rejected CL+TE
    // first request!
    {
        let mut tcp = TcpStream::connect(addr).await.expect("tcp");
        tcp.write_all(
            b"POST / HTTP/1.1\r\nHost: sec.example\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: sec.example\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write");
        let _ = tcp.shutdown().await;
        let mut raw_resp = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), tcp.read_to_string(&mut raw_resp))
            .await
            .expect("no hang");
        assert!(
            !raw_resp.contains("/smuggled"),
            "smuggled second request must never execute, got: {raw_resp}"
        );
    }

    // Oversized Content-Length (> 64 bytes) MUST return `413 Payload Too Large`!
    let status_413 = send_raw_http1_status(
        addr,
        b"POST / HTTP/1.1\r\nHost: sec.example\r\nContent-Length: 999\r\n\r\n",
    )
    .await;
    assert_eq!(status_413, Some(413));

    // Oversized chunked stream (> 64 bytes) MUST return `413 Payload Too Large`!
    let big_chunk = "A".repeat(80);
    let chunked_wire = format!(
        "POST / HTTP/1.1\r\nHost: sec.example\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{big_chunk}\r\n0\r\n\r\n",
        big_chunk.len()
    );
    let chunked_413 = send_raw_http1_status(addr, chunked_wire.as_bytes()).await;
    assert_eq!(chunked_413, Some(413));

    // Untrusted `X-Forwarded-For`, spoofed `Sec-GateAegis-*`, AND mixed `-`/`_` separator variants
    // (CGI/WSGI folding bypass attempt) MUST ALL be stripped!
    let mut tcp = TcpStream::connect(addr).await.expect("tcp");
    tcp.write_all(
        b"GET /clean HTTP/1.1\r\nHost: sec.example\r\nX-Forwarded-For: 1.2.3.4\r\nX-Forwarded_For: 5.6.7.8\r\nX_Real-Ip: 9.9.9.9\r\nSec-GateAegis-Pqc-Kx: true\r\nSec-GateAegis_Pqc-Kx: true\r\nSec_GateAegis-Tls-Auth: mldsa65\r\nConnection: close\r\n\r\n",
    )
    .await
    .expect("write");
    let mut resp_buf = String::new();
    tcp.read_to_string(&mut resp_buf).await.expect("read");
    assert!(
        resp_buf.contains("path=/clean;xff=none;pqc=none;tls_pqc=false;len=0;hdrs="),
        "expected all spoofed & mixed-separator headers stripped, got: {resp_buf}"
    );
    assert!(
        !resp_buf.contains("gateaegis")
            && !resp_buf.contains("forwarded")
            && !resp_buf.contains("real"),
        "residual spoofed header name leaked: {resp_buf}"
    );

    handle.shutdown_gracefully().await.expect("shutdown");
}

/// 2. HTTP/2 RFC 9113 Conformance (32-stream multiplexing, Rapid Reset recovery, `:authority`/Host
///    mismatch, `421` coalescing, and graceful `GOAWAY` drain) + 3. Cross-Protocol H1/H2/H3 Parity.
#[tokio::test]
async fn http2_conformance_rapid_reset_goaway_and_h1_h2_h3_parity() {
    let policy_spec = TlsPolicySpec {
        policy: TlsProfileKind::HybridRequired,
        min_version: MinTlsVersion::Tls13,
        allow_rsa_signing: false,
    };
    let (cert_der, key_der) = self_signed_ed25519("parity.example", 501);
    let loaded =
        load_certificate_from_der("parity-site", vec![cert_der.clone()], key_der, &policy_spec)
            .expect("cert");

    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("hybrid".to_string(), policy_spec.clone());

    let cfg = Config {
        tls_profiles,
        listeners: vec![ListenerConfig {
            id: "edge".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("hybrid".to_string()),
            strict_sni: true,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: true,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        routes: vec![
            RouteConfig {
                id: Some("healthz".to_string()),
                listener: "edge".to_string(),
                host: "parity.example".to_string(),
                path_exact: Some("/healthz".to_string()),
                path_prefix: None,
                path_suffix: None,
                strip_prefix: None,
                propagate_pqc_headers: false,
                rate_limit: None,
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "healthy-ok".to_string(),
                    content_type: "text/plain".to_string(),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("parity".to_string()),
                listener: "edge".to_string(),
                host: "parity.example".to_string(),
                path_exact: None,
                path_prefix: Some("/".to_string()),
                path_suffix: None,
                strip_prefix: None,
                propagate_pqc_headers: true,
                rate_limit: None,
                action: RouteAction::Default,
                ..RouteConfig::default()
            },
        ],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .with_handler(InspectHandler)
        .with_in_memory_certificate("parity-site", vec!["parity.example".to_string()], loaded)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");

    let tcp_addr = handle.bound_listeners()[0].local_addr;
    let quic_addr = handle.bound_listeners()[0]
        .quic_local_addr
        .expect("quic addr");

    // --- A. HTTP/1.1 over TLS 1.3 ---
    let (h1_cfg, _) = build_tcp_client_config(
        &policy_spec,
        core::slice::from_ref(&cert_der),
        None,
        vec![b"http/1.1".to_vec()],
    )
    .expect("h1 cfg");
    let h1_tls = TlsConnector::from(Arc::new(h1_cfg))
        .connect(
            parse_sni_server_name("parity.example").expect("sni"),
            TcpStream::connect(tcp_addr).await.expect("tcp"),
        )
        .await
        .expect("h1 tls");
    let (mut h1_sender, h1_conn) = hyper::client::conn::http1::handshake(TokioIo::new(h1_tls))
        .await
        .expect("h1");
    tokio::spawn(async move {
        let _ = h1_conn.await;
    });
    let h1_resp = h1_sender
        .send_request(
            Request::builder()
                .uri("/check")
                .header("host", "parity.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
        .expect("h1 resp");
    assert_eq!(h1_resp.status(), StatusCode::OK);
    let h1_body = h1_resp.into_body().collect().await.expect("b").to_bytes();

    // --- B. HTTP/2 over TLS 1.3: 32 concurrent multiplexed streams + `:authority`/Host mismatch + 421 ---
    let (h2_cfg, _) = build_tcp_client_config(
        &policy_spec,
        core::slice::from_ref(&cert_der),
        None,
        vec![b"h2".to_vec()],
    )
    .expect("h2 cfg");
    let h2_cfg = Arc::new(h2_cfg);
    let h2_tls = TlsConnector::from(Arc::clone(&h2_cfg))
        .connect(
            parse_sni_server_name("parity.example").expect("sni"),
            TcpStream::connect(tcp_addr).await.expect("tcp"),
        )
        .await
        .expect("h2 tls");
    let (h2_sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(h2_tls))
            .await
            .expect("h2");
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let mut h2_set = JoinSet::new();
    for i in 0..32usize {
        let mut s = h2_sender.clone();
        h2_set.spawn(async move {
            let req = Request::builder()
                .version(Version::HTTP_2)
                .uri(format!("https://parity.example/item/{i}"))
                .body(Full::new(Bytes::new()))
                .expect("req");
            let resp = s.send_request(req).await.expect("resp");
            assert_eq!(resp.status(), StatusCode::OK);
            let b = resp.into_body().collect().await.expect("b").to_bytes();
            let text = String::from_utf8(b.to_vec()).expect("utf8");
            assert!(text.starts_with(&format!("path=/item/{i};")));
        });
    }
    while let Some(res) = h2_set.join_next().await {
        res.expect("h2 stream ok");
    }

    let mut h2_s = h2_sender.clone();
    let h2_parity_resp = h2_s
        .send_request(
            Request::builder()
                .version(Version::HTTP_2)
                .uri("https://parity.example/check")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
        .expect("h2 parity");
    assert_eq!(h2_parity_resp.status(), StatusCode::OK);
    let h2_body = h2_parity_resp
        .into_body()
        .collect()
        .await
        .expect("b")
        .to_bytes();

    // `:authority` vs `Host` mismatch on HTTP/2 -> MUST return `400 Bad Request`!
    let mismatch_resp = h2_s
        .send_request(
            Request::builder()
                .version(Version::HTTP_2)
                .uri("https://parity.example/check")
                .header("host", "other.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
        .expect("mismatch");
    assert_eq!(mismatch_resp.status(), StatusCode::BAD_REQUEST);

    // SNI vs `:authority` mismatch on HTTP/2 -> MUST return `421 Misdirected Request`!
    let coalescing_resp = h2_s
        .send_request(
            Request::builder()
                .version(Version::HTTP_2)
                .uri("https://other.example/check")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
        .expect("421");
    assert_eq!(coalescing_resp.status(), StatusCode::MISDIRECTED_REQUEST);

    // Real wire Rapid Reset burst resilience: open a dedicated attacker H2 connection,
    // actually transmit 30 `HEADERS` frames on the wire, then abort them (`RST_STREAM`), and
    // verify the server isolates the abuse and keeps serving healthy traffic on the legitimate
    // connection `h2_s`!
    {
        let atk_tcp = TcpStream::connect(tcp_addr).await.expect("atk tcp");
        let atk_tls = TlsConnector::from(Arc::clone(&h2_cfg))
            .connect(
                parse_sni_server_name("parity.example").expect("sni"),
                atk_tcp,
            )
            .await
            .expect("atk tls");
        let (atk_sender, atk_conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(atk_tls))
                .await
                .expect("atk h2");
        let atk_conn_task = tokio::spawn(async move {
            let _ = atk_conn.await;
        });
        let mut atk_handles = Vec::with_capacity(30);
        for _ in 0..30 {
            let mut s = atk_sender.clone();
            atk_handles.push(tokio::spawn(async move {
                let _ = s
                    .send_request(
                        Request::builder()
                            .version(Version::HTTP_2)
                            .uri("https://parity.example/slow")
                            .body(Full::new(Bytes::new()))
                            .expect("req"),
                    )
                    .await;
            }));
        }
        // Let the H2 driver flush the HEADERS frames onto the wire, then abort all 30 streams
        // so Hyper transmits real `RST_STREAM` frames to the server.
        tokio::time::sleep(Duration::from_millis(10)).await;
        for h in atk_handles {
            h.abort();
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
        atk_conn_task.abort();
    }
    let after_reset = h2_s
        .send_request(
            Request::builder()
                .version(Version::HTTP_2)
                .uri("https://parity.example/check")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
        .expect("after reset");
    assert_eq!(after_reset.status(), StatusCode::OK);

    // --- C. HTTP/3 over Pure-Rust QUIC ---
    let (h3_cfg, _) = build_quic_client_config(
        &policy_spec,
        core::slice::from_ref(&cert_der),
        None,
        vec![b"h3".to_vec()],
    )
    .expect("h3 cfg");
    let mut client_ep = quinn::Endpoint::new(
        build_quic_endpoint_config().expect("ep"),
        None,
        std::net::UdpSocket::bind("127.0.0.1:0").expect("udp"),
        Arc::new(quinn::TokioRuntime),
    )
    .expect("ep");
    client_ep.set_default_client_config(h3_cfg);
    let qconn = client_ep
        .connect(quic_addr, "parity.example")
        .expect("connect")
        .await
        .expect("hs");
    let (mut driver, mut h3_send) = h3::client::new(h3_quinn::Connection::new(qconn))
        .await
        .expect("h3");
    tokio::spawn(async move {
        let _ = core::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let mut h3_stream = h3_send
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("https://parity.example/check")
                .body(())
                .expect("req"),
        )
        .await
        .expect("send");
    h3_stream.finish().await.expect("fin");
    let h3_resp = h3_stream.recv_response().await.expect("resp");
    assert_eq!(h3_resp.status(), StatusCode::OK);
    let mut h3_body = Vec::new();
    while let Some(mut chunk) = h3_stream.recv_data().await.expect("d") {
        h3_body.extend_from_slice(chunk.chunk());
        chunk.advance(chunk.remaining());
    }

    // Strict Cross-Protocol Parity: H1 == H2 == H3 byte-for-byte!
    assert_eq!(h1_body.as_ref(), h2_body.as_ref());
    assert_eq!(h2_body.as_ref(), h3_body.as_slice());
    assert!(
        h1_body
            .as_ref()
            .starts_with(b"path=/check;xff=none;pqc=true;tls_pqc=true;len=0"),
        "unexpected parity body: {:?}",
        String::from_utf8_lossy(&h1_body)
    );

    // HTTP/3 `HEAD` conformance (RFC 9110 §9.3.2 / RFC 9114 §4.1):
    // 1. `HEAD /healthz` (`FixedResponse`) MUST return `content-length: 10` and ZERO DATA bytes!
    let mut h3_head_fixed = h3_send
        .send_request(
            Request::builder()
                .method(Method::HEAD)
                .uri("https://parity.example/healthz")
                .body(())
                .expect("req"),
        )
        .await
        .expect("h3 head fixed");
    h3_head_fixed.finish().await.expect("fin");
    let head_fixed_resp = h3_head_fixed.recv_response().await.expect("resp");
    assert_eq!(head_fixed_resp.status(), StatusCode::OK);
    assert_eq!(
        head_fixed_resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok()),
        Some("10")
    );
    assert!(
        h3_head_fixed.recv_data().await.expect("eof").is_none(),
        "HTTP/3 HEAD FixedResponse MUST NOT emit any DATA frame"
    );

    // 2. `HEAD /check` (`Default` handler returning non-empty body) MUST ALSO emit ZERO DATA bytes!
    let mut h3_head_def = h3_send
        .send_request(
            Request::builder()
                .method(Method::HEAD)
                .uri("https://parity.example/check")
                .body(())
                .expect("req"),
        )
        .await
        .expect("h3 head def");
    h3_head_def.finish().await.expect("fin");
    let head_def_resp = h3_head_def.recv_response().await.expect("resp");
    assert_eq!(head_def_resp.status(), StatusCode::OK);
    assert!(
        h3_head_def.recv_data().await.expect("eof").is_none(),
        "HTTP/3 HEAD response MUST NOT emit any DATA frame"
    );

    // Graceful `GOAWAY` drain: start an in-flight `/slow` request, trigger graceful shutdown
    // immediately, and verify the in-flight request completes with `200 OK`!
    let mut slow_sender = h2_sender.clone();
    let inflight = tokio::spawn(async move {
        let resp = slow_sender
            .send_request(
                Request::builder()
                    .version(Version::HTTP_2)
                    .uri("https://parity.example/slow")
                    .body(Full::new(Bytes::new()))
                    .expect("req"),
            )
            .await
            .expect("inflight resp");
        resp.status()
    });
    tokio::time::sleep(Duration::from_millis(15)).await;
    client_ep.close(0u32.into(), b"done");
    let (shutdown_res, inflight_status) = tokio::join!(handle.shutdown_gracefully(), inflight);
    shutdown_res.expect("graceful shutdown");
    assert_eq!(inflight_status.expect("join"), StatusCode::OK);
}

/// 4. Live End-to-End Nginx Migration Compatibility + 5. Zero-Downtime Concurrent Hot-Reload Stress.
#[tokio::test]
async fn migrated_nginx_conf_runs_live_and_survives_concurrent_hot_reloads() {
    let tmp = unique_temp_dir("nginx-live-it");
    let www = tmp.join("www");
    std::fs::create_dir_all(&www).expect("mkdir");
    std::fs::write(www.join("index.html"), b"<html>Nginx-Migrated-OK</html>").expect("index");

    // Local backend API server.
    let api_hits = Arc::new(AtomicUsize::new(0));
    let api_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind api");
    let api_addr = api_listener.local_addr().expect("api addr");
    let hits_c = Arc::clone(&api_hits);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = api_listener.accept().await else {
                break;
            };
            let hits_c = Arc::clone(&hits_c);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let hits_c = Arc::clone(&hits_c);
                    async move {
                        let n = hits_c.fetch_add(1, Ordering::SeqCst) + 1;
                        let mut resp = Response::new(Full::new(Bytes::from(format!(
                            "api:{}:{n}",
                            req.uri().path()
                        ))));
                        resp.headers_mut().insert(
                            "cache-control",
                            HeaderValue::from_static("public, max-age=60"),
                        );
                        Ok::<_, core::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    // Realistic nginx.conf (ephemeral port 0 replaced after migration).
    let nginx_conf = format!(
        r#"
http {{
    proxy_cache_path "{}" keys_zone=api_cache:10m max_size=64m;

    upstream api_pool {{
        least_conn;
        server {};
    }}

    server {{
        listen 127.0.0.1:0;
        server_name app.local;
        root "{}";
        index index.html;

        location /api/ {{
            proxy_cache api_cache;
            proxy_pass http://api_pool/;
        }}

        location / {{
            root "{}";
        }}
    }}
}}
"#,
        tmp.join("cache").display().to_string().replace('\\', "/"),
        api_addr,
        www.display().to_string().replace('\\', "/"),
        www.display().to_string().replace('\\', "/"),
    );

    let report = migrate_nginx_conf(&nginx_conf).expect("migrate");
    let cfg = Config::from_toml_str(&report.toml).expect("valid migrated toml");
    let handle = ServerBuilder::new(cfg.clone())
        .build()
        .expect("build migrated server")
        .start()
        .await
        .expect("start migrated server");
    let addr = handle.bound_listeners()[0].local_addr;

    // Verify migrated static route `/` AND cached stripped-prefix `/api/items` work live!
    let static_resp = send_h1_get(addr, "app.local", "/").await;
    assert_eq!(static_resp.status(), StatusCode::OK);
    assert_eq!(&static_resp.body()[..], b"<html>Nginx-Migrated-OK</html>");

    let api1 = send_h1_get(addr, "app.local", "/api/items").await;
    assert_eq!(api1.status(), StatusCode::OK);
    assert_eq!(&api1.body()[..], b"api:/items:1");

    let api2 = send_h1_get(addr, "app.local", "/api/items").await;
    assert_eq!(api2.status(), StatusCode::OK);
    assert_eq!(&api2.body()[..], b"api:/items:1");
    assert_eq!(api_hits.load(Ordering::SeqCst), 1);

    // Concurrent zero-downtime hot-reload stress: 60 requests in parallel while performing 3 live
    // config reloads -> ZERO failed requests!
    let mut client_tasks = JoinSet::new();
    for _ in 0..60 {
        client_tasks.spawn(async move {
            let r = send_h1_get(addr, "app.local", "/").await;
            assert_eq!(r.status(), StatusCode::OK);
        });
    }
    for _ in 0..3 {
        handle
            .reload_config(cfg.clone(), false)
            .await
            .expect("live reload under load");
    }
    while let Some(res) = client_tasks.join_next().await {
        res.expect("client succeeded during reload");
    }

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn migrated_nginx_index_redirect_headers_and_error_pages_follow_the_selected_vhost() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().to_string_lossy().replace('\\', "/");
    std::fs::create_dir(tmp.path().join("folder")).expect("mkdir");
    std::fs::create_dir(tmp.path().join("empty")).expect("mkdir");
    std::fs::write(tmp.path().join("folder/fallback.html"), b"on disk").expect("index");
    std::fs::write(tmp.path().join("error.html"), b"local error").expect("error page");

    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin = upstream.local_addr().expect("origin address");
    let origin_task = tokio::spawn(async move {
        while let Ok((socket, _)) = upstream.accept().await {
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<hyper::body::Incoming>| async move {
                    let mut response = Response::new(Full::new(Bytes::new()));
                    match req.uri().path() {
                        "/busy" => {
                            *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                            *response.body_mut() =
                                Full::new(Bytes::from_static(b"{\"error\":\"busy\"}"));
                            response.headers_mut().insert(
                                "content-type",
                                HeaderValue::from_static("application/json"),
                            );
                        }
                        "/jump" => {
                            *response.status_mut() = StatusCode::FOUND;
                            response.headers_mut().insert(
                                "location",
                                HeaderValue::from_str(&format!("http://{origin}/next?q=two"))
                                    .expect("location"),
                            );
                        }
                        _ => {
                            let header = |name: &str| {
                                req.headers()
                                    .get(name)
                                    .map_or("-", |value| value.to_str().expect("ASCII header"))
                            };
                            *response.body_mut() = Full::new(Bytes::from(format!(
                                "{}|{}|{}|{}|{}|{}",
                                req.uri(),
                                header("host"),
                                header("x-forwarded-for"),
                                header("x-forwarded-proto"),
                                header("x-forwarded-host"),
                                header("x-original")
                            )));
                        }
                    }
                    for (request_header, observed_header) in [
                        ("forwarded", "x-observed-forwarded"),
                        ("x-forwarded-for", "x-observed-xff"),
                        ("x-forwarded-host", "x-observed-xfh"),
                        ("x-forwarded-proto", "x-observed-xfp"),
                        ("x-forwarded-port", "x-observed-xfport"),
                        ("x-real-ip", "x-observed-real-ip"),
                        ("x-forwarded-client-cert", "x-observed-client-cert"),
                        ("x-explicit-forwarded", "x-observed-explicit"),
                    ] {
                        if let Some(value) = req.headers().get(request_header) {
                            response
                                .headers_mut()
                                .insert(observed_header, value.clone());
                        }
                    }
                    Ok::<_, std::convert::Infallible>(response)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(socket), service)
                    .await;
            });
        }
    });

    let source = format!(
        r#"
        http {{
            root "{root}";
            index index.html fallback.html;
            server {{
                listen 127.0.0.1:0 default_server; server_name site.test;
                error_page 404 503 /error.html;
                location = /folder/fallback.html {{
                    add_header X-Query $arg_q;
                    return 200 "$host$request_uri";
                }}
                location = /relative {{ return 302 /elsewhere; }}
                location /old/ {{ rewrite ^/old/(.*)$ /new/$1 permanent; }}
                location /api/ {{ proxy_pass http://{origin}/; }}
                location /override/ {{
                    proxy_pass http://{origin}/;
                    proxy_intercept_errors on;
                    proxy_set_header Host $host;
                    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
                    proxy_set_header X-Forwarded-Proto $scheme;
                    proxy_set_header X-Original $request_uri;
                    proxy_set_header X-Explicit-Forwarded $http_x_forwarded_for;
                }}
            }}
            server {{ listen 127.0.0.1:0; server_name moved.test;
                return https://new.test/;
                location = /specific {{ return 200 ignored; }}
            }}
        }}
    "#
    );
    let report = migrate_nginx_conf(&source).expect("migrate");
    assert!(!report.has_manual_actions(), "{:?}", report.diagnostics);
    let mut config = Config::from_toml_str(&report.toml).expect("reparse");
    let server = ServerBuilder::new(config.clone())
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = server.bound_listeners()[0].local_addr;
    let public = format!("http://site.test:{}", addr.port());
    for (path, location, status) in [
        (
            "/folder?q=one",
            format!("{public}/folder/?q=one"),
            StatusCode::MOVED_PERMANENTLY,
        ),
        (
            "/api?q=one",
            format!("{public}/api/?q=one"),
            StatusCode::MOVED_PERMANENTLY,
        ),
        (
            "/old/file?q=one",
            format!("{public}/new/file?q=one"),
            StatusCode::MOVED_PERMANENTLY,
        ),
        (
            "/relative",
            format!("{public}/elsewhere"),
            StatusCode::FOUND,
        ),
        (
            "/api/jump",
            format!("{public}/api/next?q=two"),
            StatusCode::FOUND,
        ),
    ] {
        let response = send_h1_get(addr, "site.test", path).await;
        assert_eq!(response.status(), status, "{path}");
        assert_eq!(response.headers()["location"], location, "{path}");
    }
    let moved = send_h1_get(addr, "moved.test", "/specific").await;
    assert_eq!(moved.status(), StatusCode::FOUND);
    assert_eq!(moved.headers()["location"], "https://new.test/");

    let index = send_h1_get(addr, "unlisted.test", "/folder/?Q=one%20two&Q=three").await;
    assert_eq!(index.status(), StatusCode::OK);
    assert_eq!(index.headers()["x-query"], "one%20two");
    assert_eq!(
        index.body().as_ref(),
        b"unlisted.test/folder/?Q=one%20two&Q=three"
    );
    let no_query = send_h1_get(addr, "site.test", "/folder/").await;
    assert!(!no_query.headers().contains_key("x-query"));
    assert_eq!(
        send_h1_get(addr, "site.test", "/empty/").await.status(),
        StatusCode::FORBIDDEN
    );

    let default_proxy = send_h1_get(addr, "site.test", "/api/check?q=one").await;
    assert_eq!(
        default_proxy.body().as_ref(),
        format!("/check?q=one|{origin}|-|-|-|-").as_bytes()
    );
    let forwarded = [
        ("forwarded", "for=192.0.2.50"),
        ("x-forwarded-for", "192.0.2.50"),
        ("x-forwarded-proto", "https"),
        ("x-forwarded-host", "incoming.example"),
        ("x-forwarded-port", "443"),
        ("x-real-ip", "192.0.2.50"),
        ("x-forwarded-client-cert", "fixture"),
    ];
    let untrusted = send_h1_get_with_headers(addr, "site.test", "/api/check", &forwarded).await;
    for name in untrusted.headers().keys() {
        assert!(!name.as_str().starts_with("x-observed-"), "{name}");
    }
    let explicit =
        send_h1_get_with_headers(addr, "site.test", "/override/check?q=one", &forwarded).await;
    assert_eq!(
        explicit.body().as_ref(),
        b"/check?q=one|site.test|127.0.0.1|http|-|/override/check?q=one"
    );
    assert!(!explicit.headers().contains_key("x-observed-explicit"));

    for (path, status, content_type, body) in [
        (
            "/api/busy",
            StatusCode::SERVICE_UNAVAILABLE,
            "application/json",
            "{\"error\":\"busy\"}",
        ),
        (
            "/override/busy",
            StatusCode::SERVICE_UNAVAILABLE,
            "text/html",
            "local error",
        ),
        (
            "/missing",
            StatusCode::NOT_FOUND,
            "text/html",
            "local error",
        ),
    ] {
        let response = send_h1_get(addr, "site.test", path).await;
        assert_eq!(response.status(), status, "{path}");
        assert_eq!(response.headers()["content-type"], content_type, "{path}");
        assert_eq!(response.body().as_ref(), body.as_bytes(), "{path}");
    }
    config.server.trusted_proxies = vec!["127.0.0.1/32".into()];
    server
        .reload_config(config.clone(), false)
        .await
        .expect("trusted proxy reload");
    let trusted = send_h1_get_with_headers(addr, "site.test", "/api/check", &forwarded).await;
    assert_eq!(
        trusted.body().as_ref(),
        format!("/check|{origin}|192.0.2.50|https|incoming.example|-").as_bytes()
    );
    for (name, value) in [
        ("x-observed-forwarded", "for=192.0.2.50"),
        ("x-observed-xfport", "443"),
        ("x-observed-real-ip", "192.0.2.50"),
        ("x-observed-client-cert", "fixture"),
    ] {
        assert_eq!(trusted.headers()[name], value);
    }
    let explicit = send_h1_get_with_headers(addr, "site.test", "/override/check", &forwarded).await;
    assert_eq!(explicit.headers()["x-observed-explicit"], "192.0.2.50");

    config.server.trusted_proxies.clear();
    for route in &mut config.routes {
        route.nginx = None;
    }
    server
        .reload_config(config, false)
        .await
        .expect("native proxy reload");
    let native = send_h1_get_with_headers(addr, "site.test", "/api/check", &forwarded).await;
    assert_eq!(
        native.body().as_ref(),
        b"/check|site.test|127.0.0.1|http|site.test|-"
    );
    assert!(!native.headers().contains_key("x-observed-real-ip"));
    assert!(
        !native.headers()["x-observed-forwarded"]
            .to_str()
            .expect("Forwarded")
            .contains("192.0.2.50")
    );

    server.shutdown_gracefully().await.expect("shutdown");
    origin_task.abort();
}

#[tokio::test]
async fn migrated_nginx_slash_redirect_obeys_route_security_and_local_hooks() {
    use gateaegis_core::wasm_plugin::{WasmCapability, WasmPluginConfig};

    struct RedirectHook;
    impl ProxyHandler for RedirectHook {
        type Ctx = bool;

        fn new_ctx(&self) -> Self::Ctx {
            false
        }

        fn early_request_filter<'a>(
            &'a self,
            _: &'a ConnectionInfo,
            meta: &'a RequestMeta,
            checked: &'a mut Self::Ctx,
            _: &'a mut Request<RequestBody>,
        ) -> gateaegis_core::handler::BoxFuture<'a, Option<Response<GateBody>>> {
            assert!(!*checked, "early hook should run once");
            *checked = true;
            Box::pin(async move {
                let code = match meta.normalized_path.as_str() {
                    "/hook" => Some(StatusCode::FORBIDDEN),
                    "/source-hook" => Some(StatusCode::NOT_FOUND),
                    _ => None,
                };
                code.map(|status| {
                    let mut response = Response::new(GateBody::empty());
                    *response.status_mut() = status;
                    response
                })
            })
        }

        fn handle_request<'a>(
            &'a self,
            _: &'a ConnectionInfo,
            _: &'a RequestMeta,
            _: &'a mut Self::Ctx,
            _: Request<RequestBody>,
        ) -> gateaegis_core::handler::BoxFuture<'a, Response<GateBody>> {
            Box::pin(async {
                let mut response = Response::new(GateBody::empty());
                *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                response
            })
        }

        fn response_filter<'a>(
            &'a self,
            _: &'a ConnectionInfo,
            _: &'a RequestMeta,
            checked: &'a mut Self::Ctx,
            response: &'a mut Response<GateBody>,
        ) -> gateaegis_core::handler::BoxFuture<'a, ()> {
            Box::pin(async move {
                assert!(*checked);
                response
                    .headers_mut()
                    .append("x-local-hook", HeaderValue::from_static("checked"));
            })
        }
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().to_string_lossy().replace('\\', "/");
    for name in ["folder", "private-folder"] {
        std::fs::create_dir(temp.path().join(name)).expect("directory");
    }
    let password_file = temp.path().join("users");
    std::fs::write(&password_file, "demo:plain:secret\n").expect("password fixture");
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
    let origin = upstream.local_addr().expect("origin address");
    let backend = tokio::spawn(async move {
        upstream.accept().await.expect("listen");
    });
    let source = format!(
        r#"server {{
            listen 127.0.0.1:0; server_name site.test; root "{root}";
            location /private-folder {{ deny all; }}
            location /deny/ {{ deny all; proxy_pass http://{origin}/; }}
            location /auth/ {{
                auth_basic migration;
                auth_basic_user_file "{root}/users";
                proxy_pass http://{origin}/;
            }}
            location /public/ {{
                proxy_pass http://{origin}/;
                add_header X-Redirect-Context "$uri|$args|$request_uri" always;
            }}
            location /hook/ {{ proxy_pass http://{origin}/; }}
            location /wasm-block/ {{ proxy_pass http://{origin}/; }}
            location = /source-missing {{ error_page 404 /public; }}
            location = /source-query {{ error_page 404 /public?picked=a%2Fb; }}
            location = /source-status {{ error_page 404 =418 /public?picked=chosen; }}
            location = /source-deny {{ deny all; error_page 403 /public; }}
            location = /source-hook {{ error_page 404 /public; }}
            location = /source-auth {{
                auth_basic migration;
                auth_basic_user_file "{root}/users";
                error_page 401 404 /public;
            }}
            location = /internal-deny {{ error_page 404 /deny; }}
            location = /internal-auth {{ error_page 404 /auth?from=target; }}
            location = /internal-hook {{ error_page 404 /hook; }}
            location = /internal-wasm {{ error_page 404 /wasm-block; }}
            location = /normal-error {{ error_page 404 /body; }}
            location = /body {{ return 200 custom; }}
        }}"#
    );
    let report = migrate_nginx_conf(&source).expect("migrate");
    assert!(!report.has_manual_actions(), "{:?}", report.diagnostics);
    let mut config = Config::from_toml_str(&report.toml).expect("reparse");
    let wasm = wat::parse_str(
        r#"
        (module
          (import "env" "short_circuit" (func $abort (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "blocked")
          (func (export "on_request") (result i32)
            (drop (call $abort (i32.const 403) (i32.const 0) (i32.const 7)))
            (i32.const 1)))
    "#,
    )
    .expect("WASM policy");
    config.wasm_plugins.insert(
        "deny".into(),
        WasmPluginConfig {
            module_path: None,
            plugin_store: None,
            plugin_trust_store: None,
            max_fuel: 50_000,
            max_memory_bytes: 256 * 1024,
            max_concurrent_invocations: 16,
            allowed_capabilities: vec![WasmCapability::ShortCircuitResponse],
            fail_open: false,
            cache_pure: false,
        },
    );
    config
        .routes
        .iter_mut()
        .find(|route| route.path_prefix.as_deref() == Some("/wasm-block/"))
        .expect("WASM route")
        .wasm_plugins
        .push("deny".into());
    let server = ServerBuilder::new(config)
        .with_in_memory_wasm_module("deny", wasm)
        .with_handler(RedirectHook)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = server.bound_listeners()[0].local_addr;
    for (path, code, via_hook) in [
        ("/deny", StatusCode::FORBIDDEN, false),
        ("/auth", StatusCode::UNAUTHORIZED, false),
        ("/hook", StatusCode::FORBIDDEN, true),
        ("/private-folder", StatusCode::FORBIDDEN, false),
        ("/source-deny", StatusCode::FORBIDDEN, false),
        ("/source-auth", StatusCode::UNAUTHORIZED, false),
        ("/source-hook", StatusCode::NOT_FOUND, true),
        ("/internal-deny", StatusCode::FORBIDDEN, false),
        ("/internal-auth", StatusCode::UNAUTHORIZED, false),
        ("/internal-hook", StatusCode::FORBIDDEN, true),
        ("/internal-wasm", StatusCode::FORBIDDEN, false),
        ("/wasm-block", StatusCode::FORBIDDEN, false),
    ] {
        let response = send_h1_get(addr, "site.test", path).await;
        assert_eq!(response.status(), code, "{path}");
        assert!(!response.headers().contains_key("location"), "{path}");
        if code == StatusCode::UNAUTHORIZED {
            assert!(
                response.headers().contains_key("www-authenticate"),
                "{path}"
            );
        }
        assert_eq!(
            response.headers().contains_key("x-local-hook"),
            via_hook,
            "{path}"
        );
    }
    for (base, headers) in [
        ("/auth", &[("authorization", "Basic ZGVtbzpzZWNyZXQ=")][..]),
        ("/public", &[][..]),
        ("/folder", &[][..]),
    ] {
        let response =
            send_h1_get_with_headers(addr, "site.test", &format!("{base}?a=1"), headers).await;
        assert_eq!(response.status(), StatusCode::MOVED_PERMANENTLY, "{base}");
        assert_eq!(
            response.headers()["location"],
            format!("http://site.test:{}{base}/?a=1", addr.port())
        );
        assert_eq!(response.headers().get_all("x-local-hook").iter().count(), 1);
    }
    for (path, query, location) in [
        ("/source-missing", "", "/public/"),
        ("/source-query", "picked=a%2Fb", "/public/?picked=a%2Fb"),
        ("/source-status", "picked=chosen", "/public/?picked=chosen"),
    ] {
        let original = format!("{path}?from=original");
        let response = send_h1_get(addr, "site.test", &original).await;
        assert_eq!(response.status(), StatusCode::MOVED_PERMANENTLY, "{path}");
        assert_eq!(
            response.headers()["location"],
            format!("http://site.test:{}{location}", addr.port())
        );
        assert_eq!(
            response.headers()["x-redirect-context"],
            format!("/public|{query}|{original}")
        );
        assert_eq!(response.headers().get_all("x-local-hook").iter().count(), 1);
    }
    for (path, target) in [
        ("/source-auth", "/public/"),
        ("/internal-auth", "/auth/?from=target"),
    ] {
        let response = send_h1_get_with_headers(
            addr,
            "site.test",
            path,
            &[("authorization", "Basic ZGVtbzpzZWNyZXQ=")],
        )
        .await;
        assert_eq!(response.status(), StatusCode::MOVED_PERMANENTLY, "{path}");
        assert_eq!(
            response.headers()["location"],
            format!("http://site.test:{}{target}", addr.port())
        );
    }
    let normal_error = send_h1_get(addr, "site.test", "/normal-error").await;
    assert_eq!(normal_error.status(), StatusCode::NOT_FOUND);
    assert_eq!(normal_error.body().as_ref(), b"custom");
    assert!(!normal_error.headers().contains_key("location"));
    assert!(!backend.is_finished(), "slash redirects must be local");
    server.shutdown_gracefully().await.expect("shutdown");
    backend.abort();
}

#[tokio::test]
async fn migrated_nginx_rewrite_break_and_body_filters_use_the_committed_uri() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().to_string_lossy().replace('\\', "/");
    std::fs::write(tmp.path().join("actual.html"), b"MARKER rewritten").expect("static file");
    let source = format!(
        r#"
        map $uri $page_tag {{ /actual.html rewritten; default original; }}
        server {{
            listen 127.0.0.1:0; server_name site.test; root "{root}";
            location /entry {{
                rewrite ^/entry$ /actual.html break;
                sub_filter 'MARKER' '$page_tag';
                sub_filter 'rewritten' 'changed';
            }}
        }}
        "#,
    );
    let report = migrate_nginx_conf(&source).expect("migrate");
    assert!(!report.has_manual_actions(), "{:?}", report.diagnostics);
    let server = ServerBuilder::new(Config::from_toml_str(&report.toml).expect("reparse"))
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = server.bound_listeners()[0].local_addr;

    let get = send_h1_get(addr, "site.test", "/entry").await;
    assert_eq!(get.status(), StatusCode::OK);
    assert_eq!(get.body().as_ref(), b"rewritten changed");
    let head = send_h1_method(addr, "site.test", "/entry", Method::HEAD, &[]).await;
    assert_eq!(head.status(), get.status());
    assert_eq!(
        head.headers()["content-type"],
        get.headers()["content-type"]
    );
    assert!(head.body().is_empty());
    for header in ["content-length", "etag", "last-modified"] {
        assert!(!head.headers().contains_key(header), "{header}");
    }
    let unfiltered = send_h1_method(addr, "site.test", "/actual.html", Method::HEAD, &[]).await;
    assert_eq!(unfiltered.headers()["content-length"], "16");
    assert!(unfiltered.headers().contains_key("etag"));
    server.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn migrated_nginx_error_page_reselects_index_and_try_files_targets() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().to_string_lossy().replace('\\', "/");
    std::fs::create_dir(tmp.path().join("errors")).expect("directory");
    for (path, body) in [
        ("errors/chosen.html", "ERR_HOST SRC_TOKEN"),
        ("plain.html", "SRC_TOKEN"),
        ("fallback.html", "SPA"),
    ] {
        std::fs::write(tmp.path().join(path), body).expect("static file");
    }
    let source = format!(
        r#"
        server {{
            listen 127.0.0.1:0; server_name site.test; root "{root}";
            index absent.html chosen.html;
            location = /index-missing {{ error_page 404 /errors/; sub_filter 'SRC_TOKEN' 'leaked'; }}
            location = /plain-missing {{ error_page 404 /plain.html; sub_filter 'SRC_TOKEN' 'leaked'; }}
            location = /spa-missing {{ error_page 404 =200 /spa/no-file; }}
            location = /blocked-missing {{ error_page 404 /blocked/no-file; }}
            location = /cyclic-missing {{ error_page 404 /cycle/a; }}
            location = /deny-entry {{ deny all; error_page 403 /errors; }}
            location = /errors/chosen.html {{
                add_header X-Selected $uri always;
                sub_filter 'ERR_HOST' '$host';
            }}
            location /spa/ {{ try_files $uri /fallback.html; }}
            location /blocked/ {{ try_files $uri /guarded; }}
            location = /guarded {{ deny all; return 200 hidden; }}
            location = /cycle/a {{ try_files $uri /cycle/b; }}
            location = /cycle/b {{ try_files $uri /cycle/a; }}
        }}
        "#,
    );
    let report = migrate_nginx_conf(&source).expect("migrate");
    assert!(!report.has_manual_actions(), "{:?}", report.diagnostics);
    let server = ServerBuilder::new(Config::from_toml_str(&report.toml).expect("reparse"))
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = server.bound_listeners()[0].local_addr;
    for (path, status) in [
        ("/errors/", StatusCode::OK),
        ("/index-missing", StatusCode::NOT_FOUND),
    ] {
        let response = send_h1_get(addr, "site.test", path).await;
        assert_eq!(response.status(), status, "{path}");
        assert_eq!(response.headers()["x-selected"], "/errors/chosen.html");
        assert_eq!(response.body().as_ref(), b"site.test SRC_TOKEN");
    }
    for (path, status, body) in [
        ("/plain-missing", StatusCode::NOT_FOUND, "SRC_TOKEN"),
        ("/spa-missing", StatusCode::OK, "SPA"),
        ("/blocked-missing", StatusCode::FORBIDDEN, "access denied"),
        (
            "/cyclic-missing",
            StatusCode::INTERNAL_SERVER_ERROR,
            "error page internal redirect cycle detected",
        ),
    ] {
        let response = send_h1_get(addr, "site.test", path).await;
        assert_eq!(response.status(), status, "{path}");
        assert_eq!(response.body().as_ref(), body.as_bytes(), "{path}");
    }
    let response = send_h1_get(addr, "site.test", "/errors").await;
    assert_eq!(response.status(), StatusCode::MOVED_PERMANENTLY);
    let denied = send_h1_get(addr, "site.test", "/deny-entry").await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(!denied.headers().contains_key("location"));
    server.shutdown_gracefully().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn unix_http_socket_topology_is_fixed_across_reload() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixStream;

    let tmp = tempfile::tempdir().expect("tempdir");
    let original = tmp.path().join("old.sock");
    let alternate = tmp.path().join("new.sock");
    for starts_with_unix in [false, true] {
        let mut config = Config::from_toml_str(
            r#"
            [[listeners]]
            id = "local"
            bind = "127.0.0.1:0"
            protocol = "http"
            [[routes]]
            listener = "local"
            host = "site.test"
            path_prefix = "/"
            [routes.action]
            type = "fixed_response"
            status = 200
            body = "hello"
            "#,
        )
        .expect("config");
        if starts_with_unix {
            config.listeners[0].unix_bind = Some(original.clone());
            config.listeners[0].unix_mode = Some(0o660);
        }
        let server = ServerBuilder::new(config.clone())
            .build()
            .expect("build")
            .start()
            .await
            .expect("start");
        let first = server.current_generation();
        server
            .reload_config(config.clone(), false)
            .await
            .expect("same topology");
        let active = server.current_generation();
        assert!(active > first);
        let attempted = if starts_with_unix {
            vec![
                (Some(alternate.clone()), Some(0o660)),
                (Some(original.clone()), Some(0o600)),
                (None, None),
            ]
        } else {
            vec![(Some(alternate.clone()), Some(0o660))]
        };
        for (path, mode) in attempted {
            let mut candidate = config.clone();
            candidate.listeners[0].unix_bind = path;
            candidate.listeners[0].unix_mode = mode;
            let error = server
                .reload_config(candidate, false)
                .await
                .expect_err("restart required");
            assert!(error.to_string().contains("restart required"));
            assert_eq!(server.current_generation(), active);
            assert!(!alternate.exists());
        }
        let addr = server.bound_listeners()[0].local_addr;
        assert_eq!(
            send_h1_get(addr, "site.test", "/").await.body().as_ref(),
            b"hello"
        );
        if starts_with_unix {
            assert_eq!(
                std::fs::metadata(&original)
                    .expect("socket")
                    .permissions()
                    .mode()
                    & 0o777,
                0o660
            );
            let mut socket = UnixStream::connect(&original)
                .await
                .expect("retained socket");
            socket
                .write_all(b"GET / HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n")
                .await
                .expect("request");
            let mut response = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), socket.read_to_end(&mut response))
                .await
                .expect("response deadline")
                .expect("response");
            assert!(response.starts_with(b"HTTP/1.1 200"));
            assert!(response.ends_with(b"hello"));
        }
        server.shutdown_gracefully().await.expect("shutdown");
    }
}

#[tokio::test]
async fn migrated_nginx_error_page_uses_target_headers_and_final_status() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().to_string_lossy().replace('\\', "/");
    std::fs::write(tmp.path().join("page.html"), b"installed file").expect("write static file");
    let source = format!(
        r#"
        server {{
            listen 127.0.0.1:0; server_name site.test; root "{root}";
            add_header X-Scope server always;
            add_header X-Server-Normal server-success;
            location / {{
                add_header X-Scope source always;
                add_header X-Source source always;
                error_page 404 /custom?q=error;
            }}
            location /recover/ {{
                add_header X-Scope source always;
                error_page 404 =200 /inherited;
            }}
            location /retain/ {{
                error_page 404 /inherited;
            }}
            location /alternate/ {{
                error_page 404 /gone;
            }}
            location = /custom {{
                add_header X-Scope target always;
                add_header X-Scope duplicate always;
                add_header X-Normal success;
                add_header X-Query $arg_q always;
                add_header X-Context "$uri|$request_uri" always;
                return 200 custom;
            }}
            location = /inherited {{ return 200 inherited; }}
            location = /gone {{ add_header X-Scope alternate always; return 410 alternate; }}
        }}
    "#
    );
    let report = migrate_nginx_conf(&source).expect("migrate");
    assert!(!report.has_manual_actions(), "{:?}", report.diagnostics);
    let server = ServerBuilder::new(Config::from_toml_str(&report.toml).expect("reparse"))
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = server.bound_listeners()[0].local_addr;

    let file = send_h1_get(addr, "site.test", "/page.html").await;
    assert_eq!(file.status(), StatusCode::OK);
    assert_eq!(file.body().as_ref(), b"installed file");

    for (path, status, query, success) in [
        ("/missing?q=original", StatusCode::NOT_FOUND, "error", false),
        ("/custom?q=direct", StatusCode::OK, "direct", true),
    ] {
        let response = send_h1_get(addr, "site.test", path).await;
        assert_eq!(response.status(), status, "{path}");
        assert_eq!(response.body().as_ref(), b"custom");
        assert_eq!(response.headers()["x-query"], query);
        assert_eq!(response.headers()["x-context"], format!("/custom|{path}"));
        assert!(response.headers()["content-type"] == "text/plain");
        let scope: Vec<_> = response
            .headers()
            .get_all("x-scope")
            .iter()
            .map(|value| value.to_str().expect("ASCII header"))
            .collect();
        assert_eq!(scope, ["target", "duplicate"]);
        assert!(!response.headers().contains_key("x-source"));
        assert!(!response.headers().contains_key("x-server-normal"));
        assert_eq!(response.headers().contains_key("x-normal"), success);
    }
    for (path, status, body, scope, success) in [
        (
            "/recover/missing",
            StatusCode::OK,
            "inherited",
            "server",
            true,
        ),
        (
            "/retain/missing",
            StatusCode::NOT_FOUND,
            "inherited",
            "server",
            false,
        ),
        (
            "/alternate/missing",
            StatusCode::NOT_FOUND,
            "alternate",
            "alternate",
            false,
        ),
    ] {
        let response = send_h1_get(addr, "site.test", path).await;
        assert_eq!(response.status(), status, "{path}");
        assert_eq!(response.body().as_ref(), body.as_bytes());
        assert_eq!(response.headers()["x-scope"], scope);
        assert_eq!(response.headers().get_all("x-scope").iter().count(), 1);
        assert_eq!(response.headers().contains_key("x-server-normal"), success);
    }
    server.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn migrated_nginx_error_page_keeps_target_redirect_status_and_location() {
    use std::fmt::Write as _;

    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().to_string_lossy().replace('\\', "/");
    let mut source =
        format!(r#"server {{ listen 127.0.0.1:0; server_name site.test; root "{root}";"#);
    let statuses = [301, 302, 303, 307, 308];
    let overrides = ["", "=200", "=307", "=418"];
    for code in statuses {
        let location = if matches!(code, 302 | 307) {
            "https://external.test/landing/$arg_from"
        } else {
            "/landing/$arg_from"
        };
        for (case, status_override) in overrides.iter().enumerate() {
            write!(
                source,
                r"
                location = /source-{code}-{case} {{
                    error_page 404 {status_override} /target-{code}?from=internal;
                    add_header X-Source source always;
                    return 404;
                }}"
            )
            .expect("write source location");
        }
        write!(
            source,
            r"
                location = /target-{code} {{
                    add_header X-Query $arg_from always;
                    add_header X-Redirect final;
                    return {code} {location};
                }}"
        )
        .expect("write target location");
    }
    source.push_str(
        r"
        location = /source-https { error_page 404 =307 /target-https?from=target; return 404; }
        location = /target-https { return 301 https://$host$request_uri; }
        location = /source-relative { error_page 404 =418 /target-relative?from=target; return 404; }
        location = /target-relative { absolute_redirect off; return 308 /relative; }
    }",
    );

    let report = migrate_nginx_conf(&source).expect("migrate");
    assert!(!report.has_manual_actions(), "{:?}", report.diagnostics);
    let server = ServerBuilder::new(Config::from_toml_str(&report.toml).expect("reparse"))
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = server.bound_listeners()[0].local_addr;
    for code in statuses {
        let status = StatusCode::from_u16(code).expect("valid status");
        let authority = if matches!(code, 302 | 307) {
            "https://external.test".to_owned()
        } else {
            format!("http://site.test:{}", addr.port())
        };
        for (path, args) in std::iter::once((format!("/target-{code}?from=direct"), "direct"))
            .chain(
                overrides
                    .iter()
                    .enumerate()
                    .map(|(case, _)| (format!("/source-{code}-{case}?from=original"), "internal")),
            )
        {
            let response = send_h1_get(addr, "site.test", &path).await;
            assert_eq!(response.status(), status, "{path}");
            assert_eq!(
                response.headers()["location"],
                format!("{authority}/landing/{args}"),
                "{path}"
            );
            assert_eq!(response.headers()["x-query"], args, "{path}");
            assert_eq!(response.headers()["x-redirect"], "final", "{path}");
            assert!(!response.headers().contains_key("x-source"), "{path}");
        }
    }
    let https = send_h1_get(addr, "site.test", "/source-https?from=original").await;
    assert_eq!(https.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        https.headers()["location"],
        "https://site.test/source-https?from=original"
    );
    let relative = send_h1_get(addr, "site.test", "/source-relative").await;
    assert_eq!(relative.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(relative.headers()["location"], "/relative");
    server.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn native_routes_keep_query_template_and_internal_error_page_contracts() {
    let source = r#"
[[listeners]]
id = "native"
bind = "127.0.0.1:0"
protocol = "http"

[[routes]]
listener = "native"
host = "*"
path_exact = "/legacy"
error_pages."404" = {type = "internal_uri", uri = "/render?q=old"}
action = {type = "fixed_response", status = 404, body = "fallback"}

[[routes]]
listener = "native"
host = "*"
path_exact = "/render"
action = {type = "fixed_response", status = 200, body = "path only"}

[[routes]]
listener = "native"
host = "*"
path_exact = "/render?q=old"
action = {type = "fixed_response", status = 200, body = "legacy target"}

[[routes]]
listener = "native"
host = "*"
path_exact = "/rewrite"
rewrites = [{pattern = "^/rewrite$", replacement = "/target?q=with space", flag = "break"}]
add_headers = [{name = "X-Template", value = "$arg_q|$is_args|$args"}]
action = {type = "fixed_response", status = 200, body = "native rewrite"}
"#;
    let server = ServerBuilder::new(Config::from_toml_str(source).expect("native config"))
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = server.bound_listeners()[0].local_addr;
    let error = send_h1_get(addr, "site.test", "/legacy").await;
    assert_eq!(error.status(), StatusCode::NOT_FOUND);
    assert_eq!(error.body().as_ref(), b"legacy target");
    let rewritten = send_h1_get(addr, "site.test", "/rewrite?q=original").await;
    assert_eq!(rewritten.status(), StatusCode::OK);
    assert_eq!(
        rewritten.headers()["x-template"],
        "$arg_q|$is_args|q=original"
    );
    assert_eq!(rewritten.body().as_ref(), b"native rewrite");
    server.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn admin_client_cross_platform_and_production_config_validation() {
    use gateaegis_core::admin::AdminClient;
    use gateaegis_core::cache::PurgeMode;
    use gateaegis_core::config::CacheConfig;
    use gateaegis_platform::AdminEndpoint;
    use std::path::PathBuf;

    // 1. Verify BOTH shipped reference configurations:
    //    - `examples/gateaegis.quickstart.toml` passes full `preflight_check()` out of the box!
    //    - `examples/gateaegis.production.toml` passes full schema & semantic `Config::from_toml_str`!
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let quickstart_path = manifest_dir.join("../../examples/gateaegis.quickstart.toml");
    let quickstart_cfg =
        Config::load_file(&quickstart_path).expect("quickstart example TOML must parse");
    quickstart_cfg
        .preflight_check()
        .expect("quickstart example TOML must pass full preflight_check on a clean clone");

    let prod_toml_path = manifest_dir.join("../../examples/gateaegis.production.toml");
    let prod_src = std::fs::read_to_string(&prod_toml_path)
        .expect("examples/gateaegis.production.toml must exist");
    let prod_cfg =
        Config::from_toml_str(&prod_src).expect("production example TOML must validate cleanly");
    assert!(prod_cfg.admin.is_some());
    assert!(prod_cfg.listeners.iter().any(|l| l.enable_http3));
    assert!(prod_cfg.caches.values().any(|c| c.encrypt_l2_at_rest));

    // 2. Verify AdminClient end-to-end over LoopbackToken (healthz, metrics, reload, cache purge).
    let tmp = std::env::temp_dir().join(format!("gateaegis-admin-it-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let cfg_path = tmp.join("gateaegis.toml");
    let token_path = tmp.join("admin.token");

    let mut caches = BTreeMap::new();
    caches.insert(
        "edge".to_string(),
        CacheConfig {
            memory_max_bytes: 1024 * 1024,
            disk_dir: None,
            disk_max_bytes: 0,
            max_object_bytes: 65536,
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
        admin: Some(AdminEndpoint::LoopbackToken {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            token_file: token_path.clone(),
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
        caches,
        routes: vec![RouteConfig {
            id: Some("ping".to_string()),
            listener: "http".to_string(),
            host: "admin-test.local".to_string(),
            path_exact: Some("/ping".to_string()),
            path_prefix: None,
            path_suffix: None,
            strip_prefix: None,
            propagate_pqc_headers: false,
            rate_limit: None,
            action: RouteAction::FixedResponse {
                status: 200,
                body: "v1".to_string(),
                content_type: "text/plain".to_string(),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };
    std::fs::write(&cfg_path, toml::to_string(&cfg).expect("toml")).expect("write cfg");

    let handle = ServerBuilder::new(cfg.clone())
        .with_config_path(&cfg_path)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let http_addr = handle.bound_listeners()[0].local_addr;
    let bound_admin = handle.bound_admin().expect("admin active");
    let admin_addr = bound_admin.local_addr.expect("loopback admin addr");

    let client = AdminClient::new(AdminEndpoint::LoopbackToken {
        bind: admin_addr,
        token_file: token_path.clone(),
    })
    .expect("admin client");

    let hz1 = client.healthz().await.expect("healthz");
    assert_eq!(hz1.status, "ok");
    assert_eq!(hz1.generation, 1);

    let prom = client.metrics().await.expect("metrics");
    assert!(prom.contains("gateaegis_"));

    // Update config on disk to v2 and trigger atomic reload through AdminClient!
    let mut cfg_v2 = cfg;
    cfg_v2.routes[0].action = RouteAction::FixedResponse {
        status: 200,
        body: "v2".to_string(),
        content_type: "text/plain".to_string(),
    };
    std::fs::write(&cfg_path, toml::to_string(&cfg_v2).expect("toml")).expect("write v2");

    let outcome = client.reload(true).await.expect("reload via AdminClient");
    assert_eq!(outcome.generation, 2);
    let r2 = send_h1_get(http_addr, "admin-test.local", "/ping").await;
    assert_eq!(r2.body().as_ref(), b"v2");

    let purged = client
        .purge_cache("edge", PurgeMode::Prefix, "admin-test.local/")
        .await
        .expect("purge via AdminClient");
    assert_eq!(purged, 0);

    // Unknown cache must surface a clear error without panicking.
    assert!(
        client
            .purge_cache("does-not-exist", PurgeMode::Exact, "x")
            .await
            .is_err()
    );

    handle.shutdown_gracefully().await.expect("shutdown");

    // 3. Also test OS-native AdminTransport (Windows Named Pipe on Windows, Unix Socket on Unix).
    #[cfg(windows)]
    let native_ep = AdminEndpoint::WindowsNamedPipe {
        name: format!(r"\\.\pipe\gateaegis-admin-test-{}", std::process::id()),
    };
    #[cfg(unix)]
    let uds_tmp = std::path::PathBuf::from(format!("/tmp/ga-adm-{}", std::process::id()));
    #[cfg(unix)]
    let native_ep = {
        let _ = std::fs::remove_dir_all(&uds_tmp);
        std::fs::create_dir_all(&uds_tmp).expect("mkdir uds_tmp");
        AdminEndpoint::UnixSocket {
            path: uds_tmp.join("a.sock"),
        }
    };

    let native_cfg = Config {
        admin: Some(native_ep.clone()),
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
    let native_handle = ServerBuilder::new(native_cfg)
        .build()
        .expect("native build")
        .start()
        .await
        .expect("native start");
    let native_client = AdminClient::new(native_ep).expect("native admin client");
    let native_hz = native_client.healthz().await.expect("native healthz");
    assert_eq!(native_hz.status, "ok");
    assert_eq!(native_hz.generation, 1);
    native_handle
        .shutdown_gracefully()
        .await
        .expect("native shutdown");

    #[cfg(unix)]
    let _ = std::fs::remove_dir_all(&uds_tmp);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn admin_startup_preserves_existing_token_when_bind_fails() {
    use gateaegis_platform::AdminEndpoint;

    let blocker = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind admin port blocker");
    let occupied_admin_addr = blocker.local_addr().expect("blocker local addr");

    let tmp = unique_temp_dir("admin-bind-failure");
    let token_path = tmp.join("admin.token");
    std::fs::write(&token_path, b"existing-token").expect("write existing token");

    let cfg = Config {
        admin: Some(AdminEndpoint::LoopbackToken {
            bind: occupied_admin_addr,
            token_file: token_path.clone(),
        }),
        listeners: vec![ListenerConfig {
            id: "http".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        ..Config::default()
    };

    let server = ServerBuilder::new(cfg).build().expect("build");
    let err = server
        .start()
        .await
        .err()
        .expect("occupied admin bind must fail");
    assert!(
        matches!(&err, gateaegis_core::Error::Io { source, .. }
            if source.kind() == std::io::ErrorKind::AddrInUse),
        "unexpected startup error: {err}"
    );
    assert_eq!(
        std::fs::read(&token_path).expect("read existing token"),
        b"existing-token"
    );

    std::fs::remove_dir_all(&tmp).expect("remove");
}

#[tokio::test]
#[allow(clippy::too_many_lines, clippy::items_after_statements)]
async fn audit_hardening_drain_reload_cache_retry_head_range_and_resumption() {
    use gateaegis_core::config::{CacheConfig, UpstreamConfig, UpstreamEndpointConfig};
    use gateaegis_core::lb::{ConsistentHashKey, LbPolicyKind};
    use gateaegis_core::migrate_nginx::{MigrationSeverity, migrate_nginx_conf};
    use gateaegis_core::proxy::{RetryPolicyConfig, UpstreamHttpVersion, UpstreamScheme};
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. Verify `migrate_nginx_conf` natively maps `^~` -> `path_prefix_priority`
    //    and `~` -> `path_regex` while emitting only real `ProxyHandler` hooks for custom rewrites.
    let nginx_src = r"
        server {
            listen 80;
            server_name mig.example;
            location ^~ /static/ { root /var/www; }
            location ~ \.php$ { proxy_pass http://127.0.0.1:9001/custom; }
        }
    ";
    let mig = migrate_nginx_conf(nginx_src).expect("migrate");
    assert!(mig.has_manual_actions());
    for d in &mig.diagnostics {
        assert!(
            !d.message.contains("upstream_request_filter") && !d.message.contains("upstream_peer"),
            "diagnostic referenced nonexistent hook: {}",
            d.message
        );
    }
    assert!(
        mig.config
            .routes
            .iter()
            .any(|r| r.path_prefix_priority.as_deref() == Some("/static/"))
    );
    assert!(
        mig.config
            .routes
            .iter()
            .any(|r| r.path_regex.as_deref() == Some(r"\.php$"))
    );
    assert!(mig.diagnostics.iter().any(|d| {
        d.severity == MigrationSeverity::ManualActionRequired && d.directive == "proxy_pass"
    }));

    // 2. Upstream test origin supporting:
    //    - `/item`: versioned cacheable resource incremented on `POST /item` (G5)
    //    - `/retry503`: returns `503` + `Retry-After: 7` + custom body (G10)
    //    - `/stream-drain`: slow multi-chunk streaming response (G2)
    let version = Arc::new(AtomicUsize::new(1));
    let version_srv = Arc::clone(&version);
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("origin bind");
    let origin_addr = origin.local_addr().expect("origin addr");
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = origin.accept().await else {
                break;
            };
            let ver = Arc::clone(&version_srv);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let ver = Arc::clone(&ver);
                    async move {
                        match (req.method().clone(), req.uri().path()) {
                            (Method::POST, "/item") => {
                                ver.fetch_add(1, Ordering::AcqRel);
                                let resp =
                                    Response::new(GateBody::full(Bytes::from_static(b"updated")));
                                Ok::<_, core::convert::Infallible>(resp)
                            }
                            (_, "/item") => {
                                let v = ver.load(Ordering::Acquire);
                                let mut resp = Response::new(GateBody::full(Bytes::from(format!(
                                    "item-v{v}-payload"
                                ))));
                                resp.headers_mut().insert(
                                    "cache-control",
                                    HeaderValue::from_static("public, max-age=300"),
                                );
                                Ok(resp)
                            }
                            (_, "/retry503") => {
                                let mut resp = Response::new(GateBody::full(Bytes::from_static(
                                    b"origin-maintenance-body",
                                )));
                                *resp.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                                resp.headers_mut()
                                    .insert("retry-after", HeaderValue::from_static("7"));
                                Ok(resp)
                            }
                            (_, "/stream-drain") => {
                                let (tx, rx) = tokio::sync::mpsc::channel(4);
                                tokio::spawn(async move {
                                    let _ = tx
                                        .send(Ok(http_body::Frame::data(Bytes::from_static(
                                            b"chunk1-",
                                        ))))
                                        .await;
                                    tokio::time::sleep(Duration::from_millis(80)).await;
                                    let _ = tx
                                        .send(Ok(http_body::Frame::data(Bytes::from_static(
                                            b"chunk2-complete",
                                        ))))
                                        .await;
                                });
                                struct ChanBody(
                                    tokio::sync::mpsc::Receiver<
                                        Result<
                                            http_body::Frame<Bytes>,
                                            gateaegis_core::body::BodyError,
                                        >,
                                    >,
                                );
                                impl http_body::Body for ChanBody {
                                    type Data = Bytes;
                                    type Error = gateaegis_core::body::BodyError;
                                    fn poll_frame(
                                        mut self: core::pin::Pin<&mut Self>,
                                        cx: &mut core::task::Context<'_>,
                                    ) -> core::task::Poll<
                                        Option<Result<http_body::Frame<Bytes>, Self::Error>>,
                                    > {
                                        self.0.poll_recv(cx)
                                    }
                                }
                                Ok(Response::new(GateBody::from_body(ChanBody(rx))))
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
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let tmp = unique_temp_dir("audit-hardening-it");
    let l2_dir = tmp.join("l2");
    let mut caches = BTreeMap::new();
    caches.insert(
        "c1".to_string(),
        CacheConfig {
            memory_max_bytes: 64 * 1024,
            disk_dir: Some(l2_dir.clone()),
            disk_max_bytes: 1024 * 1024,
            max_object_bytes: 16 * 1024,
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

    let (cert_der, key_der) = self_signed_ed25519("audit.example", 901);
    let policy_spec = TlsPolicySpec {
        policy: TlsProfileKind::Compatible,
        min_version: MinTlsVersion::Tls13,
        allow_rsa_signing: false,
    };
    let loaded =
        load_certificate_from_der("audit-cert", vec![cert_der.clone()], key_der, &policy_spec)
            .expect("cert");
    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("compat".to_string(), policy_spec.clone());

    let base_cfg = Config {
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
                tls_profile: Some("compat".to_string()),
                strict_sni: true,
                certificates: Vec::new(),
                client_auth_trust_bundle: None,
                enable_http3: false,
                quic_require_retry: false,
                ..ListenerConfig::default()
            },
        ],
        upstreams: vec![UpstreamConfig {
            id: "orig".to_string(),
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
            retry: RetryPolicyConfig {
                max_retries: 2,
                retry_budget_percent: 20,
                backoff_base_ms: 5,
                total_timeout_ms: 5_000,
            },
            adaptive: gateaegis_core::adaptive::AdaptiveTrafficConfig::default(),
            health_check: None,
            passive_unhealthy_threshold: 10,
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
        routes: vec![
            RouteConfig {
                id: Some("cached_proxy".to_string()),
                listener: "http".to_string(),
                host: "audit.example".to_string(),
                path_exact: Some("/item".to_string()),
                path_prefix: None,
                path_suffix: None,
                strip_prefix: None,
                propagate_pqc_headers: false,
                rate_limit: None,
                action: RouteAction::Proxy {
                    upstream: "orig".to_string(),
                    cache: Some("c1".to_string()),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("direct_proxy".to_string()),
                listener: "http".to_string(),
                host: "audit.example".to_string(),
                path_exact: None,
                path_prefix: Some("/".to_string()),
                path_suffix: None,
                strip_prefix: None,
                propagate_pqc_headers: false,
                rate_limit: None,
                action: RouteAction::Proxy {
                    upstream: "orig".to_string(),
                    cache: None,
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("https_ok".to_string()),
                listener: "https".to_string(),
                host: "audit.example".to_string(),
                path_exact: None,
                path_prefix: Some("/".to_string()),
                path_suffix: None,
                strip_prefix: None,
                propagate_pqc_headers: false,
                rate_limit: None,
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "tls-ok".to_string(),
                    content_type: "text/plain".to_string(),
                },
                ..RouteConfig::default()
            },
        ],
        ..Config::default()
    };

    let handle = ServerBuilder::new(base_cfg.clone())
        .with_in_memory_certificate("audit-cert", vec!["audit.example".to_string()], loaded)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let plain_addr = handle.bound_listeners()[0].local_addr;
    let tls_addr = handle.bound_listeners()[1].local_addr;

    // 3. Populate encrypted L2 cache, verify HIT + G17 HEAD+Range returns 200 (not 206)!
    let r1 = send_h1_get(plain_addr, "audit.example", "/item").await;
    assert_eq!(r1.body().as_ref(), b"item-v1-payload");
    assert_eq!(r1.headers().get("x-cache").expect("x-cache"), "MISS");

    let r2 = send_h1_get(plain_addr, "audit.example", "/item").await;
    assert_eq!(r2.body().as_ref(), b"item-v1-payload");
    assert_eq!(r2.headers().get("x-cache").expect("x-cache"), "HIT");

    // G17: `HEAD /item` with `Range: bytes=0-3` MUST return `200 OK`, never `206 Partial Content`.
    {
        let tcp = TcpStream::connect(plain_addr).await.expect("tcp");
        let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .expect("h1");
        tokio::spawn(async move {
            let _ = c.await;
        });
        let head_resp = s
            .send_request(
                Request::builder()
                    .method(Method::HEAD)
                    .uri("/item")
                    .header("host", "audit.example")
                    .header("range", "bytes=0-3")
                    .body(Full::new(Bytes::new()))
                    .expect("req"),
            )
            .await
            .expect("head");
        assert_eq!(head_resp.status(), StatusCode::OK);
    }

    // 4. G3 & G4:
    //    (a) Reject changing startup-only `max_connections` on hot reload!
    let mut bad_limits = base_cfg.clone();
    bad_limits.limits.max_connections += 1;
    assert!(handle.reload_config(bad_limits, false).await.is_err());

    //    (b) Reject reload with changed cache config + invalid static root, and verify live
    //        encrypted L2 cache files are COMPLETELY UNTOUCHED!
    // A HIT can come from L1 while the blocking L2 writer still owns the
    // temporary file. Wait for publication, then compare the actual files.
    let snapshot_l2 = || {
        std::fs::read_dir(&l2_dir)
            .expect("l2 dir")
            .map(|entry| entry.expect("l2 file").path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "cache"))
            .map(|path| {
                let content = std::fs::read(&path).expect("published cache file");
                (path, content)
            })
            .collect::<BTreeMap<_, _>>()
    };
    let l2_files_before = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let files = snapshot_l2();
            if !files.is_empty() {
                break files;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("L2 entry was never published");

    let mut bad_reload = base_cfg.clone();
    bad_reload
        .caches
        .get_mut("c1")
        .expect("c1")
        .memory_max_bytes = 128 * 1024;
    bad_reload.routes.push(RouteConfig {
        id: Some("bad_static".to_string()),
        listener: "http".to_string(),
        host: "audit.example".to_string(),
        path_exact: Some("/missing".to_string()),
        path_prefix: None,
        path_suffix: None,
        strip_prefix: None,
        propagate_pqc_headers: false,
        rate_limit: None,
        action: RouteAction::StaticFiles {
            root: tmp.join("nonexistent-static-dir"),
            index: "index.html".to_string(),
            precompressed: false,
            dynamic_compression: false,
            autoindex: gateaegis_core::static_files::AutoIndexFormat::Off,
            mime_types: std::collections::BTreeMap::new(),
            default_type: None,
        },
        ..RouteConfig::default()
    });
    assert!(handle.reload_config(bad_reload, false).await.is_err());
    assert_eq!(snapshot_l2(), l2_files_before);

    // 5. G5: `POST /item` MUST invalidate cached `/item` immediately per RFC 9111 §4.4!
    {
        let tcp = TcpStream::connect(plain_addr).await.expect("tcp");
        let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .expect("h1");
        tokio::spawn(async move {
            let _ = c.await;
        });
        let post_resp = s
            .send_request(
                Request::builder()
                    .method(Method::POST)
                    .uri("/item")
                    .header("host", "audit.example")
                    .body(Full::new(Bytes::new()))
                    .expect("req"),
            )
            .await
            .expect("post");
        assert_eq!(post_resp.status(), StatusCode::OK);
    }
    let r_after_post = send_h1_get(plain_addr, "audit.example", "/item").await;
    assert_eq!(r_after_post.body().as_ref(), b"item-v2-payload");
    assert_eq!(
        r_after_post.headers().get("x-cache").expect("x-cache"),
        "MISS"
    );

    // 6. G10: Single endpoint returning `503` + `Retry-After: 7` + body MUST be preserved intact!
    let r503 = send_h1_get(plain_addr, "audit.example", "/retry503").await;
    assert_eq!(r503.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r503.headers().get("retry-after").expect("retry-after"), "7");
    assert_eq!(r503.body().as_ref(), b"origin-maintenance-body");

    // 7. G9: Real TLS 1.3 session resumption across unchanged reload vs forced rotation!
    let (client_cfg, _) =
        build_tcp_client_config(&policy_spec, &[cert_der], None, vec![b"http/1.1".to_vec()])
            .expect("client cfg");
    let connector = TlsConnector::from(Arc::new(client_cfg));

    // Handshake #1 (cold) -> receives NewSessionTicket
    let s1 = connector
        .connect(
            parse_sni_server_name("audit.example").expect("sni"),
            TcpStream::connect(tls_addr).await.expect("tcp"),
        )
        .await
        .expect("tls1");
    let (mut h1_s, h1_c) = hyper::client::conn::http1::handshake(TokioIo::new(s1))
        .await
        .expect("h1");
    tokio::spawn(async move {
        let _ = h1_c.await;
    });
    let _ = h1_s
        .send_request(
            Request::builder()
                .uri("/")
                .header("host", "audit.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
        .expect("r")
        .into_body()
        .collect()
        .await;

    // Reload WITHOUT forced rotation -> TLS session state preserved -> Handshake #2 resumes!
    let outcome_preserve = handle
        .reload_config(base_cfg.clone(), false)
        .await
        .expect("reload");
    assert!(
        outcome_preserve
            .tls_preserved
            .contains(&"https".to_string())
    );
    let s2 = connector
        .connect(
            parse_sni_server_name("audit.example").expect("sni"),
            TcpStream::connect(tls_addr).await.expect("tcp"),
        )
        .await
        .expect("tls2");
    assert!(
        s2.get_ref().1.handshake_kind() == Some(rustls::HandshakeKind::Resumed),
        "expected resumed TLS 1.3 handshake after identity-preserving reload, got {:?}",
        s2.get_ref().1.handshake_kind()
    );
    drop(s2);

    // Reload WITH forced rotation -> TLS session store rotated -> Handshake #3 MUST be Full!
    let outcome_rotate = handle
        .reload_config(base_cfg, true)
        .await
        .expect("reload rotate");
    assert!(outcome_rotate.tls_rebuilt.contains(&"https".to_string()));
    let s3 = connector
        .connect(
            parse_sni_server_name("audit.example").expect("sni"),
            TcpStream::connect(tls_addr).await.expect("tcp"),
        )
        .await
        .expect("tls3");
    assert_eq!(
        s3.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Full),
        "expected full TLS 1.3 handshake after forced session rotation"
    );
    drop(s3);

    // 8. G2: Graceful shutdown MUST NOT truncate an in-flight slow streaming response body!
    let stream_task = tokio::spawn(async move {
        let resp = send_h1_get(plain_addr, "audit.example", "/stream-drain").await;
        (resp.status(), resp.into_body())
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (sh_res, body_res) = tokio::join!(handle.shutdown_gracefully(), stream_task);
    sh_res.expect("graceful shutdown");
    let (st, full_body) = body_res.expect("stream join");
    assert_eq!(st, StatusCode::OK);
    assert_eq!(full_body.as_ref(), b"chunk1-chunk2-complete");

    let _ = std::fs::remove_dir_all(&tmp);
}

async fn send_h1_get(addr: SocketAddr, host: &str, path: &str) -> Response<Bytes> {
    send_h1_get_with_headers(addr, host, path, &[]).await
}

async fn send_h1_get_with_headers(
    addr: SocketAddr,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Response<Bytes> {
    send_h1_method(addr, host, path, Method::GET, headers).await
}

async fn send_h1_method(
    addr: SocketAddr,
    host: &str,
    path: &str,
    method: Method,
    headers: &[(&str, &str)],
) -> Response<Bytes> {
    let tcp = TcpStream::connect(addr).await.expect("tcp");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("h1");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", host);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let resp = sender
        .send_request(request.body(Full::new(Bytes::new())).expect("req"))
        .await
        .expect("resp");
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.expect("body").to_bytes();
    Response::from_parts(parts, bytes)
}

#[tokio::test]
async fn h2_fixed_response_drains_and_enforces_body_limit() {
    let policy_spec = TlsPolicySpec {
        policy: TlsProfileKind::Compatible,
        min_version: MinTlsVersion::Tls13,
        allow_rsa_signing: false,
    };
    let (cert_der, key_der) = self_signed_ed25519("h2fixed.example", 9101);
    let loaded = load_certificate_from_der(
        "h2fixed_cert",
        vec![cert_der.clone()],
        key_der,
        &policy_spec,
    )
    .expect("cert bundle");

    let mut cfg = Config::default();
    cfg.limits.max_body_bytes = 64;
    cfg.tls_profiles
        .insert("edge".to_string(), policy_spec.clone());
    cfg.listeners.push(ListenerConfig {
        id: "https".to_string(),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        protocol: ListenerProtocol::Https,
        tls_profile: Some("edge".to_string()),
        strict_sni: true,
        certificates: vec!["h2fixed_cert".to_string()],
        ..ListenerConfig::default()
    });
    cfg.routes.push(RouteConfig {
        id: Some("fixed_root".to_string()),
        listener: "https".to_string(),
        host: "h2fixed.example".to_string(),
        path_prefix: Some("/".to_string()),
        action: RouteAction::FixedResponse {
            status: 200,
            body: "fixed-ok".to_string(),
            content_type: "text/plain".to_string(),
        },
        ..RouteConfig::default()
    });

    let handle = ServerBuilder::new(cfg)
        .with_in_memory_certificate("h2fixed_cert", vec!["h2fixed.example".to_string()], loaded)
        .build()
        .expect("build server")
        .start()
        .await
        .expect("start server");
    let addr = handle.bound_listeners()[0].local_addr;

    let (client_cfg, _) = build_tcp_client_config(
        &policy_spec,
        core::slice::from_ref(&cert_der),
        None,
        vec![b"h2".to_vec()],
    )
    .expect("client cfg");
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tls_stream = connector
        .connect(
            parse_sni_server_name("h2fixed.example").expect("sni"),
            TcpStream::connect(addr).await.expect("tcp"),
        )
        .await
        .expect("tls");

    let (mut h2_tx, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await
            .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // 1. Valid streamed POST body within limit drains cleanly and returns 200.
    let ok_req = Request::builder()
        .version(Version::HTTP_2)
        .method(Method::POST)
        .uri("https://h2fixed.example/")
        .body(VecChunkBody {
            chunks: vec![Bytes::from_static(b"small-body")].into(),
        })
        .expect("ok req");
    let ok_resp = h2_tx.send_request(ok_req).await.expect("ok resp");
    assert_eq!(ok_resp.status(), StatusCode::OK);
    assert_eq!(
        ok_resp.collect().await.expect("body").to_bytes(),
        Bytes::from_static(b"fixed-ok")
    );

    // 2. Streamed POST body without Content-Length exceeding max_body_bytes (64) must return 413.
    let big_req = Request::builder()
        .version(Version::HTTP_2)
        .method(Method::POST)
        .uri("https://h2fixed.example/")
        .body(VecChunkBody {
            chunks: vec![Bytes::from(vec![b'x'; 40]), Bytes::from(vec![b'y'; 40])].into(),
        })
        .expect("big req");
    let big_resp = h2_tx.send_request(big_req).await.expect("big resp");
    assert_eq!(big_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    drop(h2_tx);
    handle.shutdown_gracefully().await.expect("shutdown");
}

struct VecChunkBody {
    chunks: std::collections::VecDeque<Bytes>,
}

impl http_body::Body for VecChunkBody {
    type Data = Bytes;
    type Error = core::convert::Infallible;

    fn poll_frame(
        mut self: core::pin::Pin<&mut Self>,
        _cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        core::task::Poll::Ready(
            self.chunks
                .pop_front()
                .map(|b| Ok(http_body::Frame::data(b))),
        )
    }
}

enum TestH2Body {
    Empty,
    Pending,
    EmptyDataFlood(core::pin::Pin<Box<tokio::time::Sleep>>),
}

impl http_body::Body for TestH2Body {
    type Data = Bytes;
    type Error = core::convert::Infallible;

    fn poll_frame(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            Self::Empty => core::task::Poll::Ready(None),
            Self::Pending => core::task::Poll::Pending,
            Self::EmptyDataFlood(sleep) => {
                if sleep.as_mut().poll(cx).is_ready() {
                    sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + Duration::from_millis(25));
                    core::task::Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::new()))))
                } else {
                    core::task::Poll::Pending
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Empty)
    }
}

#[tokio::test]
async fn h2_fixed_response_stalled_stream_times_out_408_and_releases_conn_limit() {
    let policy_spec = TlsPolicySpec {
        policy: TlsProfileKind::Compatible,
        min_version: MinTlsVersion::Tls13,
        allow_rsa_signing: false,
    };
    let (cert_der, key_der) = self_signed_ed25519("h2stall.example", 9102);
    let loaded = load_certificate_from_der(
        "h2stall_cert",
        vec![cert_der.clone()],
        key_der,
        &policy_spec,
    )
    .expect("cert bundle");

    let mut cfg = Config::default();
    cfg.limits.idle_timeout_ms = 200;
    cfg.tls_profiles
        .insert("edge".to_string(), policy_spec.clone());
    cfg.conn_limits.insert(
        "one_slot".to_string(),
        gateaegis_core::ConnLimitConfig {
            max_concurrent: 1,
            key: gateaegis_core::RateLimitKey::Global,
            max_entries: 64,
            status: 503,
        },
    );
    cfg.listeners.push(ListenerConfig {
        id: "https".to_string(),
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        protocol: ListenerProtocol::Https,
        tls_profile: Some("edge".to_string()),
        strict_sni: true,
        certificates: vec!["h2stall_cert".to_string()],
        ..ListenerConfig::default()
    });
    cfg.routes.push(RouteConfig {
        id: Some("limited_fixed".to_string()),
        listener: "https".to_string(),
        host: "h2stall.example".to_string(),
        path_exact: Some("/limited".to_string()),
        conn_limit: Some("one_slot".to_string()),
        action: RouteAction::FixedResponse {
            status: 200,
            body: "ok".to_string(),
            content_type: "text/plain".to_string(),
        },
        ..RouteConfig::default()
    });
    cfg.routes.push(RouteConfig {
        id: Some("keepalive_fixed".to_string()),
        listener: "https".to_string(),
        host: "h2stall.example".to_string(),
        path_exact: Some("/ping".to_string()),
        action: RouteAction::FixedResponse {
            status: 200,
            body: "pong".to_string(),
            content_type: "text/plain".to_string(),
        },
        ..RouteConfig::default()
    });

    let handle = ServerBuilder::new(cfg)
        .with_in_memory_certificate("h2stall_cert", vec!["h2stall.example".to_string()], loaded)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    let (client_cfg, _) = build_tcp_client_config(
        &policy_spec,
        core::slice::from_ref(&cert_der),
        None,
        vec![b"h2".to_vec()],
    )
    .expect("client cfg");
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tls_stream = connector
        .connect(
            parse_sni_server_name("h2stall.example").expect("sni"),
            TcpStream::connect(addr).await.expect("tcp"),
        )
        .await
        .expect("tls");

    let (mut h2_tx, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await
            .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // Stream 1: POST /limited without END_STREAM — stalls holding `one_slot` conn_limit.
    let mut stalled_tx = h2_tx.clone();
    let stalled_task = tokio::spawn(async move {
        let req = Request::builder()
            .version(Version::HTTP_2)
            .method(Method::POST)
            .uri("https://h2stall.example/limited")
            .body(TestH2Body::Pending)
            .expect("stalled req");
        stalled_tx.send_request(req).await.expect("stalled resp")
    });

    // Keep the shared HTTP/2 connection continuously active on another stream so connection-level
    // `IdleTimeoutIo` never fires while Stream 1 is stalled.
    let stop_pings = Arc::new(core::sync::atomic::AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop_pings);
    let mut ping_tx = h2_tx.clone();
    let ping_task = tokio::spawn(async move {
        let mut pings_ok = 0usize;
        while !stop_flag.load(Ordering::Relaxed) {
            let req = Request::builder()
                .version(Version::HTTP_2)
                .method(Method::GET)
                .uri("https://h2stall.example/ping")
                .body(TestH2Body::Empty)
                .expect("ping req");
            let resp = ping_tx.send_request(req).await.expect("ping send");
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.collect().await.expect("ping body").to_bytes();
            assert_eq!(body, Bytes::from_static(b"pong"));
            pings_ok += 1;
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(pings_ok > 0, "keepalive ping stream must execute");
    });

    // Wait briefly until Stream 1 is actively holding `one_slot` (concurrent GET gets 503).
    let mut saw_503 = false;
    for _ in 0..20 {
        let probe = Request::builder()
            .version(Version::HTTP_2)
            .method(Method::GET)
            .uri("https://h2stall.example/limited")
            .body(TestH2Body::Empty)
            .expect("probe");
        let resp = h2_tx.send_request(probe).await.expect("probe resp");
        if resp.status() == StatusCode::SERVICE_UNAVAILABLE {
            saw_503 = true;
            let _ = resp.collect().await;
            break;
        }
        let _ = resp.collect().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(saw_503, "stalled stream must hold conn_limit slot");

    // Stream 1 MUST time out with 408 even though `/ping` keeps the H2 connection busy.
    let stalled_resp = tokio::time::timeout(Duration::from_secs(2), stalled_task)
        .await
        .expect("stalled stream must time out promptly")
        .expect("stalled join");
    assert_eq!(stalled_resp.status(), StatusCode::REQUEST_TIMEOUT);
    let _ = stalled_resp.collect().await;

    stop_pings.store(true, Ordering::Relaxed);
    ping_task.await.expect("ping task join");

    // Immediately after Stream 1 times out, `one_slot` MUST be released so a fresh request succeeds.
    let after = Request::builder()
        .version(Version::HTTP_2)
        .method(Method::GET)
        .uri("https://h2stall.example/limited")
        .body(TestH2Body::Empty)
        .expect("after");
    let after_resp = h2_tx.send_request(after).await.expect("after resp");
    assert_eq!(after_resp.status(), StatusCode::OK);
    assert_eq!(
        after_resp.collect().await.expect("body").to_bytes(),
        Bytes::from_static(b"ok")
    );

    // Stream 2: repeated zero-length DATA frames without byte progress MUST ALSO time out with
    // 408 and release `one_slot`.
    let mut empty_tx = h2_tx.clone();
    let empty_task = tokio::spawn(async move {
        let req = Request::builder()
            .version(Version::HTTP_2)
            .method(Method::POST)
            .uri("https://h2stall.example/limited")
            .body(TestH2Body::EmptyDataFlood(Box::pin(tokio::time::sleep(
                Duration::from_millis(25),
            ))))
            .expect("empty flood req");
        empty_tx.send_request(req).await.expect("empty flood resp")
    });
    let empty_resp = tokio::time::timeout(Duration::from_secs(2), empty_task)
        .await
        .expect("empty-DATA stream must time out promptly")
        .expect("empty flood join");
    assert_eq!(empty_resp.status(), StatusCode::REQUEST_TIMEOUT);
    let _ = empty_resp.collect().await;

    let reuse = Request::builder()
        .version(Version::HTTP_2)
        .method(Method::GET)
        .uri("https://h2stall.example/limited")
        .body(TestH2Body::Empty)
        .expect("reuse");
    let reuse_resp = h2_tx.send_request(reuse).await.expect("reuse resp");
    assert_eq!(reuse_resp.status(), StatusCode::OK);
    assert_eq!(
        reuse_resp.collect().await.expect("reuse body").to_bytes(),
        Bytes::from_static(b"ok")
    );

    drop(h2_tx);
    handle.shutdown_gracefully().await.expect("shutdown");
}
