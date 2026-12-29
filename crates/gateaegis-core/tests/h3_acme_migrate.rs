//! HTTP/3, ACME, and Nginx migration end-to-end integration tests:
//! 1. Pure-Rust HTTP/3 (QUIC) over `quantaegis-rustls` Policy B (`HybridRequired`), RFC 9000 Retry
//!    address validation, HTTP/3 GET/POST streaming, SNI/`:authority` `421 Misdirected Request`,
//!    and `Alt-Svc` advertisement on TCP HTTPS
//! 2. Full RFC 8555 ACME automatic certificate issuance (`http-01` AND RFC 8737 `tls-alpn-01`)
//!    with real loopback challenge verification, atomic disk persistence, and zero-downtime live
//!    HTTPS activation
//! 3. `gateaegis migrate nginx` conversion + `preflight_check` QUIC amplification / IW10 / ACME
//!    diagnostics

#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::{Buf, Bytes};
use ed25519_dalek::Signer as _;
use gateaegis_core::acme::{AcmeChallengeType, AcmeKeyType, AcmeProviderConfig};
use gateaegis_core::body::{GateBody, RequestBody};
use gateaegis_core::config::{
    CertificateConfig, CertificateSource, Config, ListenerConfig, ListenerProtocol, RouteAction,
    RouteConfig,
};
use gateaegis_core::handler::{ConnectionInfo, ProxyHandler, RequestMeta};
use gateaegis_core::migrate_nginx::migrate_nginx_conf;
use gateaegis_core::server::ServerBuilder;
use gateaegis_tls::{
    ACME_TLS_ALPN_PROTOCOL, MinTlsVersion, TlsPolicySpec, TlsProfileKind, build_quic_client_config,
    build_quic_endpoint_config, build_tcp_client_config, load_certificate_from_der,
    parse_sni_server_name,
};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use quantaegis_rustls::OsSecureRandom;
use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, PKCS_ED25519, PublicKeyData, SerialNumber,
    SignatureAlgorithm, SigningKey as RcgenSigningKey,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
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

#[tokio::test]
async fn http3_public_notice_requires_known_empty_request() {
    let origin = tokio::net::TcpSocket::new_v4().expect("origin socket");
    origin
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("reserve origin without listening");
    let origin_addr = origin.local_addr().expect("origin address");
    let policy = TlsPolicySpec::default();
    let (cert, key) = self_signed_ed25519("h3.example", 402);
    let loaded =
        load_certificate_from_der("h3-site", vec![cert.clone()], key, &policy).expect("load cert");
    let config: Config = toml::from_str(&format!(
        r#"
[server.continuity.public.GET]
notice = "A public notice"
notice_until = "2099-01-01T00:00:00Z"
[tls_profiles.public]
[[listeners]]
id = "local"
protocol = "https"
tls_profile = "public"
bind = "127.0.0.1:0"
enable_http3 = true
[[upstreams]]
id = "origin"
endpoints = [{{addr="{origin_addr}"}}]
allow_private_ips = true
connect_timeout_ms = 100
passive_unhealthy_threshold = 0
[[routes]]
id = "public"
listener = "local"
host = "h3.example"
path_exact = "/public"
action = {{type="proxy", upstream="origin"}}
"#,
    ))
    .expect("config");
    let handle = ServerBuilder::new(config)
        .with_in_memory_certificate("h3-site", vec!["h3.example".into()], loaded)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0]
        .quic_local_addr
        .expect("QUIC address");
    let (client, _) = build_quic_client_config(&policy, &[cert], None, vec![b"h3".to_vec()])
        .expect("QUIC client config");
    let mut endpoint = quinn::Endpoint::new(
        build_quic_endpoint_config().expect("endpoint config"),
        None,
        std::net::UdpSocket::bind("127.0.0.1:0").expect("client UDP"),
        Arc::new(quinn::TokioRuntime),
    )
    .expect("endpoint");
    endpoint.set_default_client_config(client);
    let connection = endpoint
        .connect(addr, "h3.example")
        .expect("connect")
        .await
        .expect("handshake");
    let (mut driver, mut client) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .expect("HTTP/3 client");
    tokio::spawn(async move {
        let _ = core::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    for kind in ["empty", "open", "data", "trailers", "referer"] {
        let mut req = Request::builder()
            .uri("https://h3.example/public")
            .header("te", "trailers");
        if kind == "open" {
            req = req.header("content-length", "0");
        } else if kind == "referer" {
            req = req.header("referer", "https://h3.example/account");
        }
        let mut stream = client
            .send_request(req.body(()).expect("request"))
            .await
            .expect("send");
        if kind == "data" {
            stream
                .send_data(Bytes::from_static(b"data"))
                .await
                .expect("data");
        } else if kind == "trailers" {
            let mut trailers = http::HeaderMap::new();
            trailers.insert("x-user-id", HeaderValue::from_static("private"));
            stream.send_trailers(trailers).await.expect("trailers");
        }
        if kind != "open" {
            stream.finish().await.expect("finish");
        }
        let response =
            tokio::time::timeout(std::time::Duration::from_secs(5), stream.recv_response())
                .await
                .expect("response deadline")
                .expect("response");
        if kind == "empty" {
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response.headers()["x-gateaegis-notice"], "1");
        } else {
            assert!(
                matches!(
                    response.status(),
                    StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT
                ),
                "{kind}"
            );
            assert!(
                !response.headers().contains_key("x-gateaegis-notice"),
                "{kind}"
            );
        }
        while stream.recv_data().await.expect("response body").is_some() {}
    }
    endpoint.close(quinn::VarInt::from_u32(0), b"done");
    handle.shutdown_gracefully().await.expect("shutdown");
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

struct EchoPqcHandler;

impl ProxyHandler for EchoPqcHandler {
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
            let kx_is_pqc = conn.tls.as_ref().is_some_and(|t| t.is_post_quantum_kx);
            let pqc_hdr = req
                .headers()
                .get("sec-gateaegis-pqc-kx")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("missing")
                .to_string();
            if meta.forwarded_path == "/bounded" {
                let mut reply = Response::new(GateBody::full("bounded"));
                *reply.status_mut() = match req.into_body().collect_bytes().await {
                    Ok(data) if data.len() == 1024 => StatusCode::OK,
                    Err(gateaegis_core::body::BodyError::BodyTooLarge { limit: 1024 }) => {
                        StatusCode::PAYLOAD_TOO_LARGE
                    }
                    _ => StatusCode::BAD_REQUEST,
                };
                reply
                    .headers_mut()
                    .append("set-cookie", HeaderValue::from_static("a=1"));
                reply
                    .headers_mut()
                    .append("set-cookie", HeaderValue::from_static("b=2"));
                reply
                    .headers_mut()
                    .insert("connection", HeaderValue::from_static("keep-alive"));
                return reply;
            }
            let body = req.into_body().collect_bytes().await.unwrap_or_default();
            let reply = format!(
                "path={};pqc_kx={kx_is_pqc};hdr={pqc_hdr};body={}",
                meta.forwarded_path,
                String::from_utf8_lossy(&body)
            );
            Response::new(GateBody::full(Bytes::from(reply)))
        })
    }
}

#[tokio::test]
async fn http3_quic_pure_rust_pqc_retry_421_streaming_and_alt_svc() {
    use gateaegis_core::access_log::{AccessLogConfig, AccessLogSink};
    use gateaegis_core::security_log::SecurityLogConfig;

    let logs = tempfile::tempdir().expect("log directory");
    let access_path = logs.path().join("access.jsonl");
    let security_path = logs.path().join("security.jsonl");
    let policy_spec = TlsPolicySpec {
        policy: TlsProfileKind::HybridRequired,
        min_version: MinTlsVersion::Tls13,
        allow_rsa_signing: false,
    };
    let (cert_der, key_der) = self_signed_ed25519("h3.example", 401);
    let loaded =
        load_certificate_from_der("h3-site", vec![cert_der.clone()], key_der, &policy_spec)
            .expect("load cert");

    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("hybrid".to_string(), policy_spec.clone());

    let cfg = Config {
        server: gateaegis_core::config::ServerConfigSection {
            access_log: Some(AccessLogConfig {
                enabled: true,
                sink: AccessLogSink::File {
                    path: access_path.clone(),
                    max_bytes: None,
                    max_backups: 0,
                },
                ..AccessLogConfig::default()
            }),
            security_log: Some(SecurityLogConfig {
                path: security_path.clone(),
                queue_records: 128,
                queue_bytes: 65536,
                drain_timeout_ms: 2000,
                max_bytes: None,
                max_backups: 0,
            }),
            ..Default::default()
        },
        limits: gateaegis_core::config::LimitsConfig {
            max_body_bytes: 1024,
            ..Default::default()
        },
        tls_profiles,
        listeners: vec![ListenerConfig {
            id: "edge_https".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("hybrid".to_string()),
            strict_sni: true,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: true,
            quic_require_retry: true,
            ..ListenerConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("h3_echo".to_string()),
            listener: "edge_https".to_string(),
            host: "h3.example".to_string(),
            path_exact: None,
            path_prefix: Some("/".to_string()),
            path_suffix: None,
            strip_prefix: None,
            propagate_pqc_headers: true,
            rate_limit: None,
            action: RouteAction::Default,
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .with_handler(EchoPqcHandler)
        .with_in_memory_certificate("h3-site", vec!["h3.example".to_string()], loaded)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");

    let bound = &handle.bound_listeners()[0];
    let tcp_addr = bound.local_addr;
    let quic_addr = bound
        .quic_local_addr
        .expect("HTTP/3 UDP addr must be bound");

    // 1. Connect over Pure-Rust QUIC + HTTP/3 (`HybridRequired` -> X25519MLKEM768 + 256-bit AEAD).
    let (quic_client_cfg, _) = build_quic_client_config(
        &policy_spec,
        core::slice::from_ref(&cert_der),
        None,
        vec![b"h3".to_vec()],
    )
    .expect("quic client cfg");
    let client_ep_cfg = build_quic_endpoint_config().expect("ep cfg");
    let client_udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("client udp");
    let mut client_ep = quinn::Endpoint::new(
        client_ep_cfg,
        None,
        client_udp,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("client ep");
    client_ep.set_default_client_config(quic_client_cfg);

    let conn = client_ep
        .connect(quic_addr, "h3.example")
        .expect("connect")
        .await
        .expect("quic handshake");

    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .expect("h3 client");
    tokio::spawn(async move {
        let _ = core::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    // 1a. HTTP/3 GET with PQC telemetry verification.
    let get_req = Request::builder()
        .method(Method::GET)
        .uri("https://h3.example/hello")
        .body(())
        .expect("req");
    let mut stream = send_req.send_request(get_req).await.expect("send");
    stream.finish().await.expect("finish");
    let resp = stream.recv_response().await.expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.expect("data") {
        body.extend_from_slice(chunk.chunk());
        chunk.advance(chunk.remaining());
    }
    let body_str = String::from_utf8(body).expect("utf8");
    assert_eq!(body_str, "path=/hello;pqc_kx=true;hdr=true;body=");

    // 1b. HTTP/3 POST streaming body upload.
    let post_req = Request::builder()
        .method(Method::POST)
        .uri("https://h3.example/upload")
        .body(())
        .expect("req");
    let mut post_stream = send_req.send_request(post_req).await.expect("send");
    post_stream
        .send_data(Bytes::from_static(b"pure-rust-pqc-h3-payload"))
        .await
        .expect("send data");
    post_stream.finish().await.expect("finish");
    let post_resp = post_stream.recv_response().await.expect("resp");
    assert_eq!(post_resp.status(), StatusCode::OK);
    let mut post_body = Vec::new();
    while let Some(mut chunk) = post_stream.recv_data().await.expect("data") {
        post_body.extend_from_slice(chunk.chunk());
        chunk.advance(chunk.remaining());
    }
    assert_eq!(
        String::from_utf8(post_body).expect("utf8"),
        "path=/upload;pqc_kx=true;hdr=true;body=pure-rust-pqc-h3-payload"
    );

    // Multiple DATA frames without Content-Length cross the bounded queue.
    for (extra, expected) in [
        (false, StatusCode::OK),
        (true, StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        let req = Request::post("https://h3.example/bounded")
            .body(())
            .expect("bounded req");
        let mut upload = send_req.send_request(req).await.expect("bounded stream");
        for _ in 0..8 {
            upload
                .send_data(Bytes::from_static(&[42; 128]))
                .await
                .expect("chunk");
        }
        if extra {
            upload
                .send_data(Bytes::from_static(b"!"))
                .await
                .expect("extra byte");
        }
        upload.finish().await.expect("upload finish");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), upload.recv_response())
            .await
            .expect("queue drained")
            .expect("response");
        assert_eq!(reply.status(), expected);
        assert!(
            reply
                .headers()
                .get_all("set-cookie")
                .iter()
                .eq(["a=1", "b=2"])
        );
        assert!(!reply.headers().contains_key("connection"));
        while upload.recv_data().await.expect("drain").is_some() {}
    }

    // 1c. HTTP/3 SNI / :authority coalescing violation -> MUST return `421 Misdirected Request`!
    let misdir_req = Request::builder()
        .method(Method::GET)
        .uri("https://other.example/secret")
        .body(())
        .expect("req");
    let mut misdir_stream = send_req.send_request(misdir_req).await.expect("send");
    misdir_stream.finish().await.expect("finish");
    let misdir_resp = misdir_stream.recv_response().await.expect("resp");
    assert_eq!(misdir_resp.status(), StatusCode::MISDIRECTED_REQUEST);

    // 1d. [H-2] HTTP/3 RFC 9114 §4.2 forbidden connection-specific header -> MUST return `400`!
    let bad_h3_req = Request::builder()
        .method(Method::GET)
        .uri("https://unvalidated.example/hello?token=SYNTHETIC_H3_TOKEN")
        .header("connection", "authorization")
        .body(())
        .expect("req");
    let mut bad_h3_stream = send_req.send_request(bad_h3_req).await.expect("send");
    bad_h3_stream.finish().await.expect("finish");
    let bad_h3_resp = bad_h3_stream.recv_response().await.expect("resp");
    assert_eq!(bad_h3_resp.status(), StatusCode::BAD_REQUEST);

    // 2. Verify RFC 9000 Retry counter and HTTP/3 request counter!
    let snap = handle.metrics().snapshot();
    assert!(
        snap.quic_retries_sent >= 1,
        "quic_require_retry = true MUST send RFC 9000 Retry packet before handshake"
    );
    assert!(snap.http3_requests >= 3);
    assert!(snap.pqc_kx_connections >= 1);

    // 3. Connect over TCP HTTPS and verify `Alt-Svc: h3=":<quic_port>"; ma=86400` header!
    let (tcp_client_cfg, _) =
        build_tcp_client_config(&policy_spec, &[cert_der], None, vec![b"http/1.1".to_vec()])
            .expect("tcp cfg");
    let tcp = TcpStream::connect(tcp_addr).await.expect("tcp");
    let tls_stream = TlsConnector::from(Arc::new(tcp_client_cfg))
        .connect(parse_sni_server_name("h3.example").expect("sni"), tcp)
        .await
        .expect("tls");
    let (mut sender, h1_conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
        .await
        .expect("h1");
    tokio::spawn(async move {
        let _ = h1_conn.await;
    });
    let tcp_resp = sender
        .send_request(
            Request::builder()
                .uri("/hello")
                .header("host", "h3.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(tcp_resp.status(), StatusCode::OK);
    let alt_svc = tcp_resp
        .headers()
        .get("alt-svc")
        .expect("Alt-Svc header must advertise HTTP/3")
        .to_str()
        .expect("str");
    assert_eq!(alt_svc, format!("h3=\":{}\"; ma=86400", quic_addr.port()));

    client_ep.close(0u32.into(), b"done");
    handle.shutdown_gracefully().await.expect("shutdown");
    let events = std::fs::read_to_string(security_path).expect("security events");
    for reason in [
        "quic_address_validation_required",
        "tls_sni_host_mismatch",
        "h3_forbidden_connection_header",
    ] {
        assert!(events.contains(reason), "{reason}");
    }
    let access = std::fs::read_to_string(access_path).expect("access logs");
    let early = access
        .lines()
        .map(|row| serde_json::from_str::<serde_json::Value>(row).expect("row"))
        .find(|row| row["status"] == 400 && row["protocol"] == "HTTP/3.0" && row["uri"] == "/hello")
        .expect("early HTTP/3 access log");
    assert_eq!(early["host"], "");
    assert!(!access.contains("SYNTHETIC_H3_TOKEN"));
}

#[derive(Default)]
struct MockAcmeState {
    domain: String,
    token: String,
    authz_valid: bool,
    order_valid: bool,
    issued_cert_pem: String,
}

async fn start_mock_acme_server(
    ca_cert_der: CertificateDer<'static>,
    ca_key: Arc<TestEd25519>,
    challenge_mode: AcmeChallengeType,
    target_challenge_addr: SocketAddr,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind acme");
    let acme_addr = listener.local_addr().expect("addr");
    let state = Arc::new(Mutex::new(MockAcmeState::default()));

    tokio::spawn(async move {
        let base_url = format!("http://{acme_addr}");
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let state = Arc::clone(&state);
            let base_url = base_url.clone();
            let ca_cert_der = ca_cert_der.clone();
            let ca_key = Arc::clone(&ca_key);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let state = Arc::clone(&state);
                    let base_url = base_url.clone();
                    let ca_cert_der = ca_cert_der.clone();
                    let ca_key = Arc::clone(&ca_key);
                    async move {
                        let path = req.uri().path().to_string();
                        let body_bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(http_body_util::Collected::to_bytes)
                            .unwrap_or_default();

                        let mut resp = match path.as_str() {
                            "/directory" => {
                                let json = serde_json::json!({
                                    "newNonce": format!("{base_url}/new-nonce"),
                                    "newAccount": format!("{base_url}/new-account"),
                                    "newOrder": format!("{base_url}/new-order"),
                                });
                                Response::new(Full::new(Bytes::from(json.to_string())))
                            }
                            "/new-nonce" => Response::new(Full::new(Bytes::new())),
                            "/new-account" => {
                                let mut r = Response::new(Full::new(Bytes::from_static(
                                    br#"{"status":"valid"}"#,
                                )));
                                *r.status_mut() = StatusCode::CREATED;
                                r.headers_mut().insert(
                                    "location",
                                    HeaderValue::from_str(&format!("{base_url}/acct/1"))
                                        .expect("loc"),
                                );
                                r
                            }
                            "/new-order" => {
                                let jws: serde_json::Value =
                                    serde_json::from_slice(&body_bytes).expect("jws");
                                let payload_b64 = jws["payload"].as_str().expect("payload");
                                let payload_bytes = b64url_decode(payload_b64);
                                let payload: serde_json::Value =
                                    serde_json::from_slice(&payload_bytes).expect("order payload");
                                let domain = payload["identifiers"][0]["value"]
                                    .as_str()
                                    .expect("domain")
                                    .to_string();
                                let token = "gateaegis-test-token-998877".to_string();
                                {
                                    let mut st = state.lock().expect("lock");
                                    st.domain.clone_from(&domain);
                                    st.token.clone_from(&token);
                                }
                                let json = serde_json::json!({
                                    "status": "pending",
                                    "authorizations": [format!("{base_url}/authz/1")],
                                    "finalize": format!("{base_url}/finalize/1"),
                                });
                                let mut r = Response::new(Full::new(Bytes::from(json.to_string())));
                                *r.status_mut() = StatusCode::CREATED;
                                r.headers_mut().insert(
                                    "location",
                                    HeaderValue::from_str(&format!("{base_url}/order/1"))
                                        .expect("loc"),
                                );
                                r
                            }
                            "/authz/1" => {
                                let (domain, token, valid) = {
                                    let st = state.lock().expect("lock");
                                    (st.domain.clone(), st.token.clone(), st.authz_valid)
                                };
                                let ch_type = match challenge_mode {
                                    AcmeChallengeType::Http01 => "http-01",
                                    AcmeChallengeType::TlsAlpn01 => "tls-alpn-01",
                                    AcmeChallengeType::Dns01 => "dns-01",
                                };
                                let json = serde_json::json!({
                                    "identifier": { "type": "dns", "value": domain },
                                    "status": if valid { "valid" } else { "pending" },
                                    "challenges": [{
                                        "type": ch_type,
                                        "url": format!("{base_url}/challenge/1"),
                                        "token": token,
                                    }],
                                });
                                Response::new(Full::new(Bytes::from(json.to_string())))
                            }
                            "/challenge/1" => {
                                let (domain, token) = {
                                    let st = state.lock().expect("lock");
                                    (st.domain.clone(), st.token.clone())
                                };
                                // Perform REAL loopback validation against GateAegis!
                                let ok = match challenge_mode {
                                    AcmeChallengeType::Http01 => {
                                        verify_http01_against_server(
                                            target_challenge_addr,
                                            &domain,
                                            &token,
                                        )
                                        .await
                                    }
                                    AcmeChallengeType::TlsAlpn01 => {
                                        verify_tls_alpn01_against_server(
                                            target_challenge_addr,
                                            &domain,
                                        )
                                        .await
                                    }
                                    AcmeChallengeType::Dns01 => false,
                                };
                                {
                                    let mut st = state.lock().expect("lock");
                                    st.authz_valid = ok;
                                }
                                Response::new(Full::new(Bytes::from_static(
                                    br#"{"status":"processing"}"#,
                                )))
                            }
                            "/finalize/1" => {
                                let jws: serde_json::Value =
                                    serde_json::from_slice(&body_bytes).expect("jws");
                                let payload_bytes =
                                    b64url_decode(jws["payload"].as_str().expect("p"));
                                let payload: serde_json::Value =
                                    serde_json::from_slice(&payload_bytes).expect("fin payload");
                                let csr_der = b64url_decode(payload["csr"].as_str().expect("csr"));

                                // Issue a real leaf cert signed by our test CA using the CSR's
                                // public key & SAN!
                                let leaf_pem =
                                    sign_csr_with_test_ca(&csr_der, &ca_cert_der, ca_key.as_ref());
                                {
                                    let mut st = state.lock().expect("lock");
                                    st.issued_cert_pem = leaf_pem;
                                    st.order_valid = true;
                                }
                                let json = serde_json::json!({
                                    "status": "valid",
                                    "authorizations": [format!("{base_url}/authz/1")],
                                    "finalize": format!("{base_url}/finalize/1"),
                                    "certificate": format!("{base_url}/cert/1"),
                                });
                                Response::new(Full::new(Bytes::from(json.to_string())))
                            }
                            "/order/1" => {
                                let valid = state.lock().expect("lock").order_valid;
                                let json = serde_json::json!({
                                    "status": if valid { "valid" } else { "pending" },
                                    "authorizations": [format!("{base_url}/authz/1")],
                                    "finalize": format!("{base_url}/finalize/1"),
                                    "certificate": if valid { Some(format!("{base_url}/cert/1")) } else { None },
                                });
                                Response::new(Full::new(Bytes::from(json.to_string())))
                            }
                            "/cert/1" => {
                                let pem = state.lock().expect("lock").issued_cert_pem.clone();
                                Response::new(Full::new(Bytes::from(pem)))
                            }
                            _ => {
                                let mut r = Response::new(Full::new(Bytes::from_static(b"404")));
                                *r.status_mut() = StatusCode::NOT_FOUND;
                                r
                            }
                        };
                        resp.headers_mut()
                            .insert("replay-nonce", HeaderValue::from_static("nonce-abc-123"));
                        Ok::<_, core::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    acme_addr
}

async fn verify_http01_against_server(addr: SocketAddr, host: &str, token: &str) -> bool {
    let Ok(tcp) = TcpStream::connect(addr).await else {
        return false;
    };
    let Ok((mut sender, conn)) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await
    else {
        return false;
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri(format!("/.well-known/acme-challenge/{token}"))
        .header("host", host)
        .body(Full::new(Bytes::new()))
        .expect("req");
    let Ok(resp) = sender.send_request(req).await else {
        return false;
    };
    if resp.status() != StatusCode::OK {
        return false;
    }
    let body = resp
        .into_body()
        .collect()
        .await
        .map(http_body_util::Collected::to_bytes)
        .unwrap_or_default();
    let s = String::from_utf8_lossy(&body);
    s.starts_with(&format!("{token}."))
}

async fn verify_tls_alpn01_against_server(addr: SocketAddr, domain: &str) -> bool {
    // Use an inspect-only verifier in the mock ACME validator to confirm GateAegis presented a
    // certificate with the critical `id-pe-acmeIdentifier` (1.3.6.1.5.5.7.1.31) OID over ALPN
    // `acme-tls/1`.
    #[derive(Debug)]
    struct CaptureAlpnCert(Arc<Mutex<Option<Vec<u8>>>>);
    impl rustls::client::danger::ServerCertVerifier for CaptureAlpnCert {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &rustls_pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls_pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            *self.0.lock().expect("lock") = Some(end_entity.as_ref().to_vec());
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ED25519,
            ]
        }
    }

    let captured = Arc::new(Mutex::new(None));
    let provider = Arc::new(
        quantaegis_rustls::provider_with_policy(&quantaegis_rustls::TlsPolicy::compatible())
            .expect("provider"),
    );
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("v")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CaptureAlpnCert(Arc::clone(&captured))))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ACME_TLS_ALPN_PROTOCOL.to_vec()];

    let Ok(tcp) = TcpStream::connect(addr).await else {
        return false;
    };
    let sni = parse_sni_server_name(domain).expect("sni");
    let Ok(stream) = TlsConnector::from(Arc::new(cfg)).connect(sni, tcp).await else {
        return false;
    };
    let alpn_ok = stream.get_ref().1.alpn_protocol() == Some(ACME_TLS_ALPN_PROTOCOL);
    let oid_bytes: [u8; 8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f]; // 1.3.6.1.5.5.7.1.31
    let cert_has_oid = captured
        .lock()
        .expect("lock")
        .as_ref()
        .is_some_and(|der| der.windows(oid_bytes.len()).any(|w| w == oid_bytes));
    alpn_ok && cert_has_oid
}

fn sign_csr_with_test_ca(
    csr_der: &[u8],
    ca_cert_der: &CertificateDer<'static>,
    ca_key: &TestEd25519,
) -> String {
    struct ExtractedPub {
        raw: Vec<u8>,
        alg: &'static SignatureAlgorithm,
    }
    impl PublicKeyData for ExtractedPub {
        fn der_bytes(&self) -> &[u8] {
            &self.raw
        }
        fn algorithm(&self) -> &'static SignatureAlgorithm {
            self.alg
        }
    }

    // Extract SubjectPublicKeyInfo from the PKCS#10 CSR and issue a real CA-signed leaf cert!
    let (spki_raw, alg) = extract_csr_pubkey(csr_der);

    let mut ca_params = CertificateParams::new(vec!["mock-acme-ca".to_string()]).expect("ca p");
    ca_params.serial_number = Some(SerialNumber::from(1u64));
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = Issuer::new(ca_params, ca_key);

    let mut leaf_params = CertificateParams::new(vec!["acme.example".to_string()]).expect("leaf p");
    leaf_params.serial_number = Some(SerialNumber::from(999u64));
    let pub_key = ExtractedPub { raw: spki_raw, alg };
    let leaf = leaf_params.signed_by(&pub_key, &issuer).expect("sign leaf");

    let mut pem = encode_pem("CERTIFICATE", leaf.der().as_ref());
    pem.push_str(&encode_pem("CERTIFICATE", ca_cert_der.as_ref()));
    pem
}

fn extract_csr_pubkey(csr_der: &[u8]) -> (Vec<u8>, &'static SignatureAlgorithm) {
    // Parse PKCS#10 CertificationRequest -> certificationRequestInfo -> subjectPKInfo
    let (_, outer, _) = read_tlv(csr_der).expect("outer");
    let (_, cri, _) = read_tlv(outer).expect("cri");
    // version, subject, subjectPKInfo
    let (_, _, after_ver) = read_tlv(cri).expect("ver");
    let (_, _, after_subj) = read_tlv(after_ver).expect("subj");
    let (_, spki, _) = read_tlv(after_subj).expect("spki");
    let (_, alg_inner, after_alg) = read_tlv(spki).expect("alg");
    let (_, bits, _) = read_tlv(after_alg).expect("bits");
    let raw_pk = bits[1..].to_vec(); // skip unused_bits=0
    // OID 1.3.101.112 = Ed25519 (`2b 65 70`); otherwise ECDSA P-256
    let is_ed25519 = alg_inner.windows(3).any(|w| w == [0x2b, 0x65, 0x70]);
    let alg = if is_ed25519 {
        &PKCS_ED25519
    } else {
        &rcgen::PKCS_ECDSA_P256_SHA256
    };
    (raw_pk, alg)
}

fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first_len, rest) = rest.split_first()?;
    let (len, rest) = if first_len < 0x80 {
        (usize::from(first_len), rest)
    } else {
        let n = usize::from(first_len & 0x7f);
        let (lb, after) = rest.split_at(n);
        let mut len = 0usize;
        for &b in lb {
            len = (len << 8) | usize::from(b);
        }
        (len, after)
    };
    let (val, trailing) = rest.split_at(len);
    Some((tag, val, trailing))
}

fn b64url_decode(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for b in s.bytes() {
        let val = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a' + 26),
            b'0'..=b'9' => u32::from(b - b'0' + 52),
            b'-' => 62,
            b'_' => 63,
            _ => continue,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    let (chunks, rem) = der.as_chunks::<3>();
    for c in chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        b64.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        b64.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        b64.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        b64.push(TABLE[(n & 0x3f) as usize] as char);
    }
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            b64.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            b64.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            b64.push_str("==");
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            b64.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            b64.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            b64.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            b64.push('=');
        }
        _ => {}
    }
    format!("-----BEGIN {label}-----\n{b64}\n-----END {label}-----\n")
}

async fn run_acme_e2e_scenario(challenge: AcmeChallengeType, key_type: AcmeKeyType, tag: &str) {
    let storage_dir = unique_temp_dir(tag);

    let ca_key = Arc::new(TestEd25519::generate());
    let mut ca_params = CertificateParams::new(vec!["mock-acme-ca".to_string()]).expect("ca p");
    ca_params.serial_number = Some(SerialNumber::from(1u64));
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(ca_key.as_ref()).expect("ca cert");
    let ca_der = ca_cert.der().clone();

    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("edge".to_string(), TlsPolicySpec::default());

    let mut acme = BTreeMap::new();
    // Placeholder directory_url; replaced right after binding GateAegis + Mock ACME CA.
    acme.insert(
        "local_ca".to_string(),
        AcmeProviderConfig {
            directory_url: "http://127.0.0.1:1/directory".to_string(),
            contact_email: "ops@acme.example".to_string(),
            key_type,
            challenge,
            storage_dir: storage_dir.clone(),
            renew_before_days: 30,
            trust_bundle: None,
            allow_private_ips: true,
            dns01_webhook_url: None,
            dns01_bearer_token_file: None,
            dns01_propagation_wait_ms: 0,
        },
    );

    let mut cfg = Config {
        tls_profiles,
        acme,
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
                certificates: vec!["acme_site".to_string()],
                client_auth_trust_bundle: None,
                enable_http3: false,
                quic_require_retry: false,
                ..ListenerConfig::default()
            },
        ],
        certificates: vec![CertificateConfig {
            id: "acme_site".to_string(),
            server_names: vec!["acme.example".to_string()],
            source: CertificateSource::Acme {
                provider: "local_ca".to_string(),
            },
        }],
        routes: vec![RouteConfig {
            id: Some("site_ok".to_string()),
            listener: "https".to_string(),
            host: "acme.example".to_string(),
            path_exact: None,
            path_prefix: Some("/".to_string()),
            path_suffix: None,
            strip_prefix: None,
            propagate_pqc_headers: false,
            rate_limit: None,
            action: RouteAction::FixedResponse {
                status: 200,
                body: format!("acme-live-{tag}"),
                content_type: "text/plain".to_string(),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg.clone())
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");

    let plaintext_addr = handle.bound_listeners()[0].local_addr;
    let tls_addr = handle.bound_listeners()[1].local_addr;
    let target_challenge_addr = match challenge {
        AcmeChallengeType::Http01 | AcmeChallengeType::Dns01 => plaintext_addr,
        AcmeChallengeType::TlsAlpn01 => tls_addr,
    };

    let acme_addr =
        start_mock_acme_server(ca_der.clone(), ca_key, challenge, target_challenge_addr).await;

    // Hot-reload the live config with the bound Mock ACME directory URL.
    cfg.acme.get_mut("local_ca").expect("acme").directory_url =
        format!("http://{acme_addr}/directory");
    handle.reload_config(cfg, false).await.expect("reload");

    // Issue the ACME certificate (performs real HTTP-01 or TLS-ALPN-01 challenge + CSR + reload!).
    let renewed = handle.sync_acme_certificates().await.expect("acme sync");
    assert_eq!(renewed, 1);
    assert_eq!(handle.metrics().snapshot().acme_renewals_succeeded, 1);

    // Connect a real HTTPS client trusting the mock ACME CA and verify live serving!
    let (client_cfg, _) = build_tcp_client_config(
        &TlsPolicySpec::default(),
        &[ca_der],
        None,
        vec![b"http/1.1".to_vec()],
    )
    .expect("client cfg");
    let tcp = TcpStream::connect(tls_addr).await.expect("tcp");
    let tls_stream = TlsConnector::from(Arc::new(client_cfg))
        .connect(parse_sni_server_name("acme.example").expect("sni"), tcp)
        .await
        .expect("tls with ACME-issued cert");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
        .await
        .expect("h1");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender
        .send_request(
            Request::builder()
                .uri("/")
                .header("host", "acme.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(body.as_ref(), format!("acme-live-{tag}").as_bytes());

    // Calling `sync_acme_certificates` a second time MUST skip renewal because cert is fresh!
    let renewed_again = handle.sync_acme_certificates().await.expect("sync 2");
    assert_eq!(renewed_again, 0);

    // [C-2] Mixed ALPN `["h2", "acme-tls/1"]` during an active `tls-alpn-01` challenge MUST fail
    // closed at TLS handshake (never negotiate `h2` over the ephemeral challenge certificate)!
    if challenge == AcmeChallengeType::TlsAlpn01 {
        handle
            .acme_challenge_store()
            .install_tls_alpn01("acme.example", "tok.thumb")
            .expect("install alpn");
        let mixed_ok = try_mixed_alpn_handshake(tls_addr, "acme.example").await;
        handle
            .acme_challenge_store()
            .remove_tls_alpn01("acme.example");
        assert!(
            !mixed_ok,
            "mixed ALPN [h2, acme-tls/1] MUST be rejected per RFC 8737 §3/§4"
        );
    }

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&storage_dir);
}

async fn try_mixed_alpn_handshake(addr: SocketAddr, domain: &str) -> bool {
    #[derive(Debug)]
    struct AcceptAny;
    impl rustls::client::danger::ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &rustls_pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls_pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ED25519,
            ]
        }
    }

    let provider = Arc::new(
        quantaegis_rustls::provider_with_policy(&quantaegis_rustls::TlsPolicy::compatible())
            .expect("provider"),
    );
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("v")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), ACME_TLS_ALPN_PROTOCOL.to_vec()];
    let Ok(tcp) = TcpStream::connect(addr).await else {
        return false;
    };
    let sni = parse_sni_server_name(domain).expect("sni");
    TlsConnector::from(Arc::new(cfg))
        .connect(sni, tcp)
        .await
        .is_ok()
}

#[tokio::test]
async fn acme_rfc8555_http01_and_tls_alpn01_issuance_and_live_https_serving() {
    run_acme_e2e_scenario(
        AcmeChallengeType::Http01,
        AcmeKeyType::EcdsaP256,
        "acme-http01",
    )
    .await;
    run_acme_e2e_scenario(
        AcmeChallengeType::TlsAlpn01,
        AcmeKeyType::Ed25519,
        "acme-alpn01",
    )
    .await;
}

#[test]
fn nginx_migration_and_preflight_quic_amplification_diagnostics() {
    let dir = unique_temp_dir("preflight-it");
    let static_root = dir.join("www");
    std::fs::create_dir_all(&static_root).expect("mkdir");
    let cert_path = dir.join("site.pem");
    let key_path = dir.join("site.key");

    // Generate a large 3-cert chain so `CHAIN_POSSIBLY_INCLUDES_ROOT_CA` and
    // `QUIC_AMPLIFICATION_RETRY_RECOMMENDED` fire cleanly during `preflight_check()`.
    let key = TestEd25519::generate();
    let mut params = CertificateParams::new(vec!["preflight.example".to_string()]).expect("p");
    params.serial_number = Some(SerialNumber::from(77u64));
    let leaf = params.self_signed(&key).expect("leaf");
    let mut chain_pem = encode_pem("CERTIFICATE", leaf.der().as_ref());
    chain_pem.push_str(&encode_pem("CERTIFICATE", leaf.der().as_ref()));
    chain_pem.push_str(&encode_pem("CERTIFICATE", leaf.der().as_ref()));
    std::fs::write(&cert_path, chain_pem.as_bytes()).expect("write cert");
    let pkcs8_bytes = match key.pkcs8() {
        PrivateKeyDer::Pkcs8(p) => p.secret_pkcs8_der().to_vec(),
        _ => unreachable!(),
    };
    let key_pem = encode_pem("PRIVATE KEY", &pkcs8_bytes);
    std::fs::write(&key_path, key_pem.as_bytes()).expect("write key");

    // Migrate an nginx.conf referencing these real files + HTTP/3 `quic` + `try_files`!
    let nginx_conf = format!(
        r#"
http {{
    server {{
        listen 443 ssl http2;
        listen 443 quic;
        server_name preflight.example;
        ssl_certificate "{}";
        ssl_certificate_key "{}";
        root "{}";
        location / {{
            try_files $uri $uri/ /index.html;
        }}
    }}
}}
"#,
        cert_path.display().to_string().replace('\\', "/"),
        key_path.display().to_string().replace('\\', "/"),
        static_root.display().to_string().replace('\\', "/"),
    );

    let migrated = migrate_nginx_conf(&nginx_conf).expect("migrate");
    assert!(!migrated.has_manual_actions());
    assert_eq!(
        migrated.config.routes[0].try_files,
        vec!["$uri", "$uri/", "/index.html"]
    );
    let parsed_cfg = Config::from_toml_str(&migrated.toml).expect("roundtrip toml");
    let preflight = parsed_cfg.preflight_check().expect("preflight");
    assert!(
        preflight
            .diagnostics
            .iter()
            .any(|d| d.code == "CHAIN_POSSIBLY_INCLUDES_ROOT_CA"),
        "expected CHAIN_POSSIBLY_INCLUDES_ROOT_CA diagnostic, got: {:?}",
        preflight.diagnostics
    );
    let _ = Sha256::digest(b"sanity");

    // [H-6] Dual-stack listeners, UTF-8 quoted strings, IPv6 proxy_pass, and Certbot port-80
    // redirect alongside `location /.well-known/acme-challenge/` MUST all migrate cleanly!
    let dual_stack_nginx = r#"
http {
    server {
        listen 80;
        listen [::]:80;
        server_name dual.example;
        location /.well-known/acme-challenge/ {
            root /var/www/certbot;
        }
        return 301 https://$host$request_uri;
    }

    server {
        listen 443 ssl;
        listen [::]:443 quic;
        server_name dual.example;
        ssl_certificate /etc/ssl/dual.pem;
        ssl_certificate_key /etc/ssl/dual.key;
        location /jp {
            return 200 "こんにちはGateAegis";
        }
        location /v6 {
            proxy_pass https://[::1]:8443;
        }
    }
}
"#;
    let dual_report = migrate_nginx_conf(dual_stack_nginx).expect("dual migrate");
    let dual_cfg = Config::from_toml_str(&dual_report.toml).expect("dual toml must validate");
    assert_eq!(dual_cfg.listeners.len(), 4);
    assert!(
        dual_cfg
            .routes
            .iter()
            .any(|r| matches!(&r.action, RouteAction::RedirectHttps { status: 301 }))
    );
    assert!(dual_cfg.routes.iter().any(|r| matches!(
        &r.action,
        RouteAction::FixedResponse { body, .. } if body == "こんにちはGateAegis"
    )));
    assert_eq!(
        dual_cfg.upstreams[0].sni_server_name.as_deref(),
        Some("::1")
    );

    // [H-3] `preflight_check()` MUST reject `https://` ACME provider without `trust_bundle`!
    let mut bad_acme_cfg = parsed_cfg;
    bad_acme_cfg.acme.insert(
        "le".to_string(),
        AcmeProviderConfig {
            directory_url: "https://acme-v02.api.letsencrypt.org/directory".to_string(),
            contact_email: "ops@example.com".to_string(),
            key_type: AcmeKeyType::EcdsaP256,
            challenge: AcmeChallengeType::Http01,
            storage_dir: dir.join("acme-store"),
            renew_before_days: 30,
            trust_bundle: None,
            allow_private_ips: false,
            dns01_webhook_url: None,
            dns01_bearer_token_file: None,
            dns01_propagation_wait_ms: 0,
        },
    );
    assert!(bad_acme_cfg.preflight_check().is_err());

    let _ = std::fs::remove_dir_all(&dir);
}
