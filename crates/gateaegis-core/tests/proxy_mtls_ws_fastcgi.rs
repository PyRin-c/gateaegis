//! Reverse proxy, mTLS, WebSocket, SSE, gRPC, and FastCGI integration tests:
//! 1. Reference PQC Architecture: GateAegis Edge (`Compatible`) -> GateAegis Backend
//!    (`PqcStrict` ML-KEM + FIPS 204 ML-DSA-65 mutual TLS) + H1->H2 translation + hop-by-hop
//!    stripping + SSRF default blocking
//! 2. Load balancer retry failover within retry budget + active health-check ejection
//! 3. SSE streaming + gRPC HTTP/2 Trailers preservation
//! 4. WebSocket RFC 6455 (HTTP/1.1 Upgrade) & RFC 8441 (HTTP/2 Extended CONNECT) tunnels
//! 5. Pure-Rust FastCGI v1 (PHP-FPM) streaming, `SCRIPT_FILENAME` confinement, `HTTP_PROXY`
//!    (httpoxy) defense, `FCGI_STDERR`, and `FCGI_KEEP_CONN` persistent socket reuse

#![allow(clippy::expect_used, clippy::too_many_lines)]

use core::sync::atomic::{AtomicUsize, Ordering};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use ed25519_dalek::Signer as _;
use gateaegis_core::body::{GateBody, RequestBody};
use gateaegis_core::config::{
    Config, FastCgiUpstreamConfig, LimitsConfig, ListenerConfig, ListenerProtocol, RouteAction,
    RouteConfig, UpstreamConfig, UpstreamEndpointConfig,
};
use gateaegis_core::handler::{BoxFuture, ConnectionInfo, ProxyHandler, RequestMeta};
use gateaegis_core::http_sec::HDR_PQC_KX;
use gateaegis_core::lb::{ConsistentHashKey, LbPolicyKind};
use gateaegis_core::proxy::{
    HealthCheckConfig, RetryPolicyConfig, UpstreamHttpVersion, UpstreamScheme,
};
use gateaegis_core::server::ServerBuilder;
use gateaegis_tls::{
    MinTlsVersion, PeerChainPosture, TlsPolicySpec, TlsProfileKind, load_certificate_from_der,
};
use http::header::{CONNECTION, CONTENT_TYPE, UPGRADE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version};
use http_body::Frame;
use http_body_util::{BodyExt, Empty, Full};
use hyper::ext::Protocol;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use quantaegis_ml_dsa::MlDsa65;
use quantaegis_rustls::{OsSecureRandom, TlsPolicy, client_config_with_roots};
use rcgen::{
    CertificateParams, PKCS_ED25519, PublicKeyData, SerialNumber, SignatureAlgorithm,
    SigningKey as RcgenSigningKey,
};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

// ---------------------------------------------------------------------------
// Minimal Pure-Rust Ed25519 + FIPS 204 ML-DSA-65 X.509 v3 certificate helpers
// ---------------------------------------------------------------------------

const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];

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

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 128 {
        out.push(u8::try_from(len).expect("len"));
    } else if len <= 0xff {
        out.push(0x81);
        out.push(u8::try_from(len).expect("len"));
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&u16::try_from(len).expect("len").to_be_bytes());
    } else {
        out.push(0x83);
        let b = u32::try_from(len).expect("len").to_be_bytes();
        out.extend_from_slice(&b[1..]);
    }
    out.extend_from_slice(value);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_alg_id(oid: &[u8]) -> Vec<u8> {
    let oid_tlv = der_tlv(0x06, oid);
    der_seq(&[&oid_tlv])
}

fn der_name_cn(cn: &str) -> Vec<u8> {
    let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let val = der_tlv(0x0c, cn.as_bytes());
    let atv = der_seq(&[&oid_cn, &val]);
    der_seq(&[&der_tlv(0x31, &atv)])
}

fn der_ext(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let oid_tlv = der_tlv(0x06, oid);
    let val_tlv = der_tlv(0x04, value);
    if critical {
        let crit = der_tlv(0x01, &[0xff]);
        der_seq(&[&oid_tlv, &crit, &val_tlv])
    } else {
        der_seq(&[&oid_tlv, &val_tlv])
    }
}

struct MlDsa65Key {
    seed: [u8; 32],
    vk: Vec<u8>,
}

impl MlDsa65Key {
    fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsSecureRandom::fill_bytes(&mut seed).expect("rng");
        let (vk, _) = MlDsa65::from_seed(&seed);
        Self {
            seed,
            vk: vk.as_bytes().to_vec(),
        }
    }

    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let (_, sk) = MlDsa65::from_seed(&self.seed);
        let mut rng = OsSecureRandom;
        sk.sign(msg, &[], &mut rng)
            .expect("mldsa65 sign")
            .as_bytes()
            .to_vec()
    }

    fn pkcs8_seed_der(&self) -> PrivateKeyDer<'static> {
        // RFC 9881 PKCS#8 v1 with `[0] IMPLICIT seed` (32 bytes)
        let ver = der_tlv(0x02, &[0x00]);
        let alg = der_alg_id(OID_ML_DSA_65);
        let seed_ctx = der_tlv(0x80, &self.seed);
        let pk_oct = der_tlv(0x04, &seed_ctx);
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der_seq(&[&ver, &alg, &pk_oct])))
    }
}

fn issue_mldsa65_cert(
    serial: u8,
    subject_cn: &str,
    issuer_cn: &str,
    subject_vk: &[u8],
    issuer_key: &MlDsa65Key,
    is_ca: bool,
    dns_san: Option<&str>,
) -> CertificateDer<'static> {
    let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
    let serial_tlv = der_tlv(0x02, &[serial]);
    let alg = der_alg_id(OID_ML_DSA_65);
    let issuer = der_name_cn(issuer_cn);
    let subject = der_name_cn(subject_cn);
    let not_before = der_tlv(0x17, b"250101000000Z");
    let not_after = der_tlv(0x17, b"350101000000Z");
    let validity = der_seq(&[&not_before, &not_after]);
    let spki = der_seq(&[&alg, &der_bit_string(subject_vk)]);

    let mut exts = Vec::new();
    let bc = if is_ca {
        der_seq(&[&der_tlv(0x01, &[0xff])])
    } else {
        der_seq(&[])
    };
    exts.push(der_ext(&[0x55, 0x1d, 0x13], true, &bc));
    let ku = if is_ca {
        der_tlv(0x03, &[0x01, 0x06])
    } else {
        der_tlv(0x03, &[0x07, 0x80])
    };
    exts.push(der_ext(&[0x55, 0x1d, 0x0f], true, &ku));
    if !is_ca {
        let sa = der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
        let ca = der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]);
        exts.push(der_ext(&[0x55, 0x1d, 0x25], false, &der_seq(&[&sa, &ca])));
    }
    if let Some(dns) = dns_san {
        exts.push(der_ext(
            &[0x55, 0x1d, 0x11],
            false,
            &der_seq(&[&der_tlv(0x82, dns.as_bytes())]),
        ));
    }
    let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let exts_tlv = der_tlv(0xa3, &der_seq(&ext_refs));

    let tbs = der_seq(&[
        &version,
        &serial_tlv,
        &alg,
        &issuer,
        &validity,
        &subject,
        &spki,
        &exts_tlv,
    ]);
    let sig = issuer_key.sign(&tbs);
    CertificateDer::from(der_seq(&[&tbs, &alg, &der_bit_string(&sig)]))
}

// ---------------------------------------------------------------------------
// Test 1: Edge (Compatible) -> Backend (PqcStrict ML-DSA-65 mTLS) + SSRF guard
// ---------------------------------------------------------------------------

struct BackendEchoHandler;

impl ProxyHandler for BackendEchoHandler {
    type Ctx = ();

    fn new_ctx(&self) -> Self::Ctx {}

    fn handle_request<'a>(
        &'a self,
        conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        req: Request<RequestBody>,
    ) -> BoxFuture<'a, Response<GateBody>> {
        Box::pin(async move {
            let posture = conn
                .tls
                .as_ref()
                .map_or(PeerChainPosture::None, |t| t.peer_chain_posture);
            let pqc_hdr = req
                .headers()
                .get(&HDR_PQC_KX)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("none")
                .to_string();
            let has_xff = req.headers().contains_key("x-forwarded-for");
            let has_fwd = req.headers().contains_key("forwarded");
            let has_hop_leak = req.headers().contains_key("x-drop-hop");
            let proto = format!("{:?}", req.version());

            let body = format!(
                "path={}|proto={proto}|posture={posture:?}|pqc_hdr={pqc_hdr}|trusted={}|xff={has_xff}|fwd={has_fwd}|hop_leak={has_hop_leak}",
                meta.forwarded_path, meta.from_trusted_proxy
            );
            let mut resp = Response::new(GateBody::full(Bytes::from(body)));
            *resp.status_mut() = StatusCode::OK;
            resp
        })
    }
}

#[tokio::test]
async fn edge_compatible_to_backend_pqc_strict_mtls_and_ssrf_defense() {
    // 1. Issue real Pure-Rust ML-DSA-65 internal CA, backend server cert, and edge client cert.
    let ca_key = MlDsa65Key::generate();
    let ca_cert = issue_mldsa65_cert(
        1,
        "GateAegis Internal PQC CA",
        "GateAegis Internal PQC CA",
        &ca_key.vk,
        &ca_key,
        true,
        None,
    );
    let backend_key = MlDsa65Key::generate();
    let backend_cert = issue_mldsa65_cert(
        2,
        "backend.internal",
        "GateAegis Internal PQC CA",
        &backend_key.vk,
        &ca_key,
        false,
        Some("backend.internal"),
    );
    let edge_client_key = MlDsa65Key::generate();
    let edge_client_cert = issue_mldsa65_cert(
        3,
        "edge.internal",
        "GateAegis Internal PQC CA",
        &edge_client_key.vk,
        &ca_key,
        false,
        Some("edge.internal"),
    );

    let pqc_strict = TlsPolicySpec {
        policy: TlsProfileKind::PqcStrict,
        min_version: MinTlsVersion::Tls13,
        allow_rsa_signing: false,
    };

    // 2. Start GateAegis Backend enforcing `PqcStrict` + mandatory ML-DSA-65 client mTLS.
    let loaded_backend = load_certificate_from_der(
        "backend-mldsa65",
        vec![backend_cert],
        backend_key.pkcs8_seed_der(),
        &pqc_strict,
    )
    .expect("load ML-DSA-65 backend cert");

    let mut backend_profiles = BTreeMap::new();
    backend_profiles.insert("internal_pqc".to_string(), pqc_strict.clone());
    let backend_cfg = Config {
        server: gateaegis_core::config::ServerConfigSection {
            trusted_proxies: vec!["127.0.0.1/32".to_string()],
            ..gateaegis_core::config::ServerConfigSection::default()
        },
        tls_profiles: backend_profiles,
        listeners: vec![ListenerConfig {
            id: "internal_mtls".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("internal_pqc".to_string()),
            strict_sni: true,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: false,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("backend_app".to_string()),
            listener: "internal_mtls".to_string(),
            host: "backend.internal".to_string(),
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
    let backend_handle = ServerBuilder::new(backend_cfg)
        .with_handler(BackendEchoHandler)
        .with_in_memory_certificate(
            "backend-mldsa65",
            vec!["backend.internal".to_string()],
            loaded_backend,
        )
        .with_in_memory_listener_client_ca("internal_mtls", vec![ca_cert.clone()])
        .build()
        .expect("build backend")
        .start()
        .await
        .expect("start backend");
    let backend_addr = backend_handle.bound_listeners()[0].local_addr;

    // 3. Start GateAegis Edge (`Compatible` public TLS) proxying `/secure/` -> Backend over
    //    `PqcStrict` ML-DSA-65 mTLS HTTP/2, plus `/ssrf` -> SSRF-blocked loopback upstream.
    let compat_spec = TlsPolicySpec::default();
    let (edge_cert, edge_key) = self_signed_ed25519("edge.example", 40);
    let loaded_edge = load_certificate_from_der(
        "edge-public",
        vec![edge_cert.clone()],
        edge_key,
        &compat_spec,
    )
    .expect("load edge cert");

    let mut edge_profiles = BTreeMap::new();
    edge_profiles.insert("public".to_string(), compat_spec);
    edge_profiles.insert("internal_pqc".to_string(), pqc_strict);

    let edge_cfg = Config {
        tls_profiles: edge_profiles,
        listeners: vec![ListenerConfig {
            id: "public_https".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("public".to_string()),
            strict_sni: true,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: false,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        upstreams: vec![
            UpstreamConfig {
                id: "pqc_backend".to_string(),
                scheme: UpstreamScheme::Https,
                sni_server_name: Some("backend.internal".to_string()),
                tls_profile: Some("internal_pqc".to_string()),
                trust_bundle: None,
                client_certificate: None,
                client_private_key: None,
                allow_private_ips: true,
                allowed_cidrs: Vec::new(),
                lb_policy: LbPolicyKind::P2cLeastRequests,
                consistent_hash_key: ConsistentHashKey::Path,
                http_version: UpstreamHttpVersion::H2,
                http2: gateaegis_core::Http2TuningConfig::default(),
                connect_timeout_ms: 2_000,
                response_header_timeout_ms: 5_000,
                stream_idle_timeout_ms: 5_000,
                max_connections_per_endpoint: 16,
                max_pending_requests: 32,
                retry: RetryPolicyConfig::default(),
                adaptive: gateaegis_core::adaptive::AdaptiveTrafficConfig::default(),
                // Active health check directly over HTTPS + HTTP/2 PqcStrict mTLS (regression for C-1).
                health_check: Some(HealthCheckConfig {
                    path: "/healthz".to_string(),
                    interval_ms: 100,
                    timeout_ms: 1_000,
                    healthy_threshold: 1,
                    unhealthy_threshold: 1,
                }),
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
                    addr: backend_addr.to_string(),
                    weight: 1,
                    backup: false,
                    down: false,
                    slow_start_ms: 0,
                }],
            },
            UpstreamConfig {
                id: "ssrf_blocked".to_string(),
                scheme: UpstreamScheme::Http,
                sni_server_name: None,
                tls_profile: None,
                trust_bundle: None,
                client_certificate: None,
                client_private_key: None,
                allow_private_ips: false, // Default fail-closed SSRF guard!
                allowed_cidrs: Vec::new(),
                lb_policy: LbPolicyKind::WeightedRr,
                consistent_hash_key: ConsistentHashKey::Path,
                http_version: UpstreamHttpVersion::H1,
                http2: gateaegis_core::Http2TuningConfig::default(),
                connect_timeout_ms: 1_000,
                response_header_timeout_ms: 2_000,
                stream_idle_timeout_ms: 2_000,
                max_connections_per_endpoint: 4,
                max_pending_requests: 8,
                retry: RetryPolicyConfig {
                    max_retries: 0,
                    ..RetryPolicyConfig::default()
                },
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
                    addr: backend_addr.to_string(),
                    weight: 1,
                    backup: false,
                    down: false,
                    slow_start_ms: 0,
                }],
            },
        ],
        routes: vec![
            RouteConfig {
                id: Some("secure_proxy".to_string()),
                listener: "public_https".to_string(),
                host: "edge.example".to_string(),
                path_exact: None,
                path_prefix: Some("/secure/".to_string()),
                path_suffix: None,
                strip_prefix: Some("/secure".to_string()),
                propagate_pqc_headers: true,
                rate_limit: None,
                action: RouteAction::Proxy {
                    upstream: "pqc_backend".to_string(),
                    cache: None,
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("ssrf_route".to_string()),
                listener: "public_https".to_string(),
                host: "edge.example".to_string(),
                path_exact: Some("/ssrf".to_string()),
                path_prefix: None,
                path_suffix: None,
                strip_prefix: None,
                propagate_pqc_headers: false,
                rate_limit: None,
                action: RouteAction::Proxy {
                    upstream: "ssrf_blocked".to_string(),
                    cache: None,
                },
                ..RouteConfig::default()
            },
        ],
        ..Config::default()
    };

    let edge_handle = ServerBuilder::new(edge_cfg)
        .with_in_memory_certificate("edge-public", vec!["edge.example".to_string()], loaded_edge)
        .with_in_memory_upstream_roots("pqc_backend", vec![ca_cert])
        .with_in_memory_upstream_client_identity(
            "pqc_backend",
            vec![edge_client_cert],
            edge_client_key.pkcs8_seed_der(),
        )
        .build()
        .expect("build edge")
        .start()
        .await
        .expect("start edge");
    let edge_addr = edge_handle.bound_listeners()[0].local_addr;

    // 4. Client connects over HTTP/1.1 + TLS 1.3 to Edge -> Edge translates H1->H2 over PqcStrict mTLS!
    let mut roots = RootCertStore::empty();
    roots.add(edge_cert).expect("edge root");
    let mut h1_cfg = client_config_with_roots(&TlsPolicy::compatible(), roots).expect("cfg");
    h1_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(h1_cfg));

    let tcp = TcpStream::connect(edge_addr).await.expect("edge tcp");
    let tls = connector
        .connect(ServerName::try_from("edge.example").expect("sni"), tcp)
        .await
        .expect("edge tls");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("h1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Wait briefly so the HTTPS/H2 PqcStrict mTLS active health check runs at least once (C-1).
    tokio::time::sleep(Duration::from_millis(180)).await;

    // Include `sec-gateaegis-pqc-kx` inside client `Connection:` to verify C-3 defense:
    // `x-drop-hop` MUST be stripped while GateAegis's verified PQC header MUST survive!
    let req = Request::builder()
        .uri("/secure/orders/42")
        .header("host", "edge.example")
        .header("connection", "keep-alive, x-drop-hop, sec-gateaegis-pqc-kx")
        .header("x-drop-hop", "must-not-reach-backend")
        .body(Empty::<Bytes>::new())
        .expect("req");
    let resp = sender.send_request(req).await.expect("proxied resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    assert!(body.contains("path=/orders/42"), "body={body}");
    assert!(body.contains("proto=HTTP/2.0"), "body={body}");
    assert!(body.contains("posture=PurePostQuantum"), "body={body}");
    assert!(body.contains("pqc_hdr=true"), "body={body}");
    assert!(body.contains("trusted=true"), "body={body}");
    assert!(body.contains("xff=true"), "body={body}");
    assert!(body.contains("fwd=true"), "body={body}");
    assert!(body.contains("hop_leak=false"), "body={body}");

    // 5. Verify SSRF default guard rejects loopback upstream with 502 Bad Gateway.
    let ssrf_req = Request::builder()
        .uri("/ssrf")
        .header("host", "edge.example")
        .body(Empty::<Bytes>::new())
        .expect("ssrf req");
    let ssrf_resp = sender.send_request(ssrf_req).await.expect("ssrf resp");
    assert_eq!(ssrf_resp.status(), StatusCode::BAD_GATEWAY);

    // 6. Verify PQC mTLS connection metric was recorded (active health probe + proxy traffic).
    let snap = edge_handle.metrics().snapshot();
    assert!(snap.upstream_pqc_mtls_connections >= 1);
    assert!(
        edge_handle
            .metrics()
            .render_prometheus()
            .contains("gateaegis_upstream_pqc_mtls_connections_total ")
    );

    edge_handle.shutdown_gracefully().await.expect("edge stop");
    backend_handle
        .shutdown_gracefully()
        .await
        .expect("backend stop");
}

// ---------------------------------------------------------------------------
// Test 2: LB retry failover + active health check
// ---------------------------------------------------------------------------

async fn spawn_simple_h1_backend(
    status: StatusCode,
    label: &'static str,
    hits: Arc<AtomicUsize>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        if req.uri().path() != "/healthz" {
                            hits.fetch_add(1, Ordering::Relaxed);
                        }
                        let mut resp =
                            Response::new(Full::new(Bytes::from_static(label.as_bytes())));
                        *resp.status_mut() = status;
                        Ok::<_, core::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn lb_retry_failover_and_active_health_check() {
    let bad_hits = Arc::new(AtomicUsize::new(0));
    let good_hits = Arc::new(AtomicUsize::new(0));
    let bad_addr = spawn_simple_h1_backend(
        StatusCode::SERVICE_UNAVAILABLE,
        "bad",
        Arc::clone(&bad_hits),
    )
    .await;
    let good_addr =
        spawn_simple_h1_backend(StatusCode::OK, "good-backend", Arc::clone(&good_hits)).await;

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
        upstreams: vec![UpstreamConfig {
            id: "api".to_string(),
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
            connect_timeout_ms: 1_000,
            response_header_timeout_ms: 2_000,
            stream_idle_timeout_ms: 2_000,
            max_connections_per_endpoint: 16,
            max_pending_requests: 32,
            retry: RetryPolicyConfig {
                max_retries: 1,
                retry_budget_percent: 50,
                backoff_base_ms: 10,
                total_timeout_ms: 4_000,
            },
            adaptive: gateaegis_core::adaptive::AdaptiveTrafficConfig::default(),
            health_check: Some(HealthCheckConfig {
                path: "/healthz".to_string(),
                interval_ms: 100,
                timeout_ms: 500,
                healthy_threshold: 1,
                unhealthy_threshold: 1,
            }),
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
            endpoints: vec![
                UpstreamEndpointConfig {
                    addr: bad_addr.to_string(),
                    weight: 10,
                    backup: false,
                    down: false,
                    slow_start_ms: 0,
                },
                UpstreamEndpointConfig {
                    addr: good_addr.to_string(),
                    weight: 1,
                    backup: false,
                    down: false,
                    slow_start_ms: 0,
                },
            ],
        }],
        routes: vec![RouteConfig {
            id: Some("r1".to_string()),
            listener: "http".to_string(),
            host: "*".to_string(),
            path_exact: None,
            path_prefix: Some("/".to_string()),
            path_suffix: None,
            strip_prefix: None,
            propagate_pqc_headers: false,
            rate_limit: None,
            action: RouteAction::Proxy {
                upstream: "api".to_string(),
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
    let proxy_addr = handle.bound_listeners()[0].local_addr;

    // 1. Immediately send a GET: hits `bad` first (weight 10) -> retries to `good` -> 200 OK!
    let tcp = TcpStream::connect(proxy_addr).await.expect("tcp");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("h1");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("/hello")
        .header("host", "api.local")
        .body(Empty::<Bytes>::new())
        .expect("req");
    let resp = sender.send_request(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(&body[..], b"good-backend");

    // 2. Wait for active health check to mark `bad` unhealthy, then verify subsequent requests
    //    go straight to `good` without touching `bad`.
    tokio::time::sleep(Duration::from_millis(260)).await;
    let bad_before = bad_hits.load(Ordering::Relaxed);
    for _ in 0..3 {
        let req = Request::builder()
            .uri("/after-hc")
            .header("host", "api.local")
            .body(Empty::<Bytes>::new())
            .expect("req");
        let resp = sender.send_request(req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
    }
    assert_eq!(bad_hits.load(Ordering::Relaxed), bad_before);

    handle.shutdown_gracefully().await.expect("shutdown");
}

// ---------------------------------------------------------------------------
// Test 3: SSE Streaming & gRPC HTTP/2 Trailers Preservation
// ---------------------------------------------------------------------------

struct ChannelBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, core::convert::Infallible>>,
}

impl http_body::Body for ChannelBody {
    type Data = Bytes;
    type Error = core::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

#[tokio::test]
async fn sse_streaming_and_grpc_trailers_end_to_end() {
    // Spawn mock h2c backend serving `/sse` and `/grpc.Echo/Call` (with trailers!).
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let backend_addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let (tx, rx) = mpsc::channel(8);
                    if req.uri().path() == "/sse" {
                        tokio::spawn(async move {
                            let _ = tx
                                .send(Ok(Frame::data(Bytes::from_static(b"data: one\n\n"))))
                                .await;
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            let _ = tx
                                .send(Ok(Frame::data(Bytes::from_static(b"data: two\n\n"))))
                                .await;
                        });
                        let mut resp = Response::new(ChannelBody { rx });
                        resp.headers_mut()
                            .insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
                        Ok::<_, core::convert::Infallible>(resp)
                    } else {
                        tokio::spawn(async move {
                            let _ = tx
                                .send(Ok(Frame::data(Bytes::from_static(
                                    b"\x00\x00\x00\x00\x02hi",
                                ))))
                                .await;
                            let mut trailers = HeaderMap::new();
                            trailers.insert(
                                HeaderName::from_static("grpc-status"),
                                HeaderValue::from_static("0"),
                            );
                            trailers.insert(
                                HeaderName::from_static("grpc-message"),
                                HeaderValue::from_static("ok-pqc"),
                            );
                            let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                        });
                        let mut resp = Response::new(ChannelBody { rx });
                        resp.headers_mut()
                            .insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
                        Ok::<_, core::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .timer(TokioTimer::new())
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    // Edge HTTPS (H2) -> h2c backend
    let policy_spec = TlsPolicySpec::default();
    let (cert, key) = self_signed_ed25519("stream.example", 50);
    let loaded =
        load_certificate_from_der("stream", vec![cert.clone()], key, &policy_spec).expect("cert");
    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("edge".to_string(), policy_spec);

    let cfg = Config {
        tls_profiles,
        listeners: vec![ListenerConfig {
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
        }],
        upstreams: vec![UpstreamConfig {
            id: "h2_backend".to_string(),
            scheme: UpstreamScheme::Http,
            sni_server_name: None,
            tls_profile: None,
            trust_bundle: None,
            client_certificate: None,
            client_private_key: None,
            allow_private_ips: true,
            allowed_cidrs: Vec::new(),
            lb_policy: LbPolicyKind::P2cLeastRequests,
            consistent_hash_key: ConsistentHashKey::Path,
            http_version: UpstreamHttpVersion::H2,
            http2: gateaegis_core::Http2TuningConfig::default(),
            connect_timeout_ms: 2_000,
            response_header_timeout_ms: 5_000,
            stream_idle_timeout_ms: 5_000,
            max_connections_per_endpoint: 8,
            max_pending_requests: 16,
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
                addr: backend_addr.to_string(),
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            }],
        }],
        routes: vec![RouteConfig {
            id: Some("stream_all".to_string()),
            listener: "https".to_string(),
            host: "stream.example".to_string(),
            path_exact: None,
            path_prefix: Some("/".to_string()),
            path_suffix: None,
            strip_prefix: None,
            propagate_pqc_headers: false,
            rate_limit: None,
            action: RouteAction::Proxy {
                upstream: "h2_backend".to_string(),
                cache: None,
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .with_in_memory_certificate("stream", vec!["stream.example".to_string()], loaded)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let edge_addr = handle.bound_listeners()[0].local_addr;

    let mut roots = RootCertStore::empty();
    roots.add(cert).expect("root");
    let mut h2_cfg = client_config_with_roots(&TlsPolicy::compatible(), roots).expect("cfg");
    h2_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(h2_cfg));
    let tcp = TcpStream::connect(edge_addr).await.expect("tcp");
    let tls = connector
        .connect(ServerName::try_from("stream.example").expect("sni"), tcp)
        .await
        .expect("tls");
    let (mut h2_sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .expect("h2");
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // 1. SSE multi-chunk stream
    let sse_req = Request::builder()
        .uri("https://stream.example/sse")
        .body(Empty::<Bytes>::new())
        .expect("sse req");
    let sse_resp = h2_sender.send_request(sse_req).await.expect("sse resp");
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let sse_bytes = sse_resp
        .into_body()
        .collect()
        .await
        .expect("sse")
        .to_bytes();
    assert_eq!(&sse_bytes[..], b"data: one\n\ndata: two\n\n");

    // 2. gRPC response preserving HTTP/2 Trailers (`grpc-status: 0`, `grpc-message: ok-pqc`)!
    let grpc_req = Request::builder()
        .method(Method::POST)
        .uri("https://stream.example/grpc.Echo/Call")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("grpc-timeout", "5S")
        .body(Empty::<Bytes>::new())
        .expect("grpc req");
    let grpc_resp = h2_sender.send_request(grpc_req).await.expect("grpc resp");
    assert_eq!(grpc_resp.status(), StatusCode::OK);
    let collected = grpc_resp.into_body().collect().await.expect("grpc collect");
    let trailers = collected
        .trailers()
        .expect("gRPC trailers must be preserved");
    assert_eq!(trailers.get("grpc-status").expect("status"), "0");
    assert_eq!(trailers.get("grpc-message").expect("msg"), "ok-pqc");
    assert_eq!(&collected.to_bytes()[..], b"\x00\x00\x00\x00\x02hi");

    handle.shutdown_gracefully().await.expect("shutdown");
}

// ---------------------------------------------------------------------------
// Test 4: WebSocket RFC 6455 (H1 Upgrade) & RFC 8441 (H2 Extended CONNECT)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn websocket_h1_upgrade_and_h2_extended_connect_tunnels() {
    // 1. Mock H1 WebSocket echo backend.
    let h1_listener = TcpListener::bind("127.0.0.1:0").await.expect("h1 bind");
    let h1_backend_addr = h1_listener.local_addr().expect("h1 addr");
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = h1_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|mut req: Request<hyper::body::Incoming>| async move {
                    let on_up = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        if let Ok(upgraded) = on_up.await {
                            let mut io = TokioIo::new(upgraded);
                            let mut buf = [0u8; 64];
                            if let Ok(n) = io.read(&mut buf).await {
                                let _ = io.write_all(&buf[..n]).await;
                                let _ = io.flush().await;
                            }
                        }
                    });
                    let mut resp = Response::new(Empty::<Bytes>::new());
                    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                    resp.headers_mut()
                        .insert(CONNECTION, HeaderValue::from_static("Upgrade"));
                    resp.headers_mut()
                        .insert(UPGRADE, HeaderValue::from_static("websocket"));
                    Ok::<_, core::convert::Infallible>(resp)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });

    // 2. Mock H2 Extended CONNECT (RFC 8441) echo backend.
    let h2_listener = TcpListener::bind("127.0.0.1:0").await.expect("h2 bind");
    let h2_backend_addr = h2_listener.local_addr().expect("h2 addr");
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = h2_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|mut req: Request<hyper::body::Incoming>| async move {
                    assert_eq!(req.method(), Method::CONNECT);
                    let proto = req.extensions().get::<Protocol>().expect("protocol ext");
                    assert_eq!(proto.as_str(), "websocket");
                    let on_up = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        if let Ok(upgraded) = on_up.await {
                            let mut io = TokioIo::new(upgraded);
                            let mut buf = [0u8; 64];
                            if let Ok(n) = io.read(&mut buf).await {
                                let _ = io.write_all(&buf[..n]).await;
                                let _ = io.flush().await;
                            }
                        }
                    });
                    Ok::<_, core::convert::Infallible>(Response::new(Empty::<Bytes>::new()))
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .timer(TokioTimer::new())
                    .enable_connect_protocol()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    // 3. Configure GateAegis with both HTTP (H1 WS) and HTTPS (H2 Extended CONNECT WS) listeners.
    let policy_spec = TlsPolicySpec::default();
    let (cert, key) = self_signed_ed25519("ws.example", 60);
    let loaded =
        load_certificate_from_der("ws", vec![cert.clone()], key, &policy_spec).expect("cert");
    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("edge".to_string(), policy_spec);

    let cfg = Config {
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
        upstreams: vec![
            UpstreamConfig {
                id: "ws_h1".to_string(),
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
                max_connections_per_endpoint: 8,
                max_pending_requests: 16,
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
                    addr: h1_backend_addr.to_string(),
                    weight: 1,
                    backup: false,
                    down: false,
                    slow_start_ms: 0,
                }],
            },
            UpstreamConfig {
                id: "ws_h2".to_string(),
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
                http_version: UpstreamHttpVersion::H2,
                http2: gateaegis_core::Http2TuningConfig::default(),
                connect_timeout_ms: 2_000,
                response_header_timeout_ms: 5_000,
                stream_idle_timeout_ms: 5_000,
                max_connections_per_endpoint: 8,
                max_pending_requests: 16,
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
                    addr: h2_backend_addr.to_string(),
                    weight: 1,
                    backup: false,
                    down: false,
                    slow_start_ms: 0,
                }],
            },
        ],
        routes: vec![
            RouteConfig {
                id: Some("ws_h1_route".to_string()),
                listener: "http".to_string(),
                host: "*".to_string(),
                path_exact: None,
                path_prefix: Some("/ws".to_string()),
                path_suffix: None,
                strip_prefix: None,
                propagate_pqc_headers: false,
                rate_limit: None,
                action: RouteAction::Proxy {
                    upstream: "ws_h1".to_string(),
                    cache: None,
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("ws_h2_route".to_string()),
                listener: "https".to_string(),
                host: "ws.example".to_string(),
                path_exact: None,
                path_prefix: Some("/ws".to_string()),
                path_suffix: None,
                strip_prefix: None,
                propagate_pqc_headers: false,
                rate_limit: None,
                action: RouteAction::Proxy {
                    upstream: "ws_h2".to_string(),
                    cache: None,
                },
                ..RouteConfig::default()
            },
        ],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .with_in_memory_certificate("ws", vec!["ws.example".to_string()], loaded)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let plain_addr = handle.bound_listeners()[0].local_addr;
    let tls_addr = handle.bound_listeners()[1].local_addr;

    // 4a. Test RFC 6455 HTTP/1.1 WebSocket tunnel.
    let tcp = TcpStream::connect(plain_addr).await.expect("h1 tcp");
    let (mut h1_sender, h1_conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("h1");
    tokio::spawn(async move {
        let _ = h1_conn.with_upgrades().await;
    });
    let ws_h1_req = Request::builder()
        .uri("/ws")
        .header("host", "ws.example")
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Empty::<Bytes>::new())
        .expect("ws h1 req");
    let mut ws_h1_resp = h1_sender.send_request(ws_h1_req).await.expect("101");
    assert_eq!(ws_h1_resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    let upgraded_h1 = hyper::upgrade::on(&mut ws_h1_resp).await.expect("up h1");
    let mut io1 = TokioIo::new(upgraded_h1);
    io1.write_all(b"ping-h1-ws").await.expect("write h1");
    io1.flush().await.expect("flush h1");
    let mut echo1 = [0u8; 10];
    io1.read_exact(&mut echo1).await.expect("read h1");
    assert_eq!(&echo1, b"ping-h1-ws");

    // 4b. Test RFC 8441 HTTP/2 Extended CONNECT WebSocket tunnel.
    let mut roots = RootCertStore::empty();
    roots.add(cert).expect("root");
    let mut h2_cfg = client_config_with_roots(&TlsPolicy::compatible(), roots).expect("cfg");
    h2_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(h2_cfg));
    let tcp2 = TcpStream::connect(tls_addr).await.expect("h2 tcp");
    let tls2 = connector
        .connect(ServerName::try_from("ws.example").expect("sni"), tcp2)
        .await
        .expect("tls2");
    let (mut h2_sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls2))
            .await
            .expect("h2");
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });
    let mut ws_h2_req = Request::builder()
        .method(Method::CONNECT)
        .uri("https://ws.example/ws")
        .version(Version::HTTP_2)
        .body(Empty::<Bytes>::new())
        .expect("ws h2 req");
    ws_h2_req
        .extensions_mut()
        .insert(Protocol::from_static("websocket"));
    let mut ws_h2_resp = h2_sender.send_request(ws_h2_req).await.expect("200 h2 ws");
    assert_eq!(ws_h2_resp.status(), StatusCode::OK);
    let upgraded_h2 = hyper::upgrade::on(&mut ws_h2_resp).await.expect("up h2");
    let mut io2 = TokioIo::new(upgraded_h2);
    io2.write_all(b"ping-h2-ws").await.expect("write h2");
    io2.flush().await.expect("flush h2");
    let mut echo2 = [0u8; 10];
    io2.read_exact(&mut echo2).await.expect("read h2");
    assert_eq!(&echo2, b"ping-h2-ws");

    assert_eq!(handle.metrics().snapshot().websocket_upgrades, 2);
    handle.shutdown_gracefully().await.expect("shutdown");
}

// ---------------------------------------------------------------------------
// Test 5: Pure-Rust FastCGI (PHP-FPM) Responder Streaming, httpoxy, KeepConn
// ---------------------------------------------------------------------------

async fn write_mock_fcgi_rec(stream: &mut TcpStream, rec_type: u8, req_id: u16, payload: &[u8]) {
    let mut hdr = [0u8; 8];
    hdr[0] = 1;
    hdr[1] = rec_type;
    hdr[2..4].copy_from_slice(&req_id.to_be_bytes());
    hdr[4..6].copy_from_slice(&u16::try_from(payload.len()).expect("len").to_be_bytes());
    stream.write_all(&hdr).await.expect("hdr");
    if !payload.is_empty() {
        stream.write_all(payload).await.expect("payload");
    }
}

fn decode_fcgi_params(mut buf: &[u8]) -> Vec<(String, String)> {
    fn read_len(b: &mut &[u8]) -> Option<usize> {
        let &first = b.first()?;
        if (first & 0x80) == 0 {
            *b = &b[1..];
            Some(usize::from(first))
        } else {
            if b.len() < 4 {
                return None;
            }
            let v = u32::from_be_bytes([b[0] & 0x7f, b[1], b[2], b[3]]);
            *b = &b[4..];
            usize::try_from(v).ok()
        }
    }
    let mut out = Vec::new();
    while !buf.is_empty() {
        let Some(klen) = read_len(&mut buf) else {
            break;
        };
        let Some(vlen) = read_len(&mut buf) else {
            break;
        };
        let k = String::from_utf8_lossy(&buf[..klen]).into_owned();
        buf = &buf[klen..];
        let v = String::from_utf8_lossy(&buf[..vlen]).into_owned();
        buf = &buf[vlen..];
        out.push((k, v));
    }
    out
}

#[tokio::test]
async fn fastcgi_php_fpm_responder_streaming_httpoxy_and_keep_conn() {
    let accepted_conns = Arc::new(AtomicUsize::new(0));
    let fcgi_listener = TcpListener::bind("127.0.0.1:0").await.expect("fcgi bind");
    let fcgi_addr = fcgi_listener.local_addr().expect("fcgi addr");

    let accepted_clone = Arc::clone(&accepted_conns);
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = fcgi_listener.accept().await else {
                break;
            };
            accepted_clone.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                loop {
                    // Handle multiple requests over the same persistent FCGI_KEEP_CONN socket.
                    let mut req_id = 0u16;
                    let mut keep_conn = false;
                    let mut params_raw = BytesMut::new();
                    let mut stdin_raw = BytesMut::new();
                    let mut stdin_done = false;

                    while !stdin_done {
                        let mut hdr = [0u8; 8];
                        if tcp.read_exact(&mut hdr).await.is_err() {
                            return;
                        }
                        let rec_type = hdr[1];
                        req_id = u16::from_be_bytes([hdr[2], hdr[3]]);
                        let clen = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
                        let plen = usize::from(hdr[6]);
                        let mut payload = vec![0u8; clen];
                        if clen > 0 && tcp.read_exact(&mut payload).await.is_err() {
                            return;
                        }
                        if plen > 0 {
                            let mut pad = vec![0u8; plen];
                            if tcp.read_exact(&mut pad).await.is_err() {
                                return;
                            }
                        }
                        match rec_type {
                            1 => {
                                // FCGI_BEGIN_REQUEST
                                keep_conn = (payload[2] & 1) != 0;
                            }
                            4 => {
                                // FCGI_PARAMS
                                params_raw.put_slice(&payload);
                            }
                            5 => {
                                // FCGI_STDIN
                                if payload.is_empty() {
                                    stdin_done = true;
                                } else {
                                    stdin_raw.put_slice(&payload);
                                }
                            }
                            _ => {}
                        }
                    }

                    let params = decode_fcgi_params(&params_raw);
                    let has_http_proxy = params.iter().any(|(k, _)| k == "HTTP_PROXY");
                    let has_spoofed_pqc =
                        params.iter().any(|(k, _)| k == "HTTP_SEC_GATEAEGIS_PQC_KX");
                    let cookie_val = params
                        .iter()
                        .find(|(k, _)| k == "HTTP_COOKIE")
                        .map_or("", |(_, v)| v.as_str());
                    let server_port_present = params
                        .iter()
                        .any(|(k, v)| k == "SERVER_PORT" && !v.is_empty());
                    let content_len = params
                        .iter()
                        .find(|(k, _)| k == "CONTENT_LENGTH")
                        .map_or("", |(_, v)| v.as_str());
                    let script_name = params
                        .iter()
                        .find(|(k, _)| k == "SCRIPT_NAME")
                        .map_or("", |(_, v)| v.as_str());
                    let path_info = params
                        .iter()
                        .find(|(k, _)| k == "PATH_INFO")
                        .map_or("", |(_, v)| v.as_str());
                    let stdin_str = String::from_utf8_lossy(&stdin_raw);

                    let body = format!(
                        "script={script_name}|path_info={path_info}|stdin={stdin_str}|cl={content_len}|httpoxy={has_http_proxy}|spoof_pqc={has_spoofed_pqc}|cookie={cookie_val}|port={server_port_present}"
                    );
                    // Include hop-by-hop `Transfer-Encoding: chunked` & `Connection: close` to
                    // verify C-4 CGI response header sanitization!
                    let cgi_head = format!(
                        "Status: 201 Created\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{body}"
                    );
                    write_mock_fcgi_rec(&mut tcp, 7, req_id, b"PHP Notice: test stderr").await;
                    write_mock_fcgi_rec(&mut tcp, 6, req_id, cgi_head.as_bytes()).await;
                    write_mock_fcgi_rec(&mut tcp, 6, req_id, &[]).await;
                    write_mock_fcgi_rec(&mut tcp, 3, req_id, &[0u8; 8]).await;
                    tcp.flush().await.expect("flush fcgi");

                    if !keep_conn {
                        break;
                    }
                }
            });
        }
    });

    let cfg = Config {
        limits: LimitsConfig::default(),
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
        fastcgi_upstreams: vec![FastCgiUpstreamConfig {
            id: "php_fpm".to_string(),
            endpoint: format!("tcp:{fcgi_addr}"),
            allow_private_ips: true,
            allowed_cidrs: Vec::new(),
            connect_timeout_ms: 2_000,
            response_timeout_ms: 5_000,
            max_connections: 4,
            keep_conn: true,
            max_response_header_bytes: 8_192,
            max_response_body_bytes: 1_048_576,
        }],
        routes: vec![RouteConfig {
            id: Some("php_route".to_string()),
            listener: "http".to_string(),
            host: "*".to_string(),
            path_exact: None,
            path_prefix: Some("/".to_string()),
            path_suffix: None,
            strip_prefix: None,
            propagate_pqc_headers: false,
            rate_limit: None,
            action: RouteAction::FastCgi {
                upstream: "php_fpm".to_string(),
                root: PathBuf::from("/srv/php"),
                index: Some("index.php".to_string()),
                split_path_info: true,
                verify_local_root: false,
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
    let proxy_addr = handle.bound_listeners()[0].local_addr;

    let tcp = TcpStream::connect(proxy_addr).await.expect("tcp");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("h1");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Send 2 sequential POST requests (including a spoofed `Proxy:` httpoxy header) and verify
    // both succeed and reuse the exact same persistent FastCGI TCP connection (`accepted_conns == 1`).
    for idx in 1..=2 {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/app/index.php/profile/99?lang=ja")
            .header("host", "php.local")
            .header("proxy", "http://evil.attacker:8080")
            .header("sec_gateaegis_pqc_kx", "true")
            .header("cookie", "a=1")
            .header("cookie", "b=2")
            .body(Full::new(Bytes::from(format!("payload-{idx}"))))
            .expect("fcgi req");
        let resp = sender.send_request(req).await.expect("fcgi resp");
        assert_eq!(resp.status(), StatusCode::CREATED);
        // CGI `Connection: close` MUST be stripped (so the client H1 keep-alive stays intact),
        // and CGI `Transfer-Encoding` MUST NOT be duplicated alongside Hyper's own framing (C-4).
        assert!(!resp.headers().contains_key("connection"));
        assert!(resp.headers().get_all("transfer-encoding").iter().count() <= 1);
        let body = String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes()
                .to_vec(),
        )
        .expect("utf8");
        assert!(body.contains("script=/app/index.php"), "body={body}");
        assert!(body.contains("path_info=/profile/99"), "body={body}");
        assert!(
            body.contains(&format!("stdin=payload-{idx}")),
            "body={body}"
        );
        assert!(body.contains("cl=9"), "body={body}");
        assert!(body.contains("httpoxy=false"), "body={body}");
        assert!(body.contains("spoof_pqc=false"), "body={body}");
        assert!(body.contains("cookie=a=1; b=2"), "body={body}");
        assert!(body.contains("port=true"), "body={body}");
    }

    assert_eq!(
        accepted_conns.load(Ordering::Relaxed),
        1,
        "FCGI_KEEP_CONN must reuse the persistent TCP connection across sequential requests"
    );
    assert_eq!(handle.metrics().snapshot().fastcgi_requests, 2);

    handle.shutdown_gracefully().await.expect("shutdown");
}
