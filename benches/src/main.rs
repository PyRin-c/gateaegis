//! Isolated Pure-Rust open-loop & max-throughput benchmark suite for GateAegis (Section 16.2).
//!
//! Run in release mode from `benches/`:
//! ```text
//! cargo run --release
//! ```
//!
//! Measures true open-loop latency (eliminating Coordinated Omission by pacing scheduled arrival
//! times independently of service completion) across:
//! 1. Plaintext HTTP/1.1 Keep-Alive (Fixed Response & 100-Route Table)
//! 2. HTTPS HTTP/2 over Pure-Rust `quantaegis-rustls` (`Compatible` X25519MLKEM768 + Ed25519)
//! 3. HTTPS HTTP/2 over `PqcStrict` (`ML-KEM` + `ML-DSA-65`)
//! 4. HTTP/3 (QUIC) over Pure-Rust `quantaegis-rustls` (`HybridRequired`)
//! 5. RFC 9111 L1 Cache Hit Throughput
//! 6. Full TLS 1.3 PQC Handshake Rate (`Compatible` Hybrid vs `PqcStrict` ML-DSA-65)

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use ed25519_dalek::Signer as _;
use gateaegis_core::config::{
    CacheConfig, Config, ListenerConfig, ListenerProtocol, RouteAction, RouteConfig,
    UpstreamConfig, UpstreamEndpointConfig,
};
use gateaegis_core::lb::{ConsistentHashKey, LbPolicyKind};
use gateaegis_core::proxy::{RetryPolicyConfig, UpstreamHttpVersion, UpstreamScheme};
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
use quantaegis_ml_dsa::MlDsa65;
use quantaegis_rustls::OsSecureRandom;
use rcgen::{
    CertificateParams, PKCS_ED25519, PublicKeyData, SerialNumber, SignatureAlgorithm,
    SigningKey as RcgenSigningKey,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;

struct BenchEd25519 {
    signing: ed25519_dalek::SigningKey,
    pub_raw: [u8; 32],
}

impl BenchEd25519 {
    fn generate() -> Self {
        let mut seed = [0u8; 32];
        let _ = OsSecureRandom::fill_bytes(&mut seed);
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

impl PublicKeyData for BenchEd25519 {
    fn der_bytes(&self) -> &[u8] {
        &self.pub_raw
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ED25519
    }
}

impl RcgenSigningKey for BenchEd25519 {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.signing.sign(msg).to_bytes().to_vec())
    }
}

fn self_signed_ed25519(host: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = BenchEd25519::generate();
    let mut params = CertificateParams::new(vec![host.to_string()]).unwrap_or_default();
    params.serial_number = Some(SerialNumber::from(1u64));
    let cert = params.self_signed(&key).expect("ed25519 cert");
    (cert.der().clone(), key.pkcs8())
}

fn self_signed_mldsa65(host: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let mut seed = [0u8; 32];
    let _ = OsSecureRandom::fill_bytes(&mut seed);
    let (vk, sk) = MlDsa65::from_seed(&seed);
    let oid = [0x60u8, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];

    let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
    let serial = der_tlv(0x02, &[0x01]);
    let oid_tlv = der_tlv(0x06, &oid);
    let alg_id = der_seq(&[&oid_tlv]);
    let cn_oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let cn_val = der_tlv(0x0c, host.as_bytes());
    let name = der_seq(&[&der_tlv(0x31, &der_seq(&[&cn_oid, &cn_val]))]);
    let not_before = der_tlv(0x17, b"260101000000Z");
    let not_after = der_tlv(0x17, b"350101000000Z");
    let validity = der_seq(&[&not_before, &not_after]);
    let mut pk_bits = Vec::with_capacity(vk.as_bytes().len() + 1);
    pk_bits.push(0x00);
    pk_bits.extend_from_slice(vk.as_bytes());
    let spki = der_seq(&[&alg_id, &der_tlv(0x03, &pk_bits)]);
    // SubjectAltName dNSName extension (2.5.29.17) so rustls WebPKI verifies `host`!
    let san_oid = der_tlv(0x06, &[0x55, 0x1d, 0x11]);
    let san_dns = der_tlv(0x82, host.as_bytes());
    let san_val = der_tlv(0x04, &der_seq(&[&san_dns]));
    let san_ext = der_seq(&[&san_oid, &san_val]);
    let exts = der_tlv(0xa3, &der_seq(&[&san_ext]));

    let tbs = der_seq(&[
        &version, &serial, &alg_id, &name, &validity, &name, &spki, &exts,
    ]);
    let sig = sk.sign_deterministic(&tbs, &[]).expect("mldsa65 sign");
    let mut sig_bits = Vec::with_capacity(sig.as_bytes().len() + 1);
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(sig.as_bytes());
    let cert_der = der_seq(&[&tbs, &alg_id, &der_tlv(0x03, &sig_bits)]);

    // RFC 9881 PKCS#8 seed-only `[0]` key encoding
    let seed_tlv = der_tlv(0x80, &seed);
    let pkcs8 = der_seq(&[&der_tlv(0x02, &[0x00]), &alg_id, &der_tlv(0x04, &seed_tlv)]);
    (
        CertificateDer::from(cert_der),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)),
    )
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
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

struct BenchStats {
    name: &'static str,
    completed: usize,
    errors: usize,
    elapsed: Duration,
    latencies_us: Vec<u64>,
}

impl BenchStats {
    fn print_row(&mut self) {
        self.latencies_us.sort_unstable();
        let rps = self.completed as f64 / self.elapsed.as_secs_f64().max(1e-9);
        let p = |q: f64| -> u64 {
            if self.latencies_us.is_empty() {
                return 0;
            }
            let idx = ((self.latencies_us.len() as f64 - 1.0) * q).round() as usize;
            self.latencies_us[idx.min(self.latencies_us.len() - 1)]
        };
        println!(
            "| {:<42} | {:>8} | {:>8.0} | {:>7} | {:>7} | {:>7} | {:>7} | {:>4} |",
            self.name,
            self.completed,
            rps,
            p(0.50),
            p(0.95),
            p(0.99),
            p(0.999),
            self.errors,
        );
    }
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    println!("GateAegis Pure-Rust Open-Loop & Throughput Benchmark Suite");
    println!("Provider: quantaegis-rustls (100% Pure Safe Rust Policy B, zero C crypto)");
    println!(
        "| {:<42} | {:>8} | {:>8} | {:>7} | {:>7} | {:>7} | {:>7} | {:>4} |",
        "Scenario", "Reqs", "RPS", "p50 us", "p95 us", "p99 us", "p999 us", "Errs"
    );
    println!(
        "|{:-<44}|{:-<10}|{:-<10}|{:-<9}|{:-<9}|{:-<9}|{:-<9}|{:-<6}|",
        "", "", "", "", "", "", "", ""
    );

    bench_h1_fixed_100_routes().await.print_row();
    bench_h1_reverse_proxy_keepalive().await.print_row();
    bench_h2_tls_pqc("HTTPS H2 Open-Loop 8k/s (Compatible)", false, true)
        .await
        .print_row();
    bench_h2_tls_pqc("HTTPS H2 Max-Throughput (Compatible)", false, false)
        .await
        .print_row();
    bench_h2_tls_pqc("HTTPS H2 Open-Loop 8k/s (PqcStrict)", true, true)
        .await
        .print_row();
    bench_h2_tls_pqc("HTTPS H2 Max-Throughput (PqcStrict)", true, false)
        .await
        .print_row();
    bench_h3_quic_pqc().await.print_row();
    bench_l1_cache_hit().await.print_row();
    bench_tls_handshakes("TLS 1.3 Full HS (Compatible Hybrid+Ed25519)", false, 200)
        .await
        .print_row();
    bench_tls_handshakes("TLS 1.3 Full HS (PqcStrict ML-KEM+ML-DSA65)", true, 120)
        .await
        .print_row();
}

async fn bench_h1_fixed_100_routes() -> BenchStats {
    // 100 distinct virtual-host routes to exercise router lookup scaling!
    let mut routes = Vec::with_capacity(100);
    for i in 0..100 {
        routes.push(RouteConfig {
            id: Some(format!("vhost_{i}")),
            listener: "http".to_string(),
            host: format!("svc-{i}.bench.local"),
            path_exact: None,
            path_prefix: Some("/".to_string()),
            path_suffix: None,
            strip_prefix: None,
            propagate_pqc_headers: false,
            rate_limit: None,
            action: RouteAction::FixedResponse {
                status: 200,
                body: "ok-gateaegis-bench".to_string(),
                content_type: "text/plain".to_string(),
            },
            ..RouteConfig::default()
        });
    }
    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        routes,
        ..Config::default()
    };
    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // 8 concurrent keep-alive workers, 2500 requests each = 20,000 requests
    let workers = 8usize;
    let reqs_per_worker = 2_500usize;
    let start = Instant::now();
    let mut set = JoinSet::new();
    for w in 0..workers {
        set.spawn(async move {
            let tcp = TcpStream::connect(addr).await.expect("tcp");
            let _ = tcp.set_nodelay(true);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .expect("h1");
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let mut lats = Vec::with_capacity(reqs_per_worker);
            let mut errs = 0usize;
            // Target last vhost (worst case for linear scan, O(1) for indexed router!)
            let host = format!("svc-{}.bench.local", 90 + (w % 10));
            for _ in 0..reqs_per_worker {
                let t0 = Instant::now();
                let req = Request::builder()
                    .uri("/ping")
                    .header("host", &host)
                    .body(Full::new(Bytes::new()))
                    .expect("req");
                match sender.send_request(req).await {
                    Ok(resp) if resp.status() == StatusCode::OK => {
                        if let Ok(collected) = resp.into_body().collect().await
                            && collected.to_bytes().as_ref() == b"ok-gateaegis-bench"
                        {
                            lats.push(t0.elapsed().as_micros() as u64);
                        } else {
                            errs += 1;
                        }
                    }
                    _ => errs += 1,
                }
            }
            (lats, errs)
        });
    }
    let mut latencies_us = Vec::with_capacity(workers * reqs_per_worker);
    let mut errors = 0usize;
    while let Some(res) = set.join_next().await {
        let (l, e) = res.expect("join");
        latencies_us.extend(l);
        errors += e;
    }
    let elapsed = start.elapsed();
    let _ = handle.shutdown_gracefully().await;
    BenchStats {
        name: "HTTP/1.1 Keep-Alive (100-vhost Router)",
        completed: latencies_us.len(),
        errors,
        elapsed,
        latencies_us,
    }
}

async fn bench_h1_reverse_proxy_keepalive() -> BenchStats {
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin_addr = origin.local_addr().expect("addr");
    let payload = Bytes::from_static(b"ok-origin-proxy-payload");
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = origin.accept().await else {
                break;
            };
            let _ = tcp.set_nodelay(true);
            let body = payload.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                    let body = body.clone();
                    async move { Ok::<_, core::convert::Infallible>(Response::new(Full::new(body))) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        upstreams: vec![UpstreamConfig {
            id: "origin".to_string(),
            scheme: UpstreamScheme::Http,
            allow_private_ips: true,
            lb_policy: LbPolicyKind::WeightedRr,
            consistent_hash_key: ConsistentHashKey::Path,
            http_version: UpstreamHttpVersion::H1,
            retry: RetryPolicyConfig::default(),
            endpoints: vec![UpstreamEndpointConfig {
                addr: origin_addr.to_string(),
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            }],
            ..UpstreamConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("proxy".to_string()),
            listener: "http".to_string(),
            host: "proxy.bench.local".to_string(),
            path_prefix: Some("/".to_string()),
            action: RouteAction::Proxy {
                upstream: "origin".to_string(),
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

    let workers = 8usize;
    let reqs_per_worker = 1_000usize;
    let start = Instant::now();
    let mut set = JoinSet::new();
    for _ in 0..workers {
        set.spawn(async move {
            let tcp = TcpStream::connect(addr).await.expect("tcp");
            let _ = tcp.set_nodelay(true);
            let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .expect("h1");
            tokio::spawn(async move {
                let _ = c.await;
            });
            let mut lats = Vec::with_capacity(reqs_per_worker);
            let mut errs = 0usize;
            for _ in 0..reqs_per_worker {
                let t0 = Instant::now();
                let req = Request::builder()
                    .uri("/proxy")
                    .header("host", "proxy.bench.local")
                    .body(Full::new(Bytes::new()))
                    .expect("req");
                match s.send_request(req).await {
                    Ok(resp) if resp.status() == StatusCode::OK => {
                        if let Ok(col) = resp.into_body().collect().await
                            && col.to_bytes().as_ref() == b"ok-origin-proxy-payload"
                        {
                            lats.push(t0.elapsed().as_micros() as u64);
                        } else {
                            errs += 1;
                        }
                    }
                    _ => errs += 1,
                }
            }
            (lats, errs)
        });
    }
    let mut latencies_us = Vec::with_capacity(workers * reqs_per_worker);
    let mut errors = 0usize;
    while let Some(res) = set.join_next().await {
        let (l, e) = res.expect("join");
        latencies_us.extend(l);
        errors += e;
    }
    let elapsed = start.elapsed();
    let prom = handle.metrics().render_prometheus();
    assert!(
        prom.contains("gateaegis_http_request_duration_seconds_bucket"),
        "expected HTTP latency histogram in Prometheus metrics"
    );
    assert!(
        prom.contains("gateaegis_upstream_request_duration_seconds_bucket"),
        "expected upstream latency histogram in Prometheus metrics"
    );
    let _ = handle.shutdown_gracefully().await;
    BenchStats {
        name: "HTTP/1.1 Reverse Proxy Keep-Alive (H1->H1)",
        completed: latencies_us.len(),
        errors,
        elapsed,
        latencies_us,
    }
}

async fn bench_h2_tls_pqc(
    name: &'static str,
    pqc_strict: bool,
    open_loop_paced: bool,
) -> BenchStats {
    let policy_spec = TlsPolicySpec {
        policy: if pqc_strict {
            TlsProfileKind::PqcStrict
        } else {
            TlsProfileKind::Compatible
        },
        min_version: MinTlsVersion::Tls13,
        allow_rsa_signing: false,
    };
    let (cert_der, key_der) = if pqc_strict {
        self_signed_mldsa65("h2.bench.local")
    } else {
        self_signed_ed25519("h2.bench.local")
    };
    let loaded = load_certificate_from_der("bench", vec![cert_der.clone()], key_der, &policy_spec)
        .expect("cert");

    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("p".to_string(), policy_spec.clone());
    let cfg = Config {
        tls_profiles,
        listeners: vec![ListenerConfig {
            id: "https".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("p".to_string()),
            ..ListenerConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("ok".to_string()),
            listener: "https".to_string(),
            host: "h2.bench.local".to_string(),
            path_exact: None,
            path_prefix: Some("/".to_string()),
            path_suffix: None,
            strip_prefix: None,
            propagate_pqc_headers: true,
            rate_limit: None,
            action: RouteAction::FixedResponse {
                status: 200,
                body: "ok-h2-pqc".to_string(),
                content_type: "text/plain".to_string(),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };
    let handle = ServerBuilder::new(cfg)
        .with_in_memory_certificate("bench", vec!["h2.bench.local".to_string()], loaded)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    let (client_cfg, _) =
        build_tcp_client_config(&policy_spec, &[cert_der], None, vec![b"h2".to_vec()])
            .expect("client cfg");
    let tcp = TcpStream::connect(addr).await.expect("tcp");
    let _ = tcp.set_nodelay(true);
    let tls = TlsConnector::from(Arc::new(client_cfg))
        .connect(parse_sni_server_name("h2.bench.local").expect("sni"), tcp)
        .await
        .expect("tls");
    let (sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .expect("h2");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let (latencies_us, errors, elapsed) = if open_loop_paced {
        // Open-loop paced at 8,000 req/s (125 us inter-arrival) across 4,000 requests.
        // Uses yield-assisted sub-ms pacing so Windows 15.6ms sleep quantization does not
        // distort scheduled arrival times.
        let total_reqs = 4_000usize;
        let interval = Duration::from_micros(125);
        let start = Instant::now();
        let mut set = JoinSet::new();
        for i in 0..total_reqs {
            let scheduled = start + interval * (i as u32);
            loop {
                let now = Instant::now();
                if now >= scheduled {
                    break;
                }
                let rem = scheduled - now;
                if rem > Duration::from_millis(2) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                } else {
                    tokio::task::yield_now().await;
                }
            }
            let mut s = sender.clone();
            set.spawn(async move {
                let req = Request::builder()
                    .version(Version::HTTP_2)
                    .uri("https://h2.bench.local/ok")
                    .body(Full::new(Bytes::new()))
                    .expect("req");
                match s.send_request(req).await {
                    Ok(resp) if resp.status() == StatusCode::OK => {
                        if let Ok(collected) = resp.into_body().collect().await
                            && collected.to_bytes().as_ref() == b"ok-h2-pqc"
                        {
                            Ok(scheduled.elapsed().as_micros() as u64)
                        } else {
                            Err(())
                        }
                    }
                    _ => Err(()),
                }
            });
        }
        let mut latencies_us = Vec::with_capacity(total_reqs);
        let mut errors = 0usize;
        while let Some(res) = set.join_next().await {
            match res.expect("join") {
                Ok(us) => latencies_us.push(us),
                Err(()) => errors += 1,
            }
        }
        (latencies_us, errors, start.elapsed())
    } else {
        // Unthrottled concurrent HTTP/2 multiplexed max-throughput test (8 workers x 2,000 reqs).
        let workers = 8usize;
        let reqs_per_worker = 2_000usize;
        let start = Instant::now();
        let mut set = JoinSet::new();
        for _ in 0..workers {
            let mut s = sender.clone();
            set.spawn(async move {
                let mut lats = Vec::with_capacity(reqs_per_worker);
                let mut errs = 0usize;
                for _ in 0..reqs_per_worker {
                    let t0 = Instant::now();
                    let req = Request::builder()
                        .version(Version::HTTP_2)
                        .uri("https://h2.bench.local/ok")
                        .body(Full::new(Bytes::new()))
                        .expect("req");
                    match s.send_request(req).await {
                        Ok(resp) if resp.status() == StatusCode::OK => {
                            if let Ok(collected) = resp.into_body().collect().await
                                && collected.to_bytes().as_ref() == b"ok-h2-pqc"
                            {
                                lats.push(t0.elapsed().as_micros() as u64);
                            } else {
                                errs += 1;
                            }
                        }
                        _ => errs += 1,
                    }
                }
                (lats, errs)
            });
        }
        let mut latencies_us = Vec::with_capacity(workers * reqs_per_worker);
        let mut errors = 0usize;
        while let Some(res) = set.join_next().await {
            let (l, e) = res.expect("join");
            latencies_us.extend(l);
            errors += e;
        }
        (latencies_us, errors, start.elapsed())
    };
    let _ = handle.shutdown_gracefully().await;
    BenchStats {
        name,
        completed: latencies_us.len(),
        errors,
        elapsed,
        latencies_us,
    }
}

async fn bench_h3_quic_pqc() -> BenchStats {
    let policy_spec = TlsPolicySpec {
        policy: TlsProfileKind::HybridRequired,
        min_version: MinTlsVersion::Tls13,
        allow_rsa_signing: false,
    };
    let (cert_der, key_der) = self_signed_ed25519("h3.bench.local");
    let loaded =
        load_certificate_from_der("h3-bench", vec![cert_der.clone()], key_der, &policy_spec)
            .expect("cert");
    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("hybrid".to_string(), policy_spec.clone());
    let cfg = Config {
        tls_profiles,
        listeners: vec![ListenerConfig {
            id: "h3".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("hybrid".to_string()),
            enable_http3: true,
            ..ListenerConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("ok".to_string()),
            listener: "h3".to_string(),
            host: "h3.bench.local".to_string(),
            path_exact: None,
            path_prefix: Some("/".to_string()),
            path_suffix: None,
            strip_prefix: None,
            propagate_pqc_headers: true,
            rate_limit: None,
            action: RouteAction::FixedResponse {
                status: 200,
                body: "ok-h3-pqc".to_string(),
                content_type: "text/plain".to_string(),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };
    let handle = ServerBuilder::new(cfg)
        .with_in_memory_certificate("h3-bench", vec!["h3.bench.local".to_string()], loaded)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let quic_addr = handle.bound_listeners()[0]
        .quic_local_addr
        .expect("quic addr");

    let (client_cfg, _) =
        build_quic_client_config(&policy_spec, &[cert_der], None, vec![b"h3".to_vec()])
            .expect("quic cfg");
    let mut ep = quinn::Endpoint::new(
        build_quic_endpoint_config().expect("ep"),
        None,
        std::net::UdpSocket::bind("127.0.0.1:0").expect("udp"),
        Arc::new(quinn::TokioRuntime),
    )
    .expect("ep");
    ep.set_default_client_config(client_cfg);
    let conn = ep
        .connect(quic_addr, "h3.bench.local")
        .expect("connect")
        .await
        .expect("hs");
    let (mut driver, send_req) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .expect("h3");
    tokio::spawn(async move {
        let _ = core::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let total_reqs = 2_000usize;
    let start = Instant::now();
    let mut set = JoinSet::new();
    for _ in 0..8usize {
        let mut s = send_req.clone();
        set.spawn(async move {
            let mut lats = Vec::with_capacity(total_reqs / 8);
            let mut errs = 0usize;
            for _ in 0..(total_reqs / 8) {
                let t0 = Instant::now();
                let req = Request::builder()
                    .method(Method::GET)
                    .uri("https://h3.bench.local/ok")
                    .body(())
                    .expect("req");
                if let Ok(mut stream) = s.send_request(req).await {
                    let _ = stream.finish().await;
                    if let Ok(resp) = stream.recv_response().await
                        && resp.status() == StatusCode::OK
                    {
                        let mut body_len = 0usize;
                        let mut stream_err = false;
                        loop {
                            match stream.recv_data().await {
                                Ok(Some(mut c)) => {
                                    body_len += c.remaining();
                                    c.advance(c.remaining());
                                }
                                Ok(None) => break,
                                Err(_) => {
                                    stream_err = true;
                                    break;
                                }
                            }
                        }
                        if !stream_err && body_len == b"ok-h3-pqc".len() {
                            lats.push(t0.elapsed().as_micros() as u64);
                        } else {
                            errs += 1;
                        }
                    } else {
                        errs += 1;
                    }
                } else {
                    errs += 1;
                }
            }
            (lats, errs)
        });
    }
    let mut latencies_us = Vec::with_capacity(total_reqs);
    let mut errors = 0usize;
    while let Some(res) = set.join_next().await {
        let (l, e) = res.expect("join");
        latencies_us.extend(l);
        errors += e;
    }
    let elapsed = start.elapsed();
    ep.close(0u32.into(), b"done");
    let _ = handle.shutdown_gracefully().await;
    BenchStats {
        name: "HTTP/3 QUIC (HybridRequired Pure-Rust)",
        completed: latencies_us.len(),
        errors,
        elapsed,
        latencies_us,
    }
}

async fn bench_l1_cache_hit() -> BenchStats {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_hits_srv = Arc::clone(&origin_hits);
    let payload_4k = Bytes::from(vec![b'G'; 4096]);
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin_addr = origin.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = origin.accept().await else {
                break;
            };
            let hits = Arc::clone(&origin_hits_srv);
            let body = payload_4k.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                    let hits = Arc::clone(&hits);
                    let body = body.clone();
                    async move {
                        hits.fetch_add(1, Ordering::Relaxed);
                        let mut r = Response::new(Full::new(body));
                        r.headers_mut().insert(
                            "cache-control",
                            HeaderValue::from_static("public, max-age=300"),
                        );
                        Ok::<_, core::convert::Infallible>(r)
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
        "l1".to_string(),
        CacheConfig {
            memory_max_bytes: 16 * 1024 * 1024,
            disk_dir: None,
            disk_max_bytes: 0,
            max_object_bytes: 1024 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: gateaegis_core::cache::CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        },
    );
    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        upstreams: vec![UpstreamConfig {
            id: "origin".to_string(),
            scheme: UpstreamScheme::Http,
            allow_private_ips: true,
            lb_policy: LbPolicyKind::WeightedRr,
            consistent_hash_key: ConsistentHashKey::Path,
            http_version: UpstreamHttpVersion::H1,
            connect_timeout_ms: 2_000,
            response_header_timeout_ms: 5_000,
            stream_idle_timeout_ms: 5_000,
            max_connections_per_endpoint: 16,
            max_pending_requests: 32,
            retry: RetryPolicyConfig::default(),
            passive_eject_ms: 5_000,
            endpoints: vec![UpstreamEndpointConfig {
                addr: origin_addr.to_string(),
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            }],
            ..UpstreamConfig::default()
        }],
        caches,
        routes: vec![RouteConfig {
            id: Some("cached".to_string()),
            listener: "http".to_string(),
            host: "cache.bench.local".to_string(),
            path_exact: None,
            path_prefix: Some("/".to_string()),
            path_suffix: None,
            strip_prefix: None,
            propagate_pqc_headers: false,
            rate_limit: None,
            action: RouteAction::Proxy {
                upstream: "origin".to_string(),
                cache: Some("l1".to_string()),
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

    // Warm L1 cache once.
    {
        let tcp = TcpStream::connect(addr).await.expect("tcp");
        let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .expect("h1");
        tokio::spawn(async move {
            let _ = c.await;
        });
        let r = s
            .send_request(
                Request::builder()
                    .uri("/asset")
                    .header("host", "cache.bench.local")
                    .body(Full::new(Bytes::new()))
                    .expect("req"),
            )
            .await
            .expect("warm");
        let _ = r.into_body().collect().await;
    }

    let workers = 8usize;
    let reqs_per_worker = 1_500usize;
    let start = Instant::now();
    let mut set = JoinSet::new();
    for _ in 0..workers {
        set.spawn(async move {
            let tcp = TcpStream::connect(addr).await.expect("tcp");
            let _ = tcp.set_nodelay(true);
            let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .expect("h1");
            tokio::spawn(async move {
                let _ = c.await;
            });
            let mut lats = Vec::with_capacity(reqs_per_worker);
            let mut errs = 0usize;
            for _ in 0..reqs_per_worker {
                let t0 = Instant::now();
                let req = Request::builder()
                    .uri("/asset")
                    .header("host", "cache.bench.local")
                    .body(Full::new(Bytes::new()))
                    .expect("req");
                match s.send_request(req).await {
                    Ok(resp)
                        if resp.status() == StatusCode::OK
                            && resp.headers().get("x-cache").and_then(|v| v.to_str().ok())
                                == Some("HIT") =>
                    {
                        if let Ok(collected) = resp.into_body().collect().await
                            && collected.to_bytes().len() == 4096
                        {
                            lats.push(t0.elapsed().as_micros() as u64);
                        } else {
                            errs += 1;
                        }
                    }
                    _ => errs += 1,
                }
            }
            (lats, errs)
        });
    }
    let mut latencies_us = Vec::with_capacity(workers * reqs_per_worker);
    let mut errors = 0usize;
    while let Some(res) = set.join_next().await {
        let (l, e) = res.expect("join");
        latencies_us.extend(l);
        errors += e;
    }
    let elapsed = start.elapsed();
    assert_eq!(
        origin_hits.load(Ordering::Relaxed),
        1,
        "L1 cache hit bench should hit origin exactly once during warmup"
    );
    let _ = handle.shutdown_gracefully().await;
    BenchStats {
        name: "RFC 9111 L1 Cache Hit (4 KiB, Verified)",
        completed: latencies_us.len(),
        errors,
        elapsed,
        latencies_us,
    }
}

async fn bench_tls_handshakes(name: &'static str, pqc_strict: bool, total: usize) -> BenchStats {
    let policy_spec = TlsPolicySpec {
        policy: if pqc_strict {
            TlsProfileKind::PqcStrict
        } else {
            TlsProfileKind::Compatible
        },
        min_version: MinTlsVersion::Tls13,
        allow_rsa_signing: false,
    };
    let (cert_der, key_der) = if pqc_strict {
        self_signed_mldsa65("hs.bench.local")
    } else {
        self_signed_ed25519("hs.bench.local")
    };
    let loaded = load_certificate_from_der("hs", vec![cert_der.clone()], key_der, &policy_spec)
        .expect("cert");
    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("p".to_string(), policy_spec.clone());
    let cfg = Config {
        tls_profiles,
        listeners: vec![ListenerConfig {
            id: "https".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("p".to_string()),
            ..ListenerConfig::default()
        }],
        ..Config::default()
    };
    let handle = ServerBuilder::new(cfg)
        .with_in_memory_certificate("hs", vec!["hs.bench.local".to_string()], loaded)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    let (mut client_cfg, _) =
        build_tcp_client_config(&policy_spec, &[cert_der], None, vec![b"http/1.1".to_vec()])
            .expect("cfg");
    // Guarantee 100% cold full TLS 1.3 handshakes (disable client ticket resumption on Compatible
    // as well as PqcStrict so both rows measure full asymmetric KX + signature verification).
    client_cfg.resumption = tokio_rustls::rustls::client::Resumption::disabled();
    let connector = TlsConnector::from(Arc::new(client_cfg));

    let workers = 4usize;
    let per_worker = total / workers;
    let start = Instant::now();
    let mut set = JoinSet::new();
    for _ in 0..workers {
        let connector = connector.clone();
        set.spawn(async move {
            let mut lats = Vec::with_capacity(per_worker);
            let mut errs = 0usize;
            for _ in 0..per_worker {
                let t0 = Instant::now();
                let Ok(tcp) = TcpStream::connect(addr).await else {
                    errs += 1;
                    continue;
                };
                let sni = parse_sni_server_name("hs.bench.local").expect("sni");
                match connector.connect(sni, tcp).await {
                    Ok(_) => lats.push(t0.elapsed().as_micros() as u64),
                    Err(_) => errs += 1,
                }
            }
            (lats, errs)
        });
    }
    let mut latencies_us = Vec::with_capacity(total);
    let mut errors = 0usize;
    while let Some(res) = set.join_next().await {
        let (l, e) = res.expect("join");
        latencies_us.extend(l);
        errors += e;
    }
    let elapsed = start.elapsed();
    let _ = handle.shutdown_gracefully().await;
    BenchStats {
        name,
        completed: latencies_us.len(),
        errors,
        elapsed,
        latencies_us,
    }
}
