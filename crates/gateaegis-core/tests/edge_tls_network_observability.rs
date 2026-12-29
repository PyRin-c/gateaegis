//! Edge TLS/PQC, PROXY protocol, socket options, and observability integration test suite:
//! - Dual / multi-algorithm certificates per SNI host (ML-DSA-65 + ECDSA P-256 on same SNI)
//! - OCSP Stapling (`ocsp_staple_file`) & RFC 8018 PKCS#8 PBES2 encrypted private keys (`ssl_password_file`)
//! - Inbound mTLS X.509 CRL revocation checking (`client_auth_crl_files`)
//! - SPIFFE / SPIRE ML-DSA-65 mTLS workload identity enforcement (inbound route + outbound upstream)
//! - RFC 8555 ACME `dns-01` wildcard certificate issuance & TXT cleanup
//! - Non-destructive TLS `ClientHello` JA4 + PQC capability fingerprinting
//! - `HAProxy` PROXY protocol v1/v2 inbound (trusted-peer gated) & outbound + low-level TCP socket options
//! - Lock-free Prometheus latency histograms, 3-way KX metrics, live upstream gauges, and Pure-Rust
//!   W3C `TraceContext` + OTLP/HTTP JSON span export
//! - Nginx edge TLS & socket directive migration (`proxy_protocol`, `reuseport`, `backlog`, `ssl_crl`,
//!   `ssl_password_file`, `ssl_stapling_file`)

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::cast_possible_truncation,
    clippy::redundant_closure_for_method_calls,
    clippy::match_wildcard_for_single_variants,
    clippy::struct_field_names,
    clippy::items_after_statements
)]

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ed25519_dalek::Signer as _;
use gateaegis_core::acl::{AccessAction, AddHeaderConfig, IpAccessRule};
use gateaegis_core::acme::{
    AcmeChallengeType, AcmeKeyType, AcmeProviderConfig, Dns01Provider, dns01_txt_record,
};
use gateaegis_core::admin::AdminClient;
use gateaegis_core::config::{
    CertificateConfig, CertificateSource, Config, ListenerConfig, ListenerProtocol, RouteAction,
    RouteConfig, ServerConfigSection, UpstreamConfig, UpstreamEndpointConfig,
};
use gateaegis_core::http_sec::{HDR_PEER_SPIFFE_ID, HDR_TLS_AUTH, HDR_TLS_JA4};
use gateaegis_core::migrate_nginx::migrate_nginx_conf;
use gateaegis_core::proxy::{UpstreamHttpVersion, UpstreamScheme};
use gateaegis_core::proxy_protocol::{
    ProxyProtocolVersion, encode_proxy_protocol_header, read_proxy_protocol_header,
};
use gateaegis_core::server::ServerBuilder;
use gateaegis_core::telemetry::{HDR_TRACEPARENT, TelemetryConfig};
use gateaegis_platform::{AdminEndpoint, SocketOptionsConfig};
use gateaegis_tls::{
    CertificateDer, MinTlsVersion, PrivateKeyDer, TlsPolicySpec, TlsProfileKind,
    build_tcp_client_config, encrypt_pkcs8_der_to_pem_pbes2, fill_os_random,
    load_certificate_from_der, parse_sni_server_name,
};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use p256::ecdsa::SigningKey as P256SigningKey;
use p256::pkcs8::EncodePrivateKey as _;
use quantaegis_ml_dsa::MlDsa65;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ED25519,
    PublicKeyData, RevokedCertParams, SerialNumber, SignatureAlgorithm,
    SigningKey as RcgenSigningKey,
};
use rustls_pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

fn unique_temp_dir(tag: &str) -> PathBuf {
    let mut rnd = [0u8; 4];
    let _ = fill_os_random(&mut rnd);
    let r = u32::from_le_bytes(rnd);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("gateaegis-edge-{tag}-{nanos}-{r:08x}"));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

// ---------------------------------------------------------------------------
// Test PKI Helpers (Pure Safe Rust: Ed25519, ECDSA P-256, ML-DSA-65 + SPIFFE)
// ---------------------------------------------------------------------------

struct TestEd25519 {
    signing: ed25519_dalek::SigningKey,
    pub_raw: [u8; 32],
}

impl TestEd25519 {
    fn generate() -> Self {
        let mut seed = [0u8; 32];
        fill_os_random(&mut seed).expect("os random");
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let pub_raw = signing.verifying_key().to_bytes();
        Self { signing, pub_raw }
    }

    fn pkcs8_der(&self) -> Vec<u8> {
        const PREFIX: [u8; 16] = [
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        let mut der = Vec::with_capacity(48);
        der.extend_from_slice(&PREFIX);
        der.extend_from_slice(&self.signing.to_bytes());
        der
    }

    fn pkcs8(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8_der()))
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

struct TestP256 {
    signing: P256SigningKey,
    pub_uncompressed: Vec<u8>,
}

impl TestP256 {
    fn generate() -> Self {
        let mut raw = [0u8; 32];
        let signing = loop {
            fill_os_random(&mut raw).expect("os random");
            if let Ok(sk) = P256SigningKey::from_bytes((&raw).into()) {
                break sk;
            }
        };
        let pub_uncompressed = signing
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        Self {
            signing,
            pub_uncompressed,
        }
    }

    fn pkcs8(&self) -> PrivateKeyDer<'static> {
        let der = self.signing.to_pkcs8_der().expect("p256 pkcs8");
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.as_bytes().to_vec()))
    }
}

impl PublicKeyData for TestP256 {
    fn der_bytes(&self) -> &[u8] {
        &self.pub_uncompressed
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

impl RcgenSigningKey for TestP256 {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        use p256::ecdsa::signature::Signer as _;
        let sig: p256::ecdsa::DerSignature = self.signing.sign(msg);
        Ok(sig.as_bytes().to_vec())
    }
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

fn der_cn_name(cn: &str) -> Vec<u8> {
    let cn_oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let cn_val = der_tlv(0x0c, cn.as_bytes());
    der_seq(&[&der_tlv(0x31, &der_seq(&[&cn_oid, &cn_val]))])
}

/// Generates a Pure-Rust ML-DSA-65 Root CA and helper to issue leaf X.509-SVID certs with DNS SAN
/// and optional SPIFFE URI SAN.
struct MlDsa65Ca {
    ca_cert_der: CertificateDer<'static>,
    ca_seed: [u8; 32],
    ca_name_der: Vec<u8>,
}

impl MlDsa65Ca {
    const OID: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];

    fn generate(cn: &str) -> Self {
        let mut seed = [0u8; 32];
        fill_os_random(&mut seed).expect("os random");
        let (vk, sk) = MlDsa65::from_seed(&seed);
        let alg_id = der_seq(&[&der_tlv(0x06, &Self::OID)]);
        let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01]);
        let name = der_cn_name(cn);
        let validity = der_seq(&[
            &der_tlv(0x17, b"260101000000Z"),
            &der_tlv(0x17, b"350101000000Z"),
        ]);
        let mut pk_bits = Vec::with_capacity(vk.as_bytes().len() + 1);
        pk_bits.push(0x00);
        pk_bits.extend_from_slice(vk.as_bytes());
        let spki = der_seq(&[&alg_id, &der_tlv(0x03, &pk_bits)]);
        // BasicConstraints cA=TRUE + KeyUsage keyCertSign
        let bc_ext = der_seq(&[
            &der_tlv(0x06, &[0x55, 0x1d, 0x13]),
            &der_tlv(0x01, &[0xff]),
            &der_tlv(0x04, &der_seq(&[&der_tlv(0x01, &[0xff])])),
        ]);
        let ku_ext = der_seq(&[
            &der_tlv(0x06, &[0x55, 0x1d, 0x0f]),
            &der_tlv(0x01, &[0xff]),
            &der_tlv(0x04, &der_tlv(0x03, &[0x01, 0x06])),
        ]);
        let exts = der_tlv(0xa3, &der_seq(&[&bc_ext, &ku_ext]));
        let tbs = der_seq(&[
            &version, &serial, &alg_id, &name, &validity, &name, &spki, &exts,
        ]);
        let sig = sk.sign_deterministic(&tbs, &[]).expect("mldsa65 ca sign");
        let mut sig_bits = Vec::with_capacity(sig.as_bytes().len() + 1);
        sig_bits.push(0x00);
        sig_bits.extend_from_slice(sig.as_bytes());
        let cert_der = der_seq(&[&tbs, &alg_id, &der_tlv(0x03, &sig_bits)]);
        Self {
            ca_cert_der: CertificateDer::from(cert_der),
            ca_seed: seed,
            ca_name_der: name,
        }
    }

    fn issue_leaf(
        &self,
        serial_byte: u8,
        dns_names: &[&str],
        uri_sans: &[&str],
        is_server: bool,
    ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let mut seed = [0u8; 32];
        fill_os_random(&mut seed).expect("os random");
        let (vk, _sk) = MlDsa65::from_seed(&seed);
        let alg_id = der_seq(&[&der_tlv(0x06, &Self::OID)]);
        let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[serial_byte]);
        let subj = der_cn_name(dns_names.first().copied().unwrap_or("workload"));
        let validity = der_seq(&[
            &der_tlv(0x17, b"260101000000Z"),
            &der_tlv(0x17, b"350101000000Z"),
        ]);
        let mut pk_bits = Vec::with_capacity(vk.as_bytes().len() + 1);
        pk_bits.push(0x00);
        pk_bits.extend_from_slice(vk.as_bytes());
        let spki = der_seq(&[&alg_id, &der_tlv(0x03, &pk_bits)]);

        let mut san_entries: Vec<Vec<u8>> = Vec::new();
        for dns in dns_names {
            san_entries.push(der_tlv(0x82, dns.as_bytes()));
        }
        for uri in uri_sans {
            san_entries.push(der_tlv(0x86, uri.as_bytes()));
        }
        let san_refs: Vec<&[u8]> = san_entries.iter().map(Vec::as_slice).collect();
        let san_ext = der_seq(&[
            &der_tlv(0x06, &[0x55, 0x1d, 0x11]),
            &der_tlv(0x04, &der_seq(&san_refs)),
        ]);
        // EKU: serverAuth (1.3.6.1.5.5.7.3.1) or clientAuth (1.3.6.1.5.5.7.3.2)
        let eku_oid = if is_server {
            der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])
        } else {
            der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02])
        };
        let eku_ext = der_seq(&[
            &der_tlv(0x06, &[0x55, 0x1d, 0x25]),
            &der_tlv(0x04, &der_seq(&[&eku_oid])),
        ]);
        let exts = der_tlv(0xa3, &der_seq(&[&san_ext, &eku_ext]));

        let tbs = der_seq(&[
            &version,
            &serial,
            &alg_id,
            &self.ca_name_der,
            &validity,
            &subj,
            &spki,
            &exts,
        ]);
        let (_, ca_sk) = MlDsa65::from_seed(&self.ca_seed);
        let sig = ca_sk
            .sign_deterministic(&tbs, &[])
            .expect("mldsa65 leaf sign");
        let mut sig_bits = Vec::with_capacity(sig.as_bytes().len() + 1);
        sig_bits.push(0x00);
        sig_bits.extend_from_slice(sig.as_bytes());
        let cert_der = der_seq(&[&tbs, &alg_id, &der_tlv(0x03, &sig_bits)]);

        let seed_tlv = der_tlv(0x80, &seed);
        let pkcs8 = der_seq(&[&der_tlv(0x02, &[0x00]), &alg_id, &der_tlv(0x04, &seed_tlv)]);
        (
            CertificateDer::from(cert_der),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)),
        )
    }
}

fn b64_encode_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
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

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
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

fn extract_csr_pubkey(csr_der: &[u8]) -> (Vec<u8>, &'static SignatureAlgorithm) {
    let (_, outer, _) = read_der_tlv(csr_der).expect("outer");
    let (_, cri, _) = read_der_tlv(outer).expect("cri");
    let (_, _, after_ver) = read_der_tlv(cri).expect("ver");
    let (_, _, after_subj) = read_der_tlv(after_ver).expect("subj");
    let (_, spki, _) = read_der_tlv(after_subj).expect("spki");
    let (_, alg_inner, after_alg) = read_der_tlv(spki).expect("alg");
    let (_, bits, _) = read_der_tlv(after_alg).expect("bits");
    let raw_pk = bits[1..].to_vec();
    let is_ed25519 = alg_inner.windows(3).any(|w| w == [0x2b, 0x65, 0x70]);
    let alg = if is_ed25519 {
        &PKCS_ED25519
    } else {
        &PKCS_ECDSA_P256_SHA256
    };
    (raw_pk, alg)
}

fn der_to_pem(label: &str, der: &[u8]) -> String {
    let b64 = b64_encode_std(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("utf8"));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Minimal valid DER-encoded RFC 6960 `OCSPResponse` (`responseStatus = successful (0)` +
/// `responseBytes`).
fn sample_valid_ocsp_response_der() -> Vec<u8> {
    let basic_oid = der_tlv(
        0x06,
        &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01],
    );
    let resp_bytes_seq = der_seq(&[&basic_oid, &der_tlv(0x04, b"synthetic-basic-ocsp-bytes")]);
    let tagged = der_tlv(0xa0, &resp_bytes_seq);
    der_seq(&[&der_tlv(0x0a, &[0x00]), &tagged])
}

// ---------------------------------------------------------------------------
// 1. Dual / Multi-Algorithm Certs per Host (ML-DSA-65 + ECDSA P-256 on same SNI)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dual_cert_per_host_selects_mldsa65_for_pqc_and_ecdsa_for_tls12_client() {
    let pq_ca = MlDsa65Ca::generate("Dual PQ CA");
    let (pq_cert, pq_key) = pq_ca.issue_leaf(2, &["dual.test"], &[], true);

    let p256_key = TestP256::generate();
    let mut p256_params = CertificateParams::new(vec!["dual.test".to_string()]).expect("params");
    p256_params.serial_number = Some(SerialNumber::from(3u64));
    let p256_cert = p256_params.self_signed(&p256_key).expect("p256 cert");

    let server_profile = TlsPolicySpec {
        policy: TlsProfileKind::Compatible,
        min_version: MinTlsVersion::Tls12,
        allow_rsa_signing: false,
    };
    let loaded_pq = load_certificate_from_der(
        "dual_mldsa65",
        vec![pq_cert.clone(), pq_ca.ca_cert_der.clone()],
        pq_key,
        &server_profile,
    )
    .expect("load pq");
    let loaded_ecdsa = load_certificate_from_der(
        "dual_ecdsa",
        vec![p256_cert.der().clone()],
        p256_key.pkcs8(),
        &server_profile,
    )
    .expect("load ecdsa");

    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("compat12".to_string(), server_profile);

    let cfg = Config {
        tls_profiles,
        listeners: vec![ListenerConfig {
            id: "https".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("compat12".to_string()),
            ..ListenerConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("dual_echo".to_string()),
            listener: "https".to_string(),
            host: "dual.test".to_string(),
            path_prefix: Some("/".to_string()),
            propagate_pqc_headers: true,
            action: RouteAction::Default,
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    // Register BOTH ML-DSA-65 AND ECDSA P-256 on the EXACT same SNI `"dual.test"`!
    let handle = ServerBuilder::new(cfg)
        .with_in_memory_certificate("dual_ecdsa", vec!["dual.test".to_string()], loaded_ecdsa)
        .with_in_memory_certificate("dual_mldsa65", vec!["dual.test".to_string()], loaded_pq)
        .build()
        .expect("build dual cert server")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // Client A: `PqcStrict` TLS 1.3 client -> advertises ML-DSA-65 -> server selects ML-DSA-65!
    let pqc_client_spec = TlsPolicySpec {
        policy: TlsProfileKind::PqcStrict,
        min_version: MinTlsVersion::Tls13,
        allow_rsa_signing: false,
    };
    let (pqc_ccfg, _) = build_tcp_client_config(
        &pqc_client_spec,
        std::slice::from_ref(&pq_ca.ca_cert_der),
        None,
        vec![b"http/1.1".to_vec()],
    )
    .expect("pqc client cfg");
    let tcp_a = TcpStream::connect(addr).await.expect("tcp a");
    let tls_a = TlsConnector::from(Arc::new(pqc_ccfg))
        .connect(parse_sni_server_name("dual.test").expect("sni"), tcp_a)
        .await
        .expect("tls a");
    let peer_a = tls_a.get_ref().1.peer_certificates().expect("peer certs a");
    assert_eq!(
        peer_a[0].as_ref(),
        pq_cert.as_ref(),
        "PQC client MUST receive the ML-DSA-65 certificate on dual.test"
    );
    let (mut s_a, c_a) = hyper::client::conn::http1::handshake(TokioIo::new(tls_a))
        .await
        .expect("h1 a");
    tokio::spawn(async move {
        let _ = c_a.await;
    });
    let resp_a = s_a
        .send_request(
            Request::builder()
                .uri("/check")
                .header("host", "dual.test")
                .body(Full::new(Bytes::new()))
                .expect("req a"),
        )
        .await
        .expect("resp a");
    assert_eq!(resp_a.status(), StatusCode::OK);
    let _ = resp_a.into_body().collect().await.expect("body a");

    // Client B: Genuine TLS 1.2-only classical client (only TLS 1.2 cipher suites, no TLS 1.3) ->
    // server skips TLS 1.3-only ML-DSA-65 and seamlessly selects the co-hosted ECDSA P-256 cert!
    let mut roots_b = tokio_rustls::rustls::RootCertStore::empty();
    roots_b.add(p256_cert.der().clone()).expect("add p256 root");
    let policy_b = TlsPolicySpec {
        policy: TlsProfileKind::Compatible,
        min_version: MinTlsVersion::Tls12,
        allow_rsa_signing: false,
    }
    .to_tcp_policy()
    .expect("policy_b");
    let mut provider_b = quantaegis_rustls::provider_with_policy(&policy_b).expect("provider_b");
    provider_b
        .cipher_suites
        .retain(|cs| matches!(cs, tokio_rustls::rustls::SupportedCipherSuite::Tls12(_)));
    let mut tls12_ccfg =
        tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::new(provider_b))
            .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS12])
            .expect("tls12")
            .with_root_certificates(roots_b.clone())
            .with_no_client_auth();
    tls12_ccfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp_b = TcpStream::connect(addr).await.expect("tcp b");
    let tls_b = TlsConnector::from(Arc::new(tls12_ccfg))
        .connect(parse_sni_server_name("dual.test").expect("sni"), tcp_b)
        .await
        .expect("tls b");
    let peer_b = tls_b.get_ref().1.peer_certificates().expect("peer certs b");
    assert_eq!(
        peer_b[0].as_ref(),
        p256_cert.der().as_ref(),
        "classical TLS 1.2 client MUST receive the co-hosted ECDSA P-256 certificate on dual.test"
    );
    let (mut s_b, c_b) = hyper::client::conn::http1::handshake(TokioIo::new(tls_b))
        .await
        .expect("h1 b");
    tokio::spawn(async move {
        let _ = c_b.await;
    });
    let resp_b = s_b
        .send_request(
            Request::builder()
                .uri("/check")
                .header("host", "dual.test")
                .body(Full::new(Bytes::new()))
                .expect("req b"),
        )
        .await
        .expect("resp b");
    assert_eq!(resp_b.status(), StatusCode::OK);
    let body_b = String::from_utf8(
        resp_b
            .into_body()
            .collect()
            .await
            .expect("body b")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8 b");
    assert!(
        body_b.contains("TLSv1_2"),
        "expected TLSv1_2 negotiated for classical client, got: {body_b}"
    );

    // Client C: Classical-sig TLS 1.3 client (like modern browsers supporting X25519MLKEM768 KX
    // and ECDSA/Ed25519 certs, without ML-DSA signature verification yet) -> negotiates TLS 1.3
    // hybrid PQ KX AND receives the co-hosted ECDSA P-256 certificate on the SAME SNI `dual.test`!
    #[derive(Debug)]
    struct ClassicalSigOnlyVerifier(
        Arc<dyn tokio_rustls::rustls::client::danger::ServerCertVerifier>,
    );
    impl tokio_rustls::rustls::client::danger::ServerCertVerifier for ClassicalSigOnlyVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &rustls_pki_types::ServerName<'_>,
            ocsp_response: &[u8],
            now: rustls_pki_types::UnixTime,
        ) -> Result<
            tokio_rustls::rustls::client::danger::ServerCertVerified,
            tokio_rustls::rustls::Error,
        > {
            self.0
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &tokio_rustls::rustls::DigitallySignedStruct,
        ) -> Result<
            tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
            tokio_rustls::rustls::Error,
        > {
            self.0.verify_tls12_signature(message, cert, dss)
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &tokio_rustls::rustls::DigitallySignedStruct,
        ) -> Result<
            tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
            tokio_rustls::rustls::Error,
        > {
            self.0.verify_tls13_signature(message, cert, dss)
        }
        fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
            vec![
                tokio_rustls::rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                tokio_rustls::rustls::SignatureScheme::ED25519,
            ]
        }
    }
    let provider_c = Arc::new(
        quantaegis_rustls::provider_with_policy(&quantaegis_rustls::TlsPolicy::compatible())
            .expect("provider_c"),
    );
    let inner_verifier = tokio_rustls::rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots_b),
        Arc::clone(&provider_c),
    )
    .build()
    .expect("webpki verifier");
    let mut tls13_classic_ccfg =
        tokio_rustls::rustls::ClientConfig::builder_with_provider(provider_c)
            .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
            .expect("tls13")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ClassicalSigOnlyVerifier(inner_verifier)))
            .with_no_client_auth();
    tls13_classic_ccfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp_c = TcpStream::connect(addr).await.expect("tcp c");
    let tls_c = TlsConnector::from(Arc::new(tls13_classic_ccfg))
        .connect(parse_sni_server_name("dual.test").expect("sni"), tcp_c)
        .await
        .expect("tls c");
    let peer_c = tls_c.get_ref().1.peer_certificates().expect("peer certs c");
    assert_eq!(
        peer_c[0].as_ref(),
        p256_cert.der().as_ref(),
        "classical-sig TLS 1.3 client MUST receive ECDSA P-256 cert on dual.test"
    );

    handle.shutdown_gracefully().await.expect("shutdown");
}

// ---------------------------------------------------------------------------
// 2. OCSP Stapling + PBES2 Encrypted Private Key (`ssl_password_file`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ocsp_stapling_and_pbes2_encrypted_private_key_end_to_end() {
    let dir = unique_temp_dir("ocsp-pbes2");
    let key = TestEd25519::generate();
    let mut params = CertificateParams::new(vec!["ocsp.test".to_string()]).expect("params");
    params.serial_number = Some(SerialNumber::from(42u64));
    let cert = params.self_signed(&key).expect("cert");

    let cert_path = dir.join("cert.pem");
    let enc_key_path = dir.join("key.enc.pem");
    let pass_path = dir.join("key.pass");
    let wrong_pass_path = dir.join("wrong.pass");
    let ocsp_path = dir.join("cert.ocsp");
    let bad_ocsp_path = dir.join("bad.ocsp");

    std::fs::write(&cert_path, der_to_pem("CERTIFICATE", cert.der().as_ref())).expect("write cert");
    let salt = [0x11u8; 16];
    let iv = [0x22u8; 16];
    let enc_pem = encrypt_pkcs8_der_to_pem_pbes2(
        &key.pkcs8_der(),
        b"correct-horse-pqc-staple",
        &salt,
        &iv,
        2048,
    )
    .expect("encrypt pbes2");
    std::fs::write(&enc_key_path, enc_pem).expect("write enc key");
    std::fs::write(&pass_path, "correct-horse-pqc-staple\n").expect("write pass");
    std::fs::write(&wrong_pass_path, "wrong-password\n").expect("write wrong pass");

    let ocsp_der = sample_valid_ocsp_response_der();
    std::fs::write(&ocsp_path, &ocsp_der).expect("write ocsp");
    std::fs::write(&bad_ocsp_path, b"not-an-ocsp-response").expect("write bad ocsp");

    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("edge".to_string(), TlsPolicySpec::default());

    let make_cfg = |pw: PathBuf, ocsp: PathBuf| Config {
        tls_profiles: tls_profiles.clone(),
        listeners: vec![ListenerConfig {
            id: "https".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("edge".to_string()),
            ..ListenerConfig::default()
        }],
        certificates: vec![CertificateConfig {
            id: "ocsp_cert".to_string(),
            server_names: vec!["ocsp.test".to_string()],
            source: CertificateSource::Files {
                certificate: cert_path.clone(),
                private_key: enc_key_path.clone(),
                private_key_password_file: Some(pw),
                ocsp_staple_file: Some(ocsp),
            },
        }],
        routes: vec![RouteConfig {
            id: Some("ok".to_string()),
            listener: "https".to_string(),
            host: "ocsp.test".to_string(),
            path_prefix: Some("/".to_string()),
            action: RouteAction::FixedResponse {
                status: 200,
                body: "stapled-ok".to_string(),
                content_type: "text/plain".to_string(),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    // Wrong passphrase and malformed OCSP DER MUST fail closed during preflight!
    assert!(
        make_cfg(wrong_pass_path, ocsp_path.clone())
            .preflight_check()
            .is_err()
    );
    assert!(
        make_cfg(pass_path.clone(), bad_ocsp_path)
            .preflight_check()
            .is_err()
    );

    let cfg = make_cfg(pass_path, ocsp_path);
    cfg.preflight_check().expect("valid preflight");

    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // Capture the exact stapled `ocsp_response` bytes sent by GateAegis during the TLS 1.3 handshake!
    #[derive(Debug)]
    struct CaptureOcspVerifier(Arc<Mutex<Option<Vec<u8>>>>);
    impl tokio_rustls::rustls::client::danger::ServerCertVerifier for CaptureOcspVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &rustls_pki_types::ServerName<'_>,
            ocsp_response: &[u8],
            _now: rustls_pki_types::UnixTime,
        ) -> Result<
            tokio_rustls::rustls::client::danger::ServerCertVerified,
            tokio_rustls::rustls::Error,
        > {
            *self.0.lock().expect("lock") = Some(ocsp_response.to_vec());
            Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &tokio_rustls::rustls::DigitallySignedStruct,
        ) -> Result<
            tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
            tokio_rustls::rustls::Error,
        > {
            Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &tokio_rustls::rustls::DigitallySignedStruct,
        ) -> Result<
            tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
            tokio_rustls::rustls::Error,
        > {
            Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
            vec![tokio_rustls::rustls::SignatureScheme::ED25519]
        }
    }

    let captured_ocsp = Arc::new(Mutex::new(None));
    let provider = Arc::new(
        quantaegis_rustls::provider_with_policy(&quantaegis_rustls::TlsPolicy::compatible())
            .expect("provider"),
    );
    let mut ccfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
        .expect("v")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CaptureOcspVerifier(Arc::clone(&captured_ocsp))))
        .with_no_client_auth();
    ccfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(addr).await.expect("tcp");
    let _tls = TlsConnector::from(Arc::new(ccfg))
        .connect(parse_sni_server_name("ocsp.test").expect("sni"), tcp)
        .await
        .expect("tls");
    assert_eq!(
        captured_ocsp.lock().expect("lock").as_deref(),
        Some(ocsp_der.as_slice()),
        "client MUST receive stapled DER OCSPResponse during TLS 1.3 handshake"
    );

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 3. Inbound mTLS X.509 CRL Revocation Checking (`client_auth_crl_files`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mtls_crl_revocation_blocks_revoked_client_and_permits_valid_client() {
    let dir = unique_temp_dir("mtls-crl");

    // Create Ed25519 Root CA
    let ca_key = TestEd25519::generate();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.serial_number = Some(SerialNumber::from(1u64));
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "GateAegis Test Client CA");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

    // Server cert
    let srv_key = TestEd25519::generate();
    let mut srv_params = CertificateParams::new(vec!["crl.test".to_string()]).expect("srv");
    srv_params.serial_number = Some(SerialNumber::from(2u64));
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_issuer)
        .expect("srv cert");

    // Client 1 (valid, serial = 10)
    let cli1_key = TestEd25519::generate();
    let mut cli1_params = CertificateParams::new(vec!["good.client".to_string()]).expect("c1");
    cli1_params.serial_number = Some(SerialNumber::from(10u64));
    cli1_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli1_cert = cli1_params
        .signed_by(&cli1_key, &ca_issuer)
        .expect("cli1 cert");

    // Client 2 (revoked, serial = 11)
    let cli2_key = TestEd25519::generate();
    let mut cli2_params = CertificateParams::new(vec!["revoked.client".to_string()]).expect("c2");
    cli2_params.serial_number = Some(SerialNumber::from(11u64));
    cli2_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli2_cert = cli2_params
        .signed_by(&cli2_key, &ca_issuer)
        .expect("cli2 cert");

    // Signed X.509 CRL revoking serial 11
    let crl_params = CertificateRevocationListParams {
        this_update: rcgen::date_time_ymd(2026, 1, 1),
        next_update: rcgen::date_time_ymd(2035, 1, 1),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: SerialNumber::from(11u64),
            revocation_time: rcgen::date_time_ymd(2026, 2, 1),
            reason_code: None,
            invalidity_date: None,
        }],
        key_identifier_method: rcgen::KeyIdMethod::PreSpecified(vec![1, 2, 3, 4]),
    };
    let crl = crl_params.signed_by(&ca_issuer).expect("sign crl");

    let ca_path = dir.join("ca.pem");
    let crl_path = dir.join("ca.crl.pem");
    let srv_cert_path = dir.join("srv.pem");
    let srv_key_path = dir.join("srv.key");
    std::fs::write(&ca_path, der_to_pem("CERTIFICATE", ca_cert.der().as_ref())).expect("ca");
    std::fs::write(&crl_path, der_to_pem("X509 CRL", crl.der().as_ref())).expect("crl");
    std::fs::write(
        &srv_cert_path,
        format!(
            "{}{}",
            der_to_pem("CERTIFICATE", srv_cert.der().as_ref()),
            der_to_pem("CERTIFICATE", ca_cert.der().as_ref())
        ),
    )
    .expect("srv cert");
    std::fs::write(
        &srv_key_path,
        der_to_pem("PRIVATE KEY", &srv_key.pkcs8_der()),
    )
    .expect("srv key");

    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("mtls".to_string(), TlsPolicySpec::default());
    let cfg = Config {
        tls_profiles,
        listeners: vec![ListenerConfig {
            id: "https".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("mtls".to_string()),
            client_auth_trust_bundle: Some(ca_path),
            client_auth_crl_files: vec![crl_path],
            ..ListenerConfig::default()
        }],
        certificates: vec![CertificateConfig {
            id: "srv".to_string(),
            server_names: vec!["crl.test".to_string()],
            source: CertificateSource::Files {
                certificate: srv_cert_path,
                private_key: srv_key_path,
                private_key_password_file: None,
                ocsp_staple_file: None,
            },
        }],
        routes: vec![RouteConfig {
            id: Some("ok".to_string()),
            listener: "https".to_string(),
            host: "crl.test".to_string(),
            path_prefix: Some("/".to_string()),
            action: RouteAction::FixedResponse {
                status: 200,
                body: "mtls-ok".to_string(),
                content_type: "text/plain".to_string(),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };
    cfg.preflight_check().expect("preflight crl");

    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // Valid client 1 succeeds
    let cli1_id = gateaegis_tls::load_client_identity_from_der(
        vec![cli1_cert.der().clone()],
        cli1_key.pkcs8(),
        &TlsPolicySpec::default(),
    )
    .expect("cli1 id");
    let (ccfg1, _) = build_tcp_client_config(
        &TlsPolicySpec::default(),
        &[ca_cert.der().clone()],
        Some(&cli1_id),
        vec![b"http/1.1".to_vec()],
    )
    .expect("ccfg1");
    let tcp1 = TcpStream::connect(addr).await.expect("tcp1");
    let tls1 = TlsConnector::from(Arc::new(ccfg1))
        .connect(parse_sni_server_name("crl.test").expect("sni"), tcp1)
        .await
        .expect("valid client must succeed");
    let (mut s1, c1) = hyper::client::conn::http1::handshake(TokioIo::new(tls1))
        .await
        .expect("h1");
    tokio::spawn(async move {
        let _ = c1.await;
    });
    let r1 = s1
        .send_request(
            Request::builder()
                .uri("/")
                .header("host", "crl.test")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(r1.status(), StatusCode::OK);

    // Revoked client 2 MUST be rejected during TLS handshake or immediately upon alert!
    let cli2_id = gateaegis_tls::load_client_identity_from_der(
        vec![cli2_cert.der().clone()],
        cli2_key.pkcs8(),
        &TlsPolicySpec::default(),
    )
    .expect("cli2 id");
    let (ccfg2, _) = build_tcp_client_config(
        &TlsPolicySpec::default(),
        &[ca_cert.der().clone()],
        Some(&cli2_id),
        vec![b"http/1.1".to_vec()],
    )
    .expect("ccfg2");
    let tcp2 = TcpStream::connect(addr).await.expect("tcp2");
    let revoked_result = async {
        let tls2 = TlsConnector::from(Arc::new(ccfg2))
            .connect(parse_sni_server_name("crl.test").expect("sni"), tcp2)
            .await?;
        let (mut s2, c2) = hyper::client::conn::http1::handshake(TokioIo::new(tls2))
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        tokio::spawn(async move {
            let _ = c2.await;
        });
        let _ = s2
            .send_request(
                Request::builder()
                    .uri("/")
                    .header("host", "crl.test")
                    .body(Full::new(Bytes::new()))
                    .expect("req"),
            )
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok::<(), std::io::Error>(())
    }
    .await;
    assert!(
        revoked_result.is_err(),
        "revoked client certificate MUST be rejected by CRL enforcement"
    );

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 4. SPIFFE / SPIRE ML-DSA-65 mTLS Interop (Inbound Route + Outbound Upstream)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn spiffe_mldsa65_mtls_enforces_inbound_and_outbound_workload_identities() {
    let ca = MlDsa65Ca::generate("SPIRE ML-DSA-65 Trust Domain");
    let (gw_cert, gw_key) = ca.issue_leaf(
        2,
        &["edge.mesh.internal"],
        &["spiffe://mesh.internal/ns/prod/sa/gateway"],
        true,
    );
    let (good_cli_cert, good_cli_key) = ca.issue_leaf(
        3,
        &["frontend.mesh.internal"],
        &["spiffe://mesh.internal/ns/prod/sa/frontend"],
        false,
    );
    let (bad_cli_cert, bad_cli_key) = ca.issue_leaf(
        4,
        &["bot.evil.ext"],
        &["spiffe://evil.ext/ns/default/sa/bot"],
        false,
    );
    let (backend_cert, backend_key) = ca.issue_leaf(
        5,
        &["backend.mesh.internal"],
        &["spiffe://mesh.internal/ns/prod/sa/backend"],
        true,
    );

    let pqc_spec = TlsPolicySpec {
        policy: TlsProfileKind::PqcStrict,
        min_version: MinTlsVersion::Tls13,
        allow_rsa_signing: false,
    };

    // Start a real PqcStrict HTTPS backend server presenting `spiffe://mesh.internal/ns/prod/sa/backend`
    let backend_loaded = load_certificate_from_der(
        "backend",
        vec![backend_cert, ca.ca_cert_der.clone()],
        backend_key,
        &pqc_spec,
    )
    .expect("backend loaded");
    let mut b_profiles = BTreeMap::new();
    b_profiles.insert("pqc".to_string(), pqc_spec.clone());
    let backend_cfg = Config {
        tls_profiles: b_profiles,
        listeners: vec![ListenerConfig {
            id: "b_https".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("pqc".to_string()),
            ..ListenerConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("b_ok".to_string()),
            listener: "b_https".to_string(),
            host: "backend.mesh.internal".to_string(),
            path_prefix: Some("/".to_string()),
            action: RouteAction::Default,
            ..RouteConfig::default()
        }],
        ..Config::default()
    };
    let backend_handle = ServerBuilder::new(backend_cfg)
        .with_in_memory_certificate(
            "backend",
            vec!["backend.mesh.internal".to_string()],
            backend_loaded,
        )
        .build()
        .expect("build backend")
        .start()
        .await
        .expect("start backend");
    let backend_addr = backend_handle.bound_listeners()[0].local_addr;

    // Start GateAegis edge proxy enforcing inbound SPIFFE ID AND outbound upstream SPIFFE ID!
    let gw_loaded = load_certificate_from_der(
        "gw",
        vec![gw_cert, ca.ca_cert_der.clone()],
        gw_key,
        &pqc_spec,
    )
    .expect("gw loaded");
    let mut gw_profiles = BTreeMap::new();
    gw_profiles.insert("pqc".to_string(), pqc_spec.clone());
    let gw_cfg = Config {
        tls_profiles: gw_profiles,
        listeners: vec![ListenerConfig {
            id: "edge".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("pqc".to_string()),
            ..ListenerConfig::default()
        }],
        upstreams: vec![
            UpstreamConfig {
                id: "backend_ok".to_string(),
                scheme: UpstreamScheme::Https,
                sni_server_name: Some("backend.mesh.internal".to_string()),
                tls_profile: Some("pqc".to_string()),
                allow_private_ips: true,
                http_version: UpstreamHttpVersion::H1,
                allowed_spiffe_ids: vec!["spiffe://mesh.internal/ns/prod/sa/backend".to_string()],
                endpoints: vec![UpstreamEndpointConfig {
                    addr: backend_addr.to_string(),
                    weight: 1,
                    backup: false,
                    down: false,
                    slow_start_ms: 0,
                }],
                ..UpstreamConfig::default()
            },
            UpstreamConfig {
                id: "backend_mismatch".to_string(),
                scheme: UpstreamScheme::Https,
                sni_server_name: Some("backend.mesh.internal".to_string()),
                tls_profile: Some("pqc".to_string()),
                allow_private_ips: true,
                http_version: UpstreamHttpVersion::H1,
                allowed_spiffe_ids: vec![
                    "spiffe://mesh.internal/ns/prod/sa/other-service".to_string(),
                ],
                endpoints: vec![UpstreamEndpointConfig {
                    addr: backend_addr.to_string(),
                    weight: 1,
                    backup: false,
                    down: false,
                    slow_start_ms: 0,
                }],
                ..UpstreamConfig::default()
            },
        ],
        routes: vec![
            RouteConfig {
                id: Some("spiffe_ok".to_string()),
                listener: "edge".to_string(),
                host: "edge.mesh.internal".to_string(),
                path_prefix: Some("/mesh".to_string()),
                propagate_pqc_headers: true,
                allowed_spiffe_trust_domains: vec!["mesh.internal".to_string()],
                allowed_spiffe_ids: vec!["spiffe://mesh.internal/ns/prod/sa/frontend".to_string()],
                add_headers: vec![AddHeaderConfig {
                    name: "x-seen-spiffe".to_string(),
                    value: "$tls_client_spiffe_id".to_string(),
                    always: true,
                    overwrite: true,
                }],
                action: RouteAction::Proxy {
                    upstream: "backend_ok".to_string(),
                    cache: None,
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("spiffe_bad_up".to_string()),
                listener: "edge".to_string(),
                host: "edge.mesh.internal".to_string(),
                path_prefix: Some("/bad-upstream".to_string()),
                allowed_spiffe_trust_domains: vec!["mesh.internal".to_string()],
                action: RouteAction::Proxy {
                    upstream: "backend_mismatch".to_string(),
                    cache: None,
                },
                ..RouteConfig::default()
            },
        ],
        ..Config::default()
    };

    let gw_handle = ServerBuilder::new(gw_cfg)
        .with_in_memory_certificate("gw", vec!["edge.mesh.internal".to_string()], gw_loaded)
        .with_in_memory_listener_client_ca("edge", vec![ca.ca_cert_der.clone()])
        .with_in_memory_upstream_roots("backend_ok", vec![ca.ca_cert_der.clone()])
        .with_in_memory_upstream_roots("backend_mismatch", vec![ca.ca_cert_der.clone()])
        .build()
        .expect("build gw")
        .start()
        .await
        .expect("start gw");
    let gw_addr = gw_handle.bound_listeners()[0].local_addr;

    // 1. Authorized SPIFFE ML-DSA-65 client succeeds against `/mesh` AND verifies backend SPIFFE!
    let good_id = gateaegis_tls::load_client_identity_from_der(
        vec![good_cli_cert, ca.ca_cert_der.clone()],
        good_cli_key,
        &pqc_spec,
    )
    .expect("good id");
    let (good_ccfg, _) = build_tcp_client_config(
        &pqc_spec,
        std::slice::from_ref(&ca.ca_cert_der),
        Some(&good_id),
        vec![b"http/1.1".to_vec()],
    )
    .expect("good ccfg");
    let tcp1 = TcpStream::connect(gw_addr).await.expect("tcp1");
    let tls1 = TlsConnector::from(Arc::new(good_ccfg.clone()))
        .connect(
            parse_sni_server_name("edge.mesh.internal").expect("sni"),
            tcp1,
        )
        .await
        .expect("tls1");
    let (mut s1, c1) = hyper::client::conn::http1::handshake(TokioIo::new(tls1))
        .await
        .expect("h1");
    tokio::spawn(async move {
        let _ = c1.await;
    });
    let r1 = s1
        .send_request(
            Request::builder()
                .uri("/mesh/hello")
                .header("host", "edge.mesh.internal")
                .body(Full::new(Bytes::new()))
                .expect("req1"),
        )
        .await
        .expect("resp1");
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(
        r1.headers()
            .get("x-seen-spiffe")
            .and_then(|v| v.to_str().ok()),
        Some("spiffe://mesh.internal/ns/prod/sa/frontend")
    );

    // 2. Same authorized client calling `/bad-upstream` MUST get 502 because backend SPIFFE ID
    //    doesn't match `backend_mismatch`'s `allowed_spiffe_ids`!
    let r2 = s1
        .send_request(
            Request::builder()
                .uri("/bad-upstream/test")
                .header("host", "edge.mesh.internal")
                .body(Full::new(Bytes::new()))
                .expect("req2"),
        )
        .await
        .expect("resp2");
    assert_eq!(r2.status(), StatusCode::BAD_GATEWAY);

    // 3. Unauthorized SPIFFE trust domain (`evil.ext`) gets 403 Forbidden on `/mesh`!
    let bad_id = gateaegis_tls::load_client_identity_from_der(
        vec![bad_cli_cert, ca.ca_cert_der.clone()],
        bad_cli_key,
        &pqc_spec,
    )
    .expect("bad id");
    let (bad_ccfg, _) = build_tcp_client_config(
        &pqc_spec,
        std::slice::from_ref(&ca.ca_cert_der),
        Some(&bad_id),
        vec![b"http/1.1".to_vec()],
    )
    .expect("bad ccfg");
    let tcp3 = TcpStream::connect(gw_addr).await.expect("tcp3");
    let tls3 = TlsConnector::from(Arc::new(bad_ccfg))
        .connect(
            parse_sni_server_name("edge.mesh.internal").expect("sni"),
            tcp3,
        )
        .await
        .expect("tls3");
    let (mut s3, c3) = hyper::client::conn::http1::handshake(TokioIo::new(tls3))
        .await
        .expect("h1 3");
    tokio::spawn(async move {
        let _ = c3.await;
    });
    let r3 = s3
        .send_request(
            Request::builder()
                .uri("/mesh/hello")
                .header("host", "edge.mesh.internal")
                .body(Full::new(Bytes::new()))
                .expect("req3"),
        )
        .await
        .expect("resp3");
    assert_eq!(r3.status(), StatusCode::FORBIDDEN);

    let snap = gw_handle.metrics().snapshot();
    assert!(snap.spiffe_verified >= 2);
    assert!(snap.spiffe_denied >= 2);

    gw_handle.shutdown_gracefully().await.expect("shutdown gw");
    backend_handle
        .shutdown_gracefully()
        .await
        .expect("shutdown backend");
}

// ---------------------------------------------------------------------------
// 5. ACME `dns-01` Wildcard Issuance + TXT Record Cleanup
// ---------------------------------------------------------------------------

#[derive(Default)]
struct InMemoryDns01Provider {
    records: Mutex<HashMap<String, Vec<String>>>,
    cleaned: Mutex<Vec<(String, String)>>,
}

impl Dns01Provider for InMemoryDns01Provider {
    fn present(
        &self,
        _domain: &str,
        fqdn: &str,
        txt_value: &str,
    ) -> Pin<Box<dyn core::future::Future<Output = Result<(), gateaegis_core::Error>> + Send + '_>>
    {
        let fqdn = fqdn.to_string();
        let val = txt_value.to_string();
        Box::pin(async move {
            let mut map = self.records.lock().expect("lock");
            map.entry(fqdn).or_default().push(val);
            Ok(())
        })
    }

    fn cleanup(
        &self,
        _domain: &str,
        fqdn: &str,
        txt_value: &str,
    ) -> Pin<Box<dyn core::future::Future<Output = Result<(), gateaegis_core::Error>> + Send + '_>>
    {
        let fqdn = fqdn.to_string();
        let val = txt_value.to_string();
        Box::pin(async move {
            let mut map = self.records.lock().expect("lock");
            if let Some(list) = map.get_mut(&fqdn) {
                list.retain(|v| v != &val);
            }
            self.cleaned.lock().expect("lock").push((fqdn, val));
            Ok(())
        })
    }
}

#[tokio::test]
async fn acme_dns01_wildcard_issuance_verifies_txt_and_cleans_up() {
    let dir = unique_temp_dir("acme-dns01");
    let dns_provider = Arc::new(InMemoryDns01Provider::default());

    // CA for mock ACME server
    let ca_key = TestEd25519::generate();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.serial_number = Some(SerialNumber::from(1u64));
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let ca_issuer = Arc::new(Issuer::new(ca_params, ca_key));

    // Mock RFC 8555 ACME server verifying DNS-01 TXT record directly in `dns_provider`!
    let mock_acme = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let acme_addr = mock_acme.local_addr().expect("addr");
    let base_url = format!("http://{acme_addr}");
    let dns_check = Arc::clone(&dns_provider);
    let issued_cert_pem = Arc::new(Mutex::new(String::new()));
    let authz_valid = Arc::new(Mutex::new(false));
    let token = "dns01-wildcard-token-999";

    let ca_cert_pem = der_to_pem("CERTIFICATE", ca_cert.der().as_ref());
    let ca_issuer_srv = Arc::clone(&ca_issuer);
    let base_url_srv = base_url.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = mock_acme.accept().await else {
                break;
            };
            let dns_check = Arc::clone(&dns_check);
            let issued_cert_pem = Arc::clone(&issued_cert_pem);
            let authz_valid = Arc::clone(&authz_valid);
            let ca_cert_pem = ca_cert_pem.clone();
            let ca_issuer_srv = Arc::clone(&ca_issuer_srv);
            let base_url_srv = base_url_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let dns_check = Arc::clone(&dns_check);
                    let issued_cert_pem = Arc::clone(&issued_cert_pem);
                    let authz_valid = Arc::clone(&authz_valid);
                    let ca_cert_pem = ca_cert_pem.clone();
                    let ca_issuer_srv = Arc::clone(&ca_issuer_srv);
                    let base_url_srv = base_url_srv.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();
                        let mut resp = match path.as_str() {
                            "/directory" => Response::new(Full::new(Bytes::from(
                                serde_json::json!({
                                    "newNonce": format!("{base_url_srv}/nonce"),
                                    "newAccount": format!("{base_url_srv}/account"),
                                    "newOrder": format!("{base_url_srv}/order"),
                                })
                                .to_string(),
                            ))),
                            "/nonce" => Response::new(Full::new(Bytes::new())),
                            "/account" => {
                                let mut r = Response::new(Full::new(Bytes::from_static(
                                    br#"{"status":"valid"}"#,
                                )));
                                *r.status_mut() = StatusCode::CREATED;
                                r.headers_mut().insert(
                                    "location",
                                    HeaderValue::from_str(&format!("{base_url_srv}/acct/1"))
                                        .expect("loc"),
                                );
                                r
                            }
                            "/order" => {
                                let mut r = Response::new(Full::new(Bytes::from(
                                    serde_json::json!({
                                        "status": "pending",
                                        "authorizations": [format!("{base_url_srv}/authz/1")],
                                        "finalize": format!("{base_url_srv}/finalize/1"),
                                    })
                                    .to_string(),
                                )));
                                *r.status_mut() = StatusCode::CREATED;
                                r.headers_mut().insert(
                                    "location",
                                    HeaderValue::from_str(&format!("{base_url_srv}/order/1"))
                                        .expect("loc"),
                                );
                                r
                            }
                            "/order/1" => {
                                let ready = *authz_valid.lock().expect("lock");
                                let has_cert = !issued_cert_pem.lock().expect("lock").is_empty();
                                let json = if has_cert {
                                    serde_json::json!({
                                        "status": "valid",
                                        "authorizations": [format!("{base_url_srv}/authz/1")],
                                        "finalize": format!("{base_url_srv}/finalize/1"),
                                        "certificate": format!("{base_url_srv}/cert/1"),
                                    })
                                } else {
                                    serde_json::json!({
                                        "status": if ready { "ready" } else { "pending" },
                                        "authorizations": [format!("{base_url_srv}/authz/1")],
                                        "finalize": format!("{base_url_srv}/finalize/1"),
                                    })
                                };
                                Response::new(Full::new(Bytes::from(json.to_string())))
                            }
                            "/authz/1" => {
                                let valid = *authz_valid.lock().expect("lock");
                                Response::new(Full::new(Bytes::from(
                                    serde_json::json!({
                                        "identifier": { "type": "dns", "value": "wild.example" },
                                        "wildcard": true,
                                        "status": if valid { "valid" } else { "pending" },
                                        "challenges": [{
                                            "type": "dns-01",
                                            "url": format!("{base_url_srv}/challenge/1"),
                                            "token": token,
                                        }],
                                    })
                                    .to_string(),
                                )))
                            }
                            "/challenge/1" => {
                                // Verify `_acme-challenge.wild.example` TXT record is present!
                                let records = dns_check.records.lock().expect("lock");
                                let present = records
                                    .get("_acme-challenge.wild.example")
                                    .is_some_and(|v| v.iter().any(|s| s.len() == 43));
                                *authz_valid.lock().expect("lock") = present;
                                Response::new(Full::new(Bytes::from_static(
                                    br#"{"status":"processing"}"#,
                                )))
                            }
                            "/finalize/1" => {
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

                                let jws: serde_json::Value =
                                    serde_json::from_slice(&body).expect("jws");
                                let payload_raw =
                                    b64url_decode(jws["payload"].as_str().expect("payload"));
                                let payload: serde_json::Value =
                                    serde_json::from_slice(&payload_raw).expect("json");
                                let csr_der = b64url_decode(payload["csr"].as_str().expect("csr"));
                                let (raw_pk, alg) = extract_csr_pubkey(&csr_der);
                                let mut leaf_params =
                                    CertificateParams::new(vec!["*.wild.example".to_string()])
                                        .expect("leaf params");
                                leaf_params.serial_number = Some(SerialNumber::from(777u64));
                                let signed = leaf_params
                                    .signed_by(&ExtractedPub { raw: raw_pk, alg }, &ca_issuer_srv)
                                    .expect("sign wildcard cert");
                                let chain = format!(
                                    "{}{ca_cert_pem}",
                                    der_to_pem("CERTIFICATE", signed.der().as_ref())
                                );
                                *issued_cert_pem.lock().expect("lock") = chain;
                                Response::new(Full::new(Bytes::from(
                                    serde_json::json!({
                                        "status": "valid",
                                        "certificate": format!("{base_url_srv}/cert/1"),
                                    })
                                    .to_string(),
                                )))
                            }
                            "/cert/1" => {
                                let pem = issued_cert_pem.lock().expect("lock").clone();
                                Response::new(Full::new(Bytes::from(pem)))
                            }
                            _ => {
                                let mut r = Response::new(Full::new(Bytes::new()));
                                *r.status_mut() = StatusCode::NOT_FOUND;
                                r
                            }
                        };
                        resp.headers_mut()
                            .insert("replay-nonce", HeaderValue::from_static("nonce-dns01-001"));
                        Ok::<_, core::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    // Verify helper strips wildcard prefix properly
    let (fqdn, txt) = dns01_txt_record("*.wild.example", "tok.thumb");
    assert_eq!(fqdn, "_acme-challenge.wild.example");
    assert_eq!(txt.len(), 43);

    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("edge".to_string(), TlsPolicySpec::default());
    let mut acme = BTreeMap::new();
    acme.insert(
        "dns_ca".to_string(),
        AcmeProviderConfig {
            directory_url: format!("{base_url}/directory"),
            contact_email: "ops@wild.example".to_string(),
            key_type: AcmeKeyType::Ed25519,
            challenge: AcmeChallengeType::Dns01,
            storage_dir: dir.join("acme-store"),
            renew_before_days: 30,
            trust_bundle: None,
            allow_private_ips: true,
            dns01_webhook_url: None,
            dns01_bearer_token_file: None,
            dns01_propagation_wait_ms: 0,
        },
    );
    let cfg = Config {
        tls_profiles,
        acme,
        listeners: vec![ListenerConfig {
            id: "https".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("edge".to_string()),
            ..ListenerConfig::default()
        }],
        certificates: vec![CertificateConfig {
            id: "wild_site".to_string(),
            server_names: vec!["*.wild.example".to_string()],
            source: CertificateSource::Acme {
                provider: "dns_ca".to_string(),
            },
        }],
        routes: vec![RouteConfig {
            id: Some("wild_ok".to_string()),
            listener: "https".to_string(),
            host: "*.wild.example".to_string(),
            path_prefix: Some("/".to_string()),
            action: RouteAction::FixedResponse {
                status: 200,
                body: "wildcard-dns01-ok".to_string(),
                content_type: "text/plain".to_string(),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .with_dns01_provider(
            "dns_ca",
            Arc::clone(&dns_provider) as Arc<dyn Dns01Provider>,
        )
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let tls_addr = handle.bound_listeners()[0].local_addr;

    let _ = handle
        .sync_acme_certificates()
        .await
        .expect("sync dns01 wildcard cert");

    // Verify cleanup fired!
    assert!(
        dns_provider
            .cleaned
            .lock()
            .expect("lock")
            .iter()
            .any(|(f, _)| f == "_acme-challenge.wild.example"),
        "DNS-01 TXT cleanup MUST be invoked after validation"
    );

    // Connect over live HTTPS for a subdomain matching `*.wild.example`!
    let (ccfg, _) = build_tcp_client_config(
        &TlsPolicySpec::default(),
        &[ca_cert.der().clone()],
        None,
        vec![b"http/1.1".to_vec()],
    )
    .expect("ccfg");
    let tcp = TcpStream::connect(tls_addr).await.expect("tcp");
    let tls = TlsConnector::from(Arc::new(ccfg))
        .connect(parse_sni_server_name("api.wild.example").expect("sni"), tcp)
        .await
        .expect("wildcard tls handshake");
    let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("h1");
    tokio::spawn(async move {
        let _ = c.await;
    });
    let resp = s
        .send_request(
            Request::builder()
                .uri("/hello")
                .header("host", "api.wild.example")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(body.as_ref(), b"wildcard-dns01-ok");

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 6. JA4 + PQC ClientHello Fingerprinting & 3-Way KX Prometheus Metrics
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ja4_client_hello_fingerprinting_populates_headers_vars_and_pqc_metrics() {
    let key = TestEd25519::generate();
    let mut params = CertificateParams::new(vec!["ja4.test".to_string()]).expect("params");
    params.serial_number = Some(SerialNumber::from(7u64));
    let cert = params.self_signed(&key).expect("cert");
    let loaded = load_certificate_from_der(
        "ja4_cert",
        vec![cert.der().clone()],
        key.pkcs8(),
        &TlsPolicySpec::default(),
    )
    .expect("loaded");

    // Backend echoing `Sec-GateAegis-Tls-Ja4` and `Sec-GateAegis-Tls-Auth`
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin_addr = origin.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = origin.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let ja4 = req
                        .headers()
                        .get(&HDR_TLS_JA4)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let auth = req
                        .headers()
                        .get(&HDR_TLS_AUTH)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let spiffe = req
                        .headers()
                        .get(&HDR_PEER_SPIFFE_ID)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let payload = format!("ja4={ja4}|auth={auth}|spiffe={spiffe}");
                    Ok::<_, core::convert::Infallible>(Response::new(Full::new(Bytes::from(
                        payload,
                    ))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("edge".to_string(), TlsPolicySpec::default());
    let cfg = Config {
        tls_profiles,
        listeners: vec![ListenerConfig {
            id: "https".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("edge".to_string()),
            enable_ja4: true,
            ..ListenerConfig::default()
        }],
        upstreams: vec![UpstreamConfig {
            id: "echo".to_string(),
            scheme: UpstreamScheme::Http,
            allow_private_ips: true,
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
            id: Some("ja4_route".to_string()),
            listener: "https".to_string(),
            host: "ja4.test".to_string(),
            path_prefix: Some("/".to_string()),
            propagate_pqc_headers: true,
            add_headers: vec![AddHeaderConfig {
                name: "x-client-ja4".to_string(),
                value: "$tls_ja4".to_string(),
                always: true,
                overwrite: true,
            }],
            action: RouteAction::Proxy {
                upstream: "echo".to_string(),
                cache: None,
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .with_in_memory_certificate("ja4_cert", vec!["ja4.test".to_string()], loaded)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    let (ccfg, _) = build_tcp_client_config(
        &TlsPolicySpec::default(),
        &[cert.der().clone()],
        None,
        vec![b"http/1.1".to_vec()],
    )
    .expect("ccfg");
    let tcp = TcpStream::connect(addr).await.expect("tcp");
    let tls = TlsConnector::from(Arc::new(ccfg))
        .connect(parse_sni_server_name("ja4.test").expect("sni"), tcp)
        .await
        .expect("tls");
    let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("h1");
    tokio::spawn(async move {
        let _ = c.await;
    });
    let resp = s
        .send_request(
            Request::builder()
                .uri("/fp")
                .header("host", "ja4.test")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let hdr_ja4 = resp
        .headers()
        .get("x-client-ja4")
        .and_then(|v| v.to_str().ok())
        .expect("x-client-ja4 header")
        .to_string();
    assert!(
        hdr_ja4.starts_with("t13d"),
        "expected TLS 1.3 domain-SNI JA4 fingerprint, got '{hdr_ja4}'"
    );
    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    assert!(
        body.contains(&format!("ja4={hdr_ja4}")) && body.contains("auth=ed25519"),
        "upstream must receive verified JA4 + auth headers, got '{body}'"
    );

    let prom = handle.metrics().render_prometheus();
    assert!(prom.contains("gateaegis_tls_ja4_client_offers_total{capability=\"pqc_kx\"} 1"));
    assert!(prom.contains("gateaegis_tls_kx_class_total{class=\"hybrid\"} 1"));
    assert!(prom.contains("gateaegis_tls_handshake_duration_seconds_count 1"));

    handle.shutdown_gracefully().await.expect("shutdown");
}

// ---------------------------------------------------------------------------
// 7. PROXY Protocol v1/v2 Inbound (Trusted-Gated) + Outbound + Socket Options
// ---------------------------------------------------------------------------

#[tokio::test]
async fn proxy_protocol_v1_v2_inbound_and_outbound_plus_untrusted_rejection() {
    // Raw TCP backend that parses incoming PROXY protocol v2 header BEFORE serving HTTP/1.1!
    let backend = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let backend_addr = backend.local_addr().expect("addr");
    let seen_backend_src: Arc<Mutex<Vec<SocketAddr>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_backend_src);
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = backend.accept().await else {
                break;
            };
            let seen = Arc::clone(&seen_clone);
            tokio::spawn(async move {
                let hdr = read_proxy_protocol_header(&mut tcp)
                    .await
                    .expect("backend expects valid PROXY v2 header");
                assert_eq!(hdr.version, ProxyProtocolVersion::V2);
                if let Some(src) = hdr.source {
                    seen.lock().expect("lock").push(src);
                }
                let svc = service_fn(|_req: Request<hyper::body::Incoming>| async move {
                    Ok::<_, core::convert::Infallible>(Response::new(Full::new(
                        Bytes::from_static(b"pp-backend-ok"),
                    )))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let cfg = Config {
        server: ServerConfigSection {
            trusted_proxies: vec!["127.0.0.1/32".to_string()],
            ..ServerConfigSection::default()
        },
        listeners: vec![ListenerConfig {
            id: "http_pp".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            proxy_protocol: true,
            socket_options: SocketOptionsConfig {
                reuseport: true,
                backlog: Some(256),
                tcp_keepalive_secs: Some(30),
                tcp_keepalive_interval_secs: Some(10),
                tcp_fastopen: Some(64),
                ipv6_only: None,
                tcp_nodelay: true,
                ..SocketOptionsConfig::default()
            },
            ..ListenerConfig::default()
        }],
        upstreams: vec![UpstreamConfig {
            id: "pp_up".to_string(),
            scheme: UpstreamScheme::Http,
            allow_private_ips: true,
            proxy_protocol: Some(ProxyProtocolVersion::V2),
            endpoints: vec![UpstreamEndpointConfig {
                addr: backend_addr.to_string(),
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            }],
            ..UpstreamConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("pp_route".to_string()),
            listener: "http_pp".to_string(),
            host: "pp.test".to_string(),
            path_prefix: Some("/".to_string()),
            // Only allow 203.0.113.0/24 — proves ACL evaluates against PROXY-protocol client IP!
            access_rules: vec![
                IpAccessRule {
                    action: AccessAction::Allow,
                    cidr: "203.0.113.0/24".to_string(),
                },
                IpAccessRule {
                    action: AccessAction::Deny,
                    cidr: "all".to_string(),
                },
            ],
            add_headers: vec![AddHeaderConfig {
                name: "x-effective-ip".to_string(),
                value: "$remote_addr".to_string(),
                always: true,
                overwrite: true,
            }],
            action: RouteAction::Proxy {
                upstream: "pp_up".to_string(),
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

    // 1. Inbound PROXY v1 with allowed IP 203.0.113.42 -> passes ACL & forwarded via PROXY v2!
    {
        let mut raw = TcpStream::connect(addr).await.expect("tcp v1");
        raw.write_all(b"PROXY TCP4 203.0.113.42 10.0.0.1 54321 80\r\nGET /v1 HTTP/1.1\r\nHost: pp.test\r\nConnection: close\r\n\r\n")
            .await
            .expect("write v1");
        let mut resp = Vec::new();
        raw.read_to_end(&mut resp).await.expect("read v1");
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("200 OK"), "v1 resp: {resp_str}");
        assert!(
            resp_str.contains("x-effective-ip: 203.0.113.42"),
            "v1 ip header: {resp_str}"
        );
        assert!(resp_str.contains("pp-backend-ok"), "v1 body: {resp_str}");
    }

    // 2. Inbound PROXY v2 with disallowed IP 198.51.100.9 -> blocked 403 by IP ACL!
    {
        let mut raw = TcpStream::connect(addr).await.expect("tcp v2");
        let pp_v2 = encode_proxy_protocol_header(
            ProxyProtocolVersion::V2,
            "198.51.100.9:40000".parse().expect("src"),
            "10.0.0.1:80".parse().expect("dst"),
        );
        raw.write_all(&pp_v2).await.expect("write v2");
        raw.write_all(b"GET /v2 HTTP/1.1\r\nHost: pp.test\r\nConnection: close\r\n\r\n")
            .await
            .expect("write req");
        let mut resp = Vec::new();
        raw.read_to_end(&mut resp).await.expect("read v2");
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.contains("403 Forbidden"),
            "v2 acl resp: {resp_str}"
        );
    }

    assert_eq!(
        seen_backend_src.lock().expect("lock").as_slice(),
        &["203.0.113.42:54321".parse::<SocketAddr>().expect("sa")]
    );
    handle.shutdown_gracefully().await.expect("shutdown");

    // 3. Untrusted immediate peer sending PROXY header MUST be closed fail-closed!
    let untrusted_cfg = Config {
        server: ServerConfigSection {
            trusted_proxies: vec!["10.254.0.0/16".to_string()],
            ..ServerConfigSection::default()
        },
        listeners: vec![ListenerConfig {
            id: "http_pp".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            proxy_protocol: true,
            ..ListenerConfig::default()
        }],
        ..Config::default()
    };
    let h2 = ServerBuilder::new(untrusted_cfg)
        .build()
        .expect("build2")
        .start()
        .await
        .expect("start2");
    let addr2 = h2.bound_listeners()[0].local_addr;
    let mut raw2 = TcpStream::connect(addr2).await.expect("tcp2");
    let _ = raw2
        .write_all(b"PROXY TCP4 203.0.113.42 10.0.0.1 1234 80\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await;
    let mut buf = Vec::new();
    let _ = raw2.read_to_end(&mut buf).await;
    assert!(
        buf.is_empty(),
        "untrusted peer sending PROXY protocol MUST receive zero HTTP bytes"
    );
    h2.shutdown_gracefully().await.expect("shutdown2");
}

// ---------------------------------------------------------------------------
// 8. Rich Prometheus Histograms + Upstream Gauges + Pure-Rust OTLP JSON Export
// ---------------------------------------------------------------------------

#[tokio::test]
async fn observability_histograms_upstream_gauges_and_otlp_json_export() {
    let dir = unique_temp_dir("otlp-metrics");

    // Local mock OTLP/HTTP JSON collector (`/v1/traces`)
    let collector = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let collector_addr = collector.local_addr().expect("addr");
    let received_otlp: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let received_clone = Arc::clone(&received_otlp);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = collector.accept().await else {
                break;
            };
            let store = Arc::clone(&received_clone);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let store = Arc::clone(&store);
                    async move {
                        let bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();
                        if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                            store.lock().expect("lock").push(json);
                        }
                        Ok::<_, core::convert::Infallible>(Response::new(Full::new(
                            Bytes::from_static(br#"{"partialSuccess":{}}"#),
                        )))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    // Upstream echoing propagated `traceparent`
    let origin = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin_addr = origin.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = origin.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let tp = req
                        .headers()
                        .get(&HDR_TRACEPARENT)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    Ok::<_, core::convert::Infallible>(Response::new(Full::new(Bytes::from(tp))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let token_file = dir.join("admin.token");
    let cfg = Config {
        admin: Some(AdminEndpoint::LoopbackToken {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            token_file: token_file.clone(),
        }),
        telemetry: TelemetryConfig {
            enabled: true,
            service_name: "gateaegis-edge-test".to_string(),
            otlp_endpoint: Some(format!("http://{collector_addr}/v1/traces")),
            trust_bundle: None,
            allow_private_ips: true,
            sample_permille: 1000,
            max_queue_size: 256,
        },
        listeners: vec![ListenerConfig {
            id: "http".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            ..ListenerConfig::default()
        }],
        upstreams: vec![UpstreamConfig {
            id: "traced_up".to_string(),
            scheme: UpstreamScheme::Http,
            allow_private_ips: true,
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
            id: Some("trace_route".to_string()),
            listener: "http".to_string(),
            host: "trace.test".to_string(),
            path_prefix: Some("/".to_string()),
            action: RouteAction::Proxy {
                upstream: "traced_up".to_string(),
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
    let data_addr = handle.bound_listeners()[0].local_addr;
    let admin_addr = handle
        .bound_admin()
        .expect("admin")
        .local_addr
        .expect("admin addr");

    let incoming_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let tcp = TcpStream::connect(data_addr).await.expect("tcp");
    let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .expect("h1");
    tokio::spawn(async move {
        let _ = c.await;
    });
    let resp = s
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("/api/orders")
                .header("host", "trace.test")
                .header(&HDR_TRACEPARENT, incoming_tp)
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    let upstream_tp = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8");
    assert!(
        upstream_tp.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-")
            && upstream_tp.ends_with("-01")
            && upstream_tp != incoming_tp,
        "upstream must receive child span traceparent preserving trace_id, got '{upstream_tp}'"
    );

    // Scrape `/metrics` via isolated Admin API and verify histograms + live upstream gauges!
    let admin = AdminClient::new(AdminEndpoint::LoopbackToken {
        bind: admin_addr,
        token_file,
    })
    .expect("admin client");
    let prom = admin.metrics().await.expect("admin metrics");
    assert!(prom.contains("gateaegis_http_request_duration_seconds_bucket"));
    assert!(prom.contains("gateaegis_upstream_request_duration_seconds_bucket"));
    assert!(prom.contains("gateaegis_http_responses_total{class=\"2xx\"} 1"));
    assert!(
        prom.contains("gateaegis_upstream_endpoints{upstream=\"traced_up\",state=\"healthy\"} 1")
    );

    // Graceful shutdown triggers immediate flush of the OTLP/HTTP JSON span batch!
    handle.shutdown_gracefully().await.expect("shutdown");
    tokio::time::sleep(Duration::from_millis(150)).await;

    let batches = received_otlp.lock().expect("lock");
    assert!(
        !batches.is_empty(),
        "OTLP/HTTP JSON collector MUST receive exported span batch"
    );
    let serialized = batches[0].to_string();
    assert!(serialized.contains("gateaegis-edge-test"));
    assert!(serialized.contains("4bf92f3577b34da6a3ce929d0e0e4736"));
    assert!(serialized.contains("00f067aa0ba902b7"));
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 9. Nginx Edge TLS & Socket Directive Migration (`proxy_protocol`, `reuseport`, `ssl_crl`,
//    `ssl_password_file`, `ssl_stapling_file`)
// ---------------------------------------------------------------------------

#[test]
fn migrate_nginx_edge_tls_and_socket_directives() {
    let conf = r"
http {
    server {
        listen 443 ssl proxy_protocol reuseport backlog=2048 fastopen=128 so_keepalive=on;
        server_name edge.example.com;
        ssl_certificate /etc/ssl/edge.pem;
        ssl_certificate_key /etc/ssl/edge.enc.key;
        ssl_password_file /etc/ssl/edge.pass;
        ssl_stapling on;
        ssl_stapling_file /etc/ssl/edge.ocsp;
        ssl_client_certificate /etc/ssl/client-ca.pem;
        ssl_crl /etc/ssl/client.crl;

        location / {
            return 200 ok;
        }
    }
}
";
    let report = migrate_nginx_conf(conf).expect("migrate");
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity
                == gateaegis_core::MigrationSeverity::ManualActionRequired
                && diagnostic.directive == "listen"
                && diagnostic.message.contains("trusted_proxies")),
        "missing the strict-mode diagnostic for the required trust policy: {:?}",
        report.diagnostics
    );
    assert!(report.config.validate().is_err());
    let l = &report.config.listeners[0];
    assert!(l.proxy_protocol);
    assert!(l.socket_options.reuseport);
    assert_eq!(l.socket_options.backlog, Some(2048));
    assert_eq!(l.socket_options.tcp_fastopen, Some(128));
    assert_eq!(l.socket_options.tcp_keepalive_secs, Some(60));
    assert_eq!(
        l.client_auth_trust_bundle.as_deref(),
        Some(std::path::Path::new("/etc/ssl/client-ca.pem"))
    );
    assert_eq!(
        l.client_auth_crl_files,
        vec![PathBuf::from("/etc/ssl/client.crl")]
    );
    match &report.config.certificates[0].source {
        CertificateSource::Files {
            private_key_password_file,
            ocsp_staple_file,
            ..
        } => {
            assert_eq!(
                private_key_password_file.as_deref(),
                Some(std::path::Path::new("/etc/ssl/edge.pass"))
            );
            assert_eq!(
                ocsp_staple_file.as_deref(),
                Some(std::path::Path::new("/etc/ssl/edge.ocsp"))
            );
        }
        other => panic!("expected Files cert source, got {other:?}"),
    }
}
