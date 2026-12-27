//! End-to-end loopback TLS network tests for GateAegis:
//! - TLS 1.3 (X25519MLKEM768) over HTTP/1.1 and HTTP/2 ALPN
//! - Opt-in Pure-Rust RSA 2048-bit server certificate over TLS 1.3 + X25519MLKEM768
//! - Opt-in safe TLS 1.2 (ECDHE + AEAD) legacy client compatibility
//! - Multi-host SNI switching and strict SNI rejection
//! - Library-first programmable `ProxyHandler` customization

#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use ed25519_dalek::Signer as _;
use gateaegis_core::body::{GateBody, RequestBody};
use gateaegis_core::config::{Config, ListenerConfig, ListenerProtocol};
use gateaegis_core::handler::{BoxFuture, ConnectionInfo, ProxyHandler, RequestMeta};
use gateaegis_core::server::ServerBuilder;
use gateaegis_tls::{
    KeyAlgorithmClass, MinTlsVersion, TlsPolicySpec, TlsProfileKind, load_certificate_from_der,
};
use http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use quantaegis_rustls::{
    OsSecureRandom, TlsPolicy, client_config_with_roots, provider_with_policy,
};
use rcgen::{
    CertificateParams, PKCS_ED25519, PKCS_RSA_SHA256, PublicKeyData, SerialNumber,
    SignatureAlgorithm, SigningKey as RcgenSigningKey,
};
use rustls::{NamedGroup, ProtocolVersion, RootCertStore};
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

struct TestRsa2048 {
    private: rsa::PrivateKey,
    pub_pkcs1_der: Vec<u8>,
}

impl TestRsa2048 {
    fn generate() -> Self {
        use rsa::pkcs1::EncodeRsaPublicKey as _;

        let mut rng = OsSecureRandom;
        let private = rsa::PrivateKey::new(&mut rng, 2048).expect("rsa 2048");
        let pub_pkcs1_der = rsa::PublicKey::from(&private)
            .to_pkcs1_der()
            .expect("pkcs1 pub")
            .into_vec();
        Self {
            private,
            pub_pkcs1_der,
        }
    }

    fn pkcs8(&self) -> PrivateKeyDer<'static> {
        use rsa::pkcs8::EncodePrivateKey as _;

        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            self.private
                .to_pkcs8_der()
                .expect("pkcs8")
                .as_bytes()
                .to_vec(),
        ))
    }
}

impl PublicKeyData for TestRsa2048 {
    fn der_bytes(&self) -> &[u8] {
        &self.pub_pkcs1_der
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_RSA_SHA256
    }
}

impl RcgenSigningKey for TestRsa2048 {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _};

        let mut rng = OsSecureRandom;
        let signer = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(self.private.clone());
        let sig = signer
            .try_sign_with_rng(&mut rng, msg)
            .map_err(|_| rcgen::Error::KeyGenerationUnavailable)?;
        Ok(sig.to_vec())
    }
}

fn self_signed_ed25519(host: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = TestEd25519::generate();
    let mut params = CertificateParams::new(vec![host.to_string()]).expect("params");
    params.serial_number = Some(SerialNumber::from(10u64));
    let cert = params.self_signed(&key).expect("self signed");
    (cert.der().clone(), key.pkcs8())
}

fn self_signed_rsa(host: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = TestRsa2048::generate();
    let mut params = CertificateParams::new(vec![host.to_string()]).expect("params");
    params.serial_number = Some(SerialNumber::from(11u64));
    let cert = params.self_signed(&key).expect("self signed rsa");
    (cert.der().clone(), key.pkcs8())
}

struct CustomPqcHeaderHandler;

impl ProxyHandler for CustomPqcHeaderHandler {
    type Ctx = ();

    fn new_ctx(&self) -> Self::Ctx {}

    fn handle_request<'a>(
        &'a self,
        conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        _req: Request<RequestBody>,
    ) -> BoxFuture<'a, Response<GateBody>> {
        Box::pin(async move {
            let mut resp = Response::new(GateBody::full(Bytes::from(format!(
                "ok:{}",
                meta.forwarded_path
            ))));
            *resp.status_mut() = StatusCode::OK;
            if let Some(tls) = &conn.tls {
                let pqc_flag = if tls.is_post_quantum_kx { "1" } else { "0" };
                resp.headers_mut()
                    .insert("x-gateaegis-pqc-kx", HeaderValue::from_static(pqc_flag));
                if let Some(alg) = tls.server_cert_algorithm {
                    let label = match alg {
                        KeyAlgorithmClass::Rsa => "rsa",
                        KeyAlgorithmClass::Ed25519 => "ed25519",
                        KeyAlgorithmClass::Ecdsa => "ecdsa",
                        KeyAlgorithmClass::MlDsa44
                        | KeyAlgorithmClass::MlDsa65
                        | KeyAlgorithmClass::MlDsa87 => "mldsa",
                        KeyAlgorithmClass::Other => "other",
                    };
                    resp.headers_mut()
                        .insert("x-gateaegis-cert-alg", HeaderValue::from_static(label));
                }
            }
            resp
        })
    }
}

#[tokio::test]
async fn end_to_end_tls13_h1_h2_rsa_migration_tls12_and_strict_sni() {
    let policy_spec = TlsPolicySpec {
        policy: TlsProfileKind::Compatible,
        min_version: MinTlsVersion::Tls12,
        allow_rsa_signing: true,
    };

    let (ed_cert_der, ed_key_der) = self_signed_ed25519("pqc.example");
    let (rsa_cert_der, rsa_key_der) = self_signed_rsa("legacy-rsa.example");

    let loaded_ed = load_certificate_from_der(
        "ed_site",
        vec![ed_cert_der.clone()],
        ed_key_der,
        &policy_spec,
    )
    .expect("load ed25519");
    let loaded_rsa = load_certificate_from_der(
        "rsa_site",
        vec![rsa_cert_der.clone()],
        rsa_key_der,
        &policy_spec,
    )
    .expect("load rsa 2048");
    assert_eq!(loaded_rsa.metadata.key_algorithm, KeyAlgorithmClass::Rsa);
    assert!(
        loaded_rsa
            .metadata
            .diagnostics
            .iter()
            .any(|d| d.code == "RSA_MIGRATION_KEY")
    );

    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("edge".to_string(), policy_spec);

    let config = Config {
        tls_profiles,
        listeners: vec![ListenerConfig {
            id: "public_https".to_string(),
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
        ..Config::default()
    };

    let server = ServerBuilder::new(config)
        .with_handler(CustomPqcHeaderHandler)
        .with_in_memory_certificate("ed_site", vec!["pqc.example".to_string()], loaded_ed)
        .with_in_memory_certificate(
            "rsa_site",
            vec!["legacy-rsa.example".to_string()],
            loaded_rsa,
        )
        .build()
        .expect("build server");

    let handle = server.start().await.expect("start server");
    let addr = handle.bound_listeners()[0].local_addr;

    let mut roots = RootCertStore::empty();
    roots.add(ed_cert_der).expect("add ed root");
    roots.add(rsa_cert_der).expect("add rsa root");

    // 1. Modern TLS 1.3 + HTTP/2 over X25519MLKEM768 with Ed25519 SNI cert.
    let mut h2_client_cfg =
        client_config_with_roots(&TlsPolicy::compatible(), roots.clone()).expect("h2 client cfg");
    h2_client_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let h2_connector = TlsConnector::from(Arc::new(h2_client_cfg));
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let tls = h2_connector
        .connect(ServerName::try_from("pqc.example").expect("sni"), tcp)
        .await
        .expect("h2 tls connect");
    assert_eq!(
        tls.get_ref().1.protocol_version(),
        Some(ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(rustls::crypto::SupportedKxGroup::name),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));

    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("https://pqc.example/hello-h2")
        .body(Empty::<Bytes>::new())
        .expect("req");
    let resp = sender.send_request(req).await.expect("h2 response");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-gateaegis-pqc-kx").expect("hdr"), "1");
    assert_eq!(
        resp.headers().get("x-gateaegis-cert-alg").expect("hdr"),
        "ed25519"
    );
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(&body[..], b"ok:/hello-h2");

    // 2. Existing Nginx RSA-2048 certificate over TLS 1.3 + X25519MLKEM768 + HTTP/1.1!
    let mut h1_client_cfg =
        client_config_with_roots(&TlsPolicy::compatible(), roots.clone()).expect("h1 client cfg");
    h1_client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let h1_connector = TlsConnector::from(Arc::new(h1_client_cfg));
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let tls = h1_connector
        .connect(
            ServerName::try_from("legacy-rsa.example").expect("sni"),
            tcp,
        )
        .await
        .expect("rsa tls connect");
    assert_eq!(
        tls.get_ref().1.protocol_version(),
        Some(ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(rustls::crypto::SupportedKxGroup::name),
        Some(NamedGroup::X25519MLKEM768)
    );
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("h1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("/rsa-migration")
        .header("host", "legacy-rsa.example")
        .body(Empty::<Bytes>::new())
        .expect("req");
    let resp = sender.send_request(req).await.expect("h1 response");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-gateaegis-pqc-kx").expect("hdr"), "1");
    assert_eq!(
        resp.headers().get("x-gateaegis-cert-alg").expect("hdr"),
        "rsa"
    );
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(&body[..], b"ok:/rsa-migration");

    // 3. Legacy TLS 1.2-only client negotiates safe ECDHE+AEAD over HTTP/1.1.
    let tls12_policy = TlsPolicy::compatible().with_tls12_compatible(true);
    let tls12_provider = Arc::new(provider_with_policy(&tls12_policy).expect("tls12 prov"));
    let mut tls12_client_cfg = rustls::ClientConfig::builder_with_provider(tls12_provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .expect("tls12")
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    tls12_client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls12_connector = TlsConnector::from(Arc::new(tls12_client_cfg));
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let tls = tls12_connector
        .connect(
            ServerName::try_from("legacy-rsa.example").expect("sni"),
            tcp,
        )
        .await
        .expect("tls12 connect");
    assert_eq!(
        tls.get_ref().1.protocol_version(),
        Some(ProtocolVersion::TLSv1_2)
    );
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("tls12 h1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("/safe-tls12")
        .header("host", "legacy-rsa.example")
        .body(Empty::<Bytes>::new())
        .expect("req");
    let resp = sender.send_request(req).await.expect("tls12 response");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-gateaegis-pqc-kx").expect("hdr"), "0");

    // 4. Unknown SNI must be rejected under strict_sni = true.
    let unknown_tcp = TcpStream::connect(addr).await.expect("tcp connect");
    assert!(
        h1_connector
            .connect(
                ServerName::try_from("unknown.example").expect("sni"),
                unknown_tcp
            )
            .await
            .is_err()
    );

    // 5. Request declaring Content-Length > max_body_bytes must be rejected with 413 (GA-H1).
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let tls = h1_connector
        .connect(ServerName::try_from("pqc.example").expect("sni"), tcp)
        .await
        .expect("tls connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .expect("h1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let oversized_req = Request::builder()
        .method("POST")
        .uri("/upload")
        .header("host", "pqc.example")
        .header("content-length", "999999999")
        .body(Empty::<Bytes>::new())
        .expect("req");
    let oversized_resp = sender.send_request(oversized_req).await.expect("413 resp");
    assert_eq!(oversized_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    handle
        .shutdown_gracefully()
        .await
        .expect("graceful shutdown");
}

#[test]
fn pqc_strict_listener_rejects_preloaded_ed25519_in_memory_certificate() {
    let compat_spec = TlsPolicySpec::default();
    let (ed_cert, ed_key) = self_signed_ed25519("strict.example");
    let loaded_ed =
        load_certificate_from_der("ed", vec![ed_cert], ed_key, &compat_spec).expect("load ed");

    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert(
        "strict".to_string(),
        TlsPolicySpec {
            policy: TlsProfileKind::PqcStrict,
            min_version: MinTlsVersion::Tls13,
            allow_rsa_signing: false,
        },
    );
    let config = Config {
        tls_profiles,
        listeners: vec![ListenerConfig {
            id: "strict_https".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("strict".to_string()),
            strict_sni: true,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: false,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        ..Config::default()
    };

    assert!(
        ServerBuilder::new(config)
            .with_in_memory_certificate("ed", vec!["strict.example".to_string()], loaded_ed)
            .build()
            .is_err()
    );
}
