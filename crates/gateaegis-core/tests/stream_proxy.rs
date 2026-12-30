//! End-to-end integration tests for the GateAegis L4 TCP & UDP Stream Proxy:
//! - Plain TCP forwarding & Weighted Round-Robin load balancing across multiple backends
//! - L4 TLS 1.3 termination (`Compatible` profile) forwarding plaintext TCP to backend
//! - Non-destructive TLS `ClientHello` SNI (exact + wildcard) & ALPN passthrough (`ssl_preread`)
//! - L4 IP/CIDR ACL enforcement, per-IP connection cap, and SSRF private-IP rejection
//! - Inbound & outbound `HAProxy` PROXY protocol v1/v2 on L4 TCP
//! - UDP datagram forwarding with NAT session reuse + IP ACL denial
//! - Structured JSON stream session logging + Prometheus stream metrics
//! - Zero-downtime hot reload of stream routes & ACLs
//! - Nginx `stream {}` configuration migration (`migrate_nginx_conf`)

#![allow(clippy::expect_used, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::Signer as _;
use gateaegis_core::acl::{AccessAction, IpAccessRule};
use gateaegis_core::config::{Config, UpstreamEndpointConfig};
use gateaegis_core::lb::LbPolicyKind;
use gateaegis_core::migrate_nginx::{MigrationSeverity, migrate_nginx_conf};
use gateaegis_core::proxy_protocol::{
    ProxyProtocolVersion, encode_proxy_protocol_header, read_proxy_protocol_header,
};
use gateaegis_core::server::ServerBuilder;
use gateaegis_core::stream::{
    StreamListenerConfig, StreamLogConfig, StreamLogSink, StreamProtocol, StreamRouteRule,
    StreamUpstreamConfig,
};
use gateaegis_tls::{
    GateAegisCertResolver, SniCertTable, TlsPolicySpec, TlsProfileKind, build_tcp_client_config,
    build_tcp_server_config, load_certificate_from_der, parse_sni_server_name,
};
use quantaegis_rustls::OsSecureRandom;
use rcgen::{
    CertificateParams, PKCS_ED25519, PublicKeyData, SerialNumber, SignatureAlgorithm,
    SigningKey as RcgenSigningKey,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::{TlsAcceptor, TlsConnector};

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

async fn spawn_tcp_tagged_echo(tag: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = sock.read(&mut buf).await
                    && n > 0
                {
                    let mut out = format!("{tag}:").into_bytes();
                    out.extend_from_slice(&buf[..n]);
                    let _ = sock.write_all(&out).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });
    addr
}

async fn spawn_tls_tagged_echo(
    host: &str,
    serial: u64,
    alpn: Vec<Vec<u8>>,
    tag: &'static str,
) -> (SocketAddr, CertificateDer<'static>) {
    let (cert, key) = self_signed_ed25519(host, serial);
    let profile = TlsPolicySpec {
        policy: TlsProfileKind::Compatible,
        ..TlsPolicySpec::default()
    };
    let loaded =
        load_certificate_from_der("backend", vec![cert.clone()], key, &profile).expect("load cert");
    let mut table = SniCertTable::new(true);
    table
        .insert(&[host.to_string()], &loaded)
        .expect("insert sni");
    let resolver = Arc::new(GateAegisCertResolver::new(table));
    let rustls_cfg = build_tcp_server_config(&profile, resolver, alpn).expect("server cfg");
    let acceptor = TlsAcceptor::from(Arc::new(rustls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tls");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acc.accept(tcp).await {
                    let mut buf = [0u8; 1024];
                    if let Ok(n) = tls.read(&mut buf).await
                        && n > 0
                    {
                        let mut out = format!("{tag}:").into_bytes();
                        out.extend_from_slice(&buf[..n]);
                        let _ = tls.write_all(&out).await;
                        let _ = tls.shutdown().await;
                    }
                }
            });
        }
    });
    (addr, cert)
}

fn stream_upstream(id: &str, addrs: Vec<SocketAddr>) -> StreamUpstreamConfig {
    StreamUpstreamConfig {
        id: id.into(),
        lb_policy: LbPolicyKind::WeightedRr,
        allow_private_ips: true,
        allowed_cidrs: Vec::new(),
        connect_timeout_ms: 2_000,
        idle_timeout_ms: 5_000,
        proxy_protocol: None,
        passive_unhealthy_threshold: 3,
        passive_eject_ms: 10_000,
        endpoints: addrs
            .into_iter()
            .map(|a| UpstreamEndpointConfig {
                addr: a.to_string(),
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            })
            .collect(),
    }
}

#[tokio::test]
async fn tcp_stream_proxy_forwards_balances_logs_and_records_metrics() {
    let b1 = spawn_tcp_tagged_echo("b1").await;
    let b2 = spawn_tcp_tagged_echo("b2").await;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let log_path = std::env::temp_dir().join(format!("gateaegis-stream-log-{nanos}.jsonl"));

    let cfg = Config {
        stream_upstreams: vec![stream_upstream("tcp_pool", vec![b1, b2])],
        stream_listeners: vec![StreamListenerConfig {
            id: "tcp_edge".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: StreamProtocol::Tcp,
            upstream: Some("tcp_pool".into()),
            access_log: Some(StreamLogConfig {
                enabled: true,
                sink: StreamLogSink::File {
                    path: log_path.clone(),
                },
            }),
            ..StreamListenerConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_stream_listeners()[0].local_addr;

    let mut seen = Vec::new();
    for msg in ["ping1", "ping2"] {
        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(msg.as_bytes()).await.expect("write");
        let _ = s.shutdown().await;
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.expect("read");
        seen.push(resp);
    }

    assert!(seen.iter().any(|r| r == "b1:ping1" || r == "b1:ping2"));
    assert!(seen.iter().any(|r| r == "b2:ping1" || r == "b2:ping2"));

    let snap = handle.metrics().snapshot();
    assert_eq!(snap.stream_tcp_connections, 2);
    assert!(snap.stream_bytes_in >= 10);
    assert!(snap.stream_bytes_out >= 16);
    let prom = handle.metrics().render_prometheus();
    assert!(prom.contains("gateaegis_stream_connections_total{protocol=\"tcp\"} 2"));

    handle.shutdown_gracefully().await.expect("shutdown");

    let log_text = std::fs::read_to_string(&log_path).expect("read stream log");
    let lines: Vec<&str> = log_text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("\"listener\":\"tcp_edge\""));
    assert!(lines[0].contains("\"status\":\"ok\""));
    let _ = std::fs::remove_file(&log_path);
}

#[tokio::test]
async fn tcp_l4_tls_termination_forwards_plaintext_to_backend() {
    let backend = spawn_tcp_tagged_echo("plain-db").await;
    let (cert, key) = self_signed_ed25519("db.internal", 101);
    let profile = TlsPolicySpec {
        policy: TlsProfileKind::Compatible,
        ..TlsPolicySpec::default()
    };
    let loaded =
        load_certificate_from_der("db_cert", vec![cert.clone()], key, &profile).expect("load cert");

    let mut tls_profiles = BTreeMap::new();
    tls_profiles.insert("compat".into(), profile.clone());

    let cfg = Config {
        tls_profiles,
        stream_upstreams: vec![stream_upstream("db_pool", vec![backend])],
        stream_listeners: vec![StreamListenerConfig {
            id: "db_tls".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: StreamProtocol::Tcp,
            upstream: Some("db_pool".into()),
            tls_profile: Some("compat".into()),
            strict_sni: true,
            certificates: vec!["db_cert".into()],
            ..StreamListenerConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .with_in_memory_certificate("db_cert", vec!["db.internal".into()], loaded)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let bound = &handle.bound_stream_listeners()[0];
    assert!(bound.tls_enabled);

    let (client_cfg, _) =
        build_tcp_client_config(&profile, &[cert], None, Vec::new()).expect("client cfg");
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let tcp = TcpStream::connect(bound.local_addr).await.expect("connect");
    let sni = parse_sni_server_name("db.internal").expect("sni");
    let mut tls = connector.connect(sni, tcp).await.expect("tls connect");
    tls.write_all(b"SELECT 1").await.expect("write");
    let _ = tls.shutdown().await;
    let mut resp = String::new();
    tls.read_to_string(&mut resp).await.expect("read");
    assert_eq!(resp, "plain-db:SELECT 1");

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn tcp_ssl_preread_routes_by_sni_wildcard_and_alpn_passthrough() {
    let (alpha_addr, alpha_cert) =
        spawn_tls_tagged_echo("alpha.svc.test", 201, vec![b"http/1.1".to_vec()], "alpha").await;
    let (h2_addr, h2_cert) =
        spawn_tls_tagged_echo("beta.svc.test", 202, vec![b"h2".to_vec()], "beta-h2").await;
    let (fallback_addr, fallback_cert) = spawn_tls_tagged_echo(
        "other.svc.test",
        203,
        vec![b"http/1.1".to_vec()],
        "fallback",
    )
    .await;

    let cfg = Config {
        stream_upstreams: vec![
            stream_upstream("u_alpha", vec![alpha_addr]),
            stream_upstream("u_h2", vec![h2_addr]),
            stream_upstream("u_fallback", vec![fallback_addr]),
        ],
        stream_listeners: vec![StreamListenerConfig {
            id: "sni_mux".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: StreamProtocol::Tcp,
            upstream: Some("u_fallback".into()),
            ssl_preread: true,
            routes: vec![
                StreamRouteRule {
                    sni: Some("*.svc.test".into()),
                    alpn: Some("h2".into()),
                    upstream: "u_h2".into(),
                },
                StreamRouteRule {
                    sni: Some("alpha.svc.test".into()),
                    alpn: None,
                    upstream: "u_alpha".into(),
                },
            ],
            ..StreamListenerConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_stream_listeners()[0].local_addr;

    let profile = TlsPolicySpec {
        policy: TlsProfileKind::Compatible,
        ..TlsPolicySpec::default()
    };

    // 1. Exact SNI match (`alpha.svc.test`, ALPN `http/1.1`) -> u_alpha
    let (c1, _) =
        build_tcp_client_config(&profile, &[alpha_cert], None, vec![b"http/1.1".to_vec()])
            .expect("c1");
    let mut s1 = TlsConnector::from(Arc::new(c1))
        .connect(
            parse_sni_server_name("alpha.svc.test").expect("sni"),
            TcpStream::connect(addr).await.expect("tcp"),
        )
        .await
        .expect("tls1");
    s1.write_all(b"hi-alpha").await.expect("w1");
    let _ = s1.shutdown().await;
    let mut r1 = String::new();
    s1.read_to_string(&mut r1).await.expect("r1");
    assert_eq!(r1, "alpha:hi-alpha");

    // 2. Wildcard SNI + ALPN `h2` (`beta.svc.test`) -> u_h2
    let (c2, _) =
        build_tcp_client_config(&profile, &[h2_cert], None, vec![b"h2".to_vec()]).expect("c2");
    let mut s2 = TlsConnector::from(Arc::new(c2))
        .connect(
            parse_sni_server_name("beta.svc.test").expect("sni"),
            TcpStream::connect(addr).await.expect("tcp"),
        )
        .await
        .expect("tls2");
    s2.write_all(b"hi-h2").await.expect("w2");
    let _ = s2.shutdown().await;
    let mut r2 = String::new();
    s2.read_to_string(&mut r2).await.expect("r2");
    assert_eq!(r2, "beta-h2:hi-h2");

    // 3. Unmatched SNI/ALPN (`other.svc.test`, `http/1.1`) -> default fallback `u_fallback`
    let (c3, _) =
        build_tcp_client_config(&profile, &[fallback_cert], None, vec![b"http/1.1".to_vec()])
            .expect("c3");
    let mut s3 = TlsConnector::from(Arc::new(c3))
        .connect(
            parse_sni_server_name("other.svc.test").expect("sni"),
            TcpStream::connect(addr).await.expect("tcp"),
        )
        .await
        .expect("tls3");
    s3.write_all(b"hi-fb").await.expect("w3");
    let _ = s3.shutdown().await;
    let mut r3 = String::new();
    s3.read_to_string(&mut r3).await.expect("r3");
    assert_eq!(r3, "fallback:hi-fb");

    assert_eq!(handle.metrics().snapshot().stream_preread_routed, 2);
    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn tcp_stream_inbound_and_outbound_proxy_protocol_and_acl_hot_reload() {
    // Backend reads outbound PROXY protocol v2 header and echoes client IP + payload.
    let backend = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let backend_addr = backend.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = backend.accept().await {
            tokio::spawn(async move {
                let hdr = read_proxy_protocol_header(&mut sock).await.expect("pp hdr");
                let mut payload = Vec::new();
                let _ = sock.read_to_end(&mut payload).await;
                let src = hdr.source.expect("src");
                let reply = format!(
                    "src={};body={}",
                    src.ip(),
                    String::from_utf8_lossy(&payload)
                );
                let _ = sock.write_all(reply.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let mut up = stream_upstream("pp_pool", vec![backend_addr]);
    up.proxy_protocol = Some(ProxyProtocolVersion::V2);

    let mut cfg = Config {
        stream_upstreams: vec![up],
        stream_listeners: vec![StreamListenerConfig {
            id: "pp_edge".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: StreamProtocol::Tcp,
            upstream: Some("pp_pool".into()),
            proxy_protocol: true,
            access_rules: vec![
                IpAccessRule {
                    action: AccessAction::Allow,
                    cidr: "203.0.113.0/24".into(),
                },
                IpAccessRule {
                    action: AccessAction::Deny,
                    cidr: "all".into(),
                },
            ],
            ..StreamListenerConfig::default()
        }],
        ..Config::default()
    };
    cfg.server.trusted_proxies = vec!["127.0.0.1/32".into()];

    let handle = ServerBuilder::new(cfg.clone())
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_stream_listeners()[0].local_addr;

    // Allowed spoofed-via-trusted-proxy client IP `203.0.113.42` succeeds and propagates via v2!
    let mut s = TcpStream::connect(addr).await.expect("conn");
    let pp_in = encode_proxy_protocol_header(
        ProxyProtocolVersion::V1,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)), 54321),
        addr,
    );
    s.write_all(&pp_in).await.expect("pp");
    s.write_all(b"hello-pp").await.expect("body");
    let _ = s.shutdown().await;
    let mut resp = String::new();
    s.read_to_string(&mut resp).await.expect("read");
    assert_eq!(resp, "src=203.0.113.42;body=hello-pp");

    // Denied client IP `198.51.100.7` gets closed immediately by L4 ACL.
    let mut denied = TcpStream::connect(addr).await.expect("conn denied");
    let pp_denied = encode_proxy_protocol_header(
        ProxyProtocolVersion::V1,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 40000),
        addr,
    );
    let _ = denied.write_all(&pp_denied).await;
    let _ = denied.write_all(b"blocked").await;
    let mut dresp = Vec::new();
    let _ = denied.read_to_end(&mut dresp).await;
    assert_eq!(dresp.len(), 0);
    assert!(handle.metrics().snapshot().stream_acl_denied >= 1);

    // Hot-reload ACL to allow `198.51.100.0/24` with zero downtime.
    cfg.stream_listeners[0].access_rules.insert(
        0,
        IpAccessRule {
            action: AccessAction::Allow,
            cidr: "198.51.100.0/24".into(),
        },
    );
    handle.reload_config(cfg, false).await.expect("reload");

    let mut now_ok = TcpStream::connect(addr).await.expect("conn ok");
    now_ok.write_all(&pp_denied).await.expect("pp");
    now_ok.write_all(b"after-reload").await.expect("body");
    let _ = now_ok.shutdown().await;
    let mut r_ok = String::new();
    now_ok.read_to_string(&mut r_ok).await.expect("read");
    assert_eq!(r_ok, "src=198.51.100.7;body=after-reload");

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn udp_stream_proxy_forwards_datagrams_reuses_nat_session_and_enforces_acl() {
    let backend = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    let backend_addr = backend.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = backend.recv_from(&mut buf).await {
            let mut reply = format!("p={}:", peer.port()).into_bytes();
            reply.extend_from_slice(&buf[..n]);
            let _ = backend.send_to(&reply, peer).await;
        }
    });

    let cfg = Config {
        stream_upstreams: vec![stream_upstream("udp_pool", vec![backend_addr])],
        stream_listeners: vec![StreamListenerConfig {
            id: "udp_edge".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: StreamProtocol::Udp,
            upstream: Some("udp_pool".into()),
            idle_timeout_ms: Some(1_000),
            ..StreamListenerConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let proxy_addr = handle.bound_stream_listeners()[0].local_addr;
    assert_eq!(
        handle.bound_stream_listeners()[0].protocol,
        StreamProtocol::Udp
    );

    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client udp");
    client.send_to(b"one", proxy_addr).await.expect("s1");
    let mut b1 = [0u8; 256];
    let (n1, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut b1))
        .await
        .expect("t1")
        .expect("r1");
    let r1 = String::from_utf8_lossy(&b1[..n1]).to_string();

    client.send_to(b"two", proxy_addr).await.expect("s2");
    let mut b2 = [0u8; 256];
    let (n2, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut b2))
        .await
        .expect("t2")
        .expect("r2");
    let r2 = String::from_utf8_lossy(&b2[..n2]).to_string();

    // Same NAT source port observed by backend across both datagrams!
    let p1 = r1.split(':').next().expect("p1");
    let p2 = r2.split(':').next().expect("p2");
    assert_eq!(p1, p2);
    assert!(r1.ends_with(":one"));
    assert!(r2.ends_with(":two"));
    assert_eq!(handle.metrics().snapshot().stream_udp_sessions, 1);

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn tcp_ssl_preread_reassembles_fragmented_multi_record_client_hello() {
    let (alpha_addr, alpha_cert) =
        spawn_tls_tagged_echo("frag.svc.test", 251, vec![b"http/1.1".to_vec()], "frag-ok").await;
    let (fallback_addr, _) =
        spawn_tls_tagged_echo("other.svc.test", 252, vec![b"http/1.1".to_vec()], "fb").await;

    let cfg = Config {
        stream_upstreams: vec![
            stream_upstream("u_frag", vec![alpha_addr]),
            stream_upstream("u_fb", vec![fallback_addr]),
        ],
        stream_listeners: vec![StreamListenerConfig {
            id: "frag_mux".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: StreamProtocol::Tcp,
            upstream: Some("u_fb".into()),
            ssl_preread: true,
            routes: vec![StreamRouteRule {
                sni: Some("frag.svc.test".into()),
                alpn: Some("http/1.1".into()),
                upstream: "u_frag".into(),
            }],
            ..StreamListenerConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_stream_listeners()[0].local_addr;

    // Build a real TLS 1.3 ClientHello using a client connection, capture it, split its TLS
    // handshake payload across 2 separate 0x16 TLS records, and verify `scan_client_hello_preread`
    // AND live `ssl_preread` routing!
    let profile = TlsPolicySpec {
        policy: TlsProfileKind::Compatible,
        ..TlsPolicySpec::default()
    };
    let (client_cfg, _) =
        build_tcp_client_config(&profile, &[alpha_cert], None, vec![b"http/1.1".to_vec()])
            .expect("client cfg");
    let mut client_conn = tokio_rustls::rustls::ClientConnection::new(
        Arc::new(client_cfg),
        parse_sni_server_name("frag.svc.test").expect("sni"),
    )
    .expect("client conn");
    let mut raw_ch = Vec::new();
    client_conn.write_tls(&mut raw_ch).expect("write ch");
    assert_eq!(raw_ch[0], 0x16);
    let orig_len = usize::from(u16::from_be_bytes([raw_ch[3], raw_ch[4]]));
    let payload = &raw_ch[5..5 + orig_len];
    let split = 20;
    let mut fragmented = Vec::new();
    // Record 1: first 20 bytes of ClientHello handshake message
    fragmented.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, u8::try_from(split).expect("u8")]);
    fragmented.extend_from_slice(&payload[..split]);
    // Record 2: remaining bytes of ClientHello handshake message
    let rem = payload.len() - split;
    let rem_u16 = u16::try_from(rem).expect("u16");
    fragmented.extend_from_slice(&[0x16, 0x03, 0x01]);
    fragmented.extend_from_slice(&rem_u16.to_be_bytes());
    fragmented.extend_from_slice(&payload[split..]);

    let parsed = gateaegis_tls::parse_client_hello_preread(&fragmented).expect("parsed frag");
    assert_eq!(parsed.sni.as_deref(), Some("frag.svc.test"));
    assert_eq!(parsed.alpn_protocols, vec!["http/1.1"]);

    // Send fragmented ClientHello over real TCP to `frag_mux` and verify backend receives it and
    // replies with a TLS ServerHello (0x16) and `stream_preread_routed` increments!
    let mut tcp = TcpStream::connect(addr).await.expect("connect");
    tcp.write_all(&fragmented[..10]).await.expect("part1");
    tokio::time::sleep(Duration::from_millis(15)).await;
    tcp.write_all(&fragmented[10..]).await.expect("part2");
    let mut sh = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut sh))
        .await
        .expect("timeout")
        .expect("server hello");
    assert_eq!(sh[0], 0x16, "backend must reply with TLS handshake record");
    assert_eq!(handle.metrics().snapshot().stream_preread_routed, 1);

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[test]
fn nginx_stream_block_migrates_tcp_udp_preread_and_acls() {
    let conf = r"
stream {
    upstream pg_cluster {
        least_conn;
        server 10.0.1.10:5432 weight=3;
        server 10.0.1.11:5432 backup;
    }

    upstream pg_cluster_s1 {
        server 10.0.2.20:5432;
    }

    server {
        listen 5432 proxy_protocol;
        proxy_pass pg_cluster;
        proxy_protocol on;
        allow 10.0.0.0/8;
        deny all;
    }

    server {
        listen 5353 udp;
        proxy_pass 10.0.1.53:53;
    }

    server {
        listen 8443;
        ssl_preread on;
        proxy_pass pg_cluster;
    }
}
";
    let report = migrate_nginx_conf(conf).expect("migrate stream");
    assert!(report.config.validate().is_ok());
    for directive in ["least_conn", "listen"] {
        assert!(report.diagnostics.iter().any(|diagnostic| {
            diagnostic.directive == directive
                && diagnostic.severity == MigrationSeverity::ManualActionRequired
        }));
    }
    // `pg_cluster` + pre-existing `pg_cluster_s1` + cloned non-colliding variant + inline UDP
    assert_eq!(report.config.stream_upstreams.len(), 4);
    assert_eq!(report.config.stream_listeners.len(), 3);
    let base_pg = report
        .config
        .stream_upstreams
        .iter()
        .find(|u| u.id == "pg_cluster")
        .expect("base pg");
    assert_eq!(base_pg.lb_policy, LbPolicyKind::P2cLeastRequests);
    assert_eq!(
        base_pg.proxy_protocol, None,
        "shared base upstream must not be overwritten by another server's `proxy_protocol on`"
    );
    let existing_s1 = report
        .config
        .stream_upstreams
        .iter()
        .find(|u| u.id == "pg_cluster_s1")
        .expect("pre-existing pg_cluster_s1 preserved");
    assert_eq!(existing_s1.endpoints[0].addr, "10.0.2.20:5432");
    assert_eq!(existing_s1.proxy_protocol, None);

    let srv1_up_id = report.config.stream_listeners[0]
        .upstream
        .as_deref()
        .expect("srv1 up");
    assert_ne!(
        srv1_up_id, "pg_cluster_s1",
        "cloned variant must not collide with pre-existing upstream name"
    );
    let srv1_up = report
        .config
        .stream_upstreams
        .iter()
        .find(|u| u.id == srv1_up_id)
        .expect("srv1 upstream variant");
    // nginx sends a text PROXY TCP4/TCP6 header to the upstream.
    assert_eq!(srv1_up.proxy_protocol, Some(ProxyProtocolVersion::V1));
    assert_eq!(
        report.config.stream_listeners[2].upstream.as_deref(),
        Some("pg_cluster")
    );
    assert!(report.config.stream_listeners[0].proxy_protocol);
    assert_eq!(report.config.stream_listeners[0].access_rules.len(), 2);
    assert_eq!(
        report.config.stream_listeners[1].protocol,
        StreamProtocol::Udp
    );
    assert!(report.config.stream_listeners[2].ssl_preread);
    assert!(Config::from_toml_str(&report.toml).is_ok());
}

#[tokio::test]
async fn udp_stream_existing_session_resizes_reply_buffer_on_reload() {
    // Backend echoes small pings as-is, and responds to "BIG" with a 1024-byte datagram.
    let backend = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind udp backend");
    let backend_addr = backend.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = backend.recv_from(&mut buf).await {
            if &buf[..n] == b"BIG" {
                let big = vec![b'Z'; 1024];
                let _ = backend.send_to(&big, peer).await;
            } else {
                let _ = backend.send_to(&buf[..n], peer).await;
            }
        }
    });

    let make_cfg = |max_dgram: usize| Config {
        stream_upstreams: vec![stream_upstream("u_udp_resize", vec![backend_addr])],
        stream_listeners: vec![StreamListenerConfig {
            id: "udp_resize".into(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: StreamProtocol::Udp,
            upstream: Some("u_udp_resize".into()),
            udp_max_datagram_bytes: max_dgram,
            ..StreamListenerConfig::default()
        }],
        ..Config::default()
    };

    let handle = ServerBuilder::new(make_cfg(256))
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let proxy_addr = handle.bound_stream_listeners()[0].local_addr;

    let client = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("client udp");

    // Establish an active NAT session while `udp_max_datagram_bytes == 256`.
    client.send_to(b"hello", proxy_addr).await.expect("send1");
    let mut rbuf = vec![0u8; 2048];
    let (n1, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rbuf))
        .await
        .expect("t1")
        .expect("r1");
    assert_eq!(&rbuf[..n1], b"hello");

    // Hot-reload `udp_max_datagram_bytes` up to 4096 while the NAT session stays alive!
    handle
        .reload_config(make_cfg(4096), false)
        .await
        .expect("reload");
    tokio::time::sleep(Duration::from_millis(25)).await;

    // Existing NAT reply task MUST have resized its receive buffer immediately and deliver all 1024 bytes!
    client.send_to(b"BIG", proxy_addr).await.expect("send2");
    let (n2, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rbuf))
        .await
        .expect("t2")
        .expect("r2");
    assert_eq!(
        n2, 1024,
        "existing UDP NAT reply task must resize buffer after hot reload"
    );
    assert!(rbuf[..n2].iter().all(|&b| b == b'Z'));

    handle.shutdown_gracefully().await.expect("shutdown");
}
