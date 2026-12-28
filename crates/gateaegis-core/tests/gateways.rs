//! Integration tests for Pure-Rust uWSGI, SCGI 1.0, and Memcached gateways, Nginx gateway
//! migration, and HTTP/2 TLS handshake burst pacing.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ed25519_dalek::Signer as _;
use gateaegis_core::acl::ErrorPageTarget;
use gateaegis_core::body::{GateBody, RequestBody};
use gateaegis_core::cache::RouteCacheRules;
use gateaegis_core::config::{
    CacheConfig, Config, LimitsConfig, ListenerConfig, ListenerProtocol, RouteAction, RouteConfig,
    UpstreamConfig, UpstreamEndpointConfig,
};
use gateaegis_core::gateway::{MemcachedUpstreamConfig, ScgiUpstreamConfig, UwsgiUpstreamConfig};
use gateaegis_core::handler::{BoxFuture, ConnectionInfo, ProxyHandler, RequestMeta};
use gateaegis_core::migrate_nginx::{MigrationSeverity, migrate_nginx_conf};
use gateaegis_core::server::ServerBuilder;
use gateaegis_tls::{TlsPolicySpec, TlsProfileKind, load_certificate_from_der};
use http::header::{ALLOW, CONTENT_ENCODING, CONTENT_TYPE, HOST};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use quantaegis_rustls::{OsSecureRandom, TlsPolicy, client_config_with_roots};
use rcgen::{
    CertificateParams, PKCS_ED25519, PublicKeyData, SerialNumber, SignatureAlgorithm,
    SigningKey as RcgenSigningKey,
};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

async fn send_h1(
    addr: SocketAddr,
    req: Request<Full<Bytes>>,
) -> (StatusCode, http::HeaderMap, Bytes) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("h1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.expect("send request");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    (status, headers, body)
}

fn http_listener_cfg() -> ListenerConfig {
    ListenerConfig {
        id: "http".to_string(),
        bind: "127.0.0.1:0".parse().expect("addr"),
        protocol: ListenerProtocol::Http,
        ..ListenerConfig::default()
    }
}

/// Parses a uWSGI wire packet (`[modifier1][datasize u16 LE][modifier2][klen u16][k][vlen u16][v]...`)
/// and any body bytes indicated by `CONTENT_LENGTH`.
async fn read_uwsgi_request(stream: &mut TcpStream) -> (u8, u8, BTreeMap<String, String>, Vec<u8>) {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await.expect("uwsgi header");
    let m1 = hdr[0];
    let datasize = usize::from(u16::from_le_bytes([hdr[1], hdr[2]]));
    let m2 = hdr[3];

    let mut vars_buf = vec![0u8; datasize];
    stream.read_exact(&mut vars_buf).await.expect("uwsgi vars");

    let mut vars = BTreeMap::new();
    let mut off = 0;
    while off < vars_buf.len() {
        let klen = usize::from(u16::from_le_bytes([vars_buf[off], vars_buf[off + 1]]));
        off += 2;
        let key = String::from_utf8(vars_buf[off..off + klen].to_vec()).expect("utf8 key");
        off += klen;
        let vlen = usize::from(u16::from_le_bytes([vars_buf[off], vars_buf[off + 1]]));
        off += 2;
        let val = String::from_utf8(vars_buf[off..off + vlen].to_vec()).expect("utf8 val");
        off += vlen;
        vars.insert(key, val);
    }

    let cl: usize = vars
        .get("CONTENT_LENGTH")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; cl];
    if cl > 0 {
        stream.read_exact(&mut body).await.expect("uwsgi body");
    }
    (m1, m2, vars, body)
}

/// Parses an SCGI 1.0 netstring request (`<len>:<k\0v\0...>,<body>`), asserting `CONTENT_LENGTH`
/// is strictly the first key and `SCGI == "1"`.
async fn read_scgi_request(stream: &mut TcpStream) -> (Vec<(String, String)>, Vec<u8>) {
    let mut len_digits = Vec::new();
    let mut b = [0u8; 1];
    loop {
        stream.read_exact(&mut b).await.expect("scgi len digit");
        if b[0] == b':' {
            break;
        }
        len_digits.push(b[0]);
    }
    let header_len: usize = core::str::from_utf8(&len_digits)
        .expect("ascii digits")
        .parse()
        .expect("len usize");
    let mut raw = vec![0u8; header_len];
    stream.read_exact(&mut raw).await.expect("scgi headers");
    let mut comma = [0u8; 1];
    stream.read_exact(&mut comma).await.expect("scgi comma");
    assert_eq!(comma[0], b',', "SCGI netstring must end with comma");

    let mut pairs = Vec::new();
    let mut parts = raw.split(|&c| c == 0);
    while let (Some(k), Some(v)) = (parts.next(), parts.next()) {
        if k.is_empty() && v.is_empty() {
            break;
        }
        pairs.push((
            String::from_utf8(k.to_vec()).expect("key utf8"),
            String::from_utf8(v.to_vec()).expect("val utf8"),
        ));
    }
    assert_eq!(
        pairs.first().map(|(k, _)| k.as_str()),
        Some("CONTENT_LENGTH"),
        "SCGI 1.0 requires CONTENT_LENGTH first"
    );
    assert!(
        pairs.iter().any(|(k, v)| k == "SCGI" && v == "1"),
        "SCGI 1.0 requires SCGI=1"
    );

    let cl: usize = pairs.first().and_then(|(_, v)| v.parse().ok()).unwrap_or(0);
    let mut body = vec![0u8; cl];
    if cl > 0 {
        stream.read_exact(&mut body).await.expect("scgi body");
    }
    (pairs, body)
}

#[tokio::test]
async fn uwsgi_gateway_e2e_chunked_headers_cache_ssrf_and_reload() {
    let hits = Arc::new(AtomicUsize::new(0));
    let uwsgi_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind uwsgi");
    let uwsgi_addr = uwsgi_listener.local_addr().expect("addr");
    let hits_clone = Arc::clone(&hits);
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = uwsgi_listener.accept().await else {
                break;
            };
            let hits_c = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let (m1, m2, vars, body) = read_uwsgi_request(&mut sock).await;
                let n = hits_c.fetch_add(1, Ordering::SeqCst) + 1;

                // Verify security invariants on received WSGI env:
                assert!(!vars.contains_key("HTTP_PROXY"), "httpoxy must be stripped");
                assert!(
                    !vars.contains_key("HTTP_X_SPOOFED"),
                    "underscore header must be excluded"
                );
                assert_eq!(vars.get("HTTP_X_GOOD").map(String::as_str), Some("ok"));

                let payload = format!(
                    "m1={m1};m2={m2};method={};path={};qs={};app={};body={};hit={n}",
                    vars.get("REQUEST_METHOD").map_or("", String::as_str),
                    vars.get("PATH_INFO").map_or("", String::as_str),
                    vars.get("QUERY_STRING").map_or("", String::as_str),
                    vars.get("UWSGI_APP_HOST").map_or("", String::as_str),
                    core::str::from_utf8(&body).unwrap_or(""),
                );
                let chunk = format!("{:x}\r\n{payload}\r\n0\r\n\r\n", payload.len());
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: public, max-age=60\r\nConnection: close\r\nTransfer-Encoding: chunked\r\nX-Upstream-Hit: {n}\r\n\r\n{chunk}"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Build GateAegis with one allowed cached uWSGI route and one SSRF-blocked uWSGI route.
    let mut params = BTreeMap::new();
    params.insert("UWSGI_APP_HOST".to_string(), "$host".to_string());

    let mut cfg = Config {
        listeners: vec![http_listener_cfg()],
        uwsgi_upstreams: vec![
            UwsgiUpstreamConfig {
                id: "pyapp".to_string(),
                endpoint: format!("tcp:{uwsgi_addr}"),
                allow_private_ips: false,
                allowed_cidrs: vec!["127.0.0.1/32".to_string()],
                connect_timeout_ms: 2_000,
                response_timeout_ms: 5_000,
                max_connections: 16,
                max_response_header_bytes: 16_384,
                max_response_body_bytes: 1024 * 1024,
            },
            UwsgiUpstreamConfig {
                id: "ssrf_blocked".to_string(),
                endpoint: format!("tcp:{uwsgi_addr}"),
                allow_private_ips: false,
                allowed_cidrs: Vec::new(),
                connect_timeout_ms: 2_000,
                response_timeout_ms: 5_000,
                max_connections: 4,
                max_response_header_bytes: 16_384,
                max_response_body_bytes: 1024 * 1024,
            },
        ],
        routes: vec![
            RouteConfig {
                id: Some("uwsgi_cached".to_string()),
                listener: "http".to_string(),
                host: "app.example".to_string(),
                path_prefix: Some("/wsgi".to_string()),
                action: RouteAction::Uwsgi {
                    upstream: "pyapp".to_string(),
                    modifier1: 5,
                    modifier2: 2,
                    params: params.clone(),
                    cache: Some("gw_cache".to_string()),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("uwsgi_ssrf".to_string()),
                listener: "http".to_string(),
                host: "app.example".to_string(),
                path_prefix: Some("/blocked".to_string()),
                action: RouteAction::Uwsgi {
                    upstream: "ssrf_blocked".to_string(),
                    modifier1: 0,
                    modifier2: 0,
                    params: BTreeMap::new(),
                    cache: None,
                },
                ..RouteConfig::default()
            },
        ],
        ..Config::default()
    };
    cfg.caches.insert(
        "gw_cache".to_string(),
        CacheConfig {
            memory_max_bytes: 1024 * 1024,
            disk_dir: None,
            disk_max_bytes: 1024 * 1024,
            max_object_bytes: 256 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: gateaegis_core::cache::CacheL2WritePolicy::Always,
            max_vary_variants: 8,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        },
    );

    let handle = ServerBuilder::new(cfg.clone())
        .build()
        .expect("build")
        .start()
        .await
        .expect("start server");
    let addr = handle.bound_listeners()[0].local_addr;

    // 1. First GET: MISS -> executes uWSGI, decodes chunked body, strips Connection, filters Proxy & X_Spoofed.
    let req1 = Request::builder()
        .method(Method::GET)
        .uri("/wsgi/hello?k=v")
        .header(HOST, "app.example")
        .header("x-good", "ok")
        .header("x_spoofed", "evil")
        .header("proxy", "http://attacker.invalid")
        .body(Full::new(Bytes::new()))
        .expect("req1");
    let (st1, hdr1, body1) = send_h1(addr, req1).await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(
        hdr1.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(
        core::str::from_utf8(&body1).expect("utf8"),
        "m1=5;m2=2;method=GET;path=/wsgi/hello;qs=k=v;app=app.example;body=;hit=1"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 2. Second identical GET: served from RFC 9111 cache (HIT), backend NOT called again.
    let req2 = Request::builder()
        .method(Method::GET)
        .uri("/wsgi/hello?k=v")
        .header(HOST, "app.example")
        .header("x-good", "ok")
        .body(Full::new(Bytes::new()))
        .expect("req2");
    let (st2, hdr2, body2) = send_h1(addr, req2).await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(
        hdr2.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    assert_eq!(body2, body1);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 3. POST bypasses cache and forwards request body accurately.
    let req3 = Request::builder()
        .method(Method::POST)
        .uri("/wsgi/submit")
        .header(HOST, "app.example")
        .header("x-good", "ok")
        .header(CONTENT_TYPE, "text/plain")
        .body(Full::new(Bytes::from_static(b"payload-42")))
        .expect("req3");
    let (st3, _hdr3, body3) = send_h1(addr, req3).await;
    assert_eq!(st3, StatusCode::OK);
    assert_eq!(
        core::str::from_utf8(&body3).expect("utf8"),
        "m1=5;m2=2;method=POST;path=/wsgi/submit;qs=;app=app.example;body=payload-42;hit=2"
    );

    // 4. SSRF default-deny blocks loopback without allowlist.
    let req4 = Request::builder()
        .method(Method::GET)
        .uri("/blocked/test")
        .header(HOST, "app.example")
        .body(Full::new(Bytes::new()))
        .expect("req4");
    let (st4, _, _) = send_h1(addr, req4).await;
    assert_eq!(st4, StatusCode::BAD_GATEWAY);
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // 5. Atomic hot reload changing `modifier1` rotates the uWSGI cache scope fingerprint -> MISS!
    let mut cfg2 = cfg.clone();
    if let RouteAction::Uwsgi { modifier1, .. } = &mut cfg2.routes[0].action {
        *modifier1 = 7;
    }
    handle.reload_config(cfg2, false).await.expect("reload");

    let req5 = Request::builder()
        .method(Method::GET)
        .uri("/wsgi/hello?k=v")
        .header(HOST, "app.example")
        .header("x-good", "ok")
        .body(Full::new(Bytes::new()))
        .expect("req5");
    let (st5, hdr5, body5) = send_h1(addr, req5).await;
    assert_eq!(st5, StatusCode::OK);
    assert_eq!(
        hdr5.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert!(
        core::str::from_utf8(&body5)
            .expect("utf8")
            .starts_with("m1=7;m2=2;"),
        "reloaded modifier1 must isolate cache scope and reach backend: {:?}",
        core::str::from_utf8(&body5)
    );
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    handle.shutdown_gracefully().await.expect("shutdown");
    server_task.abort();
}

#[tokio::test]
async fn scgi_gateway_e2e_netstring_cgi_and_http_responses_and_cache() {
    let hits = Arc::new(AtomicUsize::new(0));
    let scgi_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind scgi");
    let scgi_addr = scgi_listener.local_addr().expect("addr");
    let hits_clone = Arc::clone(&hits);
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = scgi_listener.accept().await else {
                break;
            };
            let hits_c = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let (pairs, body) = read_scgi_request(&mut sock).await;
                let n = hits_c.fetch_add(1, Ordering::SeqCst) + 1;
                let map: BTreeMap<_, _> = pairs.into_iter().collect();
                let path = map.get("PATH_INFO").map_or("", String::as_str);
                let custom = map.get("SCGI_CUSTOM").map_or("", String::as_str);
                let payload = format!(
                    "scgi;path={path};custom={custom};body={};hit={n}",
                    core::str::from_utf8(&body).unwrap_or("")
                );
                if path.ends_with("/http-mode") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: public, max-age=60\r\nContent-Length: {}\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let resp = format!(
                        "Status: 201 Created\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let mut params = BTreeMap::new();
    params.insert("SCGI_CUSTOM".to_string(), "env-$host".to_string());

    let mut cfg = Config {
        listeners: vec![http_listener_cfg()],
        scgi_upstreams: vec![ScgiUpstreamConfig {
            id: "scgi_app".to_string(),
            endpoint: format!("tcp:{scgi_addr}"),
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            connect_timeout_ms: 2_000,
            response_timeout_ms: 5_000,
            max_connections: 16,
            max_response_header_bytes: 16_384,
            max_response_body_bytes: 1024 * 1024,
        }],
        routes: vec![RouteConfig {
            id: Some("scgi_route".to_string()),
            listener: "http".to_string(),
            host: "scgi.example".to_string(),
            path_prefix: Some("/scgi".to_string()),
            cache_rules: RouteCacheRules::default(),
            action: RouteAction::Scgi {
                upstream: "scgi_app".to_string(),
                params,
                cache: Some("scgi_cache".to_string()),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };
    cfg.caches.insert(
        "scgi_cache".to_string(),
        CacheConfig {
            memory_max_bytes: 1024 * 1024,
            disk_dir: None,
            disk_max_bytes: 1024 * 1024,
            max_object_bytes: 256 * 1024,
            collapsed_forwarding: true,
            read_while_writer: true,
            l2_write_policy: gateaegis_core::cache::CacheL2WritePolicy::Always,
            max_vary_variants: 8,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        },
    );

    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start server");
    let addr = handle.bound_listeners()[0].local_addr;

    // 1. CGI `Status: 201 Created` mode with POST body.
    let req1 = Request::builder()
        .method(Method::POST)
        .uri("/scgi/create")
        .header(HOST, "scgi.example")
        .body(Full::new(Bytes::from_static(b"scgi-body")))
        .expect("req1");
    let (st1, _hdr1, body1) = send_h1(addr, req1).await;
    assert_eq!(st1, StatusCode::CREATED);
    assert_eq!(
        core::str::from_utf8(&body1).expect("utf8"),
        "scgi;path=/scgi/create;custom=env-scgi.example;body=scgi-body;hit=1"
    );

    // 2. HTTP status-line mode with RFC 9111 cache MISS -> HIT.
    let req2 = Request::builder()
        .method(Method::GET)
        .uri("/scgi/http-mode")
        .header(HOST, "scgi.example")
        .body(Full::new(Bytes::new()))
        .expect("req2");
    let (st2, hdr2, body2) = send_h1(addr, req2).await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(
        hdr2.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(
        core::str::from_utf8(&body2).expect("utf8"),
        "scgi;path=/scgi/http-mode;custom=env-scgi.example;body=;hit=2"
    );

    let req3 = Request::builder()
        .method(Method::GET)
        .uri("/scgi/http-mode")
        .header(HOST, "scgi.example")
        .body(Full::new(Bytes::new()))
        .expect("req3");
    let (st3, hdr3, body3) = send_h1(addr, req3).await;
    assert_eq!(st3, StatusCode::OK);
    assert_eq!(
        hdr3.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    assert_eq!(body3, body2);
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    handle.shutdown_gracefully().await.expect("shutdown");
    server_task.abort();
}

#[tokio::test]
async fn memcached_gateway_e2e_keepalive_stale_redial_gzip_404_fallback_and_injection() {
    type MemcachedStore = Arc<Mutex<BTreeMap<String, (u32, Vec<u8>)>>>;
    // Mock Memcached ASCII server tracking accepted TCP connections and stored keys.
    let store: MemcachedStore = Arc::new(Mutex::new(BTreeMap::new()));
    {
        let mut s = store.lock().await;
        s.insert("/mc/plain".to_string(), (0, b"hello-memcached".to_vec()));
        s.insert("/mc/gz".to_string(), (1, b"fake-gzip-bytes".to_vec()));
    }
    let drop_next_after_reply = Arc::new(AtomicBool::new(false));
    let accepted_conns = Arc::new(AtomicUsize::new(0));
    let seen_commands = Arc::new(Mutex::new(Vec::<String>::new()));

    let mc_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mc");
    let mc_addr = mc_listener.local_addr().expect("addr");
    let store_c = Arc::clone(&store);
    let drop_c = Arc::clone(&drop_next_after_reply);
    let conns_c = Arc::clone(&accepted_conns);
    let cmds_c = Arc::clone(&seen_commands);
    let mc_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = mc_listener.accept().await else {
                break;
            };
            conns_c.fetch_add(1, Ordering::SeqCst);
            let store_i = Arc::clone(&store_c);
            let drop_i = Arc::clone(&drop_c);
            let cmds_i = Arc::clone(&cmds_c);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                loop {
                    let line_end = loop {
                        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                            break pos;
                        }
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let line = String::from_utf8_lossy(&buf[..line_end]).into_owned();
                    buf.drain(..line_end + 2);
                    cmds_i.lock().await.push(line.clone());

                    let key = line.strip_prefix("get ").unwrap_or("").trim();
                    let val = store_i.lock().await.get(key).cloned();
                    let reply = match val {
                        Some((flags, data)) => {
                            let mut out =
                                format!("VALUE {key} {flags} {}\r\n", data.len()).into_bytes();
                            out.extend_from_slice(&data);
                            out.extend_from_slice(b"\r\nEND\r\n");
                            out
                        }
                        None => b"END\r\n".to_vec(),
                    };
                    if sock.write_all(&reply).await.is_err() {
                        return;
                    }
                    if drop_i.swap(false, Ordering::SeqCst) {
                        // Immediately close connection after replying so next request sees a stale socket.
                        return;
                    }
                }
            });
        }
    });

    // Fallback HTTP origin for `error_page 404` -> `/fallback`.
    let fb_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fb");
    let fb_addr = fb_listener.local_addr().expect("addr");
    let fb_task = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = fb_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<hyper::body::Incoming>| async move {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, "text/plain")
                            .body(Full::new(Bytes::from_static(b"from-origin-fallback")))
                            .expect("resp"),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(sock), svc)
                    .await;
            });
        }
    });

    let mut error_pages = BTreeMap::new();
    error_pages.insert(
        "404".to_string(),
        ErrorPageTarget::InternalUri {
            uri: "/fallback".to_string(),
            status_override: Some(200),
        },
    );

    let cfg = Config {
        listeners: vec![http_listener_cfg()],
        upstreams: vec![UpstreamConfig {
            id: "origin_fb".to_string(),
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            endpoints: vec![UpstreamEndpointConfig {
                addr: fb_addr.to_string(),
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            }],
            ..UpstreamConfig::default()
        }],
        memcached_upstreams: vec![MemcachedUpstreamConfig {
            id: "mc".to_string(),
            endpoint: format!("tcp:{mc_addr}"),
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            connect_timeout_ms: 2_000,
            response_timeout_ms: 5_000,
            max_connections: 8,
            keepalive: true,
            max_response_body_bytes: 1024 * 1024,
        }],
        routes: vec![
            RouteConfig {
                id: Some("mc_route".to_string()),
                listener: "http".to_string(),
                host: "mc.example".to_string(),
                path_prefix: Some("/mc".to_string()),
                error_pages,
                action: RouteAction::Memcached {
                    upstream: "mc".to_string(),
                    key_template: "$request_uri".to_string(),
                    default_content_type: "text/html; charset=utf-8".to_string(),
                    gzip_flag: Some(1),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("mc_inject".to_string()),
                listener: "http".to_string(),
                host: "mc.example".to_string(),
                path_prefix: Some("/inject".to_string()),
                action: RouteAction::Memcached {
                    upstream: "mc".to_string(),
                    key_template: "$http_x_key".to_string(),
                    default_content_type: "text/plain".to_string(),
                    gzip_flag: None,
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("fb_route".to_string()),
                listener: "http".to_string(),
                host: "mc.example".to_string(),
                path_prefix: Some("/fallback".to_string()),
                action: RouteAction::Proxy {
                    upstream: "origin_fb".to_string(),
                    cache: None,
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
        .expect("start server");
    let addr = handle.bound_listeners()[0].local_addr;

    // 1. Plain HIT + Content-Type.
    let (st1, hdr1, body1) = send_h1(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/mc/plain")
            .header(HOST, "mc.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(body1.as_ref(), b"hello-memcached");
    assert_eq!(
        hdr1.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("text/html; charset=utf-8")
    );
    assert!(hdr1.get(CONTENT_ENCODING).is_none());

    // 2. Gzip-flagged HIT reuses the SAME keepalive TCP connection and emits `Content-Encoding: gzip`.
    let (st2, hdr2, body2) = send_h1(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/mc/gz")
            .header(HOST, "mc.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(body2.as_ref(), b"fake-gzip-bytes");
    assert_eq!(
        hdr2.get(CONTENT_ENCODING).and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    assert_eq!(
        accepted_conns.load(Ordering::SeqCst),
        1,
        "Memcached keepalive pool must reuse single TCP socket"
    );

    // 3. HEAD returns Content-Length with empty body.
    drop_next_after_reply.store(true, Ordering::SeqCst);
    let (st3, hdr3, body3) = send_h1(
        addr,
        Request::builder()
            .method(Method::HEAD)
            .uri("/mc/plain")
            .header(HOST, "mc.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(st3, StatusCode::OK);
    assert!(body3.is_empty());
    assert_eq!(
        hdr3.get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some("15")
    );

    // Give the mock server a moment to close its socket so the pooled connection is stale.
    tokio::time::sleep(Duration::from_millis(25)).await;

    // 4. Next GET transparently redials on stale pooled socket and succeeds!
    let (st4, _hdr4, body4) = send_h1(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/mc/plain")
            .header(HOST, "mc.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(st4, StatusCode::OK);
    assert_eq!(body4.as_ref(), b"hello-memcached");
    assert_eq!(accepted_conns.load(Ordering::SeqCst), 2);

    // 5. MISS triggers `error_page 404` fallback into `/fallback` HTTP origin!
    let (st5, _hdr5, body5) = send_h1(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/mc/does-not-exist")
            .header(HOST, "mc.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(st5, StatusCode::OK);
    assert_eq!(body5.as_ref(), b"from-origin-fallback");

    // 6. POST rejected with 405 + Allow: GET, HEAD.
    let (st6, hdr6, _) = send_h1(
        addr,
        Request::builder()
            .method(Method::POST)
            .uri("/mc/plain")
            .header(HOST, "mc.example")
            .body(Full::new(Bytes::from_static(b"x")))
            .expect("req"),
    )
    .await;
    assert_eq!(st6, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        hdr6.get(ALLOW).and_then(|v| v.to_str().ok()),
        Some("GET, HEAD")
    );

    // 7. Command-injection key rejected with 400 Bad Request and NEVER sent to Memcached!
    let cmds_before = seen_commands.lock().await.len();
    let (st7, _, _) = send_h1(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/inject/check")
            .header(HOST, "mc.example")
            .header("x-key", "safe key_with_space")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(st7, StatusCode::BAD_REQUEST);
    assert_eq!(
        seen_commands.lock().await.len(),
        cmds_before,
        "command-injection key must never be transmitted to Memcached"
    );

    handle.shutdown_gracefully().await.expect("shutdown");
    mc_task.abort();
    fb_task.abort();
}

#[test]
fn migrate_nginx_supports_uwsgi_scgi_and_memcached_with_ssrf_allowlist() {
    let conf = r"
http {
    upstream py_pool {
        server 127.0.0.1:3039;
    }

    uwsgi_cache_path /var/cache/uwsgi keys_zone=uw_zone:10m max_size=100m;
    scgi_cache_path /var/cache/scgi keys_zone=sc_zone:10m max_size=100m;

    server {
        listen 8080;
        server_name gw.example;

        location /wsgi/ {
            uwsgi_pass 127.0.0.1:3031;
            uwsgi_modifier1 5;
            uwsgi_modifier2 1;
            uwsgi_param APP_ENV production;
            uwsgi_param DOC_ROOT $document_root;
            uwsgi_cache uw_zone;
        }

        location /suwsgi/ {
            uwsgi_pass suwsgi://127.0.0.1:3032;
        }

        location /uwsgi-named/ {
            uwsgi_pass py_pool;
        }

        location /scgi/ {
            scgi_pass scgi://127.0.0.1:4000;
            scgi_param SCGI_ROLE worker;
            scgi_param BAD_METHOD $request_method;
            scgi_cache sc_zone;
        }

        location /scgi-dyn/ {
            scgi_pass $dynamic_scgi;
        }

        location /mc/ {
            set $memcached_key $uri?$args;
            memcached_pass 127.0.0.1:11211;
            memcached_gzip_flag 2;
        }

        location /mc-bad-var/ {
            set $memcached_key $request_method:$uri;
            memcached_pass 127.0.0.1:11212;
        }
    }
}
";
    let report = migrate_nginx_conf(conf).expect("migrate");
    assert!(
        report.config.validate().is_ok(),
        "migrated config must pass full validation: {:?}",
        report.config.validate()
    );
    assert_eq!(report.config.uwsgi_upstreams.len(), 1);
    assert_eq!(report.config.scgi_upstreams.len(), 1);
    assert_eq!(report.config.memcached_upstreams.len(), 1);
    assert!(!report.config.uwsgi_upstreams[0].allow_private_ips);
    assert_eq!(
        report.config.uwsgi_upstreams[0].allowed_cidrs,
        vec!["127.0.0.1/32".to_string()]
    );
    for (dir, needle) in [
        ("uwsgi_pass", "suwsgi://"),
        ("uwsgi_pass", "py_pool"),
        ("uwsgi_param", "$document_root"),
        ("scgi_param", "$request_method"),
        ("scgi_pass", "$dynamic_scgi"),
        ("set", "$request_method"),
    ] {
        assert!(
            report.diagnostics.iter().any(|d| {
                d.severity == MigrationSeverity::ManualActionRequired
                    && d.directive == dir
                    && d.message.contains(needle)
            }),
            "expected ManualActionRequired diagnostic for {dir} containing {needle}: {:?}",
            report.diagnostics
        );
    }

    let has_uwsgi = report.config.routes.iter().any(|r| {
        matches!(
            &r.action,
            RouteAction::Uwsgi {
                modifier1: 5,
                modifier2: 1,
                cache: Some(c),
                params,
                ..
            } if c == "uw_zone"
                && params.get("APP_ENV").map(String::as_str) == Some("production")
                && !params.contains_key("DOC_ROOT")
        )
    });
    assert!(
        has_uwsgi,
        "expected migrated uWSGI route without unsupported param"
    );

    let has_scgi = report.config.routes.iter().any(|r| {
        matches!(
            &r.action,
            RouteAction::Scgi {
                cache: Some(c),
                params,
                ..
            } if c == "sc_zone"
                && params.get("SCGI_ROLE").map(String::as_str) == Some("worker")
                && !params.contains_key("BAD_METHOD")
        )
    });
    assert!(
        has_scgi,
        "expected migrated SCGI route without unsupported param"
    );

    let mc_routes: Vec<_> = report
        .config
        .routes
        .iter()
        .filter(|r| matches!(r.action, RouteAction::Memcached { .. }))
        .collect();
    assert_eq!(
        mc_routes.len(),
        1,
        "unsupported $memcached_key must not emit Memcached route"
    );
    assert!(matches!(
        &mc_routes[0].action,
        RouteAction::Memcached {
            key_template,
            gzip_flag: Some(2),
            ..
        } if key_template == "$uri?$args"
    ));
}

// ---------------------------------------------------------------------------
// Minimal Ed25519 self-signed certificate helper for H2 TLS pacing regression
// ---------------------------------------------------------------------------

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

#[tokio::test]
async fn h2_handshake_burst_pacing_preserves_strict_sni_and_active_streams() {
    // Include BOTH `h2.example` and `unknown.example` in the certificate SANs so client-side
    // verification accepts both names, isolating server-side `strict_sni` enforcement.
    let key = TestEd25519::generate();
    let mut params = CertificateParams::new(vec![
        "h2.example".to_string(),
        "unknown.example".to_string(),
    ])
    .expect("params");
    params.serial_number = Some(SerialNumber::from(77u64));
    let cert = params.self_signed(&key).expect("self signed");
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let policy_spec = TlsPolicySpec {
        policy: TlsProfileKind::Compatible,
        ..TlsPolicySpec::default()
    };
    let loaded_strict =
        load_certificate_from_der("h2-cert", vec![cert_der.clone()], key.pkcs8(), &policy_spec)
            .expect("load cert");
    let loaded_permissive =
        load_certificate_from_der("h2-cert", vec![cert_der.clone()], key.pkcs8(), &policy_spec)
            .expect("load cert");

    let make_cfg = |strict_sni: bool| {
        let mut cfg = Config {
            listeners: vec![ListenerConfig {
                id: "https".to_string(),
                bind: "127.0.0.1:0".parse().expect("addr"),
                protocol: ListenerProtocol::Https,
                tls_profile: Some("compat".to_string()),
                certificates: vec!["h2-cert".to_string()],
                strict_sni,
                ..ListenerConfig::default()
            }],
            routes: vec![RouteConfig {
                id: Some("ok".to_string()),
                listener: "https".to_string(),
                host: "h2.example".to_string(),
                path_prefix: Some("/".to_string()),
                action: RouteAction::FixedResponse {
                    status: 200,
                    body: "h2-ok".to_string(),
                    content_type: "text/plain".to_string(),
                },
                ..RouteConfig::default()
            }],
            ..Config::default()
        };
        cfg.tls_profiles
            .insert("compat".to_string(), policy_spec.clone());
        cfg
    };

    // Register cert ONLY for `h2.example` (NOT `unknown.example`).
    let handle = ServerBuilder::new(make_cfg(true))
        .with_in_memory_certificate("h2-cert", vec!["h2.example".to_string()], loaded_strict)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start https server");
    let addr = handle.bound_listeners()[0].local_addr;

    // Control listener with `strict_sni = false` and identical cert/registration.
    let permissive_handle = ServerBuilder::new(make_cfg(false))
        .with_in_memory_certificate("h2-cert", vec!["h2.example".to_string()], loaded_permissive)
        .build()
        .expect("build permissive")
        .start()
        .await
        .expect("start permissive https server");
    let permissive_addr = permissive_handle.bound_listeners()[0].local_addr;

    let mut roots = RootCertStore::empty();
    roots.add(cert_der).expect("add root");
    let mut client_cfg = client_config_with_roots(&TlsPolicy::compatible(), roots).expect("cfg");
    client_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_cfg));

    // Control check: with `strict_sni = false`, `unknown.example` SUCCEEDS (default cert + valid SAN).
    let ctrl_tcp = TcpStream::connect(permissive_addr).await.expect("ctrl tcp");
    connector
        .connect(
            ServerName::try_from("unknown.example").expect("sni"),
            ctrl_tcp,
        )
        .await
        .expect("strict_sni=false must allow fallback cert for unknown.example");

    // Establish one persistent HTTP/2 connection on the strict_sni listener.
    let tcp = TcpStream::connect(addr).await.expect("tcp");
    let tls = connector
        .connect(ServerName::try_from("h2.example").expect("sni"), tcp)
        .await
        .expect("h2 tls");
    let (mut h2_sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .expect("h2 handshake");
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // Launch a concurrent burst of valid handshakes + strict_sni rejections while driving
    // requests on the already-established HTTP/2 connection.
    let mut burst = Vec::new();
    for i in 0..16 {
        let conn = connector.clone();
        burst.push(tokio::spawn(async move {
            let s = TcpStream::connect(addr).await.expect("burst tcp");
            let sni = if i % 4 == 0 {
                "unknown.example"
            } else {
                "h2.example"
            };
            let res = conn
                .connect(ServerName::try_from(sni).expect("sni"), s)
                .await;
            if i % 4 == 0 {
                assert!(res.is_err(), "strict_sni=true must reject unknown SNI");
            } else {
                assert!(res.is_ok(), "valid handshake must succeed under burst");
            }
        }));
    }

    for _ in 0..20 {
        let req = Request::builder()
            .version(Version::HTTP_2)
            .method(Method::GET)
            .uri("https://h2.example/")
            .body(Full::new(Bytes::new()))
            .expect("h2 req");
        let resp = h2_sender.send_request(req).await.expect("h2 resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.expect("body").to_bytes();
        assert_eq!(body.as_ref(), b"h2-ok");
    }

    for t in burst {
        t.await.expect("burst task join");
    }

    handle.shutdown_gracefully().await.expect("shutdown");
    permissive_handle
        .shutdown_gracefully()
        .await
        .expect("shutdown permissive");
}

#[tokio::test]
async fn gateway_stalled_and_oversized_bodies_timeout_408_413_and_release_slots() {
    let uwsgi_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind uwsgi");
    let uwsgi_addr = uwsgi_listener.local_addr().expect("addr");
    let uwsgi_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = uwsgi_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (_, _, _, body) = read_uwsgi_request(&mut sock).await;
                let payload = format!("uwsgi-ok:{}", String::from_utf8_lossy(&body));
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let scgi_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind scgi");
    let scgi_addr = scgi_listener.local_addr().expect("addr");
    let scgi_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = scgi_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (_, body) = read_scgi_request(&mut sock).await;
                let payload = format!("scgi-ok:{}", String::from_utf8_lossy(&body));
                let resp = format!(
                    "Status: 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let cfg = Config {
        listeners: vec![http_listener_cfg()],
        limits: LimitsConfig {
            idle_timeout_ms: 150,
            max_body_bytes: 32,
            ..LimitsConfig::default()
        },
        uwsgi_upstreams: vec![UwsgiUpstreamConfig {
            id: "u1".to_string(),
            endpoint: format!("tcp:{uwsgi_addr}"),
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            connect_timeout_ms: 1_000,
            response_timeout_ms: 2_000,
            max_connections: 1,
            max_response_header_bytes: 16_384,
            max_response_body_bytes: 65_536,
        }],
        scgi_upstreams: vec![ScgiUpstreamConfig {
            id: "s1".to_string(),
            endpoint: format!("tcp:{scgi_addr}"),
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            connect_timeout_ms: 1_000,
            response_timeout_ms: 2_000,
            max_connections: 1,
            max_response_header_bytes: 16_384,
            max_response_body_bytes: 65_536,
        }],
        routes: vec![
            RouteConfig {
                id: Some("u".to_string()),
                listener: "http".to_string(),
                host: "body.example".to_string(),
                path_prefix: Some("/u".to_string()),
                action: RouteAction::Uwsgi {
                    upstream: "u1".to_string(),
                    modifier1: 0,
                    modifier2: 0,
                    params: BTreeMap::new(),
                    cache: None,
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("s".to_string()),
                listener: "http".to_string(),
                host: "body.example".to_string(),
                path_prefix: Some("/s".to_string()),
                action: RouteAction::Scgi {
                    upstream: "s1".to_string(),
                    params: BTreeMap::new(),
                    cache: None,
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

    for (path, expected_prefix) in [("/u/test", "uwsgi-ok:"), ("/s/test", "scgi-ok:")] {
        // 1. Stalled POST body -> 408 Request Timeout.
        let mut raw = TcpStream::connect(addr).await.expect("raw connect");
        let req_raw = format!(
            "POST {path} HTTP/1.1\r\nHost: body.example\r\nContent-Length: 20\r\nConnection: close\r\n\r\nhi"
        );
        raw.write_all(req_raw.as_bytes()).await.expect("write");
        let mut resp_buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), raw.read_to_end(&mut resp_buf))
            .await
            .expect("stalled request must time out promptly")
            .expect("read");
        let resp_str = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_str.starts_with("HTTP/1.1 408 "),
            "expected 408 on stalled body for {path}, got: {resp_str:?}"
        );

        // 2. Immediately after 408, the sole max_connections=1 slot is usable.
        let (st_ok, _, body_ok) = send_h1(
            addr,
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(HOST, "body.example")
                .body(Full::new(Bytes::from_static(b"after-408")))
                .expect("req"),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK);
        assert_eq!(
            String::from_utf8_lossy(&body_ok),
            format!("{expected_prefix}after-408")
        );

        // 3. Oversized body (> 32 bytes) via chunked transfer -> 413 Payload Too Large.
        let mut raw_big = TcpStream::connect(addr).await.expect("raw big");
        let big_payload = "x".repeat(48);
        let big_req = format!(
            "POST {path} HTTP/1.1\r\nHost: body.example\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{big_payload}\r\n0\r\n\r\n",
            big_payload.len()
        );
        raw_big
            .write_all(big_req.as_bytes())
            .await
            .expect("write big");
        let mut big_resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), raw_big.read_to_end(&mut big_resp))
            .await
            .expect("big resp")
            .expect("read big");
        let big_str = String::from_utf8_lossy(&big_resp);
        assert!(
            big_str.starts_with("HTTP/1.1 413 "),
            "expected 413 on oversized body for {path}, got: {big_str:?}"
        );

        // 4. Slot immediately reusable after 413 as well.
        let (st_ok2, _, body_ok2) = send_h1(
            addr,
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(HOST, "body.example")
                .body(Full::new(Bytes::from_static(b"after-413")))
                .expect("req"),
        )
        .await;
        assert_eq!(st_ok2, StatusCode::OK);
        assert_eq!(
            String::from_utf8_lossy(&body_ok2),
            format!("{expected_prefix}after-413")
        );
    }

    handle.shutdown_gracefully().await.expect("shutdown");
    uwsgi_task.abort();
    scgi_task.abort();
}

#[tokio::test]
async fn gateway_incomplete_responses_return_502_and_synthetic_errors_bypass_valid_statuses_any() {
    let uwsgi_calls = Arc::new(AtomicUsize::new(0));
    let uwsgi_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind uwsgi");
    let uwsgi_addr = uwsgi_listener.local_addr().expect("addr");
    let uwsgi_calls_c = Arc::clone(&uwsgi_calls);
    let uwsgi_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = uwsgi_listener.accept().await else {
                break;
            };
            let c = Arc::clone(&uwsgi_calls_c);
            tokio::spawn(async move {
                let _ = read_uwsgi_request(&mut sock).await;
                let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n",
                        )
                        .await;
                } else {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nrecovered",
                        )
                        .await;
                }
            });
        }
    });

    let scgi_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind scgi");
    let scgi_addr = scgi_listener.local_addr().expect("addr");
    let scgi_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = scgi_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = read_scgi_request(&mut sock).await;
                let _ = sock
                    .write_all(
                        b"Status: 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n",
                    )
                    .await;
            });
        }
    });

    let mut rules = RouteCacheRules::default();
    rules.valid_statuses.insert("any".to_string(), 60);

    let mut cfg = Config {
        listeners: vec![http_listener_cfg()],
        uwsgi_upstreams: vec![UwsgiUpstreamConfig {
            id: "u_err".to_string(),
            endpoint: format!("tcp:{uwsgi_addr}"),
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            connect_timeout_ms: 1_000,
            response_timeout_ms: 2_000,
            max_connections: 4,
            max_response_header_bytes: 16_384,
            max_response_body_bytes: 65_536,
        }],
        scgi_upstreams: vec![ScgiUpstreamConfig {
            id: "s_err".to_string(),
            endpoint: format!("tcp:{scgi_addr}"),
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            connect_timeout_ms: 1_000,
            response_timeout_ms: 2_000,
            max_connections: 4,
            max_response_header_bytes: 16_384,
            max_response_body_bytes: 65_536,
        }],
        routes: vec![
            RouteConfig {
                id: Some("u_cached".to_string()),
                listener: "http".to_string(),
                host: "err.example".to_string(),
                path_prefix: Some("/u".to_string()),
                cache_rules: rules,
                action: RouteAction::Uwsgi {
                    upstream: "u_err".to_string(),
                    modifier1: 0,
                    modifier2: 0,
                    params: BTreeMap::new(),
                    cache: Some("c".to_string()),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("s_bad".to_string()),
                listener: "http".to_string(),
                host: "err.example".to_string(),
                path_prefix: Some("/s".to_string()),
                action: RouteAction::Scgi {
                    upstream: "s_err".to_string(),
                    params: BTreeMap::new(),
                    cache: None,
                },
                ..RouteConfig::default()
            },
        ],
        ..Config::default()
    };
    cfg.caches.insert(
        "c".to_string(),
        CacheConfig {
            memory_max_bytes: 1024 * 1024,
            disk_dir: None,
            disk_max_bytes: 1024 * 1024,
            max_object_bytes: 65_536,
            collapsed_forwarding: false,
            read_while_writer: false,
            l2_write_policy: gateaegis_core::cache::CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        },
    );

    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    let (st1, _, _) = send_h1(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/u/item")
            .header(HOST, "err.example")
            .body(Full::new(Bytes::new()))
            .expect("req1"),
    )
    .await;
    assert_eq!(st1, StatusCode::BAD_GATEWAY);

    let (st2, _, body2) = send_h1(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/u/item")
            .header(HOST, "err.example")
            .body(Full::new(Bytes::new()))
            .expect("req2"),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(body2.as_ref(), b"recovered");
    assert_eq!(uwsgi_calls.load(Ordering::SeqCst), 2);

    let (st3, _, _) = send_h1(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/s/item")
            .header(HOST, "err.example")
            .body(Full::new(Bytes::new()))
            .expect("req3"),
    )
    .await;
    assert_eq!(st3, StatusCode::BAD_GATEWAY);

    handle.shutdown_gracefully().await.expect("shutdown");
    uwsgi_task.abort();
    scgi_task.abort();
}

struct MutatingGatewayHandler;

impl ProxyHandler for MutatingGatewayHandler {
    type Ctx = ();

    fn new_ctx(&self) -> Self::Ctx {}

    fn early_request_filter<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        req: &'a mut Request<RequestBody>,
    ) -> BoxFuture<'a, Option<Response<GateBody>>> {
        Box::pin(async move {
            let mode = req
                .headers()
                .get("x-test-mode")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("modify")
                .to_owned();
            req.headers_mut().insert(
                http::header::HeaderName::from_static("x-gw-tag"),
                http::header::HeaderValue::from_static("filtered-$host"),
            );
            if mode == "delete" {
                req.headers_mut().remove(HOST);
                req.headers_mut().remove("x-forwarded-for");
            } else {
                req.headers_mut().insert(
                    HOST,
                    http::header::HeaderValue::from_static("rewritten.example"),
                );
                req.headers_mut().insert(
                    http::header::HeaderName::from_static("x-forwarded-for"),
                    http::header::HeaderValue::from_static("203.0.113.9"),
                );
            }
            let new_uri = format!("{}?from=handler", req.uri().path());
            if let Ok(parsed) = new_uri.parse::<http::Uri>() {
                *req.uri_mut() = parsed;
            }
            None
        })
    }

    fn handle_request<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        _req: Request<RequestBody>,
    ) -> BoxFuture<'a, Response<GateBody>> {
        Box::pin(async move {
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(GateBody::empty())
                .expect("resp")
        })
    }
}

#[tokio::test]
async fn gateway_handler_mutations_expand_once_post_filter_on_normal_and_error_page_routes() {
    let uwsgi_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind uwsgi");
    let uwsgi_addr = uwsgi_listener.local_addr().expect("addr");
    let uwsgi_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = uwsgi_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (_, _, vars, _) = read_uwsgi_request(&mut sock).await;
                let payload = format!(
                    "tag={};args={};hh={};xff={}",
                    vars.get("GW_TAG").map_or("", String::as_str),
                    vars.get("GW_ARGS").map_or("", String::as_str),
                    vars.get("GW_HH").map_or("", String::as_str),
                    vars.get("GW_XFF").map_or("", String::as_str),
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let scgi_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind scgi");
    let scgi_addr = scgi_listener.local_addr().expect("addr");
    let scgi_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = scgi_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (pairs, _) = read_scgi_request(&mut sock).await;
                let map: BTreeMap<_, _> = pairs.into_iter().collect();
                let payload = format!(
                    "tag={};args={};hh={};xff={}",
                    map.get("GW_TAG").map_or("", String::as_str),
                    map.get("GW_ARGS").map_or("", String::as_str),
                    map.get("GW_HH").map_or("", String::as_str),
                    map.get("GW_XFF").map_or("", String::as_str),
                );
                let resp = format!(
                    "Status: 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mc_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mc");
    let mc_addr = mc_listener.local_addr().expect("addr");
    let mc_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = mc_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let line = String::from_utf8_lossy(&buf[..n]);
                let key = line
                    .lines()
                    .next()
                    .and_then(|l| l.strip_prefix("get "))
                    .unwrap_or("")
                    .trim();
                let val = format!("mc-seen:{key}");
                let reply = format!("VALUE {key} 0 {}\r\n{val}\r\nEND\r\n", val.len());
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });

    let mut gw_params = BTreeMap::new();
    gw_params.insert("GW_TAG".to_string(), "$http_x_gw_tag".to_string());
    gw_params.insert("GW_ARGS".to_string(), "$args".to_string());
    gw_params.insert("GW_HH".to_string(), "$http_host".to_string());
    gw_params.insert(
        "GW_XFF".to_string(),
        "$proxy_add_x_forwarded_for".to_string(),
    );

    let mut ep_uwsgi = BTreeMap::new();
    ep_uwsgi.insert(
        "404".to_string(),
        ErrorPageTarget::InternalUri {
            uri: "/u".to_string(),
            status_override: Some(200),
        },
    );
    let mut ep_scgi = BTreeMap::new();
    ep_scgi.insert(
        "404".to_string(),
        ErrorPageTarget::InternalUri {
            uri: "/s".to_string(),
            status_override: Some(200),
        },
    );
    let mut ep_mc = BTreeMap::new();
    ep_mc.insert(
        "404".to_string(),
        ErrorPageTarget::InternalUri {
            uri: "/m".to_string(),
            status_override: Some(200),
        },
    );
    let mut ep_mc_xff = BTreeMap::new();
    ep_mc_xff.insert(
        "404".to_string(),
        ErrorPageTarget::InternalUri {
            uri: "/mx".to_string(),
            status_override: Some(200),
        },
    );

    let mut cfg = Config {
        listeners: vec![http_listener_cfg()],
        uwsgi_upstreams: vec![UwsgiUpstreamConfig {
            id: "u".to_string(),
            endpoint: format!("tcp:{uwsgi_addr}"),
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            connect_timeout_ms: 1_000,
            response_timeout_ms: 2_000,
            max_connections: 4,
            max_response_header_bytes: 16_384,
            max_response_body_bytes: 65_536,
        }],
        scgi_upstreams: vec![ScgiUpstreamConfig {
            id: "s".to_string(),
            endpoint: format!("tcp:{scgi_addr}"),
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            connect_timeout_ms: 1_000,
            response_timeout_ms: 2_000,
            max_connections: 4,
            max_response_header_bytes: 16_384,
            max_response_body_bytes: 65_536,
        }],
        memcached_upstreams: vec![MemcachedUpstreamConfig {
            id: "m".to_string(),
            endpoint: format!("tcp:{mc_addr}"),
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            connect_timeout_ms: 1_000,
            response_timeout_ms: 2_000,
            max_connections: 4,
            keepalive: false,
            max_response_body_bytes: 65_536,
        }],
        routes: vec![
            RouteConfig {
                id: Some("u".to_string()),
                listener: "http".to_string(),
                host: "h.example".to_string(),
                path_prefix: Some("/u".to_string()),
                action: RouteAction::Uwsgi {
                    upstream: "u".to_string(),
                    modifier1: 0,
                    modifier2: 0,
                    params: gw_params.clone(),
                    cache: None,
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("s".to_string()),
                listener: "http".to_string(),
                host: "h.example".to_string(),
                path_prefix: Some("/s".to_string()),
                action: RouteAction::Scgi {
                    upstream: "s".to_string(),
                    params: gw_params,
                    cache: None,
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("m".to_string()),
                listener: "http".to_string(),
                host: "h.example".to_string(),
                path_prefix: Some("/m".to_string()),
                action: RouteAction::Memcached {
                    upstream: "m".to_string(),
                    key_template: "$http_x_gw_tag:$args:$http_host:$http_x_forwarded_for"
                        .to_string(),
                    default_content_type: "text/plain".to_string(),
                    gzip_flag: None,
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("ep_u".to_string()),
                listener: "http".to_string(),
                host: "h.example".to_string(),
                path_prefix: Some("/ep-u".to_string()),
                error_pages: ep_uwsgi,
                action: RouteAction::FixedResponse {
                    status: 404,
                    body: "nf".to_string(),
                    content_type: "text/plain".to_string(),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("ep_s".to_string()),
                listener: "http".to_string(),
                host: "h.example".to_string(),
                path_prefix: Some("/ep-s".to_string()),
                error_pages: ep_scgi,
                action: RouteAction::FixedResponse {
                    status: 404,
                    body: "nf".to_string(),
                    content_type: "text/plain".to_string(),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("ep_m".to_string()),
                listener: "http".to_string(),
                host: "h.example".to_string(),
                path_prefix: Some("/ep-m".to_string()),
                error_pages: ep_mc,
                action: RouteAction::FixedResponse {
                    status: 404,
                    body: "nf".to_string(),
                    content_type: "text/plain".to_string(),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("mx".to_string()),
                listener: "http".to_string(),
                host: "h.example".to_string(),
                path_prefix: Some("/mx".to_string()),
                action: RouteAction::Memcached {
                    upstream: "m".to_string(),
                    key_template: "$http_host:$proxy_add_x_forwarded_for".to_string(),
                    default_content_type: "text/plain".to_string(),
                    gzip_flag: None,
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("ep_mx".to_string()),
                listener: "http".to_string(),
                host: "h.example".to_string(),
                path_prefix: Some("/ep-mx".to_string()),
                error_pages: ep_mc_xff,
                action: RouteAction::FixedResponse {
                    status: 404,
                    body: "nf".to_string(),
                    content_type: "text/plain".to_string(),
                },
                ..RouteConfig::default()
            },
        ],
        ..Config::default()
    };
    cfg.server.trusted_proxies = vec!["127.0.0.1/32".to_string()];

    let handle = ServerBuilder::new(cfg)
        .with_handler(MutatingGatewayHandler)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // 1. Modify mode: Host -> `rewritten.example`, X-Forwarded-For -> `203.0.113.9`.
    //    With `trusted_proxies = ["127.0.0.1/32"]` and incoming `X-Forwarded-For: 198.51.100.1`,
    //    `remote_addr` is `198.51.100.1`, so `$proxy_add_x_forwarded_for` becomes
    //    `"203.0.113.9, 198.51.100.1"`.
    for (path, expected) in [
        (
            "/u/direct",
            "tag=filtered-$host;args=from=handler;hh=rewritten.example;xff=203.0.113.9, 198.51.100.1",
        ),
        (
            "/s/direct",
            "tag=filtered-$host;args=from=handler;hh=rewritten.example;xff=203.0.113.9, 198.51.100.1",
        ),
        (
            "/m/direct",
            "mc-seen:filtered-$host:from=handler:rewritten.example:203.0.113.9",
        ),
        (
            "/ep-u",
            "tag=filtered-$host;args=from=handler;hh=rewritten.example;xff=203.0.113.9, 198.51.100.1",
        ),
        (
            "/ep-s",
            "tag=filtered-$host;args=from=handler;hh=rewritten.example;xff=203.0.113.9, 198.51.100.1",
        ),
        (
            "/ep-m",
            "mc-seen:filtered-$host:from=handler:rewritten.example:203.0.113.9",
        ),
    ] {
        let (st, _, body) = send_h1(
            addr,
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .header(HOST, "h.example")
                .header("x-forwarded-for", "198.51.100.1")
                .header("x-test-mode", "modify")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "modify path {path} failed");
        assert_eq!(
            String::from_utf8_lossy(&body),
            expected,
            "modify path {path} mismatch"
        );
    }

    // 2. Delete mode: Host & X-Forwarded-For removed by handler -> `$http_host` becomes empty
    //    and `$proxy_add_x_forwarded_for` emits ONLY `remote_addr` (`198.51.100.1`), NOT
    //    `"198.51.100.1, 198.51.100.1"`.
    for (path, expected) in [
        (
            "/u/direct",
            "tag=filtered-$host;args=from=handler;hh=;xff=198.51.100.1",
        ),
        (
            "/s/direct",
            "tag=filtered-$host;args=from=handler;hh=;xff=198.51.100.1",
        ),
        ("/m/direct", "mc-seen:filtered-$host:from=handler::"),
        (
            "/ep-u",
            "tag=filtered-$host;args=from=handler;hh=;xff=198.51.100.1",
        ),
        (
            "/ep-s",
            "tag=filtered-$host;args=from=handler;hh=;xff=198.51.100.1",
        ),
        ("/ep-m", "mc-seen:filtered-$host:from=handler::"),
    ] {
        let (st, _, body) = send_h1(
            addr,
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .header(HOST, "h.example")
                .header("x-forwarded-for", "198.51.100.1")
                .header("x-test-mode", "delete")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "delete path {path} failed");
        assert_eq!(
            String::from_utf8_lossy(&body),
            expected,
            "delete path {path} mismatch"
        );
    }

    // 3. Verify `$proxy_add_x_forwarded_for` on both direct and `error_page` Memcached routes:
    //    - Handler adding X-Forwarded-For produces `"rewritten.example:203.0.113.9, 127.0.0.1"`
    //      (space -> 400 Bad Request, proving post-filter `x_forwarded_for` took effect).
    //    - Handler deleting incoming X-Forwarded-For produces `":127.0.0.1"` -> 200 OK.
    for path in ["/mx/direct", "/ep-mx"] {
        let (st_mod, _, _) = send_h1(
            addr,
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .header(HOST, "h.example")
                .header("x-test-mode", "modify")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(
            st_mod,
            StatusCode::BAD_REQUEST,
            "modify XFF on {path} must expand post-filter XFF with comma-space and reject key"
        );

        let (st_del, _, body_del) = send_h1(
            addr,
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .header(HOST, "h.example")
                .header("x-forwarded-for", "198.51.100.1")
                .header("x-test-mode", "delete")
                .body(Full::new(Bytes::new()))
                .expect("req"),
        )
        .await;
        assert_eq!(st_del, StatusCode::OK, "delete XFF on {path} must succeed");
        assert_eq!(
            String::from_utf8_lossy(&body_del),
            "mc-seen::198.51.100.1",
            "delete XFF on {path} must drop incoming XFF"
        );
    }

    handle.shutdown_gracefully().await.expect("shutdown");
    uwsgi_task.abort();
    scgi_task.abort();
    mc_task.abort();
}

#[tokio::test]
async fn ja4_peek_and_tls_handshake_share_single_deadline_and_release_permit() {
    let key = TestEd25519::generate();
    let mut params = CertificateParams::new(vec!["ja4.example".to_string()]).expect("params");
    params.serial_number = Some(SerialNumber::from(88u64));
    let cert = params.self_signed(&key).expect("self signed");
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let policy_spec = TlsPolicySpec {
        policy: TlsProfileKind::Compatible,
        ..TlsPolicySpec::default()
    };
    let loaded = load_certificate_from_der(
        "ja4-cert",
        vec![cert_der.clone()],
        key.pkcs8(),
        &policy_spec,
    )
    .expect("load cert");

    let mut cfg = Config {
        listeners: vec![ListenerConfig {
            id: "https".to_string(),
            bind: "127.0.0.1:0".parse().expect("addr"),
            protocol: ListenerProtocol::Https,
            tls_profile: Some("compat".to_string()),
            certificates: vec!["ja4-cert".to_string()],
            enable_ja4: true,
            ..ListenerConfig::default()
        }],
        limits: LimitsConfig {
            max_handshakes: 1,
            tls_handshake_timeout_ms: 250,
            ..LimitsConfig::default()
        },
        routes: vec![RouteConfig {
            id: Some("ok".to_string()),
            listener: "https".to_string(),
            host: "ja4.example".to_string(),
            path_prefix: Some("/".to_string()),
            action: RouteAction::FixedResponse {
                status: 200,
                body: "ok".to_string(),
                content_type: "text/plain".to_string(),
            },
            ..RouteConfig::default()
        }],
        ..Config::default()
    };
    cfg.tls_profiles.insert("compat".to_string(), policy_spec);

    let handle = ServerBuilder::new(cfg)
        .with_in_memory_certificate("ja4-cert", vec!["ja4.example".to_string()], loaded)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    let started = std::time::Instant::now();
    let strict_deadline = tokio::time::Instant::now() + Duration::from_millis(325);
    let mut stalled = TcpStream::connect(addr).await.expect("connect stalled");
    tokio::time::sleep(Duration::from_millis(150)).await;
    stalled
        .write_all(&[0x16, 0x03, 0x01, 0x00, 0x01, 0x00])
        .await
        .expect("write partial TLS record");
    let mut drain = [0u8; 64];
    let closed = tokio::time::timeout_at(strict_deadline, async {
        loop {
            match stalled.read(&mut drain).await {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                    ) =>
                {
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
    })
    .await
    .expect("server must close stalled JA4+TLS connection within 325ms (shared 250ms deadline)");
    closed.expect("clean disconnect on timeout");
    let elapsed = started.elapsed();
    assert!(
        elapsed <= Duration::from_millis(325),
        "shared JA4+TLS deadline must release handshake permit within 325ms (got {elapsed:?})"
    );

    let mut roots = RootCertStore::empty();
    roots.add(cert_der).expect("root");
    let client_cfg = client_config_with_roots(&TlsPolicy::compatible(), roots).expect("cfg");
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let good_tcp = TcpStream::connect(addr).await.expect("good tcp");
    connector
        .connect(ServerName::try_from("ja4.example").expect("sni"), good_tcp)
        .await
        .expect("permit must be released and usable immediately");

    handle.shutdown_gracefully().await.expect("shutdown");
}

struct HostRewritingHandler;

impl ProxyHandler for HostRewritingHandler {
    type Ctx = ();

    fn new_ctx(&self) -> Self::Ctx {}

    fn early_request_filter<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        req: &'a mut Request<RequestBody>,
    ) -> BoxFuture<'a, Option<Response<GateBody>>> {
        Box::pin(async move {
            if let Some(target) = req.headers().get("x-rewrite-host").cloned() {
                req.headers_mut().insert(HOST, target);
            }
            None
        })
    }

    fn handle_request<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        _req: Request<RequestBody>,
    ) -> BoxFuture<'a, Response<GateBody>> {
        Box::pin(async move {
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(GateBody::empty())
                .expect("resp")
        })
    }
}

#[tokio::test]
async fn cached_uwsgi_and_scgi_isolate_handler_rewritten_host_a_b_a() {
    let uwsgi_hits = Arc::new(AtomicUsize::new(0));
    let uwsgi_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind uwsgi");
    let uwsgi_addr = uwsgi_listener.local_addr().expect("addr");
    let uwsgi_hits_c = Arc::clone(&uwsgi_hits);
    let uwsgi_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = uwsgi_listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&uwsgi_hits_c);
            tokio::spawn(async move {
                let (_, _, vars, _) = read_uwsgi_request(&mut sock).await;
                let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                let h = vars.get("HTTP_HOST").map_or("", String::as_str);
                let payload = format!("uwsgi:{h}:hit={n}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: public, max-age=60\r\nContent-Length: {}\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let scgi_hits = Arc::new(AtomicUsize::new(0));
    let scgi_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind scgi");
    let scgi_addr = scgi_listener.local_addr().expect("addr");
    let scgi_hits_c = Arc::clone(&scgi_hits);
    let scgi_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = scgi_listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&scgi_hits_c);
            tokio::spawn(async move {
                let (pairs, _) = read_scgi_request(&mut sock).await;
                let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                let map: BTreeMap<_, _> = pairs.into_iter().collect();
                let h = map.get("HTTP_HOST").map_or("", String::as_str);
                let payload = format!("scgi:{h}:hit={n}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: public, max-age=60\r\nContent-Length: {}\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut cfg = Config {
        listeners: vec![http_listener_cfg()],
        uwsgi_upstreams: vec![UwsgiUpstreamConfig {
            id: "u".to_string(),
            endpoint: format!("tcp:{uwsgi_addr}"),
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            connect_timeout_ms: 1_000,
            response_timeout_ms: 2_000,
            max_connections: 8,
            max_response_header_bytes: 16_384,
            max_response_body_bytes: 65_536,
        }],
        scgi_upstreams: vec![ScgiUpstreamConfig {
            id: "s".to_string(),
            endpoint: format!("tcp:{scgi_addr}"),
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            connect_timeout_ms: 1_000,
            response_timeout_ms: 2_000,
            max_connections: 8,
            max_response_header_bytes: 16_384,
            max_response_body_bytes: 65_536,
        }],
        routes: vec![
            RouteConfig {
                id: Some("u_cached".to_string()),
                listener: "http".to_string(),
                host: "pub.example".to_string(),
                path_prefix: Some("/u".to_string()),
                action: RouteAction::Uwsgi {
                    upstream: "u".to_string(),
                    modifier1: 0,
                    modifier2: 0,
                    params: BTreeMap::new(),
                    cache: Some("gw_cache".to_string()),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("s_cached".to_string()),
                listener: "http".to_string(),
                host: "pub.example".to_string(),
                path_prefix: Some("/s".to_string()),
                action: RouteAction::Scgi {
                    upstream: "s".to_string(),
                    params: BTreeMap::new(),
                    cache: Some("gw_cache".to_string()),
                },
                ..RouteConfig::default()
            },
        ],
        ..Config::default()
    };
    cfg.caches.insert(
        "gw_cache".to_string(),
        CacheConfig {
            memory_max_bytes: 1024 * 1024,
            disk_dir: None,
            disk_max_bytes: 1024 * 1024,
            max_object_bytes: 65_536,
            collapsed_forwarding: false,
            read_while_writer: false,
            l2_write_policy: gateaegis_core::cache::CacheL2WritePolicy::Always,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        },
    );

    let handle = ServerBuilder::new(cfg)
        .with_handler(HostRewritingHandler)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    for (path, proto, hits) in [
        ("/u/same", "uwsgi", &uwsgi_hits),
        ("/s/same", "scgi", &scgi_hits),
    ] {
        // 1. Target host A -> MISS
        let (st1, hdr1, body1) = send_h1(
            addr,
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .header(HOST, "pub.example")
                .header("x-rewrite-host", "tenant-a.example")
                .body(Full::new(Bytes::new()))
                .expect("req1"),
        )
        .await;
        assert_eq!(st1, StatusCode::OK);
        assert_eq!(
            hdr1.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS")
        );
        assert_eq!(
            String::from_utf8_lossy(&body1),
            format!("{proto}:tenant-a.example:hit=1")
        );

        // 2. Same public URI, handler rewrites Host to B -> MUST BE MISS (isolated from A!)
        let (st2, hdr2, body2) = send_h1(
            addr,
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .header(HOST, "pub.example")
                .header("x-rewrite-host", "tenant-b.example")
                .body(Full::new(Bytes::new()))
                .expect("req2"),
        )
        .await;
        assert_eq!(st2, StatusCode::OK);
        assert_eq!(
            hdr2.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("MISS")
        );
        assert_eq!(
            String::from_utf8_lossy(&body2),
            format!("{proto}:tenant-b.example:hit=2")
        );

        // 3. Same public URI, handler rewrites Host back to A -> HIT returning A's cached body!
        let (st3, hdr3, body3) = send_h1(
            addr,
            Request::builder()
                .method(Method::GET)
                .uri(path)
                .header(HOST, "pub.example")
                .header("x-rewrite-host", "tenant-a.example")
                .body(Full::new(Bytes::new()))
                .expect("req3"),
        )
        .await;
        assert_eq!(st3, StatusCode::OK);
        assert_eq!(
            hdr3.get("x-cache").and_then(|v| v.to_str().ok()),
            Some("HIT")
        );
        assert_eq!(body3, body1);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    handle.shutdown_gracefully().await.expect("shutdown");
    uwsgi_task.abort();
    scgi_task.abort();
}

#[tokio::test]
async fn uwsgi_and_scgi_unsafe_methods_invalidate_cross_route_location_caches() {
    let movie_hits = Arc::new(AtomicUsize::new(0));
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind origin");
    let origin_addr = origin_listener.local_addr().expect("addr");
    let movie_hits_c = Arc::clone(&movie_hits);
    let origin_task = tokio::spawn(async move {
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        loop {
            let Ok((stream, _)) = origin_listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&movie_hits_c);
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                        let body = format!("movie-v{n}");
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "text/plain")
                                .header("cache-control", "public, max-age=120")
                                .body(Full::new(Bytes::from(body)))
                                .expect("resp"),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let uwsgi_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind uwsgi");
    let uwsgi_addr = uwsgi_listener.local_addr().expect("addr");
    let uwsgi_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = uwsgi_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = read_uwsgi_request(&mut sock).await;
                let resp =
                    "HTTP/1.1 201 Created\r\nLocation: /movie\r\nContent-Length: 2\r\n\r\nok";
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let scgi_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind scgi");
    let scgi_addr = scgi_listener.local_addr().expect("addr");
    let scgi_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = scgi_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = read_scgi_request(&mut sock).await;
                let resp = "HTTP/1.1 201 Created\r\nContent-Location: /movie\r\nContent-Length: 2\r\n\r\nok";
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut cfg = Config {
        listeners: vec![http_listener_cfg()],
        upstreams: vec![UpstreamConfig {
            id: "media_origin".to_string(),
            endpoints: vec![UpstreamEndpointConfig {
                addr: origin_addr.to_string(),
                weight: 1,
                backup: false,
                down: false,
                slow_start_ms: 0,
            }],
            allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            ..UpstreamConfig::default()
        }],
        uwsgi_upstreams: vec![UwsgiUpstreamConfig {
            id: "u_edit".to_string(),
            endpoint: format!("tcp:{uwsgi_addr}"),
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            connect_timeout_ms: 1_000,
            response_timeout_ms: 2_000,
            max_connections: 8,
            max_response_header_bytes: 16_384,
            max_response_body_bytes: 65_536,
        }],
        scgi_upstreams: vec![ScgiUpstreamConfig {
            id: "s_edit".to_string(),
            endpoint: format!("tcp:{scgi_addr}"),
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            connect_timeout_ms: 1_000,
            response_timeout_ms: 2_000,
            max_connections: 8,
            max_response_header_bytes: 16_384,
            max_response_body_bytes: 65_536,
        }],
        routes: vec![
            RouteConfig {
                id: Some("movie".to_string()),
                listener: "http".to_string(),
                host: "gw.example".to_string(),
                path_prefix: Some("/movie".to_string()),
                action: RouteAction::Proxy {
                    upstream: "media_origin".to_string(),
                    cache: Some("cache_b".to_string()),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("uwsgi_edit".to_string()),
                listener: "http".to_string(),
                host: "gw.example".to_string(),
                path_prefix: Some("/uwsgi-edit".to_string()),
                action: RouteAction::Uwsgi {
                    upstream: "u_edit".to_string(),
                    modifier1: 0,
                    modifier2: 0,
                    params: BTreeMap::new(),
                    cache: None,
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("scgi_edit".to_string()),
                listener: "http".to_string(),
                host: "gw.example".to_string(),
                path_prefix: Some("/scgi-edit".to_string()),
                action: RouteAction::Scgi {
                    upstream: "s_edit".to_string(),
                    params: BTreeMap::new(),
                    cache: None,
                },
                ..RouteConfig::default()
            },
        ],
        ..Config::default()
    };
    cfg.caches.insert(
        "cache_b".to_string(),
        CacheConfig {
            memory_max_bytes: 1024 * 1024,
            disk_dir: None,
            disk_max_bytes: 0,
            max_object_bytes: 256 * 1024,
            collapsed_forwarding: true,
            read_while_writer: false,
            l2_write_policy: gateaegis_core::cache::CacheL2WritePolicy::Never,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        },
    );

    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // 1. Prime GET /movie into cache_b -> v1 (MISS then HIT).
    let (st1, hdr1, b1) = send_h1(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/movie")
            .header(HOST, "gw.example")
            .body(Full::new(Bytes::new()))
            .expect("req1"),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(
        hdr1.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(b1.as_ref(), b"movie-v1");

    let (st1h, hdr1h, b1h) = send_h1(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/movie")
            .header(HOST, "gw.example")
            .body(Full::new(Bytes::new()))
            .expect("req1h"),
    )
    .await;
    assert_eq!(st1h, StatusCode::OK);
    assert_eq!(
        hdr1h.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("HIT")
    );
    assert_eq!(b1h.as_ref(), b"movie-v1");

    // 2. Uncached uWSGI POST /uwsgi-edit returns 201 + Location: /movie -> invalidates cache_b!
    let (stu, _, _) = send_h1(
        addr,
        Request::builder()
            .method(Method::POST)
            .uri("/uwsgi-edit")
            .header(HOST, "gw.example")
            .body(Full::new(Bytes::from_static(b"update")))
            .expect("uwsgi post"),
    )
    .await;
    assert_eq!(stu, StatusCode::CREATED);

    let (st2, hdr2, b2) = send_h1(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/movie")
            .header(HOST, "gw.example")
            .body(Full::new(Bytes::new()))
            .expect("req2"),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(
        hdr2.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(b2.as_ref(), b"movie-v2");

    // 3. Uncached SCGI POST /scgi-edit returns 201 + Content-Location: /movie -> invalidates cache_b!
    let (sts, _, _) = send_h1(
        addr,
        Request::builder()
            .method(Method::POST)
            .uri("/scgi-edit")
            .header(HOST, "gw.example")
            .body(Full::new(Bytes::from_static(b"update2")))
            .expect("scgi post"),
    )
    .await;
    assert_eq!(sts, StatusCode::CREATED);

    let (st3, hdr3, b3) = send_h1(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/movie")
            .header(HOST, "gw.example")
            .body(Full::new(Bytes::new()))
            .expect("req3"),
    )
    .await;
    assert_eq!(st3, StatusCode::OK);
    assert_eq!(
        hdr3.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(b3.as_ref(), b"movie-v3");

    handle.shutdown_gracefully().await.expect("shutdown");
    origin_task.abort();
    uwsgi_task.abort();
    scgi_task.abort();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn uwsgi_and_scgi_break_key_template_location_invalidation() {
    let u_ver = Arc::new(AtomicUsize::new(1));
    let s_ver = Arc::new(AtomicUsize::new(1));

    let u_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind uwsgi");
    let u_addr = u_listener.local_addr().expect("addr");
    let u_ver_srv = Arc::clone(&u_ver);
    let s_ver_from_u = Arc::clone(&s_ver);
    let u_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = u_listener.accept().await else {
                break;
            };
            let uv = Arc::clone(&u_ver_srv);
            let sv = Arc::clone(&s_ver_from_u);
            tokio::spawn(async move {
                let (_, _, vars, _) = read_uwsgi_request(&mut sock).await;
                let method = vars.get("REQUEST_METHOD").map_or("", String::as_str);
                let resp = if method == "PUT" {
                    sv.fetch_add(1, Ordering::AcqRel);
                    "HTTP/1.1 200 OK\r\nLocation: /s/item\r\nContent-Length: 2\r\n\r\nok"
                        .to_string()
                } else {
                    let v = uv.load(Ordering::Acquire);
                    let body = format!("uwsgi-v{v}");
                    format!(
                        "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=300\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let s_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind scgi");
    let s_addr = s_listener.local_addr().expect("addr");
    let s_ver_srv = Arc::clone(&s_ver);
    let u_ver_from_s = Arc::clone(&u_ver);
    let s_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = s_listener.accept().await else {
                break;
            };
            let sv = Arc::clone(&s_ver_srv);
            let uv = Arc::clone(&u_ver_from_s);
            tokio::spawn(async move {
                let (pairs, _) = read_scgi_request(&mut sock).await;
                let map: BTreeMap<_, _> = pairs.into_iter().collect();
                let method = map.get("REQUEST_METHOD").map_or("", String::as_str);
                let resp = if method == "PUT" {
                    uv.fetch_add(1, Ordering::AcqRel);
                    "Status: 200 OK\r\nLocation: /u/item\r\nContent-Length: 2\r\n\r\nok".to_string()
                } else {
                    let v = sv.load(Ordering::Acquire);
                    let body = format!("scgi-v{v}");
                    format!(
                        "Status: 200 OK\r\nCache-Control: public, max-age=300\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut cfg = Config {
        listeners: vec![http_listener_cfg()],
        uwsgi_upstreams: vec![UwsgiUpstreamConfig {
            id: "u".into(),
            endpoint: format!("tcp:{u_addr}"),
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".into()],
            connect_timeout_ms: 1_000,
            response_timeout_ms: 2_000,
            max_connections: 4,
            max_response_header_bytes: 16_384,
            max_response_body_bytes: 65_536,
        }],
        scgi_upstreams: vec![ScgiUpstreamConfig {
            id: "s".into(),
            endpoint: format!("tcp:{s_addr}"),
            allow_private_ips: false,
            allowed_cidrs: vec!["127.0.0.1/32".into()],
            connect_timeout_ms: 1_000,
            response_timeout_ms: 2_000,
            max_connections: 4,
            max_response_header_bytes: 16_384,
            max_response_body_bytes: 65_536,
        }],
        routes: vec![
            RouteConfig {
                id: Some("u_cached".into()),
                listener: "http".into(),
                host: "gw.example".into(),
                path_prefix: Some("/u/".into()),
                rewrites: vec![gateaegis_core::acl::RewriteRuleConfig {
                    pattern: "^/u/(.*)$".into(),
                    replacement: "/gw-u/$1".into(),
                    flag: gateaegis_core::acl::RewriteFlag::Break,
                }],
                cache_rules: gateaegis_core::cache::RouteCacheRules {
                    key_template: Some("cache=$uri".into()),
                    ..gateaegis_core::cache::RouteCacheRules::default()
                },
                action: RouteAction::Uwsgi {
                    upstream: "u".into(),
                    modifier1: 0,
                    modifier2: 0,
                    params: BTreeMap::new(),
                    cache: Some("gw_cache".into()),
                },
                ..RouteConfig::default()
            },
            RouteConfig {
                id: Some("s_cached".into()),
                listener: "http".into(),
                host: "gw.example".into(),
                path_prefix: Some("/s/".into()),
                rewrites: vec![gateaegis_core::acl::RewriteRuleConfig {
                    pattern: "^/s/(.*)$".into(),
                    replacement: "/gw-s/$1".into(),
                    flag: gateaegis_core::acl::RewriteFlag::Break,
                }],
                cache_rules: gateaegis_core::cache::RouteCacheRules {
                    key_template: Some("cache=$uri".into()),
                    ..gateaegis_core::cache::RouteCacheRules::default()
                },
                action: RouteAction::Scgi {
                    upstream: "s".into(),
                    params: BTreeMap::new(),
                    cache: Some("gw_cache".into()),
                },
                ..RouteConfig::default()
            },
        ],
        ..Config::default()
    };
    cfg.caches.insert(
        "gw_cache".into(),
        CacheConfig {
            memory_max_bytes: 256 * 1024,
            disk_dir: None,
            disk_max_bytes: 0,
            max_object_bytes: 64 * 1024,
            collapsed_forwarding: true,
            read_while_writer: false,
            l2_write_policy: gateaegis_core::cache::CacheL2WritePolicy::Never,
            max_vary_variants: 4,
            encrypt_l2_at_rest: false,
            l2_key_file: None,
            origin_shield_upstream: None,
            distributed_purge_dir: None,
        },
    );

    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // Warm uWSGI `/u/item` and SCGI `/s/item`.
    let (_, uwsgi_hdr_initial, uwsgi_body_initial) = send_h1(
        addr,
        Request::builder()
            .uri("/u/item")
            .header(HOST, "gw.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        uwsgi_hdr_initial
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(uwsgi_body_initial.as_ref(), b"uwsgi-v1");

    let (_, scgi_hdr_initial, scgi_body_initial) = send_h1(
        addr,
        Request::builder()
            .uri("/s/item")
            .header(HOST, "gw.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        scgi_hdr_initial
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    assert_eq!(scgi_body_initial.as_ref(), b"scgi-v1");

    // SCGI PUT `/s/publish` returns `Location: /u/item` -> invalidates uWSGI post-break `$uri` key!
    let (scgi_put_status, _, _) = send_h1(
        addr,
        Request::builder()
            .method(Method::PUT)
            .uri("/s/publish")
            .header(HOST, "gw.example")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(scgi_put_status, StatusCode::OK);

    let (_, uwsgi_hdr_after, uwsgi_body_after) = send_h1(
        addr,
        Request::builder()
            .uri("/u/item")
            .header(HOST, "gw.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        uwsgi_hdr_after.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "SCGI Location must invalidate uWSGI break + key_template=$uri cache entry"
    );
    assert_eq!(uwsgi_body_after.as_ref(), b"uwsgi-v2");

    // uWSGI PUT `/u/publish` returns `Location: /s/item` -> invalidates SCGI post-break `$uri` key!
    let (uwsgi_put_status, _, _) = send_h1(
        addr,
        Request::builder()
            .method(Method::PUT)
            .uri("/u/publish")
            .header(HOST, "gw.example")
            .body(Full::new(Bytes::new()))
            .expect("put"),
    )
    .await;
    assert_eq!(uwsgi_put_status, StatusCode::OK);

    let (_, scgi_hdr_after, scgi_body_after) = send_h1(
        addr,
        Request::builder()
            .uri("/s/item")
            .header(HOST, "gw.example")
            .body(Full::new(Bytes::new()))
            .expect("req"),
    )
    .await;
    assert_eq!(
        scgi_hdr_after.get("x-cache").and_then(|v| v.to_str().ok()),
        Some("MISS"),
        "uWSGI Location must invalidate SCGI break + key_template=$uri cache entry"
    );
    assert_eq!(scgi_body_after.as_ref(), b"scgi-v2");

    handle.shutdown_gracefully().await.expect("shutdown");
    u_task.abort();
    s_task.abort();
}
