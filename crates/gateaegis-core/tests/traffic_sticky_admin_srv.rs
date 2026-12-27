//! Traffic control integration tests: `map`, `geo`, `split_clients`, `valid_referers`, async `mirror`,
//! `backup`/`down`/HMAC `sticky_cookie`, Dynamic Upstream Admin API, and live UDP DNS SRV.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use gateaegis_core::{AdminClient, Config, ServerBuilder, UpstreamMutationOp};
use gateaegis_platform::AdminEndpoint;
use http::header::{COOKIE, HOST, REFERER, SET_COOKIE};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;

async fn spawn_http_backend(
    tag: &'static str,
    delay: Duration,
    hits: Arc<AtomicUsize>,
    last_path: Option<Arc<Mutex<String>>>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits);
            let last_path = last_path.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let hits = Arc::clone(&hits);
                    let last_path = last_path.clone();
                    async move {
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        hits.fetch_add(1, Ordering::SeqCst);
                        if let Some(lp) = &last_path {
                            *lp.lock().await = req.uri().path().to_string();
                        }
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("x-backend", tag)
                            .body(Full::new(Bytes::from_static(tag.as_bytes())))
                            .expect("resp");
                        Ok::<_, core::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

async fn send_h1(
    addr: SocketAddr,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, http::HeaderMap, String) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("h1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder()
        .method("GET")
        .uri(path)
        .header(HOST, "demo.test");
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Full::new(Bytes::new())).expect("req");
    let resp = sender.send_request(req).await.expect("send");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    (status, headers, String::from_utf8_lossy(&body).to_string())
}

#[tokio::test]
async fn map_geo_split_clients_canary_upstream_and_valid_referers_work() {
    let stable_hits = Arc::new(AtomicUsize::new(0));
    let canary_hits = Arc::new(AtomicUsize::new(0));
    let stable_addr =
        spawn_http_backend("stable", Duration::ZERO, Arc::clone(&stable_hits), None).await;
    let canary_addr =
        spawn_http_backend("canary", Duration::ZERO, Arc::clone(&canary_hits), None).await;

    let toml = format!(
        r#"
[[listeners]]
id = "http"
bind = "127.0.0.1:0"
protocol = "http"

[[upstreams]]
id = "stable"
allow_private_ips = true
endpoints = [{{ addr = "{stable_addr}", weight = 1 }}]

[[upstreams]]
id = "canary"
allow_private_ips = true
endpoints = [{{ addr = "{canary_addr}", weight = 1 }}]

[geos.client_zone]
default = "external"
entries = [
  {{ cidr = "127.0.0.0/8", value = "loopback" }},
  {{ cidr = "127.0.0.1/32", value = "local-exact" }},
]

[maps.target_pool]
source = "$http_x_release"
default = "stable"
entries = [
  {{ pattern = "canary", value = "canary" }},
]

[split_clients.ab_bucket]
source = "$uri"
buckets = [
  {{ percent = 50.0, value = "group-a" }},
  {{ value = "group-b" }},
]

[[routes]]
listener = "http"
host = "demo.test"
path_prefix = "/"
upstream_var = "target_pool"
valid_referers = {{ allow_none = true, allow_server_names = true, allowed_hosts = ["*.trusted.example"] }}
add_headers = [
  {{ name = "X-Zone", value = "$client_zone" }},
  {{ name = "X-AB", value = "$ab_bucket" }},
]
action = {{ type = "proxy", upstream = "stable" }}
"#
    );

    let cfg = Config::from_toml_str(&toml).expect("valid config");
    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // 1. Default route hits `stable`, expands longest-prefix `geo` (`/32` wins over `/8`) & `split_clients`.
    let (status, hdrs, body) = send_h1(addr, "/items", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "stable");
    assert_eq!(
        hdrs.get("x-zone").and_then(|v| v.to_str().ok()),
        Some("local-exact")
    );
    let ab = hdrs.get("x-ab").and_then(|v| v.to_str().ok()).unwrap_or("");
    assert!(ab == "group-a" || ab == "group-b");

    // 2. `map` reads `$http_x_release = canary` -> `upstream_var` routes dynamically to `canary`.
    let (status, _, body) = send_h1(addr, "/items", &[("x-release", "canary")]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "canary");

    // 3. `valid_referers` rejects unauthorized hotlink referer and permits `*.trusted.example`.
    let (status, _, _) = send_h1(
        addr,
        "/items",
        &[(REFERER.as_str(), "https://evil.example/steal")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, body) = send_h1(
        addr,
        "/items",
        &[(REFERER.as_str(), "https://app.trusted.example/ok")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "stable");

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn async_mirror_shadows_traffic_without_blocking_primary() {
    let primary_hits = Arc::new(AtomicUsize::new(0));
    let shadow_hits = Arc::new(AtomicUsize::new(0));
    let shadow_path = Arc::new(Mutex::new(String::new()));

    let primary_addr =
        spawn_http_backend("primary", Duration::ZERO, Arc::clone(&primary_hits), None).await;
    let shadow_addr = spawn_http_backend(
        "shadow",
        Duration::from_millis(200),
        Arc::clone(&shadow_hits),
        Some(Arc::clone(&shadow_path)),
    )
    .await;

    let toml = format!(
        r#"
[[listeners]]
id = "http"
bind = "127.0.0.1:0"
protocol = "http"

[[upstreams]]
id = "primary"
allow_private_ips = true
endpoints = [{{ addr = "{primary_addr}", weight = 1 }}]

[[upstreams]]
id = "shadow"
allow_private_ips = true
endpoints = [{{ addr = "{shadow_addr}", weight = 1 }}]

[[routes]]
listener = "http"
host = "demo.test"
path_prefix = "/"
mirror = {{ upstream = "shadow", uri = "/shadow-copy", sample_percent = 100, max_in_flight = 8 }}
action = {{ type = "proxy", upstream = "primary" }}
"#
    );

    let cfg = Config::from_toml_str(&toml).expect("cfg");
    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    let t0 = Instant::now();
    let (status, _, body) = send_h1(addr, "/orders", &[]).await;
    let elapsed = t0.elapsed();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "primary");
    assert!(
        elapsed < Duration::from_millis(180),
        "slow mirror must never block primary response (took {elapsed:?})"
    );

    // Wait for async mirror task to finish hitting the shadow backend.
    let deadline = Instant::now() + Duration::from_secs(2);
    while shadow_hits.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(shadow_hits.load(Ordering::SeqCst), 1);
    assert_eq!(*shadow_path.lock().await, "/shadow-copy");

    handle.shutdown_gracefully().await.expect("shutdown");
}

#[tokio::test]
async fn backup_down_and_hmac_sticky_cookie_work() {
    let ep1_addr =
        spawn_http_backend("ep1", Duration::ZERO, Arc::new(AtomicUsize::new(0)), None).await;
    let ep2_addr =
        spawn_http_backend("ep2", Duration::ZERO, Arc::new(AtomicUsize::new(0)), None).await;
    let backup_addr = spawn_http_backend(
        "backup",
        Duration::ZERO,
        Arc::new(AtomicUsize::new(0)),
        None,
    )
    .await;
    let down_addr =
        spawn_http_backend("down", Duration::ZERO, Arc::new(AtomicUsize::new(0)), None).await;

    let toml = format!(
        r#"
[[listeners]]
id = "http"
bind = "127.0.0.1:0"
protocol = "http"

[[upstreams]]
id = "app"
allow_private_ips = true
lb_policy = "weighted_rr"
sticky_cookie = {{ name = "GA_STICKY", secret = "sticky-test-secret", secure = false }}
endpoints = [
  {{ addr = "{ep1_addr}", weight = 1 }},
  {{ addr = "{ep2_addr}", weight = 1 }},
  {{ addr = "{backup_addr}", weight = 1, backup = true }},
  {{ addr = "{down_addr}", weight = 1, down = true }},
]

[[routes]]
listener = "http"
host = "demo.test"
path_prefix = "/"
action = {{ type = "proxy", upstream = "app" }}
"#
    );

    let cfg = Config::from_toml_str(&toml).expect("cfg");
    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let addr = handle.bound_listeners()[0].local_addr;

    // 1. Initial request hits primary (`ep1` or `ep2`, never `backup` or `down`) and sets HMAC cookie.
    let (status, hdrs, first_backend) = send_h1(addr, "/session", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(first_backend == "ep1" || first_backend == "ep2");
    let set_cookie = hdrs
        .get(SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .expect("Set-Cookie emitted");
    assert!(set_cookie.starts_with("GA_STICKY="));
    let cookie_pair = set_cookie.split(';').next().expect("cookie kv");

    // 2. Replaying the signed cookie pins 100% of subsequent requests to `first_backend` without re-issuing Set-Cookie.
    for _ in 0..5 {
        let (st, h, b) = send_h1(addr, "/session", &[(COOKIE.as_str(), cookie_pair)]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(b, first_backend);
        assert!(
            h.get(SET_COOKIE).is_none(),
            "already pinned cookie should not be re-emitted"
        );
    }

    // 3. Tampered cookie is rejected and triggers a fresh valid Set-Cookie.
    let (st, h, _) = send_h1(
        addr,
        "/session",
        &[(COOKIE.as_str(), "GA_STICKY=ZmFrZQ.badmac")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(h.get(SET_COOKIE).is_some());

    // 4. Mark both primary endpoints down -> automatic failover to `backup`!
    handle
        .mutate_upstream(
            "app",
            UpstreamMutationOp::Update {
                address: ep1_addr.to_string(),
                weight: None,
                backup: None,
                down: Some(true),
            },
        )
        .expect("down ep1");
    handle
        .mutate_upstream(
            "app",
            UpstreamMutationOp::Update {
                address: ep2_addr.to_string(),
                weight: None,
                backup: None,
                down: Some(true),
            },
        )
        .expect("down ep2");

    let (st, _, b) = send_h1(addr, "/session", &[(COOKIE.as_str(), cookie_pair)]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(b, "backup");

    handle.shutdown_gracefully().await.expect("shutdown");
}

async fn spawn_mock_dns_srv_server(target_host: &'static str, target_port: u16) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp dns");
    let addr = sock.local_addr().expect("dns addr");
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            if n < 12 {
                continue;
            }
            let tx_id = [buf[0], buf[1]];
            // Copy question section starting at byte 12 until QTYPE(2)+QCLASS(2).
            let mut pos = 12usize;
            while pos < n && buf[pos] != 0 {
                let len = usize::from(buf[pos]);
                pos += 1 + len;
            }
            if pos + 5 > n {
                continue;
            }
            let q_end = pos + 5;
            let question = &buf[12..q_end];

            let mut resp = Vec::with_capacity(128);
            resp.extend_from_slice(&tx_id);
            resp.extend_from_slice(&0x8180u16.to_be_bytes()); // standard response, NOERROR
            resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
            resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(question);

            // Answer: compression pointer to offset 12 (0xC00C)
            resp.extend_from_slice(&[0xc0, 0x0c]);
            resp.extend_from_slice(&33u16.to_be_bytes()); // TYPE=SRV
            resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS=IN
            resp.extend_from_slice(&30u32.to_be_bytes()); // TTL=30s

            let mut target_wire = Vec::new();
            for label in target_host.split('.') {
                target_wire.push(u8::try_from(label.len()).expect("label len"));
                target_wire.extend_from_slice(label.as_bytes());
            }
            target_wire.push(0);

            let rdlength = u16::try_from(6 + target_wire.len()).expect("rdlen");
            resp.extend_from_slice(&rdlength.to_be_bytes());
            resp.extend_from_slice(&10u16.to_be_bytes()); // priority
            resp.extend_from_slice(&5u16.to_be_bytes()); // weight
            resp.extend_from_slice(&target_port.to_be_bytes()); // port
            resp.extend_from_slice(&target_wire);

            let _ = sock.send_to(&resp, peer).await;
        }
    });
    addr
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn dynamic_upstream_admin_api_and_live_dns_srv_discovery_work() {
    let ep1_addr = spawn_http_backend(
        "dyn-v1",
        Duration::ZERO,
        Arc::new(AtomicUsize::new(0)),
        None,
    )
    .await;
    let ep2_addr = spawn_http_backend(
        "dyn-v2",
        Duration::ZERO,
        Arc::new(AtomicUsize::new(0)),
        None,
    )
    .await;
    let srv_backend_addr = spawn_http_backend(
        "srv-ep",
        Duration::ZERO,
        Arc::new(AtomicUsize::new(0)),
        None,
    )
    .await;
    let dns_addr = spawn_mock_dns_srv_server("localhost", srv_backend_addr.port()).await;

    let token_dir = std::env::temp_dir().join(format!(
        "gateaegis-traffic-admin-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    std::fs::create_dir_all(&token_dir).expect("mkdir");
    let token_file = token_dir.join("admin.token");
    let token_file_toml = token_file.display().to_string().replace('\\', "/");

    let toml = format!(
        r#"
[admin]
type = "loopback_token"
bind = "127.0.0.1:0"
token_file = "{token_file_toml}"

[[listeners]]
id = "http"
bind = "127.0.0.1:0"
protocol = "http"

[[upstreams]]
id = "dyn"
allow_private_ips = true
endpoints = [{{ addr = "{ep1_addr}", weight = 1 }}]

[[upstreams]]
id = "srv_pool"
allow_private_ips = true
srv_service = "_http._tcp.svc.internal"
dns_server = "{dns_addr}"
srv_refresh_secs = 5

[[routes]]
listener = "http"
host = "demo.test"
path_prefix = "/dyn"
action = {{ type = "proxy", upstream = "dyn" }}

[[routes]]
listener = "http"
host = "demo.test"
path_prefix = "/srv"
action = {{ type = "proxy", upstream = "srv_pool" }}
"#
    );

    let cfg = Config::from_toml_str(&toml).expect("cfg");
    let handle = ServerBuilder::new(cfg)
        .build()
        .expect("build")
        .start()
        .await
        .expect("start");
    let http_addr = handle.bound_listeners()[0].local_addr;
    let admin_addr = handle
        .bound_admin()
        .expect("admin bound")
        .local_addr
        .expect("admin addr");

    // 1. Live DNS SRV discovery works on the very first request (empty static endpoints)!
    let (st, _, body) = send_h1(http_addr, "/srv/ping", &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "srv-ep");

    // 2. Dynamic Upstream Admin API mutates `dyn` live without reload!
    let client = AdminClient::new(AdminEndpoint::LoopbackToken {
        bind: admin_addr,
        token_file: token_file.clone(),
    })
    .expect("admin client");

    let summaries = client.list_upstreams().await.expect("list upstreams");
    assert!(
        summaries
            .iter()
            .any(|s| s.id == "dyn" && s.endpoints.len() == 1)
    );
    assert!(
        summaries
            .iter()
            .any(|s| s.id == "srv_pool" && s.endpoints.len() == 1)
    );

    // Add `ep2`, drain `ep1`, then verify live traffic immediately shifts to `dyn-v2`!
    let added = client
        .mutate_upstream(
            "dyn",
            UpstreamMutationOp::Add {
                address: ep2_addr.to_string(),
                weight: 2,
                backup: false,
                down: false,
                slow_start_ms: 0,
            },
        )
        .await
        .expect("add ep2");
    assert_eq!(added.endpoints.len(), 2);

    let updated = client
        .mutate_upstream(
            "dyn",
            UpstreamMutationOp::Update {
                address: ep1_addr.to_string(),
                weight: None,
                backup: None,
                down: Some(true),
            },
        )
        .await
        .expect("down ep1");
    assert!(
        updated
            .endpoints
            .iter()
            .any(|e| e.address == ep1_addr.to_string() && e.down)
    );

    let (st, _, body) = send_h1(http_addr, "/dyn/check", &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "dyn-v2");

    let removed = client
        .mutate_upstream(
            "dyn",
            UpstreamMutationOp::Remove {
                address: ep1_addr.to_string(),
            },
        )
        .await
        .expect("remove ep1");
    assert_eq!(removed.endpoints.len(), 1);
    assert_eq!(removed.endpoints[0].address, ep2_addr.to_string());

    handle.shutdown_gracefully().await.expect("shutdown");
    let _ = std::fs::remove_dir_all(&token_dir);
}
