//! Live proxy coverage for PL-13 adaptive admission.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use gateaegis_core::{Config, ServerBuilder};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};

async fn spawn_delayed_backend(delay: Duration, hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("backend bind");
    let addr = listener.local_addr().expect("backend address");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits);
            tokio::spawn(async move {
                let service = service_fn(move |_req: Request<hyper::body::Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(delay).await;
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

async fn request(addr: SocketAddr) -> StatusCode {
    request_method(addr, "GET", Bytes::new()).await
}

async fn request_method(addr: SocketAddr, method: &str, body: Bytes) -> StatusCode {
    let stream = TcpStream::connect(addr).await.expect("proxy connect");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("proxy handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let req = Request::builder()
        .method(method)
        .uri("/adaptive")
        .header("host", "adaptive.test")
        .body(Full::new(body))
        .expect("request");
    let response = sender.send_request(req).await.expect("proxy response");
    let status = response.status();
    let _ = response.collect().await.expect("proxy body");
    status
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adaptive_admission_is_enforced_in_live_proxy_path() {
    let hits = Arc::new(AtomicUsize::new(0));
    let backend = spawn_delayed_backend(Duration::from_millis(200), Arc::clone(&hits)).await;
    let config = Config::from_toml_str(&format!(
        r#"
[[listeners]]
id = "http"
bind = "127.0.0.1:0"
protocol = "http"

[[upstreams]]
id = "api"
allow_private_ips = true
retry = {{ max_retries = 0 }}
endpoints = [{{ addr = "{backend}" }}]

[upstreams.adaptive]
enabled = true
min_concurrency = 1
initial_concurrency = 1
max_concurrency = 1
queue_capacity = 0
queue_timeout_ms = 0
deadline_ms = 1000
min_samples = 1

[[routes]]
listener = "http"
host = "*"
path_prefix = "/"
action = {{ type = "proxy", upstream = "api" }}
"#
    ))
    .expect("adaptive config");
    let handle = ServerBuilder::new(config)
        .build()
        .expect("server build")
        .start()
        .await
        .expect("server start");
    let proxy = handle.bound_listeners()[0].local_addr;

    let first = tokio::spawn(request(proxy));
    for _ in 0..100 {
        if hits.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "first request reached backend"
    );

    let second_status = request(proxy).await;
    assert_eq!(second_status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(first.await.expect("first join"), StatusCode::OK);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let upstreams = handle.list_upstreams();
    let adaptive = upstreams
        .iter()
        .find(|upstream| upstream.id == "api")
        .and_then(|upstream| upstream.adaptive)
        .expect("adaptive status");
    assert!(adaptive.rejected >= 1);
    let prometheus = handle
        .metrics()
        .render_prometheus_with_upstreams(&upstreams);
    assert!(prometheus.contains("gateaegis_upstream_adaptive_rejected_total"));
}

#[tokio::test]
async fn hedging_obeys_observation_mode_retry_budget_and_body_safety() {
    for (mode, budget, deadline, expected) in [
        ("observe", 100, 1, 1),
        ("enforce", 0, 1000, 1),
        ("enforce", 100, 1000, 2),
    ] {
        let hits = Arc::new(AtomicUsize::new(0));
        let left = spawn_delayed_backend(Duration::from_millis(100), Arc::clone(&hits)).await;
        let right = spawn_delayed_backend(Duration::from_millis(100), Arc::clone(&hits)).await;
        let config = Config::from_toml_str(&format!(
            r#"
[[listeners]]
id="local"
protocol="http"
bind="127.0.0.1:0"
[[upstreams]]
id="api"
allow_private_ips=true
endpoints=[{{addr="{left}"}},{{addr="{right}"}}]
retry={{max_retries=1,retry_budget_percent=100}}
[upstreams.adaptive]
enabled=true
mode="{mode}"
deadline_ms={deadline}
hedge_delay_ms=10
max_hedges=1
retry_budget_percent={budget}
[[routes]]
listener="local"
host="*"
path_prefix="/"
action={{type="proxy",upstream="api"}}
"#
        ))
        .expect("config");
        let handle = ServerBuilder::new(config)
            .build()
            .expect("build")
            .start()
            .await
            .expect("start");
        let addr = handle.bound_listeners()[0].local_addr;
        assert_eq!(request(addr).await, StatusCode::OK);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            expected,
            "mode={mode},budget={budget}"
        );
        assert_eq!(
            request_method(addr, "POST", Bytes::new()).await,
            StatusCode::OK
        );
        assert_eq!(
            request_method(addr, "PUT", Bytes::from_static(b"data")).await,
            StatusCode::OK
        );
        assert_eq!(hits.load(Ordering::SeqCst), expected + 2);
        handle.shutdown_gracefully().await.expect("shutdown");
    }
}
