//! Live tests for request-bound tokenizer hints and the engine selection they inform.
#![allow(clippy::expect_used)]

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use bytes::Bytes;
use gateaegis_core::{Config, GateBody, ServerBuilder, ServerHandle};
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const CHAT: &str = "/v1/chat/completions";
const MODEL: &str = "chat-test";
const TENANT: &str = "team-a";
const REVISION: &str = "chat-small-v1";
const EPOCH: &str = "1735341234.1000001";
const TENANT_HEADER: &str = "x-gateaegis-kv-tenant";
const REVISION_HEADER: &str = "x-gateaegis-kv-revision";
const BODY: &str = r#"{"model":"chat-test","messages":[{"role":"user","content":"synthetic prefix"}],"max_tokens":8}"#;
const TIMEOUT: Duration = Duration::from_secs(5);

struct Mock {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_mock<F, Fut>(handler: F) -> Mock
where
    F: Fn(Request<Incoming>) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Response<GateBody>> + Send,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("mock bind");
    let addr = listener.local_addr().expect("mock address");
    let task = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let handler = handler.clone();
            tokio::spawn(async move {
                let service = service_fn(move |request| {
                    let response = handler(request);
                    async move { Ok::<_, Infallible>(response.await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(socket), service)
                    .await;
            });
        }
    });
    Mock { addr, task }
}

async fn worker(name: &'static str, kv_usage: f64, running: Arc<AtomicU32>) -> Mock {
    spawn_mock(move |request| {
        let running = running.load(Ordering::Relaxed);
        async move {
            if request.uri().path() == "/metrics" {
                let labels = format!(r#"{{model_name="{MODEL}",engine="0"}}"#);
                return Response::new(GateBody::full(format!(
                    "vllm:num_requests_running{labels} {running}\n\
                     vllm:num_requests_waiting{labels} 0\n\
                     vllm:kv_cache_usage_perc{labels} {kv_usage}\n\
                     process_start_time_seconds {EPOCH}\n"
                )));
            }
            assert_eq!(request.uri().path(), CHAT);
            assert_eq!(request.method(), Method::POST);
            assert!(!request.headers().contains_key(TENANT_HEADER));
            assert!(!request.headers().contains_key(REVISION_HEADER));
            assert_ne!(request.headers()["x-request-id"], "spoofed");
            let body = request
                .into_body()
                .collect()
                .await
                .expect("worker body")
                .to_bytes();
            assert_eq!(body, BODY);
            Response::builder()
                .header(header::CONTENT_TYPE, "application/json")
                .body(GateBody::full(
                    json!({
                        "worker": name,
                        "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 512, "completion_tokens": 1}
                    })
                    .to_string(),
                ))
                .expect("engine response")
        }
    })
    .await
}

fn config(auth: SocketAddr, tokenizer: SocketAddr, hot: SocketAddr, cold: SocketAddr) -> Config {
    Config::from_toml_str(&format!(
        r#"
[server.inference.routes.chat]
api = "chat"
tenant_header = "x-tenant"
tokenizer = {{ upstream = "tokenizer", path = "/count", timeout_ms = 2000 }}

[server.inference.routes.chat.routing]
model = "{MODEL}"
mode = "enforce"
poll_interval_ms = 100
scrape_timeout_ms = 100
stale_after_ms = 2000

[server.inference.routes.chat.routing.estimated_time]
prefill_us_per_token = 1000
decode_us_per_token = 1000
parallelism = 1
kv_revision = "{REVISION}"
kv_block_tokens = 16
kv_max_age_ms = 1000

[server.inference.tenants.{TENANT}]
models = ["{MODEL}"]
budget = {{ max_concurrent = 1 }}

[[listeners]]
id = "http"
bind = "127.0.0.1:0"
protocol = "http"

[[upstreams]]
id = "identity"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{{ addr = "{auth}" }}]
retry = {{ max_retries = 0 }}

[[upstreams]]
id = "tokenizer"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{{ addr = "{tokenizer}" }}]
retry = {{ max_retries = 0 }}

[[upstreams]]
id = "engine"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{{ addr = "{hot}" }}, {{ addr = "{cold}" }}]
lb_policy = "p2c_least_requests"
retry = {{ max_retries = 0 }}

[[routes]]
id = "chat"
listener = "http"
host = "*"
path_exact = "{CHAT}"
allowed_methods = ["POST"]
auth_request = {{ upstream = "identity", uri = "/verify", copy_headers = ["x-tenant"] }}
action = {{ type = "proxy", upstream = "engine" }}
"#
    ))
    .expect("test config")
}

struct TokenizerCall {
    headers: HeaderMap,
    output: tokio::sync::oneshot::Sender<String>,
}

async fn tokenizer() -> (Mock, mpsc::UnboundedReceiver<TokenizerCall>) {
    let (send, receive) = mpsc::unbounded_channel();
    let mock = spawn_mock(move |request| {
        let send = send.clone();
        async move {
            assert_eq!(request.uri().path(), "/count");
            let (parts, body) = request.into_parts();
            assert_eq!(
                body.collect().await.expect("tokenizer body").to_bytes(),
                BODY
            );
            let (output, reply) = tokio::sync::oneshot::channel();
            send.send(TokenizerCall {
                headers: parts.headers,
                output,
            })
            .expect("tokenizer test driver");
            Response::builder()
                .header(header::CONTENT_TYPE, "application/json")
                .body(GateBody::full(reply.await.expect("tokenizer JSON")))
                .expect("tokenizer response")
        }
    })
    .await;
    (mock, receive)
}

async fn client(addr: SocketAddr) -> (StatusCode, Value) {
    let stream = TcpStream::connect(addr).await.expect("gateway connection");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("gateway handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri(CHAT)
        .header(header::HOST, "test.gateway")
        .header(header::CONTENT_TYPE, "application/json")
        .header(TENANT_HEADER, "spoofed")
        .header(REVISION_HEADER, "spoofed")
        .header("x-tenant", "spoofed")
        .header("x-request-id", "spoofed")
        .body(Full::new(Bytes::from_static(BODY.as_bytes())))
        .expect("gateway request");
    let response = sender
        .send_request(request)
        .await
        .expect("gateway response");
    let status = response.status();
    let payload = response.collect().await.expect("gateway body").to_bytes();
    (
        status,
        serde_json::from_slice(&payload).expect("JSON response"),
    )
}

async fn invoke(
    addr: SocketAddr,
    calls: &mut mpsc::UnboundedReceiver<TokenizerCall>,
    opted_in: bool,
    reply: impl FnOnce(&str) -> String,
    delay: Duration,
) -> (StatusCode, Value) {
    tokio::time::timeout(TIMEOUT, async {
        let client = tokio::spawn(client(addr));
        let call = calls.recv().await.expect("tokenizer request");
        if opted_in {
            assert_eq!(call.headers[TENANT_HEADER], TENANT);
            assert_eq!(call.headers[REVISION_HEADER], REVISION);
        } else {
            assert!(!call.headers.contains_key(TENANT_HEADER));
            assert!(!call.headers.contains_key(REVISION_HEADER));
        }
        let id = call.headers["x-request-id"].to_str().expect("request ID");
        assert_ne!(id, "spoofed");
        let response = reply(id);
        tokio::time::sleep(delay).await;
        call.output
            .send(response)
            .expect("tokenizer reply receiver");
        client.await.expect("client joined")
    })
    .await
    .expect("inference with tokenizer completed")
}

async fn wait_metric(gateway: &ServerHandle, expected: &str) {
    tokio::time::timeout(TIMEOUT, async {
        while !gateway
            .metrics()
            .render_prometheus()
            .lines()
            .any(|line| line == expected)
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("updated worker metrics");
}

fn hint(id: &str, tenant: &str, endpoint: SocketAddr, epoch: &str, age_ms: u32) -> String {
    format!(
        r#"{{"input_tokens":512,"kv":{{"request_id":"{id}","tenant":"{tenant}","revision":"{REVISION}","workers":[{{"endpoint":"{endpoint}","process_start_time_seconds":{epoch},"cached_tokens":512,"age_ms":{age_ms}}}]}}}}"#
    )
}

async fn start(config: Config) -> ServerHandle {
    ServerBuilder::new(config)
        .build()
        .expect("gateway build")
        .start()
        .await
        .expect("gateway start")
}

#[tokio::test]
async fn tokenizer_locality_stays_bound_to_trusted_identity_fresh_epoch_and_available_capacity() {
    let running = Arc::new(AtomicU32::new(0));
    let hot = worker("hot", 0.6, Arc::clone(&running)).await;
    let cold = worker("cold", 0.1, Arc::new(AtomicU32::new(0))).await;
    let auth = spawn_mock(|_| async {
        Response::builder()
            .header("x-tenant", TENANT)
            .body(GateBody::empty())
            .expect("auth response")
    })
    .await;
    let (tokenizer, mut calls) = tokenizer().await;
    let config = config(auth.addr, tokenizer.addr, hot.addr, cold.addr);
    let gateway = start(config.clone()).await;
    let addr = gateway.bound_listeners()[0].local_addr;
    wait_metric(
        &gateway,
        "gateaegis_inference_routing_workers{state=\"fresh\"} 2",
    )
    .await;

    for (tenant, epoch, age_ms, delay, expected) in [
        (TENANT, EPOCH, 0, Duration::ZERO, "hot"),
        ("spoofed", EPOCH, 0, Duration::ZERO, "cold"),
        (TENANT, "1735341234.1000000", 0, Duration::ZERO, "cold"),
        (TENANT, EPOCH, 950, Duration::from_millis(150), "cold"),
    ] {
        let (status, response) = invoke(
            addr,
            &mut calls,
            true,
            |id| hint(id, tenant, hot.addr, epoch, age_ms),
            delay,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(response["worker"], expected);
    }

    running.store(4, Ordering::Relaxed);
    wait_metric(&gateway, "gateaegis_inference_routing_running_requests 4").await;
    let (status, response) = invoke(
        addr,
        &mut calls,
        true,
        |id| hint(id, TENANT, hot.addr, EPOCH, 0),
        Duration::ZERO,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response["worker"], "cold");

    for (bytes, expected) in [(5000, StatusCode::OK), (16 * 1024, StatusCode::BAD_GATEWAY)] {
        let (status, _) = invoke(
            addr,
            &mut calls,
            true,
            |_| json!({"input_tokens":512,"kv":"x".repeat(bytes)}).to_string(),
            Duration::ZERO,
        )
        .await;
        assert_eq!(status, expected);
    }
    gateway
        .shutdown_gracefully()
        .await
        .expect("opted-in gateway shutdown");
    verify_count_only(config, &mut calls).await;
}

async fn verify_count_only(mut config: Config, calls: &mut mpsc::UnboundedReceiver<TokenizerCall>) {
    config
        .server
        .inference
        .as_mut()
        .expect("inference")
        .routes
        .get_mut("chat")
        .expect("route")
        .routing
        .as_mut()
        .expect("routing")
        .estimated_time
        .as_mut()
        .expect("estimated time")
        .kv_revision = None;
    let gateway = start(config).await;
    let addr = gateway.bound_listeners()[0].local_addr;
    let (status, _) = invoke(
        addr,
        calls,
        false,
        |_| r#"{"input_tokens":512}"#.to_owned(),
        Duration::ZERO,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = invoke(
        addr,
        calls,
        false,
        |_| r#"{"input_tokens":512,"kv":null}"#.to_owned(),
        Duration::ZERO,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    gateway
        .shutdown_gracefully()
        .await
        .expect("count-only gateway shutdown");
}
