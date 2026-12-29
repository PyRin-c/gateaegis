//! Live HTTP admission, streaming, and cancellation tests for protected inference routes.
#![allow(clippy::expect_used)]

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use gateaegis_core::AdminClient;
use gateaegis_core::handler::DefaultHandler;
use gateaegis_core::inference::Service;
use gateaegis_core::receipts::ReceiptPhase;
use gateaegis_core::{BodyError, Config, GateBody, ServerBuilder, ServerHandle};
use gateaegis_platform::AdminEndpoint;
use http::{Request, Response, StatusCode, header};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const PATH: &str = "/v1/chat/completions";
const TEST_TIMEOUT: Duration = Duration::from_secs(4);
const FIRST: &str =
    "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"early token\"}}]}\n\n";
const LAST: &str = "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":2,\"total_tokens\":7}}\n\ndata: [DONE]\n\n";

struct MockServer {
    addr: SocketAddr,
    listen: JoinHandle<()>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.listen.abort();
    }
}

async fn spawn_mock<F, Fut>(handler: F) -> MockServer
where
    F: Fn(Request<Incoming>) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Response<GateBody>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("mock bind");
    let addr = listener.local_addr().expect("mock address");
    let listen = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let handler = handler.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req| {
                    let response = handler(req);
                    async { Ok::<_, Infallible>(response.await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(socket), service)
                    .await;
            });
        }
    });
    MockServer { addr, listen }
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(TEST_TIMEOUT, future)
        .await
        .expect("test operation timed out")
}

struct FrameQueue(mpsc::UnboundedReceiver<Bytes>);

impl Body for FrameQueue {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        self.0
            .poll_recv(cx)
            .map(|item| item.map(|bytes| Ok(Frame::data(bytes))))
    }
}

struct EngineCall {
    id: String,
    body: Value,
    headers: http::HeaderMap,
    output: mpsc::UnboundedSender<Bytes>,
    headers_ready: Option<oneshot::Sender<()>>,
}

impl EngineCall {
    fn send(&self, data: &'static str) {
        self.output
            .send(Bytes::from_static(data.as_bytes()))
            .expect("engine response open");
    }

    fn send_headers(&mut self) {
        self.headers_ready
            .take()
            .expect("gated engine headers")
            .send(())
            .expect("engine response open");
    }
}

async fn engine() -> (MockServer, mpsc::UnboundedReceiver<EngineCall>) {
    engine_with_header_gate(false).await
}

async fn engine_with_header_gate(gated: bool) -> (MockServer, mpsc::UnboundedReceiver<EngineCall>) {
    let (calls, received) = mpsc::unbounded_channel();
    let server = spawn_mock(move |request| {
        let calls = calls.clone();
        async move {
            let (parts, body) = request.into_parts();
            let body = body
                .collect()
                .await
                .expect("engine request body")
                .to_bytes();
            let body = serde_json::from_slice(&body).expect("engine JSON");
            let id = parts
                .headers
                .get("x-request-id")
                .map_or("", |value| value.to_str().expect("request ID"))
                .to_owned();
            let (output, frames) = mpsc::unbounded_channel();
            let (headers_ready, wait) = oneshot::channel();
            calls
                .send(EngineCall {
                    id,
                    body,
                    headers: parts.headers,
                    output,
                    headers_ready: gated.then_some(headers_ready),
                })
                .expect("engine listener open");
            if gated {
                let _ = wait.await;
            }
            Response::builder()
                .header(header::CONTENT_TYPE, "Text/Event-Stream; charset=utf-8")
                .body(GateBody::from_body(FrameQueue(frames)))
                .expect("engine response")
        }
    })
    .await;
    (server, received)
}

async fn identity() -> MockServer {
    spawn_mock(|request| async move {
        assert!(!request.headers().contains_key(header::REFERER));
        assert_eq!(request.headers()["x-original-uri"], PATH);
        let mut response = Response::new(GateBody::empty());
        match request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
        {
            Some("Bearer first-test-key") => response
                .headers_mut()
                .insert("x-tenant", "acme".parse().expect("tenant header")),
            Some("Bearer second-test-key") => response
                .headers_mut()
                .insert("x-tenant", "beta".parse().expect("tenant header")),
            Some("Bearer conflicting") => {
                response
                    .headers_mut()
                    .append("x-tenant", "acme".parse().expect("first tenant"));
                response
                    .headers_mut()
                    .append("x-tenant", "beta".parse().expect("second tenant"));
                None
            }
            _ => {
                *response.status_mut() = StatusCode::UNAUTHORIZED;
                None
            }
        };
        response
    })
    .await
}

async fn control() -> (MockServer, mpsc::UnboundedReceiver<String>) {
    let (cancels, received) = mpsc::unbounded_channel();
    let server = spawn_mock(move |request| {
        let cancels = cancels.clone();
        async move {
            assert_eq!(request.method(), http::Method::POST);
            let path = request.uri().path().to_owned();
            let whole = request.collect().await.expect("control body").to_bytes();
            if path == "/count" {
                return Response::builder()
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(GateBody::full("{\"input_tokens\":5}"))
                    .expect("tokenizer response");
            }
            assert_eq!(path, "/stop");
            let value: Value = serde_json::from_slice(&whole).expect("control JSON");
            cancels
                .send(
                    value["request_id"]
                        .as_str()
                        .expect("cancel request ID")
                        .to_owned(),
                )
                .expect("control listener open");
            Response::new(GateBody::empty())
        }
    })
    .await;
    (server, received)
}

async fn quota_server(
    malformed_ack: Arc<AtomicBool>,
) -> (MockServer, mpsc::UnboundedReceiver<Value>) {
    let (received, calls) = mpsc::unbounded_channel();
    let active = Arc::new(Mutex::new(None::<String>));
    let server = spawn_mock(move |request| {
        let received = received.clone();
        let active = Arc::clone(&active);
        let malformed_ack = Arc::clone(&malformed_ack);
        async move {
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(request.uri().path(), "/budget");
            assert!(!request.headers().contains_key(header::AUTHORIZATION));
            assert!(!request.headers().contains_key(header::REFERER));
            assert!(!request.headers().contains_key("x-tenant"));
            let body = request.collect().await.expect("quota request").to_bytes();
            let value: Value = serde_json::from_slice(&body).expect("quota JSON");
            let id = value["request_id"].as_str().expect("quota request ID");
            let mut active = active.lock().expect("quota state");
            let mut status = StatusCode::OK;
            let mut ack = true;
            match value["operation"].as_str() {
                Some("reserve") if malformed_ack.load(Ordering::SeqCst) => ack = false,
                Some("reserve") if active.is_some() => status = StatusCode::TOO_MANY_REQUESTS,
                Some("reserve") => *active = Some(id.to_owned()),
                Some("settle") => {
                    assert_eq!(active.as_deref(), Some(id));
                    *active = None;
                }
                _ => unreachable!("unknown quota operation"),
            }
            received.send(value).expect("quota observer open");
            Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, "application/json")
                .body(GateBody::full(json!({"ok": ack}).to_string()))
                .expect("quota response")
        }
    })
    .await;
    (server, calls)
}

fn config(
    identity: SocketAddr,
    engine: SocketAddr,
    control: SocketAddr,
    rpm: u64,
    progress: u64,
) -> Config {
    Config::from_toml_str(&format!(r#"
[server.compression]
enabled = true
min_length = 1
algorithms = ["gzip"]

[server.error_pages]
"403" = {{ type = "inline", body = "rewritten error", status_override = 418 }}
"429" = {{ type = "inline", body = "rewritten error", status_override = 418 }}

[[server.add_headers]]
name = "Set-Cookie"
value = "test=override"

[[server.add_headers]]
name = "Cache-Control"
value = "public, max-age=3600"
overwrite = true

[server.inference]
max_in_flight = 8
max_pending = 2

[server.inference.routes.chat]
api = "chat"
tenant_header = "x-tenant"
max_body_bytes = 4096
max_input_tokens = 128
max_output_tokens = 32
max_choices = 1
queue_timeout_ms = 0
first_output_timeout_ms = 3000
progress_timeout_ms = {progress}
total_timeout_ms = 6000
tokenizer = {{ upstream = "control", path = "/count", timeout_ms = 1000 }}
cancel = {{ upstream = "control", path = "/stop", timeout_ms = 1000 }}

[server.inference.tenants.acme]
models = ["mock"]
budget = {{ requests_per_minute = {rpm}, max_concurrent = 1, daily_cost_limit = 10000, input_cost_per_token = 2, output_cost_per_token = 3 }}

[server.inference.tenants.beta]
models = ["mock"]
budget = {{ max_concurrent = 1 }}

[maps.ordinary_destination]
source = "$uri"
default = "engine"

[[listeners]]
id = "http"
bind = "127.0.0.1:0"
protocol = "http"

[[upstreams]]
id = "identity"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{{ addr = "{identity}" }}]
retry = {{ max_retries = 0 }}

[[upstreams]]
id = "engine"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{{ addr = "{engine}" }}]
retry = {{ max_retries = 0 }}

[[upstreams]]
id = "ordinary-engine"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{{ addr = "{engine}" }}]
retry = {{ max_retries = 0 }}

[[upstreams]]
id = "control"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{{ addr = "{control}" }}]
retry = {{ max_retries = 0 }}

[[routes]]
id = "chat"
listener = "http"
host = "*"
path_exact = "{PATH}"
allowed_methods = ["POST"]
auth_request = {{ upstream = "identity", uri = "/verify", copy_headers = ["x-tenant"] }}
action = {{ type = "proxy", upstream = "engine" }}

[[routes]]
id = "ordinary"
listener = "http"
host = "*"
path_exact = "/ordinary"
sub_filter = {{ types = ["text/event-stream"], rules = [{{ pattern = "early token", replacement = "changed" }}] }}
action = {{ type = "proxy", upstream = "ordinary-engine" }}

[[routes]]
id = "dynamic"
listener = "http"
host = "*"
path_exact = "/dynamic"
upstream_var = "ordinary_destination"
error_pages = {{ "403" = {{ type = "inline", body = "ordinary route blocked" }} }}
action = {{ type = "proxy", upstream = "ordinary-engine" }}
"#)).expect("inference config")
}

async fn start(config: Config) -> ServerHandle {
    ServerBuilder::new(config)
        .build()
        .expect("gateway build")
        .start()
        .await
        .expect("gateway start")
}

async fn send(
    addr: SocketAddr,
    path: &'static str,
    key: &'static str,
    claimed_tenant: &'static str,
    model: &'static str,
) -> (Response<Incoming>, JoinHandle<()>) {
    let stream = TcpStream::connect(addr).await.expect("gateway connection");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("gateway handshake");
    let connection = tokio::spawn(async move {
        let _ = conn.await;
    });
    let body = json!({"model":model,"messages":[{"role":"user","content":"private prompt"}],"max_tokens":16,"stream":true,"stream_options":{"include_usage":true}});
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::HOST, "gateway.test")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT_ENCODING, "gzip")
        .header(header::AUTHORIZATION, key)
        .header(header::REFERER, "https://example.invalid/private-referrer")
        .header("x-tenant", claimed_tenant)
        .body(Full::new(Bytes::from(body.to_string())))
        .expect("client request");
    let response = sender
        .send_request(request)
        .await
        .expect("gateway response");
    (response, connection)
}

async fn first_event(response: &mut Response<Incoming>) -> Bytes {
    within(async {
        let mut received = BytesMut::new();
        while !received.ends_with(b"\n\n") {
            let frame = response
                .body_mut()
                .frame()
                .await
                .expect("initial DATA frame")
                .expect("healthy client body")
                .into_data()
                .expect("DATA frame");
            received.extend_from_slice(&frame);
        }
        received.freeze()
    })
    .await
}

async fn send_status(
    addr: SocketAddr,
    key: &'static str,
    claimed: &'static str,
    model: &'static str,
) -> StatusCode {
    let (response, _) = within(send(addr, PATH, key, claimed, model)).await;
    let status = response.status();
    within(response.collect())
        .await
        .expect("complete error body");
    status
}

#[tokio::test]
async fn inference_sse_delivers_early_tokens_and_accounts_usage() {
    let auth = identity().await;
    let (engine, mut engines) = engine().await;
    let (control, _cancels) = control().await;
    let config = config(auth.addr, engine.addr, control.addr, 100, 3500);
    assert!(
        ServerBuilder::new(config.clone())
            .with_handler(DefaultHandler)
            .build()
            .is_err()
    );
    let gateway = start(config).await;
    let addr = gateway.bound_listeners()[0].local_addr;
    for path in [PATH, "/ordinary"] {
        let response = tokio::spawn(send(addr, path, "Bearer first-test-key", "beta", "mock"));
        let upstream = within(engines.recv()).await.expect("engine request");
        if path == PATH {
            assert!(!upstream.headers.contains_key(header::AUTHORIZATION));
            assert!(!upstream.headers.contains_key("x-tenant"));
            assert_eq!(upstream.headers[header::ACCEPT_ENCODING], "identity");
            assert_eq!(upstream.body["stream_options"]["include_usage"], true);
        }
        upstream.send(FIRST);
        let (mut response, _) = within(response).await.expect("response task");
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!response.headers().contains_key(header::CONTENT_ENCODING));
        if path == PATH {
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert!(!response.headers().contains_key(header::SET_COOKIE));
        }
        assert_eq!(
            first_event(&mut response).await,
            Bytes::from_static(FIRST.as_bytes())
        );
        upstream.send(LAST);
        drop(upstream);
        let body = within(response.collect())
            .await
            .expect("remaining SSE body")
            .to_bytes();
        assert_eq!(body, Bytes::from_static(LAST.as_bytes()));
    }
    let metrics = gateway.metrics().render_prometheus();
    assert!(metrics.contains("gateaegis_inference_usage_observed_total 1"));
    assert!(metrics.contains("gateaegis_inference_quota_cost_units_today{state=\"measured\"} 16"));
    assert!(!metrics.contains("private prompt"));
    within(gateway.shutdown_gracefully())
        .await
        .expect("gateway shutdown");
}

async fn assert_inference_preflight_denials(addr: SocketAddr) {
    assert_eq!(
        send_status(addr, "Bearer invalid", "acme", "mock").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send_status(addr, "Bearer first-test-key", "beta", "unlisted").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_status(addr, "Bearer conflicting", "beta", "mock").await,
        StatusCode::BAD_GATEWAY
    );
    let (with_query, _) = within(send(
        addr,
        "/v1/chat/completions?api_key=secret",
        "Bearer first-test-key",
        "beta",
        "mock",
    ))
    .await;
    assert_eq!(with_query.status(), StatusCode::BAD_REQUEST);
    within(with_query.collect())
        .await
        .expect("query denied without forwarding");
    let (dynamic, _) = within(send(
        addr,
        "/dynamic",
        "Bearer first-test-key",
        "acme",
        "mock",
    ))
    .await;
    assert_eq!(dynamic.status(), StatusCode::FORBIDDEN);
    within(dynamic.collect())
        .await
        .expect("ordinary route cannot select inference engine");
}

#[tokio::test]
async fn inference_preflight_records_tokenizer_and_request_policy_rejections() {
    let auth = identity().await;
    let (engine, mut engines) = engine().await;
    let (control, _cancels) = control().await;
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("security.jsonl");
    let mut config = config(auth.addr, engine.addr, control.addr, 1, 3500);
    config
        .server
        .inference
        .as_mut()
        .expect("inference")
        .routes
        .get_mut("chat")
        .expect("chat")
        .max_input_tokens = 4;
    config.server.security_log = Some(gateaegis_core::security_log::SecurityLogConfig {
        path: path.clone(),
        queue_records: 32,
        queue_bytes: 8192,
        drain_timeout_ms: 1000,
        max_bytes: None,
        max_backups: 0,
    });
    let gateway = start(config).await;
    let addr = gateway.bound_listeners()[0].local_addr;
    assert_eq!(
        send_status(addr, "Bearer first-test-key", "beta", "mock").await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let (response, _) = within(send(
        addr,
        "/v1/chat/completions?key=SYNTHETIC_INFERENCE_SECRET",
        "Bearer first-test-key",
        "beta",
        "mock",
    ))
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    within(response.collect())
        .await
        .expect("complete error body");
    assert!(engines.try_recv().is_err());
    gateway.shutdown_gracefully().await.expect("shutdown");
    let text = std::fs::read_to_string(path).expect("events");
    assert!(!text.contains("SYNTHETIC_INFERENCE_SECRET"));
    let events: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("JSON Lines"))
        .collect();
    for status in [400, 413] {
        assert!(
            events
                .iter()
                .any(|event| event["reason"] == "inference_request_policy"
                    && event["status"] == status
                    && event["route"] == "chat"),
            "missing event for {status}"
        );
    }
}

#[tokio::test]
async fn inference_rejects_before_dispatch_and_retains_quota_on_reload() {
    let auth = identity().await;
    let (engine, mut engines) = engine().await;
    let (control, _cancels) = control().await;
    let config = config(auth.addr, engine.addr, control.addr, 1, 3500);
    let gateway = start(config.clone()).await;
    let addr = gateway.bound_listeners()[0].local_addr;
    assert_inference_preflight_denials(addr).await;
    assert!(engines.try_recv().is_err());

    let response = tokio::spawn(send(addr, PATH, "Bearer first-test-key", "beta", "mock"));
    let engine_call = within(engines.recv())
        .await
        .expect("first admitted request");
    engine_call.send(FIRST);
    let (mut response, _) = within(response).await.expect("first response");
    first_event(&mut response).await;
    assert_eq!(
        send_status(addr, "Bearer first-test-key", "beta", "mock").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(engines.try_recv().is_err());
    engine_call.send(LAST);
    drop(engine_call);
    within(response.collect())
        .await
        .expect("finish first request");

    let mut reloaded = config.clone();
    reloaded
        .server
        .inference
        .as_mut()
        .expect("inference")
        .routes
        .get_mut("chat")
        .expect("chat")
        .max_output_tokens = 24;
    within(Box::pin(gateway.reload_config(reloaded, false)))
        .await
        .expect("reload route policy");
    assert_eq!(
        send_status(addr, "Bearer first-test-key", "beta", "mock").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(engines.try_recv().is_err());

    let second = tokio::spawn(send(addr, PATH, "Bearer second-test-key", "acme", "mock"));
    let engine_call = within(engines.recv())
        .await
        .expect("separate verified tenant budget");
    engine_call.send(FIRST);
    engine_call.send(LAST);
    drop(engine_call);
    let (second, _) = within(second).await.expect("second verified tenant");
    assert_eq!(second.status(), StatusCode::OK);
    within(second.collect())
        .await
        .expect("finish second tenant");

    let mut changed = config;
    changed
        .server
        .inference
        .as_mut()
        .expect("inference")
        .max_in_flight = 9;
    assert!(
        within(Box::pin(gateway.reload_config(changed, false)))
            .await
            .is_err()
    );
    within(gateway.shutdown_gracefully())
        .await
        .expect("gateway shutdown");
}

#[tokio::test]
async fn inference_stream_timeout_and_disconnect_cancel_upstream() {
    let auth = identity().await;
    let (engine, mut engines) = engine().await;
    let (control, mut cancels) = control().await;
    let gateway = start(config(auth.addr, engine.addr, control.addr, 100, 400)).await;
    let addr = gateway.bound_listeners()[0].local_addr;
    for disconnect in [false, true] {
        let client = tokio::spawn(send(addr, PATH, "Bearer first-test-key", "beta", "mock"));
        let call = within(engines.recv()).await.expect("engine request");
        assert_ne!(call.id, "");
        call.send(FIRST);
        let (mut response, connection) = within(client).await.expect("receive gateway response");
        first_event(&mut response).await;
        if disconnect {
            connection.abort();
            let _ = connection.await;
            drop(response);
        } else {
            let _ = within(response.collect()).await;
        }
        assert_eq!(
            within(cancels.recv()).await.expect("engine cancellation"),
            call.id
        );
        within(call.output.closed()).await;
    }
    let metrics = gateway.metrics().render_prometheus();
    assert!(metrics.contains("gateaegis_inference_requests_total{outcome=\"timeout\"} 1"));
    assert!(metrics.contains("gateaegis_inference_requests_total{outcome=\"cancelled\"} 1"));
    assert!(metrics.contains("gateaegis_inference_quota_unconfirmed_total 2"));
    within(gateway.shutdown_gracefully())
        .await
        .expect("gateway shutdown");
}

async fn receipt_phase(client: &AdminClient, response: &Response<Incoming>) -> ReceiptPhase {
    let number = response.headers()["x-gateaegis-receipt"]
        .to_str()
        .expect("receipt");
    client
        .receipt(number)
        .await
        .expect("lookup")
        .expect("issued receipt")
        .phase
}

#[tokio::test]
async fn inference_sheds_overload_and_releases_slot_after_header_timeout() {
    let auth = identity().await;
    let (engine, mut engines) = engine_with_header_gate(true).await;
    let (control, mut cancels) = control().await;
    let mut cfg = config(auth.addr, engine.addr, control.addr, 100, 3500);
    let temp = tempfile::tempdir().expect("private admin directory");
    let token_file = temp.path().join("admin.token");
    cfg.admin = Some(AdminEndpoint::LoopbackToken {
        bind: "127.0.0.1:0".parse().expect("loopback"),
        token_file: token_file.clone(),
    });
    cfg.server.receipts = Some(toml::from_str("route_ids = ['chat']").expect("receipts"));
    let limits = cfg.server.inference.as_mut().expect("inference");
    limits.max_in_flight = 1;
    limits.max_pending = 0;
    limits
        .routes
        .get_mut("chat")
        .expect("chat")
        .first_output_timeout_ms = 1_000;
    let gateway = start(cfg).await;
    let addr = gateway.bound_listeners()[0].local_addr;

    let admin = AdminClient::new(AdminEndpoint::LoopbackToken {
        bind: gateway
            .bound_admin()
            .expect("admin")
            .local_addr
            .expect("loopback"),
        token_file,
    })
    .expect("admin client");
    let first = tokio::spawn(send(addr, PATH, "Bearer first-test-key", "beta", "mock"));
    let stalled = within(engines.recv()).await.expect("admitted engine call");
    let (denied, _) = within(send(addr, PATH, "Bearer second-test-key", "acme", "mock")).await;
    assert_eq!(denied.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(receipt_phase(&admin, &denied).await, ReceiptPhase::NotSent);
    assert!(engines.try_recv().is_err());
    let (timed_out, _) = within(first).await.expect("header timeout response");
    assert_eq!(timed_out.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(
        receipt_phase(&admin, &timed_out).await,
        ReceiptPhase::Unknown
    );
    within(timed_out.collect())
        .await
        .expect("complete timeout response");
    assert_eq!(
        within(cancels.recv())
            .await
            .expect("cancel issued after actual dispatch"),
        stalled.id
    );
    drop(stalled);

    let next = tokio::spawn(send(addr, PATH, "Bearer second-test-key", "acme", "mock"));
    let mut admitted = within(engines.recv()).await.expect("slot available again");
    admitted.send_headers();
    admitted.send(FIRST);
    admitted.send(LAST);
    drop(admitted);
    let (response, _) = within(next).await.expect("next response");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        receipt_phase(&admin, &response).await,
        ReceiptPhase::ResponseHeaders
    );
    within(response.collect())
        .await
        .expect("next response complete");
    within(gateway.shutdown_gracefully())
        .await
        .expect("gateway shutdown");
}

#[tokio::test]
async fn inference_remote_quota_is_shared_and_fails_closed_without_ack() {
    let auth = identity().await;
    let (engine, mut engines) = engine().await;
    let (control, _cancels) = control().await;
    let malformed_ack = Arc::new(AtomicBool::new(false));
    let (quota, mut operations) = quota_server(Arc::clone(&malformed_ack)).await;
    let mut cfg = config(auth.addr, engine.addr, control.addr, 100, 3500);
    let mut quota_upstream = cfg
        .upstreams
        .iter()
        .find(|upstream| upstream.id == "control")
        .expect("control upstream")
        .clone();
    quota_upstream.id = "quota".into();
    quota_upstream.endpoints[0].addr = quota.addr.to_string();
    cfg.upstreams.push(quota_upstream);
    cfg.server
        .inference
        .as_mut()
        .expect("inference")
        .quota_service = Some(Service {
        upstream: "quota".into(),
        path: "/budget".into(),
        timeout_ms: 1000,
    });

    let first = start(cfg.clone()).await;
    let second = start(cfg).await;
    let first_addr = first.bound_listeners()[0].local_addr;
    let second_addr = second.bound_listeners()[0].local_addr;
    let request = tokio::spawn(send(
        first_addr,
        PATH,
        "Bearer first-test-key",
        "beta",
        "mock",
    ));
    let admitted = within(engines.recv())
        .await
        .expect("quota-authorized engine call");
    let reserve = within(operations.recv()).await.expect("reserve operation");
    assert_eq!(reserve["operation"], "reserve");
    assert_eq!(reserve["request_id"], admitted.id);
    assert_eq!(reserve["tenant"], "acme");
    assert_eq!(
        reserve["predicted"],
        json!({"input_tokens":5,"output_tokens":16})
    );
    assert!(!reserve.to_string().contains("private prompt"));

    assert_eq!(
        send_status(second_addr, "Bearer first-test-key", "beta", "mock").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    let denied = within(operations.recv()).await.expect("remote denial");
    assert_ne!(denied["request_id"], reserve["request_id"]);
    assert!(engines.try_recv().is_err());

    admitted.send(FIRST);
    admitted.send(LAST);
    drop(admitted);
    let (response, _) = within(request).await.expect("first response");
    within(response.collect())
        .await
        .expect("first request complete");
    let settled = within(operations.recv())
        .await
        .expect("settlement operation");
    assert_eq!(settled["operation"], "settle");
    assert_eq!(settled["request_id"], reserve["request_id"]);
    assert_eq!(settled["status"], "measured");
    assert_eq!(
        settled["usage"],
        json!({"input_tokens":5,"output_tokens":2})
    );

    malformed_ack.store(true, Ordering::SeqCst);
    assert_eq!(
        send_status(second_addr, "Bearer first-test-key", "beta", "mock").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(engines.try_recv().is_err());
    let metrics = second.metrics().render_prometheus();
    assert!(metrics.contains("gateaegis_inference_quota_remote_operations_total{operation=\"reserve\",result=\"denied\"} 1"));
    assert!(metrics.contains("gateaegis_inference_quota_remote_operations_total{operation=\"reserve\",result=\"error\"} 1"));
    within(first.shutdown_gracefully())
        .await
        .expect("first gateway shutdown");
    within(second.shutdown_gracefully())
        .await
        .expect("second gateway shutdown");
}
