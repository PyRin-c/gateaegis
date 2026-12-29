//! Live vLLM telemetry, model isolation, and routing reload tests.
#![allow(clippy::expect_used)]

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use gateaegis_core::inference::{EstimatedTime, RoutingMode};
use gateaegis_core::{BodyError, Config, GateBody, ServerBuilder, ServerHandle};
use http::{Method, Request, Response, StatusCode, header};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const CHAT: &str = "/v1/chat/completions";
const METRICS: &str = "/worker-metrics";
const MODEL: &str = "chat-test";
const VALID_KEY: &str = "Bearer caller-secret";
const FIRST: &str = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"token\"}}]}\n\n";
const LAST: &str = "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":2,\"total_tokens\":7}}\n\ndata: [DONE]\n\n";
const OUTSTANDING: &str = "gateaegis_inference_routing_outstanding_tokens";
const ESTIMATE_METRIC: &str = "gateaegis_inference_routing_estimates_total";
const BURST_SIZE: u32 = 4;

struct MockServer {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn mock_server<F, Fut>(handler: F) -> MockServer
where
    F: Fn(Request<Incoming>) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Response<GateBody>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("mock bind");
    let addr = listener.local_addr().expect("mock address");
    let task = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let handler = handler.clone();
            tokio::spawn(async move {
                let service = service_fn(move |request| {
                    let result = handler(request);
                    async { Ok::<_, Infallible>(result.await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(socket), service)
                    .await;
            });
        }
    });
    MockServer { addr, task }
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(6), future)
        .await
        .expect("test operation timed out")
}

struct Frames(mpsc::UnboundedReceiver<Bytes>);

impl Body for Frames {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        self.0
            .poll_recv(cx)
            .map(|item| item.map(|bytes| Ok(Frame::data(bytes))))
    }
}

#[derive(Clone, Copy)]
enum MetricsReply {
    Ready {
        model: &'static str,
        running: u32,
        waiting: u32,
        kv_usage: f64,
        process_start: u32,
    },
    Estimated {
        running: u32,
        prefill_us_per_token: u32,
        decode_us_per_token: u32,
    },
    Slow,
    Invalid,
    Unavailable,
}

impl MetricsReply {
    const fn ready(waiting: u32) -> Self {
        Self::with_load(0, waiting, 0.1)
    }

    const fn with_load(running: u32, waiting: u32, kv_usage: f64) -> Self {
        Self::Ready {
            model: MODEL,
            running,
            waiting,
            kv_usage,
            process_start: 1,
        }
    }

    const fn wrong_model() -> Self {
        Self::Ready {
            model: "other-deployment",
            running: 0,
            waiting: 0,
            kv_usage: 0.1,
            process_start: 2,
        }
    }

    async fn respond(self, scrape: u64) -> Response<GateBody> {
        match self {
            Self::Ready {
                model,
                running,
                waiting,
                kv_usage,
                process_start,
            } => {
                let labels = format!(r#"{{model_name="{model}",engine="0"}}"#);
                Response::new(GateBody::full(format!(
                    "# TYPE vllm:num_requests_running gauge\n\
                     vllm:num_requests_running{labels} {running}\n\
                     vllm:num_requests_waiting{labels} {waiting}\n\
                     vllm:kv_cache_usage_perc{labels} {kv_usage}\n\
                     process_start_time_seconds {process_start}\n"
                )))
            }
            Self::Estimated {
                running,
                prefill_us_per_token,
                decode_us_per_token,
            } => {
                let labels = format!(r#"{{model_name="{MODEL}",engine="0"}}"#);
                // Both workers report one waiting request in their first scrape. Seeing zero
                // across a fresh pair confirms that each has contributed an interval.
                let waiting = u32::from(scrape == 1);
                let tokens = scrape * 1000;
                let prefill = Duration::from_micros(tokens * u64::from(prefill_us_per_token));
                let decode = Duration::from_micros(tokens * u64::from(decode_us_per_token));
                Response::new(GateBody::full(format!(
                    "vllm:num_requests_running{labels} {running}\n\
                     vllm:num_requests_waiting{labels} {waiting}\n\
                     vllm:kv_cache_usage_perc{labels} 0.1\n\
                     vllm:request_prefill_time_seconds_sum{labels} {}\n\
                     vllm:request_prefill_kv_computed_tokens_sum{labels} {tokens}\n\
                     vllm:inter_token_latency_seconds_sum{labels} {}\n\
                     vllm:inter_token_latency_seconds_count{labels} {tokens}\n\
                     process_start_time_seconds 1\n",
                    prefill.as_secs_f64(),
                    decode.as_secs_f64(),
                )))
            }
            Self::Invalid => Response::new(GateBody::full("vllm:num_requests_running NaN\n")),
            Self::Slow | Self::Unavailable => {
                if matches!(self, Self::Slow) {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .body(GateBody::empty())
                    .expect("unavailable telemetry response")
            }
        }
    }
}

struct Worker {
    server: MockServer,
    reply: Arc<Mutex<MetricsReply>>,
    scrapes: Arc<AtomicU64>,
    receives: mpsc::UnboundedReceiver<mpsc::UnboundedSender<Bytes>>,
}

impl Worker {
    fn reply(&self, reply: MetricsReply) {
        *self.reply.lock().expect("metrics reply lock") = reply;
    }

    fn addr(&self) -> SocketAddr {
        self.server.addr
    }

    fn scrapes(&self) -> u64 {
        self.scrapes.load(Ordering::Relaxed)
    }

    fn assert_no_dispatch(&mut self) {
        assert!(self.receives.try_recv().is_err());
    }
}

async fn worker(initial: MetricsReply) -> Worker {
    let reply = Arc::new(Mutex::new(initial));
    let scrapes = Arc::new(AtomicU64::new(0));
    let (calls, receives) = mpsc::unbounded_channel();
    let server = mock_server({
        let reply = Arc::clone(&reply);
        let scrapes = Arc::clone(&scrapes);
        move |request| {
            let reply = *reply.lock().expect("metrics reply lock");
            let calls = calls.clone();
            let scrapes = Arc::clone(&scrapes);
            async move {
                let (parts, body) = request.into_parts();
                let bytes = body.collect().await.expect("mock request body").to_bytes();
                if parts.uri.path() == METRICS {
                    assert_eq!(parts.method, Method::GET);
                    assert_eq!(parts.uri.path_and_query().expect("path"), METRICS);
                    assert!(bytes.is_empty());
                    for name in [
                        "authorization",
                        "cookie",
                        "x-api-key",
                        "api-key",
                        "x-tenant",
                        "referer",
                        "x-forwarded-for",
                        "traceparent",
                        "x-request-id",
                    ] {
                        assert!(!parts.headers.contains_key(name), "probe sent {name}");
                    }
                    let scrape = scrapes.fetch_add(1, Ordering::Relaxed) + 1;
                    return reply.respond(scrape).await;
                }
                assert_eq!(parts.uri.path(), CHAT);
                assert_eq!(parts.method, Method::POST);
                assert_eq!(
                    parts.headers[header::AUTHORIZATION],
                    "Bearer operator-secret"
                );
                let payload: Value = serde_json::from_slice(&bytes).expect("inference JSON");
                assert_eq!(payload["model"], MODEL);
                let (sender, frames) = mpsc::unbounded_channel();
                sender
                    .send(Bytes::from_static(FIRST.as_bytes()))
                    .expect("first SSE event");
                calls.send(sender).expect("inference request observer");
                Response::builder()
                    .header(header::CONTENT_TYPE, "text/event-stream")
                    .body(GateBody::from_body(Frames(frames)))
                    .expect("inference engine response")
            }
        }
    })
    .await;
    Worker {
        server,
        reply,
        scrapes,
        receives,
    }
}

async fn auth_server() -> MockServer {
    mock_server(|request| async move {
        let mut response = Response::new(GateBody::empty());
        if request
            .headers()
            .get(header::AUTHORIZATION)
            .is_some_and(|key| key == VALID_KEY)
        {
            response
                .headers_mut()
                .insert("x-tenant", "test".parse().expect("verified identity"));
        } else {
            *response.status_mut() = StatusCode::UNAUTHORIZED;
        }
        response
    })
    .await
}

fn config(auth: SocketAddr, first: SocketAddr, second: SocketAddr) -> Config {
    Config::from_toml_str(&format!(
        r#"
[server.inference]
max_in_flight = 4
max_pending = 0

[server.inference.routes.chat]
api = "chat"
tenant_header = "x-tenant"
models = ["{MODEL}"]
max_input_tokens = 1024
max_output_tokens = 32
queue_timeout_ms = 0
first_output_timeout_ms = 3000
progress_timeout_ms = 5000
total_timeout_ms = 8000

[server.inference.routes.chat.routing]
mode = "enforce"
model = "{MODEL}"
metrics_path = "{METRICS}"
poll_interval_ms = 100
stale_after_ms = 300
scrape_timeout_ms = 100

[server.inference.tenants.test]
models = ["{MODEL}"]
budget = {{ max_concurrent = 1, requests_per_minute = 100 }}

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
id = "engine"
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{{ addr = "{first}" }}, {{ addr = "{second}" }}]
lb_policy = "p2c_least_requests"
retry = {{ max_retries = 0 }}

[[routes]]
id = "chat"
listener = "http"
host = "*"
path_exact = "{CHAT}"
allowed_methods = ["POST"]
auth_request = {{ upstream = "identity", uri = "/verify", copy_headers = ["x-tenant"] }}
proxy_set_headers = {{ Authorization = "Bearer operator-secret" }}
action = {{ type = "proxy", upstream = "engine" }}
"#
    ))
    .expect("inference routing config")
}

async fn start(config: Config) -> ServerHandle {
    ServerBuilder::new(config)
        .build()
        .expect("gateway build")
        .start()
        .await
        .expect("gateway start")
}

async fn send(addr: SocketAddr, key: &str, model: &str) -> Response<Incoming> {
    send_with_connection(addr, key, model).await.0
}

async fn send_with_connection(
    addr: SocketAddr,
    key: &str,
    model: &str,
) -> (Response<Incoming>, JoinHandle<()>) {
    let stream = TcpStream::connect(addr).await.expect("gateway connection");
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("gateway handshake");
    let connection = tokio::spawn(async move {
        let _ = connection.await;
    });
    let body = json!({"model": model, "messages": [{"role": "user", "content": "private prompt"}], "max_tokens": 16, "stream": true, "stream_options": {"include_usage": true}});
    let request = Request::builder()
        .method(Method::POST)
        .uri(CHAT)
        .header(header::HOST, "gateway.test")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, key)
        .header(header::COOKIE, "private-cookie=present")
        .header("x-api-key", "private-client-key")
        .header("x-tenant", "spoofed")
        .body(Full::new(Bytes::from(body.to_string())))
        .expect("client request");
    let response = within(sender.send_request(request))
        .await
        .expect("gateway response");
    (response, connection)
}

async fn status(addr: SocketAddr, key: &str, model: &str) -> StatusCode {
    let response = send(addr, key, model).await;
    let status = response.status();
    within(response.collect())
        .await
        .expect("complete error body");
    status
}

async fn finish(response: Response<Incoming>, output: mpsc::UnboundedSender<Bytes>) {
    output
        .send(Bytes::from_static(LAST.as_bytes()))
        .expect("final SSE event");
    drop(output);
    let bytes = within(response.collect())
        .await
        .expect("finished SSE stream")
        .to_bytes();
    assert!(bytes.ends_with(b"data: [DONE]\n\n"));
}

async fn wait_for_metrics(server: &ServerHandle, expected: &str) -> String {
    wait_for_metric_lines(server, &[expected]).await
}

async fn wait_for_metric_lines(server: &ServerHandle, expected: &[&str]) -> String {
    within(async {
        loop {
            let text = server.metrics().render_prometheus();
            if expected
                .iter()
                .all(|expected| text.lines().any(|line| line == *expected))
            {
                return text;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
}

struct OpenStream {
    response: Response<Incoming>,
    connection: JoinHandle<()>,
    output: mpsc::UnboundedSender<Bytes>,
}

impl OpenStream {
    async fn finish(self) {
        finish(self.response, self.output).await;
    }

    async fn cancel(self) {
        self.connection.abort();
        drop(self.response);
        within(self.output.closed()).await;
    }
}

async fn open_stream(
    addr: SocketAddr,
    background: &mut Worker,
    idle: &mut Worker,
) -> (bool, OpenStream) {
    let (response, connection) = send_with_connection(addr, VALID_KEY, MODEL).await;
    assert_eq!(response.status(), StatusCode::OK);
    let (to_background, output) = within(async {
        tokio::select! {
            output = background.receives.recv() => (true, output),
            output = idle.receives.recv() => (false, output),
        }
    })
    .await;
    let output = output.expect("dispatched inference request");
    (
        to_background,
        OpenStream {
            response,
            connection,
            output,
        },
    )
}

fn burst_config(auth: SocketAddr, background: SocketAddr, idle: SocketAddr) -> Config {
    let mut cfg = config(auth, background, idle);
    let inference = cfg.server.inference.as_mut().expect("inference config");
    inference.max_in_flight = 8;
    inference
        .tenants
        .get_mut("test")
        .expect("test tenant")
        .budget
        .max_concurrent = BURST_SIZE;
    let chat = inference.routes.get_mut("chat").expect("chat profile");
    chat.progress_timeout_ms = 30_000;
    chat.total_timeout_ms = 40_000;
    let routing = chat.routing.as_mut().expect("routing config");
    // Hold the initial workload snapshot throughout the burst, including on a busy CI host.
    routing.poll_interval_ms = 60_000;
    routing.scrape_timeout_ms = 3_000;
    routing.stale_after_ms = 120_000;
    cfg
}

fn estimated_config(
    auth: SocketAddr,
    fast: SocketAddr,
    slow: SocketAddr,
    mode: RoutingMode,
) -> Config {
    let mut cfg = burst_config(auth, fast, slow);
    let routing = cfg
        .server
        .inference
        .as_mut()
        .and_then(|config| config.routes.get_mut("chat"))
        .and_then(|route| route.routing.as_mut())
        .expect("routing config");
    routing.mode = mode;
    routing.poll_interval_ms = 200;
    routing.scrape_timeout_ms = 200;
    routing.stale_after_ms = 400;
    routing.estimated_time = Some(EstimatedTime {
        prefill_us_per_token: 1_000,
        decode_us_per_token: 1_000,
        parallelism: 1,
        kv_revision: None,
        kv_block_tokens: 16,
        kv_max_age_ms: 500,
    });
    cfg
}

async fn estimated_pool(mode: RoutingMode) -> (ServerHandle, MockServer, Worker, Worker) {
    let auth = auth_server().await;
    let fast = worker(MetricsReply::Estimated {
        running: 1,
        prefill_us_per_token: 250,
        decode_us_per_token: 500,
    })
    .await;
    let slow = worker(MetricsReply::Estimated {
        running: 0,
        prefill_us_per_token: 20_000,
        decode_us_per_token: 20_000,
    })
    .await;
    let gateway = start(estimated_config(auth.addr, fast.addr(), slow.addr(), mode)).await;
    let metrics = wait_for_metric_lines(
        &gateway,
        &[
            "gateaegis_inference_routing_workers{state=\"fresh\"} 2",
            "gateaegis_inference_routing_waiting_requests 0",
        ],
    )
    .await;
    assert!(metrics.contains("gateaegis_inference_routing_mean_worker_prefill_seconds_per_token "));
    assert!(metrics.contains("gateaegis_inference_routing_mean_worker_decode_seconds_per_token "));
    (gateway, auth, fast, slow)
}

fn outstanding_tokens(gateway: &ServerHandle) -> u64 {
    metric_count(gateway, OUTSTANDING)
}

fn metric_count(gateway: &ServerHandle, expected: &str) -> u64 {
    gateway
        .metrics()
        .render_prometheus()
        .lines()
        .find_map(|line| {
            let (metric, value) = line.split_once(' ')?;
            (metric == expected).then(|| value.parse().expect("inference metric count"))
        })
        .expect("inference metric")
}

async fn wait_for_outstanding(gateway: &ServerHandle, expected: u64) {
    wait_for_metrics(gateway, &format!("{OUTSTANDING} {expected}")).await;
}

#[tokio::test]
async fn estimated_enforce_prefers_faster_service_and_returns_to_p2c_when_stale() {
    let (gateway, _auth, mut fast, mut slow) = estimated_pool(RoutingMode::Enforce).await;
    let addr = gateway.bound_listeners()[0].local_addr;

    let (selected_fast, held) = open_stream(addr, &mut fast, &mut slow).await;
    assert!(
        selected_fast,
        "shorter service time should outweigh the busy worker's existing request"
    );
    let estimated_dispatch =
        format!("{ESTIMATE_METRIC}{{mode=\"enforce\",stage=\"dispatch\",kind=\"estimated_time\"}}");
    assert_eq!(metric_count(&gateway, &estimated_dispatch), 1);

    fast.reply(MetricsReply::Slow);
    slow.reply(MetricsReply::Slow);
    // The current-thread runtime cannot poll workers during this deliberate stall. Their
    // last usable samples expire together before the next request can use them.
    std::thread::sleep(Duration::from_millis(450));
    assert_eq!(
        metric_count(
            &gateway,
            "gateaegis_inference_routing_workers{state=\"stale\"}"
        ),
        2
    );
    let (selected_fast, fallback) = open_stream(addr, &mut fast, &mut slow).await;
    assert!(
        !selected_fast,
        "P2C should choose the peer without an in-flight gateway request"
    );
    wait_for_metrics(
        &gateway,
        "gateaegis_inference_routing_decisions_total{mode=\"enforce\",result=\"p2c_fallback\"} 1",
    )
    .await;
    assert_eq!(metric_count(&gateway, &estimated_dispatch), 1);

    held.finish().await;
    fallback.finish().await;
    wait_for_outstanding(&gateway, 0).await;
    within(gateway.shutdown_gracefully())
        .await
        .expect("gateway shutdown");
}

#[tokio::test]
async fn estimated_observe_keeps_p2c_dispatch_and_records_recommendation() {
    let (gateway, _auth, mut fast, mut slow) = estimated_pool(RoutingMode::Observe).await;
    let addr = gateway.bound_listeners()[0].local_addr;
    let recommendation = format!(
        "{ESTIMATE_METRIC}{{mode=\"observe\",stage=\"recommendation\",kind=\"estimated_time\"}}"
    );
    let dispatch =
        format!("{ESTIMATE_METRIC}{{mode=\"observe\",stage=\"dispatch\",kind=\"estimated_time\"}}");

    let (selected_fast, first) = open_stream(addr, &mut fast, &mut slow).await;
    let tokens_per_request = outstanding_tokens(&gateway);
    let held_fast = if selected_fast {
        first
    } else {
        let (selected_fast, second) = open_stream(addr, &mut fast, &mut slow).await;
        assert!(
            selected_fast,
            "P2C should choose the worker without a local stream"
        );
        first.finish().await;
        wait_for_outstanding(&gateway, tokens_per_request).await;
        second
    };

    let before = metric_count(&gateway, &recommendation);
    let (selected_fast, p2c) = open_stream(addr, &mut fast, &mut slow).await;
    assert!(
        !selected_fast,
        "observe mode should keep dispatching according to P2C"
    );
    assert_eq!(metric_count(&gateway, &recommendation), before + 1);
    assert_eq!(metric_count(&gateway, &dispatch), 0);

    held_fast.finish().await;
    p2c.finish().await;
    wait_for_outstanding(&gateway, 0).await;
    within(gateway.shutdown_gracefully())
        .await
        .expect("gateway shutdown");
}

#[tokio::test]
async fn concurrent_short_streams_spread_work_between_scrapes_and_release_local_load() {
    let auth = auth_server().await;
    let mut background = worker(MetricsReply::with_load(1, 0, 0.5)).await;
    let mut idle = worker(MetricsReply::ready(0)).await;
    let gateway = start(burst_config(auth.addr, background.addr(), idle.addr())).await;
    let addr = gateway.bound_listeners()[0].local_addr;
    wait_for_metrics(
        &gateway,
        "gateaegis_inference_routing_workers{state=\"fresh\"} 2",
    )
    .await;

    let (to_background, first) = open_stream(addr, &mut background, &mut idle).await;
    assert!(
        !to_background,
        "initial request should go to the idle worker"
    );
    let tokens_per_request = outstanding_tokens(&gateway);
    assert!(tokens_per_request > 0);

    let mut burst = Vec::new();
    let mut used_background = false;
    for _ in 1..BURST_SIZE {
        let (to_background, stream) = open_stream(addr, &mut background, &mut idle).await;
        used_background |= to_background;
        burst.push(stream);
    }
    assert!(
        used_background,
        "a held burst should use both workers during one scrape interval"
    );
    let total = tokens_per_request * u64::from(BURST_SIZE);
    wait_for_outstanding(&gateway, total).await;
    assert_eq!(
        status(addr, VALID_KEY, MODEL).await,
        StatusCode::TOO_MANY_REQUESTS
    );

    first.finish().await;
    wait_for_outstanding(&gateway, total - tokens_per_request).await;
    let (_, replacement) = open_stream(addr, &mut background, &mut idle).await;
    wait_for_outstanding(&gateway, total).await;

    replacement.cancel().await;
    wait_for_outstanding(&gateway, total - tokens_per_request).await;
    for stream in burst {
        stream.finish().await;
    }
    wait_for_outstanding(&gateway, 0).await;

    let (to_background, last) = open_stream(addr, &mut background, &mut idle).await;
    assert!(
        !to_background,
        "draining local work should restore the idle worker preference"
    );
    last.finish().await;
    wait_for_outstanding(&gateway, 0).await;
    wait_for_metrics(
        &gateway,
        "gateaegis_inference_routing_decisions_total{mode=\"enforce\",result=\"p2c_fallback\"} 0",
    )
    .await;
    assert_eq!((background.scrapes(), idle.scrapes()), (1, 1));
    within(gateway.shutdown_gracefully())
        .await
        .expect("gateway shutdown");
}

#[tokio::test]
async fn enforce_uses_load_and_falls_back_for_invalid_telemetry() {
    let auth = auth_server().await;
    let mut high = worker(MetricsReply::ready(100)).await;
    let mut low = worker(MetricsReply::ready(0)).await;
    let gateway = start(config(auth.addr, high.addr(), low.addr())).await;
    let addr = gateway.bound_listeners()[0].local_addr;

    let metrics = wait_for_metrics(
        &gateway,
        "gateaegis_inference_routing_workers{state=\"fresh\"} 2",
    )
    .await;
    assert!(metrics.contains("gateaegis_inference_routing_waiting_requests 100\n"));
    assert!(!metrics.contains(ESTIMATE_METRIC));
    for private in [
        MODEL,
        VALID_KEY,
        "operator-secret",
        "private prompt",
        &high.addr().to_string(),
    ] {
        assert!(!metrics.contains(private));
    }
    assert_eq!(
        status(addr, "Bearer invalid", MODEL).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        status(addr, VALID_KEY, "wrong-model").await,
        StatusCode::FORBIDDEN
    );
    high.assert_no_dispatch();
    low.assert_no_dispatch();

    let response = send(addr, VALID_KEY, MODEL).await;
    assert_eq!(response.status(), StatusCode::OK);
    let output = within(low.receives.recv())
        .await
        .expect("least waiting worker");
    finish(response, output).await;
    high.assert_no_dispatch();

    high.reply(MetricsReply::Ready {
        model: MODEL,
        running: 0,
        waiting: 150,
        kv_usage: 0.1,
        process_start: 2,
    });
    wait_for_metrics(
        &gateway,
        "gateaegis_inference_routing_scrapes_total{result=\"reset\"} 1",
    )
    .await;
    wait_for_metrics(&gateway, "gateaegis_inference_routing_waiting_requests 150").await;

    high.reply(MetricsReply::Invalid);
    wait_for_metrics(
        &gateway,
        "gateaegis_inference_routing_workers{state=\"missing\"} 1",
    )
    .await;
    let response = send(addr, VALID_KEY, MODEL).await;
    assert_eq!(response.status(), StatusCode::OK);
    let output = within(async {
        tokio::select! {
            output = high.receives.recv() => output,
            output = low.receives.recv() => output,
        }
    })
    .await
    .expect("same-pool fallback");
    finish(response, output).await;
    wait_for_metrics(
        &gateway,
        "gateaegis_inference_routing_decisions_total{mode=\"enforce\",result=\"p2c_fallback\"} 1",
    )
    .await;
    within(gateway.shutdown_gracefully())
        .await
        .expect("gateway shutdown");
}

#[tokio::test]
async fn wrong_model_quarantine_survives_reload_until_a_valid_scrape() {
    let auth = auth_server().await;
    let mut high = worker(MetricsReply::wrong_model()).await;
    let mut low = worker(MetricsReply::ready(0)).await;
    let cfg = config(auth.addr, high.addr(), low.addr());
    let gateway = start(cfg.clone()).await;
    let addr = gateway.bound_listeners()[0].local_addr;
    wait_for_metrics(
        &gateway,
        "gateaegis_inference_routing_workers{state=\"model_mismatch\"} 1",
    )
    .await;
    high.reply(MetricsReply::Unavailable);
    low.reply(MetricsReply::wrong_model());
    wait_for_metrics(
        &gateway,
        "gateaegis_inference_routing_workers{state=\"model_mismatch\"} 2",
    )
    .await;
    assert_eq!(
        status(addr, VALID_KEY, MODEL).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    high.assert_no_dispatch();
    low.assert_no_dispatch();

    within(Box::pin(gateway.reload_config(cfg, false)))
        .await
        .expect("publish unchanged pool");
    assert_eq!(
        status(addr, VALID_KEY, MODEL).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    high.assert_no_dispatch();
    low.assert_no_dispatch();

    high.reply(MetricsReply::ready(0));
    wait_for_metrics(
        &gateway,
        "gateaegis_inference_routing_workers{state=\"fresh\"} 1",
    )
    .await;
    let response = send(addr, VALID_KEY, MODEL).await;
    let output = within(high.receives.recv())
        .await
        .expect("worker with recovered model");
    finish(response, output).await;
    low.assert_no_dispatch();
    within(gateway.shutdown_gracefully())
        .await
        .expect("gateway shutdown");
}

#[tokio::test]
async fn reload_replaces_pollers_without_interrupting_stream_or_admission() {
    let auth = auth_server().await;
    let mut retired = worker(MetricsReply::ready(0)).await;
    let mut busy = worker(MetricsReply::ready(100)).await;
    let mut replacement = worker(MetricsReply::ready(0)).await;
    let cfg = config(auth.addr, retired.addr(), busy.addr());
    let gateway = start(cfg).await;
    let addr = gateway.bound_listeners()[0].local_addr;

    wait_for_metrics(
        &gateway,
        "gateaegis_inference_routing_workers{state=\"fresh\"} 2",
    )
    .await;
    let mut stream = send(addr, VALID_KEY, MODEL).await;
    assert_eq!(stream.status(), StatusCode::OK);
    let output = within(retired.receives.recv())
        .await
        .expect("initial worker");
    let frame = within(stream.body_mut().frame())
        .await
        .expect("first frame")
        .expect("early token");
    assert_eq!(frame.into_data().ok().as_deref(), Some(FIRST.as_bytes()));

    let next = config(auth.addr, replacement.addr(), busy.addr());
    within(Box::pin(gateway.reload_config(next, false)))
        .await
        .expect("publish replacement");
    wait_for_metrics(
        &gateway,
        "gateaegis_inference_routing_workers{state=\"fresh\"} 2",
    )
    .await;
    assert!(replacement.scrapes() > 0);
    assert_eq!(
        status(addr, VALID_KEY, MODEL).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    replacement.assert_no_dispatch();
    busy.assert_no_dispatch();

    finish(stream, output).await;
    let response = send(addr, VALID_KEY, MODEL).await;
    let output = within(replacement.receives.recv())
        .await
        .expect("replacement worker");
    finish(response, output).await;
    let retired_scrapes = retired.scrapes();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(retired.scrapes(), retired_scrapes);
    within(gateway.shutdown_gracefully())
        .await
        .expect("gateway shutdown");
    let replacements = replacement.scrapes();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(replacement.scrapes(), replacements);
}
