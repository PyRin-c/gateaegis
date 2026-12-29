//! Loopback coverage for authenticated upstream HTTP/3 and its fallback policy.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::future::Future;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use gateaegis_core::Error;
use gateaegis_core::acme::local::{Authority, Purpose};
use gateaegis_core::auth::AuthRequestConfig;
use gateaegis_core::body::{BodyError, GateBody, RequestBody};
use gateaegis_core::config::{Config, ListenerProtocol, RouteAction};
use gateaegis_core::handler::{ConnectionInfo, ProxyHandler, RequestMeta};
use gateaegis_core::proxy::UpstreamHttpVersion;
use gateaegis_core::server::{ServerBuilder, ServerHandle};
use gateaegis_tls::{
    GateAegisCertResolver, SniCertTable, TlsPolicySpec, build_tcp_client_config,
    build_tcp_server_config, load_certificate_from_files, load_trust_roots_from_pem_file,
    parse_sni_server_name,
};
use http::header::{CACHE_CONTROL, ETAG, IF_NONE_MATCH, TRAILER};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Version};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame};
use hyper::client::conn::http2::{SendRequest, handshake};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::time::{Sleep, sleep, timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector, client::TlsStream};

const BUDGET: Duration = Duration::from_secs(6);
const BIND_ATTEMPTS: usize = 8;
const FRONT: &str = r#"
[server]
graceful_shutdown_timeout_ms = 250
[[listeners]]
id = "front"
bind = "127.0.0.1:0"
protocol = "http"
[[routes]]
id = "site"
listener = "front"
host = "front.test"
path_prefix = "/"
[routes.proxy_set_headers]
x-from-gateway = "configured"
[routes.action]
type = "proxy"
upstream = "app"
"#;

fn proxy_config(addr: SocketAddr, mode: &str, roots: &std::path::Path) -> Config {
    Config::from_toml_str(&format!(
        r#"{FRONT}
[tls_profiles.origin]
policy = "hybrid_required"
[[upstreams]]
id = "app"
scheme = "https"
tls_profile = "origin"
sni_server_name = "origin.test"
trust_bundle = '{}'
http_version = "{mode}"
connect_timeout_ms = 350
response_header_timeout_ms = 2500
stream_idle_timeout_ms = 2500
max_connections_per_endpoint = 1
allowed_cidrs = ["127.0.0.1/32"]
endpoints = [{{ addr = "{addr}" }}]
[upstreams.retry]
total_timeout_ms = 3500
max_retries = 3
retry_budget_percent = 100
"#,
        roots.display()
    ))
    .unwrap()
}

fn reserve_loopback_pair() -> Option<(std::net::TcpListener, UdpSocket)> {
    // TCP and UDP can have different ephemeral port ranges. Let the OS choose
    // a usable UDP port, then check that the same address is available for TCP.
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let tcp = std::net::TcpListener::bind(udp.local_addr().unwrap());
    if tcp
        .as_ref()
        .is_err_and(|err| err.kind() == ErrorKind::AddrInUse)
    {
        return None;
    }
    Some((tcp.unwrap(), udp))
}

struct OriginFiles {
    dir: tempfile::TempDir,
    roots: PathBuf,
    origin: Config,
}

impl OriginFiles {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = Authority::create(Purpose::Server).unwrap();
        let authority = Authority::open(Purpose::Server, &root.certificate, root.key).unwrap();
        let cert = authority
            .server(&["origin.test".into(), "front.test".into()])
            .unwrap();
        let roots = dir.path().join("roots.pem");
        let identity = dir.path().join("server.pem");
        fs::write(&roots, Authority::trust_pem(&root.certificate)).unwrap();
        fs::write(&identity, cert.bundle().as_bytes()).unwrap();
        let origin = Config::from_toml_str(&format!(
            r#"
[server]
graceful_shutdown_timeout_ms = 250
[tls_profiles.origin]
policy = "hybrid_required"
[[listeners]]
id = "origin"
bind = "127.0.0.1:0"
protocol = "https"
tls_profile = "origin"
certificates = ["origin"]
strict_sni = true
[[certificates]]
id = "origin"
server_names = ["origin.test", "front.test"]
[certificates.source]
type = "files"
certificate = '{path}'
private_key = '{path}'
[[routes]]
id = "origin"
listener = "origin"
host = "origin.test"
path_prefix = "/"
"#,
            path = identity.display(),
        ))
        .unwrap();
        Self { dir, roots, origin }
    }

    fn untrusted_roots(&self) -> PathBuf {
        let path = self.dir.path().join("other-root.pem");
        let root = Authority::create(Purpose::Server).unwrap();
        fs::write(&path, Authority::trust_pem(&root.certificate)).unwrap();
        path
    }

    fn proxy_config(&self, addr: SocketAddr, mode: &str) -> Config {
        let mut config = proxy_config(addr, mode, &self.roots);
        let listener = &mut config.listeners[0];
        listener.protocol = ListenerProtocol::Https;
        listener.tls_profile = Some("origin".into());
        listener.certificates = vec!["origin".into()];
        config.certificates.clone_from(&self.origin.certificates);
        config
    }

    fn client_identity(&self) -> (PathBuf, PathBuf) {
        let root = Authority::create(Purpose::Device).unwrap();
        let authority = Authority::open(Purpose::Device, &root.certificate, root.key).unwrap();
        let client = authority.device("test-proxy").unwrap();
        let roots = self.dir.path().join("clients.pem");
        let identity = self.dir.path().join("client.pem");
        fs::write(&roots, Authority::trust_pem(&root.certificate)).unwrap();
        fs::write(&identity, client.bundle().as_bytes()).unwrap();
        (roots, identity)
    }

    async fn start(
        &self,
        handler: &(impl ProxyHandler + Clone),
        client_roots: Option<PathBuf>,
    ) -> ServerHandle {
        self.start_pair(handler, client_roots, true).await.0
    }

    async fn start_with_silent_udp(&self, handler: &Origin) -> (ServerHandle, UdpSocket) {
        let (origin, socket) = self.start_pair(handler, None, false).await;
        (origin, socket.unwrap())
    }

    async fn start_pair(
        &self,
        handler: &(impl ProxyHandler + Clone),
        client_roots: Option<PathBuf>,
        quic: bool,
    ) -> (ServerHandle, Option<UdpSocket>) {
        let mut config = self.origin.clone();
        config.listeners[0].enable_http3 = quic;
        config.listeners[0].client_auth_trust_bundle = client_roots;
        let mut last_bind_error = None;
        for _ in 0..BIND_ATTEMPTS {
            let Some((tcp, udp)) = reserve_loopback_pair() else {
                continue;
            };
            let addr = tcp.local_addr().unwrap();
            config.listeners[0].bind = addr;
            let server = ServerBuilder::new(config.clone())
                .with_handler(handler.clone())
                .build()
                .unwrap();

            // Keep both reservations through configuration and release them only
            // for the production bind. A silent UDP socket stays bound throughout.
            drop(tcp);
            let silent_udp = (!quic).then_some(udp);
            match server.start().await {
                Err(Error::Io { context, source })
                    if source.kind() == ErrorKind::AddrInUse
                        && (context == format!("binding listener 'origin' on {addr}")
                            || (quic
                                && context
                                    == format!(
                                        "binding UDP socket for HTTP/3 listener 'origin' on {addr}"
                                    ))) =>
                {
                    last_bind_error = Some(Error::Io { context, source });
                }
                result => {
                    let origin = result.unwrap();
                    let listener = &origin.bound_listeners()[0];
                    assert_eq!(listener.local_addr, addr);
                    assert_eq!(listener.quic_local_addr, quic.then_some(addr));
                    return (origin, silent_udp);
                }
            }
        }
        unreachable!(
            "could not bind matching loopback TCP and UDP ports after {BIND_ATTEMPTS} attempts: {last_bind_error:?}"
        )
    }
}

#[derive(Debug)]
struct Seen {
    method: Method,
    path: String,
    version: Version,
    peer: SocketAddr,
    data: Bytes,
    trailers: HeaderMap,
    gateway_header: bool,
}

#[derive(Clone, Default)]
struct Origin {
    seen: Arc<Mutex<Vec<Seen>>>,
    stream_dropped: Arc<Notify>,
    header_delay: Duration,
}

impl ProxyHandler for Origin {
    type Ctx = ();
    fn new_ctx(&self) -> Self::Ctx {}

    fn handle_request<'a>(
        &'a self,
        conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut (),
        req: Request<RequestBody>,
    ) -> Pin<Box<dyn Future<Output = Response<GateBody>> + Send + 'a>> {
        Box::pin(async move {
            if req.uri().path() == "/delayed" {
                sleep(self.header_delay).await;
            }
            let (parts, body) = req.into_parts();
            let Ok(body) = body.collect().await else {
                return Response::builder()
                    .status(400)
                    .body(GateBody::empty())
                    .unwrap();
            };
            let seen = Seen {
                method: parts.method,
                path: parts.uri.path().into(),
                version: parts.version,
                peer: conn.peer_addr,
                trailers: body.trailers().cloned().unwrap_or_default(),
                data: body.to_bytes(),
                gateway_header: parts.headers.get("x-from-gateway")
                    == Some(&HeaderValue::from_static("configured")),
            };
            let response = match seen.path.as_str() {
                "/metrics" => GateBody::full(concat!(
                    "vllm:num_requests_running{model_name=\"mock\",engine=\"0\"} 0\n",
                    "vllm:num_requests_waiting{model_name=\"mock\",engine=\"0\"} 0\n",
                    "vllm:kv_cache_usage_perc{model_name=\"mock\",engine=\"0\"} 0.1\n",
                    "process_start_time_seconds 100\n"
                )),
                "/chat" => GateBody::full(
                    r#"{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":5,"completion_tokens":1}}"#,
                ),
                "/hold" => GateBody::from_body(OriginStream {
                    delay: Box::pin(sleep(Duration::ZERO)),
                    reset: false,
                    dropped: Arc::clone(&self.stream_dropped),
                }),
                "/reset" => GateBody::from_body(OriginStream {
                    delay: Box::pin(sleep(Duration::ZERO)),
                    reset: true,
                    dropped: Arc::clone(&self.stream_dropped),
                }),
                _ => {
                    let mut trailers = HeaderMap::new();
                    trailers.insert("x-origin-trailer", HeaderValue::from_static("complete"));
                    GateBody::full("origin-response").with_trailers(trailers)
                }
            };
            let delay_chat = seen.path == "/chat" && !self.header_delay.is_zero();
            self.seen.lock().unwrap().push(seen);
            if delay_chat {
                sleep(self.header_delay).await;
            }
            Response::new(response)
        })
    }
}

struct OriginStream {
    delay: Pin<Box<Sleep>>,
    reset: bool,
    dropped: Arc<Notify>,
}

impl Body for OriginStream {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        if self.reset {
            return Poll::Ready(Some(Err(BodyError::Stream("origin reset test".into()))));
        }
        if self.delay.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        self.delay
            .as_mut()
            .reset(tokio::time::Instant::now() + Duration::from_millis(25));
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"stream-chunk")))))
    }
}

impl Drop for OriginStream {
    fn drop(&mut self) {
        self.dropped.notify_one();
    }
}

async fn start_proxy(config: Config) -> ServerHandle {
    ServerBuilder::new(config)
        .build()
        .unwrap()
        .start()
        .await
        .unwrap()
}

async fn front_tls(proxy: &ServerHandle, files: &OriginFiles, alpn: &[u8]) -> TlsStream<TcpStream> {
    let roots = load_trust_roots_from_pem_file(&files.roots).unwrap();
    let (config, _) =
        build_tcp_client_config(&TlsPolicySpec::default(), &roots, None, vec![alpn.to_vec()])
            .unwrap();
    let socket = TcpStream::connect(proxy.bound_listeners()[0].local_addr)
        .await
        .unwrap();
    TlsConnector::from(Arc::new(config))
        .connect(parse_sni_server_name("front.test").unwrap(), socket)
        .await
        .unwrap()
}

async fn front_client(proxy: &ServerHandle, files: &OriginFiles) -> SendRequest<GateBody> {
    let io = front_tls(proxy, files, b"h2").await;
    let (sender, conn) = handshake(TokioExecutor::new(), TokioIo::new(io))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
}

fn request(method: Method, path: &str, body: GateBody) -> Request<GateBody> {
    Request::builder()
        .method(method)
        .uri(format!("https://front.test{path}"))
        .body(body)
        .unwrap()
}

async fn send(proxy: &ServerHandle, files: &OriginFiles, method: Method, path: &str) -> StatusCode {
    timeout(BUDGET, async {
        let mut client = front_client(proxy, files).await;
        let response = client
            .send_request(request(method, path, GateBody::empty()))
            .await
            .unwrap();
        let status = response.status();
        response.into_body().collect().await.unwrap();
        status
    })
    .await
    .unwrap()
}

#[derive(Clone, Default)]
struct TrailerOrigin {
    requests: Arc<AtomicUsize>,
    conditional: Arc<AtomicUsize>,
    release: Arc<Notify>,
}

impl ProxyHandler for TrailerOrigin {
    type Ctx = ();
    fn new_ctx(&self) -> Self::Ctx {}

    fn handle_request<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut (),
        req: Request<RequestBody>,
    ) -> Pin<Box<dyn Future<Output = Response<GateBody>> + Send + 'a>> {
        Box::pin(async move {
            let attempt = self.requests.fetch_add(1, Ordering::Relaxed);
            if req.uri().path() == "/declared-trailers" {
                let data = Bytes::from(format!("origin-{attempt}"));
                let body = if attempt == 0 {
                    GateBody::from_body(DeferredBody {
                        release: Box::pin(Arc::clone(&self.release).notified_owned()),
                        data: Some(data),
                    })
                } else {
                    GateBody::full(data)
                };
                return Response::builder()
                    .header(TRAILER, "x-origin-trailer")
                    .header(CACHE_CONTROL, "public, max-age=3600")
                    .body(body)
                    .unwrap();
            }
            if let Some(etag) = req.headers().get(IF_NONE_MATCH) {
                assert_eq!(etag, "\"old\"");
                self.conditional.fetch_add(1, Ordering::Relaxed);
                return Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header(ETAG, "\"old\"")
                    .header(TRAILER, "x-origin-trailer")
                    .header(CACHE_CONTROL, "public, max-age=3600")
                    .body(GateBody::empty())
                    .unwrap();
            }
            if attempt == 0 {
                return Response::builder()
                    .header(ETAG, "\"old\"")
                    .header(CACHE_CONTROL, "public, max-age=0, must-revalidate")
                    .body(GateBody::full("old"))
                    .unwrap();
            }
            Response::builder()
                .header(CACHE_CONTROL, "no-store")
                .body(GateBody::full("fresh"))
                .unwrap()
        })
    }
}

struct DeferredBody {
    release: Pin<Box<dyn Future<Output = ()> + Send>>,
    data: Option<Bytes>,
}

impl Body for DeferredBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        if self.data.is_none() {
            return Poll::Ready(None);
        }
        std::task::ready!(self.release.as_mut().poll(cx));
        Poll::Ready(self.data.take().map(|data| Ok(Frame::data(data))))
    }
}

fn add_test_cache(config: &mut Config) {
    let cache = toml::from_str("read_while_writer = true\ncollapsed_forwarding = true").unwrap();
    config.caches.insert("test".into(), cache);
    config.routes[0].action = RouteAction::Proxy {
        upstream: "app".into(),
        cache: Some("test".into()),
    };
}

#[tokio::test]
async fn h3_declared_trailers_bypass_cache_storage_and_read_while_writer() {
    let files = OriginFiles::new();
    let handler = TrailerOrigin::default();
    let origin = files.start(&handler, None).await;
    let mut config = files.proxy_config(origin.bound_listeners()[0].local_addr, "h3");
    config.upstreams[0].max_connections_per_endpoint = 2;
    add_test_cache(&mut config);
    let proxy = start_proxy(config).await;
    timeout(BUDGET, async {
        let mut client = front_client(&proxy, &files).await;
        let make_request = || request(Method::GET, "/declared-trailers", GateBody::empty());
        let leader = client.send_request(make_request()).await.unwrap();
        assert_eq!(leader.status(), StatusCode::OK);
        assert_eq!(leader.headers()["x-cache"], "BYPASS");
        assert!(!leader.headers().contains_key(TRAILER));

        // The first origin body cannot finish yet. The follower must fetch its
        // own response and finish independently of that body.
        let follower = client.send_request(make_request()).await.unwrap();
        assert_eq!(follower.status(), StatusCode::OK);
        assert_eq!(follower.headers()["x-cache"], "BYPASS");
        assert_eq!(
            follower.into_body().collect().await.unwrap().to_bytes(),
            "origin-1"
        );
        handler.release.notify_one();
        let leader = leader.into_body().collect().await.unwrap();
        assert!(leader.trailers().is_none());
        assert_eq!(leader.to_bytes(), "origin-0");

        let later = client.send_request(make_request()).await.unwrap();
        assert_eq!(later.headers()["x-cache"], "BYPASS");
        assert_eq!(
            later.into_body().collect().await.unwrap().to_bytes(),
            "origin-2"
        );
        assert_eq!(handler.requests.load(Ordering::Relaxed), 3);
    })
    .await
    .unwrap();
    proxy.shutdown_gracefully().await.unwrap();
    origin.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn h3_not_modified_with_declared_trailers_does_not_refresh_cache() {
    let files = OriginFiles::new();
    let handler = TrailerOrigin::default();
    let origin = files.start(&handler, None).await;
    let mut config = files.proxy_config(origin.bound_listeners()[0].local_addr, "h3");
    add_test_cache(&mut config);
    let proxy = start_proxy(config).await;
    timeout(BUDGET, async {
        let mut client = front_client(&proxy, &files).await;
        let make_request = || request(Method::GET, "/revalidate", GateBody::empty());
        let seed = client.send_request(make_request()).await.unwrap();
        assert_eq!(seed.status(), StatusCode::OK);
        assert_eq!(seed.headers()["x-cache"], "MISS");
        assert_eq!(seed.into_body().collect().await.unwrap().to_bytes(), "old");

        let refreshed = client.send_request(make_request()).await.unwrap();
        assert_eq!(refreshed.status(), StatusCode::OK);
        assert_eq!(refreshed.headers()["x-cache"], "BYPASS");
        assert_eq!(
            refreshed.into_body().collect().await.unwrap().to_bytes(),
            "fresh"
        );
        assert_eq!(handler.conditional.load(Ordering::Relaxed), 1);
        assert_eq!(handler.requests.load(Ordering::Relaxed), 3);
    })
    .await
    .unwrap();
    proxy.shutdown_gracefully().await.unwrap();
    origin.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn h3_streams_requests_and_trailers_reuses_connections_and_retires_on_reload() {
    let files = OriginFiles::new();
    let handler = Origin::default();
    let origin = files.start(&handler, None).await;
    let addr = origin.bound_listeners()[0].local_addr;
    let config = files.proxy_config(addr, "h3");
    let proxy = start_proxy(config.clone()).await;
    let mut client = front_client(&proxy, &files).await;
    let mut trailers = HeaderMap::new();
    trailers.insert("x-client-trailer", HeaderValue::from_static("sent"));
    let req = request(
        Method::POST,
        "/echo",
        GateBody::full("payload").with_trailers(trailers),
    );
    let resp = timeout(BUDGET, client.send_request(req))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = timeout(BUDGET, resp.into_body().collect())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(body.trailers().unwrap()["x-origin-trailer"], "complete");
    assert_eq!(body.to_bytes(), "origin-response");

    assert_eq!(
        send(&proxy, &files, Method::GET, "/again").await,
        StatusCode::OK
    );
    proxy.reload_config(config, false).await.unwrap();
    assert_eq!(
        send(&proxy, &files, Method::GET, "/reloaded").await,
        StatusCode::OK
    );
    {
        let seen = handler.seen.lock().unwrap();
        assert_eq!(seen.len(), 3);
        assert!(
            seen.iter()
                .all(|r| r.version == Version::HTTP_3 && r.gateway_header)
        );
        assert_eq!(seen[0].method, Method::POST);
        assert_eq!(seen[0].data, "payload");
        assert_eq!(seen[0].trailers["x-client-trailer"], "sent");
        assert_eq!(seen[0].peer, seen[1].peer);
        assert_eq!(origin.metrics().snapshot().handshakes_succeeded, 2);
    }
    drop(client);
    proxy.shutdown_gracefully().await.unwrap();
    origin.shutdown_gracefully().await.unwrap();
}

const TEST_KEY: &[u8] = b"local test JWT signing key for inference only";

fn inference_config(mut config: Config) -> Config {
    let route = &mut config.routes[0];
    route.allowed_methods = vec!["POST".into()];
    route.path_prefix = None;
    route.path_exact = Some("/chat".into());
    route.proxy_set_headers.clear();
    let jwks = serde_json::json!({"keys":[{"kty":"oct","alg":"HS256","kid":"test","k":gateaegis_core::auth::base64url_encode(TEST_KEY)}]});
    route.auth_jwt = Some(
        toml::from_str(&format!(
            r#"
        allowed_algorithms = ["HS256"]
        jwks_json = '{jwks}'
        forward_claims = {{ tenant = "x-tenant" }}
    "#
        ))
        .unwrap(),
    );
    config.upstreams[0].lb_policy = gateaegis_core::lb::LbPolicyKind::P2cLeastRequests;
    config.upstreams[0].retry.max_retries = 0;
    config.server.inference = Some(
        toml::from_str(
            r#"
        [routes.site]
        api = "chat"
        tenant_header = "X-Tenant"
        [routes.site.routing]
        model = "mock"
        poll_interval_ms = 1500
        scrape_timeout_ms = 1200
        stale_after_ms = 5000
        [tenants.123]
        models = ["mock"]
        budget = { requests_per_minute = 1 }
        [tenants.true]
        models = ["mock"]
        budget = { requests_per_minute = 1 }
    "#,
        )
        .unwrap(),
    );
    config
}

fn chat_request(tenant: &str) -> Request<GateBody> {
    use gateaegis_core::auth::{base64url_encode, hmac_sha256};
    let header = base64url_encode(br#"{"alg":"HS256","kid":"test"}"#);
    let claims = format!(r#"{{"exp":4102444800,"tenant":{tenant}}}"#);
    let input = format!("{header}.{}", base64url_encode(claims.as_bytes()));
    let signature = base64url_encode(&hmac_sha256(TEST_KEY, input.as_bytes()));
    let mut req = request(
        Method::POST,
        "/chat",
        GateBody::full(
            r#"{"model":"mock","messages":[{"role":"user","content":"test"}],"max_tokens":8}"#,
        ),
    );
    req.headers_mut().insert(
        "authorization",
        format!("Bearer {input}.{signature}").parse().unwrap(),
    );
    req.headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    req.headers_mut()
        .insert("x-tenant", HeaderValue::from_static("123"));
    req
}

async fn await_inference_scrape(proxy: &ServerHandle) {
    timeout(BUDGET, async {
        loop {
            if proxy.metrics().render_prometheus().lines().any(|line| {
                line.strip_prefix("gateaegis_inference_routing_scrapes_total{result=\"success\"} ")
                    .is_some_and(|count| count != "0")
            }) {
                return;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h3_inference_scrapes_and_charges_only_verified_string_tenants() {
    let files = OriginFiles::new();
    let handler = Origin::default();
    let origin = files.start(&handler, None).await;
    let addr = origin.bound_listeners()[0].local_addr;
    let proxy = start_proxy(inference_config(files.proxy_config(addr, "h3"))).await;
    await_inference_scrape(&proxy).await;
    let mut client = front_client(&proxy, &files).await;
    for (tenant, expected) in [
        (r#""true","tenant":"123""#, StatusCode::UNAUTHORIZED),
        ("123", StatusCode::FORBIDDEN),
        ("true", StatusCode::FORBIDDEN),
        (r#""123""#, StatusCode::OK),
        (r#""123""#, StatusCode::TOO_MANY_REQUESTS),
    ] {
        let response = timeout(BUDGET, client.send_request(chat_request(tenant)))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), expected, "{tenant}");
        response.into_body().collect().await.unwrap();
    }
    {
        let seen = handler.seen.lock().unwrap();
        assert!(seen.iter().all(|s| s.version == Version::HTTP_3));
        assert_eq!(seen.iter().filter(|s| s.path == "/chat").count(), 1);
    }
    proxy.shutdown_gracefully().await.unwrap();
    origin.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn h3_inference_timeout_cancels_the_dispatched_request() {
    let files = OriginFiles::new();
    let handler = Origin {
        header_delay: Duration::from_secs(5),
        ..Origin::default()
    };
    let origin = files.start(&handler, None).await;
    let addr = origin.bound_listeners()[0].local_addr;
    let mut config = inference_config(files.proxy_config(addr, "h3"));
    let mut control = config.upstreams[0].clone();
    control.id = "control".into();
    config.upstreams.push(control);
    let route = config
        .server
        .inference
        .as_mut()
        .unwrap()
        .routes
        .get_mut("site")
        .unwrap();
    route.first_output_timeout_ms = 1200;
    route.cancel = Some(gateaegis_core::inference::Service {
        upstream: "control".into(),
        path: "/stop".into(),
        timeout_ms: 2000,
    });
    let proxy = start_proxy(config).await;
    let mut client = front_client(&proxy, &files).await;
    let response = timeout(BUDGET, client.send_request(chat_request(r#""123""#)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    response.into_body().collect().await.unwrap();
    timeout(BUDGET, async {
        loop {
            if handler
                .seen
                .lock()
                .unwrap()
                .iter()
                .any(|s| s.path == "/stop" && s.method == Method::POST)
            {
                return;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        handler
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.path == "/chat" && s.version == Version::HTTP_3)
    );
    proxy.shutdown_gracefully().await.unwrap();
    origin.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn prefer_h3_inference_scrape_and_publication_dispatch_use_h2_after_a_quic_timeout() {
    let files = OriginFiles::new();
    let handler = Origin::default();
    let (origin, silent_udp) = files.start_with_silent_udp(&handler).await;
    let addr = silent_udp.local_addr().unwrap();
    let mut config = inference_config(files.proxy_config(addr, "prefer_h3"));
    config.server.publication =
        toml::from_str("[site.POST]\nends_at = '2099-01-01T00:00:00Z'").unwrap();
    let routing = config
        .server
        .inference
        .as_mut()
        .unwrap()
        .routes
        .get_mut("site")
        .unwrap()
        .routing
        .as_mut()
        .unwrap();
    routing.mode = gateaegis_core::inference::RoutingMode::Enforce;
    routing.estimated_time = Some(
        toml::from_str("prefill_us_per_token = 60\ndecode_us_per_token = 300\nparallelism = 4")
            .unwrap(),
    );
    let proxy = start_proxy(config).await;
    await_inference_scrape(&proxy).await;
    assert!(
        handler
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.path == "/metrics" && s.version == Version::HTTP_2)
    );

    // A publication deadline routes the POST through the dedicated HTTP/2 sender.
    let mut client = front_client(&proxy, &files).await;
    let response = timeout(BUDGET, client.send_request(chat_request(r#""123""#)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await.unwrap();
    assert!(
        handler
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.path == "/chat" && s.version == Version::HTTP_2)
    );
    assert!(proxy.metrics().render_prometheus().lines().any(|line|
        line == r#"gateaegis_inference_routing_estimates_total{mode="enforce",stage="dispatch",kind="estimated_time"} 1"#));
    proxy.shutdown_gracefully().await.unwrap();
    origin.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn h3_required_never_dials_tcp_and_prefer_h3_falls_back_to_h2_once() {
    let files = OriginFiles::new();
    let handler = Origin::default();
    let (origin, silent_udp) = files.start_with_silent_udp(&handler).await;
    let addr = silent_udp.local_addr().unwrap();
    let proxy = start_proxy(files.proxy_config(addr, "h3")).await;
    assert_eq!(
        send(&proxy, &files, Method::GET, "/").await,
        StatusCode::GATEWAY_TIMEOUT
    );
    assert_eq!(origin.metrics().snapshot().connections_accepted, 0);
    proxy.shutdown_gracefully().await.unwrap();

    let proxy = start_proxy(files.proxy_config(addr, "prefer_h3")).await;
    assert_eq!(
        send(&proxy, &files, Method::POST, "/write").await,
        StatusCode::OK
    );
    assert_eq!(proxy.metrics().snapshot().upstream_retries, 0);
    proxy.shutdown_gracefully().await.unwrap();

    let mut deadline = files.proxy_config(addr, "prefer_h3");
    deadline.upstreams[0].retry.total_timeout_ms = 50;
    let proxy = start_proxy(deadline).await;
    assert_eq!(
        send(&proxy, &files, Method::POST, "/expired").await,
        StatusCode::GATEWAY_TIMEOUT
    );
    assert_eq!(origin.metrics().snapshot().connections_accepted, 1);
    proxy.shutdown_gracefully().await.unwrap();

    for mode in ["h1", "h2", "auto"] {
        let proxy = start_proxy(files.proxy_config(addr, mode)).await;
        assert_eq!(
            send(&proxy, &files, Method::GET, "/non-quic").await,
            StatusCode::OK
        );
        proxy.shutdown_gracefully().await.unwrap();
    }
    {
        let seen = handler.seen.lock().unwrap();
        assert_eq!(seen.len(), 4);
        assert_eq!(seen[0].method, Method::POST);
        assert_eq!(seen[0].path, "/write");
        assert_eq!(
            seen.iter().map(|r| r.version).collect::<Vec<_>>(),
            [
                Version::HTTP_2,
                Version::HTTP_11,
                Version::HTTP_2,
                Version::HTTP_2
            ]
        );
    }
    origin.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn certificate_spiffe_and_client_authentication_fail_closed() {
    let files = OriginFiles::new();
    let handler = Origin::default();
    let origin = files.start(&handler, None).await;
    let addr = origin.bound_listeners()[0].local_addr;
    let untrusted = files.untrusted_roots();
    let mut wrong_root = files.proxy_config(addr, "prefer_h3");
    wrong_root.upstreams[0].trust_bundle = Some(untrusted);
    let mut wrong_name = files.proxy_config(addr, "prefer_h3");
    wrong_name.upstreams[0].sni_server_name = Some("wrong.test".into());
    let mut wrong_spiffe = files.proxy_config(addr, "prefer_h3");
    wrong_spiffe.upstreams[0].allowed_spiffe_ids = vec!["spiffe://origin.test/workload".into()];
    for (index, config) in [wrong_root, wrong_name, wrong_spiffe]
        .into_iter()
        .enumerate()
    {
        let proxy = start_proxy(config).await;
        assert_eq!(
            send(&proxy, &files, Method::GET, "/").await,
            StatusCode::BAD_GATEWAY
        );
        assert_eq!(
            origin.metrics().snapshot().connections_accepted,
            index as u64 + 1
        );
        proxy.shutdown_gracefully().await.unwrap();
    }
    assert!(handler.seen.lock().unwrap().is_empty());
    origin.shutdown_gracefully().await.unwrap();

    let (client_roots, identity) = files.client_identity();
    let origin = files.start(&handler, Some(client_roots)).await;
    let addr = origin.bound_listeners()[0].local_addr;
    let mut config = files.proxy_config(addr, "prefer_h3");
    let proxy = start_proxy(config.clone()).await;
    assert_eq!(
        send(&proxy, &files, Method::POST, "/unauthenticated").await,
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(origin.metrics().snapshot().connections_accepted, 1);
    assert!(handler.seen.lock().unwrap().is_empty());
    proxy.shutdown_gracefully().await.unwrap();

    config.upstreams[0].client_certificate = Some(identity.clone());
    config.upstreams[0].client_private_key = Some(identity);
    let proxy = start_proxy(config).await;
    assert_eq!(
        send(&proxy, &files, Method::POST, "/authenticated").await,
        StatusCode::OK
    );
    assert_eq!(handler.seen.lock().unwrap()[0].version, Version::HTTP_3);
    proxy.shutdown_gracefully().await.unwrap();
    origin.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn disconnect_releases_the_stream_and_a_reset_post_is_never_replayed() {
    let files = OriginFiles::new();
    let handler = Origin::default();
    let origin = files.start(&handler, None).await;
    let addr = origin.bound_listeners()[0].local_addr;
    let proxy = start_proxy(files.proxy_config(addr, "prefer_h3")).await;
    let mut client = front_client(&proxy, &files).await;
    let resp = timeout(
        BUDGET,
        client.send_request(request(Method::GET, "/hold", GateBody::empty())),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let frame = timeout(BUDGET, body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(frame.into_data().unwrap(), "stream-chunk");
    assert_eq!(proxy.list_upstreams()[0].endpoints[0].in_flight, 1);
    drop(body);
    timeout(Duration::from_secs(2), handler.stream_dropped.notified())
        .await
        .unwrap();
    assert_eq!(
        send(&proxy, &files, Method::GET, "/after").await,
        StatusCode::OK
    );

    if let Ok(resp) = timeout(
        BUDGET,
        client.send_request(request(Method::POST, "/reset", GateBody::full("write"))),
    )
    .await
    .unwrap()
        && resp.status() != StatusCode::BAD_GATEWAY
    {
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            timeout(BUDGET, resp.into_body().collect())
                .await
                .unwrap()
                .is_err()
        );
    }
    assert_eq!(proxy.metrics().snapshot().upstream_retries, 0);
    {
        let seen = handler.seen.lock().unwrap();
        assert_eq!(
            seen.iter()
                .filter(|r| r.method == Method::POST && r.path == "/reset")
                .count(),
            1
        );
        assert!(seen.iter().all(|r| r.version == Version::HTTP_3));
    }
    drop(client);
    proxy.shutdown_gracefully().await.unwrap();
    origin.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn internal_auth_uses_h3_and_upgrades_cannot_open_a_tcp_connection() {
    let files = OriginFiles::new();
    let handler = Origin::default();
    let origin = files.start(&handler, None).await;
    let addr = origin.bound_listeners()[0].local_addr;
    let mut config = files.proxy_config(addr, "h3");
    let mut guarded = config.routes[0].clone();
    guarded.id = Some("guarded".into());
    guarded.path_prefix = None;
    guarded.path_exact = Some("/guarded".into());
    guarded.proxy_set_headers.clear();
    guarded.auth_request = Some(AuthRequestConfig {
        upstream: "app".into(),
        uri: "/auth".into(),
        method: "GET".into(),
        copy_headers: vec![],
    });
    guarded.action = RouteAction::Default;
    config.routes.push(guarded);
    let proxy = ServerBuilder::new(config)
        .with_handler(Origin::default())
        .build()
        .unwrap()
        .start()
        .await
        .unwrap();
    assert_eq!(
        send(&proxy, &files, Method::GET, "/guarded").await,
        StatusCode::OK
    );
    {
        let seen = handler.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].path, "/auth");
        assert_eq!(seen[0].version, Version::HTTP_3);
    }
    let mut socket = front_tls(&proxy, &files, b"http/1.1").await;
    socket.write_all(b"GET / HTTP/1.1\r\nHost: front.test\r\nConnection: Upgrade, close\r\nUpgrade: websocket\r\n\r\n").await.unwrap();
    let mut output = String::new();
    timeout(BUDGET, socket.read_to_string(&mut output))
        .await
        .unwrap()
        .unwrap();
    assert!(output.starts_with("HTTP/1.1 501 "), "{output}");
    assert_eq!(origin.metrics().snapshot().connections_accepted, 1);
    proxy.shutdown_gracefully().await.unwrap();
    origin.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn syntax_validation_rejects_incompatible_upstreams() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    for mode in ["h3", "prefer_h3"] {
        let config = proxy_config(
            tcp.local_addr().unwrap(),
            mode,
            std::path::Path::new("roots.pem"),
        );
        assert!(matches!(
            config.upstreams[0].http_version,
            UpstreamHttpVersion::H3 | UpstreamHttpVersion::PreferH3
        ));
        config.validate().unwrap();
        let toml = toml::to_string(&config).unwrap();
        for (setting, value) in [
            ("scheme = \"https\"", "scheme = \"http\""),
            ("id = \"app\"", "id = \"app\"\nproxy_protocol = \"v2\""),
            (
                "id = \"app\"",
                "id = \"app\"\nhealth_check = { path = \"/health\" }",
            ),
            ("min_version = \"1.3\"", "min_version = \"1.2\""),
        ] {
            let invalid = if setting.starts_with("min_version") {
                toml.replace("policy = \"hybrid_required\"", "policy = \"compatible\"")
                    .replace(setting, value)
            } else {
                toml.replace(setting, value)
            };
            assert_ne!(toml, invalid);
            let error = Config::from_toml_str(&invalid).unwrap_err().to_string();
            assert!(error.contains("HTTP/3"), "{error}");
        }
    }
}

#[tokio::test]
async fn request_limit_and_total_stream_deadline_are_enforced() {
    let files = OriginFiles::new();
    let handler = Origin::default();
    let origin = files.start(&handler, None).await;
    let addr = origin.bound_listeners()[0].local_addr;
    let mut config = files.proxy_config(addr, "h3");
    config.limits.max_body_bytes = 4;
    config.upstreams[0].retry.total_timeout_ms = 750;
    let proxy = start_proxy(config).await;
    let mut client = front_client(&proxy, &files).await;

    let mut trailers = HeaderMap::new();
    trailers.insert("x-test", HeaderValue::from_static("unknown-length"));
    let oversized = GateBody::full("12345").with_trailers(trailers);
    let resp = timeout(
        BUDGET,
        client.send_request(request(Method::POST, "/too-big", oversized)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    resp.into_body().collect().await.unwrap();

    let resp = timeout(
        BUDGET,
        client.send_request(request(Method::GET, "/hold", GateBody::empty())),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    assert!(
        timeout(BUDGET, body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .is_data()
    );
    assert!(
        timeout(Duration::from_secs(2), body.collect())
            .await
            .unwrap()
            .is_err()
    );
    timeout(Duration::from_secs(2), handler.stream_dropped.notified())
        .await
        .unwrap();
    assert_eq!(proxy.list_upstreams()[0].endpoints[0].in_flight, 0);
    drop(client);
    proxy.shutdown_gracefully().await.unwrap();
    origin.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn cancelled_quic_handshake_and_fallback_without_h2_alpn_do_not_submit_requests() {
    let files = OriginFiles::new();
    let (tcp, udp) = (0..BIND_ATTEMPTS)
        .find_map(|_| reserve_loopback_pair())
        .unwrap();
    tcp.set_nonblocking(true).unwrap();
    udp.set_nonblocking(true).unwrap();
    let tcp = TcpListener::from_std(tcp).unwrap();
    let udp = tokio::net::UdpSocket::from_std(udp).unwrap();
    let proxy = start_proxy(files.proxy_config(tcp.local_addr().unwrap(), "prefer_h3")).await;
    let mut client = front_client(&proxy, &files).await;
    let cancelled = tokio::spawn(async move {
        client
            .send_request(request(Method::POST, "/cancelled", GateBody::empty()))
            .await
    });
    timeout(BUDGET, udp.recv_from(&mut [0; 1500]))
        .await
        .unwrap()
        .unwrap();
    cancelled.abort();
    assert!(
        timeout(Duration::from_millis(550), tcp.accept())
            .await
            .is_err()
    );

    let policy = &files.origin.tls_profiles["origin"];
    let path = files.dir.path().join("server.pem");
    let cert = load_certificate_from_files("origin", &path, &path, policy).unwrap();
    let mut table = SniCertTable::new(true);
    table.insert(&["origin.test".into()], &cert).unwrap();
    let tls = build_tcp_server_config(policy, Arc::new(GateAegisCertResolver::new(table)), vec![])
        .unwrap();
    let upstream = tokio::spawn(async move {
        let (socket, _) = tcp.accept().await.unwrap();
        let mut stream = TlsAcceptor::from(Arc::new(tls))
            .accept(socket)
            .await
            .unwrap();
        assert!(stream.get_ref().1.alpn_protocol().is_none());
        let read = stream.read(&mut [0; 1]).await;
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "received HTTP application data"
        );
    });
    assert_eq!(
        send(&proxy, &files, Method::POST, "/no-alpn").await,
        StatusCode::BAD_GATEWAY
    );
    timeout(BUDGET, upstream).await.unwrap().unwrap();
    proxy.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn concurrent_prefer_h3_requests_share_the_handshake_timeout() {
    let files = OriginFiles::new();
    let handler = Origin::default();
    let (origin, silent_udp) = files.start_with_silent_udp(&handler).await;
    let mut config = files.proxy_config(silent_udp.local_addr().unwrap(), "prefer_h3");
    config.upstreams[0].max_connections_per_endpoint = 8;
    config.upstreams[0].retry.total_timeout_ms = 4600;
    let proxy = start_proxy(config).await;
    let statuses = tokio::join!(
        send(&proxy, &files, Method::GET, "/read-one"),
        send(&proxy, &files, Method::GET, "/read-two"),
        send(&proxy, &files, Method::POST, "/write-one"),
        send(&proxy, &files, Method::POST, "/write-two"),
    );
    assert_eq!(
        statuses,
        (
            StatusCode::OK,
            StatusCode::OK,
            StatusCode::OK,
            StatusCode::OK
        )
    );
    {
        let seen = handler.seen.lock().unwrap();
        let mut actual: Vec<_> = seen.iter().map(|r| (r.path.as_str(), &r.method)).collect();
        actual.sort_unstable_by_key(|(path, _)| *path);
        assert_eq!(
            actual,
            [
                ("/read-one", &Method::GET),
                ("/read-two", &Method::GET),
                ("/write-one", &Method::POST),
                ("/write-two", &Method::POST),
            ]
        );
        assert!(seen.iter().all(|req| req.version == Version::HTTP_2));
    }
    assert_eq!(proxy.metrics().snapshot().upstream_retries, 0);
    proxy.shutdown_gracefully().await.unwrap();
    origin.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn concurrent_certificate_mismatch_rejects_every_request() {
    let files = OriginFiles::new();
    let handler = Origin::default();
    let origin = files.start(&handler, None).await;
    let mut config = files.proxy_config(origin.bound_listeners()[0].local_addr, "prefer_h3");
    config.upstreams[0].max_connections_per_endpoint = 8;
    config.upstreams[0].trust_bundle = Some(files.untrusted_roots());
    let proxy = start_proxy(config).await;
    let statuses = tokio::join!(
        send(&proxy, &files, Method::GET, "/first"),
        send(&proxy, &files, Method::POST, "/second"),
        send(&proxy, &files, Method::GET, "/third"),
        send(&proxy, &files, Method::POST, "/fourth"),
    );
    let rejected = StatusCode::BAD_GATEWAY;
    assert_eq!(statuses, (rejected, rejected, rejected, rejected));
    assert!(handler.seen.lock().unwrap().is_empty());
    let accepted = origin.metrics().snapshot().connections_accepted;
    assert!(
        (1..=4).contains(&accepted),
        "unexpected upstream dials: {accepted}"
    );
    proxy.shutdown_gracefully().await.unwrap();
    origin.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn h3_delayed_headers_obey_the_route_timeout() {
    let files = OriginFiles::new();
    let handler = Origin {
        header_delay: Duration::from_millis(1100),
        ..Origin::default()
    };
    let origin = files.start(&handler, None).await;
    let mut config = files.proxy_config(origin.bound_listeners()[0].local_addr, "h3");
    let upstream = &mut config.upstreams[0];
    upstream.response_header_timeout_ms = 400;
    upstream.stream_idle_timeout_ms = 550;
    upstream.retry.total_timeout_ms = 650;
    config.routes[0].response_header_timeout_ms = Some(2000);
    let mut shorter = config.clone();
    shorter.routes[0].response_header_timeout_ms = Some(250);
    let (patient, impatient) = tokio::join!(start_proxy(config), start_proxy(shorter));
    let (ok, expired) = tokio::join!(
        send(&patient, &files, Method::GET, "/delayed"),
        send(&impatient, &files, Method::GET, "/delayed"),
    );
    assert_eq!(ok, StatusCode::OK);
    assert_eq!(expired, StatusCode::GATEWAY_TIMEOUT);
    patient.shutdown_gracefully().await.unwrap();
    impatient.shutdown_gracefully().await.unwrap();
    origin.shutdown_gracefully().await.unwrap();
}

#[tokio::test]
async fn h3_waits_past_default_quic_idle_for_delayed_headers() {
    let mut files = OriginFiles::new();
    files.origin.limits.idle_timeout_ms = 90_000;
    let handler = Origin {
        header_delay: Duration::from_secs(33),
        ..Origin::default()
    };
    let origin = files.start(&handler, None).await;
    let addr = origin.bound_listeners()[0].local_addr;
    let start = async |mode: &str| {
        let mut config = files.proxy_config(addr, mode);
        config.limits.idle_timeout_ms = 90_000;
        let upstream = &mut config.upstreams[0];
        upstream.response_header_timeout_ms = 50_000;
        upstream.stream_idle_timeout_ms = 60_000;
        upstream.retry.total_timeout_ms = 65_000;
        start_proxy(config).await
    };
    let (h3, h2) = tokio::join!(start("h3"), start("h2"));
    let delayed = async |proxy: &ServerHandle| {
        let mut client = front_client(proxy, &files).await;
        let response = client
            .send_request(request(Method::GET, "/delayed", GateBody::empty()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "origin-response"
        );
    };
    timeout(Duration::from_secs(55), async {
        tokio::join!(delayed(&h3), delayed(&h2));
    })
    .await
    .unwrap();
    h3.shutdown_gracefully().await.unwrap();
    h2.shutdown_gracefully().await.unwrap();
    origin.shutdown_gracefully().await.unwrap();
}
