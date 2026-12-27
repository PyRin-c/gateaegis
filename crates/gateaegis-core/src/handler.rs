//! Library-first programmable HTTP/proxy extension traits (inspired by Pingora's `ProxyHttp`).
//!
//! Separates immutable per-connection metadata ([`ConnectionInfo`]), validated per-request
//! metadata ([`RequestMeta`]), and user-defined per-request mutable state (`ProxyHandler::Ctx`)
//! across the complete request lifecycle:
//! `new_ctx` → `early_request_filter` → `handle_request` → `response_filter` → `logging`.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::{Duration, Instant};

use bytes::Bytes;
use gateaegis_tls::NegotiatedTlsInfo;
use http::{HeaderValue, Request, Response, StatusCode};

use crate::body::{GateBody, RequestBody};

/// Boxed `Send` future returned by programmable handler hooks.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Immutable per-connection context shared across multiplexed HTTP/2 or keep-alive requests.
#[derive(Clone, Debug)]
pub struct ConnectionInfo {
    /// Listener identifier that accepted this connection.
    pub listener_id: String,
    /// Local bound socket address that accepted this connection.
    pub local_addr: SocketAddr,
    /// Remote peer socket address.
    pub peer_addr: SocketAddr,
    /// Negotiated TLS/PQC parameters when the listener terminated TLS.
    pub tls: Option<NegotiatedTlsInfo>,
}

/// Validated, per-request metadata computed before invoking [`ProxyHandler`] hooks.
#[derive(Clone, Debug)]
pub struct RequestMeta {
    /// Monotonic per-process request identifier.
    pub request_id: u64,
    /// Normalized lowercase host without port or trailing dot (validated against `Host`/`:authority`).
    pub host: String,
    /// Validated canonical request path (guaranteed to start with `'/'`, traversal-free).
    pub normalized_path: String,
    /// Path after applying matched route's `strip_prefix`, if any.
    pub forwarded_path: String,
    /// Matched declarative route identifier, if a route matched.
    pub matched_route_id: Option<String>,
    /// Whether `peer_addr` matched `server.trusted_proxies`.
    pub from_trusted_proxy: bool,
    /// Request arrival timestamp.
    pub started_at: Instant,
}

/// Programmable request lifecycle trait enabling Pingora-style Rust library customization on top
/// of the GateAegis data plane.
///
/// # Built-in Short-Circuit Actions
/// Declarative routes configured with [`crate::config::RouteAction::RedirectHttps`] or
/// [`crate::config::RouteAction::FixedResponse`] are served directly on the zero-alloc fast path
/// **after** core HTTP/TLS security gates (`400`/`413`/`421`, header sanitization) and GCRA rate
/// limiting, and **before** `ProxyHandler` hooks execute. Use [`crate::config::RouteAction::Default`]
/// (or `Proxy` / `StaticFiles` / `FastCgi`) whenever custom `early_request_filter`,
/// `response_filter`, or `logging` hooks must run.
pub trait ProxyHandler: Send + Sync + 'static {
    /// Per-request mutable state carried across every lifecycle hook.
    type Ctx: Send + Sync + 'static;

    /// Allocates fresh per-request state for an incoming HTTP request.
    fn new_ctx(&self) -> Self::Ctx;

    /// Runs before main request handling with mutable access to the incoming request (for custom
    /// authentication, header rewriting, rate checks, or short-circuiting with `Some(Response)`).
    fn early_request_filter<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        _req: &'a mut Request<RequestBody>,
    ) -> BoxFuture<'a, Option<Response<GateBody>>> {
        Box::pin(async { None })
    }

    /// Handles an incoming HTTP request and produces a streaming-capable [`GateBody`] response.
    fn handle_request<'a>(
        &'a self,
        conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        ctx: &'a mut Self::Ctx,
        req: Request<RequestBody>,
    ) -> BoxFuture<'a, Response<GateBody>>;

    /// Runs immediately before the response is transmitted downstream.
    fn response_filter<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        _resp: &'a mut Response<GateBody>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// Runs after response construction completes (suitable for structured access logs & metrics).
    fn logging<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        _meta: &'a RequestMeta,
        _ctx: &'a Self::Ctx,
        _status: StatusCode,
        _elapsed: Duration,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

/// Object-safe internal dispatch trait erasing [`ProxyHandler::Ctx`].
pub(crate) trait ErasedProxyHandler: Send + Sync + 'static {
    fn execute<'a>(
        &'a self,
        conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        req: Request<RequestBody>,
    ) -> BoxFuture<'a, Response<GateBody>>;

    fn execute_with_delegate<'a>(
        &'a self,
        conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        req: Request<RequestBody>,
        delegate: Box<
            dyn FnOnce(Request<RequestBody>) -> BoxFuture<'a, Response<GateBody>> + Send + 'a,
        >,
    ) -> BoxFuture<'a, Response<GateBody>>;
}

pub(crate) struct HandlerAdapter<H: ProxyHandler>(pub H);

impl<H: ProxyHandler> ErasedProxyHandler for HandlerAdapter<H> {
    fn execute<'a>(
        &'a self,
        conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        mut req: Request<RequestBody>,
    ) -> BoxFuture<'a, Response<GateBody>> {
        Box::pin(async move {
            let mut ctx = self.0.new_ctx();
            let mut resp = if let Some(early) = self
                .0
                .early_request_filter(conn, meta, &mut ctx, &mut req)
                .await
            {
                early
            } else {
                self.0.handle_request(conn, meta, &mut ctx, req).await
            };
            self.0
                .response_filter(conn, meta, &mut ctx, &mut resp)
                .await;
            let status = resp.status();
            let elapsed = meta.started_at.elapsed();
            self.0.logging(conn, meta, &ctx, status, elapsed).await;
            resp
        })
    }

    fn execute_with_delegate<'a>(
        &'a self,
        conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        mut req: Request<RequestBody>,
        delegate: Box<
            dyn FnOnce(Request<RequestBody>) -> BoxFuture<'a, Response<GateBody>> + Send + 'a,
        >,
    ) -> BoxFuture<'a, Response<GateBody>> {
        Box::pin(async move {
            let mut ctx = self.0.new_ctx();
            let mut resp = if let Some(early) = self
                .0
                .early_request_filter(conn, meta, &mut ctx, &mut req)
                .await
            {
                early
            } else {
                delegate(req).await
            };
            self.0
                .response_filter(conn, meta, &mut ctx, &mut resp)
                .await;
            let status = resp.status();
            let elapsed = meta.started_at.elapsed();
            self.0.logging(conn, meta, &ctx, status, elapsed).await;
            resp
        })
    }
}

/// Built-in default handler returning a lightweight health/TLS-diagnostic JSON response.
#[derive(Clone, Debug, Default)]
pub struct DefaultHandler;

impl DefaultHandler {
    /// Renders the built-in health/TLS-diagnostic JSON response directly without boxing a future
    /// (zero-overhead fast path when no custom [`ProxyHandler`] is installed).
    pub(crate) fn render_direct(conn: &ConnectionInfo, meta: &RequestMeta) -> Response<GateBody> {
        let tls_version = conn
            .tls
            .as_ref()
            .and_then(|t| t.protocol_version)
            .map(|v| format!("{v:?}"));
        let kx = conn
            .tls
            .as_ref()
            .and_then(|t| t.key_exchange_group)
            .map(|g| format!("{g:?}"));
        let pqc = conn.tls.as_ref().is_some_and(|t| t.is_post_quantum_kx);

        let version = tls_version.as_deref().unwrap_or("none");
        let group = kx.as_deref().unwrap_or("none");
        let mut body = String::with_capacity(
            96 + meta.host.len() + meta.forwarded_path.len() + version.len() + group.len(),
        );
        body.push_str("{\"server\":\"GateAegis\",\"host\":\"");
        push_json_str(&mut body, &meta.host);
        body.push_str("\",\"path\":\"");
        push_json_str(&mut body, &meta.forwarded_path);
        body.push_str("\",\"tls_version\":\"");
        push_json_str(&mut body, version);
        body.push_str("\",\"kx_group\":\"");
        push_json_str(&mut body, group);
        body.push_str("\",\"pqc_kx\":");
        body.push_str(if pqc { "true}" } else { "false}" });

        let mut resp = Response::new(GateBody::full(Bytes::from(body)));
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp
    }
}

impl ProxyHandler for DefaultHandler {
    type Ctx = ();

    fn new_ctx(&self) -> Self::Ctx {}

    fn handle_request<'a>(
        &'a self,
        conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        _ctx: &'a mut Self::Ctx,
        _req: Request<RequestBody>,
    ) -> BoxFuture<'a, Response<GateBody>> {
        let resp = Self::render_direct(conn, meta);
        Box::pin(async move { resp })
    }
}

fn push_json_str(out: &mut String, input: &str) {
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    fn fixture() -> (ConnectionInfo, RequestMeta) {
        let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
        let conn = ConnectionInfo {
            listener_id: String::new(),
            local_addr: addr,
            peer_addr: addr,
            tls: None,
        };
        let meta = RequestMeta {
            request_id: 1,
            host: "a\"b".into(),
            normalized_path: "/".into(),
            forwarded_path: "/例\\\r\n\t\u{0001}".into(),
            matched_route_id: None,
            from_trusted_proxy: false,
            started_at: Instant::now(),
        };
        (conn, meta)
    }

    struct Early;
    impl ProxyHandler for Early {
        type Ctx = ();
        fn new_ctx(&self) {}
        fn early_request_filter<'a>(
            &'a self,
            _: &'a ConnectionInfo,
            _: &'a RequestMeta,
            _ctx: &'a mut (),
            _: &'a mut Request<RequestBody>,
        ) -> BoxFuture<'a, Option<Response<GateBody>>> {
            Box::pin(async { Some(Response::new(GateBody::empty())) })
        }
        fn handle_request<'a>(
            &'a self,
            _: &'a ConnectionInfo,
            _: &'a RequestMeta,
            _ctx: &'a mut (),
            _: Request<RequestBody>,
        ) -> BoxFuture<'a, Response<GateBody>> {
            unreachable!("early response")
        }
        fn response_filter<'a>(
            &'a self,
            _: &'a ConnectionInfo,
            _: &'a RequestMeta,
            _ctx: &'a mut (),
            _: &'a mut Response<GateBody>,
        ) -> BoxFuture<'a, ()> {
            Box::pin(std::future::pending())
        }
    }

    #[test]
    fn early_response_preserves_guards_until_filter_cancellation() {
        use std::sync::Arc;
        use std::task::{Context, Waker};
        let (conn, meta) = fixture();
        let handler = HandlerAdapter(Early);
        let mut cx = Context::from_waker(Waker::noop());
        for delegated in [false, true] {
            let guard = Arc::new(());
            let mut req = Request::new(RequestBody::empty(1));
            req.extensions_mut().insert(guard.clone());
            let mut f = if delegated {
                let captured = guard.clone();
                handler.execute_with_delegate(
                    &conn,
                    &meta,
                    req,
                    Box::new(move |_| {
                        drop(captured);
                        unreachable!("early response")
                    }),
                )
            } else {
                handler.execute(&conn, &meta, req)
            };
            assert!(f.as_mut().poll(&mut cx).is_pending());
            assert_eq!(Arc::strong_count(&guard), if delegated { 3 } else { 2 });
            drop(f);
            assert_eq!(Arc::strong_count(&guard), 1);
        }
    }

    #[tokio::test]
    async fn diagnostic_response_preserves_json_escapes_and_field_order() {
        let (conn, meta) = fixture();
        let resp = DefaultHandler::render_direct(&conn, &meta);
        assert_eq!(
            resp.headers()[http::header::CONTENT_TYPE],
            "application/json"
        );
        let body = resp.into_body().collect().await.expect("body").to_bytes();
        assert_eq!(body, r#"{"server":"GateAegis","host":"a\"b","path":"/例\\\r\n\t","tls_version":"none","kx_group":"none","pqc_kx":false}"#.as_bytes());
    }
}
