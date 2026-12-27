//! Pingora-style Library-First programmable proxy embedding example for GateAegis.
//!
//! Demonstrates how to embed `gateaegis-core` in a Rust application with custom per-request
//! context (`Ctx`), PQC posture enforcement in `early_request_filter`, custom request handling,
//! response header injection in `response_filter`, and structured access logging—without mutating
//! any process-global state.
//!
//! Run with:
//! ```text
//! cargo run -p gateaegis-core --example programmable_proxy
//! ```

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use gateaegis_core::body::{GateBody, RequestBody};
use gateaegis_core::config::{Config, ListenerConfig, ListenerProtocol, RouteAction, RouteConfig};
use gateaegis_core::handler::{BoxFuture, ConnectionInfo, ProxyHandler, RequestMeta};
use gateaegis_core::server::ServerBuilder;
use http::{HeaderName, HeaderValue, Request, Response, StatusCode};

struct RequestCtx {
    pqc_negotiated: bool,
    rejected_early: bool,
}

struct PqcAwareHandler {
    total_logged: Arc<AtomicU64>,
}

impl ProxyHandler for PqcAwareHandler {
    type Ctx = RequestCtx;

    fn new_ctx(&self) -> Self::Ctx {
        RequestCtx {
            pqc_negotiated: false,
            rejected_early: false,
        }
    }

    fn early_request_filter<'a>(
        &'a self,
        conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        ctx: &'a mut Self::Ctx,
        _req: &'a mut Request<RequestBody>,
    ) -> BoxFuture<'a, Option<Response<GateBody>>> {
        Box::pin(async move {
            ctx.pqc_negotiated = conn.tls.as_ref().is_some_and(|t| t.is_post_quantum_kx);

            // Example custom security policy: enforce PQ key exchange on sensitive endpoints.
            if meta.normalized_path.starts_with("/pq-only") && !ctx.pqc_negotiated {
                ctx.rejected_early = true;
                let mut resp = Response::new(GateBody::full(Bytes::from_static(
                    b"post-quantum key exchange required\n",
                )));
                *resp.status_mut() = StatusCode::FORBIDDEN;
                return Some(resp);
            }
            None
        })
    }

    fn handle_request<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        ctx: &'a mut Self::Ctx,
        _req: Request<RequestBody>,
    ) -> BoxFuture<'a, Response<GateBody>> {
        Box::pin(async move {
            let payload = format!(
                "hello from GateAegis programmable proxy (host={}, path={}, pqc_kx={})\n",
                meta.host, meta.forwarded_path, ctx.pqc_negotiated
            );
            let mut resp = Response::new(GateBody::full(Bytes::from(payload)));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            resp
        })
    }

    fn response_filter<'a>(
        &'a self,
        _conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        ctx: &'a mut Self::Ctx,
        resp: &'a mut Response<GateBody>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let hdr_pqc = HeaderName::from_static("x-gateaegis-pqc-kx");
            let val = if ctx.pqc_negotiated { "true" } else { "false" };
            resp.headers_mut()
                .insert(hdr_pqc, HeaderValue::from_static(val));
            if let Ok(req_id) = HeaderValue::from_str(&meta.request_id.to_string()) {
                resp.headers_mut()
                    .insert(HeaderName::from_static("x-request-id"), req_id);
            }
        })
    }

    fn logging<'a>(
        &'a self,
        conn: &'a ConnectionInfo,
        meta: &'a RequestMeta,
        ctx: &'a Self::Ctx,
        status: StatusCode,
        elapsed: Duration,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let count = self.total_logged.fetch_add(1, Ordering::Relaxed) + 1;
            println!(
                "[#{count}] peer={} host={} path={} status={} early_reject={} elapsed_us={}",
                conn.peer_addr,
                meta.host,
                meta.normalized_path,
                status.as_u16(),
                ctx.rejected_early,
                elapsed.as_micros()
            );
        })
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = Config {
        listeners: vec![ListenerConfig {
            id: "http".to_string(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            protocol: ListenerProtocol::Http,
            tls_profile: None,
            strict_sni: true,
            certificates: Vec::new(),
            client_auth_trust_bundle: None,
            enable_http3: false,
            quic_require_retry: false,
            ..ListenerConfig::default()
        }],
        routes: vec![RouteConfig {
            id: Some("app".to_string()),
            listener: "http".to_string(),
            host: "*".to_string(),
            path_exact: None,
            path_prefix: Some("/".to_string()),
            path_suffix: None,
            strip_prefix: None,
            propagate_pqc_headers: false,
            rate_limit: None,
            action: RouteAction::Default,
            ..RouteConfig::default()
        }],
        ..Config::default()
    };

    let handler = PqcAwareHandler {
        total_logged: Arc::new(AtomicU64::new(0)),
    };

    let handle = ServerBuilder::new(cfg)
        .with_handler(handler)
        .build()?
        .start()
        .await?;

    let addr = handle
        .bound_listeners()
        .first()
        .map(|l| l.local_addr)
        .ok_or("no bound listener")?;
    println!("GateAegis programmable proxy listening on http://{addr}");
    println!("Press Ctrl-C to stop gracefully...");

    gateaegis_platform::wait_for_shutdown_signal().await?;
    handle.shutdown_gracefully().await?;
    Ok(())
}
