//! Pure-Rust HTTP/3 (RFC 9114) over QUIC (RFC 9000 / RFC 9001) server runtime backed by
//! `quinn` + `h3` + `h3-quinn` and `gateaegis-tls`'s Policy B `quantaegis-rustls` crypto bridge.
//!
//! # Security Invariants
//! - Zero `ring`, zero `aws-lc-rs`, zero native C cryptography (`#![forbid(unsafe_code)]`).
//! - Optional RFC 9000 Retry / address validation (`quic_require_retry = true`) protecting
//!   against UDP amplification with large ML-DSA certificate flights.
//! - Strictly waits for full 1-RTT handshake completion (never accepts 0-RTT streams) so
//!   `quantaegis_rustls::verify_quic_connection_policy` and inbound mTLS peer authentication
//!   complete before any HTTP/3 request is dispatched.
//! - Reuses the exact same `dispatch_http_request` pipeline as HTTP/1.1 and HTTP/2, preserving
//!   SNI/`:authority` `421` coalescing checks, canonical URL normalization, GCRA rate limiting,
//!   `ProxyHandler` hooks, RFC 9111 L1/L2 caching, `cap-std` static files, reverse proxy, and
//!   FastCGI.

use core::pin::Pin;
use core::sync::atomic::AtomicU64;
use core::task::{Context, Poll};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use bytes::{Buf, Bytes};
use gateaegis_tls::QuicHandshakeData;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, Version};
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinSet;

use crate::body::{BodyError, RequestBody};
use crate::handler::{ConnectionInfo, ErasedProxyHandler};
use crate::metrics::ServerMetrics;
use crate::moq::{MoqRelay, handle_moq_quic_connection_with_security};
use crate::proxy::EarlyHintsLinks;
use crate::server::{ConnRuntime, DataPlaneSnapshot, dispatch_http_request, wait_shutdown};

pub(crate) struct H3ListenerContext {
    pub id: String,
    pub local_addr: SocketAddr,
    pub snapshot: Arc<ArcSwap<DataPlaneSnapshot>>,
    pub handler: Option<Arc<dyn ErasedProxyHandler>>,
    pub metrics: Arc<ServerMetrics>,
    pub next_request_id: Arc<AtomicU64>,
    pub conn_permits: Arc<Semaphore>,
    pub handshake_permits: Arc<Semaphore>,
    pub telemetry: Arc<ArcSwap<Option<Arc<crate::telemetry::TelemetryRuntime>>>>,
    pub moq_relay: Arc<MoqRelay>,
    pub force_cancel: watch::Receiver<bool>,
}

pub(crate) async fn run_h3_listener_loop(
    endpoint: quinn::Endpoint,
    ctx: H3ListenerContext,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut conn_tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown) => break,
            Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {}
            incoming_opt = endpoint.accept() => {
                let Some(incoming) = incoming_opt else {
                    break;
                };

                let snap = ctx.snapshot.load();
                let generation = snap.generation;
                let security = ctx.metrics.security("quic", &ctx.id, generation, Some(incoming.remote_address().ip()));
                let Some(live_tls) = snap.listener_tls.get(&ctx.id).cloned() else {
                    security.deny("quic_tls_policy_unavailable");
                    incoming.refuse();
                    continue;
                };
                if live_tls.quic_require_retry && !incoming.remote_address_validated() {
                    if incoming.retry().is_ok() {
                        ctx.metrics.inc_quic_retry_sent();
                        security.challenge("quic_address_validation_required");
                    }
                    continue;
                }

                let Ok(conn_permit) = Arc::clone(&ctx.conn_permits).try_acquire_owned() else {
                    ctx.metrics.inc_connection_shed();
                    security.limit("connection_limit");
                    incoming.refuse();
                    continue;
                };
                let Ok(hs_permit) = Arc::clone(&ctx.handshake_permits).try_acquire_owned() else {
                    ctx.metrics.inc_handshake_shed();
                    security.limit("tls_handshake_concurrency_limit");
                    drop(conn_permit);
                    incoming.refuse();
                    continue;
                };
                ctx.metrics.inc_connection_accepted();

                let runtime = Arc::new(ConnRuntime {
                    listener_id: ctx.id.clone(),
                    local_addr: ctx.local_addr,
                    snapshot: Arc::clone(&ctx.snapshot),
                    handler: ctx.handler.clone(),
                    metrics: Arc::clone(&ctx.metrics),
                    next_request_id: Arc::clone(&ctx.next_request_id),
                    tls_resolver: Some((Arc::clone(&live_tls.resolver), live_tls.strict_sni)),
                    tls_crypto_identity: Some(live_tls.crypto_identity),
                    tls_policy_kind: Some(live_tls.policy_kind),
                    quic_port: Some(ctx.local_addr.port()),
                    acme_challenges: None,
                    telemetry: Arc::clone(&ctx.telemetry),
                    force_cancel: ctx.force_cancel.clone(),
                });
                let conn_shutdown = shutdown.clone();
                let moq_relay = Arc::clone(&ctx.moq_relay);
                let accepted_moq_trust_fp = live_tls.moq_trust_fingerprint;
                let Some(accepted_quic_cfg) = live_tls.quic_server_config.clone() else {
                    drop(hs_permit);
                    drop(conn_permit);
                    ctx.metrics.inc_handshake_failed();
                    security.deny("quic_tls_policy_unavailable");
                    continue;
                };
                conn_tasks.spawn(async move {
                    let _conn_permit = conn_permit;
                    handle_h3_connection(
                        incoming,
                        hs_permit,
                        runtime,
                        moq_relay,
                        accepted_quic_cfg,
                        (accepted_moq_trust_fp, generation),
                        conn_shutdown,
                    )
                    .await;
                });
            }
        }
    }

    // Drain active HTTP/3 connections gracefully before closing the UDP endpoint.
    while conn_tasks.join_next().await.is_some() {}
    endpoint.close(0u32.into(), b"server shutdown");
    endpoint.wait_idle().await;
}

#[allow(clippy::too_many_lines)]
async fn handle_h3_connection(
    incoming: quinn::Incoming,
    hs_permit: OwnedSemaphorePermit,
    runtime: Arc<ConnRuntime>,
    moq_relay: Arc<MoqRelay>,
    accepted_quic_cfg: quinn::ServerConfig,
    (accepted_moq_trust_fp, generation): ([u8; 32], u64),
    mut shutdown: watch::Receiver<bool>,
) {
    let peer_addr = incoming.remote_address();
    let security = runtime.metrics.security(
        "quic",
        &runtime.listener_id,
        generation,
        Some(peer_addr.ip()),
    );
    let hs_timeout = Duration::from_millis(
        runtime
            .snapshot
            .load()
            .config
            .limits
            .tls_handshake_timeout_ms,
    );

    // H10: Explicitly pass the exact `quinn::ServerConfig` whose `moq_trust_fingerprint` we
    // captured into `incoming.accept_with(...)` so even an Initial packet queued before a hot
    // reload is ALWAYS authenticated under the exact TLS/mTLS/CRL policy we verify below!
    let Ok(connecting) = incoming.accept_with(Arc::new(accepted_quic_cfg)) else {
        drop(hs_permit);
        runtime.metrics.inc_handshake_failed();
        security.deny("quic_handshake_rejected");
        return;
    };

    // Always await full 1-RTT QUIC handshake completion (NEVER `into_0rtt`) so
    // `verify_quic_connection_policy` and optional mTLS client verification complete before
    // any HTTP/3 application stream can be accepted (F-06).
    let hs_started = Instant::now();
    let conn = tokio::select! {
        biased;
        () = wait_shutdown(&mut shutdown) => {
            drop(hs_permit);
            return;
        }
        res = tokio::time::timeout(hs_timeout, connecting) => {
            drop(hs_permit);
            match res {
                Ok(Ok(c)) => c,
                Ok(Err(_)) => {
                    runtime.metrics.inc_handshake_failed();
                    security.deny("quic_handshake_rejected");
                    return;
                }
                Err(_) => {
                    runtime.metrics.inc_handshake_timed_out();
                    security.deny("quic_handshake_timeout");
                    return;
                }
            }
        }
    };

    let Some(tls_info) = conn
        .handshake_data()
        .and_then(|any| any.downcast::<QuicHandshakeData>().ok())
        .map(|data| data.tls_info)
    else {
        runtime.metrics.inc_handshake_failed();
        security.deny("quic_tls_handshake_data_missing");
        conn.close(0x010au32.into(), b"missing QUIC TLS handshake data");
        return;
    };

    if tls_info.alpn.as_deref() == Some("moq-00") {
        let snap = runtime.snapshot.load();
        let live_tls = snap
            .listener_tls
            .get(&runtime.listener_id)
            .filter(|tls| tls.moq_alpn)
            .cloned();
        let security = crate::security_log::SecurityContext {
            generation: snap.generation,
            ..security
        };
        drop(snap);
        let Some(live_tls) = live_tls else {
            runtime.metrics.inc_handshake_failed();
            security.deny("moq_disabled");
            conn.close(0x010au32.into(), b"moq-00 disabled on listener");
            return;
        };
        let moq_drain = live_tls.moq_drain_tx.subscribe();
        // N4 & H10: Immediately verify `moq_drain` is not signaled AND that the current snapshot's
        // `moq_alpn`, `moq_policy`, AND `moq_trust_fingerprint` (client CAs, CRLs, TLS/PQC policy)
        // still match the trust context under which this handshake was authenticated!
        let snap = runtime.snapshot.load();
        let generation = snap.generation;
        let still_valid = !*moq_drain.borrow()
            && live_tls.moq_trust_fingerprint == accepted_moq_trust_fp
            && snap
                .listener_tls
                .get(&runtime.listener_id)
                .is_some_and(|cur| {
                    cur.moq_alpn
                        && cur.moq_policy == live_tls.moq_policy
                        && cur.moq_trust_fingerprint == accepted_moq_trust_fp
                });
        drop(snap);
        if !still_valid {
            runtime.metrics.inc_handshake_failed();
            crate::security_log::SecurityContext {
                generation,
                ..security
            }
            .deny("moq_tls_policy_changed");
            conn.close(
                0x010au32.into(),
                b"moq-00 policy or trust revoked during reload",
            );
            return;
        }
        runtime
            .metrics
            .observe_tls_handshake_duration(hs_started.elapsed());
        runtime.metrics.record_handshake_success(&tls_info);
        let has_client_cert = tls_info.peer_chain_posture != gateaegis_tls::PeerChainPosture::None;
        let peer_spiffe_id = tls_info.peer_spiffe_id.clone();
        handle_moq_quic_connection_with_security(
            conn,
            runtime.listener_id.clone(),
            live_tls.moq_policy.clone(),
            has_client_cert,
            peer_spiffe_id,
            moq_relay,
            shutdown,
            moq_drain,
            Some((Arc::clone(&runtime.metrics), generation)),
        )
        .await;
        return;
    }

    if tls_info.alpn.as_deref() != Some("h3") {
        security.deny("tls_alpn_unsupported");
        runtime.metrics.inc_handshake_failed();
        conn.close(0x010au32.into(), b"expected ALPN h3");
        return;
    }

    runtime
        .metrics
        .observe_tls_handshake_duration(hs_started.elapsed());
    runtime.metrics.record_handshake_success(&tls_info);
    let conn_info = Arc::new(ConnectionInfo {
        listener_id: runtime.listener_id.clone(),
        local_addr: runtime.local_addr,
        peer_addr,
        tls: Some(tls_info),
    });

    let max_header_bytes = runtime.snapshot.load().config.limits.max_header_bytes as u64;
    let h3_conn_res = h3::server::builder()
        .max_field_section_size(max_header_bytes)
        .build(h3_quinn::Connection::new(conn.clone()))
        .await;
    let Ok(mut h3_conn) = h3_conn_res else {
        tracing::debug!(listener_id = %runtime.listener_id, peer = %peer_addr, "HTTP/3 connection setup failed");
        return;
    };

    let mut req_tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown) => {
                // RFC 9114 §5.2 graceful HTTP/3 shutdown via GOAWAY.
                let _ = h3_conn.shutdown(0).await;
                break;
            }
            Some(_) = req_tasks.join_next(), if !req_tasks.is_empty() => {}
            accept_res = h3_conn.accept() => {
                match accept_res {
                    Ok(Some(resolver)) => {
                        let runtime = Arc::clone(&runtime);
                        let conn_info = Arc::clone(&conn_info);
                        let req_shutdown = shutdown.clone();
                        req_tasks.spawn(async move {
                            Box::pin(handle_h3_request_stream(
                                resolver,
                                conn_info,
                                runtime,
                                req_shutdown,
                            ))
                            .await;
                        });
                    }
                    Ok(None) => break,
                    Err(_) => {
                        tracing::debug!(listener_id = %runtime.listener_id, peer = %peer_addr, "HTTP/3 connection closed");
                        break;
                    }
                }
            }
        }
    }

    while req_tasks.join_next().await.is_some() {}
    conn.close(0u32.into(), b"h3 connection closed");
}

#[allow(clippy::too_many_lines)]
async fn handle_h3_request_stream(
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    conn_info: Arc<ConnectionInfo>,
    runtime: Arc<ConnRuntime>,
    mut shutdown: watch::Receiver<bool>,
) {
    let (header_read_timeout, max_body_bytes) = {
        let limits = &runtime.snapshot.load().config.limits;
        (
            Duration::from_millis(limits.header_read_timeout_ms),
            limits.max_body_bytes,
        )
    };

    // Bound HTTP/3 header/QPACK resolution by `header_read_timeout_ms` and abort promptly on
    // graceful shutdown to prevent slow-header Slowloris stream pinning (H-1).
    let (req_head, stream) = tokio::select! {
        biased;
        () = wait_shutdown(&mut shutdown) => return,
        res = tokio::time::timeout(header_read_timeout, resolver.resolve_request()) => {
            match res {
                Ok(Ok(pair)) => pair,
                _ => return,
            }
        }
    };

    let (mut send_stream, mut recv_stream) = stream.split();

    // RFC 9114 §4.2: reject malformed HTTP/3 requests containing HTTP/1.1 connection-specific
    // headers (`connection`, `keep-alive`, `proxy-connection`, `transfer-encoding`, `upgrade`, or
    // `te` != `"trailers"`) BEFORE dispatching so `Connection`-header deletion gadgets cannot fire
    // (H-2).
    if !validate_incoming_h3_headers(req_head.headers()) {
        recv_stream.stop_sending(h3::error::Code::H3_MESSAGE_ERROR);
        let mut bad = Response::new(());
        *bad.status_mut() = StatusCode::BAD_REQUEST;
        *bad.version_mut() = Version::HTTP_3;
        bad.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        let body_bytes = b"malformed HTTP/3 request: forbidden connection-specific header";
        if send_stream.send_response(bad).await.is_ok() {
            let _ = send_stream.send_data(Bytes::from_static(body_bytes)).await;
            let _ = send_stream.finish().await;
        }
        let snap = runtime.snapshot.load_full();
        runtime
            .metrics
            .security(
                "http",
                &runtime.listener_id,
                snap.generation,
                Some(conn_info.peer_addr.ip()),
            )
            .http(
                "h3_forbidden_connection_header",
                None,
                StatusCode::BAD_REQUEST,
            );
        if let Some(logger) = snap
            .global_access_logger
            .as_ref()
            .filter(|l| l.is_enabled())
        {
            let timestamp_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
            let req_uri = req_head.uri().path().to_string();
            let ua = req_head
                .headers()
                .get(http::header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let referer = if snap.config.server.inference.is_none()
                && req_head.headers().contains_key(http::header::REFERER)
            {
                "[redacted]".into()
            } else {
                String::new()
            };
            let tls_protocol = conn_info
                .tls
                .as_ref()
                .and_then(|t| t.protocol_version)
                .map_or_else(String::new, |v| format!("{v:?}"));
            let tls_kx = conn_info
                .tls
                .as_ref()
                .and_then(|t| t.key_exchange_group)
                .map_or_else(String::new, |g| format!("{g:?}"));
            let tls_cipher = conn_info
                .tls
                .as_ref()
                .and_then(|t| t.cipher_suite)
                .map_or_else(String::new, |c| format!("{c:?}"));
            logger.log(&crate::access_log::AccessLogRecord {
                timestamp_ms,
                remote_addr: conn_info.peer_addr.ip().to_string(),
                listener: conn_info.listener_id.clone(),
                route_id: None,
                host: String::new(),
                method: req_head.method().as_str().to_string(),
                uri: req_head.uri().path().to_string(),
                request_uri: req_uri,
                protocol: "HTTP/3.0".to_string(),
                status: StatusCode::BAD_REQUEST.as_u16(),
                body_bytes_sent: body_bytes.len() as u64,
                duration_ms: 0.0,
                user_agent: ua,
                referer,
                tls_protocol,
                tls_kx,
                tls_cipher,
                tls_ja4: String::new(),
                spiffe_id: conn_info
                    .tls
                    .as_ref()
                    .and_then(|t| t.peer_spiffe_id.clone())
                    .unwrap_or_default(),
                trace_id: String::new(),
            });
        }
        runtime.metrics.inc_http3_request();
        runtime
            .metrics
            .record_response_status(StatusCode::BAD_REQUEST);
        return;
    }

    // Enforce the byte limit in the pump as well as RequestBody, including when
    // the handler hasn't started polling. Reserve space BEFORE reading from QUIC.
    let (body_tx, body_rx) = mpsc::channel(BODY_CHANNEL_SLOTS);
    let pump_cancel = runtime.force_cancel.clone();
    let body_pump = async move {
        let mut clean_eof = false;
        let receive = async {
            clean_eof = receive_h3_body(&body_tx, &mut recv_stream, max_body_bytes).await;
        };
        if let Some(code) = supervise_h3_body(&body_tx, pump_cancel, receive).await {
            recv_stream.stop_sending(code);
        }
        clean_eof
    };

    let (mut parts, ()) = req_head.into_parts();
    if parts.method == http::Method::GET
        && parts.uri.query().is_none()
        && runtime
            .snapshot
            .load()
            .config
            .server
            .continuity
            .values()
            .any(|rules| rules.get("GET").is_some_and(|rule| rule.notice.is_some()))
        && parts
            .headers
            .iter()
            .all(|(name, value)| crate::continuity::public_header(name, value))
    {
        // A header such as Content-Length: 0 cannot prove that QUIC DATA or trailers
        // are absent. Check for an already available clean EOF without delaying dispatch.
        let mut body_pump = Box::pin(body_pump);
        match core::future::poll_fn(|cx| Poll::Ready(body_pump.as_mut().poll(cx))).await {
            Poll::Ready(clean_eof) => {
                if clean_eof && body_rx.is_empty() {
                    parts.extensions.insert(crate::continuity::H3KnownEmpty);
                }
            }
            Poll::Pending => {
                tokio::spawn(body_pump);
            }
        }
    } else {
        tokio::spawn(body_pump);
    }
    let is_head = parts.method == http::Method::HEAD;
    parts.version = Version::HTTP_3;
    let body = RequestBody::from_body(H3RecvFrameBody { rx: body_rx }, max_body_bytes);
    let full_req = Request::from_parts(parts, body);

    let resp = Box::pin(dispatch_http_request(
        &conn_info,
        &runtime,
        full_req,
        runtime.force_cancel.clone(),
    ))
    .await;
    runtime.metrics.inc_http3_request();
    runtime.metrics.record_response_status(resp.status());

    let (mut resp_parts, mut resp_body) = resp.into_parts();

    // RFC 8297: Emit wire-level `103 Early Hints` informational HEADERS frame on HTTP/3 before
    // the final 2xx response when configured or forwarded from an upstream!
    if resp_parts.status.is_success()
        && let Some(early_hints) = resp_parts.extensions.remove::<EarlyHintsLinks>()
        && !early_hints.0.is_empty()
    {
        let mut h3_103 = Response::new(());
        *h3_103.status_mut() = StatusCode::EARLY_HINTS;
        *h3_103.version_mut() = Version::HTTP_3;
        for link in early_hints.0 {
            h3_103.headers_mut().append(http::header::LINK, link);
        }
        let _ = send_stream.send_response(h3_103).await;
    }

    let status = resp_parts.status;
    let mut h3_resp = Response::new(());
    *h3_resp.status_mut() = status;
    *h3_resp.version_mut() = Version::HTTP_3;
    strip_h3_headers(&mut resp_parts.headers);
    *h3_resp.headers_mut() = resp_parts.headers;
    // Keep other handler-owned extensions alive until the response finishes.

    if send_stream.send_response(h3_resp).await.is_err() {
        return;
    }

    // RFC 9110 §9.3.2 / RFC 9114 §4.1: `HEAD`, `1xx`, `204`, and `304` responses MUST NOT emit
    // HTTP/3 DATA frames.
    let suppress_body = is_head
        || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
        || status.is_informational();

    if !suppress_body {
        while let Some(frame_res) = resp_body.frame().await {
            if let Ok(frame) = frame_res {
                match frame.into_data() {
                    Ok(data) => {
                        if !data.is_empty() && send_stream.send_data(data).await.is_err() {
                            return;
                        }
                    }
                    Err(frame) => {
                        if let Ok(mut clean) = frame.into_trailers() {
                            strip_h3_headers(&mut clean);
                            if !clean.is_empty() {
                                let _ = send_stream.send_trailers(clean).await;
                            }
                        }
                    }
                }
            } else {
                send_stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                return;
            }
        }
    }

    let _ = send_stream.finish().await;
}

/// Validates RFC 9114 §4.2 forbidden connection-specific headers on incoming HTTP/3 requests and
/// trailers (H-2).
fn validate_incoming_h3_headers(headers: &HeaderMap) -> bool {
    for (name, val) in headers {
        let lower = name.as_str();
        if matches!(
            lower,
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
        ) {
            return false;
        }
        if lower == "te"
            && !val
                .to_str()
                .is_ok_and(|s| s.trim().eq_ignore_ascii_case("trailers"))
        {
            return false;
        }
    }
    true
}

fn strip_h3_headers(headers: &mut HeaderMap) {
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "te",
    ] {
        headers.remove(name);
    }
}

// One slot is reserved for cancellation. At most three frames can be queued
// or being read, even if the handler stops polling the body.
const BODY_CHANNEL_SLOTS: usize = 4;
type BodySender = mpsc::Sender<Result<Frame<Bytes>, BodyError>>;

async fn supervise_h3_body(
    tx: &BodySender,
    mut cancel: watch::Receiver<bool>,
    receive: impl Future<Output = ()>,
) -> Option<h3::error::Code> {
    // This is the sole producer and the channel is empty on entry.
    let Ok(terminal) = tx.try_reserve() else {
        return Some(h3::error::Code::H3_NO_ERROR);
    };
    tokio::select! {
        biased;
        () = tx.closed() => Some(h3::error::Code::H3_NO_ERROR),
        () = wait_shutdown(&mut cancel) => {
            terminal.send(Err(BodyError::Transport("forced shutdown".into())));
            Some(h3::error::Code::H3_REQUEST_CANCELLED)
        }
        () = receive => None,
    }
}

async fn receive_h3_body(
    tx: &BodySender,
    stream: &mut h3::server::RequestStream<h3_quinn::RecvStream, Bytes>,
    max_body_bytes: usize,
) -> bool {
    let mut remaining = max_body_bytes;
    loop {
        let Ok(slot) = tx.reserve().await else {
            stream.stop_sending(h3::error::Code::H3_NO_ERROR);
            return false;
        };
        match stream.recv_data().await {
            Ok(Some(mut buf)) => {
                let len = buf.remaining();
                let Some(next) = remaining.checked_sub(len) else {
                    stream.stop_sending(h3::error::Code::H3_REQUEST_REJECTED);
                    slot.send(Err(BodyError::BodyTooLarge {
                        limit: max_body_bytes,
                    }));
                    return false;
                };
                remaining = next;
                if len > 0 {
                    slot.send(Ok(Frame::data(buf.copy_to_bytes(len))));
                }
            }
            Ok(None) => {
                return match stream.recv_trailers().await {
                    Ok(None) => true,
                    Ok(Some(trailers)) if validate_incoming_h3_headers(&trailers) => {
                        slot.send(Ok(Frame::trailers(trailers)));
                        false
                    }
                    _ => false,
                };
            }
            Err(err) => {
                slot.send(Err(BodyError::Transport(err.to_string())));
                return false;
            }
        }
    }
}

struct H3RecvFrameBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, BodyError>>,
}

impl HttpBody for H3RecvFrameBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancellation_reaches_full_h3_queue_without_waiting_for_reader() {
        let (tx, mut rx) = mpsc::channel(BODY_CHANNEL_SLOTS);
        let (cancel, force) = watch::channel(false);
        let receive = async {
            for _ in 1..BODY_CHANNEL_SLOTS {
                tx.try_send(Ok(Frame::data(Bytes::from_static(b"x"))))
                    .expect("data slot");
            }
            assert_eq!(tx.capacity(), 0);
            cancel.send_replace(true);
            let _slot = tx.reserve().await;
            unreachable!("reader has not drained any frames");
        };
        let code = tokio::time::timeout(
            Duration::from_secs(2),
            supervise_h3_body(&tx, force, receive),
        )
        .await
        .expect("interrupt blocked reserve");
        assert_eq!(code, Some(h3::error::Code::H3_REQUEST_CANCELLED));
        drop(tx);
        for _ in 1..BODY_CHANNEL_SLOTS {
            assert!(matches!(rx.recv().await, Some(Ok(_))));
        }
        assert!(matches!(
            rx.recv().await,
            Some(Err(BodyError::Transport(_)))
        ));
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn h3_abandoned_body_interrupts_pending_stream_read() {
        let (tx, rx) = mpsc::channel(BODY_CHANNEL_SLOTS);
        let (_cancel, force) = watch::channel(false);
        let receive = async {
            let _slot = tx.reserve().await.expect("slot");
            drop(rx);
            std::future::pending::<()>().await;
        };
        let code = tokio::time::timeout(
            Duration::from_secs(2),
            supervise_h3_body(&tx, force, receive),
        )
        .await
        .expect("interrupt read");
        assert_eq!(code, Some(h3::error::Code::H3_NO_ERROR));
        assert_eq!(tx.capacity(), BODY_CHANNEL_SLOTS);
    }

    #[test]
    fn h3_removes_all_forbidden_values_and_preserves_duplicate_headers() {
        let mut map = HeaderMap::new();
        for name in [
            "connection",
            "keep-alive",
            "proxy-connection",
            "transfer-encoding",
            "upgrade",
            "te",
            "set-cookie",
        ] {
            map.append(name, HeaderValue::from_static("a=1"));
            map.append(name, HeaderValue::from_static("b=2"));
        }
        let capacity = map.capacity();
        assert!(!validate_incoming_h3_headers(&map));
        strip_h3_headers(&mut map);
        assert_eq!(map.capacity(), capacity);
        assert_eq!(map.len(), 2);
        assert!(map.get_all("set-cookie").iter().eq(["a=1", "b=2"]));
        map.insert("te", HeaderValue::from_static("trailers"));
        assert!(validate_incoming_h3_headers(&map));
        map.append("te", HeaderValue::from_static("gzip"));
        assert!(!validate_incoming_h3_headers(&map));
    }
}
