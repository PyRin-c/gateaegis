//! Authenticated HTTP/3 upstream connections owned by a single runtime generation.

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use gateaegis_tls::PeerChainPosture;
use h3::client::{RequestStream, SendRequest};
use h3::error::Code;
use http::header::{CONTENT_LENGTH, LINK};
use http::{Method, Request, Response, StatusCode, Version};
use http_body::Frame;
use http_body_util::BodyExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::Instant as TokioInstant;

use super::{
    AttemptError, BodyError, CaptureEarlyHints, EndpointPermit, GateBody, InFlightGuard,
    RequestBody, ServerMetrics, UpstreamHttpVersion, UpstreamRuntime, apply_early_hints,
    strip_hop_by_hop_headers_in_place,
};
use crate::body::ResponsePipe;

const MAX_SESSIONS: usize = 64;
const MAX_RESPONSE_HEADER_BYTES: u64 = 64 * 1024;

fn failure(status: StatusCode, reason: &'static str) -> AttemptError {
    AttemptError {
        status,
        reason,
        retryable_failure: false,
    }
}

fn unavailable(reason: &'static str) -> AttemptError {
    failure(StatusCode::BAD_GATEWAY, reason)
}

fn timeout(reason: &'static str) -> AttemptError {
    failure(StatusCode::GATEWAY_TIMEOUT, reason)
}

type Slot = tokio::sync::Mutex<Option<Arc<Session>>>;

pub(super) struct Pool {
    slots: Mutex<HashMap<SocketAddr, Arc<Slot>>>,
    connections: Arc<Semaphore>,
}

impl Default for Pool {
    fn default() -> Self {
        Self {
            slots: Mutex::default(),
            connections: Arc::new(Semaphore::new(MAX_SESSIONS)),
        }
    }
}

impl Pool {
    fn slot(&self, addr: SocketAddr) -> Result<Arc<Slot>, AttemptError> {
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = slots.get(&addr) {
            return Ok(Arc::clone(slot));
        }
        if slots.len() == MAX_SESSIONS {
            // An unreferenced slot with no leased session can be evicted even while warm.
            let idle = slots
                .iter()
                .find_map(|(&addr, slot)| Self::idle_slot(slot, |_| true).then_some(addr));
            if let Some(idle) = idle {
                slots.remove(&idle);
            } else {
                return Err(failure(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "upstream HTTP/3 pool is full",
                ));
            }
        }
        Ok(Arc::clone(slots.entry(addr).or_default()))
    }

    fn idle_slot(slot: &Arc<Slot>, evict: impl FnOnce(&Session) -> bool) -> bool {
        Arc::strong_count(slot) == 1
            && slot.try_lock().is_ok_and(|entry| {
                entry
                    .as_ref()
                    .is_none_or(|session| Arc::strong_count(session) == 1 && evict(session))
            })
    }

    pub(super) fn sweep(&self, now: Instant, ttl: Duration) {
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slots.retain(|_, slot| {
            !Self::idle_slot(slot, |session| {
                !session.accepting_requests()
                    || now.saturating_duration_since(
                        *session
                            .last_used
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner),
                    ) >= ttl
            })
        });
    }

    pub(super) async fn prepare(
        &self,
        up: &UpstreamRuntime,
        addresses: &[SocketAddr],
        deadline: Instant,
        metrics: &ServerMetrics,
    ) -> Result<Option<Arc<Session>>, AttemptError> {
        // Reuse a connection only if its address is still among the validated candidates.
        {
            let slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for addr in addresses {
                if let Some(slot) = slots.get(addr)
                    && let Ok(entry) = slot.try_lock()
                    && let Some(session) = entry.as_ref().filter(|s| s.accepting_requests())
                {
                    return Ok(Some(session.checkout()));
                }
            }
        }

        for &addr in addresses {
            let now = Instant::now();
            let budget = deadline
                .saturating_duration_since(now)
                .min(up.connect_timeout);
            let expires = TokioInstant::from_std(now + budget);
            let slot = self.slot(addr)?;
            let mut entry = tokio::time::timeout_at(expires, slot.lock())
                .await
                .map_err(|_| timeout("upstream HTTP/3 connection slot timed out"))?;
            if let Some(session) = entry.as_ref().filter(|s| s.accepting_requests()) {
                return Ok(Some(session.checkout()));
            }
            entry.take();
            let permit = Arc::clone(&self.connections)
                .try_acquire_owned()
                .map_err(|_| {
                    failure(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "upstream HTTP/3 connection limit reached",
                    )
                })?;
            if expires <= TokioInstant::now() {
                return Err(timeout("upstream HTTP/3 connection deadline exceeded"));
            }
            // Only this phase can permit fallback. H3 setup runs after authentication.
            let Some((endpoint, connection)) = connect(up, addr, expires, metrics).await? else {
                if Instant::now() >= deadline {
                    break;
                }
                continue;
            };
            let mut builder = h3::client::builder();
            builder
                .max_field_section_size(MAX_RESPONSE_HEADER_BYTES)
                .send_grease(false);
            let (mut driver, sender) = tokio::time::timeout_at(
                expires,
                builder.build(h3_quinn::Connection::new(connection.clone())),
            )
            .await
            .map_err(|_| timeout("upstream HTTP/3 setup timed out"))?
            .map_err(|_| unavailable("upstream HTTP/3 setup failed"))?;
            let driver = tokio::spawn(async move { driver.wait_idle().await });
            let session = Arc::new(Session {
                _endpoint: endpoint,
                _permit: permit,
                connection,
                driver,
                sender: Mutex::new(sender),
                draining: AtomicBool::new(false),
                last_used: Mutex::new(Instant::now()),
            });
            *entry = Some(Arc::clone(&session));
            return Ok(Some(session));
        }

        if !addresses.is_empty()
            && up.http_version == UpstreamHttpVersion::PreferH3
            && Instant::now() < deadline
        {
            return Ok(None);
        }
        Err(timeout("upstream QUIC handshake timed out"))
    }
}

pub(super) struct Session {
    _endpoint: quinn::Endpoint,
    _permit: OwnedSemaphorePermit,
    connection: quinn::Connection,
    driver: tokio::task::JoinHandle<h3::error::ConnectionError>,
    sender: Mutex<SendRequest<h3_quinn::OpenStreams, Bytes>>,
    draining: AtomicBool,
    last_used: Mutex<Instant>,
}

impl Session {
    fn accepting_requests(&self) -> bool {
        !self.draining.load(Ordering::Relaxed)
            && !self.driver.is_finished()
            && self.connection.close_reason().is_none()
    }

    fn checkout(self: &Arc<Self>) -> Arc<Self> {
        *self
            .last_used
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
        Arc::clone(self)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        const H3_NO_ERROR: u32 = 0x100;
        self.connection
            .close(H3_NO_ERROR.into(), b"upstream session retired");
        self.driver.abort();
    }
}

async fn connect(
    up: &UpstreamRuntime,
    addr: SocketAddr,
    expires: TokioInstant,
    metrics: &ServerMetrics,
) -> Result<Option<(quinn::Endpoint, quinn::Connection)>, AttemptError> {
    let config_error = || unavailable("missing upstream QUIC TLS configuration");
    let tls = up.tls.as_ref().ok_or_else(config_error)?;
    let config = tls.quic_client_config.as_ref().ok_or_else(config_error)?;
    let bind = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).map_err(|_| unavailable("upstream UDP bind failed"))?;
    let config_endpoint = gateaegis_tls::build_quic_endpoint_config()
        .map_err(|_| unavailable("upstream QUIC endpoint setup failed"))?;
    let endpoint =
        quinn::Endpoint::new(config_endpoint, None, socket, Arc::new(quinn::TokioRuntime))
            .map_err(|_| unavailable("upstream QUIC endpoint setup failed"))?;
    let connecting = endpoint
        .connect_with(config.clone(), addr, &tls.sni.to_str())
        .map_err(|_| unavailable("upstream QUIC connection setup failed"))?;
    // Await full TLS completion. The TLS config disables early data and this path never uses 0-RTT.
    let connection = match tokio::time::timeout_at(expires, connecting).await {
        Ok(Ok(connection)) => connection,
        Err(_) | Ok(Err(quinn::ConnectionError::TimedOut)) => {
            endpoint.close(0u32.into(), b"handshake timed out");
            return Ok(None);
        }
        Ok(Err(err)) => {
            tracing::debug!(upstream = %up.id, %addr, error = %err, "upstream QUIC handshake failed");
            return Err(unavailable("upstream QUIC handshake failed"));
        }
    };
    let info = connection
        .handshake_data()
        .and_then(|v| v.downcast::<gateaegis_tls::QuicHandshakeData>().ok())
        .ok_or_else(|| unavailable("missing upstream QUIC handshake data"))?
        .tls_info;
    if info.alpn.as_deref() != Some("h3") {
        return Err(unavailable("upstream QUIC did not negotiate h3"));
    }
    up.authorize_upstream_spiffe(info.peer_spiffe_id.as_deref(), addr, metrics)?;
    if tls.has_client_cert
        && info.is_post_quantum_kx
        && info.peer_chain_posture == PeerChainPosture::PurePostQuantum
    {
        metrics.inc_upstream_pqc_mtls_connection();
    }
    tracing::debug!(
        upstream = %up.id,
        %addr,
        kx = ?info.key_exchange_group,
        pqc_kx = info.is_post_quantum_kx,
        peer_posture = ?info.peer_chain_posture,
        "established upstream QUIC connection"
    );
    Ok(Some((endpoint, connection)))
}

struct ReceiveStream {
    inner: RequestStream<h3_quinn::RecvStream, Bytes>,
    finished: bool,
}

impl Drop for ReceiveStream {
    fn drop(&mut self) {
        if !self.finished {
            self.inner.stop_sending(Code::H3_REQUEST_CANCELLED);
        }
    }
}

struct SendStream {
    inner: RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    finished: bool,
}

impl Drop for SendStream {
    fn drop(&mut self) {
        if !self.finished {
            self.inner.stop_stream(Code::H3_REQUEST_CANCELLED);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn exchange(
    session: Arc<Session>,
    req: Request<RequestBody>,
    header_timeout: Duration,
    idle: Duration,
    deadline: Instant,
    mut guard: InFlightGuard,
    permit: EndpointPermit,
    start: Instant,
    metrics: &ServerMetrics,
    mut shutdown: watch::Receiver<bool>,
) -> Result<Response<GateBody>, AttemptError> {
    let (parts, body) = req.into_parts();
    let capture_hints = parts.extensions.get::<CaptureEarlyHints>().is_some();
    let head = parts.method == Method::HEAD;
    let mut sender = session
        .sender
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let header_deadline = TokioInstant::from_std(deadline.min(Instant::now() + header_timeout));
    let header_error = || timeout("upstream HTTP/3 response headers timed out");
    let mut record_failure = |_: &AttemptError| guard.record_outcome(start.elapsed(), false);
    let stream = tokio::time::timeout_at(
        header_deadline,
        sender.send_request(Request::from_parts(parts, ())),
    )
    .await
    .map_err(|_| header_error())
    .and_then(|result| {
        result.map_err(|err| {
            // A peer GOAWAY can make the H3 sender unusable before QUIC closes.
            // Existing streams keep their leases and can still finish.
            session.draining.store(true, Ordering::Relaxed);
            tracing::debug!(error = %err, "upstream HTTP/3 request stream failed");
            unavailable("upstream HTTP/3 request stream failed")
        })
    })
    .inspect_err(&mut record_failure)?;

    let (request_stream, response_stream) = stream.split();
    let mut upload = Box::pin(send_body(
        SendStream {
            inner: request_stream,
            finished: false,
        },
        body,
        idle,
    ));
    let mut recv = ReceiveStream {
        inner: response_stream,
        finished: false,
    };
    let mut upload_finished = false;
    let mut response = tokio::time::timeout_at(header_deadline, async {
        let headers = receive_headers(&mut recv, capture_hints);
        tokio::pin!(headers);
        tokio::select! {
            biased;
            sent = &mut upload => {
                sent?;
                upload_finished = true;
                headers.await
            }
            response = &mut headers => response,
        }
    })
    .await
    .map_err(|_| header_error())
    .and_then(std::convert::identity)
    .inspect_err(&mut record_failure)?;
    let mut remaining = content_length(response.headers()).inspect_err(&mut record_failure)?;
    let status = response.status();
    let elapsed = start.elapsed();
    metrics.observe_upstream_request_duration(elapsed);
    guard.record_outcome(elapsed, !status.is_server_error());
    strip_hop_by_hop_headers_in_place(response.headers_mut());
    *response.version_mut() = Version::HTTP_11;
    if head || status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED {
        return Ok(response.map(|()| GateBody::empty()));
    }
    let (pipe, body) = ResponsePipe::with_read_ahead(1);
    tokio::spawn(async move {
        let _hold = (session, guard, permit);
        let transfer = async {
            let receive = receive_body(&mut recv, &pipe, idle, &mut remaining);
            if upload_finished {
                return receive.await;
            }
            tokio::pin!(receive);
            tokio::select! {
                biased;
                sent = &mut upload => {
                    sent.map_err(|err| BodyError::Transport(err.reason.into()))?;
                    receive.await
                }
                received = &mut receive => received,
            }
        };
        let transfer = async {
            tokio::time::timeout_at(TokioInstant::from_std(deadline), transfer)
                .await
                .map_err(|_| BodyError::Timeout)?
        };
        pipe.forward(&mut shutdown, transfer).await;
    });
    Ok(response.map(|()| body))
}

async fn send_body(
    mut stream: SendStream,
    mut body: RequestBody,
    idle: Duration,
) -> Result<(), AttemptError> {
    let timed_out = || timeout("upstream HTTP/3 request body timed out");
    let stream_error = |_| unavailable("upstream HTTP/3 request body failed");
    let send = &mut stream.inner;
    while let Some(frame) = tokio::time::timeout(idle, body.frame())
        .await
        .map_err(|_| timed_out())?
    {
        let frame = frame.map_err(|err| {
            let status = match err {
                BodyError::BodyTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
                BodyError::Timeout => StatusCode::REQUEST_TIMEOUT,
                _ => StatusCode::BAD_REQUEST,
            };
            failure(status, "upstream HTTP/3 request body rejected")
        })?;
        match frame.into_data() {
            Ok(data) => tokio::time::timeout(idle, send.send_data(data))
                .await
                .map_err(|_| timed_out())?
                .map_err(stream_error)?,
            Err(frame) => {
                if let Ok(mut trailers) = frame.into_trailers() {
                    strip_hop_by_hop_headers_in_place(&mut trailers);
                    tokio::time::timeout(idle, send.send_trailers(trailers))
                        .await
                        .map_err(|_| timed_out())?
                        .map_err(stream_error)?;
                    break;
                }
            }
        }
    }
    tokio::time::timeout(idle, send.finish())
        .await
        .map_err(|_| timed_out())?
        .map_err(stream_error)?;
    stream.finished = true;
    Ok(())
}

async fn receive_headers(
    stream: &mut ReceiveStream,
    capture_hints: bool,
) -> Result<Response<()>, AttemptError> {
    let recv = &mut stream.inner;
    let mut hints = Vec::new();
    loop {
        let mut response = recv
            .recv_response()
            .await
            .map_err(|_| unavailable("upstream HTTP/3 response headers failed"))?;
        let status = response.status();
        if !status.is_informational() {
            apply_early_hints(&mut response, hints);
            return Ok(response);
        }
        if status == StatusCode::SWITCHING_PROTOCOLS {
            return Err(unavailable("upstream HTTP/3 sent an unsupported upgrade"));
        }
        if capture_hints && status == StatusCode::EARLY_HINTS {
            hints.extend(
                response
                    .headers()
                    .get_all(LINK)
                    .iter()
                    .take(32 - hints.len())
                    .cloned(),
            );
        }
    }
}

fn content_length(headers: &http::HeaderMap) -> Result<Option<u64>, AttemptError> {
    let mut values = headers.get_all(CONTENT_LENGTH).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_none()
        && let Ok(length) = value.to_str()
        && !length.is_empty()
        && length.bytes().all(|b| b.is_ascii_digit())
        && let Ok(length) = length.parse()
    {
        return Ok(Some(length));
    }
    Err(unavailable("invalid upstream HTTP/3 Content-Length"))
}

async fn receive_body(
    stream: &mut ReceiveStream,
    pipe: &ResponsePipe,
    idle: Duration,
    remaining: &mut Option<u64>,
) -> Result<(), BodyError> {
    let recv = &mut stream.inner;
    let length_error = || BodyError::Transport("upstream HTTP/3 Content-Length mismatch".into());
    loop {
        let slot = pipe.reserve().await?;
        let data = tokio::time::timeout(idle, recv.recv_data())
            .await
            .map_err(|_| BodyError::Timeout)?
            .map_err(|_| BodyError::Transport("upstream HTTP/3 response body failed".into()))?;
        let Some(mut chunk) = data else { break };
        if let Some(bytes) = remaining {
            *bytes = bytes
                .checked_sub(chunk.remaining() as u64)
                .ok_or_else(length_error)?;
        }
        let len = chunk.remaining();
        slot.send(Ok(Frame::data(chunk.copy_to_bytes(len))));
    }
    if remaining.is_some_and(|bytes| bytes != 0) {
        return Err(length_error());
    }
    if let Some(mut trailers) = tokio::time::timeout(idle, recv.recv_trailers())
        .await
        .map_err(|_| BodyError::Timeout)?
        .map_err(|_| BodyError::Transport("upstream HTTP/3 response trailers failed".into()))?
    {
        strip_hop_by_hop_headers_in_place(&mut trailers);
        pipe.reserve().await?.send(Ok(Frame::trailers(trailers)));
    }
    stream.finished = true;
    Ok(())
}
