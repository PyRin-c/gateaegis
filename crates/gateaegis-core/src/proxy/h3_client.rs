//! Authenticated HTTP/3 upstream connections owned by a single runtime generation.

mod response_frames;
#[cfg(test)]
mod tests;

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::poll_fn;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use gateaegis_tls::PeerChainPosture;
use h3::client::{RequestStream, SendRequest};
use h3::error::{Code, StreamError};
use h3::quic::{self, OpenStreams as _, RecvStream as _, SendStream as _};
use http::header::{CONTENT_LENGTH, LINK, TRAILER};
use http::{Method, Request, Response, StatusCode, Version};
use http_body::Frame;
use http_body_util::BodyExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::Instant as TokioInstant;

use super::{
    AttemptError, BodyError, CaptureEarlyHints, DeclaredTrailers, EndpointPermit, GateBody,
    InFlightGuard, RequestBody, ServerMetrics, UpstreamHttpVersion, UpstreamRuntime,
    apply_early_hints, strip_hop_by_hop_headers_in_place,
};
use crate::body::ResponsePipe;

use self::response_frames::{DISCARD_EMPTY_DATA, ResponseBidi, ResponseRecv};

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

type DialResult = Result<Option<Arc<Session>>, AttemptError>;

#[derive(Default)]
struct Slot {
    state: Mutex<SlotState>,
}

#[derive(Default)]
struct SlotState {
    session: Option<Arc<Session>>,
    dialing: Option<watch::Receiver<Option<DialResult>>>,
}

struct Dial<'a> {
    slot: &'a Slot,
    result: watch::Sender<Option<DialResult>>,
}

impl Dial<'_> {
    fn finish(self, result: DialResult) -> DialResult {
        if let Ok(Some(session)) = &result {
            self.slot.lock().session = Some(Arc::clone(session));
        }
        self.result.send_replace(Some(result.clone()));
        result
    }
}

impl Drop for Dial<'_> {
    fn drop(&mut self) {
        self.slot.lock().dialing = None;
        // Dropping the sender without a result wakes waiters on cancellation.
    }
}

enum Checkout<'a> {
    Ready(Arc<Session>),
    Wait(watch::Receiver<Option<DialResult>>),
    Dial(Dial<'a>),
}

impl Slot {
    fn lock(&self) -> std::sync::MutexGuard<'_, SlotState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn checkout(&self) -> Checkout<'_> {
        let mut state = self.lock();
        if let Some(session) = state.session.as_ref().filter(|s| s.accepting_requests()) {
            return Checkout::Ready(session.checkout());
        }
        if let Some(result) = &state.dialing {
            return Checkout::Wait(result.clone());
        }
        state.session.take();
        let (result, receiver) = watch::channel(None);
        state.dialing = Some(receiver);
        Checkout::Dial(Dial { slot: self, result })
    }
}

pub(super) struct Pool {
    slots: Mutex<HashMap<SocketAddr, Arc<Slot>>>,
    connections: Arc<Semaphore>,
    endpoints: Mutex<[Option<quinn::Endpoint>; 2]>,
}

impl Default for Pool {
    fn default() -> Self {
        Self {
            slots: Mutex::default(),
            connections: Arc::new(Semaphore::new(MAX_SESSIONS)),
            endpoints: Mutex::default(),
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
            && slot
                .lock()
                .session
                .as_ref()
                .is_none_or(|session| Arc::strong_count(session) == 1 && evict(session))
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
                    && let Some(session) = slot
                        .lock()
                        .session
                        .as_ref()
                        .filter(|s| s.accepting_requests())
                {
                    return Ok(Some(session.checkout()));
                }
            }
        }

        for &addr in addresses {
            if let Some(session) = self.prepare_address(up, addr, deadline, metrics).await? {
                return Ok(Some(session));
            }
        }

        if !addresses.is_empty()
            && up.http_version == UpstreamHttpVersion::PreferH3
            && Instant::now() < deadline
        {
            return Ok(None);
        }
        Err(timeout("upstream QUIC handshake timed out"))
    }

    async fn prepare_address(
        &self,
        up: &UpstreamRuntime,
        addr: SocketAddr,
        deadline: Instant,
        metrics: &ServerMetrics,
    ) -> DialResult {
        let slot = self.slot(addr)?;
        let request_deadline = TokioInstant::from_std(deadline);
        let expired = || timeout("upstream HTTP/3 connection deadline exceeded");
        loop {
            if TokioInstant::now() >= request_deadline {
                return Err(expired());
            }
            match slot.checkout() {
                Checkout::Ready(session) => return Ok(Some(session)),
                Checkout::Wait(mut result) => {
                    let known =
                        tokio::time::timeout_at(request_deadline, result.wait_for(Option::is_some))
                            .await
                            .map_err(|_| expired())?;
                    if let Ok(known) = known
                        && let Some(result) = known.as_ref()
                    {
                        return result.clone();
                    }
                    // The dialing request was cancelled. No timeout was confirmed.
                }
                Checkout::Dial(dial) => {
                    let result = tokio::time::timeout_at(
                        request_deadline,
                        self.dial(up, addr, metrics, up.connect_timeout),
                    )
                    .await
                    .map_err(|_| expired())?;
                    return dial.finish(result);
                }
            }
        }
    }

    async fn dial(
        &self,
        up: &UpstreamRuntime,
        addr: SocketAddr,
        metrics: &ServerMetrics,
        connect_timeout: Duration,
    ) -> DialResult {
        let permit = Arc::clone(&self.connections)
            .try_acquire_owned()
            .map_err(|_| {
                failure(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "upstream HTTP/3 connection limit reached",
                )
            })?;
        let endpoint = self.endpoint(addr)?;
        let expires = TokioInstant::now()
            .checked_add(connect_timeout)
            .ok_or_else(|| timeout("upstream HTTP/3 connection deadline out of range"))?;
        // Only an observed QUIC handshake timeout can make a request eligible for fallback.
        let Some(connection) = connect(up, &endpoint, addr, expires, metrics).await? else {
            return Ok(None);
        };
        Session::start(endpoint, connection, permit, expires)
            .await
            .map(Some)
    }

    fn endpoint(&self, addr: SocketAddr) -> Result<quinn::Endpoint, AttemptError> {
        let mut endpoints = self
            .endpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = &mut endpoints[usize::from(addr.is_ipv6())];
        if let Some(endpoint) = entry {
            return Ok(endpoint.clone());
        }
        let bind = if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind).map_err(|_| unavailable("upstream UDP bind failed"))?;
        let config = gateaegis_tls::build_quic_endpoint_config()
            .map_err(|_| unavailable("upstream QUIC endpoint setup failed"))?;
        let endpoint = quinn::Endpoint::new(config, None, socket, Arc::new(quinn::TokioRuntime))
            .map_err(|_| unavailable("upstream QUIC endpoint setup failed"))?;
        *entry = Some(endpoint.clone());
        Ok(endpoint)
    }
}

pub(super) struct Session {
    _endpoint: quinn::Endpoint,
    _permit: OwnedSemaphorePermit,
    connection: quinn::Connection,
    driver: tokio::task::JoinHandle<h3::error::ConnectionError>,
    sender: Mutex<SendRequest<ReservedRequests<h3_quinn::OpenStreams>, Bytes>>,
    opener: h3_quinn::OpenStreams,
    draining: AtomicBool,
    last_used: Mutex<Instant>,
}

impl Session {
    async fn start(
        endpoint: quinn::Endpoint,
        connection: quinn::Connection,
        permit: OwnedSemaphorePermit,
        expires: TokioInstant,
    ) -> Result<Arc<Self>, AttemptError> {
        let transport = h3_quinn::Connection::new(connection.clone());
        let opener = quic::Connection::<Bytes>::opener(&transport);
        let mut builder = h3::client::builder();
        builder
            .max_field_section_size(MAX_RESPONSE_HEADER_BYTES)
            .send_grease(false);
        let (mut driver, sender) =
            tokio::time::timeout_at(expires, builder.build(ReservedRequests(transport)))
                .await
                .map_err(|_| timeout("upstream HTTP/3 setup timed out"))?
                .map_err(|_| unavailable("upstream HTTP/3 setup failed"))?;
        let driver = tokio::spawn(async move { driver.wait_idle().await });
        Ok(Arc::new(Self {
            _endpoint: endpoint,
            _permit: permit,
            connection,
            driver,
            sender: Mutex::new(sender),
            opener,
            draining: AtomicBool::new(false),
            last_used: Mutex::new(Instant::now()),
        }))
    }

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

    pub(super) async fn reserve(
        self: Arc<Self>,
        deadline: Instant,
    ) -> Result<RequestSlot, AttemptError> {
        let mut opener = self.opener.clone();
        let stream = tokio::time::timeout_at(
            TokioInstant::from_std(deadline),
            poll_fn(|cx| opener.poll_open_bidi(cx)),
        )
        .await
        .map_err(|_| timeout("upstream HTTP/3 request stream slot timed out"))?
        .map_err(|_| unavailable("upstream HTTP/3 request stream unavailable"))?;
        Ok(RequestSlot {
            session: self,
            stream: ReservedStream(Some(stream)),
        })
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
    endpoint: &quinn::Endpoint,
    addr: SocketAddr,
    expires: TokioInstant,
    metrics: &ServerMetrics,
) -> Result<Option<quinn::Connection>, AttemptError> {
    let config_error = || unavailable("missing upstream QUIC TLS configuration");
    let tls = up.tls.as_ref().ok_or_else(config_error)?;
    let config = tls.quic_client_config.as_ref().ok_or_else(config_error)?;
    let connecting = endpoint
        .connect_with(config.clone(), addr, &tls.sni.to_str())
        .map_err(|_| unavailable("upstream QUIC connection setup failed"))?;
    // Await full TLS completion. The TLS config disables early data and this path never uses 0-RTT.
    let connection = match tokio::time::timeout_at(expires, connecting).await {
        Ok(Ok(connection)) => connection,
        Err(_) | Ok(Err(quinn::ConnectionError::TimedOut)) => return Ok(None),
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
    Ok(Some(connection))
}

/// One private session per scrape. Only a QUIC handshake timeout permits H2 fallback.
/// The caller enforces one deadline across both transports and the entire response.
pub(super) async fn inference_metrics(
    up: &UpstreamRuntime,
    addr: SocketAddr,
    path: &str,
    budget: Duration,
    metrics: &ServerMetrics,
) -> Result<Option<Vec<u8>>, AttemptError> {
    let deadline = Instant::now() + budget;
    let connect_budget = if up.http_version == UpstreamHttpVersion::PreferH3 {
        up.connect_timeout.min(budget / 2)
    } else {
        up.connect_timeout.min(budget)
    };
    let pool = Pool::default();
    let Some(session) = pool.dial(up, addr, metrics, connect_budget).await? else {
        return Ok(None);
    };
    let invalid = || unavailable("invalid HTTP/3 metrics request");
    let host = &up.tls.as_ref().ok_or_else(invalid)?.authority_str;
    let uri = http::Uri::builder()
        .scheme("https")
        .authority(host.as_str())
        .path_and_query(path)
        .build()
        .map_err(|_| invalid())?;
    let request = Request::get(uri)
        .version(Version::HTTP_3)
        .header(http::header::ACCEPT_ENCODING, "identity")
        .body(())
        .map_err(|_| invalid())?;
    let slot = session.reserve(deadline).await?;
    let (_session, stream) = slot.send(request, TokioInstant::from_std(deadline)).await?;
    let (tx, rx) = stream.split();
    send_body(
        SendStream {
            inner: tx,
            finished: false,
        },
        RequestBody::empty(0),
        budget,
    )
    .await?;
    let mut recv = ReceiveStream {
        inner: rx,
        finished: false,
    };
    let response = receive_headers(&mut recv, false).await?;
    let length = content_length(response.headers())?;
    let bad_response = || unavailable("invalid HTTP/3 metrics response");
    if !super::valid_metrics_response(&response, length) {
        return Err(bad_response());
    }
    let mut bytes = Vec::new();
    while let Some(mut chunk) = DISCARD_EMPTY_DATA
        .scope((), recv.inner.recv_data())
        .await
        .map_err(|_| bad_response())?
    {
        let size = chunk.remaining();
        if size > super::MAX_METRICS_BYTES - bytes.len() {
            return Err(bad_response());
        }
        bytes.extend_from_slice(&chunk.copy_to_bytes(size));
    }
    recv.inner
        .recv_trailers()
        .await
        .map_err(|_| bad_response())?;
    recv.finished = true;
    if length.is_some_and(|len| len != bytes.len() as u64) {
        return Err(bad_response());
    }
    Ok(Some(bytes))
}

pub(super) struct RequestSlot {
    session: Arc<Session>,
    stream: ReservedStream,
}

type RequestStreamPair = RequestStream<ResponseBidi, Bytes>;

impl RequestSlot {
    async fn send(
        self,
        request: Request<()>,
        deadline: TokioInstant,
    ) -> Result<(Arc<Session>, RequestStreamPair), AttemptError> {
        let Self { session, stream } = self;
        let mut sender = session
            .sender
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let timed_out = || timeout("upstream HTTP/3 request headers timed out");
        if TokioInstant::now() >= deadline {
            return Err(timed_out());
        }
        super::SendProgress::mark_submission(request.extensions());
        let stream = tokio::time::timeout_at(
            deadline,
            REQUEST_STREAM.scope(RefCell::new(stream), sender.send_request(request)),
        )
        .await
        .map_err(|_| timed_out())?
        .map_err(|err| {
            // A peer GOAWAY can make the H3 sender unusable before QUIC closes.
            // Existing streams keep their leases and can still finish.
            session.draining.store(true, Ordering::Relaxed);
            tracing::debug!(error = %err, "upstream HTTP/3 request stream failed");
            unavailable("upstream HTTP/3 request stream failed")
        })?;
        Ok((session, stream))
    }
}

struct ReservedStream(Option<h3_quinn::BidiStream<Bytes>>);

impl Drop for ReservedStream {
    fn drop(&mut self) {
        if let Some(stream) = &mut self.0 {
            stream.reset(Code::H3_REQUEST_CANCELLED.value());
            stream.stop_sending(Code::H3_REQUEST_CANCELLED.value());
        }
    }
}

tokio::task_local! {
    static REQUEST_STREAM: RefCell<ReservedStream>;
}

// h3 normally acquires stream credit from inside send_request. Supply the credit
// already acquired by reserve so the request hook runs immediately before submission.
#[derive(Clone)]
struct ReservedRequests<T>(T);

impl<T> quic::OpenStreams<Bytes> for ReservedRequests<T>
where
    T: quic::OpenStreams<Bytes, BidiStream = h3_quinn::BidiStream<Bytes>>,
{
    type BidiStream = ResponseBidi;
    type SendStream = T::SendStream;

    fn poll_open_bidi(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, quic::StreamErrorIncoming>> {
        let stream = REQUEST_STREAM
            .try_with(|stream| stream.borrow_mut().0.take())
            .ok()
            .flatten()
            .map(|stream| ResponseBidi::new(stream, true));
        Poll::Ready(stream.ok_or_else(|| {
            quic::StreamErrorIncoming::Unknown(
                std::io::Error::other("missing reserved HTTP/3 request stream").into(),
            )
        }))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, quic::StreamErrorIncoming>> {
        self.0.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.0.close(code, reason);
    }
}

impl quic::Connection<Bytes> for ReservedRequests<h3_quinn::Connection> {
    type RecvStream = h3_quinn::RecvStream;
    type OpenStreams = ReservedRequests<h3_quinn::OpenStreams>;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, quic::ConnectionErrorIncoming>> {
        quic::Connection::<Bytes>::poll_accept_recv(&mut self.0, cx)
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, quic::ConnectionErrorIncoming>> {
        quic::Connection::<Bytes>::poll_accept_bidi(&mut self.0, cx)
            .map_ok(|stream| ResponseBidi::new(stream, false))
    }

    fn opener(&self) -> Self::OpenStreams {
        ReservedRequests(quic::Connection::<Bytes>::opener(&self.0))
    }
}

struct ReceiveStream {
    inner: RequestStream<ResponseRecv, Bytes>,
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
    reservation: RequestSlot,
    req: Request<RequestBody>,
    header_deadline: Instant,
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
    let header_deadline = TokioInstant::from_std(header_deadline);
    let header_error = || timeout("upstream HTTP/3 response headers timed out");
    let mut record_failure = |_: &AttemptError| guard.record_outcome(start.elapsed(), false);
    let (session, stream) = reservation
        .send(Request::from_parts(parts, ()), header_deadline)
        .await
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
    if response.headers().contains_key(TRAILER) {
        response.extensions_mut().insert(DeclaredTrailers);
    }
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
    body: RequestBody,
    idle: Duration,
) -> Result<(), AttemptError> {
    match upload_frames(&mut stream.inner, body, idle).await {
        Ok(())
        | Err(UploadError::Wire(StreamError::RemoteTerminate {
            code: Code::H3_NO_ERROR,
            ..
        })) => {
            // The peer can finish its response after asking us to stop uploading.
            stream.finished = true;
            Ok(())
        }
        Err(UploadError::Wire(err)) => {
            tracing::debug!(error = %err, "upstream HTTP/3 request body failed");
            Err(unavailable("upstream HTTP/3 request body failed"))
        }
        Err(UploadError::Request(err)) => Err(err),
    }
}

enum UploadError {
    Wire(StreamError),
    Request(AttemptError),
}

async fn upload_frames(
    send: &mut RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    mut body: RequestBody,
    idle: Duration,
) -> Result<(), UploadError> {
    let timed_out = || UploadError::Request(timeout("upstream HTTP/3 request body timed out"));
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
            UploadError::Request(failure(status, "upstream HTTP/3 request body rejected"))
        })?;
        match frame.into_data() {
            Ok(data) if !data.is_empty() => tokio::time::timeout(idle, send.send_data(data))
                .await
                .map_err(|_| timed_out())?
                .map_err(UploadError::Wire)?,
            Ok(_) => (),
            Err(frame) => {
                if let Ok(mut trailers) = frame.into_trailers() {
                    strip_hop_by_hop_headers_in_place(&mut trailers);
                    if !trailers.is_empty() {
                        tokio::time::timeout(idle, send.send_trailers(trailers))
                            .await
                            .map_err(|_| timed_out())?
                            .map_err(UploadError::Wire)?;
                    }
                    break;
                }
            }
        }
    }
    tokio::time::timeout(idle, send.finish())
        .await
        .map_err(|_| timed_out())?
        .map_err(UploadError::Wire)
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
        let data = tokio::time::timeout(idle, DISCARD_EMPTY_DATA.scope((), recv.recv_data()))
            .await
            .map_err(|_| BodyError::Timeout)?
            .map_err(|_| BodyError::Transport("upstream HTTP/3 response body failed".into()))?;
        let Some(mut chunk) = data else { break };
        if !chunk.has_remaining() {
            continue;
        }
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
        if !trailers.is_empty() {
            pipe.reserve().await?.send(Ok(Frame::trailers(trailers)));
        }
    }
    stream.finished = true;
    Ok(())
}
