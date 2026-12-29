//! Opaque, streaming-ready HTTP request and response body types for GateAegis.
//!
//! Uses [`UnsyncBoxBody`] (`Send + 'static` without unnecessary `Sync` bounds) so streaming
//! reverse proxies, cache teeing, FastCGI, and custom `ProxyHandler` async streams compose cleanly
//! without wrapper mutexes while enforcing `limits.max_body_bytes` on streamed payloads.

use core::fmt;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use http::HeaderMap;
use http_body::{Body, Frame, SizeHint};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};

pub(crate) const MAX_HTTP_BUFFER_BYTES: usize = 64 * 1024 * 1024;
const HTTP_BUFFER_BUDGET_BYTES: usize = 128 * 1024 * 1024;
const MAX_IN_FLIGHT_HTTP_BUFFERS: usize = 32;

#[derive(Debug)]
pub(crate) enum BufferError {
    Busy,
    TooLarge,
    Timeout,
    Stream,
}

struct BudgetedHttpBytes {
    data: Vec<u8>,
    _bytes: OwnedSemaphorePermit,
    _slot: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for BudgetedHttpBytes {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

/// Buffer before handing the body to the next peer. Charge the full allocation
/// and keep the permits attached to DATA even if the transport slices it.
pub(crate) async fn buffer_http_body(
    mut body: impl Body<Data = Bytes, Error = BodyError> + Unpin,
    max_bytes: usize,
    total_timeout: Duration,
) -> Result<GateBody, BufferError> {
    static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    static BUDGET: OnceLock<Arc<Semaphore>> = OnceLock::new();
    let max = u32::try_from(max_bytes).map_err(|_| BufferError::TooLarge)?;
    if max_bytes > MAX_HTTP_BUFFER_BYTES || body.size_hint().lower() > u64::from(max) {
        return Err(BufferError::TooLarge);
    }
    if body.is_end_stream() {
        return Ok(GateBody::empty());
    }
    let slot =
        Arc::clone(SLOTS.get_or_init(|| Arc::new(Semaphore::new(MAX_IN_FLIGHT_HTTP_BUFFERS))))
            .try_acquire_owned()
            .map_err(|_| BufferError::Busy)?;
    let bytes =
        Arc::clone(BUDGET.get_or_init(|| Arc::new(Semaphore::new(HTTP_BUFFER_BUDGET_BYTES))))
            .try_acquire_many_owned(max)
            .map_err(|_| BufferError::Busy)?;
    let mut data = Vec::with_capacity(max_bytes);
    let mut trailers = HeaderMap::new();
    tokio::time::timeout(total_timeout, async {
        let mut trailer_bytes = 0usize;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|err| match err {
                BodyError::BodyTooLarge { .. } => BufferError::TooLarge,
                BodyError::Timeout => BufferError::Timeout,
                _ => BufferError::Stream,
            })?;
            match frame.into_data() {
                Ok(chunk) => {
                    if chunk.len() > max_bytes - data.len() {
                        return Err(BufferError::TooLarge);
                    }
                    data.extend_from_slice(&chunk);
                }
                Err(frame) => {
                    if let Ok(fields) = frame.into_trailers() {
                        for (name, value) in &fields {
                            trailer_bytes =
                                trailer_bytes.saturating_add(name.as_str().len() + value.len() + 4);
                            if trailer_bytes > 16 * 1024 {
                                return Err(BufferError::TooLarge);
                            }
                            trailers.append(name.clone(), value.clone());
                        }
                    }
                }
            }
            // Allow the total deadline and cancellation to run even for an always-ready source.
            tokio::task::consume_budget().await;
        }
        Ok(())
    })
    .await
    .map_err(|_| BufferError::Timeout)??;
    let data = Bytes::from_owner(BudgetedHttpBytes {
        data,
        _bytes: bytes,
        _slot: slot,
    });
    Ok(GateBody::full(data).with_trailers(trailers))
}

/// Error produced while reading a [`RequestBody`] or streaming a [`GateBody`].
#[derive(Debug)]
#[non_exhaustive]
pub enum BodyError {
    /// Incoming stream exceeded the configured `limits.max_body_bytes` cap.
    BodyTooLarge {
        /// Configured byte limit.
        limit: usize,
    },
    /// Underlying HTTP transport error.
    Transport(String),
    /// Application or upstream streaming error.
    Stream(String),
    /// Incoming stream stalled without progress past the per-stream idle timeout.
    Timeout,
}

impl fmt::Display for BodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BodyTooLarge { limit } => {
                write!(f, "request body exceeded configured limit of {limit} bytes")
            }
            Self::Transport(msg) => write!(f, "HTTP body transport error: {msg}"),
            Self::Stream(msg) => write!(f, "HTTP body stream error: {msg}"),
            Self::Timeout => write!(f, "request body stream timed out without progress"),
        }
    }
}

impl std::error::Error for BodyError {}

enum RequestBodyInner {
    Empty,
    Rejected,
    Full(Option<Bytes>),
    Incoming {
        inner: hyper::body::Incoming,
        remaining: usize,
    },
    Boxed(UnsyncBoxBody<Bytes, BodyError>),
}

/// Opaque, size-bounded incoming HTTP request body.
///
/// Enforces `limits.max_body_bytes` directly on `hyper::body::Incoming` without heap boxing on
/// the common HTTP/1.1 & HTTP/2 request path.
pub struct RequestBody {
    inner: RequestBodyInner,
    limit: usize,
}

impl fmt::Debug for RequestBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestBody")
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

impl RequestBody {
    /// Wraps a `hyper::body::Incoming` stream with a hard byte limit (zero heap allocation).
    pub fn from_incoming(incoming: hyper::body::Incoming, max_bytes: usize) -> Self {
        if incoming.is_end_stream() {
            return Self {
                inner: RequestBodyInner::Empty,
                limit: max_bytes,
            };
        }
        Self {
            inner: RequestBodyInner::Incoming {
                inner: incoming,
                remaining: max_bytes,
            },
            limit: max_bytes,
        }
    }

    /// Creates an empty request body (zero heap allocation).
    pub const fn empty(max_bytes: usize) -> Self {
        Self {
            inner: RequestBodyInner::Empty,
            limit: max_bytes,
        }
    }

    /// Creates a bounded in-memory request body (useful for tests and embedded callers).
    pub fn from_bytes(bytes: impl Into<Bytes>, max_bytes: usize) -> Self {
        let b = bytes.into();
        if b.is_empty() {
            return Self::empty(max_bytes);
        }
        if b.len() > max_bytes {
            // The only DATA frame already exceeds the cap. Preserve the
            // deferred error without retaining the owner's backing allocation.
            return Self {
                inner: RequestBodyInner::Rejected,
                limit: max_bytes,
            };
        }
        Self {
            inner: RequestBodyInner::Full(Some(b)),
            limit: max_bytes,
        }
    }

    /// Wraps any streaming [`Body`] (such as an HTTP/3 request stream) with a hard `max_bytes`
    /// limit.
    pub fn from_body<B>(body: B, max_bytes: usize) -> Self
    where
        B: Body<Data = Bytes, Error = BodyError> + Send + 'static,
    {
        let limited = Limited::new(body, max_bytes);
        let mapped = limited.map_err(move |err| {
            if err.downcast_ref::<LengthLimitError>().is_some() {
                BodyError::BodyTooLarge { limit: max_bytes }
            } else if let Ok(body_err) = err.downcast::<BodyError>() {
                *body_err
            } else {
                BodyError::Transport("HTTP request stream error".into())
            }
        });
        Self {
            inner: RequestBodyInner::Boxed(mapped.boxed_unsync()),
            limit: max_bytes,
        }
    }

    /// Returns the configured byte limit enforced on this stream.
    pub const fn max_bytes(&self) -> usize {
        self.limit
    }

    /// A route transfer can lower the limit but cannot raise any previous limit.
    pub(crate) fn tighten(self, max_bytes: usize) -> Self {
        if max_bytes >= self.limit {
            return self;
        }
        match self.inner {
            RequestBodyInner::Empty => Self::empty(max_bytes),
            RequestBodyInner::Rejected => Self {
                inner: self.inner,
                limit: max_bytes,
            },
            RequestBodyInner::Full(data) => Self::from_bytes(data.unwrap_or_default(), max_bytes),
            RequestBodyInner::Incoming { inner, remaining } => Self {
                inner: RequestBodyInner::Incoming {
                    inner,
                    remaining: max_bytes.saturating_sub(self.limit - remaining),
                },
                limit: max_bytes,
            },
            RequestBodyInner::Boxed(_) => Self::from_body(self, max_bytes),
        }
    }

    /// Returns `true` if the underlying stream is statically known to have no remaining data.
    pub fn is_known_empty(&self) -> bool {
        self.is_end_stream()
    }

    /// Collects the bounded body completely into contiguous [`Bytes`].
    ///
    /// Fails closed with [`BodyError::BodyTooLarge`] if the stream exceeds [`Self::max_bytes`].
    pub async fn collect_bytes(self) -> Result<Bytes, BodyError> {
        match self.inner {
            RequestBodyInner::Empty => Ok(Bytes::new()),
            RequestBodyInner::Rejected => Err(BodyError::BodyTooLarge { limit: self.limit }),
            RequestBodyInner::Full(opt) => Ok(opt.unwrap_or_default()),
            _ => {
                let collected = BodyExt::collect(self).await?;
                Ok(collected.to_bytes())
            }
        }
    }

    /// Drains and discards any remaining request frames until `END_STREAM` without buffering
    /// payload bytes into memory.
    ///
    /// Enforces [`Self::max_bytes`] and lets the underlying HTTP/2 or HTTP/1.1 transport validate
    /// body framing (including `Content-Length` parity and trailer pseudo-header rules).
    pub async fn drain(mut self) -> Result<(), BodyError> {
        if self.is_known_empty() {
            return Ok(());
        }
        while let Some(frame) = BodyExt::frame(&mut self).await {
            let _ = frame?;
        }
        Ok(())
    }

    /// Drains and discards remaining frames until `END_STREAM` while enforcing a per-stream
    /// no-progress timeout (`frame_idle_timeout`) so a stalled HTTP/2 stream—or a stream emitting
    /// only empty zero-length `DATA` frames—cannot hold route concurrency slots indefinitely while
    /// other multiplexed streams keep the TCP connection active.
    pub async fn drain_with_idle_timeout(
        mut self,
        frame_idle_timeout: Duration,
    ) -> Result<(), BodyError> {
        if self.is_known_empty() {
            return Ok(());
        }
        let mut deadline = Instant::now() + frame_idle_timeout;
        loop {
            if Instant::now() >= deadline {
                return Err(BodyError::Timeout);
            }
            match tokio::time::timeout_at(deadline, BodyExt::frame(&mut self)).await {
                Ok(Some(frame_res)) => {
                    let frame = frame_res?;
                    if frame.data_ref().is_some_and(|data| !data.is_empty()) {
                        deadline = Instant::now() + frame_idle_timeout;
                    }
                }
                Ok(None) => return Ok(()),
                Err(_) => return Err(BodyError::Timeout),
            }
        }
    }

    /// Collects the bounded request body into contiguous [`Bytes`] while enforcing a per-frame
    /// no-progress timeout (`frame_idle_timeout`) so a stalled sender—or a sender emitting only
    /// empty zero-length frames—cannot block indefinitely.
    pub async fn collect_bytes_with_idle_timeout(
        mut self,
        frame_idle_timeout: Duration,
    ) -> Result<Bytes, BodyError> {
        if self.is_known_empty() {
            return Ok(Bytes::new());
        }
        let mut out = bytes::BytesMut::new();
        let mut deadline = Instant::now() + frame_idle_timeout;
        loop {
            if Instant::now() >= deadline {
                return Err(BodyError::Timeout);
            }
            match tokio::time::timeout_at(deadline, BodyExt::frame(&mut self)).await {
                Ok(Some(frame_res)) => {
                    let frame = frame_res?;
                    if let Some(data) = frame.data_ref()
                        && !data.is_empty()
                    {
                        if out.len().saturating_add(data.len()) > self.limit {
                            return Err(BodyError::BodyTooLarge { limit: self.limit });
                        }
                        out.extend_from_slice(data);
                        deadline = Instant::now() + frame_idle_timeout;
                    }
                }
                Ok(None) => return Ok(out.freeze()),
                Err(_) => return Err(BodyError::Timeout),
            }
        }
    }
}

impl Body for RequestBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let limit = self.limit;
        match &mut self.inner {
            RequestBodyInner::Empty => Poll::Ready(None),
            RequestBodyInner::Rejected => {
                self.inner = RequestBodyInner::Empty;
                Poll::Ready(Some(Err(BodyError::BodyTooLarge { limit: self.limit })))
            }
            RequestBodyInner::Full(opt) => match opt.take() {
                Some(b) if !b.is_empty() => Poll::Ready(Some(Ok(Frame::data(b)))),
                _ => Poll::Ready(None),
            },
            RequestBodyInner::Incoming { inner, remaining } => match Pin::new(inner).poll_frame(cx)
            {
                Poll::Pending => Poll::Pending,
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Ready(Some(Err(err))) => {
                    if is_timeout_hyper_error(&err) {
                        return Poll::Ready(Some(Err(BodyError::Timeout)));
                    }
                    Poll::Ready(Some(Err(BodyError::Transport(err.to_string()))))
                }
                Poll::Ready(Some(Ok(frame))) => {
                    if let Some(data) = frame.data_ref() {
                        if let Some(next_rem) = remaining.checked_sub(data.len()) {
                            *remaining = next_rem;
                        } else {
                            *remaining = 0;
                            return Poll::Ready(Some(Err(BodyError::BodyTooLarge { limit })));
                        }
                    }
                    Poll::Ready(Some(Ok(frame)))
                }
            },
            RequestBodyInner::Boxed(b) => Pin::new(b).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.inner {
            RequestBodyInner::Empty => true,
            RequestBodyInner::Rejected => false,
            RequestBodyInner::Full(opt) => opt.as_ref().is_none_or(Bytes::is_empty),
            RequestBodyInner::Incoming { inner, .. } => inner.is_end_stream(),
            RequestBodyInner::Boxed(b) => b.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.inner {
            RequestBodyInner::Empty => SizeHint::with_exact(0),
            RequestBodyInner::Rejected => SizeHint::with_exact(self.limit as u64),
            RequestBodyInner::Full(opt) => {
                SizeHint::with_exact(opt.as_ref().map_or(0, |b| b.len() as u64))
            }
            RequestBodyInner::Incoming { inner, remaining } => {
                capped_hint(inner.size_hint(), *remaining)
            }
            RequestBodyInner::Boxed(b) => b.size_hint(),
        }
    }
}

// Match Limited: clamping only the upper bound can put it below
// the lower bound when the advertised length exceeds the budget.
fn capped_hint(mut hint: SizeHint, remaining: usize) -> SizeHint {
    let cap = remaining as u64;
    if hint.lower() >= cap {
        hint.set_exact(cap);
    } else if hint.upper().is_none_or(|n| n > cap) {
        hint.set_upper(cap);
    }
    hint
}

enum GateBodyInner {
    Empty,
    Full(Option<Bytes>),
    Boxed(UnsyncBoxBody<Bytes, BodyError>),
}

/// Opaque, streaming-capable HTTP response body returned by [`crate::ProxyHandler`].
pub struct GateBody {
    inner: GateBodyInner,
}

impl fmt::Debug for GateBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GateBody").finish_non_exhaustive()
    }
}

impl GateBody {
    /// Creates an empty response body (zero heap allocation).
    pub const fn empty() -> Self {
        Self {
            inner: GateBodyInner::Empty,
        }
    }

    pub(crate) fn is_prebuffered(&self) -> bool {
        matches!(self.inner, GateBodyInner::Full(_) | GateBodyInner::Empty)
    }

    /// Creates a single-chunk in-memory response body (zero heap allocation).
    pub fn full(bytes: impl Into<Bytes>) -> Self {
        let b = bytes.into();
        if b.is_empty() {
            Self::empty()
        } else {
            Self {
                inner: GateBodyInner::Full(Some(b)),
            }
        }
    }

    /// Creates a response body from any `Send + 'static` [`Body`] implementation.
    pub fn from_body<B>(body: B) -> Self
    where
        B: Body<Data = Bytes, Error = BodyError> + Send + 'static,
    {
        Self {
            inner: GateBodyInner::Boxed(body.boxed_unsync()),
        }
    }

    /// Appends HTTP trailers after the final data frame completes (`add_trailer` support).
    #[must_use]
    pub fn with_trailers(self, trailers: HeaderMap) -> Self {
        if trailers.is_empty() {
            return self;
        }
        Self::from_body(TrailerBody {
            inner: self,
            trailers: Some(trailers),
        })
    }

    /// Enforces a per-response byte rate limit (`limit_rate` + `limit_rate_after`) with zero-copy
    /// chunk splitting so large in-memory frames (such as L1 cache hits) are smoothly paced rather
    /// than sent in a single burst.
    #[must_use]
    pub fn with_rate_limit(self, bytes_per_sec: u64, after_bytes: u64) -> Self {
        if bytes_per_sec == 0 {
            return self;
        }
        // Choose a smooth pacing chunk between 4 KiB and 64 KiB (~250 ms of budget at low rates).
        let pace_chunk_size =
            usize::try_from((bytes_per_sec / 4).clamp(4 * 1024, 64 * 1024)).unwrap_or(64 * 1024);
        Self::from_body(ThrottledBody {
            inner: self,
            bytes_per_sec,
            after_bytes,
            sent_bytes: 0,
            pace_chunk_size,
            pending: None,
            throttle_start: None,
            sleep: None,
        })
    }

    /// Attaches an observation callback invoked once when the body completes (or is dropped) with
    /// the total number of body bytes sent, plus holds an optional RAII guard (e.g. `ConnPermit`)
    /// until streaming finishes.
    #[must_use]
    pub fn with_observer<F>(self, on_done: F) -> Self
    where
        F: FnOnce(u64) + Send + 'static,
    {
        Self::from_body(ObservedBody {
            inner: self,
            bytes_sent: 0,
            on_done: Some(Box::new(on_done)),
        })
    }
}

struct TrailerBody {
    inner: GateBody,
    trailers: Option<HeaderMap>,
}

impl Body for TrailerBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(existing) = frame.trailers_ref()
                    && let Some(extra) = self.trailers.take()
                {
                    let mut merged = existing.clone();
                    for (k, v) in &extra {
                        merged.append(k.clone(), v.clone());
                    }
                    return Poll::Ready(Some(Ok(Frame::trailers(merged))));
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                self.trailers = None;
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                if let Some(extra) = self.trailers.take() {
                    Poll::Ready(Some(Ok(Frame::trailers(extra))))
                } else {
                    Poll::Ready(None)
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.trailers.is_none() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        if self.trailers.is_some() {
            // Omit exact upper bound so HTTP/1.1 servers select chunked framing and transmit
            // the trailing headers instead of auto-synthesizing Content-Length.
            let mut hint = SizeHint::new();
            hint.set_lower(self.inner.size_hint().lower());
            hint
        } else {
            self.inner.size_hint()
        }
    }
}

struct ThrottledBody {
    inner: GateBody,
    bytes_per_sec: u64,
    after_bytes: u64,
    sent_bytes: u64,
    pace_chunk_size: usize,
    pending: Option<Bytes>,
    throttle_start: Option<Instant>,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl Body for ThrottledBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        loop {
            if let Some(sleep) = self.sleep.as_mut() {
                match sleep.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {
                        self.sleep = None;
                    }
                }
            }

            if let Some(mut buf) = self.pending.take() {
                if buf.is_empty() {
                    continue;
                }
                if self.sent_bytes < self.after_bytes {
                    let unthrottled_rem = self.after_bytes.saturating_sub(self.sent_bytes);
                    let chunk = if (buf.len() as u64) <= unthrottled_rem {
                        buf
                    } else {
                        let split_at = usize::try_from(unthrottled_rem).unwrap_or(buf.len());
                        let head = buf.split_to(split_at);
                        if !buf.is_empty() {
                            self.pending = Some(buf);
                        }
                        head
                    };
                    self.sent_bytes = self.sent_bytes.saturating_add(chunk.len() as u64);
                    return Poll::Ready(Some(Ok(Frame::data(chunk))));
                }

                let take = buf.len().min(self.pace_chunk_size);
                let start = *self.throttle_start.get_or_insert_with(Instant::now);
                let next_throttled_bytes = self
                    .sent_bytes
                    .saturating_sub(self.after_bytes)
                    .saturating_add(take as u64);
                let target_us = next_throttled_bytes
                    .saturating_mul(1_000_000)
                    .saturating_div(self.bytes_per_sec.max(1));
                let target_time = start + Duration::from_micros(target_us);
                let now = Instant::now();
                if target_time > now {
                    // Wait BEFORE emitting bytes that exceed the burst allowance so every byte
                    // arrives smoothly at the target rate without trailing post-final-chunk EOF
                    // delays (M8).
                    self.pending = Some(buf);
                    self.sleep = Some(Box::pin(tokio::time::sleep_until(target_time)));
                    continue;
                }

                let chunk = if take == buf.len() {
                    buf
                } else {
                    let head = buf.split_to(take);
                    self.pending = Some(buf);
                    head
                };
                self.sent_bytes = self.sent_bytes.saturating_add(chunk.len() as u64);
                return Poll::Ready(Some(Ok(Frame::data(chunk))));
            }

            match Pin::new(&mut self.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) => {
                        if data.is_empty() {
                            return Poll::Ready(Some(Ok(Frame::data(data))));
                        }
                        self.pending = Some(data);
                    }
                    Err(other) => return Poll::Ready(Some(Ok(other))),
                },
                Poll::Ready(other) => return Poll::Ready(other),
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.pending.is_none() && self.sleep.is_none() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let mut hint = self.inner.size_hint();
        if let Some(pending) = &self.pending {
            let extra = pending.len() as u64;
            if let Some(upper) = hint.upper() {
                hint.set_upper(upper.saturating_add(extra));
            }
            hint.set_lower(hint.lower().saturating_add(extra));
        }
        hint
    }
}

struct ObservedBody {
    inner: GateBody,
    bytes_sent: u64,
    on_done: Option<Box<dyn FnOnce(u64) + Send>>,
}

impl Drop for ObservedBody {
    fn drop(&mut self) {
        if let Some(cb) = self.on_done.take() {
            cb(self.bytes_sent);
        }
    }
}

impl Body for ObservedBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    self.bytes_sent = self.bytes_sent.saturating_add(data.len() as u64);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                if let Some(cb) = self.on_done.take() {
                    cb(self.bytes_sent);
                }
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                if let Some(cb) = self.on_done.take() {
                    cb(self.bytes_sent);
                }
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Body for GateBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut self.inner {
            GateBodyInner::Empty => Poll::Ready(None),
            GateBodyInner::Full(opt) => match opt.take() {
                Some(b) if !b.is_empty() => Poll::Ready(Some(Ok(Frame::data(b)))),
                _ => Poll::Ready(None),
            },
            GateBodyInner::Boxed(b) => Pin::new(b).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.inner {
            GateBodyInner::Empty => true,
            GateBodyInner::Full(opt) => opt.as_ref().is_none_or(Bytes::is_empty),
            GateBodyInner::Boxed(b) => b.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.inner {
            GateBodyInner::Empty => SizeHint::with_exact(0),
            GateBodyInner::Full(opt) => {
                SizeHint::with_exact(opt.as_ref().map_or(0, |b| b.len() as u64))
            }
            GateBodyInner::Boxed(b) => b.size_hint(),
        }
    }
}

// One slot is permanently reserved by forward() for a terminal error. A
// producer must acquire a data slot *before* pulling its next record/frame.
type FrameResult = Result<Frame<Bytes>, BodyError>;

pub(crate) struct ResponsePipe {
    tx: tokio::sync::mpsc::Sender<FrameResult>,
}

struct QueuedBody {
    rx: tokio::sync::mpsc::Receiver<FrameResult>,
}

impl ResponsePipe {
    pub(crate) fn with_read_ahead(frames: usize) -> (Self, GateBody) {
        let (tx, rx) = tokio::sync::mpsc::channel(frames + 1);
        (Self { tx }, GateBody::from_body(QueuedBody { rx }))
    }

    pub(crate) fn available(&self) -> usize {
        self.tx.capacity()
    }

    /// Wait until at most `previous` data frames remain. The sole producer
    /// holds one terminal permit throughout `forward()`. Drop the surplus
    /// permits before reading, keeping just the slot for the next frame.
    pub(crate) async fn reserve_after(
        &self,
        previous: usize,
    ) -> Result<tokio::sync::mpsc::Permit<'_, FrameResult>, BodyError> {
        let needed = (self.tx.max_capacity() - 1).saturating_sub(previous).max(1);
        if self.tx.capacity() >= needed {
            return self.reserve().await;
        }
        self.tx
            .reserve_many(needed)
            .await
            .ok()
            .and_then(|mut permits| permits.next())
            .ok_or_else(|| BodyError::Transport("downstream disconnected".into()))
    }

    pub(crate) async fn reserve(
        &self,
    ) -> Result<tokio::sync::mpsc::Permit<'_, FrameResult>, BodyError> {
        self.tx
            .reserve()
            .await
            .map_err(|_| BodyError::Transport("downstream disconnected".into()))
    }

    /// Drives a single producer, including all capacity and I/O waits.
    /// Only a clean upstream EOF permits pooling or cache publication.
    pub(crate) async fn forward(
        &self,
        shutdown: &mut tokio::sync::watch::Receiver<bool>,
        transfer: impl Future<Output = Result<(), BodyError>>,
    ) -> bool {
        let Ok(terminal) = self.tx.reserve().await else {
            return false;
        };
        let result = tokio::select! {
            biased;
            () = self.tx.closed() => return false,
            _ = shutdown.wait_for(|&stop| stop) => Err(BodyError::Transport("forced shutdown".into())),
            result = transfer => result,
        };
        match result {
            Ok(()) => true,
            Err(err) => {
                // Sending the error must never block on a full data queue.
                terminal.send(Err(err));
                false
            }
        }
    }
}

impl Body for QueuedBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<FrameResult>> {
        self.rx.poll_recv(cx)
    }
}

fn is_timeout_hyper_error(err: &hyper::Error) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(io_err) = e.downcast_ref::<std::io::Error>()
            && io_err.kind() == std::io::ErrorKind::TimedOut
        {
            return true;
        }
        cur = e.source();
    }
    false
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn incoming_budget_handles_oversize_and_trailers_over_http1() {
        use hyper_util::rt::TokioIo;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for (fixed, extra) in [(false, false), (false, true), (true, true)] {
            let (mut peer, server) = tokio::io::duplex(4096);
            let service = hyper::service::service_fn(
                move |req: http::Request<hyper::body::Incoming>| async move {
                    let mut body = RequestBody::from_incoming(req.into_body(), 4);
                    assert_eq!(body.size_hint().upper(), Some(4));
                    if fixed {
                        assert_eq!(body.size_hint().exact(), Some(4));
                    } else {
                        for (chunk, left) in [("ab", 2), ("cd", 0)] {
                            let f = body.frame().await.expect("chunk").expect("valid data");
                            assert_eq!(f.into_data().expect("data"), chunk);
                            assert_eq!(body.size_hint().upper(), Some(left));
                        }
                    }
                    let f = body.frame().await.expect("last frame");
                    if extra {
                        assert!(matches!(f, Err(BodyError::BodyTooLarge { limit: 4 })));
                    } else {
                        assert_eq!(
                            f.expect("frame").into_trailers().expect("trailers")["x-end"],
                            "ok"
                        );
                        assert!(body.frame().await.is_none());
                    }
                    assert_eq!(body.size_hint().exact(), Some(0));
                    Ok::<_, std::convert::Infallible>(http::Response::new(
                        http_body_util::Full::new(Bytes::new()),
                    ))
                },
            );
            let driver = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), service);
            let client = async {
                let tail = if fixed {
                    "Content-Length: 5\r\n\r\nabcde"
                } else if extra {
                    "Transfer-Encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n1\r\ne\r\n0\r\n\r\n"
                } else {
                    "Transfer-Encoding: chunked\r\nTrailer: x-end\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\nx-end: ok\r\n\r\n"
                };
                peer.write_all(
                    format!("POST / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n{tail}")
                        .as_bytes(),
                )
                .await
                .expect("write request");
                let mut reply = Vec::new();
                peer.read_to_end(&mut reply).await.expect("reply");
                assert!(reply.starts_with(b"HTTP/1.1 200"));
            };
            let (done, ()) = tokio::time::timeout(Duration::from_secs(3), async {
                tokio::join!(driver, client)
            })
            .await
            .expect("HTTP/1 completed");
            done.expect("driver");
        }
    }

    #[tokio::test]
    async fn request_body_enforces_hard_byte_cap() {
        struct StalledBody;
        impl Body for StalledBody {
            type Data = Bytes;
            type Error = BodyError;
            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                Poll::Pending
            }
        }
        struct EmptyFrameFloodBody {
            sleep: Pin<Box<Sleep>>,
        }
        impl Body for EmptyFrameFloodBody {
            type Data = Bytes;
            type Error = BodyError;
            fn poll_frame(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                if self.sleep.as_mut().poll(cx).is_ready() {
                    self.sleep
                        .as_mut()
                        .reset(Instant::now() + Duration::from_millis(5));
                    Poll::Ready(Some(Ok(Frame::data(Bytes::new()))))
                } else {
                    Poll::Pending
                }
            }
        }

        struct AlwaysReadyEmptyBody {
            eof_at: Instant,
        }
        impl Body for AlwaysReadyEmptyBody {
            type Data = Bytes;
            type Error = BodyError;
            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                if Instant::now() >= self.eof_at {
                    Poll::Ready(None)
                } else {
                    std::thread::sleep(Duration::from_millis(2));
                    Poll::Ready(Some(Ok(Frame::data(Bytes::new()))))
                }
            }
        }

        let ok_body = RequestBody::from_bytes(Bytes::from_static(b"hello"), 8);
        assert_eq!(
            ok_body.collect_bytes().await.expect("within limit"),
            Bytes::from_static(b"hello")
        );

        let too_big = RequestBody::from_bytes(Bytes::from_static(b"0123456789"), 5);
        assert!(matches!(
            too_big.collect_bytes().await,
            Err(BodyError::BodyTooLarge { limit: 5 })
        ));

        RequestBody::empty(8).drain().await.expect("empty drain");
        RequestBody::from_bytes(Bytes::from_static(b"hello"), 8)
            .drain()
            .await
            .expect("within-limit drain");
        assert!(matches!(
            RequestBody::from_bytes(Bytes::from_static(b"0123456789"), 5)
                .drain()
                .await,
            Err(BodyError::BodyTooLarge { limit: 5 })
        ));

        assert!(matches!(
            RequestBody::from_body(StalledBody, 1024)
                .drain_with_idle_timeout(Duration::from_millis(25))
                .await,
            Err(BodyError::Timeout)
        ));

        let empty_flood = EmptyFrameFloodBody {
            sleep: Box::pin(tokio::time::sleep(Duration::from_millis(5))),
        };
        assert!(matches!(
            RequestBody::from_body(empty_flood, 1024)
                .drain_with_idle_timeout(Duration::from_millis(40))
                .await,
            Err(BodyError::Timeout)
        ));

        // Always-Ready empty DATA stream (never yields `Pending`) must still trip `Timeout`
        // once `deadline` elapses instead of running to EOF.
        let always_ready_empty = AlwaysReadyEmptyBody {
            eof_at: Instant::now() + Duration::from_millis(120),
        };
        assert!(matches!(
            RequestBody::from_body(always_ready_empty, 1024)
                .drain_with_idle_timeout(Duration::from_millis(15))
                .await,
            Err(BodyError::Timeout)
        ));
    }

    #[tokio::test]
    async fn oversized_bytes_release_the_owner_before_the_first_poll() {
        for limit in [0, 4096] {
            let buf = Bytes::from(vec![5; 65536]);
            let mut body = RequestBody::from_bytes(buf.slice(..=limit), limit);
            assert!(buf.is_unique());
            assert!(!body.is_known_empty());
            assert_eq!(body.size_hint().exact(), Some(limit as u64));
            assert!(
                matches!(body.frame().await, Some(Err(BodyError::BodyTooLarge { limit: n })) if n == limit)
            );
            assert!(body.is_known_empty());
            assert_eq!(body.size_hint().exact(), Some(0));
            assert!(body.frame().await.is_none());
        }
    }

    #[test]
    fn incoming_hint_never_exceeds_the_remaining_budget() {
        for (n, cap) in [(0, 4), (3, 3), (10, 3), (u64::MAX, 0)] {
            assert_eq!(
                capped_hint(SizeHint::with_exact(n), cap).exact(),
                Some(n.min(cap as u64))
            );
        }
        let mut unknown = SizeHint::new();
        unknown.set_lower(1);
        let bounded = capped_hint(unknown, 8);
        assert_eq!((bounded.lower(), bounded.upper()), (1, Some(8)));
    }
}
