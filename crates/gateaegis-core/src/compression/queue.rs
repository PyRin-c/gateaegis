//! Admission for buffered dynamic responses, independent of the CPU slots.
//! Only the isolated prefix pool may wait for bulk space. Never grow by
//! waiting for more bytes from the same pool as a partially collected body.

use http::{Method, Response, header::CONTENT_LENGTH};
use http_body::Body;
use std::time::Duration;
use tokio::sync::Semaphore;

use super::{
    AcceptedEncodings, CompressionAlgo, CompressionConfig, SubFilterConfig,
    append_vary_accept_encoding, apply_eligible_filter, has_no_transform,
    is_compressible_content_type, negotiate_compression, sub_filter_eligible,
};
use crate::{acl::RequestVars, body::GateBody};

pub(super) type Filter<'a> = (&'a SubFilterConfig, &'a RequestVars<'a>);

// Preserve the 32 MiB input cap. At saturation four 64 KiB responses can
// still progress without competing with the head of the bulk FIFO.
pub(super) const SMALL_LIMIT: u32 = 64 * 1024;
pub(super) const PREFIX: usize = 256 * 1024;

// On the first nonempty frame past each 64 KiB boundary, sample once even
// when a single frame spans several boundaries. Promotion still charges
// the actual semaphore before the collector can read beyond the prefix.
pub(super) fn crossed_probe_boundary(buffered: usize, held: usize) -> bool {
    let step = SMALL_LIMIT as usize;
    held > step && (held - 1) / step > buffered.saturating_sub(1) / step
}

// Include one crossing frame in the reservation while waiting for promotion.
const START: u32 = 320 * 1024;
pub(super) static QUEUE: CompressionQueue =
    CompressionQueue::with_prefixes(32 * 1024 * 1024, 4 * SMALL_LIMIT, 12 * START);

type Permit = tokio::sync::SemaphorePermit<'static>;

// Full-size reservations spanning pools always acquire prefixes, bulk, then
// small. A speculative prefix instead replaces its permit with a bulk one.
pub(super) struct Charge {
    primary: Permit,
    extra: Option<Permit>,
    prefix: Option<Permit>,
}

impl From<Permit> for Charge {
    fn from(primary: Permit) -> Self {
        Self {
            primary,
            extra: None,
            prefix: None,
        }
    }
}

impl Charge {
    pub(super) fn num_permits(&self) -> usize {
        self.primary.num_permits()
            + self.extra.as_ref().map_or(0, Permit::num_permits)
            + self.prefix.as_ref().map_or(0, Permit::num_permits)
    }

    pub(super) fn shrink(&mut self, used: usize) {
        let mut remaining = used;
        for part in [
            Some(&mut self.primary),
            self.prefix.as_mut(),
            self.extra.as_mut(),
        ]
        .into_iter()
        .flatten()
        {
            let n = part.num_permits();
            if remaining < n {
                drop(part.split(n - remaining));
            }
            remaining = remaining.saturating_sub(n);
        }
    }
}

pub(super) struct CompressionQueue {
    bytes: Semaphore,
    prefixes: Semaphore,
    prefix_capacity: u32,
    small: Semaphore,
    bulk: u32,
    capacity: usize,
}

impl CompressionQueue {
    #[cfg(test)]
    const fn new(capacity: u32, reserve: u32) -> Self {
        Self::with_prefixes(capacity, reserve, 0)
    }

    const fn with_prefixes(capacity: u32, reserve: u32, prefixes: u32) -> Self {
        let bulk = capacity - reserve - prefixes;
        Self {
            bytes: Semaphore::const_new(bulk as usize),
            prefixes: Semaphore::const_new(prefixes as usize),
            prefix_capacity: prefixes,
            small: Semaphore::const_new(reserve as usize),
            bulk,
            capacity: capacity as usize,
        }
    }

    fn is_small(&self, n: u32) -> bool {
        n <= SMALL_LIMIT
            && n as usize <= self.capacity - (self.bulk + self.prefix_capacity) as usize
    }

    fn try_charge(&'static self, n: u32) -> Option<Charge> {
        if n > self.bulk {
            let spill = (n - self.bulk).min(self.prefix_capacity);
            let prefix = if spill > 0 {
                Some(self.prefixes.try_acquire_many(spill).ok()?)
            } else {
                None
            };
            let primary = self.bytes.try_acquire_many(self.bulk).ok()?;
            let extra = if n > self.bulk + spill {
                Some(self.small.try_acquire_many(n - self.bulk - spill).ok()?)
            } else {
                None
            };
            return Some(Charge {
                primary,
                extra,
                prefix,
            });
        }
        if let Ok(permit) = self.bytes.try_acquire_many(n) {
            return Some(permit.into());
        }
        if self.is_small(n) {
            return self.small.try_acquire_many(n).ok().map(Charge::from);
        }
        None
    }

    async fn wait_charge(&'static self, n: u32) -> Result<Charge, tokio::sync::AcquireError> {
        if self.is_small(n) {
            // A slow small response can itself occupy the reserve. Wake on
            // either pool, without letting a newcomer overtake a bulk waiter.
            return tokio::select! {
                biased;
                p = self.small.acquire_many(n) => p.map(Charge::from),
                p = self.bytes.acquire_many(n) => p.map(Charge::from),
            };
        }
        let spill = n.saturating_sub(self.bulk).min(self.prefix_capacity);
        let prefix = if spill > 0 {
            Some(self.prefixes.acquire_many(spill).await?)
        } else {
            None
        };
        let primary = self.bytes.acquire_many(n.min(self.bulk)).await?;
        let extra = if n > self.bulk + spill {
            Some(self.small.acquire_many(n - self.bulk - spill).await?)
        } else {
            None
        };
        Ok(Charge {
            primary,
            extra,
            prefix,
        })
    }

    fn reservation(
        &'static self,
        resp: &Response<GateBody>,
        cfg: &CompressionConfig,
        filter: Option<Filter<'_>>,
    ) -> Option<(u32, bool)> {
        let limit = cfg
            .max_length
            .max(cfg.min_length)
            .max(1024)
            .min(self.capacity);
        if cfg.min_length > limit {
            return None;
        }
        // Compute the final ceiling. A substitution can change Content-Length.
        // Unknown streams can start below this ceiling in a separate pool.
        let mut needed = limit;
        if let Some((sub, _)) = filter {
            // The filter may have a larger input limit. Never use that
            // reservation to extend the configured compression limit.
            needed = needed.max(sub.max_body_bytes.max(1024)).min(self.capacity);
        } else {
            if let Some(len) = resp
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<usize>().ok())
            {
                if len < cfg.min_length || len > limit {
                    return None;
                }
                needed = len;
            }
            if let Some(upper) = resp
                .body()
                .size_hint()
                .upper()
                .and_then(|n| usize::try_from(n).ok())
            {
                needed = needed.min(upper);
            }
        }
        if needed == 0 || needed < cfg.min_length {
            return None;
        }
        let count = u32::try_from(needed).ok()?;
        Some((count, resp.body().is_prebuffered()))
    }

    async fn acquire(
        &'static self,
        count: u32,
        buffered: bool,
        wait_limit: Option<Duration>,
    ) -> Result<Option<Charge>, Response<GateBody>> {
        if let Some(ticket) = self.try_charge(count) {
            return Ok(Some(ticket));
        }
        // Already materialized responses cannot push back on a producer.
        if buffered {
            return Ok(None);
        }
        let wait = self.wait_charge(count);
        let result = if let Some(limit) = wait_limit {
            tokio::time::timeout(limit, wait)
                .await
                .map_err(|_| unavailable())?
        } else {
            wait.await
        };
        result.map(Some).map_err(|_| unavailable())
    }

    fn start_unknown(&'static self, resp: &Response<GateBody>, count: u32) -> Option<Charge> {
        if count <= START
            || count > self.bulk
            || self.prefix_capacity < START
            || resp.headers().contains_key(CONTENT_LENGTH)
            || resp.body().size_hint().upper().is_some()
        {
            return None;
        }
        self.prefixes.try_acquire_many(START).ok().map(Charge::from)
    }

    // This snapshot only controls speculative reads. A real reservation
    // is always required to continue, even if another reader just left.
    pub(super) fn under_pressure(&self, count: u32) -> bool {
        self.bytes.available_permits() < count as usize
    }

    async fn promote(
        &'static self,
        count: u32,
        held: usize,
        needs_filter: bool,
        wait_limit: Option<Duration>,
    ) -> Result<Option<Charge>, Response<GateBody>> {
        if held > count as usize {
            return Ok(None);
        }
        if held <= START as usize {
            return self.acquire(count, false, wait_limit).await;
        }
        // A custom producer can hand us a frame larger than our headroom.
        // Stream it without compression if possible. A required filter may
        // need to read more, so account for the excess before waiting.
        if let Some(ticket) = self.try_charge(count) {
            return Ok(Some(ticket));
        }
        if !needs_filter {
            return Ok(None);
        }
        let extra = u32::try_from(held - START as usize).map_err(|_| unavailable())?;
        let _guard = self
            .prefixes
            .try_acquire_many(extra)
            .map_err(|_| unavailable())?;
        self.acquire(count, false, wait_limit).await
    }

    pub(super) async fn transform(
        &'static self,
        mut resp: Response<GateBody>,
        method: &Method,
        accepted: AcceptedEncodings,
        cfg: &CompressionConfig,
        filter: Option<Filter<'_>>,
        wait_limit: Option<Duration>,
    ) -> Response<GateBody> {
        use super::BoundedCollectOutcome;
        let filter = filter.filter(|(sub, _)| sub_filter_eligible(&resp, method, sub));
        let algo = select(&mut resp, method, accepted, cfg);
        let mut admission = None;
        if let Some(algo) = algo
            && let Some((count, buffered)) = self.reservation(&resp, cfg, filter)
        {
            // Busy prefix slots fall back to full admission before reading.
            let ticket = if let Some(starter) = self.start_unknown(&resp, count) {
                let (parts, body) = resp.into_parts();
                let codec = filter.is_none().then_some(algo);
                match super::collect_input(body, PREFIX, codec, Some((self, count))).await {
                    BoundedCollectOutcome::Complete { data, trailers } => {
                        if filter.is_none() {
                            return super::compress_collected(
                                parts,
                                data,
                                trailers,
                                cfg.min_length,
                                algo,
                                starter,
                            )
                            .await;
                        }
                        resp = super::buffered_response(parts, data.flatten(), trailers);
                        Ok(Some(starter))
                    }
                    BoundedCollectOutcome::Exceeded(body, held) => {
                        resp = Response::from_parts(parts, body);
                        let needs_filter =
                            filter.is_some_and(|(sub, _)| held <= sub.max_body_bytes.max(1024));
                        let result = self.promote(count, held, needs_filter, wait_limit).await;
                        drop(starter);
                        result
                    }
                    BoundedCollectOutcome::TransportError(err) => return super::interrupted(&err),
                }
            } else {
                self.acquire(count, buffered, wait_limit).await
            };
            match ticket {
                Ok(ticket) => admission = ticket.map(|ticket| (algo, ticket, count)),
                Err(error) => return error,
            }
        }
        if let Some((sub, vars)) = filter {
            resp = apply_eligible_filter(resp, sub, vars).await;
        }
        let Some((algo, mut ticket, count)) = admission else {
            return resp;
        };
        if !resp.headers().contains_key(http::header::CONTENT_TYPE) {
            return resp;
        }
        // The filter can expand a short response after collection. Do not
        // park a full output or silently extend the configured input limit.
        if filter.is_some()
            && ticket.num_permits() < count as usize
            && resp
                .body()
                .size_hint()
                .upper()
                .is_none_or(|n| n > u64::from(START))
        {
            let Some(next) = self.try_charge(count) else {
                return resp;
            };
            ticket = next;
        }
        super::compress_admitted(resp, cfg, algo, ticket).await
    }
}

pub(super) fn unavailable() -> Response<GateBody> {
    let mut stopped = Response::new(GateBody::empty());
    *stopped.status_mut() = http::StatusCode::SERVICE_UNAVAILABLE;
    stopped
}

fn select(
    resp: &mut Response<GateBody>,
    method: &Method,
    accepted: AcceptedEncodings,
    cfg: &CompressionConfig,
) -> Option<CompressionAlgo> {
    let status = resp.status();
    if !cfg.enabled
        || status.is_informational()
        || matches!(
            status,
            http::StatusCode::NO_CONTENT
                | http::StatusCode::PARTIAL_CONTENT
                | http::StatusCode::NOT_MODIFIED
        )
        || resp.headers().contains_key(http::header::CONTENT_ENCODING)
        || has_no_transform(resp.headers())
    {
        return None;
    }
    let ct = resp
        .headers()
        .get(http::header::CONTENT_TYPE)?
        .to_str()
        .ok()?;
    if !is_compressible_content_type(ct, &cfg.mime_types) {
        return None;
    }
    // Keep Vary even for HEAD, non-negotiation and pressure fallback.
    append_vary_accept_encoding(resp.headers_mut());
    if *method == Method::HEAD {
        return None;
    }
    negotiate_compression(accepted, &cfg.algorithms)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::body::BodyError;
    use crate::compression::{SubFilterRule, transform_with_shutdown};
    use bytes::Bytes;
    use http::header::{CONTENT_ENCODING, CONTENT_TYPE, VARY};
    use http_body::Frame;
    use http_body_util::BodyExt;
    use std::io::Read;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};

    const GZIP: AcceptedEncodings = AcceptedEncodings {
        gzip: true,
        br: false,
        zstd: false,
    };

    fn config() -> CompressionConfig {
        CompressionConfig {
            enabled: true,
            max_length: 4096,
            ..CompressionConfig::default()
        }
    }

    fn filter() -> SubFilterConfig {
        SubFilterConfig {
            rules: vec![SubFilterRule {
                pattern: "hello".into(),
                replacement: "world".into(),
                case_insensitive: true,
                once: false,
            }],
            max_body_bytes: 4096,
            types: Vec::new(),
        }
    }

    struct Probe(Arc<AtomicUsize>, Option<Bytes>);

    impl Body for Probe {
        type Data = Bytes;
        type Error = BodyError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
            self.0.fetch_add(1, Ordering::Relaxed);
            match &mut self.1 {
                None => Poll::Pending,
                Some(data) if data.is_empty() => Poll::Ready(None),
                Some(data) => Poll::Ready(Some(Ok(Frame::data(std::mem::take(data))))),
            }
        }
    }

    fn response(body: GateBody) -> Response<GateBody> {
        Response::builder()
            .header(CONTENT_TYPE, "text/html")
            .body(body)
            .expect("response")
    }

    fn held(polls: &Arc<AtomicUsize>, size: usize) -> Response<GateBody> {
        let mut resp = response(GateBody::from_body(Probe(polls.clone(), None)));
        resp.headers_mut().insert(CONTENT_LENGTH, size.into());
        resp
    }

    const TOTAL: u32 = 32 * 1024 * 1024;
    const DEFAULT_LIMIT: u32 = 4 * 1024 * 1024;

    fn streaming_config() -> CompressionConfig {
        CompressionConfig {
            max_length: DEFAULT_LIMIT as usize,
            ..config()
        }
    }

    fn stream(bytes: Option<Bytes>) -> Response<GateBody> {
        response(GateBody::from_body(Probe(Arc::default(), bytes)))
    }

    #[tokio::test]
    async fn twelve_unknown_streams_leave_seven_bulk_and_four_small_slots() {
        static Q: CompressionQueue =
            CompressionQueue::with_prefixes(TOTAL, 4 * SMALL_LIMIT, 12 * START);
        let cfg = streaming_config();
        assert!(
            Q.start_unknown(&held(&Arc::default(), 1234), DEFAULT_LIMIT)
                .is_none()
        );
        assert!(
            Q.start_unknown(
                &response(GateBody::full(Bytes::from_static(b"abc"))),
                DEFAULT_LIMIT
            )
            .is_none()
        );
        assert!(Q.start_unknown(&stream(None), TOTAL).is_none());
        let mut cx = Context::from_waker(Waker::noop());
        let mut requests: Vec<_> = (0..12)
            .map(|_| Box::pin(Q.transform(stream(None), &Method::GET, GZIP, &cfg, None, None)))
            .collect();
        for request in &mut requests {
            assert!(request.as_mut().poll(&mut cx).is_pending());
        }
        assert_eq!(Q.prefixes.available_permits(), 0);
        assert_eq!(Q.bytes.available_permits(), 7 * DEFAULT_LIMIT as usize);
        assert!(Q.start_unknown(&stream(None), DEFAULT_LIMIT).is_none());
        let bulk = Q.try_charge(7 * DEFAULT_LIMIT).expect("bulk");
        let small: Vec<_> = (0..4)
            .map(|_| Q.try_charge(SMALL_LIMIT).expect("small"))
            .collect();
        assert!(Q.try_charge(1).is_none());
        drop((bulk, small, requests));
        let mut full = Q.try_charge(TOTAL).expect("full budget");
        assert_eq!(full.num_permits(), TOTAL as usize);
        full.shrink(Q.bulk as usize);
        assert_eq!(Q.prefixes.available_permits(), 12 * START as usize);
        assert_eq!(Q.small.available_permits(), 4 * SMALL_LIMIT as usize);
        drop(full);
        assert!(Q.wait_charge(TOTAL).await.is_ok());
    }

    #[test]
    fn pressure_checks_are_bounded_by_bytes_even_for_one_byte_frames() {
        let step = SMALL_LIMIT as usize;
        for chunk in [1, 4096, 8192, step] {
            let checks = (0..PREFIX)
                .step_by(chunk)
                .filter(|&n| crossed_probe_boundary(n, n + chunk))
                .count();
            assert_eq!(checks, 3);
        }
        assert!(!crossed_probe_boundary(0, step));
        assert!(crossed_probe_boundary(step, step + 1));
        assert!(!crossed_probe_boundary(step + 1, 2 * step));
        assert!(crossed_probe_boundary(0, 2 * step + 1));
        assert!(!crossed_probe_boundary(2 * step + 1, 3 * step));
        assert!(crossed_probe_boundary(3 * step, PREFIX));
    }

    #[tokio::test]
    async fn pressure_stops_reading_after_a_small_prefix_and_preserves_trailers() {
        static Q: CompressionQueue =
            CompressionQueue::with_prefixes(TOTAL, 4 * SMALL_LIMIT, 12 * START);
        let cfg = streaming_config();
        assert!(!Q.under_pressure(DEFAULT_LIMIT));
        let busy = Q
            .bytes
            .try_acquire_many(Q.bulk - DEFAULT_LIMIT + 1)
            .expect("one byte short");
        assert!(Q.under_pressure(DEFAULT_LIMIT));
        let raw = Bytes::from(vec![b'x'; SMALL_LIMIT as usize]);
        let short = Q
            .transform(
                stream(Some(raw.clone())),
                &Method::GET,
                GZIP,
                &cfg,
                None,
                None,
            )
            .await;
        assert_eq!(short.headers()[CONTENT_ENCODING], "gzip");
        let polls = Arc::new(AtomicUsize::new(0));
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-end", http::HeaderValue::from_static("done"));
        let body = GateBody::from_body(crate::compression::ChainedBody {
            prefix: Some(raw.clone()),
            second: Some(Bytes::from_static(b"!")),
            rest: GateBody::from_body(Probe(polls.clone(), Some(Bytes::from_static(b"tail")))),
        })
        .with_trailers(trailers.clone());
        let mut pending =
            std::pin::pin!(Q.transform(response(body), &Method::GET, GZIP, &cfg, None, None));
        assert!(
            pending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(polls.load(Ordering::Relaxed), 0);
        drop(busy);
        let out = pending.await;
        assert_eq!(out.headers()[CONTENT_ENCODING], "gzip");
        let result = out.into_body().collect().await.expect("body");
        assert_eq!(result.trailers(), Some(&trailers));
        let encoded = result.to_bytes();
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(&encoded[..])
            .read_to_end(&mut decoded)
            .expect("decode");
        assert_eq!(decoded, [&raw[..], b"!tail"].concat());
        assert!(Q.try_charge(TOTAL).is_some());
    }

    #[tokio::test]
    async fn promotion_waits_with_bounded_data_and_releases_on_cancel_or_timeout() {
        static Q: CompressionQueue =
            CompressionQueue::with_prefixes(TOTAL, 4 * SMALL_LIMIT, 12 * START);
        let cfg = streaming_config();
        let busy = Q.bytes.try_acquire_many(Q.bulk).expect("busy");
        let raw = Bytes::from(vec![b'Z'; START as usize]);
        let begin = |timeout| {
            Q.transform(
                stream(Some(raw.clone())),
                &Method::GET,
                GZIP,
                &cfg,
                None,
                timeout,
            )
        };
        let mut cx = Context::from_waker(Waker::noop());
        {
            let mut cancelled = std::pin::pin!(begin(None));
            assert!(cancelled.as_mut().poll(&mut cx).is_pending());
            assert_eq!(Q.prefixes.available_permits(), 11 * START as usize);
        }
        assert_eq!(Q.prefixes.available_permits(), 12 * START as usize);
        let expired = begin(Some(Duration::from_millis(1))).await;
        assert_eq!(expired.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(Q.prefixes.available_permits(), 12 * START as usize);
        let mut pending = std::pin::pin!(begin(None));
        assert!(pending.as_mut().poll(&mut cx).is_pending());
        drop(busy);
        let out = pending.await;
        assert_eq!(out.headers()[CONTENT_ENCODING], "gzip");
        let data = out.into_body().collect().await.expect("body").to_bytes();
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(&data[..])
            .read_to_end(&mut decoded)
            .expect("decode");
        assert_eq!(decoded, raw);
        assert!(Q.try_charge(TOTAL).is_some());
    }

    #[tokio::test]
    async fn oversized_frame_or_expanding_filter_does_not_wait_with_excess_bytes() {
        static Q: CompressionQueue =
            CompressionQueue::with_prefixes(TOTAL, 4 * SMALL_LIMIT, 12 * START);
        let (cfg, mut sub, vars) = (streaming_config(), filter(), RequestVars::default());
        let _busy = Q.bytes.try_acquire_many(Q.bulk).expect("busy");
        sub.max_body_bytes = DEFAULT_LIMIT as usize;
        sub.rules[0].replacement = "replacement".repeat(4);
        for copies in [10_000, 70_000] {
            let rules = (copies == 10_000).then_some((&sub, &vars));
            let resp = stream(Some(Bytes::from("Hello".repeat(copies))));
            let mut pending =
                std::pin::pin!(Q.transform(resp, &Method::GET, GZIP, &cfg, rules, None));
            let out = pending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()));
            assert!(out.is_ready(), "do not block while holding uncharged bytes");
            let Poll::Ready(out) = out else { return };
            assert!(!out.headers().contains_key(CONTENT_ENCODING));
            let data = out.into_body().collect().await.expect("body").to_bytes();
            assert_eq!(
                data,
                if rules.is_some() {
                    sub.rules[0].replacement.as_str()
                } else {
                    "Hello"
                }
                .repeat(copies)
            );
            assert_eq!(Q.prefixes.available_permits(), 12 * START as usize);
        }
    }

    #[tokio::test]
    async fn oversized_filtered_frame_waits_only_with_a_complete_charge() {
        static Q: CompressionQueue =
            CompressionQueue::with_prefixes(TOTAL, 4 * SMALL_LIMIT, 12 * START);
        let (cfg, mut sub, vars) = (streaming_config(), filter(), RequestVars::default());
        sub.max_body_bytes = DEFAULT_LIMIT as usize;
        let busy = Q.bytes.try_acquire_many(Q.bulk).expect("full");
        let begin = || {
            Q.transform(
                stream(Some(Bytes::from("Hello".repeat(70_000)))),
                &Method::GET,
                GZIP,
                &cfg,
                Some((&sub, &vars)),
                None,
            )
        };
        let other = Q
            .prefixes
            .try_acquire_many(11 * START)
            .expect("other prefixes");
        assert_eq!(
            begin().await.status(),
            http::StatusCode::SERVICE_UNAVAILABLE
        );
        drop(other);
        let mut pending = std::pin::pin!(begin());
        assert!(
            pending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(
            Q.prefixes.available_permits(),
            12 * START as usize - 350_000
        );
        drop(busy);
        let out = pending.await;
        assert_eq!(out.headers()[CONTENT_ENCODING], "gzip");
        let data = out.into_body().collect().await.expect("body").to_bytes();
        let mut decoded = String::new();
        flate2::read::GzDecoder::new(&data[..])
            .read_to_string(&mut decoded)
            .expect("decode");
        assert_eq!(decoded, "world".repeat(70_000));
        assert!(Q.try_charge(TOTAL).is_some());
    }

    #[tokio::test]
    async fn small_stream_makes_progress_behind_blocked_bulk_head() {
        static Q: CompressionQueue = CompressionQueue::new(8192, 1024);
        let cfg = CompressionConfig {
            max_length: 8192,
            ..config()
        };
        let busy = Q.bytes.try_acquire_many(6144).expect("busy");
        let mut cx = Context::from_waker(Waker::noop());
        let large = Arc::new(AtomicUsize::new(0));
        let small = Arc::new(AtomicUsize::new(0));
        {
            let mut head = std::pin::pin!(Q.transform(
                held(&large, 4096),
                &Method::GET,
                GZIP,
                &cfg,
                None,
                None
            ));
            assert!(head.as_mut().poll(&mut cx).is_pending());
            assert_eq!(Q.bytes.available_permits(), 0);
            {
                let mut tail = std::pin::pin!(Q.transform(
                    held(&small, 1024),
                    &Method::GET,
                    GZIP,
                    &cfg,
                    None,
                    None
                ));
                assert!(tail.as_mut().poll(&mut cx).is_pending());
                assert_eq!(small.load(Ordering::Relaxed), 1);
                assert_eq!(large.load(Ordering::Relaxed), 0);
                assert_eq!(Q.small.available_permits(), 0);
                drop(busy);
                assert!(head.as_mut().poll(&mut cx).is_pending());
                assert_eq!(large.load(Ordering::Relaxed), 1);
            }
            assert_eq!(Q.small.available_permits(), 1024);
        }
        assert_eq!(Q.bytes.available_permits(), 7168);
    }

    #[tokio::test]
    async fn both_pools_support_the_original_limit_and_cancel_safely() {
        static Q: CompressionQueue = CompressionQueue::new(8192, 1024);
        let mut cx = Context::from_waker(Waker::noop());
        let busy = Q.small.try_acquire().expect("busy reserve");
        assert!(Q.try_charge(8192).is_none());
        assert_eq!(Q.bytes.available_permits(), 7168);
        {
            let mut head = std::pin::pin!(Q.wait_charge(8192));
            assert!(head.as_mut().poll(&mut cx).is_pending());
            assert_eq!(Q.bytes.available_permits(), 0);
        }
        assert_eq!(Q.bytes.available_permits(), 7168);
        assert_eq!(Q.small.available_permits(), 1023);
        drop(busy);
        let mut charge = Q.try_charge(8192).expect("full budget");
        assert_eq!(charge.num_permits(), 8192);
        assert!(Q.try_charge(1).is_none());
        charge.shrink(8000);
        assert_eq!(charge.num_permits(), 8000);
        assert_eq!(Q.small.available_permits(), 192);
        charge.shrink(4096);
        assert_eq!(Q.small.available_permits(), 1024);
        assert_eq!(Q.bytes.available_permits(), 3072);
        drop(charge);
        assert_eq!(Q.bytes.available_permits(), 7168);
    }

    #[tokio::test]
    async fn small_waiter_releases_losing_reservation_on_either_wakeup_or_drop() {
        static Q: CompressionQueue = CompressionQueue::new(8192, 1024);
        let mut cx = Context::from_waker(Waker::noop());
        for winner in 0..3 {
            let mut a = Q.bytes.try_acquire_many(7000).ok();
            let mut b = Q.small.try_acquire_many(1000).ok();
            {
                let mut pending = std::pin::pin!(Q.wait_charge(512));
                assert!(pending.as_mut().poll(&mut cx).is_pending());
                if winner == 1 {
                    drop(a.take());
                }
                if winner == 2 {
                    drop(b.take());
                }
                if winner != 0 {
                    assert!(pending.as_mut().poll(&mut cx).is_ready());
                }
            }
            drop((a, b));
            assert_eq!(Q.bytes.available_permits(), 7168);
            assert_eq!(Q.small.available_permits(), 1024);
        }
    }

    #[tokio::test]
    async fn cancelled_head_returns_partial_credit_and_unblocks_next_reader() {
        static Q: CompressionQueue = CompressionQueue::new(4096, 0);
        let cfg = config();
        let mut cx = Context::from_waker(Waker::noop());
        let first = Arc::new(AtomicUsize::new(0));
        let large = Arc::new(AtomicUsize::new(0));
        let small = Arc::new(AtomicUsize::new(0));
        {
            let mut active = std::pin::pin!(Q.transform(
                held(&first, 3072),
                &Method::GET,
                GZIP,
                &cfg,
                None,
                None
            ));
            assert!(active.as_mut().poll(&mut cx).is_pending());
            assert_eq!(first.load(Ordering::Relaxed), 1);
            assert_eq!(Q.bytes.available_permits(), 1024);
            let mut tail = std::pin::pin!(Q.transform(
                held(&small, 1024),
                &Method::GET,
                GZIP,
                &cfg,
                None,
                None
            ));
            {
                let mut head = std::pin::pin!(Q.transform(
                    held(&large, 2048),
                    &Method::GET,
                    GZIP,
                    &cfg,
                    None,
                    None
                ));
                assert!(head.as_mut().poll(&mut cx).is_pending());
                assert!(tail.as_mut().poll(&mut cx).is_pending());
                assert_eq!(large.load(Ordering::Relaxed), 0);
                assert_eq!(small.load(Ordering::Relaxed), 0);
            }
            assert_eq!(Arc::strong_count(&large), 1);
            assert!(tail.as_mut().poll(&mut cx).is_pending());
            assert_eq!(small.load(Ordering::Relaxed), 1);
            assert_eq!(Q.bytes.available_permits(), 0);
        }
        assert_eq!(Q.bytes.available_permits(), 4096);
        assert_eq!(Arc::strong_count(&first), 1);
    }

    #[tokio::test]
    async fn unknown_length_waits_before_filter_then_compresses_replacement() {
        static Q: CompressionQueue = CompressionQueue::new(4096, 0);
        let (cfg, sub, vars) = (config(), filter(), RequestVars::default());
        let busy = Q.bytes.try_acquire().expect("one byte");
        let polls = Arc::new(AtomicUsize::new(0));
        let resp = response(GateBody::from_body(Probe(
            polls.clone(),
            Some(Bytes::from("Hello".repeat(200))),
        )));
        let mut pending =
            std::pin::pin!(Q.transform(resp, &Method::GET, GZIP, &cfg, Some((&sub, &vars)), None));
        assert!(
            pending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(polls.load(Ordering::Relaxed), 0);
        drop(busy);
        let out = pending.await;
        assert_eq!(Q.bytes.available_permits(), 4096);
        assert_eq!(out.headers()[CONTENT_ENCODING], "gzip");
        let data = out.into_body().collect().await.expect("body").to_bytes();
        let mut text = String::new();
        flate2::read::GzDecoder::new(&data[..])
            .read_to_string(&mut text)
            .expect("decode");
        assert_eq!(text, "world".repeat(200));
    }

    #[tokio::test]
    async fn saturated_full_does_not_wait_or_skip_required_filter() {
        static Q: CompressionQueue = CompressionQueue::new(4096, 0);
        let (cfg, sub, vars) = (config(), filter(), RequestVars::default());
        let _busy = Q.bytes.try_acquire_many(4096).expect("full");
        for rules in [None, Some((&sub, &vars))] {
            let resp = response(GateBody::full(Bytes::from("Hello".repeat(200))));
            let mut pending =
                std::pin::pin!(Q.transform(resp, &Method::GET, GZIP, &cfg, rules, None));
            let out = pending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()));
            assert!(out.is_ready(), "full body must not queue");
            let Poll::Ready(out) = out else { return };
            assert_eq!(out.headers()[VARY], "Accept-Encoding");
            assert!(!out.headers().contains_key(CONTENT_ENCODING));
            let data = out.into_body().collect().await.expect("body").to_bytes();
            assert_eq!(
                data,
                if rules.is_some() { "world" } else { "Hello" }.repeat(200)
            );
        }
    }

    #[tokio::test]
    async fn understated_length_and_larger_filter_limit_never_grow_a_ticket() {
        static Q: CompressionQueue = CompressionQueue::new(4096, 0);
        let (mut cfg, sub, vars) = (config(), filter(), RequestVars::default());
        for rules in [None, Some((&sub, &vars))] {
            let data = Bytes::from(vec![b'x'; 1025]);
            let mut trailers = http::HeaderMap::new();
            trailers.insert("x-end", "yes".parse().expect("value"));
            let mut resp = response(GateBody::full(data.clone()).with_trailers(trailers));
            resp.headers_mut().insert(CONTENT_LENGTH, 1024usize.into());
            cfg.max_length = if rules.is_some() { 1024 } else { 4096 };
            let out = Q
                .transform(resp, &Method::GET, GZIP, &cfg, rules, None)
                .await;
            assert_eq!(Q.bytes.available_permits(), 4096);
            assert!(!out.headers().contains_key(CONTENT_ENCODING));
            let body = out.into_body().collect().await.expect("body");
            assert_eq!(body.trailers().expect("trailer")["x-end"], "yes");
            assert_eq!(body.to_bytes(), data);
        }
    }

    #[tokio::test]
    async fn timed_out_wait_drops_upstream_without_reading() {
        static Q: CompressionQueue = CompressionQueue::new(4096, 0);
        let busy = Q.bytes.try_acquire_many(3072).expect("busy");
        let polls = Arc::new(AtomicUsize::new(0));
        let out = Q
            .transform(
                held(&polls, 2048),
                &Method::GET,
                GZIP,
                &config(),
                None,
                Some(Duration::from_millis(1)),
            )
            .await;
        assert_eq!(out.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(polls.load(Ordering::Relaxed), 0);
        assert_eq!(Arc::strong_count(&polls), 1);
        assert_eq!(Q.bytes.available_permits(), 1024);
        drop(busy);
        assert_eq!(Q.bytes.available_permits(), 4096);
    }

    #[tokio::test]
    async fn inactive_filter_preserves_small_reservation_and_oversized_bypass() {
        static Q: CompressionQueue = CompressionQueue::new(4096, 0);
        let (cfg, mut sub, vars) = (config(), filter(), RequestVars::default());
        sub.types = vec!["application/json".into()];
        let polls = Arc::new(AtomicUsize::new(0));
        let mut pending = std::pin::pin!(Q.transform(
            held(&polls, 512),
            &Method::GET,
            GZIP,
            &cfg,
            Some((&sub, &vars)),
            None
        ));
        assert!(
            pending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(Q.bytes.available_permits(), 3584);
        let out = Q
            .transform(
                held(&polls, 4097),
                &Method::GET,
                GZIP,
                &cfg,
                Some((&sub, &vars)),
                None,
            )
            .await;
        assert_eq!(out.headers()[VARY], "Accept-Encoding");
        assert_eq!(polls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn forced_shutdown_drops_stalled_reader() {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let cfg = config();
        let polls = Arc::new(AtomicUsize::new(0));
        let mut pending = std::pin::pin!(transform_with_shutdown(
            held(&polls, 1024),
            &Method::GET,
            GZIP,
            &cfg,
            None,
            Duration::from_secs(30),
            rx
        ));
        assert!(
            pending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(polls.load(Ordering::Relaxed), 1);
        tx.send(true).expect("shutdown");
        assert_eq!(
            pending.await.status(),
            http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(Arc::strong_count(&polls), 1);
    }
}
