//! Bounded inference preflight, dispatch, and settlement.

use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body::Body;
use http_body_util::BodyExt as _;
use serde::Deserialize;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::timeout_at;

use crate::{
    BodyError, ConnectionInfo, GateBody, RequestBody, RequestMeta, ServerMetrics, UpstreamRuntime,
};

use super::kv::{KvHints, KvQuery, MAX_HINT_RESPONSE_BYTES};
use super::policy::{self, Limits};
use super::quota::{Ledger, Reservation};
use super::routing::{RoutingPool, RoutingRequest};
use super::scheduler::{Permit, Scheduler};
use super::stream::{self, StreamContext};
use super::{InferenceConfig, InferenceRoute, Outcome, Service, Tenant, Usage};
use crate::proxy::SendProgress;

const BUFFER_UNIT_BYTES: usize = 1024;
const BUFFER_UNITS: usize = 32 * 1024;
const MAX_CONTROL_RESPONSE_BYTES: usize = 4096;
const MAX_CANCEL_IN_FLIGHT: usize = 32;
const RESERVATION_GRACE: Duration = Duration::from_secs(60);
const REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
const KV_TENANT: HeaderName = HeaderName::from_static("x-gateaegis-kv-tenant");
const KV_REVISION: HeaderName = HeaderName::from_static("x-gateaegis-kv-revision");

pub(crate) struct Gateway {
    ledger: Arc<Ledger>,
    scheduler: Scheduler,
    storage: Arc<Semaphore>,
    cancel: Arc<Semaphore>,
    request_prefix: Option<u128>,
    queue_count: AtomicU64,
    queue_usec: AtomicU64,
    cancel_attempts: AtomicU64,
    cancel_ack: AtomicU64,
    cancel_failed: AtomicU64,
    cancel_unconfirmed: AtomicU64,
}

impl fmt::Debug for Gateway {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Gateway")
            .field("running", &self.scheduler.running())
            .field("waiting", &self.scheduler.waiting())
            .finish_non_exhaustive()
    }
}

impl Gateway {
    pub(crate) fn new(config: &InferenceConfig) -> Self {
        let mut random = [0; 16];
        let request_prefix = gateaegis_tls::fill_os_random(&mut random)
            .ok()
            .map(|()| u128::from_be_bytes(random));
        Self {
            ledger: Arc::new(if config.quota_service.is_some() {
                Ledger::with_remote()
            } else {
                Ledger::new(config.ledger_path.clone())
            }),
            scheduler: Scheduler::new(config.max_in_flight, config.max_pending),
            storage: Arc::new(Semaphore::new(BUFFER_UNITS)),
            cancel: Arc::new(Semaphore::new(MAX_CANCEL_IN_FLIGHT)),
            request_prefix,
            queue_count: AtomicU64::new(0),
            queue_usec: AtomicU64::new(0),
            cancel_attempts: AtomicU64::new(0),
            cancel_ack: AtomicU64::new(0),
            cancel_failed: AtomicU64::new(0),
            cancel_unconfirmed: AtomicU64::new(0),
        }
    }

    pub(crate) fn render_metrics(&self, out: &mut String) {
        self.ledger.render_metrics(out);
        let running = self.scheduler.running();
        let waiting = self.scheduler.waiting();
        let storage =
            BUFFER_UNITS.saturating_sub(self.storage.available_permits()) * BUFFER_UNIT_BYTES;
        let _ = writeln!(out, "gateaegis_inference_active_admissions {running}");
        let _ = writeln!(out, "gateaegis_inference_pending_admissions {waiting}");
        let _ = writeln!(
            out,
            "gateaegis_inference_request_buffer_reserved_bytes {storage}"
        );
        let count = self.queue_count.load(Ordering::Relaxed);
        let usec = self.queue_usec.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "# TYPE gateaegis_inference_queue_duration_seconds summary"
        );
        let _ = writeln!(
            out,
            "gateaegis_inference_queue_duration_seconds_count {count}"
        );
        let _ = writeln!(
            out,
            "gateaegis_inference_queue_duration_seconds_sum {}.{:06}",
            usec / 1_000_000,
            usec % 1_000_000
        );
        for (name, counter) in [
            ("attempt", &self.cancel_attempts),
            ("acknowledged", &self.cancel_ack),
            ("failed", &self.cancel_failed),
            ("unconfirmed", &self.cancel_unconfirmed),
        ] {
            let _ = writeln!(
                out,
                "gateaegis_inference_cancellation_total{{result=\"{name}\"}} {}",
                counter.load(Ordering::Relaxed)
            );
        }
    }

    async fn acquire(
        &self,
        tenant: &str,
        wait: Duration,
        first_deadline: Instant,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<Permit, Failure> {
        if let Some(permit) = self.scheduler.try_acquire(tenant) {
            return Ok(permit);
        }
        if wait.is_zero() {
            return Err(Failure::busy());
        }
        let queued = QueueTiming {
            gateway: self,
            start: Instant::now(),
        };
        let deadline = (queued.start + wait).min(first_deadline);
        until(
            deadline,
            shutdown,
            self.scheduler.acquire(tenant, deadline.into()),
            Failure::busy(),
        )
        .await?
        .map_err(|_| Failure::busy())
    }
}

struct QueueTiming<'a> {
    gateway: &'a Gateway,
    start: Instant,
}

impl Drop for QueueTiming<'_> {
    fn drop(&mut self) {
        self.gateway.queue_count.fetch_add(1, Ordering::Relaxed);
        self.gateway.queue_usec.fetch_add(
            u64::try_from(self.start.elapsed().as_micros()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }
}

struct Failure {
    code: StatusCode,
    outcome: Outcome,
    security_reason: Option<&'static str>,
}

impl Failure {
    const fn reject(code: StatusCode) -> Self {
        Self {
            code,
            outcome: Outcome::Rejected,
            security_reason: None,
        }
    }
    const fn upstream(code: StatusCode) -> Self {
        Self {
            code,
            outcome: Outcome::UpstreamError,
            security_reason: None,
        }
    }
    const fn timeout(code: StatusCode) -> Self {
        Self {
            code,
            outcome: Outcome::Timeout,
            security_reason: None,
        }
    }

    fn engine(code: StatusCode) -> Self {
        match code {
            StatusCode::REQUEST_TIMEOUT | StatusCode::GATEWAY_TIMEOUT => Self::timeout(code),
            _ => Self::upstream(code),
        }
    }
    const fn busy() -> Self {
        Self::reject(StatusCode::SERVICE_UNAVAILABLE)
    }
    const fn shutdown() -> Self {
        Self {
            code: StatusCode::SERVICE_UNAVAILABLE,
            outcome: Outcome::Cancelled,
            security_reason: None,
        }
    }

    const fn policy_rejection(code: StatusCode, reason: &'static str) -> Self {
        Self {
            security_reason: Some(reason),
            ..Self::reject(code)
        }
    }

    const fn request_policy(code: StatusCode) -> Self {
        let reason = if matches!(code, StatusCode::FORBIDDEN) {
            "inference_model_denied"
        } else {
            "inference_request_policy"
        };
        Self::policy_rejection(code, reason)
    }

    fn response(self) -> Response<GateBody> {
        let message = match self.code {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => "inference access denied",
            StatusCode::PAYLOAD_TOO_LARGE => "inference request exceeds a limit",
            StatusCode::UNSUPPORTED_MEDIA_TYPE => "inference requires an unencoded JSON request",
            StatusCode::TOO_MANY_REQUESTS => "inference rate limit exceeded",
            StatusCode::SERVICE_UNAVAILABLE => "inference service unavailable",
            StatusCode::GATEWAY_TIMEOUT | StatusCode::REQUEST_TIMEOUT => {
                "inference request timed out"
            }
            StatusCode::BAD_REQUEST if self.outcome == Outcome::Rejected => {
                "invalid inference request"
            }
            _ => "inference upstream request failed",
        };
        let body = format!(r#"{{"error":{{"message":"{message}"}}}}"#);
        let mut response = Response::new(GateBody::full(body));
        *response.status_mut() = self.code;
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if matches!(
            self.code,
            StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
        ) {
            headers.insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }
        response
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run(
    config: &InferenceConfig,
    profile: &InferenceRoute,
    upstreams: &HashMap<String, Arc<UpstreamRuntime>>,
    upstream: &Arc<UpstreamRuntime>,
    conn: &ConnectionInfo,
    meta: &RequestMeta,
    mut request: Request<RequestBody>,
    metrics: &Arc<ServerMetrics>,
    mut shutdown: watch::Receiver<bool>,
    routing: Option<&Arc<RoutingPool>>,
    security: crate::security_log::SecurityContext<'_>,
) -> Response<GateBody> {
    let Some(gateway) = metrics.inference_gateway.as_ref() else {
        return Failure::busy().response();
    };
    if profile.routing.as_ref() != routing.map(|pool| pool.config())
        || (routing.is_some() && upstream.custom_lb.is_some())
    {
        return Failure::busy().response();
    }
    let started = meta.started_at;
    let total_deadline = started + Duration::from_millis(profile.total_timeout_ms);
    let first_deadline =
        (started + Duration::from_millis(profile.first_output_timeout_ms)).min(total_deadline);
    let Some(prefix) = gateway.request_prefix else {
        return Failure::busy().response();
    };
    let request_id = format!("{prefix:032x}-{:x}", meta.request_id);
    let Ok(request_id) = HeaderValue::from_str(&request_id) else {
        return Failure::busy().response();
    };
    let mut completion = Completion {
        metrics: Arc::clone(metrics),
        gateway: Arc::clone(gateway),
        dispatch: SendProgress::track(request.extensions_mut()),
        received_headers: false,
        running: None,
        reservation: None,
        routing: None,
        cancel: profile
            .cancel
            .as_ref()
            .and_then(|service| ControlCall::new(service, upstreams, conn, meta, &request_id)),
        started,
        finished: false,
    };
    let preflight = Preflight {
        config,
        profile,
        routing,
        upstreams,
        conn,
        meta,
        first_deadline,
        request_id,
    };
    match preflight
        .execute(request, upstream, &mut shutdown, &mut completion)
        .await
    {
        Ok((response, _)) if response.extensions().get::<crate::DecisionTag>().is_some() => {
            completion.finish(Outcome::Rejected, None);
            response
        }
        Ok((response, streaming)) => stream::observe(
            response,
            StreamContext {
                api: profile.api,
                streaming,
                started,
                first_deadline,
                total_deadline,
                progress_timeout: Duration::from_millis(profile.progress_timeout_ms),
                metrics: Arc::clone(metrics),
                finish: Box::new(move |outcome, usage| completion.finish(outcome, usage)),
            },
        ),
        Err(failure) => {
            completion.finish(failure.outcome, None);
            if let Some(reason) = failure.security_reason {
                let route = meta.matched_route_id.as_deref();
                if failure.code == StatusCode::TOO_MANY_REQUESTS {
                    security.http_limit(reason, route, failure.code);
                } else {
                    security.http(reason, route, failure.code);
                }
            }
            let mut response = failure.response();
            if !completion.received_headers {
                response
                    .extensions_mut()
                    .insert(crate::cache::DoNotCacheResponse);
            }
            response
        }
    }
}

struct Preflight<'a> {
    config: &'a InferenceConfig,
    profile: &'a InferenceRoute,
    routing: Option<&'a Arc<RoutingPool>>,
    upstreams: &'a HashMap<String, Arc<UpstreamRuntime>>,
    conn: &'a ConnectionInfo,
    meta: &'a RequestMeta,
    first_deadline: Instant,
    request_id: HeaderValue,
}

impl Preflight<'_> {
    async fn execute(
        &self,
        request: Request<RequestBody>,
        upstream: &Arc<UpstreamRuntime>,
        shutdown: &mut watch::Receiver<bool>,
        completion: &mut Completion,
    ) -> Result<(Response<GateBody>, bool), Failure> {
        if request.method() != Method::POST || request.uri().query().is_some() {
            return Err(Failure::request_policy(StatusCode::BAD_REQUEST));
        }
        let (tenant_id, tenant) = tenant(self.config, self.profile, request.headers())?;
        let (mut parts, bytes) = self
            .buffer_request(request, tenant_id, shutdown, completion)
            .await?;
        let tokenizer = self.profile.tokenizer.as_ref();
        let checked = policy::check(
            &bytes,
            &Limits {
                api: self.profile.api,
                allowed_models: &tenant.models,
                max_input_tokens: tokenizer.map_or(self.profile.max_input_tokens, |_| u64::MAX),
                max_output_tokens: self.profile.max_output_tokens,
                max_choices: self.profile.max_choices,
            },
            None,
        )
        .map_err(Failure::request_policy)?;
        if (!self.profile.models.is_empty() && !self.profile.models.contains(&checked.model))
            || self
                .profile
                .routing
                .as_ref()
                .is_some_and(|routing| routing.model != checked.model)
        {
            return Err(Failure::request_policy(StatusCode::FORBIDDEN));
        }
        let (input_tokens, hints) = self
            .token_count(
                &bytes,
                checked.input_tokens,
                tenant_id,
                shutdown,
                &completion.metrics,
            )
            .await?;
        if input_tokens > self.profile.max_input_tokens {
            return Err(Failure::request_policy(StatusCode::PAYLOAD_TOO_LARGE));
        }
        let usage = Usage {
            input_tokens,
            output_tokens: checked.output_tokens,
        };
        completion.reservation = Some(
            self.reserve(tenant_id, tenant, usage, shutdown, completion)
                .await?,
        );

        parts.headers = engine_headers(
            &parts.headers,
            bytes.len(),
            self.request_id.clone(),
            checked.streaming,
        )?;
        if let Some(pool) = self.routing {
            let request =
                RoutingRequest::for_inference(pool, input_tokens, checked.output_tokens, hints);
            completion.routing = Some(request.clone());
            parts.extensions.insert(request);
        }
        let request = Request::from_parts(
            parts,
            RequestBody::from_bytes(bytes, self.profile.max_body_bytes),
        );
        let proxy = upstream.proxy_request_or_fail(
            self.conn,
            self.meta,
            request,
            &completion.metrics,
            shutdown.clone(),
        );
        let mut response = until(
            self.first_deadline,
            shutdown,
            proxy,
            Failure::timeout(StatusCode::GATEWAY_TIMEOUT),
        )
        .await?
        .map_err(|(code, _)| Failure::engine(code))?;
        if response.extensions().get::<crate::DecisionTag>().is_some() {
            return Ok((response, false));
        }
        completion.received_headers = true;
        if !response.status().is_success() {
            return Err(Failure::engine(response.status()));
        }
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response.headers_mut().remove(header::SET_COOKIE);
        response
            .headers_mut()
            .insert(REQUEST_ID, self.request_id.clone());
        Ok((response, checked.streaming))
    }

    async fn buffer_request(
        &self,
        request: Request<RequestBody>,
        tenant_id: &str,
        shutdown: &mut watch::Receiver<bool>,
        completion: &mut Completion,
    ) -> Result<(http::request::Parts, Bytes), Failure> {
        policy::check_headers(request.headers()).map_err(Failure::request_policy)?;
        let declared = declared_length(request.headers())
            .map_err(|failure| Failure::request_policy(failure.code))?;
        let body_limit = declared.unwrap_or(self.profile.max_body_bytes);
        if body_limit > self.profile.max_body_bytes {
            return Err(Failure::request_policy(StatusCode::PAYLOAD_TOO_LARGE));
        }
        if body_limit == 0 {
            return Err(Failure::request_policy(StatusCode::BAD_REQUEST));
        }
        let gateway = &completion.gateway;
        completion.running = Some(
            gateway
                .acquire(
                    tenant_id,
                    Duration::from_millis(self.profile.queue_timeout_ms),
                    self.first_deadline,
                    shutdown,
                )
                .await?,
        );

        let units =
            u32::try_from(body_limit.div_ceil(BUFFER_UNIT_BYTES)).map_err(|_| Failure::busy())?;
        let buffer_permit = gateway
            .storage
            .clone()
            .try_acquire_many_owned(units)
            .map_err(|_| Failure::busy())?;
        let (parts, mut body) = request.into_parts();
        let bytes = until(
            self.first_deadline,
            shutdown,
            collect_body(&mut body, body_limit),
            Failure::timeout(StatusCode::REQUEST_TIMEOUT),
        )
        .await?
        .map_err(|failure| {
            if failure.outcome == Outcome::Rejected {
                Failure::request_policy(failure.code)
            } else {
                failure
            }
        })?;
        if declared.is_some_and(|declared| declared != bytes.len()) {
            return Err(Failure::request_policy(StatusCode::BAD_REQUEST));
        }
        // The shared allocation carries its permit through tokenizer and engine request bodies.
        let bytes = Bytes::from_owner(RequestBuffer {
            bytes,
            _permit: buffer_permit,
        });
        Ok((parts, bytes))
    }

    async fn reserve(
        &self,
        tenant_id: &str,
        tenant: &Tenant,
        usage: Usage,
        shutdown: &mut watch::Receiver<bool>,
        completion: &Completion,
    ) -> Result<Reservation, Failure> {
        let gateway = &completion.gateway;
        let ttl = Duration::from_millis(self.profile.total_timeout_ms) + RESERVATION_GRACE;
        let reserve = async {
            if let Some(service) = &self.config.quota_service {
                let call = ControlCall::new(
                    service,
                    self.upstreams,
                    self.conn,
                    self.meta,
                    &self.request_id,
                )
                .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
                gateway
                    .ledger
                    .reserve_remote(
                        call,
                        Arc::clone(&completion.metrics),
                        tenant_id,
                        &tenant.budget,
                        usage,
                        ttl,
                    )
                    .await
            } else {
                gateway
                    .ledger
                    .reserve(tenant_id, &tenant.budget, usage, ttl)
                    .await
            }
        };
        until(
            self.first_deadline,
            shutdown,
            reserve,
            Failure::timeout(StatusCode::GATEWAY_TIMEOUT),
        )
        .await?
        .map_err(|code| Failure::policy_rejection(code, "inference_quota_denied"))
    }

    async fn token_count(
        &self,
        bytes: &Bytes,
        estimated_count: u64,
        tenant: &str,
        shutdown: &watch::Receiver<bool>,
        metrics: &ServerMetrics,
    ) -> Result<(u64, KvHints), Failure> {
        let Some(service) = &self.profile.tokenizer else {
            return Ok((estimated_count, KvHints::default()));
        };
        let Some(call) = ControlCall::new(
            service,
            self.upstreams,
            self.conn,
            self.meta,
            &self.request_id,
        ) else {
            return Err(Failure::upstream(StatusCode::BAD_GATEWAY));
        };
        let locality = self.routing.and_then(|pool| {
            let estimated = pool.config().estimated_time.as_ref()?;
            let query = KvQuery {
                tenant,
                revision: estimated.kv_revision.as_deref()?,
                block_tokens: estimated.kv_block_tokens,
                max_age: Duration::from_millis(estimated.kv_max_age_ms),
            };
            Some((query, pool))
        });
        let limit = if locality.is_some() {
            MAX_HINT_RESPONSE_BYTES
        } else {
            MAX_CONTROL_RESPONSE_BYTES
        };
        let started_at = Instant::now();
        let deadline = (started_at + call.timeout).min(self.first_deadline);
        let exchange = async {
            let mut response = call
                .send(
                    bytes.clone(),
                    metrics,
                    shutdown.clone(),
                    locality.map(|(query, _)| query),
                )
                .await?;
            if !response.status().is_success() || policy::check_headers(response.headers()).is_err()
            {
                return Err(Failure::upstream(StatusCode::BAD_GATEWAY));
            }
            let body = collect_body(response.body_mut(), limit)
                .await
                .map_err(|_| Failure::upstream(StatusCode::BAD_GATEWAY))?;
            let (input_tokens, hints) = match locality {
                Some((query, pool)) => {
                    query.parse_reply(&body, call.request_id(), started_at, |endpoint| {
                        pool.endpoints().any(|candidate| candidate == endpoint)
                    })
                }
                None => serde_json::from_slice(&body)
                    .map(|count: TokenCount| (count.input_tokens, KvHints::default())),
            }
            .map_err(|_| Failure::upstream(StatusCode::BAD_GATEWAY))?;
            if input_tokens == 0 {
                return Err(Failure::upstream(StatusCode::BAD_GATEWAY));
            }
            Ok((input_tokens, hints))
        };
        until(
            deadline,
            &mut shutdown.clone(),
            exchange,
            Failure::timeout(StatusCode::GATEWAY_TIMEOUT),
        )
        .await?
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenCount {
    input_tokens: u64,
}

struct RequestBuffer {
    bytes: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for RequestBuffer {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

fn tenant<'a>(
    config: &'a InferenceConfig,
    profile: &InferenceRoute,
    headers: &HeaderMap,
) -> Result<(&'a str, &'a Tenant), Failure> {
    let denied = || Failure::policy_rejection(StatusCode::FORBIDDEN, "inference_tenant_denied");
    let tenant = if let Some(fixed) = &profile.fixed_tenant {
        fixed.as_str()
    } else {
        let header = profile.tenant_header.as_ref().ok_or_else(denied)?;
        let mut values = headers.get_all(header).iter();
        let value = values
            .next()
            .and_then(|value| value.to_str().ok())
            .ok_or_else(denied)?;
        if values.next().is_some() {
            return Err(denied());
        }
        value
    };
    let (id, tenant) = config.tenants.get_key_value(tenant).ok_or_else(denied)?;
    Ok((id, tenant))
}

fn declared_length(headers: &HeaderMap) -> Result<Option<usize>, Failure> {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let malformed = || Failure::reject(StatusCode::BAD_REQUEST);
    if values.next().is_some()
        || value.as_bytes().is_empty()
        || !value.as_bytes().iter().all(u8::is_ascii_digit)
    {
        return Err(malformed());
    }
    let value = value.to_str().map_err(|_| malformed())?;
    let bytes = value
        .parse()
        .map_err(|_| Failure::reject(StatusCode::PAYLOAD_TOO_LARGE))?;
    Ok(Some(bytes))
}

async fn collect_body<B>(body: &mut B, limit: usize) -> Result<Vec<u8>, Failure>
where
    B: Body<Data = Bytes, Error = BodyError> + Unpin,
{
    let mut bytes = Vec::with_capacity(limit);
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| match error {
            BodyError::BodyTooLarge { .. } => Failure::reject(StatusCode::PAYLOAD_TOO_LARGE),
            BodyError::Timeout => Failure::timeout(StatusCode::REQUEST_TIMEOUT),
            _ => Failure::reject(StatusCode::BAD_REQUEST),
        })?;
        let data = frame
            .into_data()
            .map_err(|_| Failure::reject(StatusCode::BAD_REQUEST))?;
        if data.len() > limit - bytes.len() {
            return Err(Failure::reject(StatusCode::PAYLOAD_TOO_LARGE));
        }
        bytes.extend_from_slice(&data);
    }
    Ok(bytes)
}

fn engine_headers(
    original: &HeaderMap,
    len: usize,
    request_id: HeaderValue,
    streaming: bool,
) -> Result<HeaderMap, Failure> {
    let mut headers = HeaderMap::new();
    for name in ["traceparent", "tracestate"] {
        if let Some(value) = original.get(name) {
            headers.insert(HeaderName::from_static(name), value.clone());
        }
    }
    set_envelope(&mut headers, len, request_id, streaming)?;
    Ok(headers)
}

fn set_envelope(
    headers: &mut HeaderMap,
    len: usize,
    request_id: HeaderValue,
    streaming: bool,
) -> Result<(), Failure> {
    let length = HeaderValue::from_str(&len.to_string()).map_err(|_| Failure::busy())?;
    headers.insert(header::CONTENT_LENGTH, length);
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    headers.insert(
        header::ACCEPT,
        HeaderValue::from_static(if streaming {
            "text/event-stream"
        } else {
            "application/json"
        }),
    );
    headers.insert(REQUEST_ID, request_id);
    Ok(())
}

async fn until<T>(
    deadline: Instant,
    shutdown: &mut watch::Receiver<bool>,
    work: impl Future<Output = T>,
    expired: Failure,
) -> Result<T, Failure> {
    if Instant::now() >= deadline {
        return Err(expired);
    }
    tokio::select! {
        biased;
        _ = shutdown.wait_for(|stopping| *stopping) => Err(Failure::shutdown()),
        outcome = timeout_at(deadline.into(), work) => match outcome {
            Ok(value) if Instant::now() < deadline => Ok(value),
            Ok(_) | Err(_) => Err(expired),
        },
    }
}

#[derive(Clone)]
pub(crate) struct ControlCall {
    upstream: Arc<UpstreamRuntime>,
    conn: ConnectionInfo,
    meta: RequestMeta,
    request_id: HeaderValue,
    timeout: Duration,
}

impl ControlCall {
    pub(crate) fn request_id(&self) -> &str {
        self.request_id.to_str().unwrap_or_default()
    }

    pub(crate) async fn send_json(
        &self,
        bytes: Bytes,
        metrics: &ServerMetrics,
    ) -> Result<(StatusCode, Vec<u8>), StatusCode> {
        const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
        let (_running, shutdown) = watch::channel(false);
        tokio::time::timeout(self.timeout, async {
            let mut response = self
                .send(bytes, metrics, shutdown, None)
                .await
                .map_err(|_| UNAVAILABLE)?;
            let status = response.status();
            if !status.is_success() {
                return Ok((status, Vec::new()));
            }
            policy::check_headers(response.headers()).map_err(|_| UNAVAILABLE)?;
            let body = collect_body(response.body_mut(), MAX_CONTROL_RESPONSE_BYTES)
                .await
                .map_err(|_| UNAVAILABLE)?;
            Ok((status, body))
        })
        .await
        .map_err(|_| UNAVAILABLE)?
    }

    fn new(
        service: &Service,
        upstreams: &HashMap<String, Arc<UpstreamRuntime>>,
        conn: &ConnectionInfo,
        meta: &RequestMeta,
        request_id: &HeaderValue,
    ) -> Option<Self> {
        let upstream = upstreams.get(&service.upstream)?.clone();
        let conn = ConnectionInfo {
            listener_id: conn.listener_id.clone(),
            local_addr: conn.local_addr,
            peer_addr: conn.local_addr,
            tls: None,
        };
        let meta = RequestMeta {
            request_id: meta.request_id,
            host: String::new(),
            normalized_path: service.path.clone(),
            forwarded_path: service.path.clone(),
            matched_route_id: None,
            from_trusted_proxy: false,
            started_at: Instant::now(),
        };
        Some(Self {
            upstream,
            conn,
            meta,
            request_id: request_id.clone(),
            timeout: Duration::from_millis(service.timeout_ms),
        })
    }

    async fn send(
        &self,
        bytes: Bytes,
        metrics: &ServerMetrics,
        shutdown: watch::Receiver<bool>,
        query: Option<KvQuery<'_>>,
    ) -> Result<Response<GateBody>, Failure> {
        let len = bytes.len();
        let mut request = Request::new(RequestBody::from_bytes(bytes, len));
        *request.method_mut() = Method::POST;
        *request.uri_mut() = self
            .meta
            .forwarded_path
            .parse()
            .map_err(|_| Failure::upstream(StatusCode::BAD_GATEWAY))?;
        set_envelope(request.headers_mut(), len, self.request_id.clone(), false)?;
        if let Some(query) = query {
            let mut tenant = HeaderValue::from_str(query.tenant)
                .map_err(|_| Failure::upstream(StatusCode::BAD_GATEWAY))?;
            let revision = HeaderValue::from_str(query.revision)
                .map_err(|_| Failure::upstream(StatusCode::BAD_GATEWAY))?;
            tenant.set_sensitive(true);
            request.headers_mut().insert(KV_TENANT, tenant);
            request.headers_mut().insert(KV_REVISION, revision);
        }
        self.upstream
            .proxy_http_subrequest(&self.conn, &self.meta, request, metrics, shutdown)
            .await
            .map_err(|_| Failure::upstream(StatusCode::BAD_GATEWAY))
    }
}

struct Completion {
    metrics: Arc<ServerMetrics>,
    gateway: Arc<Gateway>,
    dispatch: SendProgress,
    received_headers: bool,
    running: Option<Permit>,
    reservation: Option<Reservation>,
    routing: Option<RoutingRequest>,
    cancel: Option<ControlCall>,
    started: Instant,
    finished: bool,
}

impl Completion {
    fn finish(&mut self, outcome: Outcome, usage: Option<Usage>) {
        if self.finished {
            return;
        }
        self.finished = true;
        let sent = self.dispatch.started();
        self.metrics
            .inference
            .record_outcome(outcome, self.started.elapsed(), usage.as_ref());
        if let Some(mut reservation) = self.reservation.take() {
            if sent {
                reservation.mark_dispatched();
            }
            reservation.finish(usage);
        }
        if sent && matches!(outcome, Outcome::Cancelled | Outcome::Timeout) {
            self.cancel();
        }
        drop(self.routing.take());
        drop(self.running.take());
    }

    fn cancel(&mut self) {
        let gateway = &self.gateway;
        let Ok(permit) = gateway.cancel.clone().try_acquire_owned() else {
            gateway.cancel_unconfirmed.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let (Some(call), Ok(runtime)) = (self.cancel.take(), tokio::runtime::Handle::try_current())
        else {
            gateway.cancel_unconfirmed.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let gateway = gateway.clone();
        let metrics = self.metrics.clone();
        gateway.cancel_attempts.fetch_add(1, Ordering::Relaxed);
        runtime.spawn(async move {
            let _permit = permit;
            let (_in_progress, shutdown) = watch::channel(false);
            let payload =
                serde_json::json!({ "request_id": call.request_id.to_str().unwrap_or_default() });
            let call_result = tokio::time::timeout(
                call.timeout,
                call.send(Bytes::from(payload.to_string()), &metrics, shutdown, None),
            )
            .await;
            let acknowledged =
                matches!(call_result, Ok(Ok(response)) if response.status().is_success());
            if acknowledged {
                gateway.cancel_ack.fetch_add(1, Ordering::Relaxed);
            } else {
                gateway.cancel_failed.fetch_add(1, Ordering::Relaxed);
                gateway.cancel_unconfirmed.fetch_add(1, Ordering::Relaxed);
            }
        });
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        self.finish(Outcome::Cancelled, None);
    }
}
