use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;

use http::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::adaptive::AdaptiveMode;
use crate::auth::is_reserved_auth_output_header;
use crate::config::{Config, RouteAction, RouteConfig, UpstreamConfig};
use crate::lb::LbPolicyKind;

use super::policy::MAX_JSON_BYTES;
use super::{Api, Budget};

const MAX_TENANTS: usize = 1024;
const MAX_SLOTS: usize = 4096;
const MAX_ROUTE_TOKENS: u64 = 8 * 1024 * 1024;
const MAX_TIMEOUT_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_ROUTING_WORKERS: usize = 1024;
pub(crate) const MAX_WORKERS_PER_POOL: usize = 32;

/// Opt-in inference admission settings and tenant entitlements.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceConfig {
    /// Maximum active requests across all protected inference routes.
    #[serde(default = "default_max_in_flight")]
    pub max_in_flight: usize,
    /// Maximum queued requests across all protected inference routes.
    #[serde(default = "default_max_pending")]
    pub max_pending: usize,
    /// Absolute path to an optional shared-host quota ledger in a private directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_path: Option<PathBuf>,
    /// Trusted HTTP service that coordinates quota reservations across hosts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_service: Option<Service>,
    /// Profiles keyed by explicit declarative route ID.
    pub routes: BTreeMap<String, InferenceRoute>,
    /// Tenant policies keyed by authenticated identity.
    pub tenants: BTreeMap<String, Tenant>,
}

/// Inference admission limits and deadlines for one exact POST route.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceRoute {
    /// Wire API whose body and response semantics the route validates.
    pub api: Api,
    /// A dedicated identity header written by this route's JWT or auth subrequest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_header: Option<String>,
    /// Use this tenant after the route authenticates the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_tenant: Option<String>,
    /// Optional exact model allowlist intersected with the authenticated tenant's models.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<String>,
    /// Optional vLLM-aware routing for this route's static upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing: Option<Routing>,
    /// Maximum number of inbound JSON bytes.
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    /// Maximum input tokens reserved per request.
    #[serde(default = "default_max_input_tokens")]
    pub max_input_tokens: u64,
    /// Maximum output tokens reserved across all choices per request.
    #[serde(default = "default_max_output_tokens")]
    pub max_output_tokens: u64,
    /// Maximum number of requested generation choices.
    #[serde(default = "default_max_choices")]
    pub max_choices: u32,
    /// Maximum time waiting for admission, in milliseconds. Zero disables waiting.
    #[serde(default = "default_queue_timeout_ms")]
    pub queue_timeout_ms: u64,
    /// Maximum time from request arrival to initial output, in milliseconds.
    #[serde(default = "default_output_timeout_ms")]
    pub first_output_timeout_ms: u64,
    /// Maximum interval between output progress events, in milliseconds.
    #[serde(default = "default_output_timeout_ms")]
    pub progress_timeout_ms: u64,
    /// Maximum request lifetime from arrival, in milliseconds.
    #[serde(default = "default_total_timeout_ms")]
    pub total_timeout_ms: u64,
    /// Trusted service that tokenizes the exact request using the engine's configured template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokenizer: Option<Service>,
    /// Trusted service that accepts cancellation notifications for dispatched requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel: Option<Service>,
}

/// vLLM routing for a static pool serving one exact deployment.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Routing {
    /// Exact model identifier used for authorization and vLLM metric validation.
    pub model: String,
    /// Whether to observe recommendations or apply them to dispatch.
    #[serde(default)]
    pub mode: RoutingMode,
    /// Interval between worker scrapes in milliseconds.
    #[serde(default = "default_poll_interval_ms")]
    pub poll_interval_ms: u64,
    /// Maximum observation age in milliseconds.
    #[serde(default = "default_stale_after_ms")]
    pub stale_after_ms: u64,
    /// Deadline for a complete worker scrape in milliseconds.
    #[serde(default = "default_scrape_timeout_ms")]
    pub scrape_timeout_ms: u64,
    /// Fixed origin-form path to the worker's Prometheus metrics.
    #[serde(default = "default_metrics_path")]
    pub metrics_path: String,
    /// Optional request-specific completion-time estimates and trusted KV reuse hints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_time: Option<EstimatedTime>,
}

/// Completion-time estimation for a pool of workers with the same scheduling capacity.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EstimatedTime {
    /// Initial and fallback prefill cost in microseconds per input token.
    pub prefill_us_per_token: u32,
    /// Initial and fallback decode cost in microseconds per output token.
    pub decode_us_per_token: u32,
    /// Effective concurrent service slots per worker.
    pub parallelism: u32,
    /// Exact deployment revision accepted from the configured trusted tokenizer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_revision: Option<String>,
    /// Size in tokens of a reusable KV block.
    #[serde(default = "default_kv_block_tokens")]
    pub kv_block_tokens: u32,
    /// Maximum age of a tokenizer reuse hint in milliseconds, including the tokenizer call.
    #[serde(default = "default_kv_max_age_ms")]
    pub kv_max_age_ms: u64,
}

/// How the gateway uses vLLM routing recommendations.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    /// Compare the recommendation with P2C and dispatch the P2C selection.
    #[default]
    Observe,
    /// Apply a recommendation when the eligible workers have fresh metrics.
    Enforce,
}

/// Fixed upstream target for an internal inference control request.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    /// Named HTTP upstream for this internal call.
    pub upstream: String,
    /// Fixed origin-form path on the service.
    pub path: String,
    /// Maximum duration of the internal call, in milliseconds.
    #[serde(default = "default_service_timeout_ms")]
    pub timeout_ms: u64,
}

/// Model authorization and admission budget for a tenant.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Tenant {
    /// Exact model identifiers as configured on the inference engine.
    pub models: Vec<String>,
    /// Request, token, concurrency and monetary limits.
    pub budget: Budget,
}

const fn default_max_in_flight() -> usize {
    256
}
const fn default_max_pending() -> usize {
    128
}
const fn default_max_body_bytes() -> usize {
    MAX_JSON_BYTES
}
const fn default_max_input_tokens() -> u64 {
    8192
}
const fn default_max_output_tokens() -> u64 {
    2048
}
const fn default_max_choices() -> u32 {
    1
}
const fn default_queue_timeout_ms() -> u64 {
    100
}
const fn default_output_timeout_ms() -> u64 {
    30_000
}
const fn default_total_timeout_ms() -> u64 {
    180_000
}
const fn default_service_timeout_ms() -> u64 {
    1_000
}
const fn default_poll_interval_ms() -> u64 {
    1_000
}
const fn default_stale_after_ms() -> u64 {
    3_000
}
const fn default_scrape_timeout_ms() -> u64 {
    500
}
fn default_metrics_path() -> String {
    "/metrics".to_owned()
}
const fn default_kv_block_tokens() -> u32 {
    16
}
const fn default_kv_max_age_ms() -> u64 {
    1_000
}

impl InferenceConfig {
    pub(crate) fn validate(&self, config: &Config) -> Result<(), Error> {
        let context = "server.inference";
        if !(1..=MAX_SLOTS).contains(&self.max_in_flight) || self.max_pending > MAX_SLOTS {
            return Err(invalid(context, "invalid max_in_flight or max_pending"));
        }
        if self.routes.is_empty()
            || self.routes.len() > MAX_SLOTS
            || self.tenants.is_empty()
            || self.tenants.len() > MAX_TENANTS
        {
            return Err(invalid(
                context,
                "between 1 and 4096 routes and between 1 and 1024 tenants are required",
            ));
        }
        if self
            .ledger_path
            .as_ref()
            .is_some_and(|path| !path.is_absolute() || path.file_name().is_none())
        {
            return Err(invalid(
                context,
                "ledger_path must be an absolute file path",
            ));
        }
        if self.ledger_path.is_some() && self.quota_service.is_some() {
            return Err(invalid(
                context,
                "configure only one of ledger_path and quota_service",
            ));
        }
        for (id, tenant) in &self.tenants {
            tenant.validate(id)?;
        }
        let mut routing_pools = BTreeMap::new();
        let mut routing_workers = 0;
        for (id, profile) in &self.routes {
            let context = format!("server.inference.routes.{id}");
            if !identifier(id, 128, false) {
                return Err(invalid(
                    "server.inference.routes",
                    "invalid route identifier",
                ));
            }
            let route = config
                .routes
                .iter()
                .find(|route| route.id.as_deref() == Some(id))
                .ok_or_else(|| invalid(&context, "profile must reference an explicit route ID"))?;
            if crate::continuity::rule(&config.server.continuity, id, &http::Method::POST).is_some()
            {
                return Err(invalid(
                    &context,
                    "POST continuity rules are incompatible with inference routes",
                ));
            }
            let engine = validate_route(&context, route, config)?;
            self.validate_identity(&context, profile, route)?;
            validate_limits(&context, profile, config.limits.max_body_bytes)?;
            let routing_context = format!("{context}.routing");
            if let Some(existing) =
                routing_pools.insert(engine.id.as_str(), profile.routing.as_ref())
            {
                if existing != profile.routing.as_ref() {
                    return Err(invalid(
                        &routing_context,
                        "all inference routes on an upstream must use identical routing settings",
                    ));
                }
            } else if profile.routing.is_some() {
                routing_workers += engine.endpoints.len();
            }
            if let Some(routing) = &profile.routing {
                self.validate_routing(&routing_context, profile, engine, routing)?;
            }
            if let Some(service) = &self.quota_service {
                validate_service(
                    "server.inference.quota_service",
                    service,
                    config,
                    &engine.id,
                )?;
            }
            for (name, service) in [
                ("tokenizer", profile.tokenizer.as_ref()),
                ("cancel", profile.cancel.as_ref()),
            ] {
                if let Some(service) = service {
                    validate_service(&format!("{context}.{name}"), service, config, &engine.id)?;
                }
            }
        }
        if routing_workers > MAX_ROUTING_WORKERS {
            return Err(invalid(
                context,
                "routing is limited to 1024 configured workers",
            ));
        }
        self.validate_exposure(config, &routing_pools)
    }

    fn validate_exposure(
        &self,
        config: &Config,
        engines: &BTreeMap<&str, Option<&Routing>>,
    ) -> Result<(), Error> {
        for (id, cache) in &config.caches {
            if cache
                .origin_shield_upstream
                .as_deref()
                .is_some_and(|upstream| matches!(engines.get(upstream), Some(Some(_))))
            {
                return Err(invalid(
                    &format!("caches.{id}.origin_shield_upstream"),
                    "a routed inference engine cannot serve as an origin shield",
                ));
            }
        }
        for (index, route) in config.routes.iter().enumerate() {
            let protected = route
                .id
                .as_ref()
                .is_some_and(|id| self.routes.contains_key(id));
            if !protected
                && (matches!(&route.action, RouteAction::Proxy { upstream, .. } if engines.contains_key(upstream.as_str()))
                    || route
                        .mirror
                        .as_ref()
                        .is_some_and(|mirror| engines.contains_key(mirror.upstream.as_str())))
            {
                return Err(invalid(
                    "server.inference",
                    &format!(
                        "route[{index}] exposes an inference engine outside a protected route"
                    ),
                ));
            }
        }
        Ok(())
    }

    fn validate_routing(
        &self,
        context: &str,
        profile: &InferenceRoute,
        engine: &UpstreamConfig,
        routing: &Routing,
    ) -> Result<(), Error> {
        if !identifier(&routing.model, 256, true)
            || (!profile.models.is_empty() && profile.models != [routing.model.as_str()])
        {
            return Err(invalid(
                context,
                "model must be an exact deployment ID matching any route model allowlist",
            ));
        }
        let permits_model = |tenant: &Tenant| tenant.models.contains(&routing.model);
        let model_authorized = if let Some(id) = &profile.fixed_tenant {
            self.tenants.get(id).is_some_and(permits_model)
        } else {
            self.tenants.values().any(permits_model)
        };
        if !model_authorized {
            return Err(invalid(
                context,
                "model must be permitted to a tenant on the route",
            ));
        }
        let mut sockets = HashSet::new();
        if engine.lb_policy != LbPolicyKind::P2cLeastRequests
            || engine.srv_service.is_some()
            || engine.sticky_cookie.is_some()
            || !(1..=MAX_WORKERS_PER_POOL).contains(&engine.endpoints.len())
            || !engine.endpoints.iter().all(|endpoint| {
                endpoint.addr.parse::<SocketAddr>().is_ok_and(|addr| {
                    addr.port() != 0 && sockets.insert((addr.ip().to_canonical(), addr.port()))
                })
            })
        {
            return Err(invalid(
                context,
                "routing requires 1 to 32 distinct static IP socket addresses, P2C, and no sticky cookie",
            ));
        }
        if !fixed_path(&routing.metrics_path)
            || !(100..=60_000).contains(&routing.poll_interval_ms)
            || !(1..=routing.poll_interval_ms).contains(&routing.scrape_timeout_ms)
            || !(routing.poll_interval_ms + routing.scrape_timeout_ms..=300_000)
                .contains(&routing.stale_after_ms)
        {
            return Err(invalid(
                context,
                "invalid metrics path or scrape, poll, and staleness intervals",
            ));
        }
        if let Some(time) = &routing.estimated_time {
            validate_estimated_time(&format!("{context}.estimated_time"), profile, time)?;
        }
        Ok(())
    }

    fn validate_identity(
        &self,
        context: &str,
        profile: &InferenceRoute,
        route: &RouteConfig,
    ) -> Result<(), Error> {
        match (&profile.tenant_header, &profile.fixed_tenant) {
            (Some(header), None) => validate_identity_header(context, header, route),
            (None, Some(tenant)) => {
                if !self.tenants.contains_key(tenant) {
                    return Err(invalid(
                        context,
                        "fixed_tenant must refer to a configured tenant",
                    ));
                }
                if route.auth_basic.is_none()
                    && route.auth_jwt.is_none()
                    && route.auth_request.is_none()
                    && route.allowed_spiffe_ids.is_empty()
                    && route.allowed_spiffe_trust_domains.is_empty()
                {
                    return Err(invalid(
                        context,
                        "fixed_tenant requires authenticated callers on this route",
                    ));
                }
                Ok(())
            }
            _ => Err(invalid(
                context,
                "configure exactly one of tenant_header and fixed_tenant",
            )),
        }
    }
}

fn validate_estimated_time(
    context: &str,
    profile: &InferenceRoute,
    time: &EstimatedTime,
) -> Result<(), Error> {
    if !(1..=60_000_000).contains(&time.prefill_us_per_token)
        || !(1..=60_000_000).contains(&time.decode_us_per_token)
        || !(1..=4096).contains(&time.parallelism)
        || !(1..=4096).contains(&time.kv_block_tokens)
        || !(1..=300_000).contains(&time.kv_max_age_ms)
    {
        return Err(invalid(
            context,
            "estimated time or KV settings are out of range",
        ));
    }
    if let Some(revision) = &time.kv_revision
        && (!identifier(revision, 128, false) || profile.tokenizer.is_none())
    {
        return Err(invalid(
            context,
            "kv_revision requires a safe deployment identifier and a trusted tokenizer",
        ));
    }
    Ok(())
}

fn validate_route<'a>(
    context: &str,
    route: &RouteConfig,
    config: &'a Config,
) -> Result<&'a UpstreamConfig, Error> {
    let RouteAction::Proxy {
        upstream,
        cache: None,
    } = &route.action
    else {
        return Err(invalid(
            context,
            "protected route requires a static proxy action without a cache",
        ));
    };
    if !route.path_exact.as_deref().is_some_and(fixed_path)
        || route.allowed_methods != ["POST"]
        || route.path_prefix.is_some()
        || route.path_prefix_priority.is_some()
        || route.path_suffix.is_some()
        || route.path_regex.is_some()
        || route.path_regex_ci.is_some()
    {
        return Err(invalid(
            context,
            "protected route requires only an exact path and POST",
        ));
    }
    if route.strip_prefix.is_some()
        || !route.rewrites.is_empty()
        || route.upstream_var.is_some()
        || route.mirror.is_some()
        || !route.wasm_plugins.is_empty()
        || !route.sub_filter.is_empty()
        || route.cache_rules != crate::RouteCacheRules::default()
    {
        return Err(invalid(
            context,
            "protected route disallows rewrites, dynamic upstreams, mirrors, WASM, sub_filter, and cache rules",
        ));
    }
    let media = &route.media;
    if media.cmcd_enabled
        || media.cmcd_dynamic_pacing_multiplier.is_some()
        || media.cmcd_prefetch_next_object
        || media.cmcd_allow_starvation_bypass_limit_rate
        || media.cmsd_enabled
        || media.mp4_pseudo_streaming
        || media.rfc9218_priority
    {
        return Err(invalid(
            context,
            "protected route disallows media processing",
        ));
    }
    let engine = config
        .upstreams
        .iter()
        .find(|candidate| candidate.id == *upstream)
        .ok_or_else(|| invalid(context, "protected route references an unknown upstream"))?;
    if engine.adaptive.enabled && engine.adaptive.mode == AdaptiveMode::Enforce {
        return Err(invalid(
            context,
            "protected upstream adaptive traffic control must be disabled or observe-only",
        ));
    }
    validate_headers(context, route)?;
    Ok(engine)
}

fn validate_headers(context: &str, route: &RouteConfig) -> Result<(), Error> {
    let mut seen = HashSet::new();
    for (name, value) in &route.proxy_set_headers {
        let lower = name.to_ascii_lowercase();
        let is_valid_host =
            lower != "host" || value.is_empty() || value.parse::<http::uri::Authority>().is_ok();
        if !matches!(
            lower.as_str(),
            "host" | "authorization" | "api-key" | "x-api-key" | "anthropic-version"
        ) || !is_valid_host
            || !seen.insert(lower)
            || value.contains('$')
            || HeaderValue::from_str(value).is_err()
        {
            return Err(invalid(
                context,
                "proxy_set_headers only permits unique, literal Host, Authorization, API-Key, X-API-Key, and Anthropic-Version",
            ));
        }
    }

    let output_headers = route
        .auth_request
        .iter()
        .flat_map(|auth| &auth.copy_headers)
        .chain(
            route
                .auth_jwt
                .iter()
                .flat_map(|auth| auth.forward_claims.values()),
        )
        .chain(
            route
                .auth_basic
                .iter()
                .filter_map(|auth| auth.user_header.as_ref()),
        );
    if output_headers
        .into_iter()
        .any(|header| reserved_inference_header(&header.to_ascii_lowercase()))
    {
        return Err(invalid(
            context,
            "authentication outputs cannot override inference protocol or credential headers",
        ));
    }
    Ok(())
}

fn validate_identity_header(context: &str, header: &str, route: &RouteConfig) -> Result<(), Error> {
    let parsed = HeaderName::from_bytes(header.as_bytes())
        .map_err(|_| invalid(context, "invalid tenant_header"))?;
    let lower = parsed.as_str();
    if reserved_inference_header(lower) {
        return Err(invalid(
            context,
            "tenant_header must be a dedicated identity header",
        ));
    }
    let matches_header = |name: &String| name.eq_ignore_ascii_case(lower);
    let external_count = route
        .auth_request
        .iter()
        .flat_map(|auth| &auth.copy_headers)
        .filter(|name| matches_header(name))
        .count();
    let jwt_count = route
        .auth_jwt
        .iter()
        .flat_map(|auth| auth.forward_claims.values())
        .filter(|name| matches_header(name))
        .count();
    let is_other_auth_header = route
        .auth_jwt
        .as_ref()
        .and_then(|auth| auth.header_name.as_ref())
        .is_some_and(matches_header)
        || route
            .auth_basic
            .as_ref()
            .and_then(|auth| auth.user_header.as_ref())
            .is_some_and(matches_header);
    if external_count + jwt_count != 1 || is_other_auth_header {
        return Err(invalid(
            context,
            "tenant_header must have exactly one producer in auth_request.copy_headers or auth_jwt.forward_claims, with no authentication header collision",
        ));
    }
    Ok(())
}

fn reserved_inference_header(lower: &str) -> bool {
    is_reserved_auth_output_header(lower)
        || matches!(
            lower,
            "accept"
                | "accept-encoding"
                | "content-type"
                | "content-encoding"
                | "content-transfer-encoding"
                | "x-request-id"
                | "x-gateaegis-kv-tenant"
                | "x-gateaegis-kv-revision"
                | "x-api-key"
                | "api-key"
                | "anthropic-version"
                | "traceparent"
                | "tracestate"
        )
}

fn validate_limits(
    context: &str,
    profile: &InferenceRoute,
    global_body_limit: usize,
) -> Result<(), Error> {
    validate_models(context, &profile.models)?;
    if !(1..=MAX_JSON_BYTES.min(global_body_limit)).contains(&profile.max_body_bytes) {
        return Err(invalid(
            context,
            "max_body_bytes must be positive and at most 1 MiB and the global request limit",
        ));
    }
    if !(1..=MAX_ROUTE_TOKENS).contains(&profile.max_input_tokens)
        || !(1..=MAX_ROUTE_TOKENS).contains(&profile.max_output_tokens)
        || !(1..=32).contains(&profile.max_choices)
        || (profile.api != Api::Chat && profile.max_choices != 1)
    {
        return Err(invalid(context, "invalid token or choice limit"));
    }
    if !(1..=MAX_TIMEOUT_MS).contains(&profile.total_timeout_ms)
        || !(1..=profile.total_timeout_ms).contains(&profile.first_output_timeout_ms)
        || !(1..=profile.total_timeout_ms).contains(&profile.progress_timeout_ms)
        || profile.queue_timeout_ms > profile.first_output_timeout_ms
    {
        return Err(invalid(
            context,
            "deadlines must fit within total_timeout_ms (at most one day), and queue_timeout_ms must fit within first_output_timeout_ms",
        ));
    }
    Ok(())
}

fn validate_service(
    context: &str,
    service: &Service,
    config: &Config,
    engine: &str,
) -> Result<(), Error> {
    if service.upstream == engine
        || !config
            .upstreams
            .iter()
            .any(|upstream| upstream.id == service.upstream)
    {
        return Err(invalid(
            context,
            "control service must reference a configured upstream distinct from the inference engine",
        ));
    }
    if !fixed_path(&service.path) || !(1..=60_000).contains(&service.timeout_ms) {
        return Err(invalid(
            context,
            "control service requires a fixed origin-form path and timeout_ms between 1 and 60000",
        ));
    }
    Ok(())
}

impl Tenant {
    /// Check this tenant's identifier, model grants, and budget constraints.
    pub fn validate(&self, id: &str) -> Result<(), Error> {
        validate_tenant(id, self)
    }
}

fn validate_tenant(id: &str, tenant: &Tenant) -> Result<(), Error> {
    if !identifier(id, 256, false) {
        return Err(invalid(
            "server.inference.tenants",
            "invalid tenant identifier",
        ));
    }
    let context = format!("server.inference.tenants.{id}");
    if tenant.models.is_empty() {
        return Err(invalid(
            &context,
            "tenant must allow at least one exact model",
        ));
    }
    validate_models(&context, &tenant.models)?;
    let budget = &tenant.budget;
    if budget.max_concurrent > 4096
        || (budget.requests_per_minute == 0
            && budget.tokens_per_minute == 0
            && budget.max_concurrent == 0
            && budget.daily_cost_limit == 0)
        || (budget.daily_cost_limit != 0
            && budget.input_cost_per_token == 0
            && budget.output_cost_per_token == 0)
        || budget
            .input_cost_per_token
            .checked_add(budget.output_cost_per_token)
            .and_then(|price| price.checked_mul(MAX_ROUTE_TOKENS))
            .is_none()
    {
        return Err(invalid(&context, "invalid or unlimited tenant budget"));
    }
    Ok(())
}

fn validate_models(context: &str, models: &[String]) -> Result<(), Error> {
    let mut seen = HashSet::new();
    if models.len() > 256
        || !models
            .iter()
            .all(|name| identifier(name, 256, true) && seen.insert(name))
    {
        return Err(invalid(
            context,
            "models must contain up to 256 unique exact model identifiers",
        ));
    }
    Ok(())
}

fn identifier(value: &str, bound: usize, model: bool) -> bool {
    !value.is_empty()
        && value.len() <= bound
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'_' | b'.')
                || (model && matches!(byte, b'/' | b':' | b'@'))
        })
}

fn fixed_path(path: &str) -> bool {
    path.len() <= 1024
        && path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains(['?', '#', '\\', '%', '$'])
        && !path.split('/').any(|segment| matches!(segment, "." | ".."))
        && path.parse::<http::uri::PathAndQuery>().is_ok()
}

fn invalid(context: &str, detail: &str) -> Error {
    Error::ConfigValidation(format!("{context}: {detail}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = include_str!("../../../../examples/gateaegis.inference.toml");
    const ROUTING_CONFIG: &str =
        include_str!("../../../../examples/gateaegis.inference-routing.toml");

    #[test]
    fn inference_rejects_ignored_post_continuity_rules() -> Result<(), Box<dyn std::error::Error>> {
        let mut config: Config = toml::from_str(ROUTING_CONFIG)?;
        config
            .server
            .continuity
            .entry("chat".into())
            .or_default()
            .insert("POST".into(), crate::continuity::ContinuityRule::default());
        let inference = config
            .server
            .inference
            .as_ref()
            .ok_or("missing inference")?;
        let err = inference
            .validate(&config)
            .err()
            .ok_or("ignored POST continuity rule")?;
        assert!(err.to_string().contains("POST continuity"));
        Ok(())
    }

    #[test]
    fn estimated_time_validates_calibration_and_requires_tokenizer_for_kv()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut config: Config = toml::from_str(ROUTING_CONFIG)?;
        let profile = config
            .server
            .inference
            .as_mut()
            .and_then(|inference| inference.routes.get_mut("chat"))
            .ok_or("missing inference route")?;
        let mut time: EstimatedTime = toml::from_str(
            "prefill_us_per_token = 60\ndecode_us_per_token = 300\nparallelism = 4",
        )?;
        assert_eq!(time.kv_block_tokens, 16);
        assert_eq!(time.kv_max_age_ms, 1000);
        validate_estimated_time("time", profile, &time)?;

        time.parallelism = 0;
        assert!(validate_estimated_time("time", profile, &time).is_err());
        time.parallelism = 4;
        time.kv_revision = Some("deployment-a.1".to_owned());
        assert!(validate_estimated_time("time", profile, &time).is_err());
        profile.tokenizer = Some(toml::from_str("upstream = 'identity'\npath = '/tokenize'")?);
        validate_estimated_time("time", profile, &time)?;
        time.kv_revision = Some("deployment a".to_owned());
        assert!(validate_estimated_time("time", profile, &time).is_err());
        assert!(reserved_inference_header("x-gateaegis-kv-tenant"));
        assert!(reserved_inference_header("x-gateaegis-kv-revision"));
        assert!(
            toml::from_str::<EstimatedTime>(
                "prefill_us_per_token = 60\ndecode_us_per_token = 300\nparallelism = 4\nunknown = 1"
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn routing_requires_distinct_static_sockets_and_p2c() -> Result<(), Box<dyn std::error::Error>>
    {
        let original: Config = toml::from_str(ROUTING_CONFIG)?;
        original.validate()?;
        for (addresses, policy) in [
            (
                ["localhost:8000", "127.0.0.1:8001"],
                LbPolicyKind::P2cLeastRequests,
            ),
            (
                ["127.0.0.1:8000", "[::ffff:127.0.0.1]:8000"],
                LbPolicyKind::P2cLeastRequests,
            ),
            (
                ["127.0.0.1:8000", "127.0.0.1:8001"],
                LbPolicyKind::WeightedRr,
            ),
        ] {
            let mut config = original.clone();
            let engine = config
                .upstreams
                .iter_mut()
                .find(|upstream| upstream.id == "engine")
                .ok_or("missing engine")?;
            engine.lb_policy = policy;
            for (endpoint, address) in engine.endpoints.iter_mut().zip(addresses) {
                endpoint.addr = address.to_owned();
            }
            let inference = config
                .server
                .inference
                .as_ref()
                .ok_or("missing inference")?;
            let result = inference.validate(&config);
            assert!(
                matches!(result, Err(Error::ConfigValidation(message)) if message.contains("distinct static IP socket addresses"))
            );
        }
        Ok(())
    }

    #[test]
    fn routed_engine_cannot_expose_metrics_through_an_origin_shield()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut config: Config = toml::from_str(ROUTING_CONFIG)?;
        config.caches.insert(
            "public".to_owned(),
            toml::from_str("origin_shield_upstream = 'engine'")?,
        );
        config.routes[1].action = RouteAction::Proxy {
            upstream: "identity".to_owned(),
            cache: Some("public".to_owned()),
        };
        assert!(
            matches!(config.validate(), Err(Error::ConfigValidation(message)) if message.contains("origin_shield_upstream"))
        );
        config
            .caches
            .get_mut("public")
            .ok_or("missing cache")?
            .origin_shield_upstream = Some("identity".to_owned());
        config.validate()?;
        Ok(())
    }

    #[test]
    fn rejects_unverified_or_colliding_tenant_headers() -> Result<(), Box<dyn std::error::Error>> {
        let mut config: Config = toml::from_str(CONFIG)?;
        config.validate()?;
        let auth = config.routes[0]
            .auth_request
            .as_mut()
            .ok_or("missing auth_request")?;
        auth.copy_headers.push("X-Verified-Tenant".to_owned());
        assert!(config.validate().is_err());
        config.routes[0].auth_request = None;
        assert!(config.validate().is_err());
        let inference = config
            .server
            .inference
            .as_mut()
            .ok_or("missing inference")?;
        let route = inference
            .routes
            .get_mut("chat")
            .ok_or("missing chat profile")?;
        route.tenant_header = None;
        route.fixed_tenant = Some("team_a".to_owned());
        assert!(config.validate().is_err());
        Ok(())
    }

    #[test]
    fn rejects_unsafe_proxy_overrides_and_model_duplicates()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut config: Config = toml::from_str(CONFIG)?;
        config.routes[0].proxy_set_headers.insert(
            "Authorization".to_owned(),
            "Bearer $http_authorization".to_owned(),
        );
        assert!(config.validate().is_err());
        config.routes[0]
            .proxy_set_headers
            .insert("Authorization".to_owned(), "Bearer operator-key".to_owned());
        config.validate()?;
        let inference = config
            .server
            .inference
            .as_mut()
            .ok_or("missing inference")?;
        let route = inference
            .routes
            .get_mut("chat")
            .ok_or("missing chat profile")?;
        route.models = vec!["chat-small".to_owned(), "chat-small".to_owned()];
        assert!(config.validate().is_err());
        Ok(())
    }

    #[test]
    fn prevents_unprotected_static_engine_references() -> Result<(), Box<dyn std::error::Error>> {
        let mut config: Config = toml::from_str(CONFIG)?;
        let original = config.routes[1].action.clone();
        config.routes[1].action = RouteAction::Proxy {
            upstream: "engine".to_owned(),
            cache: None,
        };
        assert!(config.validate().is_err());
        config.routes[1].action = original;
        config.routes[1].mirror = Some(toml::from_str("upstream = 'engine'")?);
        let inference = config
            .server
            .inference
            .as_ref()
            .ok_or("missing inference")?;
        assert!(inference.validate(&config).is_err());
        Ok(())
    }

    #[test]
    fn inference_validation_is_opt_in() -> Result<(), Box<dyn std::error::Error>> {
        let mut config: Config = toml::from_str(CONFIG)?;
        config.server.inference = None;
        config.routes[1].action = RouteAction::Proxy {
            upstream: "engine".to_owned(),
            cache: None,
        };
        config.validate()?;
        assert!(!toml::to_string(&config)?.contains("[server.inference]"));
        Ok(())
    }
}
