//! Side-effect-free configuration explanation, diff, and migration verification helpers.
//!
//! The inspection APIs deliberately stop at the declarative boundary.  They compile the same
//! route table used by the data plane, but never open a static-file root, dial an upstream, invoke
//! an authentication service, or execute a WASM plugin.  This makes them suitable for CI review
//! and change approval workflows.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use http::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::acl::{CompiledAccessList, RequestVars, RewriteOutcome, evaluate_route_rewrites};
use crate::config::{Config, ListenerProtocol, RouteAction, RouteConfig, normalize_route_host};
use crate::error::Error;
use crate::http_sec::validate_and_normalize_path;
use crate::router::RouteTable;

/// Maximum replay input accepted by the JSONL parser (32 MiB).
pub const MAX_REPLAY_BYTES: usize = 32 * 1024 * 1024;
/// Maximum replay cases retained in a diff or verification report.
pub const MAX_REPLAY_CASES: usize = 50_000;

/// A request description accepted by the explain and replay APIs.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExplainRequest {
    /// Optional listener ID.  When omitted the first matching listener is selected.
    #[serde(default)]
    pub listener: Option<String>,
    /// HTTP `Host` / `:authority` without credentials.
    pub host: String,
    /// Request path, optionally including a query string.
    pub path: String,
    /// HTTP method, for example `GET` or `POST`.
    pub method: String,
    /// Optional client address used to evaluate declarative IP ACLs.
    #[serde(default)]
    pub client_ip: Option<IpAddr>,
}

/// Optional expectations attached to a replay case.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplayExpectation {
    /// Expected effective route ID.
    #[serde(default)]
    pub route: Option<String>,
    /// Expected path forwarded after the declarative strip-prefix stage.
    #[serde(default)]
    pub forwarded_path: Option<String>,
    /// Expected action summary, such as `proxy upstream=api`.
    #[serde(default)]
    pub action: Option<String>,
}

/// One JSONL replay request.  `expect` is used by migration verification and ignored by config
/// diff itself except for reporting an expectation mismatch.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplayCase {
    /// Optional listener ID.
    #[serde(default)]
    pub listener: Option<String>,
    /// HTTP host.
    pub host: String,
    /// Request path.
    pub path: String,
    /// HTTP method.
    pub method: String,
    /// Optional client IP for ACL evaluation.
    #[serde(default)]
    pub client_ip: Option<IpAddr>,
    /// Optional static expected result.
    #[serde(default)]
    pub expect: Option<ReplayExpectation>,
}

impl From<&ReplayCase> for ExplainRequest {
    fn from(case: &ReplayCase) -> Self {
        Self {
            listener: case.listener.clone(),
            host: case.host.clone(),
            path: case.path.clone(),
            method: case.method.clone(),
            client_ip: case.client_ip,
        }
    }
}

/// Human-readable, secret-free explanation of a declarative request decision.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RequestExplanation {
    /// Original request description.
    pub request: ExplainRequest,
    /// Listener selected for this explanation.
    pub listener: String,
    /// TLS policy of the selected listener, even when no route matched.
    pub listener_tls: String,
    /// Canonical host used by the route table.
    pub normalized_host: String,
    /// Canonical path used by the route table, without query.
    pub normalized_path: String,
    /// Whether the method is allowed by the selected route.  `None` means no route matched.
    pub method_allowed: Option<bool>,
    /// Selected route details, if any.
    pub route: Option<RouteExplanation>,
    /// Non-fatal limitations, such as dynamic checks that were intentionally not executed.
    pub warnings: Vec<String>,
}

/// Secret-free details of a selected route.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RouteExplanation {
    /// Stable configured or synthesized route ID.
    pub id: String,
    /// Effective path after `strip_prefix` / `alias` handling.
    pub forwarded_path: String,
    /// Declarative action summary.
    pub action: String,
    /// ACL decision or an explicit unknown marker.
    pub acl: String,
    /// Authentication policy summary.  Credentials are never evaluated here.
    pub authentication: String,
    /// Cache policy summary.  Cache contents are never read here.
    pub cache: String,
    /// Listener TLS policy summary.
    pub tls: String,
    /// Rate and concurrency limit summary.
    pub rate_limit: String,
    /// Static rewrite result, if a rewrite rule matched.
    pub rewrite: String,
    /// Declarative controls whose runtime result is intentionally unknown.
    pub dynamic: Vec<String>,
}

/// A static configuration field change.  Values are recursively redacted before being exposed.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct ConfigChange {
    /// Stable dotted configuration path.
    pub path: String,
    /// Broad security/operations category.
    pub category: String,
    /// Previous value, with secrets redacted.
    pub old: Value,
    /// New value, with secrets redacted.
    pub new: Value,
    /// Whether the underlying field was redacted.
    pub redacted: bool,
}

/// How a static configuration entry changed before redaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigChangeKind {
    /// The entry is present only in the new configuration.
    Added,
    /// The entry is present only in the old configuration.
    Removed,
    /// The entry is present in both configurations and changed.
    Modified,
}

impl ConfigChangeKind {
    fn between(old: &Value, new: &Value) -> Self {
        if old.is_null() {
            Self::Added
        } else if new.is_null() {
            Self::Removed
        } else {
            Self::Modified
        }
    }
}

/// A request result difference across two configuration generations.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ReplayDifference {
    /// Zero-based replay case index.
    pub index: usize,
    /// Request used for the comparison.
    pub request: ExplainRequest,
    /// Explanation under the old configuration.
    pub old: RequestExplanation,
    /// Explanation under the new configuration.
    pub new: RequestExplanation,
    /// Secret-free field names that changed.
    pub changes: Vec<String>,
    /// Expected result mismatches, if `expect` was present.
    pub expectation_errors: Vec<String>,
}

/// Combined static and replay-based configuration diff.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct ConfigDiffReport {
    /// Static declarative field changes.
    pub changes: Vec<ConfigChange>,
    /// Static route diagnostics found in either configuration.
    pub diagnostics: Vec<ConfigInspectionDiagnostic>,
    /// Aggregate replay impact counters for CI gates.
    pub summary: ReplaySummary,
    /// Changes observed for replayed requests.
    pub replay: Vec<ReplayDifference>,
    /// Optional Aegis Guard before/after assessment for this comparison.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aegis_guard: Option<crate::aegis_guard::PolicyDiff>,
}

/// Aggregate impact categories for replayed requests.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct ReplaySummary {
    /// Number of replay cases evaluated.
    pub total: usize,
    /// Cases with no observable declarative change.
    pub unchanged: usize,
    /// Cases with at least one observable declarative change.
    pub changed: usize,
    /// Cases whose selected upstream action changed.
    pub upstream_changed: usize,
    /// Cases that became rejected or unmatched under the candidate configuration.
    pub newly_rejected: usize,
    /// Cases requiring runtime information or with no deterministic route decision.
    pub indeterminate: usize,
    /// Cases whose TLS policy became weaker or unknown.
    pub tls_weakened: usize,
}

/// A deterministic, non-fatal configuration inspection diagnostic.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ConfigInspectionDiagnostic {
    /// Stable machine-readable code.
    pub code: String,
    /// Severity (`warning` or `info`).
    pub severity: String,
    /// Route ID associated with the diagnostic, when available.
    pub route: Option<String>,
    /// Secret-free explanation and remediation hint.
    pub message: String,
}

/// One expected-result check used by Nginx migration verification.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ExpectationCheck {
    /// Zero-based replay case index.
    pub index: usize,
    /// Whether all supplied expectations matched.
    pub passed: bool,
    /// Secret-free mismatch descriptions.
    pub errors: Vec<String>,
}

/// Result of checking expected replay behavior against a GateAegis configuration.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MigrationVerificationReport {
    /// Number of replay cases checked.
    pub cases: usize,
    /// Per-case expectation outcomes.
    pub checks: Vec<ExpectationCheck>,
}

/// Parse a JSONL replay file without executing any request.
pub fn parse_replay_jsonl(text: &str) -> Result<Vec<ReplayCase>, Error> {
    if text.len() > MAX_REPLAY_BYTES {
        return Err(Error::ConfigParse(format!(
            "replay JSONL exceeds the {} MiB limit",
            MAX_REPLAY_BYTES / (1024 * 1024)
        )));
    }
    let mut cases = Vec::new();
    for (line_index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if cases.len() >= MAX_REPLAY_CASES {
            return Err(Error::ConfigParse(format!(
                "replay JSONL exceeds the {MAX_REPLAY_CASES} case limit"
            )));
        }
        let case = serde_json::from_str::<ReplayCase>(line).map_err(|err| {
            Error::ConfigParse(format!(
                "invalid replay JSONL on line {}, column {}",
                line_index + 1,
                err.column()
            ))
        })?;
        cases.push(case);
    }
    Ok(cases)
}

/// Explain one request using only the immutable declarative route and policy tables.
#[allow(clippy::needless_pass_by_value)]
pub fn explain_request(
    config: &Config,
    request: ExplainRequest,
) -> Result<RequestExplanation, Error> {
    let context = InspectionContext::new(config)?;
    explain_request_with_context(&context, &request)
}

struct InspectionContext<'a> {
    config: &'a Config,
    table: RouteTable,
    server_acl: CompiledAccessList,
    routes: BTreeMap<String, &'a RouteConfig>,
    diagnostics: Vec<ConfigInspectionDiagnostic>,
}

impl<'a> InspectionContext<'a> {
    fn new(config: &'a Config) -> Result<Self, Error> {
        config.validate()?;
        Ok(Self {
            config,
            table: RouteTable::compile(&config.routes),
            server_acl: CompiledAccessList::compile(&config.server.access_rules)?,
            routes: config
                .routes
                .iter()
                .enumerate()
                .map(|(i, r)| (effective_route_id(r, i), r))
                .collect(),
            diagnostics: inspect_config_validated(config),
        })
    }
}

#[allow(clippy::too_many_lines)]
fn explain_request_with_context(
    context: &InspectionContext<'_>,
    request: &ExplainRequest,
) -> Result<RequestExplanation, Error> {
    let config = context.config;
    let method = Method::from_bytes(request.method.trim().as_bytes()).map_err(|err| {
        Error::ConfigValidation(format!("explain request has invalid method: {err}"))
    })?;
    let normalized_host = normalize_host(&request.host)?;
    let (path_only, query) = request
        .path
        .split_once('?')
        .map_or((request.path.as_str(), None), |(path, query)| {
            (path, Some(query))
        });
    let normalized_path = validate_and_normalize_path(path_only)
        .map_err(|err| Error::ConfigValidation(format!("explain request path rejected: {err}")))?;
    // Keep the request echoed in reports secret-free. Query parameters are useful to the rewrite
    // evaluator above, but they frequently contain bearer tokens or signed URLs and are not needed
    // to identify a route decision.
    let output_request = ExplainRequest {
        listener: request.listener.clone(),
        host: normalized_host.clone(),
        path: normalized_path.clone(),
        method: method.as_str().to_string(),
        client_ip: request.client_ip,
    };
    let table = &context.table;
    let (listener_id, mut warnings) =
        choose_listener(config, request, table, &normalized_host, &normalized_path);
    let Some(listener_id) = listener_id else {
        return Err(Error::ConfigValidation(
            "cannot explain a request because no HTTP listener is configured".into(),
        ));
    };
    let listener = config
        .listeners
        .iter()
        .find(|listener| listener.id == listener_id)
        .ok_or_else(|| Error::ConfigValidation(format!("unknown listener '{listener_id}'")))?;
    let listener_tls = tls_summary(config, listener);
    let matched = table.match_compiled(&listener_id, &normalized_host, &normalized_path);
    let Some(compiled) = matched else {
        warnings
            .push("no declarative route matched; runtime ProxyHandler behavior is unknown".into());
        return Ok(RequestExplanation {
            request: output_request,
            listener: listener_id,
            listener_tls,
            normalized_host,
            normalized_path,
            method_allowed: None,
            route: None,
            warnings,
        });
    };
    let matched = crate::router::build_matched_route(compiled, &normalized_path);
    let route = *context.routes.get(matched.id).ok_or_else(|| {
        Error::ConfigValidation("matched route is absent from configuration".into())
    })?;
    let mut method_allowed =
        matched.allowed_methods.is_empty() || matched.allowed_methods.contains(&method);
    for diagnostic in &context.diagnostics {
        if diagnostic.severity == "warning" && diagnostic.route.as_deref() == Some(matched.id) {
            warnings.push(format!("{}: {}", diagnostic.code, diagnostic.message));
        }
    }
    let (rewrite, rewrite_dynamic) = explain_rewrite(
        &matched,
        route,
        if listener.protocol == ListenerProtocol::Https {
            "https"
        } else {
            "http"
        },
        &normalized_path,
        query,
        &normalized_host,
        request,
    );
    let mut dynamic = rewrite_dynamic;
    let action = if compiled.nginx_slash_redirect(&normalized_path) {
        "redirect status=301 (nginx trailing slash)".into()
    } else {
        append_dynamic_controls(route, &mut dynamic);
        action_summary(&route.action)
    };
    let inference_limits = config.server.inference.as_ref().and_then(|inference| {
        let profile = inference.routes.get(matched.id)?;
        dynamic.push(
            "inference authentication, model authorization, quota admission, and usage are determined at runtime"
                .into(),
        );
        let api = match profile.api {
            crate::inference::Api::Chat => "chat",
            crate::inference::Api::Responses => "responses",
            crate::inference::Api::Messages => "messages",
            crate::inference::Api::Embeddings => "embeddings",
        };
        Some(format!(
            concat!(
                "inference api={} max_body_bytes={} max_input_tokens={} max_output_tokens={} ",
                "max_choices={} max_in_flight={} max_pending={} queue_timeout_ms={} ",
                "first_output_timeout_ms={} progress_timeout_ms={} total_timeout_ms={}",
            ),
            api,
            profile.max_body_bytes.min(config.limits.max_body_bytes),
            profile.max_input_tokens,
            profile.max_output_tokens,
            profile.max_choices,
            inference.max_in_flight,
            inference.max_pending,
            profile.queue_timeout_ms,
            profile.first_output_timeout_ms,
            profile.progress_timeout_ms,
            profile.total_timeout_ms,
        ))
    });
    if let Some(methods) = config.server.publication.get(matched.id) {
        if let Some(window) = methods.get(method.as_str()) {
            if window.starts_at.is_some() || window.ends_at.is_some() || window.retire_at.is_some()
            {
                dynamic.push("publication window depends on request time".into());
            }
            if window.preview_role.is_some() {
                dynamic.push("publication preview requires a verified role before opening".into());
            }
        } else {
            method_allowed = false;
            warnings.push(format!(
                "method {method} is rejected by the publication policy"
            ));
        }
    }
    if !matched.allowed_methods.is_empty() && !matched.allowed_methods.contains(&method) {
        warnings.push(format!(
            "method {} is rejected by route allowed_methods",
            method.as_str()
        ));
    }
    if let Some(methods) = config.server.api_access.get(matched.id) {
        if methods.contains_key(method.as_str()) {
            dynamic.push("API access requires an allowed role from verified authentication".into());
        } else {
            method_allowed = false;
            warnings.push(format!(
                "method {} is rejected by server.api_access",
                method.as_str()
            ));
            if method == Method::OPTIONS && route.cors.is_some() {
                dynamic.push(
                    "CORS preflight is a separate local response after the IP ACL. It requires a single valid allowed Origin and a single method allowed by both CORS and server.api_access".into(),
                );
            }
        }
    }
    if request.client_ip.is_none()
        && (!config.server.access_rules.is_empty() || !route.access_rules.is_empty())
    {
        warnings.push("ACL decision is unknown because client_ip was not supplied".into());
    }
    let route_explanation = RouteExplanation {
        id: matched.id.to_string(),
        forwarded_path: matched.forwarded_path.to_string(),
        action,
        acl: acl_summary(
            &context.server_acl,
            matched.access_list,
            config.server.access_rules.is_empty() && route.access_rules.is_empty(),
            request.client_ip,
        ),
        authentication: auth_summary(route),
        cache: cache_summary(config, route),
        tls: listener_tls.clone(),
        rate_limit: rate_summary(config, route, inference_limits),
        rewrite,
        dynamic,
    };
    Ok(RequestExplanation {
        request: output_request,
        listener: listener_id,
        listener_tls,
        normalized_host,
        normalized_path,
        method_allowed: Some(method_allowed),
        route: Some(route_explanation),
        warnings,
    })
}

/// Produce a static diff and optional route replay comparison for two already-loaded configs.
pub fn diff_configurations(
    old: &Config,
    new: &Config,
    replay: &[ReplayCase],
) -> Result<ConfigDiffReport, Error> {
    diff_configurations_observing_changes(old, new, replay, &mut |_, _| {})
}

/// Produce a config diff and classify static changes before the values are redacted.
///
/// The observer receives the same paths used in the report and a change kind, without values.
/// Paths can contain configuration map keys and should be filtered before public display.
pub fn diff_configurations_observing_changes(
    old: &Config,
    new: &Config,
    replay: &[ReplayCase],
    observe: &mut dyn FnMut(&str, ConfigChangeKind),
) -> Result<ConfigDiffReport, Error> {
    let old_context = InspectionContext::new(old)?;
    let new_context = InspectionContext::new(new)?;
    let old_value = serde_json::to_value(old)
        .map_err(|err| Error::ConfigParse(format!("serializing old config for diff: {err}")))?;
    let new_value = serde_json::to_value(new)
        .map_err(|err| Error::ConfigParse(format!("serializing new config for diff: {err}")))?;
    let mut changes = Vec::new();
    collect_changes(&old_value, &new_value, "", &mut changes, observe);
    let diagnostics = merge_diagnostics(
        old_context.diagnostics.clone(),
        new_context.diagnostics.clone(),
    );
    let mut replay_diffs = Vec::with_capacity(replay.len());
    let mut remaining_output = 128 * 1024 * 1024usize;
    for (index, case) in replay.iter().enumerate() {
        let request = ExplainRequest::from(case);
        let old_explanation = explain_request_with_context(&old_context, &request)?;
        let new_explanation = explain_request_with_context(&new_context, &request)?;
        let mut field_changes = Vec::new();
        compare_explanations(&old_explanation, &new_explanation, &mut field_changes);
        let expectation_errors = check_expectation(&new_explanation, case.expect.as_ref());
        let difference = ReplayDifference {
            index,
            request: old_explanation.request.clone(),
            old: old_explanation,
            new: new_explanation,
            changes: field_changes,
            expectation_errors,
        };
        let size = serde_json::to_vec(&difference)
            .map_err(|_| Error::ConfigValidation("unable to measure replay report".into()))?
            .len();
        remaining_output = remaining_output.checked_sub(size).ok_or_else(|| {
            Error::ConfigValidation("replay report exceeds 128 MiB; split the replay file".into())
        })?;
        replay_diffs.push(difference);
    }
    let summary = summarize_replay(&replay_diffs, old, new);
    Ok(ConfigDiffReport {
        changes,
        diagnostics,
        summary,
        replay: replay_diffs,
        aegis_guard: None,
    })
}

/// Inspect route ordering and shadowing without compiling or executing any request side effect.
///
/// The data plane intentionally accepts overlapping routes to preserve Nginx declaration and
/// priority semantics. These diagnostics make the consequence visible in `check`, `explain`, and
/// CI diffs instead of silently treating a later route as unreachable.
pub fn inspect_config(config: &Config) -> Result<Vec<ConfigInspectionDiagnostic>, Error> {
    config.validate()?;
    Ok(inspect_config_validated(config))
}

fn inspect_config_validated(config: &Config) -> Vec<ConfigInspectionDiagnostic> {
    let mut diagnostics = Vec::new();
    let mut first = BTreeMap::new();
    let mut priority = BTreeMap::new();
    let host_key = |r: &RouteConfig| {
        (
            r.listener.clone(),
            normalize_route_host(&r.host),
            r.nginx.as_ref().map(|nginx| nginx.server.clone()),
        )
    };
    for (index, route) in config.routes.iter().enumerate() {
        let id = effective_route_id(route, index);
        if route
            .nginx
            .as_ref()
            .is_some_and(|nginx| nginx.fallback || nginx.server_return)
        {
            continue;
        }
        let key = (host_key(route), route_matcher_key(route));
        if let Some(previous) = first.get(&key) {
            diagnostics.push(ConfigInspectionDiagnostic {
                code: "ROUTE_SHADOWED_DUPLICATE".into(),
                severity: "warning".into(),
                route: Some(id.clone()),
                message: format!(
                    "route '{id}' duplicates the matcher of earlier route '{previous}'"
                ),
            });
        } else {
            first.insert(key, id.clone());
            if route.path_prefix_priority.as_deref() == Some("/") {
                priority.insert(host_key(route), id);
            }
        }
    }
    for (index, route) in config.routes.iter().enumerate() {
        if (route.path_regex.is_some()
            || route.path_regex_ci.is_some()
            || route.path_suffix.is_some())
            && let Some(id) = priority.get(&host_key(route))
        {
            diagnostics.push(ConfigInspectionDiagnostic{
                code:"ROUTE_SHADOWED_PRIORITY_PREFIX".into(),severity:"warning".into(),route:Some(effective_route_id(route,index)),
                message:format!("regex and suffix matches are skipped whenever priority route '{id}' is the longest matching prefix"),
            });
        }
    }
    diagnostics
}

fn merge_diagnostics(
    old: Vec<ConfigInspectionDiagnostic>,
    new: Vec<ConfigInspectionDiagnostic>,
) -> Vec<ConfigInspectionDiagnostic> {
    let mut seen = BTreeSet::new();
    old.into_iter()
        .chain(new)
        .filter(|d| seen.insert((d.code.clone(), d.route.clone(), d.message.clone())))
        .collect()
}

fn route_matcher_key(route: &RouteConfig) -> String {
    if let Some(value) = &route.path_exact {
        return format!("exact:{value}");
    }
    if let Some(value) = &route.path_prefix_priority {
        return format!("priority_prefix:{value}");
    }
    if let Some(value) = &route.path_regex {
        return format!("regex:{value}");
    }
    if let Some(value) = &route.path_regex_ci {
        return format!("regex_ci:{value}");
    }
    if let Some(value) = &route.path_suffix {
        return format!("suffix:{value}");
    }
    format!("prefix:{}", route.path_prefix.as_deref().unwrap_or("/"))
}

/// Check static replay expectations against one configuration.  No upstream, filesystem, auth,
/// TLS handshake, or plugin execution occurs.
pub fn verify_expectations(
    config: &Config,
    replay: &[ReplayCase],
) -> Result<MigrationVerificationReport, Error> {
    let context = InspectionContext::new(config)?;
    let mut checks = Vec::with_capacity(replay.len());
    if replay.is_empty() {
        return Err(Error::ConfigValidation(
            "migration verification requires replay cases".into(),
        ));
    }
    for (index, case) in replay.iter().enumerate() {
        let request = ExplainRequest::from(case);
        let explanation = explain_request_with_context(&context, &request)?;
        let errors = if case
            .expect
            .as_ref()
            .is_none_or(|e| e == &ReplayExpectation::default())
        {
            vec!["migration verification requires at least one expectation per case".into()]
        } else {
            check_expectation(&explanation, case.expect.as_ref())
        };
        checks.push(ExpectationCheck {
            index,
            passed: errors.is_empty(),
            errors,
        });
    }
    Ok(MigrationVerificationReport {
        cases: checks.len(),
        checks,
    })
}

fn choose_listener(
    config: &Config,
    request: &ExplainRequest,
    table: &RouteTable,
    host: &str,
    path: &str,
) -> (Option<String>, Vec<String>) {
    let mut warnings = Vec::new();
    if let Some(listener) = &request.listener {
        return (Some(listener.clone()), warnings);
    }
    let matching: Vec<&str> = config
        .listeners
        .iter()
        .filter(|listener| table.match_request(&listener.id, host, path).is_some())
        .map(|listener| listener.id.as_str())
        .collect();
    if matching.len() == 1 {
        return (Some(matching[0].to_string()), warnings);
    }
    if matching.len() > 1 {
        warnings.push(format!(
            "request matches multiple listeners {}; selected the first; pass --listener for deterministic CI",
            matching.join(", ")
        ));
        return (Some(matching[0].to_string()), warnings);
    }
    let first = config.listeners.first().map(|listener| listener.id.clone());
    if config.listeners.len() > 1 {
        warnings.push(
            "no route-based listener inference was possible; selected the first listener".into(),
        );
    }
    (first, warnings)
}

fn normalize_host(host: &str) -> Result<String, Error> {
    let request = http::Request::builder()
        .header(http::header::HOST, host)
        .body(())
        .map_err(|_| Error::ConfigValidation("invalid Host for inspection".into()))?;
    crate::http_sec::extract_and_validate_host(&request)
        .map_err(|e| Error::ConfigValidation(format!("invalid Host for inspection: {e}")))
}

fn effective_route_id(route: &RouteConfig, index: usize) -> String {
    route.id.clone().unwrap_or_else(|| format!("route_{index}"))
}

fn action_summary(action: &RouteAction) -> String {
    match action {
        RouteAction::Default => "default (ProxyHandler; runtime result unknown)".into(),
        RouteAction::RedirectHttps { status } => format!("redirect_https status={status}"),
        RouteAction::Redirect { status, .. } => {
            format!("redirect status={status} (target redacted)")
        }
        RouteAction::FixedResponse { status, .. } => {
            format!("fixed_response status={status} (body redacted)")
        }
        RouteAction::Proxy { upstream, cache } => format!(
            "proxy upstream={upstream}{}",
            cache
                .as_deref()
                .map_or(String::new(), |cache| format!(" cache={cache}"))
        ),
        RouteAction::StaticFiles { .. } => "static_files (filesystem not accessed)".into(),
        RouteAction::FastCgi {
            upstream, cache, ..
        } => format!(
            "fast_cgi upstream={upstream}{}",
            cache
                .as_deref()
                .map_or(String::new(), |cache| format!(" cache={cache}"))
        ),
        RouteAction::Uwsgi {
            upstream, cache, ..
        } => format!(
            "uwsgi upstream={upstream}{}",
            cache
                .as_deref()
                .map_or(String::new(), |cache| format!(" cache={cache}"))
        ),
        RouteAction::Scgi {
            upstream, cache, ..
        } => format!(
            "scgi upstream={upstream}{}",
            cache
                .as_deref()
                .map_or(String::new(), |cache| format!(" cache={cache}"))
        ),
        RouteAction::Memcached { upstream, .. } => format!("memcached upstream={upstream}"),
    }
}

fn acl_summary(
    server: &CompiledAccessList,
    route: &CompiledAccessList,
    empty: bool,
    client: Option<IpAddr>,
) -> String {
    if empty {
        return "allow (no ACL rules)".into();
    }
    let Some(ip) = client else {
        return "unknown (client_ip not supplied)".into();
    };
    if !server.is_allowed(ip) {
        "deny (server ACL)".into()
    } else if !route.is_allowed(ip) {
        "deny (route ACL)".into()
    } else {
        "allow".into()
    }
}

fn auth_summary(route: &RouteConfig) -> String {
    let mut policies = Vec::new();
    if route.auth_basic.is_some() {
        policies.push("basic");
    }
    if route.auth_request.is_some() {
        policies.push("subrequest");
    }
    if route.auth_jwt.is_some() {
        policies.push("jwt");
    }
    if route.secure_link.is_some() {
        policies.push("secure_link");
    }
    if !route.allowed_spiffe_ids.is_empty() || !route.allowed_spiffe_trust_domains.is_empty() {
        policies.push("spiffe_mtls");
    }
    if policies.is_empty() {
        "none".into()
    } else {
        format!(
            "configured={} (decision unknown; credentials/services not executed)",
            policies.join(",")
        )
    }
}

fn cache_summary(config: &Config, route: &RouteConfig) -> String {
    let cache_id = match &route.action {
        RouteAction::Proxy { cache, .. }
        | RouteAction::FastCgi { cache, .. }
        | RouteAction::Uwsgi { cache, .. }
        | RouteAction::Scgi { cache, .. } => cache.as_deref(),
        _ => None,
    };
    if let Some(cache_id) = cache_id
        && config.caches.contains_key(cache_id)
    {
        return format!("configured={cache_id} (lookup/fill not executed)");
    }
    if route.cache_rules.is_empty() {
        "none".into()
    } else {
        "route overrides configured (lookup/fill not executed)".into()
    }
}

fn tls_summary(config: &Config, listener: &crate::config::ListenerConfig) -> String {
    if listener.protocol == ListenerProtocol::Http {
        return "not applicable (plaintext listener)".into();
    }
    let Some(profile_id) = listener.tls_profile.as_deref() else {
        return "unknown (listener has no tls_profile)".into();
    };
    let Some(profile) = config.tls_profiles.get(profile_id) else {
        return format!("unknown profile={profile_id}");
    };
    format!(
        "profile={profile_id} policy={:?} min_version={:?} rsa_signing={}",
        profile.policy, profile.min_version, profile.allow_rsa_signing
    )
}

fn rate_summary(config: &Config, route: &RouteConfig, inference_limits: Option<String>) -> String {
    let mut values = Vec::new();
    if let Some(id) = &route.rate_limit {
        values.push(format!("rate_limit={id}"));
        if !config.rate_limits.contains_key(id) {
            values.push("missing policy".into());
        }
    }
    if let Some(id) = &route.conn_limit {
        values.push(format!("conn_limit={id}"));
        if !config.conn_limits.contains_key(id) {
            values.push("missing policy".into());
        }
    }
    if let Some(bytes) = route.limit_rate_bytes_per_sec {
        values.push(format!(
            "limit_rate={bytes}B/s after={}",
            route.limit_rate_after_bytes
        ));
    }
    values.extend(inference_limits);
    if values.is_empty() {
        "none".into()
    } else {
        values.join(", ")
    }
}

fn explain_rewrite(
    matched: &crate::router::MatchedRoute<'_>,
    route: &RouteConfig,
    scheme: &str,
    path: &str,
    query: Option<&str>,
    host: &str,
    request: &ExplainRequest,
) -> (String, Vec<String>) {
    if matched.rewrites.is_empty() {
        return ("none".into(), Vec::new());
    }
    let remote_addr = request
        .client_ip
        .map_or_else(|| "unknown".to_string(), |ip| ip.to_string());
    let vars = RequestVars {
        scheme,
        host,
        http_host: &request.host,
        remote_addr: &remote_addr,
        uri: path,
        args: query.unwrap_or_default(),
        request_uri: &request.path,
        ..RequestVars::default()
    };
    match evaluate_route_rewrites(matched.rewrites, path, query, &vars, route.nginx.is_some()) {
        RewriteOutcome::NoMatch => ("configured, no match".into(), Vec::new()),
        RewriteOutcome::Break { path, .. } => {
            let (path, dynamic) = sanitize_rewrite_path(&path, &route.rewrites);
            (
                format!("break -> {path}"),
                [vec!["rewrite result is declarative only".into()], dynamic].concat(),
            )
        }
        RewriteOutcome::Last { path, .. } => {
            let (path, dynamic) = sanitize_rewrite_path(&path, &route.rewrites);
            (
                format!("last -> {path} (re-route not executed)"),
                [
                    vec!["rewrite last re-routing is not executed".into()],
                    dynamic,
                ]
                .concat(),
            )
        }
        RewriteOutcome::ExternalRedirect { status, .. } => (
            format!("redirect status={status} (target redacted)"),
            Vec::new(),
        ),
    }
}

fn sanitize_rewrite_path(
    path: &str,
    rewrite_configs: &[crate::acl::RewriteRuleConfig],
) -> (String, Vec<String>) {
    // Any variable or capture can carry request data, including future extensions.
    let uses_request_data = rewrite_configs
        .iter()
        .any(|rule| rule.replacement.contains('$'));
    if uses_request_data {
        return (
            "[REDACTED]".into(),
            vec!["rewrite target uses request data; target redacted".into()],
        );
    }
    let path = path.split_once('?').map_or(path, |(path, _)| path);
    (path.to_string(), Vec::new())
}

fn append_dynamic_controls(route: &RouteConfig, dynamic: &mut Vec<String>) {
    match &route.action {
        RouteAction::Default => {
            dynamic.push("ProxyHandler runtime behavior and response are unknown".into());
        }
        RouteAction::StaticFiles { .. } => {
            dynamic.push("filesystem contents and existence are unknown".into());
            if route.nginx.is_some() {
                dynamic.push(
                    "directory redirects and index location selection require filesystem access"
                        .into(),
                );
            }
        }
        RouteAction::FixedResponse { body, .. } if route.nginx.is_some() && body.contains('$') => {
            dynamic.push("fixed response variable expansion is unknown".into());
        }
        RouteAction::Redirect { location, .. } if location.contains('$') => {
            dynamic.push("redirect variable expansion is unknown".into());
        }
        _ => {}
    }
    if !route.try_files.is_empty() {
        dynamic.push("try_files filesystem existence is unknown".into());
    }
    if route.auth_request.is_some() {
        dynamic.push("auth_request upstream decision is unknown".into());
    }
    if route.auth_jwt.is_some() || route.secure_link.is_some() || route.auth_basic.is_some() {
        dynamic.push("authentication credentials are not evaluated".into());
    }
    if route.upstream_var.is_some() {
        dynamic.push("map/geo/split_clients upstream variable is unknown".into());
    }
    if !route.wasm_plugins.is_empty() {
        dynamic.push("WASM plugin effects are unknown and were not executed".into());
    }
    if route.mirror.is_some() {
        dynamic.push("mirror target is not contacted".into());
    }
    if matches!(
        route.action,
        RouteAction::Proxy { .. }
            | RouteAction::FastCgi { .. }
            | RouteAction::Uwsgi { .. }
            | RouteAction::Scgi { .. }
            | RouteAction::Memcached { .. }
    ) {
        dynamic.push("upstream availability and response are unknown".into());
    }
}

fn collect_changes(
    old: &Value,
    new: &Value,
    path: &str,
    out: &mut Vec<ConfigChange>,
    observe: &mut dyn FnMut(&str, ConfigChangeKind),
) {
    if path.ends_with(".auth_basic.users") {
        if old != new {
            observe(path, ConfigChangeKind::between(old, new));
            out.push(ConfigChange {
                path: path.to_owned(),
                category: diff_category(path).into(),
                old: Value::String("[REDACTED]".into()),
                new: Value::String("[REDACTED]".into()),
                redacted: true,
            });
        }
        return;
    }
    match (old, new) {
        (Value::Object(old), Value::Object(new)) => {
            let keys: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
            for key in keys {
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                collect_changes(
                    old.get(key).unwrap_or(&Value::Null),
                    new.get(key).unwrap_or(&Value::Null),
                    &child_path,
                    out,
                    observe,
                );
            }
        }
        (Value::Array(old), Value::Array(new)) => {
            let max = old.len().max(new.len());
            for index in 0..max {
                let child_path = format!("{path}[{index}]");
                collect_changes(
                    old.get(index).unwrap_or(&Value::Null),
                    new.get(index).unwrap_or(&Value::Null),
                    &child_path,
                    out,
                    observe,
                );
            }
        }
        _ if old != new => {
            observe(path, ConfigChangeKind::between(old, new));
            let (old, old_redacted) = redact_value(old, path);
            let (new, new_redacted) = redact_value(new, path);
            out.push(ConfigChange {
                path: path.to_string(),
                category: diff_category(path).into(),
                old,
                new,
                redacted: old_redacted || new_redacted,
            });
        }
        _ => {}
    }
}

fn redact_value(value: &Value, path: &str) -> (Value, bool) {
    if path.ends_with(".auth_basic.users") || path.split(['.', '[', ']']).any(is_sensitive_segment)
    {
        return (Value::String("[REDACTED]".into()), true);
    }
    match value {
        Value::String(value) => {
            let (value, changed) = sanitize_string(value, path);
            (Value::String(value), changed)
        }
        Value::Object(map) => {
            let mut redacted = false;
            let mut out = Map::new();
            for (key, value) in map {
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                let (value, child_redacted) = redact_value(value, &child_path);
                redacted |= child_redacted;
                out.insert(key.clone(), value);
            }
            (Value::Object(out), redacted)
        }
        Value::Array(values) => {
            let mut redacted = false;
            let values = values
                .iter()
                .enumerate()
                .map(|(index, value)| {
                    let (value, child_redacted) = redact_value(value, &format!("{path}[{index}]"));
                    redacted |= child_redacted;
                    value
                })
                .collect();
            (Value::Array(values), redacted)
        }
        _ => (value.clone(), false),
    }
}

fn sanitize_string(value: &str, path: &str) -> (String, bool) {
    // Role policies describe identity metadata, and inline JWKS can contain symmetric keys.
    if path.starts_with("server.api_access.") || path.ends_with(".auth_jwt.jwks_json") {
        return ("[REDACTED]".into(), true);
    }
    let mut sanitized = value.to_string();
    let mut changed = false;

    // A URL userinfo component is a credential even when the surrounding field is not named
    // `password` or `token`. Keep the scheme/host shape useful for a diff, but never expose it.
    if let Some(scheme_end) = sanitized.find("://")
        && let Some(authority_end) = sanitized[scheme_end + 3..]
            .find(['/', '?', '#'])
            .map(|offset| scheme_end + 3 + offset)
            .or(Some(sanitized.len()))
    {
        let authority = &sanitized[scheme_end + 3..authority_end];
        if let Some(at) = authority.rfind('@') {
            let credential_start = scheme_end + 3;
            sanitized.replace_range(credential_start..=credential_start + at, "[REDACTED]@");
            changed = true;
        }
    }

    // Query strings are request data, not stable configuration identity. Strip them only from
    // URL/path-shaped values (or values explicitly carrying URI semantics) so regex `?` tokens
    // elsewhere retain their diagnostic meaning.
    let lower_path = path.to_ascii_lowercase();
    let path_is_uri = lower_path.contains("uri")
        || lower_path.contains("url")
        || lower_path.rsplit('.').next() == Some("addr");
    let looks_like_uri = sanitized.contains("://") || sanitized.starts_with('/');
    if let Some(query_start) = sanitized.find('?')
        && (looks_like_uri || path_is_uri)
    {
        sanitized.truncate(query_start);
        changed = true;
    }
    (sanitized, changed)
}

fn is_sensitive_segment(segment: &str) -> bool {
    let segment = segment.to_ascii_lowercase();
    segment.contains("password")
        || segment.contains("private_key")
        || segment.contains("secret")
        || segment.contains("token")
        || segment.contains("credential")
        || segment.contains("authorization")
        || segment.contains("cookie")
        || segment.contains("location")
        || segment.contains("key_file")
        || segment == "key_history"
        || segment.contains("cache_key")
        || segment.contains("replacement")
        || segment.contains("certificate")
        || segment.contains("trust_bundle")
        || segment == "htpasswd_file"
        || segment.contains("disk_dir")
        || segment == "headers"
        || segment == "body"
        || segment == "value"
        || segment == "preview_role"
        || segment == "jwks_json"
}

fn diff_category(path: &str) -> &'static str {
    let path = path.to_ascii_lowercase();
    if path.contains("route") || path.contains("rewrite") {
        "route"
    } else if path.contains("upstream")
        || path.contains("proxy_")
        || path.contains("fastcgi")
        || path.contains("uwsgi")
        || path.contains("scgi")
        || path.contains("memcached")
    {
        "forwarding"
    } else if path.contains("access") || path.contains("allowed_methods") || path.contains("spiffe")
    {
        "acl"
    } else if path.contains("auth") || path.contains("secure_link") {
        "authentication"
    } else if path.contains("cache") {
        "cache"
    } else if path.contains("tls") || path.contains("certificate") || path.contains("listener") {
        "tls"
    } else if path.contains("rate") || path.contains("conn_limit") {
        "rate_limit"
    } else {
        "other"
    }
}

fn compare_explanations(
    old: &RequestExplanation,
    new: &RequestExplanation,
    changes: &mut Vec<String>,
) {
    if old.listener != new.listener {
        changes.push("listener".into());
    }
    if old.listener_tls != new.listener_tls {
        changes.push("listener.tls".into());
    }
    if old.normalized_path != new.normalized_path {
        changes.push("normalized_path".into());
    }
    if old.method_allowed != new.method_allowed {
        changes.push("method_allowed".into());
    }
    match (&old.route, &new.route) {
        (None, None) => {}
        (Some(_), None) => changes.push("route:matched->unmatched".into()),
        (None, Some(_)) => changes.push("route:unmatched->matched".into()),
        (Some(old), Some(new)) => {
            if old.id != new.id {
                changes.push("route.id".into());
            }
            if old.forwarded_path != new.forwarded_path {
                changes.push("route.forwarded_path".into());
            }
            if old.action != new.action {
                changes.push("route.action".into());
            }
            if old.acl != new.acl {
                changes.push("route.acl".into());
            }
            if old.authentication != new.authentication {
                changes.push("route.authentication".into());
            }
            if old.cache != new.cache {
                changes.push("route.cache".into());
            }
            if old.tls != new.tls {
                changes.push("route.tls".into());
            }
            if old.rate_limit != new.rate_limit {
                changes.push("route.rate_limit".into());
            }
            if old.rewrite != new.rewrite {
                changes.push("route.rewrite".into());
            }
        }
    }
}

fn summarize_replay(replay: &[ReplayDifference], old: &Config, new: &Config) -> ReplaySummary {
    let mut summary = ReplaySummary {
        total: replay.len(),
        ..ReplaySummary::default()
    };
    for difference in replay {
        if difference.changes.is_empty() {
            summary.unchanged += 1;
        } else {
            summary.changed += 1;
        }
        let old_action = difference
            .old
            .route
            .as_ref()
            .map(|route| route.action.as_str());
        let new_action = difference
            .new
            .route
            .as_ref()
            .map(|route| route.action.as_str());
        if old_action != new_action
            && (old_action.is_some_and(is_upstream_action)
                || new_action.is_some_and(is_upstream_action))
        {
            summary.upstream_changed += 1;
        }
        let old_allowed = difference.old.method_allowed == Some(true);
        let new_allowed = difference.new.method_allowed == Some(true);
        let old_routed = difference.old.route.is_some();
        let new_routed = difference.new.route.is_some();
        let old_acl_allowed = difference
            .old
            .route
            .as_ref()
            .is_some_and(|route| route.acl == "allow" || route.acl.starts_with("allow ("));
        let new_acl_denied = difference
            .new
            .route
            .as_ref()
            .is_some_and(|route| route.acl.starts_with("deny"));
        if old_routed
            && old_allowed
            && old_acl_allowed
            && (!new_routed || !new_allowed || new_acl_denied)
        {
            summary.newly_rejected += 1;
        }
        if difference.old.route.is_none()
            || difference.new.route.is_none()
            || difference
                .old
                .warnings
                .iter()
                .chain(&difference.new.warnings)
                .any(|w| w.contains("multiple listeners") || w.contains("unknown"))
            || difference
                .old
                .route
                .as_ref()
                .is_some_and(|route| !route.dynamic.is_empty())
            || difference
                .new
                .route
                .as_ref()
                .is_some_and(|route| !route.dynamic.is_empty())
        {
            summary.indeterminate += 1;
        }
        if tls_weakened(old, &difference.old.listener, new, &difference.new.listener) {
            summary.tls_weakened += 1;
        }
    }
    summary
}

fn is_upstream_action(action: &str) -> bool {
    ["proxy ", "fast_cgi ", "uwsgi ", "scgi ", "memcached "]
        .iter()
        .any(|prefix| action.starts_with(prefix))
}

fn tls_weakened(old: &Config, old_id: &str, new: &Config, new_id: &str) -> bool {
    use gateaegis_tls::{MinTlsVersion, TlsProfileKind};
    fn limits(cfg: &Config, id: &str) -> Option<(u8, bool, bool)> {
        let l = cfg.listeners.iter().find(|l| l.id == id)?;
        let p = cfg.tls_profiles.get(l.tls_profile.as_ref()?)?;
        let k = match p.policy {
            TlsProfileKind::Compatible => 1,
            TlsProfileKind::HybridRequired => 2,
            TlsProfileKind::PqcStrict => 3,
        };
        Some((
            k,
            matches!(p.min_version, MinTlsVersion::Tls13),
            !p.allow_rsa_signing,
        ))
    }
    let Some((kind, v13, no_rsa)) = limits(old, old_id) else {
        return false;
    };
    limits(new, new_id).is_none_or(|(k, v, r)| k < kind || (v13 && !v) || (no_rsa && !r))
}

fn check_expectation(
    explanation: &RequestExplanation,
    expected: Option<&ReplayExpectation>,
) -> Vec<String> {
    let Some(expected) = expected else {
        return Vec::new();
    };
    let mut errors = Vec::new();
    let route = explanation.route.as_ref();
    if let Some(value) = &expected.route
        && route.map(|route| route.id.as_str()) != Some(value.as_str())
    {
        errors.push("route expectation failed".into());
    }
    if let Some(value) = &expected.forwarded_path
        && route.map(|route| route.forwarded_path.as_str()) != Some(value.as_str())
    {
        errors.push("forwarded_path expectation failed".into());
    }
    if let Some(value) = &expected.action
        && route.map(|route| route.action.as_str()) != Some(value.as_str())
    {
        errors.push("action expectation failed".into());
    }
    errors
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn config() -> Config {
        toml::from_str(
            r#"
[[listeners]]
id = "https"
bind = "127.0.0.1:8443"
protocol = "https"
tls_profile = "edge"

[tls_profiles.edge]
policy = "compatible"

[[routes]]
id = "api"
listener = "https"
host = "example.test"
path_prefix = "/api/"
strip_prefix = "/api"
allowed_methods = ["GET"]
action = { type = "proxy", upstream = "backend", cache = "edge" }

[[upstreams]]
id = "backend"
endpoints = [{ addr = "192.0.2.10:8080" }]

[caches.edge]
"#,
        )
        .expect("test TOML should parse")
    }

    #[test]
    fn explain_is_side_effect_free_and_reports_route() {
        let explanation = explain_request(
            &config(),
            ExplainRequest {
                listener: None,
                host: "example.test".into(),
                path: "/api/v1?a=1".into(),
                method: "GET".into(),
                client_ip: None,
            },
        )
        .expect("explain");
        let route = explanation.route.expect("route");
        assert_eq!(route.id, "api");
        assert_eq!(route.forwarded_path, "/v1");
        assert!(route.action.starts_with("proxy upstream=backend"));
        assert!(route.dynamic.iter().any(|entry| entry.contains("upstream")));
    }

    #[test]
    fn explains_inference_ceilings_without_model_or_tenant_membership() {
        let config = toml::from_str(include_str!("../../../examples/gateaegis.inference.toml"))
            .expect("parse inference example");
        let explanation = explain_request(
            &config,
            ExplainRequest {
                listener: Some("local".into()),
                host: "localhost".into(),
                path: "/v1/chat/completions".into(),
                method: "POST".into(),
                client_ip: None,
            },
        )
        .expect("explain inference");
        let text = serde_json::to_string(&explanation).expect("serialize explanation");
        assert!(text.contains("inference api=chat max_body_bytes=262144 max_input_tokens=8192"));
        assert!(text.contains("max_output_tokens=2048"));
        assert!(text.contains("max_output_tokens=2048 max_choices=1 max_in_flight=32"));
        assert!(text.contains("quota admission, and usage are determined at runtime"));
        for value in [
            "team_a",
            "team_b",
            "chat-small",
            "chat-large",
            "x-verified-tenant",
        ] {
            assert!(!text.contains(value));
        }
    }

    #[test]
    fn diff_redacts_secret_like_fields_and_replays() {
        let old = config();
        let mut new = old.clone();
        new.routes[0].allowed_methods = vec!["POST".into()];
        new.routes[0]
            .proxy_set_headers
            .insert("Authorization".into(), "Bearer super-secret".into());
        let cases = vec![ReplayCase {
            listener: None,
            host: "example.test".into(),
            path: "/api/v1".into(),
            method: "GET".into(),
            client_ip: None,
            expect: None,
        }];
        let report = diff_configurations(&old, &new, &cases).expect("diff");
        assert!(
            report
                .changes
                .iter()
                .any(|change| change.path.contains("allowed_methods"))
        );
        let header_change = report
            .changes
            .iter()
            .find(|change| change.path.contains("proxy_set_headers"))
            .expect("header change");
        assert_eq!(header_change.new, Value::String("[REDACTED]".into()));
        assert!(
            !serde_json::to_string(&report)
                .expect("JSON")
                .contains("super-secret")
        );
        assert!(report.replay[0].changes.contains(&"method_allowed".into()));
        assert_eq!(report.replay[0].request.path, "/api/v1");
        assert_eq!(report.summary.total, 1);
        assert_eq!(report.summary.changed, 1);
        assert_eq!(report.summary.newly_rejected, 1);
    }

    #[test]
    fn diff_redacts_audit_key_history_changes_and_additions() {
        let empty = config();
        let mut old = empty.clone();
        let audit = crate::audit_log::AuditLogConfig {
            path: "journal/audit.jsonl".into(),
            key_file: "keys/current.key".into(),
            lifecycle: Some(Box::new(crate::audit_log::AuditLifecycleConfig {
                max_segment_bytes: 16384,
                max_age_seconds: 3600,
                checkpoint_file: "checkpoints/head".into(),
                archive_directory: None,
                retain_seconds: None,
                key_history: vec!["synthetic-old-audit-key.key".into()],
            })),
        };
        old.server.audit_log = Some(audit);
        let mut new = old.clone();
        new.server
            .audit_log
            .as_mut()
            .expect("audit config")
            .lifecycle
            .as_mut()
            .expect("lifecycle config")
            .key_history = vec![
            "synthetic-new-audit-key.key".into(),
            "synthetic-staged-audit-key.key".into(),
        ];
        let changed = diff_configurations(&old, &new, &[]).expect("diff");
        let key_changes: Vec<_> = changed
            .changes
            .iter()
            .filter(|change| {
                change
                    .path
                    .starts_with("server.audit_log.lifecycle.key_history")
            })
            .collect();
        assert_eq!(key_changes.len(), 2);
        for change in key_changes {
            assert!(change.redacted);
            assert_eq!(change.old, "[REDACTED]");
            assert_eq!(change.new, "[REDACTED]");
        }
        let added = diff_configurations(&empty, &new, &[]).expect("added audit config");
        for report in [changed, added] {
            assert!(
                !serde_json::to_string(&report)
                    .expect("JSON")
                    .contains("-audit-key.key")
            );
        }
    }

    #[test]
    fn expectation_mismatch_is_explicit() {
        let cases = vec![ReplayCase {
            listener: None,
            host: "example.test".into(),
            path: "/api/v1".into(),
            method: "GET".into(),
            client_ip: None,
            expect: Some(ReplayExpectation {
                route: Some("wrong".into()),
                ..ReplayExpectation::default()
            }),
        }];
        let report = verify_expectations(&config(), &cases).expect("verify");
        assert!(!report.checks[0].passed);
    }

    #[test]
    fn duplicate_and_priority_routes_are_reported_as_unreachable() {
        let mut config = config();
        config.routes.push(RouteConfig {
            id: Some("duplicate".into()),
            listener: "https".into(),
            host: "example.test".into(),
            path_prefix: Some("/api/".into()),
            action: RouteAction::FixedResponse {
                status: 200,
                body: "duplicate".into(),
                content_type: "text/plain".into(),
            },
            ..RouteConfig::default()
        });
        config.routes.push(RouteConfig {
            id: Some("priority".into()),
            listener: "https".into(),
            host: "example.test".into(),
            path_prefix_priority: Some("/".into()),
            action: RouteAction::FixedResponse {
                status: 200,
                body: "priority".into(),
                content_type: "text/plain".into(),
            },
            ..RouteConfig::default()
        });
        config.routes.push(RouteConfig {
            id: Some("regex-after-priority".into()),
            listener: "https".into(),
            host: "example.test".into(),
            path_regex: Some(r"^/legacy/".into()),
            action: RouteAction::FixedResponse {
                status: 200,
                body: "regex".into(),
                content_type: "text/plain".into(),
            },
            ..RouteConfig::default()
        });
        let diagnostics = inspect_config(&config).expect("diagnostics");
        assert!(diagnostics.iter().any(|item| {
            item.code == "ROUTE_SHADOWED_DUPLICATE" && item.route.as_deref() == Some("duplicate")
        }));
        assert!(diagnostics.iter().any(|item| {
            item.code == "ROUTE_SHADOWED_PRIORITY_PREFIX"
                && item.route.as_deref() == Some("regex-after-priority")
        }));
    }

    #[test]
    fn replay_compares_typed_policies_and_requires_migration_evidence() {
        let current = config();
        let mut strict = current.clone();
        strict.tls_profiles.get_mut("edge").expect("profile").policy =
            gateaegis_tls::TlsProfileKind::PqcStrict;
        assert!(tls_weakened(&strict, "https", &current, "https"));
        assert!(!tls_weakened(&current, "https", &strict, "https"));
        let cases =
            parse_replay_jsonl(r#"{"host":"example.test:443","path":"/api/v1","method":"GET"}"#)
                .expect("case");
        let report = verify_expectations(&current, &cases).expect("verify");
        assert!(!report.checks[0].passed);
        assert!(verify_expectations(&current, &[]).is_err());
        assert!(normalize_host("name@host.example").is_err());
    }

    #[test]
    fn diff_sanitizes_url_credentials_and_query_strings() {
        let (value, redacted) = sanitize_string(
            "https://user:password@example.test/path?token=super-secret",
            "upstreams[0].addr",
        );
        assert_eq!(value, "https://[REDACTED]@example.test/path");
        assert!(redacted);
    }
}
