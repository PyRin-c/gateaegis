//! Role checks for explicitly configured HTTP methods on named routes.

use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
};

use http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, header};
use serde::{Deserialize, Serialize};

use crate::{
    DecisionTag, Error,
    acl::AddHeaderConfig,
    auth::is_reserved_auth_output_header,
    body::GateBody,
    config::{Config, RouteAction, RouteConfig},
    http_sec::parse_authority,
    traffic::{CorsConfig, maybe_handle_cors_preflight},
};

/// Access policies indexed by explicit route ID and case-sensitive HTTP method.
pub type ApiAccess = BTreeMap<String, MethodPolicies>;

/// Explicit HTTP methods and their role policies for one route.
pub type MethodPolicies = BTreeMap<String, MethodPolicy>;

const PREFLIGHT_METHOD: &str = "access-control-request-method";

/// A request needs one of these exact roles from the specified verified auth output.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MethodPolicy {
    /// Output header assigned by either `auth_jwt.forward_claims` or `auth_request.copy_headers`.
    pub role_header: String,
    /// Non-empty list of case-sensitive role tokens. Whitespace, list separators and quotes
    /// are rejected.
    pub roles: Vec<String>,
}

pub(crate) fn validate(config: &Config) -> Result<(), Error> {
    if config.server.api_access.is_empty() {
        return Ok(());
    }
    let by_id: HashMap<_, _> = config
        .routes
        .iter()
        .filter_map(|route| Some((route.id.as_deref()?, route)))
        .collect();

    for (id, methods) in &config.server.api_access {
        let err = |detail| Error::ConfigValidation(format!("server.api_access.{id}: {detail}"));
        // The normal route validator rejects duplicate explicit IDs and implicit ID collisions.
        let route = by_id
            .get(id.as_str())
            .ok_or_else(|| err("requires an explicit route ID"))?;
        if methods.is_empty() {
            return Err(err("configure at least one method"));
        }
        if !supported_route(route) || !config.server.error_pages.is_empty() {
            return Err(err(
                "requires a fixed response, static files, or a fixed uncached upstream without rewrites, internal fallbacks, mirroring, WASM, or custom error pages",
            ));
        }
        if let Some(cors) = &route.cors {
            if methods.contains_key("OPTIONS") {
                return Err(err(
                    "routes.cors cannot be used with a protected OPTIONS operation",
                ));
            }
            if cors
                .allow_methods
                .iter()
                .any(|method| method == "*" || !methods.contains_key(method))
            {
                return Err(err(
                    "cors.allow_methods must explicitly list uppercase API policy methods only, for example allow_methods = [\"GET\"] for a GET-only API",
                ));
            }
        }
        if let Some(jwt) = &route.auth_jwt
            && (jwt.allow_no_exp
                || !jwt.issuer.as_deref().is_some_and(nonblank)
                || !jwt.audience.as_deref().is_some_and(nonblank))
        {
            return Err(err(
                "auth_jwt requires issuer, audience, and mandatory expiration",
            ));
        }
        for (method, policy) in methods {
            if !supported_method(route, method) {
                return Err(Error::ConfigValidation(format!(
                    "server.api_access.{id}.{method}: method must be uppercase and supported by the route",
                )));
            }
            if !verified_role_header(route, &policy.role_header) {
                return Err(err(
                    "role_header must name exactly one verified JWT or auth subrequest output",
                ));
            }
            if policy.roles.is_empty() || !policy.roles.iter().all(|role| valid_role(role)) {
                return Err(err(
                    "roles must contain non-empty, unambiguous single values",
                ));
            }
        }
    }
    Ok(())
}

fn nonblank(value: &str) -> bool {
    !value.is_empty() && value.trim() == value
}

fn supported_route(route: &RouteConfig) -> bool {
    let built_in = match route.action {
        RouteAction::FixedResponse { status, .. } => status >= 200,
        RouteAction::StaticFiles { .. } | RouteAction::Proxy { cache: None, .. } => true,
        _ => false,
    };
    built_in
        && route.rewrites.is_empty()
        && route.try_files.is_empty()
        && route.mirror.is_none()
        && route.wasm_plugins.is_empty()
        && route.upstream_var.is_none()
        && route.error_pages.is_empty()
        && !route.proxy_set_headers.iter().any(|(name, value)| {
            !value.is_empty()
                && (name.eq_ignore_ascii_case("upgrade") || name.eq_ignore_ascii_case("connection"))
        })
}

fn supported_method(route: &RouteConfig, method: &str) -> bool {
    method != "CONNECT"
        && !method.bytes().any(|byte| byte.is_ascii_lowercase())
        && Method::from_bytes(method.as_bytes()).is_ok()
        && (!matches!(route.action, RouteAction::StaticFiles { .. })
            || matches!(method, "GET" | "HEAD"))
        && (route.allowed_methods.is_empty()
            || route
                .allowed_methods
                .iter()
                .any(|allowed| allowed.trim() == method))
}

fn verified_role_header(route: &RouteConfig, name: &str) -> bool {
    let Ok(header) = HeaderName::from_bytes(name.as_bytes()) else {
        return false;
    };
    if is_reserved_auth_output_header(header.as_str())
        || route
            .auth_basic
            .as_ref()
            .and_then(|auth| auth.user_header.as_deref())
            .is_some_and(|output| output.eq_ignore_ascii_case(name))
        || route
            .auth_jwt
            .as_ref()
            .and_then(|auth| auth.header_name.as_deref())
            .is_some_and(|input| input.eq_ignore_ascii_case(name))
        || route
            .proxy_set_headers
            .keys()
            .any(|key| key.eq_ignore_ascii_case(name))
    {
        return false;
    }
    let claims = route
        .auth_jwt
        .iter()
        .flat_map(|auth| auth.forward_claims.values());
    let copies = route
        .auth_request
        .iter()
        .flat_map(|auth| &auth.copy_headers);
    claims
        .chain(copies)
        .filter(|output| output.eq_ignore_ascii_case(name))
        .count()
        == 1
}

fn valid_role(role: &str) -> bool {
    !role.is_empty()
        && role
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !b",;|\"\\".contains(&byte))
}

pub(crate) fn role_allowed(policy: &MethodPolicy, headers: &HeaderMap) -> bool {
    let mut roles = headers.get_all(policy.role_header.as_str()).iter();
    let Some(role) = roles.next().and_then(|value| value.to_str().ok()) else {
        return false;
    };
    roles.next().is_none() && valid_role(role) && policy.roles.iter().any(|allowed| allowed == role)
}

pub(crate) fn is_cors_preflight(method: &Method, headers: &HeaderMap) -> bool {
    *method == Method::OPTIONS && headers.contains_key(PREFLIGHT_METHOD)
}

pub(crate) fn cors_preflight(
    cors: &CorsConfig,
    methods: &MethodPolicies,
    headers: &HeaderMap,
) -> Response<GateBody> {
    if single_header(headers, header::ORIGIN.as_str()).is_some_and(valid_origin)
        && single_header(headers, PREFLIGHT_METHOD).is_some_and(|method| {
            methods.contains_key(method)
                && cors.allow_methods.iter().any(|allowed| allowed == method)
        })
        && let Some(response) = maybe_handle_cors_preflight(cors, &Method::OPTIONS, headers)
    {
        return response;
    }
    let mut response = Response::new(GateBody::empty());
    *response.status_mut() = StatusCode::FORBIDDEN;
    response
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn valid_origin(origin: &str) -> bool {
    origin == "null"
        || origin.split_once("://").is_some_and(|(scheme, authority)| {
            let mut scheme = scheme.bytes();
            scheme.next().is_some_and(|byte| byte.is_ascii_alphabetic())
                && scheme.all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
                && authority.trim() == authority
                && parse_authority(authority).is_ok()
        })
}

pub(crate) fn is_cors_response_header(name: &str) -> bool {
    const PREFIX: &str = "access-control-";
    name.eq_ignore_ascii_case("timing-allow-origin")
        || name
            .get(..PREFIX.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(PREFIX))
}

/// Preserve the CORS helper's decision on local preflight responses.
pub(crate) fn cors_header_rules(
    preflight: bool,
    rules: &[AddHeaderConfig],
) -> Cow<'_, [AddHeaderConfig]> {
    if preflight && rules.iter().any(|rule| is_cors_response_header(&rule.name)) {
        Cow::Owned(
            rules
                .iter()
                .filter(|rule| !is_cors_response_header(&rule.name))
                .cloned()
                .collect(),
        )
    } else {
        Cow::Borrowed(rules)
    }
}

pub(crate) fn method_denied(methods: &MethodPolicies) -> Response<GateBody> {
    let mut response = denied(
        StatusCode::METHOD_NOT_ALLOWED,
        "method not allowed",
        "method_denied",
    );
    // The validated keys are HTTP method tokens. The list describes the policy
    // even when an earlier route restriction has already rejected the method.
    let methods = methods
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    if let Ok(allow) = HeaderValue::from_str(&methods) {
        response.headers_mut().insert(header::ALLOW, allow);
    }
    response
}

pub(crate) fn role_denied() -> Response<GateBody> {
    denied(StatusCode::FORBIDDEN, "access denied", "role_denied")
}

fn denied(status: StatusCode, message: &'static str, reason: &'static str) -> Response<GateBody> {
    let mut response = Response::new(GateBody::full(bytes::Bytes::from_static(
        message.as_bytes(),
    )));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.extensions_mut().insert(DecisionTag(reason));
    response
}

pub(crate) fn prevent_shared_caching(response: &mut Response<GateBody>) {
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.remove(header::EXPIRES);
    headers.remove("cdn-cache-control");
    headers.remove("surrogate-control");
}
