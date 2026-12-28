//! Failure responses for explicitly configured, single-attempt proxy operations.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, PoisonError},
};

use bytes::Bytes;
use gateaegis_tls::PeerChainPosture;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{
    DecisionTag, Error,
    acl::RewriteFlag,
    body::{GateBody, RequestBody},
    config::{Config, RouteAction},
    handler::ConnectionInfo,
    proxy::UpstreamHttpVersion,
};

/// Continuity rules keyed by explicit route ID and exact HTTP method.
pub type ContinuityConfig = BTreeMap<String, BTreeMap<String, ContinuityRule>>;

/// A configured operation forwards at most one upstream HTTP request.
/// A mutation with an uncertain result returns problem details for HTTP or status UNKNOWN
/// for gRPC and gRPC-Web.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContinuityRule {
    /// Public plain text for anonymous, bodyless GET when the origin cannot be reached.
    /// Requires an H1, H2, or auto upstream and a route whose content and paths are public.
    /// Requests with credentials, a query, a referrer, or forwarding headers are excluded.
    /// An HTTP/3 client request must have reached a clean end without body data or trailers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    /// Exclusive expiry of the public notice as an RFC 3339 timestamp.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub notice_until: Option<OffsetDateTime>,
}

pub(crate) fn validate(config: &Config) -> Result<(), Error> {
    for (id, methods) in &config.server.continuity {
        let error =
            |detail: &str| Error::ConfigValidation(format!("server.continuity.{id}: {detail}"));
        let mut routes = config.routes.iter().filter(|r| r.id.as_ref() == Some(id));
        let route = routes
            .next()
            .filter(|_| routes.next().is_none() && !id.trim().is_empty())
            .ok_or_else(|| error("requires a unique, explicit route ID"))?;
        let RouteAction::Proxy {
            upstream,
            cache: None,
        } = &route.action
        else {
            return Err(error("requires an uncached fixed-upstream proxy"));
        };
        if route.upstream_var.is_some()
            || route.mirror.is_some()
            || route
                .rewrites
                .iter()
                .any(|rewrite| rewrite.flag != RewriteFlag::Break)
            || !route.try_files.is_empty()
            || !route.wasm_plugins.is_empty()
            || !route.error_pages.is_empty()
            || !config.server.error_pages.is_empty()
        {
            return Err(error(
                "requires an uncached fixed-upstream proxy without rewrite redirects, mirrors, plugins, or error pages",
            ));
        }
        if methods.is_empty() {
            return Err(error("requires at least one HTTP method"));
        }
        for (method, rule) in methods {
            if Method::from_bytes(method.as_bytes()).is_err()
                || method == Method::CONNECT.as_str()
                || method.bytes().any(|b| b.is_ascii_lowercase())
                || (!route.allowed_methods.is_empty() && !route.allowed_methods.contains(method))
            {
                return Err(error(&format!(
                    "invalid or disallowed HTTP method '{method}'"
                )));
            }
            if rule.notice.is_none() && rule.notice_until.is_none() {
                continue;
            }
            if route.propagate_pqc_headers {
                return Err(error(
                    "public notice is incompatible with propagate_pqc_headers",
                ));
            }
            if config.upstreams.iter().any(|up| {
                &up.id == upstream
                    && !matches!(
                        up.http_version,
                        UpstreamHttpVersion::H1
                            | UpstreamHttpVersion::H2
                            | UpstreamHttpVersion::Auto
                    )
            }) {
                return Err(error(
                    "public notice requires an upstream http_version of h1, h2, or auto",
                ));
            }
            let public = route.auth_basic.is_none()
                && route.auth_request.is_none()
                && route.auth_jwt.is_none()
                && route.secure_link.is_none()
                && route.signed_cookie.is_none()
                && route.allowed_spiffe_ids.is_empty()
                && route.allowed_spiffe_trust_domains.is_empty()
                && config.listeners.iter().any(|listener| {
                    listener.id == route.listener && listener.client_auth_trust_bundle.is_none()
                });
            if method != Method::GET.as_str()
                || !public
                || rule.notice_until.is_none()
                || rule.notice.as_ref().is_none_or(|text| {
                    text.trim().is_empty()
                        || text.len() > 16 * 1024
                        || text
                            .chars()
                            .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
                })
            {
                return Err(error(
                    "notice and RFC 3339 notice_until require a public GET and 1–16384 bytes of plain text",
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn rule<'a>(
    config: &'a ContinuityConfig,
    route_id: &str,
    method: &Method,
) -> Option<&'a ContinuityRule> {
    config.get(route_id)?.get(method.as_str())
}

/// Unknown headers can carry application credentials or personal information.
pub(crate) fn public_header(name: &HeaderName, value: &HeaderValue) -> bool {
    if value.is_sensitive() {
        return false;
    }
    match name.as_str() {
        "accept" => value.to_str().is_ok_and(|value| {
            let mut accepts_page = false;
            let known_types = value.split(',').all(|item| {
                let media_type = item.split(';').next().unwrap_or_default().trim();
                match media_type.to_ascii_lowercase().as_str() {
                    "*/*" | "text/*" | "text/html" | "text/plain" | "application/xhtml+xml" => {
                        accepts_page = true;
                        true
                    }
                    "application/xml"
                    | "application/signed-exchange"
                    | "image/avif"
                    | "image/webp"
                    | "image/apng" => true,
                    _ => false,
                }
            });
            known_types && accepts_page
        }),
        "connection" => value.to_str().is_ok_and(|value| {
            value.split(',').all(|item| {
                item.trim().eq_ignore_ascii_case("keep-alive")
                    || item.trim().eq_ignore_ascii_case("close")
            })
        }),
        "priority" => value.to_str().is_ok_and(|value| {
            value.split(',').all(|item| {
                matches!(
                    item.trim().as_bytes(),
                    b"i" | b"i=?0" | b"i=?1" | [b'u', b'=', b'0'..=b'7']
                )
            })
        }),
        "te" => value
            .as_bytes()
            .trim_ascii()
            .eq_ignore_ascii_case(b"trailers"),
        "accept-encoding"
        | "accept-language"
        | "cache-control"
        | "host"
        | "pragma"
        | "sec-ch-ua"
        | "sec-ch-ua-mobile"
        | "sec-ch-ua-platform"
        | "sec-fetch-dest"
        | "sec-fetch-mode"
        | "sec-fetch-site"
        | "sec-fetch-user"
        | "upgrade-insecure-requests"
        | "user-agent" => true,
        "content-length" => value.as_bytes() == b"0",
        _ => false,
    }
}

/// Inspect the original wire request before sanitization, authentication and routing.
pub(crate) fn public_request(req: &Request<RequestBody>, conn: &ConnectionInfo) -> bool {
    *req.method() == Method::GET
        && (req.body().is_known_empty() || req.extensions().get::<H3KnownEmpty>().is_some())
        && req.uri().query().is_none()
        && req
            .uri()
            .authority()
            .is_none_or(|authority| !authority.as_str().contains('@'))
        && conn
            .tls
            .as_ref()
            .is_none_or(|tls| tls.peer_chain_posture == PeerChainPosture::None)
        && req
            .headers()
            .iter()
            .all(|(name, value)| public_header(name, value))
}

/// The HTTP/3 receiver observed a clean EOF with no DATA payload or trailers.
#[derive(Clone)]
pub(crate) struct H3KnownEmpty;

pub(crate) fn grpc_content_type(headers: &HeaderMap) -> Option<HeaderValue> {
    let value = headers.get(header::CONTENT_TYPE)?.to_str().ok()?;
    let media_type = value.split(';').next()?.trim();
    let base = media_type.split('+').next()?;
    matches!(
        base.to_ascii_lowercase().as_str(),
        "application/grpc" | "application/grpc-web" | "application/grpc-web-text"
    )
    .then(|| HeaderValue::from_str(media_type).ok())
    .flatten()
}

pub(crate) fn is_upgrade(headers: &HeaderMap) -> bool {
    headers
        .iter()
        .any(|(name, value)| is_upgrade_header(name, value))
}

pub(crate) fn is_upgrade_header(name: &HeaderName, value: &HeaderValue) -> bool {
    *name == header::UPGRADE
        || (*name == header::CONNECTION
            && value
                .as_bytes()
                .split(|&b| b == b',')
                .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade")))
}

/// Transport progress for a single request, shared only with that request's dispatcher.
#[derive(Clone, Default)]
pub(crate) struct Attempt(Arc<Mutex<Phase>>);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Phase {
    #[default]
    BeforeSend,
    ConnectFailed,
    PossiblySent,
    HeadersReceived,
}

impl Attempt {
    pub(crate) fn connect_failed(&self) {
        self.advance(Phase::BeforeSend, Phase::ConnectFailed);
    }

    pub(crate) fn possibly_sent(&self) {
        let mut phase = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if *phase != Phase::HeadersReceived {
            *phase = Phase::PossiblySent;
        }
    }

    pub(crate) fn headers_received(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Phase::HeadersReceived;
    }

    fn advance(&self, from: Phase, to: Phase) {
        let mut phase = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if *phase == from {
            *phase = to;
        }
    }

    pub(crate) fn on_failure(
        &self,
        rule: &ContinuityRule,
        method: &Method,
        public: bool,
        now: OffsetDateTime,
        (status, mut fallback): (StatusCode, Response<GateBody>),
        grpc_content_type: Option<HeaderValue>,
    ) -> Response<GateBody> {
        if fallback.extensions().get::<DecisionTag>().is_some()
            || !matches!(
                status,
                StatusCode::BAD_GATEWAY
                    | StatusCode::GATEWAY_TIMEOUT
                    | StatusCode::SERVICE_UNAVAILABLE
            )
        {
            return fallback;
        }
        let phase = *self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match phase {
            Phase::ConnectFailed if public && rule.notice_until.is_some_and(|end| now < end) => {
                if let Some(notice) = &rule.notice {
                    let mut response = generated_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        HeaderValue::from_static("text/plain; charset=utf-8"),
                        Bytes::copy_from_slice(notice.as_bytes()),
                        "public_notice",
                    );
                    response
                        .headers_mut()
                        .insert("x-gateaegis-notice", HeaderValue::from_static("1"));
                    return response;
                }
            }
            Phase::PossiblySent
                if !matches!(
                    *method,
                    Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
                ) =>
            {
                if let Some(content_type) = grpc_content_type {
                    return grpc_result_unknown(content_type);
                }
                return generated_response(
                    status,
                    HeaderValue::from_static("application/problem+json"),
                    Bytes::from_static(br#"{"code":"result_unknown","detail":"Check the result before resubmitting."}"#),
                    "result_unknown",
                );
            }
            Phase::HeadersReceived => return fallback,
            _ => {}
        }
        fallback.extensions_mut().insert(DecisionTag("unavailable"));
        fallback
    }
}

fn generated_response(
    status: StatusCode,
    content_type: HeaderValue,
    body: Bytes,
    reason: &'static str,
) -> Response<GateBody> {
    let mut response = Response::new(GateBody::full(body));
    *response.status_mut() = status;
    response.extensions_mut().insert(DecisionTag(reason));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, content_type);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn grpc_result_unknown(content_type: HeaderValue) -> Response<GateBody> {
    // Both gRPC and gRPC-Web support a trailers-only response with status in the header block.
    let mut response =
        generated_response(StatusCode::OK, content_type, Bytes::new(), "result_unknown");
    let headers = response.headers_mut();
    headers.insert("grpc-status", HeaderValue::from_static("2"));
    headers.insert(
        "grpc-message",
        HeaderValue::from_static("Check the result before resubmitting."),
    );
    response
}

pub(crate) fn is_generated(response: &Response<GateBody>) -> bool {
    matches!(
        response.extensions().get::<DecisionTag>(),
        Some(DecisionTag("public_notice" | "result_unknown"))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notice_expires_at_the_exact_instant() {
        let end = OffsetDateTime::UNIX_EPOCH;
        let rule = ContinuityRule {
            notice: Some("Service unavailable".into()),
            notice_until: Some(end),
        };
        let attempt = Attempt::default();
        attempt.connect_failed();
        for (now, status, reason) in [
            (
                end - time::Duration::nanoseconds(1),
                StatusCode::SERVICE_UNAVAILABLE,
                "public_notice",
            ),
            (end, StatusCode::BAD_GATEWAY, "unavailable"),
            (
                end + time::Duration::nanoseconds(1),
                StatusCode::BAD_GATEWAY,
                "unavailable",
            ),
        ] {
            let mut fallback = Response::new(GateBody::empty());
            *fallback.status_mut() = StatusCode::BAD_GATEWAY;
            let response = attempt.on_failure(
                &rule,
                &Method::GET,
                true,
                now,
                (fallback.status(), fallback),
                None,
            );
            assert_eq!(response.status(), status);
            assert_eq!(
                response.extensions().get::<DecisionTag>(),
                Some(&DecisionTag(reason))
            );
        }
    }

    #[test]
    fn transport_progress_preserves_prior_decisions_and_received_headers() {
        let attempt = Attempt::default();
        let classify = |status, reason| {
            let mut fallback = Response::new(GateBody::empty());
            *fallback.status_mut() = status;
            if let Some(reason) = reason {
                fallback.extensions_mut().insert(DecisionTag(reason));
            }
            attempt.on_failure(
                &ContinuityRule::default(),
                &Method::DELETE,
                false,
                OffsetDateTime::UNIX_EPOCH,
                (status, fallback),
                None,
            )
        };
        let tag =
            |response: Response<GateBody>| response.extensions().get::<DecisionTag>().copied();
        assert_eq!(
            tag(classify(StatusCode::GONE, Some("closed"))),
            Some(DecisionTag("closed"))
        );
        assert_eq!(tag(classify(StatusCode::GONE, None)), None);
        assert_eq!(
            tag(classify(StatusCode::BAD_GATEWAY, None)),
            Some(DecisionTag("unavailable"))
        );
        attempt.possibly_sent();
        attempt.connect_failed();
        assert_eq!(
            tag(classify(StatusCode::BAD_GATEWAY, None)),
            Some(DecisionTag("result_unknown"))
        );
        attempt.headers_received();
        assert_eq!(tag(classify(StatusCode::BAD_GATEWAY, None)), None);
    }
}
