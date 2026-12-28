//! Per-method publication windows and authenticated previews.

use std::collections::BTreeMap;

use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{
    DecisionTag, Error,
    body::GateBody,
    config::{Config, RouteAction, RouteConfig},
};

/// An explicit route ID mapped to its allowed HTTP methods and their windows.
pub type Publication = BTreeMap<String, PublicationMethods>;

/// An empty window for a listed method allows it indefinitely.
pub type PublicationMethods = BTreeMap<String, PublicationWindow>;

/// Optional RFC 3339 bounds. Each supplied bound must be later than the preceding one.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationWindow {
    /// Inclusive opening instant.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "time::serde::rfc3339::option::serialize",
        deserialize_with = "deserialize_bound"
    )]
    pub starts_at: Option<OffsetDateTime>,
    /// Exclusive closing instant, from which requests receive 410.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "time::serde::rfc3339::option::serialize",
        deserialize_with = "deserialize_bound"
    )]
    pub ends_at: Option<OffsetDateTime>,
    /// Exclusive retirement instant, from which requests receive 404.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "time::serde::rfc3339::option::serialize",
        deserialize_with = "deserialize_bound"
    )]
    pub retire_at: Option<OffsetDateTime>,
    /// Single exact verified role permitted to preview GET before opening.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_role: Option<String>,
    /// Request header supplied by exactly one configured JWT claim or auth subrequest header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_header: Option<String>,
}

fn deserialize_bound<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<OffsetDateTime>, D::Error> {
    let raw = String::deserialize(deserializer)?;
    if !matches!(raw.as_bytes().get(10), Some(b'T' | b't')) {
        return Err(serde::de::Error::custom("expected an RFC 3339 timestamp"));
    }
    OffsetDateTime::parse(&raw, &time::format_description::well_known::Rfc3339)
        .map(Some)
        .map_err(serde::de::Error::custom)
}

pub(crate) fn validate(config: &Config) -> Result<(), Error> {
    for (id, methods) in &config.server.publication {
        let error =
            |detail: &str| Error::ConfigValidation(format!("server.publication.{id}: {detail}"));
        let mut routes = config
            .routes
            .iter()
            .filter(|route| route.id.as_ref() == Some(id));
        let route = routes
            .next()
            .filter(|_| routes.next().is_none())
            .ok_or_else(|| error("requires a unique explicit route ID"))?;
        if !matches!(
            route.action,
            RouteAction::Proxy { cache: None, .. }
                | RouteAction::StaticFiles { .. }
                | RouteAction::FixedResponse { .. }
        ) || !route.rewrites.is_empty()
            || !route.try_files.is_empty()
            || !route.error_pages.is_empty()
            || !config.server.error_pages.is_empty()
            || route.upstream_var.is_some()
            || route.mirror.is_some()
            || !route.wasm_plugins.is_empty()
        {
            return Err(error(
                "requires a fixed response, static files or an uncached proxy, without rewrites, try_files, error pages, dynamic upstreams, mirrors or WASM hooks",
            ));
        }
        if methods.is_empty() {
            return Err(error("requires at least one explicit HTTP method"));
        }
        for (name, window) in methods {
            window.validate(route, name).map_err(|detail| {
                Error::ConfigValidation(format!("server.publication.{id}.{name}: {detail}"))
            })?;
        }
    }
    Ok(())
}

fn has_single_source(route: &RouteConfig, name: &str) -> bool {
    let jwt = route
        .auth_jwt
        .iter()
        .flat_map(|auth| auth.forward_claims.values());
    let subrequest = route
        .auth_request
        .iter()
        .flat_map(|auth| &auth.copy_headers);
    !route
        .auth_basic
        .as_ref()
        .and_then(|auth| auth.user_header.as_deref())
        .is_some_and(|header| header.eq_ignore_ascii_case(name))
        && jwt
            .chain(subrequest)
            .filter(|header| header.eq_ignore_ascii_case(name))
            .count()
            == 1
}

impl PublicationWindow {
    fn validate(&self, route: &RouteConfig, name: &str) -> Result<(), &'static str> {
        if name.bytes().any(|byte| byte.is_ascii_lowercase()) {
            return Err("HTTP method must use uppercase letters");
        }
        let method = Method::from_bytes(name.as_bytes()).map_err(|_| "invalid HTTP method")?;
        if method == Method::CONNECT
            || (matches!(route.action, RouteAction::StaticFiles { .. })
                && !matches!(method, Method::GET | Method::HEAD))
            || (!route.allowed_methods.is_empty()
                && !route.allowed_methods.iter().any(|allowed| allowed == name))
        {
            return Err("method must be supported by the route and permitted by allowed_methods");
        }
        let mut bounds = [self.starts_at, self.ends_at, self.retire_at]
            .into_iter()
            .flatten();
        if let Some(first) = bounds.next()
            && bounds
                .try_fold(first, |prev, next| (prev < next).then_some(next))
                .is_none()
        {
            return Err("starts_at, ends_at and retire_at must be strictly ascending by instant");
        }
        match (self.preview_role.as_deref(), self.role_header.as_deref()) {
            (None, None) => Ok(()),
            (Some(role), Some(name))
                if method == Method::GET
                    && self.starts_at.is_some()
                    && !role.is_empty()
                    && role.trim() == role
                    && !role.contains(',')
                    && HeaderValue::from_str(role).is_ok()
                    && header::HeaderName::from_bytes(name.as_bytes()).is_ok()
                    && has_single_source(route, name) =>
            {
                Ok(())
            }
            _ => Err(
                "preview requires a scheduled GET with preview_role and a role_header from exactly one verified source",
            ),
        }
    }

    pub(crate) fn decide(
        &self,
        headers: &HeaderMap,
        now: OffsetDateTime,
    ) -> Result<Admission, Rejection> {
        let mut deadline = Deadline {
            ends_at: self.ends_at,
            retire_at: self.retire_at,
            preview_until: None,
        };
        if let Some(why) = deadline.expired_at(now) {
            return Err(why);
        }
        if let Some(start) = self.starts_at.filter(|&start| now < start) {
            if !self.matches_role(headers) {
                return Err(Rejection::NotStarted);
            }
            deadline.preview_until = Some(start);
        }
        Ok(Admission {
            preview: deadline.preview_until.is_some(),
            deadline: (deadline != Deadline::default()).then_some(deadline),
        })
    }

    fn matches_role(&self, headers: &HeaderMap) -> bool {
        let (Some(name), Some(role)) = (&self.role_header, &self.preview_role) else {
            return false;
        };
        let mut values = headers.get_all(name).iter();
        values.next().is_some_and(|value| {
            value.as_bytes() == role.as_bytes() && !value.as_bytes().contains(&b',')
        }) && values.next().is_none()
    }
}

pub(crate) struct Admission {
    pub(crate) preview: bool,
    pub(crate) deadline: Option<Deadline>,
}

/// Bounds captured from the request's validated snapshot and carried to the upstream send path.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Deadline {
    ends_at: Option<OffsetDateTime>,
    retire_at: Option<OffsetDateTime>,
    preview_until: Option<OffsetDateTime>,
}

impl Deadline {
    pub(crate) fn expired_at(self, now: OffsetDateTime) -> Option<Rejection> {
        if self.retire_at.is_some_and(|retire| now >= retire) {
            Some(Rejection::Retired)
        } else if self.ends_at.is_some_and(|end| now >= end) {
            Some(Rejection::Closed)
        } else if self.preview_until.is_some_and(|start| now >= start) {
            Some(Rejection::NotStarted)
        } else {
            None
        }
    }

    pub(crate) fn expired(extensions: &http::Extensions) -> Option<Rejection> {
        extensions
            .get::<Self>()
            .and_then(|deadline| deadline.expired_at(OffsetDateTime::now_utc()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rejection {
    NotStarted,
    Closed,
    Retired,
}

impl Rejection {
    pub(crate) fn status(self) -> StatusCode {
        match self {
            Self::Closed => StatusCode::GONE,
            Self::NotStarted | Self::Retired => StatusCode::NOT_FOUND,
        }
    }

    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::NotStarted => "not_started",
            Self::Closed => "closed",
            Self::Retired => "retired",
        }
    }

    pub(crate) fn response(self) -> Response<GateBody> {
        let body = if self == Self::Closed {
            "publication closed"
        } else {
            "not found"
        };
        let mut response = decision_response(self.status(), body, self.reason());
        prevent_storage(response.headers_mut());
        response
    }
}

fn decision_response(
    status: StatusCode,
    message: &'static str,
    reason: &'static str,
) -> Response<GateBody> {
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

pub(crate) fn method_denied() -> Response<GateBody> {
    decision_response(
        StatusCode::METHOD_NOT_ALLOWED,
        "method not allowed",
        "method_denied",
    )
}

pub(crate) fn finalize(
    response: &mut Response<GateBody>,
    preview: bool,
    method_denied: Option<&PublicationMethods>,
) {
    prevent_storage(response.headers_mut());
    if let Some(methods) = method_denied {
        let allow = methods
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        if let Ok(value) = HeaderValue::from_str(&allow) {
            response.headers_mut().insert(header::ALLOW, value);
        }
    }
    if preview
        && (response.status().is_success() || response.status().is_redirection())
        && response.extensions().get::<DecisionTag>().is_none()
    {
        response.extensions_mut().insert(DecisionTag("preview"));
    }
}

pub(crate) fn prevent_storage(headers: &mut HeaderMap) {
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.remove(header::EXPIRES);
    headers.remove("cdn-cache-control");
    headers.remove("surrogate-control");
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::{Duration, format_description::well_known::Rfc3339};

    #[test]
    fn preview_preserves_an_existing_decision() {
        let mut response = Response::new(GateBody::empty());
        finalize(&mut response, true, None);
        assert_eq!(
            response.extensions().get::<DecisionTag>(),
            Some(&DecisionTag("preview"))
        );

        let mut response =
            decision_response(StatusCode::METHOD_NOT_ALLOWED, "denied", "method_denied");
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
        finalize(&mut response, true, None);
        assert_eq!(
            response.extensions().get::<DecisionTag>(),
            Some(&DecisionTag("method_denied"))
        );
        assert_eq!(response.headers()[header::ALLOW], "POST");
    }

    #[test]
    fn transitions_compare_instants_and_include_each_boundary() -> Result<(), time::error::Parse> {
        let start = OffsetDateTime::parse("2035-06-01T09:00:00+09:00", &Rfc3339)?;
        let end = OffsetDateTime::parse("2035-06-01T00:00:01Z", &Rfc3339)?;
        let retire = OffsetDateTime::parse("2035-05-31T20:00:02-04:00", &Rfc3339)?;
        let window = PublicationWindow {
            starts_at: Some(start),
            ends_at: Some(end),
            retire_at: Some(retire),
            preview_role: Some("staff".into()),
            role_header: Some("x-role".into()),
        };
        let mut headers = HeaderMap::new();
        let before_open = start - Duration::nanoseconds(1);
        assert!(matches!(
            window.decide(&headers, before_open),
            Err(Rejection::NotStarted)
        ));
        headers.insert("x-role", HeaderValue::from_static("staff"));
        let preview = window.decide(&headers, before_open).ok();
        assert!(preview.as_ref().is_some_and(|admission| admission.preview));
        let preview_deadline = preview.and_then(|admission| admission.deadline);
        assert_eq!(
            preview_deadline.and_then(|d| d.expired_at(start)),
            Some(Rejection::NotStarted)
        );
        headers.append("x-role", HeaderValue::from_static("staff"));
        assert!(matches!(
            window.decide(&headers, before_open),
            Err(Rejection::NotStarted)
        ));
        for now in [
            OffsetDateTime::parse("2035-06-01T00:00:00Z", &Rfc3339)?,
            end - Duration::nanoseconds(1),
        ] {
            assert!(
                window
                    .decide(&headers, now)
                    .is_ok_and(|admission| !admission.preview)
            );
        }
        for (now, reason) in [
            (end, Rejection::Closed),
            (retire - Duration::nanoseconds(1), Rejection::Closed),
            (retire, Rejection::Retired),
        ] {
            assert!(matches!(window.decide(&headers, now), Err(why) if why == reason));
            let mut response = reason.response();
            finalize(&mut response, true, None);
            assert_eq!(
                response.extensions().get::<DecisionTag>(),
                Some(&DecisionTag(reason.reason()))
            );
        }
        Ok(())
    }
}
