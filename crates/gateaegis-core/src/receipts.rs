//! Bounded, in-memory support receipts for explicitly selected routes.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::config::RouteConfig;
use crate::{DecisionTag, Error};

pub(crate) const HEADER: &str = "x-gateaegis-receipt";
pub(crate) const NUMBER_LEN: usize = 32;
const MAX_TTL_SECS: u64 = 86_400;
const MAX_ENTRIES: usize = 16_384;
const MAX_ROUTES: usize = 256;
const MAX_ROUTE_ID_LEN: usize = 64;

fn prevent_shared_storage(headers: &mut HeaderMap) {
    const PRIVATE_NO_STORE: &str = "private, no-store";
    let mut policy = String::from(PRIVATE_NO_STORE);
    for directive in headers
        .get_all(header::CACHE_CONTROL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(crate::cache::split_cc_outside_quotes)
        .map(str::trim)
    {
        let name = directive
            .split_once('=')
            .map_or(directive, |(name, _)| name.trim());
        if !name.is_empty()
            && !["private", "no-store", "public"]
                .iter()
                .any(|key| name.eq_ignore_ascii_case(key))
        {
            policy.push_str(", ");
            policy.push_str(directive);
        }
    }
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_str(&policy).unwrap_or(HeaderValue::from_static(PRIVATE_NO_STORE)),
    );
    // Shared caches may prefer targeted freshness directives to Cache-Control.
    headers.remove(header::EXPIRES);
    headers.remove("cdn-cache-control");
    headers.remove("surrogate-control");
}

/// Opt-in configuration for `[server.receipts]`.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptsConfig {
    /// Explicit route IDs using 1–64 ASCII letters, digits, underscores or hyphens.
    /// Use fixed codes without customer information.
    pub route_ids: Vec<String>,
    /// Lifetime in seconds, from 1 to 86400. Defaults to 900.
    #[serde(default = "default_ttl_secs")]
    pub ttl_secs: u64,
    /// Maximum number of active receipts, from 1 to 16384. Defaults to 2048.
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
}

const fn default_ttl_secs() -> u64 {
    900
}

const fn default_max_entries() -> usize {
    2048
}

impl ReceiptsConfig {
    pub(crate) fn validate(&self, routes: &[RouteConfig]) -> Result<(), Error> {
        if !(1..=MAX_TTL_SECS).contains(&self.ttl_secs) {
            return Err(Error::ConfigValidation(format!(
                "server.receipts.ttl_secs must be in 1..={MAX_TTL_SECS}"
            )));
        }
        if !(1..=MAX_ENTRIES).contains(&self.max_entries) {
            return Err(Error::ConfigValidation(format!(
                "server.receipts.max_entries must be in 1..={MAX_ENTRIES}"
            )));
        }
        if !(1..=MAX_ROUTES).contains(&self.route_ids.len()) {
            return Err(Error::ConfigValidation(format!(
                "server.receipts.route_ids must contain 1..={MAX_ROUTES} route IDs"
            )));
        }
        let mut seen = HashSet::with_capacity(self.route_ids.len());
        for (index, id) in self.route_ids.iter().enumerate() {
            if !(1..=MAX_ROUTE_ID_LEN).contains(&id.len())
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                || !seen.insert(id.as_str())
                || routes
                    .iter()
                    .filter(|route| route.id.as_ref() == Some(id))
                    .count()
                    != 1
            {
                return Err(Error::ConfigValidation(format!(
                    "server.receipts.route_ids[{index}] must reference a unique explicit route ID of 1..={MAX_ROUTE_ID_LEN} ASCII letters, digits, underscores or hyphens"
                )));
            }
        }
        Ok(())
    }
}

/// The fixed data exposed by an authenticated receipt lookup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    /// The configured support route ID.
    pub route: String,
    /// Standard HTTP method or `OTHER` for extension methods.
    pub method: ReceiptMethod,
    /// Classification of the decision or final HTTP status.
    pub reason: ReceiptReason,
    /// Observed stage of dispatch to the application upstream.
    pub phase: ReceiptPhase,
    /// Final HTTP status sent to the client.
    pub status: u16,
}

/// Bounded HTTP method classification. Custom method text is discarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ReceiptMethod {
    /// HTTP GET.
    Get,
    /// HTTP HEAD.
    Head,
    /// HTTP POST.
    Post,
    /// HTTP PUT.
    Put,
    /// HTTP PATCH.
    Patch,
    /// HTTP DELETE.
    Delete,
    /// HTTP OPTIONS.
    Options,
    /// HTTP CONNECT.
    Connect,
    /// HTTP TRACE.
    Trace,
    /// An extension method.
    Other,
}

impl From<&Method> for ReceiptMethod {
    fn from(method: &Method) -> Self {
        match *method {
            Method::GET => Self::Get,
            Method::HEAD => Self::Head,
            Method::POST => Self::Post,
            Method::PUT => Self::Put,
            Method::PATCH => Self::Patch,
            Method::DELETE => Self::Delete,
            Method::OPTIONS => Self::Options,
            Method::CONNECT => Self::Connect,
            Method::TRACE => Self::Trace,
            _ => Self::Other,
        }
    }
}

/// Allowlisted receipt reasons. These codes never contain external text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptReason {
    /// The operation has not opened yet.
    NotStarted,
    /// The operation used the preview policy.
    Preview,
    /// The operation has closed.
    Closed,
    /// The operation has been retired.
    Retired,
    /// The HTTP method was denied.
    MethodDenied,
    /// A configured public notice was served.
    PublicNotice,
    /// The operation was unavailable.
    Unavailable,
    /// The application result is unknown.
    ResultUnknown,
    /// The role check failed.
    RoleDenied,
    /// The final status indicates an authentication or authorization refusal.
    AccessDenied,
    /// The final status is 404.
    NotFound,
    /// The final status is 410.
    Gone,
    /// The final status is 429.
    RateLimited,
    /// Another 4xx status was returned.
    ClientError,
    /// Another 5xx status was returned.
    ServerError,
    /// An HTTP response was returned without a more specific reason.
    Response,
}

impl ReceiptReason {
    pub(crate) fn decision<B>(response: &Response<B>) -> Option<Self> {
        Some(match response.extensions().get::<DecisionTag>()?.0 {
            "not_started" => Self::NotStarted,
            "preview" => Self::Preview,
            "closed" => Self::Closed,
            "retired" => Self::Retired,
            "method_denied" => Self::MethodDenied,
            "public_notice" => Self::PublicNotice,
            "unavailable" => Self::Unavailable,
            "result_unknown" => Self::ResultUnknown,
            "role_denied" => Self::RoleDenied,
            _ => return None,
        })
    }

    fn from_status(status: StatusCode) -> Self {
        match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Self::AccessDenied,
            StatusCode::NOT_FOUND => Self::NotFound,
            StatusCode::METHOD_NOT_ALLOWED => Self::MethodDenied,
            StatusCode::GONE => Self::Gone,
            StatusCode::TOO_MANY_REQUESTS => Self::RateLimited,
            StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT => Self::Unavailable,
            _ if status.is_client_error() => Self::ClientError,
            _ if status.is_server_error() => Self::ServerError,
            _ => Self::Response,
        }
    }
}

/// Observation about application dispatch for this request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptPhase {
    /// No dispatch to the application upstream took place.
    NotSent,
    /// This request received HTTP response headers from the application upstream.
    ResponseHeaders,
    /// Sending or receiving could not be determined.
    Unknown,
}

/// Only held by snapshots in the active configuration generation.
pub(crate) struct Receipts {
    routes: HashSet<Box<str>>,
    ttl: Duration,
    capacity: usize,
    store: Mutex<Option<Store>>,
}

#[derive(Default)]
struct Store {
    records: HashMap<u128, Receipt>,
    order: VecDeque<(Instant, u128)>,
}

impl Store {
    fn expire(&mut self, now: Instant, ttl: Duration) {
        while self
            .order
            .front()
            .is_some_and(|&(time, _)| now.duration_since(time) >= ttl)
        {
            self.evict_first();
        }
    }

    fn evict_first(&mut self) {
        if let Some((_, number)) = self.order.pop_front() {
            self.records.remove(&number);
        }
    }
}

impl Receipts {
    pub(crate) fn new(config: &ReceiptsConfig) -> Arc<Self> {
        Arc::new(Self {
            routes: config
                .route_ids
                .iter()
                .map(|id| id.as_str().into())
                .collect(),
            ttl: Duration::from_secs(config.ttl_secs),
            capacity: config.max_entries,
            store: Mutex::new(Some(Store::default())),
        })
    }

    pub(crate) fn route(&self, id: &str) -> Option<&str> {
        self.routes.get(id).map(AsRef::as_ref)
    }

    pub(crate) fn retire(&self) {
        if let Ok(mut store) = self.store.lock() {
            *store = None;
        }
    }

    pub(crate) fn issue<B>(
        &self,
        route: &str,
        method: &Method,
        reason: Option<ReceiptReason>,
        phase: ReceiptPhase,
        response: &mut Response<B>,
    ) {
        let mut random = [0_u8; NUMBER_LEN / 2];
        if gateaegis_tls::fill_os_random(&mut random).is_err() {
            return;
        }
        let number = u128::from_be_bytes(random);
        let Ok(mut header) = HeaderValue::from_str(&format!("{number:032x}")) else {
            return;
        };
        let status = response.status();
        let final_reason = ReceiptReason::decision(response);
        let reason = final_reason
            .filter(|&value| value != ReceiptReason::Preview)
            .or(reason.filter(|&value| value != ReceiptReason::Preview))
            .or_else(|| final_reason.or(reason).filter(|_| status.as_u16() < 400))
            .unwrap_or_else(|| ReceiptReason::from_status(status));
        let record = Receipt {
            route: route.to_owned(),
            method: method.into(),
            reason,
            phase,
            status: status.as_u16(),
        };
        if self.insert(number, record) {
            header.set_sensitive(true);
            let headers = response.headers_mut();
            headers.insert(HEADER, header);
            prevent_shared_storage(headers);
        }
    }

    fn insert(&self, number: u128, record: Receipt) -> bool {
        let Ok(mut guard) = self.store.lock() else {
            return false;
        };
        let Some(store) = guard.as_mut() else {
            return false;
        };
        let now = Instant::now();
        store.expire(now, self.ttl);
        if store.records.contains_key(&number) {
            return false;
        }
        if store.records.len() >= self.capacity {
            store.evict_first();
        }
        store.records.insert(number, record);
        store.order.push_back((now, number));
        true
    }

    pub(crate) fn lookup(&self, number: u128) -> Option<Receipt> {
        let mut guard = self.store.lock().ok()?;
        let store = guard.as_mut()?;
        store.expire(Instant::now(), self.ttl);
        store.records.get(&number).cloned()
    }
}

pub(crate) fn parse_number(number: &str) -> Option<u128> {
    if number.len() != NUMBER_LEN || !number.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u128::from_str_radix(number, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_policy_is_single_and_preserves_restrictions() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::CACHE_CONTROL,
            HeaderValue::from_static("Private, NO-STORE"),
        );
        headers.append(header::CACHE_CONTROL, HeaderValue::from_static(
            "public, private=\"X-User\", no-store, no-transform, no-cache=\"X-One, X-Two\", max-age=0",
        ));
        headers.insert(
            header::EXPIRES,
            HeaderValue::from_static("Fri, 01 Jan 2099 00:00:00 GMT"),
        );
        headers.insert(
            "cdn-cache-control",
            HeaderValue::from_static("public, max-age=600"),
        );
        headers.insert("surrogate-control", HeaderValue::from_static("max-age=600"));
        for _ in 0..2 {
            prevent_shared_storage(&mut headers);
            assert_eq!(headers.get_all(header::CACHE_CONTROL).iter().count(), 1);
            assert_eq!(
                headers[header::CACHE_CONTROL],
                "private, no-store, no-transform, no-cache=\"X-One, X-Two\", max-age=0"
            );
            for name in ["expires", "cdn-cache-control", "surrogate-control"] {
                assert!(!headers.contains_key(name));
            }
        }
    }

    fn book(max_entries: usize) -> Arc<Receipts> {
        Receipts::new(&ReceiptsConfig {
            route_ids: vec!["support".into()],
            ttl_secs: 2,
            max_entries,
        })
    }

    fn record(status: u16) -> Receipt {
        Receipt {
            route: "support".into(),
            method: ReceiptMethod::Get,
            reason: ReceiptReason::Response,
            phase: ReceiptPhase::Unknown,
            status,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn expires_at_exact_boundary_and_purges_expired_records() {
        let book = book(2);
        assert!(book.insert(1, record(200)));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(book.insert(2, record(201)));
        tokio::time::advance(Duration::from_secs(1) - Duration::from_nanos(1)).await;
        assert_eq!(book.lookup(1), Some(record(200)));
        tokio::time::advance(Duration::from_nanos(1)).await;
        assert_eq!(book.lookup(1), None);
        assert_eq!(book.lookup(2), Some(record(201)));
        assert!(book.insert(3, record(202)));
        assert_eq!(book.lookup(2), Some(record(201)));
    }

    #[test]
    fn collision_leaves_records_unchanged_and_retirement_blocks_insertions() {
        let book = book(2);
        assert!(book.insert(1, record(200)));
        assert!(book.insert(2, record(201)));
        assert!(!book.insert(1, record(202)));
        assert_eq!(book.lookup(1), Some(record(200)));
        assert_eq!(book.lookup(2), Some(record(201)));
        assert!(book.insert(3, record(202)));
        assert_eq!(book.lookup(1), None);
        assert_eq!(book.lookup(2), Some(record(201)));
        book.retire();
        assert!(!book.insert(4, record(203)));
        assert_eq!(book.lookup(3), None);
    }

    #[test]
    fn reads_only_allowlisted_tags_from_extensions() {
        for (tag, expected) in [
            ("not_started", ReceiptReason::NotStarted),
            ("preview", ReceiptReason::Preview),
            ("closed", ReceiptReason::Closed),
            ("retired", ReceiptReason::Retired),
            ("method_denied", ReceiptReason::MethodDenied),
            ("public_notice", ReceiptReason::PublicNotice),
            ("unavailable", ReceiptReason::Unavailable),
            ("result_unknown", ReceiptReason::ResultUnknown),
            ("role_denied", ReceiptReason::RoleDenied),
        ] {
            let mut response = Response::new(());
            response.extensions_mut().insert(DecisionTag(tag));
            assert_eq!(ReceiptReason::decision(&response), Some(expected));
        }
        let mut response = Response::new(());
        response
            .headers_mut()
            .insert("x-decision-tag", HeaderValue::from_static("role_denied"));
        response
            .extensions_mut()
            .insert(DecisionTag("private-user-marker"));
        assert_eq!(ReceiptReason::decision(&response), None);
    }

    #[test]
    fn classifies_the_final_http_status_conservatively() {
        for (status, expected) in [
            (200, ReceiptReason::Response),
            (301, ReceiptReason::Response),
            (400, ReceiptReason::ClientError),
            (401, ReceiptReason::AccessDenied),
            (403, ReceiptReason::AccessDenied),
            (404, ReceiptReason::NotFound),
            (405, ReceiptReason::MethodDenied),
            (410, ReceiptReason::Gone),
            (429, ReceiptReason::RateLimited),
            (500, ReceiptReason::ServerError),
            (502, ReceiptReason::Unavailable),
            (503, ReceiptReason::Unavailable),
            (504, ReceiptReason::Unavailable),
        ] {
            assert_eq!(
                StatusCode::from_u16(status)
                    .ok()
                    .map(ReceiptReason::from_status),
                Some(expected)
            );
        }
    }

    #[test]
    fn receipt_numbers_are_exactly_32_hex_digits() {
        assert_eq!(
            parse_number("0123456789ABCDEFfedcba9876543210"),
            Some(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210)
        );
        assert_eq!(parse_number("+0000000000000000000000000000001"), None);
        assert_eq!(parse_number("0000000000000000000000000000000"), None);
        assert_eq!(parse_number("000000000000000000000000000000000"), None);
    }
}
