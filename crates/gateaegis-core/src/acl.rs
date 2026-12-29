//! Declarative access control (IP/CIDR `allow`/`deny`), concurrent connection/request limiting
//! (`limit_conn`), regex URL rewriting (`rewrite`), and declarative HTTP header / Cookie /
//! `Location` / `Expires` mutation engines.
//!
//! All regexes compile with strict size limits using the linear-time Pure-Rust `regex` engine
//! (immune to catastrophic backtracking / `ReDoS`), and all connection permits use RAII `Drop`
//! guards so slots are never leaked on cancellation or errors.

use bytes::Bytes;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use http::header::{CACHE_CONTROL, EXPIRES, HeaderName, HeaderValue, LOCATION, SET_COOKIE};
use http::{HeaderMap, StatusCode};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::http_sec::IpNet;
use crate::rate_limit::RateLimitKey;

/// Maximum compiled regex NFA/DFA size (1 MiB) to prevent regex compilation `DoS`.
pub const MAX_REGEX_BYTES: usize = 1024 * 1024;
/// Maximum internal redirect / `rewrite ... last` / `try_files` re-dispatch depth.
pub const MAX_INTERNAL_REDIRECTS: usize = 10;

/// Compiles a bounded linear-time Pure-Rust regular expression.
pub fn compile_bounded_regex(pattern: &str, case_insensitive: bool) -> Result<Regex, Error> {
    RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .size_limit(MAX_REGEX_BYTES)
        .dfa_size_limit(MAX_REGEX_BYTES)
        .build()
        .map_err(|err| Error::ConfigValidation(format!("invalid regex '{pattern}': {err}")))
}

// ---------------------------------------------------------------------------
// IP / CIDR Access Control (`allow` / `deny`)
// ---------------------------------------------------------------------------

/// Decision for an ordered IP/CIDR access control rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessAction {
    /// Permit requests from matching clients.
    Allow,
    /// Reject requests from matching clients (`403 Forbidden`).
    Deny,
}

/// Ordered IP/CIDR access rule (Nginx `allow` / `deny` top-to-bottom first-match semantics).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IpAccessRule {
    /// Action taken when the rule matches.
    pub action: AccessAction,
    /// IP address, CIDR prefix (e.g. `"10.0.0.0/8"`, `"2001:db8::/32"`), or `"all"`.
    pub cidr: String,
}

#[derive(Clone, Debug)]
enum CompiledIpMatcher {
    All,
    Net(IpNet),
}

/// Compiled ordered IP/CIDR ACL evaluated in O(rules) with zero allocation per request.
#[derive(Clone, Debug, Default)]
pub struct CompiledAccessList {
    rules: Vec<(AccessAction, CompiledIpMatcher)>,
}

impl CompiledAccessList {
    /// Compiles and validates ordered [`IpAccessRule`] entries.
    pub fn compile(rules: &[IpAccessRule]) -> Result<Self, Error> {
        let mut compiled = Vec::with_capacity(rules.len());
        for rule in rules {
            let trimmed = rule.cidr.trim();
            let matcher = if trimmed.eq_ignore_ascii_case("all") {
                CompiledIpMatcher::All
            } else {
                CompiledIpMatcher::Net(IpNet::parse(trimmed).map_err(Error::ConfigValidation)?)
            };
            compiled.push((rule.action, matcher));
        }
        Ok(Self { rules: compiled })
    }

    /// Returns `true` if `client_ip` is allowed. Defaults to `true` when no rule matches
    /// (matching Nginx `allow`/`deny` semantics).
    pub fn is_allowed(&self, client_ip: IpAddr) -> bool {
        for (action, matcher) in &self.rules {
            let matched = match matcher {
                CompiledIpMatcher::All => true,
                CompiledIpMatcher::Net(net) => net.contains(client_ip),
            };
            if matched {
                return *action == AccessAction::Allow;
            }
        }
        true
    }

    /// Returns `true` when no rules are configured.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub(crate) fn networks(&self) -> impl Iterator<Item = IpNet> + '_ {
        self.rules.iter().filter_map(|(_, matcher)| match matcher {
            CompiledIpMatcher::All => None,
            CompiledIpMatcher::Net(net) => Some(*net),
        })
    }
}

// ---------------------------------------------------------------------------
// Bounded Per-Key Concurrent Connection/Request Limiter (`limit_conn`)
// ---------------------------------------------------------------------------

/// Configuration for a named concurrent request/connection limiter (`[conn_limits.<id>]`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConnLimitConfig {
    /// Maximum concurrent in-flight requests per key (`>= 1`).
    pub max_concurrent: usize,
    /// Key extraction strategy (`client_ip`, `header`, or `global`).
    #[serde(default)]
    pub key: RateLimitKey,
    /// Maximum distinct tracked keys in memory (`>= 64`, default `65_536`).
    #[serde(default = "default_conn_limit_max_entries")]
    pub max_entries: usize,
    /// HTTP status code returned on rejection (default `503`, Nginx `limit_conn_status`).
    #[serde(default = "default_conn_limit_status")]
    pub status: u16,
}

const fn default_conn_limit_max_entries() -> usize {
    65_536
}
const fn default_conn_limit_status() -> u16 {
    503
}

/// Memory-bounded concurrent request limiter with RAII drop guards (`limit_conn` equivalent).
///
/// Fails closed if the internal lock is poisoned, and bounds key cardinality via a shared
/// overflow slot so high-cardinality floods cannot cause unbounded heap growth.
#[derive(Debug)]
pub struct ConnLimiter {
    max_concurrent: usize,
    key: RateLimitKey,
    max_entries: usize,
    status: StatusCode,
    state: Mutex<ConnLimiterState>,
}

#[derive(Debug, Default)]
struct ConnLimiterState {
    counts: HashMap<ConnKey, usize>,
    overflow_count: usize,
}

/// RAII permit acquired from [`ConnLimiter`]; automatically decrements the key count on drop.
#[derive(Debug)]
pub struct ConnPermit {
    limiter: Arc<ConnLimiter>,
    bucket: ConnPermitBucket,
}

// A limiter has one fixed key policy, so a header name need not be part
// of the key. Keep even long header values out of the map and the permit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ConnKey {
    Global,
    Ip(IpAddr),
    Short([u8; 24]),
    Digest([u8; 32]),
}

#[derive(Debug)]
enum ConnPermitBucket {
    Key(ConnKey),
    Overflow,
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        let Ok(mut state) = self.limiter.state.lock() else {
            return;
        };
        match &self.bucket {
            ConnPermitBucket::Key(k) => {
                if let std::collections::hash_map::Entry::Occupied(mut slot) =
                    state.counts.entry(*k)
                {
                    if *slot.get() <= 1 {
                        slot.remove();
                        // Empty, oversized tables need no rehash. Release them
                        // after the burst without scanning live permits.
                        if state.counts.is_empty() && state.counts.capacity() > 512 {
                            let retired = std::mem::take(&mut state.counts);
                            drop(state);
                            drop(retired);
                        }
                    } else {
                        *slot.get_mut() -= 1;
                    }
                }
            }
            ConnPermitBucket::Overflow => {
                state.overflow_count = state.overflow_count.saturating_sub(1);
            }
        }
    }
}

impl ConnLimiter {
    /// Creates a new bounded [`ConnLimiter`] from validated config.
    pub fn new(cfg: &ConnLimitConfig) -> Self {
        Self {
            max_concurrent: cfg.max_concurrent.max(1),
            key: cfg.key.clone(),
            max_entries: cfg.max_entries.max(64),
            status: StatusCode::from_u16(cfg.status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
            state: Mutex::new(ConnLimiterState::default()),
        }
    }

    /// Returns the configured HTTP rejection status code.
    pub const fn rejection_status(&self) -> StatusCode {
        self.status
    }

    /// Attempts to acquire a concurrency permit for `(client_ip, req_headers)`.
    ///
    /// Returns `None` if the key (or overflow slot) has reached `max_concurrent` or if the mutex
    /// is poisoned (fail-closed).
    pub fn try_acquire(
        self: &Arc<Self>,
        client_ip: IpAddr,
        req_headers: &HeaderMap,
    ) -> Option<ConnPermit> {
        let key = extract_conn_key(&self.key, client_ip, req_headers);
        let Ok(mut state) = self.state.lock() else {
            return None;
        };

        if let Some(count) = state.counts.get_mut(&key) {
            if *count >= self.max_concurrent {
                return None;
            }
            *count += 1;
            return Some(ConnPermit {
                limiter: Arc::clone(self),
                bucket: ConnPermitBucket::Key(key),
            });
        }

        if state.counts.len() < self.max_entries {
            state.counts.insert(key, 1);
            return Some(ConnPermit {
                limiter: Arc::clone(self),
                bucket: ConnPermitBucket::Key(key),
            });
        }

        // Bounded overflow bucket prevents unbounded memory growth under IP-spray attacks.
        if state.overflow_count >= self.max_concurrent {
            return None;
        }
        state.overflow_count += 1;
        Some(ConnPermit {
            limiter: Arc::clone(self),
            bucket: ConnPermitBucket::Overflow,
        })
    }
}

fn extract_conn_key(key: &RateLimitKey, client_ip: IpAddr, headers: &HeaderMap) -> ConnKey {
    match key {
        RateLimitKey::ClientIp => ConnKey::Ip(match client_ip.to_canonical() {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64))),
        }),
        RateLimitKey::Header { name } => {
            let Some(value) = headers
                .get(name.as_str())
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|v| !v.is_empty())
            else {
                // Header fallback historically uses the full, unmasked address.
                return ConnKey::Ip(client_ip);
            };
            if value.len() < 24 {
                let mut key = [0; 24];
                key[0] = u8::try_from(value.len()).unwrap_or_default();
                key[1..=value.len()].copy_from_slice(value.as_bytes());
                ConnKey::Short(key)
            } else {
                ConnKey::Digest(Sha256::digest(value.as_bytes()).into())
            }
        }
        RateLimitKey::Global => ConnKey::Global,
    }
}

// ---------------------------------------------------------------------------
// Regex URL Rewriting (`rewrite`)
// ---------------------------------------------------------------------------

/// Action taken when a `rewrite` regex matches (aligned with Nginx `rewrite` flags).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RewriteFlag {
    /// Stop evaluating further rewrites in the current route and continue executing the current
    /// route with the rewritten URI (Nginx `break`).
    #[default]
    Break,
    /// Stop evaluating further rewrites and re-run route matching from the top with the new URI
    /// (Nginx `last`, bounded by [`MAX_INTERNAL_REDIRECTS`]).
    Last,
    /// Return a `302 Found` temporary redirect to the rewritten target (Nginx `redirect`).
    Redirect,
    /// Return a `301 Moved Permanently` redirect to the rewritten target (Nginx `permanent`).
    Permanent,
}

/// Declarative regex rewrite rule.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RewriteRuleConfig {
    /// Linear-time regular expression matched against the normalized request path.
    pub pattern: String,
    /// Replacement string supporting `$1`..`$9` capture group substitution and `$host`/`$scheme`/`$args`.
    pub replacement: String,
    /// Flag governing post-rewrite control flow (`break`, `last`, `redirect`, `permanent`).
    #[serde(default)]
    pub flag: RewriteFlag,
}

/// Compiled regex rewrite rule.
#[derive(Clone, Debug)]
pub struct CompiledRewriteRule {
    regex: Regex,
    replacement: String,
    flag: RewriteFlag,
}

/// Outcome of evaluating compiled rewrite rules against a request path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RewriteOutcome {
    /// No rewrite rule matched.
    NoMatch,
    /// Rewrite matched with `break`: keep current route with `(new_path, new_query)`.
    Break {
        /// Rewritten path (starts with `/`).
        path: String,
        /// Optional rewritten query string (None preserves existing query unless replacement had `?`).
        query: Option<String>,
    },
    /// Rewrite matched with `last`: re-route internally with `(new_path, new_query)`.
    Last {
        /// Rewritten path (starts with `/`).
        path: String,
        /// Optional rewritten query string.
        query: Option<String>,
    },
    /// Rewrite matched with `redirect` (`302`) or `permanent` (`301`).
    ExternalRedirect {
        /// `301` or `302`.
        status: StatusCode,
        /// Target `Location` header value.
        location: String,
    },
}

impl CompiledRewriteRule {
    /// Compiles a [`RewriteRuleConfig`] with strict regex size bounds.
    pub fn compile(cfg: &RewriteRuleConfig) -> Result<Self, Error> {
        let regex = compile_bounded_regex(&cfg.pattern, false)?;
        Ok(Self {
            regex,
            replacement: cfg.replacement.clone(),
            flag: cfg.flag,
        })
    }

    pub(crate) fn matches_path(&self, path: &str) -> bool {
        self.regex.is_match(path)
    }

    pub(crate) fn replacement_str(&self) -> &str {
        &self.replacement
    }

    pub(crate) const fn flag(&self) -> RewriteFlag {
        self.flag
    }
}

/// Request context variables available for declarative expansion (`rewrite`, `redirect`,
/// `proxy_set_header`, `add_header`).
#[derive(Clone, Copy, Debug, Default)]
pub struct RequestVars<'a> {
    /// HTTP scheme (`"http"` or `"https"`).
    pub scheme: &'a str,
    /// Normalized host without port.
    pub host: &'a str,
    /// Raw `Host` header value (may include `:port`).
    pub http_host: &'a str,
    /// Effective client IP address string.
    pub remote_addr: &'a str,
    /// Normalized path without query.
    pub uri: &'a str,
    /// Query string without leading `?` (empty string if none).
    pub args: &'a str,
    /// Full request URI (`path` + optional `?query`).
    pub request_uri: &'a str,
    /// Incoming `X-Forwarded-For` header (if trusted / present).
    pub x_forwarded_for: Option<&'a str>,
    /// Negotiated TLS protocol (e.g. `"TLSv1.3"`, empty for plaintext).
    pub tls_protocol: &'a str,
    /// Negotiated TLS cipher suite (empty for plaintext).
    pub tls_cipher: &'a str,
    /// Negotiated TLS key exchange group (empty for plaintext).
    pub tls_kx: &'a str,
    /// Computed JA4 `ClientHello` fingerprint (empty when disabled or plaintext).
    pub tls_ja4: &'a str,
    /// Verified mTLS peer SPIFFE X.509-SVID URI SAN (empty when absent).
    pub tls_client_spiffe_id: &'a str,
    /// Custom variables computed by `geo`, `map`, and `split_clients`.
    pub custom_vars: Option<&'a BTreeMap<String, String>>,
    /// Incoming request headers for `$http_<header_name>` expansion.
    pub req_headers: Option<&'a HeaderMap>,
}

/// Expands Nginx-style `$var` placeholders in a declarative string value.
pub fn expand_request_vars(template: &str, vars: &RequestVars<'_>) -> String {
    expand_route_vars(template, vars, false)
}

pub(crate) fn expand_route_vars(template: &str, vars: &RequestVars<'_>, nginx: bool) -> String {
    if !template.contains('$') {
        return template.to_string();
    }
    let mut out = String::with_capacity(template.len() + 32);
    let _ = visit_route_vars(template, vars, nginx, |part| {
        out.push_str(part);
        Some(())
    });
    out
}

// Emit borrowed pieces so body substitutions can stop expansion at their byte budget.
pub(crate) fn visit_request_vars(
    template: &str,
    vars: &RequestVars<'_>,
    append: impl FnMut(&str) -> Option<()>,
) -> Option<()> {
    visit_route_vars(template, vars, false, append)
}

fn visit_route_vars(
    template: &str,
    vars: &RequestVars<'_>,
    nginx: bool,
    mut append: impl FnMut(&str) -> Option<()>,
) -> Option<()> {
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let Some(offset) = template[i..].find('$') else {
            return append(&template[i..]);
        };
        if offset > 0 {
            append(&template[i..i + offset])?;
            i += offset;
        }
        let start = i + 1;
        let (var_name, end) = if bytes.get(start) == Some(&b'{') {
            if let Some(close) = template[start + 1..].find('}') {
                (&template[start + 1..start + 1 + close], start + 2 + close)
            } else {
                append("$")?;
                i = start;
                continue;
            }
        } else {
            let mut e = start;
            while e < bytes.len() && (bytes[e].is_ascii_alphanumeric() || bytes[e] == b'_') {
                e += 1;
            }
            (&template[start..e], e)
        };
        let expanded = match var_name {
            "scheme" => vars.scheme,
            "host" => vars.host,
            "http_host" => vars.http_host,
            "remote_addr" => vars.remote_addr,
            "uri" => vars.uri,
            "args" | "query_string" => vars.args,
            "is_args" if nginx && vars.args.is_empty() => "",
            "is_args" if nginx => "?",
            "request_uri" => vars.request_uri,
            "proxy_add_x_forwarded_for" => {
                if let Some(existing) = vars.x_forwarded_for
                    && !existing.trim().is_empty()
                {
                    append(existing)?;
                    append(", ")?;
                }
                vars.remote_addr
            }
            "ssl_protocol" | "tls_protocol" => vars.tls_protocol,
            "ssl_cipher" | "tls_cipher" => vars.tls_cipher,
            "tls_kx" => vars.tls_kx,
            "tls_ja4" | "ja4" => vars.tls_ja4,
            "tls_client_spiffe_id" | "ssl_client_spiffe_id" | "spiffe_id" => {
                vars.tls_client_spiffe_id
            }
            other => {
                if let Some(val) = vars.custom_vars.and_then(|custom| custom.get(other)) {
                    val.as_str()
                } else if nginx && let Some(name) = other.strip_prefix("arg_") {
                    vars.args
                        .split('&')
                        .filter_map(|arg| arg.split_once('='))
                        .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value))
                        .unwrap_or("")
                } else if let Some(suffix) = other.strip_prefix("http_")
                    && let Some(headers) = vars.req_headers
                {
                    headers
                        .get(suffix.replace('_', "-"))
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                } else {
                    // Keep unknown variables, including regex captures, literal.
                    append("$")?;
                    i = start;
                    continue;
                }
            }
        };
        append(expanded)?;
        i = end;
    }
    Some(())
}

/// Evaluates an ordered list of compiled rewrite rules against `path` and `vars`.
pub fn evaluate_rewrites(
    rules: &[CompiledRewriteRule],
    path: &str,
    existing_query: Option<&str>,
    vars: &RequestVars<'_>,
) -> RewriteOutcome {
    evaluate_route_rewrites(rules, path, existing_query, vars, false)
}

pub(crate) fn evaluate_route_rewrites(
    rules: &[CompiledRewriteRule],
    path: &str,
    existing_query: Option<&str>,
    vars: &RequestVars<'_>,
    nginx: bool,
) -> RewriteOutcome {
    for rule in rules {
        // Constant replacements need neither captures nor a second buffer.
        let target = if rule.replacement.contains('$') {
            let Some(caps) = rule.regex.captures(path) else {
                continue;
            };
            let expanded = expand_route_vars(&rule.replacement, vars, nginx);
            if expanded.contains('$') {
                let mut target = String::with_capacity(expanded.len() + 16);
                caps.expand(&expanded, &mut target);
                target
            } else {
                expanded
            }
        } else {
            if !rule.regex.is_match(path) {
                continue;
            }
            rule.replacement.clone()
        };

        // Check if target is an absolute URL (implies external redirect even if flag was Break/Last).
        let is_absolute = target.starts_with("http://") || target.starts_with("https://");
        match rule.flag {
            RewriteFlag::Redirect => {
                let loc = append_query_if_needed(target, existing_query);
                return RewriteOutcome::ExternalRedirect {
                    status: StatusCode::FOUND,
                    location: loc,
                };
            }
            RewriteFlag::Permanent => {
                let loc = append_query_if_needed(target, existing_query);
                return RewriteOutcome::ExternalRedirect {
                    status: StatusCode::MOVED_PERMANENTLY,
                    location: loc,
                };
            }
            RewriteFlag::Break | RewriteFlag::Last if is_absolute => {
                let loc = append_query_if_needed(target, existing_query);
                return RewriteOutcome::ExternalRedirect {
                    status: StatusCode::FOUND,
                    location: loc,
                };
            }
            RewriteFlag::Break => {
                let (new_path, new_query) = split_rewritten_target(target, existing_query);
                return RewriteOutcome::Break {
                    path: new_path,
                    query: new_query,
                };
            }
            RewriteFlag::Last => {
                let (new_path, new_query) = split_rewritten_target(target, existing_query);
                return RewriteOutcome::Last {
                    path: new_path,
                    query: new_query,
                };
            }
        }
    }
    RewriteOutcome::NoMatch
}

fn append_query_if_needed(mut target: String, existing_query: Option<&str>) -> String {
    if target.ends_with('?') {
        target.pop();
    } else if let Some(q) = existing_query.filter(|s| !s.is_empty()) {
        target.reserve(1 + q.len());
        target.push(if target.contains('?') { '&' } else { '?' });
        target.push_str(q);
    }
    target
}

fn split_rewritten_target(
    mut target: String,
    existing_query: Option<&str>,
) -> (String, Option<String>) {
    let suppress = target.ends_with('?');
    if suppress {
        target.pop();
    }
    let original = existing_query.filter(|s| !s.is_empty() && !suppress);
    let query = if let Some(pos) = target.find('?') {
        let explicit = &target[pos + 1..];
        let query = if explicit.is_empty() {
            None
        } else if let Some(q) = original {
            Some(format!("{explicit}&{q}"))
        } else {
            Some(explicit.to_owned())
        };
        target.truncate(pos);
        // Do not retain a large discarded query on a tiny rewritten path.
        if target.capacity() > target.len().saturating_mul(2).saturating_add(256) {
            target.shrink_to_fit();
        }
        query
    } else {
        original.map(str::to_owned)
    };
    if !target.starts_with('/') {
        target.insert(0, '/');
    }
    (target, query)
}

// ---------------------------------------------------------------------------
// Declarative Response Headers, Trailers, Expires, Proxy Header/Cookie/Redirect
// ---------------------------------------------------------------------------

/// Declarative response header or trailer mutation (`add_header` / `add_trailer`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AddHeaderConfig {
    /// HTTP header or trailer name.
    pub name: String,
    /// Header value (supports `$host`, `$scheme`, `$uri`, `$remote_addr`, `$tls_protocol`, etc.).
    pub value: String,
    /// When `true`, apply to ALL status codes (Nginx `add_header ... always`).
    /// When `false` (default), apply only to `200, 201, 204, 206, 301, 302, 303, 304, 307, 308`.
    #[serde(default)]
    pub always: bool,
    /// When `true`, replace existing header values instead of appending (default `false`).
    #[serde(default)]
    pub overwrite: bool,
}

/// Declarative `Expires` / `Cache-Control` directive (Nginx `expires`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExpiresConfig {
    /// Disable expires injection.
    Off,
    /// Immediate expiration (`Expires: Thu, 01 Jan 1970 00:00:01 GMT`, `Cache-Control: no-cache`).
    Epoch,
    /// Far-future expiration (`Expires: Thu, 31 Dec 2037 23:55:55 GMT`, `Cache-Control: max-age=315360000`).
    Max,
    /// Positive relative TTL in seconds (`Cache-Control: max-age=<seconds>` + HTTP-date `Expires`).
    Seconds {
        /// TTL duration in seconds.
        seconds: u64,
    },
}

/// Prefix replacement rule for `proxy_redirect` (`Location` rewriting) or `proxy_cookie_domain` /
/// `proxy_cookie_path`.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RewritePrefixRule {
    /// Prefix (or domain/path) matched against the upstream value.
    pub from: String,
    /// Replacement string (supports `$scheme`, `$host`, `$http_host`, etc.).
    pub to: String,
}

/// Cookie flag mutation rule (`proxy_cookie_flags`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CookieFlagRule {
    /// Cookie name or `"*"` to match all `Set-Cookie` headers.
    pub cookie: String,
    /// Flags to add or remove (e.g. `"secure"`, `"nosecure"`, `"httponly"`, `"nohttponly"`,
    /// `"samesite=lax"`, `"samesite=strict"`, `"samesite=none"`, `"nosamesite"`).
    pub flags: Vec<String>,
}

/// Declarative custom error page target (`error_page`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ErrorPageTarget {
    /// Return a fixed inline error body.
    Inline {
        /// Response body text.
        body: String,
        /// `Content-Type` header (default `"text/html; charset=utf-8"`).
        #[serde(default = "default_html_content_type")]
        content_type: String,
        /// Optional status code override (e.g. `=200`).
        #[serde(default)]
        status_override: Option<u16>,
    },
    /// Serve a static error page file from disk.
    File {
        /// Path to the error page file.
        path: std::path::PathBuf,
        /// `Content-Type` header (default `"text/html; charset=utf-8"`).
        #[serde(default = "default_html_content_type")]
        content_type: String,
        /// Optional status code override (e.g. `=200`).
        #[serde(default)]
        status_override: Option<u16>,
    },
    /// Internally re-route to an internal URI (e.g. `"/errors/404.html"`).
    InternalUri {
        /// Internal URI path starting with `/`.
        uri: String,
        /// Optional status code override.
        #[serde(default)]
        status_override: Option<u16>,
    },
}

fn default_html_content_type() -> String {
    "text/html; charset=utf-8".to_string()
}

/// Returns `true` if `status` is eligible for non-`always` Nginx `add_header` / `expires`.
pub const fn is_add_header_default_status(status: StatusCode) -> bool {
    matches!(
        status.as_u16(),
        200 | 201 | 204 | 206 | 301 | 302 | 303 | 304 | 307 | 308
    )
}

fn expand_or_borrow<'a>(tmpl: &'a str, vars: &RequestVars<'_>, nginx: bool) -> Cow<'a, str> {
    if tmpl.contains('$') {
        Cow::Owned(expand_route_vars(tmpl, vars, nginx))
    } else {
        Cow::Borrowed(tmpl)
    }
}

fn expanded_header(value: Cow<'_, str>) -> Option<HeaderValue> {
    match value {
        Cow::Borrowed(s) => HeaderValue::from_str(s).ok(),
        Cow::Owned(mut s) => {
            if s.capacity() > s.len().saturating_mul(2).saturating_add(64) {
                s.shrink_to_fit();
            }
            HeaderValue::from_maybe_shared(Bytes::from(s)).ok()
        }
    }
}

/// Applies declarative `add_headers` and optional `expires` to an outgoing HTTP response.
pub fn apply_response_header_mutations(
    status: StatusCode,
    headers: &mut HeaderMap,
    add_headers: &[AddHeaderConfig],
    expires: Option<&ExpiresConfig>,
    vars: &RequestVars<'_>,
) {
    apply_route_response_headers(status, headers, add_headers, expires, vars, false);
}

pub(crate) fn apply_route_response_headers(
    status: StatusCode,
    headers: &mut HeaderMap,
    add_headers: &[AddHeaderConfig],
    expires: Option<&ExpiresConfig>,
    vars: &RequestVars<'_>,
    nginx: bool,
) {
    let default_ok = is_add_header_default_status(status);
    for rule in add_headers {
        if !rule.always && !default_ok {
            continue;
        }
        let Ok(name) = HeaderName::from_bytes(rule.name.as_bytes()) else {
            continue;
        };
        let value = expand_or_borrow(&rule.value, vars, nginx);
        if nginx && value.is_empty() {
            continue;
        }
        let Some(val) = expanded_header(value) else {
            continue;
        };
        if rule.overwrite {
            headers.insert(name, val);
        } else {
            headers.append(name, val);
        }
    }

    if let Some(exp) = expires
        && default_ok
    {
        match exp {
            ExpiresConfig::Off => {}
            ExpiresConfig::Epoch => {
                headers.insert(
                    EXPIRES,
                    HeaderValue::from_static("Thu, 01 Jan 1970 00:00:01 GMT"),
                );
                headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            }
            ExpiresConfig::Max => {
                headers.insert(
                    EXPIRES,
                    HeaderValue::from_static("Thu, 31 Dec 2037 23:55:55 GMT"),
                );
                headers.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=315360000"));
            }
            ExpiresConfig::Seconds { seconds } => {
                let now_secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let target = now_secs.saturating_add(*seconds);
                let http_date = crate::static_files::format_http_date(target);
                if let Ok(v) = HeaderValue::from_str(&http_date) {
                    headers.insert(EXPIRES, v);
                }
                if let Ok(v) = HeaderValue::from_str(&format!("max-age={seconds}")) {
                    headers.insert(CACHE_CONTROL, v);
                }
            }
        }
    }
}

/// Applies `proxy_set_headers` to an outgoing upstream request header map.
///
/// An empty expanded value removes the header (matching Nginx `proxy_set_header Name "";`).
pub fn apply_proxy_request_headers(
    headers: &mut HeaderMap,
    proxy_set_headers: &BTreeMap<String, String>,
    vars: &RequestVars<'_>,
) {
    for (raw_name, tmpl) in proxy_set_headers {
        let Ok(name) = HeaderName::from_bytes(raw_name.as_bytes()) else {
            continue;
        };
        let expanded = expand_or_borrow(tmpl, vars, false);
        if expanded.is_empty() {
            headers.remove(&name);
        } else if let Some(val) = expanded_header(expanded) {
            headers.insert(name, val);
        }
    }
}

/// Applies `proxy_hide_headers`, `proxy_redirect`, `proxy_cookie_domain`, `proxy_cookie_path`,
/// and `proxy_cookie_flags` to an upstream response header map.
pub fn apply_proxy_response_mutations(
    headers: &mut HeaderMap,
    hide_headers: &[String],
    redirect_rules: &[RewritePrefixRule],
    cookie_domains: &[RewritePrefixRule],
    cookie_paths: &[RewritePrefixRule],
    cookie_flags: &[CookieFlagRule],
    vars: &RequestVars<'_>,
) {
    apply_route_proxy_response_mutations(
        headers,
        hide_headers,
        redirect_rules,
        cookie_domains,
        cookie_paths,
        cookie_flags,
        vars,
        false,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_route_proxy_response_mutations(
    headers: &mut HeaderMap,
    hide_headers: &[String],
    redirect_rules: &[RewritePrefixRule],
    cookie_domains: &[RewritePrefixRule],
    cookie_paths: &[RewritePrefixRule],
    cookie_flags: &[CookieFlagRule],
    vars: &RequestVars<'_>,
    nginx: bool,
) {
    // 1. `proxy_hide_header`
    for raw_name in hide_headers {
        if let Ok(name) = HeaderName::from_bytes(raw_name.as_bytes()) {
            headers.remove(&name);
        }
    }

    // 2. `proxy_redirect` (`Location` header prefix rewriting)
    if !redirect_rules.is_empty()
        && let Some(loc_val) = headers.get(LOCATION).and_then(|v| v.to_str().ok())
    {
        for rule in redirect_rules {
            let from = expand_or_borrow(&rule.from, vars, nginx);
            if !from.is_empty()
                && let Some(rest) = loc_val.strip_prefix(from.as_ref())
            {
                let mut rewritten = expand_route_vars(&rule.to, vars, nginx);
                rewritten.push_str(rest);
                if let Some(hv) = expanded_header(Cow::Owned(rewritten)) {
                    headers.insert(LOCATION, hv);
                }
                break;
            }
        }
    }

    // 3. `Set-Cookie` mutations (`proxy_cookie_domain`, `proxy_cookie_path`, `proxy_cookie_flags`)
    if !cookie_domains.is_empty() || !cookie_paths.is_empty() || !cookie_flags.is_empty() {
        let orig_cookies: Vec<HeaderValue> = headers
            .get_all(SET_COOKIE)
            .iter()
            .filter(|v| v.to_str().is_ok())
            .cloned()
            .collect();
        if !orig_cookies.is_empty() {
            headers.remove(SET_COOKIE);
            for raw_cookie in orig_cookies {
                let mutated = mutate_set_cookie(
                    raw_cookie.to_str().unwrap_or_default(),
                    cookie_domains,
                    cookie_paths,
                    cookie_flags,
                    vars,
                    nginx,
                );
                if let Ok(hv) = HeaderValue::from_maybe_shared(Bytes::from(mutated)) {
                    headers.append(SET_COOKIE, hv);
                }
            }
        }
    }
}

fn mutate_set_cookie(
    raw: &str,
    domains: &[RewritePrefixRule],
    paths: &[RewritePrefixRule],
    flag_rules: &[CookieFlagRule],
    vars: &RequestVars<'_>,
    nginx: bool,
) -> String {
    let mut fields = raw.split(';').map(str::trim);
    let head = fields.next().unwrap_or_default();
    let cookie_name = head.split_once('=').map_or(head, |(n, _)| n.trim());
    let mut parts: Vec<Cow<'_, str>> = fields.map(Cow::Borrowed).collect();

    // Rewrite Domain= and Path= attributes.
    for attr in &mut parts {
        if let Some((k, v)) = attr.split_once('=') {
            let k_trim = k.trim();
            let v_trim = v.trim();
            if k_trim.eq_ignore_ascii_case("domain") {
                for rule in domains {
                    let from = expand_or_borrow(&rule.from, vars, nginx);
                    if v_trim.eq_ignore_ascii_case(from.as_ref()) {
                        let to = expand_or_borrow(&rule.to, vars, nginx);
                        *attr = Cow::Owned(format!("Domain={to}"));
                        break;
                    }
                }
            } else if k_trim.eq_ignore_ascii_case("path") {
                for rule in paths {
                    let from = expand_or_borrow(&rule.from, vars, nginx);
                    if let Some(rest) = v_trim.strip_prefix(from.as_ref()) {
                        let to = expand_or_borrow(&rule.to, vars, nginx);
                        *attr = Cow::Owned(format!("Path={to}{rest}"));
                        break;
                    }
                }
            }
        }
    }

    // Apply `proxy_cookie_flags`.
    for rule in flag_rules {
        if rule.cookie != "*" && rule.cookie != cookie_name {
            continue;
        }
        for flag in &rule.flags {
            let f = flag.trim();
            if f.eq_ignore_ascii_case("secure") || f.eq_ignore_ascii_case("httponly") {
                if !parts.iter().any(|p| p.eq_ignore_ascii_case(f)) {
                    parts.push(Cow::Borrowed(if f.eq_ignore_ascii_case("secure") {
                        "Secure"
                    } else {
                        "HttpOnly"
                    }));
                }
            } else if f.eq_ignore_ascii_case("nosecure") || f.eq_ignore_ascii_case("nohttponly") {
                parts.retain(|p| !p.eq_ignore_ascii_case(&f[2..]));
            } else {
                let canonical = ["SameSite=Lax", "SameSite=Strict", "SameSite=None"]
                    .into_iter()
                    .find(|v| v.eq_ignore_ascii_case(f));
                if canonical.is_some() || f.eq_ignore_ascii_case("nosamesite") {
                    parts.retain(|p| {
                        !p.get(..9)
                            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("samesite="))
                    });
                    if let Some(value) = canonical {
                        parts.push(Cow::Borrowed(value));
                    }
                }
            }
        }
    }
    let mut out =
        String::with_capacity(head.len() + parts.iter().map(|part| part.len() + 2).sum::<usize>());
    out.push_str(head);
    for part in parts {
        out.push_str("; ");
        out.push_str(&part);
    }
    out
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn permit_keys_keep_boundaries_and_release_empty_burst_tables() {
        let first: IpAddr = "2001:db8::1".parse().expect("first");
        let second: IpAddr = "2001:db8::2".parse().expect("second");
        let ip = RateLimitKey::ClientIp;
        let by_header = RateLimitKey::Header {
            name: "X-Group".into(),
        };
        let mut h = HeaderMap::new();
        assert_eq!(
            extract_conn_key(&ip, first, &h),
            extract_conn_key(&ip, second, &h)
        );
        assert_ne!(
            extract_conn_key(&by_header, first, &h),
            extract_conn_key(&by_header, second, &h)
        );
        assert_eq!(
            extract_conn_key(&ip, "::ffff:192.0.2.1".parse().expect("mapped"), &h),
            extract_conn_key(&ip, "192.0.2.1".parse().expect("v4"), &h)
        );
        let limiter = Arc::new(ConnLimiter::new(&ConnLimitConfig {
            max_concurrent: 1,
            key: by_header,
            max_entries: 1024,
            status: 503,
        }));
        for n in [1, 23, 24, 25, 4096] {
            let name = "x".repeat(n);
            h.insert(
                "x-group",
                HeaderValue::from_str(&format!("  {name} ")).expect("header"),
            );
            let permit = limiter.try_acquire(first, &h).expect("first permit");
            h.insert("x-group", HeaderValue::from_str(&name).expect("header"));
            assert!(limiter.try_acquire(second, &h).is_none());
            drop(permit);
        }
        let permits: Vec<_> = (0u32..1024)
            .map(|i| {
                h.insert("x-group", HeaderValue::from(i));
                limiter.try_acquire(first, &h).expect("slot")
            })
            .collect();
        h.insert("x-group", HeaderValue::from_static("overflow"));
        let overflow = limiter.try_acquire(first, &h).expect("overflow");
        assert!(limiter.try_acquire(first, &h).is_none());
        drop(permits);
        assert_eq!(limiter.state.lock().expect("lock").counts.capacity(), 0);
        drop(overflow);
        assert_eq!(limiter.state.lock().expect("lock").overflow_count, 0);
    }

    #[test]
    fn rewrite_static_captures_and_query_suppression() {
        let vars = RequestVars {
            host: "$1",
            ..Default::default()
        };
        for (target, path, query) in [
            ("fixed", "/fixed", Some("a=1")),
            ("/$host?", "/abc", None),
            ("/${1}?b=2", "/abc", Some("b=2&a=1")),
            ("path?b=2?", "/path", Some("b=2")),
        ] {
            let rule = CompiledRewriteRule::compile(&RewriteRuleConfig {
                pattern: "^/in/(.*)$".into(),
                replacement: target.into(),
                flag: RewriteFlag::Last,
            })
            .expect("rule");
            assert_eq!(
                evaluate_rewrites(&[rule], "/in/abc", Some("a=1"), &vars),
                RewriteOutcome::Last {
                    path: path.into(),
                    query: query.map(str::to_owned)
                }
            );
        }
        assert_eq!(
            append_query_if_needed("https://test/a?".into(), Some("x=1")),
            "https://test/a"
        );
    }

    #[test]
    fn multiple_cookies_keep_order_and_do_not_remove_the_cookie_name() {
        let vars = RequestVars::default();
        let mut h = HeaderMap::new();
        h.append(
            SET_COOKIE,
            HeaderValue::from_static("Secure=v; SECURE; HttpOnly; SameSite=strict"),
        );
        h.append(
            SET_COOKIE,
            HeaderValue::from_static("q=2; Path=/; samesite=none"),
        );
        let flags = [CookieFlagRule {
            cookie: "*".into(),
            flags: ["nosecure", "NoHttpOnly", "NoSameSite", "sameSite=lax"]
                .map(str::to_owned)
                .to_vec(),
        }];
        apply_proxy_response_mutations(&mut h, &[], &[], &[], &[], &flags, &vars);
        assert_eq!(
            h.get_all(SET_COOKIE)
                .iter()
                .map(|v| v.to_str().expect("ascii"))
                .collect::<Vec<_>>(),
            ["Secure=v; SameSite=Lax", "q=2; Path=/; SameSite=Lax"]
        );
    }

    #[test]
    fn ip_acl_follows_first_match_nginx_semantics() {
        let acl = CompiledAccessList::compile(&[
            IpAccessRule {
                action: AccessAction::Allow,
                cidr: "10.0.0.0/8".to_string(),
            },
            IpAccessRule {
                action: AccessAction::Deny,
                cidr: "all".to_string(),
            },
        ])
        .expect("compile acl");
        assert!(acl.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
        assert!(!acl.is_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    }

    #[test]
    fn conn_limiter_enforces_cap_and_releases_on_drop() {
        let limiter = Arc::new(ConnLimiter::new(&ConnLimitConfig {
            max_concurrent: 2,
            key: RateLimitKey::ClientIp,
            max_entries: 64,
            status: 503,
        }));
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let headers = HeaderMap::new();
        let p1 = limiter.try_acquire(ip, &headers).expect("p1");
        let p2 = limiter.try_acquire(ip, &headers).expect("p2");
        assert!(limiter.try_acquire(ip, &headers).is_none());
        drop(p1);
        let p3 = limiter.try_acquire(ip, &headers).expect("p3 after drop");
        drop(p2);
        drop(p3);
    }

    #[test]
    fn rewrite_supports_captures_vars_and_flags() {
        let rules = vec![
            CompiledRewriteRule::compile(&RewriteRuleConfig {
                pattern: "^/old/([a-z0-9-]+)$".to_string(),
                replacement: "/new/$1".to_string(),
                flag: RewriteFlag::Last,
            })
            .expect("rule 1"),
            CompiledRewriteRule::compile(&RewriteRuleConfig {
                pattern: "^/go/(.*)$".to_string(),
                replacement: "https://$host/target/$1".to_string(),
                flag: RewriteFlag::Permanent,
            })
            .expect("rule 2"),
        ];
        let vars = RequestVars {
            scheme: "https",
            host: "example.com",
            http_host: "example.com",
            remote_addr: "203.0.113.9",
            uri: "/old/item-42",
            args: "a=1",
            request_uri: "/old/item-42?a=1",
            x_forwarded_for: None,
            tls_protocol: "TLSv1.3",
            tls_cipher: "TLS13_AES_256_GCM_SHA384",
            tls_kx: "X25519MLKEM768",
            ..RequestVars::default()
        };
        assert_eq!(
            evaluate_rewrites(&rules, "/old/item-42", Some("a=1"), &vars),
            RewriteOutcome::Last {
                path: "/new/item-42".to_string(),
                query: Some("a=1".to_string()),
            }
        );
        assert_eq!(
            evaluate_rewrites(&rules, "/go/docs", None, &vars),
            RewriteOutcome::ExternalRedirect {
                status: StatusCode::MOVED_PERMANENTLY,
                location: "https://example.com/target/docs".to_string(),
            }
        );
    }

    #[test]
    fn proxy_cookie_and_redirect_mutations_work() {
        let mut headers = HeaderMap::new();
        headers.insert(
            LOCATION,
            HeaderValue::from_static("http://backend:8080/login?next=/"),
        );
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("sid=abc; Domain=backend.internal; Path=/app/v1"),
        );
        let vars = RequestVars {
            scheme: "https",
            host: "public.example",
            http_host: "public.example",
            remote_addr: "198.51.100.4",
            uri: "/",
            args: "",
            request_uri: "/",
            x_forwarded_for: None,
            tls_protocol: "TLSv1.3",
            tls_cipher: "",
            tls_kx: "",
            ..RequestVars::default()
        };
        apply_proxy_response_mutations(
            &mut headers,
            &["X-Powered-By".to_string()],
            &[RewritePrefixRule {
                from: "http://backend:8080/".to_string(),
                to: "$scheme://$host/".to_string(),
            }],
            &[RewritePrefixRule {
                from: "backend.internal".to_string(),
                to: "$host".to_string(),
            }],
            &[RewritePrefixRule {
                from: "/app".to_string(),
                to: "/".to_string(),
            }],
            &[CookieFlagRule {
                cookie: "*".to_string(),
                flags: vec![
                    "secure".to_string(),
                    "httponly".to_string(),
                    "samesite=lax".to_string(),
                ],
            }],
            &vars,
        );
        assert_eq!(
            headers.get(LOCATION).and_then(|v| v.to_str().ok()),
            Some("https://public.example/login?next=/")
        );
        let cookie = headers
            .get(SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .expect("cookie");
        assert!(cookie.contains("Domain=public.example"));
        assert!(cookie.contains("Path=//v1") || cookie.contains("Path=/"));
        assert!(cookie.contains("Secure"));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Lax"));
    }
}
#[test]
fn nginx_query_variables_are_route_scoped() {
    let vars = RequestVars {
        args: "Q=one%20two&q=three",
        ..RequestVars::default()
    };
    let template = "${arg_q}|$arg_missing|$is_args|$args";
    assert_eq!(
        expand_request_vars(template, &vars),
        "${arg_q}|$arg_missing|$is_args|Q=one%20two&q=three"
    );
    assert_eq!(
        expand_route_vars(template, &vars, true),
        "one%20two||?|Q=one%20two&q=three"
    );
    assert_eq!(
        expand_route_vars(template, &RequestVars::default(), true),
        "|||"
    );
}
