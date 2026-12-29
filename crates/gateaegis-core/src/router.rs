//! Deterministic, Nginx-compatible priority-ordered HTTP routing engine for GateAegis with O(1)
//! listener and host hash-table indexing, linear-time regex matching, and pre-compiled payloads.
//!
//! Priority order within each host bucket (`exact host` > `*.example.com` > `*`):
//! 1. Exact path match (`path_exact`, Nginx `= /path`)
//! 2. Longest prefix match across `path_prefix_priority` (`^~`) and ordinary `path_prefix`:
//!    if the longest matching prefix is `path_prefix_priority` (`^~`), it wins immediately and
//!    suppresses regex/suffix evaluation (exact Nginx `^~` semantics).
//! 3. First matching regex (`path_regex` `~` / `path_regex_ci` `~*`) in declaration order.
//! 4. Longest matching `path_suffix` (e.g. `.php`).
//! 5. Longest matching ordinary `path_prefix`.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};

use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode};
use regex::Regex;

use crate::access_log::AccessLogConfig;
use crate::acl::{
    AddHeaderConfig, CompiledAccessList, CompiledRewriteRule, CookieFlagRule, ErrorPageTarget,
    ExpiresConfig, RewritePrefixRule, compile_bounded_regex,
};
use crate::auth::{AuthRequestConfig, SecureLinkConfig, SignedCookieConfig};
use crate::cache::RouteCacheRules;
use crate::compression::{CompressionConfig, SubFilterConfig};
use crate::config::{RouteAction, RouteConfig};
use crate::media::MediaStreamingConfig;
use crate::traffic::{CorsConfig, MirrorConfig, ValidReferersConfig};

/// Pre-compiled immutable response payload for [`RouteAction::FixedResponse`], eliminating
/// per-request `String` clones and `HeaderValue::from_str` parsing on the hot path.
#[derive(Clone, Debug)]
pub struct PrecompiledFixedResponse {
    /// Pre-validated HTTP status code.
    pub status: StatusCode,
    /// Shared reference-counted immutable body buffer (O(1) clone).
    pub body: Bytes,
    /// Pre-formatted `Content-Length` header value matching `body.len()`.
    pub content_length: HeaderValue,
    /// Pre-parsed `Content-Type` header value.
    pub content_type: Option<HeaderValue>,
}

/// Compiled, immutable routing table partitioned by listener and host specificity for O(1)
/// hot-path lookup across large virtual-host deployments.
#[derive(Clone, Debug, Default)]
pub struct RouteTable {
    total_routes: usize,
    by_listener: HashMap<String, ListenerRouteIndex>,
}

#[derive(Clone, Debug, Default)]
struct ListenerRouteIndex {
    exact_hosts: HashMap<String, HostRouteBucket>,
    wildcard_hosts: HashMap<String, HostRouteBucket>,
    any_host: HostRouteBucket,
    nginx: Option<NginxListenerIndex>,
}

#[derive(Clone, Debug, Default)]
struct NginxListenerIndex {
    exact_hosts: HashMap<String, String>,
    wildcard_hosts: HashMap<String, String>,
    servers: HashMap<String, HashMap<String, HostRouteBucket>>,
    default_host: Option<(String, String, bool)>,
}

impl NginxListenerIndex {
    fn push(
        &mut self,
        host: String,
        route: CompiledRoute,
        nginx: &crate::config::NginxRouteConfig,
    ) {
        let server = &nginx.server;
        if self
            .default_host
            .as_ref()
            .is_none_or(|(_, _, explicit)| !explicit && nginx.default_server)
        {
            self.default_host = Some((server.clone(), host.clone(), nginx.default_server));
        }
        if let Some(parent) = host.strip_prefix("*.") {
            self.wildcard_hosts
                .entry(parent.to_string())
                .or_insert_with(|| server.clone());
        } else {
            self.exact_hosts
                .entry(if host == "*" {
                    String::new()
                } else {
                    host.clone()
                })
                .or_insert_with(|| server.clone());
        }
        self.servers
            .entry(server.clone())
            .or_default()
            .entry(host)
            .or_default()
            .push(route);
    }

    fn select(&self, host: &str) -> Option<&HostRouteBucket> {
        if let Some(server) = self.exact_hosts.get(host) {
            return self
                .servers
                .get(server)?
                .get(if host.is_empty() { "*" } else { host });
        }
        for (dot, _) in host.match_indices('.') {
            if dot != 0
                && let Some((parent, server)) = self.wildcard_hosts.get_key_value(&host[dot + 1..])
            {
                let pattern = format!("*.{parent}");
                return self.servers.get(server)?.get(&pattern);
            }
        }
        let (server, pattern, _) = self.default_host.as_ref()?;
        self.servers.get(server)?.get(pattern)
    }
}

/// Partitioned per-host route bucket implementing exact Nginx location precedence.
#[derive(Clone, Debug, Default)]
struct HostRouteBucket {
    server_context: Option<CompiledRoute>,
    exact: Vec<CompiledRoute>,
    /// Combined ordinary `path_prefix` and priority `path_prefix_priority` (`^~`), sorted by
    /// prefix length descending (with `^~` winning ties).
    prefixes: Vec<CompiledRoute>,
    /// Case-sensitive (`~`) and case-insensitive (`~*`) regex routes preserved in declaration order.
    regexes: Vec<CompiledRoute>,
    /// Suffix routes sorted by suffix length descending.
    suffixes: Vec<CompiledRoute>,
}

impl HostRouteBucket {
    // Keep small tables linear. Preserve the cheap first declaration on
    // large tables too. No per-host auxiliary index is retained.
    const SORT_EXACT_AT: usize = 32;

    fn push(&mut self, route: CompiledRoute) {
        if route
            .nginx
            .as_ref()
            .is_some_and(|nginx| nginx.fallback || nginx.server_return)
        {
            self.server_context = Some(route);
            return;
        }
        match &route.path_matcher {
            PathMatcher::Exact(_) => self.exact.push(route),
            PathMatcher::Prefix(_) | PathMatcher::PrefixPriority(_) => self.prefixes.push(route),
            PathMatcher::Regex(_) => self.regexes.push(route),
            PathMatcher::Suffix(_) => self.suffixes.push(route),
        }
    }

    fn finalize(&mut self) {
        if self.exact.len() >= Self::SORT_EXACT_AT
            && !self.exact[1..].is_sorted_by(|a, b| a.exact_path() <= b.exact_path())
        {
            self.exact[1..].sort_by(|a, b| a.exact_path().cmp(b.exact_path()));
        }
        self.prefixes.sort_by(|a, b| {
            let key = |m: &PathMatcher| match m {
                PathMatcher::PrefixPriority(p) => (p.len(), 1u8),
                PathMatcher::Prefix(p) => (p.len(), 0u8),
                _ => (0, 0),
            };
            key(&b.path_matcher).cmp(&key(&a.path_matcher))
        });
        self.suffixes.sort_by(|a, b| {
            let len = |m: &PathMatcher| match m {
                PathMatcher::Suffix(s) => s.len(),
                _ => 0,
            };
            len(&b.path_matcher).cmp(&len(&a.path_matcher))
        });
    }

    fn server_return(&self) -> Option<&CompiledRoute> {
        self.server_context.as_ref().filter(|route| {
            route
                .nginx
                .as_ref()
                .is_some_and(|nginx| nginx.server_return)
        })
    }

    fn routes(&self) -> impl Iterator<Item = &CompiledRoute> {
        let count = if self.server_return().is_some() {
            1
        } else {
            usize::MAX
        };
        self.server_context
            .iter()
            .chain(&self.exact)
            .chain(&self.prefixes)
            .chain(&self.regexes)
            .chain(&self.suffixes)
            .take(count)
    }

    fn match_path(&self, normalized_path: &str) -> Option<&CompiledRoute> {
        if let Some(route) = self.server_return() {
            return Some(route);
        }
        // 1. Exact (`=`) always wins immediately.
        if self.exact.len() >= Self::SORT_EXACT_AT {
            let first = &self.exact[0];
            if first.exact_path() == normalized_path {
                return Some(first);
            }
            let tail = &self.exact[1..];
            let start = tail.partition_point(|route| route.exact_path() < normalized_path);
            if let Some(route) = tail.get(start)
                && route.exact_path() == normalized_path
            {
                return Some(route);
            }
        } else if let Some(route) = self
            .exact
            .iter()
            .find(|r| r.path_matcher.matches(normalized_path))
        {
            return Some(route);
        }

        // 2. Find longest matching prefix (ordinary or `^~`).
        let longest_prefix = self.prefixes.iter().find(|r| {
            r.path_matcher.matches(normalized_path) || r.nginx_slash_redirect(normalized_path)
        });
        if let Some(pref) = longest_prefix
            && (matches!(pref.path_matcher, PathMatcher::PrefixPriority(_))
                || pref.nginx_slash_redirect(normalized_path))
        {
            // Nginx `^~`: longest matching prefix halts regex/suffix search immediately!
            return Some(pref);
        }

        // 3. First matching regex (`~` / `~*`) in declaration order.
        if let Some(route) = self
            .regexes
            .iter()
            .find(|r| r.path_matcher.matches(normalized_path))
        {
            return Some(route);
        }

        // 4. Suffix match (`.php`, etc.).
        if let Some(route) = self
            .suffixes
            .iter()
            .find(|r| r.path_matcher.matches(normalized_path))
        {
            return Some(route);
        }

        // 5. Fallback to longest ordinary prefix match.
        longest_prefix.or(self.server_context.as_ref())
    }
}

#[derive(Clone, Debug)]
pub(crate) struct CompiledRoute {
    pub(crate) id: String,
    pub(crate) config_index: usize,
    pub(crate) nginx: Option<crate::config::NginxRouteConfig>,
    path_matcher: PathMatcher,
    strip_prefix: Option<String>,
    alias: bool,
    try_files: Vec<String>,
    rewrites: Vec<CompiledRewriteRule>,
    propagate_pqc_headers: bool,
    access_list: CompiledAccessList,
    allowed_methods: Vec<Method>,
    rate_limit: Option<String>,
    conn_limit: Option<String>,
    pub(crate) limit_rate_bytes_per_sec: Option<u64>,
    pub(crate) limit_rate_after_bytes: u64,
    pub(crate) add_headers: Vec<AddHeaderConfig>,
    pub(crate) add_trailers: Vec<AddHeaderConfig>,
    pub(crate) expires: Option<ExpiresConfig>,
    proxy_set_headers: BTreeMap<String, String>,
    proxy_hide_headers: Vec<String>,
    proxy_redirect: Vec<RewritePrefixRule>,
    proxy_cookie_domain: Vec<RewritePrefixRule>,
    proxy_cookie_path: Vec<RewritePrefixRule>,
    proxy_cookie_flags: Vec<CookieFlagRule>,
    pub(crate) error_pages: BTreeMap<String, ErrorPageTarget>,
    cache_rules: RouteCacheRules,
    auth_request: Option<AuthRequestConfig>,
    secure_link: Option<SecureLinkConfig>,
    signed_cookie: Option<SignedCookieConfig>,
    cors: Option<CorsConfig>,
    media: MediaStreamingConfig,
    allowed_spiffe_trust_domains: Vec<String>,
    allowed_spiffe_ids: Vec<String>,
    pub(crate) compression: Option<CompressionConfig>,
    pub(crate) sub_filter: SubFilterConfig,
    pub(crate) early_hints: Vec<String>,
    valid_referers: Option<ValidReferersConfig>,
    mirror: Option<MirrorConfig>,
    upstream_var: Option<String>,
    pub(crate) wasm_plugins: Vec<String>,
    response_header_timeout_ms: Option<u64>,
    pub(crate) access_log: Option<AccessLogConfig>,
    action: RouteAction,
    fixed_response: Option<PrecompiledFixedResponse>,
}

impl CompiledRoute {
    pub(crate) fn nginx_slash_redirect(&self, path: &str) -> bool {
        self.nginx_slash_redirect_path() == Some(path)
    }

    pub(crate) fn nginx_slash_redirect_path(&self) -> Option<&str> {
        if self.nginx.is_some()
            && matches!(
                self.action,
                RouteAction::Proxy { .. }
                    | RouteAction::FastCgi { .. }
                    | RouteAction::Uwsgi { .. }
                    | RouteAction::Scgi { .. }
                    | RouteAction::Memcached { .. }
            )
        {
            return self
                .path_matcher
                .prefix_str()?
                .strip_suffix('/')
                .filter(|path| !path.is_empty());
        }
        None
    }

    fn exact_path(&self) -> &str {
        match &self.path_matcher {
            PathMatcher::Exact(path) => path,
            _ => unreachable!("only exact paths are stored in this bucket"),
        }
    }
}

#[derive(Clone, Debug)]
enum PathMatcher {
    Exact(String),
    PrefixPriority(String),
    Prefix(String),
    Regex(Regex),
    Suffix(String),
}

impl PathMatcher {
    fn prefix_str(&self) -> Option<&str> {
        match self {
            Self::PrefixPriority(p) | Self::Prefix(p) => Some(p.as_str()),
            _ => None,
        }
    }

    fn matches(&self, path: &str) -> bool {
        match self {
            Self::Exact(exact) => path == exact,
            Self::Prefix(prefix) | Self::PrefixPriority(prefix) => {
                path_prefix_matches(prefix, path)
            }
            Self::Regex(re) => re.is_match(path),
            Self::Suffix(suffix) => {
                path.len() >= suffix.len()
                    && path.as_bytes()[path.len() - suffix.len()..]
                        .eq_ignore_ascii_case(suffix.as_bytes())
            }
        }
    }
}

pub(crate) fn path_prefix_matches(prefix: &str, path: &str) -> bool {
    if prefix.ends_with('/') {
        path.starts_with(prefix)
    } else {
        path == prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// Result of matching an incoming `(listener, host, normalized_path)` against a [`RouteTable`].
#[derive(Clone, Debug)]
pub struct MatchedRoute<'a> {
    /// Route identifier (configured or synthesized).
    pub id: &'a str,
    /// Path after applying optional `strip_prefix` or `alias` prefix stripping.
    pub forwarded_path: Cow<'a, str>,
    /// Whether `StaticFiles` uses Nginx `alias` semantics.
    pub alias: bool,
    /// Ordered `try_files` entries.
    pub try_files: &'a [String],
    /// Compiled regex rewrite rules.
    pub rewrites: &'a [CompiledRewriteRule],
    /// Whether verified `Sec-GateAegis-*` TLS/PQC headers should be propagated.
    pub propagate_pqc_headers: bool,
    /// Compiled route-level IP/CIDR ACL.
    pub access_list: &'a CompiledAccessList,
    /// Allowed HTTP methods (empty allows all).
    pub allowed_methods: &'a [Method],
    /// Optional named GCRA rate limit policy attached to this route.
    pub rate_limit: Option<&'a str>,
    /// Optional named concurrent request limiter (`limit_conn`) attached to this route.
    pub conn_limit: Option<&'a str>,
    /// Optional response bandwidth cap in bytes/sec (`limit_rate`).
    pub limit_rate_bytes_per_sec: Option<u64>,
    /// Unthrottled prefix bytes before `limit_rate_bytes_per_sec` activates.
    pub limit_rate_after_bytes: u64,
    /// Declarative response headers (`add_header`).
    pub add_headers: &'a [AddHeaderConfig],
    /// Declarative response trailers (`add_trailer`).
    pub add_trailers: &'a [AddHeaderConfig],
    /// Optional `expires` policy.
    pub expires: Option<&'a ExpiresConfig>,
    /// Upstream request header overrides (`proxy_set_header`).
    pub proxy_set_headers: &'a BTreeMap<String, String>,
    /// Upstream response headers to strip (`proxy_hide_header`).
    pub proxy_hide_headers: &'a [String],
    /// Upstream `Location` prefix rewrites (`proxy_redirect`).
    pub proxy_redirect: &'a [RewritePrefixRule],
    /// Upstream `Set-Cookie` domain rewrites.
    pub proxy_cookie_domain: &'a [RewritePrefixRule],
    /// Upstream `Set-Cookie` path rewrites.
    pub proxy_cookie_path: &'a [RewritePrefixRule],
    /// Upstream `Set-Cookie` flag rules.
    pub proxy_cookie_flags: &'a [CookieFlagRule],
    /// Per-route custom error pages.
    pub error_pages: &'a BTreeMap<String, ErrorPageTarget>,
    /// Per-route declarative HTTP cache overrides.
    pub cache_rules: &'a RouteCacheRules,
    /// Optional external subrequest authentication (`auth_request`).
    pub auth_request: Option<&'a AuthRequestConfig>,
    /// Optional signed expiring URL verification (`secure_link`).
    pub secure_link: Option<&'a SecureLinkConfig>,
    /// Optional prefix-scoped signed streaming cookie authorization (`signed_cookie`).
    pub signed_cookie: Option<&'a SignedCookieConfig>,
    /// Optional media-ready CORS & Resource-Timing policy (`cors`).
    pub cors: Option<&'a CorsConfig>,
    /// Media streaming intelligence (`CMCD`/`CMSD`, RFC 9218 priority, MP4 pseudo-streaming).
    pub media: &'a MediaStreamingConfig,
    /// Optional SPIFFE trust domains required on inbound mTLS peer X.509-SVIDs.
    pub allowed_spiffe_trust_domains: &'a [String],
    /// Optional exact SPIFFE workload IDs required on inbound mTLS peer X.509-SVIDs.
    pub allowed_spiffe_ids: &'a [String],
    /// Optional per-route dynamic compression override.
    pub compression: Option<&'a CompressionConfig>,
    /// Per-route `sub_filter` response body replacement rules.
    pub sub_filter: &'a SubFilterConfig,
    /// RFC 8297 `103 Early Hints` `Link` preload values.
    pub early_hints: &'a [String],
    /// Optional hotlink protection policy (`valid_referers`).
    pub valid_referers: Option<&'a ValidReferersConfig>,
    /// Optional bounded async traffic mirroring policy (`mirror`).
    pub mirror: Option<&'a MirrorConfig>,
    /// Optional custom variable overriding `RouteAction::Proxy.upstream`.
    pub upstream_var: Option<&'a str>,
    /// Ordered sandboxed WASM plugin IDs attached to this route.
    pub wasm_plugins: &'a [String],
    /// Optional per-route upstream response header timeout override in milliseconds.
    pub response_header_timeout_ms: Option<u64>,
    /// Optional per-route access log override.
    pub access_log: Option<&'a AccessLogConfig>,
    /// Action configured for this route.
    pub action: &'a RouteAction,
    /// Pre-compiled fixed response payload when `action` is [`RouteAction::FixedResponse`].
    pub fixed_response: Option<&'a PrecompiledFixedResponse>,
}

impl RouteTable {
    /// Compiles and indexes declarative [`RouteConfig`] entries by listener, host specificity,
    /// and deterministic Nginx-compatible path priority.
    #[allow(clippy::too_many_lines)]
    pub fn compile(configs: &[RouteConfig]) -> Self {
        let mut by_listener: HashMap<String, ListenerRouteIndex> = HashMap::new();

        for (idx, cfg) in configs.iter().enumerate() {
            let path_matcher = if let Some(exact) = &cfg.path_exact {
                PathMatcher::Exact(exact.clone())
            } else if let Some(prio) = &cfg.path_prefix_priority {
                PathMatcher::PrefixPriority(prio.clone())
            } else if let Some(pat) = &cfg.path_regex {
                match compile_bounded_regex(pat, false) {
                    Ok(re) => PathMatcher::Regex(re),
                    Err(_) => continue,
                }
            } else if let Some(pat) = &cfg.path_regex_ci {
                match compile_bounded_regex(pat, true) {
                    Ok(re) => PathMatcher::Regex(re),
                    Err(_) => continue,
                }
            } else if let Some(suffix) = &cfg.path_suffix {
                PathMatcher::Suffix(suffix.clone())
            } else {
                PathMatcher::Prefix(cfg.path_prefix.clone().unwrap_or_else(|| "/".to_string()))
            };

            let fixed_response = if let RouteAction::FixedResponse {
                status,
                body,
                content_type,
            } = &cfg.action
                && !(cfg.nginx.is_some() && body.contains('$'))
            {
                Some(PrecompiledFixedResponse {
                    status: StatusCode::from_u16(*status).unwrap_or(StatusCode::OK),
                    body: Bytes::copy_from_slice(body.as_bytes()),
                    content_length: HeaderValue::from(body.len()),
                    content_type: HeaderValue::from_str(content_type).ok(),
                })
            } else {
                None
            };

            let rewrites: Vec<CompiledRewriteRule> = cfg
                .rewrites
                .iter()
                .filter_map(|r| CompiledRewriteRule::compile(r).ok())
                .collect();
            let access_list = CompiledAccessList::compile(&cfg.access_rules).unwrap_or_default();
            let allowed_methods: Vec<Method> = cfg
                .allowed_methods
                .iter()
                .filter_map(|m| Method::from_bytes(m.trim().as_bytes()).ok())
                .collect();

            let compiled = CompiledRoute {
                id: cfg.id.clone().unwrap_or_else(|| format!("route_{idx}")),
                config_index: idx,
                nginx: cfg.nginx.clone(),
                path_matcher,
                strip_prefix: cfg.strip_prefix.clone(),
                alias: cfg.alias,
                try_files: cfg.try_files.clone(),
                rewrites,
                propagate_pqc_headers: cfg.propagate_pqc_headers,
                access_list,
                allowed_methods,
                rate_limit: cfg.rate_limit.clone(),
                conn_limit: cfg.conn_limit.clone(),
                limit_rate_bytes_per_sec: cfg.limit_rate_bytes_per_sec,
                limit_rate_after_bytes: cfg.limit_rate_after_bytes,
                add_headers: cfg.add_headers.clone(),
                add_trailers: cfg.add_trailers.clone(),
                expires: cfg.expires.clone(),
                proxy_set_headers: cfg.proxy_set_headers.clone(),
                proxy_hide_headers: cfg.proxy_hide_headers.clone(),
                proxy_redirect: cfg.proxy_redirect.clone(),
                proxy_cookie_domain: cfg.proxy_cookie_domain.clone(),
                proxy_cookie_path: cfg.proxy_cookie_path.clone(),
                proxy_cookie_flags: cfg.proxy_cookie_flags.clone(),
                error_pages: cfg.error_pages.clone(),
                cache_rules: cfg.cache_rules.clone(),
                auth_request: cfg.auth_request.clone(),
                secure_link: cfg.secure_link.clone(),
                signed_cookie: cfg.signed_cookie.clone(),
                cors: cfg.cors.clone(),
                media: cfg.media.clone(),
                allowed_spiffe_trust_domains: cfg.allowed_spiffe_trust_domains.clone(),
                allowed_spiffe_ids: cfg.allowed_spiffe_ids.clone(),
                compression: cfg.compression.clone(),
                sub_filter: cfg.sub_filter.clone(),
                early_hints: cfg.early_hints.clone(),
                valid_referers: cfg.valid_referers.clone(),
                mirror: cfg.mirror.clone(),
                upstream_var: cfg
                    .upstream_var
                    .as_deref()
                    .map(|v| v.trim().strip_prefix('$').unwrap_or(v.trim()).to_string()),
                wasm_plugins: cfg.wasm_plugins.clone(),
                response_header_timeout_ms: cfg.response_header_timeout_ms,
                access_log: cfg.access_log.clone(),
                action: cfg.action.clone(),
                fixed_response,
            };

            let entry = by_listener.entry(cfg.listener.clone()).or_default();
            let norm_host = cfg.host.trim().trim_end_matches('.').to_ascii_lowercase();
            if let Some(nginx) = &cfg.nginx {
                entry
                    .nginx
                    .get_or_insert_with(NginxListenerIndex::default)
                    .push(norm_host, compiled, nginx);
            } else if norm_host == "*" {
                entry.any_host.push(compiled);
            } else if let Some(parent) = norm_host.strip_prefix("*.") {
                entry
                    .wildcard_hosts
                    .entry(parent.to_string())
                    .or_default()
                    .push(compiled);
            } else {
                entry
                    .exact_hosts
                    .entry(norm_host)
                    .or_default()
                    .push(compiled);
            }
        }

        for index in by_listener.values_mut() {
            for bucket in index.exact_hosts.values_mut() {
                bucket.finalize();
            }
            for bucket in index.wildcard_hosts.values_mut() {
                bucket.finalize();
            }
            index.any_host.finalize();
            if let Some(nginx) = &mut index.nginx {
                for bucket in nginx.servers.values_mut().flat_map(HashMap::values_mut) {
                    bucket.finalize();
                }
            }
        }

        Self {
            total_routes: configs.len(),
            by_listener,
        }
    }

    /// Returns `true` if no declarative routes are configured.
    pub fn is_empty(&self) -> bool {
        self.total_routes == 0
    }

    pub(crate) fn is_nginx_listener(&self, listener: &str) -> bool {
        self.by_listener
            .get(listener)
            .is_some_and(|index| index.nginx.is_some())
    }

    /// Routes in the virtual host chosen by nginx host selection.
    pub(crate) fn nginx_host_routes(
        &self,
        listener_id: &str,
        normalized_host: &str,
    ) -> Option<impl Iterator<Item = &CompiledRoute>> {
        let nginx = self.by_listener.get(listener_id)?.nginx.as_ref()?;
        Some(nginx.select(normalized_host)?.routes())
    }

    /// Resolves the highest-priority route matching `(listener_id, normalized_host, normalized_path)`
    /// in O(1) listener + host lookup time.
    pub fn match_request<'a>(
        &'a self,
        listener_id: &str,
        normalized_host: &str,
        normalized_path: &'a str,
    ) -> Option<MatchedRoute<'a>> {
        let route = self.match_compiled(listener_id, normalized_host, normalized_path)?;
        Some(build_matched_route(route, normalized_path))
    }

    // The compiled settings can outlive the temporary path of a rewrite hop.
    pub(crate) fn match_compiled(
        &self,
        listener_id: &str,
        normalized_host: &str,
        normalized_path: &str,
    ) -> Option<&CompiledRoute> {
        let index = self.by_listener.get(listener_id)?;
        let host_trimmed = normalized_host.strip_suffix('.').unwrap_or(normalized_host);
        let host_cow: Cow<'_, str> = if host_trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(host_trimmed.to_ascii_lowercase())
        } else {
            Cow::Borrowed(host_trimmed)
        };
        let host = host_cow.as_ref();
        if let Some(nginx) = &index.nginx {
            return nginx.select(host)?.match_path(normalized_path);
        }

        // 1. Exact host match (highest host specificity).
        if let Some(bucket) = index.exact_hosts.get(host)
            && let Some(route) = bucket.match_path(normalized_path)
        {
            return Some(route);
        }

        // 2. Single-label wildcard host match (`*.parent.tld`).
        if !index.wildcard_hosts.is_empty()
            && let Some((first, parent)) = host.split_once('.')
            && !first.is_empty()
            && first
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && let Some(bucket) = index.wildcard_hosts.get(parent)
            && let Some(route) = bucket.match_path(normalized_path)
        {
            return Some(route);
        }

        // 3. Catch-all `*` host match.
        index.any_host.match_path(normalized_path)
    }
}

pub(crate) fn build_matched_route<'a>(
    route: &'a CompiledRoute,
    normalized_path: &'a str,
) -> MatchedRoute<'a> {
    let effective_strip = route.strip_prefix.as_deref().or_else(|| {
        route
            .alias
            .then(|| route.path_matcher.prefix_str())
            .flatten()
    });
    let forwarded_path = if route
        .nginx
        .as_ref()
        .is_some_and(|nginx| nginx.proxy_host.is_some())
        && route.strip_prefix.is_some()
        && let Some(prefix) = route.path_matcher.prefix_str()
        && let Some(tail) = normalized_path.strip_prefix(prefix)
    {
        Cow::Owned(format!("/{tail}"))
    } else {
        apply_strip_prefix(normalized_path, effective_strip)
    };
    MatchedRoute {
        id: &route.id,
        forwarded_path,
        alias: route.alias,
        try_files: &route.try_files,
        rewrites: &route.rewrites,
        propagate_pqc_headers: route.propagate_pqc_headers,
        access_list: &route.access_list,
        allowed_methods: &route.allowed_methods,
        rate_limit: route.rate_limit.as_deref(),
        conn_limit: route.conn_limit.as_deref(),
        limit_rate_bytes_per_sec: route.limit_rate_bytes_per_sec,
        limit_rate_after_bytes: route.limit_rate_after_bytes,
        add_headers: &route.add_headers,
        add_trailers: &route.add_trailers,
        expires: route.expires.as_ref(),
        proxy_set_headers: &route.proxy_set_headers,
        proxy_hide_headers: &route.proxy_hide_headers,
        proxy_redirect: &route.proxy_redirect,
        proxy_cookie_domain: &route.proxy_cookie_domain,
        proxy_cookie_path: &route.proxy_cookie_path,
        proxy_cookie_flags: &route.proxy_cookie_flags,
        error_pages: &route.error_pages,
        cache_rules: &route.cache_rules,
        auth_request: route.auth_request.as_ref(),
        secure_link: route.secure_link.as_ref(),
        signed_cookie: route.signed_cookie.as_ref(),
        cors: route.cors.as_ref(),
        media: &route.media,
        allowed_spiffe_trust_domains: &route.allowed_spiffe_trust_domains,
        allowed_spiffe_ids: &route.allowed_spiffe_ids,
        compression: route.compression.as_ref(),
        sub_filter: &route.sub_filter,
        early_hints: &route.early_hints,
        valid_referers: route.valid_referers.as_ref(),
        mirror: route.mirror.as_ref(),
        upstream_var: route.upstream_var.as_deref(),
        wasm_plugins: &route.wasm_plugins,
        response_header_timeout_ms: route.response_header_timeout_ms,
        access_log: route.access_log.as_ref(),
        action: &route.action,
        fixed_response: route.fixed_response.as_ref(),
    }
}

fn apply_strip_prefix<'a>(path: &'a str, strip_prefix: Option<&str>) -> Cow<'a, str> {
    let Some(prefix) = strip_prefix else {
        return Cow::Borrowed(path);
    };
    let clean_prefix = prefix.trim_end_matches('/');
    if clean_prefix.is_empty() {
        return Cow::Borrowed(path);
    }
    if let Some(rest) = path.strip_prefix(clean_prefix) {
        if rest.is_empty() {
            Cow::Borrowed("/")
        } else if rest.starts_with('/') {
            Cow::Borrowed(rest)
        } else {
            Cow::Borrowed(path)
        }
    } else {
        Cow::Borrowed(path)
    }
}

/// Builds a safe HTTPS redirect location URI (`https://<host><path>[?<query>]`) and validated
/// status code (`301`, `302`, `307`, or `308`).
pub fn build_https_redirect(
    host: &str,
    path: &str,
    query: Option<&str>,
    status_code: u16,
) -> (StatusCode, String) {
    let status = match status_code {
        301 => StatusCode::MOVED_PERMANENTLY,
        302 => StatusCode::FOUND,
        307 => StatusCode::TEMPORARY_REDIRECT,
        _ => StatusCode::PERMANENT_REDIRECT,
    };
    let query = query.unwrap_or_default();
    let mut location = String::with_capacity(
        8 + host.len() + path.len() + usize::from(!query.is_empty()) + query.len(),
    );
    location.push_str("https://");
    location.push_str(host);
    location.push_str(path);
    if !query.is_empty() {
        location.push('?');
        location.push_str(query);
    }
    (status, location)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn mk_route(
        id: &str,
        host: &str,
        exact: Option<&str>,
        prefix: Option<&str>,
        suffix: Option<&str>,
        strip: Option<&str>,
    ) -> RouteConfig {
        RouteConfig {
            id: Some(id.to_string()),
            listener: "https".to_string(),
            host: host.to_string(),
            path_exact: exact.map(str::to_string),
            path_prefix: prefix.map(str::to_string),
            path_suffix: suffix.map(str::to_string),
            strip_prefix: strip.map(str::to_string),
            ..RouteConfig::default()
        }
    }

    #[test]
    fn exact_lookup_preserves_first_declaration_and_fallback_across_threshold() {
        for n in [1, 31, 32, 33, 1024] {
            let mut routes = (0..n)
                .map(|i| {
                    let key = format!("/item/{}", (i * 13 + 2) % 27);
                    mk_route(&i.to_string(), "*", Some(&key), None, None, None)
                })
                .collect::<Vec<_>>();
            routes.push(mk_route("fallback", "*", None, Some("/"), None, None));
            let table = RouteTable::compile(&routes);
            for key in 0..30 {
                let path = format!("/item/{key}");
                let expected = routes
                    .iter()
                    .find(|r| r.path_exact.as_deref() == Some(path.as_str()))
                    .and_then(|r| r.id.as_deref())
                    .unwrap_or("fallback");
                let m = table
                    .match_request("https", "example.test", &path)
                    .expect("match");
                assert_eq!(m.id, expected);
                assert_eq!(m.forwarded_path, path);
            }
        }
    }

    #[test]
    fn resolves_exact_over_longest_prefix_over_suffix_and_strips_prefix() {
        let table = RouteTable::compile(&[
            mk_route("root", "example.com", None, Some("/"), None, None),
            mk_route(
                "api",
                "example.com",
                None,
                Some("/api/"),
                None,
                Some("/api"),
            ),
            mk_route(
                "health",
                "example.com",
                Some("/api/health"),
                None,
                None,
                None,
            ),
            mk_route("php", "example.com", None, None, Some(".php"), None),
            mk_route("wild", "*.example.com", None, Some("/"), None, None),
        ]);

        let m_health = table
            .match_request("https", "example.com", "/api/health")
            .expect("health");
        assert_eq!(m_health.id, "health");

        let m_api = table
            .match_request("https", "example.com", "/api/v1/users")
            .expect("api");
        assert_eq!(m_api.id, "api");
        assert_eq!(m_api.forwarded_path, "/v1/users");

        // Suffix routes (e.g. `.php`) must not be shadowed by catch-all `path_prefix = "/"` (H-4).
        let m_php = table
            .match_request("https", "example.com", "/index.php")
            .expect("php");
        assert_eq!(m_php.id, "php");

        let m_wild = table
            .match_request("https", "sub.example.com", "/anything")
            .expect("wild");
        assert_eq!(m_wild.id, "wild");

        let m_utf8 = table
            .match_request("https", "Example.COM.", "/caf\u{00e9}")
            .expect("utf8 root fallback");
        assert_eq!(m_utf8.id, "root");
    }

    #[test]
    fn nginx_priority_prefix_suppresses_regex_and_case_modes_work() {
        let mut r_prio = mk_route("static_prio", "example.com", None, None, None, None);
        r_prio.path_prefix_priority = Some("/images/".to_string());
        r_prio.alias = true;

        let mut r_exact_case = mk_route("img_cs", "example.com", None, None, None, None);
        r_exact_case.path_regex = Some(r"\.png$".to_string());

        let mut r_ignore_case = mk_route("img_ci", "example.com", None, None, None, None);
        r_ignore_case.path_regex_ci = Some(r"\.png$".to_string());

        let r_root = mk_route("root", "example.com", None, Some("/"), None, None);

        let table = RouteTable::compile(&[r_root, r_prio, r_exact_case, r_ignore_case]);

        // `^~ /images/` wins over regex `.png$` AND strips `/images` because `alias = true`!
        let m1 = table
            .match_request("https", "example.com", "/images/logo.png")
            .expect("prio");
        assert_eq!(m1.id, "static_prio");
        assert_eq!(m1.forwarded_path, "/logo.png");

        // Lowercase `.png` outside `/images/` hits case-sensitive `~ \.png$` first.
        let m2 = table
            .match_request("https", "example.com", "/assets/icon.png")
            .expect("cs");
        assert_eq!(m2.id, "img_cs");

        // Uppercase `.PNG` skips case-sensitive `~` and hits case-insensitive `~*`.
        let m3 = table
            .match_request("https", "example.com", "/assets/ICON.PNG")
            .expect("ci");
        assert_eq!(m3.id, "img_ci");
    }
}
