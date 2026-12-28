//! 100% Pure Safe Rust traffic classification, hotlink defense, async traffic mirroring,
//! HMAC-SHA256 sticky cookies, and RFC 1035 / RFC 2782 DNS SRV service discovery
//! (`#![forbid(unsafe_code)]`).
//!
//! Features:
//! - Declarative `map`, `geo` (longest-prefix CIDR match), and `split_clients` (deterministic
//!   percentage-bucket canary/A-B hashing) producing custom `$var` values for headers, rewrites,
//!   cache keys, and dynamic canary upstream routing (`upstream_var`).
//! - `valid_referers` hotlink defense (`none`, `blocked`, `server_names`, exact/wildcard hosts).
//! - Bounded fire-and-forget asynchronous traffic `mirror` (never backpressures primary requests).
//! - HMAC-SHA256 signed `StickyCookie` session affinity with constant-time verification.
//! - Pure-Rust UDP DNS SRV wire query/response client with RFC 1035 label compression loop guard.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use gateaegis_tls::fill_os_random;
use http::header::{COOKIE, HeaderName, HeaderValue, ORIGIN, REFERER, SET_COOKIE, VARY};
use http::{HeaderMap, Method, Response, StatusCode};
use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;

use crate::Error;
use crate::acl::{RequestVars, compile_bounded_regex, expand_request_vars, visit_request_vars};
use crate::auth::{base64url_encode, hmac_sha256};
use crate::http_sec::IpNet;

// ================================================================================================
// 1. Declarative `map`, `geo`, and `split_clients`
// ================================================================================================

/// Single entry inside a Nginx-style `map` table.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MapEntry {
    /// Match pattern: exact literal, `*.suffix` wildcard, `~regex` (case-sensitive), or
    /// `~*regex` (case-insensitive).
    pub pattern: String,
    /// Output variable value when matched.
    pub value: String,
}

/// Declarative variable transformation table (`[maps.<var_name>]`, Nginx `ngx_http_map_module`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MapConfig {
    /// Input expression template (e.g. `"$host"`, `"$uri"`, `"$http_user_agent"`).
    pub source: String,
    /// Fallback value when no entry matches.
    #[serde(default)]
    pub default: String,
    /// Ordered match entries.
    #[serde(default)]
    pub entries: Vec<MapEntry>,
}

/// Single CIDR -> value entry inside a `geo` table.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GeoEntry {
    /// IP address or CIDR prefix (e.g. `"10.0.0.0/8"`, `"2001:db8::/32"`).
    pub cidr: String,
    /// Output variable value when client IP falls within `cidr`.
    pub value: String,
}

/// Declarative CIDR-based client classification table (`[geos.<var_name>]`, Nginx `geo` module).
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GeoConfig {
    /// Default value when client IP matches no CIDR entry.
    #[serde(default)]
    pub default: String,
    /// CIDR entries (evaluated by longest prefix length, matching Nginx `geo` semantics).
    #[serde(default)]
    pub entries: Vec<GeoEntry>,
}

/// Single weighted percentage bucket inside `split_clients`.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SplitClientBucket {
    /// Percentage weight (`0.0..=100.0`) or `None` for the catch-all `*` remainder bucket.
    #[serde(default)]
    pub percent: Option<f64>,
    /// Output value assigned to requests hashed into this bucket.
    pub value: String,
}

/// Declarative hash-based A/B & canary traffic split (`[split_clients.<var_name>]`).
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SplitClientsConfig {
    /// Hash input template (e.g. `"$remote_addr$uri"` or `"$http_x_user_id"`).
    pub source: String,
    /// Ordered percentage buckets (sum of explicit percentages must be `<= 100.0`).
    #[serde(default)]
    pub buckets: Vec<SplitClientBucket>,
}

#[derive(Clone, Debug)]
enum CompiledMapMatcher {
    Exact(String),
    Suffix(String),
    Regex(Regex),
}

#[derive(Clone, Debug)]
struct CompiledMap {
    var_name: String,
    source: String,
    default: String,
    entries: MapEntries,
}

#[derive(Clone, Debug)]
enum MapEntries {
    Exact(HashMap<String, String>),
    Ordered(Vec<(CompiledMapMatcher, String)>),
}

#[derive(Clone, Debug)]
struct CompiledGeo {
    var_name: String,
    default: String,
    /// Sorted by prefix length descending so the first match is always the most specific CIDR.
    entries: Vec<(IpNet, u8, String)>,
}

#[derive(Clone, Debug)]
struct CompiledSplitClients {
    var_name: String,
    source: String,
    /// Cumulative upper thresholds in basis points (`0..=10_000`), plus optional `*` fallback.
    buckets: Vec<(u32, String)>,
    remainder: Option<String>,
}

/// Compiled declarative `map` + `geo` + `split_clients` variable engine.
#[derive(Clone, Debug, Default)]
pub struct CompiledTrafficEngine {
    geos: Vec<CompiledGeo>,
    maps: Vec<CompiledMap>,
    splits: Vec<CompiledSplitClients>,
}

impl MapEntries {
    fn compile(cfg: &MapConfig) -> Result<Self, Error> {
        // Keep small or mixed maps in order. An all-literal map can
        // index keys directly if duplicate patterns keep their first value.
        Ok(
            if cfg.entries.len() >= 16
                && cfg
                    .entries
                    .iter()
                    .all(|e| !e.pattern.starts_with('~') && !e.pattern.starts_with("*."))
            {
                let mut exact = HashMap::with_capacity(cfg.entries.len());
                for e in &cfg.entries {
                    exact
                        .entry(e.pattern.clone())
                        .or_insert_with(|| e.value.clone());
                }
                MapEntries::Exact(exact)
            } else {
                let mut entries = Vec::with_capacity(cfg.entries.len());
                for e in &cfg.entries {
                    let matcher = if let Some(pat) = e.pattern.strip_prefix("~*") {
                        CompiledMapMatcher::Regex(compile_bounded_regex(pat, true)?)
                    } else if let Some(pat) = e.pattern.strip_prefix('~') {
                        CompiledMapMatcher::Regex(compile_bounded_regex(pat, false)?)
                    } else if let Some(sfx) = e.pattern.strip_prefix("*.") {
                        CompiledMapMatcher::Suffix(format!(".{sfx}"))
                    } else {
                        CompiledMapMatcher::Exact(e.pattern.clone())
                    };
                    entries.push((matcher, e.value.clone()));
                }
                MapEntries::Ordered(entries)
            },
        )
    }
}

impl CompiledTrafficEngine {
    /// Compiles and validates all configured `geos`, `maps`, and `split_clients`.
    pub fn compile(
        geos: &BTreeMap<String, GeoConfig>,
        maps: &BTreeMap<String, MapConfig>,
        splits: &BTreeMap<String, SplitClientsConfig>,
    ) -> Result<Self, Error> {
        let mut compiled_geos = Vec::with_capacity(geos.len());
        for (name, cfg) in geos {
            validate_var_name(name, "geo")?;
            let mut entries = Vec::with_capacity(cfg.entries.len());
            for e in &cfg.entries {
                let net = IpNet::parse(&e.cidr).map_err(|err| {
                    Error::ConfigValidation(format!("geos.{name} invalid CIDR '{}': {err}", e.cidr))
                })?;
                let prefix_len = extract_cidr_prefix_len(&e.cidr);
                entries.push((net, prefix_len, e.value.clone()));
            }
            entries.sort_by_key(|a| std::cmp::Reverse(a.1));
            compiled_geos.push(CompiledGeo {
                var_name: name.clone(),
                default: cfg.default.clone(),
                entries,
            });
        }

        let mut compiled_maps = Vec::with_capacity(maps.len());
        for (name, cfg) in maps {
            validate_var_name(name, "map")?;
            if cfg.source.trim().is_empty() {
                return Err(Error::ConfigValidation(format!(
                    "maps.{name}.source must not be empty"
                )));
            }
            let entries = MapEntries::compile(cfg)?;
            compiled_maps.push(CompiledMap {
                var_name: name.clone(),
                source: cfg.source.clone(),
                default: cfg.default.clone(),
                entries,
            });
        }

        let mut compiled_splits = Vec::with_capacity(splits.len());
        for (name, cfg) in splits {
            validate_var_name(name, "split_clients")?;
            if cfg.source.trim().is_empty() {
                return Err(Error::ConfigValidation(format!(
                    "split_clients.{name}.source must not be empty"
                )));
            }
            let mut cum_bps: u32 = 0;
            let mut buckets = Vec::new();
            let mut remainder = None;
            for b in &cfg.buckets {
                match b.percent {
                    Some(pct) => {
                        if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
                            return Err(Error::ConfigValidation(format!(
                                "split_clients.{name} percent {pct} must be in 0.0..=100.0"
                            )));
                        }
                        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                        let bps = (pct * 100.0).round() as u32;
                        cum_bps = cum_bps.saturating_add(bps);
                        if cum_bps > 10_000 {
                            return Err(Error::ConfigValidation(format!(
                                "split_clients.{name} cumulative percentage exceeds 100%"
                            )));
                        }
                        buckets.push((cum_bps, b.value.clone()));
                    }
                    None => {
                        remainder = Some(b.value.clone());
                    }
                }
            }
            compiled_splits.push(CompiledSplitClients {
                var_name: name.clone(),
                source: cfg.source.clone(),
                buckets,
                remainder,
            });
        }

        Ok(Self {
            geos: compiled_geos,
            maps: compiled_maps,
            splits: compiled_splits,
        })
    }

    /// Returns `true` if no `geo`, `map`, or `split_clients` tables are configured.
    pub fn is_empty(&self) -> bool {
        self.geos.is_empty() && self.maps.is_empty() && self.splits.is_empty()
    }

    /// Evaluates `geo` -> `map` -> `split_clients` in deterministic order, returning computed
    /// custom `$var` bindings for this request.
    pub fn evaluate(
        &self,
        client_ip: IpAddr,
        base_vars: &RequestVars<'_>,
    ) -> BTreeMap<String, String> {
        let mut out = base_vars.custom_vars.cloned().unwrap_or_default();
        if self.is_empty() {
            return out;
        }

        // 1. Evaluate `geo` (longest CIDR prefix match on effective client IP).
        for g in &self.geos {
            let val = g
                .entries
                .iter()
                .find(|(net, _, _)| net.contains(client_ip))
                .map_or(&g.default, |(_, _, v)| v);
            out.insert(g.var_name.clone(), val.clone());
        }

        // 2. Evaluate `map` (may reference base vars, `$http_*`, and previously evaluated `geo` vars).
        for m in &self.maps {
            let mut vars = *base_vars;
            vars.custom_vars = Some(&out);
            let input = expand_request_vars(&m.source, &vars);
            let matched = match &m.entries {
                MapEntries::Exact(index) => index.get(input.as_str()),
                MapEntries::Ordered(entries) => entries.iter().find_map(|(matcher, v)| {
                    let hit = match matcher {
                        CompiledMapMatcher::Exact(lit) => input == *lit,
                        CompiledMapMatcher::Suffix(suffix) => ends_with_ascii_case(&input, suffix),
                        CompiledMapMatcher::Regex(re) => re.is_match(&input),
                    };
                    hit.then_some(v)
                }),
            };
            let raw = matched.unwrap_or(&m.default);
            let expanded = expand_request_vars(raw, &vars);
            out.insert(m.var_name.clone(), expanded);
        }

        // 3. Evaluate `split_clients` (deterministic hash into [0, 10_000) basis points).
        for s in &self.splits {
            let mut vars = *base_vars;
            vars.custom_vars = Some(&out);
            let bucket_bps = u32::try_from(fnv1a_hash64(&s.source, &vars) % 10_000).unwrap_or(0);
            let mut chosen = String::new();
            let mut found = false;
            for (upper, v) in &s.buckets {
                if bucket_bps < *upper {
                    chosen.clone_from(v);
                    found = true;
                    break;
                }
            }
            if !found && let Some(rem) = &s.remainder {
                chosen.clone_from(rem);
            }
            out.insert(s.var_name.clone(), chosen);
        }

        out
    }
}

fn validate_var_name(name: &str, section: &str) -> Result<(), Error> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(Error::ConfigValidation(format!(
            "{section} variable name '{name}' must contain only ASCII alphanumeric characters and '_'"
        )));
    }
    Ok(())
}

fn extract_cidr_prefix_len(cidr: &str) -> u8 {
    if let Some((_, pfx)) = cidr.trim().split_once('/')
        && let Ok(n) = pfx.parse::<u8>()
    {
        return n;
    }
    if cidr.contains(':') { 128 } else { 32 }
}

fn ends_with_ascii_case(value: &str, suffix: &str) -> bool {
    value.len() >= suffix.len()
        && value.as_bytes()[value.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

// Hash exactly the bytes of the expanded template without joining them.
fn fnv1a_hash64(template: &str, vars: &RequestVars<'_>) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let _ = visit_request_vars(template, vars, |part| {
        for b in part.bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        Some(())
    });
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h
}

// ================================================================================================
// 2. Hotlink Protection (`valid_referers`)
// ================================================================================================

/// Declarative hotlink protection (`valid_referers` — Nginx `ngx_http_referer_module`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ValidReferersConfig {
    /// Permit requests with no `Referer` header (Nginx `none`; default `true`).
    #[serde(default = "default_true")]
    pub allow_none: bool,
    /// Permit requests with a non-`http://`/`https://` `Referer` header (Nginx `blocked`; default `false`).
    #[serde(default)]
    pub allow_blocked: bool,
    /// Permit `Referer` hosts matching the current request's `Host` (Nginx `server_names`; default `true`).
    #[serde(default = "default_true")]
    pub allow_server_names: bool,
    /// Explicitly permitted referrer hostnames (exact, `*.example.com`, or `example.*`).
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// HTTP status returned for rejected hotlink requests (default `403`).
    #[serde(default = "default_forbidden")]
    pub reject_status: u16,
}

impl Default for ValidReferersConfig {
    fn default() -> Self {
        Self {
            allow_none: true,
            allow_blocked: false,
            allow_server_names: true,
            allowed_hosts: Vec::new(),
            reject_status: default_forbidden(),
        }
    }
}

const fn default_true() -> bool {
    true
}

const fn default_forbidden() -> u16 {
    403
}

/// Returns `Ok(())` if the request's `Referer` header satisfies `cfg`, or `Err(StatusCode)` to reject.
pub fn check_valid_referer(
    cfg: &ValidReferersConfig,
    req_headers: &HeaderMap,
    current_host: &str,
) -> Result<(), StatusCode> {
    let reject = StatusCode::from_u16(cfg.reject_status).unwrap_or(StatusCode::FORBIDDEN);
    let Some(ref_val) = req_headers.get(REFERER).and_then(|v| v.to_str().ok()) else {
        return if cfg.allow_none { Ok(()) } else { Err(reject) };
    };
    let trimmed = ref_val.trim();
    if trimmed.is_empty() {
        return if cfg.allow_none { Ok(()) } else { Err(reject) };
    }
    // Case-insensitive HTTP/HTTPS scheme prefix check (RFC 3986 §3.1; H5).
    let rest = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        &trimmed[8..]
    } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        &trimmed[7..]
    } else {
        return if cfg.allow_blocked {
            Ok(())
        } else {
            Err(reject)
        };
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    // Reject authority userinfo (`user:pass@host`) to block `@`-spoofing bypasses (H5).
    if authority.is_empty() || authority.contains('@') {
        return Err(reject);
    }
    let Some(ref_host) = extract_host_no_port(authority) else {
        return Err(reject);
    };
    if ref_host.is_empty() {
        return Err(reject);
    }
    if cfg.allow_server_names && ref_host.eq_ignore_ascii_case(current_host) {
        return Ok(());
    }
    for allowed in &cfg.allowed_hosts {
        let pat = allowed.trim();
        if pat.is_empty() {
            continue;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            if ref_host.eq_ignore_ascii_case(suffix)
                || (ref_host.len() > suffix.len()
                    && ends_with_ascii_case(ref_host, suffix)
                    && ref_host.as_bytes()[ref_host.len() - suffix.len() - 1] == b'.')
            {
                return Ok(());
            }
        } else if let Some(prefix) = pat.strip_suffix(".*") {
            if ref_host
                .get(..prefix.len())
                .is_some_and(|v| v.eq_ignore_ascii_case(prefix))
                && ref_host.as_bytes().get(prefix.len()) == Some(&b'.')
            {
                return Ok(());
            }
        } else if ref_host.eq_ignore_ascii_case(pat) {
            return Ok(());
        }
    }
    Err(reject)
}

fn extract_host_no_port(authority: &str) -> Option<&str> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (v6, after) = rest.split_once(']')?;
        if !after.is_empty() {
            let port = after.strip_prefix(':')?;
            if port.is_empty() || port.parse::<u16>().is_err() {
                return None;
            }
        }
        return Some(v6);
    }
    if let Some((host, port)) = authority.split_once(':') {
        if port.is_empty() || port.parse::<u16>().is_err() {
            return None;
        }
        Some(host)
    } else {
        Some(authority)
    }
}

// ================================================================================================
// 3. Asynchronous Traffic Mirroring (`mirror`)
// ================================================================================================

/// Declarative asynchronous traffic mirroring configuration (Nginx `ngx_http_mirror_module`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MirrorConfig {
    /// Target named upstream cluster (`[[upstreams]]`) receiving mirrored requests.
    pub upstream: String,
    /// Optional path override for mirrored requests (defaults to the original forwarded path).
    #[serde(default)]
    pub uri: Option<String>,
    /// Percentage of requests to mirror (`1..=100`; default `100`).
    #[serde(default = "default_mirror_sample_percent")]
    pub sample_percent: u8,
    /// Maximum concurrent in-flight background mirror requests (default `64`; excess requests
    /// are shed immediately so mirror slowness NEVER impacts primary traffic).
    #[serde(default = "default_mirror_max_in_flight")]
    pub max_in_flight: usize,
}

const fn default_mirror_sample_percent() -> u8 {
    100
}

const fn default_mirror_max_in_flight() -> usize {
    64
}

// ================================================================================================
// 4. HMAC-SHA256 Signed Sticky Cookie (`sticky_cookie`)
// ================================================================================================

/// Declarative HMAC-SHA256 signed sticky session cookie configuration (`sticky cookie`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StickyCookieConfig {
    /// Cookie name (e.g. `"GA_SRV"`).
    pub name: String,
    /// Optional explicit HMAC-SHA256 signing secret (when omitted, an ephemeral 256-bit OS-CSPRNG
    /// secret is generated per upstream pool so clients can never forge backend targets).
    #[serde(default)]
    pub secret: Option<String>,
    /// Cookie `Path` attribute (default `"/"`).
    #[serde(default = "default_sticky_path")]
    pub path: String,
    /// Optional `Max-Age` in seconds (omitted = session cookie).
    #[serde(default)]
    pub max_age_secs: Option<u64>,
    /// Set `HttpOnly` flag (default `true`).
    #[serde(default = "default_true")]
    pub http_only: bool,
    /// Set `Secure` flag (default `true` on HTTPS listeners, or forced when `true`).
    #[serde(default = "default_true")]
    pub secure: bool,
    /// Optional `SameSite` attribute (default `Some("Lax")`).
    #[serde(default = "default_same_site")]
    pub same_site: Option<String>,
}

fn default_sticky_path() -> String {
    "/".to_string()
}

#[allow(clippy::unnecessary_wraps)]
fn default_same_site() -> Option<String> {
    Some("Lax".to_string())
}

/// Compiled HMAC-SHA256 sticky cookie signer and constant-time verifier using opaque keyed
/// endpoint digests (never disclosing internal backend IP:port addresses to clients).
#[derive(Clone)]
pub struct CompiledStickyCookie {
    name: String,
    key: [u8; 32],
    path: String,
    max_age_secs: Option<u64>,
    http_only: bool,
    secure: bool,
    same_site: Option<String>,
}

impl core::fmt::Debug for CompiledStickyCookie {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CompiledStickyCookie")
            .field("name", &self.name)
            .field("key", &"<redacted>")
            .field("path", &self.path)
            .field("max_age_secs", &self.max_age_secs)
            .field("http_only", &self.http_only)
            .field("secure", &self.secure)
            .field("same_site", &self.same_site)
            .finish()
    }
}

impl CompiledStickyCookie {
    /// Compiles a [`StickyCookieConfig`], generating an OS-CSPRNG key if no secret was provided.
    pub fn compile(cfg: &StickyCookieConfig) -> Result<Self, Error> {
        Self::compile_with_ephemeral_key(cfg, None)
    }

    /// Compiles a [`StickyCookieConfig`], optionally preserving an existing ephemeral key across
    /// hot reloads when `cfg.secret` is `None`.
    pub fn compile_with_ephemeral_key(
        cfg: &StickyCookieConfig,
        preserved_key: Option<[u8; 32]>,
    ) -> Result<Self, Error> {
        if cfg.name.trim().is_empty()
            || cfg.name.contains(';')
            || cfg.name.contains('=')
            || cfg.name.contains('\r')
            || cfg.name.contains('\n')
        {
            return Err(Error::ConfigValidation(format!(
                "invalid sticky_cookie name '{}'",
                cfg.name
            )));
        }
        if cfg.path.is_empty()
            || !cfg.path.starts_with('/')
            || cfg.path.contains(';')
            || cfg.path.contains('\r')
            || cfg.path.contains('\n')
        {
            return Err(Error::ConfigValidation(format!(
                "invalid sticky_cookie path '{}'",
                cfg.path
            )));
        }
        if let Some(ss) = &cfg.same_site {
            let trimmed = ss.trim();
            if !trimmed.eq_ignore_ascii_case("lax")
                && !trimmed.eq_ignore_ascii_case("strict")
                && !trimmed.eq_ignore_ascii_case("none")
            {
                return Err(Error::ConfigValidation(format!(
                    "invalid sticky_cookie same_site '{ss}' (expected Lax, Strict, or None)"
                )));
            }
        }
        let mut key = [0u8; 32];
        if let Some(secret) = &cfg.secret {
            use sha2::{Digest, Sha256};
            if secret.is_empty() {
                return Err(Error::ConfigValidation(
                    "sticky_cookie.secret must not be empty when specified".into(),
                ));
            }
            let digest = Sha256::digest(secret.as_bytes());
            key.copy_from_slice(&digest);
        } else if let Some(prev) = preserved_key {
            key = prev;
        } else {
            fill_os_random(&mut key)?;
        }
        Ok(Self {
            name: cfg.name.trim().to_string(),
            key,
            path: cfg.path.clone(),
            max_age_secs: cfg.max_age_secs,
            http_only: cfg.http_only,
            secure: cfg.secure,
            same_site: cfg.same_site.clone(),
        })
    }

    /// Returns the internal HMAC key material for reload continuity when config is unchanged.
    pub(crate) const fn key_bytes(&self) -> [u8; 32] {
        self.key
    }

    /// Extracts the opaque sticky cookie token and matches it in constant time against live pool
    /// endpoint addresses without revealing internal IP:port addresses in the cookie.
    pub fn match_verified_endpoint<'a>(
        &self,
        req_headers: &HeaderMap,
        candidate_addrs: impl IntoIterator<Item = &'a str>,
    ) -> Option<String> {
        let mut token_opt: Option<&str> = None;
        for val in req_headers.get_all(COOKIE) {
            let Ok(s) = val.to_str() else {
                continue;
            };
            for pair in s.split(';') {
                let Some((k, v)) = pair.trim().split_once('=') else {
                    continue;
                };
                if k.trim() == self.name {
                    token_opt = Some(v.trim());
                    break;
                }
            }
            if token_opt.is_some() {
                break;
            }
        }
        let token = token_opt?;
        // The existing unpadded base64url format encodes 16 bytes.
        if token.len() != 22 {
            return None;
        }
        for addr in candidate_addrs {
            let expected = self.sign_token(addr);
            if ct_eq_str(&expected, token) {
                return Some(addr.to_string());
            }
        }
        None
    }

    /// Builds an opaque HMAC-SHA256 `Set-Cookie` header value pinning future requests to `endpoint_addr`.
    pub fn build_set_cookie(&self, endpoint_addr: &str, is_https: bool) -> Option<HeaderValue> {
        if self.secure && !is_https {
            // Do not emit a `Secure`-required sticky cookie over plaintext HTTP (L1).
            return None;
        }
        let token = self.sign_token(endpoint_addr);
        let mut s = format!("{}={token}; Path={}", self.name, self.path);
        if let Some(ma) = self.max_age_secs {
            use core::fmt::Write as _;
            let _ = write!(s, "; Max-Age={ma}");
        }
        if self.http_only {
            s.push_str("; HttpOnly");
        }
        if self.secure {
            s.push_str("; Secure");
        }
        if let Some(ss) = &self.same_site
            && !ss.trim().is_empty()
        {
            s.push_str("; SameSite=");
            s.push_str(ss.trim());
        }
        HeaderValue::from_maybe_shared(bytes::Bytes::from(s)).ok()
    }

    fn sign_token(&self, endpoint_addr: &str) -> String {
        let mac = hmac_sha256(&self.key, endpoint_addr.as_bytes());
        base64url_encode(&mac[..16])
    }
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.as_bytes().iter().zip(b.as_bytes().iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Appends a signed sticky `Set-Cookie` onto `headers` when needed.
pub fn attach_sticky_cookie_if_needed(
    sticky: &CompiledStickyCookie,
    headers: &mut HeaderMap,
    selected_addr: &str,
    prev_pinned_addr: Option<&str>,
    is_https: bool,
) {
    if prev_pinned_addr == Some(selected_addr) {
        return;
    }
    if let Some(hv) = sticky.build_set_cookie(selected_addr, is_https) {
        headers.append(SET_COOKIE, hv);
    }
}

// ================================================================================================
// 5. Pure-Rust RFC 1035 / RFC 2782 DNS SRV Discovery Client
// ================================================================================================

/// Parsed RFC 2782 DNS SRV resource record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SrvRecord {
    /// Service priority (lower is higher priority).
    pub priority: u16,
    /// Relative scheduling weight (`0` mapped to `1` in GateAegis endpoints).
    pub weight: u16,
    /// Target TCP port.
    pub port: u16,
    /// Target hostname (without trailing dot).
    pub target: String,
    /// Record TTL in seconds.
    pub ttl_secs: u32,
}

/// Queries a DNS server over UDP for RFC 2782 `SRV` records (`QTYPE = 33`, `QCLASS = 1`) using
/// 100% Pure Safe Rust wire encoding/decoding with strict compression pointer loop protection.
pub async fn resolve_dns_srv(
    dns_server: SocketAddr,
    service_name: &str,
    timeout: Duration,
) -> Result<Vec<SrvRecord>, Error> {
    let mut id_bytes = [0u8; 2];
    fill_os_random(&mut id_bytes)?;
    let tx_id = u16::from_be_bytes(id_bytes);
    let query = encode_dns_srv_query(tx_id, service_name)?;

    let bind_addr: SocketAddr = if dns_server.is_ipv6() {
        "[::]:0"
            .parse()
            .map_err(|_| Error::ConfigValidation("invalid IPv6 bind".into()))?
    } else {
        "0.0.0.0:0"
            .parse()
            .map_err(|_| Error::ConfigValidation("invalid IPv4 bind".into()))?
    };

    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|source| Error::Io {
            context: "binding ephemeral UDP socket for DNS SRV query".into(),
            source,
        })?;
    sock.connect(dns_server).await.map_err(|source| Error::Io {
        context: format!("connecting UDP DNS SRV socket to {dns_server}"),
        source,
    })?;
    sock.send(&query).await.map_err(|source| Error::Io {
        context: format!("sending DNS SRV query for '{service_name}' to {dns_server}"),
        source,
    })?;

    let mut resp = vec![0u8; 4096];
    let n = tokio::time::timeout(timeout, sock.recv(&mut resp))
        .await
        .map_err(|_| Error::Io {
            context: format!("DNS SRV query timeout for '{service_name}'"),
            source: std::io::Error::new(std::io::ErrorKind::TimedOut, "DNS SRV timeout"),
        })?
        .map_err(|source| Error::Io {
            context: format!("receiving DNS SRV response for '{service_name}'"),
            source,
        })?;

    parse_dns_srv_response_for_service(tx_id, Some(service_name), &resp[..n])
}

/// Encodes an RFC 1035 + EDNS0 DNS SRV query packet (`QTYPE = 33`, `QCLASS = 1`, `RD = 1`,
/// EDNS0 UDP payload size 1232).
pub fn encode_dns_srv_query(tx_id: u16, service_name: &str) -> Result<Vec<u8>, Error> {
    let trimmed = service_name.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(Error::ConfigValidation(format!(
            "invalid DNS SRV service name '{service_name}'"
        )));
    }
    let mut pkt = Vec::with_capacity(trimmed.len() + 29);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1 standard query
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT=1 (EDNS0 OPT)
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::ConfigValidation(format!(
                "invalid DNS label '{label}' in SRV name '{service_name}'"
            )));
        }
        pkt.push(u8::try_from(label.len()).unwrap_or(0));
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root terminator
    pkt.extend_from_slice(&33u16.to_be_bytes()); // QTYPE = SRV
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    // RFC 6891 EDNS0 OPT pseudo-record (NAME=0, TYPE=41, UDP payload=1232, RCODE/VER/Z=0, RDLEN=0).
    pkt.push(0);
    pkt.extend_from_slice(&41u16.to_be_bytes());
    pkt.extend_from_slice(&1232u16.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    Ok(pkt)
}

/// Parses an RFC 1035 / RFC 2782 DNS response packet and extracts sorted [`SrvRecord`] entries.
pub fn parse_dns_srv_response(expected_tx_id: u16, pkt: &[u8]) -> Result<Vec<SrvRecord>, Error> {
    parse_dns_srv_response_for_service(expected_tx_id, None, pkt)
}

/// Parses an RFC 1035 / RFC 2782 DNS SRV response with full QR/TC flag, question identity, owner,
/// and exact RDATA boundary verification (M11 / RFC 5452 §9.1).
#[allow(clippy::too_many_lines)]
pub fn parse_dns_srv_response_for_service(
    expected_tx_id: u16,
    expected_service: Option<&str>,
    pkt: &[u8],
) -> Result<Vec<SrvRecord>, Error> {
    if pkt.len() < 12 {
        return Err(Error::ConfigValidation("truncated DNS SRV response".into()));
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if tx_id != expected_tx_id {
        return Err(Error::ConfigValidation(
            "DNS SRV response transaction ID mismatch".into(),
        ));
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    // Verify QR == 1 (response) and TC == 0 (reject truncated partial SRV replies).
    if (flags & 0x8000) == 0 {
        return Err(Error::ConfigValidation(
            "DNS SRV packet missing QR response flag".into(),
        ));
    }
    if (flags & 0x0200) != 0 {
        return Err(Error::ConfigValidation(
            "DNS SRV response was truncated (TC=1); refusing partial endpoint list".into(),
        ));
    }
    let rcode = flags & 0x000f;
    if rcode != 0 {
        return Err(Error::ConfigValidation(format!(
            "DNS SRV query failed with RCODE {rcode}"
        )));
    }
    let qdcount = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    let ancount = usize::from(u16::from_be_bytes([pkt[6], pkt[7]]));
    if qdcount != 1 {
        return Err(Error::ConfigValidation(format!(
            "DNS SRV response expected QDCOUNT=1, got {qdcount}"
        )));
    }

    let expected_norm = expected_service.map(|s| s.trim().trim_end_matches('.'));
    let (qname, qname_end) = read_dns_name(pkt, 12)?;
    if qname_end + 4 > pkt.len() {
        return Err(Error::ConfigValidation(
            "truncated DNS SRV question section".into(),
        ));
    }
    let qtype = u16::from_be_bytes([pkt[qname_end], pkt[qname_end + 1]]);
    let qclass = u16::from_be_bytes([pkt[qname_end + 2], pkt[qname_end + 3]]);
    if qtype != 33 || qclass != 1 {
        return Err(Error::ConfigValidation(
            "DNS SRV response question type/class mismatch".into(),
        ));
    }
    if let Some(exp) = expected_norm
        && !qname.eq_ignore_ascii_case(exp)
    {
        return Err(Error::ConfigValidation(format!(
            "DNS SRV response question name '{qname}' does not match '{exp}'"
        )));
    }
    let mut pos = qname_end + 4;

    let mut records = Vec::new();
    for _ in 0..ancount {
        let (owner, after_name) = read_dns_name(pkt, pos)?;
        if after_name + 10 > pkt.len() {
            return Err(Error::ConfigValidation(
                "truncated DNS SRV answer header".into(),
            ));
        }
        let rtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
        let rclass = u16::from_be_bytes([pkt[after_name + 2], pkt[after_name + 3]]);
        let ttl = u32::from_be_bytes([
            pkt[after_name + 4],
            pkt[after_name + 5],
            pkt[after_name + 6],
            pkt[after_name + 7],
        ]);
        let rdlen = usize::from(u16::from_be_bytes([
            pkt[after_name + 8],
            pkt[after_name + 9],
        ]));
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start
            .checked_add(rdlen)
            .ok_or_else(|| Error::ConfigValidation("DNS SRV rdlength overflow".into()))?;
        if rdata_end > pkt.len() {
            return Err(Error::ConfigValidation(
                "truncated DNS SRV answer rdata".into(),
            ));
        }
        if rtype == 33 && rclass == 1 && rdlen >= 7 && owner.eq_ignore_ascii_case(&qname) {
            let priority = u16::from_be_bytes([pkt[rdata_start], pkt[rdata_start + 1]]);
            let weight = u16::from_be_bytes([pkt[rdata_start + 2], pkt[rdata_start + 3]]);
            let port = u16::from_be_bytes([pkt[rdata_start + 4], pkt[rdata_start + 5]]);
            // RFC 2782: SRV Target MUST NOT use name compression and must consume exact RDATA!
            let (target, target_end) =
                read_uncompressed_dns_name(&pkt[..rdata_end], rdata_start + 6)?;
            if target_end != rdata_end {
                return Err(Error::ConfigValidation(
                    "DNS SRV target RDATA length mismatch".into(),
                ));
            }
            if !target.is_empty() && target != "." && port > 0 {
                records.push(SrvRecord {
                    priority,
                    weight,
                    port,
                    target,
                    ttl_secs: ttl,
                });
            }
        }
        pos = rdata_end;
    }

    records.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| b.weight.cmp(&a.weight))
    });
    Ok(records)
}

fn read_uncompressed_dns_name(slice: &[u8], start: usize) -> Result<(String, usize), Error> {
    let mut name = String::new();
    let mut pos = start;
    let mut total_len = 0usize;
    loop {
        if pos >= slice.len() {
            return Err(Error::ConfigValidation(
                "truncated DNS SRV target name".into(),
            ));
        }
        let len = slice[pos];
        if len == 0 {
            return Ok((name, pos + 1));
        }
        if (len & 0xc0) != 0 {
            return Err(Error::ConfigValidation(
                "RFC 2782 forbids name compression in SRV target".into(),
            ));
        }
        let label_len = usize::from(len);
        let label_start = pos + 1;
        let label_end = label_start + label_len;
        if label_end > slice.len() {
            return Err(Error::ConfigValidation(
                "truncated DNS SRV target label".into(),
            ));
        }
        total_len = total_len.saturating_add(label_len + 1);
        if total_len >= 255 {
            return Err(Error::ConfigValidation(
                "DNS SRV target name exceeds 255 octets".into(),
            ));
        }
        let label = core::str::from_utf8(&slice[label_start..label_end])
            .map_err(|_| Error::ConfigValidation("non-UTF-8 label in DNS SRV target".into()))?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(label);
        pos = label_end;
    }
}

fn read_dns_name(pkt: &[u8], start: usize) -> Result<(String, usize), Error> {
    let mut name = String::new();
    let mut pos = start;
    let mut end_pos = start;
    let mut jumped = false;
    let mut jumps = 0usize;

    loop {
        if pos >= pkt.len() {
            return Err(Error::ConfigValidation(
                "truncated DNS name in SRV packet".into(),
            ));
        }
        let len = pkt[pos];
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= pkt.len() {
                return Err(Error::ConfigValidation(
                    "truncated DNS compression pointer".into(),
                ));
            }
            jumps += 1;
            if jumps > 16 {
                return Err(Error::ConfigValidation(
                    "DNS compression pointer loop detected".into(),
                ));
            }
            let ptr = usize::from(u16::from_be_bytes([len & 0x3f, pkt[pos + 1]]));
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        if (len & 0xc0) != 0 {
            return Err(Error::ConfigValidation(
                "invalid DNS label header bits".into(),
            ));
        }
        let label_len = usize::from(len);
        let label_start = pos + 1;
        let label_end = label_start + label_len;
        if label_end > pkt.len() {
            return Err(Error::ConfigValidation(
                "truncated DNS label bytes in SRV packet".into(),
            ));
        }
        if name.len() + usize::from(!name.is_empty()) + label_len > 253 {
            return Err(Error::ConfigValidation(
                "DNS name exceeds 255 wire octets".into(),
            ));
        }
        let label = core::str::from_utf8(&pkt[label_start..label_end])
            .map_err(|_| Error::ConfigValidation("non-UTF-8 label in DNS SRV response".into()))?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(label);
        pos = label_end;
        if !jumped {
            end_pos = pos;
        }
    }

    Ok((name, end_pos))
}

// ================================================================================================
// 6. Media-Ready CORS Policy & Preflight Responder (`cors`)
// ================================================================================================

/// Declarative CORS & Resource-Timing policy tuned for cross-origin browser video players
/// (HLS.js, dash.js, Shaka Player, Video.js) with safe `Range`/`CMCD`/`CMSD` header presets.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CorsConfig {
    /// Allowed origins (`["*"]` or explicit origin strings such as `"https://player.example"`).
    pub allow_origins: Vec<String>,
    /// Allowed HTTP methods announced on `OPTIONS` preflight (default `["GET", "HEAD", "OPTIONS"]`).
    #[serde(default = "default_cors_methods")]
    pub allow_methods: Vec<String>,
    /// Allowed request headers announced on `OPTIONS` preflight (includes `Range`, `If-Range`,
    /// `CMCD-*` by default).
    #[serde(default = "default_cors_allow_headers")]
    pub allow_headers: Vec<String>,
    /// Response headers exposed to browser JavaScript players (includes `Content-Range`,
    /// `Accept-Ranges`, `ETag`, `Age`, `X-Cache`, `CMSD-*` by default).
    #[serde(default = "default_cors_expose_headers")]
    pub expose_headers: Vec<String>,
    /// Emit `Access-Control-Allow-Credentials: true` (default `false`; forbidden when
    /// `allow_origins` contains `"*"` per Fetch spec).
    #[serde(default)]
    pub allow_credentials: bool,
    /// `Access-Control-Max-Age` preflight cache duration in seconds (default `86400`).
    #[serde(default = "default_cors_max_age")]
    pub max_age_secs: u64,
    /// Emit `Timing-Allow-Origin` matching the allowed origin for player `QoE` Resource Timing
    /// telemetry (default `true`).
    #[serde(default = "default_cors_true")]
    pub timing_allow_origin: bool,
}

fn default_cors_methods() -> Vec<String> {
    vec!["GET".into(), "HEAD".into(), "OPTIONS".into()]
}

fn default_cors_allow_headers() -> Vec<String> {
    vec![
        "Range".into(),
        "If-Range".into(),
        "If-None-Match".into(),
        "Origin".into(),
        "Accept".into(),
        "Authorization".into(),
        "CMCD-Object".into(),
        "CMCD-Request".into(),
        "CMCD-Session".into(),
        "CMCD-Status".into(),
    ]
}

fn default_cors_expose_headers() -> Vec<String> {
    vec![
        "Content-Length".into(),
        "Content-Range".into(),
        "Accept-Ranges".into(),
        "ETag".into(),
        "Age".into(),
        "X-Cache".into(),
        "CMSD-Static".into(),
        "CMSD-Dynamic".into(),
    ]
}

const fn default_cors_max_age() -> u64 {
    86_400
}

const fn default_cors_true() -> bool {
    true
}

/// Validates a declarative [`CorsConfig`] against Fetch-spec security invariants.
pub fn validate_cors_config(context: &str, cfg: &CorsConfig) -> Result<(), Error> {
    if cfg.allow_origins.is_empty() {
        return Err(Error::ConfigValidation(format!(
            "{context}.cors.allow_origins must not be empty"
        )));
    }
    for origin in &cfg.allow_origins {
        let trimmed = origin.trim();
        if trimmed.is_empty() || HeaderValue::from_str(trimmed).is_err() {
            return Err(Error::ConfigValidation(format!(
                "{context}.cors.allow_origins contains invalid origin '{origin}'"
            )));
        }
        if cfg.allow_credentials && trimmed == "*" {
            return Err(Error::ConfigValidation(format!(
                "{context}.cors cannot combine allow_credentials = true with wildcard allow_origins = [\"*\"]"
            )));
        }
        if cfg.allow_credentials && trimmed.eq_ignore_ascii_case("null") {
            return Err(Error::ConfigValidation(format!(
                "{context}.cors cannot combine allow_credentials = true with opaque origin \"null\""
            )));
        }
    }
    // L8: Validate `allow_methods` and `allow_headers` syntax at config validation time so
    // invalid tokens fail fast instead of being silently dropped at preflight response time.
    for method in &cfg.allow_methods {
        let trimmed = method.trim();
        if trimmed.is_empty()
            || trimmed.contains(',')
            || Method::from_bytes(trimmed.as_bytes()).is_err()
        {
            return Err(Error::ConfigValidation(format!(
                "{context}.cors.allow_methods contains invalid HTTP method '{method}'"
            )));
        }
    }
    if !cfg.allow_methods.is_empty()
        && HeaderValue::from_str(&cfg.allow_methods.join(", ")).is_err()
    {
        return Err(Error::ConfigValidation(format!(
            "{context}.cors.allow_methods cannot be formatted as an HTTP header value"
        )));
    }
    for hdr in &cfg.allow_headers {
        let trimmed = hdr.trim();
        if trimmed.is_empty() || trimmed.contains(',') {
            return Err(Error::ConfigValidation(format!(
                "{context}.cors.allow_headers contains invalid HTTP header name '{hdr}'"
            )));
        }
        if trimmed == "*" {
            if cfg.allow_credentials {
                return Err(Error::ConfigValidation(format!(
                    "{context}.cors cannot combine allow_credentials = true with wildcard allow_headers = [\"*\"]"
                )));
            }
            continue;
        }
        if HeaderName::from_bytes(trimmed.as_bytes()).is_err() {
            return Err(Error::ConfigValidation(format!(
                "{context}.cors.allow_headers contains invalid HTTP header name '{hdr}'"
            )));
        }
    }
    if !cfg.allow_headers.is_empty()
        && HeaderValue::from_str(&cfg.allow_headers.join(", ")).is_err()
    {
        return Err(Error::ConfigValidation(format!(
            "{context}.cors.allow_headers cannot be formatted as an HTTP header value"
        )));
    }
    Ok(())
}

fn is_dynamic_cors(cfg: &CorsConfig) -> bool {
    let pure_wildcard = !cfg.allow_credentials && cfg.allow_origins.iter().any(|o| o.trim() == "*");
    !pure_wildcard
}

fn resolve_cors_origin<'a>(
    cfg: &'a CorsConfig,
    req_origin: Option<&'a str>,
) -> Option<(&'a str, bool)> {
    let wildcard = cfg.allow_origins.iter().any(|o| o.trim() == "*");
    if let Some(origin) = req_origin {
        if wildcard && !cfg.allow_credentials {
            return Some(("*", false));
        }
        if cfg
            .allow_origins
            .iter()
            .any(|allowed| allowed.trim().eq_ignore_ascii_case(origin.trim()))
        {
            return Some((origin.trim(), true));
        }
        return None;
    }
    if wildcard && !cfg.allow_credentials {
        return Some(("*", false));
    }
    None
}

fn append_vary_origin(headers: &mut HeaderMap) {
    let has_origin = headers.get_all(VARY).iter().any(|v| {
        v.to_str().is_ok_and(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("origin") || tok.trim() == "*")
        })
    });
    if !has_origin {
        headers.append(VARY, HeaderValue::from_static("Origin"));
    }
}

/// Handles an `OPTIONS` CORS preflight request (`Origin` + `Access-Control-Request-Method`),
/// returning `Some(204 No Content)` with preflight headers when the origin is permitted.
pub fn maybe_handle_cors_preflight(
    cfg: &CorsConfig,
    method: &Method,
    req_headers: &HeaderMap,
) -> Option<Response<crate::body::GateBody>> {
    if *method != Method::OPTIONS {
        return None;
    }
    let req_origin = req_headers.get(ORIGIN).and_then(|v| v.to_str().ok())?;
    req_headers.get("access-control-request-method")?;

    let Some((allowed_origin, reflected)) = resolve_cors_origin(cfg, Some(req_origin)) else {
        let mut denied = Response::new(crate::body::GateBody::empty());
        *denied.status_mut() = StatusCode::FORBIDDEN;
        if is_dynamic_cors(cfg) {
            append_vary_origin(denied.headers_mut());
        }
        return Some(denied);
    };

    let mut resp = Response::new(crate::body::GateBody::empty());
    *resp.status_mut() = StatusCode::NO_CONTENT;
    if let Ok(ov) = HeaderValue::from_str(allowed_origin) {
        resp.headers_mut().insert(
            HeaderName::from_static("access-control-allow-origin"),
            ov.clone(),
        );
        if cfg.timing_allow_origin {
            resp.headers_mut()
                .insert(HeaderName::from_static("timing-allow-origin"), ov);
        }
    }
    if !cfg.allow_methods.is_empty()
        && let Ok(mv) = HeaderValue::from_str(&cfg.allow_methods.join(", "))
    {
        resp.headers_mut()
            .insert(HeaderName::from_static("access-control-allow-methods"), mv);
    }
    if !cfg.allow_headers.is_empty()
        && let Ok(hv) = HeaderValue::from_str(&cfg.allow_headers.join(", "))
    {
        resp.headers_mut()
            .insert(HeaderName::from_static("access-control-allow-headers"), hv);
    }
    if cfg.allow_credentials {
        resp.headers_mut().insert(
            HeaderName::from_static("access-control-allow-credentials"),
            HeaderValue::from_static("true"),
        );
    }
    if let Ok(ma) = HeaderValue::from_str(&cfg.max_age_secs.to_string()) {
        resp.headers_mut()
            .insert(HeaderName::from_static("access-control-max-age"), ma);
    }
    if reflected {
        append_vary_origin(resp.headers_mut());
    }
    Some(resp)
}

/// Applies configured CORS and `Timing-Allow-Origin` response headers on actual (non-preflight)
/// responses for matching origins.
///
/// Always strips upstream CORS/TAO headers managed by this route first so a misconfigured upstream
/// cannot bypass the route's allowlist, and unconditionally merges `Vary: Origin` for dynamic
/// origin allowlists (even when `Origin` is absent or denied) per the Fetch specification.
pub fn apply_cors_headers(
    cfg: &CorsConfig,
    req_origin: Option<&str>,
    resp_headers: &mut HeaderMap,
) {
    resp_headers.remove("access-control-allow-origin");
    resp_headers.remove("access-control-allow-credentials");
    resp_headers.remove("access-control-expose-headers");
    // H4: Always strip upstream `Timing-Allow-Origin` unconditionally so denied/non-matching
    // origins never leak upstream timing permissions even when `timing_allow_origin = false`.
    resp_headers.remove("timing-allow-origin");
    let dynamic = is_dynamic_cors(cfg);
    if dynamic {
        append_vary_origin(resp_headers);
    }

    let Some((allowed_origin, reflected)) = resolve_cors_origin(cfg, req_origin) else {
        return;
    };
    if let Ok(ov) = HeaderValue::from_str(allowed_origin) {
        resp_headers.insert(
            HeaderName::from_static("access-control-allow-origin"),
            ov.clone(),
        );
        if cfg.timing_allow_origin {
            resp_headers.insert(HeaderName::from_static("timing-allow-origin"), ov);
        }
    }
    if cfg.allow_credentials {
        resp_headers.insert(
            HeaderName::from_static("access-control-allow-credentials"),
            HeaderValue::from_static("true"),
        );
    }
    if !cfg.expose_headers.is_empty()
        && let Ok(ev) = HeaderValue::from_str(&cfg.expose_headers.join(", "))
    {
        resp_headers.insert(HeaderName::from_static("access-control-expose-headers"), ev);
    }
    if reflected && !dynamic {
        append_vary_origin(resp_headers);
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn exact_map_boundary_preserves_first_match_and_mixed_order() {
        let ip = "192.0.2.1".parse().expect("ip");
        let vars = RequestVars {
            host: "test.example",
            uri: "/url",
            args: "x=42",
            ..Default::default()
        };
        assert_eq!(
            fnv1a_hash64("$host:$uri?$args", &vars),
            0x645d_133e_72c1_b515
        );
        assert_eq!(fnv1a_hash64("abc", &vars), 0xf120_aee0_1df3_0dab);
        for n in [15, 16, 512] {
            for first in ["test.example", "*.EXAMPLE", "~^test[.]example$"] {
                let mut entries = vec![
                    MapEntry {
                        pattern: "test.example".into(),
                        value: "second".into()
                    };
                    n
                ];
                entries[0] = MapEntry {
                    pattern: first.into(),
                    value: "first".into(),
                };
                let cfg = MapConfig {
                    source: "$host".into(),
                    entries,
                    default: "fallback".into(),
                };
                let engine = CompiledTrafficEngine::compile(
                    &BTreeMap::new(),
                    &[("result".into(), cfg)].into(),
                    &BTreeMap::new(),
                )
                .expect("compile");
                assert_eq!(
                    matches!(engine.maps[0].entries, MapEntries::Exact(_)),
                    n >= 16 && first == "test.example"
                );
                assert_eq!(engine.evaluate(ip, &vars)["result"], "first");
            }
        }
    }

    #[test]
    fn dns_name_length_includes_end_octet_and_expanded_owner() {
        for n in [61, 62] {
            let mut wire = Vec::new();
            for len in [63u8, 63, 63, n] {
                wire.push(len);
                wire.extend(std::iter::repeat_n(b'x', usize::from(len)));
            }
            wire.push(0);
            let offset = wire.len();
            wire.extend_from_slice(&[0xc0, 0]);
            let result = read_uncompressed_dns_name(&wire, 0);
            assert_eq!(result.is_ok(), n == 61);
            let compressed = read_dns_name(&wire, offset);
            assert_eq!(compressed.is_ok(), n == 61);
            if n == 61 {
                let (name, end) = compressed.expect("owner");
                assert_eq!(end, wire.len());
                assert_eq!(name, result.expect("target").0);
            }
        }
    }

    #[test]
    fn evaluates_geo_map_and_split_clients_deterministically() {
        let mut geos = BTreeMap::new();
        geos.insert(
            "region".into(),
            GeoConfig {
                default: "external".into(),
                entries: vec![
                    GeoEntry {
                        cidr: "10.0.0.0/8".into(),
                        value: "corp".into(),
                    },
                    GeoEntry {
                        cidr: "10.10.0.0/16".into(),
                        value: "corp-tokyo".into(),
                    },
                ],
            },
        );
        let mut maps = BTreeMap::new();
        maps.insert(
            "tier".into(),
            MapConfig {
                source: "$region".into(),
                default: "public".into(),
                entries: vec![MapEntry {
                    pattern: "~^corp-".into(),
                    value: "vip".into(),
                }],
            },
        );
        let mut splits = BTreeMap::new();
        splits.insert(
            "variant".into(),
            SplitClientsConfig {
                source: "$remote_addr$uri".into(),
                buckets: vec![
                    SplitClientBucket {
                        percent: Some(50.0),
                        value: "canary".into(),
                    },
                    SplitClientBucket {
                        percent: None,
                        value: "stable".into(),
                    },
                ],
            },
        );

        let engine = CompiledTrafficEngine::compile(&geos, &maps, &splits).expect("compile");
        let vars = RequestVars {
            scheme: "https",
            host: "app.example",
            http_host: "app.example",
            remote_addr: "10.10.1.5",
            uri: "/checkout",
            args: "",
            request_uri: "/checkout",
            x_forwarded_for: None,
            tls_protocol: "",
            tls_cipher: "",
            tls_kx: "",
            ..RequestVars::default()
        };
        let res = engine.evaluate("10.10.1.5".parse().expect("ip"), &vars);
        assert_eq!(res.get("region").map(String::as_str), Some("corp-tokyo"));
        assert_eq!(res.get("tier").map(String::as_str), Some("vip"));
        let v1 = res.get("variant").expect("variant").clone();
        assert!(v1 == "canary" || v1 == "stable");
        // Deterministic across repeated calls:
        let res2 = engine.evaluate("10.10.1.5".parse().expect("ip"), &vars);
        assert_eq!(res2.get("variant"), Some(&v1));
    }

    #[test]
    fn valid_referers_blocks_hotlinks_and_allows_trusted_domains() {
        let cfg = ValidReferersConfig {
            allow_none: false,
            allow_blocked: false,
            allow_server_names: true,
            allowed_hosts: vec!["*.partner.example".into()],
            reject_status: 403,
        };
        let mut hdrs = HeaderMap::new();
        assert_eq!(
            check_valid_referer(&cfg, &hdrs, "cdn.example"),
            Err(StatusCode::FORBIDDEN)
        );
        hdrs.insert(
            REFERER,
            HeaderValue::from_static("https://evil.invalid/img"),
        );
        assert_eq!(
            check_valid_referer(&cfg, &hdrs, "cdn.example"),
            Err(StatusCode::FORBIDDEN)
        );
        hdrs.insert(
            REFERER,
            HeaderValue::from_static("https://blog.partner.example/post"),
        );
        assert_eq!(check_valid_referer(&cfg, &hdrs, "cdn.example"), Ok(()));
        hdrs.insert(
            REFERER,
            HeaderValue::from_static("https://cdn.example/page"),
        );
        assert_eq!(check_valid_referer(&cfg, &hdrs, "cdn.example"), Ok(()));
    }

    #[test]
    fn sticky_cookie_signs_and_rejects_tampered_tokens() {
        let sticky = CompiledStickyCookie::compile(&StickyCookieConfig {
            name: "GA_SRV".into(),
            secret: Some("unit-secret".into()),
            path: "/".into(),
            max_age_secs: Some(300),
            http_only: true,
            secure: true,
            same_site: Some("Lax".into()),
        })
        .expect("compile");
        let sc = sticky
            .build_set_cookie("10.0.0.1:8080", true)
            .expect("set-cookie");
        let sc_str = sc.to_str().expect("str");
        assert!(sc_str.contains("HttpOnly") && sc_str.contains("Secure"));
        let cookie_kv = sc_str.split(';').next().expect("kv");

        let mut hdrs = HeaderMap::new();
        hdrs.insert(COOKIE, HeaderValue::from_str(cookie_kv).expect("hv"));
        assert!(
            !sc_str.contains("10.0.0.1"),
            "sticky cookie must not leak internal IP"
        );
        assert_eq!(
            sticky
                .match_verified_endpoint(&hdrs, ["10.0.0.1:8080", "10.0.0.2:8080"])
                .as_deref(),
            Some("10.0.0.1:8080")
        );

        // Tampered token MUST fail verification!
        hdrs.insert(
            COOKIE,
            HeaderValue::from_str(&format!("{cookie_kv}X")).expect("hv"),
        );
        assert!(
            sticky
                .match_verified_endpoint(&hdrs, ["10.0.0.1:8080", "10.0.0.2:8080"])
                .is_none()
        );
    }

    #[test]
    fn dns_srv_query_encode_and_response_parse_roundtrip() {
        let q = encode_dns_srv_query(0x1234, "_http._tcp.svc.internal").expect("encode");
        assert_eq!(&q[0..2], &[0x12, 0x34]);

        // Craft a synthetic DNS SRV response matching `q` (excluding the trailing 11-byte EDNS0 OPT)
        // with 2 SRV records (priority 20 & 10).
        let q_section_end = q.len() - 11;
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x1234u16.to_be_bytes()); // txid
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // standard response, NOERROR
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        resp.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT=2
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&q[12..q_section_end]);

        let push_srv = |buf: &mut Vec<u8>, prio: u16, weight: u16, port: u16, target: &str| {
            buf.extend_from_slice(&[0xc0, 0x0c]); // compressed pointer to question name
            buf.extend_from_slice(&33u16.to_be_bytes()); // SRV
            buf.extend_from_slice(&1u16.to_be_bytes()); // IN
            buf.extend_from_slice(&60u32.to_be_bytes()); // TTL=60
            let mut rdata = Vec::new();
            rdata.extend_from_slice(&prio.to_be_bytes());
            rdata.extend_from_slice(&weight.to_be_bytes());
            rdata.extend_from_slice(&port.to_be_bytes());
            for lbl in target.split('.') {
                rdata.push(u8::try_from(lbl.len()).expect("len"));
                rdata.extend_from_slice(lbl.as_bytes());
            }
            rdata.push(0);
            buf.extend_from_slice(&u16::try_from(rdata.len()).expect("rdlen").to_be_bytes());
            buf.extend_from_slice(&rdata);
        };

        push_srv(&mut resp, 20, 5, 8082, "b.svc.internal");
        push_srv(&mut resp, 10, 10, 8081, "a.svc.internal");

        let parsed = parse_dns_srv_response(0x1234, &resp).expect("parse srv");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].target, "a.svc.internal");
        assert_eq!(parsed[0].port, 8081);
        assert_eq!(parsed[1].target, "b.svc.internal");
        assert_eq!(parsed[1].port, 8082);
    }
}
