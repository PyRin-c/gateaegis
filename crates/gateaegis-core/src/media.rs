//! Media streaming intelligence: CTA-5004 CMCD (Common Media Client Data), CTA-5006 CMSD
//! (Common Media Server Data), and RFC 9218 Extensible HTTP Priorities (`Priority: u=0..7, i`).
//!
//! 100% Pure Safe Rust (`#![forbid(unsafe_code)]`), zero external crates, strictly bounded inputs.

use std::collections::BTreeMap;

use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, StatusCode};
use serde::{Deserialize, Serialize};

use crate::Error;

/// Declarative per-route media streaming intelligence configuration (CMCD, CMSD, RFC 9218
/// priority hints, and Pure-Rust MP4 pseudo-streaming).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct MediaStreamingConfig {
    /// Parse CTA-5004 CMCD headers (`CMCD-Object`/`Request`/`Session`/`Status`) and `?CMCD=`
    /// query parameters, exposing `$cmcd_br`, `$cmcd_bl`, `$cmcd_bs`, `$cmcd_mtp`, `$cmcd_nor`,
    /// `$cmcd_ot`, and `$cmcd_sid` variables (default `false`).
    #[serde(default)]
    pub cmcd_enabled: bool,
    /// Optional dynamic bitrate pacing multiplier applied to CMCD encoded bitrate (`br` kbps):
    /// `bytes_per_sec = (br * 1000 / 8) * multiplier` (e.g. `1.5`). Never exceeds a route's
    /// configured static `limit_rate_bytes_per_sec`.
    #[serde(default)]
    pub cmcd_dynamic_pacing_multiplier: Option<f64>,
    /// Allow client-reported CMCD buffer starvation (`bs`) or startup (`su`) to also bypass a
    /// route's static `limit_rate_bytes_per_sec` ceiling (default `false`: static `limit_rate`
    /// remains enforced and only dynamic CMCD throttling is lifted).
    #[serde(default)]
    pub cmcd_allow_starvation_bypass_limit_rate: bool,
    /// Minimum dynamic pacing floor in bytes/sec when `cmcd_dynamic_pacing_multiplier` is active
    /// (default `65_536` = 512 kbps).
    #[serde(default = "default_cmcd_min_pacing_bps")]
    pub cmcd_min_pacing_bytes_per_sec: u64,
    /// Trigger bounded background cache prefetch for CMCD `nor` (Next Object Request) relative
    /// URLs on cached proxy routes (default `false`).
    #[serde(default)]
    pub cmcd_prefetch_next_object: bool,
    /// Emit CTA-5006 `CMSD-Static` and `CMSD-Dynamic` server telemetry headers (default `false`).
    #[serde(default)]
    pub cmsd_enabled: bool,
    /// Server name reported in `CMSD-Static` `n="..."` (default `"gateaegis"`).
    #[serde(default)]
    pub cmsd_server_name: Option<String>,
    /// Optional suggested maximum bitrate in kbps advertised in `CMSD-Dynamic` `mb=...`.
    #[serde(default)]
    pub cmsd_max_bitrate_kbps: Option<u32>,
    /// Optional baseline estimated throughput in kbps advertised in `CMSD-Dynamic` `etp=...`
    /// when not overridden by client-reported throughput.
    #[serde(default)]
    pub cmsd_estimated_throughput_kbps: Option<u32>,
    /// Enable RFC 9218 Extensible Priority parsing and media-aware urgency derivation, exposing
    /// `$priority_u` / `$priority_i` and emitting normalized `Priority` response hints (default
    /// `false`).
    #[serde(default)]
    pub rfc9218_priority: bool,
    /// Enable Pure Safe Rust MP4 pseudo-streaming (`?start=` / `?end=` time-based `moov`
    /// trimming) on static `.mp4`/`.m4v` files (Nginx `ngx_http_mp4_module` equivalent; default
    /// `false`).
    #[serde(default)]
    pub mp4_pseudo_streaming: bool,
}

const fn default_cmcd_min_pacing_bps() -> u64 {
    65_536
}

impl PartialEq for MediaStreamingConfig {
    fn eq(&self, other: &Self) -> bool {
        self.cmcd_enabled == other.cmcd_enabled
            && self.cmcd_dynamic_pacing_multiplier.map(f64::to_bits)
                == other.cmcd_dynamic_pacing_multiplier.map(f64::to_bits)
            && self.cmcd_allow_starvation_bypass_limit_rate
                == other.cmcd_allow_starvation_bypass_limit_rate
            && self.cmcd_min_pacing_bytes_per_sec == other.cmcd_min_pacing_bytes_per_sec
            && self.cmcd_prefetch_next_object == other.cmcd_prefetch_next_object
            && self.cmsd_enabled == other.cmsd_enabled
            && self.cmsd_server_name == other.cmsd_server_name
            && self.cmsd_max_bitrate_kbps == other.cmsd_max_bitrate_kbps
            && self.cmsd_estimated_throughput_kbps == other.cmsd_estimated_throughput_kbps
            && self.rfc9218_priority == other.rfc9218_priority
            && self.mp4_pseudo_streaming == other.mp4_pseudo_streaming
    }
}

impl Eq for MediaStreamingConfig {}

impl MediaStreamingConfig {
    /// Returns `true` when all media streaming features are disabled.
    pub fn is_empty(&self) -> bool {
        !self.cmcd_enabled
            && self.cmcd_dynamic_pacing_multiplier.is_none()
            && !self.cmcd_prefetch_next_object
            && !self.cmsd_enabled
            && !self.rfc9218_priority
            && !self.mp4_pseudo_streaming
    }

    /// Validates configuration invariants (fail-closed against NaN/infinite/negative multipliers).
    pub fn validate(&self, context: &str) -> Result<(), Error> {
        if let Some(mult) = self.cmcd_dynamic_pacing_multiplier
            && (!mult.is_finite() || !(0.5..=20.0).contains(&mult))
        {
            return Err(Error::ConfigValidation(format!(
                "{context}.media.cmcd_dynamic_pacing_multiplier must be finite in 0.5..=20.0, got {mult}"
            )));
        }
        if let Some(name) = &self.cmsd_server_name
            && (name.trim().is_empty()
                || name.len() > 64
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')))
        {
            return Err(Error::ConfigValidation(format!(
                "{context}.media.cmsd_server_name contains invalid characters"
            )));
        }
        Ok(())
    }
}

/// Parsed CTA-5004 Common Media Client Data (CMCD) fields extracted from HTTP headers or `?CMCD=`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CmcdData {
    /// Encoded bitrate in kbps (`br`).
    pub br: Option<u32>,
    /// Current player buffer length in milliseconds (`bl`).
    pub bl: Option<u64>,
    /// Buffer starvation indicator (`bs`).
    pub bs: bool,
    /// Measured client throughput in kbps (`mtp`).
    pub mtp: Option<u32>,
    /// Next object request relative URL (`nor`).
    pub nor: Option<String>,
    /// Object type token (`ot`: `"m"`, `"a"`, `"v"`, `"av"`, `"i"`, `"c"`, `"k"`, etc.).
    pub ot: Option<String>,
    /// Media session identifier (`sid`).
    pub sid: Option<String>,
    /// Startup indicator (`su`).
    pub su: bool,
}

impl CmcdData {
    /// Populates `$cmcd_*` custom variables for `access_log`, `add_header`, and `map` rules.
    pub fn populate_vars(&self, vars: &mut BTreeMap<String, String>) {
        if let Some(br) = self.br {
            vars.insert("cmcd_br".to_string(), br.to_string());
        }
        if let Some(bl) = self.bl {
            vars.insert("cmcd_bl".to_string(), bl.to_string());
        }
        vars.insert(
            "cmcd_bs".to_string(),
            if self.bs { "1" } else { "0" }.to_string(),
        );
        vars.insert(
            "cmcd_su".to_string(),
            if self.su { "1" } else { "0" }.to_string(),
        );
        if let Some(mtp) = self.mtp {
            vars.insert("cmcd_mtp".to_string(), mtp.to_string());
        }
        if let Some(nor) = &self.nor {
            vars.insert("cmcd_nor".to_string(), nor.clone());
        }
        if let Some(ot) = &self.ot {
            vars.insert("cmcd_ot".to_string(), ot.clone());
        }
        if let Some(sid) = &self.sid {
            vars.insert("cmcd_sid".to_string(), sid.clone());
        }
    }

    /// Computes dynamic response pacing rate in bytes/sec from CMCD encoded bitrate (`br`).
    ///
    /// Returns `None` (no throttling) if the player signals buffer starvation (`bs`), startup
    /// (`su`), very low buffer (`bl < 2000 ms`), or no `br` was provided.
    pub fn dynamic_pacing_bytes_per_sec(&self, multiplier: f64, min_bps: u64) -> Option<u64> {
        if self.bs || self.su {
            return None;
        }
        if self.bl.is_some_and(|bl_ms| bl_ms < 2_000) {
            return None;
        }
        let br_kbps = self.br?;
        if br_kbps == 0 {
            return None;
        }
        let raw_bps = f64::from(br_kbps) * 125.0 * multiplier; // kbps * 1000 / 8 * mult
        if !raw_bps.is_finite() || raw_bps <= 0.0 {
            return None;
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let paced = (raw_bps.min(1_000_000_000.0) as u64).max(min_bps.max(4_096));
        Some(paced)
    }
}

/// Parses CTA-5004 CMCD telemetry from HTTP request headers (`CMCD-Object`, `CMCD-Request`,
/// `CMCD-Session`, `CMCD-Status`) and/or the `?CMCD=` query parameter under a strict request-wide
/// byte (2 KiB) and item (32) parsing budget.
pub fn parse_cmcd(headers: &HeaderMap, query: Option<&str>) -> Option<CmcdData> {
    const MAX_CMCD_TOTAL_BYTES: usize = 2048;
    const MAX_CMCD_TOTAL_ITEMS: usize = 32;

    let mut out = CmcdData::default();
    let mut found = false;
    let mut rem_bytes = MAX_CMCD_TOTAL_BYTES;
    let mut rem_items = MAX_CMCD_TOTAL_ITEMS;

    for hdr in ["cmcd-object", "cmcd-request", "cmcd-session", "cmcd-status"] {
        for val in headers.get_all(hdr) {
            if rem_bytes == 0 || rem_items == 0 {
                break;
            }
            if let Ok(s) = val.to_str()
                && s.len() <= rem_bytes
            {
                rem_bytes -= s.len();
                parse_cmcd_kv_list(s, &mut out, &mut rem_items);
                found = true;
            }
        }
    }

    if let Some(q) = query {
        for seg in q.split('&') {
            if rem_bytes == 0 || rem_items == 0 {
                break;
            }
            if let Some((k, v)) = seg.split_once('=')
                && k == "CMCD"
                && v.len() <= 4096
                && let Some(decoded) = percent_decode_bounded(v, rem_bytes)
            {
                rem_bytes = rem_bytes.saturating_sub(decoded.len());
                parse_cmcd_kv_list(&decoded, &mut out, &mut rem_items);
                found = true;
            }
        }
    }

    found.then_some(out)
}

fn is_valid_cmcd_ot(token: &str) -> bool {
    matches!(token, "m" | "a" | "v" | "av" | "i" | "c" | "tt" | "k" | "o")
}

fn parse_cmcd_kv_list(input: &str, out: &mut CmcdData, rem_items: &mut usize) {
    let bytes = input.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() && *rem_items > 0 {
        while idx < bytes.len() && (bytes[idx] == b',' || bytes[idx].is_ascii_whitespace()) {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }
        let start = idx;
        let mut in_quotes = false;
        let mut escaped = false;
        while idx < bytes.len() {
            let b = bytes[idx];
            if escaped {
                escaped = false;
            } else if b == b'\\' && in_quotes {
                escaped = true;
            } else if b == b'"' {
                in_quotes = !in_quotes;
            } else if b == b',' && !in_quotes {
                break;
            }
            idx += 1;
        }
        let item = input[start..idx].trim();
        *rem_items -= 1;
        if item.is_empty() {
            continue;
        }
        if let Some((k, raw_v)) = item.split_once('=') {
            let key = k.trim();
            let val = raw_v.trim();
            match key {
                "br" => {
                    if let Ok(v) = val.parse::<u32>() {
                        out.br = Some(v);
                    }
                }
                "bl" => {
                    if let Ok(v) = val.parse::<u64>() {
                        out.bl = Some(v);
                    }
                }
                "mtp" => {
                    if let Ok(v) = val.parse::<u32>() {
                        out.mtp = Some(v);
                    }
                }
                "bs" => out.bs = val != "false" && val != "0",
                "su" => out.su = val != "false" && val != "0",
                "ot" => {
                    let t = unquote_cmcd(val);
                    if is_valid_cmcd_ot(&t) {
                        out.ot = Some(t);
                    }
                }
                "nor" => {
                    let s = unquote_cmcd(val);
                    if !s.is_empty() && s.len() <= 512 {
                        out.nor = Some(s);
                    }
                }
                "sid" => {
                    let s = unquote_cmcd(val);
                    if !s.is_empty()
                        && s.len() <= 64
                        && s.bytes()
                            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
                    {
                        out.sid = Some(s);
                    }
                }
                _ => {}
            }
        } else {
            match item {
                "bs" => out.bs = true,
                "su" => out.su = true,
                _ => {}
            }
        }
    }
}

fn unquote_cmcd(raw: &str) -> String {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn percent_decode_bounded(raw: &str, max_len: usize) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len().min(max_len));
    let mut i = 0usize;
    while i < bytes.len() {
        if out.len() >= max_len {
            return None;
        }
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Safely resolves a CMCD `nor` (Next Object Request) relative path against the current canonical
/// request path using the exact same canonical path validator as normal HTTP requests
/// ([`crate::http_sec::validate_and_normalize_path`]), strictly rejecting absolute URLs, scheme
/// injections, path traversal (`..` / encoded `%2e`), backslashes, non-media extensions, and
/// control characters (SSRF / open-prefetch defense).
pub fn resolve_safe_cmcd_nor(current_path: &str, nor: &str) -> Option<String> {
    let trimmed = nor.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.contains("://")
        || trimmed.starts_with("//")
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    let (path_part, query_part) = match trimmed.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (trimmed, None),
    };
    let candidate_path = if path_part.starts_with('/') {
        path_part.to_string()
    } else {
        let base_dir = match current_path.rfind('/') {
            Some(pos) => &current_path[..=pos],
            None => "/",
        };
        format!("{base_dir}{path_part}")
    };
    // Reject any dot-segment prior to canonical normalization AND require exact canonical
    // validation so encoded traversal (`%2e%2e`, `%2f`, `%5c`) cannot bypass route matching.
    if candidate_path
        .split('/')
        .any(|seg| seg == ".." || seg == ".")
    {
        return None;
    }
    let normalized_path = crate::http_sec::validate_and_normalize_path(&candidate_path).ok()?;
    if !is_prefetchable_media_path(&normalized_path) {
        return None;
    }
    if let Some(q) = query_part
        && !q.is_empty()
    {
        Some(format!("{normalized_path}?{q}"))
    } else {
        Some(normalized_path)
    }
}

fn is_prefetchable_media_path(path: &str) -> bool {
    let Some(ext) = std::path::Path::new(path)
        .extension()
        .and_then(std::ffi::OsStr::to_str)
    else {
        return false;
    };
    ext.eq_ignore_ascii_case("m4s")
        || ext.eq_ignore_ascii_case("ts")
        || ext.eq_ignore_ascii_case("mp4")
        || ext.eq_ignore_ascii_case("m4v")
        || ext.eq_ignore_ascii_case("m4a")
        || ext.eq_ignore_ascii_case("aac")
        || ext.eq_ignore_ascii_case("opus")
        || ext.eq_ignore_ascii_case("webm")
        || ext.eq_ignore_ascii_case("m3u8")
        || ext.eq_ignore_ascii_case("mpd")
        || ext.eq_ignore_ascii_case("vtt")
        || ext.eq_ignore_ascii_case("srt")
        || ext.eq_ignore_ascii_case("cmfv")
        || ext.eq_ignore_ascii_case("cmfa")
        || ext.eq_ignore_ascii_case("cmft")
}

/// Attaches CTA-5006 `CMSD-Static` and `CMSD-Dynamic` response headers conveying server-side
/// throughput and bitrate hints to adaptive bitrate (ABR) players.
pub fn apply_cmsd_headers(
    cfg: &MediaStreamingConfig,
    status: StatusCode,
    path: &str,
    cmcd: Option<&CmcdData>,
    resp_headers: &mut HeaderMap,
) {
    if !cfg.cmsd_enabled || !status.is_success() {
        return;
    }
    let server_name = cfg.cmsd_server_name.as_deref().unwrap_or("gateaegis");
    let ot = infer_object_type(path, cmcd);
    let mut static_val = format!("n=\"{server_name}\"");
    if let Some(ot_tok) = ot {
        static_val.push_str(",ot=");
        static_val.push_str(ot_tok);
    }
    if let Ok(hv) = HeaderValue::from_str(&static_val) {
        resp_headers.insert(HeaderName::from_static("cmsd-static"), hv);
    }

    let mut dyn_parts: Vec<String> = Vec::new();
    let etp = cfg
        .cmsd_estimated_throughput_kbps
        .or_else(|| cmcd.and_then(|c| c.mtp));
    if let Some(etp_kbps) = etp {
        dyn_parts.push(format!("etp={etp_kbps}"));
    }
    if let Some(mb_kbps) = cfg.cmsd_max_bitrate_kbps {
        dyn_parts.push(format!("mb={mb_kbps}"));
    }
    if !dyn_parts.is_empty()
        && let Ok(hv) = HeaderValue::from_str(&dyn_parts.join(","))
    {
        resp_headers.insert(HeaderName::from_static("cmsd-dynamic"), hv);
    }
}

fn infer_object_type<'a>(path: &str, cmcd: Option<&'a CmcdData>) -> Option<&'a str> {
    if let Some(ot) = cmcd.and_then(|c| c.ot.as_deref())
        && is_valid_cmcd_ot(ot)
    {
        return Some(ot);
    }
    let ext = std::path::Path::new(path)
        .extension()
        .and_then(std::ffi::OsStr::to_str)?;
    if ext.eq_ignore_ascii_case("m3u8") || ext.eq_ignore_ascii_case("mpd") {
        Some("m")
    } else if ext.eq_ignore_ascii_case("m4s")
        || ext.eq_ignore_ascii_case("ts")
        || ext.eq_ignore_ascii_case("mp4")
    {
        Some("av")
    } else if ext.eq_ignore_ascii_case("m4a")
        || ext.eq_ignore_ascii_case("aac")
        || ext.eq_ignore_ascii_case("opus")
    {
        Some("a")
    } else if ext.eq_ignore_ascii_case("vtt") || ext.eq_ignore_ascii_case("srt") {
        Some("c")
    } else {
        None
    }
}

/// Parsed RFC 9218 Extensible HTTP Priority (`u=0..7`, `i`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rfc9218Priority {
    /// Urgency level `0` (highest) through `7` (lowest); RFC 9218 default is `3`.
    pub urgency: u8,
    /// Whether the response can be processed incrementally as chunks arrive (`i`).
    pub incremental: bool,
}

impl Default for Rfc9218Priority {
    fn default() -> Self {
        Self {
            urgency: 3,
            incremental: false,
        }
    }
}

impl Rfc9218Priority {
    /// Formats this priority as a canonical RFC 9218 structured-field `Priority` header value.
    pub fn to_header_value(self) -> HeaderValue {
        let s = if self.incremental {
            format!("u={}, i", self.urgency.min(7))
        } else {
            format!("u={}", self.urgency.min(7))
        };
        HeaderValue::from_str(&s).unwrap_or_else(|_| HeaderValue::from_static("u=3"))
    }
}

/// Splits an RFC 8941 structured-field dictionary header on commas outside quoted strings.
fn split_sf_members(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0usize;
    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                parts.push(&input[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
}

/// Strips optional RFC 8941 structured-field parameters (`;key=val`) outside quotes from a member.
fn strip_sf_params(member: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in member.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => return member[..idx].trim(),
            _ => {}
        }
    }
    member.trim()
}

/// Parses an RFC 9218 `Priority` HTTP header across all header lines (`u=0..7`, `i`, `i=?0`,
/// `i=?1`), handling RFC 8941 quoted-string extensions and per-member parameters (L9).
pub fn parse_rfc9218_priority(headers: &HeaderMap) -> Option<Rfc9218Priority> {
    let mut prio = Rfc9218Priority::default();
    let mut saw_any = false;
    for val in headers.get_all("priority") {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for part in split_sf_members(raw) {
            let tok = strip_sf_params(part);
            if tok.is_empty() {
                continue;
            }
            if tok == "i" || tok == "i=?1" {
                prio.incremental = true;
                saw_any = true;
            } else if tok == "i=?0" {
                prio.incremental = false;
                saw_any = true;
            } else if let Some(u_str) = tok.strip_prefix("u=")
                && let Ok(u) = u_str.trim().parse::<u8>()
                && u <= 7
            {
                prio.urgency = u;
                saw_any = true;
            }
        }
    }
    saw_any.then_some(prio)
}

/// Derives the effective RFC 9218 priority for a media request, respecting explicit client
/// `Priority` headers and falling back to media-aware heuristics (manifests/init/starving
/// players get urgency `0..=1`; segments get `2..=3`; non-media gets `5`).
pub fn derive_media_priority(
    headers: &HeaderMap,
    path: &str,
    cmcd: Option<&CmcdData>,
) -> Rfc9218Priority {
    if let Some(explicit) = parse_rfc9218_priority(headers) {
        // Boost starving players by 1 urgency tier (floor 0) when CMCD reports starvation.
        if cmcd.is_some_and(|c| c.bs) {
            return Rfc9218Priority {
                urgency: explicit.urgency.saturating_sub(1),
                incremental: explicit.incremental,
            };
        }
        return explicit;
    }

    if cmcd.is_some_and(|c| c.bs || c.su) {
        return Rfc9218Priority {
            urgency: 0,
            incremental: true,
        };
    }

    let ext = std::path::Path::new(path)
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("");
    if ext.eq_ignore_ascii_case("m3u8")
        || ext.eq_ignore_ascii_case("mpd")
        || cmcd
            .and_then(|c| c.ot.as_deref())
            .is_some_and(|ot| matches!(ot, "m" | "i" | "k"))
    {
        Rfc9218Priority {
            urgency: 0,
            incremental: false,
        }
    } else if ext.eq_ignore_ascii_case("m4s")
        || ext.eq_ignore_ascii_case("ts")
        || ext.eq_ignore_ascii_case("mp4")
        || ext.eq_ignore_ascii_case("m4a")
        || ext.eq_ignore_ascii_case("webm")
    {
        Rfc9218Priority {
            urgency: 2,
            incremental: true,
        }
    } else if ext.eq_ignore_ascii_case("vtt") || ext.eq_ignore_ascii_case("srt") {
        Rfc9218Priority {
            urgency: 3,
            incremental: false,
        }
    } else {
        Rfc9218Priority {
            urgency: 5,
            incremental: false,
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_cmcd_headers_and_query_and_computes_dynamic_pacing() {
        let mut hdrs = HeaderMap::new();
        hdrs.insert("cmcd-object", HeaderValue::from_static("br=4000,ot=v"));
        hdrs.insert(
            "cmcd-request",
            HeaderValue::from_static("bl=12000,mtp=10000,nor=\"seg002.m4s\""),
        );
        hdrs.insert("cmcd-session", HeaderValue::from_static("sid=\"sess-123\""));

        let cmcd = parse_cmcd(&hdrs, None).expect("cmcd");
        assert_eq!(cmcd.br, Some(4000));
        assert_eq!(cmcd.bl, Some(12_000));
        assert_eq!(cmcd.mtp, Some(10_000));
        assert_eq!(cmcd.nor.as_deref(), Some("seg002.m4s"));
        assert_eq!(cmcd.ot.as_deref(), Some("v"));
        assert_eq!(cmcd.sid.as_deref(), Some("sess-123"));
        assert!(!cmcd.bs);

        // 4000 kbps = 500_000 B/s; * 1.5 = 750_000 B/s.
        assert_eq!(
            cmcd.dynamic_pacing_bytes_per_sec(1.5, 65_536),
            Some(750_000)
        );

        // Buffer starvation disables throttling immediately.
        let q = "CMCD=br%3D4000%2Cbl%3D500%2Cbs";
        let cmcd_q = parse_cmcd(&HeaderMap::new(), Some(q)).expect("cmcd query");
        assert!(cmcd_q.bs);
        assert_eq!(cmcd_q.dynamic_pacing_bytes_per_sec(1.5, 65_536), None);
    }

    #[test]
    fn resolves_safe_cmcd_nor_and_blocks_traversal_or_ssrf() {
        assert_eq!(
            resolve_safe_cmcd_nor("/vod/movie/seg1.m4s", "seg2.m4s").as_deref(),
            Some("/vod/movie/seg2.m4s")
        );
        assert_eq!(
            resolve_safe_cmcd_nor("/vod/movie/seg1.m4s", "/vod/movie/seg3.m4s?v=1").as_deref(),
            Some("/vod/movie/seg3.m4s?v=1")
        );
        assert_eq!(
            resolve_safe_cmcd_nor("/vod/movie/seg1.m4s", "a.ts?x=..").as_deref(),
            Some("/vod/movie/a.ts?x=..")
        );
        assert_eq!(
            resolve_safe_cmcd_nor("/vod/movie/seg1.m4s", "seg..02.m4s").as_deref(),
            Some("/vod/movie/seg..02.m4s")
        );
        assert!(resolve_safe_cmcd_nor("/vod/movie/seg1.m4s", "../secret").is_none());
        assert!(resolve_safe_cmcd_nor("/vod/movie/seg1.m4s", "http://evil.test/x").is_none());
        assert!(resolve_safe_cmcd_nor("/vod/movie/seg1.m4s", "//evil.test/x").is_none());
    }

    #[test]
    fn derives_and_parses_rfc9218_media_priorities() {
        let mut h = HeaderMap::new();
        h.insert("priority", HeaderValue::from_static("u=1, i"));
        assert_eq!(
            parse_rfc9218_priority(&h),
            Some(Rfc9218Priority {
                urgency: 1,
                incremental: true
            })
        );

        assert_eq!(
            derive_media_priority(&HeaderMap::new(), "/live/master.m3u8", None).urgency,
            0
        );
        assert_eq!(
            derive_media_priority(&HeaderMap::new(), "/live/part1.m4s", None),
            Rfc9218Priority {
                urgency: 2,
                incremental: true
            }
        );
        let starving = CmcdData {
            bs: true,
            ..CmcdData::default()
        };
        assert_eq!(
            derive_media_priority(&HeaderMap::new(), "/live/part1.m4s", Some(&starving)).urgency,
            0
        );
    }
}
