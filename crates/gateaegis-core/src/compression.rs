//! 100% Pure Safe Rust dynamic HTTP response compression (`zstd`, `br`, `gzip`) and declarative
//! response body substitution (`sub_filter`).
//!
//! Policy B compliant:
//! - `zstd` uses Pure-Rust [`ruzstd::encoding`] (`zstd-sys` remains strictly banned).
//! - `br` uses Pure-Rust [`brotli`].
//! - `gzip` uses Pure-Rust [`flate2`] (`rust_backend`, `libz-sys` banned).

use std::borrow::Cow;
use std::io::Write;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{
    ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, ETAG,
    HeaderValue, VARY,
};
use http::{HeaderMap, Method, Response};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};

use crate::acl::{RequestVars, visit_request_vars};
use crate::body::{BodyError, GateBody};

mod br;
mod dispatch;
mod gzip;
#[cfg(feature = "idle-trim")]
pub use br::released_brotli_batches;
mod queue;
mod zstd;

/// Supported Pure-Rust HTTP content-encoding algorithms.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionAlgo {
    /// Zstandard (`Content-Encoding: zstd`, Pure-Rust `ruzstd`).
    Zstd,
    /// Brotli (`Content-Encoding: br`, Pure-Rust `brotli`).
    Br,
    /// Gzip (`Content-Encoding: gzip`, Pure-Rust `flate2/rust_backend`).
    Gzip,
}

impl CompressionAlgo {
    /// Canonical HTTP `Content-Encoding` token.
    pub const fn as_header_str(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Br => "br",
            Self::Gzip => "gzip",
        }
    }
}

/// Declarative dynamic response compression configuration for reverse proxy, FastCGI, and
/// generated HTTP responses (Nginx `gzip` / `brotli` / `zstd` equivalent).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompressionConfig {
    /// Enable dynamic response compression (default `false`).
    #[serde(default)]
    pub enabled: bool,
    /// Minimum response body size in bytes eligible for compression (default `256`).
    #[serde(default = "default_min_length")]
    pub min_length: usize,
    /// Maximum response body size in bytes eligible for buffered dynamic compression
    /// (default 4 MiB, subject to the process-wide 32 MiB input budget).
    #[serde(default = "default_max_length")]
    pub max_length: usize,
    /// Enabled algorithms in server preference order (default `[zstd, br, gzip]`).
    #[serde(default = "default_algorithms")]
    pub algorithms: Vec<CompressionAlgo>,
    /// Compressible MIME media-type prefixes (empty uses standard text/JSON/JS/CSS/SVG/XML/WASM list).
    #[serde(default)]
    pub mime_types: Vec<String>,
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_length: default_min_length(),
            max_length: default_max_length(),
            algorithms: default_algorithms(),
            mime_types: Vec::new(),
        }
    }
}

const fn default_min_length() -> usize {
    256
}

const fn default_max_length() -> usize {
    4 * 1024 * 1024
}

fn default_algorithms() -> Vec<CompressionAlgo> {
    vec![
        CompressionAlgo::Zstd,
        CompressionAlgo::Br,
        CompressionAlgo::Gzip,
    ]
}

/// Single `sub_filter` pattern -> replacement rule (Nginx `sub_filter` directive).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SubFilterRule {
    /// Literal substring to search for in the response body.
    pub pattern: String,
    /// Replacement text (supports `$scheme`, `$host`, `$http_host`, `$uri`, `$args`, `$request_uri`).
    pub replacement: String,
    /// Match `pattern` ASCII case-insensitively (default `true`, matching Nginx `sub_filter`).
    #[serde(default = "default_true")]
    pub case_insensitive: bool,
    /// Replace only the first occurrence per rule (default `true`, matching Nginx `sub_filter_once on`).
    #[serde(default = "default_true")]
    pub once: bool,
}

/// Declarative response body substitution configuration (`sub_filter` / `sub_filter_types`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(from = "SubFilterInput")]
pub struct SubFilterConfig {
    /// Ordered substitution rules applied to eligible uncompressed responses.
    #[serde(default)]
    pub rules: Vec<SubFilterRule>,
    /// Eligible MIME prefixes (default `["text/html"]` when empty).
    #[serde(default)]
    pub types: Vec<String>,
    /// Maximum body size in bytes eligible for substitution (default 4 MiB).
    #[serde(default = "default_max_length")]
    pub max_body_bytes: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubFilterInput {
    #[serde(default)]
    rules: Vec<SubFilterRule>,
    #[serde(default)]
    types: Vec<String>,
    #[serde(default = "default_max_length")]
    max_body_bytes: usize,
    #[serde(default)]
    include_html: bool,
}

impl From<SubFilterInput> for SubFilterConfig {
    fn from(mut input: SubFilterInput) -> Self {
        if input.include_html && needs_sub_filter_html(&input.types) {
            input.types.push("text/html".into());
        }
        Self {
            rules: input.rules,
            types: input.types,
            max_body_bytes: input.max_body_bytes,
        }
    }
}

pub(crate) fn needs_sub_filter_html(types: &[String]) -> bool {
    !types.is_empty()
        && !types.iter().any(|media| {
            let media = media.trim();
            media == "*" || media.eq_ignore_ascii_case("text/html")
        })
}

impl SubFilterConfig {
    /// Returns `true` when no `sub_filter` rules are configured.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

const fn default_true() -> bool {
    true
}

/// Parsed client `Accept-Encoding` support flags respecting `q=0` rejections.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AcceptedEncodings {
    /// Client accepts `zstd`.
    pub zstd: bool,
    /// Client accepts `br`.
    pub br: bool,
    /// Client accepts `gzip`.
    pub gzip: bool,
}

/// Parses `Accept-Encoding` headers into finite supported coding booleans.
pub fn parse_accepted_encodings(headers: &HeaderMap) -> AcceptedEncodings {
    let mut acc = AcceptedEncodings::default();
    for val in headers.get_all(ACCEPT_ENCODING) {
        let Ok(s) = val.to_str() else {
            continue;
        };
        for item in s.split(',') {
            let mut parts = item.split(';');
            let coding = parts.next().unwrap_or("").trim();
            let rejected = parts.any(|p| {
                p.trim()
                    .strip_prefix("q=")
                    .and_then(|q| q.trim().parse::<f32>().ok())
                    .is_some_and(|q| q <= 0.0)
            });
            if rejected {
                continue;
            }
            if coding.eq_ignore_ascii_case("zstd") {
                acc.zstd = true;
            } else if coding.eq_ignore_ascii_case("br") {
                acc.br = true;
            } else if coding.eq_ignore_ascii_case("gzip") {
                acc.gzip = true;
            }
        }
    }
    acc
}

/// Selects the highest-priority enabled algorithm accepted by the client.
pub fn negotiate_compression(
    accepted: AcceptedEncodings,
    server_order: &[CompressionAlgo],
) -> Option<CompressionAlgo> {
    for &algo in server_order {
        let ok = match algo {
            CompressionAlgo::Zstd => accepted.zstd,
            CompressionAlgo::Br => accepted.br,
            CompressionAlgo::Gzip => accepted.gzip,
        };
        if ok {
            return Some(algo);
        }
    }
    None
}

/// Compresses `raw` bytes using the selected 100% Pure Safe Rust codec (`zstd`, `br`, or `gzip`).
pub fn compress_bytes_pure_rust(raw: &[u8], algo: CompressionAlgo) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    // Preserve the representation used by the static file path and its strong ETag.
    compress_into(raw, algo, 22, &mut out)?;
    Ok(out)
}

fn compress_into(
    raw: &[u8],
    algo: CompressionAlgo,
    br_window_bits: u32,
    sink: &mut impl Write,
) -> std::io::Result<()> {
    match algo {
        CompressionAlgo::Zstd => {
            ruzstd::encoding::compress(raw, sink, ruzstd::encoding::CompressionLevel::Fastest);
        }
        CompressionAlgo::Br => {
            let mut writer = brotli::CompressorWriter::new(sink, 4096, 4, br_window_bits);
            writer.write_all(raw)?;
        }
        CompressionAlgo::Gzip => gzip_parts([raw], sink)?,
    }
    Ok(())
}

// One stream and one CRC across all frames. Do not flush between writes:
// a DATA boundary is not a deflate block boundary.
fn gzip_parts<'a>(
    parts: impl IntoIterator<Item = &'a [u8]>,
    sink: &mut impl Write,
) -> std::io::Result<()> {
    let mut encoder = flate2::write::GzEncoder::new(sink, flate2::Compression::fast());
    for part in parts {
        encoder.write_all(part)?;
    }
    encoder.finish()?;
    Ok(())
}

// Bound geometric growth too, even when the configured limit is not a power of two.
fn reserve_bounded(bytes: &mut Vec<u8>, additional: usize, limit: usize) {
    let needed = bytes.len() + additional;
    if needed > bytes.capacity() {
        let target = bytes.capacity().saturating_mul(2).max(needed).min(limit);
        bytes.reserve_exact(target - bytes.len());
    }
}

struct SmallerOutput {
    limit: usize,
    bytes: Option<Vec<u8>>,
}

impl Write for SmallerOutput {
    fn write(&mut self, chunk: &[u8]) -> std::io::Result<usize> {
        if let Some(buf) = &mut self.bytes {
            if chunk.len() >= self.limit.saturating_sub(buf.len()) {
                // Discard all remaining writes, including finalization. ruzstd assumes
                // that its sink is infallible and can panic on a short/error write.
                self.bytes = None;
            } else {
                reserve_bounded(buf, chunk.len(), self.limit - 1);
                buf.extend_from_slice(chunk);
            }
        }
        Ok(chunk.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// Brotli can refer back up to 2^lgwin - 16 bytes. Cover the whole buffered
// input up to the existing 22-bit window, keeping the standard 18+ encoding.
fn dynamic_brotli_window(len: usize) -> u32 {
    (len.saturating_add(15).ilog2() + 1).clamp(18, 22)
}

// Listeners, static mounts and new configuration generations share the same
// CPU budget. Other blocking tasks never consume a compression permit.
pub(crate) static COMPRESSION_WORKERS: std::sync::LazyLock<CompressionWorkers> =
    std::sync::LazyLock::new(|| {
        let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        // On Windows available_parallelism can report the machine-wide count
        // even with process affinity. Respect a smaller multi-thread runtime
        // budget at first use without forcing current-thread embedders to one.
        #[cfg(windows)]
        let cpus = windows_worker_limit(cpus);
        CompressionWorkers::new(cpus)
    });

#[cfg(windows)]
fn windows_worker_limit(cpus: usize) -> usize {
    tokio::runtime::Handle::try_current()
        .ok()
        .filter(|rt| rt.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
        .map_or(cpus, |rt| cpus.min(rt.metrics().num_workers()))
}

// Leave room for HTTP processing on a saturated Windows runtime.
// Larger hosts already have spare CPUs beyond the shared eight-slot cap.
#[cfg(windows)]
const fn windows_brotli_width(cpus: usize, slots: usize) -> usize {
    if cpus <= 8 && slots > 6 { 6 } else { slots }
}

pub(crate) struct CompressionWorkers {
    #[cfg(windows)]
    br_slots: tokio::sync::Semaphore,
    slots: usize,
    permits: tokio::sync::Semaphore,
    brotli: dispatch::Dispatch,
}

impl CompressionWorkers {
    const fn new(cpus: usize) -> Self {
        // Bound simultaneous per-codec workspaces even on large hosts.
        let count = if cpus > 8 { 8 } else { cpus };
        #[cfg(windows)]
        let width = windows_brotli_width(cpus, count);
        #[cfg(not(windows))]
        let width = count;
        Self {
            #[cfg(windows)]
            br_slots: tokio::sync::Semaphore::const_new(width),
            slots: count,
            permits: tokio::sync::Semaphore::const_new(count),
            brotli: dispatch::Dispatch::new(width),
        }
    }

    pub(crate) async fn run<I, R>(
        &'static self,
        input: I,
        encode: impl FnOnce(I) -> R + Send + 'static,
    ) -> Option<R>
    where
        I: Send + 'static,
        R: Send + 'static,
    {
        self.run_inner(input, encode, false).await
    }

    async fn run_inner<I, R>(
        &'static self,
        input: I,
        encode: impl FnOnce(I) -> R + Send + 'static,
        reuse_worker: bool,
    ) -> Option<R>
    where
        I: Send + 'static,
        R: Send + 'static,
    {
        // With one slot the post-acquire count cannot distinguish an isolated
        // encode from a backlog. Sample contention before joining the FIFO.
        let single_busy =
            reuse_worker && self.brotli.width == 1 && self.permits.available_permits() == 0;
        // Acquire the narrower budget first so a waiting Brotli job
        // never takes a shared CPU slot away from another codec.
        #[cfg(windows)]
        let br_permit = if reuse_worker && self.brotli.width < self.slots {
            Some(self.br_slots.acquire().await.ok()?)
        } else {
            None
        };
        let permit = self.permits.acquire().await.ok()?;
        #[cfg(windows)]
        let permit = (permit, br_permit);
        // Only the request owns a queued job. The worker takes ownership on
        // start, so dropping the request cannot release a running job's slot.
        // No lock is held while encoding or waiting for the result.
        let work = Arc::new(std::sync::Mutex::new(Some((permit, input))));
        let queued = Arc::downgrade(&work);
        let execute = move || {
            let (_permit, input) = queued.upgrade()?.lock().ok()?.take()?;
            Some(encode(input))
        };
        if reuse_worker
            && (self.brotli.width > 1 || single_busy)
            && tokio::runtime::Handle::current().runtime_flavor()
                == tokio::runtime::RuntimeFlavor::MultiThread
        {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let job = Box::new(move || {
                let _ = tx.send(execute());
            });
            if let Err(job) = self.brotli.submit(job, || {
                single_busy || self.permits.available_permits() + 1 < self.slots
            }) {
                tokio::task::spawn_blocking(job).await.ok()?;
            }
            return rx.await.ok().flatten();
        }
        tokio::task::spawn_blocking(execute).await.ok().flatten()
    }
}

// A bounded number of DATA frames can feed gzip and Zstd directly.
// Keep the original frames until the encoder succeeds, just like a flat input.
#[derive(Clone)]
enum Input {
    Flat(Bytes),
    Frames(Arc<Vec<Bytes>>, usize),
}

impl Input {
    fn len(&self) -> usize {
        match self {
            Self::Flat(data) => data.len(),
            Self::Frames(_, len) => *len,
        }
    }

    fn flatten(self) -> Bytes {
        match self {
            Self::Flat(data) => data,
            Self::Frames(parts, len) => {
                let mut joined = Vec::with_capacity(len);
                for frame in parts.iter() {
                    joined.extend_from_slice(frame);
                }
                Bytes::from(joined)
            }
        }
    }
}

async fn compress_dynamic(
    raw: Input,
    algo: CompressionAlgo,
    ticket: queue::Charge,
) -> Result<Bytes, Bytes> {
    let scratch = (algo == CompressionAlgo::Br).then(br::Scratch::join);
    COMPRESSION_WORKERS
        .run_inner(
            (raw.clone(), ticket, scratch),
            move |(input, _ticket, scratch)| {
                let mut out = SmallerOutput {
                    limit: input.len(),
                    bytes: Some(Vec::new()),
                };
                match (&input, algo) {
                    (Input::Frames(frames, len), CompressionAlgo::Zstd) => {
                        zstd::compress_frames(frames, *len, &mut out);
                    }
                    (Input::Flat(bytes), CompressionAlgo::Zstd) => zstd::compress(bytes, &mut out),
                    (Input::Frames(frames, len), CompressionAlgo::Gzip) => {
                        return gzip::compress(frames.iter().map(Bytes::as_ref), *len);
                    }
                    (Input::Flat(bytes), CompressionAlgo::Gzip) => {
                        return gzip::compress(std::iter::once(bytes.as_ref()), bytes.len());
                    }
                    (_, CompressionAlgo::Br) => {
                        br::compress(&input.flatten(), scratch?, &mut out).ok()?;
                    }
                }
                out.bytes.map(Bytes::from)
            },
            algo == CompressionAlgo::Br,
        )
        .await
        .flatten()
        .ok_or_else(|| raw.flatten())
}

/// Returns `true` if `content_type` matches an explicit allowlist or the default compressible
/// MIME media-type set.
pub fn is_compressible_content_type(content_type: &str, custom_types: &[String]) -> bool {
    let media = content_type.split(';').next().unwrap_or("").trim();
    if media.is_empty() {
        return false;
    }
    let starts = |prefix: &str| {
        media
            .get(..prefix.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
    };
    if !custom_types.is_empty() {
        return custom_types
            .iter()
            .map(|t| t.trim())
            .any(|t| t == "*" || starts(t));
    }
    starts("text/")
        || [
            "application/javascript",
            "application/x-javascript",
            "application/json",
            "application/xml",
            "application/xhtml+xml",
            "application/rss+xml",
            "application/atom+xml",
            "application/wasm",
            "application/vnd.apple.mpegurl",
            "application/x-mpegurl",
            "image/svg+xml",
        ]
        .iter()
        .any(|t| media.eq_ignore_ascii_case(t))
        || ["+json", "+xml"].iter().any(|suffix| {
            media
                .get(media.len().saturating_sub(suffix.len())..)
                .is_some_and(|s| s.eq_ignore_ascii_case(suffix))
        })
}

fn has_no_transform(headers: &HeaderMap) -> bool {
    headers.get_all(CACHE_CONTROL).iter().any(|v| {
        v.to_str().is_ok_and(|s| {
            s.as_bytes()
                .windows(b"no-transform".len())
                .any(|part| part.eq_ignore_ascii_case(b"no-transform"))
        })
    })
}

fn append_vary_accept_encoding(headers: &mut HeaderMap) {
    let already = headers.get_all(VARY).iter().any(|v| {
        v.to_str().is_ok_and(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("accept-encoding") || tok.trim() == "*")
        })
    });
    if !already {
        headers.append(VARY, HeaderValue::from_static("Accept-Encoding"));
    }
}

fn weaken_etag_if_strong(headers: &mut HeaderMap) {
    if let Some(etag) = headers.get(ETAG).and_then(|v| v.to_str().ok()) {
        let trimmed = etag.trim();
        if trimmed.starts_with('"')
            && let Ok(weak) = HeaderValue::from_str(&format!("W/{trimmed}"))
        {
            headers.insert(ETAG, weak);
        }
    }
}

/// Applies declarative `sub_filter` body substitutions to eligible uncompressed responses
/// with strict aggregate output byte budgeting and transport-error / trailer preservation (H9, M9).
pub async fn maybe_apply_sub_filter(
    resp: Response<GateBody>,
    method: &Method,
    cfg: &SubFilterConfig,
    vars: &RequestVars<'_>,
) -> Response<GateBody> {
    if !sub_filter_eligible(&resp, method, cfg) {
        return resp;
    }
    apply_eligible_filter(resp, cfg, vars).await
}

#[derive(Clone, Copy)]
struct NginxSubFilter;

/// Migrated filters match only the original bytes. For HEAD, omit metadata
/// that would describe the unfiltered representation, without reading a body.
pub(crate) fn prepare_nginx_sub_filter(
    resp: &mut Response<GateBody>,
    method: &Method,
    cfg: &SubFilterConfig,
) {
    if *method == Method::HEAD {
        if sub_filter_eligible(resp, &Method::GET, cfg) {
            resp.headers_mut().remove(CONTENT_LENGTH);
            resp.headers_mut().remove(ETAG);
            resp.headers_mut().remove(http::header::LAST_MODIFIED);
        }
    } else {
        resp.extensions_mut().insert(NginxSubFilter);
    }
}

fn sub_filter_eligible(resp: &Response<GateBody>, method: &Method, cfg: &SubFilterConfig) -> bool {
    if cfg.is_empty() || *method == Method::HEAD {
        return false;
    }
    let status = resp.status();
    if status.is_informational()
        || matches!(
            status,
            http::StatusCode::NO_CONTENT
                | http::StatusCode::PARTIAL_CONTENT
                | http::StatusCode::NOT_MODIFIED
        )
    {
        return false;
    }
    // Never mutate already-compressed or `no-transform` responses.
    if resp.headers().contains_key(CONTENT_ENCODING) || has_no_transform(resp.headers()) {
        return false;
    }
    let Some(ct) = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let media = ct.split(';').next().unwrap_or("").trim();
    let eligible = if cfg.types.is_empty() {
        media.eq_ignore_ascii_case("text/html")
    } else {
        cfg.types.iter().any(|t| {
            let norm = t.trim();
            norm == "*" || media.eq_ignore_ascii_case(norm)
        })
    };
    if !eligible {
        return false;
    }
    let max_bytes = cfg.max_body_bytes.max(1024);
    if let Some(cl) = resp
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        && cl > max_bytes
    {
        return false;
    }
    true
}

async fn apply_eligible_filter(
    resp: Response<GateBody>,
    cfg: &SubFilterConfig,
    vars: &RequestVars<'_>,
) -> Response<GateBody> {
    let max_bytes = cfg.max_body_bytes.max(1024);
    let max_output_bytes = max_bytes.saturating_mul(2).min(16 * 1024 * 1024);

    let (mut parts, body) = resp.into_parts();
    let (collected, trailers) = match collect_bounded_body(body, max_bytes).await {
        BoundedCollectOutcome::Complete { data, trailers } => (data.flatten(), trailers),
        BoundedCollectOutcome::Exceeded(orig_body, _) => {
            return Response::from_parts(parts, orig_body);
        }
        BoundedCollectOutcome::TransportError(err) => {
            tracing::debug!(error = %err, "sub_filter interrupted by upstream body error");
            // Propagate upstream transport failure instead of returning a silently truncated 200 OK (M9).
            let mut err_resp = Response::new(GateBody::full(Bytes::from_static(
                b"upstream response interrupted",
            )));
            *err_resp.status_mut() = http::StatusCode::BAD_GATEWAY;
            return err_resp;
        }
    };

    let filtered = if parts.extensions.get::<NginxSubFilter>().is_some() && cfg.rules.len() > 1 {
        apply_nginx_substitutions(&collected, &cfg.rules, vars, max_output_bytes)
            .map(Bytes::from)
            .ok_or(collected)
    } else {
        filter_bytes(collected, &cfg.rules, vars, max_output_bytes)
    };
    let text = match filtered {
        Ok(changed) => changed,
        Err(original) => return buffered_response(parts, original, trailers),
    };
    parts.headers.remove(ETAG);
    parts.headers.remove(http::header::LAST_MODIFIED);
    set_transformed_length(&mut parts.headers, text.len(), trailers.is_some());
    buffered_response(parts, text, trailers)
}

// A single fixed-width literal rule cannot exceed the output budget or
// require rollback after a later rule. Validate before changing any bytes.
fn filter_bytes(
    data: Bytes,
    rules: &[SubFilterRule],
    vars: &RequestVars<'_>,
    limit: usize,
) -> Result<Bytes, Bytes> {
    let mut data = data;
    if let [rule] = rules
        && data.len() <= limit
        && !rule.pattern.is_empty()
        && rule.pattern.len() == rule.replacement.len()
        && !rule.replacement.contains('$')
        && data.is_unique()
    {
        if std::str::from_utf8(&data).is_err() {
            return Err(data);
        }
        let Some(mut pos) = find_pattern(&data, rule) else {
            return Err(data);
        };
        match data.try_into_mut() {
            Ok(mut buf) => {
                loop {
                    let end = pos + rule.pattern.len();
                    buf[pos..end].copy_from_slice(rule.replacement.as_bytes());
                    if rule.once {
                        break;
                    }
                    let Some(next) = find_pattern(&buf[end..], rule) else {
                        break;
                    };
                    pos = end + next;
                }
                return Ok(buf.freeze());
            }
            Err(shared) => data = shared,
        }
    }
    apply_substitutions(&data, rules, vars, limit)
        .map(Bytes::from)
        .ok_or(data)
}

// Keep the original intact for invalid UTF-8, misses and rollback after *any* rule.
fn apply_substitutions(
    data: &[u8],
    rules: &[SubFilterRule],
    vars: &RequestVars<'_>,
    limit: usize,
) -> Option<String> {
    let original = std::str::from_utf8(data).ok()?;
    let mut output = None;
    for rule in rules {
        let current = output.as_deref().unwrap_or(original);
        if let Cow::Owned(changed) = replace_substring_bounded(current, rule, vars, limit)? {
            output = Some(changed);
        }
    }
    output
}

fn apply_nginx_substitutions(
    data: &[u8],
    rules: &[SubFilterRule],
    vars: &RequestVars<'_>,
    limit: usize,
) -> Option<String> {
    let original = std::str::from_utf8(data).ok()?;
    // Keep the next match for each rule. A rule that never matches is not
    // rescanned after every replacement by a different rule.
    let mut matches: Vec<_> = rules
        .iter()
        .map(|rule| {
            (!rule.pattern.is_empty())
                .then(|| find_pattern(data, rule))
                .flatten()
        })
        .collect();
    let mut output = String::new();
    let mut consumed = 0;
    while let Some((pos, index)) = matches
        .iter()
        .enumerate()
        .filter_map(|(index, next)| next.map(|pos| (pos, index)))
        .min()
    {
        let rule = &rules[index];
        append_bounded(&mut output, original.get(consumed..pos)?, limit)?;
        visit_request_vars(&rule.replacement, vars, |part| {
            append_bounded(&mut output, part, limit)
        })?;
        consumed = pos + rule.pattern.len();
        if rule.once {
            matches[index] = None;
        }
        for (next, rule) in matches.iter_mut().zip(rules) {
            if next.is_some_and(|pos| pos < consumed) {
                *next = find_pattern(&data[consumed..], rule).map(|pos| consumed + pos);
            }
        }
    }
    if consumed == 0 {
        return None;
    }
    append_bounded(&mut output, original.get(consumed..)?, limit)?;
    Some(output)
}

fn set_transformed_length(headers: &mut HeaderMap, len: usize, has_trailers: bool) {
    if has_trailers {
        headers.remove(CONTENT_LENGTH);
    } else {
        headers.insert(CONTENT_LENGTH, HeaderValue::from(len));
    }
}

fn buffered_response(
    parts: http::response::Parts,
    bytes: Bytes,
    trailers: Option<HeaderMap>,
) -> Response<GateBody> {
    let mut body = GateBody::full(bytes);
    if let Some(tr) = trailers {
        body = body.with_trailers(tr);
    }
    Response::from_parts(parts, body)
}

/// Applies Pure-Rust dynamic response compression (`zstd`, `br`, `gzip`) to eligible proxy,
/// FastCGI, or generated HTTP responses.
pub async fn maybe_compress_response(
    resp: Response<GateBody>,
    method: &Method,
    req_headers: &HeaderMap,
    cfg: &CompressionConfig,
) -> Response<GateBody> {
    let accepted = parse_accepted_encodings(req_headers);
    maybe_compress_response_with_accepted(resp, method, accepted, cfg).await
}

/// Applies Pure-Rust dynamic response compression using a pre-parsed 3-byte
/// [`AcceptedEncodings`] bitset (avoiding any `HeaderMap` clone on the hot path).
pub async fn maybe_compress_response_with_accepted(
    resp: Response<GateBody>,
    method: &Method,
    accepted: AcceptedEncodings,
    cfg: &CompressionConfig,
) -> Response<GateBody> {
    queue::QUEUE
        .transform(resp, method, accepted, cfg, None, None)
        .await
}

/// Admit before the `sub_filter` step, which may otherwise materialize the whole
/// upstream response before the compression queue can exert backpressure.
pub(crate) async fn transform_with_shutdown(
    resp: Response<GateBody>,
    method: &Method,
    accepted: AcceptedEncodings,
    cfg: &CompressionConfig,
    filter: Option<queue::Filter<'_>>,
    wait_limit: std::time::Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Response<GateBody> {
    tokio::select! {
        biased;
        () = crate::server::wait_shutdown(&mut shutdown) => queue::unavailable(),
        response = queue::QUEUE.transform(resp, method, accepted, cfg, filter, Some(wait_limit)) => response,
    }
}

fn interrupted(err: &BodyError) -> Response<GateBody> {
    tracing::debug!(error = %err, "dynamic compression interrupted by upstream body error");
    let mut error = Response::new(GateBody::full(Bytes::from_static(
        b"upstream response interrupted",
    )));
    *error.status_mut() = http::StatusCode::BAD_GATEWAY;
    error
}

async fn compress_admitted(
    resp: Response<GateBody>,
    cfg: &CompressionConfig,
    algo: CompressionAlgo,
    ticket: queue::Charge,
) -> Response<GateBody> {
    // Hints only reduce the allowed collection size. The actual frames are
    // always checked, including on a lying or stale Content-Length.
    let min_len = cfg.min_length;
    let max_len = ticket
        .num_permits()
        .min(cfg.max_length.max(min_len).max(1024));

    let (parts, body) = resp.into_parts();
    let (raw, trailers) = match collect_input(body, max_len, Some(algo), None).await {
        BoundedCollectOutcome::Complete { data, trailers } => (data, trailers),
        BoundedCollectOutcome::Exceeded(orig_body, _) => {
            return Response::from_parts(parts, orig_body);
        }
        BoundedCollectOutcome::TransportError(err) => {
            return interrupted(&err);
        }
    };

    compress_collected(parts, raw, trailers, min_len, algo, ticket).await
}

async fn compress_collected(
    mut parts: http::response::Parts,
    raw: Input,
    trailers: Option<HeaderMap>,
    min_len: usize,
    algo: CompressionAlgo,
    mut ticket: queue::Charge,
) -> Response<GateBody> {
    if raw.len() < min_len || raw.len() == 0 {
        return buffered_response(parts, raw.flatten(), trailers);
    }
    // Return the unused reservation before waiting for a CPU slot. The
    // worker owns the actual byte charge even if the caller is cancelled.
    ticket.shrink(raw.len());
    #[cfg(feature = "idle-trim")]
    let large_gzip = algo == CompressionAlgo::Gzip
        && matches!(&raw, Input::Frames(_, len) if *len >= 1024 * 1024);
    let compressed = match compress_dynamic(raw, algo, ticket).await {
        Ok(bytes) => bytes,
        Err(original) => return buffered_response(parts, original, trailers),
    };
    #[cfg(feature = "idle-trim")]
    if large_gzip {
        RELEASED_GZIP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    parts.headers.insert(
        CONTENT_ENCODING,
        HeaderValue::from_static(algo.as_header_str()),
    );
    weaken_etag_if_strong(&mut parts.headers);
    set_transformed_length(&mut parts.headers, compressed.len(), trailers.is_some());
    buffered_response(parts, compressed, trailers)
}

#[cfg(feature = "idle-trim")]
static RELEASED_GZIP: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Wrapping generation for idle maintenance after large shared Brotli batches
/// or successful gzip jobs with at least 1 MiB of segmented input.
#[cfg(feature = "idle-trim")]
pub fn compression_release_generation() -> usize {
    released_brotli_batches().wrapping_add(RELEASED_GZIP.load(std::sync::atomic::Ordering::Relaxed))
}

enum BoundedCollectOutcome {
    Complete {
        data: Input,
        trailers: Option<HeaderMap>,
    },
    Exceeded(GateBody, usize),
    TransportError(BodyError),
}

// A small shared view can pin a much larger upstream allocation for a slow receiver.
// Bytes does not expose the capacity of its owner, so detach only small shared frames.
fn finish_collection(first: Bytes, joined: Vec<u8>) -> Bytes {
    if !joined.is_empty() {
        Bytes::from(joined)
    } else if !first.is_empty() && first.len() < 4096 && !first.is_unique() {
        Bytes::copy_from_slice(&first)
    } else {
        first
    }
}

async fn collect_bounded_body(body: GateBody, max_bytes: usize) -> BoundedCollectOutcome {
    collect_input(body, max_bytes, None, None).await
}

fn finish_input(
    first: Bytes,
    joined: Vec<u8>,
    mut frames: Vec<Bytes>,
    tail: Option<gzip::Page>,
    buffered: usize,
) -> Input {
    if frames.is_empty() {
        return Input::Flat(finish_collection(first, joined));
    }
    if let Some(page) = tail {
        frames.push(page.seal());
    }
    Input::Frames(Arc::new(frames), buffered)
}

async fn collect_input(
    mut body: GateBody,
    max_bytes: usize,
    codec: Option<CompressionAlgo>,
    prefix: Option<(&queue::CompressionQueue, u32)>,
) -> BoundedCollectOutcome {
    let paged = codec == Some(CompressionAlgo::Gzip) && max_bytes > queue::PREFIX;
    let segmented = matches!(codec, Some(CompressionAlgo::Zstd | CompressionAlgo::Gzip)) && !paged;
    // Keep a single DATA frame intact. Never preallocate from a declared Content-Length.
    let mut first = Bytes::new();
    let mut joined = Vec::new();
    let mut frames = Vec::new();
    let mut tail = None;
    let mut buffered = 0usize;
    let mut trailers: Option<HeaderMap> = None;
    while let Some(frame_res) = body.frame().await {
        let frame = match frame_res {
            Ok(frame) => frame,
            Err(err) => return BoundedCollectOutcome::TransportError(err),
        };
        match frame.into_data() {
            Ok(data) if data.is_empty() => {}
            Ok(data) => {
                let held = buffered.saturating_add(data.len());
                if data.len() > max_bytes - buffered
                    || prefix.is_some_and(|(q, count)| {
                        queue::crossed_probe_boundary(buffered, held) && q.under_pressure(count)
                    })
                {
                    let mut stream = GateBody::from_body(ChainedBody {
                        prefix: Some(finish_input(first, joined, frames, tail, buffered).flatten()),
                        second: Some(data),
                        rest: body,
                    });
                    if let Some(tr) = trailers {
                        stream = stream.with_trailers(tr);
                    }
                    return BoundedCollectOutcome::Exceeded(stream, held);
                }
                let initial = buffered == 0;
                buffered += data.len();
                if initial {
                    first = data;
                    continue;
                }
                if paged && buffered > queue::PREFIX {
                    if frames.is_empty() {
                        use std::mem::take;
                        frames.push(finish_collection(take(&mut first), take(&mut joined)));
                    }
                    gzip::append_gzip(
                        &mut frames,
                        &mut tail,
                        &data,
                        max_bytes - (buffered - data.len()),
                    );
                    continue;
                }
                // Bound both fragment metadata and the number of owners held
                // by a queued job. Do not pin tiny views of upstream buffers.
                if segmented
                    && frames.len() < 32
                    && joined.is_empty()
                    && buffered <= queue::PREFIX
                    && (first.is_empty() || first.len() >= 4096)
                    && data.len() >= 4096
                {
                    if !first.is_empty() {
                        frames.push(std::mem::take(&mut first));
                    }
                    frames.push(data);
                    continue;
                }
                if !frames.is_empty() {
                    joined.reserve_exact(buffered);
                    for part in frames.drain(..) {
                        joined.extend_from_slice(&part);
                    }
                }
                // On promotion the prefix normally owns the previous Vec.
                if (first.len() == queue::PREFIX || first.len() == queue::SMALL_LIMIT as usize)
                    && first.is_unique()
                {
                    joined = Vec::from(std::mem::take(&mut first));
                }
                reserve_bounded(&mut joined, first.len() + data.len(), max_bytes);
                if !first.is_empty() {
                    joined.extend_from_slice(&first);
                    first = Bytes::new();
                }
                joined.extend_from_slice(&data);
            }
            Err(frame) => {
                if let Ok(tr) = frame.into_trailers() {
                    if let Some(dst) = &mut trailers {
                        for (key, val) in &tr {
                            dst.append(key, val.clone());
                        }
                    } else {
                        trailers = Some(tr);
                    }
                }
            }
        }
    }
    let data = finish_input(first, joined, frames, tail, buffered);
    BoundedCollectOutcome::Complete { data, trailers }
}

struct ChainedBody {
    prefix: Option<Bytes>,
    second: Option<Bytes>,
    rest: GateBody,
}

impl http_body::Body for ChainedBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        if let Some(p) = self.prefix.take()
            && !p.is_empty()
        {
            return core::task::Poll::Ready(Some(Ok(http_body::Frame::data(p))));
        }
        if let Some(s) = self.second.take()
            && !s.is_empty()
        {
            return core::task::Poll::Ready(Some(Ok(http_body::Frame::data(s))));
        }
        core::pin::Pin::new(&mut self.rest).poll_frame(cx)
    }
}

fn find_pattern(bytes: &[u8], rule: &SubFilterRule) -> Option<usize> {
    let pattern = rule.pattern.as_bytes();
    if !rule.case_insensitive {
        return memchr::memmem::find(bytes, pattern);
    }
    // ASCII folding cannot change a UTF-8 lead/continuation byte. Matching the
    // complete, valid pattern therefore implies both endpoints are boundaries.
    let first = pattern.first()?;
    let lower = first.to_ascii_lowercase();
    let upper = first.to_ascii_uppercase();
    let last = bytes.len().checked_sub(pattern.len())?;
    let mut start = 0;
    while start <= last {
        let pos = start + memchr::memchr2(lower, upper, &bytes[start..=last])?;
        if bytes[pos..pos + pattern.len()].eq_ignore_ascii_case(pattern) {
            return Some(pos);
        }
        start = pos + 1;
    }
    None
}

fn append_bounded(out: &mut String, chunk: &str, limit: usize) -> Option<()> {
    let needed = out.len().checked_add(chunk.len())?;
    if needed > limit {
        return None;
    }
    if needed > out.capacity() {
        let target = out.capacity().saturating_mul(2).max(needed).min(limit);
        out.reserve_exact(target - out.len());
    }
    out.push_str(chunk);
    Some(())
}

fn replace_substring_bounded<'a>(
    haystack: &'a str,
    rule: &SubFilterRule,
    vars: &RequestVars<'_>,
    limit: usize,
) -> Option<Cow<'a, str>> {
    if rule.pattern.is_empty() {
        return Some(Cow::Borrowed(haystack));
    }
    let Some(mut pos) = find_pattern(haystack.as_bytes(), rule) else {
        return Some(Cow::Borrowed(haystack));
    };
    let replacement = if rule.replacement.contains('$') {
        let mut value = String::new();
        visit_request_vars(&rule.replacement, vars, |part| {
            append_bounded(&mut value, part, limit)
        })?;
        Cow::Owned(value)
    } else {
        Cow::Borrowed(rule.replacement.as_str())
    };
    let initial = (haystack.len() - rule.pattern.len()).checked_add(replacement.len())?;
    if pos.checked_add(replacement.len())? > limit || (rule.once && initial > limit) {
        return None;
    }
    let mut out = String::with_capacity(initial.min(limit));
    let mut rest = haystack;
    loop {
        append_bounded(&mut out, rest.get(..pos)?, limit)?;
        append_bounded(&mut out, &replacement, limit)?;
        rest = rest.get(pos + rule.pattern.len()..)?;
        if rule.once {
            break;
        }
        let Some(next) = find_pattern(rest.as_bytes(), rule) else {
            break;
        };
        pos = next;
    }
    append_bounded(&mut out, rest, limit)?;
    Some(Cow::Owned(out))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn migrated_sub_filter_does_not_rescan_replacement_bytes() {
        let rules = [
            SubFilterRule {
                pattern: "left".into(),
                replacement: "right".into(),
                case_insensitive: false,
                once: true,
            },
            SubFilterRule {
                pattern: "right".into(),
                replacement: "done".into(),
                case_insensitive: false,
                once: false,
            },
        ];
        let original = b"left right left";
        let vars = RequestVars::default();
        assert_eq!(
            apply_nginx_substitutions(original, &rules, &vars, original.len()).as_deref(),
            Some("right done left"),
        );
        assert!(apply_nginx_substitutions(original, &rules, &vars, original.len() - 1).is_none());
        assert_eq!(
            apply_substitutions(original, &rules, &vars, 32).as_deref(),
            Some("done done left"),
        );
    }
    use std::io::Read;

    #[test]
    fn pure_rust_zstd_br_gzip_roundtrip() {
        let payload = "GateAegis Pure-Rust PQC Web Server! ".repeat(40);
        let raw = payload.as_bytes();

        // 1. Zstd roundtrip using Pure-Rust `ruzstd` encoder + decoder!
        let zstd_bytes = compress_bytes_pure_rust(raw, CompressionAlgo::Zstd).expect("zstd");
        assert!(zstd_bytes.len() < raw.len());
        let mut zstd_dec =
            ruzstd::decoding::StreamingDecoder::new(zstd_bytes.as_slice()).expect("zstd decoder");
        let mut zstd_out = Vec::new();
        zstd_dec.read_to_end(&mut zstd_out).expect("zstd read");
        assert_eq!(zstd_out.as_slice(), raw);

        // 2. Brotli roundtrip
        let br_bytes = compress_bytes_pure_rust(raw, CompressionAlgo::Br).expect("br");
        assert!(br_bytes.len() < raw.len());
        let mut br_out = Vec::new();
        brotli::Decompressor::new(br_bytes.as_slice(), 4096)
            .read_to_end(&mut br_out)
            .expect("br decode");
        assert_eq!(br_out.as_slice(), raw);

        // 3. Gzip roundtrip
        let gz_bytes = compress_bytes_pure_rust(raw, CompressionAlgo::Gzip).expect("gzip");
        assert!(gz_bytes.len() < raw.len());
        let mut gz_out = Vec::new();
        flate2::read::GzDecoder::new(gz_bytes.as_slice())
            .read_to_end(&mut gz_out)
            .expect("gzip decode");
        assert_eq!(gz_out.as_slice(), raw);
    }

    fn rule(pattern: &str, replacement: &str) -> SubFilterRule {
        SubFilterRule {
            pattern: pattern.into(),
            replacement: replacement.into(),
            case_insensitive: true,
            once: false,
        }
    }

    #[test]
    fn sub_filter_handles_case_insensitive_and_once_semantics() {
        let vars = RequestVars::default();
        let once = SubFilterRule {
            once: true,
            ..rule("<head>", "<head><meta>")
        };
        let out = replace_substring_bounded("<HEAD><head>hi</head>", &once, &vars, 1024);
        assert_eq!(out.as_deref(), Some("<head><meta><head>hi</head>"));

        let all = rule("foo", "bar");
        let out = replace_substring_bounded("foo FOO foo", &all, &vars, 11);
        assert_eq!(out.as_deref(), Some("bar bar bar"));
        assert!(replace_substring_bounded("foo FOO foo", &all, &vars, 10).is_none());
        let mixed = rule("猫A", "犬");
        let out = replace_substring_bounded("雪猫a猫A!", &mixed, &vars, 10);
        assert_eq!(out.as_deref(), Some("雪犬犬!"));
        let exact = SubFilterRule {
            case_insensitive: false,
            ..mixed
        };
        let out = replace_substring_bounded("雪猫a猫A!", &exact, &vars, 11);
        assert_eq!(out.as_deref(), Some("雪猫a犬!"));
        assert!(matches!(
            replace_substring_bounded("FOO", &exact, &vars, 11),
            Some(Cow::Borrowed("FOO"))
        ));
        assert!(matches!(
            replace_substring_bounded("abc", &rule("", "$uri"), &vars, 3),
            Some(Cow::Borrowed("abc"))
        ));
    }

    #[test]
    fn fixed_width_substitution_reuses_exclusive_storage_and_matches_the_reference() {
        let vars = RequestVars {
            host: "host",
            ..Default::default()
        };
        for (source, pattern, replacement) in [
            ("HelloHELLOhello", "hello", "world"),
            ("猫a猫A犬a", "猫A", "犬B"),
            ("aAaAa", "aa", "Aa"),
            ("abAB", "AB", "AB"),
        ] {
            for once in [false, true] {
                for case_insensitive in [false, true] {
                    let rules = [SubFilterRule {
                        case_insensitive,
                        once,
                        ..rule(pattern, replacement)
                    }];
                    let input = Bytes::from(source.as_bytes().to_vec());
                    let ptr = input.as_ptr();
                    let expected = apply_substitutions(&input, &rules, &vars, source.len());
                    let result = filter_bytes(input, &rules, &vars, source.len());
                    assert_eq!(result.is_ok(), expected.is_some());
                    let bytes = result.unwrap_or_else(|original| original);
                    assert_eq!(bytes.as_ptr(), ptr);
                    assert_eq!(bytes, expected.as_deref().unwrap_or(source));
                }
            }
        }
        let shared = Bytes::from("Hello".repeat(128));
        let changed =
            filter_bytes(shared.clone(), &[rule("hello", "world")], &vars, 640).expect("shared");
        assert_eq!(changed, "world".repeat(128));
        assert_eq!(shared, "Hello".repeat(128));
        assert_eq!(
            filter_bytes(shared, &[rule("hello", "$host")], &vars, 640).expect("variable"),
            "host".repeat(128)
        );
        let invalid = Bytes::from(vec![b'a', 255]);
        assert_eq!(
            filter_bytes(invalid, &[rule("a", "b")], &vars, 2).expect_err("invalid"),
            &[b'a', 255][..]
        );
        let rules = [rule("abc", "xyz"), rule("xyz", "too long")];
        assert_eq!(
            filter_bytes(Bytes::from(vec![97, 98, 99]), &rules, &vars, 3).expect_err("rollback"),
            "abc"
        );
    }

    #[test]
    fn dynamic_brotli_round_trips_across_block_thresholds() {
        for n in [
            65_535, 65_536, 65_537, 262_144, 1_048_575, 1_048_576, 1_048_577,
        ] {
            let raw: Vec<_> = (0..n).map(|i| b"GateAegis 12345"[i % 15]).collect();
            let mut compressed = Vec::new();
            br::compress(&raw, br::Scratch::join(), &mut compressed).expect("compress");
            let mut decoded = Vec::new();
            brotli::Decompressor::new(&compressed[..], 4096)
                .read_to_end(&mut decoded)
                .expect("decompress");
            assert!(raw == decoded, "mismatch at {n}");
        }
    }

    #[test]
    fn variable_expansion_respects_budget_and_preserves_unknowns() {
        let mut headers = HeaderMap::new();
        headers.insert("x-test", HeaderValue::from_static("ok"));
        let custom = std::collections::BTreeMap::from([("tenant".into(), "jp".into())]);
        let vars = RequestVars {
            host: "site",
            x_forwarded_for: Some("a"),
            remote_addr: "b",
            req_headers: Some(&headers),
            custom_vars: Some(&custom),
            ..Default::default()
        };
        let template = "雪${host} $http_x_test $proxy_add_x_forwarded_for $tenant $1 $unknown ${";
        let expected = "雪site ok a, b jp $1 $unknown ${";
        assert_eq!(crate::acl::expand_request_vars(template, &vars), expected);
        let sub = rule("a", template);
        let out = replace_substring_bounded("a", &sub, &vars, expected.len());
        assert_eq!(out.as_deref(), Some(expected));
        assert!(replace_substring_bounded("a", &sub, &vars, expected.len() - 1).is_none());
        let chain = [rule("a", "b"), rule("z", "bad"), rule("b", "$host")];
        assert_eq!(
            apply_substitutions(b"a", &chain, &vars, 4).as_deref(),
            Some("site")
        );
        assert!(apply_substitutions(b"a", &chain, &vars, 3).is_none());
    }

    fn response(body: GateBody) -> Response<GateBody> {
        Response::builder()
            .header(CONTENT_TYPE, "text/html")
            .header(ETAG, "\"old\"")
            .header(http::header::LAST_MODIFIED, "stamp")
            .body(body)
            .expect("response")
    }

    fn duplicates() -> HeaderMap {
        let mut trailers = HeaderMap::new();
        trailers.append("x-test", HeaderValue::from_static("one"));
        trailers.append("x-test", HeaderValue::from_static("two"));
        trailers
    }

    fn split(first: Bytes, second: Bytes, rest: GateBody) -> GateBody {
        GateBody::from_body(ChainedBody {
            prefix: Some(first),
            second: Some(second),
            rest,
        })
    }

    fn series(pieces: &[Bytes]) -> GateBody {
        pieces
            .rchunks(2)
            .fold(GateBody::empty(), |tail, pair| {
                split(
                    pair[0].clone(),
                    pair.get(1).cloned().unwrap_or_default(),
                    tail,
                )
            })
            .with_trailers(duplicates())
    }

    #[tokio::test]
    async fn segmented_input_keeps_order_and_bounds_the_frame_count() {
        let mut frames: Vec<_> = (0..33_u8).map(|i| Bytes::from(vec![i; 5203])).collect();
        for (n, segmented) in [(1, false), (2, true), (32, true), (33, false)] {
            let pieces = &frames[..n];
            let expected = pieces.concat();
            let complete = collect_input(
                series(pieces),
                expected.len(),
                Some(CompressionAlgo::Zstd),
                None,
            )
            .await;
            let BoundedCollectOutcome::Complete { data, trailers } = complete else {
                unreachable!()
            };
            assert_eq!(trailers, Some(duplicates()));
            assert_eq!(matches!(data, Input::Frames(..)), segmented);
            if let Input::Frames(parts, len) = &data {
                assert_eq!(parts[0].as_ptr(), pieces[0].as_ptr());
                let mut actual = Vec::new();
                zstd::compress_frames(parts, *len, &mut actual);
                let mut flat = Vec::new();
                zstd::compress(&expected, &mut flat);
                assert_eq!(flat, actual);
            }
            assert_eq!(data.flatten(), expected);
        }
        frames[19] = Bytes::from_static(b"tiny");
        let body = series(&frames);
        let BoundedCollectOutcome::Complete {
            data: Input::Flat(bytes),
            ..
        } = collect_input(body, queue::PREFIX, Some(CompressionAlgo::Zstd), None).await
        else {
            unreachable!()
        };
        assert_eq!(bytes, frames.concat());
        let overflow =
            collect_input(series(&frames), 45_000, Some(CompressionAlgo::Zstd), None).await;
        let BoundedCollectOutcome::Exceeded(stream, held) = overflow else {
            unreachable!()
        };
        assert_eq!(held, 9 * 5203);
        let out = stream.collect().await.expect("overflow");
        assert_eq!(out.trailers(), Some(&duplicates()));
        assert_eq!(out.to_bytes(), frames.concat());
    }

    #[tokio::test]
    #[cfg(feature = "idle-trim")]
    async fn completed_paged_gzip_signals_idle_reclamation() {
        let frames = [
            Bytes::from(vec![0x4f; queue::PREFIX]),
            Bytes::from(vec![0x4e; 1024 * 1024]),
        ];
        let cfg = CompressionConfig {
            enabled: true,
            ..Default::default()
        };
        let mut accept = HeaderMap::new();
        accept.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        let old = compression_release_generation();
        let out =
            maybe_compress_response(response(series(&frames)), &Method::GET, &accept, &cfg).await;
        assert_eq!(out.headers()[CONTENT_ENCODING], "gzip");
        assert_ne!(compression_release_generation(), old);
        let result = out.into_body().collect().await.expect("body");
        assert_eq!(result.trailers(), Some(&duplicates()));
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(&result.to_bytes()[..])
            .read_to_end(&mut decoded)
            .expect("decode");
        assert_eq!(decoded, frames.concat());
    }

    #[tokio::test]
    async fn gzip_segments_cover_prefix_pages_and_partial_tail_without_duplicate_bytes() {
        const MIB: usize = 1024 * 1024;
        for head in [1, 64 * 1024, queue::PREFIX, MIB + 5] {
            let parts = [
                Bytes::from(vec![0x81; head]),
                Bytes::from(vec![0x9b; 2 * MIB + 1]),
                Bytes::from(vec![0x2a; 4095]),
            ];
            let expected = parts.concat();
            let BoundedCollectOutcome::Complete {
                data: Input::Frames(frames, len),
                trailers,
            } = collect_input(series(&parts), 4 * MIB, Some(CompressionAlgo::Gzip), None).await
            else {
                unreachable!()
            };
            assert_eq!(trailers, Some(duplicates()));
            assert_eq!(len, expected.len());
            assert!(frames.len() <= 4);
            if head >= 64 * 1024 {
                assert_eq!(frames[0].as_ptr(), parts[0].as_ptr());
            }
            let mut encoded = Vec::new();
            gzip_parts(frames.iter().map(Bytes::as_ref), &mut encoded).expect("one stream");
            let mut decoded = Vec::new();
            flate2::read::GzDecoder::new(&encoded[..])
                .read_to_end(&mut decoded)
                .expect("decode all segments and validate CRC");
            assert_eq!(decoded, expected);
            assert_eq!(Input::Frames(frames, len).flatten(), expected);

            let BoundedCollectOutcome::Exceeded(body, held) = collect_input(
                series(&parts),
                expected.len() - 1,
                Some(CompressionAlgo::Gzip),
                None,
            )
            .await
            else {
                unreachable!()
            };
            assert_eq!(held, expected.len());
            let output = body.collect().await.expect("overflow");
            assert_eq!(output.trailers(), Some(&duplicates()));
            assert_eq!(output.to_bytes(), expected);
        }
    }

    #[tokio::test]
    async fn incompressible_frames_return_the_complete_original() {
        let mut seed = 123_u32;
        let mut data = vec![0; 128 * 1024];
        for byte in &mut data {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            *byte = seed.to_le_bytes()[0];
        }
        let frames: Vec<_> = data.chunks(8192).map(Bytes::copy_from_slice).collect();
        let mut accept = HeaderMap::new();
        let cfg = CompressionConfig {
            enabled: true,
            ..Default::default()
        };
        for coding in ["zstd", "br", "gzip"] {
            accept.insert(ACCEPT_ENCODING, HeaderValue::from_static(coding));
            let out =
                maybe_compress_response(response(series(&frames)), &Method::GET, &accept, &cfg)
                    .await;
            assert!(!out.headers().contains_key(CONTENT_ENCODING));
            let out = out.into_body().collect().await.expect("original");
            assert_eq!(out.trailers(), Some(&duplicates()));
            assert_eq!(out.to_bytes(), data);
        }
    }

    #[tokio::test]
    async fn single_frame_reuses_storage_but_detaches_tiny_shared_views() {
        let owner: Arc<[u8]> = vec![0; 64 * 1024].into();
        let data = Bytes::from_owner(owner.clone()).slice(..16);
        let result = collect_bounded_body(GateBody::full(data), 16).await;
        assert_eq!(Arc::strong_count(&owner), 1);
        assert!(matches!(result, BoundedCollectOutcome::Complete { data, .. } if data.len() == 16));
        for len in [8, 8192] {
            let bytes = Bytes::from(vec![0; len]);
            let ptr = bytes.as_ptr();
            let result = collect_bounded_body(GateBody::full(bytes), len).await;
            assert!(
                matches!(result, BoundedCollectOutcome::Complete { data: Input::Flat(data), .. } if data.as_ptr() == ptr)
            );
        }
    }

    #[tokio::test]
    async fn misses_invalid_utf8_and_late_overflow_return_original() {
        for (byte, rules) in [
            (b'a', vec![rule("b", "x")]),
            (0xff, vec![rule("a", "b")]),
            (b'a', vec![rule("a", "bb"), rule("b", "cc")]),
        ] {
            let input = Bytes::from(vec![byte; 8192]);
            let cfg = SubFilterConfig {
                rules,
                max_body_bytes: input.len(),
                types: Vec::new(),
            };
            let resp = maybe_apply_sub_filter(
                response(GateBody::full(input.clone()).with_trailers(duplicates())),
                &Method::GET,
                &cfg,
                &RequestVars::default(),
            )
            .await;
            assert_eq!(resp.headers()[ETAG], "\"old\"");
            assert_eq!(resp.headers()[http::header::LAST_MODIFIED], "stamp");
            let out = resp.into_body().collect().await.expect("collected");
            assert_eq!(out.trailers(), Some(&duplicates()));
            let bytes = out.to_bytes();
            assert_eq!(bytes.as_ptr(), input.as_ptr());
            assert_eq!(bytes, input);
        }
    }

    #[tokio::test]
    async fn split_match_at_budget_and_trailers_update_headers() {
        let cfg = SubFilterConfig {
            rules: vec![rule("AaB", "x")],
            max_body_bytes: 1024,
            types: Vec::new(),
        };
        for has_trailers in [false, true] {
            let mut body = split(
                Bytes::from(vec![b'a'; 1023]),
                Bytes::from_static(b"B"),
                GateBody::empty(),
            );
            if has_trailers {
                body = body.with_trailers(duplicates());
            }
            let mut resp = response(body);
            resp.headers_mut()
                .insert(CONTENT_LENGTH, HeaderValue::from_static("1024"));
            let resp =
                maybe_apply_sub_filter(resp, &Method::GET, &cfg, &RequestVars::default()).await;
            assert!(!resp.headers().contains_key(ETAG));
            assert!(!resp.headers().contains_key(http::header::LAST_MODIFIED));
            assert_eq!(
                resp.headers().get(CONTENT_LENGTH),
                (!has_trailers)
                    .then_some(HeaderValue::from_static("1022"))
                    .as_ref()
            );
            let out = resp.into_body().collect().await.expect("body");
            assert_eq!(out.trailers(), has_trailers.then(duplicates).as_ref());
            assert_eq!(out.to_bytes(), format!("{}x", "a".repeat(1021)));
        }
    }

    #[tokio::test]
    async fn excess_preserves_prefix_remainder_and_trailers() {
        for limit in [0, 2, 4] {
            let tail = split(
                Bytes::from_static(b"ef"),
                Bytes::from_static(b"gh"),
                GateBody::empty(),
            )
            .with_trailers(duplicates());
            let stream = split(Bytes::from_static(b"ab"), Bytes::from_static(b"cd"), tail);
            let result = collect_bounded_body(stream, limit).await;
            assert!(matches!(result, BoundedCollectOutcome::Exceeded(_, _)));
            if let BoundedCollectOutcome::Exceeded(body, _) = result {
                let out = body.collect().await.expect("stream");
                assert_eq!(out.trailers(), Some(&duplicates()));
                assert_eq!(out.to_bytes(), &b"abcdefgh"[..]);
            }
        }
    }

    #[tokio::test]
    async fn transport_errors_propagate_before_and_after_limit() {
        let interrupted = || {
            let failed = http_body_util::Limited::new(
                http_body_util::Full::new(Bytes::from_static(b"x")),
                0,
            )
            .map_err(|_| BodyError::Stream("interrupted".into()));
            split(
                Bytes::from_static(b"a"),
                Bytes::new(),
                GateBody::from_body(failed),
            )
        };
        let sub = SubFilterConfig {
            rules: vec![rule("a", "x")],
            ..Default::default()
        };
        let cfg = CompressionConfig {
            enabled: true,
            ..Default::default()
        };
        let enc = AcceptedEncodings {
            gzip: true,
            ..Default::default()
        };
        let filtered = maybe_apply_sub_filter(
            response(interrupted()),
            &Method::GET,
            &sub,
            &RequestVars::default(),
        )
        .await;
        assert_eq!(filtered.status(), http::StatusCode::BAD_GATEWAY);
        let compressed =
            maybe_compress_response_with_accepted(response(interrupted()), &Method::GET, enc, &cfg)
                .await;
        assert_eq!(compressed.status(), http::StatusCode::BAD_GATEWAY);
        let result = collect_bounded_body(interrupted(), 0).await;
        assert!(matches!(result, BoundedCollectOutcome::Exceeded(_, _)));
        if let BoundedCollectOutcome::Exceeded(mut body, _) = result {
            assert!(matches!(body.frame().await, Some(Ok(_))));
            assert!(matches!(
                body.frame().await,
                Some(Err(BodyError::Stream(_)))
            ));
        }
    }

    #[test]
    fn dynamic_brotli_window_covers_input_up_to_existing_maximum() {
        for bits in 18..22 {
            let max_bytes = (1 << bits) - 16;
            assert_eq!(dynamic_brotli_window(max_bytes), bits);
            assert_eq!(dynamic_brotli_window(max_bytes + 1), bits + 1);
        }
        assert_eq!(dynamic_brotli_window(0), 18);
        assert_eq!(dynamic_brotli_window(usize::MAX), 22);
    }

    #[tokio::test]
    async fn empty_body_and_transform_guards() {
        let empty = GateBody::empty().with_trailers(duplicates());
        let result = collect_bounded_body(empty, 0).await;
        assert!(
            matches!(result, BoundedCollectOutcome::Complete { data, trailers } if data.len() == 0 && trailers == Some(duplicates()))
        );
        assert!(is_compressible_content_type("Text/HTML; x=y", &[]));
        assert!(is_compressible_content_type(
            "application/problem+JSON",
            &[]
        ));
        assert!(is_compressible_content_type("App/data", &[" APP/ ".into()]));
        assert!(!is_compressible_content_type("x", &[]));
        let cfg = CompressionConfig {
            enabled: true,
            ..Default::default()
        };
        let sub = SubFilterConfig {
            rules: vec![rule("a", "b")],
            ..Default::default()
        };
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("Br;q=0, GZip"));
        assert_eq!(
            parse_accepted_encodings(&headers),
            AcceptedEncodings {
                gzip: true,
                ..Default::default()
            }
        );
        for method in [Method::GET, Method::HEAD] {
            let input = Bytes::from(vec![b'a'; 8192]);
            let mut resp = response(GateBody::full(input.clone()));
            if method == Method::GET {
                resp.headers_mut().insert(
                    CACHE_CONTROL,
                    HeaderValue::from_static("public, NO-Transform"),
                );
            }
            let filtered =
                maybe_apply_sub_filter(resp, &method, &sub, &RequestVars::default()).await;
            let out = maybe_compress_response(filtered, &method, &headers, &cfg).await;
            assert_eq!(out.headers().contains_key(VARY), method == Method::HEAD);
            assert!(!out.headers().contains_key(CONTENT_ENCODING));
            assert_eq!(
                out.into_body()
                    .collect()
                    .await
                    .expect("original")
                    .to_bytes()
                    .as_ptr(),
                input.as_ptr()
            );
        }
    }

    #[test]
    fn discard_on_equal_output_and_never_resume_buffering() {
        let mut sink = SmallerOutput {
            limit: 7,
            bytes: Some(Vec::new()),
        };
        sink.write_all(b"1234").expect("prefix");
        sink.write_all(b"56").expect("more");
        assert_eq!(sink.bytes.as_deref(), Some(&b"123456"[..]));
        sink.write_all(b"7").expect("equal");
        assert!(sink.bytes.is_none());
        sink.write_all(b"rest").expect("trailer");
        assert!(sink.bytes.is_none());
    }

    #[tokio::test]
    async fn dynamic_codecs_preserve_headers_trailers_and_fallback() {
        static BYTES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
        let raw = Bytes::from(vec![b'a'; 8192]);
        for algo in default_algorithms() {
            let cfg = CompressionConfig {
                enabled: true,
                algorithms: vec![algo],
                ..Default::default()
            };
            let mut accept = HeaderMap::new();
            accept.insert(ACCEPT_ENCODING, HeaderValue::from_static("GZip,BR,Zstd"));
            let mut resp = response(GateBody::full(raw.clone()).with_trailers(duplicates()));
            resp.headers_mut()
                .insert(CONTENT_LENGTH, HeaderValue::from_static("8192"));
            let resp = maybe_compress_response(resp, &Method::GET, &accept, &cfg).await;
            assert_eq!(resp.headers()[CONTENT_ENCODING], algo.as_header_str());
            assert_eq!(resp.headers()[ETAG], "W/\"old\"");
            assert!(!resp.headers().contains_key(CONTENT_LENGTH));
            assert_eq!(resp.headers()[VARY], "Accept-Encoding");
            let out = resp.into_body().collect().await.expect("collected");
            assert_eq!(out.trailers(), Some(&duplicates()));
            let bytes = out.to_bytes();
            if algo == CompressionAlgo::Br {
                let mut decoded = Vec::new();
                brotli::Decompressor::new(&bytes[..], 4096)
                    .read_to_end(&mut decoded)
                    .expect("decode");
                assert_eq!(decoded, raw);
            } else {
                assert_eq!(
                    bytes,
                    compress_bytes_pure_rust(&raw, algo).expect("reference")
                );
            }
            let tiny = Bytes::from_static(b"x");
            let result = compress_dynamic(
                Input::Flat(tiny.clone()),
                algo,
                BYTES.acquire().await.expect("bytes").into(),
            )
            .await;
            assert!(matches!(result, Err(original) if original.as_ptr() == tiny.as_ptr()));
        }
    }

    #[tokio::test]
    async fn running_compression_holds_slot_after_client_cancellation() {
        static WORKERS: CompressionWorkers = CompressionWorkers::new(1);
        static BYTES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8192);
        assert_eq!(CompressionWorkers::new(128).permits.available_permits(), 8);
        let (release, wait) = std::sync::mpsc::channel();
        let (ready, started) = tokio::sync::oneshot::channel();
        let owner = Arc::new(());
        let charge = BYTES.try_acquire_many(8192).expect("bytes");
        let first = tokio::spawn(WORKERS.run((owner.clone(), charge), move |input| {
            ready.send(()).expect("started");
            wait.recv_timeout(std::time::Duration::from_secs(10))
                .expect("release");
            drop(input);
        }));
        started.await.expect("active");
        first.abort();
        assert!(first.await.expect_err("aborted").is_cancelled());
        assert_eq!(WORKERS.permits.available_permits(), 0);
        assert_eq!(BYTES.available_permits(), 0);
        assert_eq!(Arc::strong_count(&owner), 2);

        // Waiting for a slot must be cancellable without spawning another job.
        {
            let mut pending = std::pin::pin!(WORKERS.run(owner.clone(), drop));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(pending.as_mut().poll(&mut cx).is_pending());
            assert_eq!(Arc::strong_count(&owner), 3);
        }
        assert_eq!(Arc::strong_count(&owner), 2);
        release.send(()).expect("release");
        assert_eq!(WORKERS.run(42, std::convert::identity).await, Some(42));
        assert_eq!(BYTES.available_permits(), 8192);
        assert_eq!(WORKERS.permits.available_permits(), 1);
        assert_eq!(Arc::strong_count(&owner), 1);
    }

    #[test]
    fn completed_work_returns_its_slot_before_result_is_polled() {
        static WORKERS: CompressionWorkers = CompressionWorkers::new(1);
        let rt = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .expect("runtime");
        rt.block_on(async {
            let (tx, rx) = std::sync::mpsc::channel();
            let mut task = std::pin::pin!(WORKERS.run(7, move |value| {
                rx.recv_timeout(std::time::Duration::from_secs(10))
                    .expect("wait");
                value
            }));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(task.as_mut().poll(&mut cx).is_pending());
            tx.send(()).expect("release");
            // With a single blocking thread this barrier runs after the codec.
            tokio::task::spawn_blocking(|| {}).await.expect("barrier");
            assert_eq!(WORKERS.permits.available_permits(), 1);
            assert_eq!(task.await, Some(7));
        });
    }

    #[test]
    fn cancelled_queued_compression_releases_input_before_worker_is_free() {
        static BYTES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(16384);
        let rt = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .expect("runtime");
        let (release, blocked) = std::sync::mpsc::channel();
        let (ready, started) = tokio::sync::oneshot::channel();
        let worker = rt.spawn_blocking(move || {
            ready.send(()).expect("start");
            blocked
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("release");
        });
        rt.block_on(async {
            started.await.expect("busy");
            let owner: Arc<[u8]> = vec![0; 8192].into();
            {
                let cfg = CompressionConfig::default();
                let body = GateBody::full(Bytes::from_owner(owner.clone()));
                let mut future = std::pin::pin!(compress_admitted(
                    response(body),
                    &cfg,
                    CompressionAlgo::Gzip,
                    BYTES.try_acquire_many(16384).expect("bytes").into()
                ));
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(future.as_mut().poll(&mut cx).is_pending());
                assert_eq!(BYTES.available_permits(), 8192);
                assert_eq!(Arc::strong_count(&owner), 2);
            }
            assert_eq!(Arc::strong_count(&owner), 1);
            assert_eq!(BYTES.available_permits(), 16384);
            release.send(()).expect("release");
            worker.await.expect("worker");
        });
    }
}
