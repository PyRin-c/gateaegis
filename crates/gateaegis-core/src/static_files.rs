//! TOCTOU-safe, symlink-escape-proof static file serving backed by `cap-std::fs::Dir`.
//!
//! Features:
//! - OS-enforced capability-based directory handle opens (`cap-std`) blocking symlink escapes and
//!   TOCTOU directory swaps, with consistent `404` behavior for bare directories on Windows & Unix.
//! - Cross-platform path segment hygiene (blocks Windows reserved device names `CON`/`NUL`/`COM1`,
//!   NTFS alternate data streams `:$DATA`, backslashes, and trailing dots/spaces).
//! - Pre-compressed `.zst` / `.br` / `.gz` sibling serving + Pure-Rust dynamic compression
//!   (`brotli` and `flate2/rust_backend` offloaded to `spawn_blocking`).
//! - Strong representation-specific `ETag`, `Last-Modified` / `If-Modified-Since` (`304`),
//!   `If-None-Match` (`304`), `Vary: Accept-Encoding`, single-range `Range` (`206` / `416`) +
//!   strong-ETag `If-Range` over uncompressed identity bytes only, `HEAD` with accurate
//!   `Content-Length`, and non-pinning async chunked `64 KiB` streaming.

use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use cap_std::ambient_authority;
use cap_std::fs::Dir;
use http::header::{
    ACCEPT_RANGES, ALLOW, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG,
    IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, IF_UNMODIFIED_SINCE, LAST_MODIFIED,
    RANGE, VARY, VIA,
};
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, Version};
use http_body::{Body as HttpBody, Frame};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::Error;
use crate::body::{BodyError, GateBody};
use crate::cache::{etag_matches_list, strong_etag_eq};
use crate::compression::{
    AcceptedEncodings, COMPRESSION_WORKERS, CompressionAlgo, compress_bytes_pure_rust,
    parse_accepted_encodings,
};
use crate::fastcgi::validate_safe_fs_segment;

const STREAM_CHUNK_SIZE: usize = 64 * 1024;
const LARGE_STREAM_CHUNK_SIZE: usize = 256 * 1024;
const LARGE_STREAM_THRESHOLD_BYTES: u64 = 2 * 1024 * 1024;
/// Process-wide live byte budget (`128 MiB`) held across in-flight trimmed MP4 response lifetimes
/// until the final `Bytes` slice/clone is dropped, preventing slow clients from pinning unbounded
/// trimmed MP4 buffers in memory after trim workers exit.
const MAX_MP4_LIVE_RESPONSE_BYTES: usize = 128 * 1024 * 1024;
/// Single-request MP4 pseudo-streaming file size ceiling (`MAX_MP4_LIVE_RESPONSE_BYTES / 3`,
/// ~42.67 MiB) so a standalone file that passes this check can reserve its initial `3x`
/// working-memory budget without permanently failing with a transient `503`.
const MAX_MP4_PSEUDO_STREAM_BYTES: u64 = (MAX_MP4_LIVE_RESPONSE_BYTES as u64) / 3;
const MIN_DYNAMIC_COMPRESS_BYTES: u64 = 256;
const MAX_DYNAMIC_COMPRESS_BYTES: u64 = 4 * 1024 * 1024;
const MAX_MULTIPART_RANGES: usize = 16;

/// Directory listing format when a directory has no matching index file (Nginx `autoindex` /
/// `autoindex_format`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoIndexFormat {
    /// Disable directory listings (returns `404 Not Found`; default).
    #[default]
    Off,
    /// Render an XSS-escaped HTML directory listing (`text/html; charset=utf-8`).
    Html,
    /// Render a Nginx-compatible JSON array directory listing (`application/json; charset=utf-8`).
    Json,
}

/// Configuration for a capability-confined static file mount.
#[derive(Clone, Debug)]
pub struct StaticMountSpec {
    /// Document root directory.
    pub root: PathBuf,
    /// Directory index filename (default `"index.html"`).
    pub index: String,
    /// Serve pre-compressed `.zst` / `.br` / `.gz` sibling files when accepted.
    pub precompressed: bool,
    /// Enable Pure-Rust dynamic `zstd` / `br` / `gzip` compression for compressible MIME types.
    pub dynamic_compression: bool,
    /// Directory listing mode when no index file is present (default [`AutoIndexFormat::Off`]).
    pub autoindex: AutoIndexFormat,
    /// Custom lowercase file-extension (without leading `.`) -> MIME type overrides.
    pub mime_types: BTreeMap<String, String>,
    /// Fallback MIME type when extension is unknown (defaults to `"application/octet-stream"`).
    pub default_type: Option<String>,
}

/// Outcome of evaluating Nginx-style `try_files` entries against a [`StaticFileMount`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TryFilesResolution {
    /// Serve this path directly from the static mount (regular file or directory index exists).
    ServeStatic(String),
    /// Return a fixed HTTP status code (e.g. `=404`).
    Status(StatusCode),
    /// Re-route internally to `(path, optional_query)` (e.g. `/index.php?$args` or `/index.html`).
    InternalRedirect {
        /// Internal target path starting with `/`.
        path: String,
        /// Optional query string without leading `?`.
        query: Option<String>,
    },
}

/// Process-wide concurrency cap for blocking MP4 pseudo-streaming trim workers so hot reloads
/// and multiple static mounts cannot multiply simultaneous 64 MiB MP4 reads (N5).
fn global_mp4_trim_permits() -> &'static Arc<tokio::sync::Semaphore> {
    static PERMITS: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    PERMITS.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(4)))
}

/// Owns a trimmed MP4 payload together with its live-memory budget permit so the permit stays
/// held for the exact lifetime of the backing `Bytes` allocation (including clones/slices) even
/// after the enclosing `GateBody` has been polled to EOF or dropped.
struct BudgetedMp4Bytes {
    data: Vec<u8>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl AsRef<[u8]> for BudgetedMp4Bytes {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

enum Mp4TrimOutcome {
    Trimmed(Vec<u8>, tokio::sync::OwnedSemaphorePermit),
    PermanentTooLarge,
    TransientBudgetExhausted,
    Mp4(crate::mp4::Mp4Error),
}

fn global_mp4_live_bytes_budget() -> &'static Arc<tokio::sync::Semaphore> {
    static BUDGET: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    BUDGET.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_MP4_LIVE_RESPONSE_BYTES)))
}

/// Pre-opened `cap-std` directory mount for serving static assets safely.
pub struct StaticFileMount {
    dir: Arc<Dir>,
    index: String,
    precompressed: bool,
    dynamic_compression: bool,
    autoindex: AutoIndexFormat,
    mime_types: BTreeMap<String, String>,
    default_type: String,
    nginx_representations: bool,
}

pub(crate) enum DirectoryResolution {
    Serve,
    Redirect,
    Index(String),
    Forbidden,
}

impl StaticFileMount {
    /// Opens `spec.root` as a `cap-std` directory handle.
    pub fn open(spec: &StaticMountSpec) -> Result<Self, Error> {
        Self::open_for_route(spec, false)
    }

    pub(crate) fn open_for_route(
        spec: &StaticMountSpec,
        nginx_representations: bool,
    ) -> Result<Self, Error> {
        validate_safe_fs_segment(&spec.index)?;
        let dir =
            Dir::open_ambient_dir(&spec.root, ambient_authority()).map_err(|source| Error::Io {
                context: format!("opening static root '{}'", spec.root.display()),
                source,
            })?;
        let mime_types: BTreeMap<String, String> = spec
            .mime_types
            .iter()
            .map(|(k, v)| {
                (
                    k.trim().trim_start_matches('.').to_ascii_lowercase(),
                    v.clone(),
                )
            })
            .collect();
        let default_type = spec
            .default_type
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("application/octet-stream")
            .to_string();
        Ok(Self {
            dir: Arc::new(dir),
            index: spec.index.clone(),
            precompressed: spec.precompressed,
            dynamic_compression: spec.dynamic_compression,
            autoindex: spec.autoindex,
            mime_types,
            default_type,
            nginx_representations,
        })
    }

    pub(crate) async fn resolve_nginx_directory(
        &self,
        forwarded_path: &str,
        has_slash: bool,
        fallback_indexes: &[String],
    ) -> DirectoryResolution {
        let Ok(relative) = safe_static_relative_path(forwarded_path) else {
            return DirectoryResolution::Forbidden;
        };
        let dir = Arc::clone(&self.dir);
        let mut indexes = Vec::with_capacity(1 + fallback_indexes.len());
        indexes.push(self.index.clone());
        indexes.extend_from_slice(fallback_indexes);
        let autoindex = self.autoindex;
        tokio::task::spawn_blocking(move || {
            if !relative.as_os_str().is_empty()
                && !dir.metadata(&relative).is_ok_and(|meta| meta.is_dir())
            {
                return DirectoryResolution::Serve;
            }
            if !has_slash {
                return DirectoryResolution::Redirect;
            }
            for index in indexes {
                match dir.metadata(relative.join(&index)) {
                    Ok(meta) if meta.is_file() => return DirectoryResolution::Index(index),
                    Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                        return DirectoryResolution::Forbidden;
                    }
                    _ => {}
                }
            }
            if autoindex == AutoIndexFormat::Off {
                DirectoryResolution::Forbidden
            } else {
                DirectoryResolution::Serve
            }
        })
        .await
        .unwrap_or(DirectoryResolution::Forbidden)
    }

    /// Synchronous counterpart of [`Self::resolve_try_files`] for callers already running on a
    /// blocking thread pool (such as distributed purge polling).
    pub(crate) fn resolve_try_files_sync(
        &self,
        forwarded_path: &str,
        query: Option<&str>,
        entries: &[String],
    ) -> TryFilesResolution {
        if entries.is_empty() {
            return TryFilesResolution::ServeStatic(forwarded_path.to_string());
        }
        resolve_try_files_blocking(
            &self.dir,
            &self.index,
            forwarded_path,
            query,
            entries,
            false,
        )
    }

    /// Computes the fallback internal redirect `(path, query)` of a `try_files` list without
    /// touching the local filesystem, returning `None` if no entry can produce an
    /// [`TryFilesResolution::InternalRedirect`] (for example when `try_files` is empty, short-
    /// circuits with `=status`, or ends with `$uri`/`$uri/` or a self-referential path).
    pub(crate) fn try_files_fallback_redirect(
        forwarded_path: &str,
        query: Option<&str>,
        entries: &[String],
    ) -> Option<(String, Option<String>)> {
        let last = entries.last()?.trim();
        if entries.iter().any(|raw| raw.trim().starts_with('='))
            || last == "$uri"
            || last == "$uri/"
        {
            return None;
        }
        let expanded = last
            .replace("$uri", forwarded_path)
            .replace("$args", query.unwrap_or(""));
        let (target_path, target_query) = match expanded.split_once('?') {
            Some((p, q)) => (p, (!q.is_empty()).then(|| q.to_string())),
            None => (expanded.as_str(), query.map(str::to_string)),
        };
        let clean_path = if target_path.starts_with('/') {
            target_path.to_string()
        } else {
            format!("/{target_path}")
        };
        if clean_path == forwarded_path {
            return None;
        }
        Some((clean_path, target_query))
    }

    /// Evaluates Nginx-style `try_files` candidates in order against this capability-confined root.
    pub async fn resolve_try_files(
        &self,
        forwarded_path: &str,
        query: Option<&str>,
        entries: &[String],
    ) -> TryFilesResolution {
        self.resolve_try_files_for_route(forwarded_path, query, entries, false)
            .await
    }

    pub(crate) async fn resolve_try_files_for_route(
        &self,
        forwarded_path: &str,
        query: Option<&str>,
        entries: &[String],
        nginx: bool,
    ) -> TryFilesResolution {
        if entries.is_empty() {
            return TryFilesResolution::ServeStatic(forwarded_path.to_string());
        }
        let dir = Arc::clone(&self.dir);
        let index = self.index.clone();
        let path_owned = forwarded_path.to_string();
        let query_owned = query.map(str::to_string);
        let entries_owned = entries.to_vec();

        let res = tokio::task::spawn_blocking(move || {
            resolve_try_files_blocking(
                &dir,
                &index,
                &path_owned,
                query_owned.as_deref(),
                &entries_owned,
                nginx,
            )
        })
        .await;

        res.unwrap_or(TryFilesResolution::Status(
            StatusCode::INTERNAL_SERVER_ERROR,
        ))
    }

    /// Serves a `GET` or `HEAD` static file request from this capability-confined root.
    pub async fn serve(
        &self,
        forwarded_path: &str,
        method: &Method,
        req_headers: &HeaderMap,
    ) -> Response<GateBody> {
        self.serve_with_query(forwarded_path, None, method, req_headers, false)
            .await
    }

    /// Serves a `GET` or `HEAD` static file request with optional query string and Pure Safe Rust
    /// MP4 pseudo-streaming (`?start=` / `?end=`) support.
    pub async fn serve_with_query(
        &self,
        forwarded_path: &str,
        query: Option<&str>,
        method: &Method,
        req_headers: &HeaderMap,
        mp4_pseudo_streaming: bool,
    ) -> Response<GateBody> {
        self.serve_request(
            forwarded_path,
            query,
            method,
            req_headers,
            Version::HTTP_11,
            mp4_pseudo_streaming,
        )
        .await
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) async fn serve_request(
        &self,
        forwarded_path: &str,
        query: Option<&str>,
        method: &Method,
        req_headers: &HeaderMap,
        version: Version,
        mp4_pseudo_streaming: bool,
    ) -> Response<GateBody> {
        if *method != Method::GET && *method != Method::HEAD {
            let mut resp =
                static_error_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            resp.headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            return resp;
        }

        let Ok(rel_path) = build_safe_relative_path(forwarded_path, &self.index) else {
            return static_error_response(StatusCode::BAD_REQUEST, "unsafe static file path");
        };

        // RFC 9110 §14.2: Range requests apply only to `GET`, never `HEAD`.
        let is_range_request = *method == Method::GET && req_headers.contains_key(RANGE);
        let mime_preview = self.resolve_mime_type(&rel_path);
        // M19: Parse MP4 seek query BEFORE deciding precompressed lookup or file-size fallback so
        // `?start=` / `?end=` never silently serves an untrimmed full or precompressed MP4 file!
        let parsed_mp4_seek = if mp4_pseudo_streaming && mime_preview == "video/mp4" {
            match crate::mp4::parse_mp4_seek_query_strict(query) {
                Ok(pair) => Some(pair),
                Err(_) => {
                    return static_error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid MP4 seek query parameter",
                    );
                }
            }
        } else {
            None
        };
        let has_mp4_seek = parsed_mp4_seek.is_some_and(|(s, e)| s.is_some() || e.is_some());
        let mut accepted = parse_accepted_encodings(req_headers);
        if self.nginx_representations
            && (matches!(version, Version::HTTP_09 | Version::HTTP_10)
                || req_headers.contains_key(VIA))
        {
            // nginx's default gzip_http_version and gzip_proxied policies.
            accepted.gzip = false;
        }
        let dir = Arc::clone(&self.dir);
        // Never open a precompressed `.br`/`.gz`/`.zst` sibling when serving `Range` or MP4 seek
        // requests so byte ranges and MP4 box parsing operate on uncompressed identity bytes (H-5, M19).
        let allow_precompressed = self.precompressed && !is_range_request && !has_mp4_seek;
        let nginx = self.nginx_representations;

        let open_res = tokio::task::spawn_blocking(move || {
            open_file_or_precompressed(&dir, &rel_path, allow_precompressed, accepted, nginx)
        })
        .await;

        let opened = match open_res {
            Ok(Ok(Some(f))) => f,
            Ok(Ok(None)) => {
                // When index file is absent and `autoindex` is enabled, render a capability-confined
                // directory listing for directory paths.
                if self.autoindex != AutoIndexFormat::Off
                    && let Some(resp) = self.try_serve_autoindex(forwarded_path, method).await
                {
                    return resp;
                }
                return static_error_response(StatusCode::NOT_FOUND, "not found");
            }
            Ok(Err(_)) | Err(_) => {
                return static_error_response(StatusCode::FORBIDDEN, "access denied");
            }
        };

        let mime = mime_preview;

        // Pure Safe Rust MP4 pseudo-streaming (`?start=` / `?end=`): trim `moov` + `mdat` to the
        // nearest preceding keyframe when enabled on `.mp4`/`.m4v` files within bounded memory,
        // bounded concurrent workers, and bounded live response bytes (H11, M19, L1).
        if let Some((seek_start, seek_end)) = parsed_mp4_seek
            && (seek_start.is_some() || seek_end.is_some())
        {
            if opened.encoding.is_some() {
                return static_error_response(
                    StatusCode::BAD_REQUEST,
                    "MP4 pseudo-streaming seek unsupported on precompressed assets",
                );
            }
            if opened.len > MAX_MP4_PSEUDO_STREAM_BYTES {
                return static_error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "MP4 file exceeds pseudo-streaming seek size limit",
                );
            }
            {
                let mp4_etag = format!(
                    "\"{:x}-{:x}-{:x}-mp4-{:x}-{:x}\"",
                    opened.len,
                    opened.mtime_secs,
                    opened.mtime_nanos,
                    seek_start.map_or(0u64, f64::to_bits),
                    seek_end.map_or(0u64, f64::to_bits),
                );
                let client_inm = req_headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok());
                let precondition_failed =
                    failed_precondition(req_headers, &mp4_etag, opened.mtime_secs);
                // L1: Only short-circuit to `304 Not Modified` before trimming on an exact
                // non-wildcard ETag match; wildcard `If-None-Match: *` MUST validate the seek
                // range first so out-of-range seeks still return `416 Range Not Satisfiable`!
                if !precondition_failed
                    && let Some(inm) = client_inm
                    && inm.trim() != "*"
                    && etag_matches_list(inm, &mp4_etag)
                {
                    let mut resp = Response::new(GateBody::empty());
                    *resp.status_mut() = StatusCode::NOT_MODIFIED;
                    if let Ok(val) = HeaderValue::from_str(&mp4_etag) {
                        resp.headers_mut().insert(ETAG, val);
                    }
                    resp.headers_mut()
                        .insert(ACCEPT_RANGES, HeaderValue::from_static("none"));
                    return resp;
                }

                // N5 & M19 & M8: Acquire BOTH the concurrency permit AND peak working-memory
                // budget (`3 * opened.len`, covering `raw` + single-pass direct trimmed output +
                // metadata overhead; ZERO silent clamping to 128 MiB!) BEFORE spawning the
                // blocking trim worker, and move both permits INTO the closure so client
                // cancellation cannot free them before the worker drops its buffers!
                let Ok(trim_permit) = Arc::clone(global_mp4_trim_permits()).try_acquire_owned()
                else {
                    return static_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "MP4 pseudo-streaming concurrency limit reached",
                    );
                };
                let initial_work_bytes = opened.len.saturating_mul(3).max(256 * 1024);
                if initial_work_bytes > MAX_MP4_LIVE_RESPONSE_BYTES as u64 {
                    return static_error_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "MP4 file exceeds single-request pseudo-streaming memory budget",
                    );
                }
                let work_budget = u32::try_from(initial_work_bytes).unwrap_or(u32::MAX);
                let Ok(work_permit) =
                    Arc::clone(global_mp4_live_bytes_budget()).try_acquire_many_owned(work_budget)
                else {
                    return static_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "MP4 pseudo-streaming memory budget exhausted",
                    );
                };

                let mut file = opened.file;
                let expected_len = usize::try_from(opened.len).unwrap_or(0);
                let trim_res = tokio::task::spawn_blocking(move || {
                    let _permit = trim_permit;
                    let mut work_permit = work_permit;
                    let mut reserved_bytes = work_budget as usize;
                    let mut raw = Vec::new();
                    if raw.try_reserve_exact(expected_len).is_err() {
                        return Mp4TrimOutcome::Mp4(crate::mp4::Mp4Error::MalformedBox(
                            "allocation limit exceeded",
                        ));
                    }
                    // Read in bounded 16 KiB chunks and grow `raw` in bounded 256 KiB exact steps
                    // (`try_reserve_exact`), acquiring working-memory permits for
                    // `next_cap + 2 * next_len` BEFORE growing `raw` so Vec capacity overhead is
                    // never unbudgeted.
                    let mut chunk = [0u8; 16 * 1024];
                    loop {
                        let Ok(n) = file.read(&mut chunk) else {
                            return Mp4TrimOutcome::Mp4(crate::mp4::Mp4Error::MalformedBox(
                                "I/O read error",
                            ));
                        };
                        if n == 0 {
                            break;
                        }
                        let next_len = raw.len().saturating_add(n);
                        if next_len as u64 > MAX_MP4_PSEUDO_STREAM_BYTES {
                            return Mp4TrimOutcome::PermanentTooLarge;
                        }
                        let target_cap = if next_len > raw.capacity() {
                            let step = n.max(256 * 1024);
                            raw.len().saturating_add(step).min(
                                usize::try_from(MAX_MP4_PSEUDO_STREAM_BYTES).unwrap_or(usize::MAX),
                            )
                        } else {
                            raw.capacity()
                        };
                        let needed_for_read = target_cap
                            .saturating_add(next_len.saturating_mul(2))
                            .max(256 * 1024);
                        if needed_for_read > MAX_MP4_LIVE_RESPONSE_BYTES {
                            return Mp4TrimOutcome::PermanentTooLarge;
                        }
                        if needed_for_read > reserved_bytes {
                            let delta =
                                u32::try_from(needed_for_read - reserved_bytes).unwrap_or(u32::MAX);
                            let Ok(extra_permit) = Arc::clone(global_mp4_live_bytes_budget())
                                .try_acquire_many_owned(delta)
                            else {
                                return Mp4TrimOutcome::TransientBudgetExhausted;
                            };
                            work_permit.merge(extra_permit);
                            reserved_bytes = needed_for_read;
                        }
                        if target_cap > raw.capacity() {
                            let add = target_cap.saturating_sub(raw.len());
                            if raw.try_reserve_exact(add).is_err() {
                                return Mp4TrimOutcome::Mp4(crate::mp4::Mp4Error::MalformedBox(
                                    "allocation limit exceeded",
                                ));
                            }
                        }
                        raw.extend_from_slice(&chunk[..n]);
                    }
                    // Truly zero-allocation (`BoxCursor`) pre-scan of actual sample-table working
                    // memory + Vec capacity headroom BEFORE expanding tables.
                    let actual_work_bytes =
                        match crate::mp4::estimate_mp4_working_memory_bytes(&raw) {
                            Ok(est) => est.saturating_add(raw.capacity().saturating_sub(raw.len())),
                            Err(err) => return Mp4TrimOutcome::Mp4(err),
                        };
                    if actual_work_bytes > MAX_MP4_LIVE_RESPONSE_BYTES {
                        return Mp4TrimOutcome::PermanentTooLarge;
                    }
                    if actual_work_bytes > reserved_bytes {
                        let extra_needed =
                            u32::try_from(actual_work_bytes - reserved_bytes).unwrap_or(u32::MAX);
                        let Ok(extra_permit) = Arc::clone(global_mp4_live_bytes_budget())
                            .try_acquire_many_owned(extra_needed)
                        else {
                            return Mp4TrimOutcome::TransientBudgetExhausted;
                        };
                        work_permit.merge(extra_permit);
                    }
                    match crate::mp4::trim_mp4_by_time(&raw, seek_start, seek_end) {
                        Ok(trimmed) => {
                            drop(raw);
                            Mp4TrimOutcome::Trimmed(trimmed, work_permit)
                        }
                        Err(err) => Mp4TrimOutcome::Mp4(err),
                    }
                })
                .await;
                return match trim_res {
                    Ok(Mp4TrimOutcome::Trimmed(trimmed, mut work_permit)) => {
                        if precondition_failed {
                            return precondition_failure();
                        }
                        if let Some(inm) = client_inm
                            && etag_matches_list(inm, &mp4_etag)
                        {
                            drop(work_permit);
                            let mut resp = Response::new(GateBody::empty());
                            *resp.status_mut() = StatusCode::NOT_MODIFIED;
                            if let Ok(val) = HeaderValue::from_str(&mp4_etag) {
                                resp.headers_mut().insert(ETAG, val);
                            }
                            resp.headers_mut()
                                .insert(ACCEPT_RANGES, HeaderValue::from_static("none"));
                            return resp;
                        }
                        let mut hdrs = HeaderMap::new();
                        hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("video/mp4"));
                        hdrs.insert(ACCEPT_RANGES, HeaderValue::from_static("none"));
                        if let Ok(val) = HeaderValue::from_str(&mp4_etag) {
                            hdrs.insert(ETAG, val);
                        }
                        if let Ok(cl) = HeaderValue::from_str(&trimmed.len().to_string()) {
                            hdrs.insert(CONTENT_LENGTH, cl);
                        }
                        let body = if *method == Method::HEAD {
                            drop(work_permit);
                            GateBody::empty()
                        } else {
                            // Seamlessly downgrade the working-memory permit to the exact live
                            // response size and bind it to the backing `Bytes` allocation via
                            // `Bytes::from_owner` so it stays held until the final `Bytes` slice
                            // or clone is dropped.
                            let charged = u32::try_from(trimmed.len().max(1)).unwrap_or(u32::MAX);
                            let live_permit = if let Some(split) =
                                work_permit.split(charged as usize)
                            {
                                drop(work_permit);
                                split
                            } else {
                                drop(work_permit);
                                let Ok(lp) = Arc::clone(global_mp4_live_bytes_budget())
                                    .try_acquire_many_owned(charged)
                                else {
                                    return static_error_response(
                                        StatusCode::SERVICE_UNAVAILABLE,
                                        "MP4 pseudo-streaming live response memory budget exhausted",
                                    );
                                };
                                lp
                            };
                            GateBody::full(Bytes::from_owner(BudgetedMp4Bytes {
                                data: trimmed,
                                _permit: live_permit,
                            }))
                        };
                        let mut resp = Response::new(body);
                        *resp.status_mut() = StatusCode::OK;
                        *resp.headers_mut() = hdrs;
                        resp
                    }
                    Ok(Mp4TrimOutcome::PermanentTooLarge) => static_error_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "MP4 file exceeds single-request pseudo-streaming memory budget",
                    ),
                    Ok(Mp4TrimOutcome::TransientBudgetExhausted) => static_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "MP4 pseudo-streaming working-set memory budget exhausted",
                    ),
                    Ok(Mp4TrimOutcome::Mp4(crate::mp4::Mp4Error::EmptyTimeRange)) => {
                        static_error_response(
                            StatusCode::RANGE_NOT_SATISFIABLE,
                            "requested MP4 seek range is empty",
                        )
                    }
                    Ok(Mp4TrimOutcome::Mp4(crate::mp4::Mp4Error::MemoryBudgetExceeded)) => {
                        static_error_response(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "MP4 working-set sample table exceeds single-request memory budget",
                        )
                    }
                    Ok(Mp4TrimOutcome::Mp4(_)) => {
                        static_error_response(StatusCode::BAD_REQUEST, "invalid MP4 container")
                    }
                    Err(_) => static_error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "MP4 pseudo-streaming worker error",
                    ),
                };
            }
        }
        let can_compress_dynamically = !is_range_request
            && opened.encoding.is_none()
            && self.dynamic_compression
            && is_compressible_mime(mime)
            && opened.len >= MIN_DYNAMIC_COMPRESS_BYTES
            && opened.len <= MAX_DYNAMIC_COMPRESS_BYTES;
        let dynamic_algo = if can_compress_dynamically {
            if accepted.zstd {
                Some(CompressionAlgo::Zstd)
            } else if accepted.br {
                Some(CompressionAlgo::Br)
            } else if accepted.gzip {
                Some(CompressionAlgo::Gzip)
            } else {
                None
            }
        } else {
            None
        };

        let effective_enc = if let Some(pre_enc) = opened.encoding {
            pre_enc
        } else if let Some(algo) = dynamic_algo {
            algo.as_header_str()
        } else {
            "identity"
        };

        // Strong representation-specific ETag incorporating length, mtime sec+nanos, and encoding (H-5).
        let etag = format!(
            "\"{:x}-{:x}-{:x}-{effective_enc}\"",
            opened.len, opened.mtime_secs, opened.mtime_nanos
        );
        let last_modified_str = format_http_date(opened.mtime_secs);

        let mut base_headers = HeaderMap::new();
        if let Ok(ct) = HeaderValue::from_str(mime) {
            base_headers.insert(CONTENT_TYPE, ct);
        }
        base_headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        if let Ok(val) = HeaderValue::from_str(&etag) {
            base_headers.insert(ETAG, val);
        }
        if let Ok(val) = HeaderValue::from_str(&last_modified_str) {
            base_headers.insert(LAST_MODIFIED, val);
        }
        if opened.negotiates_gzip
            || can_compress_dynamically
            || (!self.nginx_representations
                && (self.precompressed || (self.dynamic_compression && is_compressible_mime(mime))))
        {
            base_headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
        }
        if effective_enc != "identity" {
            base_headers.insert(CONTENT_ENCODING, HeaderValue::from_static(effective_enc));
        }

        if failed_precondition(req_headers, &etag, opened.mtime_secs) {
            let mut resp = precondition_failure();
            if let Some(vary) = base_headers.remove(VARY) {
                resp.headers_mut().insert(VARY, vary);
            }
            return resp;
        }

        // Conditional `If-None-Match` or `If-Modified-Since` -> `304 Not Modified`.
        if let Some(inm) = req_headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()) {
            if etag_matches_list(inm, &etag) {
                let mut resp = Response::new(GateBody::empty());
                *resp.status_mut() = StatusCode::NOT_MODIFIED;
                *resp.headers_mut() = base_headers;
                return resp;
            }
        } else if let Some(ims) = req_headers
            .get(IF_MODIFIED_SINCE)
            .and_then(|v| v.to_str().ok())
            && httpdate::parse_http_date(ims.trim())
                .is_ok_and(|date| UNIX_EPOCH + Duration::from_secs(opened.mtime_secs) <= date)
        {
            let mut resp = Response::new(GateBody::empty());
            *resp.status_mut() = StatusCode::NOT_MODIFIED;
            *resp.headers_mut() = base_headers;
            return resp;
        }

        // Single-range and multi-range `Range` (+ strong-ETag `If-Range` per RFC 9110 §13.1.5)
        // for `GET` only, bounded to `MAX_MULTIPART_RANGES` to prevent range-bomb DoS.
        if is_range_request
            && let Some(range_hdr) = req_headers.get(RANGE).and_then(|v| v.to_str().ok())
        {
            let if_range_ok = match req_headers.get(IF_RANGE).and_then(|v| v.to_str().ok()) {
                None => true,
                Some(ir) => {
                    strong_etag_eq(&etag, ir)
                        || httpdate::parse_http_date(ir.trim()).is_ok_and(|date| {
                            UNIX_EPOCH + Duration::from_secs(opened.mtime_secs) == date
                        })
                }
            };
            if if_range_ok && let Ok(total) = usize::try_from(opened.len) {
                match parse_byte_ranges(range_hdr, total) {
                    MultiRangeResult::Single(start, end_inclusive) => {
                        let range_len = end_inclusive - start + 1;
                        if let Ok(cr) =
                            HeaderValue::from_str(&format!("bytes {start}-{end_inclusive}/{total}"))
                        {
                            base_headers.insert(CONTENT_RANGE, cr);
                        }
                        base_headers.insert(CONTENT_LENGTH, HeaderValue::from(range_len));
                        let body = stream_cap_file(opened.file, start as u64, range_len as u64);
                        let mut resp = Response::new(body);
                        *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
                        *resp.headers_mut() = base_headers;
                        return resp;
                    }
                    MultiRangeResult::Multiple(ranges) => {
                        let mime_owned = mime.to_owned();
                        let file = opened.file;
                        let boundary = generate_multipart_boundary();
                        let boundary_for_task = boundary.clone();
                        let body_res = tokio::task::spawn_blocking(move || {
                            build_multipart_range_body(
                                file,
                                &ranges,
                                total,
                                &mime_owned,
                                &boundary_for_task,
                            )
                        })
                        .await;
                        if let Ok(Ok(payload)) = body_res {
                            if let Ok(ct) = HeaderValue::from_str(&format!(
                                "multipart/byteranges; boundary={boundary}"
                            )) {
                                base_headers.insert(CONTENT_TYPE, ct);
                            }
                            base_headers.insert(CONTENT_LENGTH, HeaderValue::from(payload.len()));
                            let mut resp = Response::new(GateBody::full(Bytes::from(payload)));
                            *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
                            *resp.headers_mut() = base_headers;
                            return resp;
                        }
                        return static_error_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "failed reading multipart byte ranges",
                        );
                    }
                    MultiRangeResult::Unsatisfiable => {
                        let mut resp = Response::new(GateBody::empty());
                        *resp.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
                        if let Ok(cr) = HeaderValue::from_str(&format!("bytes */{total}")) {
                            resp.headers_mut().insert(CONTENT_RANGE, cr);
                        }
                        return resp;
                    }
                    MultiRangeResult::Ignore => {}
                }
            }
        }

        // Pure-Rust dynamic compression (`zstd` / `br` / `gzip`). On `HEAD`, avoid compressing
        // the full file body in memory (RFC 9110 §9.3.2 permits omitting `Content-Length` on `HEAD`).
        if let Some(algo) = dynamic_algo {
            if *method == Method::HEAD {
                let mut resp = Response::new(GateBody::empty());
                *resp.status_mut() = StatusCode::OK;
                *resp.headers_mut() = base_headers;
                return resp;
            }
            let file = opened.file;
            let len = opened.len;
            if let Some(Ok(compressed)) = COMPRESSION_WORKERS
                .run(file, move |file| compress_file_dynamic(file, len, algo))
                .await
            {
                base_headers.insert(CONTENT_LENGTH, HeaderValue::from(compressed.len()));
                let mut resp = Response::new(GateBody::full(Bytes::from(compressed)));
                *resp.status_mut() = StatusCode::OK;
                *resp.headers_mut() = base_headers;
                return resp;
            }
            return static_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed compressing static file",
            );
        }

        base_headers.insert(CONTENT_LENGTH, HeaderValue::from(opened.len));
        let body = if *method == Method::HEAD {
            GateBody::empty()
        } else {
            stream_cap_file(opened.file, 0, opened.len)
        };
        let mut resp = Response::new(body);
        *resp.status_mut() = StatusCode::OK;
        *resp.headers_mut() = base_headers;
        resp
    }

    fn resolve_mime_type(&self, path: &Path) -> &str {
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            return &self.default_type;
        };
        let lowercase;
        let ext = if ext.bytes().any(|b| b.is_ascii_uppercase()) {
            lowercase = ext.to_ascii_lowercase();
            &lowercase
        } else {
            ext
        };
        if let Some(custom) = self.mime_types.get(ext) {
            return custom;
        }
        if self.nginx_representations {
            &self.default_type
        } else {
            guess_mime_type(ext).unwrap_or(&self.default_type)
        }
    }

    async fn try_serve_autoindex(
        &self,
        forwarded_path: &str,
        method: &Method,
    ) -> Option<Response<GateBody>> {
        let mut rel_dir = PathBuf::new();
        for seg in forwarded_path.split('/').filter(|s| !s.is_empty()) {
            if validate_safe_fs_segment(seg).is_err() {
                return None;
            }
            rel_dir.push(seg);
        }
        let dir = Arc::clone(&self.dir);
        let fmt = self.autoindex;
        let display_path = if forwarded_path.ends_with('/') {
            forwarded_path.to_string()
        } else {
            format!("{forwarded_path}/")
        };
        let is_head = *method == Method::HEAD;

        let res = tokio::task::spawn_blocking(move || {
            let sub_entries = if rel_dir.as_os_str().is_empty() {
                dir.entries().ok()?
            } else {
                let meta = dir.metadata(&rel_dir).ok()?;
                if !meta.is_dir() {
                    return None;
                }
                dir.read_dir(&rel_dir).ok()?
            };
            let mut items: Vec<AutoIndexItem> = Vec::new();
            for entry in sub_entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') {
                    continue;
                }
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                let is_dir = meta.is_dir();
                let (mtime_secs, _) = extract_mtime(&meta);
                items.push(AutoIndexItem {
                    name,
                    is_dir,
                    size: if is_dir { 0 } else { meta.len() },
                    mtime: format_http_date(mtime_secs),
                });
            }
            items.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
            let (ct, body) = match fmt {
                AutoIndexFormat::Html => (
                    "text/html; charset=utf-8",
                    render_autoindex_html(&display_path, &items),
                ),
                AutoIndexFormat::Json => (
                    "application/json; charset=utf-8",
                    render_autoindex_json(&items),
                ),
                AutoIndexFormat::Off => return None,
            };
            Some((ct, body))
        })
        .await
        .ok()
        .flatten()?;

        let (ct, body_str) = res;
        let len = body_str.len();
        let body = if is_head {
            GateBody::empty()
        } else {
            GateBody::full(Bytes::from(body_str))
        };
        let mut resp = Response::new(body);
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(ct));
        resp.headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from(len));
        Some(resp)
    }
}

struct AutoIndexItem {
    name: String,
    is_dir: bool,
    size: u64,
    mtime: String,
}

fn escape_html(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
}

fn percent_encode_path_segment(out: &mut String, s: &str) {
    use core::fmt::Write as _;
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
}

fn generate_multipart_boundary() -> String {
    use core::fmt::Write as _;
    let mut rnd = [0u8; 12];
    let _ = gateaegis_tls::fill_os_random(&mut rnd);
    let mut out = String::from("gateaegis-range-");
    for b in rnd {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn render_autoindex_html(path: &str, items: &[AutoIndexItem]) -> String {
    use core::fmt::Write as _;
    let mut escaped_path = String::with_capacity(path.len());
    escape_html(&mut escaped_path, path);
    let mut html = format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Index of {escaped_path}</title></head><body><h1>Index of {escaped_path}</h1><hr><pre>\n"
    );
    if path != "/" {
        html.push_str("<a href=\"../\">../</a>\n");
    }
    for item in items {
        let slash = if item.is_dir { "/" } else { "" };
        html.push_str("<a href=\"");
        // Only unreserved ASCII and percent escapes enter the attribute.
        percent_encode_path_segment(&mut html, &item.name);
        html.push_str(slash);
        html.push_str("\">");
        escape_html(&mut html, &item.name);
        let _ = write!(html, "{slash}</a>    {}    ", item.mtime);
        if item.is_dir {
            html.push_str("-\n");
        } else {
            let _ = writeln!(html, "{}", item.size);
        }
    }
    html.push_str("</pre><hr></body></html>\n");
    html
}

fn render_autoindex_json(items: &[AutoIndexItem]) -> String {
    use serde::Serializer as _;
    #[derive(Serialize)]
    struct Row<'a> {
        mtime: &'a str,
        name: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        size: Option<u64>,
        #[serde(rename = "type")]
        kind: &'static str,
    }
    let rows = items.iter().map(|it| Row {
        mtime: &it.mtime,
        name: &it.name,
        size: (!it.is_dir).then_some(it.size),
        kind: if it.is_dir { "directory" } else { "file" },
    });
    let mut out = Vec::new();
    if serde_json::Serializer::new(&mut out)
        .collect_seq(rows)
        .is_err()
    {
        return "[]".to_string();
    }
    String::from_utf8(out).unwrap_or_else(|_| "[]".to_string())
}

#[derive(Debug, Eq, PartialEq)]
enum MultiRangeResult {
    Single(usize, usize),
    Multiple(Vec<(usize, usize)>),
    Unsatisfiable,
    Ignore,
}

fn parse_byte_ranges(header: &str, total: usize) -> MultiRangeResult {
    let Some(spec) = header.trim().strip_prefix("bytes=") else {
        return MultiRangeResult::Ignore;
    };
    if total == 0 {
        return MultiRangeResult::Unsatisfiable;
    }
    let mut ranges = Vec::new();
    for (idx, raw) in spec.split(',').enumerate() {
        if idx >= MAX_MULTIPART_RANGES {
            return MultiRangeResult::Ignore;
        }
        let Some((s_str, e_str)) = raw.trim().split_once('-') else {
            return MultiRangeResult::Ignore;
        };
        let s_trim = s_str.trim();
        let e_trim = e_str.trim();
        if s_trim.is_empty() {
            let Ok(suffix) = e_trim.parse::<usize>() else {
                return MultiRangeResult::Ignore;
            };
            if suffix == 0 {
                continue;
            }
            let start = total.saturating_sub(suffix);
            ranges.push((start, total - 1));
        } else {
            let Ok(start) = s_trim.parse::<usize>() else {
                return MultiRangeResult::Ignore;
            };
            if start >= total {
                continue;
            }
            let end = if e_trim.is_empty() {
                total - 1
            } else {
                let Ok(parsed_end) = e_trim.parse::<usize>() else {
                    return MultiRangeResult::Ignore;
                };
                if parsed_end < start {
                    return MultiRangeResult::Ignore;
                }
                parsed_end.min(total - 1)
            };
            ranges.push((start, end));
        }
    }
    // Coalesce overlapping/adjacent ranges and enforce a hard aggregate byte budget (H9) so
    // crafted overlapping multipart Range headers cannot trigger memory amplification.
    let max_multipart_total_bytes: usize = 16 * 1024 * 1024;
    if ranges.len() > 1 {
        ranges.sort_unstable();
        ranges.dedup_by(|next, previous| {
            if next.0 > previous.1.saturating_add(1) {
                return false;
            }
            previous.1 = previous.1.max(next.1);
            true
        });
        let aggregate: usize = ranges
            .iter()
            .try_fold(0usize, |acc, &(s, e)| {
                acc.checked_add(e.saturating_sub(s).saturating_add(1))
            })
            .unwrap_or(usize::MAX);
        if aggregate > max_multipart_total_bytes || aggregate > total {
            return MultiRangeResult::Ignore;
        }
    }

    match ranges.len() {
        0 => MultiRangeResult::Unsatisfiable,
        1 => MultiRangeResult::Single(ranges[0].0, ranges[0].1),
        _ => MultiRangeResult::Multiple(ranges),
    }
}

fn build_multipart_range_body(
    mut file: cap_std::fs::File,
    ranges: &[(usize, usize)],
    total: usize,
    mime: &str,
    boundary: &str,
) -> std::io::Result<Vec<u8>> {
    // Charge framing up front. Read straight into the final response,
    // without a second allocation the size of the largest range.
    let end_marker = format!("--{boundary}--\r\n");
    let mut capacity = end_marker.len();
    let mut parts = Vec::with_capacity(ranges.len());
    for &(start, end) in ranges {
        let header = format!(
            "--{boundary}\r\nContent-Type: {mime}\r\nContent-Range: bytes {start}-{end}/{total}\r\n\r\n"
        );
        let len = end - start + 1;
        capacity += header.len() + len + 2;
        parts.push((start, len, header));
    }
    let mut out = Vec::with_capacity(capacity);
    for (start, len, header) in parts {
        out.extend_from_slice(header.as_bytes());
        let offset = out.len();
        file.seek(SeekFrom::Start(start as u64))?;
        out.resize(offset + len, 0);
        file.read_exact(&mut out[offset..])?;
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(end_marker.as_bytes());
    Ok(out)
}

struct OpenedStaticFile {
    file: cap_std::fs::File,
    len: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
    encoding: Option<&'static str>,
    negotiates_gzip: bool,
}

// If-Match combines repeated fields. Opaque entity-tags can contain commas, so
// separators are only recognized outside the quotes.
fn strong_if_match(headers: &HeaderMap, etag: &str) -> bool {
    let fields = headers.get_all(IF_MATCH);
    if fields.iter().count() == 1
        && headers
            .get(IF_MATCH)
            .is_some_and(|v| v.as_bytes().trim_ascii() == b"*")
    {
        return true;
    }
    let mut matched = false;
    for field in &fields {
        let mut value = field.as_bytes().trim_ascii();
        while !value.is_empty() {
            if let Some(rest) = value.strip_prefix(b",") {
                value = rest.trim_ascii_start();
                continue;
            }
            let weak = value.starts_with(b"W/");
            let quoted = value.strip_prefix(b"W/").unwrap_or(value);
            let Some(opaque) = quoted.strip_prefix(b"\"") else {
                return false;
            };
            let Some(end) = opaque.iter().position(|&byte| byte == b'"') else {
                return false;
            };
            if !opaque[..end]
                .iter()
                .all(|&byte| byte == 0x21 || (0x23..=0x7e).contains(&byte) || byte >= 0x80)
            {
                return false;
            }
            matched |= !weak && &quoted[..end + 2] == etag.as_bytes();
            let tail = quoted[end + 2..].trim_ascii_start();
            if tail.is_empty() {
                break;
            }
            let Some(rest) = tail.strip_prefix(b",") else {
                return false;
            };
            value = rest.trim_ascii_start();
        }
    }
    matched
}

fn failed_precondition(headers: &HeaderMap, etag: &str, mtime_secs: u64) -> bool {
    if headers.contains_key(IF_MATCH) {
        return !strong_if_match(headers, etag);
    }
    let mut values = headers.get_all(IF_UNMODIFIED_SINCE).iter();
    let Some(date) = values.next().and_then(|v| v.to_str().ok()) else {
        return false;
    };
    values.next().is_none()
        && httpdate::parse_http_date(date.trim())
            .is_ok_and(|date| UNIX_EPOCH + Duration::from_secs(mtime_secs) > date)
}

fn precondition_failure() -> Response<GateBody> {
    let mut response = Response::new(GateBody::empty());
    *response.status_mut() = StatusCode::PRECONDITION_FAILED;
    response
}

fn extract_mtime(meta: &cap_std::fs::Metadata) -> (u64, u32) {
    meta.modified()
        .ok()
        .and_then(|t| t.into_std().duration_since(UNIX_EPOCH).ok())
        .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()))
}

fn open_file_or_precompressed(
    dir: &Dir,
    rel_path: &Path,
    precompressed: bool,
    accepted: AcceptedEncodings,
    nginx: bool,
) -> std::io::Result<Option<OpenedStaticFile>> {
    let negotiates_gzip = if precompressed && nginx {
        let mut sibling = rel_path.as_os_str().to_os_string();
        sibling.push(".gz");
        dir.metadata(sibling).is_ok_and(|meta| meta.is_file())
    } else {
        false
    };
    if precompressed {
        let candidates: [(bool, &str, &'static str); 3] = [
            (!nginx && accepted.zstd, "zst", "zstd"),
            (!nginx && accepted.br, "br", "br"),
            (accepted.gzip, "gz", "gzip"),
        ];
        for (wanted, ext, enc_hdr) in candidates {
            if !wanted {
                continue;
            }
            let mut sib = rel_path.as_os_str().to_os_string();
            sib.push(".");
            sib.push(ext);
            let sib_path = PathBuf::from(sib);
            if let Ok(meta) = dir.metadata(&sib_path)
                && meta.is_file()
                && let Ok(file) = dir.open(&sib_path)
                && let Ok(fmeta) = file.metadata()
                && fmeta.is_file()
            {
                let (mtime_secs, mtime_nanos) = extract_mtime(&fmeta);
                return Ok(Some(OpenedStaticFile {
                    file,
                    len: fmeta.len(),
                    mtime_secs,
                    mtime_nanos,
                    encoding: Some(enc_hdr),
                    negotiates_gzip: negotiates_gzip || nginx,
                }));
            }
        }
    }

    // Check `dir.metadata` first so bare directories return `404 Not Found` consistently on both
    // Windows (`open` returns `PermissionDenied` on directories) and Unix (L-1).
    let pre_meta = match dir.metadata(rel_path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if !pre_meta.is_file() {
        return Ok(None);
    }

    let file = match dir.open(rel_path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Ok(None);
    }
    let (mtime_secs, mtime_nanos) = extract_mtime(&meta);
    Ok(Some(OpenedStaticFile {
        file,
        len: meta.len(),
        mtime_secs,
        mtime_nanos,
        encoding: None,
        negotiates_gzip,
    }))
}

fn compress_file_dynamic(
    file: impl Read,
    expected: u64,
    algo: CompressionAlgo,
) -> std::io::Result<Vec<u8>> {
    // The file may have changed while waiting for a compression permit.
    // Read one probe byte past the stat size and reject a stale representation.
    if expected > MAX_DYNAMIC_COMPRESS_BYTES {
        return Err(std::io::Error::other("file exceeds compression limit"));
    }
    let limit = usize::try_from(expected + 1).map_err(std::io::Error::other)?;
    let mut raw = Vec::with_capacity(limit);
    file.take(expected + 1).read_to_end(&mut raw)?;
    if raw.len() != limit - 1 {
        return Err(std::io::Error::other(
            "file size changed before compression",
        ));
    }
    compress_bytes_pure_rust(&raw, algo)
}

/// Streams a `cap-std` file in `64 KiB` chunks without pinning a `spawn_blocking` thread during
/// slow-client TCP backpressure (H-6).
fn stream_cap_file(mut file: cap_std::fs::File, offset: u64, mut remaining: u64) -> GateBody {
    // Reserve a slot before allocating or reading. A stalled receiver
    // retains at most two chunks including the read currently in progress.
    let (tx, rx) = mpsc::channel(2);
    tokio::spawn(async move {
        let chunk_sz = if remaining >= LARGE_STREAM_THRESHOLD_BYTES {
            LARGE_STREAM_CHUNK_SIZE
        } else {
            STREAM_CHUNK_SIZE
        };
        let mut seek = offset != 0;
        while remaining != 0 {
            let Ok(slot) = tx.reserve().await else { break };
            let len = usize::try_from(remaining.min(chunk_sz as u64)).unwrap_or(chunk_sz);
            let read = tokio::task::spawn_blocking(move || -> std::io::Result<_> {
                if seek {
                    file.seek(SeekFrom::Start(offset))?;
                }
                let mut data = vec![0; len];
                file.read_exact(&mut data)?;
                Ok((file, Bytes::from(data)))
            })
            .await;
            match read {
                Ok(Ok((returned, chunk))) => {
                    file = returned;
                    seek = false;
                    remaining -= len as u64;
                    slot.send(Ok(Frame::data(chunk)));
                }
                Ok(Err(err)) => {
                    slot.send(Err(BodyError::Stream(err.to_string())));
                    break;
                }
                Err(_) => {
                    slot.send(Err(BodyError::Stream("file read task cancelled".into())));
                    break;
                }
            }
        }
    });
    GateBody::from_body(StaticBodyStream { rx })
}

struct StaticBodyStream {
    rx: mpsc::Receiver<Result<Frame<Bytes>, BodyError>>,
}

impl HttpBody for StaticBodyStream {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

/// Formats a Unix epoch timestamp into an RFC 9110 §5.6.7 IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`).
pub(crate) fn format_http_date(unix_secs: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs_of_day = unix_secs % 86_400;
    let total_days = unix_secs / 86_400;
    let dow = DAYS[usize::try_from(total_days % 7).unwrap_or(0)];

    // Howard Hinnant civil-from-days algorithm (exact Gregorian calendar, zero external crates).
    let z = i64::try_from(total_days).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let month_str = MONTHS[usize::try_from(m - 1).unwrap_or(0)];

    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;
    format!("{dow}, {d:02} {month_str} {year:04} {hour:02}:{min:02}:{sec:02} GMT")
}

fn resolve_try_files_blocking(
    dir: &Dir,
    index: &str,
    forwarded_path: &str,
    query: Option<&str>,
    entries: &[String],
    nginx: bool,
) -> TryFilesResolution {
    let last_idx = entries.len().saturating_sub(1);
    for (idx, raw) in entries.iter().enumerate() {
        let item = raw.trim();
        if let Some(code_str) = item.strip_prefix('=') {
            let code = code_str
                .parse::<u16>()
                .ok()
                .and_then(|c| StatusCode::from_u16(c).ok())
                .unwrap_or(StatusCode::NOT_FOUND);
            return TryFilesResolution::Status(code);
        }

        let is_dir_check = item == "$uri/" || item.ends_with('/');
        let expanded = item
            .replace("$uri", forwarded_path)
            .replace("$args", query.unwrap_or(""));

        if idx == last_idx && item != "$uri" && item != "$uri/" {
            // Final fallback entry: split optional `?query` and either serve directly (if same path)
            // or trigger internal redirect (e.g. `/index.php?$args` or `/index.html`).
            let (target_path, target_query) = match expanded.split_once('?') {
                Some((p, q)) => (p, (!q.is_empty()).then(|| q.to_string())),
                None => (
                    expanded.as_str(),
                    if nginx {
                        None
                    } else {
                        query.map(str::to_string)
                    },
                ),
            };
            let clean_path = if target_path.starts_with('/') {
                target_path.to_string()
            } else {
                format!("/{target_path}")
            };
            if clean_path == forwarded_path {
                return TryFilesResolution::ServeStatic(clean_path);
            }
            return TryFilesResolution::InternalRedirect {
                path: clean_path,
                query: target_query,
            };
        }

        let candidate_path = expanded
            .split_once('?')
            .map_or(expanded.as_str(), |(p, _)| p);
        let check_path = if is_dir_check && !candidate_path.ends_with('/') {
            format!("{candidate_path}/")
        } else {
            candidate_path.to_string()
        };
        let relative = if nginx {
            safe_static_relative_path(&check_path)
        } else {
            build_safe_relative_path(&check_path, index)
        };
        if let Ok(rel) = relative {
            let found = if nginx && is_dir_check {
                rel.as_os_str().is_empty() || dir.metadata(&rel).is_ok_and(|meta| meta.is_dir())
            } else {
                dir.metadata(&rel).is_ok_and(|meta| meta.is_file())
            };
            if found {
                return TryFilesResolution::ServeStatic(check_path);
            }
        }
    }
    TryFilesResolution::Status(StatusCode::NOT_FOUND)
}

/// Builds a validated relative [`PathBuf`] under the static root (rejecting traversal, reserved
/// Windows device names, NTFS ADS, backslashes, and NUL bytes).
pub fn build_safe_relative_path(forwarded_path: &str, index: &str) -> Result<PathBuf, Error> {
    let mut rel = safe_static_relative_path(forwarded_path)?;
    if forwarded_path.ends_with('/') || rel.as_os_str().is_empty() {
        validate_safe_fs_segment(index)?;
        rel.push(index);
    }
    Ok(rel)
}

fn safe_static_relative_path(forwarded_path: &str) -> Result<PathBuf, Error> {
    if !forwarded_path.starts_with('/')
        || forwarded_path.contains('\\')
        || forwarded_path.contains('\0')
    {
        return Err(Error::ConfigValidation("invalid static path".into()));
    }
    let mut rel = PathBuf::new();
    for seg in forwarded_path.split('/').filter(|s| !s.is_empty()) {
        validate_safe_fs_segment(seg)?;
        rel.push(seg);
    }
    Ok(rel)
}

fn guess_mime_type(ext: &str) -> Option<&'static str> {
    match ext {
        "html" | "htm" => Some("text/html; charset=utf-8"),
        "css" => Some("text/css; charset=utf-8"),
        "js" | "mjs" => Some("application/javascript; charset=utf-8"),
        "json" => Some("application/json; charset=utf-8"),
        "txt" => Some("text/plain; charset=utf-8"),
        "xml" => Some("application/xml; charset=utf-8"),
        "svg" => Some("image/svg+xml"),
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "webp" => Some("image/webp"),
        "avif" => Some("image/avif"),
        "wasm" => Some("application/wasm"),
        "pdf" => Some("application/pdf"),
        // Video, audio, streaming manifests, and caption formats.
        "mp4" | "m4v" => Some("video/mp4"),
        "m4s" => Some("video/iso.segment"),
        "m4a" => Some("audio/mp4"),
        "m3u8" => Some("application/vnd.apple.mpegurl"),
        "mpd" => Some("application/dash+xml"),
        "ts" => Some("video/mp2t"),
        "webm" => Some("video/webm"),
        "mkv" => Some("video/x-matroska"),
        "mov" => Some("video/quicktime"),
        "aac" => Some("audio/aac"),
        "mp3" => Some("audio/mpeg"),
        "ogg" | "oga" => Some("audio/ogg"),
        "opus" => Some("audio/opus"),
        "flac" => Some("audio/flac"),
        "vtt" => Some("text/vtt; charset=utf-8"),
        "srt" => Some("application/x-subrip; charset=utf-8"),
        _ => None,
    }
}

fn is_compressible_mime(mime: &str) -> bool {
    mime.starts_with("text/")
        || mime.starts_with("application/javascript")
        || mime.starts_with("application/json")
        || mime.starts_with("application/xml")
        || mime.starts_with("image/svg+xml")
        || mime.starts_with("application/wasm")
        || mime.starts_with("application/vnd.apple.mpegurl")
        || mime.starts_with("application/x-mpegurl")
        || mime.starts_with("application/dash+xml")
}

fn static_error_response(status: StatusCode, msg: &'static str) -> Response<GateBody> {
    let mut resp = Response::new(GateBody::full(Bytes::from_static(msg.as_bytes())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn static_preconditions_precede_validators_and_ranges_on_the_selected_representation() {
        let root = tempfile::tempdir().expect("root");
        let file = root.path().join("asset.txt");
        std::fs::write(&file, "0123456789").expect("identity file");
        let encoded = compress_bytes_pure_rust(b"0123456789", CompressionAlgo::Gzip).expect("gzip");
        std::fs::write(root.path().join("asset.txt.gz"), encoded).expect("gzip file");
        let timestamp = UNIX_EPOCH + Duration::new(784_111_777, 900_000_000);
        for path in [&file, &root.path().join("asset.txt.gz")] {
            std::fs::File::options()
                .write(true)
                .open(path)
                .expect("asset")
                .set_modified(timestamp)
                .expect("mtime");
        }
        let mount = StaticFileMount::open(&StaticMountSpec {
            root: root.path().to_owned(),
            index: "index.html".into(),
            precompressed: true,
            dynamic_compression: false,
            autoindex: AutoIndexFormat::Off,
            mime_types: BTreeMap::new(),
            default_type: None,
        })
        .expect("mount");
        let mut headers = HeaderMap::new();
        let identity = mount.serve("/asset.txt", &Method::GET, &headers).await;
        let etag = identity.headers()[ETAG].clone();
        assert_eq!(
            identity.headers()[LAST_MODIFIED],
            "Sun, 06 Nov 1994 08:49:37 GMT"
        );
        headers.insert(
            IF_UNMODIFIED_SINCE,
            HeaderValue::from_static("Sun, 06 Nov 1994 08:49:36 GMT"),
        );
        headers.insert(IF_NONE_MATCH, etag.clone());
        headers.insert(RANGE, HeaderValue::from_static("bytes=1-3"));
        for method in [Method::GET, Method::HEAD] {
            assert_eq!(
                mount.serve("/asset.txt", &method, &headers).await.status(),
                StatusCode::PRECONDITION_FAILED
            );
        }
        headers.append(IF_MATCH, HeaderValue::from_static("\"a,b\", W/\"weak\""));
        headers.append(IF_MATCH, etag.clone());
        assert_eq!(
            mount
                .serve("/asset.txt", &Method::GET, &headers)
                .await
                .status(),
            StatusCode::NOT_MODIFIED
        );
        headers.remove(IF_NONE_MATCH);
        headers.insert(IF_RANGE, etag.clone());
        assert_eq!(
            mount
                .serve("/asset.txt", &Method::GET, &headers)
                .await
                .status(),
            StatusCode::PARTIAL_CONTENT
        );
        assert_eq!(
            mount
                .serve("/asset.txt", &Method::HEAD, &headers)
                .await
                .status(),
            StatusCode::OK
        );
        headers.insert(
            IF_MATCH,
            HeaderValue::from_str(&format!("W/{}", etag.to_str().expect("ascii tag")))
                .expect("weak tag"),
        );
        assert_eq!(
            mount
                .serve("/asset.txt", &Method::GET, &headers)
                .await
                .status(),
            StatusCode::PRECONDITION_FAILED
        );
        headers.remove(IF_MATCH);
        headers.remove(RANGE);
        for date in [
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Thu, 31 Feb 1994 08:49:00 GMT",
        ] {
            headers.insert(IF_UNMODIFIED_SINCE, HeaderValue::from_static(date));
            assert_eq!(
                mount
                    .serve("/asset.txt", &Method::GET, &headers)
                    .await
                    .status(),
                StatusCode::OK
            );
        }
        headers.insert("accept-encoding", HeaderValue::from_static("gzip"));
        headers.insert(IF_MATCH, etag);
        assert_eq!(
            mount
                .serve("/asset.txt", &Method::GET, &headers)
                .await
                .status(),
            StatusCode::PRECONDITION_FAILED
        );
        headers.insert(IF_MATCH, HeaderValue::from_static("*"));
        let selected = mount.serve("/asset.txt", &Method::GET, &headers).await;
        assert_eq!(selected.status(), StatusCode::OK);
        assert_eq!(selected.headers()[CONTENT_ENCODING], "gzip");
        headers.insert(IF_MATCH, selected.headers()[ETAG].clone());
        assert_eq!(
            mount
                .serve("/asset.txt", &Method::HEAD, &headers)
                .await
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn bounded_file_stream_slices_exactly_and_reports_premature_eof() {
        use http_body_util::BodyExt as _;
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/server.rs");
        let bytes = std::fs::read(&file).expect("fixture");
        let open = || cap_std::fs::File::from_std(std::fs::File::open(&file).expect("open"));
        let count = STREAM_CHUNK_SIZE + 13;
        let mut body = stream_cap_file(open(), 7, count as u64);
        for part in bytes[7..7 + count].chunks(STREAM_CHUNK_SIZE) {
            let frame = body.frame().await.expect("chunk").expect("read");
            assert_eq!(frame.into_data().expect("data").as_ref(), part);
        }
        assert!(body.frame().await.is_none());
        assert!(
            stream_cap_file(open(), bytes.len() as u64 - 1, 2)
                .collect()
                .await
                .is_err()
        );
        let mut stalled = stream_cap_file(open(), 0, bytes.len() as u64);
        let _ = stalled.frame().await;
        drop(stalled);
    }

    #[test]
    fn multipart_coalesces_without_copying_whole_ranges() {
        let ranges = match parse_byte_ranges("bytes=10-12,0-1,2-4,9-11,11-11", 20) {
            MultiRangeResult::Multiple(ranges) => Some(ranges),
            _ => None,
        }
        .expect("multipart");
        assert_eq!(ranges, vec![(0, 4), (9, 12)]);
        assert!(matches!(
            parse_byte_ranges(
                &format!("bytes={}0-1", "0-1,".repeat(MAX_MULTIPART_RANGES)),
                20
            ),
            MultiRangeResult::Ignore
        ));
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/static_files.rs");
        let bytes = std::fs::read(&file).expect("fixture");
        let input = cap_std::fs::File::from_std(std::fs::File::open(&file).expect("open"));
        let got =
            build_multipart_range_body(input, &ranges, 20, "text/plain", "boundary").expect("read");
        let mut expected =
            b"--boundary\r\nContent-Type: text/plain\r\nContent-Range: bytes 0-4/20\r\n\r\n"
                .to_vec();
        expected.extend_from_slice(&bytes[..5]);
        expected.extend_from_slice(
            b"\r\n--boundary\r\nContent-Type: text/plain\r\nContent-Range: bytes 9-12/20\r\n\r\n",
        );
        expected.extend_from_slice(&bytes[9..13]);
        expected.extend_from_slice(b"\r\n--boundary--\r\n");
        assert_eq!(got, expected);
    }

    #[test]
    fn listing_escapes_names_and_omits_sizes_for_directories() {
        let items = vec![AutoIndexItem {
            name: "<&\"雪".into(),
            is_dir: true,
            size: 0,
            mtime: "then".into(),
        }];
        let html = render_autoindex_html("/", &items);
        assert!(html.contains("href=\"%3C%26%22%E9%9B%AA/\">&lt;&amp;&quot;雪/"));
        let json: serde_json::Value =
            serde_json::from_str(&render_autoindex_json(&items)).expect("json");
        assert_eq!(
            json,
            serde_json::json!([{"name":"<&\"雪","mtime":"then","type":"directory"}])
        );
    }

    #[test]
    fn dynamic_compression_rechecks_file_length_with_one_probe_byte() {
        let algo = CompressionAlgo::Zstd;
        let input = [b'a'; 1024];
        let mut grown = &input[..];
        assert!(compress_file_dynamic(&mut grown, 256, algo).is_err());
        assert_eq!(grown.len(), 1024 - 257);
        assert!(compress_file_dynamic(&input[..], 1025, algo).is_err());
        assert!(compress_file_dynamic(&input[..], u64::MAX, algo).is_err());
        let out = compress_file_dynamic(&input[..], 1024, algo).expect("file");
        assert_eq!(
            out,
            compress_bytes_pure_rust(&input, algo).expect("original representation")
        );
    }

    #[test]
    fn rejects_traversal_and_windows_reserved_segments_and_formats_http_date() {
        assert_eq!(
            format_http_date(784_111_777),
            "Sun, 06 Nov 1994 08:49:37 GMT"
        );
        assert_eq!(
            build_safe_relative_path("/", "index.html").expect("root"),
            PathBuf::from("index.html")
        );
        assert_eq!(
            build_safe_relative_path("/docs/", "index.html").expect("subdir"),
            PathBuf::from("docs").join("index.html")
        );
        for bad in [
            "/../secret.txt",
            "/CON",
            "/NUL.txt",
            "/file.txt:$DATA",
            "/a\\b.txt",
            "/trailing.",
        ] {
            assert!(
                build_safe_relative_path(bad, "index.html").is_err(),
                "expected {bad} to fail"
            );
        }
    }

    #[test]
    fn mp4_budgeted_bytes_holds_permit_until_final_slice_drops() {
        let sem = Arc::new(tokio::sync::Semaphore::new(4096));
        let permit = Arc::clone(&sem)
            .try_acquire_many_owned(1024)
            .expect("permit");
        let buf = Bytes::from_owner(BudgetedMp4Bytes {
            data: vec![0xAB; 1024],
            _permit: permit,
        });
        assert_eq!(sem.available_permits(), 3072);
        let slice = buf.slice(10..20);
        drop(buf);
        assert_eq!(
            sem.available_permits(),
            3072,
            "permit must stay held while a Bytes slice still references the backing buffer"
        );
        drop(slice);
        assert_eq!(
            sem.available_permits(),
            4096,
            "permit must be released once the final Bytes reference drops"
        );
        // Single-request ceiling fits inside 3x live memory budget without permanent 503.
        assert!(
            MAX_MP4_PSEUDO_STREAM_BYTES.saturating_mul(3) <= MAX_MP4_LIVE_RESPONSE_BYTES as u64
        );
    }
}
