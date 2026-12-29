//! Built-in structured HTTP access logging (`access_log`) across all routes (including
//! `FixedResponse`, `RedirectHttps`, `Redirect`, `Proxy`, `StaticFiles`, `FastCgi`, and early
//! rejections).
//!
//! Supports JSON, Nginx Combined, and custom format templates, conditional status/path filtering,
//! stdout / `tracing` / file sinks, and automatic size-based file rotation + explicit reopen.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::Error;

/// Output format for declarative access logs.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccessLogFormat {
    /// Structured JSON lines (default).
    #[default]
    Json,
    /// Classic Nginx / Apache Combined Log Format.
    Combined,
    /// Custom format template supporting `$remote_addr`, `$request_method`, `$request_uri`,
    /// `$uri`, `$status`, `$body_bytes_sent`, `$request_time`, `$host`, `$protocol`,
    /// `$http_user_agent`, `$http_referer`, `$route_id`, `$tls_protocol`, `$tls_kx`,
    /// `$tls_cipher`.
    Custom {
        /// Template string.
        template: String,
    },
}

/// Output destination for declarative access logs.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccessLogSink {
    /// Emit via the host's `tracing` subscriber at `INFO` level (target `gateaegis::access`).
    #[default]
    Tracing,
    /// Write directly to standard output.
    Stdout,
    /// Append to a file on disk with optional size-based rotation.
    File {
        /// Destination log file path.
        path: PathBuf,
        /// Optional maximum bytes before rotating (`None` disables automatic size rotation).
        #[serde(default)]
        max_bytes: Option<u64>,
        /// Maximum rotated backup files retained (e.g. `.1`, `.2`; default `5`).
        #[serde(default = "default_max_backups")]
        max_backups: usize,
    },
    /// Opt-in, best-effort FIFO. Full queues never block an HTTP worker.
    AsyncFile {
        /// One writer per absolute path. Use identical settings for shared paths.
        path: PathBuf,
        /// Byte threshold for size rotation.
        #[serde(default)]
        max_bytes: Option<u64>,
        /// Number of rotated backups to keep.
        #[serde(default = "default_max_backups")]
        max_backups: usize,
        /// Maximum outstanding records, including the current write.
        queue_records: usize,
        /// Maximum outstanding formatted bytes, including line terminators.
        queue_bytes: usize,
        /// Maximum time to wait for the final writer on close.
        drain_timeout_ms: u64,
        /// Explicit consent to the behavior when saturated.
        overflow: LogOverflow,
    },
}

/// Overflow policy for the optional background log writer.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LogOverflow {
    /// Reject and count the new record, never evict previously accepted data.
    DropNewest,
}

impl AccessLogSink {
    pub(crate) fn file_destination(&self) -> Option<(&Path, usize)> {
        match self {
            Self::File {
                path,
                max_bytes,
                max_backups,
            }
            | Self::AsyncFile {
                path,
                max_bytes,
                max_backups,
                ..
            } => Some((
                path,
                if max_bytes.unwrap_or(0) > 0 {
                    *max_backups
                } else {
                    0
                },
            )),
            _ => None,
        }
    }

    pub(crate) fn validate(&self, ctx: impl std::fmt::Display) -> Result<(), Error> {
        if let Self::File { path, .. } | Self::AsyncFile { path, .. } = self
            && path.as_os_str().is_empty()
        {
            return Err(Error::ConfigValidation(format!(
                "{ctx}.sink.path must not be empty"
            )));
        }
        if let Self::AsyncFile {
            queue_records,
            queue_bytes,
            drain_timeout_ms,
            ..
        } = self
            && (!(1..=65_536).contains(queue_records)
                || !(1..=64 * 1024 * 1024).contains(queue_bytes)
                || !(1..=60_000).contains(drain_timeout_ms))
        {
            return Err(Error::ConfigValidation(format!(
                "{ctx}.sink requires queue_records 1..=65536, queue_bytes 1..=67108864 and drain_timeout_ms 1..=60000"
            )));
        }
        Ok(())
    }
}

const fn default_max_backups() -> usize {
    5
}

/// Declarative HTTP access log configuration (`[server.access_log]` or per-route override).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AccessLogConfig {
    /// Enable or disable access logging (default `true` when section is specified).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Output format (`json`, `combined`, or `custom`).
    #[serde(default)]
    pub format: AccessLogFormat,
    /// Output sink (`tracing`, `stdout`, or `file`).
    #[serde(default)]
    pub sink: AccessLogSink,
    /// Conditional logging: only emit records whose HTTP status is `>= min_status` (optional).
    #[serde(default)]
    pub min_status: Option<u16>,
    /// Skip logging for exact normalized paths listed here (e.g. `["/healthz"]`).
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    /// Omit paths in every output format for deployments with secrets in path segments.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redact_path: bool,
}

const fn default_true() -> bool {
    true
}

impl Default for AccessLogConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            format: AccessLogFormat::Json,
            sink: AccessLogSink::Tracing,
            min_status: None,
            exclude_paths: Vec::new(),
            redact_path: false,
        }
    }
}

/// Single completed HTTP request access log record.
#[derive(Clone, Debug, Serialize)]
pub struct AccessLogRecord {
    /// UNIX epoch timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Effective client IP address.
    pub remote_addr: String,
    /// Listener identifier.
    pub listener: String,
    /// Matched route identifier (if any).
    pub route_id: Option<String>,
    /// HTTP `Host` / `:authority`.
    pub host: String,
    /// HTTP method (`GET`, `POST`, ...).
    pub method: String,
    /// Normalized path without query string.
    #[serde(serialize_with = "serialize_path")]
    pub uri: String,
    /// Original request path (queries, fragments and authority are omitted at output).
    #[serde(serialize_with = "serialize_path")]
    pub request_uri: String,
    /// HTTP protocol label (`HTTP/1.1`, `HTTP/2.0`, `HTTP/3.0`).
    pub protocol: String,
    /// Final HTTP response status code.
    pub status: u16,
    /// Total response body bytes streamed to the client.
    pub body_bytes_sent: u64,
    /// Total request duration in milliseconds (from request start through body completion).
    pub duration_ms: f64,
    /// Request `User-Agent` header (sanitized).
    pub user_agent: String,
    /// Request `Referer` presence (the value is masked at output).
    #[serde(serialize_with = "serialize_referer")]
    pub referer: String,
    /// Negotiated TLS protocol version (`"TLSv1.3"`, `"TLSv1.2"`, or `""`).
    pub tls_protocol: String,
    /// Negotiated TLS key exchange group (e.g. `"X25519MLKEM768"` or `""`).
    pub tls_kx: String,
    /// Negotiated TLS cipher suite (or `""`).
    pub tls_cipher: String,
    /// Computed JA4 TLS `ClientHello` fingerprint (omitted in JSON when empty).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tls_ja4: String,
    /// Verified mTLS peer SPIFFE X.509-SVID URI SAN (omitted in JSON when empty).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub spiffe_id: String,
    /// Active W3C `TraceContext` trace ID (omitted in JSON when empty).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub trace_id: String,
}

/// Runtime access logger handle supporting thread-safe writes, filtering, and size rotation.
#[derive(Debug)]
pub struct AccessLogger {
    config: AccessLogConfig,
    file_writer: Option<SyncFile>,
    background: Option<AsyncFile>,
}

#[derive(Debug)]
struct RotatingFileWriter {
    path: PathBuf,
    max_bytes: Option<u64>,
    max_backups: usize,
    written: u64,
    needs_reopen: bool,
    file: File,
    kind: FileLogKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FileLogKind {
    Access,
    Security,
}

fn open_log_file(path: &Path, kind: FileLogKind, truncate: bool) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true);
    if kind == FileLogKind::Security {
        if truncate {
            options.write(true);
            let file = crate::security_log::open_protected_file(path, options)?;
            file.set_len(0)?;
            return Ok(file);
        }
        options.append(true);
        return crate::security_log::open_protected_file(path, options);
    }
    if truncate {
        options.write(true).truncate(true);
    } else {
        options.append(true);
    }
    options.open(path)
}

impl RotatingFileWriter {
    fn open(
        path: &Path,
        max_bytes: Option<u64>,
        max_backups: usize,
        kind: FileLogKind,
    ) -> Result<Self, Error> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|source| Error::Io {
                context: format!("creating access_log parent dir '{}'", parent.display()),
                source,
            })?;
        }
        let file = open_log_file(path, kind, false).map_err(|source| Error::Io {
            context: format!("opening {kind:?} log file"),
            source,
        })?;
        let written = file.metadata().map_or(0, |m| m.len());
        Ok(Self {
            path: path.to_path_buf(),
            max_bytes,
            max_backups,
            written,
            needs_reopen: false,
            file,
            kind,
        })
    }

    fn identity(&self) -> Result<PathBuf, Error> {
        std::fs::canonicalize(&self.path).map_err(|source| Error::Io {
            context: format!("resolving access log '{}'", self.path.display()),
            source,
        })
    }

    fn write_line(&mut self, line: &str) -> std::io::Result<()> {
        if self.needs_reopen {
            self.reopen();
        }
        let bytes_len = line.len() as u64 + 1;
        if let Some(limit) = self.max_bytes
            && !self.needs_reopen
            && limit > 0
            && self.written.saturating_add(bytes_len) > limit
        {
            self.rotate();
        }
        let mut bytes = line.as_bytes().to_vec();
        bytes.push(b'\n');
        self.file.write_all(&bytes)?;
        self.written = self.written.saturating_add(bytes_len);
        Ok(())
    }

    fn rotate(&mut self) {
        if self.file.flush().is_err() {
            return;
        }
        if self.max_backups == 0 {
            // Truncate only when explicitly configured to retain no backups.
            if let Ok(file) = open_log_file(&self.path, self.kind, true) {
                self.file = file;
                self.written = 0;
            }
            return;
        }
        // Detect obstructed paths before moving any generation. Individual
        // renames are still subject to concurrent filesystem changes.
        if !self.path.is_file()
            || (1..=self.max_backups).any(|idx| {
                match std::fs::symlink_metadata(rotated_path(&self.path, idx)) {
                    Ok(meta) => !meta.is_file() && !meta.is_symlink(),
                    Err(err) => err.kind() != std::io::ErrorKind::NotFound,
                }
            })
        {
            return;
        }
        for idx in (1..self.max_backups).rev() {
            let src = rotated_path(&self.path, idx);
            let dst = rotated_path(&self.path, idx + 1);
            if let Err(err) = std::fs::rename(src, dst)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                return;
            }
        }
        // A failed rename must never be followed by truncating the active file.
        if std::fs::rename(&self.path, rotated_path(&self.path, 1)).is_ok() {
            self.needs_reopen = true;
            self.reopen();
        }
    }

    fn reopen(&mut self) {
        let _ = self.file.flush();
        if let Ok(new_file) = open_log_file(&self.path, self.kind, false) {
            self.needs_reopen = false;
            self.written = new_file.metadata().map_or(0, |m| m.len());
            self.file = new_file;
        } else {
            self.needs_reopen = true;
        }
    }
}

fn rotated_path(base: &Path, index: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}

// Registry holds no strong references. A draining writer still owns its path.
// Never wait for disk IO with a producer's queue lock held.
#[derive(Default)]
struct LogFiles {
    workers: Vec<Weak<LogWorker>>,
    sync: std::collections::HashMap<(PathBuf, usize), usize>,
}

static LOG_FILES: std::sync::LazyLock<Mutex<LogFiles>> = std::sync::LazyLock::new(Mutex::default);

fn log_files() -> std::sync::MutexGuard<'static, LogFiles> {
    LOG_FILES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Debug)]
struct SyncFile {
    key: (PathBuf, usize),
    writer: Mutex<RotatingFileWriter>,
    failures: std::sync::atomic::AtomicU64,
}

impl SyncFile {
    fn open(path: &Path, max_bytes: Option<u64>, max_backups: usize) -> Result<Self, Error> {
        let file = RotatingFileWriter::open(path, max_bytes, max_backups, FileLogKind::Access)?;
        let key = (
            file.identity()?,
            if max_bytes.unwrap_or(0) > 0 {
                max_backups
            } else {
                0
            },
        );
        let mut registry = log_files();
        if registry
            .workers
            .iter()
            .filter_map(Weak::upgrade)
            .any(|w| w.overlaps(&key.0, key.1) && !w.lock().done)
        {
            return Err(Error::ConfigValidation(format!(
                "access log '{}' already uses async_file",
                path.display()
            )));
        }
        *registry.sync.entry(key.clone()).or_default() += 1;
        Ok(Self {
            key,
            writer: Mutex::new(file),
            failures: std::sync::atomic::AtomicU64::new(0),
        })
    }
}

impl Drop for SyncFile {
    fn drop(&mut self) {
        let mut registry = log_files();
        if let Some(count) = registry.sync.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                registry.sync.remove(&self.key);
            }
        }
    }
}

const MAX_LOG_WORKERS: usize = 32;

#[derive(Debug)]
pub(crate) struct AsyncFile(Arc<LogWorker>);

#[derive(Debug)]
struct LogWorker {
    kind: FileLogKind,
    sink: AccessLogSink,
    path: PathBuf,
    backups: usize,
    records: usize,
    bytes: usize,
    drain: Duration,
    queue: Mutex<LogQueue>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct LogQueue {
    // None orders an external reopen after prior lines. Adjacent commands
    // coalesce, so at most records + 1 control entries can accumulate.
    pending: VecDeque<Option<Box<str>>>,
    records: usize,
    bytes: usize,
    rejected: u64,
    write_failures: u64,
    clients: usize,
    closing: bool,
    done: bool,
}

impl AsyncFile {
    pub(crate) fn open(sink: &AccessLogSink, kind: FileLogKind) -> Result<Self, Error> {
        let AccessLogSink::AsyncFile {
            path,
            max_bytes,
            max_backups,
            queue_records,
            queue_bytes,
            drain_timeout_ms,
            ..
        } = sink
        else {
            return Err(Error::ConfigValidation("expected async_file sink".into()));
        };
        // Open outside the registry lock. Resolve parent aliases as well as the
        // final component before checking for other writers across generations.
        if path.is_symlink() {
            return Err(Error::ConfigValidation(
                "async_file requires a direct file path".into(),
            ));
        }
        let file = RotatingFileWriter::open(path, *max_bytes, *max_backups, kind)?;
        let path = file.identity()?;
        let mut registry = log_files();
        let backups = if max_bytes.unwrap_or(0) > 0 {
            *max_backups
        } else {
            0
        };
        if registry.sync.keys().any(|(other, count)| {
            *other == path || is_backup(&path, other, *count) || is_backup(other, &path, backups)
        }) {
            return Err(Error::ConfigValidation(format!(
                "access log '{}' already uses synchronous file output",
                path.display()
            )));
        }
        registry
            .workers
            .retain(|entry| entry.upgrade().is_some_and(|worker| !worker.lock().done));
        for worker in registry.workers.iter().filter_map(Weak::upgrade) {
            if worker.overlaps(&path, backups) {
                let mut state = worker.lock();
                if state.done {
                    continue;
                }
                if kind == FileLogKind::Security
                    || worker.path != path
                    || worker.kind != kind
                    || state.clients == 0
                    || &worker.sink != sink
                {
                    return Err(Error::ConfigValidation(format!(
                        "access log '{}' conflicts with an active or draining async writer or its backups",
                        path.display()
                    )));
                }
                state.clients += 1;
                drop(state);
                return Ok(Self(worker));
            }
        }
        if registry.workers.len() >= MAX_LOG_WORKERS {
            return Err(Error::ConfigValidation(format!(
                "at most {MAX_LOG_WORKERS} async access log files may be active"
            )));
        }
        let worker = Arc::new(LogWorker {
            kind,
            sink: sink.clone(),
            path,
            backups,
            records: *queue_records,
            bytes: *queue_bytes,
            drain: Duration::from_millis(*drain_timeout_ms),
            queue: Mutex::new(LogQueue {
                clients: 1,
                ..LogQueue::default()
            }),
            changed: Condvar::new(),
        });
        let task = Arc::clone(&worker);
        std::thread::Builder::new()
            .name(format!("{kind:?}-log"))
            .spawn(move || task.run(file))
            .map_err(|source| Error::Io {
                context: "starting access log worker".into(),
                source,
            })?;
        registry.workers.push(Arc::downgrade(&worker));
        Ok(Self(worker))
    }

    pub(crate) fn enqueue_json(&self, record: &impl Serialize) {
        let mut out = LimitedLine {
            data: Vec::with_capacity(self.0.bytes.min(256)),
            limit: self.0.bytes - 1,
        };
        match serde_json::to_writer(&mut out, record)
            .ok()
            .and_then(|()| String::from_utf8(out.data).ok())
        {
            Some(line) => self.0.enqueue(Some(line.into_boxed_str())),
            None => self.0.reject(self.0.lock()),
        }
    }

    pub(crate) fn loss_counts(&self) -> (u64, u64) {
        let state = self.0.lock();
        (state.rejected, state.write_failures)
    }

    pub(crate) async fn drain_exclusive(&self) {
        debug_assert_eq!(self.0.kind, FileLogKind::Security);
        let worker = Arc::clone(&self.0);
        {
            let mut state = worker.lock();
            state.closing = true;
            worker.changed.notify_all();
        }
        let started = std::time::Instant::now();
        let timeout = worker.drain;
        let wait = tokio::task::spawn_blocking(move || worker.wait_for_drain(started));
        let _ = tokio::time::timeout(timeout, wait).await;
    }
}

// Check both directions without looping through every possible backup.
pub(crate) fn is_backup(candidate: &Path, base: &Path, count: usize) -> bool {
    count > 0
        && candidate
            .extension()
            .and_then(|s| s.to_str())
            .and_then(|s| s.parse::<usize>().ok())
            .is_some_and(|n| n >= 1 && n <= count && rotated_path(base, n) == candidate)
}

impl LogWorker {
    fn overlaps(&self, path: &Path, backups: usize) -> bool {
        self.path == path
            || is_backup(path, &self.path, self.backups)
            || is_backup(&self.path, path, backups)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LogQueue> {
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn reject(&self, mut state: std::sync::MutexGuard<'_, LogQueue>) {
        state.rejected = state.rejected.saturating_add(1);
        let rejected = state.rejected;
        drop(state);
        if rejected.is_power_of_two() {
            tracing::warn!(log = ?self.kind, rejected, "async log queue full or record too large");
        }
    }

    fn enqueue(&self, line: Option<Box<str>>) {
        let mut state = self.lock();
        if state.closing {
            if line.is_some() {
                self.reject(state);
            }
            return;
        }
        if let Some(value) = &line {
            let bytes = value.len() + 1;
            if state.records >= self.records || bytes > self.bytes - state.bytes {
                self.reject(state);
                return;
            }
            state.records += 1;
            state.bytes += bytes;
        } else if matches!(state.pending.back(), Some(None)) {
            return;
        }
        state.pending.push_back(line);
        self.changed.notify_one();
    }

    fn run(&self, mut file: RotatingFileWriter) {
        let mut state = self.lock();
        loop {
            if let Some(line) = state.pending.pop_front() {
                drop(state);
                if let Some(value) = line {
                    let bytes = value.len() + 1;
                    let result = file.write_line(&value);
                    drop(value);
                    state = self.lock();
                    state.records -= 1;
                    state.bytes -= bytes;
                    if let Err(err) = result {
                        state.write_failures = state.write_failures.saturating_add(1);
                        let failures = state.write_failures;
                        drop(state);
                        if failures.is_power_of_two() {
                            report_write_failure(self.kind, &err, failures);
                        }
                        state = self.lock();
                    }
                } else {
                    file.reopen();
                    state = self.lock();
                }
            } else if state.clients == 0 || state.closing {
                drop(state);
                drop(file);
                self.lock().done = true;
                self.changed.notify_all();
                return;
            } else {
                state = self
                    .changed
                    .wait(state)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }
    }
}

impl Drop for AsyncFile {
    fn drop(&mut self) {
        let worker = &self.0;
        let mut state = worker.lock();
        state.clients -= 1;
        if state.clients == 0 && !state.closing {
            worker.changed.notify_one();
            drop(state);
            // Last Arc can be released by a response observer on a Tokio thread.
            // Keep graceful runtime shutdown aware of the drain without blocking it here.
            let started = std::time::Instant::now();
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let task = Arc::clone(worker);
                runtime.spawn_blocking(move || task.wait_for_drain(started));
            } else {
                worker.wait_for_drain(started);
            }
        }
    }
}

impl LogWorker {
    fn wait_for_drain(&self, started: std::time::Instant) {
        let (state, _) = self
            .changed
            .wait_timeout_while(
                self.lock(),
                self.drain.saturating_sub(started.elapsed()),
                |s| !s.done,
            )
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.done {
            let outstanding = state.records;
            drop(state);
            tracing::warn!(log = ?self.kind, outstanding, "log drain deadline reached; worker continues in background");
        }
    }
}

impl AccessLogger {
    /// Initializes an [`AccessLogger`] from validated configuration (opening the file sink if
    /// configured).
    pub fn from_config(config: AccessLogConfig) -> Result<Self, Error> {
        let mut background = None;
        let file_writer = if config.enabled {
            config.sink.validate("access_log")?;
            match &config.sink {
                AccessLogSink::File {
                    path,
                    max_bytes,
                    max_backups,
                } => Some(SyncFile::open(path, *max_bytes, *max_backups)?),
                AccessLogSink::AsyncFile { .. } => {
                    background = Some(AsyncFile::open(&config.sink, FileLogKind::Access)?);
                    None
                }
                AccessLogSink::Tracing | AccessLogSink::Stdout => None,
            }
        } else {
            None
        };
        Ok(Self {
            config,
            file_writer,
            background,
        })
    }

    /// Returns `true` if this logger is enabled.
    pub const fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Reopens the underlying log file (e.g., for external log rotation / `USR1`).
    pub fn reopen(&self) {
        if let Some(writer) = &self.background {
            writer.0.enqueue(None);
        }
        if let Some(mtx) = &self.file_writer
            && let Ok(mut w) = mtx.writer.lock()
        {
            w.reopen();
        }
    }

    /// Count of overflow rejections for this file, shared across loggers.
    pub fn rejected_records(&self) -> u64 {
        self.background
            .as_ref()
            .map_or(0, |writer| writer.0.lock().rejected)
    }

    /// Formats and emits a single access log record if it passes conditional filters.
    pub fn log(&self, record: &AccessLogRecord) {
        if self.accepts(record.status, &record.uri) {
            self.log_accepted(record);
        }
    }

    pub(crate) fn accepts(&self, status: u16, uri: &str) -> bool {
        self.config.enabled
            && self.config.min_status.is_none_or(|min| status >= min)
            && !self.config.exclude_paths.iter().any(|p| p == uri)
    }

    // The immutable config was checked before attaching a body observer.
    pub(crate) fn log_accepted(&self, record: &AccessLogRecord) {
        let masked;
        let record = if self.config.redact_path {
            masked = AccessLogRecord {
                uri: "-".into(),
                request_uri: "-".into(),
                ..record.clone()
            };
            &masked
        } else {
            record
        };
        match &self.config.sink {
            AccessLogSink::Tracing => {
                // Let the tracing callsite decide whether this record needs formatting.
                tracing::info!(target: "gateaegis::access", "{}", format_record(&self.config.format, record));
            }
            AccessLogSink::Stdout => {
                let line = format_record(&self.config.format, record);
                let mut stdout = std::io::stdout().lock();
                let _ = writeln!(stdout, "{line}");
            }
            AccessLogSink::AsyncFile { .. } => {
                if let Some(writer) = &self.background {
                    let worker = &writer.0;
                    if let Some(line) =
                        format_bounded(&self.config.format, record, worker.bytes - 1)
                    {
                        worker.enqueue(Some(line));
                    } else {
                        worker.reject(worker.lock());
                    }
                }
            }
            AccessLogSink::File { .. } => {
                let line = format_record(&self.config.format, record);
                if let Some(mtx) = &self.file_writer
                    && let Ok(mut writer) = mtx.writer.lock()
                    && let Err(err) = writer.write_line(&line)
                {
                    let failures = mtx
                        .failures
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                        + 1;
                    if failures.is_power_of_two() {
                        report_write_failure(FileLogKind::Access, &err, failures);
                    }
                }
            }
        }
    }
}

fn report_write_failure(log: FileLogKind, error: &std::io::Error, failures: u64) {
    tracing::error!(?log, kind = ?error.kind(), failures, "log record write failed");
}

pub(crate) fn log_path(raw: &str) -> &str {
    if raw.starts_with("/.well-known/acme-challenge/") {
        "/.well-known/acme-challenge/[redacted]"
    } else if (raw.starts_with('/') && !raw.starts_with("//")) || matches!(raw, "*" | "-" | "") {
        raw.split(['?', '#']).next().unwrap_or("")
    } else {
        "-"
    }
}

pub(crate) fn log_referer(raw: &str) -> &'static str {
    if raw.is_empty() { "" } else { "[redacted]" }
}

fn serialize_path<S: serde::Serializer>(path: &str, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(log_path(path))
}

fn serialize_referer<S: serde::Serializer>(
    referer: &str,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(log_referer(referer))
}

/// Sanitizes untrusted header strings before embedding into plain-text access log lines so
/// CRLF / control-character log injection is impossible.
pub fn sanitize_log_field(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(256));
    let _ = push_safe_field(&mut out, raw);
    out
}

fn push_safe_field(out: &mut impl std::fmt::Write, raw: &str) -> std::fmt::Result {
    for ch in raw.chars().take(256) {
        if ch.is_control() || ch == '"' {
            out.write_char(' ')?;
        } else {
            out.write_char(ch)?;
        }
    }
    Ok(())
}

// Keep one producer's temporary formatting bounded even for repeated
// template variables or heavily escaped JSON. The queue is charged separately.
struct LimitedLine {
    data: Vec<u8>,
    limit: usize,
}

impl LimitedLine {
    fn append(&mut self, bytes: &[u8]) -> std::fmt::Result {
        if bytes.len() > self.limit - self.data.len() {
            return Err(std::fmt::Error);
        }
        let next = self.data.len() + bytes.len();
        if next > self.data.capacity() {
            let capacity = next.max(self.data.capacity() * 2).min(self.limit);
            self.data.reserve_exact(capacity - self.data.len());
        }
        self.data.extend_from_slice(bytes);
        Ok(())
    }
}

impl std::fmt::Write for LimitedLine {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.append(s.as_bytes())
    }
}

impl std::io::Write for LimitedLine {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.append(bytes)
            .map_err(|_| std::io::ErrorKind::WriteZero)?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn format_bounded(format: &AccessLogFormat, r: &AccessLogRecord, limit: usize) -> Option<Box<str>> {
    let mut out = LimitedLine {
        data: Vec::with_capacity(limit.min(128)),
        limit,
    };
    match format {
        AccessLogFormat::Json => serde_json::to_writer(&mut out, r).ok()?,
        AccessLogFormat::Combined => write_combined(&mut out, r).ok()?,
        AccessLogFormat::Custom { template } => write_template(&mut out, template, r).ok()?,
    }
    String::from_utf8(out.data).ok().map(String::into_boxed_str)
}

fn format_record(format: &AccessLogFormat, r: &AccessLogRecord) -> String {
    match format {
        AccessLogFormat::Json => serde_json::to_string(r).unwrap_or_else(|_| "{}".to_string()),
        AccessLogFormat::Combined => {
            let mut out = String::with_capacity(128);
            let _ = write_combined(&mut out, r);
            out
        }
        AccessLogFormat::Custom { template } => expand_log_template(template, r),
    }
}

fn write_combined(out: &mut impl std::fmt::Write, r: &AccessLogRecord) -> std::fmt::Result {
    let referer = if r.referer.is_empty() {
        "-"
    } else {
        log_referer(&r.referer)
    };
    let ua = if r.user_agent.is_empty() {
        "-"
    } else {
        r.user_agent.as_str()
    };
    write!(
        out,
        "{} - - [{}] \"{} ",
        r.remote_addr, r.timestamp_ms, r.method
    )?;
    push_safe_field(out, log_path(&r.request_uri))?;
    write!(
        out,
        " {}\" {} {} \"",
        r.protocol, r.status, r.body_bytes_sent
    )?;
    push_safe_field(out, referer)?;
    out.write_str("\" \"")?;
    push_safe_field(out, ua)?;
    out.write_char('"')?;
    Ok(())
}

fn expand_log_template(template: &str, r: &AccessLogRecord) -> String {
    let mut out = String::with_capacity(template.len() + 64);
    let _ = write_template(&mut out, template, r);
    out
}

fn write_template(
    out: &mut impl std::fmt::Write,
    template: &str,
    r: &AccessLogRecord,
) -> std::fmt::Result {
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            let var = &template[start..end];
            match var {
                "remote_addr" => out.write_str(&r.remote_addr)?,
                "request_method" => out.write_str(&r.method)?,
                "request_uri" => push_safe_field(out, log_path(&r.request_uri))?,
                "uri" => push_safe_field(out, log_path(&r.uri))?,
                "status" => {
                    write!(out, "{}", r.status)?;
                }
                "body_bytes_sent" => {
                    write!(out, "{}", r.body_bytes_sent)?;
                }
                "request_time" => {
                    write!(out, "{:.3}", r.duration_ms / 1000.0)?;
                }
                "host" => push_safe_field(out, &r.host)?,
                "protocol" | "server_protocol" => out.write_str(&r.protocol)?,
                "http_user_agent" => push_safe_field(out, &r.user_agent)?,
                "http_referer" => out.write_str(log_referer(&r.referer))?,
                "route_id" => out.write_str(r.route_id.as_deref().unwrap_or("-"))?,
                "tls_protocol" | "ssl_protocol" => out.write_str(&r.tls_protocol)?,
                "tls_kx" => out.write_str(&r.tls_kx)?,
                "tls_cipher" | "ssl_cipher" => out.write_str(&r.tls_cipher)?,
                "tls_ja4" | "ja4" => out.write_str(&r.tls_ja4)?,
                "tls_client_spiffe_id" | "spiffe_id" => out.write_str(&r.spiffe_id)?,
                "trace_id" => out.write_str(&r.trace_id)?,
                _ => out.write_str(&template[i..end])?,
            }
            i = end;
            continue;
        }
        if let Some(ch) = template[i..].chars().next() {
            out.write_char(ch)?;
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn sample_record(status: u16, uri: &str) -> AccessLogRecord {
        AccessLogRecord {
            timestamp_ms: 1_766_700_000_000,
            remote_addr: "203.0.113.10".to_string(),
            listener: "https".to_string(),
            route_id: Some("api".to_string()),
            host: "example.com".to_string(),
            method: "GET".to_string(),
            uri: uri.to_string(),
            request_uri: format!("{uri}?q=1"),
            protocol: "HTTP/2.0".to_string(),
            status,
            body_bytes_sent: 1234,
            duration_ms: 2.5,
            user_agent: "curl/8.0".to_string(),
            referer: String::new(),
            tls_protocol: "TLSv1.3".to_string(),
            tls_kx: "X25519MLKEM768".to_string(),
            tls_cipher: "TLS13_AES_256_GCM_SHA384".to_string(),
            tls_ja4: String::new(),
            spiffe_id: String::new(),
            trace_id: String::new(),
        }
    }

    #[test]
    fn async_file_bounds_queue_with_stalled_writer_and_deadline() {
        let worker = Arc::new(LogWorker {
            kind: FileLogKind::Access,
            sink: AccessLogSink::Stdout,
            path: "slow.log".into(),
            backups: 0,
            records: 2,
            bytes: 6,
            drain: Duration::from_millis(10),
            queue: Mutex::new(LogQueue {
                clients: 1,
                ..LogQueue::default()
            }),
            changed: Condvar::new(),
        });
        let handle = AsyncFile(Arc::clone(&worker));
        worker.enqueue(Some("123456".into())); // 7 with terminator
        worker.enqueue(Some("123".into()));
        worker.enqueue(Some("ab".into())); // 4 + 3 > 6
        worker.enqueue(None);
        worker.enqueue(None);
        worker.enqueue(Some("".into()));
        worker.enqueue(Some("".into())); // record cap with a byte remaining
        {
            let mut state = worker.lock();
            assert_eq!((state.records, state.bytes, state.rejected), (2, 5, 3));
            assert_eq!(state.pending.len(), 3);
            let active = state.pending.pop_front().expect("active");
            assert_eq!(active.as_deref(), Some("123"));
        }
        worker.enqueue(Some("".into())); // in-flight still charged
        let start = std::time::Instant::now();
        drop(handle);
        assert!(start.elapsed() < Duration::from_secs(2));
        let state = worker.lock();
        assert_eq!((state.clients, state.rejected), (0, 4));
        assert!(!state.done);
    }

    #[test]
    fn async_writer_counts_disk_failure_and_releases_queue_capacity() {
        let file = tempfile::NamedTempFile::new().expect("log file");
        let mut writer =
            RotatingFileWriter::open(file.path(), None, 0, FileLogKind::Security).expect("writer");
        writer.file = File::open(file.path()).expect("read-only file");
        let worker = LogWorker {
            kind: FileLogKind::Security,
            sink: AccessLogSink::Stdout,
            path: file.path().into(),
            backups: 0,
            records: 1,
            bytes: 64,
            drain: Duration::from_millis(10),
            queue: Mutex::new(LogQueue::default()),
            changed: Condvar::new(),
        };
        worker.enqueue(Some("row".into()));
        worker.run(writer);
        let state = worker.lock();
        assert_eq!(state.write_failures, 1);
        assert_eq!((state.records, state.bytes), (0, 0));
    }

    #[test]
    fn async_file_requires_policy_and_shares_rotation_across_generations() {
        let dir = std::env::temp_dir().join(format!(
            "ga-log-{}-{}",
            std::process::id(),
            crate::telemetry::now_unix_nanos()
        ));
        let path = dir.join("events");
        let source = r"type='async_file'
path='test'
queue_records=4
queue_bytes=128
drain_timeout_ms=5000
";
        assert!(toml::from_str::<AccessLogSink>(source).is_err());
        let mut sink = toml::from_str::<AccessLogSink>(&format!("{source}overflow='drop_newest'"))
            .expect("config");
        if let AccessLogSink::AsyncFile {
            path: p,
            max_bytes,
            queue_bytes,
            ..
        } = &mut sink
        {
            *p = path.clone();
            *max_bytes = Some(4);
            *queue_bytes = 0;
        }
        assert!(sink.validate("test").is_err());
        if let AccessLogSink::AsyncFile { queue_bytes, .. } = &mut sink {
            *queue_bytes = 128;
        }
        let mut cfg = AccessLogConfig {
            enabled: true,
            sink,
            format: AccessLogFormat::Custom {
                template: "$uri".into(),
            },
            ..AccessLogConfig::default()
        };
        let old = AccessLogger::from_config(cfg.clone()).expect("open");
        let next = AccessLogger::from_config(cfg.clone()).expect("shared");
        assert!(SyncFile::open(&path, None, 0).is_err());
        assert!(SyncFile::open(&rotated_path(&path, 1), None, 0).is_err());
        let mut collision = cfg.clone();
        if let AccessLogSink::AsyncFile { path: p, .. } = &mut collision.sink {
            *p = rotated_path(&path, 1);
        }
        assert!(AccessLogger::from_config(collision).is_err());
        #[cfg(unix)]
        {
            let alias = dir.join("link");
            std::os::unix::fs::symlink(&path, &alias).expect("link");
            assert!(SyncFile::open(&alias, None, 0).is_err());
        }
        let matching = cfg.clone();
        if let AccessLogSink::AsyncFile { queue_bytes, .. } = &mut cfg.sink {
            *queue_bytes = 129;
        }
        assert!(AccessLogger::from_config(cfg).is_err());
        old.log(&sample_record(200, "/a"));
        next.reopen();
        old.log(&sample_record(200, &format!("/{}", "x".repeat(129))));
        assert_eq!(next.rejected_records(), 1);
        drop(old);
        next.log(&sample_record(200, "/b"));
        drop(next);
        assert_eq!(
            std::fs::read_to_string(rotated_path(&path, 1)).expect("old"),
            "/a\n"
        );
        assert_eq!(std::fs::read_to_string(&path).expect("new"), "/b\n");
        let sync = SyncFile::open(&path, None, 0).expect("sync");
        assert!(AccessLogger::from_config(matching).is_err());
        drop(sync);
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn formats_json_combined_custom_and_rotates_file_sink() {
        let dir = std::env::temp_dir().join(format!(
            "gateaegis-acclog-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let log_path = dir.join("access.log");

        let logger = AccessLogger::from_config(AccessLogConfig {
            enabled: true,
            format: AccessLogFormat::Custom {
                template: "$remote_addr $request_method $uri $status $body_bytes_sent $tls_kx"
                    .to_string(),
            },
            sink: AccessLogSink::File {
                path: log_path.clone(),
                max_bytes: Some(80),
                max_backups: 2,
            },
            min_status: Some(200),
            exclude_paths: vec!["/healthz".to_string()],
            redact_path: false,
        })
        .expect("logger");

        // Excluded path is skipped.
        logger.log(&sample_record(200, "/healthz"));
        // Two records exceed 80 bytes and trigger rotation into access.log.1.
        logger.log(&sample_record(200, "/v1/items"));
        logger.log(&sample_record(404, "/v1/missing"));

        let active = std::fs::read_to_string(&log_path).expect("active");
        let rotated = std::fs::read_to_string(rotated_path(&log_path, 1)).expect("rotated");
        assert!(rotated.contains("203.0.113.10 GET /v1/items 200 1234 X25519MLKEM768"));
        assert!(active.contains("203.0.113.10 GET /v1/missing 404 1234 X25519MLKEM768"));
        assert!(!active.contains("/healthz"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotate_rename_failure_preserves_existing_lines_and_recovers() {
        let dir = std::env::temp_dir().join(format!(
            "gateaegis-rotation-{}-{}",
            std::process::id(),
            crate::telemetry::now_unix_nanos()
        ));
        let path = dir.join("access.log");
        let mut sink =
            RotatingFileWriter::open(&path, Some(5), 3, FileLogKind::Access).expect("file");
        let backup = rotated_path(&path, 1);
        std::fs::create_dir(&backup).expect("block rename");
        let older = rotated_path(&path, 2);
        std::fs::write(&older, "older").expect("older");
        sink.write_line("one").expect("write");
        sink.write_line("two").expect("write");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "one\ntwo\n");
        assert_eq!(std::fs::read_to_string(&older).expect("not moved"), "older");
        std::fs::remove_dir(&backup).expect("unblock");
        sink.write_line("end").expect("write");
        assert_eq!(
            std::fs::read_to_string(&backup).expect("backup"),
            "one\ntwo\n"
        );
        assert_eq!(std::fs::read_to_string(&path).expect("active"), "end\n");
        drop(sink);
        let mut no_backup =
            RotatingFileWriter::open(&path, Some(5), 0, FileLogKind::Access).expect("file");
        no_backup.write_line("new").expect("write");
        drop(no_backup);
        assert_eq!(std::fs::read_to_string(&path).expect("active"), "new\n");
        std::fs::remove_dir_all(&dir).expect("clean");
    }

    #[test]
    fn async_format_exact_size_and_overshoot() {
        let mut r = sample_record(200, "/日");
        r.user_agent = "界\r\n\"".repeat(256);
        for format in [
            AccessLogFormat::Json,
            AccessLogFormat::Combined,
            AccessLogFormat::Custom {
                template: "$uri $http_user_agent ".repeat(4),
            },
        ] {
            let line = format_record(&format, &r);
            assert_eq!(
                format_bounded(&format, &r, line.len()).as_deref(),
                Some(line.as_str())
            );
            assert!(format_bounded(&format, &r, line.len() - 1).is_none());
            assert!(format_bounded(&format, &r, 0).is_none());
        }
    }

    #[test]
    fn formatting_preserves_unknown_tokens_unicode_and_sanitization() {
        let mut r = sample_record(200, "/日");
        r.user_agent = "a\r\n\"".into();
        assert_eq!(
            format_record(&AccessLogFormat::Combined, &r),
            "203.0.113.10 - - [1766700000000] \"GET /日 HTTP/2.0\" 200 1234 \"-\" \"a   \""
        );
        assert_eq!(
            expand_log_template(
                "日$uri$unknown $$status/$request_time $http_user_agent $",
                &r
            ),
            "日/日$unknown $200/0.003 a    $"
        );
        r.user_agent = "界".repeat(257);
        assert_eq!(
            expand_log_template("$http_user_agent", &r),
            "界".repeat(256)
        );
    }
}
