//! 100% Pure-Rust FastCGI v1 client for PHP-FPM and CGI backends (`#![forbid(unsafe_code)]`).
//!
//! Features:
//! - Full FastCGI 1.0 binary record framing (`FCGI_BEGIN_REQUEST`, `FCGI_PARAMS`, `FCGI_STDIN`,
//!   `FCGI_STDOUT`, `FCGI_STDERR`, `FCGI_END_REQUEST`) with `FCGI_KEEP_CONN` persistent pooling,
//!   idle TTL, and stale-socket detection.
//! - TCP (`tcp:host:port`, guarded by [`SsrfPolicy`]), Unix Domain Socket (`unix:/path/to.sock`),
//!   and local-only Windows Named Pipe (`pipe:\\.\pipe\<name>`) transports.
//! - Strict `SCRIPT_FILENAME` confinement inside `root`, underscore header filtering (prevents
//!   CGI `HTTP_*` spoofing), RFC 9110 header joining, `HTTP_PROXY` (httpoxy CVE-2016-5385)
//!   stripping, sanitized CGI response headers (`200..=599` status only), and cancellation-safe
//!   streaming of `FCGI_STDOUT` / `FCGI_STDERR`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::header::CONTENT_LENGTH;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::BodyExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, watch};

use crate::Error;
use crate::body::{BodyError, GateBody, RequestBody, ResponsePipe};
use crate::handler::{ConnectionInfo, RequestMeta};
use crate::metrics::ServerMetrics;
use crate::proxy::{BURST_GRACE, IdleQueue, PoolMaintenance, copy_end_to_end_headers};
use crate::ssrf::{SsrfPolicy, resolve_and_validate_endpoint};

const FCGI_VERSION_1: u8 = 1;
const FCGI_BEGIN_REQUEST: u8 = 1;
const FCGI_END_REQUEST: u8 = 3;
const FCGI_PARAMS: u8 = 4;
const FCGI_STDIN: u8 = 5;
const FCGI_STDOUT: u8 = 6;
const FCGI_STDERR: u8 = 7;

const FCGI_ROLE_RESPONDER: u16 = 1;
const FCGI_KEEP_CONN: u8 = 1;
const FCGI_REQUEST_COMPLETE: u8 = 0;
const FCGI_OVERLOADED: u8 = 2;
const FCGI_MAX_RECORD_PAYLOAD: usize = 65_535;
const MAX_AHEAD: usize = 8;
// Allow additional frames only while the preceding frames total < 32 KiB.
const EXTRA_FRAME_THRESHOLD: usize = 32 * 1024;
const SMALL_REPLY_PROBE: usize = 512;
const FCGI_MAX_NV_LEN: usize = 0x7fff_ffff;
const MAX_STDERR_LOG_BYTES: usize = 8_192;
const FCGI_IDLE_TTL: Duration = Duration::from_secs(60);

/// Parsed FastCGI upstream transport endpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FastCgiEndpoint {
    /// TCP `host:port` (all platforms; validated by [`SsrfPolicy`]).
    Tcp(String),
    /// Unix Domain Socket path (`unix:/run/php/php-fpm.sock`).
    Unix(PathBuf),
    /// Local Windows Named Pipe (`pipe:\\.\pipe\php-fpm`; remote UNC SMB paths are forbidden).
    NamedPipe(String),
}

impl FastCgiEndpoint {
    /// Parses a `tcp:...`, `unix:...`, or local-only `pipe:\\.\pipe\...` endpoint string.
    pub fn parse(raw: &str) -> Result<Self, Error> {
        if let Some(addr) = raw.strip_prefix("tcp:") {
            if addr.trim().is_empty() {
                return Err(Error::ConfigValidation(
                    "FastCGI tcp: endpoint must not be empty".into(),
                ));
            }
            Ok(Self::Tcp(addr.trim().to_string()))
        } else if let Some(path) = raw.strip_prefix("unix:") {
            if path.trim().is_empty() {
                return Err(Error::ConfigValidation(
                    "FastCGI unix: endpoint path must not be empty".into(),
                ));
            }
            Ok(Self::Unix(PathBuf::from(path.trim())))
        } else if let Some(pipe) = raw.strip_prefix("pipe:") {
            let trimmed = pipe.trim();
            // Enforce strictly local `\\.\pipe\<name>` to prevent remote UNC SMB SSRF and
            // NetNTLMv2 credential leaks on Windows (H-4).
            let lower = trimmed.to_ascii_lowercase();
            let Some(pipe_name) = lower.strip_prefix(r"\\.\pipe\") else {
                return Err(Error::ConfigValidation(format!(
                    "FastCGI pipe: endpoint '{trimmed}' must start with '\\\\.\\pipe\\' (remote UNC paths are forbidden)"
                )));
            };
            if pipe_name.is_empty()
                || pipe_name.contains('/')
                || pipe_name.contains("..")
                || pipe_name.contains('\0')
            {
                return Err(Error::ConfigValidation(format!(
                    "invalid FastCGI named pipe name '{trimmed}'"
                )));
            }
            Ok(Self::NamedPipe(trimmed.to_string()))
        } else {
            Err(Error::ConfigValidation(format!(
                "invalid FastCGI endpoint '{raw}': expected 'tcp:<host:port>', 'unix:<path>', or 'pipe:\\\\.\\pipe\\<name>'"
            )))
        }
    }
}

trait FastCgiStream: AsyncRead + AsyncWrite + Unpin + Send {
    fn try_read_now(&self, buf: &mut [u8]) -> std::io::Result<usize>;

    /// A closed connection or unexpected input cannot be reused.
    fn is_stale_idle(&self) -> bool {
        !matches!(
            self.try_read_now(&mut [0; 1]),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock
        )
    }
}

impl FastCgiStream for TcpStream {
    fn try_read_now(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.try_read(buf)
    }
}

#[cfg(unix)]
impl FastCgiStream for tokio::net::UnixStream {
    fn try_read_now(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.try_read(buf)
    }
}

#[cfg(windows)]
impl FastCgiStream for tokio::net::windows::named_pipe::NamedPipeClient {
    fn try_read_now(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.try_read(buf)
    }
}

type BoxedStream = Box<dyn FastCgiStream>;

/// Per-route FastCGI dispatch parameters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FastCgiRouteParams {
    /// Document root directory confining `SCRIPT_FILENAME`.
    pub root: PathBuf,
    /// Optional default index filename (e.g. `"index.php"`) appended for directory paths.
    pub index: Option<String>,
    /// Split `/script.php/extra/path` into `SCRIPT_NAME=/script.php` and `PATH_INFO=/extra/path`.
    pub split_path_info: bool,
    /// Opt-in local filesystem verification via `cap-std` (`openat2(RESOLVE_BENEATH)` /
    /// symlink-safe open) when PHP-FPM shares the local `root` directory with GateAegis.
    pub verify_local_root: bool,
}

/// Compiled runtime engine for a FastCGI upstream pool (e.g. PHP-FPM).
pub struct FastCgiRuntime {
    /// Upstream identifier.
    pub id: String,
    /// Target transport endpoint.
    pub endpoint: FastCgiEndpoint,
    /// Outbound SSRF policy applied to `tcp:` FastCGI endpoints.
    pub ssrf: SsrfPolicy,
    /// Connection dial timeout.
    pub connect_timeout: Duration,
    /// End-to-end FastCGI execution / response timeout.
    pub response_timeout: Duration,
    /// Reuse connections via `FCGI_KEEP_CONN`.
    pub keep_conn: bool,
    /// Maximum CGI response header block bytes.
    pub max_response_header_bytes: usize,
    /// Maximum streamed FastCGI response body bytes.
    pub max_response_body_bytes: usize,
    sem: Arc<Semaphore>,
    idle_pool: Mutex<IdleQueue<BoxedStream>>,
    maintenance: PoolMaintenance,
    max_idle: usize,
}

/// Specification for constructing a [`FastCgiRuntime`].
pub struct FastCgiRuntimeSpec {
    /// Upstream identifier.
    pub id: String,
    /// Parsed FastCGI endpoint.
    pub endpoint: FastCgiEndpoint,
    /// SSRF policy for TCP endpoints.
    pub ssrf: SsrfPolicy,
    /// Connect timeout.
    pub connect_timeout: Duration,
    /// Response timeout.
    pub response_timeout: Duration,
    /// Max concurrent FastCGI requests/connections.
    pub max_connections: usize,
    /// Reuse persistent FastCGI connections (`FCGI_KEEP_CONN`).
    pub keep_conn: bool,
    /// Maximum CGI response header bytes.
    pub max_response_header_bytes: usize,
    /// Maximum CGI response body bytes.
    pub max_response_body_bytes: usize,
}

impl FastCgiRuntime {
    /// Creates a new [`FastCgiRuntime`].
    pub fn new(spec: FastCgiRuntimeSpec) -> Self {
        let max_conns = spec.max_connections.max(1);
        Self {
            id: spec.id,
            endpoint: spec.endpoint,
            ssrf: spec.ssrf,
            connect_timeout: spec.connect_timeout,
            response_timeout: spec.response_timeout,
            keep_conn: spec.keep_conn,
            max_response_header_bytes: spec.max_response_header_bytes.max(1024),
            max_response_body_bytes: spec.max_response_body_bytes.max(1024),
            sem: Arc::new(Semaphore::new(max_conns)),
            idle_pool: Mutex::new(IdleQueue::default()),
            maintenance: PoolMaintenance::default(),
            max_idle: max_conns.min(32),
        }
    }

    /// Executes an HTTP request against the FastCGI responder and streams the CGI response back.
    #[allow(clippy::too_many_lines)]
    pub async fn execute_request(
        self: &Arc<Self>,
        conn_info: &ConnectionInfo,
        meta: &RequestMeta,
        route_params: &FastCgiRouteParams,
        req: Request<RequestBody>,
        metrics: &ServerMetrics,
        shutdown: watch::Receiver<bool>,
    ) -> Response<GateBody> {
        metrics.inc_fastcgi_request();

        // Honor any path rewrite performed by `ProxyHandler::early_request_filter` (L-2).
        let effective_path = if req.uri().path() == meta.normalized_path {
            meta.forwarded_path.as_str()
        } else {
            req.uri().path()
        };

        let Ok((script_name, path_info, script_filename)) =
            resolve_confined_script_path(&route_params.root, effective_path, route_params)
        else {
            return fastcgi_error_response(
                StatusCode::BAD_REQUEST,
                "FastCGI script path rejected by root confinement policy",
            );
        };

        if route_params.verify_local_root {
            let root_clone = route_params.root.clone();
            let script_clone = script_name.clone();
            match tokio::task::spawn_blocking(move || {
                verify_script_within_local_root(&root_clone, &script_clone)
            })
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(LocalRootCheckError::NotFound)) => {
                    return fastcgi_error_response(
                        StatusCode::NOT_FOUND,
                        "FastCGI script not found inside configured root",
                    );
                }
                Ok(Err(LocalRootCheckError::Forbidden)) | Err(_) => {
                    return fastcgi_error_response(
                        StatusCode::FORBIDDEN,
                        "FastCGI script rejected by local cap-std root confinement",
                    );
                }
            }
        }

        let Ok(Some(permit)) =
            tokio::time::timeout(self.connect_timeout, Arc::clone(&self.sem).acquire_owned())
                .await
                .map(Result::ok)
        else {
            return fastcgi_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "FastCGI concurrency limit reached",
            );
        };

        // RFC 3875 §4.1.2: CGI / PHP-FPM requires an explicit `CONTENT_LENGTH` to read `FCGI_STDIN`.
        // For chunked HTTP/1.1 or HTTP/2 requests lacking `Content-Length`, buffer the bounded
        // `RequestBody` (already capped by `limits.max_body_bytes`) so `$_POST` is populated (H-3).
        let (parts, body) = req.into_parts();
        let (effective_cl, buffered_or_stream) = if parts.headers.contains_key(CONTENT_LENGTH) {
            (None, FcgiStdinSource::Stream(body))
        } else if body.is_known_empty() {
            (
                Some("0".to_string()),
                FcgiStdinSource::Buffered(Bytes::new()),
            )
        } else {
            match body.collect_bytes().await {
                Ok(bytes) => (
                    Some(bytes.len().to_string()),
                    FcgiStdinSource::Buffered(bytes),
                ),
                Err(BodyError::BodyTooLarge { .. }) => {
                    return fastcgi_error_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "request body exceeds configured max_body_bytes",
                    );
                }
                Err(_) => {
                    return fastcgi_error_response(
                        StatusCode::BAD_REQUEST,
                        "failed reading HTTP request body for FastCGI",
                    );
                }
            }
        };

        let params = build_fcgi_params(
            conn_info,
            meta,
            &parts,
            &route_params.root,
            &script_name,
            &path_info,
            &script_filename,
            effective_cl.as_deref(),
        );

        let (mut stream, was_reused) = match self.checkout_or_dial().await {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(upstream = %self.id, error = %err, "FastCGI dial failed");
                return fastcgi_error_response(
                    StatusCode::BAD_GATEWAY,
                    "failed to connect to FastCGI upstream",
                );
            }
        };

        let request_id: u16 = 1;
        let send_res = match buffered_or_stream {
            FcgiStdinSource::Buffered(bytes) => {
                let first = tokio::time::timeout(
                    self.response_timeout,
                    send_fcgi_request_bytes(
                        &mut *stream,
                        request_id,
                        self.keep_conn,
                        &params,
                        &bytes,
                    ),
                )
                .await;
                // If a reused `keep_conn` socket was recycled by PHP-FPM (`pm.max_requests`),
                // retry once on a fresh dial (H-3).
                if was_reused && !matches!(first, Ok(Ok(()))) {
                    match self.dial_fresh().await {
                        Ok(fresh) => {
                            stream = fresh;
                            tokio::time::timeout(
                                self.response_timeout,
                                send_fcgi_request_bytes(
                                    &mut *stream,
                                    request_id,
                                    self.keep_conn,
                                    &params,
                                    &bytes,
                                ),
                            )
                            .await
                        }
                        Err(err) => {
                            tracing::warn!(upstream = %self.id, error = %err, "FastCGI reconnect failed");
                            return fastcgi_error_response(
                                StatusCode::BAD_GATEWAY,
                                "failed to reconnect to FastCGI upstream",
                            );
                        }
                    }
                } else {
                    first
                }
            }
            FcgiStdinSource::Stream(body) => {
                tokio::time::timeout(
                    self.response_timeout,
                    send_fcgi_request_stream(
                        &mut *stream,
                        request_id,
                        self.keep_conn,
                        &params,
                        body,
                    ),
                )
                .await
            }
        };

        drop(params);
        match send_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::debug!(upstream = %self.id, error = %err, "FastCGI request write failed");
                return fastcgi_error_response(
                    StatusCode::BAD_GATEWAY,
                    "failed writing request to FastCGI upstream",
                );
            }
            Err(_) => {
                return fastcgi_error_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    "FastCGI request transmission timed out",
                );
            }
        }

        // Read STDOUT / STDERR records until CGI response headers complete, then stream the
        // remaining body frames concurrently.
        let header_read = tokio::time::timeout(
            self.response_timeout,
            read_cgi_headers(
                &mut *stream,
                request_id,
                self.max_response_header_bytes,
                &self.id,
            ),
        )
        .await;

        let parsed = match header_read {
            Ok(Ok(p)) => p,
            Ok(Err(CgiReadError::Overloaded)) => {
                return fastcgi_error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "FastCGI upstream reported FCGI_OVERLOADED",
                );
            }
            Ok(Err(CgiReadError::Invalid(err))) => {
                tracing::warn!(upstream = %self.id, error = %err, "FastCGI response header parse failed");
                return fastcgi_error_response(
                    StatusCode::BAD_GATEWAY,
                    "invalid FastCGI response headers",
                );
            }
            Err(_) => {
                return fastcgi_error_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    "FastCGI response headers timed out",
                );
            }
        };

        let ParsedCgiHead {
            status,
            mut headers,
            initial_body,
        } = parsed;

        // Streaming response: strip CGI `Content-Length` because `max_response_body_bytes` or
        // upstream truncation could disagree with CGI-declared length (C-4).
        headers.remove(CONTENT_LENGTH);

        let body = self.response_body(stream, request_id, initial_body, permit, shutdown);
        let mut resp = Response::new(body);
        *resp.status_mut() = status;
        *resp.headers_mut() = headers;
        resp
    }

    fn response_body(
        self: &Arc<Self>,
        mut stream: BoxedStream,
        request_id: u16,
        initial_body: Bytes,
        permit: tokio::sync::OwnedSemaphorePermit,
        mut shutdown: watch::Receiver<bool>,
    ) -> GateBody {
        // One nonblocking probe. Never delay a streaming response waiting
        // for more records, or read beyond the prefix when it is incomplete.
        let mut scratch = [0; SMALL_REPLY_PROBE];
        let prefix = if initial_body.len() <= SMALL_REPLY_PROBE
            && !*shutdown.borrow()
            && shutdown.has_changed().is_ok()
        {
            match stream.try_read_now(&mut scratch) {
                Ok(n) => {
                    let wire = &scratch[..n];
                    if let Some(data) = complete_small_reply(
                        wire,
                        request_id,
                        &initial_body,
                        self.max_response_body_bytes,
                    ) {
                        if self.keep_conn {
                            self.checkin_stream(stream);
                        }
                        return GateBody::full(data);
                    }
                    Ok(Bytes::copy_from_slice(wire))
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Ok(Bytes::new()),
                Err(err) => Err(BodyError::Transport(err.to_string())),
            }
        } else {
            Ok(Bytes::new())
        };

        let (pipe, body) = ResponsePipe::with_read_ahead(MAX_AHEAD);
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            let _permit = permit;
            let mut stderr = Vec::new();
            let transfer = async {
                let mut reader = ReplyReader {
                    prefix: prefix?,
                    stream: &mut *stream,
                };
                runtime
                    .forward_body(&mut reader, request_id, initial_body, &pipe, &mut stderr)
                    .await?;
                // Never discard prefetched bytes past END_REQUEST on checkin.
                if !reader.prefix.is_empty() {
                    return Err(BodyError::Transport(
                        "unexpected bytes after FastCGI END_REQUEST".into(),
                    ));
                }
                Ok(())
            };
            let clean = pipe.forward(&mut shutdown, transfer).await;
            if !stderr.is_empty() {
                let text = String::from_utf8_lossy(&stderr);
                tracing::warn!(upstream = %runtime.id, stderr = %text, "FastCGI stderr output");
            }
            if clean && runtime.keep_conn {
                runtime.checkin_stream(stream);
            }
        });
        body
    }

    async fn forward_body(
        &self,
        stream: &mut (impl AsyncRead + Unpin),
        request_id: u16,
        initial_body: Bytes,
        pipe: &ResponsePipe,
        stderr: &mut Vec<u8>,
    ) -> Result<(), BodyError> {
        let limit = self.max_response_body_bytes;
        let mut remaining = limit
            .checked_sub(initial_body.len())
            .ok_or(BodyError::BodyTooLarge { limit })?;
        let mut window = ReadAhead::default();
        if !initial_body.is_empty() {
            // The first Bytes may share the allocation with the CGI head.
            window.sent(u16::MAX);
            pipe.reserve().await?.send(Ok(Frame::data(initial_body)));
        }

        let mut records = RecordReader::default();
        let mut slot = pipe.reserve_after(window.previous()).await?;
        loop {
            let rec = tokio::time::timeout(
                self.response_timeout,
                records.next(stream, Some((&window, pipe))),
            )
            .await
            .map_err(|_| BodyError::Transport("FastCGI response body timed out".into()))?
            .map_err(|err| BodyError::Transport(err.to_string()))?;
            if rec.request_id != request_id {
                return Err(BodyError::Transport(
                    "unexpected FastCGI request_id in stream".into(),
                ));
            }
            match rec.record_type {
                FCGI_STDOUT if !rec.payload.is_empty() => {
                    remaining = remaining
                        .checked_sub(rec.payload.len())
                        .ok_or(BodyError::BodyTooLarge { limit })?;
                    window.sent(u16::try_from(rec.payload.len()).unwrap_or(u16::MAX));
                    slot.send(Ok(Frame::data(rec.payload)));
                    // Downstream capacity waits are outside the upstream I/O deadline.
                    slot = pipe.reserve_after(window.previous()).await?;
                }
                FCGI_STDERR => append_capped_stderr(stderr, &rec.payload),
                FCGI_END_REQUEST => {
                    if request_complete(&rec.payload) {
                        return Ok(());
                    }
                    return Err(BodyError::Transport(
                        "FastCGI ended with non-zero protocolStatus".into(),
                    ));
                }
                _ => {}
            }
        }
    }

    async fn checkout_or_dial(&self) -> Result<(BoxedStream, bool), Error> {
        if self.keep_conn
            && let Ok(mut pool) = self.idle_pool.lock()
            && let Some(stream) =
                pool.checkout(Instant::now(), FCGI_IDLE_TTL, |s| !s.is_stale_idle())
        {
            return Ok((stream, true));
        }
        let fresh = self.dial_fresh().await?;
        Ok((fresh, false))
    }

    fn sweep_idle(&self, now: Instant) {
        if let Ok(mut pool) = self.idle_pool.lock() {
            // Leave the socket read probe on checkout, outside periodic maintenance.
            pool.sweep(now, FCGI_IDLE_TTL, BURST_GRACE, |_| false);
        }
    }

    fn checkin_stream(self: &Arc<Self>, stream: BoxedStream) {
        self.maintenance.start(self, Self::sweep_idle);
        if let Ok(mut pool) = self.idle_pool.lock()
            && pool.len() < self.max_idle
        {
            pool.checkin(stream, Instant::now());
        }
    }

    async fn dial_fresh(&self) -> Result<BoxedStream, Error> {
        match &self.endpoint {
            FastCgiEndpoint::Tcp(addr_str) => {
                let addrs = resolve_and_validate_endpoint(addr_str, &self.ssrf).await?;
                let mut last_err = None;
                for addr in addrs {
                    match tokio::time::timeout(self.connect_timeout, TcpStream::connect(addr)).await
                    {
                        Ok(Ok(tcp)) => {
                            let _ = tcp.set_nodelay(true);
                            return Ok(Box::new(tcp));
                        }
                        Ok(Err(source)) => last_err = Some(source),
                        Err(_) => {
                            last_err = Some(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "connect timeout",
                            ));
                        }
                    }
                }
                Err(Error::Io {
                    context: format!("FastCGI TCP connect to '{addr_str}'"),
                    source: last_err.unwrap_or_else(|| {
                        std::io::Error::new(std::io::ErrorKind::NotConnected, "no addresses")
                    }),
                })
            }
            FastCgiEndpoint::Unix(path) => dial_unix(path, self.connect_timeout).await,
            FastCgiEndpoint::NamedPipe(pipe_name) => {
                dial_named_pipe(pipe_name, self.connect_timeout).await
            }
        }
    }
}

enum FcgiStdinSource {
    Buffered(Bytes),
    Stream(RequestBody),
}

#[cfg(unix)]
async fn dial_unix(path: &Path, timeout: Duration) -> Result<BoxedStream, Error> {
    let stream = tokio::time::timeout(timeout, tokio::net::UnixStream::connect(path))
        .await
        .map_err(|_| Error::Io {
            context: format!("FastCGI Unix connect timeout to '{}'", path.display()),
            source: std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timeout"),
        })?
        .map_err(|source| Error::Io {
            context: format!("FastCGI Unix connect to '{}'", path.display()),
            source,
        })?;
    Ok(Box::new(stream))
}

#[cfg(not(unix))]
#[allow(clippy::unused_async)]
async fn dial_unix(path: &Path, _timeout: Duration) -> Result<BoxedStream, Error> {
    Err(Error::ConfigValidation(format!(
        "FastCGI unix: endpoint '{}' is only supported on Unix platforms (use tcp: or pipe: on Windows)",
        path.display()
    )))
}

#[cfg(windows)]
async fn dial_named_pipe(pipe_name: &str, timeout: Duration) -> Result<BoxedStream, Error> {
    const ERROR_PIPE_BUSY: i32 = 231;
    let deadline = Instant::now() + timeout;
    loop {
        match tokio::net::windows::named_pipe::ClientOptions::new().open(pipe_name) {
            Ok(client) => return Ok(Box::new(client)),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                if Instant::now() >= deadline {
                    return Err(Error::Io {
                        context: format!("FastCGI named pipe busy timeout '{pipe_name}'"),
                        source: err,
                    });
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(source) => {
                return Err(Error::Io {
                    context: format!("FastCGI named pipe open '{pipe_name}'"),
                    source,
                });
            }
        }
    }
}

#[cfg(not(windows))]
#[allow(clippy::unused_async)]
async fn dial_named_pipe(pipe_name: &str, _timeout: Duration) -> Result<BoxedStream, Error> {
    Err(Error::ConfigValidation(format!(
        "FastCGI pipe: endpoint '{pipe_name}' is only supported on Windows"
    )))
}

/// Safely resolves `(SCRIPT_NAME, PATH_INFO, SCRIPT_FILENAME)` confined strictly inside `root`.
///
/// Matches `.php` case-insensitively for `split_path_info` (Windows/macOS safety), rejects
/// traversal (`..`), backslashes, NUL bytes, NTFS ADS (`:`), trailing dots/spaces, and Windows
/// reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
pub fn resolve_confined_script_path(
    root: &Path,
    normalized_path: &str,
    params: &FastCgiRouteParams,
) -> Result<(String, String, String), Error> {
    if !normalized_path.starts_with('/')
        || normalized_path.contains('\\')
        || normalized_path.contains('\0')
    {
        return Err(Error::ConfigValidation(
            "invalid FastCGI request path".into(),
        ));
    }

    let (mut script_name, path_info) = if params.split_path_info {
        if let Some(php_pos) = normalized_path
            .as_bytes()
            .windows(4)
            .position(|w| w.eq_ignore_ascii_case(b".php"))
        {
            let end = php_pos + 4;
            let rest = &normalized_path[end..];
            if rest.is_empty() || rest.starts_with('/') {
                (normalized_path[..end].to_string(), rest.to_string())
            } else {
                (normalized_path.to_string(), String::new())
            }
        } else {
            (normalized_path.to_string(), String::new())
        }
    } else {
        (normalized_path.to_string(), String::new())
    };

    if script_name.ends_with('/')
        && let Some(index) = &params.index
    {
        validate_safe_fs_segment(index)?;
        script_name.push_str(index);
    }

    let mut full = root.to_path_buf();
    for segment in script_name.split('/').filter(|s| !s.is_empty()) {
        validate_safe_fs_segment(segment)?;
        full.push(segment);
    }

    let script_filename = full.to_string_lossy().into_owned();
    Ok((script_name, path_info, script_filename))
}

/// Outcome of opt-in OS capability-confined (`cap-std`) FastCGI local root verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalRootCheckError {
    /// Script does not exist inside `root`.
    NotFound,
    /// Path escaped `root` (e.g. symlink traversal), is not a regular file, or root cannot be opened.
    Forbidden,
}

/// Verifies that `script_name` resolves to a regular file strictly inside `root` using `cap-std`
/// capability-based opens (`openat2(RESOLVE_BENEATH)` on Linux, symlink-confined handles on
/// Windows/macOS).
pub fn verify_script_within_local_root(
    root: &Path,
    script_name: &str,
) -> Result<(), LocalRootCheckError> {
    let rel = script_name.trim_start_matches('/');
    if rel.is_empty() {
        return Err(LocalRootCheckError::Forbidden);
    }
    let mut rel_path = PathBuf::new();
    for segment in rel.split('/').filter(|s| !s.is_empty()) {
        if validate_safe_fs_segment(segment).is_err() {
            return Err(LocalRootCheckError::Forbidden);
        }
        rel_path.push(segment);
    }
    if rel_path.as_os_str().is_empty() {
        return Err(LocalRootCheckError::Forbidden);
    }

    let dir = cap_std::fs::Dir::open_ambient_dir(root, cap_std::ambient_authority())
        .map_err(|_| LocalRootCheckError::Forbidden)?;

    // Reject symlinks explicitly along the resolved leaf as well as any intermediate escape
    // blocked by `cap-std` itself.
    let symlink_meta = match dir.symlink_metadata(&rel_path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(LocalRootCheckError::NotFound);
        }
        Err(_) => return Err(LocalRootCheckError::Forbidden),
    };
    if symlink_meta.is_symlink() || !symlink_meta.is_file() {
        return Err(LocalRootCheckError::Forbidden);
    }

    let file = match dir.open(&rel_path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(LocalRootCheckError::NotFound);
        }
        Err(_) => return Err(LocalRootCheckError::Forbidden),
    };
    let meta = file
        .metadata()
        .map_err(|_| LocalRootCheckError::Forbidden)?;
    if !meta.is_file() {
        return Err(LocalRootCheckError::Forbidden);
    }
    Ok(())
}

/// Cross-platform filename segment validator rejecting traversal, slashes, NTFS ADS, and Windows
/// reserved device names.
pub fn validate_safe_fs_segment(segment: &str) -> Result<(), Error> {
    if segment.is_empty()
        || segment == "."
        || segment == ".."
        || segment.contains('/')
        || segment.contains('\\')
        || segment.contains(':')
        || segment.contains('\0')
        || segment.ends_with('.')
        || segment.ends_with(' ')
    {
        return Err(Error::ConfigValidation(format!(
            "unsafe filesystem path segment '{segment}'"
        )));
    }
    let stem = segment.split('.').next().unwrap_or(segment);
    if ["CON", "PRN", "AUX", "NUL"]
        .iter()
        .any(|name| stem.eq_ignore_ascii_case(name))
        || (stem.len() == 4
            && matches!(stem.as_bytes()[3], b'1'..=b'9')
            && (stem.as_bytes()[..3].eq_ignore_ascii_case(b"COM")
                || stem.as_bytes()[..3].eq_ignore_ascii_case(b"LPT")))
    {
        return Err(Error::ConfigValidation(format!(
            "reserved device name '{segment}' forbidden in path"
        )));
    }
    Ok(())
}

fn fcgi_request_uri(uri: &http::Uri) -> std::borrow::Cow<'_, str> {
    let Some(query) = uri.query().filter(|q| !q.is_empty()) else {
        return uri.path().into();
    };
    if let Some(pq) = uri.path_and_query()
        && pq.as_str().starts_with(uri.path())
    {
        return pq.as_str().into();
    }
    format!("{}?{query}", uri.path()).into()
}

#[allow(clippy::too_many_arguments)]
fn build_fcgi_params(
    conn_info: &ConnectionInfo,
    meta: &RequestMeta,
    parts: &http::request::Parts,
    root: &Path,
    script_name: &str,
    path_info: &str,
    script_filename: &str,
    override_content_length: Option<&str>,
) -> BytesMut {
    let query = parts.uri.query().unwrap_or("");
    let request_uri = fcgi_request_uri(&parts.uri);
    let proto = match parts.version {
        http::Version::HTTP_10 => "HTTP/1.0",
        http::Version::HTTP_2 => "HTTP/2.0",
        http::Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    };

    // Encode directly into a replayable PARAMS stream. No owned key/value
    // list survives the dial or has to be encoded a second time on retry.
    let mut params = BytesMut::with_capacity(512);
    let mut put =
        |key: &str, value: &str| encode_fcgi_nv_pair(&mut params, key.as_bytes(), value.as_bytes());
    put("GATEWAY_INTERFACE", "CGI/1.1");
    put("SERVER_SOFTWARE", "GateAegis");
    put("REQUEST_METHOD", parts.method.as_str());
    put("SCRIPT_FILENAME", script_filename);
    put("SCRIPT_NAME", script_name);
    put("PATH_INFO", path_info);
    put("DOCUMENT_ROOT", &root.to_string_lossy());
    put("DOCUMENT_URI", script_name);
    put("QUERY_STRING", query);
    put("REQUEST_URI", &request_uri);
    put("SERVER_PROTOCOL", proto);
    put("SERVER_NAME", &meta.host);
    put("SERVER_ADDR", &conn_info.local_addr.ip().to_string());
    put("SERVER_PORT", &conn_info.local_addr.port().to_string());
    put("REMOTE_ADDR", &conn_info.peer_addr.ip().to_string());
    put("REMOTE_PORT", &conn_info.peer_addr.port().to_string());
    if conn_info.tls.is_some() {
        put("HTTPS", "on");
    }
    if let Some(ct) = parts
        .headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    {
        put("CONTENT_TYPE", ct);
    }
    if let Some(cl) = override_content_length.or_else(|| {
        parts
            .headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
    }) {
        put("CONTENT_LENGTH", cl);
    }

    encode_http_params(&parts.headers, put);
    params
}

fn encode_http_params(headers: &http::HeaderMap, mut put: impl FnMut(&str, &str)) {
    // Aggregate HTTP_* headers safely:
    // - Drop headers containing `_` (Nginx `underscores_in_headers off`) to prevent CGI
    //   underscore-to-hyphen collision spoofing of `HTTP_SEC_GATEAEGIS_*` / `HTTP_X_FORWARDED_*` (C-2).
    // - Drop `proxy` (httpoxy CVE-2016-5385) and hop-by-hop headers.
    // - Join multi-value headers per RFC 9110 §5.3 (`; ` for `cookie`, `, ` for others) so H2
    //   split `Cookie` headers are never silently overwritten by PHP-FPM `fcgi_putenv` (C-2).
    let mut grouped = BTreeMap::new();
    for name in headers.keys() {
        let lower = name.as_str();
        if lower.contains('_')
            || lower == "proxy"
            || matches!(
                lower,
                "connection"
                    | "keep-alive"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "proxy-connection"
                    | "te"
                    | "trailer"
                    | "transfer-encoding"
                    | "upgrade"
            )
        {
            continue;
        }
        let mut env_name = String::with_capacity(5 + lower.len());
        env_name.push_str("HTTP_");
        for b in lower.bytes() {
            env_name.push(if b == b'-' {
                '_'
            } else {
                char::from(b.to_ascii_uppercase())
            });
        }
        grouped.insert(env_name, name);
    }

    for (env_name, name) in grouped {
        let mut values = headers.get_all(name).iter().filter_map(|v| v.to_str().ok());
        let Some(first) = values.next() else {
            continue;
        };
        let mut value = std::borrow::Cow::Borrowed(first);
        let separator = if env_name == "HTTP_COOKIE" {
            "; "
        } else {
            ", "
        };
        for next in values {
            let joined = value.to_mut();
            joined.push_str(separator);
            joined.push_str(next);
        }
        put(&env_name, &value);
    }
}

/// Encodes a FastCGI name-value pair (1-byte length when `< 128`, 4-byte MSB-set length otherwise),
/// clamping slices to the 31-bit FastCGI length maximum so encoded length always matches payload.
pub fn encode_fcgi_nv_pair(out: &mut BytesMut, name: &[u8], value: &[u8]) {
    let name_slice = &name[..name.len().min(FCGI_MAX_NV_LEN)];
    let value_slice = &value[..value.len().min(FCGI_MAX_NV_LEN)];
    encode_fcgi_length(out, name_slice.len());
    encode_fcgi_length(out, value_slice.len());
    out.put_slice(name_slice);
    out.put_slice(value_slice);
}

fn encode_fcgi_length(out: &mut BytesMut, len: usize) {
    if len < 128 {
        #[allow(clippy::cast_possible_truncation)]
        out.put_u8(len as u8);
    } else {
        let clamped = u32::try_from(len).unwrap_or(0x7fff_ffff) | 0x8000_0000;
        out.put_u32(clamped);
    }
}

async fn write_fcgi_stream_records<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    record_type: u8,
    request_id: u16,
    mut payload: &[u8],
) -> std::io::Result<()> {
    if payload.is_empty() {
        write_single_fcgi_record(writer, record_type, request_id, &[]).await?;
        return Ok(());
    }
    while !payload.is_empty() {
        let chunk_len = payload.len().min(FCGI_MAX_RECORD_PAYLOAD);
        let (chunk, rest) = payload.split_at(chunk_len);
        write_single_fcgi_record(writer, record_type, request_id, chunk).await?;
        payload = rest;
    }
    Ok(())
}

async fn write_single_fcgi_record<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    record_type: u8,
    request_id: u16,
    payload: &[u8],
) -> std::io::Result<()> {
    let content_len = u16::try_from(payload.len())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "record too large"))?;
    let pad_len = u8::try_from((8 - (payload.len() % 8)) % 8).unwrap_or(0);
    let mut header = [0u8; 8];
    header[0] = FCGI_VERSION_1;
    header[1] = record_type;
    header[2..4].copy_from_slice(&request_id.to_be_bytes());
    header[4..6].copy_from_slice(&content_len.to_be_bytes());
    header[6] = pad_len;
    header[7] = 0;

    writer.write_all(&header).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    if pad_len > 0 {
        let zeros = [0u8; 8];
        writer.write_all(&zeros[..usize::from(pad_len)]).await?;
    }
    Ok(())
}

async fn write_begin_and_params<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    request_id: u16,
    keep_conn: bool,
    params: &[u8],
) -> std::io::Result<()> {
    let mut begin = [0u8; 8];
    begin[0..2].copy_from_slice(&FCGI_ROLE_RESPONDER.to_be_bytes());
    begin[2] = if keep_conn { FCGI_KEEP_CONN } else { 0 };
    write_single_fcgi_record(writer, FCGI_BEGIN_REQUEST, request_id, &begin).await?;

    if !params.is_empty() {
        write_fcgi_stream_records(writer, FCGI_PARAMS, request_id, params).await?;
    }
    write_single_fcgi_record(writer, FCGI_PARAMS, request_id, &[]).await
}

async fn send_fcgi_request_bytes<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    request_id: u16,
    keep_conn: bool,
    params: &[u8],
    stdin_bytes: &[u8],
) -> std::io::Result<()> {
    write_begin_and_params(writer, request_id, keep_conn, params).await?;
    if !stdin_bytes.is_empty() {
        write_fcgi_stream_records(writer, FCGI_STDIN, request_id, stdin_bytes).await?;
    }
    write_single_fcgi_record(writer, FCGI_STDIN, request_id, &[]).await?;
    writer.flush().await
}

async fn send_fcgi_request_stream<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    request_id: u16,
    keep_conn: bool,
    params: &[u8],
    mut body: RequestBody,
) -> std::io::Result<()> {
    write_begin_and_params(writer, request_id, keep_conn, params).await?;
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|err| std::io::Error::other(err.to_string()))?;
        if let Ok(data) = frame.into_data()
            && !data.is_empty()
        {
            write_fcgi_stream_records(writer, FCGI_STDIN, request_id, &data).await?;
        }
    }
    write_single_fcgi_record(writer, FCGI_STDIN, request_id, &[]).await?;
    writer.flush().await
}

/// Replay the nonblocking probe exactly once. Release its storage on the
/// last byte, including when the next record waits for downstream capacity.
struct ReplyReader<'a> {
    prefix: Bytes,
    stream: &'a mut dyn FastCgiStream,
}

impl AsyncRead for ReplyReader<'_> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.prefix.is_empty() {
            return std::pin::Pin::new(&mut *self.stream).poll_read(cx, buf);
        }
        let n = buf.remaining().min(self.prefix.len());
        buf.put_slice(&self.prefix[..n]);
        if n == self.prefix.len() {
            self.prefix = Bytes::new();
        } else {
            self.prefix.advance(n);
        }
        std::task::Poll::Ready(Ok(()))
    }
}

/// A single producer sends in order. Only a suffix of the last seven
/// frames can still be queued once the next slot is available. Always
/// permit a pair, but only extend it for a short suffix of small frames.
#[derive(Default)]
struct ReadAhead {
    recent: [u16; MAX_AHEAD - 1],
}

impl ReadAhead {
    // The current data slot and the error slot are already reserved.
    // With only one producer, a free slot cannot disappear during the read.
    fn can_prefetch_header(&self, pipe: &ResponsePipe, size: usize) -> bool {
        let available = pipe.available();
        if available == 0 {
            return false;
        }
        let queued = (MAX_AHEAD - 1).saturating_sub(available);
        size + self.recent[..queued]
            .iter()
            .map(|&len| usize::from(len))
            .sum::<usize>()
            < EXTRA_FRAME_THRESHOLD
    }

    fn sent(&mut self, size: u16) {
        self.recent.rotate_right(1);
        self.recent[0] = size;
    }

    fn previous(&self) -> usize {
        let mut total = 0;
        for (i, &size) in self.recent.iter().enumerate() {
            total += usize::from(size);
            if total >= EXTRA_FRAME_THRESHOLD {
                return i.max(1);
            }
        }
        self.recent.len()
    }
}

struct FcgiRecord {
    record_type: u8,
    request_id: u16,
    payload: Bytes,
}

struct RecordHeader {
    kind: u8,
    id: u16,
    size: usize,
    padding: usize,
}

impl RecordHeader {
    fn parse(hdr: [u8; 8]) -> std::io::Result<Self> {
        if hdr[0] != FCGI_VERSION_1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unsupported FastCGI protocol version",
            ));
        }
        Ok(Self {
            kind: hdr[1],
            id: u16::from_be_bytes([hdr[2], hdr[3]]),
            size: usize::from(u16::from_be_bytes([hdr[4], hdr[5]])),
            padding: usize::from(hdr[6]),
        })
    }
}

fn request_complete(payload: &[u8]) -> bool {
    payload.len() == 8 && payload[4] == FCGI_REQUEST_COMPLETE
}

/// Only inline a single data frame followed by a fully validated end.
/// A partial record, stderr or additional data must take the ordinary path.
fn complete_small_reply(
    mut wire: &[u8],
    request_id: u16,
    initial: &Bytes,
    limit: usize,
) -> Option<Bytes> {
    let mut data = &[][..];
    loop {
        let (header, rest) = wire.split_first_chunk::<8>()?;
        let header = RecordHeader::parse(*header).ok()?;
        if header.id != request_id {
            return None;
        }
        let payload = rest.get(..header.size)?;
        wire = rest.get(header.size + header.padding..)?;
        match header.kind {
            FCGI_STDOUT if payload.is_empty() => {}
            FCGI_STDOUT if initial.is_empty() && data.is_empty() => data = payload,
            FCGI_END_REQUEST if wire.is_empty() && request_complete(payload) => {
                if initial.len().max(data.len()) > limit {
                    return None;
                }
                return Some(if data.is_empty() {
                    initial.clone()
                } else {
                    Bytes::copy_from_slice(data)
                });
            }
            _ => return None,
        }
    }
}

/// Header bytes already available in the same read as the preceding DATA.
/// Never wait for these bytes or carry them across responses.
#[derive(Default)]
struct RecordReader {
    header: [u8; 8],
    filled: usize,
}

impl RecordReader {
    async fn next<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        reader: &mut R,
        ahead: Option<(&ReadAhead, &ResponsePipe)>,
    ) -> std::io::Result<FcgiRecord> {
        if self.filled < self.header.len() {
            reader.read_exact(&mut self.header[self.filled..]).await?;
        }
        self.filled = 0;
        let RecordHeader {
            kind,
            id,
            size,
            padding,
        } = RecordHeader::parse(self.header)?;
        let combine = kind == FCGI_STDOUT
            && (1..=8192).contains(&size)
            && padding <= 7
            && ahead.is_some_and(|(window, pipe)| window.can_prefetch_header(pipe, size));

        let mut payload = if combine {
            let required = size + padding;
            let mut buf = vec![0; required + 8];
            let got = reader.read(&mut buf).await?;
            if got < required {
                reader.read_exact(&mut buf[got..required]).await?;
            } else {
                self.filled = got - required;
                self.header[..self.filled].copy_from_slice(&buf[required..got]);
            }
            Bytes::from(buf)
        } else {
            let mut buf = vec![0; size];
            if size > 0 {
                reader.read_exact(&mut buf).await?;
            }
            if padding > 0 {
                let mut pad = [0u8; 255];
                reader.read_exact(&mut pad[..padding]).await?;
            }
            Bytes::from(buf)
        };
        payload.truncate(size);
        Ok(FcgiRecord {
            record_type: kind,
            request_id: id,
            payload,
        })
    }
}

async fn read_fcgi_record<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
) -> std::io::Result<FcgiRecord> {
    RecordReader::default().next(reader, None).await
}

struct ParsedCgiHead {
    status: StatusCode,
    headers: HeaderMap,
    initial_body: Bytes,
}

#[derive(Debug)]
enum CgiReadError {
    Overloaded,
    Invalid(Error),
}

// The previous records were already scanned. Only a separator crossing the
// boundary can start before this record (at most three bytes on either side).
fn stdout_header_end(prefix: &[u8], payload: &[u8]) -> Option<(usize, usize)> {
    if !prefix.is_empty() {
        let tail = &prefix[prefix.len().saturating_sub(3)..];
        let head = &payload[..payload.len().min(3)];
        let mut edge = [0; 6];
        edge[..tail.len()].copy_from_slice(tail);
        edge[tail.len()..tail.len() + head.len()].copy_from_slice(head);
        if let Some((pos, sep)) = find_header_terminator(&edge[..tail.len() + head.len()]) {
            return Some((prefix.len() - tail.len() + pos, sep));
        }
    }
    find_header_terminator(payload).map(|(pos, sep)| (prefix.len() + pos, sep))
}

fn parse_stdout_record(
    prefix: &mut Vec<u8>,
    mut payload: Bytes,
    max_header_bytes: usize,
) -> Result<Option<ParsedCgiHead>, CgiReadError> {
    let too_large = || {
        CgiReadError::Invalid(Error::ConfigValidation(
            "FastCGI response headers exceed configured max_response_header_bytes".into(),
        ))
    };
    let previous = prefix.len();
    let Some((end, sep)) = stdout_header_end(prefix, &payload) else {
        if previous.saturating_add(payload.len()) > max_header_bytes {
            return Err(too_large());
        }
        prefix.extend_from_slice(&payload);
        return Ok(None);
    };
    if end > max_header_bytes {
        return Err(too_large());
    }
    // Parse a complete first record in place. For a split head, append only
    // header bytes, excluding any part of the separator already in the prefix.
    let head = if previous == 0 {
        &payload[..end]
    } else {
        prefix.extend_from_slice(&payload[..end.saturating_sub(previous)]);
        &prefix[..end]
    };
    let (status, headers) = parse_cgi_header_block(head).map_err(CgiReadError::Invalid)?;
    let offset = end + sep - previous;
    let initial_body = if offset == payload.len() {
        Bytes::new()
    } else if offset > payload.len() - offset {
        // A small tail must not pin a large, otherwise unused record.
        Bytes::copy_from_slice(&payload[offset..])
    } else {
        payload.advance(offset);
        payload
    };
    Ok(Some(ParsedCgiHead {
        status,
        headers,
        initial_body,
    }))
}

async fn read_cgi_headers<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    request_id: u16,
    max_header_bytes: usize,
    upstream_id: &str,
) -> Result<ParsedCgiHead, CgiReadError> {
    let mut buf = Vec::new();
    let mut stderr_buf = Vec::new();

    loop {
        let rec = read_fcgi_record(reader).await.map_err(|source| {
            CgiReadError::Invalid(Error::Io {
                context: format!("reading FastCGI response from '{upstream_id}'"),
                source,
            })
        })?;
        if rec.request_id != request_id {
            return Err(CgiReadError::Invalid(Error::ConfigValidation(
                "unexpected FastCGI request_id in response stream".into(),
            )));
        }
        match rec.record_type {
            FCGI_STDOUT => {
                if let Some(head) = parse_stdout_record(&mut buf, rec.payload, max_header_bytes)? {
                    if !stderr_buf.is_empty() {
                        let s = String::from_utf8_lossy(&stderr_buf);
                        tracing::warn!(upstream = %upstream_id, stderr = %s, "FastCGI stderr output");
                    }
                    return Ok(head);
                }
            }
            FCGI_STDERR => append_capped_stderr(&mut stderr_buf, &rec.payload),
            FCGI_END_REQUEST => {
                if rec.payload.len() == 8 && rec.payload[4] == FCGI_OVERLOADED {
                    return Err(CgiReadError::Overloaded);
                }
                // Every complete head returns above. An END_REQUEST here
                // cannot safely return this connection to the idle pool.
                break;
            }
            _ => {}
        }
    }
    if !stderr_buf.is_empty() {
        let s = String::from_utf8_lossy(&stderr_buf);
        tracing::warn!(upstream = %upstream_id, stderr = %s, "FastCGI stderr output");
    }
    Err(CgiReadError::Invalid(Error::ConfigValidation(
        "FastCGI response ended without CGI header terminator".into(),
    )))
}

fn find_header_terminator(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len() {
        if i + 4 <= buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i, 4));
        }
        if i + 2 <= buf.len() && &buf[i..i + 2] == b"\n\n" {
            return Some((i, 2));
        }
    }
    None
}

/// Parses and sanitizes a CGI/1.1 header block (`Status:`, `Content-Type:`, `Set-Cookie:`, etc.).
///
/// Enforces final HTTP status codes (`200..=599`) and strips hop-by-hop response headers
/// (`Connection`, `Transfer-Encoding`, `Keep-Alive`, `Upgrade`, `TE`, `Trailer`) so HTTP/2
/// streams and HTTP/1.1 framing are never corrupted (C-4).
pub fn parse_cgi_header_block(raw: &[u8]) -> Result<(StatusCode, HeaderMap), Error> {
    let text = core::str::from_utf8(raw).map_err(|_| {
        Error::ConfigValidation("FastCGI response headers are not valid UTF-8".into())
    })?;
    let mut status = StatusCode::OK;
    let mut raw_headers = HeaderMap::new();

    for line in text.split('\n') {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err(Error::ConfigValidation(
                "malformed CGI header line without ':'".into(),
            ));
        };
        let name = raw_name.trim();
        let val = raw_val.trim();
        if name.eq_ignore_ascii_case("status") {
            let code_str = val.split_ascii_whitespace().next().unwrap_or("");
            let code: u16 = code_str.parse().map_err(|_| {
                Error::ConfigValidation(format!("invalid CGI Status header '{val}'"))
            })?;
            if !(200..=599).contains(&code) {
                return Err(Error::ConfigValidation(format!(
                    "CGI Status code {code} must be a final status in 200..=599"
                )));
            }
            status = StatusCode::from_u16(code).map_err(|_| {
                Error::ConfigValidation(format!("out-of-range CGI Status code {code}"))
            })?;
            continue;
        }
        let hdr_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
            Error::ConfigValidation(format!("invalid CGI response header name '{name}'"))
        })?;
        let hdr_val = HeaderValue::from_str(val).map_err(|_| {
            Error::ConfigValidation(format!("invalid CGI response header value for '{name}'"))
        })?;
        raw_headers.append(hdr_name, hdr_val);
    }

    let mut sanitized = HeaderMap::with_capacity(raw_headers.len());
    copy_end_to_end_headers(&raw_headers, &mut sanitized, false);
    Ok((status, sanitized))
}

fn append_capped_stderr(dst: &mut Vec<u8>, chunk: &[u8]) {
    let remaining = MAX_STDERR_LOG_BYTES.saturating_sub(dst.len());
    if remaining > 0 {
        let take = chunk.len().min(remaining);
        dst.extend_from_slice(&chunk[..take]);
    }
}

fn fastcgi_error_response(status: StatusCode, msg: &'static str) -> Response<GateBody> {
    let mut resp = Response::new(GateBody::full(Bytes::from_static(msg.as_bytes())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn fastcgi_uri_matches_path_plus_nonempty_query() {
        for input in ["http://demo.test?x=1", "/file.php?", "/a?a=%2F", "/", "/x"] {
            let uri = input.parse::<http::Uri>().expect("uri");
            let mut expected = uri.path().to_string();
            if let Some(q) = uri.query().filter(|q| !q.is_empty()) {
                expected.push('?');
                expected.push_str(q);
            }
            assert_eq!(fcgi_request_uri(&uri), expected);
        }
    }

    #[test]
    fn http_params_preserve_order_separators_and_exclusions() {
        let mut headers = http::HeaderMap::new();
        for (name, value) in [
            ("x-test", "first"),
            ("cookie", "a=1"),
            ("proxy", "ignored"),
            ("x_test", "ignored"),
            ("cookie", "b=2"),
            ("x-test", "second"),
            ("transfer-encoding", "chunked"),
            ("x-note", "one"),
        ] {
            headers.append(name, http::HeaderValue::from_static(value));
        }
        let mut encoded = BytesMut::new();
        encode_http_params(&headers, |name, value| {
            encode_fcgi_nv_pair(&mut encoded, name.as_bytes(), value.as_bytes());
        });
        let mut reference = BytesMut::new();
        for (name, value) in [
            ("HTTP_COOKIE", "a=1; b=2"),
            ("HTTP_X_NOTE", "one"),
            ("HTTP_X_TEST", "first, second"),
        ] {
            encode_fcgi_nv_pair(&mut reference, name.as_bytes(), value.as_bytes());
        }
        assert_eq!(encoded, reference);
    }

    #[tokio::test]
    async fn params_split_at_record_limit_and_replay_same_bytes() {
        let params = vec![0x42; FCGI_MAX_RECORD_PAYLOAD + 1];
        let mut wire = Vec::new();
        send_fcgi_request_bytes(&mut wire, 1, true, &params, &[])
            .await
            .expect("write");
        let mut again = Vec::new();
        send_fcgi_request_bytes(&mut again, 1, true, &params, &[])
            .await
            .expect("replay");
        assert_eq!(wire, again);
        let mut data = wire.as_slice();
        for (kind, len) in [
            (FCGI_BEGIN_REQUEST, 8),
            (FCGI_PARAMS, 65535),
            (FCGI_PARAMS, 1),
            (FCGI_PARAMS, 0),
            (FCGI_STDIN, 0),
        ] {
            assert_eq!(data[1], kind);
            assert_eq!(u16::from_be_bytes([data[4], data[5]]), len);
            data = &data[8 + usize::from(len) + usize::from(data[6])..];
        }
        assert_eq!(data, &[] as &[u8]);
    }

    #[test]
    fn stdout_shares_large_bodies_without_growing_header_scratch() {
        let mut record = b"Status: 201 Created\r\nX-Test: yep\r\n\r\n".to_vec();
        let offset = record.len();
        record.resize(FCGI_MAX_RECORD_PAYLOAD, 0xA5);
        let bytes = Bytes::from(record);
        let mut prefix = Vec::new();
        let parsed = parse_stdout_record(&mut prefix, bytes.clone(), 128)
            .expect("valid head")
            .expect("complete");
        assert_eq!(parsed.status, StatusCode::CREATED);
        assert_eq!(parsed.headers["x-test"], "yep");
        assert_eq!(prefix.capacity(), 0);
        assert_eq!(parsed.initial_body.as_ptr(), bytes[offset..].as_ptr());
        assert_eq!(parsed.initial_body, bytes[offset..]);
    }

    #[test]
    fn stdout_detaches_a_small_tail_and_limits_an_unfinished_head() {
        let large = format!("X-Pad: {}\r\n\r\nok", "a".repeat(8192));
        let bytes = Bytes::from(large);
        let end = bytes.len() - 6;
        let mut prefix = Vec::new();
        assert!(parse_stdout_record(&mut prefix, bytes.clone(), end - 1).is_err());
        let parsed = parse_stdout_record(&mut prefix, bytes.clone(), end)
            .expect("exact limit")
            .expect("complete");
        assert_eq!(&parsed.initial_body[..], b"ok");
        assert_ne!(parsed.initial_body.as_ptr(), bytes[end + 4..].as_ptr());
        assert!(
            parse_stdout_record(&mut prefix, Bytes::from_static(b"X: a"), 4)
                .expect("fits")
                .is_none()
        );
        assert!(parse_stdout_record(&mut prefix, Bytes::from_static(b"b"), 4).is_err());
        assert_eq!(prefix, b"X: a");
    }

    #[test]
    fn stdout_handles_every_split_in_headers_and_separators() {
        for separator in ["\r\n\r\n", "\n\n"] {
            let head = format!("X-Test: value{separator}");
            let record = Bytes::from(format!("{head}binary\0\n\nbody"));
            for split in 0..head.len() {
                let mut prefix = Vec::new();
                assert!(
                    parse_stdout_record(&mut prefix, record.slice(..split), 128)
                        .expect("partial")
                        .is_none()
                );
                let parsed = parse_stdout_record(&mut prefix, record.slice(split..), 128)
                    .expect("valid head")
                    .expect("complete");
                assert_eq!(parsed.headers["x-test"], "value");
                assert_eq!(&parsed.initial_body[..], b"binary\0\n\nbody");
                assert!(prefix.len() <= head.len());
            }
            let mut prefix = Vec::new();
            for (i, byte) in head.bytes().enumerate() {
                let parsed =
                    parse_stdout_record(&mut prefix, Bytes::from(vec![byte]), 128).expect("byte");
                assert_eq!(parsed.is_some(), i + 1 == head.len());
                if let Some(parsed) = parsed {
                    assert!(parsed.initial_body.is_empty());
                }
            }
        }
    }

    #[tokio::test]
    async fn stdout_end_without_headers_preserves_overload_and_fails_closed() {
        for status in [FCGI_REQUEST_COMPLETE, FCGI_OVERLOADED] {
            let record = [
                1,
                FCGI_END_REQUEST,
                0,
                1,
                0,
                8,
                0,
                0,
                0,
                0,
                0,
                0,
                status,
                0,
                0,
                0,
            ];
            let result = read_cgi_headers(&mut &record[..], 1, 128, "test").await;
            if status == FCGI_OVERLOADED {
                assert!(matches!(result, Err(CgiReadError::Overloaded)));
            } else {
                assert!(matches!(result, Err(CgiReadError::Invalid(_))));
            }
        }
    }

    fn pooled_runtime(addr: std::net::SocketAddr, max_connections: usize) -> Arc<FastCgiRuntime> {
        Arc::new(FastCgiRuntime::new(FastCgiRuntimeSpec {
            id: "test".into(),
            endpoint: FastCgiEndpoint::Tcp(addr.to_string()),
            ssrf: SsrfPolicy::default(),
            connect_timeout: Duration::from_secs(1),
            response_timeout: Duration::from_secs(1),
            max_connections,
            keep_conn: true,
            max_response_header_bytes: 8192,
            max_response_body_bytes: 8192,
        }))
    }

    impl FastCgiStream for tokio::io::DuplexStream {
        fn try_read_now(&self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::WouldBlock.into())
        }
    }

    fn test_response(
        runtime: &Arc<FastCgiRuntime>,
        initial: &'static [u8],
    ) -> (tokio::io::DuplexStream, watch::Sender<bool>, GateBody) {
        let (peer, stream) = tokio::io::duplex(128);
        let (tx, rx) = watch::channel(false);
        let permit = Arc::clone(&runtime.sem)
            .try_acquire_owned()
            .expect("permit");
        let body =
            runtime.response_body(Box::new(stream), 1, Bytes::from_static(initial), permit, rx);
        (peer, tx, body)
    }

    async fn assert_discarded(runtime: &FastCgiRuntime) {
        let _returned = tokio::time::timeout(Duration::from_secs(1), runtime.sem.acquire())
            .await
            .expect("producer still blocked")
            .expect("permit");
        assert_eq!(runtime.idle_pool.lock().expect("idle").len(), 0);
    }

    // The writer holds the bytes available without waiting. Further reads
    // come from the cursor. Each test uses the connection for one response.
    impl FastCgiStream for tokio::io::Join<std::io::Cursor<Vec<u8>>, Vec<u8>> {
        fn try_read_now(&self, buf: &mut [u8]) -> std::io::Result<usize> {
            let prefix = self.writer();
            if prefix.is_empty() {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            buf[..prefix.len()].copy_from_slice(prefix);
            Ok(prefix.len())
        }
    }

    fn split_reply(
        rt: &Arc<FastCgiRuntime>,
        wire: &[u8],
        split: usize,
        initial: &'static [u8],
        stop: bool,
    ) -> (GateBody, watch::Sender<bool>) {
        let (ready, rest) = wire.split_at(split);
        let stream = tokio::io::join(std::io::Cursor::new(rest.to_vec()), ready.to_vec());
        let permit = Arc::clone(&rt.sem).try_acquire_owned().expect("permit");
        let (tx, rx) = watch::channel(stop);
        let body = rt.response_body(Box::new(stream), 1, Bytes::from_static(initial), permit, rx);
        (body, tx)
    }

    #[tokio::test]
    async fn small_reply_handles_every_wire_split_including_padding() {
        for initial in [&b""[..], &b"abc"[..]] {
            let mut wire = Vec::new();
            if initial.is_empty() {
                write_single_fcgi_record(&mut wire, FCGI_STDOUT, 1, b"abc")
                    .await
                    .expect("data");
            }
            write_single_fcgi_record(&mut wire, FCGI_STDOUT, 1, b"")
                .await
                .expect("empty");
            write_single_fcgi_record(&mut wire, FCGI_END_REQUEST, 1, &[0; 8])
                .await
                .expect("end");
            for split in 0..=wire.len() {
                let rt = pooled_runtime(([127, 0, 0, 1], 0).into(), 1);
                let (body, _stop) = split_reply(&rt, &wire, split, initial, false);
                // Only the complete inline response can return the permit synchronously.
                assert_eq!(rt.sem.available_permits(), usize::from(split == wire.len()));
                assert_eq!(body.collect().await.expect("complete").to_bytes(), "abc");
                assert_eq!(rt.idle_pool.lock().expect("idle").len(), 1);
            }
        }
    }

    #[tokio::test]
    async fn tiny_reply_rejects_bad_framing_shutdown_and_limit_overrun() {
        let mut valid = Vec::new();
        write_single_fcgi_record(&mut valid, FCGI_STDOUT, 1, b"abc")
            .await
            .expect("data");
        write_single_fcgi_record(&mut valid, FCGI_END_REQUEST, 1, &[0; 8])
            .await
            .expect("end");
        for i in 0..9 {
            let mut rt = pooled_runtime(([127, 0, 0, 1], 0).into(), 1);
            let mut wire = valid.clone();
            match i {
                0 => wire[0] = 0,
                1 => wire[3] = 2,
                2 => wire[19] = 2,
                3 => wire[28] = 1,
                4 => wire.truncate(wire.len() - 1),
                5 => wire.push(0),
                6 => wire[22] = 1,
                7 => {
                    Arc::get_mut(&mut rt)
                        .expect("exclusive")
                        .max_response_body_bytes = 2;
                }
                _ => {}
            }
            let (body, _stop) = split_reply(&rt, &wire, wire.len(), b"", i == 8);
            assert!(body.collect().await.is_err(), "case {i}");
            assert_discarded(&rt).await;
        }
    }

    #[tokio::test]
    async fn mixed_prefetched_frames_keep_order_and_reuse_only_after_end() {
        let mut wire = Vec::new();
        for (kind, payload) in [
            (FCGI_STDOUT, &b"b"[..]),
            (FCGI_STDERR, b"log"),
            (FCGI_STDOUT, b"c"),
            (FCGI_END_REQUEST, &[0; 8]),
        ] {
            write_single_fcgi_record(&mut wire, kind, 1, payload)
                .await
                .expect("record");
        }
        let rt = pooled_runtime(([127, 0, 0, 1], 0).into(), 1);
        let (body, _stop) = split_reply(&rt, &wire, wire.len(), b"a", false);
        assert_eq!(rt.sem.available_permits(), 0);
        assert_eq!(body.collect().await.expect("complete").to_bytes(), "abc");
        assert_eq!(rt.idle_pool.lock().expect("idle").len(), 1);
    }

    #[tokio::test]
    async fn adaptive_window_stops_before_another_read_and_shutdown_never_waits() {
        for sizes in [
            &[1; 8][..],
            &[4096; 8],
            &[8192; 4],
            &[16384; 2],
            &[65535, 65535],
            &[16384, 16383, 65535],
            &[32768, 32768],
            &[1, 65535],
        ] {
            let mut rt = pooled_runtime(([127, 0, 0, 1], 0).into(), 1);
            Arc::get_mut(&mut rt)
                .expect("exclusive")
                .max_response_body_bytes = 1 << 20;
            let mut wire = Vec::new();
            for &size in sizes {
                write_single_fcgi_record(&mut wire, FCGI_STDOUT, 1, &vec![1; size])
                    .await
                    .expect("record");
            }
            let first_unread = wire.len();
            write_single_fcgi_record(&mut wire, FCGI_STDOUT, 1, b"unread")
                .await
                .expect("record");
            let mut stream = &wire[..];
            let (stop, mut shutdown) = watch::channel(false);
            let (pipe, mut body) = ResponsePipe::with_read_ahead(MAX_AHEAD);
            let mut stderr = Vec::new();
            {
                let transfer = rt.forward_body(&mut stream, 1, Bytes::new(), &pipe, &mut stderr);
                let mut future = std::pin::pin!(pipe.forward(&mut shutdown, transfer));
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(future.as_mut().poll(&mut cx).is_pending());
                stop.send(true).expect("signal");
                assert_eq!(future.poll(&mut cx), std::task::Poll::Ready(false));
            }
            drop(pipe);
            assert_eq!(stream, &wire[first_unread..]);
            for &size in sizes {
                let frame = body.frame().await.expect("frame").expect("data");
                assert_eq!(frame.into_data().expect("bytes").len(), size);
            }
            assert!(
                matches!(body.frame().await, Some(Err(BodyError::Transport(e))) if e == "forced shutdown")
            );
            assert!(body.frame().await.is_none());
        }
    }

    #[tokio::test]
    async fn probe_storage_drops_before_the_next_socket_read() {
        let owner: Arc<[u8]> = Arc::from([0xA5; SMALL_REPLY_PROBE]);
        let (mut peer, mut stream) = tokio::io::duplex(8);
        let mut reader = ReplyReader {
            prefix: Bytes::from_owner(Arc::clone(&owner)),
            stream: &mut stream,
        };
        let mut buf = [0; SMALL_REPLY_PROBE];
        reader.read_exact(&mut buf[..8]).await.expect("header");
        assert_eq!(Arc::strong_count(&owner), 2);
        reader.read_exact(&mut buf[8..]).await.expect("rest");
        assert_eq!(buf, [0xA5; SMALL_REPLY_PROBE]);
        assert_eq!(Arc::strong_count(&owner), 1);
        peer.write_all(b"!").await.expect("write");
        assert_eq!(reader.read_u8().await.expect("socket"), b'!');
    }

    #[tokio::test]
    async fn partial_next_headers_do_not_delay_the_current_frame() {
        let mut wire = Vec::new();
        write_single_fcgi_record(&mut wire, FCGI_STDOUT, 1, b"hello")
            .await
            .expect("data");
        let boundary = wire.len();
        write_single_fcgi_record(&mut wire, FCGI_END_REQUEST, 1, &[0; 8])
            .await
            .expect("end");
        for n in 0..=8 {
            let (mut peer, mut stream) = tokio::io::duplex(128);
            let (pipe, mut body) = ResponsePipe::with_read_ahead(MAX_AHEAD);
            let rt = pooled_runtime(([127, 0, 0, 1], 0).into(), 1);
            let (_stop, mut shutdown) = watch::channel(false);
            let mut stderr = Vec::new();
            let transfer = rt.forward_body(&mut stream, 1, Bytes::new(), &pipe, &mut stderr);
            let mut future = std::pin::pin!(pipe.forward(&mut shutdown, transfer));
            peer.write_all(&wire[..boundary + n])
                .await
                .expect("first write");
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(future.as_mut().poll(&mut cx).is_pending());
            let frame = tokio::time::timeout(Duration::from_secs(1), body.frame())
                .await
                .expect("must not wait for the next record")
                .expect("frame")
                .expect("data");
            assert_eq!(frame.into_data().expect("bytes"), "hello");
            peer.write_all(&wire[boundary + n..]).await.expect("rest");
            assert!(future.await);
        }
    }

    #[tokio::test]
    async fn alternating_record_sizes_survive_repeated_window_changes() {
        let mut rt = pooled_runtime(([127, 0, 0, 1], 0).into(), 1);
        let sizes = [
            8192, 7, 1, 65535, 1, 32768, 32767, 8193, 8192, 4095, 17, 8, 9, 10, 11, 12,
        ];
        Arc::get_mut(&mut rt)
            .expect("exclusive")
            .max_response_body_bytes = sizes.iter().sum::<usize>() * 4;
        let mut wire = Vec::new();
        let mut expected = Vec::new();
        for (i, size) in sizes.into_iter().cycle().take(sizes.len() * 4).enumerate() {
            let data = vec![u8::try_from(i).expect("index"); size];
            write_single_fcgi_record(&mut wire, FCGI_STDOUT, 1, &data)
                .await
                .expect("data");
            expected.extend_from_slice(&data);
        }
        write_single_fcgi_record(&mut wire, FCGI_END_REQUEST, 1, &[0; 8])
            .await
            .expect("end");
        let (body, _stop) = split_reply(&rt, &wire, SMALL_REPLY_PROBE, b"", false);
        let data = tokio::time::timeout(Duration::from_secs(2), body.collect())
            .await
            .expect("window made progress")
            .expect("body")
            .to_bytes();
        assert_eq!(data, expected);
        assert_eq!(rt.idle_pool.lock().expect("idle").len(), 1);
    }

    #[tokio::test]
    async fn disconnect_and_shutdown_return_permit_with_full_queue_or_partial_read() {
        for full in [false, true] {
            for shutdown in [false, true] {
                let mut rt = pooled_runtime(([127, 0, 0, 1], 0).into(), 1);
                Arc::get_mut(&mut rt).expect("exclusive").response_timeout =
                    Duration::from_secs(60);
                let (mut peer, stop, body) = test_response(&rt, b"first");
                if full {
                    write_single_fcgi_record(&mut peer, FCGI_STDOUT, 1, b"second")
                        .await
                        .expect("record");
                }
                peer.write_all(&[1, FCGI_STDOUT, 0, 1, 255, 255, 0, 0, 1])
                    .await
                    .expect("partial");
                tokio::task::yield_now().await;
                assert_eq!(rt.sem.available_permits(), 0);
                if shutdown {
                    stop.send(true).expect("stop");
                    assert_discarded(&rt).await;
                    assert!(body.collect().await.is_err());
                } else {
                    drop(body);
                    assert_discarded(&rt).await;
                }
                assert_eq!(peer.read(&mut [0; 1]).await.expect("peer"), 0);
            }
        }
    }

    #[tokio::test]
    async fn dropping_throttled_response_releases_upstream_during_sleep() {
        let rt = pooled_runtime(([127, 0, 0, 1], 0).into(), 1);
        let (mut peer, _stop, body) = test_response(&rt, b"first");
        let mut trailers = HeaderMap::new();
        trailers.insert("x-finished", HeaderValue::from_static("yes"));
        let (done, observed) = tokio::sync::oneshot::channel();
        let mut body = body
            .with_trailers(trailers)
            .with_rate_limit(1, 0)
            .with_observer(move |bytes| {
                let _ = done.send(bytes);
            });
        for _ in 0..3 {
            write_single_fcgi_record(&mut peer, FCGI_STDOUT, 1, b"next")
                .await
                .expect("record");
        }
        let first = body.frame().await.expect("first").expect("data");
        assert_eq!(first.into_data().expect("bytes"), "first");
        tokio::task::yield_now().await;
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(std::pin::pin!(body.frame()).poll(&mut cx).is_pending());
        drop(body);
        assert_eq!(observed.await.expect("observer"), 5);
        assert_discarded(&rt).await;
        assert_eq!(peer.read(&mut [0; 1]).await.expect("peer"), 0);
    }

    #[tokio::test]
    async fn slow_consumer_resumes_in_order_and_only_complete_response_is_pooled() {
        let mut rt = pooled_runtime(([127, 0, 0, 1], 0).into(), 1);
        let spec = Arc::get_mut(&mut rt).expect("exclusive");
        spec.max_response_body_bytes = 6;
        spec.response_timeout = Duration::from_millis(20);
        let (mut peer, _stop, body) = test_response(&rt, b"ab");
        for (kind, data) in [
            (FCGI_STDOUT, &b"cd"[..]),
            (FCGI_STDERR, b"log"),
            (FCGI_STDOUT, b"ef"),
            (FCGI_STDOUT, b""),
            (FCGI_END_REQUEST, &[0; 8]),
        ] {
            write_single_fcgi_record(&mut peer, kind, 1, data)
                .await
                .expect("record");
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(rt.sem.available_permits(), 0);
        assert_eq!(body.collect().await.expect("complete").to_bytes(), "abcdef");
        assert_eq!(rt.sem.available_permits(), 1);
        assert_eq!(rt.idle_pool.lock().expect("idle").len(), 1);
    }

    #[tokio::test]
    async fn body_limit_protocol_errors_truncation_and_timeout_never_pool() {
        for (initial, kind, id, data, too_large) in [
            (&b"abcd"[..], FCGI_STDOUT, 1, &b""[..], true),
            (b"ab", FCGI_STDOUT, 1, b"cd", true),
            (b"a", FCGI_END_REQUEST, 2, &[0; 8], false),
            (b"a", FCGI_END_REQUEST, 1, &[1; 8], false),
            (b"a", FCGI_END_REQUEST, 1, &[0; 7], false),
            (b"a", FCGI_STDOUT, 1, b"x", false),
            (b"a", FCGI_STDOUT, 1, b"", false),
        ] {
            let mut rt = pooled_runtime(([127, 0, 0, 1], 0).into(), 1);
            let spec = Arc::get_mut(&mut rt).expect("exclusive");
            spec.max_response_body_bytes = 3;
            spec.response_timeout = Duration::from_millis(20);
            let (mut peer, _stop, body) = test_response(&rt, initial);
            write_single_fcgi_record(&mut peer, kind, id, data)
                .await
                .expect("record");
            if data == b"x" {
                peer.shutdown().await.expect("truncate");
            }
            let err = body.collect().await.expect_err("must propagate error");
            assert_eq!(
                matches!(err, BodyError::BodyTooLarge { limit: 3 }),
                too_large
            );
            if !too_large && data.is_empty() {
                assert!(err.to_string().contains("timed out"));
            }
            assert_discarded(&rt).await;
        }
    }

    #[tokio::test]
    async fn fastcgi_burst_trims_oldest_and_checks_liveness_before_reuse() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("address");
        let rt = pooled_runtime(addr, 8);
        let mut peers = Vec::new();
        for _ in 0..8 {
            rt.checkin_stream(Box::new(TcpStream::connect(addr).await.expect("connect")));
            peers.push(listener.accept().await.expect("accept").0);
        }
        rt.sweep_idle(Instant::now() + BURST_GRACE.initial);
        assert_eq!(rt.idle_pool.lock().expect("idle").len(), 4);
        let mut buf = [0; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), peers[0].read(&mut buf))
                .await
                .expect("connection released")
                .expect("EOF"),
            0
        );

        // A stale, most recently returned stream must never win checkout.
        let stale = TcpStream::connect(addr).await.expect("connect");
        let mut peer = listener.accept().await.expect("accept").0;
        peer.write_all(b"!").await.expect("unexpected input");
        tokio::time::timeout(Duration::from_secs(1), stale.readable())
            .await
            .expect("notified")
            .expect("readable");
        rt.checkin_stream(Box::new(stale));
        let (mut stream, reused) = rt.checkout_or_dial().await.expect("checkout");
        assert!(reused);
        assert_eq!(rt.idle_pool.lock().expect("idle").len(), 3);
        stream.write_all(b"x").await.expect("write");
        tokio::time::timeout(Duration::from_secs(1), peers[7].read_exact(&mut buf))
            .await
            .expect("newest valid peer selected")
            .expect("read");
        assert_eq!(buf, *b"x");
    }

    #[tokio::test]
    async fn sweep_releases_only_expired_fastcgi_connections() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("address");
        let rt = pooled_runtime(addr, 1);
        rt.checkin_stream(Box::new(TcpStream::connect(addr).await.expect("connect")));
        let (mut peer, _) = listener.accept().await.expect("accept");
        rt.sweep_idle(Instant::now());
        assert_eq!(rt.idle_pool.lock().expect("idle").len(), 1);
        rt.sweep_idle(Instant::now() + FCGI_IDLE_TTL);
        assert!(rt.idle_pool.lock().expect("idle").is_empty());
        let mut buf = [0; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), peer.read(&mut buf))
                .await
                .expect("connection released")
                .expect("EOF"),
            0
        );
    }

    #[test]
    fn confines_script_filename_and_blocks_windows_devices_and_traversal() {
        let root = Path::new("/srv/www");
        let params = FastCgiRouteParams {
            root: root.to_path_buf(),
            index: Some("index.php".into()),
            split_path_info: true,
            verify_local_root: false,
        };

        let (sn, pi, sf) = resolve_confined_script_path(root, "/app/index.php/users/42", &params)
            .expect("split path info");
        assert_eq!(sn, "/app/index.php");
        assert_eq!(pi, "/users/42");
        assert!(sf.ends_with("index.php"));

        // Case-insensitive `.PHP` split_path_info (M-5).
        let (sn_up, pi_up, _) = resolve_confined_script_path(root, "/app/index.PHP/extra", &params)
            .expect("case-insensitive php split");
        assert_eq!(sn_up, "/app/index.PHP");
        assert_eq!(pi_up, "/extra");

        let (idx_sn, _, _) =
            resolve_confined_script_path(root, "/blog/", &params).expect("index append");
        assert_eq!(idx_sn, "/blog/index.php");

        for bad in [
            "/../etc/passwd",
            "/CON.php",
            "/NUL",
            "/app/file.php:$DATA",
            "/app/back\\slash.php",
            "/app/trailing.",
        ] {
            assert!(
                resolve_confined_script_path(root, bad, &params).is_err(),
                "expected {bad} to be rejected"
            );
        }
    }

    #[test]
    fn rejects_remote_unc_named_pipe_paths() {
        assert!(FastCgiEndpoint::parse(r"pipe:\\.\pipe\php-fpm").is_ok());
        assert!(FastCgiEndpoint::parse(r"pipe:\\10.0.0.5\pipe\php-fpm").is_err());
        assert!(FastCgiEndpoint::parse(r"pipe:\\.\pipe\..\evil").is_err());
        assert!(FastCgiEndpoint::parse(r"pipe:C:\Windows\System32\cmd.exe").is_err());
    }

    #[test]
    fn parses_cgi_headers_strips_hop_by_hop_and_rejects_1xx_status() {
        let raw = b"Status: 201 Created\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2";
        let (status, headers) = parse_cgi_header_block(raw).expect("parse");
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(headers.get("content-type").expect("ct"), "application/json");
        assert!(!headers.contains_key("transfer-encoding"));
        assert!(!headers.contains_key("connection"));
        assert_eq!(headers.get_all("set-cookie").iter().count(), 2);

        let bad_1xx = b"Status: 101 Switching Protocols\r\nContent-Type: text/plain";
        assert!(parse_cgi_header_block(bad_1xx).is_err());
    }

    #[test]
    fn encodes_short_and_long_fcgi_nv_pairs() {
        let mut buf = BytesMut::new();
        encode_fcgi_nv_pair(&mut buf, b"A", b"B");
        assert_eq!(&buf[..], &[1, 1, b'A', b'B']);

        buf.clear();
        let long_val = vec![b'x'; 200];
        encode_fcgi_nv_pair(&mut buf, b"K", &long_val);
        assert_eq!(buf[0], 1);
        assert_eq!(
            u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]),
            0x8000_0000 | 0x00c8
        );
        assert_eq!(buf.len(), 1 + 4 + 1 + 200);
    }
}
