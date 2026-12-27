//! 100% Pure Safe Rust **uWSGI**, **SCGI 1.0**, and **Memcached** gateway clients
//! (`#![forbid(unsafe_code)]`, zero C dependencies).
//!
//! # Security Invariants
//! - **SSRF & transport confinement**: `tcp:host:port` endpoints pass through [`SsrfPolicy`] with
//!   validated IP pinning (blocking private/loopback/link-local/metadata IPs by default unless
//!   explicitly allowlisted); `unix:/path` connects locally on Unix; `pipe:\\.\pipe\<name>`
//!   forbids remote UNC SMB paths on Windows.
//! - **CGI/WSGI header hygiene**: Incoming headers containing `_` are omitted from `HTTP_*`
//!   environment variables (preventing CGI header-spoofing collisions) and `Proxy` / `HTTP_PROXY`
//!   is unconditionally stripped (httpoxy CVE-2016-5385 defense).
//! - **Strict protocol framing & bounds**:
//!   - **uWSGI**: Validates `u16` total vars length (rejects overflow), enforces `max_response_header_bytes`
//!     and `max_response_body_bytes`, enforces final HTTP status codes `200..=599`, strips
//!     hop-by-hop headers, and supports bounded `Content-Length`, `Transfer-Encoding: chunked`,
//!     and EOF-delimited responses.
//!   - **SCGI 1.0**: Emits RFC-compliant netstrings with `CONTENT_LENGTH` strictly first and
//!     `SCGI=1`, rejecting embedded NUL bytes in keys/values and bounding total header size.
//!   - **Memcached**: Strictly validates keys (`1..=250` printable ASCII bytes `0x21..=0x7e`, zero
//!     whitespace/CR/LF/control bytes — preventing ASCII command injection), enforces `GET`/`HEAD`
//!     only (`405`), returns `404` on miss (for `error_page` fallback), verifies exact trailing
//!     `\r\nEND\r\n` before returning pooled sockets to the idle queue, and supports optional
//!     `gzip_flag` (`Content-Encoding: gzip`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use http::header::{
    ALLOW, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue,
};
use http::{HeaderMap, Method, Request, Response, StatusCode, Version};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, watch};

use crate::Error;
use crate::acl::{RequestVars, expand_request_vars};
use crate::body::{BodyError, GateBody, RequestBody};
use crate::fastcgi::{FastCgiEndpoint, parse_cgi_header_block};
use crate::handler::{ConnectionInfo, RequestMeta};
use crate::http_sec::IpNet;
use crate::proxy::{BURST_GRACE, IdleQueue, PoolMaintenance, copy_end_to_end_headers};
use crate::ssrf::{SsrfPolicy, resolve_and_validate_endpoint};

fn build_ssrf_policy(
    allow_private_ips: bool,
    allowed_cidrs: &[String],
) -> Result<SsrfPolicy, Error> {
    let parsed = allowed_cidrs
        .iter()
        .map(|c| IpNet::parse(c).map_err(Error::ConfigValidation))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SsrfPolicy {
        allow_private_ips,
        allowed_cidrs: parsed,
    })
}

/// Expands request variables in operator-configured gateway `params` and rejects NUL bytes.
pub fn resolve_gateway_params(
    extra_params: &BTreeMap<String, String>,
    vars: &RequestVars<'_>,
) -> Result<BTreeMap<String, String>, Error> {
    let mut resolved = BTreeMap::new();
    for (k, raw_v) in extra_params {
        if k.eq_ignore_ascii_case("CONTENT_LENGTH")
            || k.eq_ignore_ascii_case("SCGI")
            || k.eq_ignore_ascii_case("HTTP_PROXY")
        {
            continue;
        }
        let expanded = expand_request_vars(raw_v, vars);
        if k.is_empty() || k.bytes().any(|b| b == 0) || expanded.bytes().any(|b| b == 0) {
            return Err(Error::ConfigValidation(
                "gateway parameter key/value must be non-empty key with zero NUL bytes".into(),
            ));
        }
        resolved.insert(k.clone(), expanded);
    }
    Ok(resolved)
}

const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 2_000;
const DEFAULT_RESPONSE_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_MAX_CONNECTIONS: usize = 64;
const DEFAULT_MAX_RESPONSE_HEADER_BYTES: usize = 32 * 1024;
const DEFAULT_MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_MEMCACHED_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_SCGI_HEADER_BYTES: usize = 64 * 1024;
const MAX_MEMCACHED_KEY_BYTES: usize = 250;
const MAX_MEMCACHED_LINE_BYTES: usize = 512;
const MEMCACHED_IDLE_TTL: Duration = Duration::from_secs(60);

const fn default_connect_timeout_ms() -> u64 {
    DEFAULT_CONNECT_TIMEOUT_MS
}
const fn default_response_timeout_ms() -> u64 {
    DEFAULT_RESPONSE_TIMEOUT_MS
}
const fn default_max_connections() -> usize {
    DEFAULT_MAX_CONNECTIONS
}
const fn default_max_response_header_bytes() -> usize {
    DEFAULT_MAX_RESPONSE_HEADER_BYTES
}
const fn default_max_response_body_bytes() -> usize {
    DEFAULT_MAX_RESPONSE_BODY_BYTES
}
const fn default_memcached_max_body_bytes() -> usize {
    DEFAULT_MEMCACHED_MAX_BODY_BYTES
}
const fn default_true() -> bool {
    true
}

/// Declarative uWSGI upstream configuration (`[[uwsgi_upstreams]]`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UwsgiUpstreamConfig {
    /// Unique uWSGI upstream identifier.
    pub id: String,
    /// Endpoint (`"tcp:127.0.0.1:3031"`, `"unix:/run/uwsgi/app.sock"`, or `"pipe:\\\\.\\pipe\\uwsgi"`).
    pub endpoint: String,
    /// Allow dialing private/loopback/link-local IPs for `tcp:` endpoints (default `false`).
    #[serde(default)]
    pub allow_private_ips: bool,
    /// Explicitly allowlisted CIDR blocks for `tcp:` endpoints.
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    /// Dial timeout in milliseconds (default `2000`).
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// End-to-end request/response timeout in milliseconds (default `30000`).
    #[serde(default = "default_response_timeout_ms")]
    pub response_timeout_ms: u64,
    /// Maximum concurrent in-flight uWSGI requests (default `64`).
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Maximum response HTTP header block bytes (default `32 KiB`).
    #[serde(default = "default_max_response_header_bytes")]
    pub max_response_header_bytes: usize,
    /// Maximum response body bytes (default `64 MiB`).
    #[serde(default = "default_max_response_body_bytes")]
    pub max_response_body_bytes: usize,
}

/// Declarative SCGI 1.0 upstream configuration (`[[scgi_upstreams]]`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScgiUpstreamConfig {
    /// Unique SCGI upstream identifier.
    pub id: String,
    /// Endpoint (`"tcp:127.0.0.1:4000"`, `"unix:/run/scgi/app.sock"`, or `"pipe:\\\\.\\pipe\\scgi"`).
    pub endpoint: String,
    /// Allow dialing private/loopback/link-local IPs for `tcp:` endpoints (default `false`).
    #[serde(default)]
    pub allow_private_ips: bool,
    /// Explicitly allowlisted CIDR blocks for `tcp:` endpoints.
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    /// Dial timeout in milliseconds (default `2000`).
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// End-to-end request/response timeout in milliseconds (default `30000`).
    #[serde(default = "default_response_timeout_ms")]
    pub response_timeout_ms: u64,
    /// Maximum concurrent in-flight SCGI requests (default `64`).
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Maximum response CGI/HTTP header block bytes (default `32 KiB`).
    #[serde(default = "default_max_response_header_bytes")]
    pub max_response_header_bytes: usize,
    /// Maximum response body bytes (default `64 MiB`).
    #[serde(default = "default_max_response_body_bytes")]
    pub max_response_body_bytes: usize,
}

/// Declarative Memcached upstream configuration (`[[memcached_upstreams]]`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemcachedUpstreamConfig {
    /// Unique Memcached upstream identifier.
    pub id: String,
    /// Endpoint (`"tcp:127.0.0.1:11211"`, `"unix:/run/memcached.sock"`, or `"pipe:\\\\.\\pipe\\memcached"`).
    pub endpoint: String,
    /// Allow dialing private/loopback/link-local IPs for `tcp:` endpoints (default `false`).
    #[serde(default)]
    pub allow_private_ips: bool,
    /// Explicitly allowlisted CIDR blocks for `tcp:` endpoints.
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    /// Dial timeout in milliseconds (default `2000`).
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// End-to-end get command timeout in milliseconds (default `30000`).
    #[serde(default = "default_response_timeout_ms")]
    pub response_timeout_ms: u64,
    /// Maximum concurrent Memcached requests (default `64`).
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Pool and reuse idle TCP/UDS connections (default `true`).
    #[serde(default = "default_true")]
    pub keepalive: bool,
    /// Maximum cached value payload bytes accepted from Memcached (default `16 MiB`).
    #[serde(default = "default_memcached_max_body_bytes")]
    pub max_response_body_bytes: usize,
}

trait GatewayStream: AsyncRead + AsyncWrite + Unpin + Send {
    fn try_read_now(&self, buf: &mut [u8]) -> std::io::Result<usize>;

    fn is_stale_idle(&self) -> bool {
        !matches!(
            self.try_read_now(&mut [0; 1]),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock
        )
    }
}

impl GatewayStream for TcpStream {
    fn try_read_now(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.try_read(buf)
    }
}

#[cfg(unix)]
impl GatewayStream for tokio::net::UnixStream {
    fn try_read_now(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.try_read(buf)
    }
}

#[cfg(windows)]
impl GatewayStream for tokio::net::windows::named_pipe::NamedPipeClient {
    fn try_read_now(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.try_read(buf)
    }
}

type BoxedGatewayStream = Box<dyn GatewayStream>;

async fn dial_gateway_endpoint(
    endpoint: &FastCgiEndpoint,
    ssrf: &SsrfPolicy,
    connect_timeout: Duration,
) -> Result<BoxedGatewayStream, Error> {
    match endpoint {
        FastCgiEndpoint::Tcp(addr_str) => {
            let addrs = resolve_and_validate_endpoint(addr_str, ssrf).await?;
            let target = *addrs.first().ok_or_else(|| {
                Error::ConfigValidation(format!("gateway endpoint '{addr_str}' resolved no IPs"))
            })?;
            let stream = tokio::time::timeout(connect_timeout, TcpStream::connect(target))
                .await
                .map_err(|_| Error::Io {
                    context: format!("connecting to gateway TCP endpoint '{addr_str}'"),
                    source: std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "gateway connect timeout",
                    ),
                })?
                .map_err(|source| Error::Io {
                    context: format!("connecting to gateway TCP endpoint '{addr_str}'"),
                    source,
                })?;
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream))
        }
        FastCgiEndpoint::Unix(path) => {
            #[cfg(unix)]
            {
                let stream =
                    tokio::time::timeout(connect_timeout, tokio::net::UnixStream::connect(path))
                        .await
                        .map_err(|_| Error::Io {
                            context: format!(
                                "connecting to gateway Unix socket '{}'",
                                path.display()
                            ),
                            source: std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "gateway Unix socket connect timeout",
                            ),
                        })?
                        .map_err(|source| Error::Io {
                            context: format!(
                                "connecting to gateway Unix socket '{}'",
                                path.display()
                            ),
                            source,
                        })?;
                Ok(Box::new(stream))
            }
            #[cfg(not(unix))]
            {
                Err(Error::ConfigValidation(format!(
                    "Unix socket gateway endpoint '{}' is not supported on this platform",
                    path.display()
                )))
            }
        }
        FastCgiEndpoint::NamedPipe(pipe_name) => {
            #[cfg(windows)]
            {
                use tokio::net::windows::named_pipe::ClientOptions;
                let pipe = ClientOptions::new()
                    .open(pipe_name)
                    .map_err(|source| Error::Io {
                        context: format!("opening gateway Windows Named Pipe '{pipe_name}'"),
                        source,
                    })?;
                Ok(Box::new(pipe))
            }
            #[cfg(not(windows))]
            {
                Err(Error::ConfigValidation(format!(
                    "Windows Named Pipe gateway endpoint '{pipe_name}' is only supported on Windows"
                )))
            }
        }
    }
}

/// Builds sanitized RFC 3875 / WSGI / SCGI environment key-value pairs from an HTTP request.
///
/// Enforces:
/// - `CONTENT_LENGTH` is always placed first (required by SCGI 1.0).
/// - Underscore header names are excluded from `HTTP_*` (anti-spoofing).
/// - `Proxy` / `HTTP_PROXY` is unconditionally stripped (httpoxy CVE-2016-5385).
/// - Operator `resolved_params` reject NUL bytes and cannot override `CONTENT_LENGTH`, `SCGI`, or
///   `HTTP_PROXY`.
#[allow(clippy::too_many_lines)]
pub fn build_gateway_env(
    conn: &ConnectionInfo,
    meta: &RequestMeta,
    parts: &http::request::Parts,
    content_length: usize,
    resolved_params: &BTreeMap<String, String>,
) -> Result<Vec<(String, String)>, Error> {
    let mut env: Vec<(String, String)> = Vec::with_capacity(24 + parts.headers.len());

    // SCGI 1.0 requires `CONTENT_LENGTH` as the very first entry.
    env.push(("CONTENT_LENGTH".to_string(), content_length.to_string()));
    env.push(("SCGI".to_string(), "1".to_string()));
    env.push((
        "REQUEST_METHOD".to_string(),
        parts.method.as_str().to_string(),
    ));

    let effective_path = if parts.uri.path() == meta.normalized_path {
        meta.forwarded_path.as_str()
    } else {
        parts.uri.path()
    };
    let raw_query = parts.uri.query().unwrap_or("");
    let mut request_uri = effective_path.to_owned();
    if !raw_query.is_empty() {
        request_uri.push('?');
        request_uri.push_str(raw_query);
    }
    env.push(("REQUEST_URI".to_string(), request_uri));
    env.push(("PATH_INFO".to_string(), effective_path.to_owned()));
    env.push(("SCRIPT_NAME".to_string(), String::new()));
    env.push(("QUERY_STRING".to_string(), raw_query.to_string()));

    let ct = parts
        .headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    env.push(("CONTENT_TYPE".to_string(), ct.to_string()));

    let proto = match parts.version {
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    };
    env.push(("SERVER_PROTOCOL".to_string(), proto.to_string()));
    env.push(("SERVER_NAME".to_string(), meta.host.clone()));
    env.push((
        "SERVER_PORT".to_string(),
        conn.local_addr.port().to_string(),
    ));
    env.push(("REMOTE_ADDR".to_string(), conn.peer_addr.ip().to_string()));
    env.push(("REMOTE_PORT".to_string(), conn.peer_addr.port().to_string()));
    if conn.tls.is_some() {
        env.push(("HTTPS".to_string(), "on".to_string()));
        env.push(("wsgi.url_scheme".to_string(), "https".to_string()));
    } else {
        env.push(("wsgi.url_scheme".to_string(), "http".to_string()));
    }
    env.push(("GATEWAY_INTERFACE".to_string(), "CGI/1.1".to_string()));
    env.push(("SERVER_SOFTWARE".to_string(), "GateAegis".to_string()));

    // RFC 9110 header joining into `HTTP_*`, filtering `_` names and `Proxy` (httpoxy).
    let mut grouped: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for (name, value) in &parts.headers {
        let lower = name.as_str();
        if lower.contains('_')
            || lower == "proxy"
            || lower == "content-length"
            || lower == "content-type"
        {
            continue;
        }
        let Ok(val_str) = value.to_str() else {
            continue;
        };
        let mut key = String::with_capacity(5 + lower.len());
        key.push_str("HTTP_");
        for b in lower.bytes() {
            if b == b'-' {
                key.push('_');
            } else {
                key.push(char::from(b.to_ascii_uppercase()));
            }
        }
        grouped.entry(key).or_default().push(val_str);
    }
    for (k, vals) in grouped {
        let sep = if k == "HTTP_COOKIE" { "; " } else { ", " };
        env.push((k, vals.join(sep)));
    }

    // Apply operator-configured extra params (overriding matching keys except CONTENT_LENGTH/SCGI/HTTP_PROXY).
    for (k, val) in resolved_params {
        if k.eq_ignore_ascii_case("CONTENT_LENGTH")
            || k.eq_ignore_ascii_case("SCGI")
            || k.eq_ignore_ascii_case("HTTP_PROXY")
        {
            continue;
        }
        if k.is_empty() || k.bytes().any(|b| b == 0) || val.bytes().any(|b| b == 0) {
            return Err(Error::ConfigValidation(
                "gateway parameter key/value must not contain NUL bytes".into(),
            ));
        }
        if let Some(existing) = env.iter_mut().find(|(ek, _)| ek == k) {
            existing.1.clone_from(val);
        } else {
            env.push((k.clone(), val.clone()));
        }
    }

    Ok(env)
}

/// Encodes a uWSGI binary packet header (`[modifier1: u8][datasize: u16 LE][modifier2: u8]`)
/// followed by little-endian length-prefixed `[klen: u16][key][vlen: u16][val]` vars.
///
/// Fails closed if any key/value or total payload exceeds `u16::MAX` (65,535 bytes).
pub fn encode_uwsgi_packet(
    modifier1: u8,
    modifier2: u8,
    vars: &[(String, String)],
) -> Result<Bytes, Error> {
    let mut vars_len: usize = 0;
    for (k, v) in vars {
        if k.len() > usize::from(u16::MAX) || v.len() > usize::from(u16::MAX) {
            return Err(Error::ConfigValidation(
                "uWSGI var key or value exceeds 65535 bytes".into(),
            ));
        }
        vars_len = vars_len
            .checked_add(4 + k.len() + v.len())
            .ok_or_else(|| Error::ConfigValidation("uWSGI vars length overflow".into()))?;
        if vars_len > usize::from(u16::MAX) {
            return Err(Error::ConfigValidation(
                "uWSGI total vars payload exceeds 65535-byte packet limit".into(),
            ));
        }
    }
    let datasize = u16::try_from(vars_len)
        .map_err(|_| Error::ConfigValidation("uWSGI total vars payload exceeds u16::MAX".into()))?;
    let mut out = BytesMut::with_capacity(4 + vars_len);
    out.put_u8(modifier1);
    out.put_u16_le(datasize);
    out.put_u8(modifier2);
    for (k, v) in vars {
        let klen = u16::try_from(k.len())
            .map_err(|_| Error::ConfigValidation("uWSGI var key exceeds u16::MAX".into()))?;
        let vlen = u16::try_from(v.len())
            .map_err(|_| Error::ConfigValidation("uWSGI var value exceeds u16::MAX".into()))?;
        out.put_u16_le(klen);
        out.put_slice(k.as_bytes());
        out.put_u16_le(vlen);
        out.put_slice(v.as_bytes());
    }
    Ok(out.freeze())
}

/// Encodes an SCGI 1.0 netstring header block (`<decimal_len>:<k\0v\0...>,`).
///
/// Enforces SCGI 1.0 invariants:
/// - `CONTENT_LENGTH` MUST be the first entry.
/// - `SCGI` MUST be present with value `"1"`.
/// - No embedded NUL bytes in keys or values.
/// - Total payload bounded by `MAX_SCGI_HEADER_BYTES` (64 KiB).
pub fn encode_scgi_netstring(vars: &[(String, String)]) -> Result<Bytes, Error> {
    let Some((first_k, _)) = vars.first() else {
        return Err(Error::ConfigValidation(
            "SCGI header list must not be empty".into(),
        ));
    };
    if first_k != "CONTENT_LENGTH" {
        return Err(Error::ConfigValidation(
            "SCGI 1.0 requires CONTENT_LENGTH as the first header".into(),
        ));
    }
    if !vars.iter().any(|(k, v)| k == "SCGI" && v == "1") {
        return Err(Error::ConfigValidation(
            "SCGI 1.0 requires SCGI=1 header".into(),
        ));
    }

    let mut payload_len: usize = 0;
    for (k, v) in vars {
        if k.is_empty() || k.bytes().any(|b| b == 0) || v.bytes().any(|b| b == 0) {
            return Err(Error::ConfigValidation(
                "SCGI header key/value must be non-empty key with zero embedded NUL bytes".into(),
            ));
        }
        payload_len = payload_len
            .checked_add(k.len() + 1 + v.len() + 1)
            .ok_or_else(|| Error::ConfigValidation("SCGI header length overflow".into()))?;
        if payload_len > MAX_SCGI_HEADER_BYTES {
            return Err(Error::ConfigValidation(format!(
                "SCGI netstring header block exceeds {MAX_SCGI_HEADER_BYTES}-byte cap"
            )));
        }
    }

    let len_str = payload_len.to_string();
    let mut out = BytesMut::with_capacity(len_str.len() + 2 + payload_len);
    out.put_slice(len_str.as_bytes());
    out.put_u8(b':');
    for (k, v) in vars {
        out.put_slice(k.as_bytes());
        out.put_u8(0);
        out.put_slice(v.as_bytes());
        out.put_u8(0);
    }
    out.put_u8(b',');
    Ok(out.freeze())
}

/// Validates a Memcached ASCII protocol key (`1..=250` printable ASCII bytes `0x21..=0x7e`,
/// rejecting spaces, CR, LF, NUL, and control/non-ASCII bytes to prevent command injection).
pub fn validate_memcached_key(key: &str) -> Result<&str, Error> {
    if key.is_empty() || key.len() > MAX_MEMCACHED_KEY_BYTES {
        return Err(Error::ConfigValidation(format!(
            "Memcached key length must be within 1..={MAX_MEMCACHED_KEY_BYTES} bytes"
        )));
    }
    if !key.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(Error::ConfigValidation(
            "Memcached key contains forbidden whitespace, control, or non-ASCII bytes".into(),
        ));
    }
    Ok(key)
}

/// Parses a Memcached `VALUE <key> <flags> <bytes>` header line (without trailing `\r\n`).
///
/// Returns `(key, flags, byte_len)`.
pub fn parse_memcached_value_line(line: &str) -> Result<(&str, u32, usize), Error> {
    let mut parts = line.split(' ');
    if parts.next() != Some("VALUE") {
        return Err(Error::ConfigValidation(
            "expected Memcached VALUE response line".into(),
        ));
    }
    let key = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::ConfigValidation("missing key in Memcached VALUE line".into()))?;
    let flags_str = parts
        .next()
        .ok_or_else(|| Error::ConfigValidation("missing flags in Memcached VALUE line".into()))?;
    let bytes_str = parts
        .next()
        .ok_or_else(|| Error::ConfigValidation("missing length in Memcached VALUE line".into()))?;
    if parts.next().is_some() {
        return Err(Error::ConfigValidation(
            "unexpected trailing token in Memcached VALUE line".into(),
        ));
    }
    let flags: u32 = flags_str
        .parse()
        .map_err(|_| Error::ConfigValidation("invalid Memcached VALUE flags".into()))?;
    let len: usize = bytes_str
        .parse()
        .map_err(|_| Error::ConfigValidation("invalid Memcached VALUE byte length".into()))?;
    Ok((key, flags, len))
}

/// Parsed HTTP/1.x or CGI response head from a uWSGI or SCGI backend.
#[derive(Debug)]
pub struct ParsedGatewayHead {
    /// Validated final HTTP status code (`200..=599`).
    pub status: StatusCode,
    /// Sanitized end-to-end HTTP response headers (hop-by-hop headers stripped).
    pub headers: HeaderMap,
    /// Explicit `Content-Length` declared by backend, if valid and present.
    pub content_length: Option<usize>,
    /// True if backend declared `Transfer-Encoding: chunked`.
    pub is_chunked: bool,
}

fn find_header_split(buf: &[u8]) -> Option<(usize, usize)> {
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

/// Parses an HTTP/1.x response head (`HTTP/1.x <status> <reason>\r\n...`) emitted by a uWSGI
/// application (or SCGI app emitting HTTP status lines), enforcing `200..=599` status codes and
/// stripping hop-by-hop headers.
pub fn parse_http_gateway_head(raw: &[u8]) -> Result<ParsedGatewayHead, Error> {
    let text = core::str::from_utf8(raw).map_err(|_| {
        Error::ConfigValidation("gateway HTTP response headers are not valid UTF-8".into())
    })?;
    let mut lines = text.split('\n');
    let first_line = lines
        .next()
        .map(|l| l.trim_end_matches('\r'))
        .ok_or_else(|| Error::ConfigValidation("empty gateway HTTP response head".into()))?;

    let mut status_parts = first_line.split_ascii_whitespace();
    let version_tok = status_parts.next().ok_or_else(|| {
        Error::ConfigValidation("missing HTTP version in gateway status line".into())
    })?;
    if !version_tok.starts_with("HTTP/1.") {
        return Err(Error::ConfigValidation(format!(
            "unsupported gateway HTTP response version '{version_tok}'"
        )));
    }
    let code_tok = status_parts.next().ok_or_else(|| {
        Error::ConfigValidation("missing status code in gateway status line".into())
    })?;
    let code: u16 = code_tok.parse().map_err(|_| {
        Error::ConfigValidation(format!("invalid gateway HTTP status code '{code_tok}'"))
    })?;
    if !(200..=599).contains(&code) {
        return Err(Error::ConfigValidation(format!(
            "gateway HTTP status code {code} must be in 200..=599"
        )));
    }
    let status = StatusCode::from_u16(code)
        .map_err(|_| Error::ConfigValidation(format!("out-of-range status code {code}")))?;

    let mut raw_headers = HeaderMap::new();
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;

    for raw_line in lines {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let Some((name_s, val_s)) = line.split_once(':') else {
            return Err(Error::ConfigValidation(
                "malformed gateway response header without ':'".into(),
            ));
        };
        if name_s.is_empty() || name_s.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(Error::ConfigValidation(
                "invalid whitespace in gateway response header name".into(),
            ));
        }
        let name = name_s;
        let val = val_s.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if !val.eq_ignore_ascii_case("chunked") {
                return Err(Error::ConfigValidation(format!(
                    "unsupported gateway Transfer-Encoding '{val}'"
                )));
            }
            is_chunked = true;
            continue;
        }
        if name.eq_ignore_ascii_case("content-length") {
            let parsed = val.parse::<usize>().map_err(|_| {
                Error::ConfigValidation(format!("invalid gateway Content-Length '{val}'"))
            })?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(Error::ConfigValidation(
                    "conflicting duplicate Content-Length headers from gateway".into(),
                ));
            }
            content_length = Some(parsed);
        }
        let hdr_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
            Error::ConfigValidation(format!("invalid gateway response header name '{name}'"))
        })?;
        let hdr_val = HeaderValue::from_str(val).map_err(|_| {
            Error::ConfigValidation(format!(
                "invalid gateway response header value for '{name}'"
            ))
        })?;
        raw_headers.append(hdr_name, hdr_val);
    }

    if is_chunked && content_length.is_some() {
        return Err(Error::ConfigValidation(
            "gateway response contained both Transfer-Encoding and Content-Length".into(),
        ));
    }

    let mut sanitized = HeaderMap::with_capacity(raw_headers.len());
    copy_end_to_end_headers(&raw_headers, &mut sanitized, false);
    if is_chunked {
        sanitized.remove(CONTENT_LENGTH);
    }

    Ok(ParsedGatewayHead {
        status,
        headers: sanitized,
        content_length,
        is_chunked,
    })
}

/// Parses an SCGI response head (accepting standard CGI `Status:` headers via
/// [`parse_cgi_header_block`] OR an HTTP/1.x status line if the backend emits one).
pub fn parse_scgi_response_head(raw: &[u8]) -> Result<ParsedGatewayHead, Error> {
    if raw.starts_with(b"HTTP/1.") {
        return parse_http_gateway_head(raw);
    }
    // Check for forbidden `Transfer-Encoding` BEFORE `parse_cgi_header_block` strips hop-by-hop
    // headers so a chunked/encoded CGI-mode SCGI response is never silently treated as raw bytes.
    if let Ok(text) = core::str::from_utf8(raw) {
        for raw_line in text.split('\n') {
            let line = raw_line.trim_end_matches('\r');
            if let Some((name, _)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("transfer-encoding")
            {
                return Err(Error::ConfigValidation(
                    "SCGI CGI-mode response must not include Transfer-Encoding".into(),
                ));
            }
        }
    }
    let (status, headers) = parse_cgi_header_block(raw)?;
    if headers.contains_key(http::header::TRANSFER_ENCODING) {
        return Err(Error::ConfigValidation(
            "SCGI CGI-mode response must not include Transfer-Encoding".into(),
        ));
    }
    let mut content_length: Option<usize> = None;
    for val in headers.get_all(CONTENT_LENGTH) {
        let s = val.to_str().map_err(|_| {
            Error::ConfigValidation("non-UTF8 Content-Length in SCGI response".into())
        })?;
        let parsed = s.trim().parse::<usize>().map_err(|_| {
            Error::ConfigValidation(format!("invalid SCGI response Content-Length '{s}'"))
        })?;
        if let Some(prev) = content_length
            && prev != parsed
        {
            return Err(Error::ConfigValidation(
                "conflicting duplicate Content-Length headers from SCGI backend".into(),
            ));
        }
        content_length = Some(parsed);
    }
    Ok(ParsedGatewayHead {
        status,
        headers,
        content_length,
        is_chunked: false,
    })
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body stream from `initial` + `stream` into
/// contiguous [`Bytes`], strictly enforcing `max_body_bytes`.
async fn read_chunked_body_bounded<R: AsyncRead + Unpin>(
    stream: &mut R,
    initial: &[u8],
    max_body_bytes: usize,
) -> Result<Bytes, Error> {
    let mut buf = BytesMut::from(initial);
    let mut out = BytesMut::new();
    let mut tmp = vec![0u8; 4096];

    loop {
        // 1. Read chunk-size line ending in `\r\n`.
        let crlf_pos = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() > 256 {
                return Err(Error::ConfigValidation(
                    "gateway chunk-size line exceeded 256 bytes".into(),
                ));
            }
            let n = stream.read(&mut tmp).await.map_err(|source| Error::Io {
                context: "reading gateway chunk size".into(),
                source,
            })?;
            if n == 0 {
                return Err(Error::ConfigValidation(
                    "unexpected EOF reading gateway chunked response".into(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = core::str::from_utf8(&buf[..crlf_pos])
            .map_err(|_| Error::ConfigValidation("non-UTF8 gateway chunk size".into()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() {
            return Err(Error::ConfigValidation("empty gateway chunk size".into()));
        }
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| {
            Error::ConfigValidation(format!("invalid gateway chunk size '{size_hex}'"))
        })?;
        let _ = buf.split_to(crlf_pos + 2);

        if chunk_len == 0 {
            // Consume optional trailers until terminating `\r\n`.
            loop {
                if buf.starts_with(b"\r\n") {
                    return Ok(out.freeze());
                }
                if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let _ = buf.split_to(end + 4);
                    return Ok(out.freeze());
                }
                if buf.len() > 8192 {
                    return Err(Error::ConfigValidation(
                        "gateway chunked trailers exceeded 8 KiB".into(),
                    ));
                }
                let n = stream.read(&mut tmp).await.map_err(|source| Error::Io {
                    context: "reading gateway chunked trailer".into(),
                    source,
                })?;
                if n == 0 {
                    return Err(Error::ConfigValidation(
                        "unexpected EOF before terminating gateway chunked CRLF".into(),
                    ));
                }
                buf.extend_from_slice(&tmp[..n]);
            }
        }

        if out.len().saturating_add(chunk_len) > max_body_bytes {
            return Err(Error::ConfigValidation(
                "gateway chunked response exceeded max_response_body_bytes".into(),
            ));
        }

        // 2. Read `chunk_len` payload bytes + trailing `\r\n`.
        let needed = chunk_len
            .checked_add(2)
            .ok_or_else(|| Error::ConfigValidation("gateway chunk size overflow".into()))?;
        while buf.len() < needed {
            let n = stream.read(&mut tmp).await.map_err(|source| Error::Io {
                context: "reading gateway chunk payload".into(),
                source,
            })?;
            if n == 0 {
                return Err(Error::ConfigValidation(
                    "truncated gateway chunk payload".into(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let chunk_and_crlf = buf.split_to(needed);
        if &chunk_and_crlf[chunk_len..] != b"\r\n" {
            return Err(Error::ConfigValidation(
                "gateway chunk payload missing trailing CRLF".into(),
            ));
        }
        out.extend_from_slice(&chunk_and_crlf[..chunk_len]);
    }
}

#[allow(clippy::too_many_lines)]
async fn read_gateway_response<R: AsyncRead + Unpin>(
    stream: &mut R,
    max_header_bytes: usize,
    max_body_bytes: usize,
    is_head_request: bool,
    parse_head: fn(&[u8]) -> Result<ParsedGatewayHead, Error>,
) -> Result<Response<GateBody>, Error> {
    let mut head_buf = Vec::with_capacity(1024);
    let mut tmp = vec![0u8; 4096];

    let (header_end, delim_len) = loop {
        if let Some(found) = find_header_split(&head_buf) {
            break found;
        }
        if head_buf.len() >= max_header_bytes {
            return Err(Error::ConfigValidation(
                "gateway response headers exceeded max_response_header_bytes".into(),
            ));
        }
        let remaining = max_header_bytes.saturating_sub(head_buf.len());
        let to_read = remaining.min(tmp.len());
        let n = stream
            .read(&mut tmp[..to_read])
            .await
            .map_err(|source| Error::Io {
                context: "reading gateway response headers".into(),
                source,
            })?;
        if n == 0 {
            return Err(Error::ConfigValidation(
                "gateway closed connection before sending response headers".into(),
            ));
        }
        head_buf.extend_from_slice(&tmp[..n]);
    };

    let parsed = parse_head(&head_buf[..header_end])?;
    let body_prefix = &head_buf[header_end + delim_len..];

    let body_bytes = if is_head_request
        || parsed.status == StatusCode::NO_CONTENT
        || parsed.status == StatusCode::NOT_MODIFIED
    {
        Bytes::new()
    } else if parsed.is_chunked {
        read_chunked_body_bounded(stream, body_prefix, max_body_bytes).await?
    } else if let Some(expected_len) = parsed.content_length {
        if expected_len > max_body_bytes {
            return Err(Error::ConfigValidation(
                "gateway response Content-Length exceeded max_response_body_bytes".into(),
            ));
        }
        if body_prefix.len() > expected_len {
            Bytes::copy_from_slice(&body_prefix[..expected_len])
        } else {
            let mut out = BytesMut::with_capacity(expected_len);
            out.extend_from_slice(body_prefix);
            let mut remaining = expected_len - out.len();
            while remaining > 0 {
                let take = remaining.min(tmp.len());
                let n = stream
                    .read(&mut tmp[..take])
                    .await
                    .map_err(|source| Error::Io {
                        context: "reading gateway response body".into(),
                        source,
                    })?;
                if n == 0 {
                    return Err(Error::ConfigValidation(
                        "gateway closed connection before sending full Content-Length body".into(),
                    ));
                }
                out.extend_from_slice(&tmp[..n]);
                remaining -= n;
            }
            out.freeze()
        }
    } else {
        if body_prefix.len() > max_body_bytes {
            return Err(Error::ConfigValidation(
                "gateway response body exceeded max_response_body_bytes".into(),
            ));
        }
        let mut out = BytesMut::from(body_prefix);
        loop {
            let n = stream.read(&mut tmp).await.map_err(|source| Error::Io {
                context: "reading gateway EOF-delimited body".into(),
                source,
            })?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > max_body_bytes {
                return Err(Error::ConfigValidation(
                    "gateway response body exceeded max_response_body_bytes".into(),
                ));
            }
            out.extend_from_slice(&tmp[..n]);
        }
        out.freeze()
    };

    let mut resp = Response::new(if is_head_request {
        GateBody::empty()
    } else {
        GateBody::full(body_bytes.clone())
    });
    *resp.status_mut() = parsed.status;
    *resp.headers_mut() = parsed.headers;
    if !is_head_request
        && !resp.headers().contains_key(CONTENT_LENGTH)
        && parsed.status != StatusCode::NO_CONTENT
        && parsed.status != StatusCode::NOT_MODIFIED
        && let Ok(cl) = HeaderValue::from_str(&body_bytes.len().to_string())
    {
        resp.headers_mut().insert(CONTENT_LENGTH, cl);
    }
    Ok(resp)
}

fn gateway_error_response(status: StatusCode, msg: &'static str) -> Response<GateBody> {
    let mut resp = Response::new(GateBody::full(Bytes::from_static(msg.as_bytes())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.extensions_mut()
        .insert(crate::cache::DoNotCacheResponse);
    resp
}

/// Compiled Pure-Rust uWSGI gateway runtime (`[[uwsgi_upstreams]]`).
pub struct UwsgiRuntime {
    /// Upstream identifier.
    pub id: String,
    /// Parsed transport endpoint.
    pub endpoint: FastCgiEndpoint,
    /// Outbound SSRF policy for `tcp:` endpoints.
    pub ssrf: SsrfPolicy,
    /// Connection dial timeout.
    pub connect_timeout: Duration,
    /// End-to-end execution timeout.
    pub response_timeout: Duration,
    /// Maximum response header bytes.
    pub max_response_header_bytes: usize,
    /// Maximum response body bytes.
    pub max_response_body_bytes: usize,
    sem: Arc<Semaphore>,
}

impl UwsgiRuntime {
    /// Compiles a validated [`UwsgiUpstreamConfig`] into an immutable runtime.
    pub fn from_config(cfg: &UwsgiUpstreamConfig) -> Result<Self, Error> {
        let endpoint = FastCgiEndpoint::parse(&cfg.endpoint)?;
        let ssrf = build_ssrf_policy(cfg.allow_private_ips, &cfg.allowed_cidrs)?;
        Ok(Self {
            id: cfg.id.clone(),
            endpoint,
            ssrf,
            connect_timeout: Duration::from_millis(cfg.connect_timeout_ms),
            response_timeout: Duration::from_millis(cfg.response_timeout_ms),
            max_response_header_bytes: cfg.max_response_header_bytes,
            max_response_body_bytes: cfg.max_response_body_bytes,
            sem: Arc::new(Semaphore::new(cfg.max_connections)),
        })
    }

    /// Executes a single HTTP request against the uWSGI upstream.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_request(
        &self,
        conn: &ConnectionInfo,
        meta: &RequestMeta,
        req: Request<RequestBody>,
        modifier1: u8,
        modifier2: u8,
        resolved_params: &BTreeMap<String, String>,
        body_idle_timeout: Duration,
        mut shutdown: watch::Receiver<bool>,
    ) -> Response<GateBody> {
        let is_head = req.method() == Method::HEAD;
        let (parts, req_body) = req.into_parts();
        let body_timeout = body_idle_timeout.min(self.response_timeout);
        let collected = tokio::select! {
            biased;
            () = crate::server::wait_shutdown(&mut shutdown) => {
                return gateway_error_response(StatusCode::SERVICE_UNAVAILABLE, "server shutting down");
            }
            res = req_body.collect_bytes_with_idle_timeout(body_timeout) => res,
        };
        let body_bytes = match collected {
            Ok(b) => b,
            Err(BodyError::BodyTooLarge { .. }) => {
                return gateway_error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body exceeds configured limit",
                );
            }
            Err(BodyError::Timeout) => {
                return gateway_error_response(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body timed out before reaching uWSGI upstream",
                );
            }
            Err(_) => {
                return gateway_error_response(
                    StatusCode::BAD_REQUEST,
                    "failed reading request body for uWSGI upstream",
                );
            }
        };

        let Ok(env) = build_gateway_env(conn, meta, &parts, body_bytes.len(), resolved_params)
        else {
            return gateway_error_response(
                StatusCode::BAD_REQUEST,
                "invalid uWSGI request parameters",
            );
        };
        let Ok(packet) = encode_uwsgi_packet(modifier1, modifier2, &env) else {
            return gateway_error_response(
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                "uWSGI parameter block exceeds 65535-byte wire limit",
            );
        };

        let Ok(_permit) = self.sem.try_acquire() else {
            return gateway_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "uWSGI upstream concurrency limit reached",
            );
        };

        let fut = async {
            let mut stream =
                dial_gateway_endpoint(&self.endpoint, &self.ssrf, self.connect_timeout).await?;
            stream
                .write_all(&packet)
                .await
                .map_err(|source| Error::Io {
                    context: format!("writing uWSGI packet to '{}'", self.id),
                    source,
                })?;
            if !body_bytes.is_empty() {
                stream
                    .write_all(&body_bytes)
                    .await
                    .map_err(|source| Error::Io {
                        context: format!("writing uWSGI body to '{}'", self.id),
                        source,
                    })?;
            }
            stream.flush().await.map_err(|source| Error::Io {
                context: format!("flushing uWSGI request to '{}'", self.id),
                source,
            })?;
            read_gateway_response(
                &mut stream,
                self.max_response_header_bytes,
                self.max_response_body_bytes,
                is_head,
                parse_http_gateway_head,
            )
            .await
        };

        let timed = tokio::select! {
            biased;
            () = crate::server::wait_shutdown(&mut shutdown) => {
                return gateway_error_response(StatusCode::SERVICE_UNAVAILABLE, "server shutting down");
            }
            res = tokio::time::timeout(self.response_timeout, fut) => res,
        };

        match timed {
            Ok(Ok(resp)) => resp,
            Ok(Err(err)) => {
                tracing::warn!(upstream = %self.id, error = %err, "uWSGI upstream request failed");
                gateway_error_response(StatusCode::BAD_GATEWAY, "uWSGI upstream error")
            }
            Err(_) => gateway_error_response(StatusCode::GATEWAY_TIMEOUT, "uWSGI upstream timeout"),
        }
    }
}

/// Compiled Pure-Rust SCGI 1.0 gateway runtime (`[[scgi_upstreams]]`).
pub struct ScgiRuntime {
    /// Upstream identifier.
    pub id: String,
    /// Parsed transport endpoint.
    pub endpoint: FastCgiEndpoint,
    /// Outbound SSRF policy for `tcp:` endpoints.
    pub ssrf: SsrfPolicy,
    /// Connection dial timeout.
    pub connect_timeout: Duration,
    /// End-to-end execution timeout.
    pub response_timeout: Duration,
    /// Maximum response header bytes.
    pub max_response_header_bytes: usize,
    /// Maximum response body bytes.
    pub max_response_body_bytes: usize,
    sem: Arc<Semaphore>,
}

impl ScgiRuntime {
    /// Compiles a validated [`ScgiUpstreamConfig`] into an immutable runtime.
    pub fn from_config(cfg: &ScgiUpstreamConfig) -> Result<Self, Error> {
        let endpoint = FastCgiEndpoint::parse(&cfg.endpoint)?;
        let ssrf = build_ssrf_policy(cfg.allow_private_ips, &cfg.allowed_cidrs)?;
        Ok(Self {
            id: cfg.id.clone(),
            endpoint,
            ssrf,
            connect_timeout: Duration::from_millis(cfg.connect_timeout_ms),
            response_timeout: Duration::from_millis(cfg.response_timeout_ms),
            max_response_header_bytes: cfg.max_response_header_bytes,
            max_response_body_bytes: cfg.max_response_body_bytes,
            sem: Arc::new(Semaphore::new(cfg.max_connections)),
        })
    }

    /// Executes a single HTTP request against the SCGI 1.0 upstream.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_request(
        &self,
        conn: &ConnectionInfo,
        meta: &RequestMeta,
        req: Request<RequestBody>,
        resolved_params: &BTreeMap<String, String>,
        body_idle_timeout: Duration,
        mut shutdown: watch::Receiver<bool>,
    ) -> Response<GateBody> {
        let is_head = req.method() == Method::HEAD;
        let (parts, req_body) = req.into_parts();
        let body_timeout = body_idle_timeout.min(self.response_timeout);
        let collected = tokio::select! {
            biased;
            () = crate::server::wait_shutdown(&mut shutdown) => {
                return gateway_error_response(StatusCode::SERVICE_UNAVAILABLE, "server shutting down");
            }
            res = req_body.collect_bytes_with_idle_timeout(body_timeout) => res,
        };
        let body_bytes = match collected {
            Ok(b) => b,
            Err(BodyError::BodyTooLarge { .. }) => {
                return gateway_error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body exceeds configured limit",
                );
            }
            Err(BodyError::Timeout) => {
                return gateway_error_response(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body timed out before reaching SCGI upstream",
                );
            }
            Err(_) => {
                return gateway_error_response(
                    StatusCode::BAD_REQUEST,
                    "failed reading request body for SCGI upstream",
                );
            }
        };

        let Ok(env) = build_gateway_env(conn, meta, &parts, body_bytes.len(), resolved_params)
        else {
            return gateway_error_response(
                StatusCode::BAD_REQUEST,
                "invalid SCGI request parameters",
            );
        };
        let Ok(netstring) = encode_scgi_netstring(&env) else {
            return gateway_error_response(
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                "SCGI parameter block exceeds wire limit",
            );
        };

        let Ok(_permit) = self.sem.try_acquire() else {
            return gateway_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "SCGI upstream concurrency limit reached",
            );
        };

        let fut = async {
            let mut stream =
                dial_gateway_endpoint(&self.endpoint, &self.ssrf, self.connect_timeout).await?;
            stream
                .write_all(&netstring)
                .await
                .map_err(|source| Error::Io {
                    context: format!("writing SCGI netstring to '{}'", self.id),
                    source,
                })?;
            if !body_bytes.is_empty() {
                stream
                    .write_all(&body_bytes)
                    .await
                    .map_err(|source| Error::Io {
                        context: format!("writing SCGI body to '{}'", self.id),
                        source,
                    })?;
            }
            stream.flush().await.map_err(|source| Error::Io {
                context: format!("flushing SCGI request to '{}'", self.id),
                source,
            })?;
            read_gateway_response(
                &mut stream,
                self.max_response_header_bytes,
                self.max_response_body_bytes,
                is_head,
                parse_scgi_response_head,
            )
            .await
        };

        let timed = tokio::select! {
            biased;
            () = crate::server::wait_shutdown(&mut shutdown) => {
                return gateway_error_response(StatusCode::SERVICE_UNAVAILABLE, "server shutting down");
            }
            res = tokio::time::timeout(self.response_timeout, fut) => res,
        };

        match timed {
            Ok(Ok(resp)) => resp,
            Ok(Err(err)) => {
                tracing::warn!(upstream = %self.id, error = %err, "SCGI upstream request failed");
                gateway_error_response(StatusCode::BAD_GATEWAY, "SCGI upstream error")
            }
            Err(_) => gateway_error_response(StatusCode::GATEWAY_TIMEOUT, "SCGI upstream timeout"),
        }
    }
}

/// Compiled Pure-Rust Memcached ASCII gateway runtime (`[[memcached_upstreams]]`).
pub struct MemcachedRuntime {
    /// Upstream identifier.
    pub id: String,
    /// Parsed transport endpoint.
    pub endpoint: FastCgiEndpoint,
    /// Outbound SSRF policy for `tcp:` endpoints.
    pub ssrf: SsrfPolicy,
    /// Connection dial timeout.
    pub connect_timeout: Duration,
    /// End-to-end get command timeout.
    pub response_timeout: Duration,
    /// Reuse idle Memcached connections across requests.
    pub keepalive: bool,
    /// Maximum cached value payload size in bytes.
    pub max_response_body_bytes: usize,
    sem: Arc<Semaphore>,
    idle_pool: Mutex<IdleQueue<BoxedGatewayStream>>,
    maintenance: PoolMaintenance,
    max_idle: usize,
}

impl MemcachedRuntime {
    /// Compiles a validated [`MemcachedUpstreamConfig`] into an immutable runtime.
    pub fn from_config(cfg: &MemcachedUpstreamConfig) -> Result<Self, Error> {
        let endpoint = FastCgiEndpoint::parse(&cfg.endpoint)?;
        let ssrf = build_ssrf_policy(cfg.allow_private_ips, &cfg.allowed_cidrs)?;
        let max_idle = cfg.max_connections.min(64);
        Ok(Self {
            id: cfg.id.clone(),
            endpoint,
            ssrf,
            connect_timeout: Duration::from_millis(cfg.connect_timeout_ms),
            response_timeout: Duration::from_millis(cfg.response_timeout_ms),
            keepalive: cfg.keepalive,
            max_response_body_bytes: cfg.max_response_body_bytes,
            sem: Arc::new(Semaphore::new(cfg.max_connections)),
            idle_pool: Mutex::new(IdleQueue::default()),
            maintenance: PoolMaintenance::default(),
            max_idle,
        })
    }

    fn sweep_idle(&self, now: Instant) {
        if let Ok(mut pool) = self.idle_pool.lock() {
            pool.sweep(now, MEMCACHED_IDLE_TTL, BURST_GRACE, |conn| {
                conn.is_stale_idle()
            });
        }
    }

    fn take_idle(&self) -> Option<BoxedGatewayStream> {
        if !self.keepalive {
            return None;
        }
        let now = Instant::now();
        let Ok(mut pool) = self.idle_pool.lock() else {
            return None;
        };
        pool.checkout(now, MEMCACHED_IDLE_TTL, |conn| !conn.is_stale_idle())
    }

    fn return_idle(self: &Arc<Self>, conn: BoxedGatewayStream) {
        if !self.keepalive || self.max_idle == 0 {
            return;
        }
        let now = Instant::now();
        let inserted = if let Ok(mut pool) = self.idle_pool.lock() {
            if pool.len() < self.max_idle {
                pool.checkin(conn, now);
                true
            } else {
                false
            }
        } else {
            false
        };
        if inserted {
            self.maintenance.start(self, Self::sweep_idle);
        }
    }

    /// Executes a `GET` or `HEAD` Memcached lookup (`get <key>\r\n`) by expanding `key_template`
    /// once against `vars`.
    ///
    /// Returns `405 Method Not Allowed` for non-`GET`/`HEAD` requests, `404 Not Found` on cache
    /// miss (enabling Nginx-style `error_page 404` fallback chaining), and `200 OK` on hit.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_request(
        self: &Arc<Self>,
        method: &Method,
        key_template: &str,
        default_content_type: &str,
        gzip_flag: Option<u32>,
        vars: &RequestVars<'_>,
        shutdown: watch::Receiver<bool>,
    ) -> Response<GateBody> {
        let expanded_key = expand_request_vars(key_template, vars);
        self.execute_request_with_expanded_key(
            method,
            &expanded_key,
            default_content_type,
            gzip_flag,
            shutdown,
        )
        .await
    }

    /// Executes a `GET` or `HEAD` Memcached lookup using an already-expanded literal key (no
    /// secondary `$var` expansion).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub async fn execute_request_with_expanded_key(
        self: &Arc<Self>,
        method: &Method,
        expanded_key: &str,
        default_content_type: &str,
        gzip_flag: Option<u32>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Response<GateBody> {
        if *method != Method::GET && *method != Method::HEAD {
            let mut resp = gateway_error_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "Memcached gateway supports only GET and HEAD",
            );
            resp.headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            return resp;
        }

        let Ok(key) = validate_memcached_key(expanded_key) else {
            return gateway_error_response(StatusCode::BAD_REQUEST, "invalid Memcached key");
        };

        let Ok(_permit) = self.sem.try_acquire() else {
            return gateway_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Memcached upstream concurrency limit reached",
            );
        };

        let is_head = *method == Method::HEAD;
        let cmd = format!("get {key}\r\n");

        let fut = async {
            let mut reused = false;
            let mut stream = if let Some(idle) = self.take_idle() {
                reused = true;
                idle
            } else {
                dial_gateway_endpoint(&self.endpoint, &self.ssrf, self.connect_timeout).await?
            };

            for attempt in 0..2 {
                let send_res = async {
                    stream.write_all(cmd.as_bytes()).await?;
                    stream.flush().await
                }
                .await;
                if let Err(io_err) = send_res {
                    if reused && attempt == 0 {
                        reused = false;
                        stream =
                            dial_gateway_endpoint(&self.endpoint, &self.ssrf, self.connect_timeout)
                                .await?;
                        continue;
                    }
                    return Err(Error::Io {
                        context: format!("writing Memcached get to '{}'", self.id),
                        source: io_err,
                    });
                }

                match read_memcached_get_reply(&mut stream, key, self.max_response_body_bytes).await
                {
                    Ok((outcome, clean_for_reuse)) => {
                        if clean_for_reuse {
                            self.return_idle(stream);
                        }
                        return Ok::<_, Error>(outcome);
                    }
                    Err(MemcachedReadError::EmptyEof) if reused && attempt == 0 => {
                        // Pooled socket was closed by peer between `take_idle` and `read`:
                        // transparently redial once for idempotent `get`.
                        reused = false;
                        stream =
                            dial_gateway_endpoint(&self.endpoint, &self.ssrf, self.connect_timeout)
                                .await?;
                    }
                    Err(MemcachedReadError::EmptyEof) => {
                        return Err(Error::ConfigValidation(
                            "Memcached closed connection before reply".into(),
                        ));
                    }
                    Err(MemcachedReadError::Other(err)) => return Err(err),
                }
            }

            Err(Error::ConfigValidation(
                "Memcached request exhausted retry".into(),
            ))
        };

        let timed = tokio::select! {
            biased;
            () = crate::server::wait_shutdown(&mut shutdown) => {
                return gateway_error_response(StatusCode::SERVICE_UNAVAILABLE, "server shutting down");
            }
            res = tokio::time::timeout(self.response_timeout, fut) => res,
        };

        match timed {
            Ok(Ok(MemcachedReply::Miss)) => {
                gateway_error_response(StatusCode::NOT_FOUND, "memcached key not found")
            }
            Ok(Ok(MemcachedReply::Hit { flags, body })) => {
                let len = body.len();
                let mut resp = Response::new(if is_head {
                    GateBody::empty()
                } else {
                    GateBody::full(body)
                });
                *resp.status_mut() = StatusCode::OK;
                if let Ok(cl) = HeaderValue::from_str(&len.to_string()) {
                    resp.headers_mut().insert(CONTENT_LENGTH, cl);
                }
                if let Ok(ct) = HeaderValue::from_str(default_content_type) {
                    resp.headers_mut().insert(CONTENT_TYPE, ct);
                }
                if let Some(flag_mask) = gzip_flag
                    && flag_mask != 0
                    && (flags & flag_mask) != 0
                {
                    resp.headers_mut()
                        .insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
                }
                resp
            }
            Ok(Err(err)) => {
                tracing::warn!(upstream = %self.id, error = %err, "Memcached upstream error");
                gateway_error_response(StatusCode::BAD_GATEWAY, "Memcached upstream error")
            }
            Err(_) => {
                gateway_error_response(StatusCode::GATEWAY_TIMEOUT, "Memcached upstream timeout")
            }
        }
    }
}

enum MemcachedReply {
    Miss,
    Hit { flags: u32, body: Bytes },
}

enum MemcachedReadError {
    EmptyEof,
    Other(Error),
}

impl From<Error> for MemcachedReadError {
    fn from(err: Error) -> Self {
        Self::Other(err)
    }
}

async fn read_memcached_get_reply<R: AsyncRead + Unpin>(
    stream: &mut R,
    expected_key: &str,
    max_body_bytes: usize,
) -> Result<(MemcachedReply, bool), MemcachedReadError> {
    let mut buf = BytesMut::with_capacity(256);
    let mut tmp = vec![0u8; 4096];

    let line_end = loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            break pos;
        }
        if buf.len() >= MAX_MEMCACHED_LINE_BYTES {
            return Err(MemcachedReadError::Other(Error::ConfigValidation(
                "Memcached response line exceeded 512 bytes".into(),
            )));
        }
        let n = stream.read(&mut tmp).await.map_err(|source| {
            MemcachedReadError::Other(Error::Io {
                context: "reading Memcached response line".into(),
                source,
            })
        })?;
        if n == 0 {
            if buf.is_empty() {
                return Err(MemcachedReadError::EmptyEof);
            }
            return Err(MemcachedReadError::Other(Error::ConfigValidation(
                "Memcached closed connection before reply".into(),
            )));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let line_bytes = buf.split_to(line_end + 2);
    let line = core::str::from_utf8(&line_bytes[..line_end])
        .map_err(|_| Error::ConfigValidation("non-UTF8 Memcached response line".into()))?;

    if line == "END" {
        // Only reuse connection if there are no unexpected trailing bytes.
        return Ok((MemcachedReply::Miss, buf.is_empty()));
    }

    let (ret_key, flags, value_len) = parse_memcached_value_line(line)?;
    if ret_key != expected_key {
        return Err(MemcachedReadError::Other(Error::ConfigValidation(
            "Memcached returned mismatched key".into(),
        )));
    }
    if value_len > max_body_bytes {
        return Err(MemcachedReadError::Other(Error::ConfigValidation(
            "Memcached value exceeded max_response_body_bytes".into(),
        )));
    }

    // Must read `<value_len bytes>\r\nEND\r\n` (total = value_len + 7).
    let total_needed = value_len.checked_add(7).ok_or_else(|| {
        MemcachedReadError::Other(Error::ConfigValidation(
            "Memcached value length overflow".into(),
        ))
    })?;
    while buf.len() < total_needed {
        let remain = total_needed - buf.len();
        let take = remain.min(tmp.len());
        let n = stream.read(&mut tmp[..take]).await.map_err(|source| {
            MemcachedReadError::Other(Error::Io {
                context: "reading Memcached value payload".into(),
                source,
            })
        })?;
        if n == 0 {
            return Err(MemcachedReadError::Other(Error::ConfigValidation(
                "Memcached closed connection mid-value".into(),
            )));
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let payload = buf.split_to(value_len).freeze();
    let trailer = buf.split_to(7);
    if &trailer[..] != b"\r\nEND\r\n" {
        return Err(MemcachedReadError::Other(Error::ConfigValidation(
            "Memcached value missing terminating \\r\\nEND\\r\\n".into(),
        )));
    }

    Ok((
        MemcachedReply::Hit {
            flags,
            body: payload,
        },
        buf.is_empty(),
    ))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn uwsgi_packet_roundtrips_little_endian_vars_and_caps_u16() {
        let vars = vec![
            ("REQUEST_METHOD".to_string(), "GET".to_string()),
            ("PATH_INFO".to_string(), "/app".to_string()),
        ];
        let pkt = encode_uwsgi_packet(0, 0, &vars).expect("encode");
        assert_eq!(pkt[0], 0);
        let datasize = u16::from_le_bytes([pkt[1], pkt[2]]);
        assert_eq!(usize::from(datasize), pkt.len() - 4);
        assert_eq!(pkt[3], 0);

        let too_large = vec![("K".to_string(), "x".repeat(65_536))];
        assert!(encode_uwsgi_packet(0, 0, &too_large).is_err());
    }

    #[test]
    fn scgi_netstring_enforces_content_length_first_scgi_1_and_no_nuls() {
        let valid = vec![
            ("CONTENT_LENGTH".to_string(), "5".to_string()),
            ("SCGI".to_string(), "1".to_string()),
            ("REQUEST_METHOD".to_string(), "POST".to_string()),
        ];
        let ns = encode_scgi_netstring(&valid).expect("valid scgi");
        assert_eq!(
            ns.as_ref(),
            b"44:CONTENT_LENGTH\x005\x00SCGI\x001\x00REQUEST_METHOD\x00POST\x00,"
        );

        let wrong_order = vec![
            ("SCGI".to_string(), "1".to_string()),
            ("CONTENT_LENGTH".to_string(), "0".to_string()),
        ];
        assert!(encode_scgi_netstring(&wrong_order).is_err());

        let embedded_nul = vec![
            ("CONTENT_LENGTH".to_string(), "0".to_string()),
            ("SCGI".to_string(), "1".to_string()),
            ("BAD".to_string(), "a\0b".to_string()),
        ];
        assert!(encode_scgi_netstring(&embedded_nul).is_err());
    }

    #[test]
    fn memcached_key_validation_blocks_command_injection() {
        assert!(validate_memcached_key("/items/42?lang=ja").is_ok());
        assert!(validate_memcached_key("").is_err());
        assert!(validate_memcached_key(&"k".repeat(251)).is_err());
        for bad in [
            "key with space",
            "key\r\nset pwn 0 0 1\r\nx",
            "key\nquit",
            "key\0null",
            "key\x7fdel",
            "key日本語",
        ] {
            assert!(
                validate_memcached_key(bad).is_err(),
                "expected rejection for key {bad:?}"
            );
        }
    }

    #[test]
    fn parses_http_gateway_head_and_strips_hop_by_hop() {
        let raw = b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nX-App: uwsgi\r\nContent-Length: 4";
        let parsed = parse_http_gateway_head(raw).expect("parse");
        assert_eq!(parsed.status, StatusCode::CREATED);
        assert_eq!(parsed.content_length, Some(4));
        assert!(!parsed.is_chunked);
        assert!(!parsed.headers.contains_key("connection"));
        assert_eq!(parsed.headers.get("x-app").expect("x-app"), "uwsgi");

        assert!(parse_http_gateway_head(b"HTTP/1.1 100 Continue\r\n").is_err());
        assert!(
            parse_http_gateway_head(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5"
            )
            .is_err()
        );
        assert!(
            parse_scgi_response_head(
                b"Status: 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked"
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn chunked_gateway_decoder_enforces_bounds() {
        let wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut cursor = std::io::Cursor::new(&wire[..]);
        let body = read_chunked_body_bounded(&mut cursor, &[], 64)
            .await
            .expect("decode");
        assert_eq!(body.as_ref(), b"hello world");

        let mut cursor2 = std::io::Cursor::new(&wire[..]);
        assert!(
            read_chunked_body_bounded(&mut cursor2, &[], 5)
                .await
                .is_err()
        );

        let truncated = b"5\r\nhello\r\n0\r\n";
        let mut cursor3 = std::io::Cursor::new(&truncated[..]);
        assert!(
            read_chunked_body_bounded(&mut cursor3, &[], 64)
                .await
                .is_err()
        );
    }
}
