//! 100% Pure Safe Rust edge authentication and request-signing modules (`#![forbid(unsafe_code)]`).
//!
//! Implements 4 declarative Nginx / NGINX Plus authentication controls:
//! 1. **HTTP Basic Authentication** (`auth_basic` / `auth_basic_user_file`): constant-time
//!    verification of `{SHA256}`, `$pbkdf2-sha256$...`, and explicit `plain:` credentials.
//! 2. **External Subrequest Authentication** (`auth_request`): forwards an internal subrequest to
//!    a configured SSRF-protected upstream, allowing on `2xx` (copying configured headers onto
//!    the client request), returning `401` (preserving `WWW-Authenticate`) / `403`, or failing
//!    closed with `500` on unexpected errors.
//! 3. **JWT / JWS + JWKS Verification** (`auth_jwt`): Pure-Rust verification of `HS256`/`HS384`/
//!    `HS512`, `ES256`/`ES384`, `EdDSA` (Ed25519), and `RS256`/`RS384`/`RS512` against inline,
//!    file-based, or remote-upstream cached RFC 7517 JWKS sets, with strict `alg` allowlisting,
//!    anti-alg-confusion key-type enforcement, `exp`/`nbf`/`iss`/`aud` checks, and claim header
//!    forwarding.
//! 4. **Signed Expiring URLs** (`secure_link`): constant-time HMAC-SHA256 query signature and
//!    expiration verification.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

use bytes::Bytes;
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use http::header::{AUTHORIZATION, COOKIE, HeaderName, HeaderValue, WWW_AUTHENTICATE};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Limited};
use p256::ecdsa::signature::Verifier as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};
use tokio::sync::watch;

use crate::Error;
use crate::acl::{RequestVars, expand_request_vars};
use crate::body::{GateBody, RequestBody};
use crate::handler::{ConnectionInfo, RequestMeta};
use crate::metrics::ServerMetrics;
use crate::proxy::UpstreamRuntime;

/// HTTP Basic authentication configuration (`auth_basic` / `auth_basic_user_file`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthBasicConfig {
    /// Realm string returned in `WWW-Authenticate: Basic realm="..."` (default `"Restricted"`).
    #[serde(default = "default_realm")]
    pub realm: String,
    /// Inline username -> password hash (`{SHA256}<b64>`, `$pbkdf2-sha256$<iter>$<salt>$<hash>`,
    /// or `plain:<secret>`).
    #[serde(default)]
    pub users: BTreeMap<String, String>,
    /// Optional path to an `htpasswd`-style file (`username:hash` per line).
    #[serde(default)]
    pub htpasswd_file: Option<PathBuf>,
    /// Optional request header populated with the authenticated username (stripped from untrusted
    /// client input first).
    #[serde(default)]
    pub user_header: Option<String>,
}

impl Default for AuthBasicConfig {
    fn default() -> Self {
        Self {
            realm: default_realm(),
            users: BTreeMap::new(),
            htpasswd_file: None,
            user_header: None,
        }
    }
}

/// External HTTP subrequest authentication configuration (`auth_request`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthRequestConfig {
    /// Target named upstream cluster (`[[upstreams]]`) handling the auth subrequest.
    pub upstream: String,
    /// Origin-form request URI on the auth upstream (e.g. `"/auth/verify"`).
    pub uri: String,
    /// HTTP method used for the auth subrequest (default `"GET"`).
    #[serde(default = "default_get")]
    pub method: String,
    /// Response headers copied from a `2xx` auth response onto the client request before
    /// forwarding upstream (e.g. `["X-Auth-User", "X-Auth-Roles"]`).
    #[serde(default)]
    pub copy_headers: Vec<String>,
}

/// Supported JWS verification algorithms for `auth_jwt` (zero `"none"` support).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Deserialize, Serialize)]
pub enum JwtAlgorithm {
    /// HMAC using SHA-256.
    HS256,
    /// HMAC using SHA-384.
    HS384,
    /// HMAC using SHA-512.
    HS512,
    /// ECDSA using P-256 and SHA-256.
    ES256,
    /// ECDSA using P-384 and SHA-384.
    ES384,
    /// `EdDSA` using Ed25519.
    EdDSA,
    /// RSASSA-PKCS1-v1_5 using SHA-256.
    RS256,
    /// RSASSA-PKCS1-v1_5 using SHA-384.
    RS384,
    /// RSASSA-PKCS1-v1_5 using SHA-512.
    RS512,
}

impl JwtAlgorithm {
    fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "HS256" => Some(Self::HS256),
            "HS384" => Some(Self::HS384),
            "HS512" => Some(Self::HS512),
            "ES256" => Some(Self::ES256),
            "ES384" => Some(Self::ES384),
            "EdDSA" => Some(Self::EdDSA),
            "RS256" => Some(Self::RS256),
            "RS384" => Some(Self::RS384),
            "RS512" => Some(Self::RS512),
            _ => None,
        }
    }
}

/// Declarative JWT / JWKS authentication configuration (`auth_jwt`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthJwtConfig {
    /// Realm string returned in `WWW-Authenticate: Bearer realm="..."`.
    #[serde(default = "default_realm")]
    pub realm: String,
    /// Explicit allowed JWS algorithms (non-empty; `"none"` is unconditionally forbidden).
    #[serde(default = "default_jwt_algs")]
    pub allowed_algorithms: Vec<JwtAlgorithm>,
    /// Inline RFC 7517 JWKS JSON document (`{"keys":[...]}`).
    #[serde(default)]
    pub jwks_json: Option<String>,
    /// Path to a local RFC 7517 JWKS JSON file.
    #[serde(default)]
    pub jwks_file: Option<PathBuf>,
    /// Optional named upstream (`[[upstreams]]`) serving remote JWKS JSON.
    #[serde(default)]
    pub jwks_upstream: Option<String>,
    /// Origin-form URI path on `jwks_upstream` (e.g. `"/.well-known/jwks.json"`).
    #[serde(default)]
    pub jwks_path: Option<String>,
    /// Remote JWKS cache TTL in seconds (default `300`).
    #[serde(default = "default_jwks_ttl_secs")]
    pub jwks_cache_ttl_secs: u64,
    /// Optional expected `iss` claim (exact match).
    #[serde(default)]
    pub issuer: Option<String>,
    /// Optional expected `aud` claim (matches string or element of string array).
    #[serde(default)]
    pub audience: Option<String>,
    /// Clock-skew leeway in seconds for `exp` / `nbf` validation (default `30`).
    #[serde(default = "default_leeway_secs")]
    pub leeway_secs: u64,
    /// Allow tokens omitting the `exp` claim (default `false` — `exp` required!).
    #[serde(default)]
    pub allow_no_exp: bool,
    /// Optional custom header name holding the raw JWT (defaults to `Authorization: Bearer <jwt>`).
    #[serde(default)]
    pub header_name: Option<String>,
    /// Optional cookie name fallback when `Authorization` header is absent.
    #[serde(default)]
    pub cookie_name: Option<String>,
    /// Verified JWT claim -> outbound request header mappings (e.g. `{"sub": "X-Jwt-Sub"}`).
    #[serde(default)]
    pub forward_claims: BTreeMap<String, String>,
}

impl Default for AuthJwtConfig {
    fn default() -> Self {
        Self {
            realm: default_realm(),
            allowed_algorithms: default_jwt_algs(),
            jwks_json: None,
            jwks_file: None,
            jwks_upstream: None,
            jwks_path: None,
            jwks_cache_ttl_secs: default_jwks_ttl_secs(),
            issuer: None,
            audience: None,
            leeway_secs: default_leeway_secs(),
            allow_no_exp: false,
            header_name: None,
            cookie_name: None,
            forward_claims: BTreeMap::new(),
        }
    }
}

/// Signed expiring URL verification configuration (`ngx_http_secure_link_module`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecureLinkConfig {
    /// Shared HMAC-SHA256 signing secret.
    pub secret: String,
    /// Query parameter name carrying the base64url or hex HMAC-SHA256 signature (default `"sig"`).
    #[serde(default = "default_sig_param")]
    pub sig_param: String,
    /// Optional query parameter carrying Unix epoch expiration timestamp (default `Some("expires")`).
    #[serde(default = "default_expires_param")]
    pub expires_param: Option<String>,
    /// Signed message template (default `"$expires$uri"`; supports `$expires`, `$uri`, `$host`,
    /// `$remote_addr`).
    #[serde(default = "default_secure_link_template")]
    pub message_template: String,
    /// HTTP status code returned for expired links (default `410`; invalid signatures return `403`).
    #[serde(default = "default_expired_status")]
    pub expired_status: u16,
}

/// Prefix-scoped signed cookie authorization policy for HLS / MPEG-DASH / VOD streaming delivery
/// (`CloudFront` Signed Cookies equivalent).
///
/// Authorizes an entire URL path prefix (e.g. `/vod/movie123/` or `/live/ch01/`) with a single
/// constant-time HMAC-SHA256 cookie token `<base64url(prefix|expires[|ip])>.<base64url(mac)>` so
/// media players can fetch manifests and hundreds of segments without per-URL signing.
#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCookieConfig {
    /// Cookie name carrying the signed streaming token (default `"ga_stream_sig"`).
    #[serde(default = "default_signed_cookie_name")]
    pub cookie_name: String,
    /// Shared HMAC-SHA256 signing secret.
    pub secret: String,
    /// When `true`, bind cookie verification to the client's canonical IP address (default `false`).
    #[serde(default)]
    pub bind_ip: bool,
    /// HTTP status code returned for expired tokens (default `410`; missing/invalid return `403`).
    #[serde(default = "default_expired_status")]
    pub expired_status: u16,
}

impl std::fmt::Debug for SignedCookieConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedCookieConfig")
            .field("cookie_name", &self.cookie_name)
            .field("secret", &"[REDACTED]")
            .field("bind_ip", &self.bind_ip)
            .field("expired_status", &self.expired_status)
            .finish()
    }
}

fn default_signed_cookie_name() -> String {
    "ga_stream_sig".to_string()
}

impl Default for SecureLinkConfig {
    fn default() -> Self {
        Self {
            secret: String::new(),
            sig_param: default_sig_param(),
            expires_param: default_expires_param(),
            message_template: default_secure_link_template(),
            expired_status: default_expired_status(),
        }
    }
}

fn default_realm() -> String {
    "Restricted".to_string()
}
fn default_get() -> String {
    "GET".to_string()
}
fn default_jwt_algs() -> Vec<JwtAlgorithm> {
    vec![
        JwtAlgorithm::EdDSA,
        JwtAlgorithm::ES256,
        JwtAlgorithm::ES384,
        JwtAlgorithm::RS256,
    ]
}
const fn default_jwks_ttl_secs() -> u64 {
    300
}
const fn default_leeway_secs() -> u64 {
    30
}
fn default_sig_param() -> String {
    "sig".to_string()
}
#[allow(clippy::unnecessary_wraps)]
fn default_expires_param() -> Option<String> {
    Some("expires".to_string())
}
fn default_secure_link_template() -> String {
    "$expires$uri".to_string()
}
const fn default_expired_status() -> u16 {
    410
}

// ================================================================================================
// 1. Compiled HTTP Basic Auth
// ================================================================================================

/// Returns `true` if `lower` is a protocol-managed framing, routing, or GateAegis trust header
/// that auth plugins must never be allowed to overwrite or forward from unauthenticated input.
pub fn is_reserved_auth_output_header(lower: &str) -> bool {
    matches!(
        lower,
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "upgrade"
            | "te"
            | "trailer"
            | "keep-alive"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "authorization"
            | "cookie"
    ) || crate::http_sec::is_forwarding_header_folded(lower)
        || crate::http_sec::is_sec_gateaegis_header(lower)
}

/// Validates a single stored password record format (`plain:`, `{SHA256}`, `{sha256}`,
/// `$pbkdf2-sha256$<iter>$<salt>$<hash>`) at load time so unsupported/malformed records fail closed
/// during startup/reload/preflight instead of silently failing at runtime.
pub fn validate_password_hash_format(stored: &str) -> Result<u32, Error> {
    if stored.starts_with("plain:") {
        return Ok(0);
    }
    if let Some(b64) = stored.strip_prefix("{SHA256}") {
        let decoded = base64_decode(b64.trim()).map_err(|()| {
            Error::ConfigValidation("invalid base64 in auth_basic {SHA256} hash".into())
        })?;
        if decoded.len() != 32 {
            return Err(Error::ConfigValidation(
                "auth_basic {SHA256} hash must decode to 32 bytes".into(),
            ));
        }
        return Ok(0);
    }
    if let Some(hex_str) = stored.strip_prefix("{sha256}") {
        let decoded = hex_decode(hex_str.trim()).map_err(|()| {
            Error::ConfigValidation("invalid hex in auth_basic {sha256} hash".into())
        })?;
        if decoded.len() != 32 {
            return Err(Error::ConfigValidation(
                "auth_basic {sha256} hash must decode to 32 bytes".into(),
            ));
        }
        return Ok(0);
    }
    if let Some(rest) = stored.strip_prefix("$pbkdf2-sha256$") {
        let mut fields = rest.split('$');
        let (Some(iter), Some(salt_text), Some(digest), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(Error::ConfigValidation(
                "invalid $pbkdf2-sha256$ record: expected 3 fields".into(),
            ));
        };
        let iterations: u32 = iter.parse().map_err(|_| {
            Error::ConfigValidation("invalid PBKDF2 iteration count in auth_basic".into())
        })?;
        if !(1..=1_000_000).contains(&iterations) {
            return Err(Error::ConfigValidation(
                "auth_basic PBKDF2 iterations must be in 1..=1_000_000".into(),
            ));
        }
        let salt = base64_decode(salt_text).map_err(|()| {
            Error::ConfigValidation("invalid base64 salt in auth_basic PBKDF2 record".into())
        })?;
        if salt.is_empty() {
            return Err(Error::ConfigValidation(
                "auth_basic PBKDF2 salt must not be empty".into(),
            ));
        }
        let expected = base64_decode(digest).map_err(|()| {
            Error::ConfigValidation("invalid base64 digest in auth_basic PBKDF2 record".into())
        })?;
        if expected.len() != 32 {
            return Err(Error::ConfigValidation(
                "auth_basic PBKDF2 digest must decode to 32 bytes".into(),
            ));
        }
        return Ok(iterations);
    }
    Err(Error::ConfigValidation(
        "unsupported auth_basic password format (expected plain:, {SHA256}, {sha256}, or $pbkdf2-sha256$)".into(),
    ))
}

/// Compiled HTTP Basic auth verifier loaded once per configuration generation.
#[derive(Clone, Debug)]
pub struct CompiledBasicAuth {
    challenge: Option<HeaderValue>,
    users: HashMap<String, String>,
    user_header: Option<HeaderName>,
    dummy_pbkdf2_iters: u32,
}

impl CompiledBasicAuth {
    /// Compiles and strictly validates inline users and optional `htpasswd_file`.
    pub fn compile(cfg: &AuthBasicConfig) -> Result<Self, Error> {
        let mut users: HashMap<String, String> = HashMap::with_capacity(cfg.users.len());
        let mut max_pbkdf2_iters = 0u32;
        for (k, v) in &cfg.users {
            let uname = k.trim();
            if uname.is_empty() || uname.contains(':') {
                return Err(Error::ConfigValidation(format!(
                    "invalid auth_basic username '{k}'"
                )));
            }
            let iters = validate_password_hash_format(v.trim())?;
            max_pbkdf2_iters = max_pbkdf2_iters.max(iters);
            users.insert(uname.to_string(), v.trim().to_string());
        }
        if let Some(path) = &cfg.htpasswd_file {
            let content = std::fs::read_to_string(path).map_err(|source| Error::Io {
                context: format!("reading auth_basic htpasswd_file '{}'", path.display()),
                source,
            })?;
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let Some((user, hash)) = trimmed.split_once(':') else {
                    return Err(Error::ConfigValidation(format!(
                        "invalid htpasswd line in '{}': expected 'user:hash'",
                        path.display()
                    )));
                };
                let uname = user.trim();
                if uname.is_empty() {
                    return Err(Error::ConfigValidation(format!(
                        "empty username in htpasswd_file '{}'",
                        path.display()
                    )));
                }
                let iters = validate_password_hash_format(hash.trim())?;
                max_pbkdf2_iters = max_pbkdf2_iters.max(iters);
                if users
                    .insert(uname.to_string(), hash.trim().to_string())
                    .is_some()
                {
                    return Err(Error::ConfigValidation(format!(
                        "duplicate username '{uname}' in auth_basic configuration"
                    )));
                }
            }
        }
        if users.is_empty() {
            return Err(Error::ConfigValidation(
                "auth_basic requires at least one user in `users` or `htpasswd_file`".into(),
            ));
        }
        let user_header = match &cfg.user_header {
            Some(name) => {
                let hn = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                    Error::ConfigValidation(format!("invalid auth_basic user_header '{name}'"))
                })?;
                if is_reserved_auth_output_header(hn.as_str()) {
                    return Err(Error::ConfigValidation(format!(
                        "auth_basic.user_header '{name}' cannot target a protocol-reserved header"
                    )));
                }
                Some(hn)
            }
            None => None,
        };
        Ok(Self {
            challenge: HeaderValue::from_str(&format!(
                "Basic realm=\"{}\", charset=\"UTF-8\"",
                sanitize_realm(&cfg.realm)
            ))
            .ok(),
            users,
            user_header,
            dummy_pbkdf2_iters: max_pbkdf2_iters.min(100_000),
        })
    }

    /// Returns the optional output header populated on successful Basic auth.
    pub fn user_header(&self) -> Option<&HeaderName> {
        self.user_header.as_ref()
    }

    /// Verifies the request's `Authorization: Basic ...` header asynchronously (offloading PBKDF2
    /// work to Tokio's blocking thread pool so async I/O workers are never stalled).
    ///
    /// On success, strips any client-spoofed `user_header` and injects the verified username.
    /// On failure, returns a `401 Unauthorized` response with `WWW-Authenticate`.
    pub async fn verify_request(
        &self,
        headers: &mut HeaderMap,
    ) -> Result<String, Response<GateBody>> {
        if let Some(hdr) = &self.user_header {
            headers.remove(hdr);
        }
        let Some(auth_val) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
            return Err(self.unauthorized_response());
        };
        // RFC 7617 §2: case-insensitive auth scheme token `Basic`.
        let trimmed_auth = auth_val.trim_start();
        if trimmed_auth.len() < 6 || !trimmed_auth[..6].eq_ignore_ascii_case("basic ") {
            return Err(self.unauthorized_response());
        }
        let b64 = trimmed_auth[6..].trim();
        let Ok(decoded) = base64_decode(b64) else {
            return Err(self.unauthorized_response());
        };
        let decoded = Zeroizing::new(decoded);
        let Ok(cred_str) = core::str::from_utf8(&decoded) else {
            return Err(self.unauthorized_response());
        };
        let Some((user, pass)) = cred_str.split_once(':') else {
            return Err(self.unauthorized_response());
        };
        if user.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(self.unauthorized_response());
        }
        let Some(stored_hash) = self.users.get(user) else {
            // Perform matching dummy work (PBKDF2 when configured, else SHA-256) to resist
            // username-enumeration timing oracles without blocking async I/O workers.
            let dummy_iters = self.dummy_pbkdf2_iters;
            if dummy_iters > 0 {
                let pass_owned = Zeroizing::new(pass.to_owned());
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = pbkdf2_hmac_sha256(
                        pass_owned.as_bytes(),
                        b"gateaegis-dummy-salt-v1",
                        dummy_iters,
                    );
                })
                .await;
            } else {
                let _ = Sha256::digest(pass.as_bytes());
            }
            return Err(self.unauthorized_response());
        };
        let ok = if stored_hash.starts_with("$pbkdf2-sha256$") {
            let pass_owned = Zeroizing::new(pass.to_owned());
            let stored_hash = Zeroizing::new(stored_hash.clone());
            tokio::task::spawn_blocking(move || verify_password_hash(&pass_owned, &stored_hash))
                .await
                .unwrap_or(false)
        } else {
            verify_password_hash(pass, stored_hash)
        };
        if !ok {
            return Err(self.unauthorized_response());
        }
        if let Some(hdr) = &self.user_header
            && let Ok(hv) = HeaderValue::from_str(user)
        {
            headers.insert(hdr.clone(), hv);
        }
        Ok(user.to_owned())
    }

    fn unauthorized_response(&self) -> Response<GateBody> {
        let mut resp = Response::new(GateBody::full(Bytes::from_static(
            b"authentication required",
        )));
        *resp.status_mut() = StatusCode::UNAUTHORIZED;
        if let Some(hv) = &self.challenge {
            resp.headers_mut().insert(WWW_AUTHENTICATE, hv.clone());
        }
        resp
    }
}

/// Verifies a password against `{SHA256}<b64>`, `{sha256}<hex>`, `$pbkdf2-sha256$<iter>$<salt>$<hash>`,
/// or explicit `plain:<secret>` in constant time.
pub fn verify_password_hash(password: &str, stored: &str) -> bool {
    if let Some(plain) = stored.strip_prefix("plain:") {
        return constant_time_eq_bytes(password.as_bytes(), plain.as_bytes());
    }
    if let Some(b64) = stored.strip_prefix("{SHA256}") {
        let Ok(expected) = base64_decode(b64.trim()) else {
            return false;
        };
        let actual = Sha256::digest(password.as_bytes());
        return constant_time_eq_bytes(actual.as_slice(), &expected);
    }
    if let Some(hex_str) = stored.strip_prefix("{sha256}") {
        let Ok(expected) = hex_decode(hex_str.trim()) else {
            return false;
        };
        let actual = Sha256::digest(password.as_bytes());
        return constant_time_eq_bytes(actual.as_slice(), &expected);
    }
    if let Some(rest) = stored.strip_prefix("$pbkdf2-sha256$") {
        let mut fields = rest.split('$');
        let (Some(iter), Some(salt_text), Some(digest), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return false;
        };
        let Ok(iterations) = iter.parse::<u32>() else {
            return false;
        };
        if !(1..=1_000_000).contains(&iterations) {
            return false;
        }
        let Ok(salt) = base64_decode(salt_text) else {
            return false;
        };
        let Ok(expected) = base64_decode(digest) else {
            return false;
        };
        if expected.len() != 32 {
            return false;
        }
        let derived = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iterations);
        return constant_time_eq_bytes(&derived, &expected);
    }
    false
}

/// Pure-Rust PBKDF2-HMAC-SHA256 (32-byte DK, RFC 8018 §5.2) built directly on `sha2::Sha256`.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &salt_block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    out
}

// ================================================================================================
// 2. External Subrequest Auth (`auth_request`)
// ================================================================================================

/// Executes an `auth_request` subrequest against `upstream`, propagating configured headers on
/// `2xx` or returning a `401`/`403`/`500` error response.
#[allow(clippy::too_many_arguments)]
pub async fn evaluate_auth_request(
    cfg: &AuthRequestConfig,
    upstream: &Arc<UpstreamRuntime>,
    conn_info: &ConnectionInfo,
    client_headers: &mut HeaderMap,
    orig_method: &Method,
    orig_host: &str,
    orig_request_uri: &str,
    from_trusted_proxy: bool,
    metrics: &ServerMetrics,
    shutdown: watch::Receiver<bool>,
) -> Result<(), Response<GateBody>> {
    evaluate_auth_request_with_output(
        cfg,
        upstream,
        conn_info,
        client_headers,
        None,
        orig_method,
        orig_host,
        orig_request_uri,
        from_trusted_proxy,
        metrics,
        shutdown,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_auth_request_with_output(
    cfg: &AuthRequestConfig,
    upstream: &Arc<UpstreamRuntime>,
    conn_info: &ConnectionInfo,
    client_headers: &mut HeaderMap,
    role_header: Option<&str>,
    orig_method: &Method,
    orig_host: &str,
    orig_request_uri: &str,
    from_trusted_proxy: bool,
    metrics: &ServerMetrics,
    shutdown: watch::Receiver<bool>,
    strict_output: Option<&str>,
) -> Result<(), Response<GateBody>> {
    // Strip any client-spoofed target headers BEFORE calling the auth subrequest.
    let copy_names: Vec<HeaderName> = cfg
        .copy_headers
        .iter()
        .filter_map(|n| HeaderName::from_bytes(n.as_bytes()).ok())
        .collect();
    for name in &copy_names {
        client_headers.remove(name);
    }

    let sub_method = Method::from_bytes(cfg.method.trim().as_bytes()).unwrap_or(Method::GET);
    let Ok(sub_uri) = cfg.uri.parse::<Uri>() else {
        return Err(auth_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid auth_request URI",
        ));
    };

    let mut sub_req = Request::new(RequestBody::empty(0));
    *sub_req.method_mut() = sub_method;
    *sub_req.uri_mut() = sub_uri;
    for (name, value) in client_headers.iter() {
        let lower = name.as_str();
        // Bodyless HTTP subrequest profile: NEVER copy framing/upgrade or gRPC media metadata
        // (`content-type`, `grpc-timeout`, `te`) so transport failures cannot be mapped to HTTP
        // 200 gRPC status responses (C1).
        if matches!(
            lower,
            "content-length"
                | "transfer-encoding"
                | "upgrade"
                | "connection"
                | "content-type"
                | "grpc-timeout"
                | "te"
        ) {
            continue;
        }
        sub_req.headers_mut().append(name.clone(), value.clone());
    }
    if let Ok(hv) = HeaderValue::from_str(orig_request_uri) {
        sub_req
            .headers_mut()
            .insert(HeaderName::from_static("x-original-uri"), hv);
    }
    if let Ok(hv) = HeaderValue::from_str(orig_method.as_str()) {
        sub_req
            .headers_mut()
            .insert(HeaderName::from_static("x-original-method"), hv);
    }
    if let Ok(hv) = HeaderValue::from_str(orig_host) {
        sub_req
            .headers_mut()
            .insert(HeaderName::from_static("x-original-host"), hv);
    }

    let meta = RequestMeta {
        request_id: 0,
        host: orig_host.to_string(),
        normalized_path: cfg.uri.clone(),
        forwarded_path: cfg.uri.clone(),
        matched_route_id: None,
        from_trusted_proxy,
        started_at: Instant::now(),
    };

    // Dedicated typed HTTP subrequest path: transport errors / timeouts / no-endpoint return
    // `Err(_)` (NEVER synthesized HTTP 200 gRPC error responses; C1).
    let Ok(auth_resp) = upstream
        .proxy_http_subrequest(conn_info, &meta, sub_req, metrics, shutdown)
        .await
    else {
        return Err(auth_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "auth_request upstream error",
        ));
    };
    let status = auth_resp.status();
    if status.is_success() {
        if copy_auth_response_headers(
            auth_resp.headers(),
            client_headers,
            &copy_names,
            role_header,
            strict_output,
        ) {
            return Ok(());
        }
        return Err(auth_error_response(
            StatusCode::BAD_GATEWAY,
            "invalid authentication service response",
        ));
    }
    if status == StatusCode::UNAUTHORIZED {
        let mut resp = auth_error_response(StatusCode::UNAUTHORIZED, "unauthorized");
        if let Some(www) = auth_resp.headers().get(WWW_AUTHENTICATE) {
            resp.headers_mut().insert(WWW_AUTHENTICATE, www.clone());
        }
        return Err(resp);
    }
    if status == StatusCode::FORBIDDEN {
        return Err(auth_error_response(StatusCode::FORBIDDEN, "forbidden"));
    }
    Err(auth_error_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        "auth_request upstream returned unexpected status",
    ))
}

fn copy_auth_response_headers(
    auth_headers: &HeaderMap,
    client_headers: &mut HeaderMap,
    copy_names: &[HeaderName],
    role_header: Option<&str>,
    strict_output: Option<&str>,
) -> bool {
    if let Some(name) = strict_output
        && copy_names
            .iter()
            .any(|target| target.as_str().eq_ignore_ascii_case(name))
        && auth_headers.get_all(name).iter().count() != 1
    {
        return false;
    }
    for name in copy_names {
        // A role is usable only if the auth service returned one field value.
        if role_header.is_some_and(|role| name.as_str().eq_ignore_ascii_case(role))
            && auth_headers.get_all(name).iter().nth(1).is_some()
        {
            continue;
        }
        if let Some(value) = auth_headers.get(name) {
            client_headers.insert(name.clone(), value.clone());
        }
    }
    true
}

// ================================================================================================
// 3. Pure-Rust JWT / JWS + JWKS Verifier (`auth_jwt`)
// ================================================================================================

#[derive(Clone)]
enum JwkKeyMaterial {
    Oct(Vec<u8>),
    EcP256(p256::ecdsa::VerifyingKey),
    EcP384(p384::ecdsa::VerifyingKey),
    Ed25519(EdVerifyingKey),
    Rsa(rsa::PublicKey),
}

#[derive(Clone)]
struct ParsedJwk {
    kid: Option<String>,
    alg: Option<JwtAlgorithm>,
    material: JwkKeyMaterial,
}

struct CachedJwks {
    keys: Arc<[ParsedJwk]>,
    fetched_at: Instant,
    last_attempt_at: Instant,
}

/// Compiled Pure-Rust JWT / JWKS verifier supporting HS256/384/512, ES256/384, `EdDSA`, RS256/384/512.
pub struct CompiledJwtAuth {
    realm: String,
    allowed_algs: Vec<JwtAlgorithm>,
    static_keys: Vec<ParsedJwk>,
    jwks_upstream: Option<String>,
    jwks_path: Option<String>,
    jwks_ttl: Duration,
    jwks_max_stale: Duration,
    remote_cache: Mutex<Option<CachedJwks>>,
    jwks_refresh_lock: tokio::sync::Mutex<()>,
    issuer: Option<String>,
    audience: Option<String>,
    leeway_secs: u64,
    allow_no_exp: bool,
    header_name: Option<HeaderName>,
    cookie_name: Option<String>,
    forward_claims: Vec<(String, HeaderName)>,
}

impl CompiledJwtAuth {
    /// Compiles and validates an [`AuthJwtConfig`].
    pub fn compile(cfg: &AuthJwtConfig) -> Result<Self, Error> {
        if cfg.allowed_algorithms.is_empty() {
            return Err(Error::ConfigValidation(
                "auth_jwt.allowed_algorithms must not be empty".into(),
            ));
        }
        let mut static_keys = Vec::new();
        if let Some(json_str) = &cfg.jwks_json {
            static_keys.extend(parse_jwks_json(json_str)?);
        }
        if let Some(path) = &cfg.jwks_file {
            let content = std::fs::read_to_string(path).map_err(|source| Error::Io {
                context: format!("reading auth_jwt jwks_file '{}'", path.display()),
                source,
            })?;
            static_keys.extend(parse_jwks_json(&content)?);
        }
        if static_keys.is_empty() && cfg.jwks_upstream.is_none() {
            return Err(Error::ConfigValidation(
                "auth_jwt must configure at least one of jwks_json, jwks_file, or jwks_upstream"
                    .into(),
            ));
        }
        if cfg.jwks_upstream.is_some() && cfg.jwks_path.as_deref().unwrap_or("").is_empty() {
            return Err(Error::ConfigValidation(
                "auth_jwt.jwks_upstream requires a non-empty jwks_path".into(),
            ));
        }
        let header_name = match &cfg.header_name {
            Some(n) => Some(HeaderName::from_bytes(n.as_bytes()).map_err(|_| {
                Error::ConfigValidation(format!("invalid auth_jwt.header_name '{n}'"))
            })?),
            None => None,
        };
        let mut forward_claims = Vec::with_capacity(cfg.forward_claims.len());
        for (claim, hdr) in &cfg.forward_claims {
            let hname = HeaderName::from_bytes(hdr.as_bytes()).map_err(|_| {
                Error::ConfigValidation(format!("invalid auth_jwt.forward_claims header '{hdr}'"))
            })?;
            if is_reserved_auth_output_header(hname.as_str()) {
                return Err(Error::ConfigValidation(format!(
                    "auth_jwt.forward_claims header '{hdr}' cannot target a protocol-reserved header"
                )));
            }
            forward_claims.push((claim.clone(), hname));
        }

        let jwks_ttl = Duration::from_secs(cfg.jwks_cache_ttl_secs.max(5));
        let jwks_max_stale = jwks_ttl.saturating_mul(4).max(Duration::from_secs(300));

        Ok(Self {
            realm: sanitize_realm(&cfg.realm),
            allowed_algs: cfg.allowed_algorithms.clone(),
            static_keys,
            jwks_upstream: cfg.jwks_upstream.clone(),
            jwks_path: cfg.jwks_path.clone(),
            jwks_ttl,
            jwks_max_stale,
            remote_cache: Mutex::new(None),
            jwks_refresh_lock: tokio::sync::Mutex::new(()),
            issuer: cfg.issuer.clone(),
            audience: cfg.audience.clone(),
            leeway_secs: cfg.leeway_secs,
            allow_no_exp: cfg.allow_no_exp,
            header_name,
            cookie_name: cfg.cookie_name.clone(),
            forward_claims,
        })
    }

    /// Returns the configured forwarded claim output header names.
    pub fn forward_claim_headers(&self) -> impl Iterator<Item = &HeaderName> {
        self.forward_claims.iter().map(|(_, h)| h)
    }

    /// Returns the configured remote JWKS upstream ID if any.
    pub fn jwks_upstream_id(&self) -> Option<&str> {
        self.jwks_upstream.as_deref()
    }

    /// Verifies the request JWT and propagates configured claims to request headers.
    #[allow(clippy::too_many_arguments)]
    pub async fn verify_request(
        &self,
        headers: &mut HeaderMap,
        remote_upstream: Option<&Arc<UpstreamRuntime>>,
        conn_info: &ConnectionInfo,
        metrics: &ServerMetrics,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), Response<GateBody>> {
        self.verify_request_with_identity(
            headers,
            remote_upstream,
            conn_info,
            metrics,
            shutdown,
            [None, None],
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn verify_request_with_identity(
        &self,
        headers: &mut HeaderMap,
        remote_upstream: Option<&Arc<UpstreamRuntime>>,
        conn_info: &ConnectionInfo,
        metrics: &ServerMetrics,
        shutdown: watch::Receiver<bool>,
        identity_headers: [Option<&str>; 2],
    ) -> Result<(), Response<GateBody>> {
        // Always strip client-spoofed forwarded claim headers before verification.
        for (_, hname) in &self.forward_claims {
            headers.remove(hname);
        }

        let Some(token) = self.extract_token(headers) else {
            return Err(self.unauthorized_response("missing_token"));
        };

        // Borrow all three segments and the original signed bytes. Do not
        // allocate a list proportional to the number of separators.
        let Some((signing_input, signature)) = token.rsplit_once('.') else {
            return Err(self.unauthorized_response("invalid_token"));
        };
        let Some((header, payload)) = signing_input.split_once('.') else {
            return Err(self.unauthorized_response("invalid_token"));
        };
        if token.contains('=') || payload.contains('.') {
            return Err(self.unauthorized_response("invalid_token"));
        }
        let Ok(header_bytes) = base64url_decode(header) else {
            return Err(self.unauthorized_response("invalid_token"));
        };
        let Ok(payload_bytes) = base64url_decode(payload) else {
            return Err(self.unauthorized_response("invalid_token"));
        };
        let Ok(sig_bytes) = base64url_decode(signature) else {
            return Err(self.unauthorized_response("invalid_token"));
        };

        let strict_identity = identity_headers.iter().any(Option::is_some);
        let Ok(hdr_val) = parse_jwt_object(&header_bytes, strict_identity) else {
            return Err(self.unauthorized_response("invalid_token"));
        };
        drop(header_bytes);
        if !hdr_val.is_object() {
            return Err(self.unauthorized_response("invalid_token"));
        }
        // RFC 7515 §4.1.11: reject any unsupported critical (`crit`) header extensions.
        if hdr_val.get("crit").is_some() {
            return Err(self.unauthorized_response("invalid_token"));
        }
        let Some(alg_str) = hdr_val.get("alg").and_then(serde_json::Value::as_str) else {
            return Err(self.unauthorized_response("invalid_token"));
        };
        let Some(alg) = JwtAlgorithm::from_str_strict(alg_str) else {
            return Err(self.unauthorized_response("invalid_token"));
        };
        if !self.allowed_algs.contains(&alg) {
            return Err(self.unauthorized_response("invalid_token"));
        }
        let kid = match hdr_val.get("kid") {
            None => None,
            Some(serde_json::Value::String(s)) => Some(s.as_str()),
            Some(_) => return Err(self.unauthorized_response("invalid_token")),
        };

        let mut verified = Self::try_verify_with_keys(
            &self.static_keys,
            alg,
            kid,
            signing_input.as_bytes(),
            &sig_bytes,
        );

        if !verified && let Some(up) = remote_upstream {
            let remote_keys = self
                .get_or_fetch_remote_jwks(up, conn_info, metrics, shutdown, kid)
                .await;
            verified = Self::try_verify_with_keys(
                &remote_keys,
                alg,
                kid,
                signing_input.as_bytes(),
                &sig_bytes,
            );
        }

        if !verified {
            return Err(self.unauthorized_response("invalid_token"));
        }

        let Ok(claims) = parse_jwt_object(&payload_bytes, strict_identity) else {
            return Err(self.unauthorized_response("invalid_token"));
        };
        drop(payload_bytes);
        if !self.validate_claims(&claims) {
            return Err(self.unauthorized_response("invalid_token"));
        }

        self.forward_verified_claims(&claims, headers, identity_headers);
        Ok(())
    }

    fn forward_verified_claims(
        &self,
        claims: &serde_json::Value,
        headers: &mut HeaderMap,
        identity_headers: [Option<&str>; 2],
    ) {
        for (claim_key, hname) in &self.forward_claims {
            if let Some(val) = claims.get(claim_key) {
                // Roles and tenant identifiers must be single strings. Keep ordinary header forwarding
                // compatible with numeric and boolean claims.
                if identity_headers
                    .iter()
                    .flatten()
                    .any(|name| hname.as_str().eq_ignore_ascii_case(name))
                    && !val.is_string()
                {
                    continue;
                }
                let value = match val {
                    serde_json::Value::String(s) => HeaderValue::from_str(s).ok(),
                    serde_json::Value::Number(n) => {
                        HeaderValue::from_maybe_shared(Bytes::from(n.to_string())).ok()
                    }
                    serde_json::Value::Bool(b) => {
                        Some(HeaderValue::from_static(if *b { "true" } else { "false" }))
                    }
                    _ => continue,
                };
                if let Some(hv) = value {
                    headers.insert(hname.clone(), hv);
                }
            }
        }
    }

    fn extract_token<'a>(&self, headers: &'a HeaderMap) -> Option<&'a str> {
        if let Some(hname) = &self.header_name
            && let Some(raw) = headers.get(hname).and_then(|v| v.to_str().ok())
        {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(
                    trimmed
                        .strip_prefix("Bearer ")
                        .or_else(|| trimmed.strip_prefix("bearer "))
                        .unwrap_or(trimmed)
                        .trim(),
                );
            }
        }
        if let Some(auth) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok())
            && let Some(tok) = auth
                .strip_prefix("Bearer ")
                .or_else(|| auth.strip_prefix("bearer "))
        {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
        if let Some(cname) = &self.cookie_name {
            for val in headers.get_all(COOKIE) {
                if let Ok(s) = val.to_str() {
                    for pair in s.split(';') {
                        if let Some((k, v)) = pair.trim().split_once('=')
                            && k.trim() == cname
                            && !v.trim().is_empty()
                        {
                            return Some(v.trim());
                        }
                    }
                }
            }
        }
        None
    }

    fn try_verify_with_keys(
        keys: &[ParsedJwk],
        alg: JwtAlgorithm,
        kid: Option<&str>,
        signing_input: &[u8],
        sig: &[u8],
    ) -> bool {
        for key in keys {
            if let Some(want_kid) = kid
                && key.kid.as_deref() != Some(want_kid)
            {
                continue;
            }
            if let Some(key_alg) = key.alg
                && key_alg != alg
            {
                continue;
            }
            if verify_jws_signature(&key.material, alg, signing_input, sig) {
                return true;
            }
        }
        false
    }

    async fn get_or_fetch_remote_jwks(
        &self,
        upstream: &Arc<UpstreamRuntime>,
        conn_info: &ConnectionInfo,
        metrics: &ServerMetrics,
        shutdown: watch::Receiver<bool>,
        want_kid: Option<&str>,
    ) -> Arc<[ParsedJwk]> {
        let check_cache = || -> (bool, Arc<[ParsedJwk]>) {
            if let Ok(guard) = self.remote_cache.lock()
                && let Some(c) = guard.as_ref()
            {
                let age = c.fetched_at.elapsed();
                let within_ttl = age < self.jwks_ttl;
                let has_kid =
                    want_kid.is_none_or(|k| c.keys.iter().any(|j| j.kid.as_deref() == Some(k)));
                let attempt_recent = c.last_attempt_at.elapsed() < Duration::from_secs(10);
                if (within_ttl && (has_kid || attempt_recent))
                    || (age < self.jwks_max_stale && attempt_recent)
                {
                    return (true, Arc::clone(&c.keys));
                }
                if age < self.jwks_max_stale {
                    return (false, Arc::clone(&c.keys));
                }
            }
            (false, Arc::default())
        };

        if let (true, cached) = check_cache() {
            return cached;
        }

        // Single-flight refresh lock prevents remote JWKS stampedes on expiry or unknown-`kid` bursts (H6).
        let _refresh_guard = self.jwks_refresh_lock.lock().await;
        let (fresh_after_wait, stale_fallback) = check_cache();
        if fresh_after_wait {
            return stale_fallback;
        }

        let Some(path) = &self.jwks_path else {
            return stale_fallback;
        };
        let Ok(uri) = path.parse::<Uri>() else {
            return stale_fallback;
        };
        let mut req = Request::new(RequestBody::empty(0));
        *req.method_mut() = Method::GET;
        *req.uri_mut() = uri;
        // Leave `host` empty so `build_upstream_request` uses the upstream's validated TLS SNI
        // authority or concrete endpoint address instead of a bogus `"jwks"` Host header (H6).
        let meta = RequestMeta {
            request_id: 0,
            host: String::new(),
            normalized_path: path.clone(),
            forwarded_path: path.clone(),
            matched_route_id: None,
            from_trusted_proxy: false,
            started_at: Instant::now(),
        };

        let fetch_res = async {
            let resp = upstream
                .proxy_http_subrequest(conn_info, &meta, req, metrics, shutdown)
                .await
                .ok()?;
            if !resp.status().is_success() {
                return None;
            }
            // Enforce hard streaming 1 MiB ceiling BEFORE collecting bytes in memory (H6).
            let collected = Limited::new(resp.into_body(), 1024 * 1024)
                .collect()
                .await
                .ok()?;
            let bytes = collected.to_bytes();
            let text = core::str::from_utf8(&bytes).ok()?;
            let parsed = parse_jwks_json(text).ok()?;
            if parsed.len() > 256 {
                return None;
            }
            Some(Arc::<[ParsedJwk]>::from(parsed))
        }
        .await;

        let now = Instant::now();
        if let Some(parsed) = fetch_res {
            if let Ok(mut guard) = self.remote_cache.lock() {
                *guard = Some(CachedJwks {
                    keys: Arc::clone(&parsed),
                    fetched_at: now,
                    last_attempt_at: now,
                });
            }
            parsed
        } else {
            if let Ok(mut guard) = self.remote_cache.lock()
                && let Some(c) = guard.as_mut()
            {
                c.last_attempt_at = now;
                if c.fetched_at.elapsed() >= self.jwks_max_stale {
                    c.keys = Arc::default();
                    return Arc::clone(&c.keys);
                }
                return Arc::clone(&c.keys);
            }
            stale_fallback
        }
    }

    fn validate_claims(&self, claims: &serde_json::Value) -> bool {
        if !claims.is_object() {
            return false;
        }
        let now = unix_now_secs();
        match claims.get("exp") {
            Some(v) => {
                let Some(exp) = parse_numeric_date_floor(v) else {
                    return false;
                };
                // RFC 7519 §4.1.4: token MUST be rejected on or after expiration time.
                if now >= exp.saturating_add(self.leeway_secs) {
                    return false;
                }
            }
            None if !self.allow_no_exp => return false,
            None => {}
        }
        if let Some(v) = claims.get("nbf") {
            let Some(nbf) = parse_numeric_date_ceil(v) else {
                return false;
            };
            if now.saturating_add(self.leeway_secs) < nbf {
                return false;
            }
        }
        if let Some(want_iss) = &self.issuer
            && claims.get("iss").and_then(serde_json::Value::as_str) != Some(want_iss.as_str())
        {
            return false;
        }
        match (&self.audience, claims.get("aud")) {
            (Some(want_aud), Some(serde_json::Value::String(s))) => {
                if s != want_aud {
                    return false;
                }
            }
            (Some(want_aud), Some(serde_json::Value::Array(arr))) => {
                if arr.is_empty()
                    || !arr.iter().all(serde_json::Value::is_string)
                    || !arr.iter().any(|v| v.as_str() == Some(want_aud.as_str()))
                {
                    return false;
                }
            }
            // RFC 7519 §4.1.3: reject both missing/mismatched required `aud` AND unexpected `aud`
            // when no recipient audience is configured.
            (Some(_), _) | (None, Some(_)) => return false,
            (None, None) => {}
        }
        true
    }

    fn unauthorized_response(&self, error_code: &str) -> Response<GateBody> {
        let mut resp = Response::new(GateBody::full(Bytes::from_static(b"invalid JWT token")));
        *resp.status_mut() = StatusCode::UNAUTHORIZED;
        if let Ok(hv) = HeaderValue::from_str(&format!(
            "Bearer realm=\"{}\", error=\"{error_code}\"",
            self.realm
        )) {
            resp.headers_mut().insert(WWW_AUTHENTICATE, hv);
        }
        resp
    }
}

fn parse_jwt_object(bytes: &[u8], strict: bool) -> Result<serde_json::Value, serde_json::Error> {
    if strict {
        serde_json::from_slice::<UniqueJwtObject>(bytes).map(|object| object.0)
    } else {
        serde_json::from_slice(bytes)
    }
}

// Reject duplicate top-level keys before interpreting API identity or role claims.
struct UniqueJwtObject(serde_json::Value);

impl<'de> Deserialize<'de> for UniqueJwtObject {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct JwtObjectVisitor;

        impl<'de> serde::de::Visitor<'de> for JwtObjectVisitor {
            type Value = UniqueJwtObject;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JWT object with unique keys")
            }

            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Self::Value, M::Error> {
                let mut claims = serde_json::Map::new();
                while let Some((key, value)) = map.next_entry::<String, serde_json::Value>()? {
                    if claims.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate JWT field"));
                    }
                }
                Ok(UniqueJwtObject(serde_json::Value::Object(claims)))
            }
        }

        deserializer.deserialize_map(JwtObjectVisitor)
    }
}

#[allow(clippy::cast_precision_loss)]
fn parse_numeric_date_floor(v: &serde_json::Value) -> Option<u64> {
    if let Some(u) = v.as_u64() {
        return Some(u);
    }
    if let Some(f) = v.as_f64()
        && f.is_finite()
        && f >= 0.0
        && f <= (u64::MAX as f64)
    {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        return Some(f.floor() as u64);
    }
    None
}

#[allow(clippy::cast_precision_loss)]
fn parse_numeric_date_ceil(v: &serde_json::Value) -> Option<u64> {
    if let Some(u) = v.as_u64() {
        return Some(u);
    }
    if let Some(f) = v.as_f64()
        && f.is_finite()
        && f >= 0.0
        && f <= (u64::MAX as f64)
    {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        return Some(f.ceil() as u64);
    }
    None
}

#[allow(clippy::too_many_lines)]
fn parse_jwks_json(json_str: &str) -> Result<Vec<ParsedJwk>, Error> {
    let val: serde_json::Value = serde_json::from_str(json_str)
        .map_err(|err| Error::ConfigValidation(format!("invalid JWKS JSON: {err}")))?;
    let Some(arr) = val.get("keys").and_then(serde_json::Value::as_array) else {
        return Err(Error::ConfigValidation(
            "JWKS JSON must contain a `keys` array".into(),
        ));
    };
    let mut keys = Vec::new();
    for item in arr {
        // RFC 7517 §§4.2–4.3: enforce `use == "sig"` and `key_ops` contains `"verify"` when present.
        if let Some(use_val) = item.get("use")
            && use_val.as_str() != Some("sig")
        {
            continue;
        }
        if let Some(ops_val) = item.get("key_ops") {
            let Some(ops_arr) = ops_val.as_array() else {
                continue;
            };
            if !ops_arr.iter().any(|op| op.as_str() == Some("verify")) {
                continue;
            }
        }
        let Some(kty) = item.get("kty").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let kid = match item.get("kid") {
            None => None,
            Some(serde_json::Value::String(s)) => Some(s.clone()),
            Some(_) => continue,
        };
        let alg = match item.get("alg") {
            None => None,
            Some(serde_json::Value::String(s)) => {
                let Some(parsed_alg) = JwtAlgorithm::from_str_strict(s) else {
                    continue;
                };
                Some(parsed_alg)
            }
            Some(_) => continue,
        };

        let material = match kty {
            "oct" => {
                let Some(k_b64) = item.get("k").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                let Ok(secret) = base64url_decode(k_b64) else {
                    continue;
                };
                if secret.len() < 32 {
                    continue;
                }
                JwkKeyMaterial::Oct(secret)
            }
            "OKP" => {
                let crv = item.get("crv").and_then(serde_json::Value::as_str);
                if crv != Some("Ed25519") {
                    continue;
                }
                let Some(x_b64) = item.get("x").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                let Ok(x_bytes) = base64url_decode(x_b64) else {
                    continue;
                };
                let Ok(arr32): Result<[u8; 32], _> = x_bytes.try_into() else {
                    continue;
                };
                let Ok(vk) = EdVerifyingKey::from_bytes(&arr32) else {
                    continue;
                };
                JwkKeyMaterial::Ed25519(vk)
            }
            "EC" => {
                let Some(crv) = item.get("crv").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                let (Some(x_b64), Some(y_b64)) = (
                    item.get("x").and_then(serde_json::Value::as_str),
                    item.get("y").and_then(serde_json::Value::as_str),
                ) else {
                    continue;
                };
                let (Ok(x), Ok(y)) = (base64url_decode(x_b64), base64url_decode(y_b64)) else {
                    continue;
                };
                match crv {
                    "P-256" if x.len() == 32 && y.len() == 32 => {
                        let mut sec1 = [0u8; 65];
                        sec1[0] = 0x04;
                        sec1[1..33].copy_from_slice(&x);
                        sec1[33..65].copy_from_slice(&y);
                        let Ok(vk) = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1) else {
                            continue;
                        };
                        JwkKeyMaterial::EcP256(vk)
                    }
                    "P-384" if x.len() == 48 && y.len() == 48 => {
                        let mut sec1 = [0u8; 97];
                        sec1[0] = 0x04;
                        sec1[1..49].copy_from_slice(&x);
                        sec1[49..97].copy_from_slice(&y);
                        let Ok(vk) = p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1) else {
                            continue;
                        };
                        JwkKeyMaterial::EcP384(vk)
                    }
                    _ => continue,
                }
            }
            "RSA" => {
                let (Some(n_b64), Some(e_b64)) = (
                    item.get("n").and_then(serde_json::Value::as_str),
                    item.get("e").and_then(serde_json::Value::as_str),
                ) else {
                    continue;
                };
                let (Ok(n_raw), Ok(e_raw)) = (base64url_decode(n_b64), base64url_decode(e_b64))
                else {
                    continue;
                };
                // Strip leading 0x00 bytes BEFORE measuring exact RSA modulus bit-length so
                // zero-padded 1024-bit moduli can NEVER bypass the 2048-bit floor, and valid
                // 8192-bit moduli with a leading sign byte are accepted cleanly (H5/M2).
                let n_start = n_raw.iter().position(|&b| b != 0).unwrap_or(n_raw.len());
                let n_trimmed = &n_raw[n_start..];
                let e_start = e_raw.iter().position(|&b| b != 0).unwrap_or(e_raw.len());
                let e_trimmed = &e_raw[e_start..];
                if n_trimmed.is_empty() || e_trimmed.is_empty() {
                    continue;
                }
                let exact_n_bits = u32::try_from(n_trimmed.len().saturating_mul(8))
                    .unwrap_or(0)
                    .saturating_sub(n_trimmed[0].leading_zeros());
                if !(2048..=8192).contains(&exact_n_bits) {
                    continue;
                }
                let n_alloc_bits = u32::try_from(n_trimmed.len().saturating_mul(8)).unwrap_or(0);
                let e_alloc_bits = u32::try_from(e_trimmed.len().saturating_mul(8)).unwrap_or(0);
                let Ok(n_int) = rsa::BoxedUint::from_be_slice(n_trimmed, n_alloc_bits) else {
                    continue;
                };
                let Ok(e_int) = rsa::BoxedUint::from_be_slice(e_trimmed, e_alloc_bits) else {
                    continue;
                };
                let Ok(pk) = rsa::PublicKey::new(n_int, e_int) else {
                    continue;
                };
                JwkKeyMaterial::Rsa(pk)
            }
            _ => continue,
        };
        keys.push(ParsedJwk { kid, alg, material });
    }
    Ok(keys)
}

fn verify_jws_signature(
    material: &JwkKeyMaterial,
    alg: JwtAlgorithm,
    signing_input: &[u8],
    sig: &[u8],
) -> bool {
    // Strict key-type <-> algorithm binding prevents alg-confusion attacks!
    match (material, alg) {
        (JwkKeyMaterial::Oct(secret), JwtAlgorithm::HS256) => {
            if secret.len() < 32 {
                return false;
            }
            let expected = hmac_sha256(secret, signing_input);
            constant_time_eq_bytes(&expected, sig)
        }
        (JwkKeyMaterial::Oct(secret), JwtAlgorithm::HS384) => {
            if secret.len() < 48 {
                return false;
            }
            let expected = hmac_sha384(secret, signing_input);
            constant_time_eq_bytes(&expected, sig)
        }
        (JwkKeyMaterial::Oct(secret), JwtAlgorithm::HS512) => {
            if secret.len() < 64 {
                return false;
            }
            let expected = hmac_sha512(secret, signing_input);
            constant_time_eq_bytes(&expected, sig)
        }
        (JwkKeyMaterial::EcP256(vk), JwtAlgorithm::ES256) => {
            let Ok(ec_sig) = p256::ecdsa::Signature::from_slice(sig) else {
                return false;
            };
            vk.verify(signing_input, &ec_sig).is_ok()
        }
        (JwkKeyMaterial::EcP384(vk), JwtAlgorithm::ES384) => {
            let Ok(ec_sig) = p384::ecdsa::Signature::from_slice(sig) else {
                return false;
            };
            vk.verify(signing_input, &ec_sig).is_ok()
        }
        (JwkKeyMaterial::Ed25519(vk), JwtAlgorithm::EdDSA) => {
            let Ok(arr64): Result<[u8; 64], _> = sig.try_into() else {
                return false;
            };
            let ed_sig = EdSignature::from_bytes(&arr64);
            vk.verify_strict(signing_input, &ed_sig).is_ok()
        }
        (JwkKeyMaterial::Rsa(pk), JwtAlgorithm::RS256) => {
            pk.pkcs1v15_verify::<Sha256>(signing_input, sig).is_ok()
        }
        (JwkKeyMaterial::Rsa(pk), JwtAlgorithm::RS384) => {
            pk.pkcs1v15_verify::<Sha384>(signing_input, sig).is_ok()
        }
        (JwkKeyMaterial::Rsa(pk), JwtAlgorithm::RS512) => {
            pk.pkcs1v15_verify::<Sha512>(signing_input, sig).is_ok()
        }
        _ => false,
    }
}

// ================================================================================================
// 4. Signed Expiring URLs (`secure_link`)
// ================================================================================================

/// Evaluates a [`SecureLinkConfig`] against the request query string and variables.
pub fn verify_secure_link(
    cfg: &SecureLinkConfig,
    query: Option<&str>,
    vars: &RequestVars<'_>,
) -> Result<(), Response<GateBody>> {
    let query_str = query.unwrap_or("");
    let mut sig_val: Option<&str> = None;
    let mut expires_val: Option<&str> = None;

    for pair in query_str.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == cfg.sig_param {
                if sig_val.is_some() {
                    return Err(auth_error_response(
                        StatusCode::FORBIDDEN,
                        "duplicate secure_link signature parameter",
                    ));
                }
                sig_val = Some(v);
            } else if cfg.expires_param.as_deref() == Some(k) {
                if expires_val.is_some() {
                    return Err(auth_error_response(
                        StatusCode::FORBIDDEN,
                        "duplicate secure_link expiration parameter",
                    ));
                }
                expires_val = Some(v);
            }
        }
    }

    let Some(sig_raw) = sig_val else {
        return Err(auth_error_response(
            StatusCode::FORBIDDEN,
            "missing secure_link signature",
        ));
    };

    let expires_str = if cfg.expires_param.is_some() {
        let Some(exp_raw) = expires_val else {
            return Err(auth_error_response(
                StatusCode::FORBIDDEN,
                "missing secure_link expiration",
            ));
        };
        let Ok(exp_ts) = exp_raw.parse::<u64>() else {
            return Err(auth_error_response(
                StatusCode::FORBIDDEN,
                "invalid secure_link expiration",
            ));
        };
        if unix_now_secs() >= exp_ts {
            let status = StatusCode::from_u16(cfg.expired_status).unwrap_or(StatusCode::GONE);
            return Err(auth_error_response(status, "secure_link expired"));
        }
        exp_raw
    } else {
        ""
    };

    let replaced;
    let tmpl = if cfg.message_template.contains("$expires") {
        replaced = cfg.message_template.replace("$expires", expires_str);
        replaced.as_str()
    } else {
        &cfg.message_template
    };
    let expanded = expand_request_vars(tmpl, vars);
    let expected_mac = hmac_sha256(cfg.secret.as_bytes(), expanded.as_bytes());

    let provided_bytes = if sig_raw.len() == 64 && sig_raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex_decode(sig_raw).ok()
    } else {
        base64url_decode(sig_raw).ok()
    };
    let Some(provided) = provided_bytes else {
        return Err(auth_error_response(
            StatusCode::FORBIDDEN,
            "malformed secure_link signature",
        ));
    };
    if !constant_time_eq_bytes(&expected_mac, &provided) {
        return Err(auth_error_response(
            StatusCode::FORBIDDEN,
            "invalid secure_link signature",
        ));
    }
    Ok(())
}

/// Computes a URL-safe base64url (unpadded) HMAC-SHA256 `secure_link` signature helper.
pub fn compute_secure_link_signature(secret: &[u8], message: &[u8]) -> String {
    let mac = hmac_sha256(secret, message);
    base64url_encode(&mac)
}

/// Signs a prefix-scoped streaming authorization cookie value compatible with [`SignedCookieConfig`].
///
/// Format: `<base64url(path_prefix|expires_unix[|client_ip])>.<base64url(hmac_sha256(secret, payload))>`
pub fn sign_stream_cookie(
    secret: &[u8],
    path_prefix: &str,
    expires_unix: u64,
    client_ip: Option<&str>,
) -> String {
    let payload = match client_ip {
        Some(ip) if !ip.is_empty() => format!("{path_prefix}|{expires_unix}|{ip}"),
        _ => format!("{path_prefix}|{expires_unix}"),
    };
    let payload_b64 = base64url_encode(payload.as_bytes());
    let mac = hmac_sha256(secret, payload.as_bytes());
    let sig_b64 = base64url_encode(&mac);
    format!("{payload_b64}.{sig_b64}")
}

/// Verifies a prefix-scoped signed streaming cookie (`SignedCookieConfig`) using constant-time
/// HMAC-SHA256 validation, expiration enforcement, optional IP binding, and strict path-segment
/// prefix matching (so `/vod/1` never matches `/vod/10`).
/// Verifies a signed streaming cookie on `headers` against `normalized_path` and `client_ip`.
///
/// Rejects duplicate cookies of the same name, accepts optional RFC 6265 surrounding double
/// quotes, verifies HMAC-SHA256 in constant time, and treats `exp_unix` as inclusive
/// (`now_unix > exp_unix` is expired).
#[allow(clippy::too_many_lines)]
pub fn verify_signed_cookie(
    cfg: &SignedCookieConfig,
    headers: &HeaderMap,
    normalized_path: &str,
    client_ip: &str,
) -> Result<(), Response<GateBody>> {
    let mut token: Option<&str> = None;
    for val in headers.get_all(COOKIE) {
        let Ok(raw) = val.to_str() else {
            return Err(auth_error_response(
                StatusCode::FORBIDDEN,
                "malformed Cookie header encoding",
            ));
        };
        for pair in raw.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=')
                && k.trim() == cfg.cookie_name
            {
                if token.is_some() {
                    return Err(auth_error_response(
                        StatusCode::FORBIDDEN,
                        "duplicate signed streaming cookie",
                    ));
                }
                let trimmed = v.trim();
                let unquoted = trimmed
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(trimmed);
                token = Some(unquoted);
            }
        }
    }
    let Some(tok) = token else {
        return Err(auth_error_response(
            StatusCode::FORBIDDEN,
            "missing signed streaming cookie",
        ));
    };
    let Some((payload_b64, sig_b64)) = tok.split_once('.') else {
        return Err(auth_error_response(
            StatusCode::FORBIDDEN,
            "malformed signed streaming cookie",
        ));
    };
    if sig_b64.contains('.') {
        return Err(auth_error_response(
            StatusCode::FORBIDDEN,
            "malformed signed streaming cookie",
        ));
    }
    let Ok(payload_bytes) = base64url_decode(payload_b64) else {
        return Err(auth_error_response(
            StatusCode::FORBIDDEN,
            "invalid signed streaming cookie payload",
        ));
    };
    let Ok(provided_sig) = base64url_decode(sig_b64) else {
        return Err(auth_error_response(
            StatusCode::FORBIDDEN,
            "invalid signed streaming cookie signature",
        ));
    };
    let expected_mac = hmac_sha256(cfg.secret.as_bytes(), &payload_bytes);
    if !constant_time_eq_bytes(&expected_mac, &provided_sig) {
        return Err(auth_error_response(
            StatusCode::FORBIDDEN,
            "invalid signed streaming cookie signature",
        ));
    }
    let Ok(payload_str) = core::str::from_utf8(&payload_bytes) else {
        return Err(auth_error_response(
            StatusCode::FORBIDDEN,
            "invalid signed streaming cookie encoding",
        ));
    };
    let mut parts = payload_str.split('|');
    let Some(prefix) = parts.next() else {
        return Err(auth_error_response(
            StatusCode::FORBIDDEN,
            "missing signed streaming cookie prefix",
        ));
    };
    let Some(exp_str) = parts.next() else {
        return Err(auth_error_response(
            StatusCode::FORBIDDEN,
            "missing signed streaming cookie expiration",
        ));
    };
    let bound_ip = parts.next();
    if parts.next().is_some() {
        return Err(auth_error_response(
            StatusCode::FORBIDDEN,
            "unexpected fields in signed streaming cookie",
        ));
    }
    let Ok(exp_unix) = exp_str.parse::<u64>() else {
        return Err(auth_error_response(
            StatusCode::FORBIDDEN,
            "invalid signed streaming cookie expiration",
        ));
    };
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if now_unix > exp_unix {
        let status = StatusCode::from_u16(cfg.expired_status).unwrap_or(StatusCode::GONE);
        return Err(auth_error_response(
            status,
            "signed streaming cookie expired",
        ));
    }
    if cfg.bind_ip {
        let Some(expected_ip) = bound_ip else {
            return Err(auth_error_response(
                StatusCode::FORBIDDEN,
                "signed streaming cookie missing IP binding",
            ));
        };
        if !constant_time_eq_bytes(expected_ip.as_bytes(), client_ip.as_bytes()) {
            return Err(auth_error_response(
                StatusCode::FORBIDDEN,
                "signed streaming cookie IP mismatch",
            ));
        }
    }
    if !signed_cookie_path_matches(normalized_path, prefix) {
        return Err(auth_error_response(
            StatusCode::FORBIDDEN,
            "signed streaming cookie path prefix mismatch",
        ));
    }
    Ok(())
}

fn signed_cookie_path_matches(path: &str, prefix: &str) -> bool {
    if !prefix.starts_with('/') {
        return false;
    }
    if prefix == "/" || path == prefix {
        return true;
    }
    if prefix.ends_with('/') {
        return path.starts_with(prefix);
    }
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

// ================================================================================================
// Pure-Rust HMAC / Constant-Time / Base64 Utilities (zero external crates)
// ================================================================================================

/// Pure-Rust HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let d = Sha256::digest(key);
        k_block[..32].copy_from_slice(&d);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

/// Pure-Rust HMAC-SHA384 (RFC 2104).
pub fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
    const BLOCK: usize = 128;
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let d = Sha384::digest(key);
        k_block[..48].copy_from_slice(&d);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha384::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha384::new();
    outer.update(opad);
    outer.update(inner_digest);
    let mut out = [0u8; 48];
    out.copy_from_slice(&outer.finalize());
    out
}

/// Pure-Rust HMAC-SHA512 (RFC 2104).
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    const BLOCK: usize = 128;
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let d = Sha512::digest(key);
        k_block[..64].copy_from_slice(&d);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha512::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha512::new();
    outer.update(opad);
    outer.update(inner_digest);
    let mut out = [0u8; 64];
    out.copy_from_slice(&outer.finalize());
    out
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn sanitize_realm(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c.is_ascii() && !c.is_control() && c != '"' && c != '\\')
        .collect()
}

fn auth_error_response(status: StatusCode, msg: &'static str) -> Response<GateBody> {
    let mut resp = Response::new(GateBody::full(Bytes::from_static(msg.as_bytes())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Encodes bytes as unpadded Base64url (RFC 4648 §5).
pub fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i < input.len() {
        let b0 = u32::from(input[i]);
        let b1 = if i + 1 < input.len() {
            u32::from(input[i + 1])
        } else {
            0
        };
        let b2 = if i + 2 < input.len() {
            u32::from(input[i + 2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        }
        i += 3;
    }
    out
}

fn base64_decode(input: &str) -> Result<Vec<u8>, ()> {
    decode_b64_common(input, false)
}

fn base64url_decode(input: &str) -> Result<Vec<u8>, ()> {
    decode_b64_common(input, true)
}

fn decode_b64_common(input: &str, url_safe: bool) -> Result<Vec<u8>, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + (bytes.len() % 4 * 3) / 4);
    let mut chunk = [0u8; 4];
    let mut used = 0;
    for &b in bytes {
        if b == b'=' {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' if !url_safe => 62,
            b'/' if !url_safe => 63,
            b'-' if url_safe => 62,
            b'_' if url_safe => 63,
            _ => {
                out.zeroize();
                return Err(());
            }
        };
        chunk[used] = v;
        used += 1;
        if used == 4 {
            out.extend_from_slice(&[
                (chunk[0] << 2) | (chunk[1] >> 4),
                (chunk[1] << 4) | (chunk[2] >> 2),
                (chunk[2] << 6) | chunk[3],
            ]);
            used = 0;
        }
    }
    if used == 1 {
        out.zeroize();
        return Err(());
    }
    if used >= 2 {
        out.push((chunk[0] << 2) | (chunk[1] >> 4));
        if used == 3 {
            out.push((chunk[1] << 4) | (chunk[2] >> 2));
        }
    }
    Ok(out)
}

fn hex_decode(s: &str) -> Result<Vec<u8>, ()> {
    if (s.len() & 1) != 0 {
        return Err(());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i]).ok_or(())?;
        let lo = hex_nibble(bytes[i + 1]).ok_or(())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn decoding_block_boundaries_and_both_alphabets() {
        let data = (0..=255u8).collect::<Vec<_>>();
        for len in 0..=data.len() {
            let input = &data[..len];
            let encoded = base64url_encode(input);
            assert_eq!(base64url_decode(&encoded).expect("URL"), input);
            let mut standard = encoded.replace('-', "+").replace('_', "/");
            while !standard.len().is_multiple_of(4) {
                standard.push('=');
            }
            assert_eq!(base64_decode(&standard).expect("standard"), input);
        }
        for bad in ["A", "aGVsbG8#", "YWJjA", "/w", "+A"] {
            assert!(base64url_decode(bad).is_err());
        }
        assert!(base64_decode("_w").is_err());
        assert!(base64_decode("-A").is_err());
        assert!(validate_password_hash_format("$pbkdf2-sha256$5$dA==$bad$extra").is_err());
    }

    #[tokio::test]
    async fn malformed_basic_clears_forwarded_user_and_keeps_challenge() {
        let auth = CompiledBasicAuth::compile(&AuthBasicConfig {
            realm: "test\"area".into(),
            users: [("demo".to_owned(), "plain:test".to_owned())].into(),
            user_header: Some("X-User".into()),
            ..Default::default()
        })
        .expect("config");
        for value in [
            "Basic ZGVtbzp0ZXN0!",
            "Basic ZGVtbzp0ZXN0A",
            "Basic ZGVtbzp4",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(AUTHORIZATION, HeaderValue::from_static(value));
            headers.insert("x-user", HeaderValue::from_static("spoofed"));
            let reply = auth
                .verify_request(&mut headers)
                .await
                .expect_err("unauthorized");
            assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                reply.headers()[WWW_AUTHENTICATE],
                "Basic realm=\"testarea\", charset=\"UTF-8\""
            );
            assert!(!headers.contains_key("x-user"));
        }
    }

    #[test]
    fn basic_auth_verifies_sha256_and_pbkdf2_hashes() {
        let sha_hex = {
            let d = Sha256::digest(b"s3cr3t");
            let mut s = String::from("{sha256}");
            for b in d {
                use core::fmt::Write as _;
                let _ = write!(s, "{b:02x}");
            }
            s
        };
        assert!(verify_password_hash("s3cr3t", &sha_hex));
        assert!(!verify_password_hash("wrong", &sha_hex));

        let salt = b"randomsalt123456";
        let dk = pbkdf2_hmac_sha256(b"pqc-pass", salt, 1000);
        // Standard base64 encode helper via base64url -> standard for test.
        let b64_std = |raw: &[u8]| base64url_encode(raw).replace('-', "+").replace('_', "/");
        let pbkdf2_str = format!("$pbkdf2-sha256$1000${}${}", b64_std(salt), b64_std(&dk));
        assert!(verify_password_hash("pqc-pass", &pbkdf2_str));
        assert!(!verify_password_hash("wrong-pass", &pbkdf2_str));
    }

    #[test]
    fn secure_link_verifies_valid_rejects_tampered_and_expired() {
        let cfg = SecureLinkConfig {
            secret: "my-hmac-key".into(),
            ..SecureLinkConfig::default()
        };
        let future = unix_now_secs() + 600;
        let vars = RequestVars {
            scheme: "https",
            host: "cdn.example",
            http_host: "cdn.example",
            remote_addr: "127.0.0.1",
            uri: "/files/archive.tar.zst",
            args: "",
            request_uri: "/files/archive.tar.zst",
            x_forwarded_for: None,
            tls_protocol: "",
            tls_cipher: "",
            tls_kx: "",
            ..RequestVars::default()
        };
        let sig = compute_secure_link_signature(
            b"my-hmac-key",
            format!("{future}/files/archive.tar.zst").as_bytes(),
        );
        let q = format!("sig={sig}&expires={future}");
        assert!(verify_secure_link(&cfg, Some(&q), &vars).is_ok());

        // Tampered signature -> 403
        let bad_q = format!("sig=AAAA&expires={future}");
        assert_eq!(
            verify_secure_link(&cfg, Some(&bad_q), &vars)
                .expect_err("bad sig")
                .status(),
            StatusCode::FORBIDDEN
        );

        // Expired timestamp -> 410 Gone
        let expired = 1_000_000u64;
        let exp_sig = compute_secure_link_signature(
            b"my-hmac-key",
            format!("{expired}/files/archive.tar.zst").as_bytes(),
        );
        let exp_q = format!("sig={exp_sig}&expires={expired}");
        assert_eq!(
            verify_secure_link(&cfg, Some(&exp_q), &vars)
                .expect_err("expired")
                .status(),
            StatusCode::GONE
        );
    }
}
