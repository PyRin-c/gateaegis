//! Isolated cross-platform Administrative Control Plane (`AdminTransport`) and HTTP/1.1 Admin API.
//!
//! Completely separated from public data-plane listeners:
//! - Unix: `0600` Unix Domain Socket (`AdminEndpoint::UnixSocket`)
//! - Windows: local-only Named Pipe (`AdminEndpoint::WindowsNamedPipe`)
//! - Cross-platform: loopback-only TCP with CSPRNG 256-bit bearer token written to a token file
//!   (`0600` on Unix; inherits parent directory NTFS ACLs on Windows — place inside an
//!   owner-restricted directory or prefer `WindowsNamedPipe` on multi-user Windows hosts) and
//!   verified in constant time (`AdminEndpoint::LoopbackToken`)
//!
//! Endpoints:
//! - `GET /healthz`
//! - `GET /config/active`
//! - `POST /config/active`
//! - `GET /metrics`
//! - `GET /upstreams`
//! - `POST /upstreams/mutate`
//! - `POST /reload`
//! - `POST /cache/purge`

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use gateaegis_platform::AdminEndpoint;
use gateaegis_tls::fill_os_random;
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HOST};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::Error;
use crate::audit_log::{AuditActor, AuditEvent};
use crate::cache::PurgeMode;
pub use crate::config::config_digest;
use crate::http_sec::mark_sensitive_headers;
use crate::lb::{UpstreamMutationOp, UpstreamSummary};
use crate::metrics::ServerMetrics;
use crate::receipts::{NUMBER_LEN, Receipt, parse_number};
use crate::server::{ReloadController, ReloadFailure, ReloadOutcome};

const ADMIN_MAX_CONCURRENT_CONNS: usize = 16;
const ADMIN_MAX_MUTATIONS: u16 = 16;
const ADMIN_MAX_BODY_BYTES: usize = 64 * 1024;
const RECEIPT_LOOKUP_PATH: &str = "/receipts/lookup";
const ACTIVE_CONFIG_PATH: &str = "/config/active";
const RECEIPT_LOOKUP_MAX_BODY_BYTES: usize = NUMBER_LEN + 64;
const RECEIPT_NOT_FOUND: &str = r#"{"error":"unknown_or_expired"}"#;
const UNKNOWN_ENDPOINT: &str = r#"{"error":"unknown admin endpoint"}"#;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReceiptLookupBody {
    number: String,
}

const ADMIN_CLIENT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const ADMIN_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const ADMIN_CONN_TIMEOUT: Duration = Duration::from_secs(15);

/// Summary of a bound administrative control-plane endpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundAdmin {
    /// Human-readable description of the bound transport.
    pub endpoint: String,
    /// Concrete bound loopback socket address when using `LoopbackToken`.
    pub local_addr: Option<SocketAddr>,
    /// Path where the bearer token was written when using `LoopbackToken`.
    pub token_file: Option<PathBuf>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReloadRequestBody {
    #[serde(default)]
    force_ticket_rotation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_config_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_policy: Option<crate::signed_policy::PolicyPrecondition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_active: Option<ActiveConfigPrecondition>,
}

/// Source identity guarding a conditional reload on the authenticated Admin transport.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveConfigPrecondition {
    /// Opaque startup instance returned by the active configuration endpoint.
    pub instance: String,
    /// SHA-256 of the already running single-file configuration.
    pub sha256: String,
}

impl ActiveConfigPrecondition {
    fn is_valid(&self) -> bool {
        valid_hex(&self.instance, 32) && valid_hex(&self.sha256, 64)
    }
}

fn valid_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActiveConfigCheck {
    sha256: String,
    generation: u64,
    instance: Option<String>,
}

pub(crate) struct ConditionalReload {
    pub(crate) generation: u64,
    pub(crate) digest: String,
    pub(crate) policy: Option<crate::signed_policy::PolicyPrecondition>,
    pub(crate) active_config: Option<ActiveConfigPrecondition>,
}

#[derive(Deserialize)]
struct PublicationRefusal {
    error: String,
    active_generation: u64,
}

fn reload_failure_reason(failure: &ReloadFailure) -> &'static str {
    if failure.published {
        return "reload_published_degraded";
    }
    // Startup-only guards in reload_checked use this internal prefix. The message
    // itself may include user-supplied configuration and must stay off the wire.
    if matches!(&failure.error, Error::ConfigValidation(message) if message.starts_with("hot reload cannot "))
    {
        return "restart_required";
    }
    failure.error.log_code()
}

fn reload_response_error(status: StatusCode, body: &[u8]) -> Error {
    if let Ok(refusal) = serde_json::from_slice::<PublicationRefusal>(body) {
        match (status, refusal.error.as_str()) {
            (StatusCode::UNPROCESSABLE_ENTITY, "aegis_policy_rejected") => {
                return Error::AdminPolicyRejected {
                    active_generation: refusal.active_generation,
                };
            }
            (StatusCode::SERVICE_UNAVAILABLE, "audit_unavailable") => {
                return Error::AegisAuditUnavailable {
                    active_generation: Some(refusal.active_generation),
                };
            }
            (StatusCode::UNPROCESSABLE_ENTITY, "aegis_policy_identity_changed") => {
                return Error::PolicyIdentityChanged {
                    active_generation: refusal.active_generation,
                };
            }
            (StatusCode::UNPROCESSABLE_ENTITY, "active_config_changed") => {
                return Error::ActiveConfigChanged {
                    active_generation: refusal.active_generation,
                };
            }
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                reason @ ("restart_required"
                | "config_parse"
                | "config_validation"
                | "io"
                | "tls"
                | "platform"
                | "admin"
                | "reload_published_degraded"),
            ) => {
                return Error::Admin(format!(
                    "admin API returned HTTP 422 (reason={reason}, active_generation={})",
                    refusal.active_generation
                ));
            }
            _ => {}
        }
    }
    Error::Admin(format!("admin API returned HTTP {}", status.as_u16()))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PurgeRequestBody {
    cache: String,
    mode: PurgeMode,
    key: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MutateUpstreamRequestBody {
    upstream: String,
    operation: UpstreamMutationOp,
}

#[derive(Serialize)]
struct HealthzResponse<'a> {
    status: &'static str,
    generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_policy: Option<&'a crate::signed_policy::PolicyIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_instance: Option<&'a str>,
}

/// Decoded response returned by `GET /healthz` on the isolated administrative control plane.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct AdminHealthz {
    /// Health status string (typically `"ok"`).
    pub status: String,
    /// Currently active atomic configuration generation.
    pub generation: u64,
    /// Verified policy fixed for the server lifetime, when configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_policy: Option<crate::signed_policy::PolicyIdentity>,
    /// Instance identifier for detecting restarts of a signed-policy server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_instance: Option<String>,
}

/// Single-snapshot observation on the authenticated Admin configuration route.
/// Keep the digest private to the management plane.
#[derive(Serialize, Deserialize)]
pub struct AdminActiveConfig {
    /// Generation and policy metadata from the same observation.
    #[serde(flatten)]
    pub health: AdminHealthz,
    /// Restart-sensitive identifier. Absence makes the observation unverifiable.
    pub instance: Option<String>,
    /// SHA-256 of the exact applied TOML. Absence means there is no single-file source.
    pub sha256: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct PurgeResponse {
    purged: usize,
}

struct AdminContext {
    controller: Arc<ReloadController>,
    metrics: Arc<ServerMetrics>,
    default_config_path: Option<PathBuf>,
    expected_bearer: Option<Zeroizing<String>>,
    permits: Arc<Semaphore>,
    mutations: Arc<Semaphore>,
}

/// Starts the isolated administrative control-plane listener according to `endpoint` and spawns
/// its accept loop into `tasks` wired to `shutdown`.
pub async fn start_admin_server(
    endpoint: &AdminEndpoint,
    controller: Arc<ReloadController>,
    metrics: Arc<ServerMetrics>,
    default_config_path: Option<PathBuf>,
    tasks: &mut JoinSet<()>,
    shutdown: watch::Receiver<bool>,
) -> Result<BoundAdmin, Error> {
    let (bound, _) = prepare_admin_server(
        endpoint,
        controller,
        metrics,
        default_config_path,
        tasks,
        shutdown,
        false,
    )
    .await?;
    Ok(bound)
}

pub(crate) async fn prepare_admin_server(
    endpoint: &AdminEndpoint,
    controller: Arc<ReloadController>,
    metrics: Arc<ServerMetrics>,
    default_config_path: Option<PathBuf>,
    tasks: &mut JoinSet<()>,
    shutdown: watch::Receiver<bool>,
    defer_token: bool,
) -> Result<(BoundAdmin, Option<PendingAdminToken>), Error> {
    endpoint.validate()?;

    match endpoint {
        AdminEndpoint::LoopbackToken { bind, token_file } => {
            let tcp = TcpListener::bind(bind).await.map_err(|source| Error::Io {
                context: format!("binding admin loopback listener on {bind}"),
                source,
            })?;
            let local_addr = tcp.local_addr().map_err(|source| Error::Io {
                context: "reading admin local_addr".into(),
                source,
            })?;
            // Publish the new credential only after the listener is fully bound. If binding or
            // address inspection fails, an existing token remains valid for the still-running
            // admin endpoint instead of being replaced by an unusable credential.
            let token = generate_bearer_token()?;
            let pending = prepare_owner_only_token(token_file, &token)?;
            let pending = if defer_token {
                Some(pending)
            } else {
                pending.publish()?;
                None
            };
            let ctx = Arc::new(AdminContext {
                controller,
                metrics,
                default_config_path,
                expected_bearer: Some(token),
                permits: Arc::new(Semaphore::new(ADMIN_MAX_CONCURRENT_CONNS)),
                mutations: Arc::new(Semaphore::new(usize::from(ADMIN_MAX_MUTATIONS))),
            });
            tasks.spawn(run_tcp_admin_loop(tcp, ctx, shutdown));
            Ok((
                BoundAdmin {
                    endpoint: format!("loopback_token://{local_addr}"),
                    local_addr: Some(local_addr),
                    token_file: Some(token_file.clone()),
                },
                pending,
            ))
        }
        AdminEndpoint::UnixSocket { path } => start_unix_admin(
            path,
            controller,
            metrics,
            default_config_path,
            tasks,
            shutdown,
        )
        .map(|bound| (bound, None)),
        AdminEndpoint::WindowsNamedPipe { name } => start_named_pipe_admin(
            name,
            controller,
            metrics,
            default_config_path,
            tasks,
            shutdown,
        )
        .map(|bound| (bound, None)),
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|&s| s).await;
}

async fn run_tcp_admin_loop(
    tcp: TcpListener,
    ctx: Arc<AdminContext>,
    mut shutdown: watch::Receiver<bool>,
) {
    if !ctx.controller.wait_policy_activation().await {
        return;
    }
    let mut conns = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown) => break,
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            accept_res = tcp.accept() => {
                let Ok((stream, peer)) = accept_res else {
                    continue;
                };
                let actor = AuditActor { transport: "loopback_token", peer: Some(peer), unix_uid: None };
                let Ok(permit) = Arc::clone(&ctx.permits).try_acquire_owned() else {
                    log_admin_limit(&ctx, actor, "admin_connection_limit");
                    drop(stream);
                    continue;
                };
                let ctx = Arc::clone(&ctx);
                let conn_shutdown = shutdown.clone();
                conns.spawn(async move {
                    let _permit = permit;
                    serve_admin_io(stream, ctx, actor, conn_shutdown).await;
                });
            }
        }
    }
    while conns.join_next().await.is_some() {}
    wait_for_admin_mutations(&ctx).await;
}

async fn wait_for_admin_mutations(ctx: &AdminContext) {
    let _drained = ctx
        .mutations
        .acquire_many(u32::from(ADMIN_MAX_MUTATIONS))
        .await;
}

fn log_admin_limit(ctx: &AdminContext, actor: AuditActor, reason: &'static str) {
    ctx.metrics
        .security(
            "admin",
            actor.transport,
            ctx.controller.current_generation(),
            actor.peer.map(|p| p.ip()),
        )
        .limit(reason);
}

#[cfg(unix)]
pub(crate) struct UnixSocketPath {
    pub(crate) path: PathBuf,
    device: u64,
    inode: u64,
}

#[cfg(unix)]
impl UnixSocketPath {
    pub(crate) fn new(path: PathBuf) -> std::io::Result<Self> {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = path.symlink_metadata()?;
        Ok(Self {
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}

#[cfg(unix)]
impl Drop for UnixSocketPath {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
        if self.path.symlink_metadata().is_ok_and(|metadata| {
            metadata.file_type().is_socket()
                && metadata.dev() == self.device
                && metadata.ino() == self.inode
        }) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
fn start_unix_admin(
    path: &Path,
    controller: Arc<ReloadController>,
    metrics: Arc<ServerMetrics>,
    default_config_path: Option<PathBuf>,
    tasks: &mut JoinSet<()>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<BoundAdmin, Error> {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};

    // Never unlink an arbitrary regular file or symlink at `path` (H-8).
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(Error::ConfigValidation(format!(
                    "admin unix_socket path '{}' already exists and is not a Unix domain socket",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(Error::Io {
                context: format!("inspecting admin Unix socket path '{}'", path.display()),
                source,
            });
        }
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|source| Error::Io {
        context: format!("creating admin UDS parent '{}'", parent.display()),
        source,
    })?;

    // Bind inside a private `0700` staging directory, chmod to `0600`, then atomically rename into
    // `path` so there is zero `0755` race window between `bind()` and `set_permissions()` (H-8).
    let mut rnd = [0u8; 8];
    fill_os_random(&mut rnd)?;
    let suffix = u64::from_le_bytes(rnd);
    let staging_dir = parent.join(format!(".ga-adm-{suffix:016x}"));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging_dir)
        .map_err(|source| Error::Io {
            context: format!("creating private staging dir '{}'", staging_dir.display()),
            source,
        })?;
    let staged_socket = staging_dir.join("s");

    let bind_res = (|| -> Result<_, Error> {
        let listener =
            tokio::net::UnixListener::bind(&staged_socket).map_err(|source| Error::Io {
                context: format!(
                    "binding staged admin Unix socket '{}'",
                    staged_socket.display()
                ),
                source,
            })?;
        let mut cleanup =
            UnixSocketPath::new(staged_socket.clone()).map_err(|source| Error::Io {
                context: "reading bound admin Unix socket metadata".into(),
                source,
            })?;
        std::fs::set_permissions(&staged_socket, std::fs::Permissions::from_mode(0o600)).map_err(
            |source| Error::Io {
                context: format!("setting 0600 permissions on '{}'", staged_socket.display()),
                source,
            },
        )?;
        std::fs::rename(&staged_socket, path).map_err(|source| Error::Io {
            context: format!(
                "publishing admin Unix socket '{}' from staging",
                path.display()
            ),
            source,
        })?;
        path.clone_into(&mut cleanup.path);
        Ok((listener, cleanup))
    })();
    let _ = std::fs::remove_dir(&staging_dir);
    let (listener, cleanup) = bind_res?;

    let ctx = Arc::new(AdminContext {
        controller,
        metrics,
        default_config_path,
        expected_bearer: None,
        permits: Arc::new(Semaphore::new(ADMIN_MAX_CONCURRENT_CONNS)),
        mutations: Arc::new(Semaphore::new(usize::from(ADMIN_MAX_MUTATIONS))),
    });
    tasks.spawn(async move {
        let _cleanup = cleanup;
        if !ctx.controller.wait_policy_activation().await {
            return;
        }
        let mut conns = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                () = wait_shutdown(&mut shutdown) => break,
                Some(_) = conns.join_next(), if !conns.is_empty() => {}
                accept_res = listener.accept() => {
                    let Ok((stream, _)) = accept_res else {
                        continue;
                    };
                    let actor = AuditActor {
                        transport: "unix_socket",
                        peer: None,
                        unix_uid: stream.peer_cred().ok().map(|cred| cred.uid()),
                    };
                    let Ok(permit) = Arc::clone(&ctx.permits).try_acquire_owned() else {
                        log_admin_limit(&ctx, actor, "admin_connection_limit");
                        drop(stream);
                        continue;
                    };
                    let ctx = Arc::clone(&ctx);
                    let conn_shutdown = shutdown.clone();
                    conns.spawn(async move {
                        let _permit = permit;
                        serve_admin_io(stream, ctx, actor, conn_shutdown).await;
                    });
                }
            }
        }
        while conns.join_next().await.is_some() {}
        wait_for_admin_mutations(&ctx).await;
    });

    Ok(BoundAdmin {
        endpoint: format!("unix://{}", path.display()),
        local_addr: None,
        token_file: None,
    })
}

#[cfg(not(unix))]
fn start_unix_admin(
    path: &Path,
    _controller: Arc<ReloadController>,
    _metrics: Arc<ServerMetrics>,
    _default_config_path: Option<PathBuf>,
    _tasks: &mut JoinSet<()>,
    _shutdown: watch::Receiver<bool>,
) -> Result<BoundAdmin, Error> {
    Err(Error::ConfigValidation(format!(
        "admin unix_socket '{}' is only supported on Unix platforms (use loopback_token or windows_named_pipe on Windows)",
        path.display()
    )))
}

#[cfg(windows)]
fn start_named_pipe_admin(
    name: &str,
    controller: Arc<ReloadController>,
    metrics: Arc<ServerMetrics>,
    default_config_path: Option<PathBuf>,
    tasks: &mut JoinSet<()>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<BoundAdmin, Error> {
    use tokio::net::windows::named_pipe::ServerOptions;

    let first = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(name)
        .map_err(|source| Error::Io {
            context: format!("creating admin Windows named pipe '{name}'"),
            source,
        })?;
    let pipe_name = name.to_string();
    let ctx = Arc::new(AdminContext {
        controller,
        metrics,
        default_config_path,
        expected_bearer: None,
        permits: Arc::new(Semaphore::new(ADMIN_MAX_CONCURRENT_CONNS)),
        mutations: Arc::new(Semaphore::new(usize::from(ADMIN_MAX_MUTATIONS))),
    });

    tasks.spawn(async move {
        let mut conns = JoinSet::new();
        let mut server = first;
        let mut consecutive_errors = 0u32;
        loop {
            tokio::select! {
                biased;
                () = wait_shutdown(&mut shutdown) => break,
                Some(_) = conns.join_next(), if !conns.is_empty() => {}
                res = server.connect() => {
                    if let Err(err) = res {
                        consecutive_errors = consecutive_errors.saturating_add(1);
                        tracing::warn!(
                            pipe = %pipe_name,
                            error = %err,
                            attempt = consecutive_errors,
                            "admin Windows named pipe connect failed; recreating pipe instance"
                        );
                        let backoff = Duration::from_millis(50u64.saturating_mul(1u64 << consecutive_errors.min(5)));
                        tokio::select! {
                            biased;
                            () = wait_shutdown(&mut shutdown) => break,
                            () = tokio::time::sleep(backoff) => {}
                        }
                        match ServerOptions::new()
                            .reject_remote_clients(true)
                            .create(&pipe_name)
                        {
                            Ok(next_srv) => {
                                server = next_srv;
                                continue;
                            }
                            Err(create_err) => {
                                tracing::error!(
                                    pipe = %pipe_name,
                                    error = %create_err,
                                    "admin Windows named pipe recovery failed; control plane stopped"
                                );
                                break;
                            }
                        }
                    }
                    consecutive_errors = 0;
                    let connected = server;
                    match ServerOptions::new()
                        .reject_remote_clients(true)
                        .create(&pipe_name)
                    {
                        Ok(next_srv) => server = next_srv,
                        Err(err) => {
                            tracing::error!(
                                pipe = %pipe_name,
                                error = %err,
                                "failed to create replacement admin Windows named pipe instance; control plane stopped"
                            );
                            break;
                        }
                    }
                    let actor = AuditActor { transport: "windows_named_pipe", peer: None, unix_uid: None };
                    let Ok(permit) = Arc::clone(&ctx.permits).try_acquire_owned() else {
                        log_admin_limit(&ctx, actor, "admin_connection_limit");
                        drop(connected);
                        continue;
                    };
                    let ctx = Arc::clone(&ctx);
                    let conn_shutdown = shutdown.clone();
                    conns.spawn(async move {
                        let _permit = permit;
                        serve_admin_io(connected, ctx, actor, conn_shutdown).await;
                    });
                }
            }
        }
        while conns.join_next().await.is_some() {}
        wait_for_admin_mutations(&ctx).await;
    });

    Ok(BoundAdmin {
        endpoint: format!("pipe://{name}"),
        local_addr: None,
        token_file: None,
    })
}

#[cfg(not(windows))]
fn start_named_pipe_admin(
    name: &str,
    _controller: Arc<ReloadController>,
    _metrics: Arc<ServerMetrics>,
    _default_config_path: Option<PathBuf>,
    _tasks: &mut JoinSet<()>,
    _shutdown: watch::Receiver<bool>,
) -> Result<BoundAdmin, Error> {
    Err(Error::ConfigValidation(format!(
        "admin windows_named_pipe '{name}' is only supported on Windows"
    )))
}

async fn serve_admin_io<S>(
    stream: S,
    ctx: Arc<AdminContext>,
    actor: AuditActor,
    mut shutdown: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if !ctx.controller.wait_policy_activation().await {
        return;
    }
    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
        let ctx = Arc::clone(&ctx);
        async move { Ok::<_, core::convert::Infallible>(handle_admin_request(ctx, actor, req).await) }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .keep_alive(false)
        .header_read_timeout(ADMIN_HEADER_TIMEOUT)
        .max_buf_size(16 * 1024);

    let conn = builder.serve_connection(TokioIo::new(stream), svc);
    tokio::pin!(conn);

    tokio::select! {
        biased;
        _ = tokio::time::timeout(ADMIN_CONN_TIMEOUT, conn.as_mut()) => {}
        () = wait_shutdown(&mut shutdown) => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(Duration::from_secs(2), conn).await;
        }
    }
}

fn audit_route(method: &Method, path: &str) -> (&'static str, &'static str, &'static str, bool) {
    match (method, path) {
        (&Method::GET, "/healthz") => ("/healthz", "read_health", "server", false),
        (&Method::GET, ACTIVE_CONFIG_PATH) => (
            ACTIVE_CONFIG_PATH,
            "observe_configuration",
            "configuration",
            false,
        ),
        (&Method::POST, ACTIVE_CONFIG_PATH) => (
            ACTIVE_CONFIG_PATH,
            "check_configuration",
            "configuration",
            true,
        ),
        (&Method::GET, "/metrics") => ("/metrics", "read_metrics", "server", false),
        (&Method::GET, "/upstreams") => ("/upstreams", "list_upstreams", "upstreams", false),
        (&Method::POST, "/upstreams/mutate") => {
            ("/upstreams/mutate", "mutate_upstream", "upstream", true)
        }
        (&Method::POST, "/reload") => ("/reload", "reload", "configuration", true),
        (&Method::POST, "/cache/purge") => ("/cache/purge", "purge_cache", "cache", true),
        (&Method::POST, RECEIPT_LOOKUP_PATH) => {
            (RECEIPT_LOOKUP_PATH, "lookup_receipt", "receipt", false)
        }
        _ => ("unknown", "unknown", "unknown", false),
    }
}

async fn handle_admin_request(
    ctx: Arc<AdminContext>,
    actor: AuditActor,
    mut req: Request<hyper::body::Incoming>,
) -> Response<Full<Bytes>> {
    mark_sensitive_headers(req.headers_mut());
    let (endpoint, operation, target, mutation) = audit_route(req.method(), req.uri().path());
    let mut event = AuditEvent {
        actor,
        authentication: "os_endpoint",
        endpoint,
        operation,
        target,
        target_id: None,
        result: "failed",
        reason: "request_failed",
        generation: ctx.controller.current_generation(),
        expected_generation: None,
        intent_sequence: None,
        http_status: None,
    };
    // 1. Constant-time Bearer token verification for `LoopbackToken`.
    if let Some(expected) = &ctx.expected_bearer {
        let provided = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));
        let authorized =
            provided.is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected.as_bytes()));
        if !authorized {
            event.authentication = "bearer_rejected";
            event.result = "denied";
            event.reason = if provided.is_some() {
                "admin_bearer_invalid"
            } else {
                "admin_bearer_missing_or_malformed"
            };
            event.http_status = Some(401);
            ctx.metrics
                .security(
                    "admin",
                    actor.transport,
                    event.generation,
                    actor.peer.map(|p| p.ip()),
                )
                .http(event.reason, None, StatusCode::UNAUTHORIZED);
            if let Some(log) = &ctx.metrics.audit_log {
                let _ = log.append(event).await;
            }
            let mut response = admin_json_response(
                StatusCode::UNAUTHORIZED,
                r#"{"error":"missing or invalid admin bearer token"}"#,
            );
            if matches!(req.uri().path(), RECEIPT_LOOKUP_PATH | ACTIVE_CONFIG_PATH) {
                receipt_no_store(&mut response);
            }
            return response;
        }
        event.authentication = "shared_bearer";
    }

    if mutation && ctx.metrics.audit_log.is_some() {
        let Ok(permit) = Arc::clone(&ctx.mutations).try_acquire_owned() else {
            log_admin_limit(&ctx, actor, "admin_mutation_limit");
            event.result = "denied";
            event.reason = "admin_mutation_limit";
            event.http_status = Some(503);
            if let Some(log) = &ctx.metrics.audit_log {
                let _ = log.append(event).await;
            }
            return admin_json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"admin mutation limit reached"}"#,
            );
        };
        // HTTP disconnects do not cancel an admitted audited operation or its completion record.
        return tokio::spawn(async move {
            let _permit = permit;
            dispatch_and_audit(&ctx, req, event, true).await
        })
        .await
        .unwrap_or_else(|_| audit_unavailable());
    }
    dispatch_and_audit(&ctx, req, event, false).await
}

fn audit_unavailable() -> Response<Full<Bytes>> {
    admin_json_response(
        StatusCode::SERVICE_UNAVAILABLE,
        r#"{"error":"audit journal unavailable; verify operation state before retrying"}"#,
    )
}

async fn dispatch_and_audit(
    ctx: &AdminContext,
    req: Request<hyper::body::Incoming>,
    mut event: AuditEvent,
    mutation: bool,
) -> Response<Full<Bytes>> {
    let response = match event.endpoint {
        "/healthz" => {
            event.generation = ctx.controller.current_generation();
            let body = serde_json::to_string(&HealthzResponse {
                status: "ok",
                generation: event.generation,
                verified_policy: ctx.controller.verified_policy(),
                policy_instance: ctx.controller.policy_instance(),
            })
            .unwrap_or_else(|_| r#"{"status":"ok"}"#.to_string());
            admin_json_response(StatusCode::OK, body)
        }
        "/metrics" => {
            let upstreams = ctx.controller.list_upstreams();
            let prom = ctx.metrics.render_prometheus_with_upstreams(&upstreams);
            let mut resp = Response::new(Full::new(Bytes::from(prom)));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            );
            resp
        }
        "/upstreams" => handle_admin_list_upstreams(ctx),
        "/upstreams/mutate" => handle_admin_mutate_upstream(ctx, req, &mut event).await,
        "/reload" => handle_admin_reload(ctx, req, &mut event).await,
        ACTIVE_CONFIG_PATH => {
            let mut response = handle_active_config(ctx, req, &mut event).await;
            receipt_no_store(&mut response);
            response
        }
        "/cache/purge" => handle_admin_purge(ctx, req, &mut event).await,
        RECEIPT_LOOKUP_PATH => {
            let mut response = handle_receipt_lookup(ctx, req).await;
            receipt_no_store(&mut response);
            response
        }
        _ => admin_json_response(StatusCode::NOT_FOUND, UNKNOWN_ENDPOINT),
    };
    if let Some(log) = &ctx.metrics.audit_log {
        if event.reason == "audit_unavailable" {
            return response;
        }
        let status = response.status();
        event.http_status = Some(status.as_u16());
        if status.is_success() {
            event.result = "succeeded";
            event.reason = "completed";
        } else if event.reason == "request_failed" {
            event.reason = match status {
                StatusCode::NOT_FOUND if event.endpoint == "unknown" => "unknown_admin_endpoint",
                StatusCode::NOT_FOUND => "target_not_found",
                StatusCode::PAYLOAD_TOO_LARGE => "body_unreadable_or_too_large",
                StatusCode::BAD_REQUEST => "invalid_request",
                _ => "operation_failed",
            };
        }
        let written = if mutation {
            log.append_mutation(event).await
        } else {
            log.append(event).await
        };
        if written.is_err() && mutation {
            return audit_unavailable();
        }
    }
    response
}

async fn handle_active_config(
    ctx: &AdminContext,
    req: Request<hyper::body::Incoming>,
    event: &mut AuditEvent,
) -> Response<Full<Bytes>> {
    if req.method() == Method::GET {
        let active = ctx.controller.active_config();
        event.generation = active.health.generation;
        event.target_id.clone_from(&active.instance);
        return admin_json_response(
            StatusCode::OK,
            serde_json::to_string(&active).unwrap_or_default(),
        );
    }
    let Ok(collected) = Limited::new(req.into_body(), 256).collect().await else {
        return admin_json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            r#"{"error":"invalid configuration check body"}"#,
        );
    };
    let Ok(check) = serde_json::from_slice::<ActiveConfigCheck>(&collected.to_bytes()) else {
        return admin_json_response(
            StatusCode::BAD_REQUEST,
            r#"{"error":"invalid configuration check"}"#,
        );
    };
    if !valid_hex(&check.sha256, 64) {
        return admin_json_response(
            StatusCode::BAD_REQUEST,
            r#"{"error":"invalid configuration check"}"#,
        );
    }
    let active = ctx.controller.active_config();
    event.generation = active.health.generation;
    event.target_id.clone_from(&active.instance);
    event.expected_generation = Some(check.generation);
    if active.health.generation != check.generation || active.instance != check.instance {
        event.result = "denied";
        event.reason = "active_config_changed";
        return admin_json_response(StatusCode::CONFLICT, r#"{"integrity":"unavailable"}"#);
    }
    match (active.instance, active.sha256) {
        (Some(_), Some(sha256)) if sha256 == check.sha256 => {
            admin_json_response(StatusCode::OK, r#"{"integrity":"match"}"#)
        }
        (Some(_), Some(_)) => {
            event.result = "denied";
            event.reason = "active_config_mismatch";
            admin_json_response(StatusCode::CONFLICT, r#"{"integrity":"mismatch"}"#)
        }
        _ => {
            event.result = "denied";
            event.reason = "active_config_unavailable";
            admin_json_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                r#"{"integrity":"unavailable"}"#,
            )
        }
    }
}

async fn audit_intent(ctx: &AdminContext, event: &mut AuditEvent) -> bool {
    let Some(log) = &ctx.metrics.audit_log else {
        return true;
    };
    log.begin_mutation(event).await.is_ok()
}

fn receipt_no_store(response: &mut Response<Full<Bytes>>) {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

async fn handle_receipt_lookup(
    ctx: &AdminContext,
    req: Request<hyper::body::Incoming>,
) -> Response<Full<Bytes>> {
    let bad_number = || {
        admin_json_response(
            StatusCode::BAD_REQUEST,
            r#"{"error":"expected a JSON number field containing 32 hexadecimal digits"}"#,
        )
    };
    if req.uri().query().is_some() {
        return bad_number();
    }
    let Ok(collected) = Limited::new(req.into_body(), RECEIPT_LOOKUP_MAX_BODY_BYTES)
        .collect()
        .await
    else {
        return admin_json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            r#"{"error":"receipt lookup body exceeds limit"}"#,
        );
    };
    let Ok(body) = serde_json::from_slice::<ReceiptLookupBody>(&collected.to_bytes()) else {
        return bad_number();
    };
    let Some(number) = parse_number(&body.number) else {
        return bad_number();
    };
    let Some(record) = ctx.controller.receipt(number) else {
        return admin_json_response(StatusCode::NOT_FOUND, RECEIPT_NOT_FOUND);
    };
    match serde_json::to_vec(&record) {
        Ok(body) => admin_json_response(StatusCode::OK, body),
        Err(_) => admin_json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            r#"{"error":"could not encode receipt"}"#,
        ),
    }
}

async fn handle_admin_reload(
    ctx: &AdminContext,
    req: Request<hyper::body::Incoming>,
    event: &mut AuditEvent,
) -> Response<Full<Bytes>> {
    if let Some(identity) = ctx.controller.verified_policy() {
        event.target_id = Some(identity.audit_label());
    }
    let query_force = req
        .uri()
        .query()
        .is_some_and(|q| q.split('&').any(|kv| kv == "force_ticket_rotation=true"));

    let Ok(collected) = Limited::new(req.into_body(), ADMIN_MAX_BODY_BYTES)
        .collect()
        .await
    else {
        return admin_json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            r#"{"error":"admin request body exceeds limit"}"#,
        );
    };
    let bytes = collected.to_bytes();
    let parsed: ReloadRequestBody = if bytes.is_empty() {
        ReloadRequestBody {
            force_ticket_rotation: query_force,
            expected_generation: None,
            expected_config_sha256: None,
            expected_policy: None,
            expected_active: None,
        }
    } else {
        match serde_json::from_slice(&bytes) {
            Ok(body) => body,
            Err(_) => {
                return admin_json_response(
                    StatusCode::BAD_REQUEST,
                    r#"{"error":"invalid JSON reload payload"}"#,
                );
            }
        }
    };

    // Only reload the server's configured startup config file path; never allow HTTP clients to
    // supply an arbitrary filesystem or UNC path (C-3).
    let Some(cfg_path) = ctx.default_config_path.as_deref() else {
        event.reason = "startup_config_unavailable";
        return admin_json_response(
            StatusCode::BAD_REQUEST,
            r#"{"error":"server has no startup config file path configured for reload"}"#,
        );
    };

    drop(bytes);
    let force = parsed.force_ticket_rotation || query_force;
    if parsed.expected_generation.is_some() != parsed.expected_config_sha256.is_some()
        || (parsed.expected_policy.is_some() && parsed.expected_generation.is_none())
        || parsed
            .expected_active
            .as_ref()
            .is_some_and(|active| parsed.expected_generation.is_none() || !active.is_valid())
        || parsed
            .expected_policy
            .as_ref()
            .is_some_and(|policy| !policy.is_valid())
    {
        event.reason = "incomplete_reload_preconditions";
        return admin_json_response(
            StatusCode::BAD_REQUEST,
            r#"{"error":"both reload preconditions are required"}"#,
        );
    }
    if parsed.expected_generation.is_some() {
        event.operation = "conditional_reload";
    }
    event.expected_generation = parsed.expected_generation;
    let result = match (parsed.expected_generation, parsed.expected_config_sha256) {
        (Some(generation), Some(hash)) => {
            ctx.controller
                .reload_if_current(
                    cfg_path,
                    ConditionalReload {
                        generation,
                        digest: hash,
                        policy: parsed.expected_policy,
                        active_config: parsed.expected_active,
                    },
                    force,
                    event,
                )
                .await
        }
        _ => {
            ctx.controller
                .reload_from_file_detailed(cfg_path, force, Some(event))
                .await
        }
    };
    reload_response(ctx, event, result)
}

fn reload_response(
    ctx: &AdminContext,
    event: &mut AuditEvent,
    result: Result<ReloadOutcome, ReloadFailure>,
) -> Response<Full<Bytes>> {
    match result {
        Ok(outcome) => {
            event.generation = outcome.generation;
            let body = serde_json::to_string(&outcome).unwrap_or_else(|_| "{}".to_string());
            admin_json_response(StatusCode::OK, body)
        }
        Err(failure) if matches!(failure.error, Error::AegisAuditUnavailable { .. }) => {
            event.record_reload_failure(&failure);
            admin_json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({
                    "error": failure.error.log_code(),
                    "active_generation": failure.active_generation,
                })
                .to_string(),
            )
        }
        Err(_) if event.reason == "audit_unavailable" => audit_unavailable(),
        Err(failure) => {
            event.record_reload_failure(&failure);
            let mut body = serde_json::json!({
                "error": reload_failure_reason(&failure),
                "active_generation": failure.active_generation,
                "published": failure.published,
            });
            match &failure.error {
                Error::AegisPolicy(report) => {
                    debug_assert!(ctx.controller.has_aegis_policy());
                    body["policy"] = serde_json::json!(report);
                }
                Error::PolicyIdentityChanged { .. } => {
                    body["verified_policy"] = serde_json::json!(ctx.controller.verified_policy());
                }
                _ => {}
            }
            admin_json_response(StatusCode::UNPROCESSABLE_ENTITY, body.to_string())
        }
    }
}

fn handle_admin_list_upstreams(ctx: &AdminContext) -> Response<Full<Bytes>> {
    let list = ctx.controller.list_upstreams();
    let body = serde_json::to_string(&list).unwrap_or_else(|_| "[]".to_string());
    admin_json_response(StatusCode::OK, body)
}

async fn handle_admin_mutate_upstream(
    ctx: &AdminContext,
    req: Request<hyper::body::Incoming>,
    event: &mut AuditEvent,
) -> Response<Full<Bytes>> {
    let Ok(collected) = Limited::new(req.into_body(), ADMIN_MAX_BODY_BYTES)
        .collect()
        .await
    else {
        return admin_json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            r#"{"error":"admin request body exceeds limit"}"#,
        );
    };
    let parsed: MutateUpstreamRequestBody = match serde_json::from_slice(&collected.to_bytes()) {
        Ok(p) => p,
        Err(_) => {
            return admin_json_response(
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid JSON upstream mutation payload"}"#,
            );
        }
    };
    event.operation = match &parsed.operation {
        UpstreamMutationOp::Add { .. } => "upstream_add",
        UpstreamMutationOp::Remove { .. } => "upstream_remove",
        UpstreamMutationOp::Update { .. } => "upstream_update",
    };
    let _generation_lock = if ctx.metrics.audit_log.is_some() {
        let lock = ctx.controller.lock_management_generation().await;
        event.generation = ctx.controller.current_generation();
        if ctx.controller.has_upstream(&parsed.upstream) {
            event.target_id(&parsed.upstream);
        } else {
            event.reason = "upstream_not_found";
        }
        Some(lock)
    } else {
        None
    };
    if !audit_intent(ctx, event).await {
        return audit_unavailable();
    }
    match ctx
        .controller
        .mutate_upstream(&parsed.upstream, parsed.operation)
    {
        Ok(summary) => {
            let body = serde_json::to_string(&summary).unwrap_or_else(|_| "{}".to_string());
            admin_json_response(StatusCode::OK, body)
        }
        Err(err) => {
            if event.reason == "request_failed" {
                event.reason = "upstream_mutation_rejected";
            }
            let body = serde_json::json!({ "error": err.to_string() }).to_string();
            admin_json_response(StatusCode::UNPROCESSABLE_ENTITY, body)
        }
    }
}

async fn handle_admin_purge(
    ctx: &AdminContext,
    req: Request<hyper::body::Incoming>,
    event: &mut AuditEvent,
) -> Response<Full<Bytes>> {
    let Ok(collected) = Limited::new(req.into_body(), ADMIN_MAX_BODY_BYTES)
        .collect()
        .await
    else {
        return admin_json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            r#"{"error":"admin request body exceeds limit"}"#,
        );
    };
    let parsed: PurgeRequestBody = match serde_json::from_slice(&collected.to_bytes()) {
        Ok(p) => p,
        Err(_) => {
            return admin_json_response(
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid JSON cache purge payload"}"#,
            );
        }
    };
    event.operation = match parsed.mode {
        PurgeMode::Exact => "cache_purge_exact",
        PurgeMode::Prefix => "cache_purge_prefix",
        PurgeMode::Tag => "cache_purge_tag",
    };
    let _generation_lock = if ctx.metrics.audit_log.is_some() {
        let lock = ctx.controller.lock_management_generation().await;
        event.generation = ctx.controller.current_generation();
        if ctx.controller.has_cache(&parsed.cache) {
            event.target_id(&parsed.cache);
        } else {
            event.reason = "cache_not_found";
        }
        Some(lock)
    } else {
        None
    };
    if !audit_intent(ctx, event).await {
        return audit_unavailable();
    }

    match ctx
        .controller
        .purge_cache_async(&parsed.cache, &parsed.mode, &parsed.key)
        .await
    {
        Ok(purged) => {
            let body = serde_json::to_string(&PurgeResponse { purged })
                .unwrap_or_else(|_| r#"{"purged":0}"#.to_string());
            admin_json_response(StatusCode::OK, body)
        }
        Err(err) => {
            if event.reason == "request_failed" {
                event.reason = "cache_purge_failed";
            }
            let body = serde_json::json!({ "error": err.to_string() }).to_string();
            admin_json_response(
                if matches!(&err, Error::ConfigValidation(msg) if msg.starts_with("unknown cache"))
                {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                },
                body,
            )
        }
    }
}

fn generate_bearer_token() -> Result<Zeroizing<String>, Error> {
    let mut raw = Zeroizing::new([0u8; 32]);
    fill_os_random(&mut *raw)?;
    let mut hex = String::with_capacity(64);
    for b in raw.iter() {
        use core::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    Ok(Zeroizing::new(hex))
}

pub(crate) struct PendingAdminToken {
    destination: PathBuf,
    temporary: PathBuf,
}

impl PendingAdminToken {
    pub(crate) fn publish(mut self) -> Result<(), Error> {
        std::fs::rename(&self.temporary, &self.destination).map_err(|source| Error::Io {
            context: format!(
                "publishing admin token file '{}'",
                self.destination.display()
            ),
            source,
        })?;
        self.temporary.clear();
        Ok(())
    }
}

impl Drop for PendingAdminToken {
    fn drop(&mut self) {
        if !self.temporary.as_os_str().is_empty() {
            let _ = std::fs::remove_file(&self.temporary);
        }
    }
}

fn prepare_owner_only_token(path: &Path, token: &str) -> Result<PendingAdminToken, Error> {
    use std::io::Write as _;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|source| Error::Io {
        context: format!("creating admin token parent '{}'", parent.display()),
        source,
    })?;
    #[cfg(not(unix))]
    if path
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err(Error::ConfigValidation(format!(
            "admin token path '{}' must not be a symlink",
            path.display()
        )));
    }
    if path.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Err(Error::ConfigValidation(
            "admin token path is a directory".into(),
        ));
    }

    let mut rnd = [0u8; 8];
    fill_os_random(&mut rnd)?;
    let suffix = u64::from_le_bytes(rnd);
    let temporary = parent.join(format!(".gateaegis-token-{suffix:016x}.tmp"));
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary).map_err(|source| Error::Io {
        context: "creating temporary admin token file".into(),
        source,
    })?;
    let pending = PendingAdminToken {
        destination: path.to_owned(),
        temporary,
    };
    let result = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(token.as_bytes())?;
        file.sync_all()
    })();
    drop(file);
    result.map_err(|source| Error::Io {
        context: "writing temporary admin token file".into(),
        source,
    })?;
    Ok(pending)
}

/// Constant-time byte-slice equality check preventing timing attacks on bearer token verification.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn admin_json_response(status: StatusCode, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(body.into()));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

/// Public re-export helper check for `ReloadOutcome` JSON serialization.
pub fn _assert_reload_outcome_serializable(_: &ReloadOutcome) {}

/// Cross-platform client communicating with GateAegis's isolated administrative control plane
/// (`LoopbackToken`, Unix `0600` Domain Socket, or Windows local-only Named Pipe).
#[derive(Clone, Debug)]
pub struct AdminClient {
    endpoint: AdminEndpoint,
}

impl AdminClient {
    /// Creates an [`AdminClient`] targeting `endpoint` after validating endpoint safety invariants.
    pub fn new(endpoint: AdminEndpoint) -> Result<Self, Error> {
        endpoint.validate()?;
        Ok(Self { endpoint })
    }

    /// Queries `GET /healthz` and returns the active configuration generation.
    pub async fn healthz(&self) -> Result<AdminHealthz, Error> {
        let body = self.send_request(Method::GET, "/healthz", None).await?;
        serde_json::from_slice(&body)
            .map_err(|err| Error::Admin(format!("decoding admin /healthz response: {err}")))
    }

    /// Observes the running source on Admin. `None` denotes the legacy endpoint's HTTP 404.
    pub async fn active_config(&self) -> Result<Option<AdminActiveConfig>, Error> {
        let (status, body) = self
            .send_request_raw(Method::GET, ACTIVE_CONFIG_PATH, None)
            .await?;
        if status == StatusCode::NOT_FOUND && body.as_ref() == UNKNOWN_ENDPOINT.as_bytes() {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(Error::Admin(format!(
                "configuration observation returned HTTP {}",
                status.as_u16()
            )));
        }
        let active: AdminActiveConfig = serde_json::from_slice(&body)
            .map_err(|_| Error::Admin("invalid configuration observation".into()))?;
        if active
            .instance
            .as_ref()
            .is_some_and(|id| !valid_hex(id, 32))
            || active
                .sha256
                .as_ref()
                .is_some_and(|digest| !valid_hex(digest, 64))
        {
            return Err(Error::Admin("invalid configuration observation".into()));
        }
        Ok(Some(active))
    }

    /// Ask Admin to check the expected source and record any refusal in its audit journal.
    pub async fn audit_config_check(
        &self,
        sha256: &str,
        generation: u64,
        instance: Option<&str>,
    ) -> Result<(), Error> {
        let payload = serde_json::to_vec(&ActiveConfigCheck {
            sha256: sha256.to_owned(),
            generation,
            instance: instance.map(str::to_owned),
        })
        .map_err(|_| Error::Admin("could not encode configuration check".into()))?;
        let (status, _) = self
            .send_request_raw(Method::POST, ACTIVE_CONFIG_PATH, Some(Bytes::from(payload)))
            .await?;
        match status {
            StatusCode::OK | StatusCode::CONFLICT | StatusCode::UNPROCESSABLE_ENTITY => Ok(()),
            _ => Err(Error::Admin("configuration check audit unavailable".into())),
        }
    }

    /// Looks up one receipt through the protected admin endpoint. Expired, evicted,
    /// retired and unknown numbers all return `None`.
    pub async fn receipt(&self, number: &str) -> Result<Option<Receipt>, Error> {
        if parse_number(number).is_none() {
            return Err(Error::Admin(
                "expected a receipt number of 32 hexadecimal digits".into(),
            ));
        }
        let body = serde_json::to_vec(&ReceiptLookupBody {
            number: number.to_owned(),
        })
        .map_err(|_| Error::Admin("could not encode receipt lookup".into()))?;
        let (status, response) = self
            .send_request_raw(Method::POST, RECEIPT_LOOKUP_PATH, Some(Bytes::from(body)))
            .await?;
        if status == StatusCode::NOT_FOUND && response.as_ref() == RECEIPT_NOT_FOUND.as_bytes() {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(Error::Admin(format!(
                "receipt lookup returned HTTP {}",
                status.as_u16()
            )));
        }
        serde_json::from_slice(&response)
            .map(Some)
            .map_err(|_| Error::Admin("could not decode admin receipt response".into()))
    }

    /// Fetches Prometheus text-format metrics from `GET /metrics`.
    pub async fn metrics(&self) -> Result<String, Error> {
        let body = self.send_request(Method::GET, "/metrics", None).await?;
        String::from_utf8(Vec::from(body))
            .map_err(|err| Error::Admin(format!("admin /metrics was not valid UTF-8: {err}")))
    }

    /// Triggers an atomic zero-downtime reload via `POST /reload`.
    pub async fn reload(&self, force_ticket_rotation: bool) -> Result<ReloadOutcome, Error> {
        self.reload_with_preconditions(force_ticket_rotation, None, None, None, None)
            .await
    }

    /// Publish only the named generation's successor and only if the single-file
    /// configuration read by the server has exactly this SHA-256 digest (lowercase hex).
    pub async fn reload_if_current(
        &self,
        generation: u64,
        digest: String,
    ) -> Result<ReloadOutcome, Error> {
        self.reload_with_preconditions(false, Some(generation), Some(digest), None, None)
            .await
    }

    /// Also require that the server is running under the named verified policy.
    pub async fn reload_if_current_with_policy(
        &self,
        generation: u64,
        digest: String,
        policy: crate::signed_policy::PolicyPrecondition,
    ) -> Result<ReloadOutcome, Error> {
        self.reload_with_preconditions(false, Some(generation), Some(digest), Some(policy), None)
            .await
    }

    /// Condition publication on the currently running TOML, its instance, and generation.
    pub async fn reload_if_active_config(
        &self,
        generation: u64,
        candidate_sha256: String,
        current: ActiveConfigPrecondition,
        policy: Option<crate::signed_policy::PolicyPrecondition>,
    ) -> Result<ReloadOutcome, Error> {
        self.reload_with_preconditions(
            false,
            Some(generation),
            Some(candidate_sha256),
            policy,
            Some(current),
        )
        .await
    }

    async fn reload_with_preconditions(
        &self,
        force_ticket_rotation: bool,
        expected_generation: Option<u64>,
        expected_config_sha256: Option<String>,
        expected_policy: Option<crate::signed_policy::PolicyPrecondition>,
        expected_active: Option<ActiveConfigPrecondition>,
    ) -> Result<ReloadOutcome, Error> {
        let payload = serde_json::to_vec(&ReloadRequestBody {
            force_ticket_rotation,
            expected_generation,
            expected_config_sha256,
            expected_policy,
            expected_active,
        })
        .map_err(|err| Error::Admin(format!("serializing admin /reload request: {err}")))?;
        let (status, body) = self
            .send_request_raw(Method::POST, "/reload", Some(Bytes::from(payload)))
            .await?;
        if !status.is_success() {
            return Err(reload_response_error(status, &body));
        }
        serde_json::from_slice(&body)
            .map_err(|err| Error::Admin(format!("decoding admin /reload response: {err}")))
    }

    /// Purges matching entries from a named RFC 9111 L1/L2 cache via `POST /cache/purge`.
    pub async fn purge_cache(
        &self,
        cache: &str,
        mode: PurgeMode,
        key: &str,
    ) -> Result<usize, Error> {
        let payload = serde_json::to_vec(&PurgeRequestBody {
            cache: cache.to_string(),
            mode,
            key: key.to_string(),
        })
        .map_err(|err| Error::Admin(format!("serializing admin /cache/purge request: {err}")))?;
        let body = self
            .send_request(Method::POST, "/cache/purge", Some(Bytes::from(payload)))
            .await?;
        let resp: PurgeResponse = serde_json::from_slice(&body)
            .map_err(|err| Error::Admin(format!("decoding admin /cache/purge response: {err}")))?;
        Ok(resp.purged)
    }

    /// Lists all active upstream clusters and live endpoint health/weight states via `GET /upstreams`.
    pub async fn list_upstreams(&self) -> Result<Vec<UpstreamSummary>, Error> {
        let body = self.send_request(Method::GET, "/upstreams", None).await?;
        serde_json::from_slice(&body)
            .map_err(|err| Error::Admin(format!("decoding admin /upstreams response: {err}")))
    }

    /// Applies an atomic live upstream mutation (`add`/`remove`/`update`) via `POST /upstreams/mutate`.
    pub async fn mutate_upstream(
        &self,
        upstream: &str,
        op: UpstreamMutationOp,
    ) -> Result<UpstreamSummary, Error> {
        let payload = serde_json::to_vec(&MutateUpstreamRequestBody {
            upstream: upstream.to_string(),
            operation: op,
        })
        .map_err(|err| {
            Error::Admin(format!(
                "serializing admin /upstreams/mutate request: {err}"
            ))
        })?;
        let body = self
            .send_request(
                Method::POST,
                "/upstreams/mutate",
                Some(Bytes::from(payload)),
            )
            .await?;
        serde_json::from_slice(&body).map_err(|err| {
            Error::Admin(format!("decoding admin /upstreams/mutate response: {err}"))
        })
    }

    async fn send_request(
        &self,
        method: Method,
        path: &str,
        body: Option<Bytes>,
    ) -> Result<Bytes, Error> {
        let (status, body) = self.send_request_raw(method, path, body).await?;
        if !status.is_success() {
            return Err(Error::Admin(format!(
                "admin API returned HTTP {}",
                status.as_u16()
            )));
        }
        Ok(body)
    }

    async fn send_request_raw(
        &self,
        method: Method,
        path: &str,
        body: Option<Bytes>,
    ) -> Result<(StatusCode, Bytes), Error> {
        match &self.endpoint {
            AdminEndpoint::LoopbackToken { bind, token_file } => {
                if bind.port() == 0 {
                    return Err(Error::Admin(
                        "admin loopback_token.bind port must be non-zero when connecting as a client"
                            .into(),
                    ));
                }
                let token = read_bounded_admin_token(token_file)?;
                let stream = tokio::time::timeout(ADMIN_CONN_TIMEOUT, TcpStream::connect(*bind))
                    .await
                    .map_err(|_| Error::Admin(format!("timed out connecting to admin {bind}")))?
                    .map_err(|source| Error::Io {
                        context: format!("connecting to admin loopback endpoint {bind}"),
                        source,
                    })?;
                send_admin_http1(stream, method, path, Some(token.as_str()), body).await
            }
            AdminEndpoint::UnixSocket { path: sock_path } => {
                send_unix_admin_request(sock_path, method, path, body).await
            }
            AdminEndpoint::WindowsNamedPipe { name } => {
                send_named_pipe_admin_request(name, method, path, body).await
            }
        }
    }
}

#[cfg(unix)]
async fn send_unix_admin_request(
    sock_path: &Path,
    method: Method,
    path: &str,
    body: Option<Bytes>,
) -> Result<(StatusCode, Bytes), Error> {
    let stream = tokio::time::timeout(
        ADMIN_CONN_TIMEOUT,
        tokio::net::UnixStream::connect(sock_path),
    )
    .await
    .map_err(|_| {
        Error::Admin(format!(
            "timed out connecting to admin Unix socket '{}'",
            sock_path.display()
        ))
    })?
    .map_err(|source| Error::Io {
        context: format!("connecting to admin Unix socket '{}'", sock_path.display()),
        source,
    })?;
    send_admin_http1(stream, method, path, None, body).await
}

#[cfg(not(unix))]
#[allow(clippy::unused_async)]
async fn send_unix_admin_request(
    sock_path: &Path,
    _method: Method,
    _path: &str,
    _body: Option<Bytes>,
) -> Result<(StatusCode, Bytes), Error> {
    Err(Error::ConfigValidation(format!(
        "admin unix_socket '{}' is only supported on Unix platforms",
        sock_path.display()
    )))
}

#[cfg(windows)]
async fn send_named_pipe_admin_request(
    name: &str,
    method: Method,
    path: &str,
    body: Option<Bytes>,
) -> Result<(StatusCode, Bytes), Error> {
    use tokio::net::windows::named_pipe::ClientOptions;

    const ERROR_PIPE_BUSY: i32 = 231;
    let deadline = tokio::time::Instant::now() + ADMIN_CONN_TIMEOUT;
    let client = loop {
        match ClientOptions::new().open(name) {
            Ok(c) => break c,
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(Error::Admin(format!(
                        "timed out waiting for busy admin named pipe '{name}'"
                    )));
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(source) => {
                return Err(Error::Io {
                    context: format!("opening admin Windows named pipe '{name}'"),
                    source,
                });
            }
        }
    };
    send_admin_http1(client, method, path, None, body).await
}

#[cfg(not(windows))]
#[allow(clippy::unused_async)]
async fn send_named_pipe_admin_request(
    name: &str,
    _method: Method,
    _path: &str,
    _body: Option<Bytes>,
) -> Result<(StatusCode, Bytes), Error> {
    Err(Error::ConfigValidation(format!(
        "admin windows_named_pipe '{name}' is only supported on Windows"
    )))
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Reads an admin bearer token with a strict 1024-byte ceiling directly into a zeroizing buffer
/// and validates graphic ASCII syntax (`0x21..=0x7e`).
fn read_bounded_admin_token(token_file: &Path) -> Result<Zeroizing<String>, Error> {
    use std::io::Read as _;

    const MAX_TOKEN_FILE_BYTES: usize = 1024;
    let file = std::fs::File::open(token_file).map_err(|source| Error::Io {
        context: format!("opening admin bearer token file '{}'", token_file.display()),
        source,
    })?;
    let mut raw = Zeroizing::new([0_u8; MAX_TOKEN_FILE_BYTES + 1]);
    let mut source = file;
    let mut filled = 0;
    while filled < raw.len() {
        let n = match source.read(&mut raw[filled..]) {
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result,
        }
        .map_err(|source| Error::Io {
            context: format!("reading admin bearer token file '{}'", token_file.display()),
            source,
        })?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    let raw = &raw[..filled];
    if raw.len() > MAX_TOKEN_FILE_BYTES {
        return Err(Error::Admin(format!(
            "admin bearer token file '{}' exceeds maximum size ({MAX_TOKEN_FILE_BYTES} bytes)",
            token_file.display()
        )));
    }
    let start = raw
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(raw.len());
    let end = raw
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    let slice = &raw[start..end];
    if slice.is_empty() || !slice.iter().all(|b| (0x21..=0x7e).contains(b)) {
        return Err(Error::Admin(format!(
            "admin bearer token file '{}' is empty or contains invalid characters",
            token_file.display()
        )));
    }
    let token_str = String::from_utf8(slice.to_vec())
        .map_err(|_| Error::Admin("admin bearer token was not valid ASCII".into()))?;
    Ok(Zeroizing::new(token_str))
}

async fn send_admin_http1<S>(
    stream: S,
    method: Method,
    path: &str,
    bearer_token: Option<&str>,
    body: Option<Bytes>,
) -> Result<(StatusCode, Bytes), Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = tokio::time::timeout(
        ADMIN_CONN_TIMEOUT,
        hyper::client::conn::http1::handshake(TokioIo::new(stream)),
    )
    .await
    .map_err(|_| Error::Admin("timed out during admin HTTP/1.1 handshake".into()))?
    .map_err(|err| Error::Admin(format!("admin HTTP/1.1 handshake failed: {err}")))?;

    let _conn_guard = AbortOnDrop(tokio::spawn(async move {
        let _ = conn.await;
    }));

    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, "localhost");
    if let Some(tok) = bearer_token {
        let auth_val = Zeroizing::new(format!("Bearer {tok}"));
        builder = builder.header(AUTHORIZATION, auth_val.as_str());
    }
    let payload = if let Some(b) = body {
        builder = builder.header(CONTENT_TYPE, "application/json");
        b
    } else {
        Bytes::new()
    };
    let mut req = builder
        .body(Full::new(payload))
        .map_err(|err| Error::Admin(format!("building admin HTTP request: {err}")))?;
    mark_sensitive_headers(req.headers_mut());

    let resp = tokio::time::timeout(ADMIN_CONN_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_| Error::Admin("timed out waiting for admin API response".into()))?
        .map_err(|err| Error::Admin(format!("admin API request failed: {err}")))?;

    let status = resp.status();
    let collected = tokio::time::timeout(
        ADMIN_CONN_TIMEOUT,
        Limited::new(resp.into_body(), ADMIN_CLIENT_MAX_RESPONSE_BYTES).collect(),
    )
    .await
    .map_err(|_| Error::Admin("timed out reading admin API response body".into()))?
    .map_err(|err| Error::Admin(format!("reading admin API response body: {err}")))?;

    Ok((status, collected.to_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::expect_used)]
    fn admin_token_checks_exact_limit_and_empty_input() {
        let file = std::env::temp_dir().join(format!(
            "ga-token-{}-{}",
            std::process::id(),
            crate::telemetry::now_unix_nanos()
        ));
        for (text, valid) in [
            ("x".repeat(1024), true),
            ("x".repeat(1025), false),
            (" \n".into(), false),
            (" x \t\n".into(), true),
            ("a b".into(), false),
        ] {
            std::fs::write(&file, &text).expect("fixture");
            let token = read_bounded_admin_token(&file);
            assert_eq!(token.is_ok(), valid);
            if let Ok(token) = token {
                assert_eq!(token.as_str(), text.trim());
            }
        }
        std::fs::remove_file(file).expect("remove");
    }

    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn owned_admin_json_keeps_storage() {
        let input = "x".repeat(4096);
        let ptr = input.as_ptr();
        let response = admin_json_response(StatusCode::OK, input);
        let data = response
            .into_body()
            .collect()
            .await
            .expect("json")
            .to_bytes();
        assert_eq!(data.as_ptr(), ptr);
        assert_eq!(data.len(), 4096);
    }

    #[test]
    fn constant_time_eq_checks_exact_equality() {
        assert!(constant_time_eq(b"abcdef0123", b"abcdef0123"));
        assert!(!constant_time_eq(b"abcdef0123", b"abcdef0124"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }
}
