//! Bounded JSON Lines logging for locally enforced security decisions.

use std::fs::{File, OpenOptions};
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::access_log::{AccessLogSink, AsyncFile, FileLogKind, LogOverflow};

pub(crate) fn validate_destinations(config: &crate::config::Config) -> Result<(), Error> {
    use crate::access_log::is_backup;

    let mut protected = Vec::new();
    if let Some(audit) = &config.server.audit_log {
        protected.push((audit.path.as_path(), 0));
        protected.push((audit.key_file.as_path(), 0));
        if let Some(lifecycle) = &audit.lifecycle {
            lifecycle
                .validate(&audit.path)
                .map_err(|err| Error::ConfigValidation(err.to_string()))?;
            validate_audit_storage_dirs(&audit.path, lifecycle)?;
            protected.push((lifecycle.checkpoint_file.as_path(), 0));
            protected.extend(lifecycle.key_history.iter().map(|path| (path.as_path(), 0)));
        }
    }
    let security_sink = config
        .server
        .security_log
        .as_ref()
        .map(SecurityLogConfig::sink);
    if let Some(sink) = &security_sink {
        sink.validate("server.security_log")?;
        protected.extend(sink.file_destination());
    }
    if protected.is_empty() {
        return Ok(());
    }
    let mut other = config_file_destinations(config);
    let checked = |(path, backups): (&Path, usize)| {
        if path.as_os_str().is_empty() {
            return Err(Error::ConfigValidation(
                "audit and security log paths must not be empty".into(),
            ));
        }
        resolved_path(path)
            .map(|path| (comparison_path(path), backups))
            .map_err(|source| Error::Io {
                context: "resolving log destination".into(),
                source,
            })
    };
    for entry in protected {
        let (path, backups) = checked(entry)?;
        for &entry in &other {
            let (candidate, count) = checked(entry)?;
            if path == candidate
                || is_backup(&candidate, &path, backups)
                || is_backup(&path, &candidate, count)
            {
                return Err(Error::ConfigValidation("audit, security and access log destinations, backups, audit key and admin endpoint paths must be distinct".into()));
            }
        }
        other.push(entry);
    }
    Ok(())
}

pub(crate) fn config_file_destinations(config: &crate::config::Config) -> Vec<(&Path, usize)> {
    let mut other = Vec::new();
    if let Some(gateaegis_platform::AdminEndpoint::LoopbackToken { token_file, .. }) = &config.admin
    {
        other.push((token_file.as_path(), 0));
    }
    if let Some(gateaegis_platform::AdminEndpoint::UnixSocket { path }) = &config.admin {
        other.push((path.as_path(), 0));
    }
    other.extend(
        config
            .listeners
            .iter()
            .filter_map(|listener| listener.unix_bind.as_deref().map(|path| (path, 0))),
    );
    if let Some(path) = config
        .server
        .inference
        .as_ref()
        .and_then(|config| config.ledger_path.as_deref())
    {
        other.push((path, 0));
    }
    for log in config
        .server
        .access_log
        .iter()
        .chain(config.routes.iter().filter_map(|r| r.access_log.as_ref()))
    {
        if log.enabled {
            other.extend(log.sink.file_destination());
        }
    }
    for log in config
        .stream_listeners
        .iter()
        .filter_map(|l| l.access_log.as_ref())
    {
        if log.enabled
            && let crate::stream::StreamLogSink::File { path } = &log.sink
        {
            other.push((path.as_path(), 0));
        }
    }
    other
}

fn validate_audit_storage_dirs(
    active: &Path,
    lifecycle: &crate::audit_log::AuditLifecycleConfig,
) -> Result<(), Error> {
    let resolve = |path: &Path| {
        let path = if path.as_os_str().is_empty() {
            Path::new(".")
        } else {
            path
        };
        resolved_path(path)
            .map(comparison_path)
            .map_err(|source| Error::Io {
                context: "resolving audit storage directory".into(),
                source,
            })
    };
    let local = resolve(active.parent().unwrap_or_else(|| Path::new(".")))?;
    let checkpoint = resolve(
        lifecycle
            .checkpoint_file
            .parent()
            .unwrap_or_else(|| Path::new(".")),
    )?;
    let archive = lifecycle
        .archive_directory
        .as_deref()
        .map(resolve)
        .transpose()?;
    let overlaps = |a: &Path, b: &Path| a.starts_with(b) || b.starts_with(a);
    if overlaps(&local, &checkpoint)
        || archive.is_some_and(|path| overlaps(&path, &local) || overlaps(&path, &checkpoint))
    {
        return Err(Error::ConfigValidation(
            "audit storage directories must be disjoint".into(),
        ));
    }
    Ok(())
}

// Resolve existing ancestors even before a file or directory has been created.
pub(crate) fn resolved_path(path: &Path) -> std::io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let mut resolved = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::ParentDir => {
                resolved.pop();
            }
            component => {
                resolved.push(component);
                if let Ok(real) = resolved.canonicalize() {
                    resolved = real;
                }
            }
        }
    }
    Ok(resolved)
}

pub(crate) fn comparison_path(path: PathBuf) -> PathBuf {
    if cfg!(any(windows, target_os = "macos")) {
        return PathBuf::from(path.to_string_lossy().to_lowercase());
    }
    path
}

/// Opens the final component directly and verifies it before any write or truncation.
pub(crate) fn open_protected_file(path: &Path, mut options: OpenOptions) -> io::Result<File> {
    match protected_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt as _;
        let flags = i32::try_from((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits())
            .map_err(io::Error::other)?;
        options.mode(0o600).custom_flags(flags);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let opened = file.metadata()?;
    let named = protected_metadata(path)?;
    check_protected_metadata(&opened)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if opened.dev() != named.dev() || opened.ino() != named.ino() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "log file changed during open",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = named;
    Ok(file)
}

fn protected_metadata(path: &Path) -> io::Result<std::fs::Metadata> {
    let metadata = std::fs::symlink_metadata(path)?;
    check_protected_metadata(&metadata)?;
    Ok(metadata)
}

fn check_protected_metadata(metadata: &std::fs::Metadata) -> io::Result<()> {
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a direct regular log or key file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "log or key file must be owner-only",
            ));
        }
    }
    Ok(())
}

pub(crate) fn check_log_parent(path: &Path, allow_missing: bool) -> io::Result<()> {
    let absolute = std::path::absolute(path)?;
    for parent in absolute.ancestors().skip(1) {
        match std::fs::metadata(parent) {
            Ok(metadata) if !metadata.is_dir() => {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    "log parent must be a directory",
                ));
            }
            Ok(_) => {
                // Windows can set FILE_ATTRIBUTE_READONLY on writable folders.
                // Existing Windows destinations are checked by opening the file.
                #[cfg(unix)]
                rustix::fs::accessat(
                    rustix::fs::CWD,
                    parent,
                    rustix::fs::Access::WRITE_OK | rustix::fs::Access::EXEC_OK,
                    rustix::fs::AtFlags::EACCESS,
                )?;
                return Ok(());
            }
            Err(error) if allow_missing && error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "log directory unavailable",
    ))
}

/// Startup-only destination and queue settings for security events.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityLogConfig {
    /// Dedicated JSON Lines file, separate from access and audit logs.
    pub path: PathBuf,
    /// Maximum outstanding records, including the write in progress.
    #[serde(default = "default_queue_records")]
    pub queue_records: usize,
    /// Maximum outstanding formatted bytes.
    #[serde(default = "default_queue_bytes")]
    pub queue_bytes: usize,
    /// Maximum wait for queued writes at shutdown.
    #[serde(default = "default_drain")]
    pub drain_timeout_ms: u64,
    /// Optional size threshold for rotation.
    #[serde(default)]
    pub max_bytes: Option<u64>,
    /// Number of rotated copies retained.
    #[serde(default = "default_backups")]
    pub max_backups: usize,
}

const fn default_queue_records() -> usize {
    4096
}
const fn default_queue_bytes() -> usize {
    4 * 1024 * 1024
}
const fn default_drain() -> u64 {
    2000
}
const fn default_backups() -> usize {
    5
}

pub(crate) fn tls_rejection(error: &std::io::Error) -> &'static str {
    use tokio_rustls::rustls::Error as TlsError;

    match error.get_ref().and_then(|e| e.downcast_ref::<TlsError>()) {
        Some(TlsError::NoCertificatesPresented) => "tls_client_certificate_required",
        Some(TlsError::InvalidCertificate(_)) => "tls_client_certificate_rejected",
        Some(TlsError::PeerIncompatible(_)) => "tls_peer_incompatible",
        Some(TlsError::NoApplicationProtocol) => "tls_alpn_unsupported",
        Some(TlsError::InvalidMessage(_)) => "tls_message_invalid",
        _ => "tls_handshake_rejected",
    }
}

impl SecurityLogConfig {
    pub(crate) fn preflight(&self) -> io::Result<()> {
        check_log_parent(&self.path, true)?;
        let mut options = OpenOptions::new();
        options.append(true);
        match open_protected_file(&self.path, options) {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn sink(&self) -> AccessLogSink {
        AccessLogSink::AsyncFile {
            path: self.path.clone(),
            max_bytes: self.max_bytes,
            max_backups: self.max_backups,
            queue_records: self.queue_records,
            queue_bytes: self.queue_bytes,
            drain_timeout_ms: self.drain_timeout_ms,
            overflow: LogOverflow::DropNewest,
        }
    }
}

#[derive(Debug)]
pub(crate) struct SecurityLog(AsyncFile);

impl SecurityLog {
    pub(crate) fn open(config: &SecurityLogConfig) -> Result<Self, Error> {
        let sink = config.sink();
        sink.validate("server.security_log")?;
        AsyncFile::open(&sink, FileLogKind::Security).map(Self)
    }

    pub(crate) fn loss_counts(&self) -> (u64, u64) {
        self.0.loss_counts()
    }

    pub(crate) async fn drain(&self) {
        self.0.drain_exclusive().await;
    }
}

#[derive(Serialize)]
struct SecurityEvent<'a> {
    version: u8,
    timestamp_ms: u64,
    generation: u64,
    plane: &'static str,
    listener: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    route: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_ip: Option<IpAddr>,
    action: &'static str,
    reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
}

#[derive(Clone, Copy)]
pub(crate) struct SecurityContext<'a> {
    pub(crate) logger: Option<&'a SecurityLog>,
    pub(crate) plane: &'static str,
    pub(crate) listener: &'a str,
    pub(crate) generation: u64,
    pub(crate) source_ip: Option<IpAddr>,
}

impl SecurityContext<'_> {
    pub(crate) fn policy(self, action: &'static str, reason: &'static str) {
        self.emit(action, reason, None, None);
    }

    pub(crate) fn deny(self, reason: &'static str) {
        self.emit("denied", reason, None, None);
    }

    pub(crate) fn limit(self, reason: &'static str) {
        self.emit("limited", reason, None, None);
    }

    pub(crate) fn challenge(self, reason: &'static str) {
        self.emit("challenged", reason, None, None);
    }

    pub(crate) fn http(self, reason: &'static str, route: Option<&str>, status: http::StatusCode) {
        self.emit("denied", reason, route, Some(status.as_u16()));
    }

    pub(crate) fn http_limit(
        self,
        reason: &'static str,
        route: Option<&str>,
        status: http::StatusCode,
    ) {
        self.emit("limited", reason, route, Some(status.as_u16()));
    }

    fn emit(
        self,
        action: &'static str,
        reason: &'static str,
        route: Option<&str>,
        status: Option<u16>,
    ) {
        if let Some(logger) = self.logger {
            logger.0.enqueue_json(&SecurityEvent {
                version: 1,
                timestamp_ms: crate::telemetry::now_unix_nanos() / 1_000_000,
                generation: self.generation,
                plane: self.plane,
                listener: self.listener,
                route: route.filter(|id| id.len() <= 256),
                source_ip: self.source_ip,
                action,
                reason,
                status,
            });
        }
    }
}
