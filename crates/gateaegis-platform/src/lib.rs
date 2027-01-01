#![doc = include_str!("../README.md")]
//!
//! ## OS boundaries
//!
//! - Isolated Administrative IPC endpoints (`AdminEndpoint`)
//! - Low-level TCP listener socket tuning (`SocketOptionsConfig`: `SO_REUSEPORT`, `backlog`,
//!   `TCP_KEEPALIVE`, `IPV6_V6ONLY`, `TCP_NODELAY`, `TCP_FASTOPEN` advisory)
//! - Graceful shutdown (`SIGINT`/`SIGTERM`/`Ctrl-C`) and live reload (`SIGHUP` on Unix) signals
//! - Systemd socket activation (`LISTEN_PID` / `LISTEN_FDS` / `LISTEN_FDNAMES`) & Linux FD
//!   handover foundation
//!
//! All data-plane and protocol crates enforce `#![forbid(unsafe_code)]`. This crate enforces
//! `#![deny(unsafe_code)]`, isolating systemd socket adoption and the optional GNU/Linux
//! allocator call to individually reviewed OS boundaries.

#![deny(unsafe_code)]

use core::fmt;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};

/// Asks glibc to return unused whole pages to the OS. This is process-wide,
/// can acquire arena locks, and must not run in the request path.
/// The result indicates whether glibc reported releasing any memory.
#[cfg(all(feature = "idle-trim", target_os = "linux", target_env = "gnu"))]
#[must_use]
pub fn trim_idle_heap() -> bool {
    // SAFETY: glibc malloc_trim is MT-Safe. Its only argument is a size_t
    // padding hint (zero is valid). No pointers, ownership, or lifetimes
    // cross the boundary. Only the allocator decides which pages are free.
    #[allow(unsafe_code)]
    unsafe {
        libc::malloc_trim(0) != 0
    }
}

/// Cross-platform administrative IPC endpoint configuration.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdminEndpoint {
    /// Unix Domain Socket path (Linux/macOS; expected permissions `0600`).
    UnixSocket {
        /// Filesystem path to the socket.
        path: PathBuf,
    },
    /// Windows Named Pipe path (e.g. `\\.\pipe\gateaegis-admin`).
    WindowsNamedPipe {
        /// Named pipe identifier.
        name: String,
    },
    /// Token-authenticated loopback TCP endpoint (works on every OS).
    ///
    /// On Unix the token file is atomically created with `0600` permissions. On Windows the token
    /// file inherits its parent directory's NTFS ACL; place it in an owner-only directory or
    /// prefer [`Self::WindowsNamedPipe`] on multi-user hosts.
    LoopbackToken {
        /// Loopback socket address (must be a loopback IP).
        bind: SocketAddr,
        /// Path where the ephemeral bearer token is written.
        token_file: PathBuf,
    },
}

/// Low-level TCP listener socket options (`SO_REUSEPORT`, `backlog`, `so_keepalive`, `ipv6only`,
/// `tcp_nodelay`, `fastopen`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SocketOptionsConfig {
    /// Enable `SO_REUSEPORT` on supported Unix platforms for multi-acceptor scaling (default `false`).
    #[serde(default)]
    pub reuseport: bool,
    /// TCP `listen()` backlog queue length (default `1024`).
    #[serde(default)]
    pub backlog: Option<u32>,
    /// Optional TCP Fast Open queue size hint (`fastopen=N`).
    #[serde(default)]
    pub tcp_fastopen: Option<u32>,
    /// Enable TCP keepalive probes after this many idle seconds (`so_keepalive`).
    #[serde(default)]
    pub tcp_keepalive_secs: Option<u64>,
    /// Interval in seconds between consecutive TCP keepalive probes.
    #[serde(default)]
    pub tcp_keepalive_interval_secs: Option<u64>,
    /// Explicit `IPV6_V6ONLY` socket option when binding an IPv6 address (`ipv6only=on|off`).
    #[serde(default)]
    pub ipv6_only: Option<bool>,
    /// Enable `TCP_NODELAY` on accepted sockets (default `true`).
    #[serde(default = "default_true")]
    pub tcp_nodelay: bool,
    /// Optional TCP socket send buffer size hint in bytes (`SO_SNDBUF`, e.g. `4_194_304` for
    /// high-BDP video delivery).
    #[serde(default)]
    pub send_buffer_bytes: Option<usize>,
    /// Optional TCP socket receive buffer size hint in bytes (`SO_RCVBUF`).
    #[serde(default)]
    pub recv_buffer_bytes: Option<usize>,
    /// Reserved for future Linux/macOS `TCP_NOTSENT_LOWAT` support; rejected fail-closed in the
    /// Pure-Safe `socket2` build so operators never assume an unapplied option took effect (M10).
    #[serde(default)]
    pub tcp_notsent_lowat: Option<u32>,
    /// Reserved for future Linux `TCP_CONGESTION` support; rejected fail-closed in the Pure-Safe
    /// `socket2` build (QUIC BBR is configured independently via `quic.congestion_control = "bbr"`).
    #[serde(default)]
    pub tcp_congestion: Option<String>,
}

impl SocketOptionsConfig {
    /// Validates socket tuning bounds and fails closed on platform options that are not applied
    /// at bind time (M10).
    pub fn validate(&self, context: &str) -> Result<(), PlatformError> {
        if let Some(snd) = self.send_buffer_bytes
            && !(4_096..=67_108_864).contains(&snd)
        {
            return Err(PlatformError::InvalidSocketOptions(format!(
                "{context}.socket_options.send_buffer_bytes must be in 4096..=67108864, got {snd}"
            )));
        }
        if let Some(rcv) = self.recv_buffer_bytes
            && !(4_096..=67_108_864).contains(&rcv)
        {
            return Err(PlatformError::InvalidSocketOptions(format!(
                "{context}.socket_options.recv_buffer_bytes must be in 4096..=67108864, got {rcv}"
            )));
        }
        if self.tcp_notsent_lowat.is_some() {
            return Err(PlatformError::InvalidSocketOptions(format!(
                "{context}.socket_options.tcp_notsent_lowat is unsupported in this Pure-Safe socket2 build (rejected fail-closed rather than silently ignored)"
            )));
        }
        if self.tcp_congestion.is_some() {
            return Err(PlatformError::InvalidSocketOptions(format!(
                "{context}.socket_options.tcp_congestion is unsupported in this Pure-Safe socket2 build; use quic.congestion_control = \"bbr\" for Pure-Rust QUIC BBR"
            )));
        }
        Ok(())
    }
}

impl Default for SocketOptionsConfig {
    fn default() -> Self {
        Self {
            reuseport: false,
            backlog: None,
            tcp_fastopen: None,
            tcp_keepalive_secs: None,
            tcp_keepalive_interval_secs: None,
            ipv6_only: None,
            tcp_nodelay: true,
            send_buffer_bytes: None,
            recv_buffer_bytes: None,
            tcp_notsent_lowat: None,
            tcp_congestion: None,
        }
    }
}

const fn default_true() -> bool {
    true
}

/// Error returned when validating platform-specific configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlatformError {
    /// Configured admin endpoint is invalid or unsafe.
    InvalidAdminEndpoint(String),
    /// Configured listener socket option is invalid or unsupported on this build.
    InvalidSocketOptions(String),
}

impl fmt::Display for PlatformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAdminEndpoint(msg) => write!(f, "invalid admin endpoint: {msg}"),
            Self::InvalidSocketOptions(msg) => write!(f, "invalid socket options: {msg}"),
        }
    }
}

impl std::error::Error for PlatformError {}

impl AdminEndpoint {
    /// Validates platform and security invariants (fail-closed against non-loopback admin TCP).
    pub fn validate(&self) -> Result<(), PlatformError> {
        match self {
            Self::UnixSocket { path } => {
                if path.as_os_str().is_empty() {
                    return Err(PlatformError::InvalidAdminEndpoint(
                        "unix_socket.path must not be empty".into(),
                    ));
                }
                Ok(())
            }
            Self::WindowsNamedPipe { name } => {
                if !name.starts_with(r"\\.\pipe\") || name.len() <= r"\\.\pipe\".len() {
                    return Err(PlatformError::InvalidAdminEndpoint(
                        "windows_named_pipe.name must start with `\\\\.\\pipe\\`".into(),
                    ));
                }
                Ok(())
            }
            Self::LoopbackToken { bind, token_file } => {
                if !bind.ip().is_loopback() {
                    return Err(PlatformError::InvalidAdminEndpoint(format!(
                        "loopback_token.bind must be a loopback address, got {bind}"
                    )));
                }
                if token_file.as_os_str().is_empty() {
                    return Err(PlatformError::InvalidAdminEndpoint(
                        "loopback_token.token_file must not be empty".into(),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Binds a non-blocking Tokio [`tokio::net::TcpListener`] with low-level [`SocketOptionsConfig`]
/// (`SO_REUSEADDR`, optional `SO_REUSEPORT`, `IPV6_V6ONLY`, `TCP_KEEPALIVE`, `TCP_NODELAY`, and
/// `backlog`) in 100% safe Rust via `socket2`.
pub fn bind_tcp_listener_with_options(
    bind: SocketAddr,
    opts: &SocketOptionsConfig,
) -> std::io::Result<tokio::net::TcpListener> {
    let domain = match bind {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    if bind.is_ipv6()
        && let Some(only_v6) = opts.ipv6_only
    {
        sock.set_only_v6(only_v6)?;
    }
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    if opts.reuseport {
        sock.set_reuse_port(true)?;
    }
    if let Some(secs) = opts.tcp_keepalive_secs
        && secs > 0
    {
        let mut ka = TcpKeepalive::new().with_time(Duration::from_secs(secs));
        if let Some(iv) = opts.tcp_keepalive_interval_secs
            && iv > 0
        {
            ka = ka.with_interval(Duration::from_secs(iv));
        }
        sock.set_tcp_keepalive(&ka)?;
    }
    let _ = sock.set_tcp_nodelay(opts.tcp_nodelay);
    if let Some(snd) = opts.send_buffer_bytes {
        sock.set_send_buffer_size(snd)?;
    }
    if let Some(rcv) = opts.recv_buffer_bytes {
        sock.set_recv_buffer_size(rcv)?;
    }
    sock.set_nonblocking(true)?;
    sock.bind(&bind.into())?;
    let backlog =
        i32::try_from(opts.backlog.unwrap_or(1024).clamp(1, i32::MAX as u32)).unwrap_or(1024);
    sock.listen(backlog)?;
    let std_listener: std::net::TcpListener = sock.into();
    tokio::net::TcpListener::from_std(std_listener)
}

/// Process runtime control signal received from the operating system.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeSignal {
    /// Graceful shutdown requested (`SIGINT` / `SIGTERM` / `Ctrl-C`).
    Shutdown,
    /// Zero-downtime live configuration reload requested (`SIGHUP` on Unix).
    Reload,
}

/// Waits for a graceful shutdown signal (`SIGINT` or `SIGTERM` on Unix; `Ctrl-C` on Windows).
pub async fn wait_for_shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res,
            _ = sigterm.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

/// Waits for either a graceful shutdown signal (`SIGINT`/`SIGTERM`/`Ctrl-C`) or a zero-downtime
/// reload signal (`SIGHUP` on Unix).
pub async fn wait_for_runtime_signal() -> std::io::Result<RuntimeSignal> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut sigterm = signal(SignalKind::terminate())?;
        let mut sighup = signal(SignalKind::hangup())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res.map(|()| RuntimeSignal::Shutdown),
            _ = sigterm.recv() => Ok(RuntimeSignal::Shutdown),
            _ = sighup.recv() => Ok(RuntimeSignal::Reload),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .map(|()| RuntimeSignal::Shutdown)
    }
}

/// Parsed descriptor for a single inherited systemd socket-activation / Linux FD-handover file
/// descriptor (`LISTEN_PID` / `LISTEN_FDS` / `LISTEN_FDNAMES`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InheritedFdInfo {
    /// Inherited POSIX file descriptor number (`SD_LISTEN_FDS_START = 3` and above).
    pub fd: i32,
    /// Optional logical listener name from `LISTEN_FDNAMES` (matches `[[listeners]].id`).
    pub name: Option<String>,
}

/// Pure-Rust cross-platform parser for systemd socket activation environment variables
/// (`LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES`).
///
/// Returns an empty list if `LISTEN_PID` does not match `current_pid` or `LISTEN_FDS` is absent/0.
pub fn parse_systemd_activation_env(
    current_pid: u32,
    listen_pid: Option<&str>,
    listen_fds: Option<&str>,
    listen_fdnames: Option<&str>,
) -> Vec<InheritedFdInfo> {
    const SD_LISTEN_FDS_START: i32 = 3;
    let Some(pid_str) = listen_pid else {
        return Vec::new();
    };
    if pid_str.trim().parse::<u32>().ok() != Some(current_pid) {
        return Vec::new();
    }
    let Some(count) = listen_fds.and_then(|s| s.trim().parse::<usize>().ok()) else {
        return Vec::new();
    };
    if count == 0 || count > 256 {
        return Vec::new();
    }
    let mut names = listen_fdnames.unwrap_or_default().split(':');
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let Some(offset) = i32::try_from(idx).ok() else {
            break;
        };
        let Some(fd) = SD_LISTEN_FDS_START.checked_add(offset) else {
            break;
        };
        let name = names
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        out.push(InheritedFdInfo { fd, name });
    }
    out
}

/// Adopts inherited systemd socket-activation TCP listeners (`LISTEN_PID` / `LISTEN_FDS` /
/// `LISTEN_FDNAMES`) on Unix, keyed by listener name (`LISTEN_FDNAMES`) or positional fallback
/// (`fd:<num>`). On non-Unix platforms returns an empty map.
///
/// The supervisor must transfer exclusive ownership of the complete descriptor
/// range to this process. Call during startup before other code consumes those
/// descriptors. After a nonempty handoff, including a failed one, subsequent
/// calls return an empty map. Do not use a second activation library in parallel.
pub fn take_systemd_tcp_listeners() -> std::io::Result<HashMap<String, tokio::net::TcpListener>> {
    #[cfg(unix)]
    {
        use std::os::fd::FromRawFd;
        // Do not claim the process-wide handoff for an empty environment.
        // Once claimed, descriptor numbers may be recycled even on error.
        static CLAIMED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

        let pid = std::process::id();
        let listen_pid = std::env::var("LISTEN_PID").ok();
        let listen_fds = std::env::var("LISTEN_FDS").ok();
        let listen_fdnames = std::env::var("LISTEN_FDNAMES").ok();
        let descriptors = parse_systemd_activation_env(
            pid,
            listen_pid.as_deref(),
            listen_fds.as_deref(),
            listen_fdnames.as_deref(),
        );
        if descriptors.is_empty() || CLAIMED.swap(true, std::sync::atomic::Ordering::AcqRel) {
            return Ok(HashMap::new());
        }

        // Take ownership of the complete range before fallible operations so
        // an error closes even those sockets that have not been registered.
        let sockets: Vec<_> = descriptors
            .into_iter()
            .map(|desc| {
                // SAFETY: the trusted supervisor transfers the consecutive open
                // descriptors starting at 3. This process claims that range once.
                // The PID and count checks alone cannot establish ownership.
                #[allow(unsafe_code)]
                let socket = unsafe { Socket::from_raw_fd(desc.fd) };
                (desc, socket)
            })
            .collect();
        let mut map = HashMap::with_capacity(sockets.len());
        for (desc, socket) in sockets {
            if socket.r#type()? != Type::STREAM || socket.local_addr()?.as_socket().is_none() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "inherited descriptor is not an IP stream socket",
                ));
            }
            #[cfg(target_os = "linux")]
            if !socket.is_listener()? {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "inherited TCP socket is not listening",
                ));
            }
            let std_listener: std::net::TcpListener = socket.into();
            std_listener.set_nonblocking(true)?;
            let tokio_listener = tokio::net::TcpListener::from_std(std_listener)?;
            let key = desc.name.unwrap_or_else(|| format!("fd:{}", desc.fd));
            map.insert(key, tokio_listener);
        }
        Ok(map)
    }
    #[cfg(not(unix))]
    {
        Ok(HashMap::new())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[cfg(all(feature = "idle-trim", target_os = "linux", target_env = "gnu"))]
    #[test]
    fn trimming_preserves_live_allocations() {
        let live = vec![0x5a_u8; 128 * 1024];
        drop(std::hint::black_box(vec![3_u8; 64 * 1024]));
        let _ = trim_idle_heap();
        assert!(std::hint::black_box(live).iter().all(|&b| b == 0x5a));
    }

    #[test]
    fn rejects_non_loopback_admin_tcp_bind() {
        let bad = AdminEndpoint::LoopbackToken {
            bind: SocketAddr::from(([0, 0, 0, 0], 9090)),
            token_file: PathBuf::from("admin.token"),
        };
        assert!(bad.validate().is_err());

        let good = AdminEndpoint::LoopbackToken {
            bind: SocketAddr::from(([127, 0, 0, 1], 9090)),
            token_file: PathBuf::from("admin.token"),
        };
        assert!(good.validate().is_ok());
    }

    #[tokio::test]
    async fn binds_tcp_listener_with_socket_options() {
        let opts = SocketOptionsConfig {
            reuseport: true,
            backlog: Some(256),
            tcp_fastopen: Some(128),
            tcp_keepalive_secs: Some(30),
            tcp_keepalive_interval_secs: Some(10),
            ipv6_only: None,
            tcp_nodelay: true,
            ..SocketOptionsConfig::default()
        };
        let listener = bind_tcp_listener_with_options("127.0.0.1:0".parse().expect("addr"), &opts)
            .expect("bind");
        assert_ne!(listener.local_addr().expect("local_addr").port(), 0);
    }

    #[test]
    fn parses_systemd_activation_env_strictly() {
        let matched =
            parse_systemd_activation_env(4242, Some("4242"), Some("2"), Some("http_80:https_443"));
        assert_eq!(
            matched,
            vec![
                InheritedFdInfo {
                    fd: 3,
                    name: Some("http_80".to_string()),
                },
                InheritedFdInfo {
                    fd: 4,
                    name: Some("https_443".to_string()),
                },
            ]
        );
        // Mismatched PID must ignore inherited FDs.
        assert_eq!(
            parse_systemd_activation_env(4242, Some("9999"), Some("2"), Some("http_80")),
            Vec::<InheritedFdInfo>::new()
        );
    }

    #[test]
    fn activation_keeps_positions_and_ignores_trailing_names() {
        let names = format!("a:: b :{}", "unused:".repeat(8192));
        let found = parse_systemd_activation_env(1, Some("1"), Some("3"), Some(&names));
        assert_eq!(
            found,
            vec![
                InheritedFdInfo {
                    fd: 3,
                    name: Some("a".into())
                },
                InheritedFdInfo { fd: 4, name: None },
                InheritedFdInfo {
                    fd: 5,
                    name: Some("b".into())
                },
            ]
        );
        assert_eq!(
            parse_systemd_activation_env(1, Some("1"), Some("257"), None),
            vec![]
        );
    }
}
