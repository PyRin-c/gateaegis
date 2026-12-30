//! Structured, secret-free error types for `gateaegis-core`.

use core::fmt;

/// Error returned by `gateaegis-core` configuration, validation, and runtime operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Failed to read a configuration file or bind a network listener.
    Io {
        /// Context describing the failing operation.
        context: String,
        /// Underlying OS I/O error.
        source: std::io::Error,
    },
    /// TOML syntax or schema deserialization error.
    ConfigParse(String),
    /// Semantic or cross-reference configuration validation error.
    ConfigValidation(String),
    /// Candidate rejected by independently configured Aegis Guard requirements.
    AegisPolicy(Box<crate::aegis_guard::PolicyReport>),
    /// Signed Aegis Guard startup input or durable revision state was refused.
    SignedPolicy(crate::signed_policy::SignedPolicyError),
    /// The active signed-policy identity did not match a reload precondition.
    PolicyIdentityChanged {
        /// Generation retained after refusal.
        active_generation: u64,
    },
    /// The running configuration, generation or startup instance changed before publication.
    ActiveConfigChanged {
        /// Generation retained after refusal.
        active_generation: u64,
    },
    /// Configuration was refused before publication because its audit could not be persisted.
    AegisAuditUnavailable {
        /// Active generation during reload. Initial startup has no active generation.
        active_generation: Option<u64>,
    },
    /// A local reload settled, but the audit journal could not record its completion.
    ReloadAuditCompletionFailed {
        /// Whether the attempted reload published a new generation.
        published: bool,
        /// Generation active when the reload settled.
        active_generation: u64,
    },
    /// TLS policy, certificate loading, or preflight error.
    Tls(gateaegis_tls::Error),
    /// Cross-platform OS/admin boundary error.
    Platform(gateaegis_platform::PlatformError),
    /// Administrative control-plane client or protocol error.
    Admin(String),
    /// The Admin API confirmed that Aegis Guard rejected a reload before publication.
    AdminPolicyRejected {
        /// Generation that was still active when the policy gate rejected the candidate.
        active_generation: u64,
    },
}

impl Error {
    /// Stable diagnostic category suitable for logs that must omit input and error text.
    pub const fn log_code(&self) -> &'static str {
        match self {
            Self::Io { .. } => "io",
            Self::ConfigParse(_) => "config_parse",
            Self::ConfigValidation(_) => "config_validation",
            Self::AegisPolicy(_) | Self::AdminPolicyRejected { .. } => "aegis_policy_rejected",
            Self::SignedPolicy(err) => err.code,
            Self::PolicyIdentityChanged { .. } => "aegis_policy_identity_changed",
            Self::ActiveConfigChanged { .. } => "active_config_changed",
            Self::AegisAuditUnavailable { .. } => "audit_unavailable",
            Self::ReloadAuditCompletionFailed { .. } => "reload_audit_completion_failed",
            Self::Tls(_) => "tls",
            Self::Platform(_) => "platform",
            Self::Admin(_) => "admin",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { context, source } => write!(f, "I/O error ({context}): {source}"),
            Self::ConfigParse(msg) => write!(f, "configuration parse error: {msg}"),
            Self::ConfigValidation(msg) => write!(f, "configuration validation error: {msg}"),
            Self::AegisPolicy(_) | Self::AdminPolicyRejected { .. } => {
                f.write_str("configuration rejected by Aegis Guard")
            }
            Self::SignedPolicy(err) => write!(f, "signed Aegis Guard policy refused ({err})"),
            Self::PolicyIdentityChanged { .. } => {
                f.write_str("active Aegis Guard signature identity changed")
            }
            Self::ActiveConfigChanged { .. } => {
                f.write_str("running configuration precondition changed")
            }
            Self::AegisAuditUnavailable { .. } => f.write_str(
                "configuration refused before publication because the audit journal is unavailable",
            ),
            Self::ReloadAuditCompletionFailed {
                published,
                active_generation,
            } => write!(
                f,
                "reload audit completion unavailable (published={published}, generation={active_generation})"
            ),
            Self::Tls(err) => write!(f, "TLS error: {err}"),
            Self::Platform(err) => write!(f, "platform error: {err}"),
            Self::Admin(msg) => write!(f, "admin error: {msg}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<gateaegis_tls::Error> for Error {
    fn from(err: gateaegis_tls::Error) -> Self {
        Self::Tls(err)
    }
}

impl From<gateaegis_platform::PlatformError> for Error {
    fn from(err: gateaegis_platform::PlatformError) -> Self {
        Self::Platform(err)
    }
}
