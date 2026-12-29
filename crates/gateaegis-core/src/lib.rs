//! Library-first programmable Rust web server, reverse proxy, load balancer, and HTTP cache core
//! for GateAegis.
//!
//! Never mutates process-global Tokio runtimes, `rustls` default crypto providers, loggers, or
//! process exit state.

#![forbid(unsafe_code)]

pub mod access_log;
pub mod acl;
pub mod acme;
pub mod adaptive;
pub mod admin;
pub mod aegis_guard;
pub mod api_access;
pub mod audit_log;
pub mod auth;
pub mod body;
pub mod cache;
pub mod compression;
pub mod config;
pub mod config_inspect;
pub mod continuity;
pub mod error;
pub mod fastcgi;
pub mod gateway;
pub mod h3_server;
pub mod handler;
pub mod http_sec;
pub mod inference;
pub mod lb;
pub mod media;
mod method_rules;
pub mod metrics;
pub mod migrate_nginx;
pub mod moq;
pub mod mp4;
pub mod plugin_manager;
pub mod pqc_ops;
pub mod proxy;
pub mod proxy_protocol;
pub mod publication;
pub mod rate_limit;
pub mod receipts;
pub mod router;
pub mod security_log;
pub mod server;
pub mod signed_policy;
pub mod ssrf;
pub mod static_files;
pub mod stream;
pub mod telemetry;
pub mod traffic;
pub mod wasm_plugin;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DecisionTag(pub(crate) &'static str);

pub use access_log::{
    AccessLogConfig, AccessLogFormat, AccessLogRecord, AccessLogSink, AccessLogger,
};
pub use acl::{
    AccessAction, AddHeaderConfig, CompiledAccessList, CompiledRewriteRule, ConnLimitConfig,
    ConnLimiter, ConnPermit, CookieFlagRule, ErrorPageTarget, ExpiresConfig, IpAccessRule,
    RewriteFlag, RewritePrefixRule, RewriteRuleConfig,
};
pub use acme::{
    AcmeChallengeStore, AcmeChallengeType, AcmeClient, AcmeKeyType, AcmeProviderConfig,
    Dns01Provider, dns01_txt_record,
};
pub use adaptive::{
    AdaptiveController, AdaptiveMode, AdaptivePermit, AdaptiveRejectReason, AdaptiveStatus,
    AdaptiveTrafficConfig,
};
pub use admin::{AdminClient, AdminHealthz, BoundAdmin};
pub use auth::{
    AuthBasicConfig, AuthJwtConfig, AuthRequestConfig, CompiledBasicAuth, CompiledJwtAuth,
    JwtAlgorithm, SecureLinkConfig, SignedCookieConfig, sign_stream_cookie, verify_signed_cookie,
};
pub use body::{BodyError, GateBody, RequestBody};
pub use cache::{
    CacheL2WritePolicy, CacheStorage, CachedEntry, HierarchicalCache, HierarchicalCacheSpec,
    PurgeMode, RouteCacheRules, normalize_cache_query,
};
pub use compression::{CompressionAlgo, CompressionConfig, SubFilterConfig, SubFilterRule};
pub use config::{Config, Http2TuningConfig};
pub use config_inspect::{
    ConfigChange, ConfigDiffReport, ConfigInspectionDiagnostic, ExpectationCheck, ExplainRequest,
    MigrationVerificationReport, ReplayCase, ReplayDifference, ReplayExpectation, ReplaySummary,
    RequestExplanation, RouteExplanation, diff_configurations, explain_request, inspect_config,
    parse_replay_jsonl, verify_expectations,
};
pub use error::Error;
pub use fastcgi::{FastCgiEndpoint, FastCgiRouteParams, FastCgiRuntime};
pub use gateaegis_tls::{QuicCongestionControl, QuicTransportTuning};
pub use gateway::{
    MemcachedRuntime, MemcachedUpstreamConfig, ScgiRuntime, ScgiUpstreamConfig, UwsgiRuntime,
    UwsgiUpstreamConfig,
};
pub use handler::{
    CachePolicyDecision, ConnectionInfo, DefaultHandler, ProxyFailureInfo, ProxyHandler,
    RequestMeta, UpstreamPeerOverride,
};
pub use lb::{
    CircuitBreaker, CircuitBreakerConfig, CircuitBreakerRejectReason, CircuitBreakerState,
    ConsistentHashKey, EndpointSpec, LbPolicyKind, LbSelectionKey, LoadBalancer,
    OutlierDetectionConfig, SelectedEndpoint, UpstreamEndpointStatus, UpstreamMutationOp,
    UpstreamPool, UpstreamSummary,
};
pub use media::{
    CmcdData, MediaStreamingConfig, Rfc9218Priority, apply_cmsd_headers, derive_media_priority,
    parse_cmcd, parse_rfc9218_priority, resolve_safe_cmcd_nor,
};
pub use metrics::{LatencyHistogram, MetricsSnapshot, ServerMetrics};
pub use migrate_nginx::{
    MigrationDiagnostic, MigrationSeverity, NginxMigrationReport, migrate_nginx_conf,
};
pub use moq::{
    MOQ_ALPN_PROTOCOL, MoqAccessPolicy, MoqObject, MoqRelay, MoqRelayConfig, MoqSubscription,
    MoqTrackKey,
};
pub use mp4::{Mp4Error, parse_mp4_seek_query, parse_mp4_seek_query_strict, trim_mp4_by_time};
pub use plugin_manager::{
    PluginManifest, PluginTrustKey, PluginTrustStore, PluginVerification, PluginVersionInfo,
    install_package, list_versions, read_verified_module, rollback, trust_add, trust_list,
    trust_remove, verify_installed,
};
pub use pqc_ops::{
    PqcCertificateInventory, PqcListenerInventory, PqcLiveMetrics, PqcOpsReport,
    PqcProfileInventory, PqcUpstreamInventory, build_pqc_report, parse_live_metrics, render_human,
};
pub use proxy::{
    EarlyHintsLinks, HealthCheckConfig, RetryPolicyConfig, UpstreamHttpVersion, UpstreamRuntime,
    UpstreamScheme,
};
pub use proxy_protocol::{ProxyProtocolHeader, ProxyProtocolVersion};
pub use rate_limit::{RateLimitConfig, RateLimitDecision, RateLimitKey, RateLimiter};
pub use router::{MatchedRoute, RouteTable};
pub use server::{
    BoundListener, ReloadFailure, ReloadOutcome, Server, ServerBuilder, ServerHandle,
};
pub use ssrf::SsrfPolicy;
pub use static_files::{AutoIndexFormat, StaticFileMount, StaticMountSpec};
pub use stream::{
    BoundStreamListener, StreamListenerConfig, StreamLogConfig, StreamLogRecord, StreamLogSink,
    StreamProtocol, StreamRouteRule, StreamUpstreamConfig,
};
pub use telemetry::{CompletedSpan, TelemetryConfig, TraceContext};
pub use traffic::{
    CorsConfig, GeoConfig, GeoEntry, MapConfig, MapEntry, MirrorConfig, SplitClientBucket,
    SplitClientsConfig, SrvRecord, StickyCookieConfig, ValidReferersConfig, resolve_dns_srv,
};
pub use wasm_plugin::{
    WasmCapability, WasmPluginConfig, WasmPluginError, WasmPluginOutcome, WasmPluginRuntime,
};
