//! Embeddable Tokio + Hyper 1.x server runtime with bounded admission control, optional dedicated
//! Crypto Handshake Pool, Pure-Rust PQC TLS (`quantaegis-rustls`), ALPN-bound HTTP/1.1 & HTTP/2,
//! SNI/`Host` `421` enforcement, URL normalization, routing, RFC 9111 L1/L2 HTTP caching,
//! `cap-std` static files, GCRA rate limiting, zero-downtime atomic config/cert reload with
//! `Ticketer` lifecycle management, isolated cross-platform Admin API, and graceful shutdown.

mod framing;

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use bytes::Bytes;
use gateaegis_platform::{
    SocketOptionsConfig, bind_tcp_listener_with_options, take_systemd_tcp_listeners,
};
use gateaegis_tls::{
    ACME_TLS_ALPN_PROTOCOL, CertificateDer, CertificateRevocationListDer, ClientHelloFingerprint,
    ClientIdentity, DiagnosticSeverity, GateAegisCertResolver, LoadedCertificate,
    MAX_JA4_CLIENT_HELLO_BYTES, NegotiatedTlsInfo, PrivateKeyDer, QuicRetryTokenKey, SniCertTable,
    TlsProfileKind, build_quic_endpoint_config, build_quic_server_config_with_options,
    build_tcp_client_config, build_tcp_server_config,
    build_tcp_server_config_with_client_auth_and_crls, check_quic_flight_diagnostic,
    compute_listener_crypto_identity_with_crls, expected_tls_record_len,
    load_certificate_from_files_with_options, load_client_identity_from_der,
    load_client_identity_from_files, load_crls_from_pem_file, load_trust_roots_from_pem_file,
    normalize_sni_for_http_authority, parse_client_hello_ja4, parse_sni_server_name,
    spiffe_id_matches_policy,
};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant as TokioInstant, Sleep};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::Error;
use crate::access_log::{AccessLogRecord, AccessLogger};
use crate::acl::{
    AddHeaderConfig, CompiledAccessList, ConnLimitConfig, ConnLimiter, ConnPermit, ErrorPageTarget,
    MAX_INTERNAL_REDIRECTS, RequestVars, RewriteOutcome, apply_response_header_mutations,
    apply_route_proxy_response_mutations, evaluate_rewrites, evaluate_route_rewrites,
    expand_request_vars, expand_route_vars, is_add_header_default_status,
};
use crate::acme::{
    AcmeChallengeStore, AcmeChallengeType, AcmeClient, Dns01Provider, acme_cert_paths,
    http01_challenge_response, persisted_acme_cert_is_fresh, run_acme_renewal_loop,
};
use crate::admin::{BoundAdmin, prepare_admin_server};
use crate::auth::{
    CompiledBasicAuth, CompiledJwtAuth, evaluate_auth_request, evaluate_auth_request_with_output,
    verify_secure_link, verify_signed_cookie,
};
use crate::body::{GateBody, RequestBody};
use crate::cache::{
    CacheByteAccounting, CacheStorage, CaptureFinalRequestHeaders, DoNotCacheResponse,
    ExternalStorageCoordinator, HierarchicalCache, HierarchicalCacheSpec, PurgeMode,
    RouteAuthenticated, RouteCacheRules, ServedStaleResponse,
};
use crate::compression::{
    AcceptedEncodings, maybe_apply_sub_filter, parse_accepted_encodings, prepare_nginx_sub_filter,
    transform_with_shutdown,
};
use crate::config::{
    CacheConfig, CertificateSource, Config, ListenerConfig, ListenerProtocol, RouteAction,
    UpstreamConfig,
};
use crate::fastcgi::{FastCgiEndpoint, FastCgiRouteParams, FastCgiRuntime, FastCgiRuntimeSpec};
use crate::gateway::{MemcachedRuntime, ScgiRuntime, UwsgiRuntime, resolve_gateway_params};
use crate::h3_server::{H3ListenerContext, run_h3_listener_loop};
use crate::handler::{
    CachePolicyDecision, ConnectionInfo, DefaultHandler, ErasedProxyHandler, HandlerAdapter,
    ProxyFailureInfo, ProxyHandler, ProxyPipelineResult, RequestMeta,
};
use crate::http_sec::{
    IpNet, check_sni_host_coalescing, extract_and_validate_host, inject_pqc_telemetry_headers,
    mark_sensitive_headers, rewrite_uri_path, validate_and_normalize_path, validate_content_length,
};
use crate::inference::telemetry::Telemetry as InferenceTelemetry;
use crate::lb::{
    CircuitBreaker, EndpointSpec, LoadBalancer, PassiveHealthPolicy, UpstreamMutationOp,
    UpstreamPool, UpstreamSummary,
};
use crate::media::{
    CmcdData, MediaStreamingConfig, Rfc9218Priority, apply_cmsd_headers, derive_media_priority,
    parse_cmcd, resolve_safe_cmcd_nor,
};
use crate::metrics::ServerMetrics;
use crate::moq::{MOQ_ALPN_PROTOCOL, MoqAccessPolicy, MoqRelay, MoqRelayConfig};
use crate::proxy::{
    CaptureEarlyHints, EarlyHintsLinks, NginxProxyHost, PreferredEndpointOverride,
    ProxyHeaderOverrides, ProxyTimeoutOverride, UpstreamHttpVersion, UpstreamRuntime,
    UpstreamRuntimeSpec, UpstreamScheme, UpstreamTlsRuntime,
};
use crate::proxy_protocol::{ProxyProtocolError, ProxyProtocolHeader, read_tcp_proxy_header};
use crate::publication;
use crate::rate_limit::{
    RateLimitConfig, RateLimiter, extract_rate_limit_client_ip, rate_limit_exceeded_response,
};
use crate::receipts::{self, Receipt, ReceiptPhase, ReceiptReason, Receipts};
use crate::router::{RouteTable, build_https_redirect};
use crate::ssrf::SsrfPolicy;
use crate::static_files::{
    DirectoryResolution, StaticFileMount, StaticMountSpec, TryFilesResolution,
};
use crate::stream::{
    BoundStreamListener, StreamDataPlane, StreamListenerConfig, StreamListenerContext,
    StreamProtocol, run_tcp_stream_listener, run_udp_stream_listener,
};
use crate::telemetry::{CompletedSpan, TelemetryRuntime, TraceContext, now_unix_nanos};
use crate::traffic::{
    CompiledStickyCookie, CompiledTrafficEngine, CorsConfig, apply_cors_headers,
    check_valid_referer, maybe_handle_cors_preflight,
};
use crate::wasm_plugin::{WasmPluginOutcome, WasmPluginRuntime};

/// In-memory TLS override bundle retained across reloads for programmatic library callers.
struct InMemoryTlsOverrides {
    certs: Vec<(String, Vec<String>, LoadedCertificate)>,
    listener_client_cas: HashMap<String, Vec<CertificateDer<'static>>>,
    listener_crls: HashMap<String, Vec<CertificateRevocationListDer<'static>>>,
    upstream_roots: HashMap<String, Vec<CertificateDer<'static>>>,
    upstream_identities: HashMap<String, (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    acme_roots: HashMap<String, Vec<CertificateDer<'static>>>,
    dns01_providers: HashMap<String, Arc<dyn Dns01Provider>>,
    custom_lbs: HashMap<String, Arc<dyn LoadBalancer>>,
    custom_caches: HashMap<String, (Arc<dyn CacheStorage>, Arc<ExternalStorageCoordinator>)>,
    wasm_modules: HashMap<String, Vec<u8>>,
}

impl InMemoryTlsOverrides {
    fn is_empty(&self) -> bool {
        self.certs.is_empty()
            && self.listener_client_cas.is_empty()
            && self.listener_crls.is_empty()
            && self.upstream_roots.is_empty()
            && self.upstream_identities.is_empty()
            && self.acme_roots.is_empty()
            && self.dns01_providers.is_empty()
            && self.custom_lbs.is_empty()
            && self.custom_caches.is_empty()
            && self.wasm_modules.is_empty()
    }

    fn validate_config(&self, config: &Config) -> Result<(), Error> {
        let certs = self.certs.iter().map(|(id, _, _)| id.as_str()).collect();
        let wasm = self.wasm_modules.keys().map(String::as_str).collect();
        let client_cas = self
            .listener_client_cas
            .keys()
            .map(String::as_str)
            .collect();
        config.validate_with_in_memory_overrides(&certs, &wasm, &client_cas)
    }

    fn evaluate_policy(
        &self,
        policy: &crate::aegis_guard::AegisPolicy,
        config: &Config,
        custom_handler: bool,
    ) -> crate::aegis_guard::PolicyReport {
        policy.evaluate_server(
            config,
            custom_handler,
            |id| {
                self.listener_client_cas
                    .get(id)
                    .map(|roots| !roots.is_empty())
            },
            |id| self.upstream_roots.get(id).map(|roots| !roots.is_empty()),
        )
    }
}

/// Builder for assembling a [`Server`] with explicit dependencies and zero global side effects.
pub struct ServerBuilder {
    config: Config,
    config_path: Option<PathBuf>,
    config_sha256: Option<String>,
    aegis_policy: Option<Arc<crate::aegis_guard::AegisPolicy>>,
    signed_policy: Option<Box<crate::signed_policy::VerifiedPolicy>>,
    handler: Option<Arc<dyn ErasedProxyHandler>>,
    in_memory: InMemoryTlsOverrides,
}

impl ServerBuilder {
    /// Creates a new builder from a validated or unvalidated [`Config`].
    pub fn new(config: Config) -> Self {
        Self {
            config,
            config_path: None,
            config_sha256: None,
            aegis_policy: None,
            signed_policy: None,
            handler: None,
            in_memory: InMemoryTlsOverrides {
                certs: Vec::new(),
                listener_client_cas: HashMap::new(),
                listener_crls: HashMap::new(),
                upstream_roots: HashMap::new(),
                upstream_identities: HashMap::new(),
                acme_roots: HashMap::new(),
                dns01_providers: HashMap::new(),
                custom_lbs: HashMap::new(),
                custom_caches: HashMap::new(),
                wasm_modules: HashMap::new(),
            },
        }
    }

    /// Load the startup configuration and retain its single-file source identity for Admin.
    /// Configurations expanded with includes have no single-file identity.
    pub fn from_config_file(path: impl Into<PathBuf>) -> Result<Self, Error> {
        let path = path.into();
        let (config, config_sha256) =
            Config::load_file_with_source(&path, crate::config::ConfigFileLimits::default())?;
        let mut builder = Self::new(config).with_config_path(path);
        builder.config_sha256 = config_sha256;
        Ok(builder)
    }

    /// The configuration that this builder will validate and serve.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Registers in-memory X.509 Certificate Revocation Lists (CRLs) for inbound mTLS revocation
    /// checking on `listener_id`.
    #[must_use]
    pub fn with_in_memory_listener_crls(
        mut self,
        listener_id: impl Into<String>,
        crls: Vec<CertificateRevocationListDer<'static>>,
    ) -> Self {
        self.in_memory
            .listener_crls
            .insert(listener_id.into(), crls);
        self
    }

    /// Registers a programmatic [`Dns01Provider`] for ACME `dns-01` wildcard certificate issuance
    /// under `[acme.<provider_id>]`.
    #[must_use]
    pub fn with_dns01_provider(
        mut self,
        provider_id: impl Into<String>,
        provider: Arc<dyn Dns01Provider>,
    ) -> Self {
        self.in_memory
            .dns01_providers
            .insert(provider_id.into(), provider);
        self
    }

    /// Registers in-memory CA trust roots for verifying an HTTPS ACME provider's TLS certificate
    /// (useful for local Pebble / mock ACME integration tests and private enterprise ACME CAs).
    #[must_use]
    pub fn with_in_memory_acme_roots(
        mut self,
        provider_id: impl Into<String>,
        roots: Vec<CertificateDer<'static>>,
    ) -> Self {
        self.in_memory.acme_roots.insert(provider_id.into(), roots);
        self
    }

    /// Records the filesystem path of the loaded `gateaegis.toml` so `POST /reload` on the admin
    /// API can reload from disk without an explicit `config_path` argument.
    #[must_use]
    pub fn with_config_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_path = Some(path.into());
        self
    }

    /// Retain a trusted Aegis Guard policy for startup and every subsequent config reload.
    /// Supply it from a separate administrative input, such as a service-manager launch option.
    #[must_use]
    pub fn with_aegis_policy(mut self, policy: crate::aegis_guard::AegisPolicy) -> Self {
        self.aegis_policy = Some(Arc::new(policy));
        self.signed_policy = None;
        self
    }

    /// Require a verified signed policy and a durable revision check at activation.
    #[must_use]
    pub fn with_signed_aegis_policy(
        mut self,
        policy: crate::signed_policy::VerifiedPolicy,
    ) -> Self {
        self.aegis_policy = Some(policy.shared_policy());
        self.signed_policy = Some(Box::new(policy));
        self
    }

    /// Replaces the default request handler with a custom [`ProxyHandler`].
    #[must_use]
    pub fn with_handler<H: ProxyHandler>(mut self, handler: H) -> Self {
        self.handler = Some(Arc::new(HandlerAdapter::new(handler)));
        self
    }

    /// Injects a custom [`LoadBalancer`] implementation for the named upstream cluster
    /// (`[[upstreams]]`), preserved across atomic hot reloads.
    #[must_use]
    pub fn with_load_balancer(
        mut self,
        upstream_id: impl Into<String>,
        lb: Arc<dyn LoadBalancer>,
    ) -> Self {
        self.in_memory.custom_lbs.insert(upstream_id.into(), lb);
        self
    }

    /// Injects a custom [`CacheStorage`] backend for the named cache (`[caches.<id>]`),
    /// preserved across atomic hot reloads.
    #[must_use]
    pub fn with_cache_storage(
        mut self,
        cache_id: impl Into<String>,
        storage: Arc<dyn CacheStorage>,
    ) -> Self {
        self.in_memory.custom_caches.insert(
            cache_id.into(),
            (storage, Arc::new(ExternalStorageCoordinator::new())),
        );
        self
    }

    /// Registers an in-memory `.wasm` module binary for `[wasm_plugins.<plugin_id>]`,
    /// preserved across atomic hot reloads.
    #[must_use]
    pub fn with_in_memory_wasm_module(
        mut self,
        plugin_id: impl Into<String>,
        wasm_bytes: Vec<u8>,
    ) -> Self {
        self.in_memory
            .wasm_modules
            .insert(plugin_id.into(), wasm_bytes);
        self
    }

    /// Registers a pre-loaded in-memory certificate in deterministic insertion order.
    #[must_use]
    pub fn with_in_memory_certificate(
        mut self,
        id: impl Into<String>,
        server_names: Vec<String>,
        cert: LoadedCertificate,
    ) -> Self {
        self.in_memory.certs.push((id.into(), server_names, cert));
        self
    }

    /// Registers in-memory client CA trust roots for mandatory inbound mTLS on `listener_id`.
    #[must_use]
    pub fn with_in_memory_listener_client_ca(
        mut self,
        listener_id: impl Into<String>,
        roots: Vec<CertificateDer<'static>>,
    ) -> Self {
        self.in_memory
            .listener_client_cas
            .insert(listener_id.into(), roots);
        self
    }

    /// Registers in-memory server trust roots for an HTTPS upstream cluster.
    #[must_use]
    pub fn with_in_memory_upstream_roots(
        mut self,
        upstream_id: impl Into<String>,
        roots: Vec<CertificateDer<'static>>,
    ) -> Self {
        self.in_memory
            .upstream_roots
            .insert(upstream_id.into(), roots);
        self
    }

    /// Registers an in-memory mTLS client identity for an HTTPS upstream cluster.
    #[must_use]
    pub fn with_in_memory_upstream_client_identity(
        mut self,
        upstream_id: impl Into<String>,
        cert_chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
    ) -> Self {
        self.in_memory
            .upstream_identities
            .insert(upstream_id.into(), (cert_chain, private_key));
        self
    }

    fn evaluate_startup_policy(&self) -> Result<Option<crate::aegis_guard::PolicyReport>, Error> {
        if self.config.server.inference.is_some() && self.handler.is_some() {
            return Err(Error::ConfigValidation(
                "inference routes cannot be combined with a custom ProxyHandler".into(),
            ));
        }
        self.in_memory.validate_config(&self.config)?;
        if let Some(policy) = &self.aegis_policy {
            policy.validate_destinations(&self.config)?;
        }
        let startup_policy = self.aegis_policy.as_ref().map(|policy| {
            self.in_memory
                .evaluate_policy(policy, &self.config, self.handler.is_some())
        });
        if let Some(report) = &startup_policy {
            report.trace("startup", 0);
        }
        match startup_policy {
            Some(report) if !report.allowed => Err(Error::AegisPolicy(Box::new(report))),
            allowed => Ok(allowed),
        }
    }

    /// Validates configuration, builds all policy-enforced TLS acceptors, routing tables,
    /// upstreams, caches, static mounts, and rate limiters without opening sockets yet.
    pub fn build(self) -> Result<Server, Error> {
        let startup_policy = self.evaluate_startup_policy()?;
        self.build_validated(startup_policy)
    }

    /// Builds a server from file-backed configuration with an additional disk preflight.
    /// The policy gate runs before the preflight opens any referenced resources.
    pub fn build_with_preflight(self) -> Result<(Server, crate::config::PreflightReport), Error> {
        let startup_policy = self.evaluate_startup_policy()?;
        let preflight = self.config.preflight_check()?;
        let server = self.build_validated(startup_policy)?;
        Ok((server, preflight))
    }

    #[allow(clippy::too_many_lines)]
    fn build_validated(
        self,
        startup_policy: Option<crate::aegis_guard::PolicyReport>,
    ) -> Result<Server, Error> {
        let in_memory = Arc::new(self.in_memory);
        let acme_challenges = Arc::new(AcmeChallengeStore::new());
        for (prov_id, provider) in &in_memory.dns01_providers {
            acme_challenges.register_dns01_provider(prov_id.clone(), Arc::clone(provider));
        }

        let mut prepared_listeners = Vec::with_capacity(self.config.listeners.len());
        let mut listener_tls_map = HashMap::new();
        let mut listener_topology = HashMap::with_capacity(self.config.listeners.len());

        for listener in &self.config.listeners {
            listener_topology.insert(
                listener.id.clone(),
                (listener.bind, listener.protocol, listener.enable_http3),
            );
            let has_tls = match listener.protocol {
                ListenerProtocol::Http => false,
                ListenerProtocol::Https => {
                    let built = build_listener_tls(
                        &self.config,
                        listener,
                        &in_memory,
                        &acme_challenges,
                        None,
                    )?;
                    listener_tls_map.insert(listener.id.clone(), Arc::new(built));
                    true
                }
            };
            prepared_listeners.push(PreparedListener {
                id: listener.id.clone(),
                bind: listener.bind,
                enable_http3: listener.enable_http3,
                tls_enabled: has_tls,
                socket_options: listener.socket_options.clone(),
                unix_bind: listener.unix_bind.clone(),
                #[cfg(unix)]
                unix_mode: listener.unix_mode,
            });
        }

        let mut prepared_stream_listeners = Vec::with_capacity(self.config.stream_listeners.len());
        let mut stream_topology = HashMap::with_capacity(self.config.stream_listeners.len());
        for sl in &self.config.stream_listeners {
            stream_topology.insert(sl.id.clone(), (sl.bind, sl.protocol));
            prepared_stream_listeners.push(PreparedStreamListener {
                id: sl.id.clone(),
                bind: sl.bind,
                protocol: sl.protocol,
                tls_enabled: sl.tls_profile.is_some(),
                ssl_preread: sl.ssl_preread,
                socket_options: sl.socket_options.clone(),
            });
        }
        let wasm_plugins = build_wasm_plugins(&self.config, &in_memory)?;
        let stream_plane = build_stream_data_plane(
            &self.config,
            &in_memory,
            &acme_challenges,
            Arc::clone(&wasm_plugins),
            1,
            None,
        )?;

        let cache_scope_id = crate::cache::next_cache_scope_id();
        let mut snapshot = build_data_plane_snapshot(
            self.config,
            1,
            cache_scope_id,
            self.handler.is_some(),
            &in_memory,
            Arc::new(listener_tls_map),
            wasm_plugins,
            None,
            None,
            None,
            None,
            None,
        )?;
        if in_memory.is_empty() && self.handler.is_none() {
            snapshot.config_sha256 = self.config_sha256;
        }
        let handshake_pool = build_handshake_pool(snapshot.config.limits.handshake_pool_threads)?;
        snapshot.register_live_try_files_mounts();

        Ok(Server {
            config_path: self.config_path,
            aegis_policy: self.aegis_policy,
            signed_policy: self.signed_policy,
            startup_policy,
            handler: self.handler,
            snapshot: Arc::new(ArcSwap::from_pointee(snapshot)),
            stream_plane: Arc::new(ArcSwap::from_pointee(stream_plane)),
            cache_scope_id,
            listener_topology,
            stream_topology,
            in_memory,
            acme_challenges,
            listeners: prepared_listeners,
            stream_listeners: prepared_stream_listeners,
            handshake_pool,
        })
    }
}

#[allow(clippy::struct_excessive_bools)]
pub(crate) struct LiveListenerTls {
    pub(crate) acceptor: TlsAcceptor,
    pub(crate) resolver: Arc<GateAegisCertResolver>,
    pub(crate) strict_sni: bool,
    pub(crate) has_client_auth: bool,
    pub(crate) policy_kind: TlsProfileKind,
    pub(crate) crypto_identity: [u8; 32],
    pub(crate) transport_fingerprint: [u8; 32],
    pub(crate) quic_server_config: Option<quinn::ServerConfig>,
    pub(crate) quic_token_key: Option<QuicRetryTokenKey>,
    pub(crate) quic_require_retry: bool,
    pub(crate) moq_alpn: bool,
    pub(crate) moq_policy: MoqAccessPolicy,
    /// H10: Hash of client CA trust roots, CRLs, `strict_sni`, and TLS/PQC policy (excluding
    /// server leaf certs so ACME / server-cert rotation keeps live `MoQ` sessions while client
    /// trust-store or TLS-policy changes immediately drain & reject old `MoQ` sessions).
    pub(crate) moq_trust_fingerprint: [u8; 32],
    pub(crate) moq_drain_tx: watch::Sender<bool>,
}

#[allow(clippy::too_many_lines)]
fn build_listener_tls(
    config: &Config,
    listener: &ListenerConfig,
    in_memory: &InMemoryTlsOverrides,
    acme_challenges: &Arc<AcmeChallengeStore>,
    preserved_quic_token_key: Option<QuicRetryTokenKey>,
) -> Result<LiveListenerTls, Error> {
    let profile_name = listener.tls_profile.as_deref().ok_or_else(|| {
        Error::ConfigValidation(format!(
            "HTTPS listener '{}' missing tls_profile",
            listener.id
        ))
    })?;
    let profile = config
        .tls_profiles
        .get(profile_name)
        .ok_or_else(|| Error::ConfigValidation(format!("unknown tls_profile '{profile_name}'")))?;

    let mut table = SniCertTable::new(listener.strict_sni);
    let mut loaded_entries: Vec<(&[String], LoadedCertificate)> = Vec::new();
    let mut has_pending_acme_cert = false;
    let selected =
        |id: &String| listener.certificates.is_empty() || listener.certificates.contains(id);
    for cert_cfg in config.certificates.iter().filter(|c| selected(&c.id)) {
        match &cert_cfg.source {
            CertificateSource::Files {
                certificate,
                private_key,
                private_key_password_file,
                ocsp_staple_file,
            } => {
                let loaded = load_certificate_from_files_with_options(
                    &cert_cfg.id,
                    certificate,
                    private_key,
                    private_key_password_file.as_deref(),
                    ocsp_staple_file.as_deref(),
                    profile,
                )?;
                profile.check_key_algorithm(loaded.metadata.key_algorithm)?;
                emit_cert_diagnostics(&listener.id, listener, &loaded);
                table.insert(&cert_cfg.server_names, &loaded)?;
                loaded_entries.push((&cert_cfg.server_names, loaded));
            }
            CertificateSource::Acme { provider } => {
                let prov = config.acme.get(provider).ok_or_else(|| {
                    Error::ConfigValidation(format!(
                        "certificate '{}' references unknown ACME provider '{provider}'",
                        cert_cfg.id
                    ))
                })?;
                let (cert_p, key_p) = acme_cert_paths(&prov.storage_dir, &cert_cfg.id);
                if cert_p.exists() && key_p.exists() {
                    match load_certificate_from_files_with_options(
                        &cert_cfg.id,
                        &cert_p,
                        &key_p,
                        None,
                        None,
                        profile,
                    ) {
                        Ok(loaded) => {
                            profile.check_key_algorithm(loaded.metadata.key_algorithm)?;
                            emit_cert_diagnostics(&listener.id, listener, &loaded);
                            table.insert(&cert_cfg.server_names, &loaded)?;
                            loaded_entries.push((&cert_cfg.server_names, loaded));
                        }
                        Err(err) => {
                            tracing::warn!(
                                listener_id = %listener.id,
                                cert_id = %cert_cfg.id,
                                error = %err,
                                "persisted ACME cert/key pair is invalid or unpaired; deferring to ACME re-issuance"
                            );
                            has_pending_acme_cert = true;
                        }
                    }
                } else {
                    has_pending_acme_cert = true;
                }
            }
        }
    }

    // Preserve file-first insertion order without duplicating SNI lists
    // or in-memory certificate objects to compute the listener identity.
    let mut cert_refs: Vec<(&[String], &LoadedCertificate)> = loaded_entries
        .iter()
        .map(|(names, cert)| (*names, cert))
        .collect();
    for (id, names, loaded) in &in_memory.certs {
        if selected(id) {
            profile.check_key_algorithm(loaded.metadata.key_algorithm)?;
            emit_cert_diagnostics(&listener.id, listener, loaded);
            table.insert(names, loaded)?;
            cert_refs.push((names, loaded));
        }
    }

    if cert_refs.is_empty() && !has_pending_acme_cert {
        return Err(Error::ConfigValidation(format!(
            "HTTPS listener '{}' has no certificates loaded",
            listener.id
        )));
    }

    let file_roots;
    let client_ca_roots = if let Some(cas) = in_memory.listener_client_cas.get(&listener.id) {
        Some(cas.as_slice())
    } else if let Some(ca_path) = &listener.client_auth_trust_bundle {
        file_roots = load_trust_roots_from_pem_file(ca_path)?;
        Some(file_roots.as_slice())
    } else {
        None
    };

    let mut client_crls = std::borrow::Cow::Borrowed(
        in_memory
            .listener_crls
            .get(&listener.id)
            .map(Vec::as_slice)
            .unwrap_or_default(),
    );
    for crl_path in &listener.client_auth_crl_files {
        client_crls
            .to_mut()
            .extend(load_crls_from_pem_file(crl_path)?);
    }

    let crypto_identity = compute_listener_crypto_identity_with_crls(
        profile,
        listener.strict_sni,
        &cert_refs,
        client_ca_roots,
        &client_crls,
    );

    let resolver = Arc::new(
        GateAegisCertResolver::new(table)
            .with_acme_alpn_registry(acme_challenges.tls_alpn_registry()),
    );
    let mut alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let uses_tls_alpn01 = config
        .acme
        .values()
        .any(|p| p.challenge == AcmeChallengeType::TlsAlpn01);
    if uses_tls_alpn01 {
        alpn.push(ACME_TLS_ALPN_PROTOCOL.to_vec());
    }
    let rustls_cfg = if let Some(ca_roots) = client_ca_roots {
        build_tcp_server_config_with_client_auth_and_crls(
            profile,
            Arc::clone(&resolver),
            ca_roots,
            &client_crls,
            alpn,
        )?
    } else {
        build_tcp_server_config(profile, Arc::clone(&resolver), alpn)?
    };

    let (quic_server_config, quic_token_key) = if listener.enable_http3 {
        let mut quic_alpn = vec![b"h3".to_vec()];
        if listener.quic.moq_alpn {
            quic_alpn.push(MOQ_ALPN_PROTOCOL.to_vec());
        }
        let (qcfg, tkey) = build_quic_server_config_with_options(
            profile,
            Arc::clone(&resolver),
            client_ca_roots,
            &client_crls,
            quic_alpn,
            config.limits.h2_max_concurrent_streams,
            Duration::from_millis(config.limits.idle_timeout_ms),
            preserved_quic_token_key,
            &listener.quic,
        )?;
        (Some(qcfg), Some(tkey))
    } else {
        (None, None)
    };

    let transport_fingerprint = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"gateaegis-listener-transport-v4");
        h.update([u8::from(uses_tls_alpn01)]);
        h.update([u8::from(listener.enable_http3)]);
        h.update([u8::from(listener.quic_require_retry)]);
        h.update([u8::from(
            listener.quic.congestion_control == gateaegis_tls::QuicCongestionControl::Bbr,
        )]);
        h.update(listener.quic.send_window.unwrap_or(0).to_le_bytes());
        h.update(listener.quic.receive_window.unwrap_or(0).to_le_bytes());
        h.update(
            listener
                .quic
                .stream_receive_window
                .unwrap_or(0)
                .to_le_bytes(),
        );
        h.update([u8::from(listener.quic.enable_mtu_discovery)]);
        h.update([u8::from(listener.quic.moq_alpn)]);
        h.update([u8::from(listener.quic.moq_require_mtls_for_publish)]);
        for sid in &listener.quic.moq_publish_spiffe_ids {
            h.update((sid.len() as u64).to_le_bytes());
            h.update(sid.as_bytes());
        }
        h.update(b"\xfe");
        for ns in &listener.quic.moq_publish_namespaces {
            h.update((ns.len() as u64).to_le_bytes());
            h.update(ns.as_bytes());
        }
        h.update(b"\xff");
        for ns in &listener.quic.moq_subscribe_namespaces {
            h.update((ns.len() as u64).to_le_bytes());
            h.update(ns.as_bytes());
        }
        h.update(
            listener
                .quic
                .datagram_receive_buffer_size
                .unwrap_or(0)
                .to_le_bytes(),
        );
        h.update(
            listener
                .quic
                .datagram_send_buffer_size
                .unwrap_or(0)
                .to_le_bytes(),
        );
        h.update(config.limits.h2_max_concurrent_streams.to_le_bytes());
        h.update(config.limits.idle_timeout_ms.to_le_bytes());
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    };

    let moq_trust_fingerprint = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"gateaegis-moq-client-trust-v1");
        h.update(format!("{:?}", profile.policy).as_bytes());
        h.update(b"\x00");
        h.update(format!("{:?}", profile.min_version).as_bytes());
        h.update([u8::from(profile.allow_rsa_signing)]);
        h.update([u8::from(listener.strict_sni)]);
        if let Some(roots) = client_ca_roots {
            h.update([1u8]);
            h.update((roots.len() as u64).to_le_bytes());
            for cert in roots {
                h.update((cert.as_ref().len() as u64).to_le_bytes());
                h.update(cert.as_ref());
            }
        } else {
            h.update([0u8]);
        }
        h.update((client_crls.len() as u64).to_le_bytes());
        for crl in client_crls.as_ref() {
            h.update((crl.as_ref().len() as u64).to_le_bytes());
            h.update(crl.as_ref());
        }
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    };

    let (moq_drain_tx, _moq_drain_rx) = watch::channel(false);
    let moq_policy = MoqAccessPolicy {
        publish_namespaces: listener.quic.moq_publish_namespaces.clone(),
        subscribe_namespaces: listener.quic.moq_subscribe_namespaces.clone(),
        require_mtls_for_publish: listener.quic.moq_require_mtls_for_publish,
        publish_spiffe_ids: listener.quic.moq_publish_spiffe_ids.clone(),
    };

    Ok(LiveListenerTls {
        acceptor: TlsAcceptor::from(Arc::new(rustls_cfg)),
        resolver,
        strict_sni: listener.strict_sni,
        has_client_auth: client_ca_roots.is_some(),
        policy_kind: profile.policy,
        crypto_identity,
        transport_fingerprint,
        quic_server_config,
        quic_token_key,
        quic_require_retry: listener.quic_require_retry,
        moq_alpn: listener.enable_http3 && listener.quic.moq_alpn,
        moq_policy,
        moq_trust_fingerprint,
        moq_drain_tx,
    })
}

#[allow(clippy::too_many_lines)]
fn build_stream_listener_tls(
    config: &Config,
    listener: &StreamListenerConfig,
    in_memory: &InMemoryTlsOverrides,
    acme_challenges: &Arc<AcmeChallengeStore>,
) -> Result<TlsAcceptor, Error> {
    let profile_name = listener.tls_profile.as_deref().ok_or_else(|| {
        Error::ConfigValidation(format!(
            "TLS stream listener '{}' missing tls_profile",
            listener.id
        ))
    })?;
    let profile = config
        .tls_profiles
        .get(profile_name)
        .ok_or_else(|| Error::ConfigValidation(format!("unknown tls_profile '{profile_name}'")))?;

    let mut table = SniCertTable::new(listener.strict_sni);
    let mut loaded_count = 0usize;
    let selected =
        |id: &String| listener.certificates.is_empty() || listener.certificates.contains(id);
    for cert_cfg in config.certificates.iter().filter(|c| selected(&c.id)) {
        match &cert_cfg.source {
            CertificateSource::Files {
                certificate,
                private_key,
                private_key_password_file,
                ocsp_staple_file,
            } => {
                let loaded = load_certificate_from_files_with_options(
                    &cert_cfg.id,
                    certificate,
                    private_key,
                    private_key_password_file.as_deref(),
                    ocsp_staple_file.as_deref(),
                    profile,
                )?;
                profile.check_key_algorithm(loaded.metadata.key_algorithm)?;
                table.insert(&cert_cfg.server_names, &loaded)?;
                loaded_count += 1;
            }
            CertificateSource::Acme { provider } => {
                let prov = config.acme.get(provider).ok_or_else(|| {
                    Error::ConfigValidation(format!(
                        "certificate '{}' references unknown ACME provider '{provider}'",
                        cert_cfg.id
                    ))
                })?;
                let (cert_p, key_p) = acme_cert_paths(&prov.storage_dir, &cert_cfg.id);
                if cert_p.exists() && key_p.exists() {
                    let loaded = load_certificate_from_files_with_options(
                        &cert_cfg.id,
                        &cert_p,
                        &key_p,
                        None,
                        None,
                        profile,
                    )?;
                    profile.check_key_algorithm(loaded.metadata.key_algorithm)?;
                    table.insert(&cert_cfg.server_names, &loaded)?;
                    loaded_count += 1;
                }
            }
        }
    }
    for (id, names, loaded) in &in_memory.certs {
        if selected(id) {
            profile.check_key_algorithm(loaded.metadata.key_algorithm)?;
            table.insert(names, loaded)?;
            loaded_count += 1;
        }
    }
    if loaded_count == 0 {
        return Err(Error::ConfigValidation(format!(
            "TLS stream listener '{}' has no certificates loaded",
            listener.id
        )));
    }

    let file_roots;
    let client_ca_roots = if let Some(cas) = in_memory.listener_client_cas.get(&listener.id) {
        Some(cas.as_slice())
    } else if let Some(ca_path) = &listener.client_auth_trust_bundle {
        file_roots = load_trust_roots_from_pem_file(ca_path)?;
        Some(file_roots.as_slice())
    } else {
        None
    };

    let mut client_crls = std::borrow::Cow::Borrowed(
        in_memory
            .listener_crls
            .get(&listener.id)
            .map(Vec::as_slice)
            .unwrap_or_default(),
    );
    for crl_path in &listener.client_auth_crl_files {
        client_crls
            .to_mut()
            .extend(load_crls_from_pem_file(crl_path)?);
    }

    let resolver = Arc::new(
        GateAegisCertResolver::new(table)
            .with_acme_alpn_registry(acme_challenges.tls_alpn_registry()),
    );
    let rustls_cfg = if let Some(ca_roots) = client_ca_roots {
        build_tcp_server_config_with_client_auth_and_crls(
            profile,
            Arc::clone(&resolver),
            ca_roots,
            &client_crls,
            Vec::new(),
        )?
    } else {
        build_tcp_server_config(profile, Arc::clone(&resolver), Vec::new())?
    };
    Ok(TlsAcceptor::from(Arc::new(rustls_cfg)))
}

fn build_wasm_plugins(
    config: &Config,
    in_memory: &InMemoryTlsOverrides,
) -> Result<Arc<HashMap<String, Arc<WasmPluginRuntime>>>, Error> {
    let mut wasm_plugins = HashMap::with_capacity(config.wasm_plugins.len());
    for (pid, pcfg) in &config.wasm_plugins {
        let in_mem = in_memory.wasm_modules.get(pid).map(Vec::as_slice);
        let runtime = WasmPluginRuntime::load(pid.clone(), pcfg, in_mem)?;
        wasm_plugins.insert(pid.clone(), Arc::new(runtime));
    }
    Ok(Arc::new(wasm_plugins))
}

fn build_stream_data_plane(
    config: &Config,
    in_memory: &InMemoryTlsOverrides,
    acme_challenges: &Arc<AcmeChallengeStore>,
    wasm_plugins: Arc<HashMap<String, Arc<WasmPluginRuntime>>>,
    generation: u64,
    prev: Option<&StreamDataPlane>,
) -> Result<StreamDataPlane, Error> {
    let mut listener_tls = HashMap::new();
    for sl in &config.stream_listeners {
        if sl.tls_profile.is_some() {
            let acceptor = build_stream_listener_tls(config, sl, in_memory, acme_challenges)?;
            listener_tls.insert(sl.id.clone(), acceptor);
        }
    }
    let trusted_proxies = config.parsed_trusted_proxies()?;
    StreamDataPlane::build(
        &config.stream_upstreams,
        &config.stream_listeners,
        &listener_tls,
        trusted_proxies,
        wasm_plugins,
        generation,
        prev,
    )
}

/// Bounded concurrency, in-flight deduplication, and true per-client sliding-window rate budget
/// for CMCD `nor` background cache prefetching (preserved across hot reloads; H2).
pub(crate) struct CmcdPrefetchGuard {
    permits: Arc<Semaphore>,
    inflight: Arc<Mutex<HashSet<String>>>,
    client_budget: Mutex<HashMap<std::net::IpAddr, std::collections::VecDeque<Instant>>>,
}

impl CmcdPrefetchGuard {
    fn new() -> Self {
        Self {
            permits: Arc::new(Semaphore::new(32)),
            inflight: Arc::new(Mutex::new(HashSet::new())),
            client_budget: Mutex::new(HashMap::new()),
        }
    }

    fn try_claim(
        &self,
        client_ip: std::net::IpAddr,
        dedup_key: String,
    ) -> Option<(OwnedSemaphorePermit, InflightPrefetchTicket)> {
        const WINDOW: Duration = Duration::from_secs(10);
        const MAX_PER_CLIENT_PER_WINDOW: usize = 16;
        const MAX_TRACKED_CLIENTS: usize = 4_096;

        // 1. Check in-flight deduplication first (cheap & avoids consuming budget on duplicates).
        {
            let mut set = self.inflight.lock().ok()?;
            if set.contains(&dedup_key) {
                return None;
            }
            // 2. Enforce true per-client sliding-window budget (eliminates window-edge 2x bursts).
            let now = Instant::now();
            let mut budget = self.client_budget.lock().ok()?;
            if budget.len() >= MAX_TRACKED_CLIENTS && !budget.contains_key(&client_ip) {
                budget.retain(|_, q| {
                    while q
                        .front()
                        .is_some_and(|ts| now.duration_since(*ts) >= WINDOW)
                    {
                        q.pop_front();
                    }
                    !q.is_empty()
                });
                if budget.len() >= MAX_TRACKED_CLIENTS {
                    return None;
                }
            }
            let entry = budget.entry(client_ip).or_default();
            while entry
                .front()
                .is_some_and(|ts| now.duration_since(*ts) >= WINDOW)
            {
                entry.pop_front();
            }
            if entry.len() >= MAX_PER_CLIENT_PER_WINDOW {
                return None;
            }
            let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() else {
                return None;
            };
            entry.push_back(now);
            set.insert(dedup_key.clone());
            Some((
                permit,
                InflightPrefetchTicket {
                    inflight: Arc::clone(&self.inflight),
                    key: dedup_key,
                },
            ))
        }
    }
}

struct InflightPrefetchTicket {
    inflight: Arc<Mutex<HashSet<String>>>,
    key: String,
}

impl Drop for InflightPrefetchTicket {
    fn drop(&mut self) {
        if let Ok(mut set) = self.inflight.lock() {
            set.remove(&self.key);
        }
    }
}

/// Immutable data-plane snapshot swapped atomically via [`ArcSwap`] on every hot reload.
///
/// Couples `listener_tls` directly with `route_table`, `upstreams`, `caches`, `static_mounts`,
/// and limiters inside a single atomic snapshot so a request NEVER observes mixed-generation
/// TLS resolvers and routing rules.
#[derive(Clone)]
pub(crate) struct DataPlaneSnapshot {
    config_sha256: Option<String>,
    pub(crate) generation: u64,
    pub(crate) config: Arc<Config>,
    pub(crate) listener_tls: Arc<HashMap<String, Arc<LiveListenerTls>>>,
    pub(crate) trusted_proxies: Arc<Vec<IpNet>>,
    pub(crate) global_access_list: Arc<CompiledAccessList>,
    pub(crate) global_access_logger: Option<Arc<AccessLogger>>,
    pub(crate) route_access_loggers: Arc<HashMap<String, Arc<AccessLogger>>>,
    pub(crate) route_basic_auth: Arc<HashMap<String, Arc<CompiledBasicAuth>>>,
    pub(crate) route_jwt_auth: Arc<HashMap<String, Arc<CompiledJwtAuth>>>,
    pub(crate) traffic_engine: Arc<CompiledTrafficEngine>,
    pub(crate) mirror_semaphores: Arc<HashMap<String, Arc<Semaphore>>>,
    pub(crate) cmcd_prefetch: Arc<CmcdPrefetchGuard>,
    pub(crate) route_table: Arc<RouteTable>,
    pub(crate) upstreams: Arc<HashMap<String, Arc<UpstreamRuntime>>>,
    inference_engines: Arc<HashSet<String>>,
    inference_routing: Option<Arc<InferenceTelemetry>>,
    pub(crate) fastcgi_upstreams: Arc<HashMap<String, Arc<FastCgiRuntime>>>,
    pub(crate) uwsgi_upstreams: Arc<HashMap<String, Arc<UwsgiRuntime>>>,
    pub(crate) scgi_upstreams: Arc<HashMap<String, Arc<ScgiRuntime>>>,
    pub(crate) memcached_upstreams: Arc<HashMap<String, Arc<MemcachedRuntime>>>,
    cache_scopes: Arc<CacheScopes>,
    pub(crate) caches: Arc<HashMap<String, (CacheConfig, Arc<HierarchicalCache>)>>,
    pub(crate) static_mounts: Arc<HashMap<String, Arc<StaticFileMount>>>,
    pub(crate) routing_snapshot: Arc<crate::cache::PublishedRoutingSnapshot>,
    pub(crate) rate_limiters: Arc<HashMap<String, (RateLimitConfig, Arc<RateLimiter>)>>,
    pub(crate) conn_limiters: Arc<HashMap<String, (ConnLimitConfig, Arc<ConnLimiter>)>>,
    pub(crate) wasm_plugins: Arc<HashMap<String, Arc<WasmPluginRuntime>>>,
    receipts: Option<Arc<Receipts>>,
}

impl DataPlaneSnapshot {
    fn handler_upstream(&self, id: &str) -> Result<Arc<UpstreamRuntime>, StatusCode> {
        if self.inference_engines.contains(id) {
            return Err(StatusCode::FORBIDDEN);
        }
        self.upstreams
            .get(id)
            .cloned()
            .ok_or(StatusCode::BAD_GATEWAY)
    }

    /// Registers this snapshot's routing & `try_files` metadata on every cache in the snapshot.
    /// Must be invoked ONLY when publishing the snapshot (startup or atomic reload commit),
    /// never during candidate snapshot preparation.
    pub(crate) fn register_live_try_files_mounts(&self) {
        for (_, cache) in self.caches.values() {
            cache.register_live_routing_snapshot(Arc::downgrade(&self.routing_snapshot));
        }
    }
}

/// Computes a deterministic 32-hex-char SHA-256 fingerprint over all fields of `route` that
/// influence request routing, `try_files` path derivation, or cache key generation (excluding
/// local filesystem `root` paths and upstream endpoints so identical logical routes across nodes
/// with different disk roots match cleanly).
fn compute_route_routing_fingerprint(route: &crate::config::RouteConfig) -> String {
    use sha2::{Digest, Sha256};

    let mut h = Sha256::new();
    let feed_str = |h: &mut Sha256, tag: &[u8], s: &str| {
        h.update(tag);
        h.update((s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    };
    let feed_opt = |h: &mut Sha256, tag: &[u8], val: Option<&str>| {
        h.update(tag);
        if let Some(s) = val {
            h.update([1u8]);
            h.update((s.len() as u64).to_le_bytes());
            h.update(s.as_bytes());
        } else {
            h.update([0u8]);
        }
    };
    let feed_list = |h: &mut Sha256, tag: &[u8], item_tag: &[u8], items: &[String]| {
        h.update(tag);
        h.update((items.len() as u64).to_le_bytes());
        for s in items {
            feed_str(h, item_tag, s);
        }
    };
    feed_str(&mut h, b"listener:", &route.listener);
    feed_str(&mut h, b"host:", &route.host);
    feed_opt(&mut h, b"path_exact:", route.path_exact.as_deref());
    feed_opt(
        &mut h,
        b"path_prefix_priority:",
        route.path_prefix_priority.as_deref(),
    );
    feed_opt(&mut h, b"path_regex:", route.path_regex.as_deref());
    feed_opt(&mut h, b"path_regex_ci:", route.path_regex_ci.as_deref());
    feed_opt(&mut h, b"path_prefix:", route.path_prefix.as_deref());
    feed_opt(&mut h, b"path_suffix:", route.path_suffix.as_deref());
    feed_opt(&mut h, b"strip_prefix:", route.strip_prefix.as_deref());
    h.update(b"alias:");
    h.update([u8::from(route.alias)]);
    feed_list(&mut h, b"try_files:", b"tf:", &route.try_files);
    h.update(b"rewrites:");
    h.update((route.rewrites.len() as u64).to_le_bytes());
    for rw in &route.rewrites {
        feed_str(&mut h, b"p:", &rw.pattern);
        feed_str(&mut h, b"r:", &rw.replacement);
        h.update([match rw.flag {
            crate::acl::RewriteFlag::Break => 1u8,
            crate::acl::RewriteFlag::Last => 2u8,
            crate::acl::RewriteFlag::Redirect => 3u8,
            crate::acl::RewriteFlag::Permanent => 4u8,
        }]);
    }
    match &route.action {
        RouteAction::StaticFiles { index, .. } => {
            feed_str(&mut h, b"act:static:idx:", index);
        }
        RouteAction::Proxy { cache, .. } => feed_opt(&mut h, b"act:proxy:c:", cache.as_deref()),
        RouteAction::FastCgi { cache, .. } => feed_opt(&mut h, b"act:fcgi:c:", cache.as_deref()),
        RouteAction::Uwsgi { cache, .. } => feed_opt(&mut h, b"act:uwsgi:c:", cache.as_deref()),
        RouteAction::Scgi { cache, .. } => feed_opt(&mut h, b"act:scgi:c:", cache.as_deref()),
        RouteAction::RedirectHttps { status } => {
            h.update(b"act:redir_https");
            h.update(status.to_le_bytes());
        }
        RouteAction::Redirect { status, location } => {
            h.update(status.to_le_bytes());
            feed_str(&mut h, b"act:redir:loc:", location);
        }
        RouteAction::FixedResponse { status, .. } => {
            h.update(b"act:fixed");
            h.update(status.to_le_bytes());
        }
        RouteAction::Memcached { .. } => h.update(b"act:mc"),
        RouteAction::Default => h.update(b"act:def"),
    }
    feed_opt(&mut h, b"kt:", route.cache_rules.key_template.as_deref());
    feed_list(
        &mut h,
        b"iqp:",
        b"i:",
        &route.cache_rules.ignore_query_params,
    );
    feed_list(&mut h, b"kqp:", b"k:", &route.cache_rules.keep_query_params);
    let digest = h.finalize();
    let mut hex = String::with_capacity(32);
    for b in &digest[..16] {
        use core::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

type PrevUpstreams<'a> = (
    &'a [UpstreamConfig],
    &'a HashMap<String, Arc<UpstreamRuntime>>,
    Option<&'a InferenceTelemetry>,
);

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn build_data_plane_snapshot(
    config: Config,
    generation: u64,
    cache_scope_id: u64,
    has_proxy_handler: bool,
    in_memory: &InMemoryTlsOverrides,
    listener_tls: Arc<HashMap<String, Arc<LiveListenerTls>>>,
    wasm_plugins: Arc<HashMap<String, Arc<WasmPluginRuntime>>>,
    prev_upstreams: Option<PrevUpstreams<'_>>,
    prev_caches: Option<&HashMap<String, (CacheConfig, Arc<HierarchicalCache>)>>,
    prev_rate_limiters: Option<&HashMap<String, (RateLimitConfig, Arc<RateLimiter>)>>,
    prev_conn_limiters: Option<&HashMap<String, (ConnLimitConfig, Arc<ConnLimiter>)>>,
    prev_cmcd_prefetch: Option<&Arc<CmcdPrefetchGuard>>,
) -> Result<DataPlaneSnapshot, Error> {
    let trusted_proxies = Arc::new(config.parsed_trusted_proxies()?);
    let global_access_list = Arc::new(CompiledAccessList::compile(&config.server.access_rules)?);
    let global_access_logger = match &config.server.access_log {
        Some(cfg) => Some(Arc::new(AccessLogger::from_config(cfg.clone())?)),
        None => None,
    };
    let mut route_access_loggers = HashMap::new();
    let mut route_basic_auth = HashMap::new();
    let mut route_jwt_auth = HashMap::new();
    let mut mirror_semaphores = HashMap::new();
    let redact_paths = config
        .server
        .access_log
        .as_ref()
        .is_some_and(|cfg| cfg.redact_path);
    for (idx, route) in config.routes.iter().enumerate() {
        let route_id = route.id.clone().unwrap_or_else(|| format!("route_{idx}"));
        if let Some(log_cfg) = &route.access_log {
            let mut log_cfg = log_cfg.clone();
            log_cfg.redact_path |= redact_paths;
            route_access_loggers.insert(
                route_id.clone(),
                Arc::new(AccessLogger::from_config(log_cfg)?),
            );
        }
        if let Some(basic_cfg) = &route.auth_basic {
            route_basic_auth.insert(
                route_id.clone(),
                Arc::new(CompiledBasicAuth::compile(basic_cfg)?),
            );
        }
        if let Some(jwt_cfg) = &route.auth_jwt {
            route_jwt_auth.insert(
                route_id.clone(),
                Arc::new(CompiledJwtAuth::compile(jwt_cfg)?),
            );
        }
        if let Some(mir) = &route.mirror {
            mirror_semaphores.insert(route_id, Arc::new(Semaphore::new(mir.max_in_flight.max(1))));
        }
    }
    let traffic_engine = Arc::new(CompiledTrafficEngine::compile(
        &config.geos,
        &config.maps,
        &config.split_clients,
    )?);
    let route_table = Arc::new(RouteTable::compile(&config.routes));
    let upstreams = Arc::new(build_upstream_runtimes(
        &config,
        generation,
        has_proxy_handler,
        &in_memory.upstream_roots,
        &in_memory.upstream_identities,
        &in_memory.custom_lbs,
        prev_upstreams,
    )?);
    let fastcgi_upstreams = Arc::new(build_fastcgi_runtimes(&config)?);
    let uwsgi_upstreams = Arc::new(build_uwsgi_runtimes(&config)?);
    let scgi_upstreams = Arc::new(build_scgi_runtimes(&config)?);
    let memcached_upstreams = Arc::new(build_memcached_runtimes(&config)?);

    // Open and validate static roots and rate limiters BEFORE constructing any new disk cache so
    // a rejected hot reload can never touch or mutate a live generation's L2 disk cache (G4).
    let mut static_mounts = HashMap::new();
    let mut routing_snapshot = crate::cache::PublishedRoutingSnapshot::default();
    let mut table_hasher = <sha2::Sha256 as sha2::Digest>::new();
    sha2::Digest::update(
        &mut table_hasher,
        (config.routes.len() as u64).to_le_bytes(),
    );
    for (idx, route) in config.routes.iter().enumerate() {
        let route_id = route.id.clone().unwrap_or_else(|| format!("route_{idx}"));
        let route_fp = compute_route_routing_fingerprint(route);
        sha2::Digest::update(&mut table_hasher, (route_id.len() as u64).to_le_bytes());
        sha2::Digest::update(&mut table_hasher, route_id.as_bytes());
        sha2::Digest::update(&mut table_hasher, route_fp.as_bytes());
        if let RouteAction::StaticFiles {
            root,
            index,
            precompressed,
            dynamic_compression,
            autoindex,
            mime_types,
            default_type,
        } = &route.action
        {
            let mut merged_mimes = config.server.mime_types.clone();
            merged_mimes.extend(mime_types.iter().map(|(k, v)| (k.clone(), v.clone())));
            let mount = Arc::new(StaticFileMount::open_for_route(
                &StaticMountSpec {
                    root: root.clone(),
                    index: index.clone(),
                    precompressed: *precompressed,
                    dynamic_compression: *dynamic_compression,
                    autoindex: *autoindex,
                    mime_types: merged_mimes,
                    default_type: default_type
                        .clone()
                        .or_else(|| config.server.default_type.clone()),
                },
                route
                    .nginx
                    .as_ref()
                    .is_some_and(|nginx| nginx.static_representations),
            )?);
            if !route.try_files.is_empty() {
                routing_snapshot.try_files_mounts.insert(
                    route_id.clone(),
                    (Arc::clone(&mount), route.try_files.clone()),
                );
            }
            static_mounts.insert(route_id, mount);
        }
    }
    {
        let digest = sha2::Digest::finalize(table_hasher);
        let mut hex = String::with_capacity(32);
        for b in &digest[..16] {
            let _ = core::fmt::Write::write_fmt(&mut hex, format_args!("{b:02x}"));
        }
        routing_snapshot.routing_table_fingerprint = hex;
    }

    let mut rate_limiters = HashMap::with_capacity(config.rate_limits.len());
    for (id, rl_cfg) in &config.rate_limits {
        // Preserve unchanged rate-limiter buckets across hot reloads so reloads never reset
        // active throttling state (H-9).
        if let Some(prev) = prev_rate_limiters
            && let Some((prev_cfg, existing)) = prev.get(id)
            && prev_cfg == rl_cfg
        {
            rate_limiters.insert(id.clone(), (rl_cfg.clone(), Arc::clone(existing)));
            continue;
        }
        rate_limiters.insert(
            id.clone(),
            (rl_cfg.clone(), Arc::new(RateLimiter::new(rl_cfg))),
        );
    }

    let mut conn_limiters = HashMap::with_capacity(config.conn_limits.len());
    for (id, cl_cfg) in &config.conn_limits {
        if let Some(prev) = prev_conn_limiters
            && let Some((prev_cfg, existing)) = prev.get(id)
            && prev_cfg == cl_cfg
        {
            conn_limiters.insert(id.clone(), (cl_cfg.clone(), Arc::clone(existing)));
            continue;
        }
        conn_limiters.insert(
            id.clone(),
            (cl_cfg.clone(), Arc::new(ConnLimiter::new(cl_cfg))),
        );
    }

    let is_hot_reload = prev_caches.is_some();
    let mut caches = HashMap::with_capacity(config.caches.len());
    // H8: Re-verify canonical `disk_dir` uniqueness across active caches even after resolution.
    let mut seen_canonical_dirs: HashMap<PathBuf, String> = HashMap::new();
    for (id, cache_cfg) in &config.caches {
        if let Some(dir) = &cache_cfg.disk_dir {
            let norm = crate::cache::canonical_dir_key(dir);
            if let Some(prev_id) = seen_canonical_dirs.insert(norm, id.clone()) {
                return Err(Error::ConfigValidation(format!(
                    "caches '{prev_id}' and '{id}' resolve to the same disk_dir '{}'",
                    dir.display()
                )));
            }
        }
        if let Some(prev) = prev_caches
            && let Some((prev_cfg, existing)) = prev.get(id)
            && prev_cfg == cache_cfg
        {
            // H10: Also detect in-place content rotation of `l2_key_file` so reloading after
            // rotating the key file on disk never reuses the stale cipher instance!
            let key_unchanged = if cache_cfg.encrypt_l2_at_rest
                && let Some(key_path) = &cache_cfg.l2_key_file
            {
                let disk_tag = HierarchicalCache::l2_key_file_tag(key_path)?;
                existing.l2_key_tag() == Some(disk_tag.as_str())
            } else {
                true
            };
            if key_unchanged {
                caches.insert(id.clone(), (cache_cfg.clone(), Arc::clone(existing)));
                continue;
            }
        }
        let mut cache_obj = HierarchicalCache::new_for_reload_in_scope(
            HierarchicalCacheSpec {
                id: id.clone(),
                memory_max_bytes: cache_cfg.memory_max_bytes,
                disk_dir: cache_cfg.disk_dir.clone(),
                disk_max_bytes: cache_cfg.disk_max_bytes,
                max_object_bytes: cache_cfg.max_object_bytes,
                collapsed_forwarding: cache_cfg.collapsed_forwarding,
                read_while_writer: cache_cfg.read_while_writer,
                l2_write_policy: cache_cfg.l2_write_policy,
                max_vary_variants: cache_cfg.max_vary_variants,
                encrypt_l2_at_rest: cache_cfg.encrypt_l2_at_rest,
                l2_key_file: cache_cfg.l2_key_file.clone(),
                distributed_purge_dir: cache_cfg.distributed_purge_dir.clone(),
            },
            is_hot_reload,
            cache_scope_id,
        )?;
        if let Some((ext, coord)) = in_memory.custom_caches.get(id) {
            cache_obj =
                cache_obj.with_external_storage_coordinated(Arc::clone(ext), Arc::clone(coord));
        }
        let cache = Arc::new(cache_obj);
        if prev_caches.is_none() {
            cache.register_as_active_external();
        }
        caches.insert(id.clone(), (cache_cfg.clone(), cache));
    }

    // On cold build (`!is_hot_reload`), `create_dir_all` has now materialized every `disk_dir` on
    // disk — re-verify physical canonical uniqueness across all caches before returning.
    if !is_hot_reload {
        let mut verified_dirs: HashMap<PathBuf, String> = HashMap::new();
        for (id, (cache_cfg, _)) in &caches {
            if let Some(dir) = &cache_cfg.disk_dir {
                let norm = crate::cache::canonical_dir_key(dir);
                if let Some(prev_id) = verified_dirs.insert(norm, id.clone()) {
                    return Err(Error::ConfigValidation(format!(
                        "caches '{prev_id}' and '{id}' physically resolve to the same disk_dir '{}'",
                        dir.display()
                    )));
                }
            }
        }
    }
    let routing_snapshot = Arc::new(routing_snapshot);
    let cache_scopes = Arc::new(CacheScopes::compile(&config));
    let inference_engines =
        config
            .server
            .inference
            .as_ref()
            .map_or_else(HashSet::new, |inference| {
                config
                    .routes
                    .iter()
                    .filter_map(|route| {
                        let id = route.id.as_ref()?;
                        if let RouteAction::Proxy { upstream, .. } = &route.action
                            && inference.routes.contains_key(id)
                        {
                            return Some(upstream.clone());
                        }
                        None
                    })
                    .collect()
            });
    let inference_routing = InferenceTelemetry::new(&config, &upstreams);
    Ok(DataPlaneSnapshot {
        config_sha256: None,
        cache_scopes,
        generation,
        receipts: config.server.receipts.as_ref().map(Receipts::new),
        config: Arc::new(config),
        listener_tls,
        trusted_proxies,
        global_access_list,
        global_access_logger,
        route_access_loggers: Arc::new(route_access_loggers),
        route_basic_auth: Arc::new(route_basic_auth),
        route_jwt_auth: Arc::new(route_jwt_auth),
        traffic_engine,
        mirror_semaphores: Arc::new(mirror_semaphores),
        cmcd_prefetch: prev_cmcd_prefetch
            .map_or_else(|| Arc::new(CmcdPrefetchGuard::new()), Arc::clone),
        route_table,
        upstreams,
        inference_engines: Arc::new(inference_engines),
        inference_routing,
        fastcgi_upstreams,
        uwsgi_upstreams,
        scgi_upstreams,
        memcached_upstreams,
        caches: Arc::new(caches),
        static_mounts: Arc::new(static_mounts),
        routing_snapshot,
        rate_limiters: Arc::new(rate_limiters),
        conn_limiters: Arc::new(conn_limiters),
        wasm_plugins,
    })
}

// Only invariant prefixes live in the snapshot. A rewrite can change the
// forwarded path and a map can select a different upstream on every request.
#[derive(Default)]
struct CacheScopes {
    proxy: HashMap<String, String>,
    fastcgi: HashMap<String, String>,
    uwsgi: HashMap<String, String>,
    scgi: HashMap<String, String>,
}

impl CacheScopes {
    #[allow(clippy::too_many_lines)]
    fn compile(config: &Config) -> Self {
        let mut scopes = Self::default();
        if config.caches.is_empty() {
            return scopes;
        }
        let mut has_cached_proxy = false;
        let mut endpoints = HashMap::new();
        let mut uwsgi_endpoints = HashMap::new();
        let mut scgi_endpoints = HashMap::new();
        for (idx, route) in config.routes.iter().enumerate() {
            match &route.action {
                RouteAction::Proxy { cache: Some(_), .. } => {
                    has_cached_proxy = true;
                }
                RouteAction::FastCgi {
                    upstream,
                    cache: Some(_),
                    root,
                    index,
                    split_path_info,
                    verify_local_root,
                } => {
                    if endpoints.is_empty() {
                        endpoints.extend(
                            config
                                .fastcgi_upstreams
                                .iter()
                                .map(|u| (u.id.as_str(), u.endpoint.as_str())),
                        );
                    }
                    let params = FastCgiRouteParams {
                        root: root.clone(),
                        index: index.clone(),
                        split_path_info: *split_path_info,
                        verify_local_root: *verify_local_root,
                    };
                    let fp = compute_fastcgi_cache_fingerprint(
                        endpoints.get(upstream.as_str()).copied(),
                        upstream,
                        &params,
                    );
                    let key = route.id.clone().unwrap_or_else(|| format!("route_{idx}"));
                    scopes
                        .fastcgi
                        .insert(key, format!("fastcgi:{upstream}:{fp}:"));
                }
                RouteAction::Uwsgi {
                    upstream,
                    modifier1,
                    modifier2,
                    params,
                    cache: Some(_),
                } => {
                    if uwsgi_endpoints.is_empty() {
                        uwsgi_endpoints.extend(
                            config
                                .uwsgi_upstreams
                                .iter()
                                .map(|u| (u.id.as_str(), u.endpoint.as_str())),
                        );
                    }
                    let fp = compute_uwsgi_cache_fingerprint(
                        uwsgi_endpoints.get(upstream.as_str()).copied(),
                        upstream,
                        *modifier1,
                        *modifier2,
                        params,
                    );
                    let key = route.id.clone().unwrap_or_else(|| format!("route_{idx}"));
                    scopes.uwsgi.insert(key, format!("uwsgi:{upstream}:{fp}:"));
                }
                RouteAction::Scgi {
                    upstream,
                    params,
                    cache: Some(_),
                } => {
                    if scgi_endpoints.is_empty() {
                        scgi_endpoints.extend(
                            config
                                .scgi_upstreams
                                .iter()
                                .map(|u| (u.id.as_str(), u.endpoint.as_str())),
                        );
                    }
                    let fp = compute_scgi_cache_fingerprint(
                        scgi_endpoints.get(upstream.as_str()).copied(),
                        upstream,
                        params,
                    );
                    let key = route.id.clone().unwrap_or_else(|| format!("route_{idx}"));
                    scopes.scgi.insert(key, format!("scgi:{upstream}:{fp}:"));
                }
                _ => {}
            }
        }
        // Compute origin fingerprints for EVERY declared upstream whenever any proxy route enables
        // caching so `ProxyHandler::upstream_peer` dynamic routing can never fall back to an
        // un-fingerprinted upstream ID and serve stale cached entries after endpoint changes.
        if has_cached_proxy {
            for up in &config.upstreams {
                scopes.proxy.insert(
                    up.id.clone(),
                    format!("{}:{}:", up.id, compute_upstream_cache_fingerprint(up)),
                );
            }
        }
        scopes
    }
}

// Shared by proxy and FastCGI, with and without a handler. Expand the custom
// key before delegation, but choose the public URI after the handler runs.
fn with_post_delegate_vars<R>(
    base: &RequestVars<'_>,
    meta: &RequestMeta,
    req: &Request<RequestBody>,
    f: impl FnOnce(&RequestVars<'_>) -> R,
) -> R {
    let uri_path = req.uri().path();
    let uri_args = req.uri().query().unwrap_or("");
    let uri_changed = uri_path != meta.normalized_path || uri_args != base.args;
    let rebuilt_uri = if uri_changed {
        if uri_args.is_empty() {
            uri_path.to_owned()
        } else {
            format!("{uri_path}?{uri_args}")
        }
    } else {
        String::new()
    };
    let post_http_host = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().authority().map(http::uri::Authority::as_str))
        .unwrap_or("");
    let mut post_xff = String::new();
    for val in req.headers().get_all("x-forwarded-for") {
        if let Ok(s) = val.to_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                if !post_xff.is_empty() {
                    post_xff.push_str(", ");
                }
                post_xff.push_str(trimmed);
            }
        }
    }
    let post_vars = RequestVars {
        http_host: post_http_host,
        uri: uri_path,
        args: uri_args,
        request_uri: if uri_changed {
            &rebuilt_uri
        } else {
            base.request_uri
        },
        x_forwarded_for: (!post_xff.is_empty()).then_some(post_xff.as_str()),
        req_headers: Some(req.headers()),
        ..*base
    };
    f(&post_vars)
}

fn normalize_gateway_scope_authority(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        let mut out = String::with_capacity(trimmed.len());
        out.push('[');
        out.push_str(&host.to_ascii_lowercase());
        out.push(']');
        out.push_str(after);
        return out;
    }
    trimmed.to_ascii_lowercase()
}

struct RequestCache<'a> {
    cache: &'a Arc<HierarchicalCache>,
    rules: &'a RouteCacheRules,
    listener_id: &'a str,
    scheme: &'a str,
    prefix: &'a str,
    extra_scope: Option<String>,
    authority: String,
    custom_key: Option<String>,
    origin_shield: Option<Arc<UpstreamRuntime>>,
}

impl<'a> RequestCache<'a> {
    fn new(
        cache: &'a Arc<HierarchicalCache>,
        rules: &'a RouteCacheRules,
        listener_id: &'a str,
        prefix: &'a str,
        vars: &RequestVars<'a>,
        port: u16,
        origin_shield: Option<Arc<UpstreamRuntime>>,
    ) -> Self {
        Self {
            cache,
            rules,
            listener_id,
            prefix,
            extra_scope: None,
            scheme: vars.scheme,
            authority: format_cache_authority(vars.scheme, vars.host, vars.http_host, port),
            custom_key: rules
                .key_template
                .as_deref()
                .map(|tmpl| expand_request_vars(tmpl, vars)),
            origin_shield,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn new_for_post_delegate(
        cache: &'a Arc<HierarchicalCache>,
        rules: &'a RouteCacheRules,
        listener_id: &'a str,
        prefix: &'a str,
        public_vars: &RequestVars<'a>,
        post_vars: &RequestVars<'_>,
        port: u16,
        origin_shield: Option<Arc<UpstreamRuntime>>,
    ) -> Self {
        let norm_target = normalize_gateway_scope_authority(post_vars.http_host);
        Self {
            cache,
            rules,
            listener_id,
            prefix,
            extra_scope: Some(format!("host={norm_target}:")),
            scheme: public_vars.scheme,
            authority: format_cache_authority(
                public_vars.scheme,
                public_vars.host,
                public_vars.http_host,
                port,
            ),
            custom_key: rules
                .key_template
                .as_deref()
                .map(|tmpl| expand_request_vars(tmpl, post_vars)),
            origin_shield,
        }
    }

    async fn serve<F, Fut>(
        self,
        meta: &RequestMeta,
        mut req: Request<RequestBody>,
        shutdown: watch::Receiver<bool>,
        fetch: F,
    ) -> Response<GateBody>
    where
        F: Fn(Request<RequestBody>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Response<GateBody>> + Send + 'static,
    {
        if self.origin_shield.is_some() {
            req.extensions_mut().insert(crate::cache::ShieldRoute);
        }
        let changed_path =
            (req.uri().path() != meta.normalized_path).then(|| req.uri().path().to_owned());
        let path = changed_path.as_deref().unwrap_or(&meta.normalized_path);
        let extra = self.extra_scope.as_deref().unwrap_or("");
        let mut scope = String::with_capacity(
            self.listener_id.len()
                + 1
                + self.prefix.len()
                + extra.len()
                + meta.forwarded_path.len(),
        );
        scope.push_str(self.listener_id);
        scope.push(':');
        scope.push_str(self.prefix);
        scope.push_str(extra);
        scope.push_str(&meta.forwarded_path);
        Box::pin(self.cache.handle_cached_request_with_rules(
            &scope,
            self.scheme,
            &self.authority,
            path,
            self.custom_key,
            self.rules,
            req,
            shutdown,
            move |req| {
                let response = fetch(req);
                async move {
                    let mut response = response.await;
                    response.headers_mut().remove(receipts::HEADER);
                    response
                }
            },
        ))
        .await
    }
}

fn compute_upstream_cache_fingerprint(up: &UpstreamConfig) -> String {
    use sha2::{Digest, Sha256};

    let mut h = Sha256::new();
    h.update(b"gateaegis-upstream-cache-scope-v1:");
    h.update(up.id.as_bytes());
    h.update(format!("{:?}", up.scheme).as_bytes());
    if let Some(sni) = &up.sni_server_name {
        h.update(sni.as_bytes());
    }
    for ep in &up.endpoints {
        h.update(b"|");
        h.update(ep.addr.as_bytes());
    }
    let digest = h.finalize();
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        use core::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn compute_fastcgi_cache_fingerprint(
    endpoint: Option<&str>,
    upstream_id: &str,
    params: &FastCgiRouteParams,
) -> String {
    use sha2::{Digest, Sha256};

    let mut h = Sha256::new();
    h.update(b"gateaegis-fastcgi-cache-scope-v2:");
    h.update(upstream_id.as_bytes());
    if let Some(endpoint) = endpoint {
        h.update(b"|ep=");
        h.update(endpoint.as_bytes());
    }
    h.update(b"|root=");
    h.update(params.root.to_string_lossy().as_bytes());
    if let Some(idx) = &params.index {
        h.update(b"|idx=");
        h.update(idx.as_bytes());
    }
    h.update(b"|spi=");
    h.update([u8::from(params.split_path_info)]);
    h.update(b"|vlr=");
    h.update([u8::from(params.verify_local_root)]);
    let digest = h.finalize();
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        use core::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn compute_uwsgi_cache_fingerprint(
    endpoint: Option<&str>,
    upstream_id: &str,
    modifier1: u8,
    modifier2: u8,
    params: &std::collections::BTreeMap<String, String>,
) -> String {
    use sha2::{Digest, Sha256};

    let mut h = Sha256::new();
    h.update(b"gateaegis-uwsgi-cache-scope-v1:");
    h.update(upstream_id.as_bytes());
    if let Some(ep) = endpoint {
        h.update(b"|ep=");
        h.update(ep.as_bytes());
    }
    h.update(b"|mod=");
    h.update([modifier1, modifier2]);
    for (k, v) in params {
        h.update(b"|p=");
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
    }
    let digest = h.finalize();
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        use core::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn compute_scgi_cache_fingerprint(
    endpoint: Option<&str>,
    upstream_id: &str,
    params: &std::collections::BTreeMap<String, String>,
) -> String {
    use sha2::{Digest, Sha256};

    let mut h = Sha256::new();
    h.update(b"gateaegis-scgi-cache-scope-v1:");
    h.update(upstream_id.as_bytes());
    if let Some(ep) = endpoint {
        h.update(b"|ep=");
        h.update(ep.as_bytes());
    }
    for (k, v) in params {
        h.update(b"|p=");
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
    }
    let digest = h.finalize();
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        use core::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn quic_route_header_timeouts(config: &Config, has_proxy_handler: bool) -> HashMap<&str, u64> {
    let mut timeouts: HashMap<_, _> = config
        .upstreams
        .iter()
        .filter(|up| up.http_version.uses_quic())
        .map(|up| (up.id.as_str(), 0_u64))
        .collect();
    if timeouts.is_empty() {
        return timeouts;
    }

    let mut dynamic_timeout = 0;
    for route in &config.routes {
        let (Some(ms), RouteAction::Proxy { upstream, cache }) =
            (route.response_header_timeout_ms, &route.action)
        else {
            continue;
        };
        // Programmable peer selection can choose any configured upstream.
        if has_proxy_handler {
            dynamic_timeout = dynamic_timeout.max(ms);
            continue;
        }
        let mut record = |id: &str| {
            if let Some(value) = timeouts.get_mut(id) {
                *value = (*value).max(ms);
            }
        };
        record(upstream);
        if let Some(shield) = cache
            .as_ref()
            .and_then(|id| config.caches.get(id))
            .and_then(|cfg| cfg.origin_shield_upstream.as_deref())
        {
            record(shield);
        }

        let Some(var) = route.upstream_var.as_deref().map(str::trim) else {
            continue;
        };
        let var = var.strip_prefix('$').unwrap_or(var);
        // Use the same precedence as traffic variable evaluation. Map outputs
        // can contain request variables and then may choose any upstream.
        if let Some(split) = config.split_clients.get(var) {
            for bucket in &split.buckets {
                record(&bucket.value);
            }
        } else if let Some(map) = config.maps.get(var) {
            for value in std::iter::once(&map.default).chain(map.entries.iter().map(|e| &e.value)) {
                if value.contains('$') {
                    dynamic_timeout = dynamic_timeout.max(ms);
                    break;
                }
                record(value);
            }
        } else if let Some(geo) = config.geos.get(var) {
            record(&geo.default);
            for entry in &geo.entries {
                record(&entry.value);
            }
        } else if route.media.cmcd_enabled
            && matches!(
                var,
                "cmcd_br"
                    | "cmcd_bl"
                    | "cmcd_bs"
                    | "cmcd_su"
                    | "cmcd_mtp"
                    | "cmcd_nor"
                    | "cmcd_ot"
                    | "cmcd_sid"
            )
        {
            dynamic_timeout = dynamic_timeout.max(ms);
        } else if route.media.rfc9218_priority {
            let choices = match var {
                "priority_u" => &["0", "1", "2", "3", "4", "5", "6", "7"][..],
                "priority_i" => &["0", "1"][..],
                _ => &[],
            };
            for choice in choices {
                record(choice);
            }
        }
    }
    for value in timeouts.values_mut() {
        *value = (*value).max(dynamic_timeout);
    }
    timeouts
}

#[cfg(test)]
mod quic_route_timeout_tests {
    use super::{Config, UpstreamConfig, UpstreamHttpVersion, quic_route_header_timeouts};

    #[test]
    #[allow(clippy::unwrap_used)]
    fn quic_route_timeouts_cover_only_possible_upstreams() {
        let mut config: Config = toml::from_str(
            r#"
            [maps.destination]
            source = "$http_x_release"
            default = "fallback"
            entries = [{pattern = "canary", value = "picked"}]

            [caches.media]
            origin_shield_upstream = "shield"

            [[routes]]
            listener = "edge"
            host = "site.test"
            path_prefix = "/fixed"
            response_header_timeout_ms = 1200
            [routes.action]
            type = "proxy"
            upstream = "fixed"

            [[routes]]
            listener = "edge"
            host = "site.test"
            path_prefix = "/media"
            upstream_var = " $destination "
            response_header_timeout_ms = 2400
            [routes.action]
            type = "proxy"
            upstream = "fallback"
            cache = "media"

            [[routes]]
            listener = "edge"
            host = "site.test"
            path_prefix = "/h2"
            response_header_timeout_ms = 5000
            [routes.action]
            type = "proxy"
            upstream = "h2"
            "#,
        )
        .unwrap();
        config.upstreams = ["fixed", "fallback", "picked", "shield", "unused", "h2"]
            .into_iter()
            .map(|id| UpstreamConfig {
                id: id.to_owned(),
                http_version: if id == "h2" {
                    UpstreamHttpVersion::H2
                } else {
                    UpstreamHttpVersion::H3
                },
                ..UpstreamConfig::default()
            })
            .collect();
        let timeouts = quic_route_header_timeouts(&config, false);
        assert_eq!(timeouts["fixed"], 1200);
        for id in ["fallback", "picked", "shield"] {
            assert_eq!(timeouts[id], 2400);
        }
        assert_eq!(timeouts["unused"], 0);
        assert!(!timeouts.contains_key("h2"));

        // Hook-selected upstreams and request-dependent map outputs cannot
        // be limited to the literal targets in the route.
        assert_eq!(quic_route_header_timeouts(&config, true)["unused"], 5000);
        config.maps.get_mut("destination").unwrap().default = "$http_x_backend".into();
        assert_eq!(quic_route_header_timeouts(&config, false)["unused"], 2400);
    }
}

#[allow(clippy::too_many_lines)]
fn build_upstream_runtimes(
    config: &Config,
    generation: u64,
    has_proxy_handler: bool,
    in_mem_roots: &HashMap<String, Vec<CertificateDer<'static>>>,
    in_mem_identities: &HashMap<String, (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    custom_lbs: &HashMap<String, Arc<dyn LoadBalancer>>,
    prev_upstreams: Option<PrevUpstreams<'_>>,
) -> Result<HashMap<String, Arc<UpstreamRuntime>>, Error> {
    let mut map = HashMap::with_capacity(config.upstreams.len());
    let route_header_timeouts = quic_route_header_timeouts(config, has_proxy_handler);
    let inference_routing: HashSet<_> = InferenceTelemetry::profiles(config)
        .map(|(upstream, _)| upstream)
        .collect();
    // Ordered reloads need no secondary index. Build it at most once
    // if a cluster moved, so reversing the list cannot cause N² scans.
    let mut old_by_id = None;
    for (position, up) in config.upstreams.iter().enumerate() {
        let allowed_cidrs: Vec<IpNet> = up
            .allowed_cidrs
            .iter()
            .map(|c| IpNet::parse(c).map_err(Error::ConfigValidation))
            .collect::<Result<Vec<_>, _>>()?;
        let ssrf = SsrfPolicy {
            allow_private_ips: up.allow_private_ips,
            allowed_cidrs,
        };

        let tls_runtime = match up.scheme {
            UpstreamScheme::Http => None,
            UpstreamScheme::Https => {
                let profile_name = up.tls_profile.as_deref().ok_or_else(|| {
                    Error::ConfigValidation(format!(
                        "HTTPS upstream '{}' missing tls_profile",
                        up.id
                    ))
                })?;
                let profile = config.tls_profiles.get(profile_name).ok_or_else(|| {
                    Error::ConfigValidation(format!("unknown tls_profile '{profile_name}'"))
                })?;
                let sni_str = up.sni_server_name.as_deref().ok_or_else(|| {
                    Error::ConfigValidation(format!(
                        "HTTPS upstream '{}' missing sni_server_name",
                        up.id
                    ))
                })?;
                let sni = parse_sni_server_name(sni_str)?;

                let file_roots;
                let roots = if let Some(r) = in_mem_roots.get(&up.id) {
                    r.as_slice()
                } else if let Some(bundle) = &up.trust_bundle {
                    file_roots = load_trust_roots_from_pem_file(bundle)?;
                    file_roots.as_slice()
                } else {
                    return Err(Error::ConfigValidation(format!(
                        "HTTPS upstream '{}' must provide trust_bundle or in-memory trust roots",
                        up.id
                    )));
                };

                let client_id: Option<ClientIdentity> =
                    if let Some((chain, key)) = in_mem_identities.get(&up.id) {
                        Some(load_client_identity_from_der(
                            chain.clone(),
                            key.clone_key(),
                            profile,
                        )?)
                    } else if let (Some(cert_p), Some(key_p)) =
                        (&up.client_certificate, &up.client_private_key)
                    {
                        Some(load_client_identity_from_files(cert_p, key_p, profile)?)
                    } else {
                        None
                    };

                let alpn = match up.http_version {
                    UpstreamHttpVersion::H1 => vec![b"http/1.1".to_vec()],
                    UpstreamHttpVersion::H2
                    | UpstreamHttpVersion::H3
                    | UpstreamHttpVersion::PreferH3 => vec![b"h2".to_vec()],
                    UpstreamHttpVersion::Auto => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                };
                let has_client_cert = client_id.is_some();
                let (client_cfg, fingerprint) =
                    build_tcp_client_config(profile, roots, client_id.as_ref(), alpn)?;
                let client_config = Arc::new(client_cfg);
                let h1_client_config =
                    if up.http_version == UpstreamHttpVersion::H1 || up.http_version.uses_quic() {
                        Arc::clone(&client_config)
                    } else {
                        let (h1, _) = build_tcp_client_config(
                            profile,
                            roots,
                            client_id.as_ref(),
                            vec![b"http/1.1".to_vec()],
                        )?;
                        Arc::new(h1)
                    };
                let quic_client_config = if up.http_version.uses_quic() {
                    let (mut quic, _) = gateaegis_tls::build_quic_client_config(
                        profile,
                        roots,
                        client_id.as_ref(),
                        vec![b"h3".to_vec()],
                    )?;
                    // Advertise an idle timeout at least as long as each application
                    // budget. The peer can negotiate a shorter transport timeout.
                    let idle_ms = up
                        .stream_idle_timeout_ms
                        .max(up.response_header_timeout_ms)
                        .max(up.connect_timeout_ms)
                        .max(up.retry.total_timeout_ms)
                        .max(
                            route_header_timeouts
                                .get(up.id.as_str())
                                .copied()
                                .unwrap_or(0),
                        );
                    let mut transport = quinn::TransportConfig::default();
                    let idle = quinn::VarInt::from_u64(idle_ms).unwrap_or(quinn::VarInt::MAX);
                    transport.max_idle_timeout(Some(idle.into()));
                    quic.transport_config(Arc::new(transport));
                    Some(quic)
                } else {
                    None
                };
                Some(UpstreamTlsRuntime {
                    quic_client_config,
                    client_config,
                    h1_client_config,
                    sni,
                    authority_str: normalize_sni_for_http_authority(sni_str),
                    fingerprint,
                    has_client_cert,
                })
            }
        };

        // Reload continuity (H7): when an upstream's static endpoint/SRV config is unchanged,
        // carry forward any live dynamic mutations or already-resolved SRV endpoints so hot
        // reloads never wipe runtime pool state or expose a 0-endpoint `503` window.
        let prev_entry = prev_upstreams.and_then(|(prev_cfgs, prev_map, _)| {
            let prev_rt = prev_map.get(&up.id)?;
            let prev_cfg = if let Some(prev) = prev_cfgs.get(position).filter(|p| p.id == up.id) {
                prev
            } else {
                let index = old_by_id.get_or_insert_with(|| {
                    prev_cfgs
                        .iter()
                        .map(|cfg| (cfg.id.as_str(), cfg))
                        .collect::<HashMap<_, _>>()
                });
                *index.get(up.id.as_str())?
            };
            Some((prev_cfg, prev_rt))
        });

        let configured_routing = inference_routing.contains(up.id.as_str());
        let prior_routing = prev_upstreams
            .and_then(|(_, _, telemetry)| telemetry)
            .and_then(|telemetry| telemetry.pool(&up.id));
        let specs: Vec<EndpointSpec> = if let Some((prev_cfg, prev_rt)) = prev_entry
            && prev_cfg.endpoints == up.endpoints
            && prev_cfg.srv_service == up.srv_service
            && prev_cfg.dns_server == up.dns_server
            && (!configured_routing || prior_routing.is_some())
        {
            let live = prev_rt.list_endpoint_statuses();
            if live.is_empty() && !configured_routing {
                declared_endpoint_specs(up)
            } else {
                live.into_iter()
                    .filter(|e| {
                        !configured_routing
                            || prior_routing.is_some_and(|pool| {
                                pool.contains_worker_identity(&e.address, prev_rt)
                            })
                    })
                    .map(|e| EndpointSpec {
                        address: e.address,
                        weight: e.weight,
                        backup: e.backup,
                        down: e.down,
                        slow_start_ms: 0,
                    })
                    .collect()
            }
        } else {
            declared_endpoint_specs(up)
        };
        let pool = Arc::new(UpstreamPool::new(
            up.lb_policy,
            up.consistent_hash_key.clone(),
            specs,
            PassiveHealthPolicy {
                unhealthy_threshold: up.passive_unhealthy_threshold,
                eject_duration: Duration::from_millis(up.passive_eject_ms),
                max_ejection_percent: up.max_ejection_percent,
                fail_closed: up.ejection_fail_closed,
                outlier_detection: up.outlier_detection,
            },
        ));
        let sticky_cookie = match &up.sticky_cookie {
            Some(sc) => {
                let preserved_key = prev_entry.and_then(|(prev_cfg, prev_rt)| {
                    if prev_cfg.sticky_cookie.as_ref() == Some(sc) {
                        prev_rt
                            .sticky_cookie
                            .as_ref()
                            .map(CompiledStickyCookie::key_bytes)
                    } else {
                        None
                    }
                });
                Some(CompiledStickyCookie::compile_with_ephemeral_key(
                    sc,
                    preserved_key,
                )?)
            }
            None => None,
        };
        let srv_discovery = up
            .srv_service
            .as_ref()
            .zip(up.dns_server)
            .map(|(svc, dns)| (svc.clone(), dns, Duration::from_secs(up.srv_refresh_secs)));

        let circuit_breaker = up
            .circuit_breaker
            .as_ref()
            .map(|cb| Arc::new(CircuitBreaker::new(cb.clone())));
        let runtime = Arc::new(UpstreamRuntime::new(UpstreamRuntimeSpec {
            id: up.id.clone(),
            scheme: up.scheme,
            http_version: up.http_version,
            http2: up.http2.clone(),
            tls: tls_runtime,
            ssrf,
            pool,
            connect_timeout: Duration::from_millis(up.connect_timeout_ms),
            response_header_timeout: Duration::from_millis(up.response_header_timeout_ms),
            stream_idle_timeout: Duration::from_millis(up.stream_idle_timeout_ms),
            max_connections_per_endpoint: up.max_connections_per_endpoint,
            max_pending_requests: up.max_pending_requests,
            dns_ttl: Duration::from_millis(up.dns_ttl_ms),
            retry: up.retry.clone(),
            adaptive: up.adaptive.clone(),
            health_check: up.health_check.clone(),
            sticky_cookie,
            srv_discovery,
            proxy_protocol: up.proxy_protocol,
            allowed_spiffe_trust_domains: up.allowed_spiffe_trust_domains.clone(),
            allowed_spiffe_ids: up.allowed_spiffe_ids.clone(),
            circuit_breaker,
            custom_lb: custom_lbs.get(&up.id).cloned(),
            config_generation: generation,
        }));
        map.insert(up.id.clone(), runtime);
    }
    Ok(map)
}

fn declared_endpoint_specs(upstream: &UpstreamConfig) -> Vec<EndpointSpec> {
    upstream
        .endpoints
        .iter()
        .map(|endpoint| EndpointSpec {
            address: endpoint.addr.clone(),
            weight: endpoint.weight,
            backup: endpoint.backup,
            down: endpoint.down,
            slow_start_ms: endpoint.slow_start_ms,
        })
        .collect()
}

fn build_fastcgi_runtimes(config: &Config) -> Result<HashMap<String, Arc<FastCgiRuntime>>, Error> {
    let mut map = HashMap::with_capacity(config.fastcgi_upstreams.len());
    for fcgi in &config.fastcgi_upstreams {
        let allowed_cidrs: Vec<IpNet> = fcgi
            .allowed_cidrs
            .iter()
            .map(|c| IpNet::parse(c).map_err(Error::ConfigValidation))
            .collect::<Result<Vec<_>, _>>()?;
        let runtime = Arc::new(FastCgiRuntime::new(FastCgiRuntimeSpec {
            id: fcgi.id.clone(),
            endpoint: FastCgiEndpoint::parse(&fcgi.endpoint)?,
            ssrf: SsrfPolicy {
                allow_private_ips: fcgi.allow_private_ips,
                allowed_cidrs,
            },
            connect_timeout: Duration::from_millis(fcgi.connect_timeout_ms),
            response_timeout: Duration::from_millis(fcgi.response_timeout_ms),
            max_connections: fcgi.max_connections,
            keep_conn: fcgi.keep_conn,
            max_response_header_bytes: fcgi.max_response_header_bytes,
            max_response_body_bytes: fcgi.max_response_body_bytes,
        }));
        map.insert(fcgi.id.clone(), runtime);
    }
    Ok(map)
}

fn build_uwsgi_runtimes(config: &Config) -> Result<HashMap<String, Arc<UwsgiRuntime>>, Error> {
    let mut map = HashMap::with_capacity(config.uwsgi_upstreams.len());
    for cfg in &config.uwsgi_upstreams {
        map.insert(cfg.id.clone(), Arc::new(UwsgiRuntime::from_config(cfg)?));
    }
    Ok(map)
}

fn build_scgi_runtimes(config: &Config) -> Result<HashMap<String, Arc<ScgiRuntime>>, Error> {
    let mut map = HashMap::with_capacity(config.scgi_upstreams.len());
    for cfg in &config.scgi_upstreams {
        map.insert(cfg.id.clone(), Arc::new(ScgiRuntime::from_config(cfg)?));
    }
    Ok(map)
}

fn build_memcached_runtimes(
    config: &Config,
) -> Result<HashMap<String, Arc<MemcachedRuntime>>, Error> {
    let mut map = HashMap::with_capacity(config.memcached_upstreams.len());
    for cfg in &config.memcached_upstreams {
        map.insert(
            cfg.id.clone(),
            Arc::new(MemcachedRuntime::from_config(cfg)?),
        );
    }
    Ok(map)
}

/// Summary returned by an atomic hot reload indicating which listeners preserved their
/// `ServerConfig`/`Ticketer` and which rotated them.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct ReloadOutcome {
    /// New active configuration generation number.
    pub generation: u64,
    /// HTTPS listener IDs whose cryptographic identity was unchanged (`Ticketer` preserved).
    pub tls_preserved: Vec<String>,
    /// HTTPS listener IDs whose `ServerConfig` & `Ticketer` were rebuilt atomically.
    pub tls_rebuilt: Vec<String>,
}

/// Structured hot-reload error determined atomically inside `reload_lock`, allowing callers such
/// as SIGHUP and Admin `/reload` to unambiguously distinguish pre-publication rejections
/// (`published == false`, `active_generation == prev_gen`) from errors after publication
/// (`published == true`, `active_generation == next_gen`) even when concurrent reloads occur (A4).
#[derive(Debug)]
pub struct ReloadFailure {
    /// `true` iff this reload actually published a new snapshot.
    pub published: bool,
    /// The active generation observed inside `reload_lock` at the moment this reload settled.
    pub active_generation: u64,
    /// Underlying validation or I/O error aggregating all failures encountered.
    pub error: Error,
}

struct LocalReloadAudit {
    journal: Arc<crate::audit_log::AuditLog>,
    event: crate::audit_log::AuditEvent,
}

/// Shared control-plane coordinator backing both [`ServerHandle::reload_config`] and the isolated
/// Admin HTTP API (`/reload`, `/cache/purge`, `/healthz`).
pub struct ReloadController {
    snapshot: Arc<ArcSwap<DataPlaneSnapshot>>,
    aegis_policy: Option<Arc<crate::aegis_guard::AegisPolicy>>,
    signed_policy_lease: Option<crate::signed_policy::StateLease>,
    policy_instance: Option<String>,
    config_instance: Option<String>,
    policy_activation: Option<watch::Receiver<bool>>,
    stream_plane: Arc<ArcSwap<StreamDataPlane>>,
    stream_reload_tx: watch::Sender<u64>,
    cache_scope_id: u64,
    has_proxy_handler: bool,
    quic_endpoints: HashMap<String, quinn::Endpoint>,
    listener_topology: HashMap<String, (SocketAddr, ListenerProtocol, bool)>,
    stream_topology: HashMap<String, (SocketAddr, StreamProtocol)>,
    in_memory: Arc<InMemoryTlsOverrides>,
    acme_challenges: Arc<AcmeChallengeStore>,
    metrics: Arc<ServerMetrics>,
    telemetry: Arc<ArcSwap<Option<Arc<TelemetryRuntime>>>>,
    telemetry_shutdown_tx: Arc<Mutex<watch::Sender<bool>>>,
    server_shutdown_rx: watch::Receiver<bool>,
    hc_shutdown_tx: Arc<Mutex<watch::Sender<bool>>>,
    reload_lock: Arc<tokio::sync::Mutex<()>>,
    disk_reader: Arc<tokio::sync::Mutex<()>>,
    signal_reload: Arc<tokio::sync::Mutex<()>>,
    acme_sync_lock: tokio::sync::Mutex<()>,
}

impl ReloadController {
    pub(crate) fn verified_policy(&self) -> Option<&crate::signed_policy::PolicyIdentity> {
        self.aegis_policy
            .as_ref()
            .and_then(|policy| policy.verified_identity())
    }

    pub(crate) fn policy_instance(&self) -> Option<&str> {
        self.policy_instance.as_deref()
    }

    pub(crate) fn active_config(&self) -> crate::admin::AdminActiveConfig {
        let snapshot = self.snapshot.load();
        crate::admin::AdminActiveConfig {
            health: crate::admin::AdminHealthz {
                status: "ok".into(),
                generation: snapshot.generation,
                verified_policy: self.verified_policy().cloned(),
                policy_instance: self.policy_instance.clone(),
            },
            instance: self.config_instance.clone(),
            sha256: snapshot.config_sha256.clone(),
        }
    }

    pub(crate) async fn wait_policy_activation(&self) -> bool {
        wait_policy_activation(self.policy_activation.clone()).await
    }

    pub(crate) fn has_aegis_policy(&self) -> bool {
        self.aegis_policy.is_some()
    }

    pub(crate) async fn lock_management_generation(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.reload_lock.lock().await
    }

    pub(crate) fn has_cache(&self, id: &str) -> bool {
        self.snapshot.load().caches.contains_key(id)
    }

    pub(crate) fn has_upstream(&self, id: &str) -> bool {
        self.snapshot.load().upstreams.contains_key(id)
    }

    /// Returns the currently active configuration generation.
    pub fn current_generation(&self) -> u64 {
        self.snapshot.load().generation
    }

    /// Purges matching entries from the named RFC 9111 L1/L2 cache.
    pub fn purge_cache(
        &self,
        cache_id: &str,
        mode: &PurgeMode,
        target: &str,
    ) -> Result<usize, Error> {
        let snap = self.snapshot.load();
        let Some((_, cache)) = snap.caches.get(cache_id) else {
            return Err(Error::ConfigValidation(format!(
                "unknown cache '{cache_id}'"
            )));
        };
        let purged = cache.try_purge(mode, target)?;
        if cache.is_l2_poisoned() {
            return Err(Error::Io {
                context: format!(
                    "failed to persist L2 invalidation state for cache '{cache_id}'; L2 disabled fail-closed"
                ),
                source: std::io::Error::other("L2 invalidation state persistence failed"),
            });
        }
        Ok(purged)
    }

    /// Async counterpart of [`Self::purge_cache`] that updates in-memory L1/L2 state
    /// synchronously and offloads all L2 disk unlinks, invalidation persistence, and durable
    /// distributed purge publication to Tokio's blocking pool.
    pub async fn purge_cache_async(
        &self,
        cache_id: &str,
        mode: &PurgeMode,
        target: &str,
    ) -> Result<usize, Error> {
        let snap = self.snapshot.load();
        let Some((_, cache)) = snap.caches.get(cache_id) else {
            return Err(Error::ConfigValidation(format!(
                "unknown cache '{cache_id}'"
            )));
        };
        let cache = Arc::clone(cache);
        let purged = cache.try_purge_async(mode, target).await?;
        if cache.is_l2_poisoned() {
            return Err(Error::Io {
                context: format!(
                    "failed to persist L2 invalidation state for cache '{cache_id}'; L2 disabled fail-closed"
                ),
                source: std::io::Error::other("L2 invalidation state persistence failed"),
            });
        }
        Ok(purged)
    }

    /// Lists all active upstream clusters and their live endpoint statuses.
    pub fn list_upstreams(&self) -> Vec<UpstreamSummary> {
        let snap = self.snapshot.load();
        let mut out: Vec<UpstreamSummary> = snap
            .upstreams
            .iter()
            .map(|(id, rt)| {
                let cb = rt.circuit_breaker_status();
                UpstreamSummary {
                    id: id.clone(),
                    endpoints: rt.list_endpoint_statuses(),
                    circuit_breaker_state: cb.map(|(s, _)| s),
                    circuit_breaker_trips: cb.map_or(0, |(_, t)| t),
                    adaptive: rt.adaptive_status(),
                }
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    pub(crate) fn receipt(&self, number: u128) -> Option<Receipt> {
        self.snapshot.load().receipts.as_ref()?.lookup(number)
    }

    /// Applies an atomic live upstream mutation (`add`/`remove`/`update`) without reloading.
    pub fn mutate_upstream(
        &self,
        upstream_id: &str,
        op: UpstreamMutationOp,
    ) -> Result<UpstreamSummary, Error> {
        let snap = self.snapshot.load();
        let Some(rt) = snap.upstreams.get(upstream_id) else {
            return Err(Error::ConfigValidation(format!(
                "unknown upstream '{upstream_id}'"
            )));
        };
        let endpoints = rt.mutate_endpoint(op)?;
        let cb = rt.circuit_breaker_status();
        Ok(UpstreamSummary {
            id: upstream_id.to_string(),
            endpoints,
            circuit_breaker_state: cb.map(|(s, _)| s),
            circuit_breaker_trips: cb.map_or(0, |(_, t)| t),
            adaptive: rt.adaptive_status(),
        })
    }

    /// Atomically validates and publishes `next_config` with zero downtime and `Ticketer`
    /// preservation/rotation rules (Section 7.4 #2).
    ///
    /// Fails closed on any validation, certificate, or topology mismatch without modifying live
    /// state.
    ///
    /// **Rejected-reload & commit contract (R6, A1, A4)**:
    /// 1. Preparation (validation, TLS/snapshot build, Stage 1 L2 directory inspection) is
    ///    cancellable and never mutates live state or writes `.l2-active`.
    /// 2. Once preparation passes, a non-cancellable commit task (holding `reload_lock` to
    ///    completion even if the caller drops its future) runs a pre-publication durability gate:
    ///    cold/new target directories are flushed (`.l2-active`, orphan re-eviction, local
    ///    missed-purge replay) and live same-directory targets verify their `.l2-active` sentinel
    ///    **before** retiring `prev_snap` or publishing `next_snap`. Any failure here rejects the
    ///    reload cleanly (`published = false`, `prev_gen` retained, target detached).
    /// 3. After `prev_snap` is retired, any live-target/late-replay/switched-dir flush failures
    ///    are aggregated and reported while `next_snap` is published in degraded fail-closed state
    ///    (`published = true`, `next_gen` active, `reloads_succeeded` not incremented).
    pub async fn reload_config(
        &self,
        next_config: Config,
        force_ticket_rotation: bool,
    ) -> Result<ReloadOutcome, Error> {
        self.reload_config_detailed(next_config, force_ticket_rotation)
            .await
            .map_err(|failure| failure.error)
    }

    /// Serialize disk input with other disk reads, including while a cancelled caller's
    /// blocking read is still running. Only an awaiting caller can publish a result.
    pub(crate) async fn reload_from_file_detailed(
        &self,
        path: &std::path::Path,
        force_ticket_rotation: bool,
        audit: Option<&mut crate::audit_log::AuditEvent>,
    ) -> Result<ReloadOutcome, ReloadFailure> {
        let path = path.to_path_buf();
        self.reload_checked(
            None,
            None,
            None,
            move || {
                Config::load_file_with_source(&path, crate::config::ConfigFileLimits::default())
            },
            force_ticket_rotation,
            audit,
        )
        .await
    }

    /// The path always comes from the local server's startup arguments. Verify and parse
    /// the same bounded bytes. Includes cannot be covered by a single-file digest.
    pub(crate) async fn reload_if_current(
        &self,
        path: &std::path::Path,
        condition: crate::admin::ConditionalReload,
        force: bool,
        audit: &mut crate::audit_log::AuditEvent,
    ) -> Result<ReloadOutcome, ReloadFailure> {
        use std::io::Read;
        let path = path.to_owned();
        let crate::admin::ConditionalReload {
            generation,
            digest,
            policy,
            active_config,
        } = condition;
        self.reload_checked(
            Some(generation),
            policy,
            active_config,
            move || {
                let mut input = String::new();
                let max = crate::config::ConfigFileLimits::default().max_bytes;
                std::fs::File::open(path)
                    .and_then(|file| file.take(max as u64 + 1).read_to_string(&mut input))
                    .map_err(|_| {
                        Error::ConfigValidation("unable to read fleet configuration".into())
                    })?;
                if input.len() > max {
                    return Err(Error::ConfigValidation(
                        "fleet configuration exceeds the byte limit".into(),
                    ));
                }
                let source = crate::config::config_digest(input.as_bytes());
                if source != digest {
                    return Err(Error::ConfigValidation(
                        "configuration digest mismatch".into(),
                    ));
                }
                Config::from_toml_str(&input)
                    .map(|config| (config, Some(source)))
                    .map_err(|_| Error::ConfigValidation("invalid fleet configuration".into()))
            },
            force,
            Some(audit),
        )
        .await
    }

    #[cfg(test)]
    async fn reload_with_reader(
        &self,
        read_validated: impl FnOnce() -> Result<Config, Error> + Send + 'static,
        force_ticket_rotation: bool,
    ) -> Result<ReloadOutcome, ReloadFailure> {
        self.reload_checked(
            None,
            None,
            None,
            move || read_validated().map(|config| (config, None)),
            force_ticket_rotation,
            None,
        )
        .await
    }

    async fn reload_checked(
        &self,
        generation: Option<u64>,
        expected_policy: Option<crate::signed_policy::PolicyPrecondition>,
        active_config: Option<crate::admin::ActiveConfigPrecondition>,
        read_validated: impl FnOnce() -> Result<(Config, Option<String>), Error> + Send + 'static,
        force_ticket_rotation: bool,
        audit: Option<&mut crate::audit_log::AuditEvent>,
    ) -> Result<ReloadOutcome, ReloadFailure> {
        // Only the reader permit follows non-interruptible filesystem work.
        // Cancellation releases the publication lock for in-memory and ACME updates.
        let reader = Arc::clone(&self.disk_reader).lock_owned().await;
        let reload_guard = Arc::clone(&self.reload_lock).lock_owned().await;
        let active = self.snapshot.load_full();
        let active_generation = active.generation;
        let reject = |error| ReloadFailure {
            published: false,
            active_generation,
            error,
        };
        if let Some(event) = audit {
            self.begin_reload_audit(event, active_generation).await?;
        }
        if expected_policy.as_ref().is_some_and(|expected| {
            self.verified_policy() != Some(&expected.identity)
                || expected
                    .instance
                    .as_deref()
                    .is_some_and(|instance| self.policy_instance() != Some(instance))
        }) {
            self.metrics
                .security("aegis_guard", "conditional_reload", active_generation, None)
                .policy("denied", "aegis_policy_identity_changed");
            return Err(reject(Error::PolicyIdentityChanged { active_generation }));
        }
        if let Some(expected) = active_config {
            if self.config_instance.as_deref() != Some(&expected.instance)
                || generation != Some(active_generation)
                || active.config_sha256.as_deref() != Some(&expected.sha256)
            {
                return Err(reject(Error::ActiveConfigChanged { active_generation }));
            }
        } else if generation.is_some_and(|expected| expected != active_generation) {
            return Err(reject(Error::ConfigValidation(
                "configuration generation changed".into(),
            )));
        }
        drop(active);
        let next_config = tokio::task::spawn_blocking(move || {
            let _reader = reader;
            read_validated()
        })
        .await
        .map_err(|_| reject(Error::ConfigValidation("config reader task failed".into())))?;
        // load_file has validated the same disk-only configuration as startup.
        self.publish_validated_config_detailed(
            next_config.map_err(reject)?,
            force_ticket_rotation,
            reload_guard,
            true,
            &mut None,
        )
        .await
    }

    /// Detailed counterpart of [`Self::reload_config`] returning a lock-synchronized
    /// [`ReloadFailure`] distinguishing pre-publication rejection from errors after publication.
    pub async fn reload_config_detailed(
        &self,
        next_config: Config,
        force_ticket_rotation: bool,
    ) -> Result<ReloadOutcome, ReloadFailure> {
        // Keep caller futures small while preparation remains owned by the caller.
        Box::pin(self.reload_local_config(Some(next_config), force_ticket_rotation)).await
    }

    async fn begin_reload_audit(
        &self,
        event: &mut crate::audit_log::AuditEvent,
        active_generation: u64,
    ) -> Result<(), ReloadFailure> {
        let Some(journal) = &self.metrics.audit_log else {
            return Ok(());
        };
        event.generation = active_generation;
        event.target_id = self.verified_policy().map_or_else(
            || self.config_instance.clone(),
            |identity| Some(identity.audit_label()),
        );
        journal
            .begin_mutation(event)
            .await
            .map_err(|_| ReloadFailure {
                published: false,
                active_generation,
                error: Error::AegisAuditUnavailable {
                    active_generation: Some(active_generation),
                },
            })
    }

    fn local_reload_audit(
        &self,
        actor: &'static str,
        endpoint: &'static str,
    ) -> Option<LocalReloadAudit> {
        Some(LocalReloadAudit {
            journal: Arc::clone(self.metrics.audit_log.as_ref()?),
            event: crate::audit_log::AuditEvent::local_configuration(actor, endpoint, "reload"),
        })
    }

    async fn reload_local_config(
        &self,
        next_config: Option<Config>,
        force_ticket_rotation: bool,
    ) -> Result<ReloadOutcome, ReloadFailure> {
        let reload_guard = Arc::clone(&self.reload_lock).lock_owned().await;
        let snapshot = self.snapshot.load_full();
        let (input, already_validated, endpoint) = match next_config {
            Some(next_config) => ((next_config, None), false, "memory_reload"),
            None => (
                ((*snapshot.config).clone(), snapshot.config_sha256.clone()),
                true,
                "active_files_reload",
            ),
        };
        let generation = snapshot.generation;
        drop(snapshot);
        let mut audit = self.local_reload_audit("local_process", endpoint);
        if let Some(audit) = &mut audit {
            self.begin_reload_audit(&mut audit.event, generation)
                .await?;
        }
        let outcome = self
            .publish_validated_config_detailed(
                input,
                force_ticket_rotation,
                reload_guard,
                already_validated,
                &mut audit,
            )
            .await;
        finish_local_reload(audit, outcome).await
    }

    #[allow(clippy::too_many_lines)]
    async fn publish_validated_config_detailed(
        &self,
        next: (Config, Option<String>),
        force_ticket_rotation: bool,
        reload_guard: tokio::sync::OwnedMutexGuard<()>,
        already_validated: bool,
        local_audit: &mut Option<LocalReloadAudit>,
    ) -> Result<ReloadOutcome, ReloadFailure> {
        let (next_config, config_sha256) = next;
        let config_sha256 = if self.in_memory.is_empty() && !self.has_proxy_handler {
            config_sha256
        } else {
            None
        };
        let prev_snap = self.snapshot.load_full();
        let prev_gen = prev_snap.generation;
        let reject = |error: Error| ReloadFailure {
            published: false,
            active_generation: prev_gen,
            error,
        };
        let (next_config, already_validated) = if let Some(policy) = &self.aegis_policy {
            let policy = Arc::clone(policy);
            let overrides = Arc::clone(&self.in_memory);
            let has_handler = self.has_proxy_handler;
            let (candidate, report) = tokio::task::spawn_blocking(move || {
                if !already_validated {
                    overrides.validate_config(&next_config)?;
                }
                policy.validate_destinations(&next_config)?;
                let report = overrides.evaluate_policy(&policy, &next_config, has_handler);
                Ok::<_, Error>((next_config, report))
            })
            .await
            .map_err(|_| {
                reject(Error::ConfigValidation(
                    "Aegis Guard evaluation task failed".into(),
                ))
            })?
            .map_err(reject)?;
            report.trace("reload", prev_gen);
            report
                .record(&self.metrics, "reload", prev_gen)
                .await
                .map_err(|_| {
                    reject(Error::AegisAuditUnavailable {
                        active_generation: Some(prev_gen),
                    })
                })?;
            if !report.allowed {
                return Err(reject(Error::AegisPolicy(Box::new(report))));
            }
            (candidate, true)
        } else {
            (next_config, already_validated)
        };
        if next_config.admin != prev_snap.config.admin {
            return Err(reject(Error::ConfigValidation(
                "hot reload cannot change [admin] endpoint configuration (restart required)".into(),
            )));
        }
        if next_config.server.audit_log != prev_snap.config.server.audit_log
            || next_config.server.security_log != prev_snap.config.server.security_log
        {
            return Err(reject(Error::ConfigValidation(
                "hot reload cannot change audit or security log settings (restart required)".into(),
            )));
        }
        let inference_changed = match (
            prev_snap.config.server.inference.as_ref(),
            next_config.server.inference.as_ref(),
        ) {
            (Some(prev), Some(next)) => {
                prev.max_in_flight != next.max_in_flight
                    || prev.max_pending != next.max_pending
                    || prev.ledger_path != next.ledger_path
                    || prev.quota_service != next.quota_service
            }
            (None, None) => false,
            _ => true,
        };
        if inference_changed {
            return Err(reject(Error::ConfigValidation(
                "hot reload cannot change inference startup settings (restart required)".into(),
            )));
        }
        if next_config.limits.max_connections != prev_snap.config.limits.max_connections
            || next_config.limits.max_handshakes != prev_snap.config.limits.max_handshakes
            || next_config.limits.handshake_pool_threads
                != prev_snap.config.limits.handshake_pool_threads
            || next_config.server.graceful_shutdown_timeout_ms
                != prev_snap.config.server.graceful_shutdown_timeout_ms
        {
            return Err(reject(Error::ConfigValidation(
                "hot reload cannot change startup-only limits (max_connections, max_handshakes, handshake_pool_threads, graceful_shutdown_timeout_ms; restart required)".into(),
            )));
        }
        if prev_snap.config.acme.is_empty() && !next_config.acme.is_empty() {
            return Err(reject(Error::ConfigValidation(
                "hot reload cannot introduce [acme] providers when ACME was disabled at startup (restart required)".into(),
            )));
        }

        // Listener bind topology changes require a restart (cannot rebind sockets in-place).
        if next_config.listeners.len() != self.listener_topology.len() {
            return Err(reject(Error::ConfigValidation(
                "hot reload cannot add or remove listeners (restart required for socket topology changes)".into(),
            )));
        }
        for l in &next_config.listeners {
            let Some(&(orig_bind, orig_proto, orig_h3)) = self.listener_topology.get(&l.id) else {
                return Err(reject(Error::ConfigValidation(format!(
                    "hot reload cannot introduce new listener '{}'",
                    l.id
                ))));
            };
            if l.protocol != orig_proto
                || l.enable_http3 != orig_h3
                || (orig_bind.port() != 0 && l.bind != orig_bind)
                || (orig_bind.port() == 0 && (l.bind.ip() != orig_bind.ip() || l.bind.port() != 0))
            {
                return Err(reject(Error::ConfigValidation(format!(
                    "hot reload cannot change bind address, protocol, or HTTP/3 socket toggle of listener '{}'",
                    l.id
                ))));
            }
            if let Some(prev_l) = prev_snap.config.listeners.iter().find(|pl| pl.id == l.id) {
                if prev_l.socket_options != l.socket_options {
                    return Err(reject(Error::ConfigValidation(format!(
                        "hot reload cannot change listener '{}' socket_options in-place (restart required)",
                        l.id
                    ))));
                }
                if prev_l.unix_bind != l.unix_bind || prev_l.unix_mode != l.unix_mode {
                    return Err(reject(Error::ConfigValidation(format!(
                        "hot reload cannot change listener '{}' unix_bind or unix_mode (restart required)",
                        l.id
                    ))));
                }
            }
        }

        // Stream listener socket topology changes also require a restart.
        if next_config.stream_listeners.len() != self.stream_topology.len() {
            return Err(reject(Error::ConfigValidation(
                "hot reload cannot add or remove stream_listeners (restart required for socket topology changes)".into(),
            )));
        }
        for sl in &next_config.stream_listeners {
            let Some(&(orig_bind, orig_proto)) = self.stream_topology.get(&sl.id) else {
                return Err(reject(Error::ConfigValidation(format!(
                    "hot reload cannot introduce new stream_listener '{}'",
                    sl.id
                ))));
            };
            if sl.protocol != orig_proto
                || (orig_bind.port() != 0 && sl.bind != orig_bind)
                || (orig_bind.port() == 0
                    && (sl.bind.ip() != orig_bind.ip() || sl.bind.port() != 0))
            {
                return Err(reject(Error::ConfigValidation(format!(
                    "hot reload cannot change bind address or protocol of stream_listener '{}'",
                    sl.id
                ))));
            }
            if let Some(prev_sl) = prev_snap
                .config
                .stream_listeners
                .iter()
                .find(|psl| psl.id == sl.id)
                && prev_sl.socket_options != sl.socket_options
            {
                return Err(reject(Error::ConfigValidation(format!(
                    "hot reload cannot change stream_listener '{}' socket_options in-place (restart required)",
                    sl.id
                ))));
            }
        }

        let telemetry_changed = next_config.telemetry != prev_snap.config.telemetry;
        let next_telemetry_cfg = next_config.telemetry.clone();
        let next_gen = prev_gen.saturating_add(1);

        // Offload config validation, WASM plugin verification/loading, listener TLS
        // materialization, `build_stream_data_plane`, and `build_data_plane_snapshot` onto
        // Tokio's blocking pool so zero sync disk I/O runs on async worker threads.
        let in_memory_bg = Arc::clone(&self.in_memory);
        let acme_bg = Arc::clone(&self.acme_challenges);
        let prev_snap_bg = Arc::clone(&prev_snap);
        let prev_stream_bg = self.stream_plane.load_full();
        let cache_scope_id = self.cache_scope_id;
        let has_proxy_handler = self.has_proxy_handler;
        let (next_snap, next_stream_plane, tls_preserved, tls_rebuilt, pending_quic_updates) =
            tokio::task::spawn_blocking(move || -> Result<_, Error> {
                if !already_validated {
                    in_memory_bg.validate_config(&next_config)?;
                }

                let wasm_plugins = build_wasm_plugins(&next_config, &in_memory_bg)?;
                let next_stream_plane = build_stream_data_plane(
                    &next_config,
                    &in_memory_bg,
                    &acme_bg,
                    Arc::clone(&wasm_plugins),
                    next_gen,
                    Some(&prev_stream_bg),
                )?;

                let mut tls_preserved = Vec::new();
                let mut tls_rebuilt = Vec::new();
                let mut next_listener_tls: HashMap<String, Arc<LiveListenerTls>> =
                    HashMap::with_capacity(prev_snap_bg.listener_tls.len());
                let mut pending_quic_updates: Vec<(String, quinn::ServerConfig)> = Vec::new();

                for listener in &next_config.listeners {
                    if listener.protocol != ListenerProtocol::Https {
                        continue;
                    }
                    let Some(current) = prev_snap_bg.listener_tls.get(&listener.id) else {
                        continue;
                    };
                    let preserved_token_key = if force_ticket_rotation {
                        None
                    } else {
                        current.quic_token_key.clone()
                    };
                    let mut candidate = build_listener_tls(
                        &next_config,
                        listener,
                        &in_memory_bg,
                        &acme_bg,
                        preserved_token_key,
                    )?;
                    if !force_ticket_rotation
                        && candidate.crypto_identity == current.crypto_identity
                        && candidate.transport_fingerprint == current.transport_fingerprint
                    {
                        tls_preserved.push(listener.id.clone());
                        next_listener_tls.insert(listener.id.clone(), Arc::clone(current));
                    } else {
                        if candidate.moq_alpn == current.moq_alpn
                            && candidate.moq_policy == current.moq_policy
                            && candidate.moq_trust_fingerprint == current.moq_trust_fingerprint
                        {
                            candidate.moq_drain_tx = current.moq_drain_tx.clone();
                        }
                        tls_rebuilt.push(listener.id.clone());
                        if let Some(qcfg) = candidate.quic_server_config.clone() {
                            pending_quic_updates.push((listener.id.clone(), qcfg));
                        }
                        next_listener_tls.insert(listener.id.clone(), Arc::new(candidate));
                    }
                }

                let mut next_snap = build_data_plane_snapshot(
                    next_config,
                    next_gen,
                    cache_scope_id,
                    has_proxy_handler,
                    &in_memory_bg,
                    Arc::new(next_listener_tls),
                    wasm_plugins,
                    Some((
                        prev_snap_bg.config.upstreams.as_slice(),
                        prev_snap_bg.upstreams.as_ref(),
                        prev_snap_bg.inference_routing.as_deref(),
                    )),
                    Some(prev_snap_bg.caches.as_ref()),
                    Some(prev_snap_bg.rate_limiters.as_ref()),
                    Some(prev_snap_bg.conn_limiters.as_ref()),
                    Some(&prev_snap_bg.cmcd_prefetch),
                )?;
                next_snap.config_sha256 = config_sha256;
                Ok((
                    next_snap,
                    next_stream_plane,
                    tls_preserved,
                    tls_rebuilt,
                    pending_quic_updates,
                ))
            })
            .await
            .map_err(|err| {
                reject(Error::Io {
                    context: "validating and building reload snapshot".into(),
                    source: std::io::Error::other(err.to_string()),
                })
            })?
            .map_err(reject)?;
        // Pre-populate any newly introduced SRV-only upstreams BEFORE publishing the snapshot so
        // reload never exposes a 0-endpoint `503` window (H7).
        for up in next_snap.upstreams.values() {
            if up.srv_discovery.is_some()
                && up.pool.endpoints().is_empty()
                && let Err(err) = up.refresh_srv_once().await
            {
                tracing::warn!(upstream = %up.id, error = %err, "reload DNS SRV resolution failed; background refresher will retry");
            }
        }

        // Pre-build replacement telemetry exporter if `[telemetry]` changed.
        let next_telemetry = if telemetry_changed {
            let (t_tx, t_rx) = watch::channel(false);
            let combined_rx = combine_shutdown_receivers(t_rx, self.server_shutdown_rx.clone());
            let rt = if next_telemetry_cfg.enabled {
                Some(Arc::new(
                    TelemetryRuntime::new(next_telemetry_cfg, combined_rx).map_err(reject)?,
                ))
            } else {
                None
            };
            Some((t_tx, rt))
        } else {
            None
        };

        // 3. Collect revoked MoQ drains and run cancellable Stage 1 L2 directory preparation.
        let moq_drains: Vec<watch::Sender<bool>> = prev_snap
            .listener_tls
            .iter()
            .filter_map(|(lid, prev_tls)| {
                let next_tls = next_snap.listener_tls.get(lid);
                let revoked = prev_tls.moq_alpn
                    && next_tls.is_none_or(|n| {
                        !n.moq_alpn
                            || n.moq_policy != prev_tls.moq_policy
                            || n.moq_trust_fingerprint != prev_tls.moq_trust_fingerprint
                    });
                revoked.then(|| prev_tls.moq_drain_tx.clone())
            })
            .collect();
        let replaced_candidates: Vec<(Arc<HierarchicalCache>, Option<PathBuf>, Option<PathBuf>)> =
            prev_snap
                .caches
                .iter()
                .filter_map(|(id, (old_cfg, old_c))| {
                    let next_entry = next_snap.caches.get(id);
                    let same_arc = next_entry.is_some_and(|(_, new_c)| Arc::ptr_eq(old_c, new_c));
                    if same_arc {
                        return None;
                    }
                    Some((
                        Arc::clone(old_c),
                        old_cfg.disk_dir.clone(),
                        next_entry.and_then(|(new_cfg, _)| new_cfg.disk_dir.clone()),
                    ))
                })
                .collect();
        let activated_caches: Vec<Arc<HierarchicalCache>> = next_snap
            .caches
            .iter()
            .filter_map(|(id, (_, new_c))| {
                let same_arc = prev_snap
                    .caches
                    .get(id)
                    .is_some_and(|(_, old_c)| Arc::ptr_eq(old_c, new_c));
                (!same_arc || new_c.is_l2_poisoned()).then(|| Arc::clone(new_c))
            })
            .collect();
        let next_cache_dirs: Vec<(String, PathBuf)> = next_snap
            .caches
            .iter()
            .filter_map(|(id, (cache_cfg, _))| {
                cache_cfg.disk_dir.as_ref().map(|d| (id.clone(), d.clone()))
            })
            .collect();
        let caches_to_prepare = activated_caches.clone();
        let (prepared_activations, replaced_caches, dup_dir_err) = if caches_to_prepare.is_empty()
            && replaced_candidates.is_empty()
            && next_cache_dirs.is_empty()
        {
            (Vec::new(), Vec::new(), None)
        } else {
            tokio::task::spawn_blocking(move || {
                    let preps: Vec<_> = caches_to_prepare
                        .into_iter()
                        .map(|new_c| {
                            let prep = new_c.prepare_l2_preflight();
                            (new_c, prep)
                        })
                        .collect();
                    let replaced: Vec<(Arc<HierarchicalCache>, bool)> = replaced_candidates
                        .into_iter()
                        .map(|(old_c, old_dir, new_dir)| {
                            let dir_switched = old_dir.is_some()
                                && (old_dir.as_deref().map(crate::cache::canonical_dir_key)
                                    != new_dir.as_deref().map(crate::cache::canonical_dir_key));
                            (old_c, dir_switched)
                        })
                        .collect();
                    let mut verified_dirs: HashMap<PathBuf, String> = HashMap::new();
                    let mut dup_err: Option<String> = None;
                    for (id, dir) in next_cache_dirs {
                        let norm = crate::cache::canonical_dir_key(&dir);
                        if let Some(prev_id) = verified_dirs.insert(norm, id.clone()) {
                            dup_err = Some(format!(
                                "caches '{prev_id}' and '{id}' physically resolve to the same disk_dir '{}'",
                                dir.display()
                            ));
                            break;
                        }
                    }
                    (preps, replaced, dup_err)
                })
                .await
                .map_err(|err| {
                    reject(Error::Io {
                        context: "preparing L2 cache activation during reload".into(),
                        source: std::io::Error::other(err.to_string()),
                    })
                })?
        };
        // H3, R5, R6 & A4 (`two-blocked`): Collect ALL blocked L2 directories before returning so
        // operators see every failing cache/directory AND explicit `generation {prev_gen} retained`!
        let mut blocked_errors: Vec<String> = Vec::new();
        for (new_c, prep) in &prepared_activations {
            if let Some(blocked) = prep.blocked_dir() {
                blocked_errors.push(format!(
                    "cache '{}' at '{}' unavailable (directory or sentinel blocked)",
                    new_c.id,
                    blocked.display()
                ));
            }
        }
        if !blocked_errors.is_empty() {
            blocked_errors.sort_unstable();
            return Err(reject(Error::Io {
                context: format!(
                    "hot reload rejected before publication (generation {prev_gen} retained; new configuration NOT published; {} blocked L2 cache(s))",
                    blocked_errors.len()
                ),
                source: std::io::Error::other(blocked_errors.join("; ")),
            }));
        }
        if let Some(msg) = dup_dir_err {
            return Err(reject(Error::ConfigValidation(msg)));
        }

        // A1 & A4: Non-cancellable commit task (owns `reload_guard` until completion so even if
        // the caller cancels `reload_config` here, commit completes atomically and no concurrent
        // reload can overlap):
        //   1. Pre-publication gate (BEFORE retiring `replaced_caches` or publishing `next_snap`):
        //      cold/new targets flush `.l2-active` + orphan re-evictions + local missed-purge
        //      replays, and live same-directory targets verify their `.l2-active` sentinel. Any
        //      failure here aborts cleanly with `published = false` and `prev_gen` retained!
        //   2. Post-retirement flush: retire `replaced_caches`, commit live same-dir targets,
        //      catch any late-arriving replays, and invalidate switched-away old directories,
        //      aggregating ALL errors before publishing `next_snap` (degraded fail-closed on Err).
        let external_caches_to_register: Vec<Arc<HierarchicalCache>> = next_snap
            .caches
            .iter()
            .filter_map(|(id, (_, next_c))| {
                let unchanged = prev_snap
                    .caches
                    .get(id)
                    .is_some_and(|(_, prev_c)| Arc::ptr_eq(prev_c, next_c));
                (!unchanged).then(|| Arc::clone(next_c))
            })
            .collect();
        let snapshot_ref = Arc::clone(&self.snapshot);
        let stream_plane_ref = Arc::clone(&self.stream_plane);
        let stream_reload_tx_ref = self.stream_reload_tx.clone();
        let metrics_ref = Arc::clone(&self.metrics);
        let telemetry_ref = Arc::clone(&self.telemetry);
        let telemetry_tx_ref = Arc::clone(&self.telemetry_shutdown_tx);
        let hc_tx_ref = Arc::clone(&self.hc_shutdown_tx);
        let prev_inference_routing = prev_snap.inference_routing.clone();
        let server_shutdown_rx = self.server_shutdown_rx.clone();
        let quic_updates: Vec<(quinn::Endpoint, quinn::ServerConfig)> = pending_quic_updates
            .into_iter()
            .filter_map(|(lid, qcfg)| self.quic_endpoints.get(&lid).cloned().map(|ep| (ep, qcfg)))
            .collect();

        // A4 (`join-fault`): Record THIS specific reload's publication atomically with
        // `snapshot_ref.store(...)` while still holding `_reload_guard`, so a panic inside
        // `commit_task` never misattributes a subsequent concurrent reload's publication!
        let published_gen_flag = Arc::new(AtomicU64::new(0));
        let published_gen_for_task = Arc::clone(&published_gen_flag);

        let commit = async move {
            let mut cold_caches: Vec<Arc<HierarchicalCache>> = Vec::new();
            let mut live_caches: Vec<Arc<HierarchicalCache>> = Vec::new();
            for (new_c, _preflight) in prepared_activations {
                if new_c.is_dir_currently_active() {
                    live_caches.push(new_c);
                } else {
                    cold_caches.push(new_c);
                }
            }

            if !cold_caches.is_empty() || !live_caches.is_empty() {
                let cold_for_pre = cold_caches.clone();
                let live_for_pre = live_caches.clone();
                let pre_pub_res = tokio::task::spawn_blocking(move || -> Vec<String> {
                    let mut errs = Vec::new();
                    for cold_c in cold_for_pre {
                        if let Err(err) = cold_c.reconcile_l2_blocking(false) {
                            errs.push(format!("L2 activation flush: {err}"));
                        }
                        match cold_c.replay_missed_group_purges_staged() {
                            Ok(replays) => {
                                for staged in replays {
                                    if let Err(err) =
                                        crate::cache::commit_staged_invalidation(staged)
                                    {
                                        errs.push(format!("L2 missed-purge replay: {err}"));
                                    }
                                }
                            }
                            Err(err) => {
                                errs.push(format!("L2 missed-purge replay: {err}"));
                            }
                        }
                    }
                    for live_c in live_for_pre {
                        if let Err(err) = live_c.verify_l2_sentinel_blocking() {
                            errs.push(format!("L2 sentinel verification: {err}"));
                        }
                    }
                    errs
                })
                .await;

                let pre_errors = match pre_pub_res {
                    Ok(errs) => errs,
                    Err(join_err) => vec![format!(
                        "pre-publication L2 blocking task panicked: {join_err}"
                    )],
                };
                if !pre_errors.is_empty() {
                    for c in &cold_caches {
                        c.abort_uncommitted_activation();
                    }
                    let joined = pre_errors.join("; ");
                    tracing::error!(
                        retained_generation = prev_gen,
                        error_count = pre_errors.len(),
                        "hot reload rejected before publication; retaining previous generation"
                    );
                    return Err(ReloadFailure {
                        published: false,
                        active_generation: prev_gen,
                        error: Error::Io {
                            context: format!(
                                "hot reload rejected before publication (generation {prev_gen} retained; new configuration NOT published)"
                            ),
                            source: std::io::Error::other(joined),
                        },
                    });
                }
            }

            // All cold targets now have `.l2-active`, orphan re-evictions, and replayed purges
            // durably synced on disk, and all live same-directory targets verified their sentinel.
            // Now retire replaced writers, reconcile live same-directory targets under quiescent
            // `ExclusiveIoGuard`, register cold peers, catch any late-arriving purges, and
            // invalidate switched-away old directories!
            let mut switched_dirs_to_invalidate: Vec<Arc<HierarchicalCache>> = Vec::new();
            for (old_c, dir_switched) in replaced_caches {
                old_c.retire_l2_writers();
                if dir_switched {
                    old_c.mark_dir_switched_sync();
                    switched_dirs_to_invalidate.push(old_c);
                }
            }
            let activated_for_poison = activated_caches.clone();
            let switched_for_poison = switched_dirs_to_invalidate.clone();

            // A1 & A4: Reconcile live targets, register cold peers, flush late-arriving replays,
            // and invalidate switched-away old directories BEFORE publishing `next_snap`,
            // aggregating ALL errors!
            let mut flush_errors: Vec<String> = Vec::new();
            let mut blocking_panicked = false;
            if !live_caches.is_empty()
                || !cold_caches.is_empty()
                || !activated_caches.is_empty()
                || !switched_dirs_to_invalidate.is_empty()
            {
                let flush_res = tokio::task::spawn_blocking(move || -> Vec<String> {
                    let mut errs = Vec::new();
                    for live_c in live_caches {
                        if let Err(err) = live_c.reconcile_l2_blocking(true) {
                            errs.push(format!("L2 post-retirement flush: {err}"));
                        }
                    }
                    for cold_c in cold_caches {
                        cold_c.register_cache_peers();
                    }
                    for new_c in activated_caches {
                        match new_c.replay_missed_group_purges_staged() {
                            Ok(replays) => {
                                for staged in replays {
                                    if let Err(err) =
                                        crate::cache::commit_staged_invalidation(staged)
                                    {
                                        errs.push(format!("L2 late-replay flush: {err}"));
                                    }
                                }
                            }
                            Err(err) => {
                                errs.push(format!("L2 late-replay flush: {err}"));
                            }
                        }
                    }
                    for old_c in switched_dirs_to_invalidate {
                        if let Err(err) = old_c.invalidate_switched_dir_blocking() {
                            errs.push(format!("switched-away L2 invalidation: {err}"));
                        }
                    }
                    errs
                })
                .await;
                match flush_res {
                    Ok(errs) => flush_errors = errs,
                    Err(join_err) => {
                        blocking_panicked = true;
                        flush_errors.push(format!(
                            "post-retirement L2 blocking task panicked: {join_err}"
                        ));
                    }
                }
            }
            if blocking_panicked {
                for c in &activated_for_poison {
                    c.mark_l2_poisoned();
                }
                for c in &switched_for_poison {
                    c.mark_l2_poisoned();
                }
            }

            // Publish `next_snap` and `next_stream_plane` AFTER durable L2 state is synced
            // (degraded fail-closed if any post-retirement flush/switched-dir invalidation
            // failed; A1 & A4).
            for cache in external_caches_to_register {
                cache.register_as_active_external();
            }
            next_snap.register_live_try_files_mounts();
            stream_plane_ref.store(Arc::new(next_stream_plane));
            let _ = stream_reload_tx_ref.send(next_gen);
            if let Some(receipts) = &snapshot_ref.load().receipts {
                receipts.retire();
            }
            let next_snap = Arc::new(next_snap);
            if let Some(previous) = prev_inference_routing {
                previous.retire(next_snap.inference_routing.as_deref());
            }
            snapshot_ref.store(Arc::clone(&next_snap));
            published_gen_for_task.store(next_gen, Ordering::Release);
            metrics_ref.publish_inference_routing(next_snap.inference_routing.clone());
            for (ep, qcfg) in quic_updates {
                ep.set_server_config(Some(qcfg));
            }
            for tx in moq_drains {
                let _ = tx.send_replace(true);
            }
            if let Some((new_t_tx, new_t_rt)) = next_telemetry {
                telemetry_ref.store(Arc::new(new_t_rt));
                if let Ok(mut tx_guard) = telemetry_tx_ref.lock() {
                    let _ = tx_guard.send(true);
                    *tx_guard = new_t_tx;
                }
            }

            let (new_hc_tx, new_hc_rx) = watch::channel(false);
            if let Ok(mut tx_guard) = hc_tx_ref.lock() {
                let _ = tx_guard.send(true);
                *tx_guard = new_hc_tx;
            }
            spawn_generation_upstream_tasks(
                &next_snap,
                &metrics_ref,
                new_hc_rx,
                server_shutdown_rx,
            );

            if !flush_errors.is_empty() {
                let joined = flush_errors.join("; ");
                tracing::error!(
                    generation = next_gen,
                    error_count = flush_errors.len(),
                    "L2 disk flush/invalidation failed during reload; generation published fail-closed"
                );
                return Err(ReloadFailure {
                    published: true,
                    active_generation: next_gen,
                    error: Error::Io {
                        context: format!(
                            "L2 cache flush/invalidation failed during hot reload (generation {next_gen} published in degraded fail-closed state; {} error(s))",
                            flush_errors.len()
                        ),
                        source: std::io::Error::other(joined),
                    },
                });
            }

            metrics_ref.inc_reload_succeeded();
            Ok(ReloadOutcome {
                generation: next_gen,
                tls_preserved,
                tls_rebuilt,
            })
        };
        // Before this boundary, dropping the caller still cancels preparation.
        // After it, publication and its audit completion belong to the same task.
        let audit = local_audit.take();
        let commit_task = tokio::spawn(async move {
            let _reload_guard = reload_guard;
            finish_local_reload(audit, commit.await).await
        });

        commit_task.await.map_err(|err| {
            let published_gen = published_gen_flag.load(Ordering::Acquire);
            let published = published_gen != 0;
            ReloadFailure {
                published,
                active_generation: if published { published_gen } else { prev_gen },
                error: Error::Io {
                    context: "hot reload commit task failed".into(),
                    source: std::io::Error::other(err.to_string()),
                },
            }
        })?
    }

    /// Lightweight listener-only TLS certificate reload used after ACME renewals so warm upstream
    /// H1/H2 connection pools and health-checker state are NOT torn down (M-2).
    async fn reload_listener_tls_only(&self) -> Result<usize, Error> {
        let _guard = self.reload_lock.lock().await;
        let prev_snap = self.snapshot.load_full();
        let cfg = &prev_snap.config;
        let mut swapped = 0usize;
        let mut updated_tls = Arc::clone(&prev_snap.listener_tls);
        let mut pending_quic = Vec::new();
        let mut moq_drains = Vec::new();

        for listener in &cfg.listeners {
            if listener.protocol != ListenerProtocol::Https {
                continue;
            }
            let Some(current) = prev_snap.listener_tls.get(&listener.id) else {
                continue;
            };
            let mut candidate = build_listener_tls(
                cfg,
                listener,
                &self.in_memory,
                &self.acme_challenges,
                current.quic_token_key.clone(),
            )?;
            if candidate.crypto_identity != current.crypto_identity
                || candidate.moq_trust_fingerprint != current.moq_trust_fingerprint
            {
                // N4 & H10: Use the exact same MoQ trust/policy preservation rule as full
                // `reload_config`: preserve `moq_drain_tx` ONLY when `moq_alpn`, `moq_policy`,
                // AND `moq_trust_fingerprint` (client CAs, CRLs, TLS/PQC policy) are unchanged!
                // If client CA/CRL files also changed during ACME cert rotation, drain existing
                // MoQ sessions immediately!
                if candidate.moq_alpn == current.moq_alpn
                    && candidate.moq_policy == current.moq_policy
                    && candidate.moq_trust_fingerprint == current.moq_trust_fingerprint
                {
                    candidate.moq_drain_tx = current.moq_drain_tx.clone();
                } else if current.moq_alpn {
                    moq_drains.push(current.moq_drain_tx.clone());
                }
                if let Some(qcfg) = candidate.quic_server_config.clone() {
                    pending_quic.push((listener.id.clone(), qcfg));
                }
                Arc::make_mut(&mut updated_tls).insert(listener.id.clone(), Arc::new(candidate));
                swapped += 1;
            }
        }
        if swapped > 0 {
            // M11: Publish the updated snapshot BEFORE swapping QUIC endpoints so newly
            // accepted QUIC connections never observe a stale `LiveListenerTls`.
            let mut next_snap = (*prev_snap).clone();
            next_snap.listener_tls = updated_tls;
            self.snapshot.store(Arc::new(next_snap));
            for (lid, qcfg) in pending_quic {
                if let Some(ep) = self.quic_endpoints.get(&lid) {
                    ep.set_server_config(Some(qcfg));
                }
            }
            for tx in moq_drains {
                let _ = tx.send_replace(true);
            }
        }
        if cfg
            .stream_listeners
            .iter()
            .any(|sl| sl.tls_profile.is_some())
        {
            let prev_stream = self.stream_plane.load();
            if let Ok(next_stream_plane) = build_stream_data_plane(
                cfg,
                &self.in_memory,
                &self.acme_challenges,
                Arc::clone(&prev_snap.wasm_plugins),
                prev_snap.generation,
                Some(&prev_stream),
            ) {
                self.stream_plane.store(Arc::new(next_stream_plane));
            }
        }
        Ok(swapped)
    }

    /// Synchronizes all `CertificateSource::Acme` certificates in the active configuration:
    /// issues any missing, expiring, or SAN-mismatched certificates via RFC 8555 (`http-01` or
    /// `tls-alpn-01`), persists them atomically, and activates them across live TCP & HTTP/3
    /// listeners without starving remaining certificates or churning upstream pools (H-4 / M-2).
    ///
    /// Returns the number of certificates newly issued or renewed.
    pub async fn sync_acme_certificates(&self) -> Result<usize, Error> {
        let _acme_guard = self.acme_sync_lock.lock().await;
        // Issuance can outlive many reloads. Retain configuration only,
        // not the previous generation's caches, loggers and upstream pools.
        let cfg = Arc::clone(&self.snapshot.load().config);
        let mut renewed_count = 0usize;
        let mut first_err: Option<Error> = None;

        for cert in &cfg.certificates {
            let CertificateSource::Acme { provider } = &cert.source else {
                continue;
            };
            let Some(prov_cfg) = cfg.acme.get(provider) else {
                continue;
            };
            if persisted_acme_cert_is_fresh(
                &prov_cfg.storage_dir,
                &cert.id,
                &cert.server_names,
                prov_cfg.renew_before_days,
            ) {
                continue;
            }

            // Pick the TLS policy spec of the first HTTPS listener referencing this ACME cert.
            let policy_spec = cfg
                .listeners
                .iter()
                .find(|l| {
                    l.protocol == ListenerProtocol::Https
                        && (l.certificates.is_empty() || l.certificates.contains(&cert.id))
                })
                .and_then(|l| l.tls_profile.as_deref())
                .and_then(|pname| cfg.tls_profiles.get(pname))
                .cloned()
                .unwrap_or_default();

            let in_mem_roots = self.in_memory.acme_roots.get(provider).cloned();
            let attempt = async {
                let mut client = AcmeClient::new(
                    provider.clone(),
                    prov_cfg.clone(),
                    Arc::clone(&self.acme_challenges),
                    in_mem_roots,
                )?;
                let _ = client
                    .issue_to_disk(&cert.id, &cert.server_names, &policy_spec)
                    .await?;
                Ok::<(), Error>(())
            }
            .await;

            match attempt {
                Ok(()) => {
                    self.metrics.inc_acme_renewal_succeeded();
                    renewed_count += 1;
                }
                Err(err) => {
                    tracing::warn!(
                        cert_id = %cert.id,
                        provider = %provider,
                        reason = err.log_code(),
                        "ACME certificate issuance failed; continuing remaining certificates"
                    );
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }

        // Always activate any newly issued or previously stranded on-disk certificates before
        // returning an error from any other failing certificate (H-4).
        let _ = self.reload_listener_tls_only().await?;

        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(renewed_count)
    }
}

fn spawn_generation_upstream_tasks(
    snapshot: &DataPlaneSnapshot,
    metrics: &Arc<ServerMetrics>,
    gen_shutdown: watch::Receiver<bool>,
    srv_shutdown: watch::Receiver<bool>,
) {
    // Each observer needs its own cursor, not its own task and channel.
    // An entirely passive generation does not need a relay at all.
    let mut active = snapshot
        .upstreams
        .values()
        .filter(|up| up.health_check.is_some() || up.srv_discovery.is_some())
        .peekable();
    if active.peek().is_none() && snapshot.inference_routing.is_none() {
        return;
    }
    let shutdown = combine_shutdown_receivers(gen_shutdown, srv_shutdown);
    if let Some(telemetry) = &snapshot.inference_routing {
        telemetry.start(metrics, &shutdown);
    }
    for upstream in active {
        if let Some(hc) = upstream.health_check.clone() {
            tokio::spawn(Arc::clone(upstream).run_active_health_loop(
                hc,
                Arc::clone(metrics),
                shutdown.clone(),
            ));
        }
        if let Some((_, _, refresh_interval)) = upstream.srv_discovery {
            tokio::spawn(
                Arc::clone(upstream).run_srv_discovery_loop(refresh_interval, shutdown.clone()),
            );
        }
    }
}

/// Owned dedicated Tokio runtime for TLS/PQC handshakes whose [`Drop`] implementation invokes
/// [`tokio::runtime::Runtime::shutdown_background`] so dropping [`Server`] or [`ServerHandle`]
/// inside an async context never panics.
struct HandshakePool {
    rt: Option<tokio::runtime::Runtime>,
}

impl HandshakePool {
    fn handle(&self) -> Option<tokio::runtime::Handle> {
        self.rt.as_ref().map(|rt| rt.handle().clone())
    }
}

impl Drop for HandshakePool {
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

/// Guard that aborts an offloaded [`tokio::task::JoinHandle`] if dropped before completion.
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn build_handshake_pool(threads: usize) -> Result<Option<HandshakePool>, Error> {
    if threads == 0 {
        return Ok(None);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .thread_name("gateaegis-crypto-hs")
        .enable_all()
        .build()
        .map_err(|source| Error::Io {
            context: "initializing dedicated crypto handshake pool".into(),
            source,
        })?;
    Ok(Some(HandshakePool { rt: Some(rt) }))
}

fn emit_cert_diagnostics(listener_id: &str, listener: &ListenerConfig, loaded: &LoadedCertificate) {
    for diag in &loaded.metadata.diagnostics {
        match diag.severity {
            DiagnosticSeverity::Warning => {
                tracing::warn!(
                    listener_id = %listener_id,
                    cert_id = %loaded.metadata.id,
                    code = diag.code,
                    "{}",
                    diag.message
                );
            }
            DiagnosticSeverity::Info => {
                tracing::info!(
                    listener_id = %listener_id,
                    cert_id = %loaded.metadata.id,
                    code = diag.code,
                    "{}",
                    diag.message
                );
            }
        }
    }
    if listener.enable_http3
        && let Some(qdiag) =
            check_quic_flight_diagnostic(listener_id, &loaded.metadata, listener.quic_require_retry)
    {
        tracing::warn!(
            listener_id = %listener_id,
            cert_id = %loaded.metadata.id,
            code = qdiag.code,
            "{}",
            qdiag.message
        );
    }
}

struct PreparedListener {
    id: String,
    bind: SocketAddr,
    enable_http3: bool,
    tls_enabled: bool,
    socket_options: SocketOptionsConfig,
    unix_bind: Option<PathBuf>,
    #[cfg(unix)]
    unix_mode: Option<u32>,
}

struct PreparedStreamListener {
    id: String,
    bind: SocketAddr,
    protocol: StreamProtocol,
    tls_enabled: bool,
    ssl_preread: bool,
    socket_options: SocketOptionsConfig,
}

/// Configured GateAegis server ready to bind listeners and serve traffic.
pub struct Server {
    config_path: Option<PathBuf>,
    aegis_policy: Option<Arc<crate::aegis_guard::AegisPolicy>>,
    signed_policy: Option<Box<crate::signed_policy::VerifiedPolicy>>,
    startup_policy: Option<crate::aegis_guard::PolicyReport>,
    handler: Option<Arc<dyn ErasedProxyHandler>>,
    snapshot: Arc<ArcSwap<DataPlaneSnapshot>>,
    stream_plane: Arc<ArcSwap<StreamDataPlane>>,
    cache_scope_id: u64,
    listener_topology: HashMap<String, (SocketAddr, ListenerProtocol, bool)>,
    stream_topology: HashMap<String, (SocketAddr, StreamProtocol)>,
    in_memory: Arc<InMemoryTlsOverrides>,
    acme_challenges: Arc<AcmeChallengeStore>,
    listeners: Vec<PreparedListener>,
    stream_listeners: Vec<PreparedStreamListener>,
    handshake_pool: Option<HandshakePool>,
}

/// Summary of an actively bound network listener.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundListener {
    /// Configured listener identifier.
    pub id: String,
    /// Actual bound TCP local socket address (resolved ephemeral port if `0` was configured).
    pub local_addr: SocketAddr,
    /// Whether TLS termination is active on this listener.
    pub tls_enabled: bool,
    /// Actual bound UDP local socket address when Pure-Rust HTTP/3 (QUIC) is enabled.
    pub quic_local_addr: Option<SocketAddr>,
}

/// Handle to a running GateAegis server supporting graceful shutdown, atomic reload, cache purge,
/// and observability.
pub struct ServerHandle {
    conn_permits: Arc<Semaphore>,
    bound: Vec<BoundListener>,
    bound_streams: Vec<BoundStreamListener>,
    bound_admin: Option<BoundAdmin>,
    controller: Arc<ReloadController>,
    shutdown_tx: watch::Sender<bool>,
    force_cancel_tx: watch::Sender<bool>,
    shutdown_timeout: Duration,
    metrics: Arc<ServerMetrics>,
    moq_relay: Arc<MoqRelay>,
    // Field drop order is significant: abort/drop listener tasks before shutting down the
    // dedicated crypto handshake pool.
    tasks: JoinSet<()>,
    handshake_pool: Option<HandshakePool>,
}

impl ServerHandle {
    /// Point-in-time count of occupied downstream admission slots across all
    /// listeners, including handshakes and keep-alive connections.
    pub fn active_connections(&self) -> usize {
        // The configured capacity is immutable across reloads.
        let limit = self
            .controller
            .snapshot
            .load()
            .config
            .limits
            .max_connections;
        limit.saturating_sub(self.conn_permits.available_permits())
    }

    /// Returns the list of actively bound data-plane listeners.
    pub fn bound_listeners(&self) -> &[BoundListener] {
        &self.bound
    }

    /// Returns the list of actively bound L4 TCP/UDP stream proxy listeners.
    pub fn bound_stream_listeners(&self) -> &[BoundStreamListener] {
        &self.bound_streams
    }

    /// Returns the bound administrative control-plane endpoint, if `[admin]` was configured.
    pub fn bound_admin(&self) -> Option<&BoundAdmin> {
        self.bound_admin.as_ref()
    }

    /// Returns the shared lock-free [`ServerMetrics`] handle (supports Prometheus rendering).
    pub fn metrics(&self) -> Arc<ServerMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Returns the shared Pure-Rust Media over QUIC (`moq-00`) Pub-Sub GOP relay.
    pub fn moq_relay(&self) -> Arc<MoqRelay> {
        Arc::clone(&self.moq_relay)
    }

    /// Atomically reloads configuration and TLS certificates with zero downtime.
    #[allow(clippy::too_many_lines)]
    pub async fn reload_config(
        &self,
        next_config: Config,
        force_ticket_rotation: bool,
    ) -> Result<ReloadOutcome, Error> {
        self.controller
            .reload_config(next_config, force_ticket_rotation)
            .await
    }

    /// Refresh TLS files from the active configuration, retaining its routes and settings.
    /// This also invalidates tickets when a revocation list changes during a config edit.
    pub async fn reload_active_files(&self) -> Result<ReloadOutcome, Error> {
        Box::pin(self.controller.reload_local_config(None, true))
            .await
            .map_err(|f| f.error)
    }

    /// Read and validate a disk configuration under the server's reload lock.
    pub async fn reload_from_file(
        &self,
        path: &std::path::Path,
        force_ticket_rotation: bool,
    ) -> Result<ReloadOutcome, Error> {
        Box::pin(self.reload_local_file(
            path,
            force_ticket_rotation,
            "local_process",
            "disk_reload",
            None,
        ))
        .await
    }

    /// Reloads the startup configuration in response to a local runtime signal.
    pub async fn reload_from_signal(&self, path: &std::path::Path) -> Result<ReloadOutcome, Error> {
        let permit = if self.controller.metrics.audit_log.is_some() {
            let permit = Arc::clone(&self.controller.signal_reload)
                .try_lock_owned()
                .map_err(|_| Error::Admin("another signal reload is in progress".into()))?;
            if *self.controller.server_shutdown_rx.borrow() {
                return Err(Error::Admin("server is shutting down".into()));
            }
            Some(permit)
        } else {
            None
        };
        Box::pin(self.reload_local_file(path, false, "os_signal", "signal_reload", permit)).await
    }

    async fn reload_local_file(
        &self,
        path: &std::path::Path,
        force: bool,
        actor: &'static str,
        endpoint: &'static str,
        permit: Option<tokio::sync::OwnedMutexGuard<()>>,
    ) -> Result<ReloadOutcome, Error> {
        let Some(mut audit) = self.controller.local_reload_audit(actor, endpoint) else {
            return self
                .controller
                .reload_from_file_detailed(path, force, None)
                .await
                .map_err(|failure| failure.error);
        };
        let controller = Arc::clone(&self.controller);
        let path = path.to_owned();
        tokio::spawn(async move {
            let _permit = permit;
            let outcome = controller
                .reload_from_file_detailed(&path, force, Some(&mut audit.event))
                .await;
            finish_local_reload(Some(audit), outcome)
                .await
                .map_err(|failure| failure.error)
        })
        .await
        .map_err(|_| Error::Admin("local reload task failed".into()))?
    }

    /// Detailed counterpart of [`Self::reload_config`] returning a lock-synchronized
    /// [`ReloadFailure`] distinguishing pre-publication rejection from errors after publication.
    pub async fn reload_config_detailed(
        &self,
        next_config: Config,
        force_ticket_rotation: bool,
    ) -> Result<ReloadOutcome, ReloadFailure> {
        self.controller
            .reload_config_detailed(next_config, force_ticket_rotation)
            .await
    }

    /// Returns the currently active configuration generation.
    pub fn current_generation(&self) -> u64 {
        self.controller.current_generation()
    }

    /// Purges matching entries from a named RFC 9111 L1/L2 cache.
    pub fn purge_cache(
        &self,
        cache_id: &str,
        mode: &PurgeMode,
        target: &str,
    ) -> Result<usize, Error> {
        self.controller.purge_cache(cache_id, mode, target)
    }

    /// M5: Async counterpart of [`Self::purge_cache`] offloading L2 disk I/O to `spawn_blocking`.
    pub async fn purge_cache_async(
        &self,
        cache_id: &str,
        mode: &PurgeMode,
        target: &str,
    ) -> Result<usize, Error> {
        self.controller
            .purge_cache_async(cache_id, mode, target)
            .await
    }

    /// Lists all active upstream clusters and their live endpoint health/weight statuses.
    pub fn list_upstreams(&self) -> Vec<UpstreamSummary> {
        self.controller.list_upstreams()
    }

    /// Applies an atomic live upstream mutation (`add`/`remove`/`update`) without reloading.
    pub fn mutate_upstream(
        &self,
        upstream_id: &str,
        op: UpstreamMutationOp,
    ) -> Result<UpstreamSummary, Error> {
        self.controller.mutate_upstream(upstream_id, op)
    }

    /// Triggers immediate issuance/renewal of any missing or expiring ACME certificates and
    /// atomically activates them across live TCP & HTTP/3 listeners.
    pub async fn sync_acme_certificates(&self) -> Result<usize, Error> {
        self.controller.sync_acme_certificates().await
    }

    /// Returns the shared [`AcmeChallengeStore`] (useful for tests and diagnostics).
    pub fn acme_challenge_store(&self) -> Arc<AcmeChallengeStore> {
        Arc::clone(&self.controller.acme_challenges)
    }

    /// Signals all listeners to stop accepting new connections and waits up to
    /// `graceful_shutdown_timeout_ms` for active requests and streaming body pumps to complete
    /// intact before forcing cancellation and aborting remaining tasks.
    pub async fn shutdown_gracefully(mut self) -> Result<(), Error> {
        let _ = self.shutdown_tx.send(true);
        let drain = async {
            while self.tasks.join_next().await.is_some() {}
            let _signal_drained = self.controller.signal_reload.lock().await;
        };
        if tokio::time::timeout(self.shutdown_timeout, drain)
            .await
            .is_err()
        {
            tracing::warn!(
                timeout_ms = self.shutdown_timeout.as_millis(),
                "graceful shutdown deadline reached; cancelling in-flight body pumps and aborting remaining tasks"
            );
            let _ = self.force_cancel_tx.send(true);
            self.tasks.abort_all();
            while self.tasks.join_next().await.is_some() {}
            if self.controller.signal_reload.try_lock().is_err() {
                if let Some(log) = &self.controller.metrics.security_log {
                    log.drain().await;
                }
                return Err(Error::Admin(
                    "audited signal reload exceeded the shutdown deadline".into(),
                ));
            }
        }
        if let Some(log) = &self.controller.metrics.security_log {
            log.drain().await;
        }
        drop(self.handshake_pool.take());
        // A7: Offload clean L2 `.l2-active` sentinel removal & pending unlink retries onto a
        // blocking worker during explicit graceful shutdown so `HierarchicalCache::drop` performs
        // ZERO blocking disk I/O on Tokio worker threads!
        let caches_to_deactivate: Vec<Arc<HierarchicalCache>> = self
            .controller
            .snapshot
            .load()
            .caches
            .values()
            .map(|(_, c)| Arc::clone(c))
            .collect();
        if !caches_to_deactivate.is_empty() {
            let _ = tokio::task::spawn_blocking(move || {
                for c in caches_to_deactivate {
                    c.deactivate_l2_blocking();
                }
            })
            .await;
        }
        Ok(())
    }
}

impl Server {
    /// Binds all configured data-plane listeners (and optional isolated Admin API) and spawns
    /// accept loops on the caller's Tokio runtime.
    pub fn start(self) -> impl Future<Output = Result<ServerHandle, Error>> + Send {
        // Startup carries prepared snapshots and socket setup across await points.
        Box::pin(self.start_inner())
    }

    #[allow(clippy::too_many_lines)]
    async fn start_inner(self) -> Result<ServerHandle, Error> {
        let lease = self
            .signed_policy
            .as_deref()
            .map(crate::signed_policy::VerifiedPolicy::lock_startup)
            .transpose()
            .map_err(Error::SignedPolicy)?;
        let policy_instance = self
            .signed_policy
            .as_deref()
            .map(crate::signed_policy::VerifiedPolicy::new_instance)
            .transpose()
            .map_err(Error::SignedPolicy)?;
        let (activate, policy_activation) = if lease.is_some() {
            let (tx, rx) = watch::channel(false);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let initial_snap = self.snapshot.load_full();
        let config_instance = initial_snap.config.admin.as_ref().and_then(|_| {
            let mut bytes = [0; 16];
            gateaegis_tls::fill_os_random(&mut bytes)
                .ok()
                .map(|()| crate::signed_policy::encode_hex(&bytes))
        });
        let conn_permits = Arc::new(Semaphore::new(initial_snap.config.limits.max_connections));
        let handshake_permits = Arc::new(Semaphore::new(initial_snap.config.limits.max_handshakes));
        let audit_log = if let Some(config) = initial_snap.config.server.audit_log.clone() {
            let journal =
                tokio::task::spawn_blocking(move || crate::audit_log::AuditLog::open(&config))
                    .await
                    .map_err(|_| Error::Admin("audit journal open task failed".into()))?
                    .map_err(|source| Error::Io {
                        context: "opening or verifying audit journal".into(),
                        source,
                    })?;
            Some(Arc::new(journal))
        } else {
            None
        };
        let security_log = initial_snap
            .config
            .server
            .security_log
            .as_ref()
            .map(crate::security_log::SecurityLog::open)
            .transpose()?;
        let metrics = Arc::new(
            ServerMetrics::with_inference(initial_snap.config.server.inference.as_ref())
                .with_logs(audit_log, security_log),
        );
        if lease.is_none()
            && let Some(report) = &self.startup_policy
        {
            report
                .record(&metrics, "startup", initial_snap.generation)
                .await
                .map_err(|_| Error::AegisAuditUnavailable {
                    active_generation: None,
                })?;
        }
        metrics.publish_inference_routing(initial_snap.inference_routing.clone());
        let moq_relay = MoqRelay::new(MoqRelayConfig::default());
        let next_request_id = Arc::new(AtomicU64::new(1));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (force_cancel_tx, force_cancel_rx) = watch::channel(false);
        let (hc_tx, hc_rx) = watch::channel(false);
        let (stream_reload_tx, stream_reload_rx) = watch::channel(initial_snap.generation);
        let (telemetry_tx, telemetry_rx) = watch::channel(false);
        let initial_telemetry = if initial_snap.config.telemetry.enabled {
            let combined_rx = combine_shutdown_receivers(telemetry_rx, shutdown_rx.clone());
            Some(Arc::new(TelemetryRuntime::new(
                initial_snap.config.telemetry.clone(),
                combined_rx,
            )?))
        } else {
            None
        };
        let telemetry = Arc::new(ArcSwap::from_pointee(initial_telemetry));
        let mut inherited_tcp = take_systemd_tcp_listeners().map_err(|source| Error::Io {
            context: "adopting systemd socket-activation TCP listeners".into(),
            source,
        })?;
        let mut tasks = JoinSet::new();
        if let Some(log) = &metrics.audit_log
            && let Some(interval) = log.maintenance_interval()
        {
            tasks.spawn(Arc::clone(log).maintain(interval, shutdown_rx.clone()));
        }
        let mut bound = Vec::with_capacity(self.listeners.len());
        let mut quic_endpoints = HashMap::new();
        let handshake_handle = self.handshake_pool.as_ref().and_then(HandshakePool::handle);
        let inline_crypto_pace = Arc::new(Semaphore::new(
            tokio::runtime::Handle::current()
                .metrics()
                .num_workers()
                .max(1),
        ));

        for listener in self.listeners {
            let tcp = if let Some(adopted) = inherited_tcp.remove(&listener.id) {
                tracing::info!(
                    listener_id = %listener.id,
                    "adopted inherited systemd TCP listener file descriptor"
                );
                adopted
            } else {
                bind_tcp_listener_with_options(listener.bind, &listener.socket_options).map_err(
                    |source| Error::Io {
                        context: format!("binding listener '{}' on {}", listener.id, listener.bind),
                        source,
                    },
                )?
            };
            let local_addr = tcp.local_addr().map_err(|source| Error::Io {
                context: format!("reading local_addr for listener '{}'", listener.id),
                source,
            })?;

            let quic_local_addr = if listener.enable_http3
                && let Some(live_tls) = initial_snap.listener_tls.get(&listener.id)
                && let Some(qcfg) = live_tls.quic_server_config.clone()
            {
                let ep_cfg = build_quic_endpoint_config()?;
                // Prefer exact same IP:port as TCP listener; if ephemeral port 0 was requested
                // and UDP port happens to be occupied, fall back to `ip:0`.
                let udp_socket = match std::net::UdpSocket::bind(local_addr) {
                    Ok(sock) => sock,
                    Err(_) if listener.bind.port() == 0 => std::net::UdpSocket::bind(
                        SocketAddr::new(local_addr.ip(), 0),
                    )
                    .map_err(|source| Error::Io {
                        context: format!(
                            "binding ephemeral UDP socket for HTTP/3 listener '{}'",
                            listener.id
                        ),
                        source,
                    })?,
                    Err(source) => {
                        return Err(Error::Io {
                            context: format!(
                                "binding UDP socket for HTTP/3 listener '{}' on {local_addr}",
                                listener.id
                            ),
                            source,
                        });
                    }
                };
                let quic_addr = udp_socket.local_addr().map_err(|source| Error::Io {
                    context: format!(
                        "reading UDP local_addr for HTTP/3 listener '{}'",
                        listener.id
                    ),
                    source,
                })?;
                let endpoint = quinn::Endpoint::new(
                    ep_cfg,
                    activate.is_none().then_some(qcfg),
                    udp_socket,
                    Arc::new(quinn::TokioRuntime),
                )
                .map_err(|source| Error::Io {
                    context: format!("starting QUIC endpoint for listener '{}'", listener.id),
                    source,
                })?;
                quic_endpoints.insert(listener.id.clone(), endpoint.clone());

                let h3_ctx = H3ListenerContext {
                    id: listener.id.clone(),
                    local_addr: quic_addr,
                    snapshot: Arc::clone(&self.snapshot),
                    handler: self.handler.clone(),
                    metrics: Arc::clone(&metrics),
                    next_request_id: Arc::clone(&next_request_id),
                    conn_permits: Arc::clone(&conn_permits),
                    handshake_permits: Arc::clone(&handshake_permits),
                    telemetry: Arc::clone(&telemetry),
                    moq_relay: Arc::clone(&moq_relay),
                    force_cancel: force_cancel_rx.clone(),
                };
                spawn_when_active(
                    &mut tasks,
                    policy_activation.as_ref(),
                    run_h3_listener_loop(endpoint, h3_ctx, shutdown_rx.clone()),
                );
                Some(quic_addr)
            } else {
                None
            };

            bound.push(BoundListener {
                id: listener.id.clone(),
                local_addr,
                tls_enabled: listener.tls_enabled,
                quic_local_addr,
            });

            let ctx = ListenerLoopContext {
                plain: None,
                listener_slot: 0,
                id: listener.id.clone(),
                local_addr,
                quic_port: quic_local_addr.map(|a| a.port()),
                snapshot: Arc::clone(&self.snapshot),
                handler: self.handler.clone(),
                metrics: Arc::clone(&metrics),
                next_request_id: Arc::clone(&next_request_id),
                conn_permits: Arc::clone(&conn_permits),
                handshake_permits: Arc::clone(&handshake_permits),
                inline_crypto_pace: Arc::clone(&inline_crypto_pace),
                handshake_handle: handshake_handle.clone(),
                acme_challenges: Arc::clone(&self.acme_challenges),
                telemetry: Arc::clone(&telemetry),
                force_cancel: force_cancel_rx.clone(),
            };
            #[cfg(unix)]
            if let Some(unix_path) = listener.unix_bind {
                let (unix_listener, cleanup) =
                    bind_client_unix_listener(&unix_path, listener.unix_mode)?;
                let u_ctx = ctx.clone();
                spawn_when_active(
                    &mut tasks,
                    policy_activation.as_ref(),
                    run_unix_listener_loop(unix_listener, cleanup, u_ctx, shutdown_rx.clone()),
                );
            }
            #[cfg(not(unix))]
            if let Some(unix_path) = listener.unix_bind {
                tracing::warn!(
                    listener_id = %listener.id,
                    path = %unix_path.display(),
                    "unix_bind listener ignored on non-Unix platform"
                );
            }
            spawn_when_active(
                &mut tasks,
                policy_activation.as_ref(),
                run_listener_loop(tcp, ctx, shutdown_rx.clone()),
            );
        }

        let mut bound_streams = Vec::with_capacity(self.stream_listeners.len());
        let stream_hs_timeout =
            Duration::from_millis(initial_snap.config.limits.tls_handshake_timeout_ms);
        for sl in self.stream_listeners {
            match sl.protocol {
                StreamProtocol::Tcp => {
                    let tcp = bind_tcp_listener_with_options(sl.bind, &sl.socket_options).map_err(
                        |source| Error::Io {
                            context: format!(
                                "binding TCP stream listener '{}' on {}",
                                sl.id, sl.bind
                            ),
                            source,
                        },
                    )?;
                    let local_addr = tcp.local_addr().map_err(|source| Error::Io {
                        context: format!("reading local_addr for stream listener '{}'", sl.id),
                        source,
                    })?;
                    bound_streams.push(BoundStreamListener {
                        id: sl.id.clone(),
                        local_addr,
                        protocol: StreamProtocol::Tcp,
                        tls_enabled: sl.tls_enabled,
                        ssl_preread: sl.ssl_preread,
                    });
                    let sctx = StreamListenerContext {
                        id: sl.id,
                        local_addr,
                        plane: Arc::clone(&self.stream_plane),
                        metrics: Arc::clone(&metrics),
                        conn_permits: Arc::clone(&conn_permits),
                        handshake_permits: Arc::clone(&handshake_permits),
                        tls_handshake_timeout: stream_hs_timeout,
                        reload_rx: stream_reload_rx.clone(),
                        force_cancel: force_cancel_rx.clone(),
                    };
                    spawn_when_active(
                        &mut tasks,
                        policy_activation.as_ref(),
                        run_tcp_stream_listener(tcp, sctx, shutdown_rx.clone()),
                    );
                }
                StreamProtocol::Udp => {
                    let udp = tokio::net::UdpSocket::bind(sl.bind)
                        .await
                        .map_err(|source| Error::Io {
                            context: format!(
                                "binding UDP stream listener '{}' on {}",
                                sl.id, sl.bind
                            ),
                            source,
                        })?;
                    let local_addr = udp.local_addr().map_err(|source| Error::Io {
                        context: format!("reading local_addr for UDP stream listener '{}'", sl.id),
                        source,
                    })?;
                    bound_streams.push(BoundStreamListener {
                        id: sl.id.clone(),
                        local_addr,
                        protocol: StreamProtocol::Udp,
                        tls_enabled: false,
                        ssl_preread: false,
                    });
                    let sctx = StreamListenerContext {
                        id: sl.id,
                        local_addr,
                        plane: Arc::clone(&self.stream_plane),
                        metrics: Arc::clone(&metrics),
                        conn_permits: Arc::clone(&conn_permits),
                        handshake_permits: Arc::clone(&handshake_permits),
                        tls_handshake_timeout: stream_hs_timeout,
                        reload_rx: stream_reload_rx.clone(),
                        force_cancel: force_cancel_rx.clone(),
                    };
                    spawn_when_active(
                        &mut tasks,
                        policy_activation.as_ref(),
                        run_udp_stream_listener(udp, sctx, shutdown_rx.clone()),
                    );
                }
            }
        }

        // Perform an immediate initial DNS SRV resolve for any SRV-backed upstreams with empty
        // static endpoint lists so the very first request succeeds without waiting for a tick.
        for up in initial_snap.upstreams.values() {
            if lease.is_none()
                && up.srv_discovery.is_some()
                && up.pool.endpoints().is_empty()
                && let Err(err) = up.refresh_srv_once().await
            {
                tracing::warn!(upstream = %up.id, error = %err, "initial DNS SRV resolution failed; background refresher will retry");
            }
        }

        let controller = Arc::new(ReloadController {
            snapshot: Arc::clone(&self.snapshot),
            aegis_policy: self.aegis_policy,
            signed_policy_lease: lease,
            policy_instance,
            config_instance,
            policy_activation: policy_activation.clone(),
            stream_plane: Arc::clone(&self.stream_plane),
            stream_reload_tx,
            cache_scope_id: self.cache_scope_id,
            has_proxy_handler: self.handler.is_some(),
            quic_endpoints,
            listener_topology: self.listener_topology,
            stream_topology: self.stream_topology,
            in_memory: self.in_memory,
            acme_challenges: Arc::clone(&self.acme_challenges),
            metrics: Arc::clone(&metrics),
            telemetry: Arc::clone(&telemetry),
            telemetry_shutdown_tx: Arc::new(Mutex::new(telemetry_tx)),
            server_shutdown_rx: shutdown_rx.clone(),
            hc_shutdown_tx: Arc::new(Mutex::new(hc_tx)),
            reload_lock: Arc::new(tokio::sync::Mutex::new(())),
            disk_reader: Arc::new(tokio::sync::Mutex::new(())),
            signal_reload: Arc::new(tokio::sync::Mutex::new(())),
            acme_sync_lock: tokio::sync::Mutex::new(()),
        });

        // Spawn immediate + periodic ACME issuance/renewal supervisor with exponential backoff on
        // failure so fresh deployments issue certificates right after challenge listeners bind (C-1).
        if !initial_snap.config.acme.is_empty() {
            let acme_ctrl = Arc::clone(&controller);
            spawn_when_active(
                &mut tasks,
                policy_activation.as_ref(),
                run_acme_renewal_loop(Duration::from_secs(3600), shutdown_rx.clone(), move || {
                    let ctrl = Arc::clone(&acme_ctrl);
                    async move {
                        match ctrl.sync_acme_certificates().await {
                            Ok(_) => true,
                            Err(err) => {
                                tracing::warn!(
                                    reason = err.log_code(),
                                    "background ACME issuance/renewal cycle failed; retrying with backoff"
                                );
                                false
                            }
                        }
                    }
                }),
            );
        }

        let (bound_admin, pending_admin_token) = if let Some(admin_ep) = &initial_snap.config.admin
        {
            let (bound, token) = prepare_admin_server(
                admin_ep,
                Arc::clone(&controller),
                Arc::clone(&metrics),
                self.config_path,
                &mut tasks,
                shutdown_rx.clone(),
                activate.is_some(),
            )
            .await?;
            (Some(bound), token)
        } else {
            (None, None)
        };

        if let Some((policy, lease)) = self
            .signed_policy
            .as_ref()
            .zip(controller.signed_policy_lease.as_ref())
        {
            if let Some(report) = &self.startup_policy {
                // This audit is a precondition for activation, with no active generation yet.
                report
                    .record(&metrics, "startup_preparation", 0)
                    .await
                    .map_err(|_| Error::AegisAuditUnavailable {
                        active_generation: None,
                    })?;
            }
            // Commit and publish credentials synchronously before opening the request gates.
            policy.commit_startup(lease).map_err(Error::SignedPolicy)?;
            if let Some(token) = pending_admin_token {
                token.publish()?;
            }
            for (id, endpoint) in &controller.quic_endpoints {
                let config = initial_snap
                    .listener_tls
                    .get(id)
                    .and_then(|tls| tls.quic_server_config.clone());
                endpoint.set_server_config(config);
            }
            if let Some(activate) = activate {
                activate.send_replace(true);
            }
            tracing::info!(policy = ?policy.identity(), reason = "policy_signature_verified", "activated signed Aegis Guard policy");
        }
        if initial_snap.config_sha256.is_some()
            && let (Some(log), Some(instance)) = (&metrics.audit_log, &controller.config_instance)
        {
            let mut event = crate::audit_log::AuditEvent::local_configuration(
                "local_process",
                "server_startup",
                "activate_configuration",
            );
            event.generation = initial_snap.generation;
            event.target_id = Some(instance.clone());
            event.result = "succeeded";
            event.reason = "completed";
            // Activation has already occurred. The audit writer counts and reports failures.
            let _ = log.append_mutation(event).await;
        }
        spawn_generation_upstream_tasks(&initial_snap, &metrics, hc_rx, shutdown_rx);

        Ok(ServerHandle {
            conn_permits,
            bound,
            bound_streams,
            bound_admin,
            controller,
            shutdown_tx,
            force_cancel_tx,
            shutdown_timeout: Duration::from_millis(
                initial_snap.config.server.graceful_shutdown_timeout_ms,
            ),
            metrics,
            moq_relay,
            tasks,
            handshake_pool: self.handshake_pool,
        })
    }
}

async fn finish_local_reload(
    audit: Option<LocalReloadAudit>,
    outcome: Result<ReloadOutcome, ReloadFailure>,
) -> Result<ReloadOutcome, ReloadFailure> {
    let Some(LocalReloadAudit { journal, mut event }) = audit else {
        return outcome;
    };
    match &outcome {
        Ok(outcome) => {
            event.generation = outcome.generation;
            event.result = "succeeded";
            event.reason = "completed";
        }
        Err(failure) => event.record_reload_failure(failure),
    }
    // Intent or policy audit already failed. Preserve the known pre-publication
    // rejection and avoid attempting a second write to the unavailable journal.
    if event.reason == "audit_unavailable" {
        return outcome;
    }
    let active_generation = event.generation;
    let published = !outcome.as_ref().is_err_and(|failure| !failure.published);
    journal
        .append_mutation(event)
        .await
        .map_err(|_| ReloadFailure {
            published,
            active_generation,
            error: Error::ReloadAuditCompletionFailed {
                published,
                active_generation,
            },
        })?;
    outcome
}

async fn wait_policy_activation(activation: Option<watch::Receiver<bool>>) -> bool {
    match activation {
        Some(mut activation) => activation.wait_for(|active| *active).await.is_ok(),
        None => true,
    }
}

fn spawn_when_active(
    tasks: &mut JoinSet<()>,
    activation: Option<&watch::Receiver<bool>>,
    listener: impl Future<Output = ()> + Send + 'static,
) {
    if let Some(rx) = activation.cloned() {
        tasks.spawn(async move {
            if wait_policy_activation(Some(rx)).await {
                listener.await;
            }
        });
    } else {
        tasks.spawn(listener);
    }
}

#[derive(Clone)]
struct ListenerLoopContext {
    plain: Option<Arc<ConnRuntime>>,
    listener_slot: usize,
    id: String,
    local_addr: SocketAddr,
    quic_port: Option<u16>,
    snapshot: Arc<ArcSwap<DataPlaneSnapshot>>,
    handler: Option<Arc<dyn ErasedProxyHandler>>,
    metrics: Arc<ServerMetrics>,
    next_request_id: Arc<AtomicU64>,
    conn_permits: Arc<Semaphore>,
    handshake_permits: Arc<Semaphore>,
    inline_crypto_pace: Arc<Semaphore>,
    handshake_handle: Option<tokio::runtime::Handle>,
    acme_challenges: Arc<AcmeChallengeStore>,
    telemetry: Arc<ArcSwap<Option<Arc<TelemetryRuntime>>>>,
    force_cancel: watch::Receiver<bool>,
}

struct AcceptedSetup {
    generation: u64,
    tcp_nodelay: bool,
    idle_timeout: Duration,
    hs_timeout: Duration,
    hdr_timeout: Duration,
    proxy_trust: Option<Arc<Vec<IpNet>>>,
    ja4_enabled: bool,
    tls: Option<HandshakeSetup>,
    runtime: Arc<ConnRuntime>,
}

struct HandshakeSetup {
    acceptor: TlsAcceptor,
    permits: Arc<Semaphore>,
    inline_crypto_pace: Arc<Semaphore>,
    handle: Option<tokio::runtime::Handle>,
}

impl ListenerLoopContext {
    // Resolve the listener, TLS and trust policy from one snapshot. No
    // snapshot guard escapes this synchronous call.
    fn prepare(&mut self) -> Option<AcceptedSetup> {
        let snap = self.snapshot.load();
        let listeners = &snap.config.listeners;
        if listeners
            .get(self.listener_slot)
            .is_none_or(|cfg| cfg.id != self.id)
        {
            self.listener_slot = listeners.iter().position(|cfg| cfg.id == self.id)?;
        }
        let cfg = &listeners[self.listener_slot];
        let live = snap.listener_tls.get(&self.id);
        // Plain connections share only listener-stable data and the live
        // ArcSwap, never per-peer data, the config, or a TLS generation.
        let runtime = if let (None, Some(plain)) = (live, &self.plain) {
            Arc::clone(plain)
        } else {
            let rt = Arc::new(ConnRuntime {
                listener_id: self.id.clone(),
                local_addr: self.local_addr,
                snapshot: Arc::clone(&self.snapshot),
                handler: self.handler.clone(),
                metrics: Arc::clone(&self.metrics),
                next_request_id: Arc::clone(&self.next_request_id),
                tls_resolver: live.map(|v| (Arc::clone(&v.resolver), v.strict_sni)),
                tls_crypto_identity: live.map(|v| v.crypto_identity),
                tls_policy_kind: live.map(|v| v.policy_kind),
                quic_port: self.quic_port,
                acme_challenges: Some(Arc::clone(&self.acme_challenges)),
                telemetry: Arc::clone(&self.telemetry),
                force_cancel: self.force_cancel.clone(),
            });
            if live.is_none() {
                self.plain = Some(Arc::clone(&rt));
            }
            rt
        };
        let limits = &snap.config.limits;
        Some(AcceptedSetup {
            generation: snap.generation,
            tcp_nodelay: cfg.socket_options.tcp_nodelay,
            idle_timeout: Duration::from_millis(limits.idle_timeout_ms),
            hs_timeout: Duration::from_millis(limits.tls_handshake_timeout_ms),
            hdr_timeout: Duration::from_millis(limits.header_read_timeout_ms),
            proxy_trust: cfg
                .proxy_protocol
                .then(|| Arc::clone(&snap.trusted_proxies)),
            ja4_enabled: cfg.enable_ja4,
            tls: live.map(|v| HandshakeSetup {
                acceptor: v.acceptor.clone(),
                permits: Arc::clone(&self.handshake_permits),
                inline_crypto_pace: Arc::clone(&self.inline_crypto_pace),
                handle: self.handshake_handle.clone(),
            }),
            runtime,
        })
    }
}

pub(crate) struct ConnRuntime {
    pub(crate) listener_id: String,
    pub(crate) local_addr: SocketAddr,
    pub(crate) snapshot: Arc<ArcSwap<DataPlaneSnapshot>>,
    pub(crate) handler: Option<Arc<dyn ErasedProxyHandler>>,
    pub(crate) metrics: Arc<ServerMetrics>,
    pub(crate) next_request_id: Arc<AtomicU64>,
    pub(crate) tls_resolver: Option<(Arc<GateAegisCertResolver>, bool)>,
    pub(crate) tls_crypto_identity: Option<[u8; 32]>,
    pub(crate) tls_policy_kind: Option<TlsProfileKind>,
    pub(crate) quic_port: Option<u16>,
    pub(crate) acme_challenges: Option<Arc<AcmeChallengeStore>>,
    pub(crate) telemetry: Arc<ArcSwap<Option<Arc<TelemetryRuntime>>>>,
    pub(crate) force_cancel: watch::Receiver<bool>,
}

fn combine_shutdown_receivers(
    mut a: watch::Receiver<bool>,
    mut b: watch::Receiver<bool>,
) -> watch::Receiver<bool> {
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        tokio::select! {
            () = wait_shutdown(&mut a) => {}
            () = wait_shutdown(&mut b) => {}
            () = tx.closed() => return,
        }
        let _ = tx.send(true);
    });
    rx
}

pub(crate) async fn wait_shutdown(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|&is_shutdown| is_shutdown).await;
}

async fn run_listener_loop(
    tcp: TcpListener,
    mut ctx: ListenerLoopContext,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut conn_tasks = JoinSet::new();
    let mut accept_burst: u8 = 0;
    loop {
        tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown) => {
                break;
            }
            Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {
                accept_burst = 0;
            }
            accept_res = tcp.accept() => {
                let (stream, peer_addr) = match accept_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        accept_burst = 0;
                        tracing::warn!(listener_id = %ctx.id, error = %err, "TCP accept failed; backing off");
                        tokio::select! {
                            () = wait_shutdown(&mut shutdown) => break,
                            () = tokio::time::sleep(Duration::from_millis(50)) => continue,
                        }
                    }
                };

                let Ok(conn_permit) = Arc::clone(&ctx.conn_permits).try_acquire_owned() else {
                    ctx.metrics.inc_connection_shed();
                    ctx.metrics.security("tcp", &ctx.id, ctx.snapshot.load().generation, Some(peer_addr.ip())).limit("connection_limit");
                    drop(stream);
                    continue;
                };
                ctx.metrics.inc_connection_accepted();
                let Some(setup)=ctx.prepare() else { continue };
                let conn_shutdown = shutdown.clone();
                conn_tasks.spawn(async move {
                    let _conn_permit = conn_permit;
                    let _ = stream.set_nodelay(setup.tcp_nodelay);
                    handle_accepted_stream(stream, peer_addr, setup, conn_shutdown, read_tcp_proxy_header).await;
                });
                accept_burst = accept_burst.saturating_add(1);
                if accept_burst >= 4 {
                    accept_burst = 0;
                    tokio::task::yield_now().await;
                }
            }
        }
    }

    while conn_tasks.join_next().await.is_some() {}
}

async fn run_tls_handshake<S>(
    acceptor: TlsAcceptor,
    stream: S,
    deadline: tokio::time::Instant,
    handshake_handle: Option<tokio::runtime::Handle>,
    inline_crypto_pace: Arc<Semaphore>,
    hs_permit: OwnedSemaphorePermit,
) -> Result<Result<TlsStream<S>, std::io::Error>, tokio::time::error::Elapsed>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if let Some(handle) = handshake_handle {
        let fut = async move {
            let mut guard = AbortOnDrop(handle.spawn(async move {
                let _hs_permit = hs_permit;
                acceptor.accept(stream).await
            }));
            match (&mut guard.0).await {
                Ok(res) => res,
                Err(_) => Err(std::io::Error::other("crypto handshake task cancelled")),
            }
        };
        tokio::time::timeout_at(deadline, fut).await
    } else {
        // Split inline TLS handshakes into three phases so slow WAN clients never serialize
        // network reads while bursts of new PQC handshakes cooperatively yield to active HTTP/2
        // connections between synchronous key-exchange/signature steps:
        // 1. Concurrent non-blocking read of ClientHello (`LazyConfigAcceptor`, within
        //    `max_handshakes` without extra crypto serialization).
        // 2. Fair worker-bounded pacing only around synchronous `into_stream` crypto + yield.
        // 3. Concurrent non-blocking flush of ServerHello & read of Client Finished.
        let fut = async move {
            let _hs_permit = hs_permit;
            let start = tokio_rustls::LazyConfigAcceptor::new(
                tokio_rustls::rustls::server::Acceptor::default(),
                stream,
            )
            .await?;
            let accept_fut = {
                let _pace = inline_crypto_pace
                    .acquire()
                    .await
                    .map_err(|_| std::io::Error::other("inline handshake pacer closed"))?;
                let accept_fut = start.into_stream(Arc::clone(acceptor.config()));
                tokio::task::yield_now().await;
                accept_fut
            };
            accept_fut.await
        };
        tokio::time::timeout_at(deadline, fut).await
    }
}

/// Pure-safe `AsyncRead` + `AsyncWrite` adapter that replays peeked prefix bytes (e.g. a sniffed
/// TLS `ClientHello` for JA4 fingerprinting) seamlessly ahead of the underlying stream.
struct PrefixedIo<T> {
    prefix: Vec<u8>,
    pos: usize,
    inner: T,
}

impl<T> PrefixedIo<T> {
    fn new(inner: T, prefix: Vec<u8>) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for PrefixedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.pos += to_copy;
            if self.pos >= self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Reads the first TLS Handshake record (bounded to `MAX_JA4_CLIENT_HELLO_BYTES`) for JA4 + PQC
/// fingerprinting without losing any bytes — the returned buffer is replayed to `TlsAcceptor`.
async fn sniff_tls_client_hello_for_ja4<S: AsyncRead + Unpin>(
    stream: &mut S,
    deadline: tokio::time::Instant,
) -> Result<(Vec<u8>, Option<ClientHelloFingerprint>), std::io::Error> {
    tokio::time::timeout_at(deadline, async {
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).await?;
        let Some(total_len) = expected_tls_record_len(&header) else {
            return Ok((header.to_vec(), None));
        };
        if total_len > MAX_JA4_CLIENT_HELLO_BYTES {
            return Ok((header.to_vec(), None));
        }
        let mut record = vec![0u8; total_len];
        record[..5].copy_from_slice(&header);
        stream.read_exact(&mut record[5..]).await?;
        let fp = parse_client_hello_ja4(&record);
        Ok((record, fp))
    })
    .await
    .map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "JA4 ClientHello sniff timeout",
        )
    })?
}

#[cfg(unix)]
fn bind_client_unix_listener(
    path: &std::path::Path,
    mode: Option<u32>,
) -> Result<(tokio::net::UnixListener, crate::admin::UnixSocketPath), Error> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(Error::ConfigValidation(format!(
                    "unix_bind path '{}' already exists and is not a Unix domain socket",
                    path.display()
                )));
            }
            std::fs::remove_file(path).map_err(|source| Error::Io {
                context: format!("removing stale Unix listener socket '{}'", path.display()),
                source,
            })?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(Error::Io {
                context: format!("inspecting unix_bind path '{}'", path.display()),
                source,
            });
        }
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|source| Error::Io {
            context: format!("creating unix_bind parent dir '{}'", parent.display()),
            source,
        })?;
    }
    let listener = tokio::net::UnixListener::bind(path).map_err(|source| Error::Io {
        context: format!("binding Unix listener '{}'", path.display()),
        source,
    })?;
    let cleanup =
        crate::admin::UnixSocketPath::new(path.to_owned()).map_err(|source| Error::Io {
            context: "reading bound Unix listener metadata".into(),
            source,
        })?;
    let perms = mode.unwrap_or(0o660);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(perms)).map_err(|source| {
        Error::Io {
            context: format!("setting mode {perms:o} on '{}'", path.display()),
            source,
        }
    })?;
    Ok((listener, cleanup))
}

#[cfg(unix)]
async fn run_unix_listener_loop(
    listener: tokio::net::UnixListener,
    _cleanup: crate::admin::UnixSocketPath,
    mut ctx: ListenerLoopContext,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut conn_tasks = JoinSet::new();
    let synthetic_peer = SocketAddr::from(([127, 0, 0, 1], 0));
    loop {
        tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown) => break,
            Some(_) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {}
            accept_res = listener.accept() => {
                let (stream, _)=match accept_res {
                    Ok(pair)=>pair,
                    Err(err)=>{
                        tracing::warn!(listener_id=%ctx.id,error=%err,"Unix accept failed, backing off");
                        tokio::select! {
                            () = wait_shutdown(&mut shutdown) => break,
                            () = tokio::time::sleep(Duration::from_millis(50)) => continue,
                        }
                    }
                };
                let Ok(conn_permit) = Arc::clone(&ctx.conn_permits).try_acquire_owned() else {
                    ctx.metrics.inc_connection_shed();
                    drop(stream);
                    continue;
                };
                ctx.metrics.inc_connection_accepted();
                let Some(setup)=ctx.prepare() else { continue };
                let conn_shutdown = shutdown.clone();
                conn_tasks.spawn(async move {
                    let _conn_permit = conn_permit;

                    handle_accepted_stream(stream, synthetic_peer, setup, conn_shutdown, crate::proxy_protocol::read_proxy_protocol_header).await;
                });
            }
        }
    }
    while conn_tasks.join_next().await.is_some() {}
}

#[allow(clippy::too_many_lines)]
async fn handle_accepted_stream<S>(
    mut stream: S,
    peer_addr: SocketAddr,
    setup: AcceptedSetup,
    mut shutdown: watch::Receiver<bool>,
    read_header: impl AsyncFnOnce(&mut S) -> Result<ProxyProtocolHeader, ProxyProtocolError>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let AcceptedSetup {
        generation,
        idle_timeout,
        hs_timeout,
        hdr_timeout,
        proxy_trust,
        ja4_enabled,
        tls,
        runtime,
        ..
    } = setup;
    // Scan the accept-time trust list on this connection's task, not in
    // the listener loop. Drop it before reading any untrusted bytes.
    let mut effective_peer_addr = peer_addr;
    let security = runtime.metrics.security(
        "tcp",
        &runtime.listener_id,
        generation,
        Some(peer_addr.ip()),
    );
    if let Some(nets) = proxy_trust {
        if !nets.iter().any(|net| net.contains(peer_addr.ip())) {
            security.deny("proxy_peer_untrusted");
            return;
        }
        drop(nets);
        let pp_res = tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown) => return,
            res = tokio::time::timeout(hdr_timeout, read_header(&mut stream)) => res,
        };
        match pp_res {
            Ok(Ok(hdr)) => {
                if let Some(src) = hdr.source {
                    effective_peer_addr = src;
                }
            }
            Ok(Err(_)) => {
                security.deny("proxy_header_invalid");
                return;
            }
            Err(_) => {
                security.deny("proxy_header_timeout");
                return;
            }
        }
    }

    let security = crate::security_log::SecurityContext {
        source_ip: Some(effective_peer_addr.ip()),
        ..security
    };
    if let Some(HandshakeSetup {
        acceptor,
        permits: handshake_permits,
        inline_crypto_pace,
        handle: handshake_handle,
    }) = tls
    {
        let Some((resolver, _)) = &runtime.tls_resolver else {
            return;
        };
        let Ok(hs_permit) = handshake_permits.try_acquire_owned() else {
            runtime.metrics.inc_handshake_shed();
            security.limit("tls_handshake_concurrency_limit");
            return;
        };
        let hs_started = Instant::now();
        let hs_deadline = tokio::time::Instant::now() + hs_timeout;
        if ja4_enabled {
            let (peeked, ja4_fp) = tokio::select! {
                biased;
                () = wait_shutdown(&mut shutdown) => return,
                res = sniff_tls_client_hello_for_ja4(&mut stream, hs_deadline) => {
                    match res {
                        Ok(pair) => pair,
                        Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {
                            runtime.metrics.inc_handshake_timed_out();
                            security.deny("tls_client_hello_timeout");
                            return;
                        }
                        Err(_) => {
                            runtime.metrics.inc_handshake_failed();
                            security.deny("tls_client_hello_invalid");
                            return;
                        }
                    }
                }
            };
            let prefixed = PrefixedIo::new(stream, peeked);
            let tls_stream = tokio::select! {
                biased;
                () = wait_shutdown(&mut shutdown) => return,
                res = run_tls_handshake(acceptor, prefixed, hs_deadline, handshake_handle, inline_crypto_pace, hs_permit) => {
                    match res {
                        Ok(Ok(s)) => s,
                        Ok(Err(err)) => {
                            runtime.metrics.inc_handshake_failed();
                            security.deny(crate::security_log::tls_rejection(&err));
                            return;
                        }
                        Err(_) => {
                            runtime.metrics.inc_handshake_timed_out();
                            security.deny("tls_handshake_timeout");
                            return;
                        }
                    }
                }
            };
            let mut tls_info = NegotiatedTlsInfo::from_server_connection(
                tls_stream.get_ref().1,
                Some(resolver.as_ref()),
            );
            if let Some(fp) = ja4_fp {
                tls_info.apply_client_hello_fingerprint(fp);
            }
            runtime
                .metrics
                .observe_tls_handshake_duration(hs_started.elapsed());
            runtime.metrics.record_handshake_success(&tls_info);
            let conn_info = ConnectionInfo {
                listener_id: runtime.listener_id.clone(),
                local_addr: runtime.local_addr,
                peer_addr: effective_peer_addr,
                tls: Some(tls_info),
            };
            // Indirection limits the size of the HTTP driver variant of the shared
            // accept future. The smaller handshake variant still lives inline.
            let bounded_io = IdleTimeoutIo::new(Box::new(tls_stream), idle_timeout);
            serve_http_io(bounded_io, conn_info, runtime, shutdown).await;
        } else {
            let tls_stream = tokio::select! {
                biased;
                () = wait_shutdown(&mut shutdown) => {
                    return;
                }
                res = run_tls_handshake(acceptor, stream, hs_deadline, handshake_handle, inline_crypto_pace, hs_permit) => {
                    match res {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(err)) => {
                            runtime.metrics.inc_handshake_failed();
                            security.deny(crate::security_log::tls_rejection(&err));
                            return;
                        }
                        Err(_) => {
                            runtime.metrics.inc_handshake_timed_out();
                            security.deny("tls_handshake_timeout");
                            return;
                        }
                    }
                }
            };

            let tls_info = NegotiatedTlsInfo::from_server_connection(
                tls_stream.get_ref().1,
                Some(resolver.as_ref()),
            );
            runtime
                .metrics
                .observe_tls_handshake_duration(hs_started.elapsed());
            runtime.metrics.record_handshake_success(&tls_info);
            let conn_info = ConnectionInfo {
                listener_id: runtime.listener_id.clone(),
                local_addr: runtime.local_addr,
                peer_addr: effective_peer_addr,
                tls: Some(tls_info),
            };
            let bounded_io = IdleTimeoutIo::new(Box::new(tls_stream), idle_timeout);
            serve_http_io(bounded_io, conn_info, runtime, shutdown).await;
        }
    } else {
        let conn_info = ConnectionInfo {
            listener_id: runtime.listener_id.clone(),
            local_addr: runtime.local_addr,
            peer_addr: effective_peer_addr,
            tls: None,
        };
        let bounded_io = IdleTimeoutIo::new(stream, idle_timeout);
        serve_http_io(bounded_io, conn_info, runtime, shutdown).await;
    }
}

struct HttpConnection {
    info: ConnectionInfo,
    upgraded: AtomicBool,
    framing_security: Option<Arc<ConnRuntime>>,
}

fn wants_http2(conn_info: &ConnectionInfo) -> Option<bool> {
    match conn_info.tls.as_ref().and_then(|tls| tls.alpn.as_deref()) {
        Some("h2") => Some(true),
        Some("http/1.1") | None => Some(false),
        Some(_) => None,
    }
}

#[allow(clippy::too_many_lines)]
async fn serve_http_io<I>(
    mut io: IdleTimeoutIo<I>,
    conn_info: ConnectionInfo,
    runtime: Arc<ConnRuntime>,
    mut shutdown: watch::Receiver<bool>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(use_http2) = wants_http2(&conn_info) else {
        if conn_info.tls.as_ref().and_then(|tls| tls.alpn.as_deref()) != Some("acme-tls/1") {
            runtime
                .metrics
                .security(
                    "tcp",
                    &runtime.listener_id,
                    runtime.snapshot.load().generation,
                    Some(conn_info.peer_addr.ip()),
                )
                .deny("tls_alpn_unsupported");
        }
        return;
    };

    // Clone limits and listener HTTP/2 tuning in a narrow scope so retired `DataPlaneSnapshot`s
    // are never pinned across the full lifetime of long-lived H1 keep-alive / H2 connections.
    let (limits, h2_tuning) = {
        let snap = runtime.snapshot.load();
        let h2 = snap
            .config
            .listeners
            .iter()
            .find(|l| l.id == runtime.listener_id)
            .map(|l| l.http2.clone())
            .unwrap_or_default();
        (snap.config.limits.clone(), h2)
    };

    let connection = Arc::new(HttpConnection {
        info: conn_info,
        upgraded: AtomicBool::new(false),
        framing_security: (!use_http2 && runtime.metrics.security_log.is_some())
            .then(|| Arc::clone(&runtime)),
    });
    if !use_http2 {
        io.framing = Some((Arc::clone(&connection), framing::Framing::default()));
    }
    let io = TokioIo::new(io);
    let svc_force_cancel = runtime.force_cancel.clone();
    let svc = service_fn(move |raw_req: Request<hyper::body::Incoming>| {
        let runtime = Arc::clone(&runtime);
        let connection = Arc::clone(&connection);
        let req_force_cancel = svc_force_cancel.clone();
        async move {
            let conn_info = &connection.info;
            let connect = raw_req.method() == Method::CONNECT;
            let max_body = runtime.snapshot.load().config.limits.max_body_bytes;
            let (parts, incoming) = raw_req.into_parts();
            let req = Request::from_parts(parts, RequestBody::from_incoming(incoming, max_body));
            let mut resp = Box::pin(dispatch_http_request(
                conn_info,
                &runtime,
                req,
                req_force_cancel,
            ))
            .await;
            if !use_http2
                && (resp.status() == StatusCode::SWITCHING_PROTOCOLS
                    || (connect && resp.status().is_success()))
            {
                connection.upgraded.store(true, Ordering::Release);
            }
            // Advertise HTTP/3 via RFC 7838 `Alt-Svc` on authoritative TCP HTTPS responses when
            // HTTP/3 is active (never on 1xx, 400, or 421 Misdirected Request, L-2).
            let status = resp.status();
            if conn_info.tls.is_some()
                && !status.is_informational()
                && status != StatusCode::BAD_REQUEST
                && status != StatusCode::MISDIRECTED_REQUEST
                && let Some(port) = runtime.quic_port
                && !resp.headers().contains_key("alt-svc")
                && let Ok(val) = HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400"))
            {
                resp.headers_mut()
                    .insert(http::header::HeaderName::from_static("alt-svc"), val);
            }
            runtime.metrics.record_response_status(resp.status());
            Ok::<_, core::convert::Infallible>(resp)
        }
    });

    // Direct Hyper H1 / H2 builders (P0-2): bypass `hyper_util::auto::Builder` so HTTP/1.1
    // keep-alive connections do not suffer `AutoHttpBuilder`'s 16 KiB write-buffer cap or extra
    // protocol-sniffing wrapper overhead.
    if use_http2 {
        // Intentionally omit automatic HTTP/2 `keep_alive_interval` PING frames so idle HTTP/2
        // connections cannot self-refresh `IdleTimeoutIo` and hold `max_connections` slots forever.
        // Enable RFC 8441 Extended CONNECT protocol so HTTP/2 WebSockets work seamlessly.
        let mut h2 = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
        h2.timer(TokioTimer::new())
            .enable_connect_protocol()
            .max_concurrent_streams(limits.h2_max_concurrent_streams)
            .max_header_list_size(u32::try_from(limits.max_header_bytes).unwrap_or(u32::MAX))
            .max_frame_size(h2_tuning.effective_max_frame_size())
            .max_send_buf_size(h2_tuning.effective_max_send_buf_size())
            .max_pending_accept_reset_streams(20)
            .max_local_error_reset_streams(256);
        if h2_tuning.adaptive_window {
            h2.adaptive_window(true);
        } else {
            h2.initial_stream_window_size(h2_tuning.effective_initial_stream_window_size())
                .initial_connection_window_size(
                    h2_tuning.effective_initial_connection_window_size(),
                );
        }
        let conn = h2.serve_connection(io, svc);
        tokio::pin!(conn);
        tokio::select! {
            biased;
            res = conn.as_mut() => {
                if let Err(err) = res {
                    tracing::debug!(error = %err, "HTTP/2 connection closed with error");
                }
            }
            () = wait_shutdown(&mut shutdown) => {
                conn.as_mut().graceful_shutdown();
                if let Err(err) = conn.await {
                    tracing::debug!(error = %err, "HTTP/2 connection closed during graceful drain");
                }
            }
        }
    } else {
        let mut h1 = hyper::server::conn::http1::Builder::new();
        h1.timer(TokioTimer::new())
            .header_read_timeout(Duration::from_millis(limits.header_read_timeout_ms))
            .max_buf_size(limits.max_header_bytes.max(65_536));
        // Hyper's H1 dispatcher embeds Option<Service::Future> in every connection, even
        // between requests. Keep the full proxy/cache dispatch state only while a request
        // is active. H2 already schedules each stream independently.
        let compact = service_fn(move |req| Box::pin(hyper::service::Service::call(&svc, req)));
        let conn = h1.serve_connection(io, compact).with_upgrades();
        tokio::pin!(conn);
        tokio::select! {
            biased;
            res = conn.as_mut() => {
                if let Err(err) = res {
                    tracing::debug!(error = %err, "HTTP/1.1 connection closed with error");
                }
            }
            () = wait_shutdown(&mut shutdown) => {
                conn.as_mut().graceful_shutdown();
                if let Err(err) = conn.await {
                    tracing::debug!(error = %err, "HTTP/1.1 connection closed during graceful drain");
                }
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn dispatch_http_request(
    conn_info: &ConnectionInfo,
    runtime: &ConnRuntime,
    raw_req: Request<RequestBody>,
    shutdown: watch::Receiver<bool>,
) -> Response<GateBody> {
    let req_started = Instant::now();
    let req_method = raw_req.method().clone();
    let req_protocol = match raw_req.version() {
        http::Version::HTTP_10 => "HTTP/1.0",
        http::Version::HTTP_2 => "HTTP/2.0",
        http::Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    };

    // Load the latest atomically published data-plane snapshot per request so hot reloads take
    // effect immediately even on long-lived HTTP/2, HTTP/3, and HTTP/1.1 keep-alive connections!
    let snap = runtime.snapshot.load_full();
    let security = runtime.metrics.security(
        "http",
        &runtime.listener_id,
        snap.generation,
        Some(conn_info.peer_addr.ip()),
    );
    let inference_config = snap.config.server.inference.as_ref();
    let max_body_bytes = snap.config.limits.max_body_bytes;
    let logging_active = snap
        .global_access_logger
        .as_ref()
        .is_some_and(|l| l.is_enabled())
        || !snap.route_access_loggers.is_empty();

    // 1. Strict RFC 9110/9112 Content-Length / Transfer-Encoding & size limit check.
    if let Err(rej) = validate_content_length(raw_req.headers(), max_body_bytes) {
        security.http("invalid_framing_or_body_limit", None, rej.status);
        let resp = simple_text_response(rej.status, rej.reason);
        return attach_early_error_log(
            resp,
            snap.global_access_logger.as_ref(),
            conn_info,
            "",
            &raw_req,
            req_protocol,
            req_started,
            inference_config.is_some(),
        );
    }

    // 2. Host / :authority validation (RFC 9110 / 9112 / 9113 / 9114).
    let host = match extract_and_validate_host(&raw_req) {
        Ok(host) => host,
        Err(rej) => {
            security.http("invalid_authority", None, rej.status);
            let resp = simple_text_response(rej.status, rej.reason);
            return attach_early_error_log(
                resp,
                snap.global_access_logger.as_ref(),
                conn_info,
                "",
                &raw_req,
                req_protocol,
                req_started,
                inference_config.is_some(),
            );
        }
    };

    // 3. TLS SNI / Host coalescing enforcement (`421 Misdirected Request`), verified against BOTH
    //    the connection's handshake-time resolver AND the latest hot-reloaded listener resolver,
    //    plus mTLS / TLS policy tightening checks so long-lived keep-alive/H2/H3 connections
    //    cannot bypass newly enabled/rotated client-CA trust roots or tightened PQC policies (H7).
    if let (Some(tls), Some((resolver, strict_sni))) = (&conn_info.tls, &runtime.tls_resolver) {
        if let Err(rej) = check_sni_host_coalescing(tls, &host, resolver.as_ref(), *strict_sni) {
            security.http("tls_sni_host_mismatch", None, rej.status);
            let resp = simple_text_response(rej.status, rej.reason);
            return attach_early_error_log(
                resp,
                snap.global_access_logger.as_ref(),
                conn_info,
                &host,
                &raw_req,
                req_protocol,
                req_started,
                inference_config.is_some(),
            );
        }
        if let Some(current_tls) = snap.listener_tls.get(&conn_info.listener_id) {
            let trust_or_policy_changed = runtime.tls_crypto_identity.is_some_and(|conn_cid| {
                current_tls.has_client_auth && current_tls.crypto_identity != conn_cid
            }) || runtime
                .tls_policy_kind
                .is_some_and(|conn_kind| conn_kind != current_tls.policy_kind);
            if trust_or_policy_changed {
                security.http("tls_policy_changed", None, StatusCode::MISDIRECTED_REQUEST);
                let resp = simple_text_response(
                    StatusCode::MISDIRECTED_REQUEST,
                    "TLS client authentication or security policy changed; reconnect required",
                );
                return attach_early_error_log(
                    resp,
                    snap.global_access_logger.as_ref(),
                    conn_info,
                    &host,
                    &raw_req,
                    req_protocol,
                    req_started,
                    inference_config.is_some(),
                );
            }
            if let Err(rej) = check_sni_host_coalescing(
                tls,
                &host,
                current_tls.resolver.as_ref(),
                current_tls.strict_sni,
            ) {
                security.http("tls_sni_host_mismatch", None, rej.status);
                let resp = simple_text_response(rej.status, rej.reason);
                return attach_early_error_log(
                    resp,
                    snap.global_access_logger.as_ref(),
                    conn_info,
                    &host,
                    &raw_req,
                    req_protocol,
                    req_started,
                    inference_config.is_some(),
                );
            }
        }
    }

    // 4. Canonical URL path validation (reject traversal / %2f / %5c / %00 / // / ..;).
    let initial_normalized_path = match validate_and_normalize_path(raw_req.uri().path()) {
        Ok(path) => path,
        Err(rej) => {
            security.http("invalid_request_path", None, rej.status);
            let resp = simple_text_response(rej.status, rej.reason);
            return attach_early_error_log(
                resp,
                snap.global_access_logger.as_ref(),
                conn_info,
                &host,
                &raw_req,
                req_protocol,
                req_started,
                inference_config.is_some(),
            );
        }
    };

    // Intercept RFC 8555 ACME HTTP-01 challenges (`GET /.well-known/acme-challenge/<token>`) on
    // plaintext HTTP listeners before HTTPS redirects or application routes run.
    if conn_info.tls.is_none()
        && raw_req.method() == Method::GET
        && let Some(challenges) = &runtime.acme_challenges
        && let Some(key_auth) = challenges.lookup_http01_for_path(&initial_normalized_path)
    {
        return http01_challenge_response(key_auth);
    }

    let initial_route = inference_config.and_then(|_| {
        snap.route_table
            .match_compiled(&conn_info.listener_id, &host, &initial_normalized_path)
    });
    let inference_target = inference_config
        .zip(initial_route)
        .is_some_and(|(config, route)| config.routes.contains_key(&route.id));
    let (req_ua, req_referer) = if logging_active {
        (
            raw_req
                .headers()
                .get(http::header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string(),
            if !inference_target && raw_req.headers().contains_key(http::header::REFERER) {
                "[redacted]"
            } else {
                ""
            },
        )
    } else {
        (String::new(), "")
    };
    let nginx_listener = snap.route_table.is_nginx_listener(&conn_info.listener_id);
    let orig_request_uri = if !inference_target
        && (nginx_listener || logging_active || raw_req.uri().query().is_some())
    {
        raw_req.uri().path_and_query().map_or_else(
            || initial_normalized_path.clone(),
            |pq| pq.as_str().to_string(),
        )
    } else {
        initial_normalized_path.clone()
    };
    let orig_http_host = raw_req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| raw_req.uri().authority().map(|a| a.as_str().to_string()));

    let continuity_config = &snap.config.server.continuity;
    let original_public = !continuity_config.is_empty()
        && crate::continuity::public_request(&raw_req, conn_info)
        && !snap
            .listener_tls
            .get(&conn_info.listener_id)
            .is_some_and(|listener| listener.has_client_auth);
    let original_upgrade =
        !continuity_config.is_empty() && crate::continuity::is_upgrade(raw_req.headers());
    let (mut parts, body) = raw_req.into_parts();
    parts.headers.remove(receipts::HEADER);
    if parts.uri.path() != initial_normalized_path {
        match rewrite_uri_path(&parts.uri, &initial_normalized_path) {
            Ok(canonical_uri) => parts.uri = canonical_uri,
            Err(rej) => {
                let resp = simple_text_response(rej.status, rej.reason);
                return attach_access_log_only(
                    resp,
                    snap.global_access_logger.as_ref(),
                    conn_info,
                    None,
                    &host,
                    &req_method,
                    parts.uri.path(),
                    &orig_request_uri,
                    req_protocol,
                    &req_ua,
                    req_referer,
                    &conn_info.peer_addr.ip().to_string(),
                    req_started,
                    None,
                );
            }
        }
    }
    let from_trusted_proxy = crate::http_sec::sanitize_route_headers(
        &mut parts.headers,
        conn_info.peer_addr.ip(),
        &snap.trusted_proxies,
        nginx_listener,
    );
    let client_ip = extract_rate_limit_client_ip(
        conn_info.peer_addr.ip(),
        from_trusted_proxy,
        &snap.trusted_proxies,
        &parts.headers,
    );
    let security = crate::security_log::SecurityContext {
        source_ip: Some(client_ip),
        ..security
    };
    let scheme_str = if conn_info.tls.is_some() {
        "https"
    } else {
        "http"
    };
    let has_any_vars_or_logs = logging_active
        || !snap.global_access_list.is_empty()
        || !snap.traffic_engine.is_empty()
        || !snap.config.server.add_headers.is_empty()
        || !snap.config.server.error_pages.is_empty();
    let mut remote_addr_str = if has_any_vars_or_logs {
        client_ip.to_string()
    } else {
        String::new()
    };
    let http_host_str = orig_http_host.unwrap_or_else(|| {
        if nginx_listener {
            String::new()
        } else {
            host.clone()
        }
    });
    let tls_protocol = conn_info
        .tls
        .as_ref()
        .and_then(|t| t.protocol_version)
        .map_or_else(String::new, |v| format!("{v:?}"));
    let tls_cipher = conn_info
        .tls
        .as_ref()
        .and_then(|t| t.cipher_suite)
        .map_or_else(String::new, |c| format!("{c:?}"));
    let tls_kx = conn_info
        .tls
        .as_ref()
        .and_then(|t| t.key_exchange_group)
        .map_or_else(String::new, |g| format!("{g:?}"));
    let tls_ja4 = conn_info
        .tls
        .as_ref()
        .and_then(|t| t.ja4.as_deref())
        .unwrap_or("");
    let tls_client_spiffe_id = conn_info
        .tls
        .as_ref()
        .and_then(|t| t.peer_spiffe_id.as_deref())
        .unwrap_or("");
    let telemetry_rt: Option<Arc<TelemetryRuntime>> =
        runtime.telemetry.load_full().as_ref().clone();
    let (trace_ctx, trace_start_ns): (Option<TraceContext>, u64) =
        if let Some(tel) = telemetry_rt.as_deref().filter(|t| t.is_enabled()) {
            let tc = tel.start_request_trace(&parts.headers);
            tc.inject_into_headers(&mut parts.headers);
            (Some(tc), now_unix_nanos())
        } else {
            (None, 0)
        };
    let incoming_xff = if nginx_listener {
        let values = parts
            .headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect::<Vec<_>>()
            .join(", ");
        (!values.is_empty()).then_some(values)
    } else if has_any_vars_or_logs {
        parts
            .headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    } else {
        None
    };
    let api_preflight_requested = !snap.config.server.api_access.is_empty()
        && crate::api_access::is_cors_preflight(&parts.method, &parts.headers);

    // 4b. Global IP/CIDR ACL check (`server.access_rules`).
    if !snap.global_access_list.is_empty() && !snap.global_access_list.is_allowed(client_ip) {
        security.http("global_acl", None, StatusCode::FORBIDDEN);
        let api_access = &snap.config.server.api_access;
        let protected_api_route = if api_access.is_empty() {
            None
        } else {
            snap.route_table
                .match_compiled(&conn_info.listener_id, &host, &initial_normalized_path)
                .filter(|route| api_access.contains_key(route.id.as_str()))
        };
        let api_cors_preflight = api_preflight_requested
            && protected_api_route.is_some_and(|route| {
                crate::router::build_matched_route(route, &initial_normalized_path)
                    .cors
                    .is_some()
            });
        let mut resp = simple_text_response(StatusCode::FORBIDDEN, "access denied");
        let vars = RequestVars {
            scheme: scheme_str,
            host: &host,
            http_host: &http_host_str,
            remote_addr: &remote_addr_str,
            uri: &initial_normalized_path,
            args: parts.uri.query().unwrap_or(""),
            request_uri: &orig_request_uri,
            x_forwarded_for: incoming_xff.as_deref(),
            tls_protocol: &tls_protocol,
            tls_cipher: &tls_cipher,
            tls_kx: &tls_kx,
            tls_ja4,
            tls_client_spiffe_id,
            custom_vars: None,
            req_headers: Some(&parts.headers),
        };
        if inference_target {
            preserve_inference_response_headers(resp.headers_mut());
        } else {
            resp = maybe_apply_error_page(
                resp,
                None,
                &snap,
                conn_info,
                runtime,
                &host,
                &req_method,
                &parts.headers,
                client_ip,
                &vars,
                from_trusted_proxy,
                shutdown.clone(),
                false,
                MAX_INTERNAL_REDIRECTS,
            )
            .await;
            if resp
                .extensions()
                .get::<NginxErrorPageHeadersApplied>()
                .is_none()
            {
                apply_global_acl_response_headers(
                    &mut resp,
                    &snap.config.server.add_headers,
                    protected_api_route.is_some(),
                    api_cors_preflight,
                    &vars,
                );
            }
        }
        resp.headers_mut().remove(receipts::HEADER);
        return attach_access_log_only(
            {
                if !snap.config.server.publication.is_empty()
                    && let Some(route) = snap.route_table.match_compiled(
                        &conn_info.listener_id,
                        &host,
                        &initial_normalized_path,
                    )
                    && snap
                        .config
                        .server
                        .publication
                        .contains_key(route.id.as_str())
                {
                    publication::prevent_storage(resp.headers_mut());
                }
                resp
            },
            snap.global_access_logger.as_ref(),
            conn_info,
            None,
            &host,
            &req_method,
            &initial_normalized_path,
            &orig_request_uri,
            req_protocol,
            &req_ua,
            req_referer,
            &remote_addr_str,
            req_started,
            None,
        );
    }

    // 5. Internal routing + rewrite/try_files dispatch loop (bounded by MAX_INTERNAL_REDIRECTS).
    // Capture the client's pre-rewrite public path & a per-request invalidation batch ONLY for
    // unsafe HTTP methods (`PUT`/`POST`/`DELETE`/`PATCH`) so relative `Location` headers resolve
    // against the public URL even after chained `last` / `try_files` / `break` transfers. Upstream
    // invalidations publish as one durable generation per cache ID (with contiguous cumulative
    // follow-up replay if `response_filter` adds genuinely new targets).
    let mut unsafe_inv_ctx =
        if req_method != Method::GET && req_method != Method::HEAD && req_method != Method::OPTIONS
        {
            let batch = crate::cache::DeferredUnsafeInvalidations::default();
            parts.extensions.insert(batch.clone());
            Some((initial_normalized_path.clone(), batch))
        } else {
            None
        };
    let mut current_path = initial_normalized_path;
    let mut receipt_phase = ReceiptPhase::NotSent;
    let mut final_args = String::new();
    let mut rewrite_break_args = None;
    let mut body_opt = Some(body);
    let mut nginx_body_validated = false;
    let mut conn_permit: Option<ConnPermit> = None;
    let mut req_accepted_enc: Option<AcceptedEncodings> = snap
        .config
        .server
        .compression
        .enabled
        .then(|| parse_accepted_encodings(&parts.headers));
    let mut route_cors: Option<Box<CorsConfig>> = None;
    let mut route_cors_preflight_handled = false;
    let mut api_cors_preflight = false;
    let mut route_media: Option<Box<MediaStreamingConfig>> = None;
    let mut route_cmcd: Option<Box<CmcdData>> = None;
    let mut route_priority: Option<Rfc9218Priority> = None;
    let mut route_limit_rate_override: Option<Option<u64>> = None;
    let req_origin_hdr: Option<String> = parts
        .headers
        .get(http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mut served_by_static_mount = false;
    let mut final_custom_vars: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let mut final_req_headers = http::HeaderMap::new();
    let mut error_page_headers_fallback: Option<http::HeaderMap> = None;
    let mut wasm_response_eligible = false;
    let mut publication_preview = false;
    let mut publication_method_denied = false;
    let mut skip_migrated_error_page = false;
    let mut redact_access_path = false;
    let mut dispatch_hop = 0;

    let (mut resp, response_route) = 'dispatch: {
        for hop in 0..=MAX_INTERNAL_REDIRECTS {
            dispatch_hop = hop;
            // An ACL, CORS preflight, auth rejection, or no-match on a later hop can finish
            // before variables are evaluated. Never reuse post-auth or custom variables from
            // a previous hop (L9).
            if hop != 0 {
                final_req_headers.clear();
                wasm_response_eligible = false;
                receipt_phase = ReceiptPhase::NotSent;
            }
            final_custom_vars.clear();
            route_limit_rate_override = None;
            let path_snapshot = current_path.clone();
            let matched = if hop == 0 && inference_config.is_some() {
                initial_route
            } else {
                snap.route_table
                    .match_compiled(&conn_info.listener_id, &host, &path_snapshot)
            };

            final_args.clear();
            final_args.push_str(parts.uri.query().unwrap_or(""));
            rewrite_break_args = None;

            if let Some(route) = matched {
                redact_access_path |= route.access_log.as_ref().is_some_and(|log| log.redact_path);
                let mut role_header = None;
                let m = crate::router::build_matched_route(route, &path_snapshot);
                let nginx = route.nginx.as_ref();
                let migrated_body_limit = nginx.and_then(|nginx| nginx.max_body_bytes);
                if let Some(route_limit) = migrated_body_limit {
                    let effective = body_opt
                        .as_ref()
                        .map_or(route_limit, |body| route_limit.min(body.max_bytes()));
                    if let Err(rej) = validate_content_length(&parts.headers, effective) {
                        if rej.status == StatusCode::PAYLOAD_TOO_LARGE
                            && matches!(
                                parts.version,
                                http::Version::HTTP_10 | http::Version::HTTP_11
                            )
                            && !parts.headers.contains_key(http::header::EXPECT)
                            && let Some(body) = body_opt.take()
                        {
                            // Closing with unread TCP data can reset the socket before the peer
                            // can read the 413. Drain a bounded amount without forwarding it or
                            // triggering 100-continue.
                            let linger = Duration::from_millis(250);
                            let mut drain_shutdown = shutdown.clone();
                            tokio::select! {
                                _ = tokio::time::timeout(linger, body.tighten(2 * 1024 * 1024).drain_with_idle_timeout(linger)) => {},
                                () = wait_shutdown(&mut drain_shutdown) => {},
                            }
                        }
                        break 'dispatch (
                            simple_text_response(rej.status, rej.reason),
                            Some(route),
                        );
                    }
                    // An unknown-length body already collected under an earlier location's
                    // limit must also fit a stricter location after an internal transfer.
                    if nginx_body_validated
                        && let Some(body) = &body_opt
                        && http_body::Body::size_hint(body).lower() > effective as u64
                    {
                        break 'dispatch (
                            simple_text_response(
                                StatusCode::PAYLOAD_TOO_LARGE,
                                "request body exceeds configured limit",
                            ),
                            Some(route),
                        );
                    }
                    body_opt = body_opt.take().map(|body| body.tighten(effective));
                }
                let publication_methods = snap.config.server.publication.get(m.id);
                if let Some(name) = publication_methods
                    .and_then(|methods| methods.get(parts.method.as_str()))
                    .and_then(|window| window.role_header.as_deref())
                {
                    role_header = Some(name);
                }
                let inference = inference_config
                    .and_then(|config| config.routes.get(m.id).map(|profile| (config, profile)));
                if inference.is_none()
                    && req_accepted_enc.is_none()
                    && m.compression.as_ref().is_some_and(|c| c.enabled)
                {
                    req_accepted_enc = Some(parse_accepted_encodings(&parts.headers));
                }
                route_cors = m.cors.cloned().map(Box::new);
                route_media =
                    (inference.is_none() && !m.media.is_empty()).then(|| Box::new(m.media.clone()));
                route_cmcd = None;
                route_priority = None;

                let api_methods = snap.config.server.api_access.get(m.id);
                let api_policy = api_methods.and_then(|methods| methods.get(parts.method.as_str()));
                let protected_preflight =
                    api_methods.zip(m.cors).filter(|_| api_preflight_requested);
                api_cors_preflight = protected_preflight.is_some();
                if let Some(methods) = api_methods {
                    // Unlisted methods still authenticate before the operation policy rejects them.
                    role_header = api_policy
                        .or_else(|| methods.values().next())
                        .map(|policy| policy.role_header.as_str());
                }
                if api_methods.is_some() && hop != 0 {
                    security.http(
                        "protected_api_internal_redirect",
                        Some(m.id),
                        StatusCode::FORBIDDEN,
                    );
                    break 'dispatch (
                        simple_text_response(
                            StatusCode::FORBIDDEN,
                            "internal redirect to protected API",
                        ),
                        Some(route),
                    );
                }
                // H2: Strip ALL configured auth output headers BEFORE running auth or capturing
                // request headers/variables so untrusted client input can NEVER spoof verified
                // identity headers into `$http_*`, `map`, `upstream_var`, `proxy_set_headers`,
                // `cache_key`, or `error_page` subrequests.
                let basic_auth_opt = if snap.route_basic_auth.is_empty() {
                    None
                } else {
                    snap.route_basic_auth.get(m.id)
                };
                let jwt_auth_opt = if snap.route_jwt_auth.is_empty() {
                    None
                } else {
                    snap.route_jwt_auth.get(m.id)
                };
                // Protected preflights use the incoming CORS headers and end locally after the ACL.
                if !api_cors_preflight {
                    strip_route_auth_output_headers(
                        &mut parts.headers,
                        basic_auth_opt.map(Arc::as_ref),
                        jwt_auth_opt.map(Arc::as_ref),
                        m.auth_request,
                    );
                    if let Some(headers) = &mut error_page_headers_fallback {
                        // A later hop may reserve an identity header that was still
                        // ordinary client input when the error snapshot was taken.
                        strip_route_auth_output_headers(
                            headers,
                            basic_auth_opt.map(Arc::as_ref),
                            jwt_auth_opt.map(Arc::as_ref),
                            m.auth_request,
                        );
                    } else if !m.error_pages.is_empty()
                        || !snap.config.server.error_pages.is_empty()
                    {
                        error_page_headers_fallback = Some(parts.headers.clone());
                    }
                }

                // 5a-1. Media-ready CORS preflight (`OPTIONS` + `Origin` + `Access-Control-Request-Method`):
                // handled before auth because browsers never send credentials on CORS preflight.
                if api_methods.is_none()
                    && let Some(cors_cfg) = m.cors
                    && let Some(preflight_resp) =
                        maybe_handle_cors_preflight(cors_cfg, &parts.method, &parts.headers)
                {
                    route_cors_preflight_handled = true;
                    break 'dispatch (preflight_resp, Some(route));
                }

                // 5a. Route-level IP ACL (`allow`/`deny`).
                if !m.access_list.is_empty() && !m.access_list.is_allowed(client_ip) {
                    security.http("route_acl", Some(m.id), StatusCode::FORBIDDEN);
                    break 'dispatch (
                        simple_text_response(StatusCode::FORBIDDEN, "access denied"),
                        Some(route),
                    );
                }
                if let Some((methods, cors)) = protected_preflight {
                    let response = crate::api_access::cors_preflight(cors, methods, &parts.headers);
                    break 'dispatch (response, Some(route));
                }

                // A protected route advertises only its policy methods on an early rejection.
                if let Some(methods) = api_methods
                    && !m.allowed_methods.is_empty()
                    && !m.allowed_methods.contains(&parts.method)
                {
                    let response = crate::api_access::method_denied(methods);
                    security.http("api_method_denied", Some(m.id), response.status());
                    break 'dispatch (response, Some(route));
                }

                // 5b. Route-level HTTP method restriction (`limit_except` / `allowed_methods`).
                if !m.allowed_methods.is_empty() && !m.allowed_methods.contains(&parts.method) {
                    security.http(
                        "route_method_denied",
                        Some(m.id),
                        StatusCode::METHOD_NOT_ALLOWED,
                    );
                    if publication_methods.is_some() {
                        publication_method_denied = true;
                        break 'dispatch (publication::method_denied(), Some(route));
                    }
                    let mut r =
                        simple_text_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
                    let allow_list: String = m
                        .allowed_methods
                        .iter()
                        .map(Method::as_str)
                        .collect::<Vec<_>>()
                        .join(", ");
                    if let Ok(hv) = HeaderValue::from_str(&allow_list) {
                        r.headers_mut().insert(http::header::ALLOW, hv);
                    }
                    if snap.receipts.is_some() {
                        r.extensions_mut()
                            .insert(crate::DecisionTag("method_denied"));
                    }
                    break 'dispatch (r, Some(route));
                }

                // 5b-0. Route-level hotlink protection (`valid_referers`).
                if let Some(vr) = m.valid_referers
                    && let Err(code) = check_valid_referer(vr, &parts.headers, &host)
                {
                    security.http("referer_denied", Some(m.id), code);
                    break 'dispatch (simple_text_response(code, "invalid referer"), Some(route));
                }

                let mut route_authenticated = false;

                // 5b-0b. Route-level SPIFFE X.509-SVID mTLS workload authorization.
                if !m.allowed_spiffe_trust_domains.is_empty() || !m.allowed_spiffe_ids.is_empty() {
                    let spiffe_ok = conn_info
                        .tls
                        .as_ref()
                        .and_then(|t| t.peer_spiffe_id.as_deref())
                        .is_some_and(|sid| {
                            spiffe_id_matches_policy(
                                sid,
                                m.allowed_spiffe_trust_domains,
                                m.allowed_spiffe_ids,
                            )
                        });
                    if spiffe_ok {
                        runtime.metrics.inc_spiffe_verified();
                        // M15: SPIFFE mTLS authorization authenticates the request just like
                        // Basic/JWT/signed_cookie so shared cache & CMCD prefetch respect it!
                        route_authenticated = true;
                    } else {
                        runtime.metrics.inc_spiffe_denied();
                        security.http("spiffe_denied", Some(m.id), StatusCode::FORBIDDEN);
                        break 'dispatch (
                            simple_text_response(
                                StatusCode::FORBIDDEN,
                                "client SPIFFE X.509-SVID identity unauthorized",
                            ),
                            Some(route),
                        );
                    }
                }

                // 5b-1. Route-level HTTP Basic Auth (`auth_basic`).
                if let Some(basic_auth) = basic_auth_opt {
                    if let Err(unauth) = basic_auth.verify_request(&mut parts.headers).await {
                        runtime.metrics.inc_auth_denied();
                        security.http("basic_auth_denied", Some(m.id), unauth.status());
                        break 'dispatch (unauth, Some(route));
                    }
                    runtime.metrics.inc_auth_allowed();
                    route_authenticated = true;
                }

                // 5b-2. Route-level Pure-Rust JWT / JWKS Auth (`auth_jwt`).
                if let Some(jwt_auth) = jwt_auth_opt {
                    let remote_jwks_up = jwt_auth
                        .jwks_upstream_id()
                        .and_then(|id| snap.upstreams.get(id));
                    if let Err(unauth) = jwt_auth
                        .verify_request_with_identity(
                            &mut parts.headers,
                            remote_jwks_up,
                            conn_info,
                            &runtime.metrics,
                            shutdown.clone(),
                            [
                                role_header,
                                inference.and_then(|(_, profile)| profile.tenant_header.as_deref()),
                            ],
                        )
                        .await
                    {
                        runtime.metrics.inc_auth_denied();
                        security.http("jwt_auth_denied", Some(m.id), unauth.status());
                        break 'dispatch (unauth, Some(route));
                    }
                    runtime.metrics.inc_auth_allowed();
                    route_authenticated = true;
                }

                // 5b-3. Route-level External Subrequest Auth (`auth_request`).
                if let Some(ar_cfg) = m.auth_request {
                    let auth_uri = if inference.is_some() {
                        parts.headers.remove(http::header::REFERER);
                        current_path.as_str()
                    } else {
                        orig_request_uri.as_str()
                    };
                    let ar_res = if let Some(auth_up) = snap.upstreams.get(&ar_cfg.upstream) {
                        evaluate_auth_request_with_output(
                            ar_cfg,
                            auth_up,
                            conn_info,
                            &mut parts.headers,
                            role_header,
                            &parts.method,
                            &host,
                            auth_uri,
                            from_trusted_proxy,
                            &runtime.metrics,
                            shutdown.clone(),
                            inference.and_then(|(_, profile)| profile.tenant_header.as_deref()),
                        )
                        .await
                    } else {
                        Err(simple_text_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "auth_request upstream not found",
                        ))
                    };
                    if let Err(denied) = ar_res {
                        runtime.metrics.inc_auth_denied();
                        security.http("auth_subrequest_denied", Some(m.id), denied.status());
                        break 'dispatch (denied, Some(route));
                    }
                    runtime.metrics.inc_auth_allowed();
                    route_authenticated = true;
                }

                // M12 & M6: Parse CMCD telemetry and RFC 9218 priority BEFORE evaluating
                // `traffic_engine` (`map`/`split_clients`) so `$cmcd_*` and `$priority_*`
                // variables are available to declarative traffic classification rules.
                let mut media_vars = std::collections::BTreeMap::new();
                if route_media.is_some() {
                    if (m.media.cmcd_enabled
                        || m.media.cmcd_dynamic_pacing_multiplier.is_some()
                        || m.media.cmcd_prefetch_next_object
                        || m.media.cmsd_enabled
                        || m.media.rfc9218_priority)
                        && let Some(cmcd) = parse_cmcd(&parts.headers, parts.uri.query())
                    {
                        if m.media.cmcd_enabled {
                            cmcd.populate_vars(&mut media_vars);
                        }
                        if let Some(mult) = m.media.cmcd_dynamic_pacing_multiplier {
                            let static_cap = m.limit_rate_bytes_per_sec;
                            if cmcd.bs || cmcd.su || cmcd.bl.is_some_and(|bl_ms| bl_ms < 2_000) {
                                // Only bypass server's static `limit_rate` when explicitly opted in (M6).
                                route_limit_rate_override =
                                    Some(if m.media.cmcd_allow_starvation_bypass_limit_rate {
                                        None
                                    } else {
                                        static_cap
                                    });
                            } else if let Some(dyn_rate) = cmcd.dynamic_pacing_bytes_per_sec(
                                mult,
                                m.media.cmcd_min_pacing_bytes_per_sec,
                            ) {
                                // Dynamic bitrate pacing may throttle slower, never exceed static cap (M6).
                                route_limit_rate_override = Some(Some(
                                    static_cap.map_or(dyn_rate, |cap| cap.min(dyn_rate)),
                                ));
                            }
                        }
                        route_cmcd = Some(Box::new(cmcd));
                    }
                    if m.media.rfc9218_priority {
                        let prio = derive_media_priority(
                            &parts.headers,
                            &path_snapshot,
                            route_cmcd.as_deref(),
                        );
                        media_vars.insert("priority_u".to_string(), prio.urgency.to_string());
                        media_vars.insert(
                            "priority_i".to_string(),
                            if prio.incremental { "1" } else { "0" }.to_string(),
                        );
                        route_priority = Some(prio);
                    }
                }

                // Evaluate against verified headers before request variables are expanded. Apply
                // the result after the remaining route constraints, before taking any action.
                let publication_decision = publication_methods.map(|methods| {
                    methods.get(parts.method.as_str()).map(|window| {
                        window.decide(&parts.headers, time::OffsetDateTime::now_utc())
                    })
                });

                // H2: Evaluate request variables & traffic classification (`geo`/`map`/
                // `split_clients`) AFTER authentication so `$http_<auth_header>` observes ONLY
                // verified post-auth identity (zero allocations when no rule needs variables).
                let need_vars = nginx.is_some()
                    || !snap.traffic_engine.is_empty()
                    || !snap.config.server.add_headers.is_empty()
                    || !m.add_headers.is_empty()
                    || !m.add_trailers.is_empty()
                    || !m.proxy_set_headers.is_empty()
                    || !m.proxy_redirect.is_empty()
                    || !m.proxy_cookie_domain.is_empty()
                    || !m.proxy_cookie_path.is_empty()
                    || !m.rewrites.is_empty()
                    || !m.sub_filter.is_empty()
                    || !m.early_hints.is_empty()
                    || m.secure_link.is_some()
                    || m.mirror.as_ref().is_some_and(|mir| mir.uri.is_some())
                    || m.cache_rules.key_template.is_some()
                    || matches!(
                        m.action,
                        RouteAction::Redirect { .. }
                            | RouteAction::Uwsgi { .. }
                            | RouteAction::Scgi { .. }
                            | RouteAction::Memcached { .. }
                    );
                if need_vars && remote_addr_str.is_empty() {
                    remote_addr_str = client_ip.to_string();
                }
                let current_req_uri = if !need_vars {
                    String::new()
                } else if final_args.is_empty() {
                    path_snapshot.clone()
                } else {
                    format!("{path_snapshot}?{final_args}")
                };
                if need_vars {
                    final_req_headers.clone_from(&parts.headers);
                }
                let nginx_host = nginx
                    .filter(|_| host.is_empty())
                    .map_or(host.as_str(), |nginx| nginx.server_name.as_str());
                let base_vars = RequestVars {
                    scheme: scheme_str,
                    host: nginx_host,
                    http_host: &http_host_str,
                    remote_addr: &remote_addr_str,
                    uri: &path_snapshot,
                    args: &final_args,
                    request_uri: if nginx.is_some() {
                        &orig_request_uri
                    } else {
                        &current_req_uri
                    },
                    x_forwarded_for: incoming_xff.as_deref(),
                    tls_protocol: &tls_protocol,
                    tls_cipher: &tls_cipher,
                    tls_kx: &tls_kx,
                    tls_ja4,
                    tls_client_spiffe_id,
                    custom_vars: None,
                    req_headers: Some(&final_req_headers),
                };
                let mut custom_vars = if snap.traffic_engine.is_empty() {
                    std::collections::BTreeMap::new()
                } else {
                    let eval_vars = RequestVars {
                        custom_vars: (!media_vars.is_empty()).then_some(&media_vars),
                        ..base_vars
                    };
                    snap.traffic_engine.evaluate(client_ip, &eval_vars)
                };
                for (k, v) in &media_vars {
                    custom_vars.entry(k.clone()).or_insert_with(|| v.clone());
                }
                if let Some(nginx) = nginx {
                    custom_vars.insert("server_name".into(), nginx.server_name.clone());
                    custom_vars.insert(
                        "server_port".into(),
                        conn_info.local_addr.port().to_string(),
                    );
                    custom_vars.insert("request_method".into(), req_method.as_str().into());
                    let nginx_protocol = match parts.version {
                        http::Version::HTTP_2 => "HTTP/2.0",
                        http::Version::HTTP_3 => "HTTP/3.0",
                        _ => req_protocol,
                    };
                    custom_vars.insert("server_protocol".into(), nginx_protocol.into());
                    custom_vars.insert(
                        "proxy_host".into(),
                        nginx.proxy_host.clone().unwrap_or_default(),
                    );
                }
                // L9: Always replace `final_custom_vars` per route iteration so a `rewrite ... last`
                // into a route with no custom/media variables never leaks prior-route variables.
                final_custom_vars = custom_vars;
                let custom_vars = &final_custom_vars;
                let vars = RequestVars {
                    custom_vars: (!custom_vars.is_empty()).then_some(custom_vars),
                    ..base_vars
                };

                // 5b-4. Route-level Signed Expiring URL Verification (`secure_link`).
                if let Some(sl_cfg) = m.secure_link {
                    if let Err(denied) = verify_secure_link(sl_cfg, parts.uri.query(), &vars) {
                        security.http("secure_link_denied", Some(m.id), denied.status());
                        break 'dispatch (denied, Some(route));
                    }
                    route_authenticated = true;
                }

                // 5b-5. Route-level Prefix Signed Streaming Cookie (`signed_cookie`).
                if let Some(sc_cfg) = m.signed_cookie {
                    let sc_ip: std::borrow::Cow<'_, str> = if !remote_addr_str.is_empty() {
                        std::borrow::Cow::Borrowed(remote_addr_str.as_str())
                    } else if sc_cfg.bind_ip {
                        std::borrow::Cow::Owned(client_ip.to_string())
                    } else {
                        std::borrow::Cow::Borrowed("")
                    };
                    if let Err(denied) =
                        verify_signed_cookie(sc_cfg, &parts.headers, &current_path, sc_ip.as_ref())
                    {
                        security.http("signed_cookie_denied", Some(m.id), denied.status());
                        break 'dispatch (denied, Some(route));
                    }
                    route_authenticated = true;
                }

                if let Some(methods) = api_methods {
                    let Some(policy) = api_policy else {
                        let response = crate::api_access::method_denied(methods);
                        security.http("api_method_denied", Some(m.id), response.status());
                        break 'dispatch (response, Some(route));
                    };
                    if !crate::api_access::role_allowed(policy, &parts.headers) {
                        let response = crate::api_access::role_denied();
                        security.http("api_role_denied", Some(m.id), response.status());
                        break 'dispatch (response, Some(route));
                    }
                    if runtime.handler.is_some() {
                        break 'dispatch (
                            simple_text_response(
                                StatusCode::NOT_IMPLEMENTED,
                                "custom handler on protected API",
                            ),
                            Some(route),
                        );
                    }
                    if parts.headers.contains_key(http::header::UPGRADE) {
                        security.http("api_upgrade_denied", Some(m.id), StatusCode::BAD_REQUEST);
                        break 'dispatch (
                            simple_text_response(
                                StatusCode::BAD_REQUEST,
                                "upgrade on protected API",
                            ),
                            Some(route),
                        );
                    }
                }

                // H1: Mark authenticated requests AFTER all route auth mechanisms (`auth_basic`,
                // `auth_jwt`, `auth_request`, `secure_link`, `signed_cookie`) have succeeded so
                // RFC 9111 caching, RWW fan-out, SWR, and CMCD prefetch NEVER share private
                // responses across users unless the origin explicitly authorizes shared caching.
                if route_authenticated {
                    parts.extensions.insert(RouteAuthenticated);
                }

                // 5c. Route-level GCRA rate limit (`429 Too Many Requests`).
                if let Some(rl_id) = m.rate_limit
                    && let Some((_, limiter)) = snap.rate_limiters.get(rl_id)
                {
                    let decision = limiter.check(client_ip, &parts.headers);
                    if !decision.allowed {
                        runtime.metrics.inc_rate_limit_rejected();
                        let response = rate_limit_exceeded_response(decision);
                        security.http_limit("rate_limit", Some(m.id), response.status());
                        break 'dispatch (response, Some(route));
                    }
                }

                // 5d. Route-level bounded concurrent request limiter (`limit_conn`, RAII permit).
                if conn_permit.is_none()
                    && let Some(cl_id) = m.conn_limit
                    && let Some((_, cl)) = snap.conn_limiters.get(cl_id)
                {
                    if let Some(permit) = cl.try_acquire(client_ip, &parts.headers) {
                        conn_permit = Some(permit);
                    } else {
                        security.http_limit(
                            "request_concurrency_limit",
                            Some(m.id),
                            cl.rejection_status(),
                        );
                        break 'dispatch (
                            simple_text_response(
                                cl.rejection_status(),
                                "concurrent connection limit exceeded",
                            ),
                            Some(route),
                        );
                    }
                }

                if let Some(decision) = publication_decision {
                    let Some(decision) = decision else {
                        publication_method_denied = true;
                        let response = publication::method_denied();
                        security.http("publication_method_denied", Some(m.id), response.status());
                        break 'dispatch (response, Some(route));
                    };
                    let admission = match decision {
                        Ok(admission) => admission,
                        Err(why) => {
                            let reason = match why {
                                publication::Rejection::NotStarted => "publication_not_started",
                                publication::Rejection::Closed => "publication_closed",
                                publication::Rejection::Retired => "publication_retired",
                            };
                            security.http(reason, Some(m.id), why.status());
                            break 'dispatch (why.response(), Some(route));
                        }
                    };
                    let uses_custom_handler = runtime.handler.is_some()
                        && matches!(
                            m.action,
                            RouteAction::StaticFiles { .. } | RouteAction::Proxy { .. }
                        );
                    if hop != 0
                        || uses_custom_handler
                        || parts.headers.contains_key(http::header::UPGRADE)
                    {
                        security.http(
                            "publication_dispatch_denied",
                            Some(m.id),
                            StatusCode::FORBIDDEN,
                        );
                        break 'dispatch (
                            simple_text_response(
                                StatusCode::FORBIDDEN,
                                "publication does not support internal redirects, custom handlers or upgrades",
                            ),
                            Some(route),
                        );
                    }
                    publication_preview = admission.preview;
                    if matches!(m.action, RouteAction::Proxy { .. })
                        && let Some(deadline) = admission.deadline
                    {
                        parts.extensions.insert(deadline);
                        crate::proxy::SendProgress::track(&mut parts.extensions);
                    }
                }

                // 5e. Route-level regex URL rewrites (`rewrite ... break|last|redirect|permanent`).
                let mut forwarded_path = m.forwarded_path.to_string();
                let mut rewrite_break_path = None;
                if !m.rewrites.is_empty() {
                    match evaluate_route_rewrites(
                        m.rewrites,
                        &current_path,
                        parts.uri.query(),
                        &vars,
                        nginx.is_some(),
                    ) {
                        RewriteOutcome::NoMatch => {}
                        RewriteOutcome::ExternalRedirect { status, location } => {
                            let r = build_redirect_response(status, &location);
                            break 'dispatch (r, Some(route));
                        }
                        RewriteOutcome::Last { path, query } => {
                            if hop >= MAX_INTERNAL_REDIRECTS {
                                break 'dispatch (
                                    simple_text_response(
                                        StatusCode::INTERNAL_SERVER_ERROR,
                                        "internal rewrite redirect cycle detected",
                                    ),
                                    Some(route),
                                );
                            }
                            let Ok(norm) = validate_and_normalize_path(&path) else {
                                break 'dispatch (
                                    simple_text_response(
                                        StatusCode::BAD_REQUEST,
                                        "invalid rewritten path",
                                    ),
                                    Some(route),
                                );
                            };
                            match rebuild_uri_with_path_and_query(
                                &parts.uri,
                                &norm,
                                query.as_deref(),
                            ) {
                                Ok(uri) => parts.uri = uri,
                                Err(()) if nginx.is_some() => {
                                    break 'dispatch (
                                        simple_text_response(
                                            StatusCode::BAD_REQUEST,
                                            "invalid rewritten URI",
                                        ),
                                        Some(route),
                                    );
                                }
                                Err(()) => {}
                            }
                            current_path = norm;
                            continue;
                        }
                        RewriteOutcome::Break { path, query } => {
                            let Ok(norm) = validate_and_normalize_path(&path) else {
                                break 'dispatch (
                                    simple_text_response(
                                        StatusCode::BAD_REQUEST,
                                        "invalid rewritten path",
                                    ),
                                    Some(route),
                                );
                            };
                            match rebuild_uri_with_path_and_query(
                                &parts.uri,
                                &norm,
                                query.as_deref(),
                            ) {
                                Ok(uri) => parts.uri = uri,
                                Err(()) if nginx.is_some() => {
                                    break 'dispatch (
                                        simple_text_response(
                                            StatusCode::BAD_REQUEST,
                                            "invalid rewritten URI",
                                        ),
                                        Some(route),
                                    );
                                }
                                Err(()) => {}
                            }
                            if nginx.is_some() {
                                rewrite_break_args = Some(query.unwrap_or_default());
                                rewrite_break_path = Some(norm.clone());
                            }
                            current_path = norm.clone();
                            forwarded_path = norm;
                        }
                    }
                }
                let rewritten_vars = RequestVars {
                    uri: rewrite_break_path.as_deref().unwrap_or(base_vars.uri),
                    args: rewrite_break_args.as_deref().unwrap_or(base_vars.args),
                    ..base_vars
                };
                if rewrite_break_path.is_some() && !snap.traffic_engine.is_empty() {
                    // Keep the already evaluated authorization decisions. Re-evaluate
                    // response/upstream variables against the committed migrated URI.
                    let mut custom_vars = snap.traffic_engine.evaluate(
                        client_ip,
                        &RequestVars {
                            custom_vars: (!media_vars.is_empty()).then_some(&media_vars),
                            ..rewritten_vars
                        },
                    );
                    for (key, value) in media_vars {
                        custom_vars.entry(key).or_insert(value);
                    }
                    for key in [
                        "server_name",
                        "server_port",
                        "request_method",
                        "server_protocol",
                        "proxy_host",
                    ] {
                        if let Some(value) = final_custom_vars.get(key) {
                            custom_vars.insert(key.into(), value.clone());
                        }
                    }
                    final_custom_vars = custom_vars;
                }
                let custom_vars = &final_custom_vars;
                let vars = RequestVars {
                    custom_vars: (!custom_vars.is_empty()).then_some(custom_vars),
                    ..rewritten_vars
                };

                // 5e-2. Sandboxed Pure-Rust WASM plugins (`on_request`), running strictly AFTER
                // core TLS/421, path normalization, ACL, Auth, Rate-Limit, and Rewrite gates,
                // offloaded off Tokio async workers via `spawn_blocking`.
                if let Some(response) = apply_wasm_request_hooks(
                    &snap,
                    &runtime.metrics,
                    security,
                    m.id,
                    m.wasm_plugins,
                    &parts.method,
                    &current_path,
                    &mut parts.headers,
                )
                .await
                {
                    break 'dispatch (response, Some(route));
                }
                // A plugin that can mutate request or response headers is not cache-pure. Bypass
                // both lookup and storage so one request's guest-derived state cannot be served to
                // another client or persist in L1/L2 across generations.
                if m.wasm_plugins.iter().any(|pid| {
                    snap.wasm_plugins
                        .get(pid)
                        .is_some_and(|plugin| plugin.is_cache_unsafe())
                }) {
                    parts.extensions.insert(CachePolicyDecision::Bypass);
                }
                wasm_response_eligible = true;

                // Validate unknown-length migrated uploads before committing an action or
                // sending any bytes to an origin. Route hops keep the tightest limit.
                if migrated_body_limit.is_some()
                    && !nginx_body_validated
                    && !parts.headers.contains_key(http::header::CONTENT_LENGTH)
                    && parts.method != Method::CONNECT
                    && let Some(incoming) = body_opt.take()
                {
                    let limit = incoming.max_bytes();
                    let mut buffer_shutdown = shutdown.clone();
                    let buffered = tokio::select! {
                        result = crate::body::buffer_http_body(incoming, limit, Duration::from_secs(60)) =>
                            result.map_err(|err| crate::proxy::request_buffer_status(&err)),
                        () = wait_shutdown(&mut buffer_shutdown) => Err(StatusCode::SERVICE_UNAVAILABLE),
                    };
                    match buffered {
                        Ok(body) => {
                            body_opt = Some(RequestBody::from_body(body, limit));
                            nginx_body_validated = true;
                        }
                        Err(status) => {
                            break 'dispatch (
                                simple_text_response(
                                    status,
                                    "request body could not be buffered within its limits",
                                ),
                                Some(route),
                            );
                        }
                    }
                }

                let slash_redirect = |parts, body, path: &str| {
                    let meta = RequestMeta {
                        request_id: runtime.next_request_id.fetch_add(1, Ordering::Relaxed),
                        host: host.clone(),
                        forwarded_path: path.to_owned(),
                        normalized_path: path.to_owned(),
                        matched_route_id: Some(m.id.to_owned()),
                        from_trusted_proxy,
                        started_at: req_started,
                    };
                    execute_nginx_slash_redirect(
                        runtime.handler.as_deref(),
                        conn_info,
                        meta,
                        Request::from_parts(parts, body),
                    )
                };
                if route.nginx_slash_redirect(&path_snapshot) {
                    let body = body_opt.take().unwrap_or_else(|| RequestBody::empty(0));
                    break 'dispatch (
                        slash_redirect(parts, body, &path_snapshot).await,
                        Some(route),
                    );
                }

                // 5f. Built-in immediate actions (`RedirectHttps`, `Redirect`, `FixedResponse`).
                receipt_phase = match m.action {
                    RouteAction::FastCgi { .. }
                    | RouteAction::Uwsgi { .. }
                    | RouteAction::Scgi { .. }
                    | RouteAction::Memcached { .. } => ReceiptPhase::Unknown,
                    RouteAction::Default | RouteAction::StaticFiles { .. }
                        if runtime.handler.is_some() =>
                    {
                        ReceiptPhase::Unknown
                    }
                    _ => ReceiptPhase::NotSent,
                };
                match m.action {
                    RouteAction::RedirectHttps { status } => {
                        let r = build_configured_https_redirect(
                            *status,
                            &vars,
                            &current_path,
                            parts.uri.query(),
                            nginx.is_some(),
                        );
                        break 'dispatch (r, Some(route));
                    }
                    RouteAction::Redirect { status, location } => {
                        let r = build_templated_redirect(*status, location, &vars, nginx.is_some());
                        break 'dispatch (r, Some(route));
                    }
                    RouteAction::FixedResponse {
                        status,
                        body: text,
                        content_type,
                    } => {
                        skip_migrated_error_page = nginx.is_some() && !text.is_empty();
                        // On HTTP/2 requests that have not yet received `END_STREAM`, drain the
                        // incoming stream (without buffering payload bytes) under a per-stream
                        // no-progress timeout before completing the response so `h2` validates
                        // `Content-Length` parity, trailer rules, and stream-state transitions
                        // (RFC 9113 §5.1 / §8.1.2) while preventing a stalled stream on a busy
                        // multiplexed connection from holding `conn_limit` permits indefinitely.
                        if parts.version == http::Version::HTTP_2
                            && let Some(req_body) = body_opt.take()
                            && !req_body.is_known_empty()
                        {
                            let frame_idle =
                                Duration::from_millis(snap.config.limits.idle_timeout_ms);
                            let mut drain_shutdown = shutdown.clone();
                            let drained = tokio::select! {
                                res = req_body.drain_with_idle_timeout(frame_idle) => Some(res),
                                () = wait_shutdown(&mut drain_shutdown) => None,
                            };
                            match drained {
                                Some(Ok(())) => {}
                                Some(Err(crate::body::BodyError::BodyTooLarge { .. })) => {
                                    break 'dispatch (
                                        simple_text_response(
                                            StatusCode::PAYLOAD_TOO_LARGE,
                                            "request body exceeds configured limit",
                                        ),
                                        Some(route),
                                    );
                                }
                                Some(Err(crate::body::BodyError::Timeout)) => {
                                    break 'dispatch (
                                        simple_text_response(
                                            StatusCode::REQUEST_TIMEOUT,
                                            "request body timed out",
                                        ),
                                        Some(route),
                                    );
                                }
                                Some(Err(_)) | None => {
                                    break 'dispatch (
                                        simple_text_response(
                                            StatusCode::BAD_REQUEST,
                                            "malformed or aborted request stream",
                                        ),
                                        Some(route),
                                    );
                                }
                            }
                        }
                        let is_head = parts.method == Method::HEAD;
                        let r = if let Some(pre) = m.fixed_response {
                            let resp_body = if is_head {
                                GateBody::empty()
                            } else {
                                GateBody::full(pre.body.clone())
                            };
                            let mut out = Response::new(resp_body);
                            *out.status_mut() = pre.status;
                            out.headers_mut()
                                .insert(http::header::CONTENT_LENGTH, pre.content_length.clone());
                            if let Some(ct) = &pre.content_type {
                                out.headers_mut()
                                    .insert(http::header::CONTENT_TYPE, ct.clone());
                            }
                            out
                        } else {
                            let code = StatusCode::from_u16(*status).unwrap_or(StatusCode::OK);
                            let text = if nginx.is_some() {
                                expand_route_vars(text, &vars, true)
                            } else {
                                text.clone()
                            };
                            let len = text.len();
                            let resp_body = if is_head {
                                GateBody::empty()
                            } else {
                                GateBody::full(Bytes::from(text))
                            };
                            let mut out = Response::new(resp_body);
                            *out.status_mut() = code;
                            out.headers_mut()
                                .insert(http::header::CONTENT_LENGTH, HeaderValue::from(len));
                            if let Ok(val) = HeaderValue::from_str(content_type) {
                                out.headers_mut().insert(http::header::CONTENT_TYPE, val);
                            }
                            out
                        };
                        break 'dispatch (r, Some(route));
                    }
                    RouteAction::StaticFiles { .. } => {
                        let Some(mount) = snap.static_mounts.get(m.id).cloned() else {
                            break 'dispatch (
                                simple_text_response(
                                    StatusCode::NOT_FOUND,
                                    "static mount not found",
                                ),
                                Some(route),
                            );
                        };

                        // Evaluate `try_files` (SPA / WordPress fallback) before serving.
                        let effective_static_path = if m.try_files.is_empty() {
                            forwarded_path
                        } else {
                            match mount
                                .resolve_try_files_for_route(
                                    &forwarded_path,
                                    parts.uri.query(),
                                    m.try_files,
                                    nginx.is_some(),
                                )
                                .await
                            {
                                TryFilesResolution::ServeStatic(p) => p,
                                TryFilesResolution::Status(code) => {
                                    break 'dispatch (
                                        simple_text_response(code, "try_files status"),
                                        Some(route),
                                    );
                                }
                                TryFilesResolution::InternalRedirect { path, query } => {
                                    if hop >= MAX_INTERNAL_REDIRECTS {
                                        break 'dispatch (
                                            simple_text_response(
                                                StatusCode::INTERNAL_SERVER_ERROR,
                                                "try_files internal redirect cycle detected",
                                            ),
                                            Some(route),
                                        );
                                    }
                                    let Ok(norm) = validate_and_normalize_path(&path) else {
                                        break 'dispatch (
                                            simple_text_response(
                                                StatusCode::BAD_REQUEST,
                                                "invalid try_files fallback path",
                                            ),
                                            Some(route),
                                        );
                                    };
                                    if let Ok(new_uri) = rebuild_uri_with_path_and_query(
                                        &parts.uri,
                                        &norm,
                                        query.as_deref(),
                                    ) {
                                        parts.uri = new_uri;
                                    }
                                    current_path = norm;
                                    continue;
                                }
                            }
                        };

                        if let Some(nginx) = nginx
                            && matches!(parts.method, Method::GET | Method::HEAD | Method::POST)
                        {
                            let directory_path = nginx_directory_path(
                                &effective_static_path,
                                &current_path,
                                m.alias,
                            );
                            match mount
                                .resolve_nginx_directory(
                                    &effective_static_path,
                                    directory_path.ends_with('/'),
                                    &nginx.index_fallbacks,
                                )
                                .await
                            {
                                DirectoryResolution::Serve => {}
                                DirectoryResolution::Redirect => {
                                    let body =
                                        body_opt.take().unwrap_or_else(|| RequestBody::empty(0));
                                    break 'dispatch (
                                        slash_redirect(parts, body, &current_path).await,
                                        Some(route),
                                    );
                                }
                                DirectoryResolution::Forbidden => {
                                    break 'dispatch (
                                        simple_text_response(
                                            StatusCode::FORBIDDEN,
                                            "directory index is forbidden",
                                        ),
                                        Some(route),
                                    );
                                }
                                DirectoryResolution::Index(index) => {
                                    let path = format!("{directory_path}{index}");
                                    let redirected =
                                        validate_and_normalize_path(&path).ok().and_then(|norm| {
                                            rebuild_uri_with_path_and_query(
                                                &parts.uri,
                                                &norm,
                                                parts.uri.query(),
                                            )
                                            .ok()
                                            .map(|uri| (norm, uri))
                                        });
                                    match redirected {
                                        Some((norm, uri)) if hop < MAX_INTERNAL_REDIRECTS => {
                                            parts.uri = uri;
                                            current_path = norm;
                                            continue;
                                        }
                                        _ => {
                                            break 'dispatch (
                                                simple_text_response(
                                                    StatusCode::INTERNAL_SERVER_ERROR,
                                                    "invalid or cyclic index redirect",
                                                ),
                                                Some(route),
                                            );
                                        }
                                    }
                                }
                            }
                        }

                        if m.propagate_pqc_headers {
                            inject_pqc_telemetry_headers(
                                &mut parts.headers,
                                conn_info.tls.as_ref(),
                            );
                        }
                        served_by_static_mount = true;
                        let mp4_pseudo = m.media.mp4_pseudo_streaming;
                        let r = if let Some(handler) = &runtime.handler {
                            let req = Request::from_parts(
                                parts,
                                body_opt.take().unwrap_or_else(|| RequestBody::empty(0)),
                            );
                            let meta = RequestMeta {
                                request_id: runtime.next_request_id.fetch_add(1, Ordering::Relaxed),
                                host: host.clone(),
                                normalized_path: current_path.clone(),
                                forwarded_path: effective_static_path,
                                matched_route_id: Some(m.id.to_owned()),
                                from_trusted_proxy,
                                started_at: req_started,
                            };
                            let meta_ref = &meta;
                            handler
                                .execute_with_delegate(
                                    conn_info,
                                    meta_ref,
                                    req,
                                    Box::new(move |req| {
                                        Box::pin(async move {
                                            let (p, _) = req.into_parts();
                                            let serve_path =
                                                if p.uri.path() == meta_ref.normalized_path {
                                                    meta_ref.forwarded_path.as_str()
                                                } else {
                                                    p.uri.path()
                                                };
                                            mount
                                                .serve_request(
                                                    serve_path,
                                                    p.uri.query(),
                                                    &p.method,
                                                    &p.headers,
                                                    p.version,
                                                    mp4_pseudo,
                                                )
                                                .await
                                        })
                                    }),
                                )
                                .await
                        } else {
                            let _ = body_opt.take();
                            mount
                                .serve_request(
                                    &effective_static_path,
                                    parts.uri.query(),
                                    &parts.method,
                                    &parts.headers,
                                    parts.version,
                                    mp4_pseudo,
                                )
                                .await
                        };
                        break 'dispatch (r, Some(route));
                    }
                    RouteAction::Proxy { upstream, cache } => {
                        let continuity_rule =
                            crate::continuity::rule(continuity_config, m.id, &parts.method);
                        if continuity_rule.is_some()
                            && (runtime.handler.is_some() || hop != 0 || original_upgrade)
                        {
                            break 'dispatch (
                                simple_text_response(
                                    StatusCode::BAD_REQUEST,
                                    "continuity operation requires a direct proxy request without upgrades or custom handlers",
                                ),
                                Some(route),
                            );
                        }
                        let effective_upstream: &str = m
                            .upstream_var
                            .and_then(|vname| custom_vars.get(vname))
                            .map(String::as_str)
                            .filter(|s| !s.is_empty())
                            .unwrap_or(upstream.as_str());
                        if inference.is_none()
                            && m.upstream_var.is_some()
                            && snap.inference_engines.contains(effective_upstream)
                        {
                            security.http(
                                "inference_protected_route_required",
                                Some(m.id),
                                StatusCode::FORBIDDEN,
                            );
                            break 'dispatch (
                                simple_text_response(
                                    StatusCode::FORBIDDEN,
                                    "inference upstream requires a protected route",
                                ),
                                Some(route),
                            );
                        }
                        let Some(up) = snap.upstreams.get(effective_upstream).cloned() else {
                            break 'dispatch (
                                simple_text_response(
                                    StatusCode::BAD_GATEWAY,
                                    "configured upstream not found",
                                ),
                                Some(route),
                            );
                        };
                        let cache_ctx = cache.as_deref().and_then(|cid| {
                            let (cache_cfg, cache) = snap.caches.get(cid)?;
                            let prefix = snap.cache_scopes.proxy.get(effective_upstream)?;
                            let origin_shield = cache_cfg
                                .origin_shield_upstream
                                .as_deref()
                                .and_then(|id| snap.upstreams.get(id).cloned());
                            let mut ctx = RequestCache::new(
                                cache,
                                m.cache_rules,
                                &conn_info.listener_id,
                                prefix,
                                &vars,
                                conn_info.local_addr.port(),
                                origin_shield,
                            );
                            if let Some(shield) = &ctx.origin_shield {
                                ctx.extra_scope = Some(format!(
                                    "shield:{}:",
                                    snap.cache_scopes.proxy.get(&shield.id)?
                                ));
                            }
                            Some(ctx)
                        });
                        let req_cc_forbids_prefetch = parts
                            .headers
                            .get_all(http::header::CACHE_CONTROL)
                            .iter()
                            .filter_map(|v| v.to_str().ok())
                            .any(|s| {
                                let l = s.to_ascii_lowercase();
                                l.contains("no-store") || l.contains("no-cache")
                            });
                        let prefetch_handles = if m.media.cmcd_prefetch_next_object
                            && !route_authenticated
                            && parts.extensions.get::<RouteAuthenticated>().is_none()
                            && !m.cache_rules.should_bypass(&parts.headers)
                            && !m.cache_rules.should_not_store(&parts.headers)
                            && !req_cc_forbids_prefetch
                            && parts.method == Method::GET
                            && runtime.handler.is_none()
                            && m.rewrites.is_empty()
                            && m.upstream_var.is_none()
                            && m.proxy_set_headers.is_empty()
                            && m.cache_rules.key_template.is_none()
                            && !parts.headers.contains_key(http::header::AUTHORIZATION)
                            && !parts
                                .headers
                                .contains_key(http::header::PROXY_AUTHORIZATION)
                            && !parts.headers.contains_key(http::header::COOKIE)
                            && route_cmcd
                                .as_deref()
                                .and_then(|c| c.nor.as_deref())
                                .is_some()
                        {
                            cache_ctx.as_ref().map(|ctx| {
                                (
                                    Arc::clone(ctx.cache),
                                    Arc::clone(&up),
                                    ctx.origin_shield.clone(),
                                    ctx.extra_scope.clone(),
                                )
                            })
                        } else {
                            None
                        };

                        if m.propagate_pqc_headers {
                            inject_pqc_telemetry_headers(
                                &mut parts.headers,
                                conn_info.tls.as_ref(),
                            );
                        }
                        // P0-3: Opt into upstream `103 Early Hints` callback capture ONLY when
                        // the route declares `early_hints` or the client speaks HTTP/3.
                        if inference.is_none()
                            && (!m.early_hints.is_empty() || parts.version == http::Version::HTTP_3)
                        {
                            parts.extensions.insert(CaptureEarlyHints);
                        }
                        // Attach expanded `proxy_set_headers` via request extensions so
                        // `build_upstream_request` applies them after default Host/XFF synthesis.
                        if let Some(authority) = nginx.and_then(|nginx| nginx.proxy_host.as_ref()) {
                            parts.extensions.insert(NginxProxyHost(authority.clone()));
                        }
                        if !m.proxy_set_headers.is_empty() {
                            let mut overrides = Vec::with_capacity(m.proxy_set_headers.len());
                            for (k, tmpl) in m.proxy_set_headers {
                                if k.eq_ignore_ascii_case(receipts::HEADER) {
                                    continue;
                                }
                                if let Ok(hname) =
                                    http::header::HeaderName::from_bytes(k.as_bytes())
                                {
                                    let expanded = expand_route_vars(tmpl, &vars, nginx.is_some());
                                    if expanded.is_empty() {
                                        overrides.push((hname, None));
                                    } else if let Ok(hval) = HeaderValue::from_str(&expanded) {
                                        overrides.push((hname, Some(hval)));
                                    }
                                }
                            }
                            if continuity_rule.is_some()
                                && overrides.iter().any(|(name, value)| {
                                    value.as_ref().is_some_and(|value| {
                                        crate::continuity::is_upgrade_header(name, value)
                                    })
                                })
                            {
                                break 'dispatch (
                                    simple_text_response(
                                        StatusCode::BAD_REQUEST,
                                        "continuity operation cannot upgrade the upstream request",
                                    ),
                                    Some(route),
                                );
                            }
                            parts.extensions.insert(ProxyHeaderOverrides(overrides));
                        }
                        if let Some(ms) = m.response_header_timeout_ms {
                            parts
                                .extensions
                                .insert(ProxyTimeoutOverride(Duration::from_millis(ms)));
                        }
                        if let Some(policy) = snap.config.server.proxy_buffers.get(m.id) {
                            parts.extensions.insert(policy.clone());
                        }

                        let req_id = runtime.next_request_id.fetch_add(1, Ordering::Relaxed);

                        // Prepare mirror trigger (H8): dispatched ONLY AFTER authorization and
                        // `ProxyHandler::early_request_filter` approve the request!
                        let pending_mirror = m.mirror.and_then(|mir| {
                            if (req_id % 100) < u64::from(mir.sample_percent)
                                && let Some(mir_up) = snap.upstreams.get(&mir.upstream).cloned()
                                && let Some(sem) = snap.mirror_semaphores.get(m.id)
                                && let Ok(permit) = Arc::clone(sem).try_acquire_owned()
                            {
                                let mir_path = mir.uri.as_deref().map_or_else(
                                    || forwarded_path.clone(),
                                    |u| expand_request_vars(u, &vars),
                                );
                                Some((mir_up, permit, mir_path))
                            } else {
                                None
                            }
                        });

                        let receipt_progress = (cache.is_none()
                            && runtime.handler.is_none()
                            && parts.method != Method::CONNECT
                            && !parts.headers.contains_key(http::header::UPGRADE)
                            && snap
                                .receipts
                                .as_ref()
                                .is_some_and(|book| book.route(m.id).is_some()))
                        .then(|| crate::proxy::SendProgress::track(&mut parts.extensions));
                        receipt_phase = ReceiptPhase::Unknown;
                        let req = Request::from_parts(
                            parts,
                            body_opt.take().unwrap_or_else(|| RequestBody::empty(0)),
                        );
                        let meta = RequestMeta {
                            request_id: req_id,
                            host: host.clone(),
                            normalized_path: current_path.clone(),
                            forwarded_path,
                            matched_route_id: Some(m.id.to_owned()),
                            from_trusted_proxy,
                            started_at: req_started,
                        };

                        let inv_ctx = unsafe_inv_ctx.take().map(|(pub_path, deferred)| {
                            UnsafeInvalidationContext::new(
                                &snap,
                                &conn_info.listener_id,
                                scheme_str,
                                &host,
                                &http_host_str,
                                conn_info.local_addr.port(),
                                pub_path,
                                deferred,
                            )
                        });

                        let mut r = if let Some((config, profile)) = inference {
                            let resp = Box::pin(crate::inference::gateway::run(
                                config,
                                profile,
                                &snap.upstreams,
                                &up,
                                conn_info,
                                &meta,
                                req,
                                &runtime.metrics,
                                shutdown.clone(),
                                snap.inference_routing
                                    .as_ref()
                                    .and_then(|telemetry| telemetry.pool(effective_upstream)),
                                security,
                            ))
                            .await;
                            if resp.status().is_success()
                                && let Some(inv) = inv_ctx
                            {
                                inv.on_upstream_response(resp.status(), resp.headers())
                                    .await;
                                inv.on_final_response(resp.status(), resp.headers()).await;
                            }
                            resp
                        } else if let Some(rule) = continuity_rule {
                            let mut req = req;
                            let public = original_public
                                && !route_authenticated
                                && !m.propagate_pqc_headers
                                && req.uri().query().is_none()
                                && req.extensions().get::<ProxyHeaderOverrides>().is_none_or(
                                    |overrides| {
                                        overrides.0.iter().all(|(name, value)| {
                                            value.as_ref().is_none_or(|value| {
                                                crate::continuity::public_header(name, value)
                                            })
                                        })
                                    },
                                );
                            let attempt = crate::continuity::Attempt::default();
                            req.extensions_mut().insert(attempt.clone());
                            let progress = crate::proxy::SendProgress::track(req.extensions_mut());
                            let grpc_content_type =
                                crate::continuity::grpc_content_type(req.headers());
                            match up
                                .proxy_request_or_fail(
                                    conn_info,
                                    &meta,
                                    req,
                                    &runtime.metrics,
                                    shutdown.clone(),
                                )
                                .await
                            {
                                Ok(response) => {
                                    if progress.started()
                                        && response
                                            .extensions()
                                            .get::<crate::DecisionTag>()
                                            .is_none()
                                    {
                                        attempt.headers_received();
                                        if let Some(inv) = inv_ctx {
                                            inv.on_upstream_response(
                                                response.status(),
                                                response.headers(),
                                            )
                                            .await;
                                        }
                                    }
                                    response
                                }
                                Err(failure) => {
                                    if progress.started() {
                                        attempt.possibly_sent();
                                    }
                                    attempt.on_failure(
                                        rule,
                                        &req_method,
                                        public,
                                        time::OffsetDateTime::now_utc(),
                                        failure,
                                        grpc_content_type,
                                    )
                                }
                            }
                        } else if let Some(handler) = &runtime.handler {
                            let metrics = Arc::clone(&runtime.metrics);
                            let meta_ref = &meta;
                            let sh_proxy = shutdown.clone();
                            let snap_for_hook = Arc::clone(&snap);
                            let cache_id_opt = cache.clone();
                            let cache_rules_ref = m.cache_rules;
                            let scheme_owned = vars.scheme.to_owned();
                            let authority_owned = format_cache_authority(
                                vars.scheme,
                                vars.host,
                                vars.http_host,
                                conn_info.local_addr.port(),
                            );
                            let default_custom_key = cache_rules_ref
                                .key_template
                                .as_deref()
                                .map(|tmpl| expand_request_vars(tmpl, &vars));
                            let default_up_id = effective_upstream.to_owned();
                            let inv_delegate = inv_ctx.clone();
                            let resp = handler
                                .execute_proxy_pipeline(
                                    conn_info,
                                    meta_ref,
                                    effective_upstream,
                                    req,
                                    Box::new(move |mut req, decisions| {
                                        Box::pin(async move {
                                            if let Some((mir_up, permit, mir_path)) = pending_mirror
                                            {
                                                spawn_bounded_mirror(
                                                    mir_up,
                                                    permit,
                                                    mir_path,
                                                    &req,
                                                    conn_info,
                                                    meta_ref,
                                                    &metrics,
                                                    sh_proxy.clone(),
                                                );
                                            }
                                            let chosen_up_id = decisions
                                                .peer_override
                                                .as_ref()
                                                .and_then(|o| o.upstream.as_deref())
                                                .filter(|s| !s.is_empty())
                                                .unwrap_or(default_up_id.as_str())
                                                .to_owned();
                                            let chosen_up = match snap_for_hook
                                                .handler_upstream(&chosen_up_id)
                                            {
                                                Ok(upstream) => upstream,
                                                Err(status) => {
                                                    if let Some(inv) = &inv_delegate {
                                                        inv.mark_upstream_failed();
                                                    }
                                                    let message = if status == StatusCode::FORBIDDEN {
                                                        security.http(
                                                            "inference_protected_route_required",
                                                            meta_ref.matched_route_id.as_deref(),
                                                            status,
                                                        );
                                                        "inference upstream requires a protected route"
                                                    } else {
                                                        "configured upstream not found"
                                                    };
                                                    let fallback =
                                                        simple_text_response(status, message);
                                                    return ProxyPipelineResult::Failed {
                                                        info: ProxyFailureInfo {
                                                            upstream: chosen_up_id,
                                                            status,
                                                        },
                                                        fallback,
                                                    };
                                                }
                                            };
                                            if let Some(pref_ep) = decisions
                                                .peer_override
                                                .as_ref()
                                                .and_then(|o| o.preferred_endpoint.as_ref())
                                                .filter(|s| !s.is_empty())
                                            {
                                                req.extensions_mut().insert(
                                                    PreferredEndpointOverride(pref_ep.clone()),
                                                );
                                            }
                                            if decisions.cache_policy
                                                != CachePolicyDecision::Default
                                            {
                                                req.extensions_mut().insert(decisions.cache_policy);
                                            }
                                            let up_filter = decisions.upstream_request_filter;
                                            let hook_cache =
                                                cache_id_opt.as_deref().and_then(|cid| {
                                                    let (_, cache_arc) =
                                                        snap_for_hook.caches.get(cid)?;
                                                    let prefix = snap_for_hook
                                                        .cache_scopes
                                                        .proxy
                                                        .get(&chosen_up_id)
                                                        .map_or(
                                                            chosen_up_id.as_str(),
                                                            String::as_str,
                                                        );
                                                    let origin_shield = snap_for_hook
                                                        .caches
                                                        .get(cid)
                                                        .and_then(|(cfg, _)| {
                                                            cfg.origin_shield_upstream
                                                                .as_deref()
                                                                .and_then(|id| {
                                                                    snap_for_hook
                                                                        .upstreams
                                                                        .get(id)
                                                                        .cloned()
                                                                })
                                                        });
                                                    let prefix = if let Some(shield) = &origin_shield {
                                                        format!("{prefix}shield:{}:", snap_for_hook.cache_scopes.proxy.get(&shield.id)?)
                                                    } else { prefix.to_owned() };
                                                    Some((Arc::clone(cache_arc), prefix, origin_shield))
                                                });

                                            if let Some((cache_arc, prefix, origin_shield)) =
                                                hook_cache
                                            {
                                                let fail_slot: Arc<Mutex<Option<StatusCode>>> =
                                                    Arc::new(Mutex::new(None));
                                                let fail_slot_cb = Arc::clone(&fail_slot);
                                                let effective_custom_key = decisions
                                                    .custom_cache_key
                                                    .or(default_custom_key);
                                                let changed_path = (req.uri().path()
                                                    != meta_ref.normalized_path)
                                                    .then(|| req.uri().path().to_owned());
                                                let path = changed_path
                                                    .as_deref()
                                                    .unwrap_or(&meta_ref.normalized_path);
                                                let scope = if effective_custom_key.is_some() {
                                                    format!("{}:{prefix}", conn_info.listener_id)
                                                } else {
                                                    format!(
                                                        "{}:{prefix}{}",
                                                        conn_info.listener_id,
                                                        meta_ref.forwarded_path
                                                    )
                                                };
                                                if origin_shield.is_some() {
                                                    req.extensions_mut()
                                                        .insert(crate::cache::ShieldRoute);
                                                }
                                                let conn_for_cache = conn_info.clone();
                                                let meta_for_cache = meta_ref.clone();
                                                let resp = Box::pin(
                                                    cache_arc.handle_cached_request_with_rules(
                                                        &scope,
                                                        &scheme_owned,
                                                        &authority_owned,
                                                        path,
                                                        effective_custom_key,
                                                        cache_rules_ref,
                                                        req,
                                                        sh_proxy.clone(),
                                                        move |up_req| {
                                                            let up = origin_shield
                                                                .as_ref().filter(|_| up_req.extensions().get::<crate::cache::ShieldFetch>().is_some()).cloned()
                                                                .unwrap_or_else(|| {
                                                                    Arc::clone(&chosen_up)
                                                                });
                                                            let filter = Arc::clone(&up_filter);
                                                            let conn = conn_for_cache.clone();
                                                            let m_owned = meta_for_cache.clone();
                                                            let metrics = Arc::clone(&metrics);
                                                            let sh = sh_proxy.clone();
                                                            let fslot = Arc::clone(&fail_slot_cb);
                                                            async move {
                                                                let mut up_req =
                                                                    filter(up_req).await;
                                                                up_req.extensions_mut().insert(
                                                                    CaptureFinalRequestHeaders,
                                                                );
                                                                match up
                                                                    .proxy_request_or_fail(
                                                                        &conn, &m_owned, up_req,
                                                                        &metrics, sh,
                                                                    )
                                                                    .await
                                                                {
                                                                    Ok(mut resp) => {
                                                                        resp.headers_mut().remove(receipts::HEADER);
                                                                        resp
                                                                    }
                                                                    Err((st, mut fallback)) => {
                                                                        if let Ok(mut g) =
                                                                            fslot.lock()
                                                                        {
                                                                            *g = Some(st);
                                                                        }
                                                                        fallback
                                                                            .extensions_mut()
                                                                            .insert(
                                                                                DoNotCacheResponse,
                                                                            );
                                                                        fallback
                                                                    }
                                                                }
                                                            }
                                                        },
                                                    ),
                                                )
                                                .await;
                                                let served_stale = resp
                                                    .extensions()
                                                    .get::<ServedStaleResponse>()
                                                    .is_some()
                                                    || resp
                                                        .headers()
                                                        .get("x-cache")
                                                        .and_then(|v| v.to_str().ok())
                                                        == Some("STALE");
                                                if let Ok(mut g) = fail_slot.lock()
                                                    && let Some(st) = g.take()
                                                    && !served_stale
                                                {
                                                    if let Some(inv) = &inv_delegate {
                                                        inv.mark_upstream_failed();
                                                    }
                                                    return ProxyPipelineResult::Failed {
                                                        info: ProxyFailureInfo {
                                                            upstream: chosen_up_id,
                                                            status: st,
                                                        },
                                                        fallback: resp,
                                                    };
                                                }
                                                if let Some(inv) = &inv_delegate {
                                                    inv.on_upstream_response(
                                                        resp.status(),
                                                        resp.headers(),
                                                    )
                                                    .await;
                                                }
                                                ProxyPipelineResult::Response(resp)
                                            } else {
                                                let up_req = up_filter(req).await;
                                                match chosen_up
                                                    .proxy_request_or_fail(
                                                        conn_info, meta_ref, up_req, &metrics,
                                                        sh_proxy,
                                                    )
                                                    .await
                                                {
                                                    Ok(resp) => {
                                                        if let Some(inv) = &inv_delegate {
                                                            inv.on_upstream_response(
                                                                resp.status(),
                                                                resp.headers(),
                                                            )
                                                            .await;
                                                        }
                                                        ProxyPipelineResult::Response(resp)
                                                    }
                                                    Err((status, fallback)) => {
                                                        if let Some(inv) = &inv_delegate {
                                                            inv.mark_upstream_failed();
                                                        }
                                                        ProxyPipelineResult::Failed {
                                                            info: ProxyFailureInfo {
                                                                upstream: chosen_up_id,
                                                                status,
                                                            },
                                                            fallback,
                                                        }
                                                    }
                                                }
                                            }
                                        })
                                    }),
                                )
                                .await;
                            if let Some(inv) = inv_ctx {
                                inv.on_final_response(resp.status(), resp.headers()).await;
                            }
                            resp
                        } else {
                            // Zero-boxing fast path when no custom `ProxyHandler` is installed.
                            if let Some((mir_up, permit, mir_path)) = pending_mirror {
                                spawn_bounded_mirror(
                                    mir_up,
                                    permit,
                                    mir_path,
                                    &req,
                                    conn_info,
                                    &meta,
                                    &runtime.metrics,
                                    shutdown.clone(),
                                );
                            }
                            let resp = if let Some(ctx) = cache_ctx {
                                let conn_for_cache = conn_info.clone();
                                let meta_for_cache = meta.clone();
                                let metrics = Arc::clone(&runtime.metrics);
                                let sh_proxy = shutdown.clone();
                                let shield = ctx.origin_shield.clone();
                                ctx.serve(&meta, req, sh_proxy.clone(), move |mut up_req| {
                                    let up = Arc::clone(
                                        shield
                                            .as_ref()
                                            .filter(|_| {
                                                up_req
                                                    .extensions()
                                                    .get::<crate::cache::ShieldFetch>()
                                                    .is_some()
                                            })
                                            .unwrap_or(&up),
                                    );
                                    let conn = conn_for_cache.clone();
                                    let m_owned = meta_for_cache.clone();
                                    let metrics = Arc::clone(&metrics);
                                    let sh = sh_proxy.clone();
                                    async move {
                                        up_req.extensions_mut().insert(CaptureFinalRequestHeaders);
                                        up.proxy_request(&conn, &m_owned, up_req, &metrics, sh)
                                            .await
                                    }
                                })
                                .await
                            } else {
                                up.proxy_request(
                                    conn_info,
                                    &meta,
                                    req,
                                    &runtime.metrics,
                                    shutdown.clone(),
                                )
                                .await
                            };
                            if let Some(inv) = inv_ctx {
                                inv.on_upstream_response(resp.status(), resp.headers())
                                    .await;
                            }
                            resp
                        };

                        if r.status().is_success()
                            && !crate::continuity::is_generated(&r)
                            && let Some((pf_cache, pf_up, pf_shield, pf_extra_scope)) =
                                prefetch_handles
                            && let Some(nor) = route_cmcd.as_deref().and_then(|c| c.nor.as_deref())
                        {
                            let cache_authority = format_cache_authority(
                                scheme_str,
                                &host,
                                &http_host_str,
                                conn_info.local_addr.port(),
                            );
                            spawn_bounded_cmcd_prefetch(
                                &snap,
                                pf_cache,
                                pf_up,
                                pf_shield,
                                pf_extra_scope.as_deref(),
                                effective_upstream,
                                m.id.to_owned(),
                                m.cache_rules.clone(),
                                m.rate_limit,
                                m.conn_limit,
                                m.response_header_timeout_ms,
                                scheme_str,
                                cache_authority,
                                host.clone(),
                                &http_host_str,
                                &current_path,
                                nor,
                                client_ip,
                                conn_info,
                                from_trusted_proxy,
                                &runtime.metrics,
                                shutdown.clone(),
                            );
                        }

                        if !crate::continuity::is_generated(&r)
                            && inference.is_none()
                            && (!m.proxy_hide_headers.is_empty()
                                || !m.proxy_redirect.is_empty()
                                || !m.proxy_cookie_domain.is_empty()
                                || !m.proxy_cookie_path.is_empty()
                                || !m.proxy_cookie_flags.is_empty())
                        {
                            apply_route_proxy_response_mutations(
                                r.headers_mut(),
                                m.proxy_hide_headers,
                                m.proxy_redirect,
                                m.proxy_cookie_domain,
                                m.proxy_cookie_path,
                                m.proxy_cookie_flags,
                                &vars,
                                nginx.is_some(),
                            );
                        }

                        if let Some(progress) = receipt_progress {
                            // A deadline or fallback can produce a response without upstream headers.
                            receipt_phase = if !progress.started() {
                                ReceiptPhase::NotSent
                            } else if r.extensions().get::<DoNotCacheResponse>().is_some()
                                || r.extensions().get::<crate::DecisionTag>().is_some()
                            {
                                ReceiptPhase::Unknown
                            } else {
                                ReceiptPhase::ResponseHeaders
                            };
                        }
                        skip_migrated_error_page = nginx
                            .is_some_and(|nginx| !nginx.proxy_intercept_errors)
                            && r.extensions().get::<DoNotCacheResponse>().is_none()
                            && r.extensions().get::<crate::DecisionTag>().is_none();
                        break 'dispatch (r, Some(route));
                    }
                    RouteAction::FastCgi {
                        upstream,
                        root,
                        index,
                        split_path_info,
                        verify_local_root,
                        cache,
                    } => {
                        if m.propagate_pqc_headers {
                            inject_pqc_telemetry_headers(
                                &mut parts.headers,
                                conn_info.tls.as_ref(),
                            );
                        }
                        let req = Request::from_parts(
                            parts,
                            body_opt.take().unwrap_or_else(|| RequestBody::empty(0)),
                        );
                        let meta = RequestMeta {
                            request_id: runtime.next_request_id.fetch_add(1, Ordering::Relaxed),
                            host: host.clone(),
                            normalized_path: current_path.clone(),
                            forwarded_path,
                            matched_route_id: Some(m.id.to_owned()),
                            from_trusted_proxy,
                            started_at: req_started,
                        };
                        let cache_ctx = cache.as_deref().and_then(|cid| {
                            let (_, cache) = snap.caches.get(cid)?;
                            let prefix = snap.cache_scopes.fastcgi.get(m.id)?;
                            Some(RequestCache::new(
                                cache,
                                m.cache_rules,
                                &conn_info.listener_id,
                                prefix,
                                &vars,
                                conn_info.local_addr.port(),
                                None,
                            ))
                        });
                        let inv_ctx = unsafe_inv_ctx.take().map(|(pub_path, deferred)| {
                            UnsafeInvalidationContext::new(
                                &snap,
                                &conn_info.listener_id,
                                scheme_str,
                                &host,
                                &http_host_str,
                                conn_info.local_addr.port(),
                                pub_path,
                                deferred,
                            )
                        });
                        let r = if let Some(fcgi) = snap.fastcgi_upstreams.get(upstream).cloned() {
                            let params = move || FastCgiRouteParams {
                                root: root.clone(),
                                index: index.clone(),
                                split_path_info: *split_path_info,
                                verify_local_root: *verify_local_root,
                            };
                            if let Some(handler) = &runtime.handler {
                                let metrics = Arc::clone(&runtime.metrics);
                                let meta_ref = &meta;
                                let sh_fcgi = shutdown.clone();
                                let inv_delegate = inv_ctx.clone();
                                let resp = handler
                                    .execute_with_delegate(
                                        conn_info,
                                        meta_ref,
                                        req,
                                        Box::new(move |req| {
                                            Box::pin(async move {
                                                let resp = if let Some(ctx) = cache_ctx {
                                                    let conn_for_cache = conn_info.clone();
                                                    let meta_for_cache = meta_ref.clone();
                                                    let params_for_cache = params();
                                                    ctx.serve(
                                                        meta_ref,
                                                        req,
                                                        sh_fcgi.clone(),
                                                        move |fcgi_req| {
                                                            let fcgi = Arc::clone(&fcgi);
                                                            let conn = conn_for_cache.clone();
                                                            let m_owned = meta_for_cache.clone();
                                                            let p = params_for_cache.clone();
                                                            let metrics = Arc::clone(&metrics);
                                                            let sh = sh_fcgi.clone();
                                                            async move {
                                                                fcgi.execute_request(
                                                                    &conn, &m_owned, &p, fcgi_req,
                                                                    &metrics, sh,
                                                                )
                                                                .await
                                                            }
                                                        },
                                                    )
                                                    .await
                                                } else {
                                                    fcgi.execute_request(
                                                        conn_info,
                                                        meta_ref,
                                                        &params(),
                                                        req,
                                                        &metrics,
                                                        sh_fcgi,
                                                    )
                                                    .await
                                                };
                                                if let Some(inv) = &inv_delegate {
                                                    inv.on_upstream_response(
                                                        resp.status(),
                                                        resp.headers(),
                                                    )
                                                    .await;
                                                }
                                                resp
                                            })
                                        }),
                                    )
                                    .await;
                                if let Some(inv) = inv_ctx {
                                    inv.on_final_response(resp.status(), resp.headers()).await;
                                }
                                resp
                            } else {
                                let resp = if let Some(ctx) = cache_ctx {
                                    let conn_for_cache = conn_info.clone();
                                    let meta_for_cache = meta.clone();
                                    let params_for_cache = params();
                                    let metrics = Arc::clone(&runtime.metrics);
                                    let sh_fcgi = shutdown.clone();
                                    ctx.serve(&meta, req, sh_fcgi.clone(), move |fcgi_req| {
                                        let fcgi = Arc::clone(&fcgi);
                                        let conn = conn_for_cache.clone();
                                        let m_owned = meta_for_cache.clone();
                                        let p = params_for_cache.clone();
                                        let metrics = Arc::clone(&metrics);
                                        let sh = sh_fcgi.clone();
                                        async move {
                                            fcgi.execute_request(
                                                &conn, &m_owned, &p, fcgi_req, &metrics, sh,
                                            )
                                            .await
                                        }
                                    })
                                    .await
                                } else {
                                    fcgi.execute_request(
                                        conn_info,
                                        &meta,
                                        &params(),
                                        req,
                                        &runtime.metrics,
                                        shutdown.clone(),
                                    )
                                    .await
                                };
                                if let Some(inv) = inv_ctx {
                                    inv.on_upstream_response(resp.status(), resp.headers())
                                        .await;
                                }
                                resp
                            }
                        } else {
                            simple_text_response(
                                StatusCode::BAD_GATEWAY,
                                "configured FastCGI upstream not found",
                            )
                        };
                        break 'dispatch (r, Some(route));
                    }
                    RouteAction::Uwsgi {
                        upstream,
                        modifier1,
                        modifier2,
                        params,
                        cache,
                    } => {
                        if m.propagate_pqc_headers {
                            inject_pqc_telemetry_headers(
                                &mut parts.headers,
                                conn_info.tls.as_ref(),
                            );
                        }
                        let req_args = parts.uri.query().unwrap_or("").to_string();
                        let gw_vars = RequestVars {
                            uri: &current_path,
                            args: &req_args,
                            ..vars
                        };
                        let body_idle_timeout =
                            Duration::from_millis(snap.config.limits.idle_timeout_ms);
                        let req = Request::from_parts(
                            parts,
                            body_opt.take().unwrap_or_else(|| RequestBody::empty(0)),
                        );
                        let meta = RequestMeta {
                            request_id: runtime.next_request_id.fetch_add(1, Ordering::Relaxed),
                            host: host.clone(),
                            normalized_path: current_path.clone(),
                            forwarded_path,
                            matched_route_id: Some(m.id.to_owned()),
                            from_trusted_proxy,
                            started_at: req_started,
                        };
                        let inv_ctx = unsafe_inv_ctx.take().map(|(pub_path, deferred)| {
                            UnsafeInvalidationContext::new(
                                &snap,
                                &conn_info.listener_id,
                                scheme_str,
                                &host,
                                &http_host_str,
                                conn_info.local_addr.port(),
                                pub_path,
                                deferred,
                            )
                        });
                        let m1 = *modifier1;
                        let m2 = *modifier2;
                        let r = Box::pin(async {
                            if let Some(uwsgi) = snap.uwsgi_upstreams.get(upstream).cloned() {
                                if let Some(handler) = &runtime.handler {
                                    let meta_ref = &meta;
                                    let sh_gw = shutdown.clone();
                                    let gw_vars_ref = &gw_vars;
                                    let snap_ref = &snap;
                                    let route_id = m.id;
                                    let cache_rules = m.cache_rules;
                                    let cache_id = cache.as_deref();
                                    let inv_delegate = inv_ctx.clone();
                                    let resp = handler
                                        .execute_with_delegate(
                                            conn_info,
                                            meta_ref,
                                            req,
                                            Box::new(move |req| {
                                                Box::pin(async move {
                                                    let (rp_res, cache_ctx) =
                                                        with_post_delegate_vars(
                                                            gw_vars_ref,
                                                            meta_ref,
                                                            &req,
                                                            |post_vars| {
                                                                let rp = resolve_gateway_params(
                                                                    params, post_vars,
                                                                );
                                                                let ctx =
                                                                    cache_id.and_then(|cid| {
                                                                        let (_, cache_inst) =
                                                                            snap_ref
                                                                                .caches
                                                                                .get(cid)?;
                                                                        let prefix = snap_ref
                                                                            .cache_scopes
                                                                            .uwsgi
                                                                            .get(route_id)?;
                                                                        Some(
                                                                            RequestCache::new_for_post_delegate(
                                                                                cache_inst,
                                                                                cache_rules,
                                                                                &conn_info.listener_id,
                                                                                prefix,
                                                                                gw_vars_ref,
                                                                                post_vars,
                                                                                conn_info
                                                                                    .local_addr
                                                                                    .port(),
                                                                                None,
                                                                            ),
                                                                        )
                                                                    });
                                                                (rp, ctx)
                                                            },
                                                        );
                                                    let Ok(rp) = rp_res else {
                                                        if let Some(inv) = &inv_delegate {
                                                            inv.mark_upstream_failed();
                                                        }
                                                        return simple_text_response(
                                                            StatusCode::BAD_REQUEST,
                                                            "invalid uWSGI request parameters",
                                                        );
                                                    };
                                                    let rp = Arc::new(rp);
                                                    let resp = if let Some(ctx) = cache_ctx {
                                                        let conn_for_cache = conn_info.clone();
                                                        let meta_for_cache = meta_ref.clone();
                                                        ctx.serve(
                                                            meta_ref,
                                                            req,
                                                            sh_gw.clone(),
                                                            move |gw_req| {
                                                                let uwsgi = Arc::clone(&uwsgi);
                                                                let conn = conn_for_cache.clone();
                                                                let m_owned =
                                                                    meta_for_cache.clone();
                                                                let rp = Arc::clone(&rp);
                                                                let sh = sh_gw.clone();
                                                                async move {
                                                                    uwsgi
                                                                        .execute_request(
                                                                            &conn,
                                                                            &m_owned,
                                                                            gw_req,
                                                                            m1,
                                                                            m2,
                                                                            &rp,
                                                                            body_idle_timeout,
                                                                            sh,
                                                                        )
                                                                        .await
                                                                }
                                                            },
                                                        )
                                                        .await
                                                    } else {
                                                        uwsgi
                                                            .execute_request(
                                                                conn_info,
                                                                meta_ref,
                                                                req,
                                                                m1,
                                                                m2,
                                                                &rp,
                                                                body_idle_timeout,
                                                                sh_gw,
                                                            )
                                                            .await
                                                    };
                                                    if let Some(inv) = &inv_delegate {
                                                        inv.on_upstream_response(
                                                            resp.status(),
                                                            resp.headers(),
                                                        )
                                                        .await;
                                                    }
                                                    resp
                                                })
                                            }),
                                        )
                                        .await;
                                    if let Some(inv) = inv_ctx {
                                        inv.on_final_response(resp.status(), resp.headers()).await;
                                    }
                                    resp
                                } else {
                                    let Ok(resolved_params) =
                                        resolve_gateway_params(params, &gw_vars)
                                    else {
                                        return simple_text_response(
                                            StatusCode::BAD_REQUEST,
                                            "invalid uWSGI request parameters",
                                        );
                                    };
                                    let cache_ctx = cache.as_deref().and_then(|cid| {
                                        let (_, cache_inst) = snap.caches.get(cid)?;
                                        let prefix = snap.cache_scopes.uwsgi.get(m.id)?;
                                        Some(RequestCache::new(
                                            cache_inst,
                                            m.cache_rules,
                                            &conn_info.listener_id,
                                            prefix,
                                            &gw_vars,
                                            conn_info.local_addr.port(),
                                            None,
                                        ))
                                    });
                                    let resp = if let Some(ctx) = cache_ctx {
                                        let conn_for_cache = conn_info.clone();
                                        let meta_for_cache = meta.clone();
                                        let sh_gw = shutdown.clone();
                                        let rp = Arc::new(resolved_params);
                                        ctx.serve(&meta, req, sh_gw.clone(), move |gw_req| {
                                            let uwsgi = Arc::clone(&uwsgi);
                                            let conn = conn_for_cache.clone();
                                            let m_owned = meta_for_cache.clone();
                                            let rp = Arc::clone(&rp);
                                            let sh = sh_gw.clone();
                                            async move {
                                                uwsgi
                                                    .execute_request(
                                                        &conn,
                                                        &m_owned,
                                                        gw_req,
                                                        m1,
                                                        m2,
                                                        &rp,
                                                        body_idle_timeout,
                                                        sh,
                                                    )
                                                    .await
                                            }
                                        })
                                        .await
                                    } else {
                                        uwsgi
                                            .execute_request(
                                                conn_info,
                                                &meta,
                                                req,
                                                m1,
                                                m2,
                                                &resolved_params,
                                                body_idle_timeout,
                                                shutdown.clone(),
                                            )
                                            .await
                                    };
                                    if let Some(inv) = inv_ctx {
                                        inv.on_upstream_response(resp.status(), resp.headers())
                                            .await;
                                    }
                                    resp
                                }
                            } else {
                                simple_text_response(
                                    StatusCode::BAD_GATEWAY,
                                    "configured uWSGI upstream not found",
                                )
                            }
                        })
                        .await;
                        break 'dispatch (r, Some(route));
                    }
                    RouteAction::Scgi {
                        upstream,
                        params,
                        cache,
                    } => {
                        if m.propagate_pqc_headers {
                            inject_pqc_telemetry_headers(
                                &mut parts.headers,
                                conn_info.tls.as_ref(),
                            );
                        }
                        let req_args = parts.uri.query().unwrap_or("").to_string();
                        let gw_vars = RequestVars {
                            uri: &current_path,
                            args: &req_args,
                            ..vars
                        };
                        let body_idle_timeout =
                            Duration::from_millis(snap.config.limits.idle_timeout_ms);
                        let req = Request::from_parts(
                            parts,
                            body_opt.take().unwrap_or_else(|| RequestBody::empty(0)),
                        );
                        let meta = RequestMeta {
                            request_id: runtime.next_request_id.fetch_add(1, Ordering::Relaxed),
                            host: host.clone(),
                            normalized_path: current_path.clone(),
                            forwarded_path,
                            matched_route_id: Some(m.id.to_owned()),
                            from_trusted_proxy,
                            started_at: req_started,
                        };
                        let inv_ctx = unsafe_inv_ctx.take().map(|(pub_path, deferred)| {
                            UnsafeInvalidationContext::new(
                                &snap,
                                &conn_info.listener_id,
                                scheme_str,
                                &host,
                                &http_host_str,
                                conn_info.local_addr.port(),
                                pub_path,
                                deferred,
                            )
                        });
                        let r = Box::pin(async {
                            if let Some(scgi) = snap.scgi_upstreams.get(upstream).cloned() {
                                if let Some(handler) = &runtime.handler {
                                    let meta_ref = &meta;
                                    let sh_gw = shutdown.clone();
                                    let gw_vars_ref = &gw_vars;
                                    let snap_ref = &snap;
                                    let route_id = m.id;
                                    let cache_rules = m.cache_rules;
                                    let cache_id = cache.as_deref();
                                    let inv_delegate = inv_ctx.clone();
                                    let resp = handler
                                        .execute_with_delegate(
                                            conn_info,
                                            meta_ref,
                                            req,
                                            Box::new(move |req| {
                                                Box::pin(async move {
                                                    let (rp_res, cache_ctx) =
                                                        with_post_delegate_vars(
                                                            gw_vars_ref,
                                                            meta_ref,
                                                            &req,
                                                            |post_vars| {
                                                                let rp = resolve_gateway_params(
                                                                    params, post_vars,
                                                                );
                                                                let ctx =
                                                                    cache_id.and_then(|cid| {
                                                                        let (_, cache_inst) =
                                                                            snap_ref
                                                                                .caches
                                                                                .get(cid)?;
                                                                        let prefix = snap_ref
                                                                            .cache_scopes
                                                                            .scgi
                                                                            .get(route_id)?;
                                                                        Some(
                                                                            RequestCache::new_for_post_delegate(
                                                                                cache_inst,
                                                                                cache_rules,
                                                                                &conn_info.listener_id,
                                                                                prefix,
                                                                                gw_vars_ref,
                                                                                post_vars,
                                                                                conn_info
                                                                                    .local_addr
                                                                                    .port(),
                                                                                None,
                                                                            ),
                                                                        )
                                                                    });
                                                                (rp, ctx)
                                                            },
                                                        );
                                                    let Ok(rp) = rp_res else {
                                                        if let Some(inv) = &inv_delegate {
                                                            inv.mark_upstream_failed();
                                                        }
                                                        return simple_text_response(
                                                            StatusCode::BAD_REQUEST,
                                                            "invalid SCGI request parameters",
                                                        );
                                                    };
                                                    let rp = Arc::new(rp);
                                                    let resp = if let Some(ctx) = cache_ctx {
                                                        let conn_for_cache = conn_info.clone();
                                                        let meta_for_cache = meta_ref.clone();
                                                        ctx.serve(
                                                            meta_ref,
                                                            req,
                                                            sh_gw.clone(),
                                                            move |gw_req| {
                                                                let scgi = Arc::clone(&scgi);
                                                                let conn = conn_for_cache.clone();
                                                                let m_owned =
                                                                    meta_for_cache.clone();
                                                                let rp = Arc::clone(&rp);
                                                                let sh = sh_gw.clone();
                                                                async move {
                                                                    scgi.execute_request(
                                                                        &conn,
                                                                        &m_owned,
                                                                        gw_req,
                                                                        &rp,
                                                                        body_idle_timeout,
                                                                        sh,
                                                                    )
                                                                    .await
                                                                }
                                                            },
                                                        )
                                                        .await
                                                    } else {
                                                        scgi.execute_request(
                                                            conn_info,
                                                            meta_ref,
                                                            req,
                                                            &rp,
                                                            body_idle_timeout,
                                                            sh_gw,
                                                        )
                                                        .await
                                                    };
                                                    if let Some(inv) = &inv_delegate {
                                                        inv.on_upstream_response(
                                                            resp.status(),
                                                            resp.headers(),
                                                        )
                                                        .await;
                                                    }
                                                    resp
                                                })
                                            }),
                                        )
                                        .await;
                                    if let Some(inv) = inv_ctx {
                                        inv.on_final_response(resp.status(), resp.headers()).await;
                                    }
                                    resp
                                } else {
                                    let Ok(resolved_params) =
                                        resolve_gateway_params(params, &gw_vars)
                                    else {
                                        return simple_text_response(
                                            StatusCode::BAD_REQUEST,
                                            "invalid SCGI request parameters",
                                        );
                                    };
                                    let cache_ctx = cache.as_deref().and_then(|cid| {
                                        let (_, cache_inst) = snap.caches.get(cid)?;
                                        let prefix = snap.cache_scopes.scgi.get(m.id)?;
                                        Some(RequestCache::new(
                                            cache_inst,
                                            m.cache_rules,
                                            &conn_info.listener_id,
                                            prefix,
                                            &gw_vars,
                                            conn_info.local_addr.port(),
                                            None,
                                        ))
                                    });
                                    let resp = if let Some(ctx) = cache_ctx {
                                        let conn_for_cache = conn_info.clone();
                                        let meta_for_cache = meta.clone();
                                        let sh_gw = shutdown.clone();
                                        let rp = Arc::new(resolved_params);
                                        ctx.serve(&meta, req, sh_gw.clone(), move |gw_req| {
                                            let scgi = Arc::clone(&scgi);
                                            let conn = conn_for_cache.clone();
                                            let m_owned = meta_for_cache.clone();
                                            let rp = Arc::clone(&rp);
                                            let sh = sh_gw.clone();
                                            async move {
                                                scgi.execute_request(
                                                    &conn,
                                                    &m_owned,
                                                    gw_req,
                                                    &rp,
                                                    body_idle_timeout,
                                                    sh,
                                                )
                                                .await
                                            }
                                        })
                                        .await
                                    } else {
                                        scgi.execute_request(
                                            conn_info,
                                            &meta,
                                            req,
                                            &resolved_params,
                                            body_idle_timeout,
                                            shutdown.clone(),
                                        )
                                        .await
                                    };
                                    if let Some(inv) = inv_ctx {
                                        inv.on_upstream_response(resp.status(), resp.headers())
                                            .await;
                                    }
                                    resp
                                }
                            } else {
                                simple_text_response(
                                    StatusCode::BAD_GATEWAY,
                                    "configured SCGI upstream not found",
                                )
                            }
                        })
                        .await;
                        break 'dispatch (r, Some(route));
                    }
                    RouteAction::Memcached {
                        upstream,
                        key_template,
                        default_content_type,
                        gzip_flag,
                    } => {
                        let req_args = parts.uri.query().unwrap_or("").to_string();
                        let mc_vars = RequestVars {
                            uri: &current_path,
                            args: &req_args,
                            ..vars
                        };
                        let method = parts.method.clone();
                        let meta = RequestMeta {
                            request_id: runtime.next_request_id.fetch_add(1, Ordering::Relaxed),
                            host: host.clone(),
                            normalized_path: current_path.clone(),
                            forwarded_path,
                            matched_route_id: Some(m.id.to_owned()),
                            from_trusted_proxy,
                            started_at: req_started,
                        };
                        let r = Box::pin(async {
                            if let Some(mc) = snap.memcached_upstreams.get(upstream).cloned() {
                                if let Some(handler) = &runtime.handler {
                                    let req = Request::from_parts(
                                        parts,
                                        body_opt.take().unwrap_or_else(|| RequestBody::empty(0)),
                                    );
                                    let meta_ref = &meta;
                                    let mc_vars_ref = &mc_vars;
                                    let sh_mc = shutdown.clone();
                                    let key_tmpl = key_template.as_str();
                                    let default_ct = default_content_type.as_str();
                                    let gf = *gzip_flag;
                                    handler
                                        .execute_with_delegate(
                                            conn_info,
                                            meta_ref,
                                            req,
                                            Box::new(move |req| {
                                                Box::pin(async move {
                                                    let expanded_key = with_post_delegate_vars(
                                                        mc_vars_ref,
                                                        meta_ref,
                                                        &req,
                                                        |post_vars| {
                                                            expand_request_vars(key_tmpl, post_vars)
                                                        },
                                                    );
                                                    mc.execute_request_with_expanded_key(
                                                        req.method(),
                                                        &expanded_key,
                                                        default_ct,
                                                        gf,
                                                        sh_mc,
                                                    )
                                                    .await
                                                })
                                            }),
                                        )
                                        .await
                                } else {
                                    let _ = body_opt.take();
                                    mc.execute_request(
                                        &method,
                                        key_template,
                                        default_content_type,
                                        *gzip_flag,
                                        &mc_vars,
                                        shutdown.clone(),
                                    )
                                    .await
                                }
                            } else {
                                simple_text_response(
                                    StatusCode::BAD_GATEWAY,
                                    "configured Memcached upstream not found",
                                )
                            }
                        })
                        .await;
                        break 'dispatch (r, Some(route));
                    }
                    RouteAction::Default => {
                        if m.propagate_pqc_headers {
                            inject_pqc_telemetry_headers(
                                &mut parts.headers,
                                conn_info.tls.as_ref(),
                            );
                        }
                        let meta = RequestMeta {
                            request_id: runtime.next_request_id.fetch_add(1, Ordering::Relaxed),
                            host: host.clone(),
                            normalized_path: current_path.clone(),
                            forwarded_path,
                            matched_route_id: Some(m.id.to_owned()),
                            from_trusted_proxy,
                            started_at: req_started,
                        };
                        let r = if let Some(handler) = &runtime.handler {
                            let req = Request::from_parts(
                                parts,
                                body_opt.take().unwrap_or_else(|| RequestBody::empty(0)),
                            );
                            handler.execute(conn_info, &meta, req).await
                        } else {
                            let _ = body_opt.take();
                            DefaultHandler::render_direct(conn_info, &meta)
                        };
                        break 'dispatch (r, Some(route));
                    }
                }
            }
            if !snap.config.server.error_pages.is_empty() && error_page_headers_fallback.is_none() {
                error_page_headers_fallback = Some(parts.headers.clone());
            }
            if !snap.traffic_engine.is_empty() || !snap.config.server.add_headers.is_empty() {
                if remote_addr_str.is_empty() {
                    remote_addr_str = client_ip.to_string();
                }
                final_req_headers.clone_from(&parts.headers);
                if !snap.traffic_engine.is_empty() {
                    let base_vars = RequestVars {
                        scheme: scheme_str,
                        host: &host,
                        http_host: &http_host_str,
                        remote_addr: &remote_addr_str,
                        uri: &path_snapshot,
                        args: &final_args,
                        request_uri: &orig_request_uri,
                        x_forwarded_for: incoming_xff.as_deref(),
                        tls_protocol: &tls_protocol,
                        tls_cipher: &tls_cipher,
                        tls_kx: &tls_kx,
                        tls_ja4,
                        tls_client_spiffe_id,
                        custom_vars: None,
                        req_headers: Some(&final_req_headers),
                    };
                    final_custom_vars = snap.traffic_engine.evaluate(client_ip, &base_vars);
                }
            }
            route_cors = None;
            route_media = None;
            route_cmcd = None;
            route_priority = None;
            route_limit_rate_override = None;
            let meta = RequestMeta {
                request_id: runtime.next_request_id.fetch_add(1, Ordering::Relaxed),
                host: host.clone(),
                normalized_path: current_path.clone(),
                forwarded_path: current_path.clone(),
                matched_route_id: None,
                from_trusted_proxy,
                started_at: req_started,
            };
            let r = if let Some(handler) = &runtime.handler {
                let req = Request::from_parts(
                    parts,
                    body_opt.take().unwrap_or_else(|| RequestBody::empty(0)),
                );
                handler.execute(conn_info, &meta, req).await
            } else {
                let _ = body_opt.take();
                DefaultHandler::render_direct(conn_info, &meta)
            };
            break 'dispatch (r, None);
        }

        (
            simple_text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal redirect limit exceeded",
            ),
            None,
        )
    };

    // Only the final route applies to the outgoing response. Borrow its
    // immutable settings from the same snapshot even across async filters.
    resp.headers_mut().remove(receipts::HEADER);
    let final_route_id = response_route.map(|r| r.id.as_str());
    let api_protected =
        final_route_id.is_some_and(|id| snap.config.server.api_access.contains_key(id));
    if api_protected && resp.status() == StatusCode::SWITCHING_PROTOCOLS {
        resp = simple_text_response(StatusCode::BAD_GATEWAY, "upstream upgrade on protected API");
    }
    let inference_response = snap
        .config
        .server
        .inference
        .as_ref()
        .is_some_and(|config| final_route_id.is_some_and(|id| config.routes.contains_key(id)));
    let route_add_headers = response_route.map_or(&[][..], |r| r.add_headers.as_slice());
    let receipt = snap.receipts.as_deref().and_then(|book| {
        Some((
            book,
            book.route(final_route_id?)?,
            ReceiptReason::decision(&resp),
        ))
    });
    let route_add_trailers = response_route.map_or(&[][..], |r| r.add_trailers.as_slice());
    let route_early_hints = response_route.map_or(&[][..], |r| r.early_hints.as_slice());
    let mut route_sub_filter = response_route
        .map(|r| &r.sub_filter)
        .filter(|s| !s.is_empty());
    // Keep continuity's fixed body and control headers intact through response filters.
    let continuity_generated = crate::continuity::is_generated(&resp);
    let route_expires = response_route
        .filter(|_| !continuity_generated)
        .and_then(|r| r.expires.as_ref());
    let effective_compression = response_route
        .and_then(|r| r.compression.as_ref())
        .unwrap_or(&snap.config.server.compression);
    let may_transform = !inference_response
        && !continuity_generated
        && (route_sub_filter.is_some() || effective_compression.enabled);
    let event_stream = may_transform && crate::inference::stream::is_event_stream(resp.headers());
    let final_nginx = response_route.and_then(|route| route.nginx.as_ref());
    let final_vars = RequestVars {
        scheme: scheme_str,
        host: final_nginx
            .filter(|_| host.is_empty())
            .map_or(host.as_str(), |nginx| nginx.server_name.as_str()),
        http_host: &http_host_str,
        remote_addr: &remote_addr_str,
        uri: &current_path,
        args: rewrite_break_args.as_deref().unwrap_or(&final_args),
        request_uri: &orig_request_uri,
        x_forwarded_for: incoming_xff.as_deref(),
        tls_protocol: &tls_protocol,
        tls_cipher: &tls_cipher,
        tls_kx: &tls_kx,
        tls_ja4,
        tls_client_spiffe_id,
        custom_vars: (!final_custom_vars.is_empty()).then_some(&final_custom_vars),
        req_headers: Some(&final_req_headers),
    };

    // 5g. Sandboxed Pure-Rust WASM plugins (`on_response` header mutation), executed ONLY when
    // the request passed all core security/ACL/Auth/Rate-Limit gates and `on_request` hooks,
    // offloaded off Tokio async workers via `spawn_blocking`.
    let source_admitted = if wasm_response_eligible && let Some(route) = response_route {
        apply_wasm_response_hooks(
            &snap,
            &runtime.metrics,
            &route.wasm_plugins,
            &req_method,
            &current_path,
            &final_req_headers,
            &mut resp,
        )
        .await
    } else {
        false
    };

    // 6. Custom `error_page` substitution (route overrides server.error_pages).
    if !inference_response
        && !skip_migrated_error_page
        && resp.status().as_u16() >= 400
        && (response_route.is_some_and(|r| !r.error_pages.is_empty())
            || !snap.config.server.error_pages.is_empty())
    {
        let status_key = resp.status().as_u16().to_string();
        let target = response_route
            .and_then(|r| r.error_pages.get(&status_key))
            .or_else(|| snap.config.server.error_pages.get(&status_key));
        if let Some(ep_target) = target {
            if final_nginx.is_some() && matches!(ep_target, ErrorPageTarget::InternalUri { .. }) {
                route_sub_filter = None;
            }
            let empty_hdrs = http::HeaderMap::new();
            let err_hdrs = error_page_headers_fallback.as_ref().unwrap_or(&empty_hdrs);
            resp = maybe_apply_error_page(
                resp,
                Some(ep_target),
                &snap,
                conn_info,
                runtime,
                &host,
                &req_method,
                err_hdrs,
                client_ip,
                &final_vars,
                from_trusted_proxy,
                shutdown.clone(),
                source_admitted,
                MAX_INTERNAL_REDIRECTS.saturating_sub(dispatch_hop),
            )
            .await;
            // L8: If `error_page` substituted a rejected CORS preflight response, clear the
            // preflight flag so step 7d strips any leaked CORS/TAO headers and reconciles
            // `Vary: Origin` cleanly on the final response!
            route_cors_preflight_handled = false;
        }
    }

    // 7. Declarative response headers (`add_header`: route overrides server when non-empty) & `expires`.
    let effective_add_headers: &[AddHeaderConfig] = if continuity_generated {
        &[]
    } else if route_add_headers.is_empty() {
        &snap.config.server.add_headers
    } else {
        route_add_headers
    };
    let nginx_error_page_headers = resp
        .extensions()
        .get::<NginxErrorPageHeadersApplied>()
        .is_some();
    if inference_response {
        preserve_inference_response_headers(resp.headers_mut());
    } else if !nginx_error_page_headers
        && (!effective_add_headers.is_empty() || route_expires.is_some())
    {
        let policy_allow = if api_protected
            && resp.extensions().get::<crate::DecisionTag>()
                == Some(&crate::DecisionTag("method_denied"))
        {
            resp.headers().get(http::header::ALLOW).cloned()
        } else {
            None
        };
        crate::acl::apply_route_response_headers(
            resp.status(),
            resp.headers_mut(),
            &crate::api_access::cors_header_rules(api_cors_preflight, effective_add_headers),
            route_expires,
            &final_vars,
            final_nginx.is_some(),
        );
        if let Some(allow) = policy_allow {
            resp.headers_mut().insert(http::header::ALLOW, allow);
        }
    }
    if !nginx_error_page_headers && let Some(nginx) = final_nginx {
        absolutize_nginx_location(resp.headers_mut(), nginx, &host, conn_info);
    }

    // 7d. Media-ready CORS & `Timing-Allow-Origin` response headers.
    if let Some(cors_cfg) = &route_cors
        && !route_cors_preflight_handled
        && !api_cors_preflight
    {
        apply_cors_headers(cors_cfg, req_origin_hdr.as_deref(), resp.headers_mut());
    }

    // 7e. Media streaming response intelligence (CTA-5006 CMSD & RFC 9218 Priority).
    if !continuity_generated && let Some(media_cfg) = &route_media {
        apply_cmsd_headers(
            media_cfg,
            resp.status(),
            &current_path,
            route_cmcd.as_deref(),
            resp.headers_mut(),
        );
        if let Some(prio) = route_priority
            && !resp.headers().contains_key("priority")
        {
            resp.headers_mut().insert(
                http::header::HeaderName::from_static("priority"),
                prio.to_header_value(),
            );
        }
    }

    // 7a. RFC 8297 `103 Early Hints` Link propagation (wire-level 103 emitted by HTTP/3 + Link
    //     preload headers attached on 2xx responses across H1/H2/H3).
    if !inference_response
        && !continuity_generated
        && resp.status().is_success()
        && !route_early_hints.is_empty()
    {
        let mut combined = resp
            .extensions()
            .get::<EarlyHintsLinks>()
            .map(|e| e.0.clone())
            .unwrap_or_default();
        for link_tmpl in route_early_hints {
            let expanded = expand_request_vars(link_tmpl, &final_vars);
            if let Ok(hv) = HeaderValue::from_str(&expanded) {
                if !resp
                    .headers()
                    .get_all(http::header::LINK)
                    .iter()
                    .any(|existing| existing == hv)
                {
                    resp.headers_mut().append(http::header::LINK, hv.clone());
                }
                if !combined.contains(&hv) {
                    combined.push(hv);
                }
            }
        }
        if !combined.is_empty() {
            resp.extensions_mut().insert(EarlyHintsLinks(combined));
        }
    }

    // 7b/c. Reserve space before either transformation collects DATA. Static
    // mounts perform their own compression directly in a bounded worker.
    let mut body_transformed = false;
    let transform = may_transform
        && !event_stream
        && !crate::inference::stream::is_event_stream(resp.headers());
    if transform
        && final_nginx.is_some()
        && let Some(filter) = route_sub_filter
    {
        prepare_nginx_sub_filter(&mut resp, &req_method, filter);
    }
    if transform && effective_compression.enabled && !served_by_static_mount {
        let pre_cl = resp.headers().get(http::header::CONTENT_LENGTH).cloned();
        let had_ce = resp.headers().contains_key(http::header::CONTENT_ENCODING);
        resp = transform_with_shutdown(
            resp,
            &req_method,
            req_accepted_enc.unwrap_or_default(),
            effective_compression,
            route_sub_filter.map(|filter| (filter, &final_vars)),
            Duration::from_millis(snap.config.limits.idle_timeout_ms),
            shutdown,
        )
        .await;
        if (!had_ce && resp.headers().contains_key(http::header::CONTENT_ENCODING))
            || (route_sub_filter.is_some()
                && req_method != Method::HEAD
                && resp.headers().get(http::header::CONTENT_LENGTH) != pre_cl.as_ref())
        {
            body_transformed = true;
        }
    } else if transform && let Some(filter) = route_sub_filter {
        let pre_cl = resp.headers().get(http::header::CONTENT_LENGTH).cloned();
        resp = maybe_apply_sub_filter(resp, &req_method, filter, &final_vars).await;
        if req_method != Method::HEAD
            && resp.headers().get(http::header::CONTENT_LENGTH) != pre_cl.as_ref()
        {
            body_transformed = true;
        }
    }
    if body_transformed
        && let Some(CacheByteAccounting::SliceTracked { transformed, .. }) =
            resp.extensions_mut().get_mut::<CacheByteAccounting>()
    {
        *transformed = true;
    }

    // 8. Declarative HTTP trailers (`add_trailer`).
    if !inference_response && !continuity_generated && !route_add_trailers.is_empty() {
        let mut trailer_map = http::HeaderMap::new();
        let mut trailer_names = Vec::new();
        let default_ok = is_add_header_default_status(resp.status());
        for rule in route_add_trailers {
            if (!rule.always && !default_ok) || rule.name.eq_ignore_ascii_case(receipts::HEADER) {
                continue;
            }
            if let Ok(name) = http::header::HeaderName::from_bytes(rule.name.as_bytes()) {
                if api_cors_preflight && crate::api_access::is_cors_response_header(name.as_str()) {
                    continue;
                }
                let expanded = expand_route_vars(&rule.value, &final_vars, final_nginx.is_some());
                if let Ok(val) = HeaderValue::from_str(&expanded) {
                    trailer_names.push(name.as_str().to_string());
                    trailer_map.append(name, val);
                }
            }
        }
        if !trailer_map.is_empty() {
            let (mut rp, rb) = resp.into_parts();
            // RFC 9112 §6.3 / §7.1: HTTP/1.1 trailers require chunked framing (no Content-Length)
            // and benefit from announcing names in the `Trailer` header.
            rp.headers.remove(http::header::CONTENT_LENGTH);
            if let Ok(hv) = HeaderValue::from_str(&trailer_names.join(", ")) {
                rp.headers.insert(http::header::TRAILER, hv);
            }
            resp = Response::from_parts(rp, rb.with_trailers(trailer_map));
        }
    }

    // 9. Per-response bandwidth throttling (`limit_rate` + `limit_rate_after`, with optional
    //    CMCD dynamic pacing override).
    let effective_limit_rate = match route_limit_rate_override {
        Some(overridden) => overridden,
        None => response_route.and_then(|r| r.limit_rate_bytes_per_sec),
    };
    let effective_limit_after = response_route.map_or(0, |r| r.limit_rate_after_bytes);
    if !inference_response
        && let Some(rate) = effective_limit_rate
        && rate > 0
    {
        let (rp, rb) = resp.into_parts();
        resp = Response::from_parts(rp, rb.with_rate_limit(rate, effective_limit_after));
    }

    if let Some(methods) = final_route_id.and_then(|id| snap.config.server.publication.get(id)) {
        publication::finalize(
            &mut resp,
            publication_preview,
            publication_method_denied.then_some(methods),
        );
    }

    // 10. Structured `access_log`, latency & TTFB histograms, cache hit/miss & byte-ratio
    //     metrics (exclusively from GateAegis's internal `CacheByteAccounting`, never spoofable
    //     upstream `X-Cache` headers), W3C OTLP span export, and RAII `ConnPermit`.
    if api_protected {
        crate::api_access::prevent_shared_caching(&mut resp);
    }
    // Response rules and filters may have appended cookies since the last hook.
    mark_sensitive_headers(resp.headers_mut());
    resp.headers_mut().remove(receipts::HEADER);
    if let Some((book, route, decision)) = receipt {
        book.issue(route, &req_method, decision, receipt_phase, &mut resp);
    }
    let cache_byte_metric: Option<(Arc<ServerMetrics>, CacheByteAccounting)> =
        resp.extensions_mut()
            .remove::<CacheByteAccounting>()
            .map(|acct| {
                let status_tag = match &acct {
                    CacheByteAccounting::Fixed(tag)
                    | CacheByteAccounting::SliceTracked { tag, .. } => *tag,
                };
                runtime.metrics.record_cache_status(status_tag);
                (Arc::clone(&runtime.metrics), acct)
            });
    let elapsed_to_headers = req_started.elapsed();
    runtime
        .metrics
        .observe_http_request_duration(elapsed_to_headers);
    runtime.metrics.observe_http_ttfb(elapsed_to_headers);
    let effective_logger = if response_route.is_some_and(|r| r.access_log.is_some()) {
        final_route_id.and_then(|rid| snap.route_access_loggers.get(rid))
    } else {
        snap.global_access_logger.as_ref()
    };
    let trace_id_for_log = trace_ctx
        .as_ref()
        .filter(|_| effective_logger.is_some_and(|l| l.is_enabled()))
        .map(|tc| tc.trace_id.clone())
        .unwrap_or_default();
    if let (Some(tel), Some(tc)) = (telemetry_rt.as_deref(), trace_ctx)
        && tc.sampled
    {
        tel.record_span_with(|| CompletedSpan {
            trace_id: tc.trace_id,
            span_id: tc.span_id,
            parent_span_id: tc.parent_span_id,
            name: format!("HTTP {}", req_method.as_str()),
            start_time_unix_nano: trace_start_ns,
            end_time_unix_nano: now_unix_nanos(),
            http_method: req_method.as_str().to_string(),
            http_status_code: resp.status().as_u16(),
            listener_id: conn_info.listener_id.clone(),
            route_id: final_route_id.map(str::to_owned),
            tls_kx: tls_kx.clone(),
            pqc_kx: conn_info.tls.as_ref().is_some_and(|t| t.is_post_quantum_kx),
        });
    }

    attach_access_log_with_trace(
        resp,
        effective_logger,
        conn_info,
        final_route_id
            .filter(|_| effective_logger.is_some_and(|l| l.is_enabled()))
            .map(str::to_owned),
        &host,
        &req_method,
        &current_path,
        if inference_response {
            &current_path
        } else {
            &orig_request_uri
        },
        req_protocol,
        &req_ua,
        if inference_response { "" } else { req_referer },
        &remote_addr_str,
        trace_id_for_log,
        req_started,
        conn_permit,
        cache_byte_metric,
        redact_access_path,
    )
}

fn build_redirect_response(status: StatusCode, location: &str) -> Response<GateBody> {
    let Ok(val) = HeaderValue::from_str(location) else {
        return simple_text_response(StatusCode::BAD_REQUEST, "invalid redirect Location header");
    };
    let mut resp = Response::new(GateBody::empty());
    *resp.status_mut() = status;
    resp.headers_mut().insert(http::header::LOCATION, val);
    resp
}

fn build_templated_redirect(
    status: u16,
    location: &str,
    vars: &RequestVars<'_>,
    nginx: bool,
) -> Response<GateBody> {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::FOUND);
    build_redirect_response(status, &expand_route_vars(location, vars, nginx))
}

fn build_configured_https_redirect(
    status: u16,
    vars: &RequestVars<'_>,
    path: &str,
    query: Option<&str>,
    nginx: bool,
) -> Response<GateBody> {
    if vars.host.is_empty() {
        return simple_text_response(
            StatusCode::BAD_REQUEST,
            "cannot build HTTPS redirect without Host",
        );
    }
    if nginx {
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::FOUND);
        return build_redirect_response(
            status,
            &format!("https://{}{}", vars.host, vars.request_uri),
        );
    }
    let (status, location) = build_https_redirect(vars.host, path, query, status);
    build_redirect_response(status, &location)
}

#[allow(clippy::too_many_arguments)]
async fn apply_wasm_request_hooks(
    snap: &DataPlaneSnapshot,
    metrics: &ServerMetrics,
    security: crate::security_log::SecurityContext<'_>,
    route_id: &str,
    plugins: &[String],
    method: &Method,
    path: &str,
    headers: &mut http::HeaderMap,
) -> Option<Response<GateBody>> {
    for id in plugins {
        let Some(plugin) = snap.wasm_plugins.get(id) else {
            continue;
        };
        if !plugin.has_on_request() {
            continue;
        }
        metrics.inc_wasm_invocation();
        match plugin
            .invoke_on_request_async(method.as_str(), path, headers)
            .await
        {
            Ok(WasmPluginOutcome::Continue) => {}
            Ok(WasmPluginOutcome::ShortCircuit(response)) => {
                metrics.inc_wasm_short_circuit();
                let status = response.status();
                if status == StatusCode::TOO_MANY_REQUESTS {
                    security.http_limit("wasm_request_limited", Some(route_id), status);
                } else if status.is_client_error() || status.is_server_error() {
                    security.http("wasm_request_denied", Some(route_id), status);
                }
                return Some(response);
            }
            Err(err) => {
                metrics.inc_wasm_trap();
                tracing::warn!(plugin = %plugin.id(), reason = err.log_code(), "WASM plugin on_request trapped or saturated");
                if !plugin.fail_open() {
                    security.http(
                        "wasm_request_fail_closed",
                        Some(route_id),
                        StatusCode::INTERNAL_SERVER_ERROR,
                    );
                    return Some(simple_text_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "wasm plugin execution failed",
                    ));
                }
            }
        }
    }
    None
}

async fn apply_wasm_response_hooks(
    snap: &DataPlaneSnapshot,
    metrics: &ServerMetrics,
    plugins: &[String],
    method: &Method,
    path: &str,
    request_headers: &http::HeaderMap,
    response: &mut Response<GateBody>,
) -> bool {
    for id in plugins {
        let Some(plugin) = snap.wasm_plugins.get(id) else {
            continue;
        };
        if !plugin.has_on_response() {
            continue;
        }
        metrics.inc_wasm_invocation();
        let status = response.status();
        if let Err(err) = plugin
            .invoke_on_response_async(
                method.as_str(),
                path,
                request_headers,
                status,
                response.headers_mut(),
            )
            .await
        {
            metrics.inc_wasm_trap();
            tracing::warn!(plugin = %plugin.id(), reason = err.log_code(), "WASM plugin on_response trapped or saturated");
            if !plugin.fail_open() {
                *response = simple_text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "wasm plugin execution failed",
                );
                return false;
            }
        }
    }
    true
}

async fn execute_nginx_slash_redirect(
    handler: Option<&dyn ErasedProxyHandler>,
    conn: &ConnectionInfo,
    meta: RequestMeta,
    req: Request<RequestBody>,
) -> Response<GateBody> {
    if let Some(handler) = handler {
        let meta_ref = &meta;
        handler
            .execute_with_delegate(
                conn,
                meta_ref,
                req,
                Box::new(move |req| {
                    Box::pin(async move {
                        nginx_slash_redirect(&meta_ref.normalized_path, req.uri().query())
                    })
                }),
            )
            .await
    } else {
        nginx_slash_redirect(&meta.normalized_path, req.uri().query())
    }
}

fn nginx_slash_redirect(path: &str, query: Option<&str>) -> Response<GateBody> {
    let mut location = format!("{path}/");
    if let Some(query) = query.filter(|query| !query.is_empty()) {
        location.push('?');
        location.push_str(query);
    }
    build_redirect_response(StatusCode::MOVED_PERMANENTLY, &location)
}

fn absolutize_nginx_location(
    headers: &mut http::HeaderMap,
    nginx: &crate::config::NginxRouteConfig,
    request_host: &str,
    conn: &ConnectionInfo,
) {
    if nginx.relative_redirects {
        return;
    }
    let Some(path) = headers
        .get(http::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.starts_with('/'))
    else {
        return;
    };
    let host = if nginx.server_name_in_redirect && !nginx.server_name.is_empty() {
        nginx.server_name.as_str()
    } else {
        request_host
    };
    let host = if host.is_empty() {
        match conn.local_addr.ip() {
            std::net::IpAddr::V4(ip) => std::borrow::Cow::Owned(ip.to_string()),
            std::net::IpAddr::V6(ip) => std::borrow::Cow::Owned(format!("[{ip}]")),
        }
    } else {
        std::borrow::Cow::Borrowed(host)
    };
    let (scheme, standard_port) = if conn.tls.is_some() {
        ("https", 443)
    } else {
        ("http", 80)
    };
    let port = conn.local_addr.port();
    let location = if nginx.omit_redirect_port || port == standard_port || port == 0 {
        format!("{scheme}://{host}{path}")
    } else {
        format!("{scheme}://{host}:{port}{path}")
    };
    if let Ok(value) = HeaderValue::from_str(&location) {
        headers.insert(http::header::LOCATION, value);
    }
}

fn rebuild_uri_with_path_and_query(
    orig: &http::Uri,
    new_path: &str,
    new_query: Option<&str>,
) -> Result<http::Uri, ()> {
    let pq = match new_query {
        Some(q) if !q.is_empty() => format!("{new_path}?{q}"),
        _ => new_path.to_string(),
    };
    let mut builder = http::Uri::builder().path_and_query(pq);
    if let Some(scheme) = orig.scheme() {
        builder = builder.scheme(scheme.clone());
    }
    if let Some(auth) = orig.authority() {
        builder = builder.authority(auth.clone());
    }
    builder.build().map_err(|_| ())
}

/// Computes the canonical RFC 9110 §7.2 public URI authority used consistently across cache
/// storage, `Location`/`Content-Location` resolution, distributed purges, and CMCD prefetch.
///
/// When `Host` / `:authority` omits `:port`, RFC 9110 §7.2 defines the target port as the
/// scheme's default port (`80` for `http`, `443` for `https`) — never the internal listener
/// socket port — so omitted-port and explicit default-port requests normalize identically across
/// listeners and distributed nodes, while explicit non-default ports (including ports equal to
/// the listener's own socket port) remain strictly isolated.
fn format_cache_authority(scheme: &str, host: &str, http_host: &str, _local_port: u16) -> String {
    let explicit_port = extract_port_from_authority(http_host);
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = explicit_port.unwrap_or(default_port);
    let is_default = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
    let formatted_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if is_default {
        formatted_host
    } else {
        format!("{formatted_host}:{port}")
    }
}

/// Returns `true` if `tmpl` references only canonical target-URI variables (`$scheme`, `$host`,
/// `$uri`, `$args`, `$request_uri`), meaning a target `Location` / `Content-Location` URI uniquely
/// determines its exact expanded `key_template`. `$http_host` is intentionally EXCLUDED (H7)
/// because it preserves raw client header casing (`INV.EXAMPLE:8080` vs `inv.example:8080`)!
fn key_template_is_uri_deterministic(tmpl: &str) -> bool {
    let bytes = tmpl.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let start = i + 1;
            let (name, next_i) = if start < bytes.len() && bytes[start] == b'{' {
                let mut end = start + 1;
                while end < bytes.len() && bytes[end] != b'}' {
                    end += 1;
                }
                if end >= bytes.len() {
                    return false;
                }
                (&tmpl[start + 1..end], end + 1)
            } else {
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                (&tmpl[start..end], end)
            };
            if !matches!(name, "scheme" | "host" | "uri" | "args" | "request_uri") {
                return false;
            }
            i = next_i;
        } else {
            i += 1;
        }
    }
    true
}

/// Returns `true` if a `rewrite` replacement template references ONLY regex capture groups
/// (`$1`..`$9`) and canonical target-URI variables (`$scheme`, `$host`, `$uri`, `$args`,
/// `$request_uri`), without raw per-request headers (`$http_host`, `$http_*`), `$remote_addr`,
/// or custom variables (H7).
fn rewrite_replacement_is_uri_deterministic(tmpl: &str) -> bool {
    let bytes = tmpl.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let start = i + 1;
            let (name, next_i) = if start < bytes.len() && bytes[start] == b'{' {
                let mut end = start + 1;
                while end < bytes.len() && bytes[end] != b'}' {
                    end += 1;
                }
                if end >= bytes.len() {
                    return false;
                }
                (&tmpl[start + 1..end], end + 1)
            } else {
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                (&tmpl[start..end], end)
            };
            let is_capture = name.len() == 1 && name.as_bytes()[0].is_ascii_digit();
            if !is_capture && !matches!(name, "scheme" | "host" | "uri" | "args" | "request_uri") {
                return false;
            }
            i = next_i;
        } else {
            i += 1;
        }
    }
    true
}

/// Per-request RFC 9111 §4.4 invalidation coordinator for unsafe HTTP methods (`PUT`, `POST`,
/// `DELETE`, `PATCH`) across `Proxy`, `FastCgi`, `Uwsgi`, and `Scgi` routes.
#[derive(Clone)]
struct UnsafeInvalidationContext {
    inner: Arc<UnsafeInvalidationInner>,
}

struct UnsafeInvalidationInner {
    snap: Arc<DataPlaneSnapshot>,
    listener_id: String,
    scheme: String,
    host: String,
    http_host: String,
    cache_authority: String,
    public_base_path: String,
    deferred_batch: crate::cache::DeferredUnsafeInvalidations,
    state: Mutex<UnsafeInvalidationState>,
}

#[derive(Default)]
struct UnsafeInvalidationState {
    upstream_responded: bool,
    upstream_succeeded: bool,
    committed_ops: std::collections::BTreeMap<String, Vec<crate::cache::BatchPurgeOp>>,
    committed_generations: std::collections::BTreeMap<String, u64>,
    committed_canonical_refs: std::collections::BTreeMap<String, Vec<(String, Option<String>)>>,
}

struct PendingFollowupBatch {
    cid: String,
    new_ops: Vec<crate::cache::BatchPurgeOp>,
    new_canonical_refs: Vec<(String, Option<String>)>,
    followup: Option<(u64, Vec<crate::cache::BatchPurgeOp>)>,
}

impl UnsafeInvalidationContext {
    #[allow(clippy::too_many_arguments)]
    fn new(
        snap: &Arc<DataPlaneSnapshot>,
        listener_id: &str,
        scheme: &str,
        host: &str,
        http_host: &str,
        local_port: u16,
        public_base_path: String,
        deferred_batch: crate::cache::DeferredUnsafeInvalidations,
    ) -> Self {
        let cache_authority = format_cache_authority(scheme, host, http_host, local_port);
        Self {
            inner: Arc::new(UnsafeInvalidationInner {
                snap: Arc::clone(snap),
                listener_id: listener_id.to_owned(),
                scheme: scheme.to_owned(),
                host: host.to_owned(),
                http_host: http_host.to_owned(),
                cache_authority,
                public_base_path,
                deferred_batch,
                state: Mutex::new(UnsafeInvalidationState::default()),
            }),
        }
    }

    fn mark_upstream_failed(&self) {
        let mut st = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !st.upstream_responded {
            st.upstream_responded = true;
            st.upstream_succeeded = false;
        }
    }

    fn collect_location_refs(headers: &http::HeaderMap) -> Vec<String> {
        let mut refs = Vec::new();
        for hdr_name in [http::header::LOCATION, http::header::CONTENT_LOCATION] {
            for val in headers
                .get_all(&hdr_name)
                .iter()
                .filter_map(|v| v.to_str().ok())
            {
                if !refs.iter().any(|existing: &String| existing == val) {
                    refs.push(val.to_owned());
                }
            }
        }
        refs
    }

    /// Commits upstream RFC 9111 §4.4 invalidations as soon as the origin responds (BEFORE
    /// `ProxyHandler::response_filter` runs) inside a detached Tokio task so downstream status
    /// rewrites, stripped `Location` headers, or client disconnects during filter execution can
    /// never lose an already-committed origin mutation.
    async fn on_upstream_response(&self, status: StatusCode, headers: &http::HeaderMap) {
        let succeeded = status.is_success() || status.is_redirection();
        let refs = if succeeded {
            Self::collect_location_refs(headers)
        } else {
            Vec::new()
        };
        let should_commit = {
            let mut st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.upstream_responded {
                false
            } else {
                st.upstream_responded = true;
                st.upstream_succeeded = succeeded;
                succeeded
            }
        };
        if !should_commit {
            return;
        }
        let inner = Arc::clone(&self.inner);
        let handle = tokio::spawn(async move {
            let upstream_canonical_refs: Vec<(String, Option<String>)> =
                canonicalize_same_origin_refs(
                    &inner.scheme,
                    &inner.cache_authority,
                    &inner.public_base_path,
                    &refs,
                );
            let ops_by_cache = resolve_cross_route_location_ops(
                &inner.snap,
                &inner.listener_id,
                &inner.scheme,
                &inner.host,
                &inner.http_host,
                &inner.cache_authority,
                &inner.public_base_path,
                Some(inner.deferred_batch.clone()),
                &refs,
            );
            for (cid, ops) in ops_by_cache {
                let deduped = crate::cache::dedup_batch_ops(&ops);
                if deduped.is_empty() {
                    continue;
                }
                if let Some((_, target_cache)) = inner.snap.caches.get(&cid) {
                    match target_cache.try_purge_batch_async(&deduped, None).await {
                        Ok((_, gen_opt)) => {
                            let mut st = inner
                                .state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            st.committed_ops.insert(cid.clone(), deduped);
                            st.committed_canonical_refs
                                .insert(cid.clone(), upstream_canonical_refs.clone());
                            if let Some(gen_num) = gen_opt {
                                st.committed_generations.insert(cid, gen_num);
                            }
                        }
                        Err(err) => {
                            tracing::error!(
                                cache = %cid,
                                error = %err,
                                "failed to publish distributed purge batch for unsafe method"
                            );
                        }
                    }
                }
            }
        });
        let _ = handle.await;
    }

    fn collect_pending_followups(
        &self,
        tagged_refs: &[(String, (String, Option<String>))],
    ) -> Vec<PendingFollowupBatch> {
        type DeltaGroup = (Vec<(String, Option<String>)>, Vec<String>, Vec<String>);
        type PrevStateMap = std::collections::BTreeMap<
            String,
            (Option<u64>, Option<Vec<crate::cache::BatchPurgeOp>>),
        >;

        // Snapshot committed per-cache state under the short lock and group cache IDs sharing the
        // exact same canonical reference delta so route resolution runs ONCE per unique delta set
        // outside the lock rather than O(N^2) across N caches.
        let (grouped_deltas, prev_state): (Vec<DeltaGroup>, PrevStateMap) = {
            let st = self
                .inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !st.upstream_succeeded {
                return Vec::new();
            }
            let mut groups: Vec<DeltaGroup> = Vec::new();
            let mut prev_map: PrevStateMap = std::collections::BTreeMap::new();
            for cid in self.inner.snap.caches.keys() {
                let committed_refs = st.committed_canonical_refs.get(cid);
                let mut delta_raw_refs = Vec::new();
                let mut delta_canonical_refs = Vec::new();
                for (raw_ref, canon) in tagged_refs {
                    if !committed_refs.is_some_and(|c| c.contains(canon))
                        && !delta_canonical_refs.contains(canon)
                    {
                        delta_raw_refs.push(raw_ref.clone());
                        delta_canonical_refs.push(canon.clone());
                    }
                }
                if delta_canonical_refs.is_empty() {
                    continue;
                }
                prev_map.insert(
                    cid.clone(),
                    (
                        st.committed_generations.get(cid).copied(),
                        st.committed_ops.get(cid).cloned(),
                    ),
                );
                if let Some((_, _, cids)) = groups
                    .iter_mut()
                    .find(|(canon_key, _, _)| *canon_key == delta_canonical_refs)
                {
                    cids.push(cid.clone());
                } else {
                    groups.push((delta_canonical_refs, delta_raw_refs, vec![cid.clone()]));
                }
            }
            (groups, prev_map)
        };

        let mut out = Vec::new();
        for (delta_canonical_refs, delta_raw_refs, cids) in grouped_deltas {
            let resolved_for_delta = resolve_cross_route_location_ops(
                &self.inner.snap,
                &self.inner.listener_id,
                &self.inner.scheme,
                &self.inner.host,
                &self.inner.http_host,
                &self.inner.cache_authority,
                &self.inner.public_base_path,
                None,
                &delta_raw_refs,
            );
            for cid in cids {
                let Some(ops) = resolved_for_delta.get(&cid) else {
                    continue;
                };
                // Deduplicate only within the newly introduced delta so a newly added or replaced
                // public URI that resolves to an already-committed publisher key still publishes a
                // follow-up generation for peers that reloaded routing rules after the upstream
                // commit.
                let new_ops = crate::cache::dedup_batch_ops(ops);
                if new_ops.is_empty() {
                    continue;
                }
                let followup = prev_state.get(&cid).and_then(|(gen_opt, prev_ops_opt)| {
                    gen_opt.and_then(|g| prev_ops_opt.as_ref().map(|prev| (g, prev.clone())))
                });
                out.push(PendingFollowupBatch {
                    cid,
                    new_ops,
                    new_canonical_refs: delta_canonical_refs.clone(),
                    followup,
                });
            }
        }
        out
    }

    /// If the origin succeeded AND `ProxyHandler::response_filter` preserved a 2xx/3xx status
    /// while adding or replacing `Location`/`Content-Location` references not already committed
    /// on the upstream response, resolves ONLY the newly introduced canonical same-origin
    /// references per cache ID and publishes genuinely new operations (attaching cumulative
    /// replay metadata when extending the immediately preceding upstream generation). Unchanged
    /// references (including equivalent relative/absolute rewrites) are skipped before
    /// aggregation so no redundant drift-check generation is emitted, while newly introduced or
    /// replaced references always publish so peers that reloaded after the upstream generation
    /// observe the update. Never treats an upstream failure rewritten to 2xx/3xx as a successful
    /// origin mutation.
    async fn on_final_response(&self, status: StatusCode, headers: &http::HeaderMap) {
        if !(status.is_success() || status.is_redirection()) {
            return;
        }
        let refs = Self::collect_location_refs(headers);
        if refs.is_empty() {
            return;
        }
        let tagged_refs: Vec<(String, (String, Option<String>))> = refs
            .into_iter()
            .filter_map(|raw_ref| {
                let (t_path, t_query) = crate::cache::resolve_same_origin_uri_ref(
                    &self.inner.scheme,
                    &self.inner.cache_authority,
                    &self.inner.public_base_path,
                    &raw_ref,
                )?;
                let norm_path = validate_and_normalize_path(&t_path).ok()?;
                Some((raw_ref, (norm_path, t_query)))
            })
            .collect();
        if tagged_refs.is_empty() {
            return;
        }
        let pending_by_cache = self.collect_pending_followups(&tagged_refs);
        if pending_by_cache.is_empty() {
            return;
        }
        let inner = Arc::clone(&self.inner);
        let handle = tokio::spawn(async move {
            for item in pending_by_cache {
                if let Some((_, target_cache)) = inner.snap.caches.get(&item.cid) {
                    match target_cache
                        .try_purge_batch_async(&item.new_ops, item.followup)
                        .await
                    {
                        Ok((_, gen_opt)) => {
                            let mut st = inner
                                .state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let entry = st.committed_ops.entry(item.cid.clone()).or_default();
                            entry.extend(item.new_ops);
                            *entry = crate::cache::dedup_batch_ops(entry);
                            let refs_entry = st
                                .committed_canonical_refs
                                .entry(item.cid.clone())
                                .or_default();
                            for canon in item.new_canonical_refs {
                                if !refs_entry.contains(&canon) {
                                    refs_entry.push(canon);
                                }
                            }
                            if let Some(gen_num) = gen_opt {
                                st.committed_generations.insert(item.cid, gen_num);
                            }
                        }
                        Err(err) => {
                            tracing::error!(
                                cache = %item.cid,
                                error = %err,
                                "failed to publish follow-up distributed purge batch for unsafe method"
                            );
                        }
                    }
                }
            }
        });
        let _ = handle.await;
    }
}

fn canonicalize_same_origin_refs(
    scheme_str: &str,
    cache_authority: &str,
    public_base_path: &str,
    raw_refs: &[String],
) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    for raw_ref in raw_refs {
        let Some((t_path, t_query)) = crate::cache::resolve_same_origin_uri_ref(
            scheme_str,
            cache_authority,
            public_base_path,
            raw_ref,
        ) else {
            continue;
        };
        let Ok(norm_path) = validate_and_normalize_path(&t_path) else {
            continue;
        };
        let pair = (norm_path, t_query);
        if !out.contains(&pair) {
            out.push(pair);
        }
    }
    out
}

/// Resolves `Location` and `Content-Location` references against the same origin, follows target
/// route `rewrite ... break|last` rules and `StaticFiles` `try_files` internal-redirect fallbacks
/// (up to `MAX_INTERNAL_REDIRECTS`), and computes the exact primary cache key used by normal GET
/// requests (preserving pre-`break` `vars` for `key_template` expansion and post-`break`
/// path/query for standard/empty-template fallback, matching `handle_http_request` 1:1).
///
/// Whenever a hop passes through a `StaticFiles` route with `try_files`, attaches a
/// [`crate::cache::TryFilesPurgeGuard`] so each node (local or distributed peer) evaluates
/// `try_files` against its own filesystem — invalidating peer nodes that lack a newly deployed
/// static file while preserving cache HITs whenever a node serves the static file directly.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn resolve_cross_route_location_ops(
    snap: &DataPlaneSnapshot,
    listener_id: &str,
    scheme_str: &str,
    host: &str,
    http_host_str: &str,
    cache_authority: &str,
    public_base_path: &str,
    deferred_batch: Option<crate::cache::DeferredUnsafeInvalidations>,
    raw_refs: &[String],
) -> std::collections::BTreeMap<String, Vec<crate::cache::BatchPurgeOp>> {
    let mut ops_by_cache: std::collections::BTreeMap<String, Vec<crate::cache::BatchPurgeOp>> =
        std::collections::BTreeMap::new();
    let table_fp = snap.routing_snapshot.routing_table_fingerprint.clone();
    let table_fp_opt = (!table_fp.is_empty()).then(|| table_fp.clone());
    if let Some(batch) = deferred_batch
        && let Ok(mut seeded) = batch.0.lock()
    {
        for (cid, mode, target) in seeded.drain(..) {
            ops_by_cache
                .entry(cid)
                .or_default()
                .push(crate::cache::BatchPurgeOp::with_checks(
                    mode,
                    target,
                    table_fp_opt.clone(),
                    Vec::new(),
                ));
        }
    }

    let mut uncached_same_origin_ref = false;
    for raw_ref in raw_refs {
        let Some((t_path, mut t_query)) = crate::cache::resolve_same_origin_uri_ref(
            scheme_str,
            cache_authority,
            public_base_path,
            raw_ref,
        ) else {
            continue;
        };
        let Ok(mut t_current_path) = validate_and_normalize_path(&t_path) else {
            continue;
        };
        let mut hop_guards: Vec<crate::cache::TryFilesPurgeGuard> = Vec::new();
        let mut landed_in_cache = false;

        for hop in 0..=MAX_INTERNAL_REDIRECTS {
            let hop_path = t_current_path.clone();
            let Some(target_match) = snap.route_table.match_request(listener_id, host, &hop_path)
            else {
                break;
            };

            let pre_break_path = t_current_path.clone();
            let pre_break_query = t_query.clone();

            let matching_non_det_flag = target_match
                .rewrites
                .iter()
                .find(|r| r.matches_path(&t_current_path))
                .and_then(|r| {
                    (!rewrite_replacement_is_uri_deterministic(r.replacement_str()))
                        .then_some(r.flag())
                });
            if let Some(flag) = matching_non_det_flag {
                let std_prefix = format!("{scheme_str}://{cache_authority}/");
                let custom_prefix = format!("{scheme_str}://{cache_authority}|");
                match flag {
                    crate::acl::RewriteFlag::Last => {
                        for cid in snap.caches.keys() {
                            let entry = ops_by_cache.entry(cid.clone()).or_default();
                            entry.push(crate::cache::BatchPurgeOp::with_checks(
                                PurgeMode::Prefix,
                                std_prefix.clone(),
                                table_fp_opt.clone(),
                                hop_guards.clone(),
                            ));
                            entry.push(crate::cache::BatchPurgeOp::with_checks(
                                PurgeMode::Prefix,
                                custom_prefix.clone(),
                                table_fp_opt.clone(),
                                hop_guards.clone(),
                            ));
                            landed_in_cache = true;
                        }
                        break;
                    }
                    crate::acl::RewriteFlag::Break => {
                        if matches!(target_match.action, RouteAction::StaticFiles { .. })
                            && !target_match.try_files.is_empty()
                        {
                            for cid in snap.caches.keys() {
                                let entry = ops_by_cache.entry(cid.clone()).or_default();
                                entry.push(crate::cache::BatchPurgeOp::with_checks(
                                    PurgeMode::Prefix,
                                    std_prefix.clone(),
                                    table_fp_opt.clone(),
                                    hop_guards.clone(),
                                ));
                                entry.push(crate::cache::BatchPurgeOp::with_checks(
                                    PurgeMode::Prefix,
                                    custom_prefix.clone(),
                                    table_fp_opt.clone(),
                                    hop_guards.clone(),
                                ));
                                landed_in_cache = true;
                            }
                            break;
                        }
                        let target_cache_id = match target_match.action {
                            RouteAction::Proxy { cache, .. }
                            | RouteAction::FastCgi { cache, .. }
                            | RouteAction::Uwsgi { cache, .. }
                            | RouteAction::Scgi { cache, .. } => cache.as_deref(),
                            _ => None,
                        };
                        if let Some(cid) = target_cache_id
                            && snap.caches.contains_key(cid)
                        {
                            let entry = ops_by_cache.entry(cid.to_owned()).or_default();
                            entry.push(crate::cache::BatchPurgeOp::with_checks(
                                PurgeMode::Prefix,
                                std_prefix,
                                table_fp_opt.clone(),
                                hop_guards.clone(),
                            ));
                            entry.push(crate::cache::BatchPurgeOp::with_checks(
                                PurgeMode::Prefix,
                                custom_prefix,
                                table_fp_opt.clone(),
                                hop_guards.clone(),
                            ));
                            landed_in_cache = true;
                        }
                        break;
                    }
                    crate::acl::RewriteFlag::Redirect | crate::acl::RewriteFlag::Permanent => {
                        break;
                    }
                }
            }

            let mut restarted = false;
            let mut public_path_after_break = t_current_path.clone();
            let mut forwarded_path = target_match.forwarded_path.to_string();
            if !target_match.rewrites.is_empty() {
                let args_ref = t_query.as_deref().unwrap_or("");
                let req_uri = if args_ref.is_empty() {
                    t_current_path.clone()
                } else {
                    format!("{t_current_path}?{args_ref}")
                };
                let rw_vars = RequestVars {
                    scheme: scheme_str,
                    host,
                    http_host: http_host_str,
                    remote_addr: "",
                    uri: &t_current_path,
                    args: args_ref,
                    request_uri: &req_uri,
                    x_forwarded_for: None,
                    tls_protocol: "",
                    tls_cipher: "",
                    tls_kx: "",
                    tls_ja4: "",
                    tls_client_spiffe_id: "",
                    custom_vars: None,
                    req_headers: None,
                };
                match evaluate_rewrites(
                    target_match.rewrites,
                    &t_current_path,
                    t_query.as_deref(),
                    &rw_vars,
                ) {
                    RewriteOutcome::NoMatch => {}
                    RewriteOutcome::Last { path, query } => {
                        if hop >= MAX_INTERNAL_REDIRECTS {
                            break;
                        }
                        let Ok(norm_rw) = validate_and_normalize_path(&path) else {
                            break;
                        };
                        t_current_path = norm_rw;
                        t_query = query;
                        restarted = true;
                    }
                    RewriteOutcome::Break { path, query } => {
                        let Ok(norm_rw) = validate_and_normalize_path(&path) else {
                            break;
                        };
                        public_path_after_break.clone_from(&norm_rw);
                        forwarded_path = norm_rw;
                        t_query = query;
                    }
                    RewriteOutcome::ExternalRedirect { .. } => {
                        break;
                    }
                }
            }
            if restarted {
                continue;
            }

            if matches!(target_match.action, RouteAction::StaticFiles { .. }) {
                if !target_match.try_files.is_empty()
                    && let Some((fb_path, fb_query)) = StaticFileMount::try_files_fallback_redirect(
                        &forwarded_path,
                        t_query.as_deref(),
                        target_match.try_files,
                    )
                {
                    if hop >= MAX_INTERNAL_REDIRECTS {
                        break;
                    }
                    let Ok(norm) = validate_and_normalize_path(&fb_path) else {
                        break;
                    };
                    hop_guards.push(crate::cache::TryFilesPurgeGuard {
                        route_id: target_match.id.to_owned(),
                        forwarded_path,
                        query: t_query.clone(),
                        expected_redirect_path: norm.clone(),
                        expected_redirect_query: fb_query.clone(),
                    });
                    t_current_path = norm;
                    t_query = fb_query;
                    continue;
                }
                break;
            }

            let target_cache_id = match target_match.action {
                RouteAction::Proxy { cache, .. }
                | RouteAction::FastCgi { cache, .. }
                | RouteAction::Uwsgi { cache, .. }
                | RouteAction::Scgi { cache, .. } => cache.as_deref(),
                _ => None,
            };
            if let Some(cid) = target_cache_id
                && snap.caches.contains_key(cid)
            {
                let entry = ops_by_cache.entry(cid.to_owned()).or_default();
                if let Some(tmpl) = target_match.cache_rules.key_template.as_deref() {
                    if key_template_is_uri_deterministic(tmpl) {
                        let pre_args = pre_break_query.as_deref().unwrap_or("");
                        let pre_req_uri = if pre_args.is_empty() {
                            pre_break_path.clone()
                        } else {
                            format!("{pre_break_path}?{pre_args}")
                        };
                        let uses_post_break_vars = matches!(
                            target_match.action,
                            RouteAction::Uwsgi { .. } | RouteAction::Scgi { .. }
                        );
                        let (tmpl_uri, tmpl_args) = if uses_post_break_vars {
                            (
                                public_path_after_break.as_str(),
                                t_query.as_deref().unwrap_or(""),
                            )
                        } else {
                            (pre_break_path.as_str(), pre_args)
                        };
                        let key_vars = RequestVars {
                            scheme: scheme_str,
                            host,
                            http_host: http_host_str,
                            remote_addr: "",
                            uri: tmpl_uri,
                            args: tmpl_args,
                            request_uri: &pre_req_uri,
                            x_forwarded_for: None,
                            tls_protocol: "",
                            tls_cipher: "",
                            tls_kx: "",
                            tls_ja4: "",
                            tls_client_spiffe_id: "",
                            custom_vars: None,
                            req_headers: None,
                        };
                        let custom = expand_request_vars(tmpl, &key_vars);
                        let target_key = if custom.is_empty() {
                            let norm_q = crate::cache::normalize_cache_query(
                                t_query.as_deref(),
                                target_match.cache_rules,
                            );
                            match norm_q {
                                Some(q) if !q.is_empty() => format!(
                                    "{scheme_str}://{cache_authority}{public_path_after_break}?{q}"
                                ),
                                _ => format!(
                                    "{scheme_str}://{cache_authority}{public_path_after_break}"
                                ),
                            }
                        } else {
                            format!("{scheme_str}://{cache_authority}|{custom}")
                        };
                        entry.push(crate::cache::BatchPurgeOp::with_checks(
                            PurgeMode::Exact,
                            target_key,
                            table_fp_opt.clone(),
                            hop_guards.clone(),
                        ));
                    } else {
                        let prefix = format!("{scheme_str}://{cache_authority}|");
                        entry.push(crate::cache::BatchPurgeOp::with_checks(
                            PurgeMode::Prefix,
                            prefix,
                            table_fp_opt.clone(),
                            hop_guards.clone(),
                        ));
                        let norm_q = crate::cache::normalize_cache_query(
                            t_query.as_deref(),
                            target_match.cache_rules,
                        );
                        let fallback_key = match norm_q {
                            Some(q) if !q.is_empty() => format!(
                                "{scheme_str}://{cache_authority}{public_path_after_break}?{q}"
                            ),
                            _ => {
                                format!("{scheme_str}://{cache_authority}{public_path_after_break}")
                            }
                        };
                        entry.push(crate::cache::BatchPurgeOp::with_checks(
                            PurgeMode::Exact,
                            fallback_key,
                            table_fp_opt.clone(),
                            hop_guards.clone(),
                        ));
                    }
                } else {
                    let norm_q = crate::cache::normalize_cache_query(
                        t_query.as_deref(),
                        target_match.cache_rules,
                    );
                    let target_key = match norm_q {
                        Some(q) if !q.is_empty() => {
                            format!("{scheme_str}://{cache_authority}{public_path_after_break}?{q}")
                        }
                        _ => format!("{scheme_str}://{cache_authority}{public_path_after_break}"),
                    };
                    entry.push(crate::cache::BatchPurgeOp::with_checks(
                        PurgeMode::Exact,
                        target_key,
                        table_fp_opt.clone(),
                        hop_guards.clone(),
                    ));
                }
                landed_in_cache = true;
            }
            break;
        }
        if !landed_in_cache {
            uncached_same_origin_ref = true;
        }
    }

    if uncached_same_origin_ref && let Some(fp) = table_fp_opt {
        let origin_prefix = format!("{scheme_str}://{cache_authority}/");
        for cid in snap.caches.keys() {
            let already_checked = ops_by_cache.get(cid).is_some_and(|ops| {
                ops.iter()
                    .any(|op| op.routing_fingerprint.as_deref() == Some(fp.as_str()))
            });
            if !already_checked {
                ops_by_cache.entry(cid.clone()).or_default().push(
                    crate::cache::BatchPurgeOp::drift_check_only(origin_prefix.clone(), fp.clone()),
                );
            }
        }
    }

    ops_by_cache
}

fn extract_port_from_authority(authority: &str) -> Option<u16> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (_, after) = rest.split_once(']')?;
        return after.strip_prefix(':')?.parse::<u16>().ok();
    }
    let (_, port_str) = authority.rsplit_once(':')?;
    port_str.parse::<u16>().ok()
}

/// Strips all configured auth output headers from untrusted incoming request headers BEFORE
/// authentication runs or any `$http_*` variable is evaluated (H2).
fn strip_route_auth_output_headers(
    headers: &mut http::HeaderMap,
    basic_auth: Option<&CompiledBasicAuth>,
    jwt_auth: Option<&CompiledJwtAuth>,
    auth_request: Option<&crate::auth::AuthRequestConfig>,
) {
    if let Some(ba) = basic_auth
        && let Some(hname) = ba.user_header()
    {
        headers.remove(hname);
    }
    if let Some(ja) = jwt_auth {
        for hname in ja.forward_claim_headers() {
            headers.remove(hname);
        }
    }
    if let Some(ar) = auth_request {
        for name_str in &ar.copy_headers {
            if let Ok(hname) = http::header::HeaderName::from_bytes(name_str.as_bytes()) {
                headers.remove(&hname);
            }
        }
    }
}

/// Dispatches a bounded, credential-stripped fire-and-forget asynchronous mirror subrequest (H8).
/// Invoked ONLY after authorization and `ProxyHandler::early_request_filter` have approved the
/// primary request, with a hard 10-second / 1 MiB response drain ceiling so slow/endless mirror
/// backends cannot exhaust `mirror_semaphores` or pin retired pools.
#[allow(clippy::too_many_arguments)]
fn spawn_bounded_mirror(
    mir_up: Arc<UpstreamRuntime>,
    permit: OwnedSemaphorePermit,
    mir_path: String,
    primary_req: &Request<RequestBody>,
    conn_info: &ConnectionInfo,
    meta: &RequestMeta,
    metrics: &Arc<ServerMetrics>,
    shutdown: watch::Receiver<bool>,
) {
    const MIRROR_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
    const MIRROR_MAX_DRAIN_BYTES: usize = 1024 * 1024;

    let mut mir_req = Request::new(RequestBody::empty(0));
    *mir_req.method_mut() = primary_req.method().clone();
    *mir_req.version_mut() = primary_req.version();
    if let Ok(new_uri) =
        rebuild_uri_with_path_and_query(primary_req.uri(), &mir_path, primary_req.uri().query())
    {
        *mir_req.uri_mut() = new_uri;
    } else {
        *mir_req.uri_mut() = primary_req.uri().clone();
    }
    let mut mir_hdrs = primary_req.headers().clone();
    mir_hdrs.remove(http::header::CONTENT_LENGTH);
    mir_hdrs.remove(http::header::TRANSFER_ENCODING);
    mir_hdrs.remove(http::header::AUTHORIZATION);
    mir_hdrs.remove(http::header::COOKIE);
    mir_hdrs.remove(http::header::PROXY_AUTHORIZATION);
    *mir_req.headers_mut() = mir_hdrs;
    if let Some(overrides) = primary_req.extensions().get::<ProxyHeaderOverrides>() {
        mir_req.extensions_mut().insert(overrides.clone());
    }

    let mir_conn = conn_info.clone();
    let mir_meta = RequestMeta {
        request_id: meta.request_id,
        host: meta.host.clone(),
        normalized_path: mir_path.clone(),
        forwarded_path: mir_path,
        matched_route_id: meta.matched_route_id.clone(),
        from_trusted_proxy: meta.from_trusted_proxy,
        started_at: meta.started_at,
    };
    let mir_metrics = Arc::clone(metrics);
    tokio::spawn(async move {
        use http_body_util::BodyExt as _;
        let _permit = permit;
        let _ = tokio::time::timeout(MIRROR_DRAIN_TIMEOUT, async move {
            let resp = mir_up
                .proxy_request(&mir_conn, &mir_meta, mir_req, &mir_metrics, shutdown)
                .await;
            let mut body = resp.into_body();
            let mut drained = 0usize;
            while let Some(Ok(frame)) = body.frame().await {
                if let Some(data) = frame.data_ref() {
                    drained = drained.saturating_add(data.len());
                    if drained >= MIRROR_MAX_DRAIN_BYTES {
                        break;
                    }
                }
            }
        })
        .await;
    });
}

/// Dispatches a bounded, policy-equivalent, credential-stripped background cache prefetch for a
/// validated CMCD `nor` (Next Object Request) relative media path matching the SAME route (H2).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn spawn_bounded_cmcd_prefetch(
    snap: &Arc<DataPlaneSnapshot>,
    hc_cache: Arc<HierarchicalCache>,
    up: Arc<UpstreamRuntime>,
    origin_shield: Option<Arc<UpstreamRuntime>>,
    extra_scope: Option<&str>,
    upstream_name: &str,
    route_id: String,
    route_cache_rules: crate::cache::RouteCacheRules,
    route_rate_limit: Option<&str>,
    route_conn_limit: Option<&str>,
    response_header_timeout_ms: Option<u64>,
    scheme_str: &'static str,
    cache_authority: String,
    host: String,
    http_host_str: &str,
    current_path: &str,
    nor: &str,
    client_ip: std::net::IpAddr,
    conn_info: &ConnectionInfo,
    from_trusted_proxy: bool,
    metrics: &Arc<ServerMetrics>,
    shutdown: watch::Receiver<bool>,
) {
    const PREFETCH_TIMEOUT: Duration = Duration::from_secs(15);
    const PREFETCH_MAX_DRAIN_BYTES: usize = 16 * 1024 * 1024;

    if route_cache_rules.key_template.is_some() {
        return;
    }
    let Some(next_uri_str) = resolve_safe_cmcd_nor(current_path, nor) else {
        return;
    };
    let next_path = next_uri_str
        .split_once('?')
        .map_or(next_uri_str.as_str(), |(p, _)| p);
    let Some(matched_next) =
        snap.route_table
            .match_request(&conn_info.listener_id, &host, next_path)
    else {
        return;
    };
    if matched_next.id != route_id {
        return;
    }
    let next_forwarded_path = matched_next.forwarded_path.into_owned();
    let Ok(next_uri) = next_uri_str.parse::<http::Uri>() else {
        return;
    };

    let mut pf_req = Request::new(RequestBody::empty(0));
    *pf_req.method_mut() = Method::GET;
    *pf_req.uri_mut() = next_uri;
    let effective_host_hdr = if http_host_str.is_empty() {
        host.as_str()
    } else {
        http_host_str
    };
    if let Ok(hv) = HeaderValue::from_str(effective_host_hdr) {
        pf_req.headers_mut().insert(http::header::HOST, hv);
    }

    // M15: Enforce the route's rate_limit and conn_limit policies on CMCD prefetches too!
    if let Some(rl_id) = route_rate_limit
        && let Some((_, limiter)) = snap.rate_limiters.get(rl_id)
        && !limiter.check(client_ip, pf_req.headers()).allowed
    {
        return;
    }
    let pf_conn_permit = if let Some(cl_id) = route_conn_limit
        && let Some((_, cl)) = snap.conn_limiters.get(cl_id)
    {
        let Some(p) = cl.try_acquire(client_ip, pf_req.headers()) else {
            return;
        };
        Some(p)
    } else {
        None
    };

    let dedup_key = format!("{scheme_str}://{cache_authority}{next_uri_str}");
    let Some((permit, inflight_ticket)) = snap.cmcd_prefetch.try_claim(client_ip, dedup_key) else {
        return;
    };
    if let Some(ms) = response_header_timeout_ms {
        pf_req
            .extensions_mut()
            .insert(ProxyTimeoutOverride(Duration::from_millis(ms)));
    }

    let public_path_key = next_path.to_string();
    let Some(scope_prefix) = snap.cache_scopes.proxy.get(upstream_name) else {
        return;
    };
    let extra = extra_scope.unwrap_or("");
    let upstream_scope = format!(
        "{}:{scope_prefix}{extra}{next_forwarded_path}",
        conn_info.listener_id
    );
    if origin_shield.is_some() {
        pf_req.extensions_mut().insert(crate::cache::ShieldRoute);
    }
    let pf_conn = conn_info.clone();
    let pf_meta = RequestMeta {
        request_id: 0,
        host,
        normalized_path: public_path_key.clone(),
        forwarded_path: next_forwarded_path,
        matched_route_id: Some(route_id),
        from_trusted_proxy,
        started_at: Instant::now(),
    };
    let pf_metrics = Arc::clone(metrics);

    tokio::spawn(async move {
        use http_body_util::BodyExt as _;
        let _permit = permit;
        let _ticket = inflight_ticket;
        let _pf_conn_permit = pf_conn_permit;
        let _ = tokio::time::timeout(PREFETCH_TIMEOUT, async move {
            let cache_shutdown = shutdown.clone();
            let resp = hc_cache
                .handle_cached_request_with_rules(
                    &upstream_scope,
                    scheme_str,
                    &cache_authority,
                    &public_path_key,
                    None,
                    &route_cache_rules,
                    pf_req,
                    cache_shutdown,
                    move |mut up_req| {
                        let up = Arc::clone(
                            origin_shield
                                .as_ref()
                                .filter(|_| {
                                    up_req
                                        .extensions()
                                        .get::<crate::cache::ShieldFetch>()
                                        .is_some()
                                })
                                .unwrap_or(&up),
                        );
                        let conn = pf_conn.clone();
                        let meta = pf_meta.clone();
                        let metrics = Arc::clone(&pf_metrics);
                        let sh = shutdown.clone();
                        async move {
                            up_req.extensions_mut().insert(CaptureFinalRequestHeaders);
                            let mut resp =
                                up.proxy_request(&conn, &meta, up_req, &metrics, sh).await;
                            resp.headers_mut().remove(receipts::HEADER);
                            resp
                        }
                    },
                )
                .await;
            let mut body = resp.into_body();
            let mut drained = 0usize;
            while let Some(Ok(frame)) = body.frame().await {
                if let Some(data) = frame.data_ref() {
                    drained = drained.saturating_add(data.len());
                    if drained >= PREFETCH_MAX_DRAIN_BYTES {
                        break;
                    }
                }
            }
        })
        .await;
    });
}

/// Preserves mandatory RFC 9110 response headers (`WWW-Authenticate`, `Allow`, `Retry-After`) from
/// `orig_headers` onto a custom error page when the original error status code is retained.
fn preserve_mandatory_error_headers(
    orig_headers: &http::HeaderMap,
    dest_headers: &mut http::HeaderMap,
) {
    for hdr in [
        http::header::WWW_AUTHENTICATE,
        http::header::ALLOW,
        http::header::RETRY_AFTER,
    ] {
        if !dest_headers.contains_key(&hdr) {
            for val in orig_headers.get_all(&hdr) {
                dest_headers.append(hdr.clone(), val.clone());
            }
        }
    }
}

fn preserve_inference_response_headers(headers: &mut http::HeaderMap) {
    headers.insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    headers.remove(http::header::SET_COOKIE);
    headers.remove(http::header::EXPIRES);
}

/// Zero-allocation early error logger: extracts `User-Agent`, `Referer`, and `remote_addr` ONLY
/// when `global_access_logger` is actually enabled.
#[allow(clippy::too_many_arguments)]
fn attach_early_error_log(
    resp: Response<GateBody>,
    logger: Option<&Arc<AccessLogger>>,
    conn_info: &ConnectionInfo,
    host: &str,
    raw_req: &Request<RequestBody>,
    protocol: &str,
    started_at: Instant,
    redact_metadata: bool,
) -> Response<GateBody> {
    if !logger.is_some_and(|l| l.is_enabled()) {
        return resp;
    }
    let uri = raw_req.uri();
    let ua = raw_req
        .headers()
        .get(http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let referer = if !redact_metadata && raw_req.headers().contains_key(http::header::REFERER) {
        "[redacted]"
    } else {
        ""
    };
    let remote = conn_info.peer_addr.ip().to_string();
    attach_access_log_only(
        resp,
        logger,
        conn_info,
        None,
        host,
        raw_req.method(),
        raw_req.uri().path(),
        uri.path(),
        protocol,
        ua,
        referer,
        &remote,
        started_at,
        None,
    )
}

/// The internal redirect used the nginx target location's response header settings.
#[derive(Clone, Copy)]
struct NginxErrorPageHeadersApplied;

fn nginx_directory_path<'a>(
    forwarded_path: &'a str,
    request_path: &'a str,
    alias: bool,
) -> std::borrow::Cow<'a, str> {
    if !alias {
        std::borrow::Cow::Borrowed(forwarded_path)
    } else if forwarded_path.ends_with('/') && !request_path.ends_with('/') {
        std::borrow::Cow::Owned(format!("{request_path}/"))
    } else {
        std::borrow::Cow::Borrowed(request_path)
    }
}

enum ErrorPageStaticResolution {
    Serve(String),
    SlashRedirect,
    Status(StatusCode, &'static str),
    InternalRedirect(String, Option<String>),
}

async fn resolve_nginx_error_page_static(
    mount: &StaticFileMount,
    m: &crate::router::MatchedRoute<'_>,
    path: &str,
    query: Option<&str>,
    index_fallbacks: &[String],
) -> ErrorPageStaticResolution {
    use ErrorPageStaticResolution as Resolution;
    let forwarded = if m.try_files.is_empty() {
        m.forwarded_path.to_string()
    } else {
        match mount
            .resolve_try_files_for_route(&m.forwarded_path, query, m.try_files, true)
            .await
        {
            TryFilesResolution::ServeStatic(path) => path,
            TryFilesResolution::Status(status) => {
                return Resolution::Status(status, "try_files status");
            }
            TryFilesResolution::InternalRedirect { path, query } => {
                return Resolution::InternalRedirect(path, query);
            }
        }
    };
    let directory_path = nginx_directory_path(&forwarded, path, m.alias);
    match mount
        .resolve_nginx_directory(&forwarded, directory_path.ends_with('/'), index_fallbacks)
        .await
    {
        DirectoryResolution::Serve => Resolution::Serve(forwarded),
        DirectoryResolution::Redirect => Resolution::SlashRedirect,
        DirectoryResolution::Forbidden => {
            Resolution::Status(StatusCode::FORBIDDEN, "directory index is forbidden")
        }
        DirectoryResolution::Index(index) => Resolution::InternalRedirect(
            format!("{directory_path}{index}"),
            query.map(str::to_owned),
        ),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn maybe_apply_error_page(
    orig_resp: Response<GateBody>,
    explicit_target: Option<&ErrorPageTarget>,
    snap: &Arc<DataPlaneSnapshot>,
    conn_info: &ConnectionInfo,
    runtime: &ConnRuntime,
    host: &str,
    method: &Method,
    req_headers: &http::HeaderMap,
    client_ip: std::net::IpAddr,
    vars: &RequestVars<'_>,
    from_trusted_proxy: bool,
    shutdown: watch::Receiver<bool>,
    source_admitted: bool,
    remaining_redirects: usize,
) -> Response<GateBody> {
    let orig_status = orig_resp.status();
    let status_key = orig_status.as_u16().to_string();
    let target = explicit_target.or_else(|| snap.config.server.error_pages.get(&status_key));
    let Some(target) = target else {
        return orig_resp;
    };
    let is_head = *method == Method::HEAD;
    let security = runtime.metrics.security(
        "http_error_page",
        &runtime.listener_id,
        snap.generation,
        Some(client_ip),
    );

    match target {
        ErrorPageTarget::Inline {
            body,
            content_type,
            status_override,
        } => {
            let status = status_override
                .and_then(|c| StatusCode::from_u16(c).ok())
                .unwrap_or(orig_status);
            let resp_body = if is_head {
                GateBody::empty()
            } else {
                GateBody::full(Bytes::copy_from_slice(body.as_bytes()))
            };
            let mut resp = Response::new(resp_body);
            *resp.status_mut() = status;
            if let Ok(cl) = HeaderValue::from_str(&body.len().to_string()) {
                resp.headers_mut().insert(http::header::CONTENT_LENGTH, cl);
            }
            if let Ok(ct) = HeaderValue::from_str(content_type) {
                resp.headers_mut().insert(http::header::CONTENT_TYPE, ct);
            }
            if status == orig_status {
                preserve_mandatory_error_headers(orig_resp.headers(), resp.headers_mut());
            }
            resp
        }
        ErrorPageTarget::File {
            path,
            content_type,
            status_override,
        } => {
            let path_owned = path.clone();
            let Ok(Ok(bytes)) =
                tokio::task::spawn_blocking(move || std::fs::read(&path_owned)).await
            else {
                return orig_resp;
            };
            let status = status_override
                .and_then(|c| StatusCode::from_u16(c).ok())
                .unwrap_or(orig_status);
            let len = bytes.len();
            let resp_body = if is_head {
                GateBody::empty()
            } else {
                GateBody::full(Bytes::from(bytes))
            };
            let mut resp = Response::new(resp_body);
            *resp.status_mut() = status;
            if let Ok(cl) = HeaderValue::from_str(&len.to_string()) {
                resp.headers_mut().insert(http::header::CONTENT_LENGTH, cl);
            }
            if let Ok(ct) = HeaderValue::from_str(content_type) {
                resp.headers_mut().insert(http::header::CONTENT_TYPE, ct);
            }
            if status == orig_status {
                preserve_mandatory_error_headers(orig_resp.headers(), resp.headers_mut());
            }
            resp
        }
        ErrorPageTarget::InternalUri {
            uri,
            status_override,
        } => {
            let migrated = snap.route_table.is_nginx_listener(&conn_info.listener_id);
            if migrated && remaining_redirects == 0 {
                return simple_text_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "error page internal redirect cycle detected",
                );
            }
            let parsed_target = if migrated {
                let Ok(target) = uri.parse::<http::Uri>() else {
                    return orig_resp;
                };
                Some(target)
            } else {
                None
            };
            let target_path = parsed_target.as_ref().map_or(uri.as_str(), http::Uri::path);
            let Ok(norm) = validate_and_normalize_path(target_path) else {
                return orig_resp;
            };
            let Some(route) = snap
                .route_table
                .match_compiled(&conn_info.listener_id, host, &norm)
            else {
                return orig_resp;
            };
            let proxy_slash_redirect = route.nginx_slash_redirect(&norm);
            let source_allows_slash_redirect = source_admitted
                && orig_resp
                    .extensions()
                    .get::<crate::handler::EarlyRequestResponse>()
                    .is_none();
            if proxy_slash_redirect && !source_allows_slash_redirect {
                return orig_resp;
            }
            let m = crate::router::build_matched_route(route, &norm);
            let nginx = route.nginx.as_ref();
            if snap.config.server.publication.contains_key(m.id) {
                security.http(
                    "publication_internal_target",
                    Some(m.id),
                    StatusCode::FORBIDDEN,
                );
                return simple_text_response(
                    StatusCode::FORBIDDEN,
                    "publication does not support internal error-page targets",
                );
            }
            if snap
                .config
                .server
                .inference
                .as_ref()
                .is_some_and(|config| config.routes.contains_key(m.id))
            {
                return orig_resp;
            }

            // Security boundary (H1): enforce ALL target route security policies on internal
            // `error_page` redirects — IP ACL, method restriction, `valid_referers`, `auth_basic`,
            // `auth_jwt`, `auth_request`, `secure_link`, and `rate_limit` — so a protected target
            // route can NEVER be accessed via an error-page internal redirect!
            if snap.config.server.api_access.contains_key(m.id) {
                security.http(
                    "protected_api_internal_target",
                    Some(m.id),
                    StatusCode::FORBIDDEN,
                );
                return simple_text_response(
                    StatusCode::FORBIDDEN,
                    "error page targets protected API",
                );
            }
            if !m.access_list.is_empty() && !m.access_list.is_allowed(client_ip) {
                security.http("route_acl", Some(m.id), StatusCode::FORBIDDEN);
                return simple_text_response(StatusCode::FORBIDDEN, "access denied");
            }
            let effective_method = if is_head { Method::HEAD } else { Method::GET };
            if !m.allowed_methods.is_empty() && !m.allowed_methods.contains(&effective_method) {
                security.http(
                    "route_method_denied",
                    Some(m.id),
                    StatusCode::METHOD_NOT_ALLOWED,
                );
                return simple_text_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            }

            let parsed_uri = if let Some(target) = parsed_target {
                rebuild_uri_with_path_and_query(&target, &norm, target.query())
            } else {
                norm.parse::<http::Uri>().map_err(|_| ())
            };
            let Ok(parsed_uri) = parsed_uri else {
                return orig_resp;
            };
            let mut clean_headers = http::HeaderMap::new();
            for (name, value) in req_headers {
                let lower = name.as_str();
                if matches!(
                    lower,
                    "range"
                        | "if-range"
                        | "if-none-match"
                        | "if-modified-since"
                        | "if-match"
                        | "if-unmodified-since"
                        | "content-length"
                        | "transfer-encoding"
                ) {
                    continue;
                }
                clean_headers.append(name.clone(), value.clone());
            }

            if let Some(vr) = m.valid_referers
                && let Err(code) = check_valid_referer(vr, &clean_headers, host)
            {
                security.http("referer_denied", Some(m.id), code);
                return simple_text_response(code, "invalid referer");
            }
            if !m.allowed_spiffe_trust_domains.is_empty() || !m.allowed_spiffe_ids.is_empty() {
                let spiffe_ok = conn_info
                    .tls
                    .as_ref()
                    .and_then(|t| t.peer_spiffe_id.as_deref())
                    .is_some_and(|sid| {
                        spiffe_id_matches_policy(
                            sid,
                            m.allowed_spiffe_trust_domains,
                            m.allowed_spiffe_ids,
                        )
                    });
                if !spiffe_ok {
                    runtime.metrics.inc_spiffe_denied();
                    security.http("spiffe_denied", Some(m.id), StatusCode::FORBIDDEN);
                    return simple_text_response(
                        StatusCode::FORBIDDEN,
                        "client SPIFFE X.509-SVID identity unauthorized",
                    );
                }
            }

            let basic_auth_opt = if snap.route_basic_auth.is_empty() {
                None
            } else {
                snap.route_basic_auth.get(m.id)
            };
            let jwt_auth_opt = if snap.route_jwt_auth.is_empty() {
                None
            } else {
                snap.route_jwt_auth.get(m.id)
            };
            strip_route_auth_output_headers(
                &mut clean_headers,
                basic_auth_opt.map(Arc::as_ref),
                jwt_auth_opt.map(Arc::as_ref),
                m.auth_request,
            );

            let mut target_authenticated = false;
            if let Some(basic_auth) = basic_auth_opt {
                if let Err(unauth) = basic_auth.verify_request(&mut clean_headers).await {
                    security.http("basic_auth_denied", Some(m.id), unauth.status());
                    return unauth;
                }
                target_authenticated = true;
            }
            if let Some(jwt_auth) = jwt_auth_opt {
                let remote_jwks_up = jwt_auth
                    .jwks_upstream_id()
                    .and_then(|id| snap.upstreams.get(id));
                if let Err(unauth) = jwt_auth
                    .verify_request(
                        &mut clean_headers,
                        remote_jwks_up,
                        conn_info,
                        &runtime.metrics,
                        shutdown.clone(),
                    )
                    .await
                {
                    security.http("jwt_auth_denied", Some(m.id), unauth.status());
                    return unauth;
                }
                target_authenticated = true;
            }
            if let Some(ar_cfg) = m.auth_request {
                let ar_res = if let Some(auth_up) = snap.upstreams.get(&ar_cfg.upstream) {
                    evaluate_auth_request(
                        ar_cfg,
                        auth_up,
                        conn_info,
                        &mut clean_headers,
                        &effective_method,
                        host,
                        &norm,
                        from_trusted_proxy,
                        &runtime.metrics,
                        shutdown.clone(),
                    )
                    .await
                } else {
                    Err(simple_text_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "auth_request upstream not found",
                    ))
                };
                if let Err(denied) = ar_res {
                    security.http("auth_subrequest_denied", Some(m.id), denied.status());
                    return denied;
                }
                target_authenticated = true;
            }
            let target_args = parsed_uri.query().unwrap_or("").to_string();
            let target_headers = clean_headers.clone();
            let target_remote_addr = if vars.remote_addr.is_empty() {
                client_ip.to_string()
            } else {
                String::new()
            };
            let target_base_vars = RequestVars {
                host: nginx
                    .filter(|_| host.is_empty())
                    .map_or(vars.host, |nginx| nginx.server_name.as_str()),
                remote_addr: if vars.remote_addr.is_empty() {
                    &target_remote_addr
                } else {
                    vars.remote_addr
                },
                uri: &norm,
                args: &target_args,
                request_uri: if nginx.is_some() {
                    vars.request_uri
                } else {
                    &norm
                },
                req_headers: Some(&target_headers),
                custom_vars: None,
                ..*vars
            };
            let nginx_target_vars = nginx.map(|nginx| {
                let mut custom = snap.traffic_engine.evaluate(client_ip, &target_base_vars);
                if let Some(protocol) = vars
                    .custom_vars
                    .and_then(|values| values.get("server_protocol"))
                {
                    custom.insert("server_protocol".into(), protocol.clone());
                }
                custom.insert("server_name".into(), nginx.server_name.clone());
                custom.insert(
                    "server_port".into(),
                    conn_info.local_addr.port().to_string(),
                );
                custom.insert("request_method".into(), effective_method.as_str().into());
                custom.insert(
                    "proxy_host".into(),
                    nginx.proxy_host.clone().unwrap_or_default(),
                );
                custom
            });
            let target_vars = RequestVars {
                custom_vars: nginx_target_vars.as_ref().or(vars.custom_vars),
                ..target_base_vars
            };
            if let Some(sl_cfg) = m.secure_link {
                if let Err(denied) = verify_secure_link(sl_cfg, parsed_uri.query(), &target_vars) {
                    security.http("secure_link_denied", Some(m.id), denied.status());
                    return denied;
                }
                target_authenticated = true;
            }
            if let Some(sc_cfg) = m.signed_cookie {
                if let Err(denied) = verify_signed_cookie(
                    sc_cfg,
                    &clean_headers,
                    target_vars.uri,
                    &client_ip.to_string(),
                ) {
                    security.http("signed_cookie_denied", Some(m.id), denied.status());
                    return denied;
                }
                target_authenticated = true;
            }
            if let Some(rl_id) = m.rate_limit
                && let Some((_, limiter)) = snap.rate_limiters.get(rl_id)
            {
                let decision = limiter.check(client_ip, &clean_headers);
                if !decision.allowed {
                    runtime.metrics.inc_rate_limit_rejected();
                    let response = rate_limit_exceeded_response(decision);
                    security.http_limit("rate_limit", Some(m.id), response.status());
                    return response;
                }
            }

            if crate::continuity::rule(&snap.config.server.continuity, m.id, &effective_method)
                .is_some()
            {
                return simple_text_response(
                    StatusCode::BAD_REQUEST,
                    "continuity operation requires a direct request",
                );
            }
            if m.propagate_pqc_headers {
                inject_pqc_telemetry_headers(&mut clean_headers, conn_info.tls.as_ref());
            }

            let target_conn_permit = if nginx.is_some()
                && let Some(limit) = m.conn_limit.and_then(|id| snap.conn_limiters.get(id))
            {
                match limit.1.try_acquire(client_ip, &clean_headers) {
                    Some(permit) => Some(permit),
                    None => {
                        return simple_text_response(
                            limit.1.rejection_status(),
                            "concurrent connection limit exceeded",
                        );
                    }
                }
            } else {
                None
            };

            let mut internal_req = Request::new(RequestBody::empty(0));
            *internal_req.method_mut() = effective_method.clone();
            *internal_req.uri_mut() = parsed_uri;
            *internal_req.headers_mut() = clean_headers;
            if target_authenticated {
                internal_req.extensions_mut().insert(RouteAuthenticated);
            }

            if nginx.is_some()
                && !proxy_slash_redirect
                && let Some(response) = apply_wasm_request_hooks(
                    snap,
                    &runtime.metrics,
                    security,
                    m.id,
                    m.wasm_plugins,
                    &effective_method,
                    &norm,
                    internal_req.headers_mut(),
                )
                .await
            {
                return response;
            }

            let mut meta = RequestMeta {
                request_id: runtime.next_request_id.fetch_add(1, Ordering::Relaxed),
                host: host.to_string(),
                normalized_path: norm.clone(),
                forwarded_path: m.forwarded_path.to_string(),
                matched_route_id: Some(m.id.to_string()),
                from_trusted_proxy,
                started_at: Instant::now(),
            };
            let mut directory_slash_redirect = false;
            if let Some(nginx) = nginx
                && matches!(m.action, RouteAction::StaticFiles { .. })
                && let Some(mount) = snap.static_mounts.get(m.id)
            {
                match resolve_nginx_error_page_static(
                    mount,
                    &m,
                    &norm,
                    internal_req.uri().query(),
                    &nginx.index_fallbacks,
                )
                .await
                {
                    ErrorPageStaticResolution::Serve(path) => meta.forwarded_path = path,
                    ErrorPageStaticResolution::SlashRedirect if source_allows_slash_redirect => {
                        directory_slash_redirect = true;
                    }
                    ErrorPageStaticResolution::SlashRedirect => return orig_resp,
                    ErrorPageStaticResolution::Status(status, message) => {
                        return simple_text_response(status, message);
                    }
                    ErrorPageStaticResolution::InternalRedirect(path, query) => {
                        let Ok(path) = validate_and_normalize_path(&path) else {
                            return simple_text_response(
                                StatusCode::BAD_REQUEST,
                                "invalid error page internal redirect path",
                            );
                        };
                        let Ok(uri) = rebuild_uri_with_path_and_query(
                            internal_req.uri(),
                            &path,
                            query.as_deref(),
                        ) else {
                            return simple_text_response(
                                StatusCode::BAD_REQUEST,
                                "invalid error page internal redirect URI",
                            );
                        };
                        let target = ErrorPageTarget::InternalUri {
                            uri: uri.to_string(),
                            status_override: *status_override,
                        };
                        drop(target_conn_permit);
                        // Re-select and admit the next route. Keep the original request
                        // headers as the admission input, not the previous route's state.
                        return Box::pin(maybe_apply_error_page(
                            orig_resp,
                            Some(&target),
                            snap,
                            conn_info,
                            runtime,
                            host,
                            method,
                            req_headers,
                            client_ip,
                            vars,
                            from_trusted_proxy,
                            shutdown,
                            source_admitted,
                            remaining_redirects - 1,
                        ))
                        .await;
                    }
                }
            }
            let meta_ref = &meta;
            let target_compression = m.compression.unwrap_or(&snap.config.server.compression);
            let filter_shutdown = (target_compression.enabled
                && !m.sub_filter.is_empty()
                && !matches!(m.action, RouteAction::StaticFiles { .. }))
            .then(|| shutdown.clone());

            let mut rendered = match m.action {
                _ if proxy_slash_redirect => {
                    let method = internal_req.method().clone();
                    if let Some(response) = apply_wasm_request_hooks(
                        snap,
                        &runtime.metrics,
                        security,
                        m.id,
                        m.wasm_plugins,
                        &method,
                        &norm,
                        internal_req.headers_mut(),
                    )
                    .await
                    {
                        response
                    } else {
                        let mut response = execute_nginx_slash_redirect(
                            runtime.handler.as_deref(),
                            conn_info,
                            meta,
                            internal_req,
                        )
                        .await;
                        apply_wasm_response_hooks(
                            snap,
                            &runtime.metrics,
                            m.wasm_plugins,
                            &method,
                            &norm,
                            &target_headers,
                            &mut response,
                        )
                        .await;
                        response
                    }
                }
                RouteAction::RedirectHttps { status } if nginx.is_some() => {
                    build_configured_https_redirect(
                        *status,
                        &target_vars,
                        &norm,
                        internal_req.uri().query(),
                        true,
                    )
                }
                RouteAction::Redirect { status, location } if nginx.is_some() => {
                    build_templated_redirect(*status, location, &target_vars, true)
                }
                _ if directory_slash_redirect => {
                    meta.forwarded_path.clone_from(&norm);
                    execute_nginx_slash_redirect(
                        runtime.handler.as_deref(),
                        conn_info,
                        meta,
                        internal_req,
                    )
                    .await
                }
                RouteAction::StaticFiles { .. } => {
                    let Some(mount) = snap.static_mounts.get(m.id).cloned() else {
                        return orig_resp;
                    };
                    if let Some(handler) = &runtime.handler {
                        handler
                            .execute_with_delegate(
                                conn_info,
                                meta_ref,
                                internal_req,
                                Box::new(move |req| {
                                    Box::pin(async move {
                                        let (p, _) = req.into_parts();
                                        mount
                                            .serve(
                                                meta_ref.forwarded_path.as_str(),
                                                &p.method,
                                                &p.headers,
                                            )
                                            .await
                                    })
                                }),
                            )
                            .await
                    } else {
                        mount
                            .serve(
                                meta_ref.forwarded_path.as_str(),
                                internal_req.method(),
                                internal_req.headers(),
                            )
                            .await
                    }
                }
                RouteAction::FixedResponse {
                    status,
                    body,
                    content_type,
                } => {
                    let body = if nginx.is_some() {
                        std::borrow::Cow::Owned(expand_route_vars(body, &target_vars, true))
                    } else {
                        std::borrow::Cow::Borrowed(body.as_str())
                    };
                    let resp_body = if is_head {
                        GateBody::empty()
                    } else {
                        GateBody::full(Bytes::copy_from_slice(body.as_bytes()))
                    };
                    let mut out = Response::new(resp_body);
                    *out.status_mut() = StatusCode::from_u16(*status).unwrap_or(StatusCode::OK);
                    if let Ok(cl) = HeaderValue::from_str(&body.len().to_string()) {
                        out.headers_mut().insert(http::header::CONTENT_LENGTH, cl);
                    }
                    if let Ok(ct) = HeaderValue::from_str(content_type) {
                        out.headers_mut().insert(http::header::CONTENT_TYPE, ct);
                    }
                    out
                }
                RouteAction::Proxy { upstream, .. } => {
                    let Some(up) = snap.upstreams.get(upstream).cloned() else {
                        return orig_resp;
                    };
                    if let Some(authority) = nginx.and_then(|nginx| nginx.proxy_host.as_ref()) {
                        internal_req
                            .extensions_mut()
                            .insert(NginxProxyHost(authority.clone()));
                    }
                    if !m.proxy_set_headers.is_empty() {
                        let mut overrides = Vec::with_capacity(m.proxy_set_headers.len());
                        for (k, tmpl) in m.proxy_set_headers {
                            if let Ok(hname) = http::header::HeaderName::from_bytes(k.as_bytes()) {
                                let expanded =
                                    expand_route_vars(tmpl, &target_vars, nginx.is_some());
                                if expanded.is_empty() {
                                    overrides.push((hname, None));
                                } else if let Ok(hval) = HeaderValue::from_str(&expanded) {
                                    overrides.push((hname, Some(hval)));
                                }
                            }
                        }
                        internal_req
                            .extensions_mut()
                            .insert(ProxyHeaderOverrides(overrides));
                    }
                    if let Some(ms) = m.response_header_timeout_ms {
                        internal_req
                            .extensions_mut()
                            .insert(ProxyTimeoutOverride(Duration::from_millis(ms)));
                    }
                    let metrics = Arc::clone(&runtime.metrics);
                    let mut r = if let Some(handler) = &runtime.handler {
                        handler
                            .execute_with_delegate(
                                conn_info,
                                meta_ref,
                                internal_req,
                                Box::new(move |req| {
                                    Box::pin(async move {
                                        up.proxy_request(
                                            conn_info, meta_ref, req, &metrics, shutdown,
                                        )
                                        .await
                                    })
                                }),
                            )
                            .await
                    } else {
                        up.proxy_request(conn_info, meta_ref, internal_req, &metrics, shutdown)
                            .await
                    };
                    if !m.proxy_hide_headers.is_empty()
                        || !m.proxy_redirect.is_empty()
                        || !m.proxy_cookie_domain.is_empty()
                        || !m.proxy_cookie_path.is_empty()
                        || !m.proxy_cookie_flags.is_empty()
                    {
                        apply_route_proxy_response_mutations(
                            r.headers_mut(),
                            m.proxy_hide_headers,
                            m.proxy_redirect,
                            m.proxy_cookie_domain,
                            m.proxy_cookie_path,
                            m.proxy_cookie_flags,
                            &target_vars,
                            nginx.is_some(),
                        );
                    }
                    r
                }
                RouteAction::FastCgi {
                    upstream,
                    root,
                    index,
                    split_path_info,
                    verify_local_root,
                    ..
                } => {
                    let Some(fcgi) = snap.fastcgi_upstreams.get(upstream).cloned() else {
                        return orig_resp;
                    };
                    let metrics = Arc::clone(&runtime.metrics);
                    let params = FastCgiRouteParams {
                        root: root.clone(),
                        index: index.clone(),
                        split_path_info: *split_path_info,
                        verify_local_root: *verify_local_root,
                    };
                    if let Some(handler) = &runtime.handler {
                        handler
                            .execute_with_delegate(
                                conn_info,
                                meta_ref,
                                internal_req,
                                Box::new(move |req| {
                                    Box::pin(async move {
                                        fcgi.execute_request(
                                            conn_info, meta_ref, &params, req, &metrics, shutdown,
                                        )
                                        .await
                                    })
                                }),
                            )
                            .await
                    } else {
                        fcgi.execute_request(
                            conn_info,
                            meta_ref,
                            &params,
                            internal_req,
                            &metrics,
                            shutdown,
                        )
                        .await
                    }
                }
                RouteAction::Uwsgi {
                    upstream,
                    modifier1,
                    modifier2,
                    params,
                    ..
                } => {
                    let Some(uwsgi) = snap.uwsgi_upstreams.get(upstream).cloned() else {
                        return orig_resp;
                    };
                    let body_idle_timeout =
                        Duration::from_millis(snap.config.limits.idle_timeout_ms);
                    let m1 = *modifier1;
                    let m2 = *modifier2;
                    let target_vars_ref = &target_vars;
                    if let Some(handler) = &runtime.handler {
                        handler
                            .execute_with_delegate(
                                conn_info,
                                meta_ref,
                                internal_req,
                                Box::new(move |req| {
                                    Box::pin(async move {
                                        let Ok(resolved_params) = with_post_delegate_vars(
                                            target_vars_ref,
                                            meta_ref,
                                            &req,
                                            |post_vars| resolve_gateway_params(params, post_vars),
                                        ) else {
                                            return simple_text_response(
                                                StatusCode::BAD_REQUEST,
                                                "invalid uWSGI request parameters",
                                            );
                                        };
                                        uwsgi
                                            .execute_request(
                                                conn_info,
                                                meta_ref,
                                                req,
                                                m1,
                                                m2,
                                                &resolved_params,
                                                body_idle_timeout,
                                                shutdown,
                                            )
                                            .await
                                    })
                                }),
                            )
                            .await
                    } else {
                        let Ok(resolved_params) = resolve_gateway_params(params, &target_vars)
                        else {
                            return simple_text_response(
                                StatusCode::BAD_REQUEST,
                                "invalid uWSGI request parameters",
                            );
                        };
                        uwsgi
                            .execute_request(
                                conn_info,
                                meta_ref,
                                internal_req,
                                m1,
                                m2,
                                &resolved_params,
                                body_idle_timeout,
                                shutdown,
                            )
                            .await
                    }
                }
                RouteAction::Scgi {
                    upstream, params, ..
                } => {
                    let Some(scgi) = snap.scgi_upstreams.get(upstream).cloned() else {
                        return orig_resp;
                    };
                    let body_idle_timeout =
                        Duration::from_millis(snap.config.limits.idle_timeout_ms);
                    let target_vars_ref = &target_vars;
                    if let Some(handler) = &runtime.handler {
                        handler
                            .execute_with_delegate(
                                conn_info,
                                meta_ref,
                                internal_req,
                                Box::new(move |req| {
                                    Box::pin(async move {
                                        let Ok(resolved_params) = with_post_delegate_vars(
                                            target_vars_ref,
                                            meta_ref,
                                            &req,
                                            |post_vars| resolve_gateway_params(params, post_vars),
                                        ) else {
                                            return simple_text_response(
                                                StatusCode::BAD_REQUEST,
                                                "invalid SCGI request parameters",
                                            );
                                        };
                                        scgi.execute_request(
                                            conn_info,
                                            meta_ref,
                                            req,
                                            &resolved_params,
                                            body_idle_timeout,
                                            shutdown,
                                        )
                                        .await
                                    })
                                }),
                            )
                            .await
                    } else {
                        let Ok(resolved_params) = resolve_gateway_params(params, &target_vars)
                        else {
                            return simple_text_response(
                                StatusCode::BAD_REQUEST,
                                "invalid SCGI request parameters",
                            );
                        };
                        scgi.execute_request(
                            conn_info,
                            meta_ref,
                            internal_req,
                            &resolved_params,
                            body_idle_timeout,
                            shutdown,
                        )
                        .await
                    }
                }
                RouteAction::Memcached {
                    upstream,
                    key_template,
                    default_content_type,
                    gzip_flag,
                } => {
                    let Some(mc) = snap.memcached_upstreams.get(upstream).cloned() else {
                        return orig_resp;
                    };
                    if let Some(handler) = &runtime.handler {
                        let target_vars_ref = &target_vars;
                        let key_tmpl = key_template.as_str();
                        let default_ct = default_content_type.as_str();
                        let gf = *gzip_flag;
                        handler
                            .execute_with_delegate(
                                conn_info,
                                meta_ref,
                                internal_req,
                                Box::new(move |req| {
                                    Box::pin(async move {
                                        let expanded_key = with_post_delegate_vars(
                                            target_vars_ref,
                                            meta_ref,
                                            &req,
                                            |post_vars| expand_request_vars(key_tmpl, post_vars),
                                        );
                                        mc.execute_request_with_expanded_key(
                                            req.method(),
                                            &expanded_key,
                                            default_ct,
                                            gf,
                                            shutdown,
                                        )
                                        .await
                                    })
                                }),
                            )
                            .await
                    } else {
                        mc.execute_request(
                            internal_req.method(),
                            key_template,
                            default_content_type,
                            *gzip_flag,
                            &target_vars,
                            shutdown,
                        )
                        .await
                    }
                }
                RouteAction::Default => {
                    if let Some(handler) = &runtime.handler {
                        handler.execute(conn_info, meta_ref, internal_req).await
                    } else {
                        DefaultHandler::render_direct(conn_info, meta_ref)
                    }
                }
                _ => return orig_resp,
            };

            // Use the error_page status for content responses. A configured redirect
            // commits its own status. Target backend or policy failures keep their status.
            let use_error_page_status = match m.action {
                _ if proxy_slash_redirect => false,
                RouteAction::RedirectHttps { .. } | RouteAction::Redirect { .. } => false,
                RouteAction::FixedResponse { body, .. } if nginx.is_some() && !body.is_empty() => {
                    true
                }
                _ => rendered.status().is_success(),
            };
            if use_error_page_status {
                let status = status_override
                    .and_then(|c| StatusCode::from_u16(c).ok())
                    .unwrap_or(orig_status);
                *rendered.status_mut() = status;
                if status == orig_status {
                    preserve_mandatory_error_headers(orig_resp.headers(), rendered.headers_mut());
                }
            }
            if let Some(nginx) = nginx {
                if !proxy_slash_redirect {
                    apply_wasm_response_hooks(
                        snap,
                        &runtime.metrics,
                        m.wasm_plugins,
                        &effective_method,
                        &norm,
                        &target_headers,
                        &mut rendered,
                    )
                    .await;
                }
                if !crate::continuity::is_generated(&orig_resp)
                    && !crate::continuity::is_generated(&rendered)
                {
                    let add_headers = if m.add_headers.is_empty() {
                        &snap.config.server.add_headers
                    } else {
                        m.add_headers
                    };
                    crate::acl::apply_route_response_headers(
                        rendered.status(),
                        rendered.headers_mut(),
                        add_headers,
                        m.expires,
                        &target_vars,
                        true,
                    );
                    absolutize_nginx_location(rendered.headers_mut(), nginx, host, conn_info);
                }
                if !m.sub_filter.is_empty()
                    && !crate::continuity::is_generated(&rendered)
                    && !crate::inference::stream::is_event_stream(rendered.headers())
                {
                    prepare_nginx_sub_filter(&mut rendered, &effective_method, m.sub_filter);
                    rendered = if let Some(shutdown) = filter_shutdown {
                        transform_with_shutdown(
                            rendered,
                            &effective_method,
                            parse_accepted_encodings(&target_headers),
                            target_compression,
                            Some((m.sub_filter, &target_vars)),
                            Duration::from_millis(snap.config.limits.idle_timeout_ms),
                            shutdown,
                        )
                        .await
                    } else {
                        maybe_apply_sub_filter(
                            rendered,
                            &effective_method,
                            m.sub_filter,
                            &target_vars,
                        )
                        .await
                    };
                }
                rendered
                    .extensions_mut()
                    .insert(NginxErrorPageHeadersApplied);
            }
            if let Some(permit) = target_conn_permit {
                return rendered.map(|body| body.with_observer(move |_| drop(permit)));
            }
            rendered
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn attach_access_log_only(
    resp: Response<GateBody>,
    logger: Option<&Arc<AccessLogger>>,
    conn_info: &ConnectionInfo,
    route_id: Option<String>,
    host: &str,
    method: &Method,
    uri: &str,
    request_uri: &str,
    protocol: &str,
    user_agent: &str,
    referer: &str,
    remote_addr: &str,
    started_at: Instant,
    conn_permit: Option<ConnPermit>,
) -> Response<GateBody> {
    if conn_permit.is_none() && !logger.is_some_and(|l| l.is_enabled()) {
        return resp;
    }
    attach_access_log_with_trace(
        resp,
        logger,
        conn_info,
        route_id,
        host,
        method,
        uri,
        request_uri,
        protocol,
        user_agent,
        referer,
        remote_addr,
        String::new(),
        started_at,
        conn_permit,
        None,
        false,
    )
}

fn record_observed_cache_bytes(
    metrics: &ServerMetrics,
    acct: CacheByteAccounting,
    bytes_sent: u64,
) {
    match acct {
        CacheByteAccounting::Fixed(x_cache_tag) => {
            metrics.record_cache_bytes(x_cache_tag, bytes_sent);
        }
        CacheByteAccounting::SliceTracked {
            segments,
            transformed,
            ..
        } => {
            // N7 & M20: Reconcile ordered per-frame HIT/MISS provenance against the exact
            // `bytes_sent` delivered to the wire so `hit_bytes + miss_bytes == bytes_sent`
            // holds even under throttling, mid-stream client disconnect, AND body
            // transforms (`sub_filter` / dynamic compression, using proportional attribution
            // so transformed wire lengths never skew front-loaded segments)!
            let (mut hit_b, mut miss_b) = (0u64, 0u64);
            if transformed {
                let (mut raw_hit, mut raw_miss) = (0u64, 0u64);
                if let Ok(mut segs) = segments.lock() {
                    while let Some((seg_len, is_hit)) = segs.pop_front() {
                        if is_hit {
                            raw_hit = raw_hit.saturating_add(seg_len);
                        } else {
                            raw_miss = raw_miss.saturating_add(seg_len);
                        }
                    }
                }
                let raw_total = raw_hit.saturating_add(raw_miss);
                if raw_total > 0 {
                    let scaled = u128::from(bytes_sent).saturating_mul(u128::from(raw_hit))
                        / u128::from(raw_total);
                    hit_b = u64::try_from(scaled).unwrap_or(bytes_sent);
                    miss_b = bytes_sent.saturating_sub(hit_b);
                } else {
                    miss_b = bytes_sent;
                }
            } else {
                let mut rem = bytes_sent;
                if let Ok(mut segs) = segments.lock() {
                    while rem > 0
                        && let Some((seg_len, is_hit)) = segs.pop_front()
                    {
                        let take = rem.min(seg_len);
                        if is_hit {
                            hit_b = hit_b.saturating_add(take);
                        } else {
                            miss_b = miss_b.saturating_add(take);
                        }
                        rem = rem.saturating_sub(take);
                    }
                }
                if rem > 0 {
                    miss_b = miss_b.saturating_add(rem);
                }
            }
            metrics.record_cache_split_bytes(hit_b, miss_b);
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn attach_access_log_with_trace(
    resp: Response<GateBody>,
    logger: Option<&Arc<AccessLogger>>,
    conn_info: &ConnectionInfo,
    route_id: Option<String>,
    host: &str,
    method: &Method,
    uri: &str,
    request_uri: &str,
    protocol: &str,
    user_agent: &str,
    referer: &str,
    remote_addr: &str,
    trace_id: String,
    started_at: Instant,
    conn_permit: Option<ConnPermit>,
    cache_byte_metric: Option<(Arc<ServerMetrics>, CacheByteAccounting)>,
    redact_access_path: bool,
) -> Response<GateBody> {
    let status = resp.status().as_u16();
    let Some(logger) = logger.filter(|l| l.accepts(status, uri)).cloned() else {
        // limit_conn and cache byte accounting cover body transmission even if this
        // response isn't logged.
        return match (conn_permit, cache_byte_metric) {
            (None, None) => resp,
            (permit, metric) => resp.map(|body| {
                body.with_observer(move |bytes_sent| {
                    drop(permit);
                    if let Some((metrics, acct)) = metric {
                        record_observed_cache_bytes(&metrics, acct, bytes_sent);
                    }
                })
            }),
        };
    };
    let listener = conn_info.listener_id.clone();
    let host_owned = host.to_string();
    let method_owned = method.as_str().to_string();
    let uri_owned = if redact_access_path { "-" } else { uri }.to_string();
    let req_uri_owned = if redact_access_path {
        "-"
    } else {
        crate::access_log::log_path(request_uri)
    }
    .to_string();
    let proto_owned = protocol.to_string();
    let ua_owned = user_agent.to_string();
    let ref_owned = crate::access_log::log_referer(referer).to_string();
    let remote_owned = remote_addr.to_string();
    let tls_protocol = conn_info
        .tls
        .as_ref()
        .and_then(|t| t.protocol_version)
        .map_or_else(String::new, |v| format!("{v:?}"));
    let tls_kx = conn_info
        .tls
        .as_ref()
        .and_then(|t| t.key_exchange_group)
        .map_or_else(String::new, |g| format!("{g:?}"));
    let tls_cipher = conn_info
        .tls
        .as_ref()
        .and_then(|t| t.cipher_suite)
        .map_or_else(String::new, |c| format!("{c:?}"));
    let tls_ja4 = conn_info
        .tls
        .as_ref()
        .and_then(|t| t.ja4.clone())
        .unwrap_or_default();
    let spiffe_id = conn_info
        .tls
        .as_ref()
        .and_then(|t| t.peer_spiffe_id.clone())
        .unwrap_or_default();

    let (parts, body) = resp.into_parts();
    let observed = body.with_observer(move |bytes_sent| {
        drop(conn_permit);
        if let Some((metrics, acct)) = cache_byte_metric {
            record_observed_cache_bytes(&metrics, acct, bytes_sent);
        }
        let timestamp_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        logger.log_accepted(&AccessLogRecord {
            timestamp_ms,
            remote_addr: remote_owned,
            listener,
            route_id,
            host: host_owned,
            method: method_owned,
            uri: uri_owned,
            request_uri: req_uri_owned,
            protocol: proto_owned,
            status,
            body_bytes_sent: bytes_sent,
            duration_ms: started_at.elapsed().as_secs_f64() * 1000.0,
            user_agent: ua_owned,
            referer: ref_owned,
            tls_protocol,
            tls_kx,
            tls_cipher,
            tls_ja4,
            spiffe_id,
            trace_id,
        });
    });
    Response::from_parts(parts, observed)
}

fn apply_global_acl_response_headers(
    response: &mut Response<GateBody>,
    rules: &[AddHeaderConfig],
    api_protected: bool,
    api_cors_preflight: bool,
    vars: &RequestVars<'_>,
) {
    apply_response_header_mutations(
        response.status(),
        response.headers_mut(),
        &crate::api_access::cors_header_rules(api_cors_preflight, rules),
        None,
        vars,
    );
    if api_protected {
        crate::api_access::prevent_shared_caching(response);
    }
}

fn simple_text_response(status: StatusCode, msg: &'static str) -> Response<GateBody> {
    let mut resp = Response::new(GateBody::full(Bytes::from_static(msg.as_bytes())));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

/// Pure-safe `AsyncRead` + `AsyncWrite` wrapper enforcing `limits.idle_timeout_ms` across both
/// HTTP/1.1 keep-alive waits and HTTP/2 idle connections so `max_connections` cannot be exhausted
/// by stalled peers.
struct IdleTimeoutIo<T> {
    inner: T,
    framing: Option<(Arc<HttpConnection>, framing::Framing)>,
    timeout: Duration,
    deadline: TokioInstant,
    sleep: Pin<Box<Sleep>>,
}

impl<T> IdleTimeoutIo<T> {
    fn new(inner: T, timeout: Duration) -> Self {
        let sleep = Box::pin(tokio::time::sleep(timeout));
        Self {
            inner,
            timeout,
            deadline: sleep.deadline(),
            framing: None,
            sleep,
        }
    }

    fn reset_deadline(&mut self) {
        // Traffic can only postpone the deadline. Avoid moving an active timer between
        // wheel slots on every burst, without rounding away the last part of a timeout.
        self.deadline = TokioInstant::now()
            .checked_add(self.timeout)
            .unwrap_or(self.deadline);
    }

    fn poll_idle_expired(&mut self, cx: &mut Context<'_>) -> bool {
        if self.sleep.as_mut().poll(cx).is_pending() {
            return false;
        }
        if TokioInstant::now() >= self.deadline {
            return true;
        }
        self.sleep.as_mut().reset(self.deadline);
        self.sleep.as_mut().poll(cx).is_ready()
    }

    fn poll_write_result(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<std::io::Result<usize>>,
    ) -> Poll<std::io::Result<usize>> {
        match result {
            Poll::Ready(Ok(written)) => {
                if written > 0 {
                    self.reset_deadline();
                }
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => {
                if self.poll_idle_expired(cx) {
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "connection write idle timeout exceeded",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for IdleTimeoutIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    if let Some((conn, guard)) = &mut self.framing {
                        if conn.upgraded.load(Ordering::Acquire) {
                            self.framing = None;
                        } else if let Err(err) = guard.check(&buf.filled()[before..]) {
                            if let Some(runtime) = &conn.framing_security {
                                runtime
                                    .metrics
                                    .security(
                                        "http",
                                        &runtime.listener_id,
                                        runtime.snapshot.load().generation,
                                        Some(conn.info.peer_addr.ip()),
                                    )
                                    .deny("h1_framing_rejected");
                            }
                            // Never expose a rejected head or any pipelined
                            // bytes behind it to the HTTP dispatcher.
                            buf.set_filled(before);
                            return Poll::Ready(Err(err));
                        }
                    }
                    self.reset_deadline();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => {
                if self.poll_idle_expired(cx) {
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "connection idle timeout exceeded",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for IdleTimeoutIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.poll_write_result(cx, result)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        if bufs.len() == 1 {
            return self.poll_write(cx, &bufs[0]);
        }
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.poll_write_result(cx, result)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
impl Server {
    pub(crate) fn upstream_for_test(&self, id: &str) -> Option<Arc<UpstreamRuntime>> {
        self.snapshot.load().upstreams.get(id).cloned()
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod accept_tests {
    use super::{Config, ServerBuilder};
    use std::{net::SocketAddr, time::Duration};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn ja4_split_header_and_payload_replay_once_then_release() {
        for len in [8_u16, 16_379, 16_380] {
            let mut wire = vec![0x16, 3, 1];
            wire.extend_from_slice(&len.to_be_bytes());
            wire.resize(5 + usize::from(len), 0);
            wire.extend_from_slice(b"tail");
            let (mut sender, mut reader) = tokio::io::duplex(3);
            let write = async { sender.write_all(&wire).await.expect("write") };
            let read = async {
                let (prefix, fp) = super::sniff_tls_client_hello_for_ja4(
                    &mut reader,
                    tokio::time::Instant::now() + Duration::from_secs(4),
                )
                .await
                .expect("sniff");
                assert!(fp.is_none());
                let count = if len > 16_379 {
                    5
                } else {
                    5 + usize::from(len)
                };
                assert_eq!(prefix, wire[..count]);
                let mut stream = super::PrefixedIo::new(reader, prefix);
                let mut replay = vec![0; wire.len()];
                stream
                    .read_exact(&mut replay[..2])
                    .await
                    .expect("first read");
                stream
                    .read_exact(&mut replay[2..count])
                    .await
                    .expect("rest");
                assert_eq!(stream.prefix.capacity(), 0);
                stream.read_exact(&mut replay[count..]).await.expect("tail");
                assert_eq!(wire, replay);
            };
            tokio::join!(write, read);
        }
    }

    async fn request(addr: SocketAddr, proxy: bool) -> bool {
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut io = tokio::net::TcpStream::connect(addr).await.expect("connect");
            let mut data = Vec::new();
            if proxy {
                data.extend_from_slice(b"PROXY TCP4 192.0.2.1 192.0.2.2 8000 80\r\n");
            }
            data.extend_from_slice(
                b"GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
            );
            if io.write_all(&data).await.is_err() {
                return false;
            }
            let mut reply = Vec::new();
            let _ = io.read_to_end(&mut reply).await;
            reply.starts_with(b"HTTP/1.1 200 ") && reply.ends_with(b"\r\n\r\nok")
        })
        .await
        .expect("reply deadline")
    }

    #[tokio::test]
    #[allow(clippy::panic)]
    async fn cancelled_read_releases_publication_but_not_disk_permit() {
        let text = "[[listeners]]\nid='http'\nbind='127.0.0.1:0'\nprotocol='http'\n";
        let cfg = Config::from_toml_str(text).expect("config");
        let handle = ServerBuilder::new(cfg.clone())
            .build()
            .expect("build")
            .start()
            .await
            .expect("start");
        let controller = &handle.controller;
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, gate) = std::sync::mpsc::channel();
        {
            let read = controller.reload_with_reader(
                move || {
                    let _ = started.send(());
                    let _ = gate.recv_timeout(Duration::from_secs(5));
                    Config::from_toml_str(text)
                },
                false,
            );
            tokio::select! {
                result = read => panic!("unexpected completion: {result:?}"),
                result = ready => result.expect("reading"),
            }
        }
        assert!(controller.disk_reader.try_lock().is_err());
        assert!(controller.reload_lock.try_lock().is_ok());
        assert_eq!(
            handle
                .reload_config(cfg, false)
                .await
                .expect("memory update")
                .generation,
            2
        );
        release.send(()).expect("finish");
        drop(
            tokio::time::timeout(Duration::from_secs(2), controller.disk_reader.lock())
                .await
                .expect("unlocked"),
        );
        assert_eq!(controller.current_generation(), 2);
        handle.shutdown_gracefully().await.expect("shutdown");
    }

    #[tokio::test]
    async fn disk_reloads_serialize_before_read_and_retain_last_good_state() {
        let text = "[[listeners]]\nid='http'\nbind='127.0.0.1:0'\nprotocol='http'\n";
        let cfg = Config::from_toml_str(text).expect("config");
        let handle = ServerBuilder::new(cfg)
            .build()
            .expect("build")
            .start()
            .await
            .expect("start");
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("ga-reload-{}-{stamp}.toml", std::process::id()));
        let controller = &handle.controller;
        let held = controller.reload_lock.lock().await;
        // A missing file must not even be opened before admission.
        assert!(
            tokio::time::timeout(
                Duration::from_millis(30),
                handle.reload_from_file(&path, false)
            )
            .await
            .is_err()
        );
        std::fs::write(&path, text).expect("write");
        drop(held);
        let (a, b) = tokio::join!(
            handle.reload_from_file(&path, false),
            handle.reload_from_file(&path, false)
        );
        let mut generations = [a.expect("first").generation, b.expect("second").generation];
        generations.sort_unstable();
        assert_eq!(generations, [2, 3]);
        for invalid in ["include=['missing.toml']\n", "[limits]\nmax_handshakes=0\n"] {
            std::fs::write(&path, format!("{invalid}{text}")).expect("write invalid");
            assert!(handle.reload_from_file(&path, false).await.is_err());
            assert_eq!(controller.current_generation(), 3);
        }
        std::fs::remove_file(path).expect("remove");
        handle.shutdown_gracefully().await.expect("shutdown");
    }

    #[tokio::test]
    async fn shutdown_drains_signal_reload_and_intent_uses_locked_generation() {
        use std::io::Write as _;
        let dir = tempfile::tempdir().expect("directory");
        let key = dir.path().join("audit.key");
        let journal = dir.path().join("audit.jsonl");
        let path = dir.path().join("config.toml");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        options
            .open(&key)
            .expect("key")
            .write_all(&[42; 32])
            .expect("write");
        let input = format!(
            "[[listeners]]\nid='http'\nbind='127.0.0.1:0'\nprotocol='http'\n[server.audit_log]\npath={}\nkey_file={}\n",
            serde_json::to_string(&journal).expect("journal path"),
            serde_json::to_string(&key).expect("key path"),
        );
        std::fs::write(&path, &input).expect("config");
        let config = Config::load_file(&path).expect("config");
        let handle = ServerBuilder::new(config.clone())
            .build()
            .expect("build")
            .start()
            .await
            .expect("start");
        let controller = &handle.controller;
        let lock = super::Arc::clone(&controller.reload_lock)
            .lock_owned()
            .await;
        // Model the CLI shutdown signal dropping its wait on a queued reload.
        assert!(
            tokio::time::timeout(Duration::from_millis(30), handle.reload_from_signal(&path))
                .await
                .is_err()
        );
        assert!(controller.signal_reload.try_lock().is_err());
        assert_eq!(std::fs::metadata(&journal).expect("journal").len(), 0);
        controller
            .publish_validated_config_detailed((config, None), false, lock, true, &mut None)
            .await
            .expect("earlier reload");
        handle.shutdown_gracefully().await.expect("shutdown");
        let text = std::fs::read_to_string(&journal).expect("journal");
        let rows: Vec<serde_json::Value> = text
            .lines()
            .map(|row| serde_json::from_str(row).expect("record"))
            .collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["record"]["generation"], 2);
        assert_eq!(rows[0]["record"]["result"], "started");
        assert_eq!(rows[1]["record"]["generation"], 3);
        assert_eq!(rows[1]["record"]["result"], "succeeded");
        assert_eq!(rows[1]["record"]["intent_sequence"], rows[0]["sequence"]);
    }

    #[tokio::test]
    async fn reordered_upstreams_preserve_only_unchanged_live_endpoints() {
        let mut cfg = Config::from_toml_str(
            r#"
[[listeners]]
id="http"
bind="127.0.0.1:0"
protocol="http"
[[routes]]
listener="http"
path_exact="/"
host="*"
action={type="fixed_response",status=200,body="ok"}
[[upstreams]]
id="one"
endpoints=[{addr="192.0.2.1:80"}]
[[upstreams]]
id="two"
endpoints=[{addr="192.0.2.2:80"}]
[[upstreams]]
id="three"
endpoints=[{addr="192.0.2.3:80"}]
"#,
        )
        .expect("config");
        let handle = ServerBuilder::new(cfg.clone())
            .build()
            .expect("build")
            .start()
            .await
            .expect("start");
        for (id, addr) in [("one", "192.0.2.1:80"), ("three", "192.0.2.3:80")] {
            handle
                .mutate_upstream(
                    id,
                    super::UpstreamMutationOp::Update {
                        address: addr.into(),
                        weight: Some(17),
                        backup: None,
                        down: None,
                    },
                )
                .expect("weight");
        }
        cfg.upstreams.reverse();
        cfg.upstreams[1].id = "new".into();
        cfg.upstreams[2].endpoints[0].addr = "192.0.2.4:80".into();
        handle.reload_config(cfg, false).await.expect("reload");
        let live = handle.list_upstreams();
        assert_eq!(
            live.iter().map(|u| u.id.as_str()).collect::<Vec<_>>(),
            ["new", "one", "three"]
        );
        assert_eq!(live[1].endpoints[0].address, "192.0.2.4:80");
        assert_eq!(live[1].endpoints[0].weight, 1);
        assert_eq!(live[2].endpoints[0].weight, 17);
        handle.shutdown_gracefully().await.expect("shutdown");
    }

    #[tokio::test]
    async fn reordered_listeners_keep_identity_and_pick_up_changed_trust() {
        let mut cfg = Config::from_toml_str(
            r#"
[server]
trusted_proxies=["127.0.0.1/32"]
[[listeners]]
id="a"
bind="127.0.0.1:0"
protocol="http"
[[listeners]]
id="b"
bind="127.0.0.1:0"
protocol="http"
[[routes]]
listener="a"
path_exact="/"
host="*"
action={type="fixed_response",status=200,body="ok"}
[[routes]]
listener="b"
path_exact="/"
host="*"
action={type="fixed_response",status=200,body="ok"}
"#,
        )
        .expect("config");
        let handle = ServerBuilder::new(cfg.clone())
            .build()
            .expect("build")
            .start()
            .await
            .expect("start");
        let a = handle
            .bound_listeners()
            .iter()
            .find(|l| l.id == "a")
            .expect("a")
            .local_addr;
        let b = handle
            .bound_listeners()
            .iter()
            .find(|l| l.id == "b")
            .expect("b")
            .local_addr;
        assert!(request(a, false).await);
        assert!(request(b, false).await);
        cfg.listeners[0].proxy_protocol = true;
        cfg.listeners.swap(0, 1);
        handle
            .reload_config(cfg.clone(), false)
            .await
            .expect("reorder");
        assert!(request(b, false).await);
        assert!(request(a, true).await);
        assert!(!request(a, false).await);
        cfg.server.trusted_proxies = vec!["192.0.2.1/32".into()];
        handle.reload_config(cfg, false).await.expect("trust");
        assert!(!request(a, true).await);
        assert!(request(b, false).await);
        handle.shutdown_gracefully().await.expect("shutdown");
    }
}

#[cfg(test)]
mod idle_timeout_tests {
    use std::io::{ErrorKind, IoSlice, Result};
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use tokio::io::{AsyncWrite, AsyncWriteExt};
    use tokio::time::Instant;

    use super::IdleTimeoutIo;

    #[derive(Default)]
    struct VectoredSink {
        written: Vec<u8>,
        stalled: bool,
        max_write: Option<usize>,
    }

    impl AsyncWrite for VectoredSink {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<Result<usize>> {
            Poll::Ready(Err(std::io::Error::other("expected a vectored write")))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<Result<usize>> {
            if self.stalled {
                return Poll::Pending;
            }

            let before = self.written.len();
            let mut remaining = self.max_write.unwrap_or(usize::MAX);
            for buf in bufs {
                let n = buf.len().min(remaining);
                self.written.extend_from_slice(&buf[..n]);
                remaining -= n;
            }
            Poll::Ready(Ok(self.written.len() - before))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn shutdown_bridge_drops_unused_inputs_and_relays_either_source() -> Result<()> {
        use tokio::sync::watch;
        for mode in 0..3 {
            let (a, rx_a) = watch::channel(false);
            let (b, rx_b) = watch::channel(false);
            let mut combined = super::combine_shutdown_receivers(rx_a, rx_b);
            if mode != 0 {
                let mut observers = vec![combined.clone(); 32];
                if mode == 1 {
                    a.send_replace(true);
                } else {
                    b.send_replace(true);
                }
                tokio::time::timeout(Duration::from_secs(2), super::wait_shutdown(&mut combined))
                    .await?;
                assert!(*combined.borrow());
                for rx in &mut observers {
                    tokio::time::timeout(Duration::from_secs(2), super::wait_shutdown(rx)).await?;
                    assert!(*rx.borrow());
                }
            }
            drop(combined);
            tokio::time::timeout(Duration::from_secs(2), async {
                a.closed().await;
                b.closed().await;
            })
            .await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn prefix_replay_preserves_vectored_writes() -> Result<()> {
        let mut io = super::PrefixedIo::new(VectoredSink::default(), vec![1, 2, 3]);
        assert!(io.is_write_vectored());
        let bufs = [IoSlice::new(b"ab"), IoSlice::new(b"cd")];
        io.inner.stalled = true;
        std::future::poll_fn(|cx| {
            assert!(
                Pin::new(&mut io)
                    .poll_write_vectored(cx, &bufs)
                    .is_pending()
            );
            Poll::Ready(())
        })
        .await;
        assert_eq!(io.inner.written, b"");
        io.inner.stalled = false;
        io.inner.max_write = Some(3);
        assert_eq!(io.write_vectored(&bufs).await?, 3);
        assert_eq!(io.write_vectored(&[IoSlice::new(b"d")]).await?, 1);
        assert_eq!(io.inner.written, b"abcd");
        assert_eq!(io.prefix, [1, 2, 3]);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn vectored_write_forwards_buffers_and_keeps_idle_timeout() -> Result<()> {
        let mut io = IdleTimeoutIo::new(VectoredSink::default(), Duration::from_secs(1));
        assert!(io.is_write_vectored());
        let old_timer = io.sleep.deadline();
        tokio::time::advance(Duration::from_millis(150)).await;
        let bufs = [IoSlice::new(b"ab"), IoSlice::new(b"cd")];

        assert_eq!(io.write_vectored(&bufs).await?, 4);
        assert_eq!(io.inner.written, b"abcd");
        let deadline = io.deadline;
        assert_eq!(deadline, old_timer + Duration::from_millis(150));
        assert_eq!(io.sleep.deadline(), old_timer);

        assert_eq!(io.write_vectored(&[]).await?, 0);
        assert_eq!(io.deadline, deadline);

        io.inner.stalled = true;
        // Let Tokio drive the old wake and the newly registered timer without further IO.
        let result = tokio::time::timeout(Duration::from_secs(2), io.write_vectored(&bufs)).await?;
        assert!(matches!(result, Err(err) if err.kind() == ErrorKind::TimedOut));
        assert!(Instant::now() >= deadline);
        assert!(Instant::now() <= deadline + Duration::from_millis(2));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn pending_read_wakes_at_postponed_deadline() -> Result<()> {
        use tokio::io::AsyncReadExt;
        let (stream, _client) = tokio::io::duplex(64);
        let mut io = IdleTimeoutIo::new(stream, Duration::from_secs(10));
        tokio::time::advance(Duration::from_secs(9)).await;
        io.write_all(b"data").await?;
        let renewed = io.deadline;
        // With time paused, Tokio automatically advances to the next timer when idle.
        let result = io.read_u8().await;
        assert!(matches!(result, Err(e) if e.kind() == ErrorKind::TimedOut));
        assert!(Instant::now() >= renewed);
        assert!(Instant::now() <= renewed + Duration::from_millis(2));
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod access_observer_tests {
    use super::*;
    use crate::access_log::AccessLogConfig;
    use crate::rate_limit::RateLimitKey;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn permit_survives_skipped_log_until_eof_or_cancellation() {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 8080));
        let conn = ConnectionInfo {
            listener_id: "test".into(),
            local_addr: addr,
            peer_addr: addr,
            tls: None,
        };
        let limiter = Arc::new(ConnLimiter::new(&ConnLimitConfig {
            max_concurrent: 1,
            key: RateLimitKey::ClientIp,
            max_entries: 64,
            status: 503,
        }));
        let acquire = || limiter.try_acquire(addr.ip(), &http::HeaderMap::new());
        for enabled in [false, true] {
            let logger = Arc::new(
                AccessLogger::from_config(AccessLogConfig {
                    enabled,
                    min_status: Some(400),
                    ..Default::default()
                })
                .expect("logger"),
            );
            for finish in [false, true] {
                let resp = attach_access_log_only(
                    Response::new(GateBody::full("OK")),
                    Some(&logger),
                    &conn,
                    None,
                    "test",
                    &Method::GET,
                    "/",
                    "/",
                    "HTTP/1.1",
                    "",
                    "",
                    "",
                    Instant::now(),
                    Some(acquire().expect("permit")),
                );
                assert!(acquire().is_none());
                let mut body = resp.into_body();
                if finish {
                    assert!(body.frame().await.expect("data").is_ok());
                    assert!(body.frame().await.is_none());
                    assert!(acquire().is_some());
                }
                drop(body);
                assert!(acquire().is_some());
            }
        }
    }
}

#[cfg(test)]
mod inference_exposure_tests {
    use super::{Config, ServerBuilder, StatusCode};

    #[test]
    fn handler_upstream_preserves_the_inference_boundary() -> Result<(), crate::Error> {
        for source in [
            include_str!("../../../examples/gateaegis.inference.toml"),
            include_str!("../../../examples/gateaegis.inference-routing.toml"),
        ] {
            let server = ServerBuilder::new(Config::from_toml_str(source)?).build()?;
            let snapshot = server.snapshot.load();
            assert!(matches!(
                snapshot.handler_upstream("engine"),
                Err(StatusCode::FORBIDDEN)
            ));
            assert!(snapshot.handler_upstream("identity").is_ok());
            assert!(matches!(
                snapshot.handler_upstream("unknown"),
                Err(StatusCode::BAD_GATEWAY)
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod cache_scope_tests {
    use super::*;

    #[test]
    fn cache_prefixes_match_legacy_format_and_follow_generation() -> Result<(), crate::Error> {
        let mut cfg = Config::from_toml_str(
            r#"
[[listeners]]
id="web"
bind="127.0.0.1:0"
protocol="http"
[[upstreams]]
id="blue"
allowed_cidrs=["127.0.0.1/32"]
endpoints=[{addr="127.0.0.1:8080"}]
[[upstreams]]
id="green"
allowed_cidrs=["127.0.0.1/32"]
endpoints=[{addr="127.0.0.1:8081"}]
[[fastcgi_upstreams]]
id="php"
endpoint="tcp:127.0.0.1:9000"
allow_private_ips=true
[caches.pages]
memory_max_bytes=1048576
max_object_bytes=65536
[[routes]]
listener="web"
path_exact="/app"
host="*"
action={type="proxy",upstream="blue",cache="pages"}
[[routes]]
listener="web"
path_exact="/index.php"
host="*"
action={type="fast_cgi",upstream="php",root="/srv/app",index="index.php",cache="pages"}
"#,
        )?;
        let original = CacheScopes::compile(&cfg);
        // Every declared upstream is fingerprinted whenever any proxy route enables caching so
        // dynamic `ProxyHandler::upstream_peer` routing always gets a generation-scoped prefix.
        assert_eq!(original.proxy.len(), 2);
        assert_eq!(original.proxy["blue"], "blue:1aa21ee3d5f7f842:");
        assert_ne!(original.proxy["green"], original.proxy["blue"]);
        assert_eq!(original.fastcgi["route_1"], "fastcgi:php:3925824678983c1c:");
        cfg.routes[0].upstream_var = Some("target".into());
        let mut other = cfg.routes[1].clone();
        other.id = Some("blog".into());
        if let RouteAction::FastCgi { root, .. } = &mut other.action {
            *root = "/srv/blog".into();
        }
        cfg.routes.push(other);
        let dynamic = CacheScopes::compile(&cfg);
        assert_eq!(dynamic.proxy.len(), 2);
        assert_ne!(dynamic.proxy["green"], dynamic.proxy["blue"]);
        assert_ne!(dynamic.fastcgi["blog"], dynamic.fastcgi["route_1"]);
        cfg.upstreams[0].endpoints[0].addr = "127.0.0.1:8082".into();
        cfg.fastcgi_upstreams[0].endpoint = "tcp:127.0.0.1:9001".into();
        let refreshed = CacheScopes::compile(&cfg);
        assert_ne!(dynamic.proxy["blue"], refreshed.proxy["blue"]);
        assert_eq!(dynamic.proxy["green"], refreshed.proxy["green"]);
        assert_ne!(dynamic.fastcgi["blog"], refreshed.fastcgi["blog"]);
        for route in &mut cfg.routes {
            match &mut route.action {
                RouteAction::Proxy { cache, .. } | RouteAction::FastCgi { cache, .. } => {
                    *cache = None;
                }
                _ => {}
            }
        }
        let disabled = CacheScopes::compile(&cfg);
        assert!(disabled.fastcgi.is_empty() && disabled.proxy.is_empty());
        Ok(())
    }
}
