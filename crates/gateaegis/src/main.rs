//! GateAegis standalone CLI entrypoint.

#![forbid(unsafe_code)]

mod audit;
mod fleet;
mod migration_parity;
mod migration_security;
mod policy;
mod preset;
mod receipt;
mod site;

#[cfg(all(feature = "idle-trim", target_os = "linux", target_env = "gnu"))]
mod idle_trim;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use gateaegis_core::admin::AdminClient;
use gateaegis_core::aegis_guard::PolicyReport;
use gateaegis_core::cache::PurgeMode;
use gateaegis_core::config::Config;
use gateaegis_core::config_inspect::{
    ExplainRequest, MAX_REPLAY_BYTES, ReplayCase, diff_configurations, explain_request,
    inspect_config, parse_replay_jsonl, verify_expectations,
};
use gateaegis_core::lb::UpstreamMutationOp;
use gateaegis_core::migrate_nginx::{MigrationDiagnostic, MigrationSeverity, migrate_nginx_conf};
use gateaegis_core::plugin_manager::{
    PluginTrustKey, install_package, list_versions, rollback, trust_add, trust_list, trust_remove,
    verify_installed,
};
use gateaegis_core::pqc_ops::{build_pqc_report, render_human};
use gateaegis_core::server::ServerBuilder;
use gateaegis_platform::AdminEndpoint;
use gateaegis_tls::DiagnosticSeverity;
use serde::Deserialize;
use serde_json::to_string_pretty;
use tracing_subscriber::EnvFilter;

/// Minimal configuration extractor used by administrative commands so an
/// in-progress syntax/route edit in `gateaegis.toml` never blocks talking to a healthy running
/// server's `[admin]` control plane.
#[derive(Deserialize)]
struct AdminOnlyConfig {
    admin: Option<AdminEndpoint>,
}

#[derive(serde::Serialize)]
struct NginxVerificationOutput<'a> {
    migration_diagnostics: &'a [MigrationDiagnostic],
    nginx_syntax_checked: bool,
    replay: &'a gateaegis_core::MigrationVerificationReport,
}

#[derive(Debug, Parser)]
#[command(
    name = "gateaegis",
    version,
    about = "Pure-Rust post-quantum web server, reverse proxy, load balancer, and HTTP cache"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Deploy validated configuration generations across GateAegis nodes.
    Fleet {
        #[command(subcommand)]
        action: fleet::Action,
    },
    /// Create local HTTPS sites, issue device identities and renew server certificates.
    Site(Box<site::Command>),
    /// Sign, verify and administer Aegis Guard policy trust.
    Policy {
        #[command(subcommand)]
        action: policy::Action,
    },
    /// Select, generate, check, and compare Aegis Guard deployment presets.
    Preset {
        #[command(subcommand)]
        action: Box<preset::Action>,
    },
    /// Run GateAegis in the foreground using the specified configuration file.
    Run {
        /// Path to `gateaegis.toml`.
        #[arg(short, long)]
        config: PathBuf,
        #[command(flatten)]
        policy: policy::PolicyArgs,
    },
    /// Validate configuration syntax, semantics, TLS policies, and certificate diagnostics.
    #[command(
        after_help = "For HTTPS upstreams, set http_version = \"h3\" to require HTTP/3 or \"prefer_h3\" to allow one TLS+h2 fallback on a QUIC handshake timeout. Configure the upstream TLS profile, SNI, trust bundle, and allowed destinations as for HTTPS. Use HTTP/3 upstreams without outbound PROXY protocol, active health checks, or upgrades."
    )]
    Check {
        /// Path to `gateaegis.toml`.
        #[arg(short, long)]
        config: PathBuf,
        /// Validate TOML syntax and schema semantics only (skip reading PEM files / disk roots).
        #[arg(long)]
        syntax_only: bool,
        #[command(flatten)]
        policy: policy::PolicyArgs,
        /// Emit a machine-readable validation and Aegis Guard result.
        #[arg(long)]
        json: bool,
    },
    /// Trigger an atomic zero-downtime reload via the isolated administrative control plane.
    Reload {
        /// Path to `gateaegis.toml` containing the `[admin]` endpoint configuration.
        #[arg(short, long)]
        config: PathBuf,
        /// Force TLS session ticket & QUIC Retry token key rotation even if certs are unchanged.
        #[arg(long)]
        force_ticket_rotation: bool,
    },
    /// Verify an audit journal and print its current signed checkpoint.
    VerifyAudit(audit::Verify),
    /// Verify, maintain, and deliver a managed audit journal.
    Audit(audit::Command),
    /// Query live generation, listener health, and PQC/HTTP metrics from the Admin API.
    Status {
        /// Path to `gateaegis.toml` containing the `[admin]` endpoint configuration.
        #[arg(short, long)]
        config: PathBuf,
        /// Print full raw Prometheus metrics output from `GET /metrics`.
        #[arg(long)]
        raw_metrics: bool,
    },
    /// Look up an expiring inquiry number through the local admin endpoint.
    Receipt(receipt::Args),
    /// Manage hierarchical L1/L2 HTTP caches via the isolated administrative control plane.
    Cache {
        #[command(subcommand)]
        action: CacheAction,
    },
    /// Inspect and dynamically mutate live upstream pools via the isolated Admin API.
    Upstream {
        #[command(subcommand)]
        action: UpstreamAction,
    },
    /// Inventory TLS/PQC posture and produce a secret-free migration or compliance report.
    Tls {
        #[command(subcommand)]
        action: TlsAction,
    },
    /// Convert existing reverse-proxy configurations into `gateaegis.toml` with full diagnostics.
    Migrate {
        #[command(subcommand)]
        source: MigrateSource,
    },
    /// Explain declarative request routing without contacting filesystems, upstreams, or plugins.
    Explain {
        #[command(subcommand)]
        action: ExplainAction,
    },
    /// Compare two immutable configurations and optionally replay representative requests.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Manage locally installed, signature-verified WASM plugin versions.
    Plugin {
        #[command(subcommand)]
        action: PluginAction,
    },
    /// Print build, version, and Pure-Rust PQC provider information.
    Version,
}

#[derive(Debug, Subcommand)]
enum TlsAction {
    /// Summarize whether configured TLS paths are ready for a PQC migration.
    Readiness(TlsReportArgs),
    /// List profiles, certificates, listeners, and HTTPS upstream trust boundaries.
    Inventory(TlsReportArgs),
    /// Produce ordered actions for moving compatible/classical paths to PQC policies.
    MigrationPlan(TlsReportArgs),
    /// Produce a machine-readable policy and operational compliance report.
    ComplianceReport(TlsReportArgs),
}

#[derive(Clone, Debug, clap::Args)]
struct TlsReportArgs {
    /// Path to `gateaegis.toml`.
    #[arg(short, long)]
    config: PathBuf,
    /// Query the isolated Admin API for bounded live PQC negotiation counters.
    #[arg(long)]
    live: bool,
    /// Emit stable JSON for CI or audit archives.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum CacheAction {
    /// Immediately purge matching entries from a named RFC 9111 L1/L2 cache.
    Purge {
        /// Path to `gateaegis.toml` containing the `[admin]` endpoint configuration.
        #[arg(short, long)]
        config: PathBuf,
        /// Configured cache identifier (`[caches.<id>]`).
        #[arg(long)]
        cache: String,
        /// Purge matching strategy (`exact`, `prefix`, or `tag`).
        #[arg(long, value_enum, default_value_t = CliPurgeMode::Exact)]
        mode: CliPurgeMode,
        /// Target key, prefix, or `Cache-Tag` / `Surrogate-Key` value to purge.
        #[arg(long)]
        key: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum CliPurgeMode {
    Exact,
    Prefix,
    Tag,
}

impl From<CliPurgeMode> for PurgeMode {
    fn from(value: CliPurgeMode) -> Self {
        match value {
            CliPurgeMode::Exact => Self::Exact,
            CliPurgeMode::Prefix => Self::Prefix,
            CliPurgeMode::Tag => Self::Tag,
        }
    }
}

#[derive(Debug, Subcommand)]
enum UpstreamAction {
    /// List all upstream clusters and live endpoint weights, health, and drain states.
    List {
        /// Path to `gateaegis.toml` containing the `[admin]` endpoint configuration.
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Dynamically add a new endpoint to a live upstream cluster without reloading.
    Add {
        /// Path to `gateaegis.toml` containing the `[admin]` endpoint configuration.
        #[arg(short, long)]
        config: PathBuf,
        /// Target upstream cluster identifier (`[[upstreams]].id`).
        #[arg(long)]
        upstream: String,
        /// Endpoint socket/host address (`host:port` or `[ipv6]:port`).
        #[arg(long)]
        addr: String,
        /// Load-balancing weight (`>= 1`, default `1`).
        #[arg(long, default_value_t = 1)]
        weight: u32,
        /// Register endpoint as a standby backup server.
        #[arg(long)]
        backup: bool,
        /// Register endpoint initially drained (`down`).
        #[arg(long)]
        down: bool,
        /// Optional linear weight ramp-up period in milliseconds.
        #[arg(long, default_value_t = 0)]
        slow_start_ms: u64,
    },
    /// Remove an endpoint from a live upstream cluster without reloading.
    Remove {
        /// Path to `gateaegis.toml` containing the `[admin]` endpoint configuration.
        #[arg(short, long)]
        config: PathBuf,
        /// Target upstream cluster identifier (`[[upstreams]].id`).
        #[arg(long)]
        upstream: String,
        /// Endpoint address to remove.
        #[arg(long)]
        addr: String,
    },
    /// Update weight, backup flag, or drain (`down`) status of an existing upstream endpoint.
    Update {
        /// Path to `gateaegis.toml` containing the `[admin]` endpoint configuration.
        #[arg(short, long)]
        config: PathBuf,
        /// Target upstream cluster identifier (`[[upstreams]].id`).
        #[arg(long)]
        upstream: String,
        /// Endpoint address to update.
        #[arg(long)]
        addr: String,
        /// New load-balancing weight (`>= 1`).
        #[arg(long)]
        weight: Option<u32>,
        /// Set or clear backup standby status (`true` / `false`).
        #[arg(long)]
        backup: Option<bool>,
        /// Set or clear drain/down status (`true` / `false`).
        #[arg(long)]
        down: Option<bool>,
    },
}

#[derive(Debug, Subcommand)]
enum MigrateSource {
    /// Convert an `nginx.conf` file into `gateaegis.toml` and emit line-numbered diagnostics.
    Nginx {
        /// Path to source `nginx.conf`.
        input: PathBuf,
        /// Optional output file path for `gateaegis.toml` (defaults to stdout).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Write only if the generated TOML validates and no manual follow-up is required.
        #[arg(long)]
        strict: bool,
        #[command(flatten)]
        protection: migration_security::Options,
    },
    /// Verify migrated behavior against a JSONL expectation file and optional `nginx -t` check.
    #[command(name = "verify-nginx", visible_alias = "nginx-verify")]
    VerifyNginx {
        /// Source `nginx.conf` used for conversion and optional syntax validation.
        input: PathBuf,
        /// GateAegis configuration to verify. Defaults to the round-tripped migration output.
        #[arg(long)]
        config: Option<PathBuf>,
        /// JSONL request cases with optional `expect` fields.
        #[arg(long)]
        replay: PathBuf,
        /// Optional Nginx executable.  When provided, run `nginx -t -c <input>`.
        #[arg(long)]
        nginx_bin: Option<PathBuf>,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Compare live nginx and GateAegis responses on isolated loopback listeners.
    CompareNginx(migration_parity::Options),
}

#[derive(Debug, Subcommand)]
enum ExplainAction {
    /// Explain route, forwarded path, ACL, auth, cache, TLS, and rate-limit policy.
    Request {
        /// Path to `gateaegis.toml`.
        #[arg(short, long)]
        config: PathBuf,
        /// HTTP host / `:authority`.
        #[arg(long)]
        host: String,
        /// Request path, optionally with a query string.
        #[arg(long)]
        path: String,
        /// HTTP method.
        #[arg(long, default_value = "GET")]
        method: String,
        /// Optional listener ID when several listeners overlap.
        #[arg(long)]
        listener: Option<String>,
        /// Optional client address used to evaluate IP ACLs.
        #[arg(long)]
        client_ip: Option<std::net::IpAddr>,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigAction {
    /// Show static field changes and replay route/security behavior across two configurations.
    Diff {
        /// Previous configuration.
        old: PathBuf,
        /// Candidate configuration.
        new: PathBuf,
        /// Optional JSONL replay cases.
        #[arg(long)]
        replay: Option<PathBuf>,
        /// Emit machine-readable JSON for CI.
        #[arg(long)]
        json: bool,
        /// Return a failure exit code when replay `expect` values do not match.
        #[arg(long)]
        fail_on_expectation: bool,
        #[command(flatten)]
        policy: policy::PolicyArgs,
    },
}

#[derive(Debug, Subcommand)]
enum PluginAction {
    /// Verify and install a package directory containing manifest.json and module.wasm.
    Install {
        /// Package directory.
        package: PathBuf,
        /// Versioned plugin store root.
        #[arg(long, default_value = "plugins")]
        store: PathBuf,
        /// Trusted Ed25519 key store.
        #[arg(long, default_value = "plugins/trust.json")]
        trust_store: PathBuf,
        /// Replace an already installed version.
        #[arg(long)]
        replace: bool,
    },
    /// Verify the active or explicitly selected installed plugin version.
    Verify {
        /// Plugin identifier.
        id: String,
        /// Optional version; defaults to the active pointer.
        #[arg(long)]
        version: Option<String>,
        #[arg(long, default_value = "plugins")]
        store: PathBuf,
        #[arg(long, default_value = "plugins/trust.json")]
        trust_store: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Activate a previously installed and signature-verified version.
    Rollback {
        /// Plugin identifier.
        id: String,
        /// Version to activate.
        version: String,
        #[arg(long, default_value = "plugins")]
        store: PathBuf,
        #[arg(long, default_value = "plugins/trust.json")]
        trust_store: PathBuf,
    },
    /// List installed versions and the active pointer.
    Version {
        /// Plugin identifier.
        id: String,
        #[arg(long, default_value = "plugins")]
        store: PathBuf,
    },
    /// Manage trusted Ed25519 signing keys.
    Trust {
        #[command(subcommand)]
        action: PluginTrustAction,
    },
}

#[derive(Debug, Subcommand)]
enum PluginTrustAction {
    /// Add or replace a trusted key (32-byte hexadecimal public key).
    Add {
        #[arg(long, default_value = "plugins/trust.json")]
        trust_store: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        public_key: String,
    },
    /// Remove a trusted signing key.
    Remove {
        #[arg(long, default_value = "plugins/trust.json")]
        trust_store: PathBuf,
        #[arg(long)]
        id: String,
    },
    /// List trusted signing keys.
    List {
        #[arg(long, default_value = "plugins/trust.json")]
        trust_store: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
#[allow(clippy::too_many_lines)]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Fleet { action } => Box::pin(fleet::execute(action)).await,
        Commands::Site(command) => report("site", Box::pin(site::run(*command)).await),
        Commands::Policy { action } => policy::execute(action),
        Commands::Preset { action } => preset::execute(*action),
        Commands::Version => {
            println!("gateaegis {}", env!("CARGO_PKG_VERSION"));
            println!(
                "tls-provider: quantaegis-rustls (Pure-Rust Policy B; TLS 1.3/1.2, HTTP/3 QUIC bridge, ACME, rsa-signing)"
            );
            ExitCode::SUCCESS
        }
        Commands::Check {
            config,
            syntax_only,
            policy,
            json,
        } => run_check(&config, syntax_only, &policy, json),
        Commands::Reload {
            config,
            force_ticket_rotation,
        } => run_reload(&config, force_ticket_rotation).await,
        Commands::VerifyAudit(args) => args.run(),
        Commands::Audit(command) => command.run().await,
        Commands::Status {
            config,
            raw_metrics,
        } => run_status(&config, raw_metrics).await,
        Commands::Receipt(args) => receipt::run(args).await,
        Commands::Cache { action } => match action {
            CacheAction::Purge {
                config,
                cache,
                mode,
                key,
            } => run_cache_purge(&config, &cache, mode.into(), &key).await,
        },
        Commands::Upstream { action } => match action {
            UpstreamAction::List { config } => run_upstream_list(&config).await,
            UpstreamAction::Add {
                config,
                upstream,
                addr,
                weight,
                backup,
                down,
                slow_start_ms,
            } => {
                run_upstream_mutate(
                    &config,
                    &upstream,
                    UpstreamMutationOp::Add {
                        address: addr,
                        weight,
                        backup,
                        down,
                        slow_start_ms,
                    },
                )
                .await
            }
            UpstreamAction::Remove {
                config,
                upstream,
                addr,
            } => {
                run_upstream_mutate(
                    &config,
                    &upstream,
                    UpstreamMutationOp::Remove { address: addr },
                )
                .await
            }
            UpstreamAction::Update {
                config,
                upstream,
                addr,
                weight,
                backup,
                down,
            } => {
                run_upstream_mutate(
                    &config,
                    &upstream,
                    UpstreamMutationOp::Update {
                        address: addr,
                        weight,
                        backup,
                        down,
                    },
                )
                .await
            }
        },
        Commands::Tls { action } => run_tls_report(action).await,
        Commands::Migrate { source } => match source {
            MigrateSource::Nginx {
                input,
                output,
                strict,
                protection,
            } => {
                if protection.enabled() {
                    migration_security::run(&input, output.as_deref(), strict, &protection)
                } else {
                    run_migrate_nginx(&input, output.as_deref(), strict)
                }
            }
            MigrateSource::VerifyNginx {
                input,
                config,
                replay,
                nginx_bin,
                json,
            } => run_verify_nginx(
                &input,
                config.as_deref(),
                &replay,
                nginx_bin.as_deref(),
                json,
            ),
            MigrateSource::CompareNginx(options) => migration_parity::run(options).await,
        },
        Commands::Explain { action } => match action {
            ExplainAction::Request {
                config,
                host,
                path,
                method,
                listener,
                client_ip,
                json,
            } => run_explain_request(
                &config,
                ExplainRequest {
                    listener,
                    host,
                    path,
                    method,
                    client_ip,
                },
                json,
            ),
        },
        Commands::Config { action } => match action {
            ConfigAction::Diff {
                old,
                new,
                replay,
                json,
                fail_on_expectation,
                policy,
            } => run_config_diff(
                &old,
                &new,
                replay.as_deref(),
                json,
                fail_on_expectation,
                &policy,
            ),
        },
        Commands::Plugin { action } => match action {
            PluginAction::Install {
                package,
                store,
                trust_store,
                replace,
            } => run_plugin_install(&package, &store, &trust_store, replace),
            PluginAction::Verify {
                id,
                version,
                store,
                trust_store,
                json,
            } => run_plugin_verify(&id, version.as_deref(), &store, &trust_store, json),
            PluginAction::Rollback {
                id,
                version,
                store,
                trust_store,
            } => run_plugin_rollback(&id, &version, &store, &trust_store),
            PluginAction::Version { id, store } => run_plugin_versions(&id, &store),
            PluginAction::Trust { action } => match action {
                PluginTrustAction::Add {
                    trust_store,
                    id,
                    public_key,
                } => run_plugin_trust_add(&trust_store, &id, &public_key),
                PluginTrustAction::Remove { trust_store, id } => {
                    run_plugin_trust_remove(&trust_store, &id)
                }
                PluginTrustAction::List { trust_store, json } => {
                    run_plugin_trust_list(&trust_store, json)
                }
            },
        },
        Commands::Run { config, policy } => Box::pin(run_server(&config, policy)).await,
    }
}

async fn run_tls_report(action: TlsAction) -> ExitCode {
    let (args, mode) = match action {
        TlsAction::Readiness(args) => (args, "readiness"),
        TlsAction::Inventory(args) => (args, "inventory"),
        TlsAction::MigrationPlan(args) => (args, "migration_plan"),
        TlsAction::ComplianceReport(args) => (args, "compliance_report"),
    };
    let cfg = match Config::load_file(&args.config) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("tls {mode} FAILED: {err}");
            return ExitCode::FAILURE;
        }
    };
    let metrics = if args.live {
        match build_admin_client_from_loaded_config(&cfg) {
            Ok(client) => match client.metrics().await {
                Ok(metrics) => Some(metrics),
                Err(err) => {
                    eprintln!("tls {mode} WARNING (live metrics unavailable): {err}");
                    None
                }
            },
            Err(err) => {
                eprintln!("tls {mode} WARNING (admin endpoint unavailable): {err}");
                None
            }
        }
    } else {
        None
    };
    let report = match build_pqc_report(&cfg, mode, metrics.as_deref()) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("tls {mode} FAILED: {err}");
            return ExitCode::FAILURE;
        }
    };
    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(err) => {
                eprintln!("tls {mode} FAILED (JSON): {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        print!("{}", render_human(&report));
    }
    if mode != "inventory"
        && (report.status == "not_ready"
            || (args.live && (!report.live.available || report.live.truncated)))
    {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn build_admin_client_from_loaded_config(config: &Config) -> Result<AdminClient, String> {
    let admin_ep = config.admin.clone().ok_or_else(|| {
        String::from("configuration does not define an [admin] control-plane endpoint")
    })?;
    AdminClient::new(admin_ep).map_err(|err| err.to_string())
}

fn report(label: &str, result: Result<(), Box<dyn std::error::Error>>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if let Some(core_error) = error.downcast_ref::<gateaegis_core::Error>() {
                eprintln!("{label} failed ({})", core_error.log_code());
            } else {
                eprintln!("{label}: {error}");
            }
            ExitCode::FAILURE
        }
    }
}

fn build_admin_client_from_config(path: &Path) -> Result<AdminClient, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|err| format!("failed to read '{}': {err}", path.display()))?;
    let parsed: AdminOnlyConfig = toml::from_str(&raw)
        .map_err(|_| format!("failed to parse [admin] section in '{}'", path.display()))?;
    let admin_ep = parsed.admin.ok_or_else(|| {
        format!(
            "configuration '{}' does not define an [admin] control-plane endpoint",
            path.display()
        )
    })?;
    AdminClient::new(admin_ep).map_err(|err| err.to_string())
}

async fn run_reload(path: &Path, force_ticket_rotation: bool) -> ExitCode {
    let client = match build_admin_client_from_config(path) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("reload FAILED: {msg}");
            return ExitCode::FAILURE;
        }
    };
    match client.reload(force_ticket_rotation).await {
        Ok(outcome) => {
            println!(
                "reload OK: generation={}, tls_preserved={:?}, tls_rebuilt={:?}",
                outcome.generation, outcome.tls_preserved, outcome.tls_rebuilt
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("reload FAILED: {err}");
            if matches!(err, gateaegis_core::Error::AdminPolicyRejected { .. }) {
                ExitCode::from(POLICY_REJECTED)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

async fn run_status(path: &Path, raw_metrics: bool) -> ExitCode {
    let client = match build_admin_client_from_config(path) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("status FAILED: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let health = match client.healthz().await {
        Ok(h) => h,
        Err(err) => {
            eprintln!("status FAILED (healthz): {err}");
            return ExitCode::FAILURE;
        }
    };
    let metrics = match client.metrics().await {
        Ok(m) => m,
        Err(err) => {
            eprintln!("status FAILED (metrics): {err}");
            return ExitCode::FAILURE;
        }
    };

    println!(
        "status: {} (generation={})",
        health.status, health.generation
    );
    if let Some(identity) = health.verified_policy {
        print_verified_policy(&identity);
    }
    if raw_metrics {
        print!("{metrics}");
    } else {
        for line in metrics.lines() {
            if !line.starts_with('#') && !line.trim().is_empty() {
                println!("  {line}");
            }
        }
    }
    ExitCode::SUCCESS
}

async fn run_cache_purge(path: &Path, cache: &str, mode: PurgeMode, key: &str) -> ExitCode {
    let client = match build_admin_client_from_config(path) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("cache purge FAILED: {msg}");
            return ExitCode::FAILURE;
        }
    };
    match client.purge_cache(cache, mode, key).await {
        Ok(purged) => {
            println!("cache purge OK: cache='{cache}', purged={purged}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("cache purge FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_upstream_list(path: &Path) -> ExitCode {
    let client = match build_admin_client_from_config(path) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("upstream list FAILED: {msg}");
            return ExitCode::FAILURE;
        }
    };
    match client.list_upstreams().await {
        Ok(summaries) => {
            if summaries.is_empty() {
                println!("(no upstreams configured)");
            } else {
                for up in summaries {
                    println!("upstream {}:", up.id);
                    for ep in up.endpoints {
                        println!(
                            "  - {} weight={} (eff={}) backup={} down={} active_healthy={} ejected={} in_flight={}",
                            ep.address,
                            ep.weight,
                            ep.effective_weight,
                            ep.backup,
                            ep.down,
                            ep.active_healthy,
                            ep.passively_ejected,
                            ep.in_flight
                        );
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("upstream list FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_upstream_mutate(path: &Path, upstream: &str, op: UpstreamMutationOp) -> ExitCode {
    let client = match build_admin_client_from_config(path) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("upstream mutate FAILED: {msg}");
            return ExitCode::FAILURE;
        }
    };
    match client.mutate_upstream(upstream, op).await {
        Ok(summary) => {
            println!(
                "upstream '{}' updated ({} endpoint(s)):",
                summary.id,
                summary.endpoints.len()
            );
            for ep in summary.endpoints {
                println!(
                    "  - {} weight={} (eff={}) backup={} down={} active_healthy={} ejected={} in_flight={}",
                    ep.address,
                    ep.weight,
                    ep.effective_weight,
                    ep.backup,
                    ep.down,
                    ep.active_healthy,
                    ep.passively_ejected,
                    ep.in_flight
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("upstream mutate FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_migrate_nginx(input: &Path, output: Option<&Path>, strict: bool) -> ExitCode {
    let src = match std::fs::read_to_string(input) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("failed to read '{}': {err}", input.display());
            return ExitCode::FAILURE;
        }
    };
    let report = match migrate_nginx_conf(&src) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("nginx migration FAILED: {err}");
            return ExitCode::FAILURE;
        }
    };

    drop(src);
    for diag in &report.diagnostics {
        let level = match diag.severity {
            MigrationSeverity::Info => "INFO",
            MigrationSeverity::Warning => "WARN",
            MigrationSeverity::ManualActionRequired => "MANUAL",
        };
        eprintln!(
            "  [{level}] line {}: `{}` — {}",
            diag.line, diag.directive, diag.message
        );
    }

    // The report includes semantic validation of the serialized TOML. Check it before
    // touching the destination, including when the destination already exists.
    if strict && report.has_manual_actions() {
        eprintln!("migration aborted due to manual-action items (--strict enabled)");
        return ExitCode::FAILURE;
    }

    if let Some(out_path) = output {
        if let Err(err) = std::fs::write(out_path, &report.toml) {
            eprintln!("failed to write '{}': {err}", out_path.display());
            return ExitCode::FAILURE;
        }
        eprintln!("wrote migrated configuration to '{}'", out_path.display());
    } else {
        println!("{}", report.toml);
    }

    ExitCode::SUCCESS
}

fn parse_replay_file(path: &Path) -> Result<Vec<ReplayCase>, String> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|file| {
            file.take(MAX_REPLAY_BYTES as u64 + 1)
                .read_to_string(&mut text)
        })
        .map_err(|err| format!("failed to read replay '{}': {err}", path.display()))?;
    parse_replay_jsonl(&text).map_err(|err| err.to_string())
}

fn run_explain_request(path: &Path, request: ExplainRequest, json: bool) -> ExitCode {
    let cfg = match Config::load_file(path) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("explain request FAILED: {err}");
            return ExitCode::FAILURE;
        }
    };
    let explanation = match explain_request(&cfg, request) {
        Ok(explanation) => explanation,
        Err(err) => {
            eprintln!("explain request FAILED: {err}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        match to_string_pretty(&explanation) {
            Ok(value) => println!("{value}"),
            Err(err) => {
                eprintln!("explain request JSON serialization FAILED: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        print_explanation(&explanation);
    }
    ExitCode::SUCCESS
}

fn print_explanation(explanation: &gateaegis_core::RequestExplanation) {
    println!("listener: {}", explanation.listener);
    println!("normalized_host: {}", explanation.normalized_host);
    println!("normalized_path: {}", explanation.normalized_path);
    println!(
        "method_allowed: {}",
        explanation
            .method_allowed
            .map_or_else(|| "unknown".to_string(), |allowed| allowed.to_string())
    );
    if let Some(route) = &explanation.route {
        println!("route: {}", route.id);
        println!("forwarded_path: {}", route.forwarded_path);
        println!("action: {}", route.action);
        println!("acl: {}", route.acl);
        println!("authentication: {}", route.authentication);
        println!("cache: {}", route.cache);
        println!("tls: {}", route.tls);
        println!("rate_limit: {}", route.rate_limit);
        println!("rewrite: {}", route.rewrite);
        for dynamic in &route.dynamic {
            println!("dynamic: {dynamic}");
        }
    } else {
        println!("route: (none)");
    }
    for warning in &explanation.warnings {
        println!("warning: {warning}");
    }
}

fn run_config_diff(
    old_path: &Path,
    new_path: &Path,
    replay_path: Option<&Path>,
    json: bool,
    fail_on_expectation: bool,
    policy_args: &policy::PolicyArgs,
) -> ExitCode {
    let policy = match policy_args.load(json) {
        Ok(policy) => policy,
        Err(status) => return status,
    };
    let old = match Config::load_file(old_path) {
        Ok(cfg) => cfg,
        Err(err) => {
            return config_command_error("config diff (old)", &err, policy.is_some(), json);
        }
    };
    let new = match Config::load_file(new_path) {
        Ok(cfg) => cfg,
        Err(err) => {
            return config_command_error("config diff (new)", &err, policy.is_some(), json);
        }
    };
    if let Some(policy) = &policy
        && let Err(err) = policy
            .policy()
            .validate_destinations(&old)
            .and_then(|()| policy.policy().validate_destinations(&new))
    {
        return config_command_error("config diff", &err, true, json);
    }
    let replay = match replay_path.map(parse_replay_file).transpose() {
        Ok(replay) => replay.unwrap_or_default(),
        Err(err) => {
            if json {
                let _ = print_json_report(
                    &serde_json::json!({"error": "replay_invalid"}),
                    "config diff",
                );
            } else if policy.is_some() {
                eprintln!("config diff FAILED (replay_invalid)");
            } else {
                eprintln!("config diff FAILED: {err}");
            }
            return ExitCode::FAILURE;
        }
    };
    let mut report = match diff_configurations(&old, &new, &replay) {
        Ok(report) => report,
        Err(err) => {
            return config_command_error("config diff", &err, policy.is_some(), json);
        }
    };
    report.aegis_guard = policy.map(|policy| policy.policy().diff(&old, &new));
    let status = if report
        .aegis_guard
        .as_ref()
        .is_some_and(|diff| !diff.after.allowed)
    {
        ExitCode::from(POLICY_REJECTED)
    } else if fail_on_expectation
        && report
            .replay
            .iter()
            .any(|item| !item.expectation_errors.is_empty())
    {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    };
    if json {
        return if print_json_report(&report, "config diff") == ExitCode::SUCCESS {
            status
        } else {
            ExitCode::FAILURE
        };
    }
    print_config_diff(&report);
    status
}

fn print_config_diff(report: &gateaegis_core::ConfigDiffReport) {
    if let Some(diff) = &report.aegis_guard {
        println!("Aegis Guard before");
        print_policy_report(&diff.before);
        println!("Aegis Guard after");
        print_policy_report(&diff.after);
        println!(
            "policy findings introduced={} resolved={}",
            diff.introduced.len(),
            diff.resolved.len()
        );
    }
    println!("static changes: {}", report.changes.len());
    println!("route diagnostics: {}", report.diagnostics.len());
    for diagnostic in &report.diagnostics {
        println!(
            "  [{}] {}{}",
            diagnostic.code,
            diagnostic.message,
            diagnostic
                .route
                .as_deref()
                .map_or(String::new(), |route| format!(" (route={route})"))
        );
    }
    for change in &report.changes {
        println!(
            "  [{}] {}: {} -> {}{}",
            change.category,
            change.path,
            display_json_value(&change.old),
            display_json_value(&change.new),
            if change.redacted { " (redacted)" } else { "" }
        );
    }
    println!("replay cases: {}", report.replay.len());
    println!(
        "summary: total={} unchanged={} changed={} upstream_changed={} newly_rejected={} indeterminate={} tls_weakened={}",
        report.summary.total,
        report.summary.unchanged,
        report.summary.changed,
        report.summary.upstream_changed,
        report.summary.newly_rejected,
        report.summary.indeterminate,
        report.summary.tls_weakened,
    );
    for replay in &report.replay {
        if replay.changes.is_empty() && replay.expectation_errors.is_empty() {
            println!("  [{}] unchanged", replay.index);
        } else {
            println!("  [{}] {}", replay.index, replay.changes.join(", "));
            for error in &replay.expectation_errors {
                println!("    expectation: {error}");
            }
        }
    }
}

fn display_json_value(value: &serde_json::Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "[unserializable]".into())
}

fn print_json_report<T: serde::Serialize>(report: &T, name: &str) -> ExitCode {
    match to_string_pretty(report) {
        Ok(value) => {
            println!("{value}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{name} JSON serialization FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_plugin_install(package: &Path, store: &Path, trust_store: &Path, replace: bool) -> ExitCode {
    match install_package(package, store, trust_store, replace) {
        Ok(result) => {
            println!(
                "plugin install OK: id={} version={} signer={} module={}",
                result.id,
                result.version,
                result.signing_key_id,
                result.module_path.display()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("plugin install FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_plugin_verify(
    id: &str,
    version: Option<&str>,
    store: &Path,
    trust_store: &Path,
    json: bool,
) -> ExitCode {
    match verify_installed(store, trust_store, id, version) {
        Ok(result) => {
            if json {
                match serde_json::to_string_pretty(&result) {
                    Ok(value) => println!("{value}"),
                    Err(err) => {
                        eprintln!("plugin verify JSON serialization FAILED: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                println!(
                    "plugin verify OK: id={} version={} current={} signer={} module={}",
                    result.id,
                    result.version,
                    result.current,
                    result.signing_key_id,
                    result.module_path.display()
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("plugin verify FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_plugin_rollback(id: &str, version: &str, store: &Path, trust_store: &Path) -> ExitCode {
    match rollback(store, trust_store, id, version) {
        Ok(result) => {
            println!(
                "plugin rollback OK: id={} active_version={} signer={}",
                result.id, result.version, result.signing_key_id
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("plugin rollback FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_plugin_versions(id: &str, store: &Path) -> ExitCode {
    match list_versions(store, id) {
        Ok(versions) => {
            if versions.is_empty() {
                println!("plugin {id}: no installed versions");
            } else {
                for version in versions {
                    println!(
                        "plugin {} version={} current={}",
                        version.id, version.version, version.current
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("plugin version FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}

fn test_nginx_config(executable: &Path, input: &Path) -> std::io::Result<()> {
    let status = std::process::Command::new(executable)
        .arg("-t")
        .arg("-c")
        .arg(input.canonicalize()?)
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!("nginx -t returned {status}")))
    }
}

fn run_verify_nginx(
    input: &Path,
    config_path: Option<&Path>,
    replay_path: &Path,
    nginx_bin: Option<&Path>,
    json: bool,
) -> ExitCode {
    let source = match std::fs::read_to_string(input) {
        Ok(source) => source,
        Err(err) => {
            eprintln!(
                "nginx verification FAILED to read '{}': {err}",
                input.display()
            );
            return ExitCode::FAILURE;
        }
    };
    let migration = match migrate_nginx_conf(&source) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("nginx verification FAILED during migration: {err}");
            return ExitCode::FAILURE;
        }
    };
    let config = match config_path {
        Some(path) => match Config::load_file(path) {
            Ok(config) => config,
            Err(err) => {
                eprintln!("nginx verification FAILED to load GateAegis config: {err}");
                return ExitCode::FAILURE;
            }
        },
        None => migration.config,
    };
    let replay = match parse_replay_file(replay_path) {
        Ok(replay) => replay,
        Err(err) => {
            eprintln!("nginx verification FAILED: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(executable) = nginx_bin
        && let Err(err) = test_nginx_config(executable, input)
    {
        eprintln!("nginx verification FAILED: {err}");
        return ExitCode::FAILURE;
    }
    let migration_failed = migration
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.severity == MigrationSeverity::ManualActionRequired);
    let report = match verify_expectations(&config, &replay) {
        Ok(report) => report,
        Err(err) => {
            for diagnostic in &migration.diagnostics {
                eprintln!(
                    "  line {} [{:?}] `{}` — {}",
                    diagnostic.line, diagnostic.severity, diagnostic.directive, diagnostic.message
                );
            }
            eprintln!("nginx verification FAILED during replay: {err}");
            return ExitCode::FAILURE;
        }
    };
    let replay_failed = report.checks.iter().any(|check| !check.passed);
    if json {
        let status = print_json_report(
            &NginxVerificationOutput {
                migration_diagnostics: &migration.diagnostics,
                nginx_syntax_checked: nginx_bin.is_some(),
                replay: &report,
            },
            "nginx verification",
        );
        return if migration_failed || replay_failed {
            ExitCode::FAILURE
        } else {
            status
        };
    }
    println!(
        "nginx migration diagnostics: {}",
        migration.diagnostics.len()
    );
    for diagnostic in &migration.diagnostics {
        println!(
            "  line {} [{:?}] `{}` — {}",
            diagnostic.line, diagnostic.severity, diagnostic.directive, diagnostic.message
        );
    }
    println!("replay cases: {}", report.cases);
    for check in &report.checks {
        if check.passed {
            println!("  [{}] PASS", check.index);
        } else {
            println!("  [{}] FAIL: {}", check.index, check.errors.join(", "));
        }
    }
    if migration_failed || replay_failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn run_plugin_trust_add(path: &Path, id: &str, public_key: &str) -> ExitCode {
    match trust_add(
        path,
        PluginTrustKey {
            id: id.to_string(),
            public_key: public_key.to_string(),
        },
    ) {
        Ok(()) => {
            println!("plugin trust add OK: key={id}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("plugin trust add FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_plugin_trust_remove(path: &Path, id: &str) -> ExitCode {
    match trust_remove(path, id) {
        Ok(()) => {
            println!("plugin trust remove OK: key={id}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("plugin trust remove FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_plugin_trust_list(path: &Path, json: bool) -> ExitCode {
    match trust_list(path) {
        Ok(store) => {
            if json {
                match serde_json::to_string_pretty(&store) {
                    Ok(value) => println!("{value}"),
                    Err(err) => {
                        eprintln!("plugin trust list JSON serialization FAILED: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            } else if store.keys.is_empty() {
                println!("(no trusted plugin keys)");
            } else {
                for key in store.keys {
                    println!("key={} public_key={}", key.id, key.public_key);
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("plugin trust list FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}

const POLICY_REJECTED: u8 = 2;

fn config_command_error(
    label: &str,
    err: &gateaegis_core::Error,
    guarded: bool,
    json: bool,
) -> ExitCode {
    if json {
        let _ = print_json_report(&serde_json::json!({"error": err.log_code()}), label);
    } else if guarded {
        eprintln!("{label} FAILED ({})", err.log_code());
    } else {
        eprintln!("{label} FAILED: {err}");
    }
    ExitCode::FAILURE
}

fn print_policy_report(report: &PolicyReport) {
    if let Some(identity) = &report.verified {
        print_verified_policy(identity);
    }
    println!(
        "Aegis Guard mode={:?} allowed={}",
        report.mode, report.allowed
    );
    for finding in &report.findings {
        println!(
            "  {:?} {} scope={:?} listener={:?}",
            finding.kind, finding.code, finding.scope, finding.listener
        );
    }
}

fn print_verified_policy(identity: &gateaegis_core::signed_policy::PolicyIdentity) {
    println!(
        "Aegis Guard signature verified id={} revision={} key_id={} sha256={}",
        identity.id, identity.revision, identity.key_id, identity.sha256
    );
}

fn run_check(
    path: &Path,
    syntax_only: bool,
    policy_args: &policy::PolicyArgs,
    json: bool,
) -> ExitCode {
    let policy = match policy_args.load(json) {
        Ok(policy) => policy,
        Err(status) => return status,
    };
    let cfg = match Config::load_file(path) {
        Ok(cfg) => cfg,
        Err(err) => {
            return config_command_error("configuration check", &err, policy.is_some(), json);
        }
    };
    if let Some(policy) = &policy
        && let Err(err) = policy.policy().validate_destinations(&cfg)
    {
        return config_command_error("configuration check", &err, true, json);
    }
    let policy_report = policy.as_ref().map(|policy| policy.policy().evaluate(&cfg));
    if let Some(report) = &policy_report {
        if !json {
            print_policy_report(report);
        }
        if !report.allowed {
            if json {
                let _ = print_json_report(
                    &serde_json::json!({"status": "rejected", "aegis_guard": report}),
                    "check",
                );
            }
            return ExitCode::from(POLICY_REJECTED);
        }
    }

    let preflight = if syntax_only {
        None
    } else {
        match cfg.preflight_check() {
            Ok(report) => Some(report),
            Err(err) => {
                return config_command_error("preflight check", &err, policy.is_some(), json);
            }
        }
    };
    if json {
        return print_json_report(
            &serde_json::json!({
                "status": "ok", "syntax_only": syntax_only, "aegis_guard": policy_report,
            }),
            "check",
        );
    }
    // Guard evaluations use only fixed codes and indexes. The legacy check may show file paths.
    if policy.is_some() {
        println!("configuration check OK");
        return ExitCode::SUCCESS;
    }
    if syntax_only {
        print_inspection_diagnostics(&cfg);
        println!(
            "configuration syntax & semantics OK (skipped disk preflight): {} listener(s), {} tls profile(s), {} certificate(s), {} route(s)",
            cfg.listeners.len(),
            cfg.tls_profiles.len(),
            cfg.certificates.len(),
            cfg.routes.len()
        );
        return ExitCode::SUCCESS;
    }

    println!(
        "configuration OK: {} listener(s), {} tls profile(s), {} certificate(s), {} route(s)",
        cfg.listeners.len(),
        cfg.tls_profiles.len(),
        cfg.certificates.len(),
        cfg.routes.len()
    );
    print_inspection_diagnostics(&cfg);
    let budget = cfg.capacity_diagnostic();
    println!("  [INFO] [{}] {}", budget.code, budget.message);
    for diag in preflight.iter().flat_map(|report| &report.diagnostics) {
        let level = match diag.severity {
            DiagnosticSeverity::Info => "INFO",
            DiagnosticSeverity::Warning => "WARN",
        };
        println!("  [{level}] [{}] {}", diag.code, diag.message);
    }
    ExitCode::SUCCESS
}

fn print_inspection_diagnostics(config: &Config) {
    match inspect_config(config) {
        Ok(diagnostics) => {
            for diagnostic in diagnostics {
                println!(
                    "  [{}] [{}] {}{}",
                    diagnostic.severity.to_ascii_uppercase(),
                    diagnostic.code,
                    diagnostic.message,
                    diagnostic
                        .route
                        .as_deref()
                        .map_or(String::new(), |route| format!(" (route={route})"))
                );
            }
        }
        Err(err) => println!("  [WARN] [INSPECTION_FAILED] {err}"),
    }
}

#[allow(clippy::too_many_lines)]
async fn run_server(path: &Path, policy_args: policy::PolicyArgs) -> ExitCode {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    let policy = match policy_args.load_for_run() {
        Ok(policy) => policy,
        Err(status) => return status,
    };

    let builder = match ServerBuilder::from_config_file(path) {
        Ok(builder) => builder,
        Err(err) => {
            tracing::error!(reason = err.log_code(), "failed to load configuration");
            return ExitCode::FAILURE;
        }
    };

    let budget = builder.config().capacity_diagnostic();
    let guarded = policy.is_some();
    let builder = if let Some(policy) = policy {
        policy.apply(builder)
    } else {
        builder
    };
    let (server, preflight) = match builder.build_with_preflight() {
        Ok(startup) => startup,
        Err(err) => {
            tracing::error!(
                reason = err.log_code(),
                "failed to prepare GateAegis server"
            );
            return if matches!(err, gateaegis_core::Error::AegisPolicy(_)) {
                ExitCode::from(POLICY_REJECTED)
            } else {
                ExitCode::FAILURE
            };
        }
    };
    tracing::info!(code = budget.code, "{}", budget.message);
    for diag in preflight.diagnostics.iter().filter(|_| !guarded) {
        match diag.severity {
            DiagnosticSeverity::Warning => {
                tracing::warn!(code = diag.code, "{}", diag.message);
            }
            DiagnosticSeverity::Info => {
                tracing::info!(code = diag.code, "{}", diag.message);
            }
        }
    }

    let handle = match server.start().await {
        Ok(handle) => handle,
        Err(err) => {
            let reason = match &err {
                gateaegis_core::Error::Io { source, .. }
                    if source.kind() == std::io::ErrorKind::AddrInUse =>
                {
                    "address_in_use"
                }
                _ => err.log_code(),
            };
            let verified = match &err {
                gateaegis_core::Error::SignedPolicy(err) => err.verified.as_deref(),
                _ => None,
            };
            tracing::error!(reason, ?verified, "failed to start GateAegis listeners");
            return ExitCode::FAILURE;
        }
    };

    if let Some(admin) = handle.bound_admin() {
        tracing::info!(
            endpoint = %admin.endpoint,
            "GateAegis isolated admin control plane active"
        );
    }

    for bound in handle.bound_listeners() {
        tracing::info!(
            listener_id = %bound.id,
            addr = %bound.local_addr,
            tls = bound.tls_enabled,
            "GateAegis listener active"
        );
    }

    #[cfg(all(feature = "idle-trim", target_os = "linux", target_env = "gnu"))]
    tokio::select! {
        biased;
        () = serve_until_shutdown(&handle, path) => {}
        () = idle_trim::run(&handle) => {}
    }
    #[cfg(not(all(feature = "idle-trim", target_os = "linux", target_env = "gnu")))]
    serve_until_shutdown(&handle, path).await;

    if let Err(err) = handle.shutdown_gracefully().await {
        tracing::error!(error = %err, "graceful shutdown completed with error");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

async fn serve_until_shutdown(handle: &gateaegis_core::ServerHandle, path: &Path) {
    use gateaegis_platform::{RuntimeSignal, wait_for_runtime_signal};
    let next = wait_for_runtime_signal();
    tokio::pin!(next);
    let mut pending = false;
    loop {
        if !std::mem::take(&mut pending) {
            match next.as_mut().await {
                Ok(RuntimeSignal::Reload) => next.set(wait_for_runtime_signal()),
                Ok(RuntimeSignal::Shutdown) => break,
                Err(err) => {
                    tracing::error!(error = %err, "failed to listen for OS runtime signal");
                    break;
                }
            }
        }
        tracing::info!("SIGHUP reload signal received");
        let reload = handle.reload_from_signal(path);
        tokio::pin!(reload);
        // Keep the same signal future registered when a reload finishes. Queue
        // at most one follow-up for edits made during a read.
        loop {
            tokio::select! {
                signal = &mut next => match signal {
                    Ok(RuntimeSignal::Shutdown) => return,
                    Ok(RuntimeSignal::Reload) => {
                        pending = true;
                        next.set(wait_for_runtime_signal());
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "failed to listen for OS runtime signal");
                        return;
                    }
                },
                result = &mut reload => {
                    match result {
                        Ok(outcome) => tracing::info!(
                            generation = outcome.generation,
                            tls_preserved = ?outcome.tls_preserved,
                            tls_rebuilt = ?outcome.tls_rebuilt,
                            "SIGHUP zero-downtime reload succeeded"
                        ),
                        Err(err) => {
                            let (generation, published) = match err {
                                gateaegis_core::Error::ReloadAuditCompletionFailed { published, active_generation } => (active_generation, Some(published)),
                                gateaegis_core::Error::AegisAuditUnavailable { active_generation: Some(generation) } => (generation, Some(false)),
                                _ => (handle.current_generation(), None),
                            };
                            tracing::error!(
                                reason = err.log_code(), generation, published = ?published,
                                "SIGHUP reload did not complete successfully"
                            );
                        }
                    }
                    break;
                }
            }
        }
    }
}
