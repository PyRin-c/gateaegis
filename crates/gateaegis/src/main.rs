//! GateAegis standalone CLI entrypoint.

#![forbid(unsafe_code)]

#[cfg(all(feature = "idle-trim", target_os = "linux", target_env = "gnu"))]
mod idle_trim;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use gateaegis_core::admin::AdminClient;
use gateaegis_core::cache::PurgeMode;
use gateaegis_core::config::Config;
use gateaegis_core::lb::UpstreamMutationOp;
use gateaegis_core::migrate_nginx::{MigrationSeverity, migrate_nginx_conf};
use gateaegis_core::server::ServerBuilder;
use gateaegis_platform::AdminEndpoint;
use gateaegis_tls::DiagnosticSeverity;
use serde::Deserialize;
use tracing_subscriber::EnvFilter;

/// Minimal configuration extractor used by `reload`, `status`, and `cache purge` so an
/// in-progress syntax/route edit in `gateaegis.toml` never blocks talking to a healthy running
/// server's `[admin]` control plane.
#[derive(Deserialize)]
struct AdminOnlyConfig {
    admin: Option<AdminEndpoint>,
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
    /// Run GateAegis in the foreground using the specified configuration file.
    Run {
        /// Path to `gateaegis.toml`.
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Validate configuration syntax, semantics, TLS policies, and certificate diagnostics.
    Check {
        /// Path to `gateaegis.toml`.
        #[arg(short, long)]
        config: PathBuf,
        /// Validate TOML syntax and schema semantics only (skip reading PEM files / disk roots).
        #[arg(long)]
        syntax_only: bool,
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
    /// Query live generation, listener health, and PQC/HTTP metrics from the Admin API.
    Status {
        /// Path to `gateaegis.toml` containing the `[admin]` endpoint configuration.
        #[arg(short, long)]
        config: PathBuf,
        /// Print full raw Prometheus metrics output from `GET /metrics`.
        #[arg(long)]
        raw_metrics: bool,
    },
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
    /// Convert existing reverse-proxy configurations into `gateaegis.toml` with full diagnostics.
    Migrate {
        #[command(subcommand)]
        source: MigrateSource,
    },
    /// Print build, version, and Pure-Rust PQC provider information.
    Version,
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
        /// Exit with non-zero status if any directive requires manual follow-up.
        #[arg(long)]
        strict: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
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
        } => run_check(&config, syntax_only),
        Commands::Reload {
            config,
            force_ticket_rotation,
        } => run_reload(&config, force_ticket_rotation).await,
        Commands::Status {
            config,
            raw_metrics,
        } => run_status(&config, raw_metrics).await,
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
        Commands::Migrate { source } => match source {
            MigrateSource::Nginx {
                input,
                output,
                strict,
            } => run_migrate_nginx(&input, output.as_deref(), strict),
        },
        Commands::Run { config } => run_server(&config).await,
    }
}

fn build_admin_client_from_config(path: &Path) -> Result<AdminClient, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|err| format!("failed to read '{}': {err}", path.display()))?;
    let parsed: AdminOnlyConfig = toml::from_str(&raw).map_err(|err| {
        format!(
            "failed to parse [admin] section in '{}': {err}",
            path.display()
        )
    })?;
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
            ExitCode::FAILURE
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

    // Check `--strict` BEFORE writing/overwriting the destination file so an existing config
    // is never clobbered on a failed strict migration (G14).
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

fn run_check(path: &Path, syntax_only: bool) -> ExitCode {
    let cfg = match Config::load_file(path) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration check FAILED: {err}");
            return ExitCode::FAILURE;
        }
    };

    if syntax_only {
        println!(
            "configuration syntax & semantics OK (skipped disk preflight): {} listener(s), {} tls profile(s), {} certificate(s), {} route(s)",
            cfg.listeners.len(),
            cfg.tls_profiles.len(),
            cfg.certificates.len(),
            cfg.routes.len()
        );
        return ExitCode::SUCCESS;
    }

    let report = match cfg.preflight_check() {
        Ok(report) => report,
        Err(err) => {
            eprintln!("preflight check FAILED: {err}");
            return ExitCode::FAILURE;
        }
    };

    println!(
        "configuration OK: {} listener(s), {} tls profile(s), {} certificate(s), {} route(s)",
        cfg.listeners.len(),
        cfg.tls_profiles.len(),
        cfg.certificates.len(),
        cfg.routes.len()
    );
    let budget = cfg.capacity_diagnostic();
    println!("  [INFO] [{}] {}", budget.code, budget.message);
    for diag in &report.diagnostics {
        let level = match diag.severity {
            DiagnosticSeverity::Info => "INFO",
            DiagnosticSeverity::Warning => "WARN",
        };
        println!("  [{level}] [{}] {}", diag.code, diag.message);
    }
    ExitCode::SUCCESS
}

async fn run_server(path: &Path) -> ExitCode {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();

    let cfg = match Config::load_file(path) {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!(error = %err, "failed to load configuration");
            return ExitCode::FAILURE;
        }
    };

    match cfg.preflight_check() {
        Ok(report) => {
            let budget = cfg.capacity_diagnostic();
            tracing::info!(code = budget.code, "{}", budget.message);
            for diag in &report.diagnostics {
                match diag.severity {
                    DiagnosticSeverity::Warning => {
                        tracing::warn!(code = diag.code, "{}", diag.message);
                    }
                    DiagnosticSeverity::Info => {
                        tracing::info!(code = diag.code, "{}", diag.message);
                    }
                }
            }
        }
        Err(err) => {
            tracing::error!(error = %err, "startup preflight check failed");
            return ExitCode::FAILURE;
        }
    }

    let server = match ServerBuilder::new(cfg).with_config_path(path).build() {
        Ok(server) => server,
        Err(err) => {
            tracing::error!(error = %err, "failed to build GateAegis server");
            return ExitCode::FAILURE;
        }
    };

    let handle = match server.start().await {
        Ok(handle) => handle,
        Err(err) => {
            tracing::error!(error = %err, "failed to start GateAegis listeners");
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
        tracing::info!(config = %path.display(), "SIGHUP reload signal received");
        let reload = handle.reload_from_file(path, false);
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
                        Err(err) => tracing::error!(error = %err, "SIGHUP reload rejected; keeping active generation"),
                    }
                    break;
                }
            }
        }
    }
}
