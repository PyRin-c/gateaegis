//! Audit verification, lifecycle maintenance, and delivery commands.

mod delivery;

use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand};
use gateaegis_core::audit_log::{self, AuditLogConfig};
use gateaegis_core::config::Config;

#[derive(Debug, Args)]
#[command(group(
    clap::ArgGroup::new("source").required(true).args(["log", "config"])
))]
pub(crate) struct Verify {
    /// Legacy JSON Lines journal, preferably a consistent snapshot.
    #[arg(long, requires = "key_file")]
    log: Option<PathBuf>,
    /// Restricted legacy HMAC key.
    #[arg(long, requires = "log")]
    key_file: Option<PathBuf>,
    /// Previously saved sequence:tag value to require in the verified history.
    #[arg(long, conflicts_with = "checkpoint_file")]
    checkpoint: Option<String>,
    /// Managed journal configuration. Stop the writer before verifying.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Exported checkpoint pin to require in managed history.
    #[arg(long, requires = "config")]
    checkpoint_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct Command {
    /// Configuration containing the managed audit journal settings.
    #[arg(long)]
    config: PathBuf,
    #[command(subcommand)]
    action: Action,
}

#[derive(Debug, Subcommand)]
enum Action {
    /// Deliver verified sealed segments from a separate process.
    Deliver {
        /// Restricted audit delivery configuration.
        #[arg(long)]
        settings: PathBuf,
        /// Perform one bounded polling cycle.
        #[arg(long)]
        once: bool,
    },
    /// Read persisted delivery status as JSON.
    #[command(alias = "status")]
    DeliveryStatus {
        /// Restricted audit delivery configuration.
        #[arg(long)]
        settings: PathBuf,
    },
    /// Create independent checkpoint storage for an empty or verified legacy journal.
    Initialize {
        /// Exact head from legacy verify-audit, required to adopt existing records.
        #[arg(long)]
        legacy_checkpoint: Option<String>,
    },
    /// Report authenticated history, checkpoint agreement, and unresolved intents as JSON.
    Inspect,
    /// Export the current verified checkpoint without overwriting a file.
    ExportCheckpoint {
        #[arg(long)]
        destination: PathBuf,
    },
    /// Authorize a successor HMAC key already present in the configured key history.
    RotateKey {
        #[arg(long)]
        next_key_file: PathBuf,
    },
    /// Copy verified sealed segments to the configured archive.
    Archive {
        /// Remove eligible local copies after the archive and checkpoint are verified.
        #[arg(long)]
        prune: bool,
    },
    /// Export verified segments and the active journal to a dedicated backup directory.
    Backup {
        #[arg(long)]
        destination: PathBuf,
    },
    /// Restore a backup that matches the current independent checkpoint.
    Restore {
        #[arg(long)]
        source: PathBuf,
    },
    /// Recover exactly one authenticated record after a checkpoint write was interrupted.
    ReconcileCheckpoint {
        /// Independent checkpoint observed by audit inspect.
        #[arg(long)]
        previous: String,
        /// Independently reviewed candidate head observed by audit inspect.
        #[arg(long)]
        candidate: String,
    },
}

type AuditResult<T> = Result<T, Box<dyn std::error::Error>>;

fn load(path: &Path) -> AuditResult<AuditLogConfig> {
    let config = Config::load_file(path)?;
    config.validate()?;
    config
        .server
        .audit_log
        .ok_or_else(|| io::Error::other("no audit journal configured").into())
}

fn emit(result: AuditResult<String>, label: &str) -> ExitCode {
    match result {
        Ok(output) => {
            if !output.is_empty() {
                println!("{output}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{label}: {error}");
            ExitCode::FAILURE
        }
    }
}

impl Verify {
    pub(crate) fn run(self) -> ExitCode {
        emit(self.verify(), "audit verification failed")
    }

    fn verify(self) -> AuditResult<String> {
        if let Some(config) = self.config {
            let config = load(&config)?;
            return Ok(audit_log::verify_lifecycle(
                &config,
                self.checkpoint.as_deref(),
                self.checkpoint_file.as_deref(),
            )?);
        }
        let log = self.log.ok_or_else(|| io::Error::other("missing --log"))?;
        let key = self
            .key_file
            .ok_or_else(|| io::Error::other("missing --key-file"))?;
        Ok(audit_log::verify(&log, &key, self.checkpoint.as_deref())?)
    }
}

impl Command {
    pub(crate) async fn run(self) -> ExitCode {
        emit(self.execute().await, "audit operation failed")
    }

    async fn execute(self) -> AuditResult<String> {
        let config = if matches!(
            self.action,
            Action::Deliver { .. } | Action::DeliveryStatus { .. }
        ) {
            load(&self.config)
                .map_err(|_| io::Error::other("invalid audit journal configuration"))?
        } else {
            load(&self.config)?
        };
        Ok(match self.action {
            Action::Deliver { settings, once } => {
                return delivery::run(config, &self.config, &settings, once).await;
            }
            Action::DeliveryStatus { settings } => {
                delivery::status(&config, &self.config, &settings)?
            }
            Action::Initialize { legacy_checkpoint } => {
                audit_log::initialize(&config, legacy_checkpoint.as_deref())?
            }
            Action::Inspect => serde_json::to_string_pretty(&audit_log::inspect(&config)?)?,
            Action::ExportCheckpoint { destination } => {
                audit_log::export_checkpoint(&config, &destination)?
            }
            Action::RotateKey { next_key_file } => audit_log::rotate_key(&config, &next_key_file)?,
            Action::Archive { prune } => audit_log::archive(&config, prune)?.to_string(),
            Action::Backup { destination } => audit_log::backup(&config, &destination)?,
            Action::Restore { source } => audit_log::restore(&config, &source)?,
            Action::ReconcileCheckpoint {
                previous,
                candidate,
            } => audit_log::reconcile_checkpoint(&config, &previous, &candidate)?,
        })
    }
}
