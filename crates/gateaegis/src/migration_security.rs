use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use gateaegis_core::aegis_guard::migration_diff::{MigrationSecurityDiff, compare};
use gateaegis_core::aegis_guard::{AegisPolicy, PolicyReport};
use gateaegis_core::config::Config;
use gateaegis_core::migrate_nginx::{
    MigrationSeverity, NginxMigrationReport, SourceSecurityUnknown,
    migrate_nginx_with_security_coverage,
};
use serde::Serialize;

use crate::policy::{LoadError, LoadedPolicy, PolicyArgs};

#[derive(Args, Debug)]
pub(crate) struct Options {
    #[command(flatten)]
    policy: PolicyArgs,
    /// Trusted GateAegis TOML baseline representing protections before migration.
    #[arg(long, visible_alias = "security-baseline")]
    baseline: Option<PathBuf>,
    /// Write a JSON report to stdout. The generated TOML is written only with --output.
    #[arg(long)]
    json: bool,
}

impl Options {
    pub(crate) const fn enabled(&self) -> bool {
        self.json || self.policy.is_configured() || self.baseline.is_some()
    }
}

#[derive(Serialize)]
struct Diagnostic {
    line: usize,
    severity: MigrationSeverity,
    code: &'static str,
}

#[derive(Serialize)]
struct Report {
    schema_version: u8,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_scope: Option<usize>,
    nginx_semantics: &'static str,
    nginx_unknowns: Vec<SourceSecurityUnknown>,
    migration_diagnostics: Vec<Diagnostic>,
    aegis_guard: Option<PolicyReport>,
    security_diff: Option<MigrationSecurityDiff>,
}

impl Report {
    const fn new() -> Self {
        Self {
            schema_version: 1,
            status: "ok",
            error: None,
            policy_scope: None,
            nginx_semantics: "nginx_runtime_not_verified",
            nginx_unknowns: Vec::new(),
            migration_diagnostics: Vec::new(),
            aegis_guard: None,
            security_diff: None,
        }
    }

    fn assess(
        &mut self,
        migration: &NginxMigrationReport,
        policy: Option<&AegisPolicy>,
        baseline: Option<&Config>,
    ) -> Result<(), &'static str> {
        self.migration_diagnostics = migration
            .diagnostics
            .iter()
            .map(|diag| Diagnostic {
                line: diag.line,
                severity: diag.severity,
                code: match diag.severity {
                    MigrationSeverity::Info => "converter_note",
                    MigrationSeverity::Warning => "source_semantics_unverified",
                    MigrationSeverity::ManualActionRequired => "source_manual_action_required",
                },
            })
            .collect();
        // Validate exactly what will be handed to GateAegis. Converter defaults and the
        // serialization boundary must be included in the gate.
        let candidate = Config::from_toml_str(&migration.toml).map_err(|err| err.log_code())?;
        if let Some(policy) = policy {
            policy
                .validate_destinations(&candidate)
                .map_err(|err| err.log_code())?;
        }
        self.aegis_guard = policy.map(|policy| policy.evaluate(&candidate));
        self.security_diff = baseline
            .map(|before| compare(before, &candidate))
            .transpose()
            .map_err(|_| "security_diff_failed")?;
        Ok(())
    }

    fn print(&self, json: bool) -> ExitCode {
        if json {
            return super::print_json_report(self, "nginx migration");
        }
        eprintln!("nginx migration {} ({})", self.status, self.nginx_semantics);
        if let Some(error) = self.error {
            eprintln!("  {error} scope={:?}", self.policy_scope);
        }
        for diag in &self.migration_diagnostics {
            eprintln!("  line {} [{:?}] {}", diag.line, diag.severity, diag.code);
        }
        for unknown in &self.nginx_unknowns {
            eprintln!("  line {} [Unknown] {}", unknown.line, unknown.code);
        }
        if let Some(policy) = &self.aegis_guard {
            if let Some(identity) = &policy.verified {
                eprintln!(
                    "Aegis Guard signature verified id={} revision={} key_id={} sha256={}",
                    identity.id, identity.revision, identity.key_id, identity.sha256
                );
            }
            eprintln!(
                "Aegis Guard mode={:?} allowed={}",
                policy.mode, policy.allowed
            );
            for finding in &policy.findings {
                eprintln!(
                    "  {:?} {} scope={:?} listener={:?}",
                    finding.kind, finding.code, finding.scope, finding.listener
                );
            }
        }
        if let Some(diff) = &self.security_diff {
            eprintln!("security diff findings={}", diff.changes.len());
            for change in &diff.changes {
                let at = change.location;
                eprintln!(
                    "  {:?} {} before(listener={:?}, route={:?}) after(listener={:?}, route={:?})",
                    change.kind,
                    change.control,
                    at.before_listener,
                    at.before_route,
                    at.after_listener,
                    at.after_route
                );
            }
        }
        ExitCode::SUCCESS
    }
}

pub(crate) fn run(
    input: &Path,
    output: Option<&Path>,
    strict: bool,
    options: &Options,
) -> ExitCode {
    let mut report = Report::new();
    let status = match prepare(input, output, strict, options, &mut report) {
        Ok(status) => status,
        Err(code) => {
            report.status = "error";
            report.error = Some(code);
            ExitCode::FAILURE
        }
    };
    let printed = report.print(options.json);
    if status == ExitCode::SUCCESS {
        printed
    } else {
        status
    }
}

fn prepare(
    input: &Path,
    output: Option<&Path>,
    strict: bool,
    options: &Options,
    report: &mut Report,
) -> Result<ExitCode, &'static str> {
    let policy = options.policy.try_load().map_err(|err| match err {
        LoadError::Unsigned(err) => {
            report.policy_scope = err.scope;
            err.code
        }
        LoadError::Signed(err) => err.code,
        LoadError::MissingSignatureInputs => "policy_signature_inputs_required",
    })?;
    let baseline = options
        .baseline
        .as_deref()
        .map(Config::load_file)
        .transpose()
        .map_err(|_| "baseline_config_invalid")?;
    let source = std::fs::read_to_string(input).map_err(|_| "nginx_source_unreadable")?;
    let (migration, unknowns) =
        migrate_nginx_with_security_coverage(&source).map_err(|_| "nginx_conversion_failed")?;
    report.nginx_unknowns = unknowns;
    report.assess(
        &migration,
        policy.as_ref().map(LoadedPolicy::policy),
        baseline.as_ref(),
    )?;
    if strict && migration.has_manual_actions() {
        return Err("migration_manual_action_required");
    }
    if report
        .aegis_guard
        .as_ref()
        .is_some_and(|decision| !decision.allowed)
    {
        report.status = "rejected";
        return Ok(ExitCode::from(super::POLICY_REJECTED));
    }
    if let Some(path) = output {
        if options.policy.is_output_conflict(path)
            || (path.canonicalize().is_ok_and(|destination| {
                [Some(input), options.baseline.as_deref()]
                    .into_iter()
                    .flatten()
                    .any(|source| {
                        source
                            .canonicalize()
                            .is_ok_and(|source| destination == source)
                    })
            }))
        {
            return Err("migration_output_conflicts_with_input");
        }
        write_candidate(path, migration.toml.as_bytes())
            .map_err(|_| "migration_output_write_failed")?;
    } else if !options.json {
        std::io::stdout()
            .lock()
            .write_all(migration.toml.as_bytes())
            .map_err(|_| "migration_output_write_failed")?;
    }
    Ok(ExitCode::SUCCESS)
}

fn write_candidate(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let directory = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut staged = tempfile::NamedTempFile::new_in(directory)?;
    staged.write_all(bytes)?;
    staged.as_file().sync_all()?;
    staged.persist(path)?;
    Ok(())
}
