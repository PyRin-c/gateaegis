//! CLI workflow for deployment presets and independent Aegis Guard policies.

mod spec;

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand, ValueEnum};
use gateaegis_core::aegis_guard::{AegisPolicy, PolicyMode, PolicyReport};
use gateaegis_core::config::Config;
use gateaegis_core::config_inspect::{ConfigChangeKind, diff_configurations_observing_changes};
use serde::Serialize;
use serde_json::json;

use self::spec::Spec;
use crate::{POLICY_REJECTED, print_json_report, print_policy_report};

const POLICY_FILE: &str = "aegis-policy.toml";
const SERVER_FILE: &str = "gateaegis.toml";

#[derive(Debug, Subcommand)]
pub(super) enum Action {
    /// List deployment presets.
    List {
        /// Emit JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show controls and required inputs, optionally with a concrete target.
    Show {
        #[arg(value_enum)]
        name: Preset,
        #[arg(long)]
        spec: Option<PathBuf>,
        /// Emit JSON.
        #[arg(long)]
        json: bool,
    },
    /// Generate independently deployable TOML files in a new directory.
    Generate {
        #[command(flatten)]
        selection: Selection,
        /// New directory under an existing, operator-controlled parent.
        #[arg(long)]
        output_dir: PathBuf,
        /// Generate only the Aegis Guard policy, using just the scope inputs.
        #[arg(long, conflicts_with = "preflight")]
        policy_only: bool,
        /// Require disk preflight before publishing files.
        #[arg(long)]
        preflight: bool,
    },
    /// Check an actual server configuration against a preset and preflight its files.
    Check {
        #[command(flatten)]
        selection: Selection,
        /// Existing server configuration.
        #[arg(short, long)]
        config: PathBuf,
        /// Skip checking disk resources.
        #[arg(long)]
        syntax_only: bool,
    },
    /// Compare an existing configuration with a generated or supplied candidate.
    Diff {
        #[command(flatten)]
        selection: Selection,
        /// Current server configuration.
        #[arg(long)]
        current: PathBuf,
        /// Candidate server configuration. Omit to generate one in memory.
        #[arg(long)]
        candidate: Option<PathBuf>,
    },
}

#[derive(Args, Debug)]
pub(super) struct Selection {
    #[arg(value_enum)]
    name: Preset,
    /// Deployment inputs in TOML.
    #[arg(long)]
    spec: PathBuf,
    /// Aegis Guard decision mode, independent of the preset name.
    #[arg(long, value_enum, default_value = "strict")]
    mode: Mode,
    /// Emit JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Mode {
    Observe,
    Enforce,
    Strict,
}

impl From<Mode> for PolicyMode {
    fn from(mode: Mode) -> Self {
        match mode {
            Mode::Observe => Self::Observe,
            Mode::Enforce => Self::Enforce,
            Mode::Strict => Self::Strict,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Preset {
    PublicWeb,
    ApiGateway,
    Internal,
    Inference,
    Strict,
}

#[derive(Serialize)]
struct Profile {
    name: Preset,
    description: &'static str,
    min_tls_version: &'static str,
    authentication: Option<&'static str>,
    mtls: bool,
    audit_log_required: bool,
    inference_limits: bool,
    shared_controls: &'static [&'static str],
    input_fields: Vec<&'static str>,
}

impl Preset {
    fn profile(self) -> Profile {
        let description = match self {
            Self::PublicWeb => "Anonymous HTTPS website or public content proxy",
            Self::ApiGateway => "HTTPS API protected by asymmetric JWT authentication",
            Self::Internal => "Private service protected by mTLS and a client network allowlist",
            Self::Inference => {
                "Chat completions API with JWT tenant identity, model grants and quotas"
            }
            Self::Strict => "TLS 1.3, mTLS, client network allowlist, JWT and durable audit log",
        };
        let mut input_fields = vec![
            "scope.host",
            "server.certificate",
            "server.private_key",
            "server.security_log",
            "upstream.address",
            "upstream.server_name",
            "upstream.trust_bundle",
        ];
        if self.mtls() {
            input_fields.extend(["scope.client_cidrs", "server.client_ca"]);
        }
        if self.jwt() {
            input_fields.extend([
                "jwt.jwks_file",
                "jwt.issuer",
                "jwt.audience",
                "jwt.algorithm",
            ]);
        }
        if self == Self::Inference {
            input_fields.push("inference.tenants");
        }
        if self == Self::Strict {
            input_fields.extend(["server.audit_log", "server.audit_key_file"]);
        }
        Profile {
            name: self,
            description,
            min_tls_version: self.tls(),
            authentication: self.jwt().then_some("jwt"),
            mtls: self.mtls(),
            audit_log_required: self == Self::Strict,
            inference_limits: self == Self::Inference,
            shared_controls: &[
                "verified upstream HTTPS",
                "security log",
                "access path masking",
            ],
            input_fields,
        }
    }

    const fn tls(self) -> &'static str {
        match self {
            Self::PublicWeb | Self::ApiGateway => "1.2",
            _ => "1.3",
        }
    }

    const fn jwt(self) -> bool {
        matches!(self, Self::ApiGateway | Self::Inference | Self::Strict)
    }

    const fn mtls(self) -> bool {
        matches!(self, Self::Internal | Self::Strict)
    }
}

#[derive(Clone, Copy, Serialize)]
struct Failure {
    phase: &'static str,
    code: &'static str,
}

type Result<T> = std::result::Result<T, Failure>;

const fn failure(phase: &'static str, code: &'static str) -> Failure {
    Failure { phase, code }
}

pub(super) fn execute(action: Action) -> ExitCode {
    let (json, result) = match action {
        Action::List { json } => (json, Ok(list(json))),
        Action::Show { name, spec, json } => (json, show(name, spec.as_deref(), json)),
        Action::Generate {
            selection,
            output_dir,
            policy_only,
            preflight,
        } => (
            selection.json,
            generate(&selection, &output_dir, policy_only, preflight),
        ),
        Action::Check {
            selection,
            config,
            syntax_only,
        } => (selection.json, check(&selection, &config, syntax_only)),
        Action::Diff {
            selection,
            current,
            candidate,
        } => (
            selection.json,
            diff(&selection, &current, candidate.as_deref()),
        ),
    };
    result.unwrap_or_else(|error| {
        if json {
            let _ = print_json_report(&json!({"status": "error", "error": error}), "preset");
        } else {
            eprintln!("preset {} failed ({})", error.phase, error.code);
        }
        ExitCode::FAILURE
    })
}

fn list(json: bool) -> ExitCode {
    let profiles: Vec<_> = Preset::value_variants()
        .iter()
        .map(|name| name.profile())
        .collect();
    if json {
        return print_json_report(&profiles, "preset list");
    }
    for (name, profile) in Preset::value_variants().iter().zip(profiles) {
        println!("{name}  {}", profile.description);
    }
    ExitCode::SUCCESS
}

impl std::fmt::Display for Preset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.to_possible_value().ok_or(std::fmt::Error)?.get_name())
    }
}

fn show(name: Preset, path: Option<&Path>, json: bool) -> Result<ExitCode> {
    let spec = path.map(|path| Spec::load(path, name)).transpose()?;
    let profile = name.profile();
    let target = spec.as_ref().map(|spec| spec.target(name));
    if json {
        return Ok(print_json_report(
            &json!({"preset": profile, "target": target}),
            "preset show",
        ));
    }
    println!("{name}  {}", profile.description);
    println!(
        "TLS {}+  request authentication={}  mTLS={}  client ACL required={}  audit required={}",
        profile.min_tls_version,
        profile.authentication.unwrap_or("optional"),
        profile.mtls,
        profile.mtls,
        profile.audit_log_required,
    );
    println!("Controls: {}", profile.shared_controls.join(", "));
    if profile.inference_limits {
        println!(
            "Inference controls: verified tenant identity, model allowlist, budgets and generation caps"
        );
        println!("Inference check and diff require [inference] inputs in addition to [scope].");
    }
    println!(
        "Server generation requires: {}",
        profile.input_fields.join(", ")
    );
    if let Some(spec) = spec {
        spec.print_target(name);
    }
    Ok(ExitCode::SUCCESS)
}

struct Deployment {
    spec: Spec,
    policy_text: String,
    policy: AegisPolicy,
}

impl Deployment {
    fn load(selection: &Selection) -> Result<Self> {
        let spec = Spec::load(&selection.spec, selection.name)?;
        let policy_text = spec.policy(selection.name, selection.mode.into())?;
        let policy = AegisPolicy::from_toml_str(&policy_text)
            .map_err(|error| failure("policy", error.code))?;
        Ok(Self {
            spec,
            policy_text,
            policy,
        })
    }

    fn generated_config(&self, name: Preset) -> Result<(String, Config)> {
        let text = self.spec.server(name)?;
        let config = Config::from_toml_str(&text)
            .map_err(|error| failure("generated_config", error.log_code()))?;
        let report = self.policy.evaluate(&config);
        if !report.findings.is_empty() || !self.spec.findings(name, &config)?.is_empty() {
            return Err(failure(
                "generated_config",
                "generated_preset_requirements_unmet",
            ));
        }
        Ok((text, config))
    }
}

fn load_config(path: &Path, phase: &'static str) -> Result<Config> {
    Config::load_file(path).map_err(|error| failure(phase, error.log_code()))
}

fn disk_preflight(config: &Config) -> Result<Vec<&'static str>> {
    let report = config
        .preflight_check()
        .map_err(|error| failure("preflight", error.log_code()))?;
    Ok(report
        .diagnostics
        .into_iter()
        .map(|diagnostic| diagnostic.code)
        .collect())
}

fn generate(
    selection: &Selection,
    directory: &Path,
    policy_only: bool,
    preflight: bool,
) -> Result<ExitCode> {
    let deployment = Deployment::load(selection)?;
    let name = selection.name;
    let server_text = (!policy_only)
        .then(|| deployment.generated_config(name).map(|(text, _)| text))
        .transpose()?;
    let (files, diagnostics) = publish(
        directory,
        &deployment,
        selection.name,
        server_text.as_deref(),
        preflight,
    )?;
    if selection.json {
        return Ok(print_json_report(
            &json!({
                "status": "ok", "preset": name, "mode": PolicyMode::from(selection.mode),
                "target": deployment.spec.target(name), "files": files,
                "disk_preflight": preflight, "diagnostics": diagnostics,
            }),
            "preset generate",
        ));
    }
    deployment.spec.print_target(name);
    println!("Aegis Guard mode={:?}", PolicyMode::from(selection.mode));
    println!("Wrote {} to the requested directory", files.join(" and "));
    if preflight {
        println!("Disk preflight OK");
        print_diagnostics(&diagnostics);
    } else if !policy_only {
        println!("Run preset check with the generated server configuration before deployment.");
    }
    Ok(ExitCode::SUCCESS)
}

fn publish(
    directory: &Path,
    deployment: &Deployment,
    name: Preset,
    server_text: Option<&str>,
    preflight: bool,
) -> Result<(Vec<&'static str>, Vec<&'static str>)> {
    let parent = directory
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let staging =
        tempfile::tempdir_in(parent).map_err(|_| failure("output", "output_parent_unavailable"))?;
    let write = |file: &str, text: &str| -> Result<()> {
        let mut output = fs::File::create(staging.path().join(file))
            .map_err(|_| failure("output", "output_write_failed"))?;
        output
            .write_all(text.as_bytes())
            .and_then(|()| output.sync_all())
            .map_err(|_| failure("output", "output_write_failed"))
    };
    write(POLICY_FILE, &deployment.policy_text)?;
    let policy = AegisPolicy::load_file(&staging.path().join(POLICY_FILE))
        .map_err(|error| failure("staged_policy", error.code))?;
    let mut files = vec![POLICY_FILE];
    let mut diagnostics = Vec::new();
    if let Some(text) = server_text {
        write(SERVER_FILE, text)?;
        let config = load_config(&staging.path().join(SERVER_FILE), "staged_config")?;
        if !policy.evaluate(&config).findings.is_empty()
            || !deployment.spec.findings(name, &config)?.is_empty()
        {
            return Err(failure(
                "staged_config",
                "generated_preset_requirements_unmet",
            ));
        }
        if preflight {
            diagnostics = disk_preflight(&config)?;
        }
        files.push(SERVER_FILE);
    }

    // Reserve the destination exclusively, including when another generator runs concurrently.
    // Hard links publish complete files and refuse every existing directory entry.
    fs::create_dir(directory).map_err(|error| {
        failure(
            "output",
            match error.kind() {
                std::io::ErrorKind::AlreadyExists => "output_directory_exists",
                _ => "output_directory_unavailable",
            },
        )
    })?;
    for (index, file) in files.iter().enumerate() {
        if fs::hard_link(staging.path().join(file), directory.join(file)).is_err() {
            for linked in &files[..index] {
                let _ = fs::remove_file(directory.join(linked));
            }
            let _ = fs::remove_dir(directory);
            return Err(failure("output", "output_publish_failed"));
        }
    }
    Ok((files, diagnostics))
}

fn allowed(policy: &PolicyReport, findings: &[&str]) -> bool {
    policy.allowed && (policy.mode == PolicyMode::Observe || findings.is_empty())
}

fn decision_status(allowed: bool) -> ExitCode {
    if allowed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(POLICY_REJECTED)
    }
}

fn print_diagnostics(codes: &[&str]) {
    for code in codes {
        println!("  preflight diagnostic: {code}");
    }
}

fn print_findings(findings: &[&str]) {
    for finding in findings {
        println!("  preset requirement: {finding}");
    }
}

fn check(selection: &Selection, path: &Path, syntax_only: bool) -> Result<ExitCode> {
    let deployment = Deployment::load(selection)?;
    let config = load_config(path, "config")?;
    let policy = deployment.policy.evaluate(&config);
    let findings = deployment.spec.findings(selection.name, &config)?;
    let allowed = allowed(&policy, &findings);
    let preflight = (allowed && !syntax_only)
        .then(|| disk_preflight(&config))
        .transpose()?;
    if selection.json {
        let result = print_json_report(
            &json!({
                "status": if allowed {"ok"} else {"rejected"}, "preset": selection.name,
                "target": deployment.spec.target(selection.name), "aegis_guard": policy,
                "preset_findings": findings, "disk_preflight": preflight.is_some(),
                "diagnostics": preflight.unwrap_or_default(),
            }),
            "preset check",
        );
        if result != ExitCode::SUCCESS {
            return Ok(result);
        }
    } else {
        deployment.spec.print_target(selection.name);
        print_policy_report(&policy);
        print_findings(&findings);
        println!(
            "{}",
            if allowed {
                "Preset check OK"
            } else {
                "Preset check rejected"
            }
        );
        if let Some(codes) = preflight {
            println!("Disk preflight OK");
            print_diagnostics(&codes);
        }
    }
    Ok(decision_status(allowed))
}

#[derive(Default, Serialize)]
struct ChangeCount {
    added: usize,
    removed: usize,
    modified: usize,
}

fn diff(selection: &Selection, current: &Path, candidate: Option<&Path>) -> Result<ExitCode> {
    let deployment = Deployment::load(selection)?;
    let name = selection.name;
    let before = load_config(current, "current_config")?;
    let after = match candidate {
        Some(path) => load_config(path, "candidate_config")?,
        None => deployment.generated_config(name)?.1,
    };
    let mut changes = BTreeMap::<String, ChangeCount>::new();
    let report = diff_configurations_observing_changes(&before, &after, &[], &mut |path, kind| {
        let counts = changes.entry(change_group(path)).or_default();
        match kind {
            ConfigChangeKind::Added => counts.added += 1,
            ConfigChangeKind::Removed => counts.removed += 1,
            ConfigChangeKind::Modified => counts.modified += 1,
        }
    })
    .map_err(|error| failure("diff", error.log_code()))?;
    let guard = deployment.policy.diff(&before, &after);
    let before_findings = deployment.spec.findings(name, &before)?;
    let after_findings = deployment.spec.findings(name, &after)?;
    let accepted = allowed(&guard.after, &after_findings);
    if selection.json {
        let result = print_json_report(
            &json!({
                "status": if accepted {"ok"} else {"rejected"}, "preset": name,
                "target": deployment.spec.target(name), "aegis_guard": guard,
                "preset_findings": {"before": before_findings, "after": after_findings},
                "changes": changes,
                "diagnostic_codes": report.diagnostics.iter().map(|item| &item.code).collect::<Vec<_>>(),
            }),
            "preset diff",
        );
        if result != ExitCode::SUCCESS {
            return Ok(result);
        }
    } else {
        deployment.spec.print_target(name);
        println!("Current configuration");
        print_policy_report(&guard.before);
        print_findings(&before_findings);
        println!("Candidate configuration");
        print_policy_report(&guard.after);
        print_findings(&after_findings);
        println!("Candidate accepted={accepted}");
        println!("{} static changes", report.changes.len());
        for (field, change) in changes {
            println!(
                "  {field}  added={} removed={} modified={}",
                change.added, change.removed, change.modified
            );
        }
        for diagnostic in report.diagnostics {
            println!("  route diagnostic: {}", diagnostic.code);
        }
    }
    Ok(decision_status(accepted))
}

fn change_group(path: &str) -> String {
    const GROUPS: &[&str] = &[
        "access_rules",
        "action",
        "allowed_methods",
        "auth_basic",
        "auth_jwt",
        "auth_request",
        "bind",
        "client_auth_trust_bundle",
        "endpoints",
        "host",
        "listener",
        "path_exact",
        "path_prefix",
        "protocol",
        "scheme",
        "sni_server_name",
        "strict_sni",
        "tls_profile",
        "trust_bundle",
    ];
    let mut parts = path.split('.');
    let first = parts.next().unwrap_or_default();
    let root = first.split('[').next().unwrap_or_default();
    let second = parts
        .next()
        .and_then(|part| part.split('[').next())
        .unwrap_or_default();
    match root {
        "routes" | "listeners" | "upstreams" | "certificates" => {
            let index = first
                .strip_prefix(root)
                .and_then(|suffix| suffix.strip_prefix('['))
                .and_then(|suffix| suffix.strip_suffix(']'))
                .and_then(|index| index.parse::<usize>().ok());
            match (index, GROUPS.iter().find(|field| **field == second)) {
                (Some(index), Some(field)) => format!("{root}[{index}].{field}"),
                (Some(index), None) => format!("{root}[{index}]"),
                _ => root.to_owned(),
            }
        }
        "server" => match second {
            "access_log" => "server.access_log",
            "audit_log" => "server.audit_log",
            "inference" => "server.inference",
            "security_log" => "server.security_log",
            "trusted_proxies" => "server.trusted_proxies",
            _ => "server",
        }
        .to_owned(),
        "tls_profiles" | "limits" | "caches" | "rate_limits" | "conn_limits" => root.to_owned(),
        _ => "other".to_owned(),
    }
}
