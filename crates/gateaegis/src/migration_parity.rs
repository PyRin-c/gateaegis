//! Live, local-only migration evidence. Only fixed codes and case positions enter reports.

mod cases;
mod probe;

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::Args;
use serde::Serialize;
use tokio::time::{Instant, timeout, timeout_at};

use self::cases::{Allowance, Case, MAX_MANIFEST_BYTES, Manifest};
use self::probe::{Observation, Transport};

const SUITE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Args, Debug)]
pub(crate) struct Options {
    /// nginx socket address, using exactly `127.0.0.1` or `[::1]` with an explicit port.
    #[arg(long)]
    nginx: String,
    /// Distinct GateAegis socket address, using exactly `127.0.0.1` or `[::1]`.
    #[arg(long)]
    gateaegis: String,
    /// Path to a version 1 synthetic JSON case manifest.
    #[arg(long)]
    cases: PathBuf,
    /// Compare HTTPS using only these local PEM roots. Each case must then declare TLS expectations.
    #[arg(long)]
    ca_bundle: Option<PathBuf>,
    /// Also permit Policy B TLS 1.2 negotiation with the synthetic HTTPS listeners.
    #[arg(long, requires = "ca_bundle")]
    allow_tls12: bool,
    /// Permit Policy B RSA server certificate signatures for the HTTPS comparison.
    #[arg(long, requires = "ca_bundle")]
    allow_rsa_signing: bool,
    /// Per-listener deadline in milliseconds, within 50–5000.
    #[arg(long, default_value = "2000")]
    timeout_ms: String,
    /// Emit a masked versioned JSON report.
    #[arg(long)]
    json: bool,
}

// The stable labels are shared by human and JSON output.
macro_rules! report_labels {
    ($name:ident { $($variant:ident => $label:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug)]
        enum $name { $($variant),+ }

        impl $name {
            const fn label(self) -> &'static str {
                match self { $(Self::$variant => $label),+ }
            }
        }

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.label())
            }
        }
    };
}

report_labels! {
    Issue {
        InvalidListeners => "invalid_listeners",
        InvalidTimeout => "invalid_timeout",
        ManifestRead => "manifest_read",
        InvalidManifest => "invalid_manifest",
        InvalidCase => "invalid_case",
        InvalidTrustBundle => "invalid_trust_bundle",
        SuiteTimeout => "suite_timeout",
        Timeout => "timeout",
        ConnectFailed => "connect_failed",
        TlsHandshakeFailed => "tls_handshake_failed",
        TlsParametersMissing => "tls_parameters_missing",
        HttpFailed => "http_failed",
        BodyReadFailed => "body_read_failed",
        BodyLimit => "body_limit",
        TrailersUnsupported => "trailers_unsupported",
        Status => "status",
        Location => "location",
        ContentType => "content_type",
        CacheControl => "cache_control",
        Headers => "headers",
        ExpectedHeader => "expected_header",
        Body => "body",
        AuthenticationChallenge => "authentication_challenge",
        UnexpectedUpstreamEvidence => "unexpected_upstream_evidence",
        UpstreamEvidenceMissing => "upstream_evidence_missing",
        UpstreamBackend => "upstream_backend",
        UpstreamUri => "upstream_uri",
        TlsVersion => "tls_version",
        TlsAlpn => "tls_alpn",
        TlsCipher => "tls_cipher",
        TlsKeyExchange => "tls_key_exchange",
    }
}

report_labels! {
    Side {
        Nginx => "nginx",
        Gateaegis => "gateaegis",
        Comparison => "comparison",
    }
}

#[derive(Serialize)]
struct Finding {
    side: Side,
    code: Issue,
    #[serde(skip_serializing_if = "Option::is_none")]
    expectation_index: Option<usize>,
}

#[derive(Serialize)]
struct AllowanceResult {
    reason: Allowance,
    applied: bool,
}

#[derive(Serialize)]
struct CaseResult {
    case_index: usize,
    findings: Vec<Finding>,
    allowances: Vec<AllowanceResult>,
}

impl CaseResult {
    fn record(&mut self, side: Side, code: Issue) {
        self.findings.push(Finding {
            side,
            code,
            expectation_index: None,
        });
    }
}

#[derive(Serialize)]
struct Report {
    version: u8,
    cutover_ready: bool,
    planned_cases: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Issue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    invalid_case_index: Option<usize>,
    cases: Vec<CaseResult>,
}

pub(crate) async fn run(options: Options) -> ExitCode {
    let mut report = Report {
        version: 1,
        cutover_ready: false,
        planned_cases: 0,
        error: None,
        invalid_case_index: None,
        cases: Vec::new(),
    };
    let exit = if let Err(error) = compare(&options, &mut report).await {
        report.error = Some(error);
        if matches!(error, Issue::SuiteTimeout) {
            2
        } else {
            1
        }
    } else {
        report.cutover_ready = report.planned_cases == report.cases.len()
            && report.cases.iter().all(|case| case.findings.is_empty());
        if report.cutover_ready { 0 } else { 2 }
    };
    let mut stdout = io::stdout().lock();
    let written = if options.json {
        serde_json::to_writer_pretty(&mut stdout, &report).is_ok() && writeln!(stdout).is_ok()
    } else {
        render_human(&report, &mut stdout).is_ok()
    };
    if !written || stdout.flush().is_err() {
        eprintln!("Comparison report could not be written");
        return ExitCode::FAILURE;
    }
    ExitCode::from(exit)
}

async fn compare(options: &Options, report: &mut Report) -> Result<(), Issue> {
    let nginx = local_socket(&options.nginx)?;
    let gateaegis = local_socket(&options.gateaegis)?;
    if nginx == gateaegis {
        return Err(Issue::InvalidListeners);
    }
    let timeout_ms = options
        .timeout_ms
        .parse::<u64>()
        .ok()
        .filter(|ms| (50..=5000).contains(ms))
        .ok_or(Issue::InvalidTimeout)?;
    let per_listener = Duration::from_millis(timeout_ms);
    let manifest =
        read_file(&options.cases, MAX_MANIFEST_BYTES).map_err(|_| Issue::ManifestRead)?;
    let manifest = Manifest::parse(&manifest)?;
    report.planned_cases = manifest.cases.len();
    let cases = manifest
        .cases
        .into_iter()
        .enumerate()
        .map(|(index, case)| {
            case.validate(options.ca_bundle.is_some(), options.allow_tls12)
                .map_err(|()| {
                    report.invalid_case_index = Some(index + 1);
                    Issue::InvalidCase
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let transport = Transport::new(options)?;
    let deadline = Instant::now() + SUITE_TIMEOUT;
    for (index, case) in cases.iter().enumerate() {
        let result = timeout_at(deadline, async {
            let (left, right) = tokio::join!(
                observe(&transport, nginx, case, per_listener),
                observe(&transport, gateaegis, case, per_listener)
            );
            case.evaluate(index + 1, left, right)
        })
        .await
        .map_err(|_| Issue::SuiteTimeout)?;
        report.cases.push(result);
    }
    Ok(())
}

async fn observe(
    transport: &Transport,
    socket: SocketAddr,
    case: &Case,
    deadline: Duration,
) -> Result<Observation, Issue> {
    timeout(deadline, transport.observe(socket, case))
        .await
        .map_err(|_| Issue::Timeout)?
}

fn local_socket(value: &str) -> Result<SocketAddr, Issue> {
    let (ip, port) = if let Some(port) = value.strip_prefix("127.0.0.1:") {
        (IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    } else if let Some(port) = value.strip_prefix("[::1]:") {
        (IpAddr::V6(Ipv6Addr::LOCALHOST), port)
    } else {
        return Err(Issue::InvalidListeners);
    };
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|number| *number != 0 && port.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or(Issue::InvalidListeners)?;
    Ok(SocketAddr::new(ip, port))
}

fn read_file(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() || metadata.len() > limit as u64 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

fn render_human(report: &Report, out: &mut impl Write) -> io::Result<()> {
    for case in &report.cases {
        let state = if case.findings.is_empty() {
            "passed"
        } else {
            "blocked"
        };
        writeln!(out, "Case {} {state}", case.case_index)?;
        for finding in &case.findings {
            let expectation = finding.expectation_index.map_or_else(String::new, |index| {
                format!(" (header expectation {index})")
            });
            writeln!(
                out,
                "  {} {}{expectation}",
                finding.side.label(),
                finding.code.label()
            )?;
        }
        for allowance in &case.allowances {
            let state = if allowance.applied {
                "applied"
            } else {
                "unused"
            };
            writeln!(
                out,
                "  Allowance {state} for {}",
                allowance.reason.description()
            )?;
        }
    }
    if let Some(error) = report.error {
        let case = report
            .invalid_case_index
            .map_or_else(String::new, |index| format!(" (case {index})"));
        writeln!(out, "Comparison stopped with {}{case}", error.label())?;
    }
    let decision = if report.cutover_ready {
        "ready for compared cases"
    } else {
        "blocked"
    };
    writeln!(
        out,
        "Cutover {decision} ({} of {} cases completed)",
        report.cases.len(),
        report.planned_cases
    )
}
