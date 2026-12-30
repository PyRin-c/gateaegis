//! Rolling deployment over an operator-owned shared filesystem.
//! No network-facing management listener. Only the local agent can choose
//! its configuration path or contact its preconfigured administrative IPC.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Subcommand;
use gateaegis_core::admin::{ActiveConfigPrecondition, config_digest as digest};
use gateaegis_core::signed_policy::{PolicyIdentity, PolicyPrecondition};
use gateaegis_core::{admin::AdminClient, config::Config};
use http::uri::Authority;
use http_body_util::{BodyExt as _, Collected, Empty};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, join};
use tokio::time::{Instant, sleep, timeout};

const TICK: Duration = Duration::from_millis(250);
const REOBSERVE: Duration = Duration::from_secs(2);
// Allow for a probe deadline and ordinary IPC/scheduling latency in addition
// to the watcher's observation window. All hosts must have synchronized clocks.
const OBSERVATION_GRACE: Duration = Duration::from_secs(3);
const CLOCK_TOLERANCE_MS: u64 = 1_000;
const PROBE_MAX_BYTES: u64 = 16 * 1024;
const POLICY_PINNED_DIGEST: &str = "policy:";
const INTEGRITY_PINNED_DIGEST: &str = "integrity:";

#[cfg(test)]
#[path = "fleet_audit_tests.rs"]
mod audit_tests;

#[derive(Debug, Subcommand)]
pub(super) enum Action {
    /// Deploy a new monotonically increasing revision, canaries first.
    Deploy {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        plan: PathBuf,
        /// Temporarily accept legacy receipts that cannot attest the running configuration.
        #[arg(long)]
        allow_legacy_receipts: bool,
    },
    /// Revert the most recent revision on all its nodes.
    Rollback {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        revision: u64,
        /// Temporarily accept legacy receipts that cannot attest the running configuration.
        #[arg(long)]
        allow_legacy_receipts: bool,
    },
    /// Show per-node desired versions, receipt freshness and current acceptance.
    Status {
        #[arg(long)]
        store: PathBuf,
    },
    /// Synchronize the local node. Run alongside the standalone server.
    Watch {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        node: String,
        #[arg(long)]
        config: PathBuf,
        /// Optional local HTTP readiness probe on /healthz.
        #[arg(long)]
        probe: Option<SocketAddr>,
        /// HTTP Host for --probe (defaults to localhost).
        #[arg(long, requires = "probe", value_parser = parse_probe_host)]
        probe_host: Option<Authority>,
        /// Exact UTF-8 body expected from --probe.
        #[arg(long, requires = "probe")]
        probe_body: Option<String>,
        /// Require this many consecutive healthy seconds before acknowledging.
        #[arg(long, default_value_t = 2)]
        healthy_seconds: u32,
        /// Reconcile once and exit.
        #[arg(long)]
        once: bool,
        /// Temporarily allow the old protocol when the server lacks the Admin configuration endpoint.
        #[arg(long)]
        allow_legacy_server: bool,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    revision: u64,
    canaries: usize,
    batch: usize,
    timeout_seconds: u32,
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Node {
    id: String,
    candidate: PathBuf,
    expected_policy: Option<PolicyIdentity>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Release {
    revision: u64,
    nodes: Vec<String>,
    timeout_seconds: u32,
    phase: Phase,
    issued: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    expected_policies: BTreeMap<String, PolicyIdentity>,
    #[serde(default)]
    integrity_required: bool,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Deploying,
    Committed,
    Reverting,
    Reverted,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct Target {
    revision: u64,
    rollback: bool,
    sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_policy: Option<PolicyIdentity>,
}

impl Target {
    fn new(
        revision: u64,
        rollback: bool,
        data: &[u8],
        expected_policy: Option<PolicyIdentity>,
    ) -> Self {
        let sha256 = digest(data);
        // Old watchers compare this field to the plain file digest. An explicit
        // signed-policy target must fail that check on a watcher that ignores its pin.
        let sha256 = if expected_policy.is_some() {
            format!("{POLICY_PINNED_DIGEST}{sha256}")
        } else {
            sha256
        };
        Self {
            revision,
            rollback,
            sha256,
            expected_policy,
        }
    }

    fn config_digest(&self) -> io::Result<&str> {
        let encoded = self
            .sha256
            .strip_prefix(INTEGRITY_PINNED_DIGEST)
            .unwrap_or(&self.sha256);
        match (
            &self.expected_policy,
            encoded.strip_prefix(POLICY_PINNED_DIGEST),
        ) {
            (Some(policy), Some(digest)) if policy.is_valid() => Ok(digest),
            (None, None) => Ok(encoded),
            _ => Err(invalid("invalid fleet policy precondition")),
        }
    }

    fn with_integrity_required(mut self, required: bool) -> Self {
        if required {
            self.sha256.insert_str(0, INTEGRITY_PINNED_DIGEST);
        }
        self
    }

    fn requires_integrity(&self) -> bool {
        self.sha256.starts_with(INTEGRITY_PINNED_DIGEST)
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct Receipt {
    target: Target,
    generation: Option<u64>,
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verified_policy: Option<PolicyIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    observed_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(default)]
    integrity: Integrity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    observed_instance: Option<String>,
    // Written atomically with the result, only after reconciliation finishes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    observed_at_ms: Option<u64>,
    #[serde(default)]
    healthy_seconds: u32,
}

fn now_ms() -> io::Result<u64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    u64::try_from(elapsed.as_millis()).map_err(io::Error::other)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Freshness {
    Missing,
    Unknown,
    ClockSkew,
    Stale,
    Fresh,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Integrity {
    Match,
    Mismatch,
    #[default]
    Unavailable,
}

#[derive(Clone, Copy, Debug)]
enum IntegrityStop {
    Mismatch,
    Unavailable,
    Changed,
    Disk,
}

impl IntegrityStop {
    fn reason(self) -> &'static str {
        match self {
            Self::Mismatch => "active_config_mismatch",
            Self::Unavailable => "active_config_unavailable",
            Self::Changed => "active_config_changed",
            Self::Disk => "configuration_disk_drift",
        }
    }
}

impl std::fmt::Display for IntegrityStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Mismatch => "running configuration differs from the expected TOML",
            Self::Unavailable => "running configuration integrity cannot be verified",
            Self::Changed => "running configuration generation or instance changed",
            Self::Disk => "managed configuration on disk changed",
        })
    }
}

impl std::error::Error for IntegrityStop {}

impl From<IntegrityStop> for io::Error {
    fn from(stop: IntegrityStop) -> Self {
        Self::other(stop)
    }
}

fn is_integrity_stop(error: &io::Error) -> bool {
    integrity_stop(error).is_some()
}

fn integrity_stop(error: &io::Error) -> Option<IntegrityStop> {
    error.get_ref()?.downcast_ref::<IntegrityStop>().copied()
}

impl Receipt {
    fn expires_at_ms(&self) -> Option<u64> {
        let ttl = REOBSERVE + OBSERVATION_GRACE + Duration::from_secs(self.healthy_seconds.into());
        self.observed_at_ms?.checked_add(ttl.as_secs() * 1_000)
    }

    fn freshness(&self, now: u64) -> Freshness {
        match (self.observed_at_ms, self.expires_at_ms()) {
            (None, _) => Freshness::Unknown,
            (Some(at), _) if at > now.saturating_add(CLOCK_TOLERANCE_MS) => Freshness::ClockSkew,
            (_, Some(expiry)) if now < expiry => Freshness::Fresh,
            _ => Freshness::Stale,
        }
    }

    fn require_observation(&self, id: &str, allow_legacy: bool) -> io::Result<()> {
        if let Some(stop) = self.hold(allow_legacy) {
            return Err(stop.into());
        }
        let freshness = self.freshness(now_ms()?);
        let untimed_legacy = freshness == Freshness::Unknown
            && allow_legacy
            && !self.target.requires_integrity()
            && self.integrity == Integrity::Unavailable;
        if freshness != Freshness::Fresh && !untimed_legacy {
            eprintln!("node {id} has no fresh observation ({freshness:?})");
            return Err(IntegrityStop::Unavailable.into());
        }
        Ok(())
    }

    fn hold(&self, allow_legacy: bool) -> Option<IntegrityStop> {
        match (self.integrity, self.reason.as_deref()) {
            (Integrity::Mismatch, _) => Some(IntegrityStop::Mismatch),
            (_, Some("active_config_changed")) => Some(IntegrityStop::Changed),
            (_, Some("active_config_unavailable")) => Some(IntegrityStop::Unavailable),
            (_, Some("configuration_disk_drift")) => Some(IntegrityStop::Disk),
            (Integrity::Match, _)
                if self.ok
                    && (self.observed_instance.is_none()
                        || self.generation.is_none()
                        || self.generation != self.observed_generation) =>
            {
                Some(IntegrityStop::Unavailable)
            }
            (Integrity::Unavailable, _)
                if self.target.requires_integrity() || (self.ok && !allow_legacy) =>
            {
                Some(IntegrityStop::Unavailable)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Journal {
    target: Target,
    previous_sha256: String,
    generation: u64,
    // Persisted before the file switch, then after verification or compensation.
    result: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy: Option<PolicyPrecondition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refusal: Option<Refusal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<PendingSwitch>,
}

#[derive(Clone, Serialize, Deserialize)]
struct PendingSwitch {
    from: String,
    to: String,
}

impl Journal {
    fn settled_digest(&self) -> io::Result<&str> {
        if self.target.rollback || self.result == Some(false) {
            Ok(&self.previous_sha256)
        } else {
            self.target.config_digest()
        }
    }

    fn bind(&mut self, observed: &Live) {
        self.generation = observed.generation;
        self.policy.clone_from(&observed.policy);
        self.instance = observed.instance().map(str::to_owned);
    }
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::other(msg)
}

fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn read(path: &Path) -> io::Result<Vec<u8>> {
    let cap = gateaegis_core::config::ConfigFileLimits::default().max_bytes as u64;
    let mut buf = vec![];
    File::open(path)?.take(cap + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        return Err(invalid("fleet input exceeds limit"));
    }
    Ok(buf)
}

fn load<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<T> {
    serde_json::from_slice(&read(path)?).map_err(|_| invalid("invalid fleet record"))
}

fn optional<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match load(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        result => result.map(Some),
    }
}

fn save(path: &Path, data: &impl Serialize) -> io::Result<()> {
    atomic(path, &serde_json::to_vec(data)?)
}

fn atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    // Each file has a single writer. Temp files live in the same trusted directory.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let tmp = parent.join(format!(
        ".fleet-{}-{}-{}.tmp",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
        digest(data)
    ));
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    let result = (|| {
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        replace(&tmp, path)?;
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

// Never unlink the destination. A short-lived Windows sharing violation can
// resolve once a reader closes its handle.
fn replace(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(windows)]
    for delay in [10, 20, 40, 80] {
        match fs::rename(from, to) {
            Err(e) if matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
                std::thread::sleep(Duration::from_millis(delay));
            }
            result => return result,
        }
    }
    fs::rename(from, to)
}

fn parse(bytes: &[u8]) -> io::Result<Config> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|src| Config::from_toml_str(src).ok())
        .ok_or_else(|| invalid("expected a valid standalone configuration with no includes"))
}

fn current(store: &Path) -> PathBuf {
    store.join("release.json")
}
fn payload(store: &Path, revision: u64, id: &str) -> PathBuf {
    store
        .join(format!("v{revision}"))
        .join(format!("node-{id}.toml"))
}
fn desired(store: &Path, id: &str) -> PathBuf {
    store.join(format!("want-{id}.json"))
}
fn ack(store: &Path, id: &str) -> PathBuf {
    store.join(format!("ack-{id}.json"))
}

fn lock(path: PathBuf) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)?;
    fs2::FileExt::try_lock_exclusive(&file)?;
    Ok(file)
}

fn sidecar(cfg: &Path, suffix: &str) -> PathBuf {
    let mut path = cfg.as_os_str().to_owned();
    path.push(suffix);
    path.into()
}

async fn wait_for_nodes(
    store: &Path,
    targets: &[(String, Target)],
    confirmed: &[(String, Target)],
    seconds: u32,
    monitored: &[String],
    allow_legacy: bool,
) -> io::Result<()> {
    let until = Instant::now() + Duration::from_secs(seconds.into());
    let mut acknowledged = HashSet::new();
    loop {
        check_integrity_holds(store, monitored, allow_legacy)?;
        check_receipts(store, confirmed, targets, &mut acknowledged, allow_legacy)?;
        if acknowledged.len() == targets.len() {
            return Ok(());
        }
        if Instant::now() >= until {
            return Err(invalid("node acknowledgement timeout"));
        }
        sleep(TICK).await;
    }
}

fn check_confirmed(
    store: &Path,
    confirmed: &[(String, Target)],
    allow_legacy: bool,
) -> io::Result<()> {
    check_receipts(store, confirmed, &[], &mut HashSet::new(), allow_legacy)
}

// A readiness rejection requests rollback, but loss of confirmation must
// suspend it. Inspect both earlier waves and this wave before deciding.
fn check_receipts(
    store: &Path,
    confirmed: &[(String, Target)],
    wave: &[(String, Target)],
    acknowledged: &mut HashSet<usize>,
    allow_legacy: bool,
) -> io::Result<()> {
    let mut rejection = None;
    for (index, (id, target)) in confirmed.iter().chain(wave).enumerate() {
        let in_wave = index >= confirmed.len();
        let Some(receipt) = optional::<Receipt>(&ack(store, id))?.filter(|r| r.target == *target)
        else {
            // Only a newly issued target can still be awaiting its first reply.
            if in_wave && !acknowledged.contains(&index) {
                continue;
            }
            eprintln!("node {id} lost its matching receipt");
            return Err(IntegrityStop::Unavailable.into());
        };
        receipt.require_observation(id, allow_legacy)?;
        if !receipt.ok {
            let reason = if receipt.reason.as_deref() == Some("readiness_failed") {
                "failed readiness"
            } else {
                "rejected deployment"
            };
            rejection.get_or_insert_with(|| io::Error::other(format!("node {id} {reason}")));
        } else if in_wave {
            acknowledged.insert(index);
        }
    }
    rejection.map_or(Ok(()), Err)
}

fn check_integrity_holds(store: &Path, nodes: &[String], allow_legacy: bool) -> io::Result<()> {
    for id in nodes {
        if !valid_id(id) {
            return Err(invalid("invalid node ID"));
        }
        if let Some(receipt) = optional::<Receipt>(&ack(store, id))?
            && let Some(stop) = receipt.hold(allow_legacy)
        {
            return Err(stop.into());
        }
    }
    Ok(())
}

async fn rollback(
    store: &Path,
    release: &Release,
    monitored: &[String],
    allow_legacy: bool,
) -> io::Result<()> {
    if release.issued > release.nodes.len() || release.nodes.iter().any(|id| !valid_id(id)) {
        return Err(invalid("invalid release manifest"));
    }
    let issued = &release.nodes[..release.issued];
    check_integrity_holds(store, monitored, allow_legacy)?;
    let mut state = release.clone();
    state.phase = Phase::Reverting;
    save(&current(store), &state)?;
    let mut targets = Vec::new();
    let mut failed = false;
    for id in issued {
        check_integrity_holds(store, monitored, allow_legacy)?;
        let path = desired(store, id);
        let result = (|| -> io::Result<Target> {
            let data = read(&payload(store, release.revision, id))?;
            let t = Target::new(
                release.revision,
                true,
                &data,
                release.expected_policies.get(id).cloned(),
            )
            .with_integrity_required(release.integrity_required);
            if optional::<Target>(&path)?.is_some_and(|old| {
                old.revision > t.revision
                    || (old.revision == t.revision
                        && (old.sha256 != t.sha256 || old.expected_policy != t.expected_policy))
            }) {
                return Err(invalid("conflicting rollback target"));
            }
            save(&path, &t)?;
            Ok(t)
        })();
        match result {
            Ok(t) => targets.push((id.clone(), t)),
            Err(_) => failed = true,
        }
    }
    wait_for_nodes(
        store,
        &targets,
        &[],
        release.timeout_seconds,
        monitored,
        allow_legacy,
    )
    .await?;
    if failed {
        return Err(invalid("rollback incomplete, inspect node state"));
    }
    state.phase = Phase::Reverted;
    save(&current(store), &state)?;
    println!(
        "revision {} reverted on {} nodes",
        release.revision,
        targets.len()
    );
    Ok(())
}

fn read_plan(path: &Path) -> io::Result<Plan> {
    let plan: Plan = toml::from_str(
        std::str::from_utf8(&read(path)?).map_err(|_| invalid("invalid plan encoding"))?,
    )
    .map_err(|_| invalid("invalid fleet plan"))?;
    let mut ids = HashSet::new();
    if plan.revision == 0
        || plan.batch == 0
        || plan.canaries == 0
        || plan.canaries > plan.nodes.len()
        || plan.nodes.len() > 4096
        || plan.timeout_seconds == 0
        || plan.nodes.iter().any(|n| {
            !valid_id(&n.id)
                || !ids.insert(&n.id)
                || n.expected_policy
                    .as_ref()
                    .is_some_and(|policy| !policy.is_valid())
        })
    {
        return Err(invalid(
            "invalid revision, wave sizes, timeout or duplicate/invalid node ID",
        ));
    }
    Ok(plan)
}

fn stage_release_inputs(
    store: &Path,
    path: &Path,
    plan: &Plan,
    integrity_required: bool,
) -> io::Result<Vec<(String, Target)>> {
    let plan_path = path.canonicalize()?;
    let parent = plan_path
        .parent()
        .ok_or_else(|| invalid("invalid plan path"))?;
    let mut targets = vec![];
    for n in &plan.nodes {
        let source = parent.join(&n.candidate);
        if n.candidate.is_absolute()
            || !source.symlink_metadata()?.is_file()
            || !source.canonicalize()?.starts_with(parent)
        {
            return Err(invalid(
                "expected a regular candidate file below the plan directory",
            ));
        }
        let data = read(&source)?;
        let cfg = parse(&data)?;
        if cfg.admin.is_none() {
            return Err(invalid("missing admin endpoint"));
        }
        let t = Target::new(plan.revision, false, &data, n.expected_policy.clone())
            .with_integrity_required(integrity_required);
        targets.push((n.id.clone(), t));
    }
    fs::create_dir(store.join(format!("v{}", plan.revision)))?;
    for (n, (_, t)) in plan.nodes.iter().zip(&targets) {
        let data = read(&parent.join(&n.candidate))?;
        if digest(&data) != t.config_digest()? {
            return Err(invalid("candidate changed during validation"));
        }
        atomic(&payload(store, plan.revision, &n.id), &data)?;
    }
    Ok(targets)
}

fn previous_nodes(store: &Path, plan: &Plan, allow_legacy: bool) -> io::Result<Vec<String>> {
    let Some(prev) = optional::<Release>(&current(store))? else {
        return Ok(Vec::new());
    };
    check_integrity_holds(store, &prev.nodes, allow_legacy)?;
    if plan.revision <= prev.revision {
        return Err(invalid("revision must increase"));
    }
    if matches!(prev.phase, Phase::Deploying | Phase::Reverting) {
        return Err(invalid(
            "complete rollback of the unfinished revision first",
        ));
    }
    // Do not start a new deployment on the strength of a dead watcher's
    // last success. Retired nodes need not keep sending heartbeats.
    let planned: HashSet<_> = plan.nodes.iter().map(|n| &n.id).collect();
    let issued = prev
        .nodes
        .get(..prev.issued)
        .ok_or_else(|| invalid("invalid release manifest"))?;
    let mut previous = Vec::new();
    for id in issued.iter().filter(|id| planned.contains(id)) {
        let target = optional::<Target>(&desired(store, id))?
            .filter(|t| {
                t.revision == prev.revision && t.rollback == (prev.phase == Phase::Reverted)
            })
            .ok_or(IntegrityStop::Unavailable)?;
        previous.push((id.clone(), target));
    }
    check_confirmed(store, &previous, allow_legacy)?;
    Ok(prev.nodes)
}

async fn deploy(store: &Path, path: &Path, allow_legacy: bool) -> io::Result<()> {
    let _lock = lock(store.join("controller.lock"))?;
    let plan = read_plan(path)?;
    let mut monitored = previous_nodes(store, &plan, allow_legacy)?;
    monitored.extend(plan.nodes.iter().map(|node| node.id.clone()));
    monitored.sort_unstable();
    monitored.dedup();
    check_integrity_holds(store, &monitored, allow_legacy)?;
    let targets = stage_release_inputs(store, path, &plan, !allow_legacy)?;
    let mut release = Release {
        revision: plan.revision,
        nodes: targets.iter().map(|(id, _)| id.clone()).collect(),
        timeout_seconds: plan.timeout_seconds,
        phase: Phase::Deploying,
        issued: 0,
        expected_policies: targets
            .iter()
            .filter_map(|(id, target)| {
                target
                    .expected_policy
                    .as_ref()
                    .map(|policy| (id.clone(), policy.clone()))
            })
            .collect(),
        integrity_required: !allow_legacy,
    };
    save(&current(store), &release)?;
    let (canaries, rest) = targets.split_at(plan.canaries);
    for wave in std::iter::once(canaries).chain(rest.chunks(plan.batch)) {
        let confirmed = &targets[..release.issued];
        let result = async {
            check_integrity_holds(store, &monitored, allow_legacy)?;
            check_confirmed(store, confirmed, allow_legacy)?;
            release.issued += wave.len();
            save(&current(store), &release)?;
            for (id, t) in wave {
                check_integrity_holds(store, &monitored, allow_legacy)?;
                check_confirmed(store, confirmed, allow_legacy)?;
                save(&desired(store, id), t)?;
            }
            wait_for_nodes(
                store,
                wave,
                confirmed,
                plan.timeout_seconds,
                &monitored,
                allow_legacy,
            )
            .await?;
            // Include the last wave in the final check, and handle a late
            // readiness failure through the same compensation path.
            if release.issued == targets.len() {
                check_integrity_holds(store, &monitored, allow_legacy)?;
                check_confirmed(store, &targets, allow_legacy)?;
            }
            Ok::<_, io::Error>(())
        }
        .await;
        if let Err(e) = result {
            if is_integrity_stop(&e) {
                return Err(e);
            }
            check_integrity_holds(store, &monitored, allow_legacy)?;
            eprintln!("stage failed ({e}), requesting rollback");
            rollback(store, &release, &monitored, allow_legacy).await?;
            return Err(e);
        }
        if release.issued == targets.len() {
            release.phase = Phase::Committed;
            save(&current(store), &release)?;
        }
        println!(
            "revision {} accepted by {} nodes",
            plan.revision,
            wave.len()
        );
    }
    Ok(())
}

struct Agent {
    store: PathBuf,
    node: String,
    cfg: PathBuf,
    journal: PathBuf,
    backup: PathBuf,
    probe: Option<ReadinessProbe>,
    healthy_seconds: u32,
    allow_legacy_server: bool,
}

enum InstallFailure {
    Refused { generation: u64, reason: Refusal },
    Other(io::Error),
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Refusal {
    Guard,
    PolicyIdentity,
    AuditUnavailable,
}

impl Refusal {
    fn code(self) -> &'static str {
        match self {
            Self::Guard => "aegis_policy_rejected",
            Self::PolicyIdentity => "aegis_policy_identity_changed",
            Self::AuditUnavailable => "audit_unavailable",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Guard => f.write_str("server rejected configuration under Aegis Guard"),
            Self::PolicyIdentity => {
                f.write_str("server refused the unexpected Aegis Guard policy identity")
            }
            Self::AuditUnavailable => {
                f.write_str("server audit unavailable before configuration publication")
            }
        }
    }
}

impl std::error::Error for Refusal {}

impl From<io::Error> for InstallFailure {
    fn from(error: io::Error) -> Self {
        Self::Other(error)
    }
}

impl InstallFailure {
    fn into_io(self) -> io::Error {
        match self {
            Self::Refused { reason, .. } => io::Error::other(reason),
            Self::Other(error) => error,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Live {
    generation: u64,
    policy: Option<PolicyPrecondition>,
    source: Option<ActiveSource>,
}

#[derive(Default)]
struct Observation {
    live: Option<Live>,
    integrity: Integrity,
}

#[derive(Clone, Eq, PartialEq)]
struct ActiveSource {
    instance: Option<String>,
    sha256: Option<String>,
}

impl std::fmt::Debug for ActiveSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveSource")
            .field("instance", &self.instance)
            .field("has_digest", &self.sha256.is_some())
            .finish()
    }
}

impl Live {
    fn instance(&self) -> Option<&str> {
        self.source.as_ref()?.instance.as_deref()
    }

    fn active_precondition(&self) -> Option<ActiveConfigPrecondition> {
        Some(ActiveConfigPrecondition {
            instance: self.instance()?.to_owned(),
            sha256: self.source.as_ref()?.sha256.clone()?,
        })
    }

    fn integrity(&self, expected: &str) -> Integrity {
        match self.source.as_ref() {
            Some(ActiveSource {
                instance: Some(_),
                sha256: Some(hash),
            }) => {
                if hash == expected {
                    Integrity::Match
                } else {
                    Integrity::Mismatch
                }
            }
            _ => Integrity::Unavailable,
        }
    }

    fn with_publication(&self, generation: u64, sha256: String) -> Self {
        let mut next = self.clone();
        next.generation = generation;
        if let Some(source) = &mut next.source {
            source.sha256 = Some(sha256);
        }
        next
    }
}

fn continues_policy_stream(journal: &Journal, observed: &Live) -> bool {
    journal
        .policy
        .as_ref()
        .zip(observed.policy.as_ref())
        .is_some_and(|(previous, current)| {
            previous.identity == current.identity
                || (previous.identity.id == current.identity.id
                    && current.identity.revision > previous.identity.revision)
        })
}

fn is_same_policy_startup(journal: &Journal, observed: &Live) -> bool {
    // Rebinding and rollback after a restart require a fresh instance at
    // generation 1 with the exact same signed policy identity.
    observed.generation == 1
        && journal
            .policy
            .as_ref()
            .zip(observed.policy.as_ref())
            .is_some_and(|(previous, current)| {
                previous.identity == current.identity
                    && previous.instance.is_some()
                    && current.instance.is_some()
                    && previous.instance != current.instance
            })
}

fn is_same_config_startup(journal: &Journal, observed: &Live) -> bool {
    if journal.policy.is_some() || observed.policy.is_some() {
        return is_same_policy_startup(journal, observed);
    }
    observed.generation == 1
        && observed.instance().is_some()
        && observed.instance() != journal.instance.as_deref()
}

async fn confirm_policy_refusal(
    client: &AdminClient,
    observed: &Live,
    expected: &PolicyIdentity,
    digest: &str,
) -> io::Error {
    // Ask the same signed server to audit the mismatch without staging the candidate.
    let Some(instance) = observed
        .policy
        .as_ref()
        .and_then(|current| current.instance.clone())
    else {
        return io::Error::other(Refusal::PolicyIdentity);
    };
    let condition = PolicyPrecondition {
        identity: expected.clone(),
        instance: Some(instance),
    };
    match client
        .reload_if_current_with_policy(observed.generation, digest.to_owned(), condition)
        .await
    {
        Err(gateaegis_core::Error::PolicyIdentityChanged { .. }) => {
            io::Error::other(Refusal::PolicyIdentity)
        }
        Err(gateaegis_core::Error::AegisAuditUnavailable { .. }) => {
            io::Error::other(Refusal::AuditUnavailable)
        }
        _ => invalid("could not confirm the signed policy precondition"),
    }
}

async fn active(client: &AdminClient) -> io::Result<Live> {
    let (health, source) = match client.active_config().await {
        Ok(Some(active)) => (
            active.health,
            Some(ActiveSource {
                instance: active.instance,
                sha256: active.sha256,
            }),
        ),
        Ok(None) => (
            client
                .healthz()
                .await
                .map_err(|_| IntegrityStop::Unavailable)?,
            None,
        ),
        Err(_) => return Err(IntegrityStop::Unavailable.into()),
    };
    if health.status != "ok" {
        return Err(invalid("unhealthy server"));
    }
    Ok(Live {
        generation: health.generation,
        policy: health.verified_policy.map(|identity| PolicyPrecondition {
            identity,
            instance: health.policy_instance,
        }),
        source,
    })
}

struct ReadinessProbe {
    addr: SocketAddr,
    host: Authority,
    expected_body: Option<String>,
}

#[derive(Debug)]
struct ReadinessFailure(io::Error);

impl std::fmt::Display for ReadinessFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for ReadinessFailure {}

fn parse_probe_host(input: &str) -> Result<Authority, &'static str> {
    if input.contains('@') {
        return Err("probe Host must be an HTTP host with an optional port");
    }
    input
        .parse()
        .map_err(|_| "probe Host must be an HTTP host with an optional port")
}

impl ReadinessProbe {
    async fn check(&self) -> io::Result<()> {
        timeout(Duration::from_secs(3), async {
            let socket = tokio::net::TcpStream::connect(self.addr).await?;
            let (reader, writer) = socket.into_split();
            let mut reader = reader.take(PROBE_MAX_BYTES + 1);
            let body = {
                let (mut sender, connection) =
                    hyper::client::conn::http1::handshake(TokioIo::new(join(&mut reader, writer)))
                        .await
                        .map_err(|_| invalid("invalid readiness probe response"))?;
                let receive = async {
                    let request = http::Request::get("/healthz")
                        .header(http::header::HOST, self.host.as_str())
                        .header(http::header::CONNECTION, "close")
                        .body(Empty::<Bytes>::new())
                        .map_err(|_| invalid("invalid readiness probe request"))?;
                    let response = sender
                        .send_request(request)
                        .await
                        .map_err(|_| invalid("invalid readiness probe response"))?;
                    if response.status() != http::StatusCode::OK {
                        return Err(invalid("readiness probe did not return 200"));
                    }
                    response
                        .into_body()
                        .collect()
                        .await
                        .map(Collected::to_bytes)
                        .map_err(|_| invalid("incomplete readiness probe response"))
                };
                let drive = async {
                    connection
                        .await
                        .map_err(|_| invalid("invalid readiness probe response"))
                };
                tokio::try_join!(receive, drive)?.0
            };
            if reader.limit() == 0 {
                return Err(invalid("readiness probe response exceeded 16 KiB"));
            }
            validate_probe_body(&body, self.expected_body.as_deref())
        })
        .await
        .map_err(|_| invalid("readiness probe timeout"))?
    }
}

fn validate_probe_body(body: &[u8], expected: Option<&str>) -> io::Result<()> {
    // The default handler can answer any unmatched path with HTTP 200.
    // Match its diagnostic shape even if a caller configured that body as expected.
    if let Ok(body) = serde_json::from_slice::<serde_json::Value>(body)
        && body.get("server").and_then(serde_json::Value::as_str) == Some("GateAegis")
        && ["host", "path", "tls_version", "kx_group", "pqc_kx"]
            .iter()
            .all(|key| body.get(key).is_some())
    {
        return Err(invalid("readiness probe reached the diagnostic handler"));
    }
    if expected.is_some_and(|value| value.as_bytes() != body) {
        return Err(invalid("readiness probe returned an unexpected body"));
    }
    Ok(())
}

impl Agent {
    fn client(bytes: &[u8]) -> io::Result<AdminClient> {
        let cfg = parse(bytes)?;
        let addr = cfg.admin.ok_or_else(|| invalid("missing admin endpoint"))?;
        AdminClient::new(addr).map_err(|_| invalid("invalid admin endpoint"))
    }

    async fn require_config(
        &self,
        client: &AdminClient,
        observed: &Live,
        expected: &str,
    ) -> io::Result<()> {
        let stop = match observed.integrity(expected) {
            Integrity::Match => return Ok(()),
            Integrity::Mismatch => IntegrityStop::Mismatch,
            Integrity::Unavailable if observed.source.is_none() && self.allow_legacy_server => {
                return Ok(());
            }
            Integrity::Unavailable => IntegrityStop::Unavailable,
        };
        self.audit_config_check(client, observed, expected).await;
        Err(stop.into())
    }

    async fn audit_config_check(&self, client: &AdminClient, observed: &Live, expected: &str) {
        if observed.source.is_some()
            && client
                .audit_config_check(expected, observed.generation, observed.instance())
                .await
                .is_err()
        {
            eprintln!(
                "node {} could not record the configuration integrity check in Admin audit",
                self.node
            );
        }
    }

    async fn expect_live(&self, client: &AdminClient, expected: &Live) -> io::Result<()> {
        let observed = active(client).await?;
        if let Some(condition) = expected.active_precondition() {
            self.require_config(client, &observed, &condition.sha256)
                .await?;
        }
        if observed != *expected {
            return Err(IntegrityStop::Changed.into());
        }
        Ok(())
    }

    async fn verify(&self, client: &AdminClient, expected: &Live) -> io::Result<()> {
        let until = Instant::now() + Duration::from_secs(self.healthy_seconds.into());
        loop {
            self.expect_live(client, expected).await?;
            if let Some(probe) = &self.probe {
                probe
                    .check()
                    .await
                    .map_err(|e| io::Error::other(ReadinessFailure(e)))?;
            }
            if Instant::now() >= until {
                return Ok(());
            }
            sleep(TICK).await;
        }
    }

    async fn install(
        &self,
        client: &AdminClient,
        expected: &Live,
        previous: &str,
        data: &[u8],
        expected_policy: Option<&PolicyIdentity>,
    ) -> Result<u64, InstallFailure> {
        let candidate = parse(data)?;
        let existing = read(&self.cfg)?;
        if digest(&existing) != previous {
            return Err(io::Error::from(IntegrityStop::Disk).into());
        }
        if parse(&existing)?.admin != candidate.admin {
            return Err(invalid("admin endpoint change").into());
        }
        candidate
            .preflight_check()
            .map_err(|_| invalid("candidate preflight failed"))?;
        self.expect_live(client, expected).await?;
        if digest(&read(&self.cfg)?) != previous {
            return Err(io::Error::from(IntegrityStop::Disk).into());
        }
        atomic(&self.cfg, data)?;
        let precondition = expected_policy.map_or_else(
            || expected.policy.clone(),
            |identity| {
                Some(PolicyPrecondition {
                    identity: identity.clone(),
                    instance: expected
                        .policy
                        .as_ref()
                        .and_then(|policy| policy.instance.clone()),
                })
            },
        );
        let hash = digest(data);
        let published = match (expected.active_precondition(), precondition) {
            (Some(current), policy) => {
                client
                    .reload_if_active_config(expected.generation, hash.clone(), current, policy)
                    .await
            }
            (None, Some(policy)) => {
                client
                    .reload_if_current_with_policy(expected.generation, hash.clone(), policy)
                    .await
            }
            (None, None) => {
                client
                    .reload_if_current(expected.generation, hash.clone())
                    .await
            }
        }
        .map_err(|error| match error {
            gateaegis_core::Error::AdminPolicyRejected { active_generation } => {
                InstallFailure::Refused {
                    generation: active_generation,
                    reason: Refusal::Guard,
                }
            }
            gateaegis_core::Error::PolicyIdentityChanged { active_generation } => {
                InstallFailure::Refused {
                    generation: active_generation,
                    reason: Refusal::PolicyIdentity,
                }
            }
            gateaegis_core::Error::AegisAuditUnavailable {
                active_generation: Some(generation),
            } => InstallFailure::Refused {
                generation,
                reason: Refusal::AuditUnavailable,
            },
            gateaegis_core::Error::ActiveConfigChanged { .. } => {
                InstallFailure::Other(IntegrityStop::Changed.into())
            }
            _ => invalid("server rejected conditional reload").into(),
        })?;
        let published_status = expected.with_publication(published.generation, hash);
        self.verify(client, &published_status).await?;
        Ok(published.generation)
    }

    async fn restore(&self, client: &AdminClient, j: &Journal) -> io::Result<Live> {
        let bytes = read(&self.backup)?;
        if digest(&bytes) != j.previous_sha256 {
            return Err(invalid("backup digest mismatch"));
        }
        let current = read(&self.cfg)?;
        let disk = digest(&current);
        let observed = active(client).await?;
        let managed = self
            .verify_restore_source(client, j, &observed, &disk)
            .await?;
        if disk != j.target.config_digest()? && disk != j.previous_sha256 {
            return Err(IntegrityStop::Disk.into());
        }
        let generation = observed.generation;
        let settled_restart = j.result.is_some() && is_same_config_startup(j, &observed);
        if !settled_restart && observed.policy != j.policy {
            return Err(invalid(
                "refusing to roll back under a different signed policy or instance",
            ));
        }
        if !settled_restart
            && generation != j.generation
            && (j.result.is_some() || generation != j.generation.saturating_add(1))
        {
            return Err(invalid("refusing to roll back an unexpected generation"));
        }
        if observed.source.is_some()
            && !settled_restart
            && j.instance.as_deref() != observed.instance()
        {
            return Err(IntegrityStop::Changed.into());
        }
        if j.result == Some(false) || (j.result.is_none() && managed && disk == j.previous_sha256) {
            if disk != j.previous_sha256 {
                return Err(IntegrityStop::Disk.into());
            }
            self.verify(client, &observed).await?;
            return Ok(observed);
        }
        if j.result == Some(true) && disk != j.target.config_digest()? {
            return Err(IntegrityStop::Disk.into());
        }
        let pending = Journal {
            generation,
            result: None,
            policy: observed.policy.clone(),
            instance: observed.instance().map(str::to_owned),
            pending: observed.active_precondition().map(|live| PendingSwitch {
                from: live.sha256,
                to: j.previous_sha256.clone(),
            }),
            ..j.clone()
        };
        save(&self.journal, &pending)?;
        // A rejected publication leaves the original generation live. A lost
        // response can also leave its successor live. Re-publish the backup
        // conditionally so the running and on-disk versions converge.
        match self.install(client, &observed, &disk, &bytes, None).await {
            Ok(generation) => Ok(observed.with_publication(generation, j.previous_sha256.clone())),
            Err(error) => {
                if let InstallFailure::Refused {
                    generation: rejected,
                    ..
                } = &error
                {
                    self.restore_rejected_candidate(
                        client,
                        &observed,
                        *rejected,
                        &j.previous_sha256,
                        &current,
                    )
                    .await?;
                    save(&self.journal, j)?;
                }
                Err(error.into_io())
            }
        }
    }

    /// Return whether the backup is already running. One generation ahead is
    /// recoverable only when both the recorded publication and its disk file match.
    async fn verify_restore_source(
        &self,
        client: &AdminClient,
        j: &Journal,
        observed: &Live,
        disk: &str,
    ) -> io::Result<bool> {
        if observed.source.is_none() && self.allow_legacy_server {
            if j.instance.is_some() {
                return Err(IntegrityStop::Unavailable.into());
            }
            return Ok(false);
        }
        let expected = if j.result.is_some() {
            j.settled_digest()?
        } else {
            let Some(pending) = &j.pending else {
                return Err(IntegrityStop::Unavailable.into());
            };
            if j.instance.as_deref() != observed.instance() || j.instance.is_none() {
                return Err(IntegrityStop::Changed.into());
            }
            if observed.generation == j.generation {
                &pending.from
            } else if Some(observed.generation) == j.generation.checked_add(1) {
                self.require_config(client, observed, &pending.to).await?;
                if disk != pending.to {
                    // The journaled TOML matches the running successor. Only the
                    // file on disk drifted, and replacing it would hide the edit.
                    self.audit_config_check(client, observed, disk).await;
                    return Err(IntegrityStop::Disk.into());
                }
                &pending.to
            } else {
                return Err(IntegrityStop::Changed.into());
            }
        };
        self.require_config(client, observed, expected).await?;
        Ok(expected == j.previous_sha256)
    }

    async fn restore_rejected_candidate(
        &self,
        client: &AdminClient,
        expected: &Live,
        rejected_generation: u64,
        staged_sha256: &str,
        previous_bytes: &[u8],
    ) -> io::Result<()> {
        if rejected_generation != expected.generation {
            return Err(IntegrityStop::Changed.into());
        }
        self.expect_live(client, expected).await?;
        // The authenticated rejection confirms no publication. Restore only the staged file.
        let disk = digest(&read(&self.cfg)?);
        if disk != digest(previous_bytes) {
            if disk != staged_sha256 {
                return Err(IntegrityStop::Disk.into());
            }
            atomic(&self.cfg, previous_bytes)?;
        }
        self.expect_live(client, expected).await
    }

    #[cfg(test)]
    async fn reconcile(&self, t: &Target) -> io::Result<u64> {
        self.reconcile_observed(t, &mut Observation::default())
            .await
    }

    async fn reconcile_observed(
        &self,
        t: &Target,
        observation: &mut Observation,
    ) -> io::Result<u64> {
        let journal: Option<Journal> = optional(&self.journal)?;
        let existing = read(&self.cfg).map_err(|_| IntegrityStop::Unavailable)?;
        let client = Self::client(&existing).map_err(|_| IntegrityStop::Unavailable)?;
        let observed = active(&client).await?;
        observation.live = Some(observed.clone());
        let result = self
            .apply_target(&client, &observed, &existing, t, journal)
            .await;
        // Report the state after settlement; compensation may have advanced the generation.
        let latest = active(&client).await;
        if let Ok(live) = &latest {
            observation.live = Some(live.clone());
            let journal: Option<Journal> = optional(&self.journal)?;
            let baseline;
            let expected = match &journal {
                Some(j) if j.result.is_some() => j.settled_digest()?,
                Some(j) => j
                    .pending
                    .as_ref()
                    .map_or(j.previous_sha256.as_str(), |switch| {
                        if j.generation == live.generation {
                            &switch.from
                        } else {
                            &switch.to
                        }
                    }),
                None => {
                    baseline = digest(&existing);
                    &baseline
                }
            };
            observation.integrity = live.integrity(expected);
            if let Ok(generation) = result {
                self.require_config(&client, live, expected).await?;
                if live.generation != generation
                    || live.instance() != observed.instance()
                    || live.policy != observed.policy
                {
                    return Err(IntegrityStop::Changed.into());
                }
            }
        } else if result.is_ok() {
            return Err(IntegrityStop::Unavailable.into());
        }
        result
    }

    async fn verify_settled_observation(
        &self,
        client: &AdminClient,
        observed: &Live,
        existing: &[u8],
        journal: &Journal,
    ) -> io::Result<()> {
        let hash = journal.settled_digest()?;
        self.require_config(client, observed, hash).await?;
        if digest(existing) != hash {
            return Err(IntegrityStop::Disk.into());
        }
        if observed.policy != journal.policy && !continues_policy_stream(journal, observed) {
            return Err(invalid(
                "signed policy changed outside the acknowledged policy stream",
            ));
        }
        // Observation alone grants no rollback authority.
        self.verify(client, observed).await
    }

    async fn recover_journal(
        &self,
        client: &AdminClient,
        observed: &Live,
        existing: &[u8],
        t: &Target,
        mut j: Journal,
    ) -> io::Result<Option<u64>> {
        if j.instance.is_some() && observed.source.is_none() {
            return Err(IntegrityStop::Unavailable.into());
        }
        if j.target.revision > t.revision
            || (j.target.revision == t.revision
                && (j.target.sha256 != t.sha256
                    || j.target.expected_policy != t.expected_policy
                    || (j.target.rollback && !t.rollback)))
        {
            return Err(invalid("stale or conflicting release"));
        }
        if j.target.revision == t.revision || j.result.is_none() {
            if j.target == *t && j.result == Some(true) {
                self.verify_settled_observation(client, observed, existing, &j)
                    .await?;
                if is_same_config_startup(&j, observed) {
                    j.bind(observed);
                    save(&self.journal, &j)?;
                }
                return Ok(Some(observed.generation));
            }
            if j.target == *t && j.result == Some(false) {
                self.require_config(client, observed, &j.previous_sha256)
                    .await?;
                if digest(existing) != j.previous_sha256 {
                    return Err(IntegrityStop::Disk.into());
                }
                return Err(j.refusal.map_or_else(
                    || invalid("node previously rejected release"),
                    io::Error::other,
                ));
            }
            // Recover an interrupted switch before doing anything else.
            // If the controller has advanced, the next poll starts its revision.
            let restored = self.restore(client, &j).await?;
            j.bind(&restored);
            j.target.rollback = true;
            j.result = Some(true);
            j.pending = None;
            save(&self.journal, &j)?;
            if j.target == *t {
                return Ok(Some(j.generation));
            }
            return Err(invalid("interrupted deployment was rolled back"));
        }
        let expected = j.settled_digest()?;
        self.require_config(client, observed, expected).await?;
        if digest(existing) != expected {
            return Err(IntegrityStop::Disk.into());
        }
        Ok(None)
    }

    async fn apply_target(
        &self,
        client: &AdminClient,
        observed: &Live,
        existing: &[u8],
        t: &Target,
        journal: Option<Journal>,
    ) -> io::Result<u64> {
        let generation = observed.generation;
        let digest_expected = t.config_digest()?;
        if t.requires_integrity() && observed.source.is_none() {
            return Err(IntegrityStop::Unavailable.into());
        }
        if let Some(journal) = journal
            && let Some(recovered) = self
                .recover_journal(client, observed, existing, t, journal)
                .await?
        {
            return Ok(recovered);
        }
        let previous_sha256 = digest(existing);
        self.require_config(client, observed, &previous_sha256)
            .await?;
        let mut j = Journal {
            target: t.clone(),
            previous_sha256,
            generation,
            result: t.rollback.then_some(true),
            policy: observed.policy.clone(),
            refusal: None,
            instance: observed.instance().map(str::to_owned),
            pending: None,
        };
        if t.rollback {
            // This node missed the entire wave. Keep the original config and
            // record the tombstone so a delayed apply cannot resurrect it.
            save(&self.journal, &j)?;
            return Ok(generation);
        }
        if let Some(expected) = &t.expected_policy
            && observed
                .policy
                .as_ref()
                .is_none_or(|current| current.identity != *expected)
        {
            return Err(confirm_policy_refusal(client, observed, expected, digest_expected).await);
        }
        let candidate = read(&payload(&self.store, t.revision, &self.node))?;
        if digest(&candidate) != digest_expected {
            return Err(invalid("candidate digest mismatch"));
        }
        j.pending = observed.source.as_ref().map(|_| PendingSwitch {
            from: j.previous_sha256.clone(),
            to: digest_expected.to_owned(),
        });
        atomic(&self.backup, existing)?;
        save(&self.journal, &j)?;
        match self
            .install(
                client,
                observed,
                &j.previous_sha256,
                &candidate,
                t.expected_policy.as_ref(),
            )
            .await
        {
            Ok(next) => {
                j.generation = next;
                j.result = Some(true);
                j.pending = None;
                save(&self.journal, &j)?;
                Ok(next)
            }
            Err(e) => {
                if let InstallFailure::Other(error) = &e
                    && is_integrity_stop(error)
                {
                    return Err(e.into_io());
                }
                if let InstallFailure::Refused { generation, reason } = &e {
                    self.restore_rejected_candidate(
                        client,
                        observed,
                        *generation,
                        j.target.config_digest()?,
                        existing,
                    )
                    .await?;
                    j.refusal = Some(*reason);
                } else {
                    let restored = self.restore(client, &j).await?;
                    j.bind(&restored);
                }
                j.result = Some(false);
                j.pending = None;
                save(&self.journal, &j)?;
                Err(e.into_io())
            }
        }
    }

    async fn sync(&self, once: bool) -> io::Result<()> {
        let _lock = lock(sidecar(&self.cfg, ".fleet.lock"))?;
        let mut seen: Option<Target> = None;
        let mut observe_after = Instant::now();
        loop {
            let mailbox = desired(&self.store, &self.node);
            let pending = tokio::task::spawn_blocking(move || optional::<Target>(&mailbox)).await?;
            match pending {
                Ok(Some(t))
                    if once || seen.as_ref() != Some(&t) || Instant::now() >= observe_after =>
                {
                    let mut observed = Observation::default();
                    let result = self.reconcile_observed(&t, &mut observed).await;
                    let cause = result.as_ref().err().and_then(io::Error::get_ref);
                    let stop = result.as_ref().err().and_then(integrity_stop);
                    let integrity = match stop {
                        Some(IntegrityStop::Mismatch) => Integrity::Mismatch,
                        Some(IntegrityStop::Unavailable) => Integrity::Unavailable,
                        _ => observed.integrity,
                    };
                    let receipt = Receipt {
                        target: t.clone(),
                        observed_at_ms: Some(now_ms()?),
                        healthy_seconds: self.healthy_seconds,
                        generation: result.as_ref().ok().copied(),
                        ok: result.is_ok(),
                        observed_generation: observed.live.as_ref().map(|status| status.generation),
                        observed_instance: observed
                            .live
                            .as_ref()
                            .and_then(Live::instance)
                            .map(str::to_owned),
                        integrity,
                        verified_policy: observed
                            .live
                            .and_then(|status| status.policy.map(|p| p.identity)),
                        reason: result.is_err().then(|| {
                            stop.map(IntegrityStop::reason)
                                .or_else(|| {
                                    cause
                                        .filter(|e| e.is::<ReadinessFailure>())
                                        .map(|_| "readiness_failed")
                                })
                                .or_else(|| {
                                    cause
                                        .and_then(|cause| cause.downcast_ref::<Refusal>())
                                        .map(|refusal| refusal.code())
                                })
                                .unwrap_or("fleet_reconciliation_failed")
                                .to_owned()
                        }),
                    };
                    // Even an unchanged result renews this target's heartbeat.
                    let write = save(&ack(&self.store, &self.node), &receipt);
                    if once {
                        write?;
                        return result.map(|_| ());
                    }
                    seen = Some(t.clone());
                    observe_after = Instant::now() + REOBSERVE;
                    match (write, result) {
                        (Ok(()), Ok(_)) => {}
                        (Err(e), _) | (_, Err(e)) => {
                            eprintln!("node {} failed revision {} ({e})", self.node, t.revision);
                        }
                    }
                }
                Err(e) if once => return Err(e),
                Err(e) => {
                    eprintln!("fleet store unavailable ({e})");
                    sleep(Duration::from_secs(2)).await;
                }
                _ if once => return Ok(()),
                _ => {}
            }
            sleep(TICK).await;
        }
    }
}

async fn run(action: Action) -> io::Result<()> {
    match action {
        Action::Deploy {
            store,
            plan,
            allow_legacy_receipts,
        } => deploy(&store, &plan, allow_legacy_receipts).await,
        Action::Rollback {
            store,
            revision,
            allow_legacy_receipts,
        } => {
            let _lock = lock(store.join("controller.lock"))?;
            let release: Release = load(&current(&store))?;
            if release.revision != revision {
                return Err(invalid("not the current fleet revision"));
            }
            rollback(&store, &release, &release.nodes, allow_legacy_receipts).await
        }
        Action::Status { store } => {
            let release: Release = load(&current(&store))?;
            for (index, id) in release.nodes.into_iter().enumerate() {
                if !valid_id(&id) {
                    return Err(invalid("invalid node ID"));
                }
                let want: Option<Target> = optional(&desired(&store, &id))?;
                let got: Option<Receipt> = optional(&ack(&store, &id))?;
                let now = now_ms()?;
                let freshness = got
                    .as_ref()
                    .map_or(Freshness::Missing, |r| r.freshness(now));
                let accepted = got.as_ref().is_some_and(|r| {
                    freshness == Freshness::Fresh
                        && r.ok
                        && r.integrity == Integrity::Match
                        && r.hold(false).is_none()
                        && Some(&r.target) == want.as_ref()
                        && r.target.revision == release.revision
                        && r.target.rollback
                            == matches!(release.phase, Phase::Reverting | Phase::Reverted)
                });
                println!(
                    "{}",
                    serde_json::json!({"node":id,"revision":release.revision,"phase":release.phase,
                        "issued":index < release.issued,"desired":want,"receipt":got,
                        "freshness":freshness,"expires_at_ms":got.as_ref().and_then(Receipt::expires_at_ms),
                        "accepted":(index < release.issued).then_some(accepted)})
                );
            }
            Ok(())
        }
        Action::Watch {
            store,
            node,
            config,
            probe,
            probe_host,
            probe_body,
            healthy_seconds,
            once,
            allow_legacy_server,
        } => {
            if !valid_id(&node)
                || probe.is_some_and(|addr| !addr.ip().is_loopback())
                || !config.symlink_metadata()?.is_file()
            {
                return Err(invalid(
                    "expected a valid node name, regular configuration and loopback probe",
                ));
            }
            let cfg = config.canonicalize()?;
            let journal = sidecar(&cfg, &format!(".fleet-{node}.json"));
            let backup = sidecar(&cfg, &format!(".fleet-{node}.previous"));
            let agent = Agent {
                store,
                node,
                cfg,
                journal,
                backup,
                probe: probe.map(|addr| ReadinessProbe {
                    addr,
                    host: probe_host.unwrap_or_else(|| Authority::from_static("localhost")),
                    expected_body: probe_body,
                }),
                healthy_seconds,
                allow_legacy_server,
            };
            if once {
                return agent.sync(true).await;
            }
            tokio::select! {
                result = agent.sync(false) => result,
                result = shutdown_signal() => result,
            }
        }
    }
}

#[cfg(unix)]
async fn shutdown_signal() -> io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        _ = terminate.recv() => Ok(()),
        result = tokio::signal::ctrl_c() => result,
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() -> io::Result<()> {
    tokio::signal::ctrl_c().await
}

pub(super) async fn execute(action: Action) -> ExitCode {
    if let Err(e) = run(action).await {
        eprintln!("fleet command failed ({e})");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
#[path = "fleet_signed_policy_tests.rs"]
mod signed_policy_tests;

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use gateaegis_core::server::{ServerBuilder, ServerHandle};
    use std::net::TcpListener;
    use std::sync::Arc;

    async fn live(client: &AdminClient) -> io::Result<u64> {
        Ok(active(client).await?.generation)
    }

    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn readiness_requires_the_configured_host_and_rejects_diagnostics() -> io::Result<()> {
        let config = parse(
            br#"
[[listeners]]
id = "edge"
protocol = "http"
bind = "127.0.0.1:0"

[[routes]]
listener = "edge"
host = "health.test"
path_exact = "/healthz"
[routes.action]
type = "fixed_response"
status = 200
body = '{"status":"ready"}'
content_type = "application/json"

[[routes]]
listener = "edge"
host = "closed.test"
path_exact = "/healthz"
[routes.action]
type = "fixed_response"
status = 404
body = "not found"
content_type = "text/plain"
"#,
        )?;
        let handle = ServerBuilder::new(config)
            .build()
            .map_err(io::Error::other)?
            .start()
            .await
            .map_err(io::Error::other)?;
        let mut probe = ReadinessProbe {
            addr: handle.bound_listeners()[0].local_addr,
            host: Authority::from_static("localhost"),
            expected_body: None,
        };
        assert_eq!(
            probe.check().await.map_err(|err| err.to_string()),
            Err("readiness probe reached the diagnostic handler".to_owned())
        );
        probe.host = parse_probe_host("closed.test:8080").map_err(invalid)?;
        assert_eq!(
            probe.check().await.map_err(|err| err.to_string()),
            Err("readiness probe did not return 200".to_owned())
        );
        probe.host = parse_probe_host("health.test").map_err(invalid)?;
        probe.check().await?;
        probe.expected_body = Some(r#"{"status":"ready"}"#.into());
        probe.check().await?;
        probe.expected_body = Some("other revision".into());
        assert_eq!(
            probe.check().await.map_err(|err| err.to_string()),
            Err("readiness probe returned an unexpected body".to_owned())
        );
        handle
            .shutdown_gracefully()
            .await
            .map_err(io::Error::other)?;

        assert!(parse_probe_host("localhost\r\nX-Unexpected: yes").is_err());
        assert!(parse_probe_host("name@localhost").is_err());
        Ok(())
    }

    #[tokio::test]
    async fn readiness_checks_response_framing_and_size() -> io::Result<()> {
        let limit = usize::try_from(PROBE_MAX_BYTES).map_err(io::Error::other)?;
        for (response, valid) in [
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nready\r\n0\r\n\r\n"
                    .to_vec(),
                true,
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nrea".to_vec(),
                false,
            ),
            (
                b"HTTP/1.1 200 OK\r\n\r\n"
                    .iter()
                    .copied()
                    .chain(std::iter::repeat_n(b'x', limit))
                    .collect(),
                false,
            ),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let probe = ReadinessProbe {
                addr: listener.local_addr()?,
                host: Authority::from_static("localhost"),
                expected_body: None,
            };
            let upstream = async {
                use tokio::io::AsyncWriteExt;
                let (mut socket, _) = listener.accept().await?;
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(socket.read_u8().await?);
                }
                socket.write_all(&response).await
            };
            let (result, upstream) = tokio::join!(probe.check(), upstream);
            upstream?;
            assert_eq!(result.is_ok(), valid, "{result:?}");
        }
        Ok(())
    }

    async fn node(
        dir: &Path,
        id: &str,
        policy: Option<gateaegis_core::aegis_guard::AegisPolicy>,
    ) -> io::Result<(Arc<Agent>, ServerHandle, String)> {
        let cfg = dir.join(format!("{id}.toml"));
        let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
        let token = dir.join(format!("{id}.token"));
        let mut text = format!(
            r#"
[admin]
type="loopback_token"
bind="127.0.0.1:{port}"
token_file='{}'
[[listeners]]
id="local"
protocol="http"
bind="127.0.0.1:0"
[[routes]]
listener="local"
host="*"
path_prefix="/"
[routes.action]
type="fixed_response"
status=200
body="current"
content_type="text/plain"
"#,
            token.display()
        );
        if policy.is_some() {
            text.push_str("\n[server.access_log]\nredact_path = true\n");
        }
        fs::write(&cfg, &text)?;
        let builder = ServerBuilder::from_config_file(&cfg).map_err(io::Error::other)?;
        let builder = if let Some(policy) = policy {
            builder.with_aegis_policy(policy)
        } else {
            builder
        };
        let handle = builder
            .build()
            .expect("build")
            .start()
            .await
            .expect("start");
        let probe = Some(ReadinessProbe {
            addr: handle.bound_listeners()[0].local_addr,
            host: Authority::from_static("localhost"),
            expected_body: None,
        });
        let agent = Arc::new(Agent {
            store: dir.to_path_buf(),
            node: id.to_string(),
            journal: cfg.with_extension("state"),
            backup: cfg.with_extension("prev"),
            cfg,
            probe,
            healthy_seconds: 0,
            allow_legacy_server: false,
        });
        Ok((agent, handle, text))
    }

    #[tokio::test]
    async fn recover_lost_publication_response_and_resist_drift() -> io::Result<()> {
        let dir = Temp(
            std::env::temp_dir().join(format!("gateaegis-interrupted-{}", std::process::id())),
        );
        fs::create_dir(&dir.0)?;
        let (agent, server, original) = node(&dir.0, "a", None).await?;
        let client = Agent::client(original.as_bytes())?;
        let observed = active(&client).await?;
        let generation = observed.generation;
        let next = original.replace("current", "next");
        let target = Target {
            revision: 1,
            sha256: digest(next.as_bytes()),
            rollback: false,
            expected_policy: None,
        };
        let journal = Journal {
            target: target.clone(),
            previous_sha256: digest(original.as_bytes()),
            generation,
            result: None,
            policy: None,
            refusal: None,
            instance: observed.instance().map(str::to_owned),
            pending: Some(PendingSwitch {
                from: digest(original.as_bytes()),
                to: target.sha256.clone(),
            }),
        };
        atomic(&agent.backup, original.as_bytes())?;
        save(&agent.journal, &journal)?;
        agent
            .install(
                &client,
                &observed,
                &journal.previous_sha256,
                next.as_bytes(),
                None,
            )
            .await
            .map_err(InstallFailure::into_io)?;
        // Simulate an interrupted publication before the agent could journal the reply.
        assert!(agent.reconcile(&target).await.is_err());
        assert_eq!(fs::read_to_string(&agent.cfg)?, original);
        assert!(agent.reconcile(&target).await.is_err());
        let rollback = Target {
            rollback: true,
            ..target
        };
        let recovered = agent.reconcile(&rollback).await?;
        assert_eq!(recovered, generation + 2);
        assert_eq!(agent.reconcile(&rollback).await?, recovered);
        atomic(&agent.cfg, next.as_bytes())?;
        assert!(agent.reconcile(&rollback).await.is_err());
        assert_eq!(fs::read_to_string(&agent.cfg)?, next);
        server.shutdown_gracefully().await.expect("shutdown");
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_switch_keeps_staged_compensation_but_stops_on_disk_only_restore()
    -> io::Result<()> {
        for published in [false, true] {
            let dir = tempfile::tempdir()?;
            let (agent, server, original) = node(dir.path(), "edge", None).await?;
            let client = Agent::client(original.as_bytes())?;
            let observed = active(&client).await?;
            let next = original.replace("current", "candidate");
            let target = Target::new(1, false, next.as_bytes(), None);
            let previous_sha256 = digest(original.as_bytes());
            let journal = Journal {
                target: target.clone(),
                previous_sha256: previous_sha256.clone(),
                generation: observed.generation,
                result: None,
                policy: None,
                refusal: None,
                instance: observed.instance().map(str::to_owned),
                pending: Some(PendingSwitch {
                    from: previous_sha256,
                    to: target.config_digest()?.to_owned(),
                }),
            };
            atomic(&agent.backup, original.as_bytes())?;
            save(&agent.journal, &journal)?;
            atomic(&agent.cfg, next.as_bytes())?;
            if published {
                client
                    .reload_if_active_config(
                        observed.generation,
                        target.config_digest()?.to_owned(),
                        observed.active_precondition().expect("live identity"),
                        None,
                    )
                    .await
                    .map_err(io::Error::other)?;
                atomic(&agent.cfg, original.as_bytes())?;
            }
            let state = read(&agent.journal)?;
            let rollback = Target {
                rollback: true,
                ..target
            };
            if published {
                let error = agent
                    .reconcile(&rollback)
                    .await
                    .expect_err("disk-only restoration is drift");
                assert!(is_integrity_stop(&error));
                assert_eq!(read(&agent.journal)?, state);
                assert_eq!(
                    active(&client).await?.integrity(rollback.config_digest()?),
                    Integrity::Match
                );
            } else {
                let restored = agent.reconcile(&rollback).await?;
                assert_eq!(active(&client).await?.generation, restored);
                assert_eq!(
                    active(&client).await?.integrity(&journal.previous_sha256),
                    Integrity::Match
                );
                assert_eq!(load::<Journal>(&agent.journal)?.result, Some(true));
            }
            assert_eq!(fs::read_to_string(&agent.cfg)?, original);
            server.shutdown_gracefully().await.expect("shutdown");
        }
        Ok(())
    }

    fn stage_test_target(agent: &Agent, revision: u64, bytes: &[u8]) -> io::Result<Target> {
        let destination = payload(&agent.store, revision, &agent.node);
        fs::create_dir(destination.parent().expect("payload directory"))?;
        atomic(&destination, bytes)?;
        Ok(Target::new(revision, false, bytes, None))
    }

    #[tokio::test]
    async fn unsigned_settled_restart_rebinds_current_and_legacy_journals() -> io::Result<()> {
        for legacy_journal in [false, true] {
            let dir = tempfile::tempdir()?;
            let (mut agent, server, original) = node(dir.path(), "edge", None).await?;
            Arc::get_mut(&mut agent).expect("exclusive fixture").probe = None;
            let applied = original.replace("current", "candidate");
            let target = stage_test_target(&agent, 1, applied.as_bytes())?;
            let wanted = desired(&agent.store, &agent.node);
            let receipt_path = ack(&agent.store, &agent.node);
            save(&wanted, &target)?;
            agent.sync(true).await?;
            let mut settled: Journal = load(&agent.journal)?;
            assert_eq!(settled.generation, 2);
            assert!(settled.policy.is_none());
            let first_instance = settled.instance.clone().expect("first startup instance");
            if legacy_journal {
                // Serialization omits the instance field, as before the integrity protocol.
                settled.instance = None;
                save(&agent.journal, &settled)?;
            }
            server
                .shutdown_gracefully()
                .await
                .map_err(io::Error::other)?;
            let restarted = ServerBuilder::from_config_file(&agent.cfg)
                .map_err(io::Error::other)?
                .build()
                .map_err(io::Error::other)?
                .start()
                .await
                .map_err(io::Error::other)?;
            assert_eq!(restarted.current_generation(), 1);
            agent.sync(true).await?;
            let rebound: Journal = load(&agent.journal)?;
            let receipt: Receipt = load(&receipt_path)?;
            assert!(receipt.ok && receipt.integrity == Integrity::Match);
            assert_eq!(receipt.observed_generation, Some(1));
            assert_eq!(rebound.generation, 1);
            assert!(
                rebound
                    .instance
                    .as_deref()
                    .is_some_and(|instance| instance != first_instance)
            );
            assert_eq!(receipt.observed_instance, rebound.instance);

            save(
                &wanted,
                &Target {
                    rollback: true,
                    ..target
                },
            )?;
            agent.sync(true).await?;
            assert_eq!(restarted.current_generation(), 2);
            assert!(read(&agent.cfg)?.as_slice().eq(original.as_bytes()));
            let next = original.replace("current", "next release");
            save(&wanted, &stage_test_target(&agent, 2, next.as_bytes())?)?;
            agent.sync(true).await?;
            let receipt: Receipt = load(&receipt_path)?;
            assert!(receipt.ok && receipt.integrity == Integrity::Match);
            assert_eq!(receipt.observed_generation, Some(3));
            assert_eq!(receipt.observed_instance, rebound.instance);
            assert!(read(&agent.cfg)?.as_slice().eq(next.as_bytes()));
            restarted
                .shutdown_gracefully()
                .await
                .map_err(io::Error::other)?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_rollback_resumes_staging_and_lost_reply_but_refuses_disk_drift()
    -> io::Result<()> {
        for published in [false, true] {
            let dir = tempfile::tempdir()?;
            let (agent, server, original) = node(dir.path(), "edge", None).await?;
            let candidate = original.replace("current", "candidate");
            let target = stage_test_target(&agent, 1, candidate.as_bytes())?;
            assert_eq!(agent.reconcile(&target).await?, 2);
            let client = Agent::client(original.as_bytes())?;
            let deployed = active(&client).await?;
            let mut pending: Journal = load(&agent.journal)?;
            pending.result = None;
            pending.pending = Some(PendingSwitch {
                from: target.config_digest()?.to_owned(),
                to: pending.previous_sha256.clone(),
            });
            save(&agent.journal, &pending)?;
            atomic(&agent.cfg, original.as_bytes())?;
            if published {
                // Publish the rollback but leave the pending journal as after a lost reply.
                client
                    .reload_if_active_config(
                        deployed.generation,
                        pending.previous_sha256.clone(),
                        deployed.active_precondition().expect("running candidate"),
                        None,
                    )
                    .await
                    .map_err(io::Error::other)?;
                atomic(&agent.cfg, candidate.as_bytes())?;
            } else {
                atomic(
                    &agent.cfg,
                    format!("# unmanaged edit\n{original}").as_bytes(),
                )?;
            }
            let wanted = desired(&agent.store, &agent.node);
            let receipt_path = ack(&agent.store, &agent.node);
            let rollback = Target {
                rollback: true,
                ..target
            };
            save(&wanted, &rollback)?;
            let before = read(&agent.journal)?;
            let disk = read(&agent.cfg)?;
            let error = agent
                .sync(true)
                .await
                .expect_err("disk drift must stop rollback");
            assert!(matches!(integrity_stop(&error), Some(IntegrityStop::Disk)));
            let failed: Receipt = load(&receipt_path)?;
            assert!(!failed.ok && failed.integrity == Integrity::Match);
            assert_eq!(failed.reason.as_deref(), Some("configuration_disk_drift"));
            assert!(read(&agent.journal)?.eq(&before));
            assert!(read(&agent.cfg)?.eq(&disk));
            assert_eq!(server.current_generation(), if published { 3 } else { 2 });

            // Re-stage the authorized rollback file. Both persisted states now converge.
            atomic(&agent.cfg, original.as_bytes())?;
            agent.sync(true).await?;
            let settled: Journal = load(&agent.journal)?;
            assert!(
                settled.target == rollback
                    && settled.result == Some(true)
                    && settled.pending.is_none()
            );
            assert_eq!(settled.generation, 3);
            let receipt: Receipt = load(&receipt_path)?;
            assert!(receipt.ok && receipt.integrity == Integrity::Match);
            assert_eq!(receipt.observed_generation, Some(3));
            assert_eq!(agent.reconcile(&rollback).await?, 3);
            assert!(read(&agent.cfg)?.as_slice().eq(original.as_bytes()));
            server
                .shutdown_gracefully()
                .await
                .map_err(io::Error::other)?;
        }
        Ok(())
    }

    fn write_plan(
        store: &Path,
        revision: u64,
        nodes: &[&str],
        config: &str,
    ) -> io::Result<PathBuf> {
        let plan = store.join("integrity-plan.toml");
        let mut spec = format!("revision={revision}\ncanaries=1\nbatch=1\ntimeout_seconds=10\n");
        for id in nodes {
            use std::fmt::Write as _;
            let candidate = format!("{id}-candidate.toml");
            fs::write(
                store.join(&candidate),
                config.replace("current", "candidate"),
            )?;
            let _ = write!(spec, "[[nodes]]\nid='{id}'\ncandidate='{candidate}'\n");
        }
        fs::write(&plan, spec)?;
        Ok(plan)
    }

    async fn wait_for_receipt(store: &Path, node: &str, integrity: Integrity) -> io::Result<()> {
        timeout(Duration::from_secs(8), async {
            loop {
                if optional::<Receipt>(&ack(store, node))?.is_some_and(|r| r.integrity == integrity)
                {
                    return Ok::<_, io::Error>(());
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await?
    }

    async fn wait_for_target(store: &Path, id: &str, rollback: bool) -> io::Result<()> {
        timeout(Duration::from_secs(6), async {
            while optional::<Target>(&desired(store, id))?.is_none_or(|t| t.rollback != rollback) {
                sleep(Duration::from_millis(20)).await;
            }
            Ok::<_, io::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn late_canary_probe_failure_rolls_back_issued_nodes_before_next_wave() -> io::Result<()>
    {
        let dir = tempfile::tempdir()?;
        let store = dir.path();
        let (mut first, first_server, original) = node(store, "canary", None).await?;
        let (second, second_server, second_config) = node(store, "second", None).await?;
        let plan = write_plan(store, 1, &["canary", "second", "third"], &original)?;
        fs::write(
            store.join("second-candidate.toml"),
            second_config.replace("current", "next"),
        )?;
        let first = Arc::get_mut(&mut first).expect("sole watcher");
        let controller = async {
            let error = deploy(store, &plan, false)
                .await
                .expect_err("late readiness loss");
            assert!(error.to_string().contains("canary failed readiness"));
            Ok::<_, io::Error>(())
        };
        let watchers = async {
            wait_for_target(store, "canary", false).await?;
            first.sync(true).await?;
            wait_for_target(store, "second", false).await?;

            // The running TOML still matches. Only the readiness response changes.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let probe = first.probe.as_mut().expect("local probe");
            let healthy = std::mem::replace(&mut probe.addr, listener.local_addr()?);
            let fail_probe = async {
                use tokio::io::AsyncWriteExt;
                let (mut stream, _) = listener.accept().await?;
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(stream.read_u8().await?);
                }
                stream
                    .write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n")
                    .await
            };
            let (failure, sent) = timeout(Duration::from_secs(5), async {
                tokio::join!(first.sync(true), fail_probe)
            })
            .await?;
            sent?;
            assert!(failure.is_err());
            let receipt: Receipt = load(&ack(store, "canary"))?;
            assert_eq!(receipt.integrity, Integrity::Match);
            assert_eq!(receipt.reason.as_deref(), Some("readiness_failed"));
            first.probe.as_mut().expect("local probe").addr = healthy;
            wait_for_target(store, "second", true).await?;
            first.sync(true).await?;
            second.sync(true).await
        };
        tokio::try_join!(controller, watchers)?;
        let release: Release = load(&current(store))?;
        assert_eq!(release.phase, Phase::Reverted);
        assert_eq!(release.issued, 2);
        assert!(!desired(store, "third").exists());
        assert_eq!(fs::read_to_string(&first.cfg)?, original);
        assert_eq!(fs::read_to_string(&second.cfg)?, second_config);
        first_server
            .shutdown_gracefully()
            .await
            .map_err(io::Error::other)?;
        second_server
            .shutdown_gracefully()
            .await
            .map_err(io::Error::other)
    }

    #[tokio::test]
    async fn lost_observation_takes_priority_over_readiness_rollback() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = dir.path();
        let target = Target::new(1, false, b"fixture", None).with_integrity_required(true);
        let nodes = [
            ("a".to_owned(), target.clone()),
            ("b".to_owned(), target.clone()),
        ];
        let mut good = serde_json::json!({
            "target":target, "generation":2, "ok":true, "integrity":"match",
            "observed_generation":2, "observed_instance":"fixture", "observed_at_ms":now_ms()?
        });
        let mut rejected = good.clone();
        rejected["ok"] = false.into();
        rejected["reason"] = "readiness_failed".into();
        let mut stale = good.clone();
        stale["observed_at_ms"] = 1.into();
        for (first, second) in [(&rejected, &stale), (&stale, &rejected)] {
            save(&ack(store, "a"), first)?;
            save(&ack(store, "b"), second)?;
            for split in 0..=nodes.len() {
                let (prior, wave) = nodes.split_at(split);
                let err = wait_for_nodes(store, wave, prior, 0, &[], false)
                    .await
                    .expect_err("staleness must preclude automatic rollback");
                assert!(is_integrity_stop(&err));
            }
        }

        // A node in the current batch can acknowledge while its peers are pending.
        good["observed_at_ms"] = now_ms()?.into();
        save(&ack(store, "a"), &good)?;
        fs::remove_file(ack(store, "b"))?;
        let mut seen = HashSet::new();
        check_receipts(store, &[], &nodes, &mut seen, false)?;
        fs::remove_file(ack(store, "a"))?;
        save(&ack(store, "b"), &rejected)?;
        let err = check_receipts(store, &[], &nodes, &mut seen, false)
            .expect_err("a lost reply must not revert to pending");
        assert!(is_integrity_stop(&err));
        Ok(())
    }

    #[tokio::test]
    async fn expired_canary_holds_later_waves_and_requires_a_new_observation() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = dir.path();
        let (agent, server, original) = node(store, "canary", None).await?;
        let plan = write_plan(store, 1, &["canary", "second", "third"], &original)?;
        let receipt_path = ack(store, "canary");
        let watcher = async {
            wait_for_target(store, "canary", false).await?;
            agent.sync(true).await?;
            wait_for_target(store, "second", false).await?;
            let mut receipt: Receipt = load(&receipt_path)?;
            let expiry = receipt.expires_at_ms().expect("timestamped receipt");
            assert_eq!(receipt.freshness(expiry - 1), Freshness::Fresh);
            assert_eq!(receipt.freshness(expiry), Freshness::Stale);
            receipt.observed_at_ms = Some(1);
            save(&receipt_path, &receipt)
        };
        let controller = async {
            let error = deploy(store, &plan, false)
                .await
                .expect_err("expired canary");
            assert!(is_integrity_stop(&error));
            Ok::<_, io::Error>(())
        };
        tokio::try_join!(controller, watcher)?;
        let release: Release = load(&current(store))?;
        assert_eq!(release.phase, Phase::Deploying);
        assert_eq!(release.issued, 2);
        assert!(!desired(store, "third").exists());
        let target: Target = load(&desired(store, "canary"))?;
        assert!(!target.rollback);
        let confirmed = [(agent.node.clone(), target)];
        assert!(check_confirmed(store, &confirmed, true).is_err());
        agent.sync(true).await?;
        check_confirmed(store, &confirmed, false)?;
        assert_eq!(load::<Receipt>(&receipt_path)?.generation, Some(2));
        server.shutdown_gracefully().await.map_err(io::Error::other)
    }

    #[tokio::test]
    async fn controller_halts_on_canary_drift_during_later_wave_and_before_next_revision()
    -> io::Result<()> {
        for committed in [false, true] {
            let dir = tempfile::tempdir()?;
            let store = dir.path();
            let (agent, server, original) = node(store, "canary", None).await?;
            let config = agent.cfg.clone();
            let watcher = tokio::spawn(async move { agent.sync(false).await });
            let members: &[&str] = if committed {
                &["canary"]
            } else {
                &["canary", "second", "third"]
            };
            let plan = write_plan(store, 1, members, &original)?;
            let controller = tokio::spawn({
                let store = store.to_owned();
                async move { deploy(&store, &plan, false).await }
            });
            wait_for_receipt(store, "canary", Integrity::Match).await?;
            let controller = if committed {
                controller.await??;
                None
            } else {
                wait_for_target(store, "second", false).await?;
                Some(controller)
            };
            let approved = read(&config)?;
            atomic(
                &config,
                original.replace("current", "outside Fleet").as_bytes(),
            )?;
            server
                .reload_from_file(&config, false)
                .await
                .map_err(io::Error::other)?;
            atomic(&config, &approved)?;
            wait_for_receipt(store, "canary", Integrity::Mismatch).await?;
            if committed {
                let plan = write_plan(store, 2, &["canary", "second"], &original)?;
                let error = deploy(store, &plan, false)
                    .await
                    .expect_err("prior receipt must hold the next release");
                assert!(is_integrity_stop(&error));
                assert!(!store.join("v2").exists());
                assert!(!desired(store, "second").exists());
            } else {
                let outcome = controller.expect("uncommitted controller").await?;
                assert!(is_integrity_stop(
                    &outcome.expect_err("earlier wave drift must halt")
                ));
                assert!(!load::<Target>(&desired(store, "second"))?.rollback);
            }
            let release: Release = load(&current(store))?;
            assert_eq!(
                release.phase,
                if committed {
                    Phase::Committed
                } else {
                    Phase::Deploying
                }
            );
            assert_eq!(release.issued, if committed { 1 } else { 2 });
            assert!(!load::<Target>(&desired(store, "canary"))?.rollback);
            assert!(!desired(store, "third").exists());
            assert!(is_integrity_stop(
                &rollback(store, &release, &release.nodes, false)
                    .await
                    .expect_err("rollback must wait for repair")
            ));
            watcher.abort();
            let _ = watcher.await;
            server.shutdown_gracefully().await.expect("shutdown");
        }
        Ok(())
    }

    #[tokio::test]
    async fn controller_distinguishes_legacy_receipts_from_verified_matches() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let target = Target::new(1, false, b"synthetic fixture", None);
        let node = "edge".to_owned();
        save(
            &ack(dir.path(), &node),
            &serde_json::json!({"target":target,"ok":true,"generation":2}),
        )?;
        let targets = [(node.clone(), target)];
        let monitored = [node];
        let err = wait_for_nodes(dir.path(), &targets, &[], 0, &monitored, false)
            .await
            .expect_err("old acknowledgement lacks integrity");
        assert!(is_integrity_stop(&err));
        wait_for_nodes(dir.path(), &targets, &[], 0, &monitored, true).await
    }

    #[tokio::test]
    async fn policy_rejection_restores_disk_without_publishing_another_generation() -> io::Result<()>
    {
        let dir = Temp(
            std::env::temp_dir().join(format!("gateaegis-fleet-policy-{}", std::process::id())),
        );
        fs::create_dir(&dir.0)?;
        let policy = gateaegis_core::aegis_guard::AegisPolicy::from_toml_str(
            r#"
version = 1
mode = "enforce"
[[scopes]]
host = "*"
path_prefix = "/"
require_path_masking = true
"#,
        )
        .expect("policy");
        let (agent, server, original) = node(&dir.0, "a", Some(policy)).await?;
        let client = Agent::client(original.as_bytes())?;
        let generation = live(&client).await?;
        let next = original.replace("redact_path = true", "redact_path = false");
        let target = Target {
            revision: 1,
            sha256: digest(next.as_bytes()),
            rollback: false,
            expected_policy: None,
        };
        let file = payload(&agent.store, 1, &agent.node);
        fs::create_dir(file.parent().expect("payload directory"))?;
        fs::write(file, next)?;
        let error = agent
            .reconcile(&target)
            .await
            .expect_err("policy rejection");
        assert!(error.to_string().contains("Aegis Guard"));
        assert_eq!(live(&client).await?, generation);
        assert_eq!(fs::read_to_string(&agent.cfg)?, original);
        assert!(agent.reconcile(&target).await.is_err());
        let next = original.replace("current", "next");
        let file = payload(&agent.store, 2, &agent.node);
        fs::create_dir(file.parent().expect("payload directory"))?;
        fs::write(file, &next)?;
        let target = Target {
            revision: 2,
            sha256: digest(next.as_bytes()),
            rollback: false,
            expected_policy: None,
        };
        assert_eq!(agent.reconcile(&target).await?, generation + 1);
        server.shutdown_gracefully().await.expect("shutdown");
        Ok(())
    }

    #[test]
    fn process_lock_and_sidecars_have_distinct_paths() -> io::Result<()> {
        let dir = Temp(std::env::temp_dir().join(format!("gateaegis-lock-{}", std::process::id())));
        fs::create_dir(&dir.0)?;
        let path = sidecar(&dir.0.join("node.prod"), ".fleet.lock");
        let handle = lock(path.clone())?;
        assert!(lock(path.clone()).is_err());
        let _other = lock(sidecar(&dir.0.join("node.stage"), ".fleet.lock"))?;
        drop(handle);
        drop(lock(path)?);
        Ok(())
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn rolling_deploy_conditional_publish_and_rollback() -> io::Result<()> {
        let dir =
            Temp(std::env::temp_dir().join(format!("gateaegis-rollout-{}", std::process::id())));
        fs::create_dir(&dir.0)?;
        let store = &dir.0;
        let (first, server_a, a) = node(store, "a", None).await?;
        let (second, server_b, b) = node(store, "b", None).await?;
        let client = Agent::client(a.as_bytes())?;
        let generation = live(&client).await?;
        assert!(
            client
                .reload_if_current(generation + 1, digest(a.as_bytes()))
                .await
                .is_err()
        );
        assert!(
            client
                .reload_if_current(generation, digest(b.as_bytes()))
                .await
                .is_err()
        );
        assert_eq!(live(&client).await?, generation);
        let plan = store.join("plan.toml");
        let update = |rev: u64, fail: bool| -> io::Result<()> {
            fs::write(
                &plan,
                format!(
                    r#"revision={rev}
canaries=1
batch=1
timeout_seconds=15
[[nodes]]
id="a"
candidate="candidate-a.toml"
[[nodes]]
id="b"
candidate="candidate-b.toml"
"#
                ),
            )?;
            fs::write(store.join("candidate-a.toml"), a.replace("current", "next"))?;
            fs::write(
                store.join("candidate-b.toml"),
                if fail {
                    b.replace("status=200", "status=503")
                } else {
                    b.replace("current", "next")
                },
            )?;
            Ok(())
        };
        let watch = |agent: Arc<Agent>| tokio::spawn(async move { agent.sync(false).await });
        let w1 = watch(first.clone());
        let w2 = watch(second.clone());
        update(1, false)?;
        fs::write(store.join("candidate-b.toml"), "invalid")?;
        assert!(deploy(store, &plan, false).await.is_err());
        assert!(!store.join("v1").exists());
        update(1, false)?;
        deploy(store, &plan, false).await?;
        assert_eq!(
            fs::read_to_string(&first.cfg)?,
            a.replace("current", "next")
        );
        assert_eq!(
            fs::read_to_string(&second.cfg)?,
            b.replace("current", "next")
        );
        assert!(deploy(store, &plan, false).await.is_err());
        let release: Release = load(&current(store))?;
        rollback(store, &release, &release.nodes, false).await?;
        assert_eq!(fs::read_to_string(&first.cfg)?, a);
        assert_eq!(fs::read_to_string(&second.cfg)?, b);
        let b_before = live(&Agent::client(b.as_bytes())?).await?;
        update(2, true)?;
        assert!(deploy(store, &plan, false).await.is_err());
        assert_eq!(live(&Agent::client(b.as_bytes())?).await?, b_before + 2);
        assert_eq!(load::<Release>(&current(store))?.phase, Phase::Reverted);
        for agent in [&first, &second] {
            let receipt: Receipt = load(&ack(store, &agent.node))?;
            assert!(receipt.ok && receipt.target.rollback && receipt.target.revision == 2);
            agent
                .probe
                .as_ref()
                .expect("local readiness")
                .check()
                .await?;
        }
        assert_eq!(fs::read_to_string(&first.cfg)?, a);
        assert_eq!(fs::read_to_string(&second.cfg)?, b);
        let untouched = live(&Agent::client(b.as_bytes())?).await?;
        update(3, false)?;
        fs::write(
            store.join("candidate-a.toml"),
            a.replace("status=200", "status=503"),
        )?;
        assert!(deploy(store, &plan, false).await.is_err());
        let release: Release = load(&current(store))?;
        assert_eq!(release.phase, Phase::Reverted);
        assert_eq!(release.issued, 1);
        assert_eq!(live(&Agent::client(b.as_bytes())?).await?, untouched);
        assert_eq!(load::<Target>(&desired(store, "b"))?.revision, 2);
        w1.abort();
        w2.abort();
        let _ = tokio::join!(w1, w2);
        first.sync(true).await?;
        server_a.shutdown_gracefully().await.expect("shutdown");
        server_b.shutdown_gracefully().await.expect("shutdown");
        Ok(())
    }
}
