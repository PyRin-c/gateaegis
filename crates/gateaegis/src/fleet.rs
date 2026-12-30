//! Rolling deployment over an operator-owned shared filesystem.
//! No network-facing management listener. Only the local agent can choose
//! its configuration path or contact its preconfigured administrative IPC.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::Subcommand;
use gateaegis_core::admin::config_digest as digest;
use gateaegis_core::{admin::AdminClient, config::Config};
use http::uri::Authority;
use http_body_util::{BodyExt as _, Collected, Empty};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, join};
use tokio::time::{Instant, sleep, timeout};

const TICK: Duration = Duration::from_millis(250);
const PROBE_MAX_BYTES: u64 = 16 * 1024;

#[derive(Debug, Subcommand)]
pub(super) enum Action {
    /// Deploy a new monotonically increasing revision, canaries first.
    Deploy {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        plan: PathBuf,
    },
    /// Revert the most recent revision on all its nodes.
    Rollback {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        revision: u64,
    },
    /// Show per-node desired and acknowledged versions.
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
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Release {
    revision: u64,
    nodes: Vec<String>,
    timeout_seconds: u32,
    phase: Phase,
    issued: usize,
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
}

#[derive(Serialize, Deserialize, Debug)]
struct Receipt {
    target: Target,
    generation: Option<u64>,
    ok: bool,
}

#[derive(Serialize, Deserialize)]
struct Journal {
    target: Target,
    previous_sha256: String,
    generation: u64,
    // Persisted before the file switch, then after verification or compensation.
    result: Option<bool>,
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
    seconds: u32,
) -> io::Result<()> {
    let until = Instant::now() + Duration::from_secs(seconds.into());
    loop {
        let mut pending = false;
        for (id, target) in targets {
            let receipt: Option<Receipt> = optional(&ack(store, id))?;
            match receipt {
                Some(r) if r.target == *target => {
                    if !r.ok {
                        return Err(invalid("node rejected deployment"));
                    }
                }
                _ => pending = true,
            }
        }
        if !pending {
            return Ok(());
        }
        if Instant::now() >= until {
            return Err(invalid("node acknowledgement timeout"));
        }
        sleep(TICK).await;
    }
}

async fn rollback(store: &Path, release: &Release) -> io::Result<()> {
    if release.issued > release.nodes.len() || release.nodes.iter().any(|id| !valid_id(id)) {
        return Err(invalid("invalid release manifest"));
    }
    let mut state = release.clone();
    state.phase = Phase::Reverting;
    save(&current(store), &state)?;
    let mut targets = Vec::new();
    let mut failed = false;
    for id in &release.nodes[..release.issued] {
        let path = desired(store, id);
        let result = (|| -> io::Result<Target> {
            let t = Target {
                revision: release.revision,
                rollback: true,
                sha256: digest(&read(&payload(store, release.revision, id))?),
            };
            if optional::<Target>(&path)?.is_some_and(|old| {
                old.revision > t.revision || (old.revision == t.revision && old.sha256 != t.sha256)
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
    wait_for_nodes(store, &targets, release.timeout_seconds).await?;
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
        || plan
            .nodes
            .iter()
            .any(|n| !valid_id(&n.id) || !ids.insert(&n.id))
    {
        return Err(invalid(
            "invalid revision, wave sizes, timeout or duplicate/invalid node ID",
        ));
    }
    Ok(plan)
}

async fn deploy(store: &Path, path: &Path) -> io::Result<()> {
    let _lock = lock(store.join("controller.lock"))?;
    let plan = read_plan(path)?;
    if let Some(prev) = optional::<Release>(&current(store))? {
        if plan.revision <= prev.revision {
            return Err(invalid("revision must increase"));
        }
        if matches!(prev.phase, Phase::Deploying | Phase::Reverting) {
            return Err(invalid(
                "complete rollback of the unfinished revision first",
            ));
        }
    }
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
        let t = Target {
            revision: plan.revision,
            rollback: false,
            sha256: digest(&data),
        };
        targets.push((n.id.clone(), t));
    }
    fs::create_dir(store.join(format!("v{}", plan.revision)))?;
    for (n, (_, t)) in plan.nodes.iter().zip(&targets) {
        let data = read(&parent.join(&n.candidate))?;
        if digest(&data) != t.sha256 {
            return Err(invalid("candidate changed during validation"));
        }
        atomic(&payload(store, plan.revision, &n.id), &data)?;
    }
    let mut release = Release {
        revision: plan.revision,
        nodes: targets.iter().map(|(id, _)| id.clone()).collect(),
        timeout_seconds: plan.timeout_seconds,
        phase: Phase::Deploying,
        issued: 0,
    };
    save(&current(store), &release)?;
    let (canaries, rest) = targets.split_at(plan.canaries);
    for wave in std::iter::once(canaries).chain(rest.chunks(plan.batch)) {
        let result = async {
            release.issued += wave.len();
            save(&current(store), &release)?;
            for (id, t) in wave {
                save(&desired(store, id), t)?;
            }
            wait_for_nodes(store, wave, plan.timeout_seconds).await
        }
        .await;
        if let Err(e) = result {
            eprintln!("stage failed ({e}), requesting rollback");
            rollback(store, &release).await?;
            return Err(e);
        }
        println!(
            "revision {} accepted by {} nodes",
            plan.revision,
            wave.len()
        );
    }
    release.phase = Phase::Committed;
    save(&current(store), &release)?;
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
}

enum InstallFailure {
    Refused {
        generation: u64,
        reason: &'static str,
    },
    Other(io::Error),
}

impl From<io::Error> for InstallFailure {
    fn from(error: io::Error) -> Self {
        Self::Other(error)
    }
}

impl InstallFailure {
    fn into_io(self) -> io::Error {
        match self {
            Self::Refused { reason, .. } => invalid(reason),
            Self::Other(error) => error,
        }
    }
}

async fn live(client: &AdminClient) -> io::Result<u64> {
    let health = client
        .healthz()
        .await
        .map_err(|_| invalid("admin health check failed"))?;
    if health.status != "ok" {
        return Err(invalid("unhealthy server"));
    }
    Ok(health.generation)
}

struct ReadinessProbe {
    addr: SocketAddr,
    host: Authority,
    expected_body: Option<String>,
}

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

    async fn verify(&self, client: &AdminClient, generation: u64) -> io::Result<()> {
        let until = Instant::now() + Duration::from_secs(self.healthy_seconds.into());
        loop {
            if live(client).await? != generation {
                return Err(invalid("server generation changed during rollout"));
            }
            if let Some(probe) = &self.probe {
                probe.check().await?;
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
        expected: u64,
        previous: &str,
        data: &[u8],
    ) -> Result<u64, InstallFailure> {
        let candidate = parse(data)?;
        let existing = read(&self.cfg)?;
        if digest(&existing) != previous || parse(&existing)?.admin != candidate.admin {
            return Err(invalid("configuration drift or admin endpoint change").into());
        }
        candidate
            .preflight_check()
            .map_err(|_| invalid("candidate preflight failed"))?;
        if live(client).await? != expected {
            return Err(invalid("expected generation no longer active").into());
        }
        atomic(&self.cfg, data)?;
        let published = client
            .reload_if_current(expected, digest(data))
            .await
            .map_err(|error| match error {
                gateaegis_core::Error::AdminPolicyRejected { active_generation } => {
                    InstallFailure::Refused {
                        generation: active_generation,
                        reason: "server rejected configuration under Aegis Guard",
                    }
                }
                gateaegis_core::Error::AegisAuditUnavailable {
                    active_generation: Some(generation),
                } => InstallFailure::Refused {
                    generation,
                    reason: "server audit unavailable before configuration publication",
                },
                _ => invalid("server rejected conditional reload").into(),
            })?;
        self.verify(client, published.generation).await?;
        Ok(published.generation)
    }

    async fn restore(&self, client: &AdminClient, j: &mut Journal) -> io::Result<u64> {
        let bytes = read(&self.backup)?;
        if digest(&bytes) != j.previous_sha256 {
            return Err(invalid("backup digest mismatch"));
        }
        let disk = digest(&read(&self.cfg)?);
        if disk != j.target.sha256 && disk != j.previous_sha256 {
            return Err(invalid("refusing to overwrite unmanaged edits"));
        }
        let generation = live(client).await?;
        if generation != j.generation
            && (j.result.is_some() || generation != j.generation.saturating_add(1))
        {
            return Err(invalid("refusing to roll back an unexpected generation"));
        }
        if j.result == Some(false) {
            if disk != j.previous_sha256 {
                return Err(invalid("restored configuration drift"));
            }
            self.verify(client, generation).await?;
            return Ok(generation);
        }
        if j.result == Some(true) && disk != j.target.sha256 {
            return Err(invalid("deployed configuration drift"));
        }
        j.result = None;
        j.generation = generation;
        save(&self.journal, j)?;
        // A rejected publication leaves the original generation live. A lost
        // response can also leave its successor live. Re-publish the backup
        // conditionally so the running and on-disk versions converge.
        self.install(client, generation, &disk, &bytes)
            .await
            .map_err(InstallFailure::into_io)
    }

    async fn restore_rejected_candidate(
        &self,
        client: &AdminClient,
        j: &Journal,
        rejected_generation: u64,
        previous_bytes: &[u8],
    ) -> io::Result<()> {
        if rejected_generation != j.generation || live(client).await? != rejected_generation {
            return Err(invalid(
                "active generation changed after publication was refused",
            ));
        }
        // The authenticated rejection confirms no publication. Restore only the staged file.
        let disk = digest(&read(&self.cfg)?);
        if disk == j.target.sha256 {
            atomic(&self.cfg, previous_bytes)?;
        } else if disk != j.previous_sha256 {
            return Err(invalid("refusing to overwrite unmanaged edits"));
        }
        if live(client).await? != rejected_generation {
            return Err(invalid(
                "active generation changed while restoring rejected file",
            ));
        }
        Ok(())
    }

    async fn reconcile(&self, t: &Target) -> io::Result<u64> {
        let journal: Option<Journal> = optional(&self.journal)?;
        let existing = read(&self.cfg)?;
        let client = Self::client(&existing)?;
        let generation = live(&client).await?;
        if let Some(mut j) = journal {
            if j.target.revision > t.revision
                || (j.target.revision == t.revision
                    && (j.target.sha256 != t.sha256 || (j.target.rollback && !t.rollback)))
            {
                return Err(invalid("stale or conflicting release"));
            }
            if j.target.revision == t.revision || j.result.is_none() {
                if j.target == *t && j.result == Some(true) {
                    let hash = if t.rollback {
                        &j.previous_sha256
                    } else {
                        &t.sha256
                    };
                    if digest(&existing) != *hash {
                        return Err(invalid("configuration drift"));
                    }
                    self.verify(&client, generation).await?;
                    return Ok(generation);
                }
                if j.target == *t && j.result == Some(false) {
                    return Err(invalid("node previously rejected release"));
                }
                // Recover an interrupted switch before doing anything else.
                // If the controller has advanced, the next poll starts its revision.
                j.generation = self.restore(&client, &mut j).await?;
                j.target.rollback = true;
                j.result = Some(true);
                save(&self.journal, &j)?;
                if j.target == *t {
                    return Ok(j.generation);
                }
                return Err(invalid("interrupted deployment was rolled back"));
            }
            let expected = if j.target.rollback || j.result == Some(false) {
                &j.previous_sha256
            } else {
                &j.target.sha256
            };
            if digest(&existing) != *expected {
                return Err(invalid("unmanaged edits since the previous release"));
            }
        }
        if t.rollback {
            // This node missed the entire wave. Keep the original config and
            // record the tombstone so a delayed apply cannot resurrect it.
            save(
                &self.journal,
                &Journal {
                    target: t.clone(),
                    previous_sha256: digest(&existing),
                    generation,
                    result: Some(true),
                },
            )?;
            return Ok(generation);
        }
        let candidate = read(&payload(&self.store, t.revision, &self.node))?;
        if digest(&candidate) != t.sha256 {
            return Err(invalid("candidate digest mismatch"));
        }
        let mut j = Journal {
            target: t.clone(),
            previous_sha256: digest(&existing),
            generation,
            result: None,
        };
        atomic(&self.backup, &existing)?;
        save(&self.journal, &j)?;
        match self
            .install(&client, generation, &j.previous_sha256, &candidate)
            .await
        {
            Ok(next) => {
                j.generation = next;
                j.result = Some(true);
                save(&self.journal, &j)?;
                Ok(next)
            }
            Err(e) => {
                if let InstallFailure::Refused { generation, .. } = &e {
                    self.restore_rejected_candidate(&client, &j, *generation, &existing)
                        .await?;
                } else {
                    j.generation = self.restore(&client, &mut j).await?;
                }
                j.result = Some(false);
                save(&self.journal, &j)?;
                Err(e.into_io())
            }
        }
    }

    async fn sync(&self, once: bool) -> io::Result<()> {
        let _lock = lock(sidecar(&self.cfg, ".fleet.lock"))?;
        let mut seen: Option<Target> = None;
        loop {
            let mailbox = desired(&self.store, &self.node);
            let pending = tokio::task::spawn_blocking(move || optional::<Target>(&mailbox)).await?;
            match pending {
                Ok(Some(t)) if seen.as_ref() != Some(&t) => {
                    let result = self.reconcile(&t).await;
                    let receipt = Receipt {
                        target: t.clone(),
                        generation: result.as_ref().ok().copied(),
                        ok: result.is_ok(),
                    };
                    let write = save(&ack(&self.store, &self.node), &receipt);
                    if once {
                        write?;
                        return result.map(|_| ());
                    }
                    match (write, result) {
                        (Ok(()), Ok(_)) => seen = Some(t),
                        (Err(e), _) | (_, Err(e)) => {
                            eprintln!("node {} failed revision {} ({e})", self.node, t.revision);
                            sleep(Duration::from_secs(2)).await;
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
        Action::Deploy { store, plan } => deploy(&store, &plan).await,
        Action::Rollback { store, revision } => {
            let _lock = lock(store.join("controller.lock"))?;
            let release: Release = load(&current(&store))?;
            if release.revision != revision {
                return Err(invalid("not the current fleet revision"));
            }
            rollback(&store, &release).await
        }
        Action::Status { store } => {
            let release: Release = load(&current(&store))?;
            for (index, id) in release.nodes.into_iter().enumerate() {
                if !valid_id(&id) {
                    return Err(invalid("invalid node ID"));
                }
                let want: Option<Target> = optional(&desired(&store, &id))?;
                let got: Option<Receipt> = optional(&ack(&store, &id))?;
                let accepted = got.as_ref().is_some_and(|r| {
                    r.ok && Some(&r.target) == want.as_ref()
                        && r.target.revision == release.revision
                });
                println!(
                    "{}",
                    serde_json::json!({"node":id,"revision":release.revision,"phase":release.phase,
                        "issued":index < release.issued,"desired":want,"receipt":got,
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
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use gateaegis_core::server::{ServerBuilder, ServerHandle};
    use std::net::TcpListener;
    use std::sync::Arc;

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
        let builder = ServerBuilder::new(parse(text.as_bytes())?).with_config_path(&cfg);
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
        let generation = live(&client).await?;
        let next = original.replace("current", "next");
        let target = Target {
            revision: 1,
            sha256: digest(next.as_bytes()),
            rollback: false,
        };
        let journal = Journal {
            target: target.clone(),
            previous_sha256: digest(original.as_bytes()),
            generation,
            result: None,
        };
        atomic(&agent.backup, original.as_bytes())?;
        save(&agent.journal, &journal)?;
        agent
            .install(
                &client,
                generation,
                &journal.previous_sha256,
                next.as_bytes(),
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
        assert!(deploy(store, &plan).await.is_err());
        assert!(!store.join("v1").exists());
        update(1, false)?;
        deploy(store, &plan).await?;
        assert_eq!(
            fs::read_to_string(&first.cfg)?,
            a.replace("current", "next")
        );
        assert_eq!(
            fs::read_to_string(&second.cfg)?,
            b.replace("current", "next")
        );
        assert!(deploy(store, &plan).await.is_err());
        rollback(store, &load(&current(store))?).await?;
        assert_eq!(fs::read_to_string(&first.cfg)?, a);
        assert_eq!(fs::read_to_string(&second.cfg)?, b);
        let b_before = live(&Agent::client(b.as_bytes())?).await?;
        update(2, true)?;
        assert!(deploy(store, &plan).await.is_err());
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
        assert!(deploy(store, &plan).await.is_err());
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
