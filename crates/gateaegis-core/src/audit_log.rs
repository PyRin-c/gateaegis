//! Durable administrative audit records and offline chain verification.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::value::{RawValue, to_raw_value};
use sha2::Sha256;
use zeroize::Zeroizing;

mod lifecycle;
pub use lifecycle::delivery;
pub use lifecycle::{
    AuditLifecycleConfig, AuditStatus, archive, backup, export_checkpoint, initialize, inspect,
    reconcile_checkpoint, restore, rotate_key, verify_lifecycle,
};
use lifecycle::{Managed, has_marker, sync_parent};

const DOMAIN: &[u8] = b"GateAegis audit log v1\0";
const MAX_LINE: usize = 8 * 1024;
const GENESIS: [u8; 32] = [0; 32];

/// Startup-only durable audit destination and signing key.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuditLogConfig {
    /// Dedicated JSON Lines file in an existing, restricted directory.
    pub path: PathBuf,
    /// Restricted file containing exactly 32 random bytes.
    pub key_file: PathBuf,
    /// Optional segment management and independent checkpoint storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<Box<AuditLifecycleConfig>>,
}

impl AuditLogConfig {
    pub(crate) fn preflight(&self) -> io::Result<()> {
        if self.lifecycle.is_some() {
            return lifecycle::preflight(self);
        }
        reject_disabled_lifecycle(&self.path)?;
        let key = read_key(&self.key_file)?;
        crate::security_log::check_log_parent(&self.path, false)?;
        match open_journal(&self.path, false) {
            Ok(mut file) => {
                reject_disabled_lifecycle(&self.path)?;
                scan(&mut file, &key, None).map(|_| ())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            // A running server verifies its own journal. Reading its changing tail
            // during a live preflight would race a concurrent append.
            #[cfg(unix)]
            Err(error) if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
                Ok(())
            }
            #[cfg(windows)]
            Err(error) if error.raw_os_error() == Some(32) => Ok(()), // ERROR_SHARING_VIOLATION
            Err(error) => Err(error),
        }
    }
}

fn reject_disabled_lifecycle(path: &Path) -> io::Result<()> {
    if has_marker(path)? {
        return Err(invalid_data(
            "managed audit journal requires lifecycle configuration",
        ));
    }
    Ok(())
}

fn open_journal(path: &Path, create: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).append(true).create(create);
    // Windows sharing rules enforce a single writer and disallow deletion while open.
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_SHARE_READ: u32 = 1;
        options.share_mode(FILE_SHARE_READ);
    }
    let file = crate::security_log::open_protected_file(path, options)?;
    #[cfg(not(windows))]
    fs2::FileExt::try_lock_exclusive(&file)?;
    Ok(file)
}

#[derive(Clone, Copy, Serialize)]
pub(crate) struct AuditActor {
    pub(crate) transport: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) peer: Option<SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) unix_uid: Option<u32>,
}

#[derive(Clone, Serialize)]
pub(crate) struct AuditEvent {
    pub(crate) actor: AuditActor,
    pub(crate) authentication: &'static str,
    pub(crate) endpoint: &'static str,
    pub(crate) operation: &'static str,
    pub(crate) target: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) target_id: Option<String>,
    pub(crate) result: &'static str,
    pub(crate) reason: &'static str,
    pub(crate) generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) expected_generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) intent_sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) http_status: Option<u16>,
}

impl AuditEvent {
    pub(crate) fn local_configuration(
        actor: &'static str,
        endpoint: &'static str,
        operation: &'static str,
    ) -> Self {
        Self {
            actor: AuditActor {
                transport: actor,
                peer: None,
                unix_uid: None,
            },
            authentication: actor,
            endpoint,
            operation,
            target: "configuration",
            target_id: None,
            result: "started",
            reason: "authorized",
            generation: 0,
            expected_generation: None,
            intent_sequence: None,
            http_status: None,
        }
    }

    pub(crate) fn target_id(&mut self, configured_id: &str) {
        // Only call with a matched, configured ID. Bound its size independently of input limits.
        if configured_id.len() <= 256 {
            self.target_id = Some(crate::access_log::sanitize_log_field(configured_id));
        }
    }

    pub(crate) fn record_reload_failure(&mut self, failure: &crate::server::ReloadFailure) {
        self.generation = failure.active_generation;
        if failure.published {
            self.result = "published_degraded";
            self.reason = "reload_published_degraded";
        } else {
            self.result = "failed";
            self.reason = match &failure.error {
                crate::Error::AegisPolicy(_) => "aegis_policy_rejected",
                crate::Error::PolicyIdentityChanged { .. } => "aegis_policy_identity_changed",
                crate::Error::ActiveConfigChanged { .. } => "active_config_changed",
                crate::Error::AegisAuditUnavailable { .. } => "audit_unavailable",
                crate::Error::ConfigParse(_) => "reload_config_parse_failed",
                crate::Error::ConfigValidation(_) => "reload_config_or_precondition_rejected",
                crate::Error::Tls(_) => "reload_tls_failed",
                crate::Error::Io { .. } => "reload_io_failed",
                _ => "reload_rejected",
            };
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Line<'a> {
    sequence: u64,
    previous_tag: String,
    tag: String,
    #[serde(borrow)]
    record: &'a RawValue,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Head {
    sequence: u64,
    tag: [u8; 32],
}

impl std::fmt::Display for Head {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.sequence, encode_tag(&self.tag))
    }
}

impl std::str::FromStr for Head {
    type Err = io::Error;

    fn from_str(input: &str) -> io::Result<Self> {
        let invalid = || invalid_data("invalid audit checkpoint");
        let (sequence, tag) = input.split_once(':').ok_or_else(invalid)?;
        Ok(Self {
            sequence: sequence.parse().map_err(|_| invalid())?,
            tag: decode_tag(tag).ok_or_else(invalid)?,
        })
    }
}

struct Journal {
    file: Option<File>,
    #[cfg(test)]
    failing_writer: Option<(TestWrite, File)>,
    path: PathBuf,
    length: u64,
    key: Zeroizing<[u8; 32]>,
    session_id: String,
    head: Head,
    failed: bool,
    managed: Option<Managed>,
}

pub(crate) struct AuditLog {
    journal: Mutex<Journal>,
    pending: Arc<tokio::sync::Semaphore>,
    failures: AtomicU64,
    lifecycle_metrics: Option<LifecycleMetrics>,
}

#[derive(Default)]
struct LifecycleMetrics {
    checkpoint: AtomicU64,
    rotations: AtomicU64,
    unavailable: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
#[derive(Clone, Copy)]
enum TestWrite {
    Intent,
    Completion,
    Policy,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog")
            .field("failures", &self.failures())
            .finish_non_exhaustive()
    }
}

impl AuditLog {
    pub(crate) fn open(config: &AuditLogConfig) -> io::Result<Self> {
        let mut nonce = [0; 16];
        gateaegis_tls::fill_os_random(&mut nonce)
            .map_err(|_| io::Error::other("audit session ID unavailable"))?;
        let session_id = format!("{:032x}", u128::from_be_bytes(nonce));
        let journal = if config.lifecycle.is_some() {
            lifecycle::open(config, session_id)?
        } else {
            reject_disabled_lifecycle(&config.path)?;
            let key = read_key(&config.key_file)?;
            let mut file = open_journal(&config.path, true)?;
            reject_disabled_lifecycle(&config.path)?;
            let head = scan(&mut file, &key, None)?;
            let length = file.seek(io::SeekFrom::End(0))?;
            file.sync_all()?;
            sync_parent(&config.path)?;
            Journal::new(config.path.clone(), file, length, key, session_id, head)
        };
        let lifecycle_metrics = journal.managed.as_ref().map(|_| {
            let metrics = LifecycleMetrics::default();
            metrics
                .checkpoint
                .store(journal.head.sequence, Ordering::Relaxed);
            metrics
        });
        Ok(Self {
            journal: Mutex::new(journal),
            pending: Arc::new(tokio::sync::Semaphore::new(32)),
            failures: AtomicU64::new(0),
            lifecycle_metrics,
        })
    }

    pub(crate) fn failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }

    pub(crate) fn render_lifecycle_metrics(&self, out: &mut String) {
        use std::fmt::Write as _;
        if let Some(metrics) = &self.lifecycle_metrics {
            let _ = writeln!(
                out,
                "# TYPE gateaegis_audit_checkpoint_sequence gauge\ngateaegis_audit_checkpoint_sequence {}\n\
                 # TYPE gateaegis_audit_rotations_total counter\ngateaegis_audit_rotations_total {}\n\
                 # TYPE gateaegis_audit_unavailable gauge\ngateaegis_audit_unavailable {}",
                metrics.checkpoint.load(Ordering::Relaxed),
                metrics.rotations.load(Ordering::Relaxed),
                u8::from(metrics.unavailable.load(Ordering::Relaxed)),
            );
        }
    }

    pub(crate) fn maintenance_interval(&self) -> Option<std::time::Duration> {
        let journal = self.journal.lock().ok()?;
        let config = journal.managed.as_ref()?.config();
        Some(std::time::Duration::from_secs(
            config.max_age_seconds.min(30),
        ))
    }

    pub(crate) async fn maintain(
        self: Arc<Self>,
        interval: std::time::Duration,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => return,
                () = tokio::time::sleep(interval) => {},
            }
            let logger = Arc::clone(&self);
            let result = tokio::task::spawn_blocking(move || {
                logger.run_write(|journal| journal.maintain(now_ms()))
            })
            .await;
            match result {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    self.report_failure(&error);
                    return;
                }
                Err(_) => {
                    self.report_failure(&io::Error::other("audit maintenance task failed"));
                    return;
                }
            }
        }
    }

    pub(crate) async fn append(self: &Arc<Self>, event: AuditEvent) -> io::Result<u64> {
        let Ok(permit) = Arc::clone(&self.pending).try_acquire_owned() else {
            let error = io::Error::new(io::ErrorKind::WouldBlock, "audit writer saturated");
            self.report_failure(&error);
            return Err(error);
        };
        self.write_async(event, Some(permit)).await
    }

    // The caller bounds writes with a mutation permit or serializes them with configuration
    // publication. Read-only requests and authentication failures use separate capacity.
    pub(crate) async fn append_mutation(self: &Arc<Self>, event: AuditEvent) -> io::Result<u64> {
        self.write_async(event, None).await
    }

    pub(crate) async fn begin_mutation(self: &Arc<Self>, event: &mut AuditEvent) -> io::Result<()> {
        let mut intent = event.clone();
        intent.result = "started";
        intent.reason = "authorized";
        match self.append_mutation(intent).await {
            Ok(sequence) => {
                event.intent_sequence = Some(sequence);
                Ok(())
            }
            Err(error) => {
                event.reason = "audit_unavailable";
                Err(error)
            }
        }
    }

    async fn write_async(
        self: &Arc<Self>,
        event: AuditEvent,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> io::Result<u64> {
        let logger = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let result = logger.run_write(|journal| journal.append(event, now_ms()));
            if let Err(err) = &result {
                logger.report_failure(err);
            }
            result
        })
        .await
        .map_err(|_| {
            let error = io::Error::other("audit writer task failed");
            self.report_failure(&error);
            error
        })?
    }

    fn run_write<T>(&self, write: impl FnOnce(&mut Journal) -> io::Result<T>) -> io::Result<T> {
        let mut journal = self
            .journal
            .lock()
            .map_err(|_| io::Error::other("audit journal poisoned"))?;
        if journal.failed {
            return Err(io::Error::other("audit journal unavailable"));
        }
        let result = write(&mut journal);
        if result.is_err() {
            // After a short write or failed sync the tail is indeterminate.
            journal.failed = true;
        }
        if let Some(metrics) = &self.lifecycle_metrics {
            metrics.unavailable.store(journal.failed, Ordering::Relaxed);
            if let Some(managed) = &journal.managed {
                metrics
                    .checkpoint
                    .store(managed.anchored.sequence, Ordering::Relaxed);
                metrics
                    .rotations
                    .store(managed.rotations, Ordering::Relaxed);
            }
        }
        result
    }

    fn report_failure(&self, err: &io::Error) {
        let failures = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
        if failures.is_power_of_two() {
            tracing::error!(target: "gateaegis::audit", failures, kind = ?err.kind(), "audit record could not be persisted");
        }
    }
}

fn now_ms() -> u64 {
    crate::telemetry::now_unix_nanos() / 1_000_000
}

impl Journal {
    fn new(
        path: PathBuf,
        file: File,
        length: u64,
        key: Zeroizing<[u8; 32]>,
        session_id: String,
        head: Head,
    ) -> Self {
        Self {
            file: Some(file),
            #[cfg(test)]
            failing_writer: None,
            path,
            length,
            key,
            session_id,
            head,
            failed: false,
            managed: None,
        }
    }

    fn check_file(&self, length: u64) -> io::Result<()> {
        let open = self
            .file
            .as_ref()
            .ok_or_else(|| invalid_data("audit file closed"))?
            .metadata()?;
        if open.len() != length {
            return Err(invalid_data("audit journal size changed externally"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let named = std::fs::symlink_metadata(&self.path)?;
            if named.dev() != open.dev() || named.ino() != open.ino() {
                return Err(invalid_data("audit journal was replaced"));
            }
        }
        Ok(())
    }

    fn append(&mut self, event: AuditEvent, timestamp_ms: u64) -> io::Result<u64> {
        #[derive(Serialize)]
        struct Record<'a> {
            version: u8,
            timestamp_ms: u64,
            session_id: &'a str,
            #[serde(flatten)]
            event: AuditEvent,
        }
        #[cfg(test)]
        let fail_this_write = self
            .failing_writer
            .as_ref()
            .is_some_and(|(stage, _)| match stage {
                TestWrite::Intent => event.result == "started",
                TestWrite::Completion => event.intent_sequence.is_some(),
                TestWrite::Policy => event.operation == "aegis_policy_check",
            });
        let record = to_raw_value(&Record {
            version: 1,
            timestamp_ms,
            session_id: &self.session_id,
            event,
        })?;
        if let Some(managed) = &self.managed {
            let predicted = self.length.saturating_add(record.get().len() as u64 + 256);
            if managed.should_rotate(self.length, predicted, timestamp_ms) {
                self.seal(timestamp_ms)?;
            }
        }
        #[cfg(test)]
        if fail_this_write && let Some((_, file)) = self.failing_writer.take() {
            self.file = Some(file);
        }
        self.commit(&record, timestamp_ms)
    }

    fn commit(&mut self, record: &RawValue, timestamp_ms: u64) -> io::Result<u64> {
        let sequence = self
            .head
            .sequence
            .checked_add(1)
            .ok_or_else(|| invalid_data("audit sequence exhausted"))?;
        let tag = mac(&self.key, &self.head.tag, sequence, record)?
            .finalize()
            .into_bytes()
            .into();
        let mut bytes = serde_json::to_vec(&Line {
            sequence,
            previous_tag: encode_tag(&self.head.tag),
            tag: encode_tag(&tag),
            record,
        })?;
        bytes.push(b'\n');
        if bytes.len() > MAX_LINE {
            return Err(invalid_data("audit record exceeds maximum line size"));
        }
        self.check_file(self.length)?;
        if let Some(managed) = &self.managed {
            managed.require_checkpoint(self.head)?;
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| invalid_data("audit file closed"))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        let length = self.length + bytes.len() as u64;
        self.check_file(length)?;
        self.length = length;
        self.head = Head { sequence, tag };
        if let Some(managed) = &mut self.managed {
            managed.checkpoint(self.head, timestamp_ms)?;
        }
        Ok(sequence)
    }
}

/// Verifies a JSON Lines audit journal and returns its current checkpoint (`sequence:tag`).
/// Supply a previously saved checkpoint to detect rollback or deletion of that prefix.
pub fn verify(path: &Path, key_file: &Path, checkpoint: Option<&str>) -> io::Result<String> {
    reject_disabled_lifecycle(path)?;
    let key = read_key(key_file)?;
    let mut file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid_data("audit journal must be a regular file"));
    }
    scan(&mut file, &key, checkpoint.map(str::parse).transpose()?).map(|head| head.to_string())
}

fn scan(file: &mut File, key: &[u8; 32], checkpoint: Option<Head>) -> io::Result<Head> {
    let mut reader = BufReader::new(file);
    let mut buffer = Vec::new();
    let mut head = Head::default();
    let mut seen_checkpoint = checkpoint.is_none() || checkpoint == Some(head);
    while let Some((verified, _)) = next_line(&mut reader, &mut buffer, head, key)? {
        head = verified;
        seen_checkpoint |= checkpoint == Some(head);
    }
    if !seen_checkpoint {
        return Err(invalid_data(
            "saved audit checkpoint is not in this journal",
        ));
    }
    Ok(head)
}

fn next_line<'a>(
    reader: &mut impl BufRead,
    buffer: &'a mut Vec<u8>,
    head: Head,
    key: &[u8; 32],
) -> io::Result<Option<(Head, &'a RawValue)>> {
    buffer.clear();
    if reader
        .by_ref()
        .take(MAX_LINE as u64 + 1)
        .read_until(b'\n', buffer)?
        == 0
    {
        return Ok(None);
    }
    let sequence = head
        .sequence
        .checked_add(1)
        .ok_or_else(|| invalid_data("audit sequence exhausted"))?;
    let invalid = || {
        invalid_data(format!(
            "audit integrity check failed at sequence {sequence}"
        ))
    };
    if buffer.len() > MAX_LINE || buffer.last() != Some(&b'\n') {
        return Err(invalid());
    }
    let line: Line<'_> = serde_json::from_slice(buffer).map_err(|_| invalid())?;
    let tag = decode_tag(&line.tag).ok_or_else(invalid)?;
    if line.sequence != sequence || decode_tag(&line.previous_tag) != Some(head.tag) {
        return Err(invalid());
    }
    mac(key, &head.tag, sequence, line.record)?
        .verify_slice(&tag)
        .map_err(|_| invalid())?;
    Ok(Some((Head { sequence, tag }, line.record)))
}

fn mac(
    key: &[u8; 32],
    previous: &[u8; 32],
    seq: u64,
    record: &RawValue,
) -> io::Result<Hmac<Sha256>> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).map_err(|_| invalid_data("invalid audit key"))?;
    mac.update(DOMAIN);
    mac.update(previous);
    mac.update(&seq.to_be_bytes());
    mac.update(record.get().as_bytes());
    Ok(mac)
}

fn read_key(path: &Path) -> io::Result<Zeroizing<[u8; 32]>> {
    let mut options = OpenOptions::new();
    options.read(true);
    let mut file = crate::security_log::open_protected_file(path, options)?;
    if file.metadata()?.len() != 32 {
        return Err(invalid_data("audit key file must contain exactly 32 bytes"));
    }
    let mut key = Zeroizing::new(GENESIS);
    file.read_exact(key.as_mut())?;
    Ok(key)
}

fn encode_tag(tag: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(64);
    for byte in tag {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn decode_tag(hex: &str) -> Option<[u8; 32]> {
    let mut tag = [0; 32];
    if hex.len() != 64 || !hex.is_ascii() {
        return None;
    }
    for (i, byte) in tag.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(tag)
}

fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::config::{Config, ListenerConfig, UpstreamConfig, UpstreamEndpointConfig};
    use crate::server::ReloadOutcome;
    use crate::{AdminClient, Error, ServerBuilder, ServerHandle, UpstreamMutationOp};
    use gateaegis_platform::AdminEndpoint;

    fn test_config(dir: &Path) -> AuditLogConfig {
        let config = AuditLogConfig {
            path: dir.join("audit.log"),
            key_file: dir.join("audit.key"),
            lifecycle: None,
        };
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        options
            .open(&config.key_file)
            .expect("key")
            .write_all(&[42; 32])
            .expect("write");
        config
    }

    #[tokio::test]
    async fn write_failure_disables_journal_and_counts_lost_records() {
        let dir = tempfile::tempdir().expect("dir");
        let config = test_config(dir.path());
        let log = Arc::new(AuditLog::open(&config).expect("journal"));
        assert!(AuditLog::open(&config).is_err(), "exclusive writer");
        let event = AuditEvent {
            actor: AuditActor {
                transport: "loopback_token",
                peer: None,
                unix_uid: None,
            },
            authentication: "shared_bearer",
            endpoint: "/reload",
            operation: "reload",
            target: "configuration",
            target_id: None,
            result: "started",
            reason: "authorized",
            generation: 1,
            expected_generation: None,
            intent_sequence: None,
            http_status: None,
        };
        let all_reads = log
            .pending
            .try_acquire_many(
                log.pending
                    .available_permits()
                    .try_into()
                    .expect("capacity"),
            )
            .expect("saturate reads");
        assert!(log.append(event.clone()).await.is_err(), "read queue full");
        log.append_mutation(event.clone())
            .await
            .expect("intent persisted despite saturation");
        log.append_mutation(event.clone())
            .await
            .expect("completion capacity survives saturation");
        drop(all_reads);
        {
            let mut journal = log.journal.lock().expect("journal lock");
            journal.file = Some(File::open(&config.path).expect("read-only file"));
        }
        assert!(log.append_mutation(event.clone()).await.is_err());
        assert!(log.journal.lock().expect("journal").failed);
        assert!(log.append_mutation(event).await.is_err());
        assert_eq!(log.failures(), 3);
        let head = verify(&config.path, &config.key_file, None).expect("intact prefix");
        assert!(head.starts_with("2:"));
    }

    #[cfg(unix)]
    #[test]
    fn audit_rejects_insecure_modes_and_file_aliases() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().expect("directory");
        let cfg = test_config(dir.path());
        std::fs::set_permissions(&cfg.key_file, std::fs::Permissions::from_mode(0o644))
            .expect("insecure mode");
        assert!(AuditLog::open(&cfg).is_err());
        std::fs::set_permissions(&cfg.key_file, std::fs::Permissions::from_mode(0o600))
            .expect("secure mode");
        let alias = dir.path().join("link");
        symlink(&cfg.key_file, &alias).expect("key symlink");
        assert!(
            AuditLog::open(&AuditLogConfig {
                key_file: alias,
                ..cfg.clone()
            })
            .is_err()
        );
        symlink(&cfg.key_file, &cfg.path).expect("journal symlink");
        assert!(AuditLog::open(&cfg).is_err());
        assert_eq!(std::fs::metadata(&cfg.key_file).expect("key").len(), 32);
    }

    async fn start_audited_admin(
        dir: &Path,
    ) -> (ServerHandle, AuditLogConfig, SocketAddr, PathBuf) {
        let audit = test_config(dir);
        let token_file = dir.join("admin.token");
        let mut config = Config {
            admin: Some(AdminEndpoint::LoopbackToken {
                bind: "127.0.0.1:0".parse().expect("bind"),
                token_file: token_file.clone(),
            }),
            listeners: vec![ListenerConfig {
                id: "public".into(),
                bind: "127.0.0.1:0".parse().expect("bind"),
                ..Default::default()
            }],
            upstreams: vec![UpstreamConfig {
                id: "origin".into(),
                allow_private_ips: true,
                endpoints: vec![UpstreamEndpointConfig {
                    addr: "127.0.0.1:3001".into(),
                    weight: 1,
                    backup: false,
                    down: false,
                    slow_start_ms: 0,
                }],
                ..Default::default()
            }],
            ..Config::default()
        };
        config.server.audit_log = Some(audit.clone());
        let handle = ServerBuilder::new(config)
            .build()
            .expect("build")
            .start()
            .await
            .expect("server");
        let bind = handle
            .bound_admin()
            .and_then(|admin| admin.local_addr)
            .expect("bound admin address");
        (handle, audit, bind, token_file)
    }

    #[tokio::test]
    async fn guarded_reload_reserves_audit_capacity_and_refuses_a_failed_policy_write() {
        use crate::{Error, aegis_guard::AegisPolicy};

        let dir = tempfile::tempdir().expect("dir");
        let audit = test_config(dir.path());
        let token_file = dir.path().join("admin.token");
        let config_path = dir.path().join("config.toml");
        let config = format!(
            r#"
[admin]
type = "loopback_token"
bind = "127.0.0.1:0"
token_file = '{}'
[server.audit_log]
path = '{}'
key_file = '{}'
[[listeners]]
id = "local"
bind = "127.0.0.1:0"
protocol = "http"
"#,
            token_file.display(),
            audit.path.display(),
            audit.key_file.display()
        );
        std::fs::write(&config_path, config).expect("disk config");
        let candidate = Config::load_file(&config_path).expect("candidate");
        let policy =
            AegisPolicy::from_toml_str("version = 1\nmode = 'enforce'\nrequire_audit_log = true")
                .expect("policy");
        let handle = ServerBuilder::new(candidate.clone())
            .with_config_path(&config_path)
            .with_aegis_policy(policy)
            .build()
            .expect("build")
            .start()
            .await
            .expect("start");
        let metrics = handle.metrics();
        let log = metrics.audit_log.as_ref().expect("journal");
        let all_reads = log
            .pending
            .try_acquire_many(
                log.pending
                    .available_permits()
                    .try_into()
                    .expect("read permits"),
            )
            .expect("fill nonmutation queue");
        assert_eq!(
            handle
                .reload_config(candidate.clone(), false)
                .await
                .expect("guarded reload")
                .generation,
            2
        );
        drop(all_reads);

        log.journal.lock().expect("journal lock").failing_writer = Some((
            TestWrite::Policy,
            File::open(&audit.path).expect("read-only file"),
        ));
        let bind = handle
            .bound_admin()
            .and_then(|admin| admin.local_addr)
            .expect("admin");
        let client =
            AdminClient::new(AdminEndpoint::LoopbackToken { bind, token_file }).expect("client");
        assert!(matches!(
            client.reload(false).await,
            Err(Error::AegisAuditUnavailable {
                active_generation: Some(2)
            })
        ));
        assert_eq!(handle.current_generation(), 2);
        let journal = std::fs::read_to_string(&audit.path).expect("intact journal");
        assert_eq!(
            journal
                .matches(r#""operation":"aegis_policy_check""#)
                .count(),
            2
        );
        assert!(
            journal.contains(r#""result":"started""#),
            "the Admin intent persisted"
        );
        assert_eq!(log.failures(), 1);

        let failed = handle
            .reload_config_detailed(candidate, false)
            .await
            .expect_err("failed policy journal");
        assert!(!failed.published);
        assert_eq!(failed.active_generation, 2);
        assert!(matches!(
            failed.error,
            Error::AegisAuditUnavailable {
                active_generation: Some(2)
            }
        ));
        handle.shutdown_gracefully().await.expect("shutdown");
    }

    #[derive(Clone, Copy)]
    enum LocalReloadPath {
        File,
        Signal,
        ActiveFiles,
        Memory,
    }

    impl LocalReloadPath {
        const ALL: [Self; 4] = [Self::File, Self::Signal, Self::ActiveFiles, Self::Memory];

        fn endpoint(self) -> &'static str {
            match self {
                Self::File => "disk_reload",
                Self::Signal => "signal_reload",
                Self::ActiveFiles => "active_files_reload",
                Self::Memory => "memory_reload",
            }
        }

        async fn apply(self, handle: &ServerHandle, path: &Path) -> Result<ReloadOutcome, Error> {
            match self {
                Self::File => handle.reload_from_file(path, false).await,
                Self::Signal => handle.reload_from_signal(path).await,
                Self::ActiveFiles => handle.reload_active_files().await,
                Self::Memory => handle
                    .reload_config_detailed(Config::load_file(path)?, false)
                    .await
                    .map_err(|failure| {
                        match failure.error {
                            Error::AegisAuditUnavailable { active_generation } => {
                                assert!(!failure.published);
                                assert_eq!(Some(failure.active_generation), active_generation);
                            }
                            Error::ReloadAuditCompletionFailed {
                                published,
                                active_generation,
                            } => {
                                assert_eq!(failure.published, published);
                                assert_eq!(failure.active_generation, active_generation);
                            }
                            _ => {}
                        }
                        failure.error
                    }),
            }
        }
    }

    fn local_reload_config(dir: &Path, audit: &AuditLogConfig, listener: &str) -> PathBuf {
        let path = dir.join("server.toml");
        std::fs::write(
            &path,
            format!(
                "[admin]\ntype='loopback_token'\nbind='127.0.0.1:0'\ntoken_file='{}'\n\
             [server.audit_log]\npath='{}'\nkey_file='{}'\n{listener}",
                dir.join("token").display(),
                audit.path.display(),
                audit.key_file.display(),
            ),
        )
        .expect("write fixture configuration");
        path
    }

    fn reload_records(audit: &AuditLogConfig, endpoint: &str) -> Vec<serde_json::Value> {
        verify(&audit.path, &audit.key_file, None).expect("verify signed records");
        std::fs::read_to_string(&audit.path)
            .expect("read journal")
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("journal record"))
            .filter(|entry| entry["record"]["endpoint"] == endpoint)
            .collect()
    }

    #[tokio::test]
    async fn local_reload_audit_distinguishes_rejection_from_failed_completion() {
        use crate::aegis_guard::AegisPolicy;

        for stage in [TestWrite::Intent, TestWrite::Policy, TestWrite::Completion] {
            for path in LocalReloadPath::ALL {
                let dir = tempfile::tempdir().expect("directory");
                let audit = test_config(dir.path());
                let config = local_reload_config(
                    dir.path(),
                    &audit,
                    "[[listeners]]\nid='edge'\nbind='127.0.0.1:0'\nprotocol='http'\n",
                );
                let builder = ServerBuilder::from_config_file(&config).expect("file config");
                let builder = if matches!(stage, TestWrite::Policy) {
                    builder.with_aegis_policy(
                        AegisPolicy::from_toml_str(
                            "version=1\nmode='enforce'\nrequire_audit_log=true\n",
                        )
                        .expect("policy"),
                    )
                } else {
                    builder
                };
                let handle = builder
                    .build()
                    .expect("build")
                    .start()
                    .await
                    .expect("start");
                let metrics = handle.metrics();
                let log = metrics.audit_log.as_ref().expect("journal");
                log.journal.lock().expect("lock").failing_writer =
                    Some((stage, File::open(&audit.path).expect("read-only file")));

                let error = path
                    .apply(&handle, &config)
                    .await
                    .expect_err("audit failure");
                if matches!(stage, TestWrite::Completion) {
                    assert!(matches!(
                        error,
                        Error::ReloadAuditCompletionFailed {
                            published: true,
                            active_generation: 2
                        }
                    ));
                    assert_eq!(handle.current_generation(), 2);
                } else {
                    assert!(matches!(
                        error,
                        Error::AegisAuditUnavailable {
                            active_generation: Some(1)
                        }
                    ));
                    assert_eq!(handle.current_generation(), 1);
                }
                assert_eq!(
                    log.failures(),
                    1,
                    "one failed write for {}",
                    path.endpoint()
                );
                handle.shutdown_gracefully().await.expect("shutdown");
                let records = reload_records(&audit, path.endpoint());
                assert_eq!(
                    records.len(),
                    usize::from(!matches!(stage, TestWrite::Intent))
                );
                if let Some(intent) = records.first() {
                    assert_eq!(intent["record"]["result"], "started");
                    assert_eq!(intent["record"]["generation"], 1);
                }
            }
        }
    }

    #[tokio::test]
    async fn local_rejected_reload_with_failed_completion_reports_unpublished_generation() {
        let dir = tempfile::tempdir().expect("directory");
        let audit = test_config(dir.path());
        let config = local_reload_config(
            dir.path(),
            &audit,
            "[[listeners]]\nid='edge'\nbind='127.0.0.1:0'\nprotocol='http'\n",
        );
        let handle = ServerBuilder::from_config_file(&config)
            .expect("file config")
            .build()
            .expect("build")
            .start()
            .await
            .expect("start");
        let metrics = handle.metrics();
        let log = metrics.audit_log.as_ref().expect("journal");
        log.journal.lock().expect("lock").failing_writer = Some((
            TestWrite::Completion,
            File::open(&audit.path).expect("read-only file"),
        ));
        std::fs::write(&config, "[invalid =").expect("bad fixture TOML");
        assert!(matches!(
            handle.reload_from_file(&config, false).await,
            Err(Error::ReloadAuditCompletionFailed {
                published: false,
                active_generation: 1
            })
        ));
        assert_eq!(handle.current_generation(), 1);
        assert_eq!(log.failures(), 1);
        handle.shutdown_gracefully().await.expect("shutdown");
        let records = reload_records(&audit, "disk_reload");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["record"]["result"], "started");
    }

    #[tokio::test]
    async fn audited_memory_reload_cancelled_during_intent_does_not_publish() {
        use std::future::Future as _;
        use std::task::{Context, Waker};
        use std::time::Duration;

        let dir = tempfile::tempdir().expect("directory");
        let audit = test_config(dir.path());
        let path = local_reload_config(
            dir.path(),
            &audit,
            "[[listeners]]\nid='edge'\nbind='127.0.0.1:0'\nprotocol='http'\n",
        );
        let candidate = Config::load_file(&path).expect("fixture config");
        let handle = ServerBuilder::from_config_file(&path)
            .expect("file config")
            .build()
            .expect("build")
            .start()
            .await
            .expect("start");
        let metrics = handle.metrics();
        let log = metrics.audit_log.as_ref().expect("journal");
        let before = {
            // Block the intent write so the first poll cannot reach preparation or commit.
            let journal = log.journal.lock().expect("journal");
            let mut reload = Box::pin(handle.reload_config_detailed(candidate, false));
            assert!(
                reload
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            drop(reload);
            journal.head.sequence
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            while log.journal.lock().expect("journal").head.sequence == before {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("cancelled caller's intent write settled");

        // This publication serializes with any earlier reload that kept running.
        let next = handle
            .reload_from_file(&path, false)
            .await
            .expect("next reload");
        assert_eq!(next.generation, 2);
        handle.shutdown_gracefully().await.expect("shutdown");
        let records = reload_records(&audit, "memory_reload");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["record"]["result"], "started");
    }

    #[tokio::test]
    async fn local_reload_audit_links_generations_and_tls_refresh_keeps_toml_identity() {
        use crate::acme::local::{Authority, Purpose};

        let dir = tempfile::tempdir().expect("directory");
        let audit = test_config(dir.path());
        let pem = dir.path().join("server.pem");
        let root = Authority::create(Purpose::Server).expect("test authority");
        let issuer =
            Authority::open(Purpose::Server, &root.certificate, root.key).expect("test issuer");
        let write_leaf = || {
            let leaf = issuer
                .server(&["localhost".into()])
                .expect("fixture certificate");
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            options
                .open(&pem)
                .expect("leaf file")
                .write_all(leaf.bundle().as_bytes())
                .expect("write leaf");
        };
        write_leaf();
        let path = local_reload_config(
            dir.path(),
            &audit,
            &format!(
                "[tls_profiles.edge]\npolicy='compatible'\nmin_version='1.3'\n\
             [[certificates]]\nid='edge'\nserver_names=['localhost']\n\
             source={{type='files',certificate='{0}',private_key='{0}'}}\n\
             [[listeners]]\nid='edge'\nbind='127.0.0.1:0'\nprotocol='https'\ntls_profile='edge'\n",
                pem.display()
            ),
        );
        let toml = std::fs::read(&path).expect("fixture TOML");
        let hash = crate::config::config_digest(&toml);
        let handle = ServerBuilder::from_config_file(&path)
            .expect("TLS config")
            .build()
            .expect("build")
            .start()
            .await
            .expect("start");
        let client = AdminClient::new(AdminEndpoint::LoopbackToken {
            bind: handle
                .bound_admin()
                .and_then(|admin| admin.local_addr)
                .expect("Admin listener"),
            token_file: dir.path().join("token"),
        })
        .expect("Admin client");
        let mut generation = 1;
        for reload in LocalReloadPath::ALL {
            if matches!(reload, LocalReloadPath::ActiveFiles) {
                write_leaf();
                std::fs::write(&path, "[invalid =").expect("incomplete disk edits");
            }
            let outcome = reload.apply(&handle, &path).await.expect("local reload");
            generation += 1;
            assert_eq!(outcome.generation, generation);
            if matches!(reload, LocalReloadPath::ActiveFiles) {
                assert_eq!(outcome.tls_rebuilt, ["edge"]);
                std::fs::write(&path, &toml).expect("restore fixture TOML");
            }
            let active = client
                .active_config()
                .await
                .expect("Admin observation")
                .expect("active response");
            assert_eq!(active.health.generation, generation);
            let expected_hash =
                (!matches!(reload, LocalReloadPath::Memory)).then_some(hash.as_str());
            assert!(active.sha256.as_deref().eq(&expected_hash));
            let records = reload_records(&audit, reload.endpoint());
            assert_eq!(records.len(), 2);
            let intent = &records[0]["record"];
            let completion = &records[1]["record"];
            assert_eq!(intent["result"], "started");
            assert_eq!(intent["generation"], generation - 1);
            assert_eq!(completion["result"], "succeeded");
            assert_eq!(completion["generation"], generation);
            assert_eq!(completion["intent_sequence"], records[0]["sequence"]);
        }
        handle.shutdown_gracefully().await.expect("shutdown");
    }

    #[tokio::test]
    async fn admin_change_requires_durable_intent() {
        let dir = tempfile::tempdir().expect("dir");
        let (handle, audit, bind, token_file) = start_audited_admin(dir.path()).await;
        {
            let metrics = handle.metrics();
            let mut journal = metrics
                .audit_log
                .as_ref()
                .expect("audit")
                .journal
                .lock()
                .expect("lock");
            journal.file = Some(File::open(&audit.path).expect("read-only file"));
        }
        let client =
            AdminClient::new(AdminEndpoint::LoopbackToken { bind, token_file }).expect("client");
        let result = client
            .mutate_upstream(
                "origin",
                UpstreamMutationOp::Add {
                    address: "127.0.0.1:3002".into(),
                    weight: 1,
                    backup: false,
                    down: false,
                    slow_start_ms: 0,
                },
            )
            .await;
        assert!(matches!(result, Err(crate::Error::Admin(message)) if message.ends_with(" 503")));
        assert_eq!(handle.list_upstreams()[0].endpoints.len(), 1);
        assert!(
            handle
                .metrics()
                .render_prometheus()
                .contains("gateaegis_audit_log_failures_total 1")
        );
        handle.shutdown_gracefully().await.expect("shutdown");
    }

    #[tokio::test]
    async fn admin_change_returns_503_if_only_completion_write_fails() {
        use bytes::Bytes;
        use http::{Request, StatusCode};
        use http_body_util::{BodyExt as _, Full};
        use hyper_util::rt::TokioIo;

        let dir = tempfile::tempdir().expect("dir");
        let (handle, audit, bind, token_file) = start_audited_admin(dir.path()).await;
        let metrics = handle.metrics();
        let log = metrics.audit_log.as_ref().expect("audit");
        // The intent uses the original writer. Only its linked completion attempts a
        // real write through a read-only handle, leaving the signed intent intact.
        log.journal.lock().expect("journal lock").failing_writer = Some((
            TestWrite::Completion,
            File::open(&audit.path).expect("read-only file"),
        ));

        let token = std::fs::read_to_string(token_file).expect("token");
        let (status, body) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let tcp = tokio::net::TcpStream::connect(bind).await.expect("connect");
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .expect("handshake");
            tokio::spawn(conn);
            let response = sender
                .send_request(
                    Request::post("/upstreams/mutate")
                        .header("host", bind.to_string())
                        .header("authorization", format!("Bearer {}", token.trim()))
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from_static(
                            br#"{"upstream":"origin","operation":{"op":"add","address":"127.0.0.1:3002"}}"#,
                        )))
                        .expect("request"),
                )
                .await
                .expect("HTTP response");
            let status = response.status();
            let body = response.into_body().collect().await.expect("response body");
            (status, body.to_bytes())
        })
        .await
        .expect("admin response deadline");

        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            String::from_utf8_lossy(&body)
        );
        let body: serde_json::Value = serde_json::from_slice(&body).expect("error response");
        assert_eq!(
            body["error"],
            "audit journal unavailable; verify operation state before retrying"
        );
        let upstreams = handle.list_upstreams();
        assert_eq!(upstreams[0].endpoints.len(), 2);
        assert!(
            upstreams[0]
                .endpoints
                .iter()
                .any(|e| e.address == "127.0.0.1:3002")
        );
        assert_eq!(log.failures(), 1);
        assert!(log.journal.lock().expect("journal lock").failed);
        handle.shutdown_gracefully().await.expect("shutdown");

        let text = std::fs::read_to_string(&audit.path).expect("journal");
        let mut lines = text.lines();
        let intent: serde_json::Value =
            serde_json::from_str(lines.next().expect("durable intent")).expect("JSON record");
        assert_eq!(intent["sequence"], 1);
        let record = &intent["record"];
        assert_eq!(record["operation"], "upstream_add");
        assert_eq!(record["target_id"], "origin");
        assert_eq!(record["result"], "started");
        assert_eq!(record["reason"], "authorized");
        assert!(lines.next().is_none(), "no completion record was persisted");
        let head = verify(&audit.path, &audit.key_file, None).expect("verified intent");
        assert!(head.starts_with("1:"));
    }
}
